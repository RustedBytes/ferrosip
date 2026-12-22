//! Operation and leg outcomes, ownership (epochs, leases, halting), and read-only queries.

use super::*;

impl UaEngine {
    /// A leg's state, or its outcome once ended (while remembered).
    pub fn leg_outcome(&self, leg: UaLegId) -> LegOutcome {
        if let Some(s) = self.snapshot(leg) {
            return LegOutcome::Active(s);
        }
        self.tombstones.get(leg).map_or(LegOutcome::Unknown, LegOutcome::Ended)
    }

    /// The operation submitted with `key`, if remembered.
    pub fn op_outcome(&self, key: &str) -> Option<OpRecord> {
        self.ops.get(key).cloned()
    }

    /// The owner epoch every transmit and transition is stamped with.
    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Take ownership under `epoch` (from the external authority). It may
    /// only grow.
    pub fn set_epoch(&mut self, epoch: u64) -> Result<(), CommandError> {
        if epoch < self.epoch {
            return Err(CommandError::StaleEpoch);
        }
        self.epoch = epoch;
        Ok(())
    }

    /// Ownership was lost (fenced takeover, lease expiry) or a durable
    /// commit failed: stop producing effects. Queued transmits and events
    /// are dropped; every input is ignored from now on.
    pub fn halt(&mut self) {
        self.jr.halted = true;
        self.timers.clear();
        self.transmits.clear();
        self.events.clear();
        self.resolves.clear();
    }

    pub fn is_halted(&self) -> bool {
        self.jr.halted
    }

    /// Self-fencing: the engine owns its legs only until `until` (engine
    /// clock, ms); from then on it halts at its next input, timer or
    /// transition, without needing to reach the store or the egress. A
    /// renewal moves it (only forward; `None` removes the lease).
    ///
    /// Safety needs the authority to wait out the lease before a new owner
    /// starts: compute `until` from when the lease was *requested* (not
    /// granted), and let the authority add a margin for clock-rate drift
    /// and for the driver's delay between an input and dispatching its
    /// output (both bounded by the driver, not by the engine).
    pub fn set_lease(&mut self, until: Option<u64>) {
        self.lease_until = match (self.lease_until, until) {
            (Some(old), Some(new)) => Some(old.max(new)),
            (_, u) => u,
        };
    }

    /// The lease's end, if any.
    pub fn lease(&self) -> Option<u64> {
        self.lease_until
    }

    /// Halts the engine once its lease has run out; true when halted.
    pub(super) fn lease_lapsed(&mut self, now: u64) -> bool {
        if !self.jr.halted && self.lease_until.is_some_and(|u| now >= u) {
            self.stats.lease_lapsed = true;
            self.halt();
        }
        self.jr.halted
    }

    /// `submit` with a caller key for the operation: the same key with the
    /// same command again (a retry after an ambiguous outcome) does nothing
    /// new and reports the recorded outcome; the same key with another
    /// command is a conflict.
    pub fn submit_keyed(&mut self, key: &str, cmd: UaCommand, now: u64) -> Result<KeyedAccepted, CommandError> {
        if key.is_empty() || key.len() > 256 || !is_safe_value(key) {
            return Err(CommandError::InvalidArgument("operation key".into()));
        }
        let fp = fingerprint(&cmd);
        if let Some(r) = self.ops.get(key) {
            if r.fingerprint != fp {
                return Err(CommandError::KeyConflict);
            }
            return Ok(KeyedAccepted { op: r.op, leg: r.leg, replayed: true, status: r.status.clone() });
        }
        let acc = self.submit(cmd, now)?;
        if self.ops.len() >= self.cfg.max_op_records {
            // Forget finished operations first, oldest key order otherwise.
            let victim = self.ops.iter().find(|(_, r)| !matches!(r.status, OpStatus::Accepted)).map(|(k, _)| k.clone());
            if let Some(k) = victim.or_else(|| self.ops.keys().next().cloned()) {
                if let Some(r) = self.ops.remove(&k) {
                    self.op_keys.remove(&r.op);
                }
                if self.cfg.durable {
                    self.jr.ops_removed.insert(k);
                }
            }
        }
        let rec = OpRecord { key: key.to_string(), fingerprint: fp, op: acc.op, leg: acc.leg, status: OpStatus::Accepted };
        self.ops.insert(key.to_string(), rec);
        self.op_keys.insert(acc.op, key.to_string());
        // Only a durable engine commits (and empties) the journal.
        if self.cfg.durable {
            self.jr.ops.insert(key.to_string());
        }
        Ok(KeyedAccepted { op: acc.op, leg: acc.leg, replayed: false, status: OpStatus::Accepted })
    }

    pub(super) fn mark_leg(&mut self, id: UaLegId) {
        if self.cfg.durable {
            self.jr.legs.insert(id);
        }
    }

    pub(super) fn mark_txn(&mut self, id: TxnId) {
        if self.cfg.durable {
            self.jr.txns.insert(id);
        }
    }

    pub fn poll_resolve(&mut self) -> Option<ResolveRequest> {
        self.resolves.pop_front()
    }

    /// The earliest armed timer (may be a cancelled one; firing it is harmless).
    pub fn next_timeout(&self) -> Option<u64> {
        if self.jr.halted {
            return None;
        }
        // Wake at the lease's end too, so the halt is observed promptly.
        let t = self.timers.peek().map(|Reverse((at, _, _))| *at);
        match (t, self.lease_until) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }

    pub fn snapshot(&self, leg: UaLegId) -> Option<LegSnapshot> {
        let l = self.legs.get(&leg)?;
        Some(LegSnapshot {
            leg,
            role: l.role,
            phase: l.phase,
            call_id: l.call_id.clone(),
            dialog: l.dialog_id(),
            generation: Generation(l.generation),
            stable_generation: Generation(l.stable_generation),
            offer: l.offer_state(),
            last_seq: l.seq,
            remote_target: l.remote_target.clone(),
            session_timer: l.ext.st.interval.map(|i| (i, l.ext.st.we_refresh)),
            peer_recv_info: l.peer_recv_info.clone(),
        })
    }

    pub fn legs(&self) -> Vec<UaLegId> {
        let mut v: Vec<_> = self.legs.keys().copied().collect();
        v.sort();
        v
    }

    pub fn stats(&self) -> UaStats {
        UaStats {
            legs: self.legs.len(),
            transactions: self.txns.len(),
            timers: self.timers.len(),
            queued_events: self.events.len(),
            queued_transmits: self.transmits.len(),
            pending_resolves: self.pending_resolve.len(),
            ..self.stats.clone()
        }
    }

    /// Stop accepting new legs; established ones continue.
    pub fn drain(&mut self) {
        self.draining = true;
    }

    pub fn is_draining(&self) -> bool {
        self.draining
    }

    /// No legs and no transactions left (every timer has run out).
    pub fn is_idle(&self) -> bool {
        self.legs.is_empty() && self.txns.is_empty() && self.pending_resolve.is_empty()
    }
}
