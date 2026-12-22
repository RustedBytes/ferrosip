//! Requests and replies the proxy originates (`t_uac`, the local-request and local-response events).

use super::*;

impl Tm {
    /// `event_route[tm:local-request]` on a request tm generates itself
    /// (`t_uac`: `t_uac_send`, dialog's BYEs, presence NOTIFYs, …): its
    /// header and body edits are applied before it is sent. `None`: the
    /// route said `drop`, the request is not sent. Not run again for a
    /// request sent from within the route.
    pub(crate) fn local_request(&self, m: Vec<u8>, net: &dyn Outbound, dst: &Dest) -> Option<Vec<u8>> {
        let Some(hub) = self.hub.get() else { return Some(m) };
        let (Some(idx), Some(runner)) = (hub.event_index(EV_LOCAL_REQUEST), hub.runner()) else { return Some(m) };
        if IN_LOCAL_ROUTE.with(|f| f.replace(true)) {
            return Some(m);
        }
        let arena = Bump::new();
        let out = match Msg::parse(&m, &arena) {
            Ok(mut msg) => {
                let (mut lumps, mut out) = (Lumps::default(), Vec::new());
                let src = Dest::new(dst.proto, net.advertise_to(dst.proto, dst.addr).unwrap_or_else(|| SocketAddr::from(([127, 0, 0, 1], 0))));
                let mut ctx = Ctx::new(&mut msg, &mut lumps, &mut out, net, None, src, 0);
                ctx.dst = Some(*dst);
                ctx.ext.push(Box::new(sip_core::module::FakedMsg));
                match sip_core::panic::catch(|| runner.run_event(idx, &mut ctx)) {
                    Ok(false) => None,
                    Ok(true) if !ctx.lumps.is_empty() => Some(ctx.render_uri(ctx.msg.ruri().map(<[u8]>::to_vec).as_deref()).to_vec()),
                    Ok(true) => Some(m.clone()),
                    Err(_) => {
                        sip_core::elog!("tm: panic in event_route[{EV_LOCAL_REQUEST}]");
                        Some(m.clone())
                    }
                }
            }
            Err(_) => Some(m.clone()),
        };
        IN_LOCAL_ROUTE.with(|f| f.set(false));
        out
    }

    /// `event_route[tm:local-response]`, after tm sent a final reply it
    /// made itself (`t_reply()`, 408 on timeout, 487 after CANCEL, …): as in
    /// Kamailio (`t_reply.c` `_reply_light()`) it runs on that reply (`$rs`,
    /// `$rr`, its headers); `$T_reply_code` is its status too.
    pub(crate) fn local_response(&self, reply: &[u8], vars: TxnVars, net: &dyn Outbound) {
        let Some(hub) = self.hub.get() else { return };
        if !hub.has_event(EV_LOCAL_RESPONSE) {
            return;
        }
        let code = code_of(reply);
        let ok = sip_core::panic::catch(|| {
            hub.run_event_with(EV_LOCAL_RESPONSE, net, Some(reply), |c| {
                c.ext.push(Box::new(vars));
                c.ext.push(Box::new(LocalReplyCode(code)));
            })
        });
        if ok.is_err() {
            sip_core::elog!("tm: panic in event_route[{EV_LOCAL_RESPONSE}]");
        }
    }

    /// The request line and headers of a local request (`t_uac`).
    pub(crate) fn build_uac(&self, r: &UacRequest, dst: &Dest, adv: SocketAddr, id: &[u8]) -> Vec<u8> {
        let n = self.seq.fetch_add(1, Ordering::Relaxed);
        let has = |h: &str| has_header_line(&r.headers, h);
        let mut m = Vec::with_capacity(r.body.len().saturating_add(512));
        let _ = write!(m, "{} {} SIP/2.0\r\n", r.method, r.ruri);
        m.extend_from_slice(&via_line(dst.proto, adv, id));
        m.extend_from_slice(b"Max-Forwards: 70\r\n");
        if !has("From") {
            let from = r.from.clone().unwrap_or_else(|| format!("sip:ferrosip@{adv}"));
            let _ = write!(m, "From: <{from}>;tag=fs{n:x}\r\n");
        }
        if !has("To") {
            let _ = write!(m, "To: <{}>\r\n", r.to.as_deref().unwrap_or(&r.ruri));
        }
        let call_id = r.call_id.clone().unwrap_or_else(|| format!("fs-{n:x}-{:x}@{}", std::process::id(), adv.ip()));
        let _ = write!(m, "Call-ID: {call_id}\r\nCSeq: {} {}\r\n", r.cseq.max(1), r.method);
        m.extend_from_slice(r.headers.as_bytes());
        if !r.headers.is_empty() && !r.headers.ends_with("\r\n") {
            m.extend_from_slice(b"\r\n");
        }
        let _ = write!(m, "Content-Length: {}\r\n\r\n", r.body.len());
        m.extend_from_slice(&r.body);
        m
    }

    /// Send a request without a transaction (the ACK for a 2xx to a local
    /// INVITE, which the requester sends itself).
    pub fn send_stateless(&self, r: UacRequest) -> Result<(), String> {
        let net = self.net().ok_or("tm not started")?.clone();
        let dst = r.dst.or_else(|| self.ruri_dest(r.ruri.as_bytes())).ok_or_else(|| format!("can't route {}", r.ruri))?;
        let adv = net.advertise_to(dst.proto, dst.addr).unwrap_or_else(|| SocketAddr::from(([127, 0, 0, 1], 5060)));
        let id = self.new_branch_id(0);
        let m = self.build_uac(&r, &dst, adv, &id);
        let m = self.local_request(m, &*net, &dst).ok_or("dropped by event_route[tm:local-request]")?;
        net.send(&dst, &m).map_err(|e| format!("send to {dst}: {e}"))
    }

    /// Start a local request (Kamailio `t_uac` / `t_request`). An INVITE
    /// gets an INVITE client transaction: non-2xx finals are `ACKed` here,
    /// the ACK for a 2xx is up to the caller (`send_stateless`), whose
    /// callback gets the 2xx.
    pub fn t_uac(&self, r: UacRequest, cb: Option<UacCallback>) -> Result<(), String> {
        let method = Method::from_bytes(r.method.as_bytes());
        if method == Method::Ack || method == Method::Cancel {
            return Err(format!("t_uac: {} not supported", r.method));
        }
        let net = self.net().ok_or("tm not started")?.clone();
        let dst = r.dst.or_else(|| self.ruri_dest(r.ruri.as_bytes())).ok_or_else(|| format!("t_uac: can't route {}", r.ruri))?;
        let adv = net.advertise_to(dst.proto, dst.addr).unwrap_or_else(|| SocketAddr::from(([127, 0, 0, 1], 5060)));
        let id = self.new_branch_id(0);
        let m = self.build_uac(&r, &dst, adv, &id);
        let m = self.local_request(m, &*net, &dst).ok_or("t_uac: dropped by event_route[tm:local-request]")?;
        let cancel_hdrs = if method == Method::Invite { local_cancel_headers(&m) } else { Vec::new() };

        let skey: ServerKey = (Arc::from(&id[..]), method);
        let fr = self.fr_timer.load(Ordering::Relaxed);
        let req: Arc<[u8]> = m.clone().into();
        let txn = Txn {
            method,
            created: Instant::now(),
            timed: 0,
            upstream: dst,
            orig_req: m,
            fail_req: None,
            rr: None,
            cancel_hdrs,
            branches: vec![Branch {
                id: id.clone(),
                dst,
                ruri: r.ruri.into_bytes(),
                req_out: req.clone(),
                group: 0,
                state: BState::Calling,
                rt_ms: self.t1.load(Ordering::Relaxed),
                fr_inv_armed: false,
                cancel_sent: false,
                code: 0,
                reply: None,
                local: false,
                alts: Vec::new(),
                cancel_req: None,
                cancel_rt: 0,
                ack: None,
            }],
            group: 0,
            canceled: false,
            final_sent: false,
            last_reply: None,
            fr,
            fr_inv: self.fr_inv_timer.load(Ordering::Relaxed),
            skey: skey.clone(),
            on_failure: None,
            on_reply: None,
            awaiting: None,
            await_ready: false,
            in_failure: false,
            upstream_canceled: false,
            vars: TxnVars::default(),
            local: true,
            local_cb: cb,
            susp: None,
            timer_id: None,
            handle: 0,
            t1: self.t1.load(Ordering::Relaxed),
            t2: self.t2.load(Ordering::Relaxed),
            blind: 0,
            step: 0,
            max_br: sip_core::module::max_branches(),
            rpl_rt: 0,
        };
        self.txns.insert(skey.clone(), txn);
        sip_core::stats::inc(st().total_local);
        self.by_branch.insert(id.clone(), skey.clone());
        if let Err(e) = net.send(&dst, &req) {
            // Fail through the normal path so the callback still fires.
            let mut io = Vec::new();
            let wait = self.wait_timer.load(Ordering::Relaxed);
            self.txns.with(&skey, |t| t.on_local_final(0, E_SEND.0, E_SEND.1, wait, &*net, &mut io));
            self.exec(io, &*net, 0, &mut |d, m| net.send(d, m), &mut |c| self.schedule_cmd(0, c));
            return Err(format!("t_uac: send to {dst}: {e}"));
        }
        if dst.proto == Proto::Udp {
            self.schedule(0, self.t1.load(Ordering::Relaxed), TimerKind::Retransmit, &id);
        }
        self.schedule(0, fr, TimerKind::FinalResponse, &id);
        Ok(())
    }
}
