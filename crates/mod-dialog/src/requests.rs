//! Requests the module sends itself: BYE, REFER, `dlg_bridge` and keep-alive OPTIONS.

use super::*;

impl Dialog {
    pub(crate) fn uac_for(&self, g: &Dlg, to_callee: bool, method: &str) -> Option<UacRequest> {
        let (leg, from, to) = if to_callee {
            (&g.callee, g.from_hdr.clone(), format!("{};tag={}", strip_tag(&g.to_hdr), g.callee.tag))
        } else {
            (&g.caller, format!("{};tag={}", strip_tag(&g.to_hdr), g.callee.tag), g.from_hdr.clone())
        };
        if leg.contact.is_empty() {
            return None;
        }
        let dst = match leg.route.first() {
            Some(r) => sip_core::pvcore::dest_from_uri(name_addr(r.as_bytes()).0),
            // A WebSocket client (a browser) is reachable only over the
            // connection it opened: use that one or fail, never dial its
            // address (RFC 7118 §5). TCP/TLS keep their usual behaviour.
            None => leg.src.map(|d| Dest { no_connect: d.proto.is_ws(), ..d }).or_else(|| sip_core::pvcore::dest_from_uri(leg.contact.as_bytes())),
        };
        let mut headers = format!("From: {from}\r\nTo: {to}\r\n");
        if !leg.route.is_empty() {
            let _ = write!(headers, "Route: {}\r\n", leg.route.join(","));
        }
        // CSeq in the sender's space: one above what the other side used
        // (none left once it reached 2^32 - 1).
        let cseq = if to_callee { g.caller.cseq.max(g.sent_cseq).checked_add(1)? } else { g.callee.cseq.max(1).checked_add(1)? };
        Some(UacRequest { method: method.into(), ruri: leg.contact.clone(), dst, call_id: Some(g.callid.clone()), cseq, headers, ..Default::default() })
    }

    pub(crate) fn send_bye(&self, d: &DlgRef, caller: bool, callee: bool) -> bool {
        let Some(tm) = self.tm.get() else { return false };
        let reqs: Vec<UacRequest> = {
            let mut g = lock(d);
            let mut v = Vec::new();
            if callee {
                v.extend(self.uac_for(&g, true, "BYE"));
                g.caller.cseq = g.caller.cseq.max(g.sent_cseq).saturating_add(1);
            }
            if caller {
                v.extend(self.uac_for(&g, false, "BYE"));
                g.callee.cseq = g.callee.cseq.max(1).saturating_add(1);
            }
            v
        };
        let mut ok = !reqs.is_empty();
        for r in reqs {
            ok &= tm.t_uac(r, None).is_ok();
        }
        ok
    }

    /// `dlg_refer`: REFER one side of a confirmed dialog to `target`.
    pub(crate) fn refer(&self, d: &DlgRef, to_callee: bool, target: &str) -> bool {
        let Some(tm) = self.tm.get() else { return false };
        let ctrl = lock(&self.bridge_controller).clone();
        let req = {
            let mut g = lock(d);
            if !matches!(g.state, State::Confirmed | State::ConfirmedAck) {
                return false;
            }
            let Some(mut r) = self.uac_for(&g, to_callee, "REFER") else { return false };
            // Sent as the other party: its contact gets the NOTIFYs.
            let other = if to_callee { &g.caller.contact } else { &g.callee.contact };
            if !other.is_empty() {
                let _ = write!(r.headers, "Contact: {}\r\n", angle(other));
            }
            let _ = write!(r.headers, "Referred-By: {}\r\nRefer-To: {}\r\n", angle(&ctrl), angle(target));
            if to_callee {
                g.caller.cseq = g.caller.cseq.max(g.sent_cseq).saturating_add(1);
            } else {
                g.callee.cseq = g.callee.cseq.max(1).saturating_add(1);
            }
            r
        };
        match tm.t_uac(req, None) {
            Ok(()) => true,
            Err(e) => {
                sip_core::elog!("dlg_refer: {e}");
                false
            }
        }
    }

    /// `dlg_bridge(from, to, op)`: call `from` (on hold), and once it
    /// answers, ACK, REFER it to `to`, then BYE our call leg.
    pub(crate) fn bridge(&self, from: &str, to: &str, op: &str, body: Option<&str>) -> Result<(), String> {
        let tm = self.tm.get().ok_or("tm not loaded")?.clone();
        let net = self.net.get().ok_or("not started")?;
        let op = match op.trim() {
            "" => None,
            o => Some(sip_core::pvcore::dest_from_uri(o.as_bytes()).ok_or_else(|| format!("bad outbound proxy {o:?}"))?),
        };
        let from = from.trim().trim_start_matches('<').trim_end_matches('>').to_string();
        let to = to.trim().to_string();
        let ctrl = lock(&self.bridge_controller).clone();
        let contact = if let Some(c) = lock(&self.bridge_contact).clone() {
            c
        } else {
            let proto = op.map_or(sip_core::Proto::Udp, |d| d.proto);
            let adv = net.advertise(proto).ok_or("no listening address")?;
            format!("sip:controller@{adv}")
        };
        let req = UacRequest {
            method: "INVITE".into(),
            ruri: from.clone(),
            dst: op,
            from: Some(ctrl.trim_start_matches('<').trim_end_matches('>').to_string()),
            to: Some(from.clone()),
            cseq: 1,
            headers: format!("Contact: {}\r\nContent-Type: application/sdp\r\n", angle(&contact)),
            body: body.unwrap_or(HOLD_SDP).as_bytes().to_vec(),
            ..Default::default()
        };
        let tm2 = tm.clone();
        tm.t_uac(
            req,
            Some(Box::new(move |code, reply| {
                if !(200..300).contains(&code) {
                    sip_core::log::log(sip_core::log::L_INFO, &format!("dlg_bridge: {from} answered {code}"));
                    return;
                }
                let Some(ud) = UacDlg::from_2xx(reply, op) else {
                    sip_core::elog!("dlg_bridge: 2xx from {from} without Contact or To tag");
                    return;
                };
                if let Err(e) = tm2.send_stateless(ud.req("ACK", 1, "")) {
                    sip_core::elog!("dlg_bridge: ACK: {e}");
                }
                let hdrs = format!("Contact: {}\r\nReferred-By: {}\r\nRefer-To: {}\r\n", angle(&contact), angle(&ctrl), angle(&to));
                let tm3 = tm2.clone();
                let ud2 = ud.clone();
                // A REFER that can't be sent may still get its callback (a
                // local 477): our leg is hung up once either way.
                let hung_up = Arc::new(AtomicBool::new(false));
                let hung_up2 = hung_up.clone();
                let res = tm2.t_uac(
                    ud.req("REFER", 2, &hdrs),
                    Some(Box::new(move |code, _| {
                        if code >= 300 {
                            sip_core::elog!("dlg_bridge: REFER got {code}");
                        }
                        hung_up2.store(true, Ordering::Relaxed);
                        if let Err(e) = tm3.t_uac(ud2.req("BYE", 3, ""), None) {
                            sip_core::log::log(sip_core::log::L_ERR, &format!("dlg_bridge: BYE: {e}"));
                        }
                    })),
                );
                if let Err(e) = res {
                    sip_core::elog!("dlg_bridge: REFER: {e}");
                    if !hung_up.swap(true, Ordering::Relaxed)
                        && let Err(e) = tm2.t_uac(ud.req("BYE", 3, ""), None)
                    {
                        sip_core::log::log(sip_core::log::L_ERR, &format!("dlg_bridge: BYE: {e}"));
                    }
                }
            })),
        )
    }

    pub(crate) fn keepalive(self: &Arc<Self>, d: &DlgRef) {
        let Some(tm) = self.tm.get() else { return };
        let reqs: Vec<UacRequest> = {
            let mut g = lock(d);
            let mut v = Vec::new();
            if g.ka_dst {
                v.extend(self.uac_for(&g, true, "OPTIONS"));
                g.caller.cseq = g.caller.cseq.max(g.sent_cseq).saturating_add(1);
            }
            if g.ka_src {
                v.extend(self.uac_for(&g, false, "OPTIONS"));
                g.callee.cseq = g.callee.cseq.max(1).saturating_add(1);
            }
            v
        };
        for r in reqs {
            let me = self.clone();
            let dd = d.clone();
            let res = tm.t_uac(
                r,
                Some(Box::new(move |code, _| {
                    // 408: no answer; 481: the peer lost the dialog; 477:
                    // could not be sent (tm's local reply), e.g. the
                    // party's WebSocket connection is gone.
                    if code == 408 || code == 481 || code == 477 {
                        sip_core::log::log(sip_core::log::L_INFO, &format!("dialog: keep-alive got {code}, ending the call"));
                        me.end(&dd, None, true, "keepalive");
                    }
                })),
            );
            if let Err(e) = res {
                sip_core::log::log(sip_core::log::L_ERR, &format!("dialog: keep-alive OPTIONS: {e}"));
            }
        }
    }
}
