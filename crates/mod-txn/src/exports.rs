//! The script interface: parameters, exported functions, pseudo-variables and RPCs.

use super::*;

impl Module for Tm {
    fn params(&self) -> Option<Vec<ParamSpec>> {
        Some(vec![
            pr("fr_timer", Ty::Duration(Unit::Ms), "30s", "No final reply within this: 408 (non-INVITE, and INVITE before a provisional)"),
            pr("fr_inv_timer", Ty::Duration(Unit::Ms), "120s", "INVITE: after a provisional, wait this long for a final reply"),
            pr("wait_timer", Ty::Duration(Unit::Ms), "5s", "Keep a completed transaction this long (absorbs retransmissions)"),
            pr("retr_timer1", Ty::Duration(Unit::Ms), "500ms", "RFC 3261 T1: first retransmission interval"),
            pr("retr_timer2", Ty::Duration(Unit::Ms), "4s", "RFC 3261 T2: longest retransmission interval"),
            pr("auto_inv_100", Ty::Bool, "true", "Answer INVITEs with 100 Trying at once"),
            pr("fork_by_q", Ty::Bool, "false", "Serial forking by q-value groups (t_load_contacts)"),
            pr("max_branches", Ty::Int { min: 1, max: 30 }, "12", "Most branches per transaction, over all failure rounds"),
            pr(
                "failure_reply_mode",
                Ty::Int { min: 0, max: 3 },
                "3",
                "Replies that stop competing when a failure route ends: 0 none, 1 all, 2 the last relay's, 3 all if it added branches",
            ),
            pr("contacts_avp", Ty::Str, "tm_contacts", "XAVP name for t_load_contacts/t_next_contacts"),
            pr("contact_flows_avp", Ty::Str, "tm_contact_flows", "XAVP name for the extra RFC 5626 flows (t_next_contact_flow)"),
            pr("use_dst_blocklist", Ty::Bool, "false", "Skip destinations that recently failed"),
            pr("dst_blocklist_expire", Ty::Duration(Unit::Sec), "60s", "How long a failed destination stays blocked"),
            pr("blst_503", Ty::Bool, "false", "Block a destination that answers 503"),
            pr("blst_503_def_timeout", Ty::Duration(Unit::Sec), "0s", "Block time for a 503 without Retry-After"),
            pr("use_dns_failover", Ty::Bool, "false", "Try the next DNS target when one fails"),
            pr("dns_srv_lb", Ty::Bool, "false", "Weighted SRV load balancing"),
            pr("dns_try_naptr", Ty::Bool, "false", "NAPTR lookups for the R-URI host"),
            pr("dns_srv_lookup", Ty::Bool, "true", "SRV lookups for the R-URI host"),
            pr("dns_timeout", Ty::Duration(Unit::Ms), "1s", "DNS query timeout"),
            pr("dns_cache_negative_ttl", Ty::Duration(Unit::Sec), "60s", "Cache failed DNS lookups this long"),
            p("dns_server", Ty::Str, "", "DNS server ip[:port] (default: /etc/resolv.conf)"),
        ])
    }

    fn name(&self) -> &'static str {
        "tm"
    }

    fn functions(&self) -> Option<Vec<FnSig>> {
        use sip_core::sig::{
            ArgTy::{Duration, Int, Str, Uri},
            Ret, arg, ctx, hidden, opt, opt_or, sig,
        };
        const TO: &[Param] = &[opt("to", Uri).lit().eg("\"udp:127.0.0.1:5070\"")];
        const HOST_PORT: &[Param] = &[opt("host", Str).lit().eg("\"127.0.0.1\""), opt("port", Int).lit()];
        const IP_PORT: &[Param] = &[arg("host", Str).lit().eg("\"127.0.0.1\""), arg("port", Int).lit()];
        const UAC: &[Param] = &[arg("method", Str), arg("ruri", Uri), arg("nexthop", Str), arg("socket", Str), arg("headers", Str), arg("body", Str)];
        const STATUS: &[Param] = &[arg("pattern", Str).lit().eg("\"4[0-9][0-9]\"")];
        const REPLY: &[Param] = &[arg("code", Int).lit().eg("404"), arg("reason", Str)];
        const FR: &[Param] = &[arg("invite", Duration(Unit::Ms)).lit(), opt("other", Duration(Unit::Ms)).lit()];
        const MODE: &[Param] = &[opt("mode", Int).lit()];
        const DROP: &[Param] = &[opt("mode", Str).lit().eg("\"l\"")];
        const AWAIT: &[Param] = &[opt_or("to", Uri, "").lit().eg("\"udp:127.0.0.1:5070\""), opt("timeout", Duration(Unit::Ms))];
        Some(vec![
            sig("t_relay", "relay", TO, Ret::Action, "Relay statefully, to `to` or else $du / the R-URI; a failure answers with its error"),
            sig("t_relay_to_udp", "relay_udp", HOST_PORT, Ret::Action, "Relay over UDP (to host:port, or the usual next hop)"),
            sig("t_relay_to_tcp", "relay_tcp", HOST_PORT, Ret::Action, "Relay over TCP (to host:port, or the usual next hop)"),
            sig("t_relay_to_tls", "relay_tls", HOST_PORT, Ret::Action, "Relay over TLS (to host:port, or the usual next hop)"),
            sig("t_forward_nonack", "forward", HOST_PORT, Ret::Bool, "Forward a request other than ACK statefully in its transaction (after `create()`; to host:port, or the usual next hop); false without a transaction or on failure, which is not answered")
                .allowed(ctx::REQUEST | ctx::FAILURE),
            sig("t_forward_nonack_udp", "forward_udp", IP_PORT, Ret::Bool, "`forward()` over UDP to host:port").allowed(ctx::REQUEST | ctx::FAILURE),
            sig("t_forward_nonack_tcp", "forward_tcp", IP_PORT, Ret::Bool, "`forward()` over TCP to host:port").allowed(ctx::REQUEST | ctx::FAILURE),
            sig("t_forward_nonack_tls", "forward_tls", IP_PORT, Ret::Bool, "`forward()` over TLS to host:port").allowed(ctx::REQUEST | ctx::FAILURE),
            hidden("t_forward_nonack_sctp", "SCTP is not supported"),
            sig("t_lookup_request", "is_retransmission", &[], Ret::Bool, "The request matches an existing transaction (a retransmission); nothing is sent")
                .allowed(ctx::REQUEST),
            sig(
                "t_save_lumps",
                "save_changes",
                &[],
                Ret::Bool,
                "Keep the request's changes so far for the branches a failure route or `await` adds (after `create()`; false without a transaction)",
            )
            .allowed(ctx::REQUEST),
            sig("t_uac_send", "send_request", UAC, Ret::Bool, "Send a new request statefully (method, ruri, nexthop, socket, headers, body)").allowed(ctx::ANY),
            sig("t_check_status", "status_is", STATUS, Ret::Bool, "The transaction's reply code matches this regex")
                .allowed(ctx::FAILURE | ctx::REPLY | ctx::BRANCH),
            sig("t_branch_timeout", "branch_timed_out", &[], Ret::Bool, "The failed branch timed out").allowed(ctx::FAILURE),
            sig("t_newtran", "create", &[], Ret::Bool, "Create the request's transaction now: its retransmissions are absorbed from here on (before slow work such as database or HTTP lookups), relaying adds branches to it, and a reply becomes its reply. False for a retransmission (it gets the last reply again)").allowed(ctx::REQUEST),
            sig("t_is_canceled", "is_canceled", &[], Ret::Bool, "The caller canceled the transaction (CANCEL received)")
                .allowed(ctx::FAILURE | ctx::REPLY | ctx::BRANCH),
            sig(
                "t_drop_replies",
                "drop_replies",
                DROP,
                Ret::Void,
                "When this round ends, the replies so far stop competing for the best final (\"l\": only the last relay's, \"n\": none); with no new branch the caller gets a 500",
            )
            .allowed(ctx::FAILURE),
            sig("t_release", "release", &[], Ret::Void, "Release the transaction (kept for compatibility: a no-op)"),
            sig("t_check_trans", "exists", &[], Ret::Bool, "The request belongs to an existing transaction (a CANCEL's or ACK's target)").allowed(ctx::REQUEST),
            sig("t_reply", "reply", REPLY, Ret::Action, "Answer the transaction statefully"),
            sig("t_reply_error", "reply_error", &[], Ret::Action, "Answer the transaction with the error of the last failed function (tm's reason text)"),
            sig("t_set_fr", "set_timeout", FR, Ret::Void, "Final-reply timers for this transaction: INVITE (after a provisional), and the rest"),
            sig("t_load_contacts", "load_contacts", MODE, Ret::Bool, "Load the R-URI and branches as contacts for serial forking: mode 0 by q (equal q in parallel), 1 one at a time in a random order weighted by q"),
            sig("t_next_contacts", "next_contacts", &[], Ret::Bool, "Use the next q-group of loaded contacts"),
            sig("t_next_contact_flow", "next_contact_flow", &[], Ret::Bool, "Use the next outbound flow of loaded contacts"),
            sig("t_relay_await", "relay_await", AWAIT, Ret::Bool, "`await txn.relay(…)` lowers to this: relay, then continue at the final"),
            sig("t_stats", "stats", &[], Ret::Bool, "Transaction counters in $T(…) (tmx)"),
            hidden("t_on_failure", "`.fsr` uses `let res = await txn.relay(…)` instead of failure routes"),
            hidden("t_on_branch", "`.fsr` has no branch routes yet"),
            hidden("t_on_reply", "`.fsr` uses `on reply` instead of per-transaction reply routes"),
            hidden("t_is_set", "route arming is not exposed in `.fsr`"),
            hidden("t_suspend", "`.fsr` uses `await`"),
            hidden("t_continue", "`.fsr` uses `await`"),
        ])
    }

    /// Transactions still waiting for their final reply (a graceful shutdown
    /// lets them finish; completed ones only absorb retransmissions).
    fn busy(&self) -> usize {
        let mut n = 0usize;
        self.txns.for_each_mut(|_, t| n = n.saturating_add(usize::from(!t.final_sent)));
        n
    }

    fn set_param(&self, name: &str, v: &Arg) -> Result<(), String> {
        let ms = || -> Result<u64, String> { u64::try_from(v.int()?).map_err(|_| format!("tm: {name} must be >= 0")) };
        match name {
            "fr_timer" => self.fr_timer.store(ms()?.max(100), Ordering::Relaxed),
            "fr_inv_timer" => self.fr_inv_timer.store(ms()?.max(100), Ordering::Relaxed),
            "wait_timer" | "wt_timer" => self.wait_timer.store(ms()?.max(100), Ordering::Relaxed),
            "auto_inv_100" => self.auto_100.store(v.int()? != 0, Ordering::Relaxed),
            "fork_by_q" => self.fork_by_q.store(v.int()? != 0, Ordering::Relaxed),
            "contacts_avp" => *lock(&self.contacts_avp) = v.str()?.trim_start_matches("$xavp(").trim_end_matches(')').to_string(),
            "contact_flows_avp" => *lock(&self.contact_flows_avp) = v.str()?.trim_start_matches("$xavp(").trim_end_matches(')').to_string(),
            "retr_timer1" => self.t1.store(ms()?.max(10), Ordering::Relaxed),
            "retr_timer2" => self.t2.store(ms()?.max(10), Ordering::Relaxed),
            "use_dst_blocklist" => sip_core::blst::blocklist().enabled.store(v.int()? != 0, Ordering::Relaxed),
            "dst_blocklist_expire" => sip_core::blst::blocklist().set_expire(u64::try_from(v.int()?).unwrap_or(0).max(1)),
            "blst_503" => sip_core::blst::blocklist().on_503.store(v.int()? != 0, Ordering::Relaxed),
            "blst_503_def_timeout" => sip_core::blst::blocklist().def_503.store(u64::try_from(v.int()?).unwrap_or(0), Ordering::Relaxed),
            // Kamailio's core max_branches, kept in sip-core (the destination
            // set's limit too).
            "max_branches" => sip_core::module::set_max_branches(usize::try_from(v.int()?.clamp(1, 30)).unwrap_or(1)),
            "failure_reply_mode" => self.failure_reply_mode.store(u8::try_from(v.int()?.clamp(0, 3)).unwrap_or(0), Ordering::Relaxed),
            // Core DNS settings in Kamailio; tm owns R-URI resolution here.
            "use_dns_failover" => self.dns_failover.store(v.int()? != 0, Ordering::Relaxed),
            "dns_srv_lb" => sip_core::dns::resolver().srv_lb.store(v.int()? != 0, Ordering::Relaxed),
            "dns_try_naptr" => sip_core::dns::resolver().try_naptr.store(v.int()? != 0, Ordering::Relaxed),
            "dns_srv_lookup" => sip_core::dns::resolver().srv_lookup.store(v.int()? != 0, Ordering::Relaxed),
            "dns_timeout" => sip_core::dns::resolver().set_timeout(ms()?),
            "dns_cache_negative_ttl" => sip_core::dns::resolver().set_negative_ttl(ms()?),
            "dns_server" => {
                let s = v.str()?;
                let a = s.parse().or_else(|_| format!("{s}:53").parse()).map_err(|_| format!("tm: bad dns_server {s:?}"))?;
                sip_core::dns::resolver().set_server(Some(a));
            }
            _ => return Err(format!("tm: unknown parameter {name:?}")),
        }
        Ok(())
    }

    fn register(self: Arc<Self>, reg: &mut Registry) -> Result<(), String> {
        let _ = self.me.set(Arc::downgrade(&self));
        let tm = self.clone();
        reg.export(
            "tm",
            "t_relay",
            // t_relay("tls:host:port"): resolved ONCE at startup (fixup).
            // t_relay(): to $du (e.g. set by lookup()), else the R-URI.
            |a: &[Arg]| match a {
                [] => Ok(None),
                [to] => Dest::parse(to.str()?).map(Some),
                _ => Err(format!("expected 0 or 1 arguments, got {}", a.len())),
            },
            move |ctx: &mut Ctx, dst: &Option<Dest>| tm.t_relay(ctx, |tm, ctx| tm.forward(ctx, *dst, None)),
        );
        // t_relay_await([to], [timeout_ms]): `.fsr`'s `await txn.relay(…)`.
        // Relays like t_relay, then suspends the script: it continues after
        // this call when the transaction has a final (a negative one before
        // it goes upstream, so the code can relay again or reply; a 2xx
        // after it went upstream). `$T_reply_code`, `$T_reply_reason` and
        // `$T_timeout` describe it. A relay that fails at once doesn't
        // suspend: the call is false and those variables give the error.
        let tm = self.clone();
        reg.export(
            "tm",
            "t_relay_await",
            |a: &[Arg]| {
                if a.len() > 2 {
                    return Err("t_relay_await([to], [timeout_ms])".into());
                }
                let to = match a.first().map(Arg::str).transpose()? {
                    None | Some("") => None,
                    Some(d) => Some(Dest::parse(d)?),
                };
                let ms = a.get(1).map(Arg::dyn_int).transpose()?;
                Ok((to, ms))
            },
            // A relay that fails at once in the request route is answered
            // as t_relay's is (the delayed error reply, see `t_relay`).
            move |ctx: &mut Ctx, (to, ms): &(Option<Dest>, Option<sip_core::module::DynInt>)| {
                tm.t_relay(ctx, |tm, ctx| {
                    if let Some(ms) = ms.as_ref().and_then(|m| m.eval(ctx)).and_then(|m| u64::try_from(m).ok()).filter(|m| *m > 0) {
                        let o = ctx.ext_mut::<FrOverride>();
                        (o.fr, o.fr_inv) = (Some(ms), Some(ms));
                    }
                    let fail = |ctx: &mut Ctx, code: u16, reason: &'static str| {
                        *ctx.ext_mut::<AwaitResult>() = AwaitResult(Some((code, reason)));
                        -1
                    };
                    let (dst, alts) = match to.or(ctx.dst) {
                        Some(d) => (d, Vec::new()),
                        None => {
                            if let Some(d) = tm.ruri_dests(ctx.ruri()) {
                                d
                            } else {
                                // As t_relay: tm answers with it when the route ends.
                                relay_error(ctx, E_BAD_ADDRESS);
                                return fail(ctx, E_BAD_ADDRESS.0, E_BAD_ADDRESS.1);
                            }
                        }
                    };
                    ctx.ext_mut::<Arm>().awaits = true;
                    let rc = tm.relay(ctx, dst, alts);
                    ctx.ext_mut::<Arm>().awaits = false;
                    // The transaction's key (after relaying: Via is parsed by now;
                    // headers are parsed lazily).
                    let skey = if let Some(k) = ctx.ext::<InFailure>().map(|f| f.skey.clone()).or_else(|| ctx.ext::<InResume>().map(|r| r.skey.clone())) {
                        Some(k)
                    } else {
                        let _ = ctx.msg.parse_headers(HdrFlags::VIA);
                        ctx.msg.via1.and_then(|v| txn_branch(&v)).map(|b| (b, ctx.msg.method().unwrap_or(Method::Other)))
                    };
                    let Some(skey) = skey.filter(|_| rc > 0) else {
                        if rc < 0 {
                            let (code, reason) = ctx.last_error.unwrap_or((500, "Server Internal Error"));
                            return fail(ctx, code, reason);
                        }
                        return rc; // 0: a retransmission, absorbed
                    };
                    // Suspend: once the script has unwound, leave where it
                    // continues on the transaction (or run it now, if the final
                    // already came).
                    let tm = tm.clone();
                    ctx.ext.push(Box::new(sip_core::AsyncPending(Box::new(move |cont| {
                        let ready = tm
                            .txns
                            .with(&skey, |t| {
                                if t.awaiting != Some(None) {
                                    return false;
                                }
                                t.awaiting = Some(Some(cont));
                                std::mem::take(&mut t.await_ready)
                            })
                            .unwrap_or(false);
                        if ready && let Some(net) = tm.net().cloned() {
                            tm.run_failure(&skey, &*net, 0);
                        }
                    }))));
                    0
                })
            },
        );
        // t_relay_to_udp/tcp/tls([host, port]): the R-URI's (or $du's) next
        // hop over a given transport, or an explicit host and port.
        for (name, proto) in [("t_relay_to_udp", Proto::Udp), ("t_relay_to_tcp", Proto::Tcp), ("t_relay_to_tls", Proto::Tls)] {
            let tm = self.clone();
            reg.export(
                "tm",
                name,
                move |a: &[Arg]| match a {
                    [] => Ok(None),
                    [host, port] => {
                        let p = proto.via_name().to_ascii_lowercase();
                        Dest::parse(&format!("{p}:{}:{}", host.str()?, port.int()?)).map(Some)
                    }
                    _ => Err(format!("{name}([host, port]): got {} arguments", a.len())),
                },
                move |ctx: &mut Ctx, dst: &Option<Dest>| tm.t_relay(ctx, |tm, ctx| tm.forward(ctx, *dst, Some(proto))),
            );
        }
        // t_forward_nonack([ip, port]) and t_forward_nonack_udp/tcp/tls(ip,
        // port): t_relay for anything but an ACK (Kamailio's building block
        // of t_relay; a failure is not answered here).
        let nonack = [
            ("t_forward_nonack", None),
            ("t_forward_nonack_udp", Some(Proto::Udp)),
            ("t_forward_nonack_tcp", Some(Proto::Tcp)),
            ("t_forward_nonack_tls", Some(Proto::Tls)),
        ];
        for (name, proto) in nonack {
            let tm = self.clone();
            reg.export(
                "tm",
                name,
                move |a: &[Arg]| match (a, proto) {
                    ([], None) => Ok(None),
                    ([ip, port], _) => {
                        let p = proto.unwrap_or(Proto::Udp).via_name().to_ascii_lowercase();
                        Dest::parse(&format!("{p}:{}:{}", ip.str()?, port.int()?)).map(Some)
                    }
                    (_, None) => Err(format!("{name}([ip, port]): got {} arguments", a.len())),
                    (_, Some(_)) => Err(format!("{name}(ip, port): got {} arguments", a.len())),
                },
                move |ctx: &mut Ctx, dst: &Option<Dest>| {
                    if ctx.msg.method() == Some(Method::Ack) {
                        sip_core::log::log(sip_core::log::L_WARN, &format!("tm: {name}: an ACK is not forwarded statefully (use t_relay())"));
                        return -1;
                    }
                    // As in Kamailio (tm.c _w_t_forward_nonack()): only for a
                    // transaction that exists (t_newtran(), failure_route).
                    if !ctx.ext.iter().any(|e| e.is::<InFailure>() || e.is::<InResume>() || e.is::<NewTran>()) {
                        sip_core::log::log(sip_core::log::L_ERR, &format!("tm: {name}: can't forward when no transaction was set up (t_newtran() first)"));
                        return -1;
                    }
                    tm.forward(ctx, *dst, proto)
                },
            );
        }
        reg.export(
            "tm",
            "t_forward_nonack_sctp",
            |_: &[Arg]| -> Result<(), String> { Err("t_forward_nonack_sctp: SCTP is not supported".into()) },
            |_: &mut Ctx, (): &()| -1,
        );
        // t_lookup_request(): the request belongs to a transaction (a
        // retransmission), without t_check_trans()'s side effects.
        let tm = self.clone();
        reg.export("tm", "t_lookup_request", |a: &[Arg]| want_args(a, 0), move |ctx: &mut Ctx, (): &()| tm.lookup_request(ctx));
        // t_save_lumps(): the script's edits so far become the request that
        // failure_route (and `await`) branches are built from.
        let tm = self.clone();
        reg.export("tm", "t_save_lumps", |a: &[Arg]| want_args(a, 0), move |ctx: &mut Ctx, (): &()| tm.save_lumps(ctx));
        let _ = self.hub.set(reg.hub.clone());
        reg.provide(self.clone()); // tm API for other modules (t_uac, …)
        let me = self.clone();
        sip_core::stats::gauge("tm", "current", move || i64::try_from(me.txns.len()).unwrap_or(i64::MAX));
        let me = self.clone();
        reg.rpc.add("dns.flush", "Clear the DNS cache", move |_| {
            sip_core::dns::resolver().flush();
            me.dns.retain(|_, _| false);
            Ok(sip_core::serde_json::Value::from("ok"))
        });
        let dst_param = |p: &[sip_core::serde_json::Value]| -> Result<Dest, String> {
            let s = sip_core::rpc::str_param(p, 0)?;
            sip_core::pvcore::dest_from_uri(s.as_bytes()).or_else(|| Dest::parse(&s).ok()).ok_or_else(|| format!("bad destination {s:?}"))
        };
        reg.rpc.add("dst_blocklist.list", "Blocklisted destinations", |_| {
            Ok(sip_core::blst::blocklist()
                .list()
                .into_iter()
                .map(|(p, a, left)| sip_core::serde_json::json!({"proto": p.via_name().to_ascii_lowercase(), "addr": a.to_string(), "expires_in": left}))
                .collect())
        });
        reg.rpc.add("dst_blocklist.add", "Blocklist a destination (uri|proto:ip:port [secs])", move |p| {
            let d = dst_param(p)?;
            sip_core::blst::blocklist().add(&d, sip_core::rpc::int_param(p, 1).ok().map(|s| u64::try_from(s).unwrap_or(0).max(1)));
            Ok(sip_core::serde_json::Value::from("ok"))
        });
        reg.rpc.add("dst_blocklist.del", "Remove a destination from the blocklist", move |p| {
            let d = dst_param(p)?;
            if sip_core::blst::blocklist().del(&d) { Ok(sip_core::serde_json::Value::from("ok")) } else { Err("not found".into()) }
        });
        reg.rpc.add("dst_blocklist.flush", "Empty the blocklist", |_| {
            sip_core::blst::blocklist().flush();
            Ok(sip_core::serde_json::Value::from("ok"))
        });
        reg.rpc.add("dns.lookup", "Next hops of a SIP URI (RFC 3263)", move |p| {
            let uri = p.first().and_then(|v| v.as_str()).ok_or("dns.lookup <uri>")?.to_string();
            let u = sip_parser::parse_uri(uri.as_bytes()).ok_or("bad URI")?;
            let host = std::str::from_utf8(u.host).map_err(|e| e.to_string())?;
            let t = sip_core::dns::resolver().resolve_uri(host, u.port, None, u.is_sips());
            Ok(t.iter().map(|d| sip_core::serde_json::Value::from(d.to_string())).collect())
        });
        let me = self.clone();
        reg.rpc.add("tm.stats", "Transaction statistics", move |_| {
            let mut m = sip_core::serde_json::Map::new();
            for (_, n, v) in sip_core::stats::get("tm:") {
                m.insert(n, v.into());
            }
            m.insert("current".into(), i64::try_from(me.txns.len()).unwrap_or(i64::MAX).into());
            m.insert("branch_index".into(), i64::try_from(me.by_branch.len()).unwrap_or(i64::MAX).into());
            m.insert("handles".into(), i64::try_from(me.handles.len()).unwrap_or(i64::MAX).into());
            Ok(sip_core::serde_json::Value::Object(m))
        });
        reg.pv(
            "T_reply_code",
            // An immediate `t_relay_await` failure first (also in failure
            // code, where it describes the relay just tried), as the reason.
            PvSpec::ro(|c, _| match (c.ext::<InFailure>(), c.ext::<AwaitResult>().and_then(|a| a.0)) {
                _ if let Some(l) = c.ext::<LocalReplyCode>() => Val::Int(i64::from(l.0)),
                (_, Some((code, _))) => Val::Int(i64::from(code)),
                (Some(f), None) => Val::Int(i64::from(f.code)),
                (None, None) => c.msg.status().map_or(Val::Null, |s| Val::Int(i64::from(s))),
            }),
        );
        // The reason phrase of the winning reply (failure_route, after
        // `await`), or of an immediate `t_relay_await` failure.
        reg.pv(
            "T_reply_reason",
            PvSpec::ro(|c, _| {
                if let Some((_, r)) = c.ext::<AwaitResult>().and_then(|a| a.0) {
                    return Val::str(r);
                }
                if c.ext::<InFailure>().is_some() {
                    let reply = c.ext::<sip_core::module::FailureReply>().map_or_default(|r| r.0.as_slice());
                    let line = reply.split(|&b| b == b'\n').next().unwrap_or_default();
                    let reason = line.splitn(3, |&b| b == b' ').nth(2).unwrap_or(b"Request Timeout");
                    return Val::str(reason.strip_suffix(b"\r").unwrap_or(reason));
                }
                match c.msg.first {
                    sip_parser::FirstLine::Response { reason, .. } => Val::str(reason),
                    sip_parser::FirstLine::Request { .. } => Val::Null,
                }
            }),
        );
        // 1 when the transaction ended without a final reply (our own 408);
        // 0 after a `t_relay_await` that failed at once (its result is that
        // failure, not the final before it).
        reg.pv(
            "T_timeout",
            PvSpec::ro(|c, _| {
                let at_once = c.ext::<AwaitResult>().is_some_and(|a| a.0.is_some());
                Val::Int(i64::from(!at_once && c.ext::<InFailure>().is_some_and(|f| f.timeout)))
            }),
        );
        reg.pv("T_branch_idx", PvSpec::ro(|c, _| c.ext::<BranchIdx>().map_or(Val::Null, |b| Val::Int(i64::try_from(b.0).unwrap_or(i64::MAX)))));
        let hub = reg.hub.clone();
        reg.export(
            "tm",
            "t_on_branch",
            move |a: &[Arg]| {
                let [name] = args(a)?;
                hub.branch_index(name.str()?)
            },
            |ctx: &mut Ctx, &idx: &usize| {
                ctx.ext_mut::<Arm>().branch = Some(idx);
                1
            },
        );
        // t_is_set("branch_route" | "failure_route" | "onreply_route"):
        // has the script armed that route for this transaction?
        reg.export(
            "tm",
            "t_is_set",
            |a: &[Arg]| {
                let [kind] = args(a)?;
                match kind.str()? {
                    "branch_route" => Ok(0u8),
                    "failure_route" => Ok(1),
                    "onreply_route" => Ok(2),
                    t => Err(format!("t_is_set: unknown route type {t:?} (branch_route, failure_route or onreply_route)")),
                }
            },
            |ctx: &mut Ctx, &t: &u8| {
                let set = ctx.ext::<Arm>().is_some_and(|a| match t {
                    0 => a.branch.is_some(),
                    1 => a.failure.is_some(),
                    _ => a.reply.is_some(),
                });
                if set { 1 } else { -1 }
            },
        );
        // t_uac_send(method, ruri, nexthop, socket, headers, body) — tmx.
        let tm = self.clone();
        reg.export(
            "tm",
            "t_uac_send",
            |a: &[Arg]| {
                if a.len() != 6 {
                    return Err("t_uac_send(method, ruri, nexthop, socket, headers, body)".into());
                }
                a.iter().map(Arg::dyn_str).collect::<Result<Vec<_>, _>>()
            },
            move |ctx: &mut Ctx, a: &Vec<sip_core::module::DynStr>| {
                let v: Vec<String> = a.iter().map(|d| d.eval(ctx).into_owned()).collect();
                // Six, checked at fixup.
                let Ok([method, ruri, nexthop, _socket, headers, body]) = <[String; 6]>::try_from(v) else { return -1 };
                if method.eq_ignore_ascii_case("INVITE") {
                    sip_core::elog!("t_uac_send: INVITE not supported");
                    return -1;
                }
                let dst = (!nexthop.is_empty()).then(|| sip_core::pvcore::dest_from_uri(nexthop.as_bytes())).flatten();
                // the script lexer already turned \r\n escapes into CRLF
                let req = UacRequest { method, ruri, dst, headers, body: body.into_bytes(), cseq: 1, ..Default::default() };
                match tm.t_uac(req, None) {
                    Ok(()) => 1,
                    Err(e) => {
                        sip_core::elog!("t_uac_send: {e}");
                        -1
                    }
                }
            },
        );
        // t_on_failure("name") / t_on_reply("name"): arm routes for the
        // transaction t_relay() creates (names resolved at startup).
        let hub = reg.hub.clone();
        reg.export(
            "tm",
            "t_on_failure",
            // t_on_failure("0") disarms (old configs, where route 0 is none).
            move |a: &[Arg]| {
                let [name] = args(a)?;
                match name.str()? {
                    "0" => Ok(None),
                    n => hub.failure_index(n).map(Some),
                }
            },
            |ctx: &mut Ctx, idx: &Option<usize>| {
                ctx.ext_mut::<Arm>().failure = *idx;
                1
            },
        );
        let hub = reg.hub.clone();
        reg.export(
            "tm",
            "t_on_reply",
            move |a: &[Arg]| {
                let [name] = args(a)?;
                hub.onreply_index(name.str()?)
            },
            |ctx: &mut Ctx, &idx: &usize| {
                ctx.ext_mut::<Arm>().reply = Some(idx);
                1
            },
        );
        // t_check_status("486|408|5[0-9][0-9]"): the winning reply in a
        // failure_route, the current reply in a reply route (regex, anchored).
        reg.export(
            "tm",
            "t_check_status",
            |a: &[Arg]| {
                let [re] = args(a)?;
                Regex::new(&format!("^(?:{})$", re.str()?)).map_err(|e| e.to_string())
            },
            |ctx: &mut Ctx, re: &Regex| {
                let code = ctx.ext::<InFailure>().map(|f| f.code).or(ctx.msg.status());
                match code {
                    Some(c) if re.is_match(c.to_string().as_bytes()) => 1,
                    _ => -1,
                }
            },
        );
        // t_branch_timeout(): the failure is our own 408 (no final in time).
        reg.export(
            "tm",
            "t_branch_timeout",
            |a: &[Arg]| want_args(a, 0),
            |ctx: &mut Ctx, (): &()| if ctx.ext::<InFailure>().is_some_and(|f| f.timeout) { 1 } else { -1 },
        );
        // t_newtran(): in Kamailio this creates the transaction before a
        // reply. Here a retransmission of a request tm already holds is
        // absorbed (0); otherwise it returns 1 and the following replies stay
        // stateless — a retransmitted request runs the script again and gets
        // the same answer, which is what the stateful reply would give.
        let tm = self.clone();
        reg.export(
            "tm",
            "t_newtran",
            |a: &[Arg]| want_args(a, 0),
            move |ctx: &mut Ctx, (): &()| match tm.new_tran(ctx) {
                Ok(()) => 1,
                Err(rc) => rc,
            },
        );
        // t_is_canceled(): in failure_route, was the transaction CANCELed?
        let tm = self.clone();
        reg.export(
            "tm",
            "t_is_canceled",
            |a: &[Arg]| want_args(a, 0),
            move |ctx: &mut Ctx, (): &()| {
                let Some(f) = ctx.ext::<InFailure>() else { return -1 };
                // The caller's CANCEL; not the branches we canceled after a 2xx/6xx.
                if tm.txns.with(&f.skey, |t| t.upstream_canceled) == Some(true) { 1 } else { -1 }
            },
        );
        // t_drop_replies([mode]): this round's `failure_reply_mode` (tm.c
        // t_drop_replies_helper(): none → 1, "n" → 0, "l" → 2, else 1).
        // Applied when the failure route / the code after await ends, as in
        // Kamailio: the replies so far stop competing for the best final.
        reg.export(
            "tm",
            "t_drop_replies",
            |a: &[Arg]| match a {
                [] => Ok(1u8),
                [m] => Ok(match m.str()?.as_bytes().first() {
                    Some(b'n') => 0,
                    Some(b'l') => 2,
                    _ => 1,
                }),
                _ => Err("t_drop_replies takes at most 1 argument".into()),
            },
            move |ctx: &mut Ctx, mode: &u8| {
                let Some(f) = ctx.ext_get_mut::<InFailure>() else { return -1 };
                f.drop = *mode;
                1
            },
        );
        // t_release(): transactions here end by themselves (wait timer).
        reg.export("tm", "t_release", |a: &[Arg]| want_args(a, 0), |_: &mut Ctx, (): &()| 1);
        let tm = self.clone();
        reg.export("tm", "t_check_trans", |a: &[Arg]| want_args(a, 0), move |ctx: &mut Ctx, (): &()| tm.check_trans(ctx));
        // t_reply(code, reason): answer the transaction (failure_route).
        let tm = self.clone();
        reg.export(
            "tm",
            "t_reply",
            |a: &[Arg]| {
                let [code, reason] = args(a)?;
                let code = code.dyn_int()?;
                if let sip_core::module::DynInt::Static(c) = code
                    && !(200..700).contains(&c)
                {
                    return Err(format!("t_reply: bad final status {c}"));
                }
                Ok((code, reason.dyn_str()?))
            },
            move |ctx: &mut Ctx, (code, reason): &(sip_core::module::DynInt, sip_core::module::DynStr)| {
                // A code from a variable is checked here (Kamailio: t_reply("$var(c)", …)).
                let Some(code) = code.eval(ctx).filter(|c| (200..700).contains(c)).and_then(|c| u16::try_from(c).ok()) else {
                    sip_core::elog!("t_reply: not a final status code");
                    return -1;
                };
                let reason = reason.eval(ctx).into_owned();
                tm.t_reply(ctx, code, &reason)
            },
        );
        // t_reply_error(): t_reply() with the last error, in tm's words
        // (Kamailio tm.c:1661-1684: err2reason_phrase(prev_ser_error, "TM");
        // nothing after sl's own final, -2).
        let tm = self.clone();
        reg.export(
            "tm",
            "t_reply_error",
            |a: &[Arg]| want_args(a, 0),
            move |ctx: &mut Ctx, (): &()| {
                if ctx.answered() {
                    return -2;
                }
                let (code, reason) = sip_core::error::reply_error(ctx.last_error, "TM");
                tm.t_reply(ctx, code, &reason)
            },
        );
        // t_set_fr(fr_inv_ms[, fr_ms]) — per-transaction timers (ms).
        reg.export(
            "tm",
            "t_set_fr",
            |a: &[Arg]| {
                let ms = |x: &Arg| -> Result<Option<u64>, String> {
                    let v = x.int()?;
                    Ok(u64::try_from(v).ok().filter(|&v| v > 0))
                };
                match a {
                    [fr_inv] => Ok((ms(fr_inv)?, None)),
                    [fr_inv, fr] => Ok((ms(fr_inv)?, ms(fr)?)),
                    _ => Err("t_set_fr(fr_inv_timeout[, fr_timeout])".into()),
                }
            },
            |ctx: &mut Ctx, &(fr_inv, fr): &(Option<u64>, Option<u64>)| {
                let o = ctx.ext_mut::<FrOverride>();
                o.fr_inv = fr_inv.or(o.fr_inv);
                o.fr = fr.or(o.fr);
                1
            },
        );
        let tm = self.clone();
        reg.export(
            "tm",
            "t_suspend",
            |a: &[Arg]| want_args(a, 0),
            move |ctx: &mut Ctx, (): &()| match tm.suspend(ctx) {
                Ok(_) => 1,
                Err(rc) => rc,
            },
        );
        let tm = self.clone();
        reg.export(
            "tm",
            "t_continue",
            |a: &[Arg]| {
                let [x, y, z] = args(a)?;
                Ok((x.dyn_int()?, y.dyn_int()?, z.str()?.to_string()))
            },
            move |ctx: &mut Ctx, (i, l, route): &(sip_core::module::DynInt, sip_core::module::DynInt, String)| {
                let (Some(i), Some(l)) = (i.eval(ctx), l.eval(ctx)) else { return -1 };
                // $T(id_index)/$T(id_label) hand out the u64 handle bit for bit as an i64.
                let Some(id) = tm.txn_by_handle(i.cast_unsigned(), l.cast_unsigned()) else { return -1 };
                let Some(idx) = tm.hub.get().and_then(|h| h.runner()).and_then(|r| r.route_index(route)) else { return -1 };
                // Runs right here, on its own Ctx (like Kamailio).
                let ok = tm.resume(&id, |r, c| {
                    r.resume(&sip_core::Continuation::route(idx), c);
                });
                if ok { 1 } else { -1 }
            },
        );
        reg.pv(
            "T",
            PvSpec::ro(|c, p| {
                let h = c.ext::<SuspendedHandle>().map_or(0, |h| h.0);
                match p.name.as_str() {
                    // Bit for bit: t_continue() takes them back with cast_unsigned().
                    "id_index" if h != 0 => Val::Int(h.cast_signed()),
                    "id_label" if h != 0 => Val::Int(label_of(h).cast_signed()),
                    _ => Val::Null,
                }
            })
            .with_param(),
        );
        let tm = self.clone();
        reg.export(
            "tm",
            "t_load_contacts",
            |a: &[Arg]| match a {
                [] => Ok(LoadMode::Standard),
                [m] => match m.int()? {
                    0 => Ok(LoadMode::Standard),
                    1 => Ok(LoadMode::Proportional),
                    n => Err(format!("t_load_contacts: unknown mode {n} (0 standard, 1 proportional)")),
                },
                _ => Err("t_load_contacts([mode])".to_string()),
            },
            move |ctx: &mut Ctx, &mode: &LoadMode| {
                let avp = lock(&tm.contacts_avp).clone();
                let flows = lock(&tm.contact_flows_avp).clone();
                load_contacts(ctx, &avp, &flows, mode)
            },
        );
        let tm = self.clone();
        reg.export(
            "tm",
            "t_next_contacts",
            |a: &[Arg]| want_args(a, 0),
            move |ctx: &mut Ctx, (): &()| {
                let avp = lock(&tm.contacts_avp).clone();
                next_contacts(ctx, &avp)
            },
        );
        let tm = self.clone();
        reg.export(
            "tm",
            "t_next_contact_flow",
            |a: &[Arg]| want_args(a, 0),
            move |ctx: &mut Ctx, (): &()| {
                let flows = lock(&tm.contact_flows_avp).clone();
                next_contact_flow(ctx, &flows)
            },
        );
        let tm = self.clone();
        reg.export(
            "tm",
            "t_stats",
            |a: &[Arg]| want_args(a, 0),
            move |ctx: &mut Ctx, (): &()| {
                sip_core::elog!("[w{}] tm: {} active transactions", ctx.worker, tm.txns.len());
                1
            },
        );
        Ok(())
    }

    fn on_reply(&self, ctx: &mut Ctx<'_, '_>) -> bool {
        self.handle_reply(ctx)
    }

    /// An outbound TCP/TLS connection never came up (refused, unreachable,
    /// TLS handshake/verification failure, `tcp_connect_timeout)`: every branch
    /// still waiting on it fails with 477 now instead of 408 later.
    ///
    /// Branches are matched by address. If another connection to that
    /// address is open by now (a newer dial, or an alias), branches to it
    /// ride that connection and are left alone: this event is about the old
    /// one only.
    fn on_transport_event(&self, ev: &TransportEvent) {
        let TransportEvent::Closed { conn, outbound: true, established: false } = *ev else { return };
        let Some(net) = self.net() else { return };
        if net.conn_to(&Dest { conn: None, ..conn }).is_some_and(|live| Some(live) != conn.conn) {
            return;
        }
        let wait = self.wait_timer.load(Ordering::Relaxed);
        let mut doomed = Vec::new();
        self.txns.for_each_mut(|k, t| {
            if t.branches.iter().any(|b| b.state == BState::Calling && b.dst.proto == conn.proto && b.dst.addr == conn.addr) {
                doomed.push(k.clone());
            }
        });
        let mut io = Vec::new();
        for k in doomed {
            self.txns.with(&k, |t| {
                for i in 0..t.branches.len() {
                    if t.branches.get(i).is_some_and(|b| b.state == BState::Calling && b.dst.proto == conn.proto && b.dst.addr == conn.addr) {
                        t.on_local_final(i, E_SEND.0, E_SEND.1, wait, &**net, &mut io);
                    }
                }
            });
        }
        self.exec(io, &**net, 0, &mut |d, m| net.send(d, m), &mut |c| self.schedule_cmd(0, c));
    }

    fn observes(&self) -> bool {
        true
    }

    /// The ACK for a negative final ends its retransmissions, whatever the
    /// script does with it.
    fn observe_request(&self, ctx: &mut Ctx<'_, '_>) {
        if ctx.msg.method() != Some(Method::Ack) || ctx.msg.parse_headers(HdrFlags::VIA).is_err() {
            return;
        }
        let Some(branch) = ctx.msg.via1.and_then(|v| txn_branch(&v)) else { return };
        let key = self.txns.with(&(branch, Method::Invite), |t| (std::mem::take(&mut t.rpl_rt) > 0).then(|| t.timer_key())).flatten();
        if let Some(k) = key {
            self.schedule(ctx.worker, self.wait_timer.load(Ordering::Relaxed), TimerKind::Wait, &k);
        }
    }

    fn spawn(self: Arc<Self>, net: Arc<dyn Outbound>) -> Result<(), String> {
        let _ = self.net.set(net.clone());
        thread::Builder::new().name("tm-timer".into()).spawn(move || self.timer_loop(net)).map_err(|e| format!("cannot start the tm timer thread: {e}"))?;
        Ok(())
    }
}
