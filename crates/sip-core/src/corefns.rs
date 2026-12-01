//! Built-in script functions, exported through the same mechanism as modules.

use crate::module::{Arg, Ctx, Module, Registry, args, want_args};
use sip_parser::{HdrFlags, HdrKind, kind_of};
use std::sync::Arc;

pub struct CoreModule;

enum HdrMatch {
    Kind(HdrKind),
    Name(Vec<u8>),
}

impl Module for CoreModule {
    fn name(&self) -> &'static str {
        "core"
    }

    fn register(self: Arc<Self>, reg: &mut Registry) -> Result<(), String> {
        crate::pvcore::register(reg);
        // Core management commands.
        let started = std::time::SystemTime::now();
        reg.rpc.add("core.uptime", "Seconds since start", move |_| {
            let up = started.elapsed().map_or(0, |d| d.as_secs());
            let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
            Ok(serde_json::json!({"now": now, "up_since": now.saturating_sub(up), "uptime": up}))
        });
        reg.rpc.add("core.version", "Version string", |_| Ok(serde_json::json!(concat!("ferrosip ", env!("CARGO_PKG_VERSION")))));
        reg.rpc.add("stats.get_statistics", "Statistics: all | group: | group:name …", |p| {
            let specs: Vec<String> =
                if p.is_empty() { vec!["all".into()] } else { p.iter().map(|v| v.as_str().map_or(v.to_string(), str::to_string)).collect() };
            let mut out = serde_json::Map::new();
            for s in specs {
                for (g, n, v) in crate::stats::get(&s) {
                    out.insert(format!("{g}:{n}"), v.into());
                }
            }
            Ok(serde_json::Value::Object(out))
        });
        reg.rpc.add("core.log_tail", "core.log_tail [after_seq [max]]: recent log lines (when the log ring is on)", |p| {
            let since = p.first().and_then(|v| v.as_u64().or_else(|| v.as_str()?.parse().ok())).unwrap_or(0);
            let max = p.get(1).and_then(|v| v.as_u64().or_else(|| v.as_str()?.parse().ok())).unwrap_or(500).min(5000) as usize;
            let (lines, newest) = crate::log::tail(since, max).ok_or("the log ring is off (loadmodule \"webui\" turns it on)")?;
            let lines: Vec<serde_json::Value> =
                lines.into_iter().map(|l| serde_json::json!({"seq": l.seq, "ts_ms": l.ts_ms, "level": crate::log::name(l.level), "text": l.text})).collect();
            Ok(serde_json::json!({"newest": newest, "lines": lines}))
        });
        reg.rpc.add("cfg.list", "Custom config variables", |_| {
            let vars: Vec<_> =
                crate::cfgvars::list().into_iter().map(|(n, v, d)| serde_json::json!({"name": n, "value": v.to_string(), "description": d})).collect();
            Ok(serde_json::Value::Array(vars))
        });
        reg.rpc.add("cfg.get", "cfg.get group name", |p| {
            let name = format!("{}.{}", crate::rpc::str_param(p, 0)?, crate::rpc::str_param(p, 1)?);
            match crate::cfgvars::get(&name) {
                Some(crate::pv::Val::Int(i)) => Ok(i.into()),
                Some(v) => Ok(v.to_string().into()),
                None => Err(format!("no config variable {name}")),
            }
        });
        reg.rpc.add("cfg.set_now_int", "cfg.set_now_int group name value", |p| {
            let name = format!("{}.{}", crate::rpc::str_param(p, 0)?, crate::rpc::str_param(p, 1)?);
            let v = p.get(2).and_then(|v| v.as_i64().or_else(|| v.as_str()?.parse().ok())).ok_or("value must be an integer")?;
            crate::cfgvars::set(&name, crate::pv::Val::Int(v)).map(|()| serde_json::json!("ok"))
        });
        reg.rpc.add("cfg.set_now_string", "cfg.set_now_string group name value", |p| {
            let name = format!("{}.{}", crate::rpc::str_param(p, 0)?, crate::rpc::str_param(p, 1)?);
            crate::cfgvars::set(&name, crate::pv::Val::Str(crate::rpc::str_param(p, 2)?)).map(|()| serde_json::json!("ok"))
        });
        reg.rpc.add("stats.reset_statistics", "Reset counters: all | group: | group:name", |p| {
            let spec = crate::rpc::str_param(p, 0).unwrap_or_else(|_| "all".into());
            Ok(serde_json::json!(crate::stats::reset(&spec)))
        });
        // setflag(n) / resetflag(n) / isflagset(n): message flags (0..63),
        // carried into the transaction like AVPs.
        let flag_fix = |a: &[Arg]| -> Result<u64, String> {
            let [n] = args(a)?;
            let n = n.int()?;
            if !(0..64).contains(&n) {
                return Err(format!("flag {n} out of range 0..63"));
            }
            Ok(1u64 << n)
        };
        reg.export("core", "setflag", flag_fix, |ctx: &mut Ctx, &m: &u64| {
            ctx.ext_mut::<crate::pvcore::TxnVars>().flags |= m;
            1
        });
        reg.export("core", "resetflag", flag_fix, |ctx: &mut Ctx, &m: &u64| {
            ctx.ext_mut::<crate::pvcore::TxnVars>().flags &= !m;
            1
        });
        reg.export(
            "core",
            "isflagset",
            flag_fix,
            |ctx: &mut Ctx, &m: &u64| {
                if ctx.ext::<crate::pvcore::TxnVars>().is_some_and(|t| t.flags & m != 0) { 1 } else { -1 }
            },
        );
        // setbflag(n) / resetbflag(n) / isbflagset(n): branch flags (0..31)
        // of the R-URI branch.
        let bflag_fix = |a: &[Arg]| -> Result<u32, String> {
            let (n, branch) = match a {
                [n] => (n, None),
                [n, branch] => (n, Some(branch)),
                _ => return Err("expected flag[, branch]".into()),
            };
            if let Some(b) = branch
                && b.int()? != 0
            {
                return Err("only branch 0 (the R-URI branch) is supported".into());
            }
            let n = n.int()?;
            if !(0..32).contains(&n) {
                return Err(format!("branch flag {n} out of range 0..31"));
            }
            Ok(1u32 << n)
        };
        reg.export("core", "setbflag", bflag_fix, |ctx: &mut Ctx, &m: &u32| {
            ctx.ext_mut::<crate::pvcore::TxnVars>().bflags |= m;
            1
        });
        reg.export("core", "resetbflag", bflag_fix, |ctx: &mut Ctx, &m: &u32| {
            ctx.ext_mut::<crate::pvcore::TxnVars>().bflags &= !m;
            1
        });
        reg.export(
            "core",
            "isbflagset",
            bflag_fix,
            |ctx: &mut Ctx, &m: &u32| {
                if ctx.ext::<crate::pvcore::TxnVars>().is_some_and(|t| t.bflags & m != 0) { 1 } else { -1 }
            },
        );
        // force_rport(): this request's replies go to its source port even
        // without ;rport (all requests' do while core force_rport is on, the
        // default). add_rport(): our Via always gets rport from the next hop.
        reg.export(
            "core",
            "force_rport",
            |a: &[Arg]| want_args(a, 0),
            |ctx: &mut Ctx, (): &()| {
                if ctx.ext::<crate::module::ForceRport>().is_none() {
                    ctx.ext.push(Box::new(crate::module::ForceRport));
                }
                1
            },
        );
        reg.export("core", "add_rport", |a: &[Arg]| want_args(a, 0), |_: &mut Ctx, (): &()| 1);
        // set_reply_no_connect(): replies to this request (stateless and
        // through tm) use the connection it came on, or are dropped — never
        // a new outbound connection to a client behind NAT.
        reg.export(
            "core",
            "set_reply_no_connect",
            |a: &[Arg]| want_args(a, 0),
            |ctx: &mut Ctx, (): &()| {
                ctx.src.no_connect = true;
                1
            },
        );
        // strempty(s) / strnotempty(s)
        for (name, want_empty) in [("strempty", true), ("strnotempty", false)] {
            reg.export(
                "core",
                name,
                |a: &[Arg]| {
                    let [s] = args(a)?;
                    s.dyn_str()
                },
                move |ctx: &mut Ctx, s: &crate::module::DynStr| if s.eval(ctx).is_empty() == want_empty { 1 } else { -1 },
            );
        }
        // set_forward_no_connect(): forward over open connections only.
        reg.export(
            "core",
            "set_forward_no_connect",
            |a: &[Arg]| want_args(a, 0),
            |ctx: &mut Ctx, (): &()| {
                if ctx.ext::<crate::module::ForwardNoConnect>().is_none() {
                    ctx.ext.push(Box::new(crate::module::ForwardNoConnect));
                }
                1
            },
        );
        // len_gt(n): the message is longer than n bytes (old core function).
        reg.export(
            "core",
            "len_gt",
            |a: &[Arg]| {
                let [n] = args(a)?;
                usize::try_from(n.int()?).map_err(|_| "len_gt: expected a size".to_string())
            },
            |ctx: &mut Ctx, &n: &usize| if ctx.msg.buf.len() > n { 1 } else { -1 },
        );
        // set_reply_close() / set_forward_close(): Kamailio closes the TCP
        // connection after sending. Connections here are closed by their
        // lifetime and the peer, so these only log once.
        for name in ["set_reply_close", "set_forward_close"] {
            reg.export(
                "core",
                name,
                move |a: &[Arg]| {
                    want_args(a, 0)?;
                    crate::elog!("ferrosip: note: {name}() has no effect (connections close on tcp_connection_lifetime or by the peer)");
                    Ok(())
                },
                |_: &mut Ctx, (): &()| 1,
            );
        }
        // reply(code, reason)
        reg.export(
            "core",
            "reply",
            |a: &[Arg]| {
                let [code, reason] = args(a)?;
                let code = code.dyn_int()?;
                if let crate::module::DynInt::Static(c) = code
                    && !(100..700).contains(&c)
                {
                    return Err(format!("bad status code {c}"));
                }
                Ok((code, reason.dyn_str()?))
            },
            |ctx: &mut Ctx, (code, reason): &(crate::module::DynInt, crate::module::DynStr)| {
                let Some(c) = code.eval(ctx).and_then(|c| u16::try_from(c).ok()).filter(|c| (100..700).contains(c)) else {
                    return -1;
                };
                let reason = reason.eval(ctx).into_owned();
                match ctx.reply(c, &reason) {
                    Ok(()) => 1,
                    Err(_) => -1,
                }
            },
        );

        // sl_reply_error() — reply with the code of the last failure.
        reg.export(
            "core",
            "sl_reply_error",
            |a: &[Arg]| want_args(a, 0),
            |ctx: &mut Ctx, (): &()| {
                // The failed function already answered (save's 423…): not twice.
                if ctx.answered() {
                    return 1;
                }
                // tm answers a failed relay itself when the script ends
                // (Kamailio sl_funcs.c:432-435: FL_DELAYED_REPLY → -3).
                if ctx.ext::<crate::module::DelayedReply>().is_some() {
                    return -3;
                }
                // err2reason_phrase(prev_ser_error, …, "SL") (sl_funcs.c:437).
                let (code, reason) = crate::error::reply_error(ctx.last_error, "SL");
                if ctx.reply(code, &reason).is_ok() { 1 } else { -1 }
            },
        );

        // append_hdr("X-Foo: bar") — CRLF added at fixup time, not per message.
        reg.export(
            "core",
            "append_hdr",
            |a: &[Arg]| {
                let [h] = args(a)?;
                let h = h.dyn_str()?;
                if let crate::module::DynStr::Static(s) = &h
                    && !s.contains(':')
                {
                    return Err("header must contain ':'".into());
                }
                Ok(h)
            },
            |ctx: &mut Ctx, h: &crate::module::DynStr| {
                let mut line = h.eval(ctx).trim_end().as_bytes().to_vec();
                if !line.contains(&b':') || ctx.msg.parse_headers(HdrFlags::EOH).is_err() {
                    return -1;
                }
                line.extend_from_slice(b"\r\n");
                let at = ctx.msg.eoh_offset().unwrap_or(ctx.msg.buf.len());
                ctx.lumps.insert(at, line);
                1
            },
        );

        // remove_hdr("User-Agent") — name resolved to a HdrKind at fixup time.
        reg.export(
            "core",
            "remove_hdr",
            |a: &[Arg]| {
                let [name] = args(a)?;
                let name = name.str()?.as_bytes();
                Ok(match kind_of(name) {
                    HdrKind::Other => HdrMatch::Name(name.to_ascii_lowercase()),
                    k => HdrMatch::Kind(k),
                })
            },
            |ctx: &mut Ctx, m: &HdrMatch| {
                if ctx.msg.parse_headers(HdrFlags::EOH).is_err() {
                    return -1;
                }
                let mut n = 0u32;
                for h in &ctx.msg.headers {
                    let hit = match m {
                        HdrMatch::Kind(k) => h.kind == *k,
                        HdrMatch::Name(name) => h.name.eq_ignore_ascii_case(name),
                    };
                    if hit {
                        ctx.lumps.delete(h.start, h.end.saturating_sub(h.start));
                        n = n.saturating_add(1);
                    }
                }
                if n > 0 { 1 } else { -1 }
            },
        );

        // ruri_user_prefix("+49")
        reg.export(
            "core",
            "ruri_user_prefix",
            |a: &[Arg]| {
                let [prefix] = args(a)?;
                Ok(prefix.str()?.as_bytes().to_vec())
            },
            |ctx: &mut Ctx, p: &Vec<u8>| match sip_parser::parse_uri(ctx.ruri()).and_then(|u| u.user) {
                Some(u) if u.starts_with(p) => 1,
                _ => -1,
            },
        );

        // append_branch("sip:alice@10.0.0.1"[, "0.5"]) — add a fork target.
        reg.export(
            "core",
            "append_branch",
            |a: &[Arg]| {
                let (uri_arg, q) = match a {
                    [uri] => (uri, None),
                    [uri, q] => (uri, Some(q)),
                    _ => return Err("append_branch(uri[, q])".into()),
                };
                let uri = uri_arg.str()?.as_bytes().to_vec();
                if sip_parser::parse_uri(&uri).is_none() {
                    return Err(format!("append_branch: bad URI {:?}", uri_arg.str()?));
                }
                let q = match q {
                    Some(q) => Some(sip_parser::uri::parse_q(q.str()?.as_bytes()).ok_or("append_branch: bad q")?),
                    None => None,
                };
                Ok(crate::module::Branch { uri, dst: None, q, path: None, ..Default::default() })
            },
            // -1 when the destination set is full (core dset.c append_branch()).
            |ctx: &mut Ctx, b: &crate::module::Branch| if ctx.append_branch(b.clone()) { 1 } else { -1 },
        );

        // rewriteuri("sip:voicemail@10.0.0.9") — set $ru (and forget $du).
        // rewriteuri (and its legacy name seturi)
        for name in ["rewriteuri", "seturi"] {
            reg.export(
                "core",
                name,
                |a: &[Arg]| {
                    let [uri] = args(a)?;
                    let uri = uri.dyn_str()?;
                    if let crate::module::DynStr::Static(s) = &uri {
                        sip_parser::parse_uri(s.as_bytes()).ok_or_else(|| format!("rewriteuri: bad URI {s:?}"))?;
                    }
                    Ok(uri)
                },
                |ctx: &mut Ctx, uri: &crate::module::DynStr| {
                    let u = uri.eval(ctx).into_owned();
                    if sip_parser::parse_uri(u.as_bytes()).is_none() {
                        return -1;
                    }
                    ctx.new_ruri = Some(u.into_bytes());
                    ctx.set_dst(None);
                    1
                },
            );
        }

        // log("text")
        reg.export(
            "core",
            "log",
            // log(msg) or log(level, msg) (Kamailio's level comes first).
            |a: &[Arg]| match a {
                [msg] | [_, msg] => msg.dyn_str(),
                _ => Err(format!("log() expects 1 or 2 arguments, got {}", a.len())),
            },
            |ctx: &mut Ctx, s: &crate::module::DynStr| {
                let msg = s.eval(ctx).into_owned();
                crate::elog!("[w{}] {} from {}", ctx.worker, msg, ctx.src);
                1
            },
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::module::Branch;
    use crate::{Dest, Lumps, Proto};
    use serde_json::json;
    use std::net::SocketAddr;
    use std::sync::Mutex;

    #[derive(Default)]
    struct Capture(Mutex<Vec<String>>);

    impl crate::net::Outbound for Capture {
        fn send(&self, _: &Dest, data: &[u8]) -> std::io::Result<()> {
            self.0.lock().unwrap().push(String::from_utf8_lossy(data).into_owned());
            Ok(())
        }
        fn advertise(&self, _: Proto) -> Option<SocketAddr> {
            Some(SocketAddr::from(([192, 0, 2, 7], 5060)))
        }
    }

    const REQ: &str = "MESSAGE sip:+4930123@example.com SIP/2.0\r\nVia: SIP/2.0/UDP 192.0.2.1:5060;branch=z9hG4bK1\r\n\
From: <sip:a@example.com>;tag=f1\r\nTo: <sip:b@example.com>\r\nCall-ID: c1\r\nCSeq: 1 MESSAGE\r\nUser-Agent: ua\r\nX-A: 1\r\nx-a: 2\r\n\
Content-Length: 2\r\n\r\nhi";

    fn registry() -> Registry {
        let mut reg = Registry::default();
        reg.load(Arc::new(CoreModule)).unwrap();
        reg
    }

    /// Runs `f` on a context for `raw`; returns its result, the message as
    /// it would be relayed, and what was sent.
    fn with<R>(raw: &str, f: impl FnOnce(&mut Ctx<'_, '_>) -> R) -> (R, String, Vec<String>) {
        let net = Capture::default();
        let arena = bumpalo::Bump::new();
        let mut m = sip_parser::Msg::parse(raw.as_bytes(), &arena).unwrap();
        let (mut lumps, mut out) = (Lumps::default(), Vec::new());
        let (r, rendered) = {
            let mut ctx = Ctx::new(&mut m, &mut lumps, &mut out, &net, None, Dest::new(Proto::Udp, SocketAddr::from(([192, 0, 2, 1], 5060))), 0);
            let r = f(&mut ctx);
            (r, String::from_utf8_lossy(ctx.render()).into_owned())
        };
        (r, rendered, net.0.into_inner().unwrap())
    }

    fn call(reg: &Registry, ctx: &mut Ctx<'_, '_>, name: &str, a: &[Arg]) -> i32 {
        let e = reg.get(name).unwrap_or_else(|| panic!("no function {name}"));
        let fixed = (e.fixup)(a).unwrap_or_else(|err| panic!("{name}: {err}"));
        (e.func)(ctx, &*fixed)
    }

    fn fixup_err(reg: &Registry, name: &str, a: &[Arg]) -> String {
        match (reg.get(name).unwrap().fixup)(a) {
            Ok(_) => panic!("{name}({a:?}) was accepted"),
            Err(e) => e,
        }
    }

    fn s(v: &str) -> Arg {
        Arg::Str(v.into())
    }

    #[test]
    fn message_and_branch_flags() {
        let reg = registry();
        with(REQ, |ctx| {
            for (set, reset, is, n) in [("setflag", "resetflag", "isflagset", 63), ("setbflag", "resetbflag", "isbflagset", 31)] {
                assert_eq!(call(&reg, ctx, is, &[Arg::Int(n)]), -1, "{is}");
                assert_eq!(call(&reg, ctx, set, &[Arg::Int(n)]), 1);
                assert_eq!(call(&reg, ctx, is, &[Arg::Int(n)]), 1, "{is}");
                assert_eq!(call(&reg, ctx, is, &[Arg::Int(0)]), -1, "{is}: only that bit");
                assert_eq!(call(&reg, ctx, reset, &[Arg::Int(n)]), 1);
                assert_eq!(call(&reg, ctx, is, &[Arg::Int(n)]), -1, "{is}");
            }
            assert_eq!(call(&reg, ctx, "setbflag", &[Arg::Int(2), Arg::Int(0)]), 1, "branch 0 is the R-URI's");
            assert_eq!(ctx.ext::<crate::pvcore::TxnVars>().map(|t| t.bflags), Some(4));
        });
        assert!(fixup_err(&reg, "setflag", &[Arg::Int(64)]).contains("out of range"));
        assert!(fixup_err(&reg, "setflag", &[Arg::Int(-1)]).contains("out of range"));
        assert!(fixup_err(&reg, "setbflag", &[Arg::Int(32)]).contains("out of range"));
        assert!(fixup_err(&reg, "setbflag", &[Arg::Int(1), Arg::Int(1)]).contains("only branch 0"));
        assert!(fixup_err(&reg, "setbflag", &[]).contains("expected flag"));
    }

    #[test]
    fn connection_and_rport_switches_mark_the_message() {
        let reg = registry();
        with(REQ, |ctx| {
            assert_eq!(call(&reg, ctx, "force_rport", &[]), 1);
            assert_eq!(call(&reg, ctx, "force_rport", &[]), 1, "twice is once");
            assert_eq!(ctx.ext.iter().filter(|e| e.is::<crate::module::ForceRport>()).count(), 1);
            assert_eq!(call(&reg, ctx, "set_forward_no_connect", &[]), 1);
            assert!(ctx.ext::<crate::module::ForwardNoConnect>().is_some());
            assert!(!ctx.src.no_connect);
            assert_eq!(call(&reg, ctx, "set_reply_no_connect", &[]), 1);
            assert!(ctx.src.no_connect);
            for f in ["add_rport", "set_reply_close", "set_forward_close"] {
                assert_eq!(call(&reg, ctx, f, &[]), 1, "{f}");
            }
        });
    }

    #[test]
    fn string_and_length_tests() {
        let reg = registry();
        with(REQ, |ctx| {
            assert_eq!(call(&reg, ctx, "strempty", &[s("")]), 1);
            assert_eq!(call(&reg, ctx, "strempty", &[s("x")]), -1);
            assert_eq!(call(&reg, ctx, "strnotempty", &[s("x")]), 1);
            assert_eq!(call(&reg, ctx, "strnotempty", &[s("")]), -1);
            let len = i64::try_from(ctx.msg.buf.len()).unwrap();
            assert_eq!(call(&reg, ctx, "len_gt", &[Arg::Int(len - 1)]), 1);
            assert_eq!(call(&reg, ctx, "len_gt", &[Arg::Int(len)]), -1);
            assert_eq!(call(&reg, ctx, "ruri_user_prefix", &[s("+49")]), 1);
            assert_eq!(call(&reg, ctx, "ruri_user_prefix", &[s("+1")]), -1);
        });
        assert!(fixup_err(&reg, "len_gt", &[Arg::Int(-1)]).contains("expected a size"));
    }

    #[test]
    fn header_edits() {
        let reg = registry();
        let (rc, out, _) = with(REQ, |ctx| {
            (call(&reg, ctx, "append_hdr", &[s("X-New: v  ")]), call(&reg, ctx, "remove_hdr", &[s("x-a")]), call(&reg, ctx, "remove_hdr", &[s("User-Agent")]))
        });
        assert_eq!(rc, (1, 1, 1));
        let head = out.split("\r\n\r\n").next().unwrap();
        assert!(head.ends_with("Content-Length: 2\r\nX-New: v"), "appended at the end of the headers, trailing space trimmed: {out}");
        assert!(!out.contains("X-A") && !out.contains("x-a") && !out.contains("User-Agent"), "every line of the name: {out}");
        assert!(out.ends_with("\r\n\r\nhi"), "the body stays: {out}");
        let (rc, ..) = with(REQ, |ctx| call(&reg, ctx, "remove_hdr", &[s("X-None")]));
        assert_eq!(rc, -1, "nothing removed");
        assert!(fixup_err(&reg, "append_hdr", &[s("no colon")]).contains("':'"));
    }

    #[test]
    fn rewriteuri_and_append_branch() {
        let reg = registry();
        with(REQ, |ctx| {
            ctx.dst = Some(Dest::new(Proto::Udp, SocketAddr::from(([192, 0, 2, 9], 5060))));
            assert_eq!(call(&reg, ctx, "rewriteuri", &[s("sip:vm@192.0.2.20")]), 1);
            assert_eq!(ctx.ruri(), b"sip:vm@192.0.2.20");
            assert!(ctx.dst.is_none(), "a new R-URI forgets $du");
            assert_eq!(call(&reg, ctx, "seturi", &[s("sip:x@192.0.2.21")]), 1);
            assert_eq!(call(&reg, ctx, "append_branch", &[s("sip:b1@192.0.2.30")]), 1);
            assert_eq!(call(&reg, ctx, "append_branch", &[s("sip:b2@192.0.2.31"), s("0.5")]), 1);
            let got: Vec<(Vec<u8>, Option<u16>)> = ctx.branches.iter().map(|b: &Branch| (b.uri.clone(), b.q)).collect();
            assert_eq!(got, [(b"sip:b1@192.0.2.30".to_vec(), None), (b"sip:b2@192.0.2.31".to_vec(), Some(500))]);
        });
        assert!(fixup_err(&reg, "rewriteuri", &[s("not a uri")]).contains("bad URI"));
        assert!(fixup_err(&reg, "append_branch", &[s("nope")]).contains("bad URI"));
        assert!(fixup_err(&reg, "append_branch", &[s("sip:a@b"), s("2")]).contains("bad q"));
        assert!(fixup_err(&reg, "append_branch", &[]).contains("append_branch(uri"));
    }

    #[test]
    fn reply_and_sl_reply_error() {
        let reg = registry();
        let (rc, _, sent) = with(REQ, |ctx| call(&reg, ctx, "reply", &[Arg::Int(404), s("Not Here")]));
        assert_eq!(rc, 1);
        assert_eq!(sent.len(), 1);
        assert!(sent[0].starts_with("SIP/2.0 404 Not Here\r\n"), "{}", sent[0]);
        assert!(fixup_err(&reg, "reply", &[Arg::Int(99), s("x")]).contains("bad status code"));

        // The last error decides sl_reply_error()'s reply.
        let (rc, _, sent) = with(REQ, |ctx| {
            ctx.last_error = Some((483, "Too Many Hops"));
            call(&reg, ctx, "sl_reply_error", &[])
        });
        assert_eq!(rc, 1);
        assert!(sent.first().is_some_and(|r| r.starts_with("SIP/2.0 483 ")), "{sent:?}");
        // Already answered: not twice.
        let (rc, _, sent) = with(REQ, |ctx| {
            ctx.reply(200, "OK").unwrap();
            call(&reg, ctx, "sl_reply_error", &[])
        });
        assert_eq!((rc, sent.len()), (1, 1));
        // tm answers a failed relay itself.
        let (rc, _, sent) = with(REQ, |ctx| {
            ctx.ext.push(Box::new(crate::module::DelayedReply));
            call(&reg, ctx, "sl_reply_error", &[])
        });
        assert_eq!((rc, sent.len()), (-3, 0));
        // No error recorded: a generic 500.
        let (_, _, sent) = with(REQ, |ctx| call(&reg, ctx, "sl_reply_error", &[]));
        assert!(sent.first().is_some_and(|r| r.starts_with("SIP/2.0 500 ")), "{sent:?}");
    }

    #[test]
    fn log_takes_one_or_two_arguments() {
        let reg = registry();
        let (rc, ..) = with(REQ, |ctx| (call(&reg, ctx, "log", &[s("hello")]), call(&reg, ctx, "log", &[Arg::Int(1), s("hello")])));
        assert_eq!(rc, (1, 1));
        assert!(fixup_err(&reg, "log", &[]).contains("1 or 2 arguments"));
    }

    #[test]
    fn rpc_commands() {
        let reg = registry();
        let call = |m: &str, p: serde_json::Value| reg.rpc.call(&json!({"jsonrpc": "2.0", "id": 1, "method": m, "params": p}));
        let up = call("core.uptime", json!([]));
        assert!(up["result"]["uptime"].is_u64() && up["result"]["now"].as_u64() >= up["result"]["up_since"].as_u64(), "{up}");
        assert!(call("core.version", json!([]))["result"].as_str().unwrap().starts_with("ferrosip "));
        crate::stats::counter("corefns_test", "n").store(3, std::sync::atomic::Ordering::Relaxed);
        assert_eq!(call("stats.get_statistics", json!(["corefns_test:n"]))["result"]["corefns_test:n"], 3);
        assert!(call("stats.reset_statistics", json!(["corefns_test:n"])).get("result").is_some());
        assert_eq!(call("stats.get_statistics", json!(["corefns_test:n"]))["result"]["corefns_test:n"], 0);
        assert!(call("cfg.get", json!(["nogroup", "novar"]))["error"]["message"].as_str().unwrap().contains("no config variable"));
        assert!(call("cfg.set_now_int", json!(["g", "v", "x"]))["error"]["message"].as_str().unwrap().contains("integer"));
        assert!(call("cfg.list", json!([]))["result"].is_array());
        let tail = call("core.log_tail", json!([0, 10]));
        assert!(tail.get("result").is_some() || tail["error"]["message"].as_str().unwrap().contains("log ring is off"), "{tail}");
    }
}
