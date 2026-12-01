//! The script interface: parameters, functions, pseudo-variables, RPCs and module hooks.

use super::*;

impl Module for Dialog {
    fn params(&self) -> Option<Vec<ParamSpec>> {
        Some(vec![
            pr("default_timeout", Ty::Duration(Unit::Sec), "12h", "Confirmed dialogs end after this"),
            pr("early_timeout", Ty::Duration(Unit::Sec), "5m", "Unconfirmed dialogs are dropped after this"),
            pr("send_bye", Ty::Bool, "false", "On timeout, send BYE to both sides"),
            pr("ka_interval", Ty::Duration(Unit::Sec), "0s", "In-dialog OPTIONS keep-alive interval (0: off)"),
            p("profiles_with_value", Ty::Str, "", "Dialog profiles with a value, ';'-separated"),
            p("profiles_no_value", Ty::Str, "", "Dialog profiles without a value, ';'-separated"),
            p("db_url", Ty::Str, "", "Database for db_mode"),
            p(
                "db_mode",
                Ty::Enum(&[("off", "0"), ("realtime", "1"), ("delayed", "2"), ("shutdown", "3")]),
                "off",
                "Store dialogs in the database (survive restarts): on every change, every db_update_period, or at shutdown",
            ),
            p("db_update_period", Ty::Duration(Unit::Sec), "60s", "How often db_mode delayed writes the changes"),
            p("dlg_flag", Ty::Int { min: -1, max: 63 }, "-1", "Message flag that makes t_relay create the dialog of an INVITE (-1: none)"),
            p(
                "dlg_match_mode",
                Ty::Int { min: 0, max: 2 },
                "1",
                "In-dialog matching: 0 by the Record-Route cookie, 1 cookie then Call-ID and tags, 2 Call-ID and tags (no cookie)",
            ),
            p("rr_param", Ty::Str, "did", "Name of the Record-Route cookie parameter"),
            p("timeout_noreset", Ty::Bool, "false", "In-dialog requests don't restart any dialog's timeout (the timeout-noreset property for all)"),
            p("bridge_controller", Ty::Str, "sip:controller@ferrosip.invalid", "From of dlg_bridge's INVITE, Referred-By of REFERs"),
            p("bridge_contact", Ty::Str, "", "Contact of dlg_bridge's call leg (default: sip:controller@ our address)"),
        ])
    }

    fn name(&self) -> &'static str {
        "dialog"
    }

    fn set_param(&self, name: &str, v: &Arg) -> Result<(), String> {
        let set = |m: &Mutex<HashSet<String>>| -> Result<(), String> {
            lock(m).extend(v.str()?.split(';').map(str::trim).filter(|s| !s.is_empty()).map(String::from));
            Ok(())
        };
        match name {
            "default_timeout" => self.default_timeout.store(v.int()?.max(1).unsigned_abs(), Ordering::Relaxed),
            "early_timeout" => self.early_timeout.store(v.int()?.max(1).unsigned_abs(), Ordering::Relaxed),
            "send_bye" => self.send_bye.store(v.int()? != 0, Ordering::Relaxed),
            "ka_interval" => self.ka_interval.store(v.int()?.max(0).unsigned_abs(), Ordering::Relaxed),
            "profiles_with_value" => set(&self.profiles_val)?,
            "profiles_no_value" => set(&self.profiles_noval)?,
            "db_url" => *lock(&self.db_url) = Some(v.str()?.into()),
            "db_mode" => self.db_mode.store(u32::try_from(v.int()?.clamp(0, 3)).unwrap_or(0), Ordering::Relaxed),
            "db_update_period" => self.db_update_period.store(v.int()?.max(1).unsigned_abs(), Ordering::Relaxed),
            "dlg_flag" => {
                let f = v.int()?;
                match i32::try_from(f) {
                    Ok(f @ -1..64) => self.dlg_flag.store(f, Ordering::Relaxed),
                    _ => return Err(format!("dialog: dlg_flag {f} is not a flag (0..63)")),
                }
            }
            "dlg_match_mode" => {
                let m = v.int()?;
                match u32::try_from(m) {
                    Ok(m @ 0..=2) => self.match_mode.store(m, Ordering::Relaxed),
                    _ => return Err(format!("dialog: dlg_match_mode {m} is not 0, 1 or 2")),
                }
            }
            "rr_param" => {
                let p = v.str()?.trim();
                if p.is_empty() || p.contains([';', '=', ' ']) {
                    return Err(format!("dialog: bad rr_param {p:?}"));
                }
                *lock(&self.rr_param) = p.to_string();
            }
            "bridge_controller" => *lock(&self.bridge_controller) = v.str()?.to_string(),
            "bridge_contact" => *lock(&self.bridge_contact) = Some(v.str()?.to_string()).filter(|c| !c.is_empty()),
            "timeout_noreset" => self.timeout_noreset.store(v.int()? != 0, Ordering::Relaxed),
            "ka_timer" | "hash_size" | "timeout_avp" | "track_cseq_updates" | "enable_stats" => {}
            _ => return Err(format!("dialog: unknown parameter {name:?}")),
        }
        Ok(())
    }

    fn functions(&self) -> Option<Vec<sip_core::sig::FnSig>> {
        use sip_core::sig::{
            ArgTy::{Duration, Enum, Int, Str, Uri, Var},
            Param, Ret, arg, ctx, opt, sig,
        };
        const TIMEOUT: &[Param] = &[arg("timeout", Duration(Unit::Sec))];
        const TIMEOUT_OF: &[Param] = &[arg("timeout", Duration(Unit::Sec)), arg("h_entry", Int), arg("h_id", Int)];
        const SIDE: &[Param] = &[arg("side", Enum(&["all", "caller", "callee"])).lit()];
        const PROP: &[Param] = &[arg("property", Enum(&["timeout-bye", "ka-src", "ka-dst", "timeout-noreset"])).lit()];
        const PROF: &[Param] = &[arg("profile", Str).lit().eg("\"calls\"")];
        const PROF_VAL: &[Param] = &[arg("profile", Str).lit().eg("\"caller\""), arg("value", Str)];
        const IN_PROF: &[Param] = &[arg("profile", Str).lit(), opt("value", Str)];
        const SIZE: &[Param] = &[arg("profile", Str).lit(), arg("out", Var)];
        const SIZE_VAL: &[Param] = &[arg("profile", Str).lit(), arg("value", Str), arg("out", Var)];
        const FLAG: &[Param] = &[arg("flag", Int).eg("3")];
        const PROF_TIMEOUT: &[Param] = &[arg("profile", Str).lit().eg("\"calls\""), arg("timeout", Duration(Unit::Sec))];
        const PROF_VAL_TIMEOUT: &[Param] = &[arg("profile", Str).lit().eg("\"caller\""), arg("value", Str), arg("timeout", Duration(Unit::Sec))];
        const GET: &[Param] = &[arg("call_id", Str), arg("from_tag", Str), arg("to_tag", Str)];
        const REFER: &[Param] = &[arg("side", Enum(&["caller", "callee"])).lit(), arg("to", Uri).eg("\"sip:bob@example.com\"")];
        const BRIDGE: &[Param] =
            &[arg("from", Uri).eg("\"sip:alice@example.com\""), arg("to", Uri).eg("\"sip:bob@example.com\""), arg("proxy", Str).eg("\"\""), opt("sdp", Str)];
        let rr = ctx::ROUTE | ctx::REPLY;
        Some(vec![
            sig("dlg_manage", "manage", &[], Ret::Bool, "Track this INVITE's dialog (and match in-dialog requests to it)").allowed(ctx::REQUEST),
            sig("is_known_dlg", "is_known", &[], Ret::Bool, "The message belongs to a tracked dialog").allowed(rr),
            sig("dlg_set_timeout", "set_timeout", TIMEOUT, Ret::Bool, "End the current dialog after this long once confirmed (false without a dialog)"),
            sig("dlg_set_timeout", "set_timeout_of", TIMEOUT_OF, Ret::Bool, "Set the timeout of the dialog with this h_entry and h_id"),
            sig("dlg_bye", "bye", SIDE, Ret::Bool, "Send BYE to the caller, the callee or both, ending a confirmed dialog")
                .allowed(ctx::ROUTE | ctx::REPLY | ctx::EVENT),
            sig("dlg_set_property", "set_property", PROP, Ret::Bool, "Turn a dialog property on (timeout-bye, ka-src, ka-dst, timeout-noreset)"),
            sig("dlg_reset_property", "reset_property", PROP, Ret::Bool, "Turn a dialog property off"),
            sig("set_dlg_profile", "set_profile", PROF, Ret::Bool, "Add the dialog to a profile without values").allowed(rr),
            sig("set_dlg_profile", "set_profile_value", PROF_VAL, Ret::Bool, "Add the dialog to a profile with values, under this value").allowed(rr),
            sig("unset_dlg_profile", "unset_profile", PROF, Ret::Bool, "Remove the dialog from a profile without values").allowed(rr),
            sig("unset_dlg_profile", "unset_profile_value", PROF_VAL, Ret::Bool, "Remove the dialog from a profile with values, for this value").allowed(rr),
            sig("is_in_profile", "in_profile", IN_PROF, Ret::Bool, "The dialog is in this profile (with this value, if given)").allowed(rr),
            sig("get_profile_size", "profile_size", SIZE, Ret::Bool, "Store the number of dialogs in a profile into `out`").allowed(ctx::ANY),
            sig("get_profile_size", "profile_value_size", SIZE_VAL, Ret::Bool, "Store the number of dialogs in a profile with this value into `out`")
                .allowed(ctx::ANY),
            sig(
                "dlg_set_timeout_by_profile",
                "set_timeout_by_profile",
                PROF_TIMEOUT,
                Ret::Bool,
                "Set the timeout of every dialog (early or later) in a profile",
            )
            .allowed(ctx::ANY),
            sig(
                "dlg_set_timeout_by_profile",
                "set_timeout_by_profile_value",
                PROF_VAL_TIMEOUT,
                Ret::Bool,
                "Set the timeout of every dialog (early or later) in a profile with values, under this value",
            )
            .allowed(ctx::ANY),
            sig("dlg_setflag", "set_flag", FLAG, Ret::Bool, "Set a dialog flag (0..31), on the dialog or for the one this request will create"),
            sig("dlg_resetflag", "reset_flag", FLAG, Ret::Bool, "Clear a dialog flag (0..31)"),
            sig("dlg_isflagset", "is_flag_set", FLAG, Ret::Bool, "The dialog flag (0..31) is set"),
            sig("dlg_get", "get", GET, Ret::Bool, "Make the dialog with this Call-ID, From tag and To tag the current one (false: none)").allowed(ctx::ANY),
            sig("dlg_refer", "refer", REFER, Ret::Bool, "Send REFER to one side of the confirmed dialog, transferring it to `to`").allowed(ctx::ANY),
            sig("dlg_bridge", "bridge", BRIDGE, Ret::Bool, "Call `from` (via `proxy` unless empty) and, once it answers, REFER it to `to`").allowed(ctx::ANY),
        ])
    }

    fn register(self: Arc<Self>, reg: &mut Registry) -> Result<(), String> {
        let _ = INSTANCE.set(Arc::downgrade(&self));
        let tm = reg.api::<Tm>().ok_or("dialog needs tm: put loadmodule \"tm\" before \"dialog\"")?;
        let me = self.clone();
        tm.on_reply_out(Arc::new(move |o| me.on_reply_out(o.reply)));
        let me = self.clone();
        tm.on_request_in(Arc::new(move |ctx| me.on_relay(ctx)));
        let me = self.clone();
        sip_core::module::add_ctx_send_hook(Arc::new(move |ctx| me.on_ctx_send(ctx)));
        let _ = self.tm.set(tm);
        let _ = self.hub.set(reg.hub.clone());
        reg.provide(self.clone());
        if self.db_mode.load(Ordering::Relaxed) > 0 {
            let url = lock(&self.db_url).clone().unwrap_or_else(|| sip_db::default_url("dialog"));
            let _ = self.db.set(sip_db::connect(&url)?);
            let n = self.db_load()?;
            sip_core::log::log(sip_core::log::L_INFO, &format!("dialog: loaded {n} dialogs from the database"));
        }
        let me = self.clone();
        sip_core::stats::gauge("dialog", "active_dialogs", move || {
            let n = me.all().iter().filter(|d| lock(d).state >= State::Confirmed && lock(d).state != State::Deleted).count();
            i64::try_from(n).unwrap_or(i64::MAX)
        });
        let me = self.clone();
        sip_core::stats::gauge("dialog", "early_dialogs", move || {
            i64::try_from(me.all().iter().filter(|d| lock(d).state < State::Confirmed).count()).unwrap_or(i64::MAX)
        });

        let m = "dialog";
        let me = self.clone();
        reg.export(m, "dlg_manage", |a: &[Arg]| want_args(a, 0), move |ctx: &mut Ctx, (): &()| me.create(ctx));
        reg.export(m, "is_known_dlg", |a: &[Arg]| want_args(a, 0), |ctx: &mut Ctx, (): &()| if current(ctx).is_some() { 1 } else { -1 });
        reg.export(
            m,
            "dlg_set_timeout",
            |a: &[Arg]| {
                if a.is_empty() || a.len() == 2 || a.len() > 3 {
                    return Err("expected timeout[, h_entry, h_id]".into());
                }
                a.iter().map(Arg::dyn_int).collect::<Result<Vec<_>, _>>()
            },
            {
                let me = self.clone();
                move |ctx: &mut Ctx, a: &Vec<sip_core::module::DynInt>| {
                    // Kamailio's w_dlg_set_timeout(): a timeout > 0 for an
                    // existing dialog, else -1 ($dlg_ctx(timeout) is for
                    // the one this request will create).
                    let Some(secs) = a.first().and_then(|t| t.eval(ctx)).filter(|&s| s > 0) else { return -1 };
                    let secs = secs.unsigned_abs();
                    let d = match a.get(2) {
                        Some(id) => match id.eval(ctx).and_then(|id| u32::try_from(id).ok().and_then(|id| me.by_id(id))) {
                            Some(d) => d,
                            None => return -1,
                        },
                        None => match current(ctx) {
                            Some(d) => d,
                            None => return -1,
                        },
                    };
                    Dialog::set_lifetime(&d, secs);
                    1
                }
            },
        );
        let me = self.clone();
        reg.export(
            m,
            "dlg_bye",
            |a: &[Arg]| {
                let [who] = args(a)?;
                match who.str()? {
                    "all" => Ok((true, true)),
                    "caller" => Ok((true, false)),
                    "callee" => Ok((false, true)),
                    s => Err(format!("dlg_bye: {s:?} is not all|caller|callee")),
                }
            },
            move |ctx: &mut Ctx, &(caller, callee): &(bool, bool)| {
                let Some(d) = current(ctx) else { return -1 };
                // Not before it's confirmed, nor once it ended (dialog:end).
                if !matches!(lock(&d).state, State::Confirmed | State::ConfirmedAck) {
                    return -1;
                }
                let ok = me.send_bye(&d, caller, callee);
                if caller && callee {
                    me.end(&d, None, false, "admin");
                }
                if ok { 1 } else { -1 }
            },
        );
        for (fname, on) in [("dlg_set_property", true), ("dlg_reset_property", false)] {
            reg.export(
                m,
                fname,
                |a: &[Arg]| {
                    let [prop] = args(a)?;
                    match prop.str()? {
                        p @ ("timeout-bye" | "ka-src" | "ka-dst" | "timeout-noreset") => Ok(p.to_string()),
                        p => Err(format!("unknown dialog property {p:?}")),
                    }
                },
                move |ctx: &mut Ctx, p: &String| {
                    let Some(d) = current(ctx) else {
                        // For the dialog this request will create.
                        let c = ctx.ext_mut::<DlgCtx>();
                        *match p.as_str() {
                            "timeout-bye" => &mut c.timeout_bye,
                            "ka-src" => &mut c.ka_src,
                            "ka-dst" => &mut c.ka_dst,
                            _ => &mut c.noreset,
                        } = Some(on);
                        return 1;
                    };
                    let mut g = lock(&d);
                    match p.as_str() {
                        "timeout-bye" => g.timeout_bye = on,
                        "ka-src" => g.ka_src = on,
                        "ka-dst" => g.ka_dst = on,
                        _ => g.timeout_noreset = on,
                    }
                    1
                },
            );
        }
        // profiles
        let prof_fix = {
            let me = self.clone();
            move |a: &[Arg]| -> Result<ProfileArgs, String> {
                let (p, v) = match a {
                    [p] => (p, None),
                    [p, v] => (p, Some(v)),
                    _ => return Err("expected profile[, value]".into()),
                };
                let p = p.str()?.to_string();
                me.check_profile(&p, v.is_some())?;
                Ok((p, v.map(Arg::dyn_str).transpose()?))
            }
        };
        // Kamailio's dlg_set_timeout_by_profile(profile, [value,] timeout)
        // (dialog.c w_dlg_set_timeout_by_profile3(), dlg_profile.c
        // dlg_set_timeout_by_profile()): every early or later dialog of the
        // profile (with that value, for a profile with values) gets the
        // timeout, restarted now when confirmed (update_dlg_timeout()).
        let me = self.clone();
        reg.export(
            m,
            "dlg_set_timeout_by_profile",
            move |a: &[Arg]| -> Result<(String, Option<DynStr>, sip_core::module::DynInt), String> {
                let (p, v, t) = match a {
                    [p, t] => (p, None, t),
                    [p, v, t] => (p, Some(v), t),
                    _ => return Err("expected profile, [value,] timeout".into()),
                };
                let p = p.str()?.to_string();
                if !lock(&me.profiles_val).contains(&p) && !lock(&me.profiles_noval).contains(&p) {
                    return Err(format!("dialog: no profile {p:?} (profiles_with_value / profiles_no_value)"));
                }
                // A value only matters for a profile with values.
                let v = match v {
                    Some(v) if lock(&me.profiles_val).contains(&p) => Some(v.dyn_str()?),
                    _ => None,
                };
                Ok((p, v, t.dyn_int()?))
            },
            {
                let me = self.clone();
                move |ctx: &mut Ctx, (p, v, t): &(String, Option<DynStr>, sip_core::module::DynInt)| {
                    let v = match v {
                        Some(v) => match v.eval(ctx) {
                            x if x.is_empty() => return -1,
                            x => Some(x.into_owned()),
                        },
                        None => None,
                    };
                    let Some(secs) = t.eval(ctx) else { return -1 };
                    me.set_timeout_by_profile(p, v.as_deref(), secs.max(0).unsigned_abs());
                    1
                }
            },
        );
        reg.export(m, "set_dlg_profile", prof_fix.clone(), |ctx: &mut Ctx, (p, v): &ProfileArgs| {
            let Some(d) = current(ctx) else { return -1 };
            let v = v.as_ref().map(|v| v.eval(ctx).into_owned());
            let mut g = lock(&d);
            if !g.profiles.iter().any(|(n, x)| n == p && *x == v) {
                g.profiles.push((p.clone(), v));
            }
            1
        });
        reg.export(m, "unset_dlg_profile", prof_fix.clone(), |ctx: &mut Ctx, (p, v): &ProfileArgs| {
            let Some(d) = current(ctx) else { return -1 };
            let v = v.as_ref().map(|v| v.eval(ctx).into_owned());
            let mut g = lock(&d);
            let n = g.profiles.len();
            g.profiles.retain(|(name, x)| !(name == p && (v.is_none() || *x == v)));
            if g.profiles.len() < n { 1 } else { -1 }
        });
        reg.export(
            m,
            "is_in_profile",
            |a: &[Arg]| -> Result<ProfileArgs, String> {
                let (p, v) = match a {
                    [p] => (p, None),
                    [p, v] => (p, Some(v)),
                    _ => return Err("expected profile[, value]".into()),
                };
                Ok((p.str()?.to_string(), v.map(Arg::dyn_str).transpose()?))
            },
            |ctx: &mut Ctx, (p, v): &ProfileArgs| {
                let Some(d) = current(ctx) else { return -1 };
                let v = v.as_ref().map(|v| v.eval(ctx).into_owned());
                let g = lock(&d);
                if g.profiles.iter().any(|(n, x)| n == p && (v.is_none() || *x == v)) { 1 } else { -1 }
            },
        );
        let me = self.clone();
        reg.export(
            m,
            "get_profile_size",
            |a: &[Arg]| -> Result<(String, Option<DynStr>, sip_core::PvRef), String> {
                let (p, v, out) = match a {
                    [p, out] => (p.str()?, None, out),
                    [p, v, out] => (p.str()?, Some(v.dyn_str()?), out),
                    _ => return Err("expected profile[, value], $var".into()),
                };
                let out = match out {
                    Arg::Fmt(f) => f.single_pv().cloned().ok_or("expected a variable")?,
                    _ => return Err("expected a variable like $var(n)".into()),
                };
                Ok((p.to_string(), v, out))
            },
            move |ctx: &mut Ctx, (p, v, out): &(String, Option<DynStr>, sip_core::PvRef)| {
                let v = v.as_ref().map(|v| v.eval(ctx).into_owned());
                let n = me.profile_size(p, v.as_deref());
                if out.set(ctx, Val::Int(i64::try_from(n).unwrap_or(i64::MAX))).is_ok() { 1 } else { -1 }
            },
        );
        // dialog flags: on the dialog, and in the context for the one the
        // request will create
        let flag_fix = |a: &[Arg]| {
            let [f] = args(a)?;
            if let Ok(n) = f.int()
                && !(0..32).contains(&n)
            {
                return Err(format!("dialog flag {n} is not 0..31"));
            }
            f.dyn_int()
        };
        let flag = |ctx: &mut Ctx, f: &sip_core::module::DynInt| f.eval(ctx).filter(|n| (0..32).contains(n)).map(|n| 1u32 << n);
        reg.export(m, "dlg_setflag", flag_fix, move |ctx: &mut Ctx, f: &sip_core::module::DynInt| {
            let Some(bit) = flag(ctx, f) else { return -1 };
            ctx.ext_mut::<DlgCtx>().flags |= bit;
            if let Some(d) = current(ctx) {
                lock(&d).sflags |= bit;
            }
            1
        });
        reg.export(m, "dlg_resetflag", flag_fix, move |ctx: &mut Ctx, f: &sip_core::module::DynInt| {
            let Some(bit) = flag(ctx, f) else { return -1 };
            ctx.ext_mut::<DlgCtx>().flags &= !bit;
            if let Some(d) = current(ctx) {
                lock(&d).sflags &= !bit;
            }
            1
        });
        reg.export(m, "dlg_isflagset", flag_fix, move |ctx: &mut Ctx, f: &sip_core::module::DynInt| {
            let Some(bit) = flag(ctx, f) else { return -1 };
            let flags = match current(ctx) {
                Some(d) => lock(&d).sflags,
                None => ctx.ext::<DlgCtx>().map_or(0, |c| c.flags),
            };
            if flags & bit != 0 { 1 } else { -1 }
        });
        let me = self.clone();
        reg.export(
            m,
            "dlg_get",
            |a: &[Arg]| {
                want_args(a, 3)?;
                a.iter().map(Arg::dyn_str).collect::<Result<Vec<_>, _>>()
            },
            move |ctx: &mut Ctx, a: &Vec<DynStr>| {
                let v: Vec<String> = a.iter().map(|x| x.eval(ctx).into_owned()).collect();
                let [callid, ftag, ttag] = v.as_slice() else { return -1 };
                let Some(d) = me.get(callid, ftag, ttag) else { return -1 };
                ctx.ext.retain(|e| !e.is::<Current>());
                ctx.ext.push(Box::new(Current(d)));
                1
            },
        );
        let me = self.clone();
        reg.export(
            m,
            "dlg_refer",
            |a: &[Arg]| {
                let [side, to] = args(a)?;
                let callee = match side.str()? {
                    "caller" => false,
                    "callee" => true,
                    s => return Err(format!("dlg_refer: {s:?} is not caller|callee")),
                };
                Ok((callee, to.dyn_str()?))
            },
            move |ctx: &mut Ctx, (callee, to): &(bool, DynStr)| {
                let to = to.eval(ctx).into_owned();
                let Some(d) = current(ctx) else { return -1 };
                if me.refer(&d, *callee, &to) { 1 } else { -1 }
            },
        );
        let me = self.clone();
        reg.export(
            m,
            "dlg_bridge",
            |a: &[Arg]| {
                if !(3..=4).contains(&a.len()) {
                    return Err("expected from, to, op[, sdp]".into());
                }
                a.iter().map(Arg::dyn_str).collect::<Result<Vec<_>, _>>()
            },
            move |ctx: &mut Ctx, a: &Vec<DynStr>| {
                let v: Vec<String> = a.iter().map(|x| x.eval(ctx).into_owned()).collect();
                let [from, to, op, sdp @ ..] = v.as_slice() else { return -1 };
                match me.bridge(from, to, op, sdp.first().map(String::as_str).filter(|b| !b.is_empty())) {
                    Ok(()) => 1,
                    Err(e) => {
                        sip_core::elog!("dlg_bridge: {e}");
                        -1
                    }
                }
            },
        );
        // $dlg_var(name), $dlg(attr)
        let me = self.clone();
        reg.pv(
            "dlg_var",
            PvSpec::rw(
                |ctx, p| current(ctx).and_then(|d| lock(&d).vars.get(&p.name).cloned()).map_or(Val::Null, Val::Str),
                move |ctx, p, v| {
                    let Some(d) = current(ctx) else { return Err("no dialog for this message".into()) };
                    {
                        let mut g = lock(&d);
                        if v.is_null() {
                            g.vars.remove(&p.name);
                        } else {
                            g.vars.insert(p.name.clone(), v.as_str().into_owned());
                        }
                    }
                    me.db_write(&d);
                    Ok(())
                },
            )
            .with_param(),
        );
        reg.pv(
            "dlg",
            PvSpec::ro(|ctx, p| {
                let Some(d) = current(ctx) else { return Val::Null };
                let g = lock(&d);
                match p.name.as_str() {
                    "h_id" => Val::Int(i64::from(g.h_id)),
                    "h_entry" => Val::Int(i64::from(g.h_entry)),
                    "state" => Val::Int(g.state as i64),
                    "callid" => Val::str(&g.callid),
                    "from_uri" => Val::str(&g.from_uri),
                    "from_tag" => Val::str(&g.caller.tag),
                    "to_uri" => Val::str(&g.to_uri),
                    "to_tag" => Val::str(&g.callee.tag),
                    "start_ts" => Val::Int(int_of(g.start_ts)),
                    "timeout" => Val::Int(int_of(g.timeout_at)),
                    "lifetime" => Val::Int(int_of(g.lifetime)),
                    "sflags" => Val::Int(i64::from(g.sflags)),
                    "from_contact" => Val::str(&g.caller.contact),
                    "to_contact" => Val::str(&g.callee.contact),
                    "from_cseq" => Val::Int(i64::from(g.caller.cseq)),
                    "to_cseq" => Val::Int(i64::from(g.callee.cseq)),
                    "from_rs" => Val::str(g.caller.route.join(",")),
                    "to_rs" => Val::str(g.callee.route.join(",")),
                    "toroute_name" => g.timeout_route.as_deref().map_or(Val::Null, Val::str),
                    "end_reason" if !g.end_reason.is_empty() => Val::str(g.end_reason),
                    // Seconds since it was confirmed (until it ended).
                    "duration" if g.start_ts > 0 => {
                        let end = if g.end_ts > 0 { g.end_ts } else { unix_secs() };
                        Val::Int(int_of(end.saturating_sub(g.start_ts)))
                    }
                    _ => Val::Null,
                }
            })
            .with_param(),
        );
        // $dlg_ctx(attr): the dialog context
        reg.pv(
            "dlg_ctx",
            PvSpec::rw(
                |ctx, p| {
                    let cur = current(ctx);
                    let c = ctx.ext::<DlgCtx>();
                    match p.name.as_str() {
                        "on" => Val::Int(i64::from(c.is_some_and(|c| c.on))),
                        "flags" => Val::Int(i64::from(c.map_or(0, |c| c.flags))),
                        "timeout" => Val::Int(int_of(c.and_then(|c| c.timeout).unwrap_or(0))),
                        "timeout_bye" => Val::Int(i64::from(c.and_then(|c| c.timeout_bye).unwrap_or(false))),
                        "timeout_route" => c.and_then(|c| c.timeout_route.as_deref()).map_or(Val::Null, Val::str),
                        "set" => Val::Int(i64::from(cur.is_some())),
                        // 1: from the caller (downstream), 2: from the callee, 0: none.
                        "dir" => {
                            let Some(d) = cur else { return Val::Int(0) };
                            let caller_tag = lock(&d).caller.tag.clone();
                            match info(ctx.msg) {
                                Some(i) if ctx.msg.is_request() => Val::Int(if i.ftag == caller_tag { 1 } else { 2 }),
                                Some(i) => Val::Int(if i.ftag == caller_tag { 2 } else { 1 }),
                                None => Val::Int(0),
                            }
                        }
                        _ => Val::Null,
                    }
                },
                |ctx, p, v| {
                    let int = || v.as_str().trim().parse::<i64>().map_err(|_| format!("$dlg_ctx({}) needs a number", p.name));
                    let cur = current(ctx);
                    match p.name.as_str() {
                        "on" => ctx.ext_mut::<DlgCtx>().on = int()? != 0,
                        "flags" => {
                            // 32 flag bits: a negative value is their signed reading.
                            let f = int()?;
                            let bits = u32::try_from(f).or_else(|_| i32::try_from(f).map(i32::cast_unsigned));
                            ctx.ext_mut::<DlgCtx>().flags = bits.map_err(|_| format!("$dlg_ctx(flags): {f} is not 32 flag bits"))?;
                        }
                        "timeout" => {
                            let secs = int()?.max(1).unsigned_abs();
                            ctx.ext_mut::<DlgCtx>().timeout = Some(secs);
                            if let Some(d) = cur {
                                Dialog::set_lifetime(&d, secs);
                            }
                        }
                        "timeout_bye" => {
                            let on = int()? != 0;
                            ctx.ext_mut::<DlgCtx>().timeout_bye = Some(on);
                            if let Some(d) = cur {
                                lock(&d).timeout_bye = on;
                            }
                        }
                        "timeout_route" => {
                            let r = (!v.is_null()).then(|| v.as_str().into_owned()).filter(|r| !r.is_empty());
                            ctx.ext_mut::<DlgCtx>().timeout_route.clone_from(&r);
                            if let Some(d) = cur {
                                lock(&d).timeout_route = r;
                            }
                        }
                        n => return Err(format!("$dlg_ctx({n}) is read-only or unknown")),
                    }
                    Ok(())
                },
            )
            .with_param(),
        );
        // RPC
        let me = self.clone();
        reg.rpc.add("dlg.list", "List dialogs", move |_| Ok(json!(me.all().iter().map(Dialog::json).collect::<Vec<_>>())));
        let me = self.clone();
        reg.rpc.add("dlg.list_ctx", "List dialogs with their settings", move |_| {
            Ok(json!(me.all().iter().map(|d| Dialog::json_with(d, true)).collect::<Vec<_>>()))
        });
        for (name, ctx) in [("dlg.dlg_list", false), ("dlg.dlg_list_ctx", true)] {
            let me = self.clone();
            reg.rpc.add(name, &format!("{name} <callid> [from_tag]"), move |p| {
                let cid = sip_core::rpc::str_param(p, 0)?;
                let ftag = sip_core::rpc::str_param(p, 1).ok();
                Ok(json!(me.by_callid(&cid, ftag.as_deref()).iter().map(|d| Dialog::json_with(d, ctx)).collect::<Vec<_>>()))
            });
        }
        let me = self.clone();
        reg.rpc.add("dlg.terminate_dlg", "dlg.terminate_dlg <callid> <from_tag> <to_tag>: BYE both sides", move |p| {
            let (cid, f, t) = (sip_core::rpc::str_param(p, 0)?, sip_core::rpc::str_param(p, 1)?, sip_core::rpc::str_param(p, 2)?);
            let d = me.get(&cid, &f, &t).ok_or("dialog not found")?;
            if lock(&d).state < State::Confirmed {
                return Err("dialog not confirmed".into());
            }
            me.end(&d, None, true, "admin");
            Ok(json!(0))
        });
        let me = self.clone();
        reg.rpc.add("dlg.end_callid", "dlg.end_callid <callid>: BYE both sides of the confirmed call with this Call-ID", move |p| {
            let cid = sip_core::rpc::str_param(p, 0)?;
            if me.end_by_callid(&cid) { Ok(json!(0)) } else { Err("no confirmed dialog with this Call-ID".into()) }
        });
        let me = self.clone();
        reg.rpc.add("dlg.refer", "dlg.refer <callid> <caller|callee> <target>: REFER that party of the confirmed call to target (blind transfer)", move |p| {
            let (cid, side, target) = (sip_core::rpc::str_param(p, 0)?, sip_core::rpc::str_param(p, 1)?, sip_core::rpc::str_param(p, 2)?);
            let to_callee = match side.as_str() {
                "caller" => false,
                "callee" => true,
                s => return Err(format!("{s:?} is not caller|callee")),
            };
            if target.trim().is_empty() {
                return Err("an empty transfer target".into());
            }
            let d = me
                .by_callid(&cid, None)
                .into_iter()
                .find(|d| matches!(lock(d).state, State::Confirmed | State::ConfirmedAck))
                .ok_or("no confirmed dialog with this Call-ID")?;
            if me.refer(&d, to_callee, target.trim()) { Ok(json!(0)) } else { Err("the REFER could not be sent".into()) }
        });
        let me = self.clone();
        reg.rpc.add("dlg.is_alive", "dlg.is_alive <h_entry> <h_id>: ok if the dialog is confirmed", move |p| {
            let id = u32::try_from(sip_core::rpc::int_param(p, 1)?).map_err(|_| "dialog not found")?;
            let d = me.by_id(id).ok_or("dialog not found")?;
            if matches!(lock(&d).state, State::Confirmed | State::ConfirmedAck) { Ok(json!(0)) } else { Err("dialog not confirmed".into()) }
        });
        let me = self.clone();
        reg.rpc.add("dlg.bridge_dlg", "dlg.bridge_dlg <from> <to> [op]: call from, then REFER it to to", move |p| {
            let (from, to) = (sip_core::rpc::str_param(p, 0)?, sip_core::rpc::str_param(p, 1)?);
            let op = sip_core::rpc::str_param(p, 2).unwrap_or_default();
            let op = if op == "." { String::new() } else { op };
            me.bridge(&from, &to, &op, None)?;
            Ok(json!(0))
        });
        let me = self.clone();
        reg.rpc.add("dlg.stats_active", "Dialog counts by state", move |_| {
            let mut by = [0usize; 6];
            for d in me.all() {
                if let Some(n) = by.get_mut(lock(&d).state as usize) {
                    *n = n.saturating_add(1);
                }
            }
            let [_, starting, connecting, answering, ongoing, _] = by;
            let all = [starting, connecting, answering, ongoing].iter().fold(0usize, |a, n| a.saturating_add(*n));
            Ok(json!({"starting": starting, "connecting": connecting, "answering": answering, "ongoing": ongoing, "all": all}))
        });
        let me = self.clone();
        reg.rpc.add("dlg.end_dlg", "dlg.end_dlg <h_entry> <h_id>: BYE both sides", move |p| {
            let id = u32::try_from(sip_core::rpc::int_param(p, 1)?).map_err(|_| "dialog not found")?;
            let d = me.by_id(id).ok_or("dialog not found")?;
            if lock(&d).state < State::Confirmed {
                return Err("dialog not confirmed".into());
            }
            me.end(&d, None, true, "admin");
            Ok(json!(0))
        });
        let me = self.clone();
        reg.rpc.add("dlg.set_state", "dlg.set_state <callid> <from_tag> <to_tag> [state]: force the state (default 5, deleted)", move |p| {
            let (Ok(cid), Ok(f), Ok(t)) = (sip_core::rpc::str_param(p, 0), sip_core::rpc::str_param(p, 1), sip_core::rpc::str_param(p, 2)) else {
                return Err("Need the callid, from tag,to tag and state".into());
            };
            let state = match p.get(3) {
                None => 5,
                Some(_) => sip_core::rpc::int_param(p, 3)?,
            };
            let state = match state {
                1 => State::Unconfirmed,
                2 => State::Early,
                3 => State::Confirmed,
                4 => State::ConfirmedAck,
                5 => State::Deleted,
                _ => return Err("Invalid state value".into()),
            };
            let d = me.get(&cid, &f, &t).ok_or("Dialog not found")?;
            me.force_state(&d, state);
            Ok(json!("Done"))
        });
        let me = self.clone();
        reg.rpc.add("dlg.briefing", "dlg.briefing [fmt]: h_entry, h_id and the fields of fmt (default ftcFT) of each dialog", move |p| {
            let fmt = sip_core::rpc::str_param(p, 0).unwrap_or_else(|_| "ftcFT".into());
            Ok(me.briefing(&fmt))
        });
        let me = self.clone();
        reg.rpc.add("dlg.profile_get_size", "dlg.profile_get_size <profile> [value]", move |p| {
            let prof = sip_core::rpc::str_param(p, 0)?;
            let v = sip_core::rpc::str_param(p, 1).ok();
            Ok(json!(me.profile_size(&prof, v.as_deref())))
        });
        let me = self.clone();
        reg.rpc.add("dlg.profile_list", "dlg.profile_list <profile> [value]", move |p| {
            let prof = sip_core::rpc::str_param(p, 0)?;
            let v = sip_core::rpc::str_param(p, 1).ok();
            Ok(json!(
                me.all()
                    .iter()
                    .filter(|d| lock(d).profiles.iter().any(|(n, x)| *n == prof && v.as_ref().is_none_or(|v| x.as_ref() == Some(v))))
                    .map(Dialog::json)
                    .collect::<Vec<_>>()
            ))
        });
        Ok(())
    }

    fn observes(&self) -> bool {
        true
    }

    fn observe_request(&self, ctx: &mut Ctx<'_, '_>) {
        self.on_request(ctx);
    }

    /// `db_mode` 2 writes what is pending; `db_mode` 3 replaces the table
    /// with the confirmed dialogs.
    fn shutdown(&self) {
        let Some(db) = self.db.get() else { return };
        match self.db_mode.load(Ordering::Relaxed) {
            2 => self.db_flush(),
            3 => {
                if let Err(e) = db.delete("dialog", &[]) {
                    sip_core::log::log(sip_core::log::L_ERR, &format!("dialog: db clear before saving the dialogs: {e}"));
                }
                for d in self.all() {
                    self.db_store(&d);
                }
            }
            _ => {}
        }
    }

    /// Remember where 1xx/2xx with a To tag come from (the callee leg's
    /// next hop when it has no route set).
    fn observe_reply(&self, ctx: &mut Ctx<'_, '_>) {
        if self.count.load(Ordering::Relaxed) == 0 || !ctx.msg.status().is_some_and(|c| (101..300).contains(&c)) {
            return;
        }
        let Some(i) = info(ctx.msg) else { return };
        if i.cseq_method != Method::Invite {
            return;
        }
        let (Some(t), Some(d)) = (i.ttag, self.dlgs.get_cloned(&(i.callid.as_str().into(), i.ftag.as_str().into()))) else { return };
        let mut g = lock(&d);
        if g.state < State::Confirmed && g.reply_src.len() < 16 {
            g.reply_src.insert(t, ctx.src);
        }
    }

    fn spawn(self: Arc<Self>, net: Arc<dyn Outbound>) -> Result<(), String> {
        let _ = self.net.set(net);
        std::thread::Builder::new()
            .name("dialog-timer".into())
            .spawn(move || {
                loop {
                    std::thread::sleep(Duration::from_secs(1));
                    self.tick();
                }
            })
            .map_err(|e| format!("cannot start the dialog timer thread: {e}"))?;
        Ok(())
    }
}
