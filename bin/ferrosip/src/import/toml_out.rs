//! Writing `ferrosip.toml`: core settings, listeners, modules and their typed parameters.

use super::*;

pub(super) fn tv(v: toml::Value) -> String {
    v.to_string()
}

pub(super) fn dur(n: i64, unit: Unit) -> String {
    let ms = if unit == Unit::Sec { n.saturating_mul(1000) } else { n };
    if ms <= 0 {
        return n.to_string();
    }
    for (div, suf) in [(86_400_000, "d"), (3_600_000, "h"), (60_000, "m"), (1000, "s")] {
        if ms.checked_rem(div) == Some(0)
            && let Some(n) = ms.checked_div(div)
        {
            return tv(toml::Value::String(format!("{n}{suf}")));
        }
    }
    tv(toml::Value::String(format!("{ms}ms")))
}

/// A modparam value (as Kamailio passes it) in ferrosip.toml terms, for
/// a parameter of type `ty`; `None` when it doesn't convert.
pub(super) fn typed_value(ty: &Ty, raw: &RawArg) -> Option<String> {
    let text = match raw {
        RawArg::Str(s) => s.clone(),
        RawArg::Int(i) => i.to_string(),
        RawArg::Pv(_) => return None,
    };
    let int = || text.trim().parse::<i64>().ok();
    Some(match ty {
        Ty::Str => tv(toml::Value::String(text)),
        Ty::Int { min, max } => {
            let n = int()?;
            if n < *min || n > *max {
                return None;
            }
            n.to_string()
        }
        Ty::Bool => match text.trim().to_ascii_lowercase().as_str() {
            "1" | "yes" | "on" | "true" => "true".into(),
            "0" | "no" | "off" | "false" => "false".into(),
            t => (t.parse::<i64>().ok()? != 0).to_string(),
        },
        Ty::Duration(u) => match int() {
            Some(n) => dur(n, *u),
            None => tv(toml::Value::String(text)),
        },
        Ty::Enum(pairs) => {
            let t = text.trim();
            let name = pairs.iter().find(|(n, v)| *v == t || *n == t).map(|(n, _)| *n)?;
            tv(toml::Value::String(name.into()))
        }
        Ty::List(t) => return typed_value(t, raw),
    })
}

pub(super) fn raw_value(raw: &RawArg) -> Option<String> {
    match raw {
        RawArg::Str(s) => Some(tv(toml::Value::String(s.clone()))),
        RawArg::Int(i) => Some(i.to_string()),
        RawArg::Pv(_) => None,
    }
}

/// Whether a `listen=` value names its protocol.
pub(super) fn has_listen_proto(v: &str) -> bool {
    let v = v.trim().trim_matches('"').trim_start_matches('"');
    v.split_once(':').is_some_and(|(p, _)| matches!(p, "udp" | "tcp" | "tls" | "ws" | "wss" | "sctp"))
}

/// `listen=` → a [[listen]] entry (proto, addr, advertise).
pub(super) fn listen_entry(v: &str) -> Option<(String, String, Option<String>)> {
    let v = v.trim().trim_matches('"');
    let mut words = v.split_whitespace();
    let addr = words.next()?.replace('"', "");
    let mut advertise = None;
    while let Some(w) = words.next() {
        if w.eq_ignore_ascii_case("advertise") {
            advertise = words.next().map(|a| a.trim_matches('"').to_string());
        }
    }
    let (proto, rest) = match addr.split_once(':') {
        Some((p, r)) if matches!(p, "udp" | "tcp" | "tls" | "ws" | "wss" | "sctp") => (p.to_string(), r.to_string()),
        _ => ("udp".to_string(), addr.clone()),
    };
    // Kamailio's default ports: 5061 for TLS, 5060 otherwise.
    let port = if matches!(proto.as_str(), "tls" | "wss") { 5061 } else { 5060 };
    let has_port = if rest.starts_with('[') { rest.contains("]:") } else { rest.matches(':').count() == 1 };
    let rest = if has_port { rest } else { format!("{rest}:{port}") };
    Some((proto, rest, advertise))
}

pub(super) fn log_level(debug: &str) -> Option<&'static str> {
    let n: i64 = debug.trim().parse().ok()?;
    Some(match n {
        i64::MIN..=-5 => "alert",
        -4..=-2 => "crit",
        -1 => "err",
        0 => "warn",
        1 => "notice",
        2 => "info",
        _ => "debug",
    })
}

pub(super) fn toml_of(ast: &Ast, core: &[sip_script::preprocess::CoreParam], entry: &str) -> TomlOut {
    let mut t = String::new();
    let mut notes = Vec::new();
    let mut comments = Vec::new();
    // [core]
    let mut core_lines = Vec::new();
    let mut listens = Vec::new();
    let mut implicit_tcp = Vec::new();
    let mut disable_tcp = false;
    let mut aliases = Vec::new();
    let mut cfg_vars: BTreeMap<String, Vec<String>> = BTreeMap::new();
    // Core `max_branches`: ferrosip keeps it as tm's `max_branches`.
    let mut max_branches = None;
    let has_tm = ast.modules.iter().any(|m| m == "tm");
    for p in core {
        // `group.name = value desc "…"`: a custom config variable.
        if let Some((g, n)) = p.name.split_once('.') {
            match sip_core::cfgvars::parse_decl(&p.value) {
                Ok((val, desc)) => {
                    let v = match val {
                        sip_core::pv::Val::Int(i) => i.to_string(),
                        other => tv(toml::Value::String(other.to_string())),
                    };
                    let key = if is_ident(n) { n.to_string() } else { tv(toml::Value::String(n.into())) };
                    let line =
                        if desc.is_empty() { format!("{key} = {v}") } else { format!("{key} = {{ value = {v}, desc = {} }}", tv(toml::Value::String(desc))) };
                    cfg_vars.entry(g.to_string()).or_default().push(line);
                }
                Err(e) => notes.push(format!("{}: {e}", p.name)),
            }
            continue;
        }
        let name = p.name.to_ascii_lowercase();
        let v = p.value.trim().trim_matches('"').to_string();
        let num = v.parse::<i64>().ok();
        let yes = matches!(v.to_ascii_lowercase().as_str(), "yes" | "on" | "true" | "1");
        let line = match (name.as_str(), num) {
            ("listen", _) => {
                match listen_entry(&v) {
                    // Without a protocol Kamailio listens on every enabled
                    // one (socket_info.c next_proto): UDP and TCP here.
                    Some((proto, addr, adv)) if !has_listen_proto(&v) => {
                        listens.push((proto, addr.clone(), adv.clone()));
                        implicit_tcp.push(("tcp".to_string(), addr, adv));
                    }
                    Some(l) => listens.push(l),
                    None => comments.push(format!("# listen = {v}  (not understood)")),
                }
                continue;
            }
            ("alias", _) => {
                let host = v.rsplit_once(':').map_or(v.as_str(), |(h, port)| if port.chars().all(|c| c.is_ascii_digit()) { h } else { v.as_str() });
                let host = host.split_once(':').map_or(host, |(proto, h)| if matches!(proto, "udp" | "tcp" | "tls" | "ws" | "wss") { h } else { host });
                aliases.push(host.to_string());
                continue;
            }
            ("disable_tcp", _) => {
                disable_tcp = yes;
                continue;
            }
            ("children", Some(n)) => format!("workers = {}", n.max(1)),
            ("tcp_children", Some(n)) => format!("tcp_readers = {}", n.max(1)),
            ("debug", _) => match log_level(&v) {
                Some(l) => format!("log_level = \"{l}\""),
                None => continue,
            },
            ("tcp_max_connections" | "tcp_accept_iplimit" | "tcp_conn_wq_max", Some(n)) => format!("{name} = {n}"),
            ("tcp_connection_lifetime" | "tcp_connect_timeout", Some(n)) => format!("{name} = {}", dur(n, Unit::Sec)),
            ("tcp_keepidle", Some(n)) => format!("tcp_keepalive = {}", dur(n, Unit::Sec)),
            ("tcp_accept_aliases", _) => format!("tcp_accept_aliases = {yes}"),
            ("max_branches", Some(n)) if has_tm => {
                max_branches = Some(n);
                continue;
            }
            _ => {
                comments.push(format!("# {} = {}  (Kamailio core setting; no effect in ferrosip)", p.name, p.value.trim()));
                continue;
            }
        };
        core_lines.push(line);
    }
    if !aliases.is_empty() {
        core_lines.push(format!("aliases = [{}]", aliases.iter().map(|a| tv(toml::Value::String(a.clone()))).collect::<Vec<_>>().join(", ")));
    }
    if !core_lines.is_empty() || !comments.is_empty() {
        t.push_str("[core]\n");
        for l in &core_lines {
            let _ = writeln!(t, "{l}");
        }
        for c in &comments {
            let _ = writeln!(t, "{c}");
        }
        t.push('\n');
    }
    if !disable_tcp {
        listens.append(&mut implicit_tcp);
    }
    for (proto, addr, adv) in &listens {
        let _ = writeln!(t, "[[listen]]\nproto = {}\naddr = {}", tv(toml::Value::String(proto.clone())), tv(toml::Value::String(addr.clone())));
        if let Some(a) = adv {
            let _ = writeln!(t, "advertise = {}", tv(toml::Value::String(a.clone())));
        }
        t.push('\n');
    }
    for (g, lines) in &cfg_vars {
        let _ = writeln!(t, "[cfg_vars.{g}]");
        for l in lines {
            let _ = writeln!(t, "{l}");
        }
        t.push('\n');
    }
    // TLS module parameters → [tls.default].
    let tls: Vec<(&str, String)> = ast
        .modparams
        .iter()
        .filter(|p| p.module == "tls")
        .filter_map(|p| match &p.value {
            RawArg::Str(s) => Some((p.name.as_str(), s.clone())),
            RawArg::Int(i) => Some((p.name.as_str(), i.to_string())),
            RawArg::Pv(_) => None,
        })
        .collect();
    if !tls.is_empty() {
        t.push_str("[tls.default]\n");
        for (n, v) in &tls {
            let line = match *n {
                "certificate" => format!("cert = {}", tv(toml::Value::String(v.clone()))),
                "private_key" => format!("key = {}", tv(toml::Value::String(v.clone()))),
                "ca_list" => format!("ca = {}", tv(toml::Value::String(v.clone()))),
                "verify_certificate" | "require_certificate" => format!("verify_client = {}", v.trim() == "1"),
                "config" => format!("profile = {}", tv(toml::Value::String(v.clone()))),
                _ => format!("# {n} = {v}  (tls parameter; no effect in ferrosip)"),
            };
            let _ = writeln!(t, "{line}");
        }
        t.push('\n');
    }
    // Modules, in load order, with their parameters.
    for m in &ast.modules {
        let targets = |pm: &str| pm.split('|').any(|n| n == m);
        let params: Vec<&sip_script::ModParam> = ast.modparams.iter().filter(|p| targets(&p.module)).collect();
        let _ = writeln!(t, "[modules.{m}]");
        if let Some(n) = max_branches.filter(|_| m == "tm" && !params.iter().any(|p| p.name == "max_branches")) {
            let _ = writeln!(t, "max_branches = {n}   # core max_branches");
        }
        if m == "tls" {
            t.push_str("# parameters: see [tls.default]\n\n");
            continue;
        }
        let spec: Option<Vec<ParamSpec>> = crate::schema_of(m).flatten();
        // name → values, in order (repeated parameters add values).
        let mut raw_lines: Vec<String> = Vec::new();
        let mut by: Vec<(String, Vec<&RawArg>)> = Vec::new();
        for p in &params {
            match by.iter_mut().find(|(n, _)| *n == p.name) {
                Some((_, v)) => v.push(&p.value),
                None => by.push((p.name.clone(), vec![&p.value])),
            }
        }
        for (name, vals) in by {
            let key = if is_ident(&name) { name.clone() } else { tv(toml::Value::String(name.clone())) };
            let one = |v: &RawArg| -> Option<String> {
                match &spec {
                    None => raw_value(v),
                    Some(s) => {
                        let p = s.iter().find(|p| p.name == name)?;
                        let out = typed_value(&p.ty, v)?;
                        // It must convert back to what the module would get.
                        let back = format!("v = {out}").parse::<toml::Table>().ok()?.get("v").cloned()?;
                        schema::convert(p, &config::neutral(&back).ok()?).ok()?;
                        Some(out)
                    }
                }
            };
            let list = spec.as_ref().and_then(|s| s.iter().find(|p| p.name == name)).is_none_or(|p| matches!(p.ty, Ty::List(_)));
            let converted: Option<Vec<String>> = vals.iter().map(|v| one(v)).collect();
            match converted.as_deref() {
                Some([one]) => {
                    let _ = writeln!(t, "{key} = {one}");
                }
                Some(c) if list => {
                    let _ = writeln!(t, "{key} = [{}]", c.join(", "));
                }
                Some(c) => {
                    notes.push(format!("modparam {m}.{name} is set {} times; the last value is kept", c.len()));
                    let _ = writeln!(t, "{key} = {}", c.last().map_or("", String::as_str));
                }
                None if crate::compat::no_effect(m, &name) => {
                    let _ = writeln!(t, "# {name} = {}  (no effect in ferrosip)", vals.iter().filter_map(|v| raw_value(v)).collect::<Vec<_>>().join(", "));
                }
                None => {
                    // Not in the schema (or not convertible): passed to the
                    // module as the modparam did.
                    let raw: Vec<String> = vals.iter().filter_map(|v| raw_value(v)).collect();
                    let in_schema = spec.as_ref().is_some_and(|s| s.iter().any(|p| p.name == name));
                    if in_schema {
                        notes.push(format!("modparam {m}.{name}: the value doesn't fit ferrosip.toml's type; passed as written ([modules.{m}.kamailio])"));
                    }
                    raw_lines.push(match raw.as_slice() {
                        [one] => format!("{key} = {one}"),
                        _ => format!("{key} = [{}]", raw.join(", ")),
                    });
                }
            }
        }
        if !raw_lines.is_empty() {
            let _ = writeln!(t, "\n[modules.{m}.kamailio]   # as modparam passes them (not in the schema)");
            for l in &raw_lines {
                let _ = writeln!(t, "{l}");
            }
        }
        t.push('\n');
    }
    for p in ast.modparams.iter().filter(|p| !p.module.split('|').any(|n| ast.modules.contains(&n.to_string()))) {
        notes.push(format!("modparam for {} which is not loaded: dropped", p.module));
    }
    let _ = write!(t, "[routing]\nentry = {}\n", tv(toml::Value::String(entry.into())));
    TomlOut { text: t, notes }
}
