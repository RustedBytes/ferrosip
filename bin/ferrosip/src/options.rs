//! Command-line options, and the core settings a `ferrosip.toml` or `.cfg` brings.

use super::*;

pub(super) fn opts() -> Result<Opts, String> {
    let cpus = std::thread::available_parallelism().map_or(4, std::num::NonZero::get);
    let mut cfg_file = "etc/ferrosip.cfg".to_string();
    let mut rpc_socket = "/tmp/ferrosip-rpc.sock".to_string();
    let mut shutdown_timeout = Duration::from_secs(5);
    let mut check = false;
    let mut defines = Vec::new();
    let mut set = std::collections::HashSet::new();
    let mut c = Config {
        listen: vec![],
        udp_workers: cpus,
        tcp: TcpOpts { readers: cpus.div_ceil(2), ..TcpOpts::default() },
        tls: TlsFiles::default(),
        advertise_ip: None,
    };
    let (mut cfg_file_set, mut toml, mut overlays, mut sets, mut explain, mut lowered) = (false, None, Vec::new(), Vec::new(), false, false);
    let mut a = env::args().skip(1).peekable();
    // `ferrosip check …` = `ferrosip -c …`.
    if a.peek().is_some_and(|x| x == "check") {
        a.next();
        check = true;
    }
    // `ferrosip test [FILE.fsr…] [--filter NAME]`: run the routing's tests.
    let mut test = Test::default();
    if a.peek().is_some_and(|x| x == "test") {
        a.next();
        test.parent = true;
    }
    while let Some(k) = a.next() {
        let mut v = || a.next().ok_or(format!("{k} needs a value"));
        let num = |s: String| s.parse::<usize>().map_err(|e| format!("{k}: {e}"));
        set.insert(match k.as_str() {
            "-l" => "listen",
            "-n" => "children",
            "--tcp-readers" => "tcp_children",
            "--tcp-max-conns" => "tcp_max_connections",
            "--tcp-accept-iplimit" => "tcp_accept_iplimit",
            "--tcp-lifetime" => "tcp_connection_lifetime",
            "--tcp-wq-max" => "tcp_conn_wq_max",
            "--tcp-connect-timeout" => "tcp_connect_timeout",
            "--tcp-accept-aliases" => "tcp_accept_aliases",
            "--debug" => "debug",
            "--rpc-socket" => "rpc_socket",
            "--shutdown-timeout" => "shutdown_timeout",
            "--tcp-keepalive" => "tcp_keepalive",
            "-a" => "advertise",
            "--ws-origin" => "ws_origins",
            "--ws-deflate" => "ws_deflate",
            "--tls-cert" | "--tls-key" | "--tls-ca" | "--tls-verify-client" | "--tls-sni" | "--tls-session-cache" | "--tls-tickets" => "tls",
            _ => "",
        });
        match k.as_str() {
            "-f" => {
                cfg_file = v()?;
                cfg_file_set = true;
            }
            "--config" => toml = Some(v()?.into()),
            "--overlay" => overlays.push(v()?.into()),
            "--set" => sets.push(v()?),
            "--explain" => explain = true,
            "--lowered" => lowered = true,
            "--define" => {
                let d = v()?;
                let (n, val) = d.split_once('=').unwrap_or((&d, ""));
                defines.push((n.to_string(), val.to_string()));
            }
            "-c" => check = true,
            "-l" => c.listen.push(Listen::parse(&v()?)?),
            "-a" => c.advertise_ip = Some(v()?.parse().map_err(|e| format!("-a: {e}"))?),
            "-n" => c.udp_workers = num(v()?)?,
            "--tcp-readers" => c.tcp.readers = num(v()?)?,
            "--tcp-max-conns" => c.tcp.max_connections = num(v()?)?,
            "--tcp-accept-iplimit" => c.tcp.accept_iplimit = num(v()?)?,
            "--tcp-lifetime" => c.tcp.connection_lifetime = Duration::from_secs(num(v()?)? as u64),
            "--tcp-wq-max" => c.tcp.conn_wq_max = num(v()?)?,
            "--tls-cert" => c.tls.cert = Some(v()?.into()),
            "--tls-key" => c.tls.key = Some(v()?.into()),
            "--tls-ca" => c.tls.ca = Some(v()?.into()),
            "--tls-verify-client" => c.tls.verify_client = true,
            "--tls-profile" => c.tls.profile = Some(v()?.into()),
            "--tls-session-cache" => c.tls.session_cache = Some(num(v()?)?),
            "--tls-tickets" => c.tls.tickets = true,
            "--rpc-socket" => rpc_socket = v()?,
            "--shutdown-timeout" => shutdown_timeout = Duration::from_secs(num(v()?)? as u64),
            "--debug" => sip_core::log::set_level(sip_core::log::parse(&v()?).ok_or("--debug: level name or number")?),
            "-A" => sip_core::net::add_alias(&v()?),
            "--tls-sni" => {
                let s = v()?;
                let (name, files) = s.split_once('=').ok_or("--tls-sni expects NAME=CERT,KEY")?;
                let (cert, key) = files.split_once(',').ok_or("--tls-sni expects NAME=CERT,KEY")?;
                c.tls.sni.push((name.to_string(), cert.into(), key.into()));
            }
            "--tcp-connect-timeout" => c.tcp.connect_timeout = Duration::from_secs(num(v()?)? as u64),
            "--tcp-keepalive" => c.tcp.keepalive = Some(Duration::from_secs(num(v()?)? as u64)),
            "--tcp-accept-aliases" => c.tcp.accept_aliases = true,
            "--ws-origin" => c.tcp.ws.allowed_origins.push(v()?),
            "--ws-deflate" => c.tcp.ws.deflate = true,
            "-h" | "--help" => {
                println!("{USAGE}");
                process::exit(0);
            }
            "-V" | "--version" => {
                let f = features();
                println!("ferrosip {} (features: {})", env!("CARGO_PKG_VERSION"), if f.is_empty() { "none".to_string() } else { f.join(" ") });
                process::exit(0);
            }
            "--filter" if test.parent => test.filter = Some(v()?),
            // Internal: a child of `ferrosip test` running one test.
            "--run-test" => test.run = Some(num(v()?)?),
            "--test-file" => test.files.push(v()?.into()),
            f if test.parent && !f.starts_with('-') => test.files.push(f.into()),
            _ => return Err(format!("unknown option {k}\n{USAGE}")),
        }
    }
    if (explain || !overlays.is_empty() || !sets.is_empty()) && toml.is_none() {
        return Err("--explain, --overlay and --set need --config ferrosip.toml".into());
    }
    Ok(Opts { cfg_file, cfg_file_set, toml, overlays, sets, explain, lowered, test, cfg: c, rpc_socket, shutdown_timeout, check, defines, set })
}

/// Apply ferrosip.toml to the options (command-line flags win) and return
/// the modules it loads. Kamailio-style core parameters in the `.cfg` then
/// only fill what neither set.
pub(super) fn apply_toml(o: &mut Opts) -> Result<Option<(config::Layered, Vec<config::ModLoad>)>, String> {
    let Some(file) = o.toml.clone() else { return Ok(None) };
    let l = config::load(&file, &o.overlays, &o.sets)?;
    // Every problem at once: settings and modules.
    let (s, mods) = match (config::settings(&l), config::modules(&l, &schema_of)) {
        (Ok(s), Ok(m)) => (s, m),
        (s, m) => return Err(errors(&file, s.err().unwrap_or_default().into_iter().chain(m.err().unwrap_or_default()).collect())),
    };
    let c = &s.core;
    // `mark` also keeps the `.cfg`'s core parameters from overriding these.
    let mut take = |key: &'static str, cli: &'static str| -> bool {
        if c.0.contains_key(key) && !o.set.contains(cli) {
            o.set.insert(cli);
            true
        } else {
            false
        }
    };
    if take("workers", "children") {
        o.cfg.udp_workers = c.count("workers").unwrap_or(1);
    }
    if take("tcp_readers", "tcp_children") {
        o.cfg.tcp.readers = c.count("tcp_readers").unwrap_or(1);
    }
    if take("log_level", "debug") {
        sip_core::log::set_level(c.int("log_level").and_then(|l| i32::try_from(l).ok()).unwrap_or(2));
    }
    if take("rpc_socket", "rpc_socket") {
        o.rpc_socket = c.str("rpc_socket").unwrap_or_default();
    }
    if take("shutdown_timeout", "shutdown_timeout") {
        o.shutdown_timeout = c.secs("shutdown_timeout").unwrap_or(Duration::from_secs(5));
    }
    if take("advertise", "advertise") {
        let a = c.str("advertise").unwrap_or_default();
        o.cfg.advertise_ip = Some(a.parse().map_err(|_| format!("{}: core.advertise: {a:?} is not an IP address", file.display()))?);
    }
    if take("tcp_max_connections", "tcp_max_connections") {
        o.cfg.tcp.max_connections = c.count("tcp_max_connections").unwrap_or(0);
    }
    if take("tcp_accept_iplimit", "tcp_accept_iplimit") {
        o.cfg.tcp.accept_iplimit = c.count("tcp_accept_iplimit").unwrap_or(0);
    }
    if take("tcp_connection_lifetime", "tcp_connection_lifetime") {
        o.cfg.tcp.connection_lifetime = c.secs("tcp_connection_lifetime").unwrap_or_default();
    }
    if take("tcp_connect_timeout", "tcp_connect_timeout") {
        o.cfg.tcp.connect_timeout = c.secs("tcp_connect_timeout").unwrap_or_default();
    }
    if take("tcp_keepalive", "tcp_keepalive") {
        o.cfg.tcp.keepalive = Some(c.secs("tcp_keepalive").unwrap_or_default());
    }
    if take("tcp_conn_wq_max", "tcp_conn_wq_max") {
        o.cfg.tcp.conn_wq_max = c.count("tcp_conn_wq_max").unwrap_or(0);
    }
    if take("tcp_accept_aliases", "tcp_accept_aliases") {
        o.cfg.tcp.accept_aliases = c.int("tcp_accept_aliases") == Some(1);
    }
    if take("ws_origins", "ws_origins") {
        o.cfg.tcp.ws.allowed_origins = c.strs("ws_origins");
    }
    if take("force_rport", "force_rport") {
        sip_core::module::set_force_rport(c.int("force_rport") != Some(0));
    }
    if take("ws_deflate", "ws_deflate") {
        o.cfg.tcp.ws.deflate = c.int("ws_deflate") == Some(1);
    }
    for a in c.strs("aliases") {
        sip_core::net::add_alias(&a);
    }
    // Listeners and TLS.
    let tls_path = |a: &[sip_core::Arg]| a.first().and_then(|a| a.str().ok()).map(|p| if p.starts_with('/') { p.into() } else { l.dir.join(p) });
    let mut profiles = String::new();
    if !s.listen.is_empty() && !o.set.contains("listen") {
        o.set.insert("listen");
        o.cfg.listen.clear();
        for ls in &s.listen {
            let mut li =
                Listen::parse(&format!("{}:{}", ls.proto, ls.addr)).map_err(|e| format!("{}: listen {}:{}: {e}", file.display(), ls.proto, ls.addr))?;
            if let Some(a) = &ls.advertise {
                li.advertise = Some(a.parse().map_err(|_| format!("{}: listen {}: advertise {a:?} is not ip:port", file.display(), ls.addr))?);
            }
            for n in &ls.networks {
                li.networks.push(sip_transport::select::Cidr::parse(n).map_err(|e| format!("{}: listen {}: networks: {e}", file.display(), ls.addr))?);
            }
            if let Some(name) = ls.tls.as_deref().filter(|n| *n != "default") {
                let t = s.tls.get(name).ok_or_else(|| format!("{}: listen {}: no [tls.{name}] section", file.display(), ls.addr))?;
                let _ = writeln!(profiles, "[server:{}]", li.addr);
                for (k, line) in [("cert", "certificate"), ("key", "private_key"), ("ca", "ca_list"), ("crl", "crl"), ("ocsp", "ocsp")] {
                    if let Some(p) = t.get(k).and_then(|a| tls_path(a)) {
                        let _ = writeln!(profiles, "{line} = {}", p.display());
                    }
                }
                if t.get("verify_client").and_then(|a| a.first()).and_then(|a| a.int().ok()) == Some(1) {
                    profiles.push_str("verify_certificate = yes\nrequire_certificate = yes\n");
                }
            }
            o.cfg.listen.push(li);
        }
    }
    if let Some(t) = s.tls.get("default")
        && !o.set.contains("tls")
    {
        let flag = |k: &str| t.get(k).and_then(|a| a.first()).and_then(|a| a.int().ok()) == Some(1);
        o.cfg.tls.cert = t.get("cert").and_then(|a| tls_path(a)).or(o.cfg.tls.cert.take());
        o.cfg.tls.key = t.get("key").and_then(|a| tls_path(a)).or(o.cfg.tls.key.take());
        o.cfg.tls.ca = t.get("ca").and_then(|a| tls_path(a)).or(o.cfg.tls.ca.take());
        o.cfg.tls.crl = t.get("crl").and_then(|a| tls_path(a)).or(o.cfg.tls.crl.take());
        o.cfg.tls.ocsp = t.get("ocsp").and_then(|a| tls_path(a)).or(o.cfg.tls.ocsp.take());
        o.cfg.tls.verify_client |= flag("verify_client");
        o.cfg.tls.require_ocsp |= flag("require_ocsp");
        o.cfg.tls.tickets |= flag("tickets");
        // `session_cache` is a UINT (0 or more).
        if let Some(n) = t.get("session_cache").and_then(|a| a.first()).and_then(|a| a.int().ok()).and_then(|n| usize::try_from(n).ok()) {
            o.cfg.tls.session_cache = Some(n);
        }
        for spec in t.get("sni").into_iter().flatten().filter_map(|a| a.str().ok()) {
            let (name, files) = spec.split_once('=').ok_or_else(|| format!("{}: tls.default.sni {spec:?}: expected name=cert,key", file.display()))?;
            let (cert, key) = files.split_once(',').ok_or_else(|| format!("{}: tls.default.sni {spec:?}: expected name=cert,key", file.display()))?;
            o.cfg.tls.sni.push((name.into(), l.dir.join(cert), l.dir.join(key)));
        }
    }
    if let Some(p) = s.tls.get("default").and_then(|t| t.get("profile")).and_then(|a| tls_path(a))
        && o.cfg.tls.profile.is_none()
    {
        o.cfg.tls.profile = Some(p);
    }
    if !profiles.is_empty() {
        o.cfg.tls.profile_text = Some(profiles);
    }
    for (name, val, desc) in &s.cfg_vars {
        sip_core::cfgvars::declare(name, val.clone(), desc.clone());
    }
    if !o.cfg_file_set {
        match &s.entry {
            Some(e) => o.cfg_file = e.display().to_string(),
            None => return Err(format!("{}: [routing] entry = \"routes/main.cfg\" is needed (or -f)", file.display())),
        }
    }
    Ok(Some((l, mods)))
}

/// Kamailio core parameters from the script (`debug=2`, `listen=…`,
/// `children=8`, …), unless the same setting was given on the command line.
/// Parameters without a ferrosip equivalent are accepted with a notice;
/// unknown ones get a warning (Kamailio would refuse to start).
pub(super) fn apply_core(core: &[sip_script::preprocess::CoreParam], o: &mut Opts) -> Result<(), String> {
    let mut ignored = Vec::new();
    for p in core {
        let name = p.name.to_ascii_lowercase();
        if o.set.contains(name.as_str()) {
            continue;
        }
        let v = p.value.trim().trim_matches('"');
        let num = || v.parse::<usize>().map_err(|_| format!("{}: {} expects a number, got {v:?}", p.at, p.name));
        let yes = || matches!(v.to_ascii_lowercase().as_str(), "yes" | "on" | "true" | "1");
        match name.as_str() {
            "listen" => {
                // `listen=proto:ip:port [advertise ip:port] [name "x"]`
                let addr = v.split_whitespace().next().unwrap_or("").replace('"', "");
                let addr = addr.as_str();
                let addr =
                    if addr.contains(':') && addr.split(':').count() >= 2 && addr.split(':').next().is_some_and(|x| x.parse::<std::net::IpAddr>().is_err()) {
                        addr.to_string()
                    } else {
                        format!("udp:{addr}")
                    };
                let addr = if addr.matches(':').count() == 1 { format!("{addr}:5060") } else { addr };
                o.cfg.listen.push(Listen::parse(&addr).map_err(|e| format!("{}: listen={v}: {e}", p.at))?);
            }
            "children" => o.cfg.udp_workers = num()?.max(1),
            "tcp_children" => o.cfg.tcp.readers = num()?.max(1),
            "tcp_max_connections" => o.cfg.tcp.max_connections = num()?,
            "tcp_accept_iplimit" => o.cfg.tcp.accept_iplimit = num()?,
            "tcp_connection_lifetime" => o.cfg.tcp.connection_lifetime = Duration::from_secs(num()? as u64),
            "tcp_connect_timeout" => o.cfg.tcp.connect_timeout = Duration::from_secs(num()? as u64),
            "tcp_conn_wq_max" => o.cfg.tcp.conn_wq_max = num()?,
            "tcp_accept_aliases" => o.cfg.tcp.accept_aliases = yes(),
            "force_rport" => sip_core::module::set_force_rport(yes()),
            // Kamailio core dset.c init_dst_set() / tm.c mod_init(): 1..30.
            "max_branches" => match num()? {
                n @ 1..=30 => sip_core::module::set_max_branches(n),
                n => return Err(format!("{}: max_branches = {n}: must be 1..30", p.at)),
            },
            "tcp_keepalive" if !yes() => o.cfg.tcp.keepalive = None,
            "tcp_keepidle" => o.cfg.tcp.keepalive = Some(Duration::from_secs(num()? as u64)),
            "debug" => {
                let l = v.parse::<i32>().map_err(|_| format!("{}: debug expects a number", p.at))?;
                sip_core::log::set_level(l.min(sip_core::log::L_DBG));
            }
            "alias" => {
                let host = v.trim_start_matches(|c: char| c.is_ascii_alphabetic()).trim_start_matches(':');
                let host = if v.contains(':') && v.split(':').next().is_some_and(|x| matches!(x, "udp" | "tcp" | "tls" | "ws" | "wss")) { host } else { v };
                sip_core::net::add_alias(host.split(':').next().unwrap_or(host));
            }
            // No equivalent: logging/process/memory knobs, or features that are
            // always on or configured elsewhere (TLS files, transports by listen).
            "log_stderror"
            | "log_facility"
            | "log_prefix"
            | "log_name"
            | "log_color"
            | "memdbg"
            | "memlog"
            | "mem_join"
            | "mem_safety"
            | "fork"
            | "mhomed"
            | "auto_aliases"
            | "dns"
            | "rev_dns"
            | "dns_try_ipv6"
            | "dns_cache_init"
            | "use_dns_cache"
            | "use_dns_failover"
            | "enable_tls"
            | "enable_sctp"
            | "disable_tcp"
            | "tcp_async"
            | "tcp_keepalive"
            | "tcp_keepintvl"
            | "tcp_keepcnt"
            | "tcp_rd_buf_size"
            | "tcp_wq_blk_size"
            | "tcp_send_timeout"
            | "tcp_source_ipv4"
            | "server_header"
            | "user_agent_header"
            | "server_signature"
            | "sip_warning"
            | "latency_cfg_log"
            | "latency_log"
            | "latency_limit_action"
            | "latency_limit_db"
            | "corelog"
            | "async_workers"
            | "port"
            | "mpath"
            | "loadpath"
            | "pv_buffer_size"
            | "pv_buffer_slots"
            | "max_while_loops"
            | "maxbuffer"
            | "phone2tel"
            | "stats_name_separator"
            | "tos"
            | "shm_mem_size"
            | "pkg_mem_size"
            | "socket_workers"
            | "udp_mtu"
            | "udp_mtu_try_proto"
            | "enable_tls_verify_client"
            | "xavp_via_params"
            | "xavp_via_fields"
            | "advertised_address"
            | "advertised_port"
            | "check_via"
            | "dst_blocklist_init"
            | "use_dst_blocklist"
            | "dst_blocklist_expire"
            | "cfgengine"
            | "flags"
            | "children_per_sock"
            | "tls_threads_mode"
            | "tls_max_connections" => ignored.push(name),
            // `group.name = value [desc "…"]`: a custom config variable.
            n if n.contains('.') => {
                let (val, desc) = sip_core::cfgvars::parse_decl(&p.value).map_err(|e| format!("{}: {}: {e}", p.at, p.name))?;
                sip_core::cfgvars::declare(&p.name, val, desc);
            }
            _ => sip_core::elog!("ferrosip: {}: warning: unknown core parameter {:?} (ignored)", p.at, p.name),
        }
    }
    if !ignored.is_empty() {
        ignored.sort();
        ignored.dedup();
        sip_core::elog!("ferrosip: note: core parameters without a ferrosip equivalent, ignored: {}", ignored.join(", "));
    }
    Ok(())
}
