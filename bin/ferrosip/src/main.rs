//! ferrosip — main: parse config, load modules, compile routes, start transports.
//! Mirrors Kamailio's main.c startup: cfg parse → `mod_init` → fixups → fork.

use signal_hook::consts::{SIGINT, SIGTERM};
use signal_hook::iterator::Signals;
use sip_core::sync::lock;
use std::fmt::Write as _;
mod compat;
mod config;
mod import;
mod lint;
mod reference;
mod testing;
use reference::*;
mod options;
use options::*;

#[cfg(feature = "mimalloc")]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

use sip_core::{Module, Outbound, Registry, corefns::CoreModule};
use sip_script::{Engine, Live};
use sip_transport::{Config, Listen, TcpOpts, TlsFiles};
use std::sync::Arc;
use std::time::{Duration, Instant};
use std::{env, fs, process};

/// Modules are linked in statically and looked up by name; `loadmodule`
/// selects which ones get initialised. (Kamailio dlopen()s .so files; in Rust
/// static linking is simpler and lets LTO inline module code into the core.)
fn module_by_name(name: &str) -> Option<Arc<dyn Module>> {
    Some(match name {
        "tm" => Arc::new(mod_txn::Tm::default()),
        "maxfwd" => Arc::new(mod_maxfwd::MaxFwd::default()),
        "usrloc" => Arc::new(mod_location::store::Usrloc::default()),
        "registrar" => Arc::new(mod_location::Registrar::default()),
        "auth" => Arc::new(mod_auth::Auth::default()),
        "auth_db" => Arc::new(mod_auth::AuthDb::default()),
        "auth_ephemeral" => Arc::new(mod_auth::AuthEphemeral::default()),
        "dialog" => Arc::new(mod_dialog::Dialog::default()),
        "dlgs" => Arc::new(mod_dialog::dlgs::Dlgs::default()),
        "b2bua" => Arc::new(mod_b2bua::B2bua::default()),
        other => {
            return mod_sip::module(other)
                .or_else(|| mod_routing::module(other))
                .or_else(|| mod_limits::module(other))
                .or_else(|| mod_media::module(other))
                .or_else(|| mod_carrier::module(other))
                .or_else(|| mod_presence::module(other))
                .or_else(|| mod_extra::module(other))
                .or_else(|| lua_module(other))
                .or_else(|| webui_module(other))
                .or_else(|| ai_module(other))
                .or_else(|| prometheus_module(other))
                .or_else(|| grpc_module(other))
                .or_else(|| mod_ims::module(other))
                .or_else(|| mod_async::module(other))
                .or_else(|| mod_ops::module(other))
                .or_else(|| compat::builtin_module(other));
        }
    })
}

#[cfg(feature = "webui")]
fn webui_module(name: &str) -> Option<Arc<dyn Module>> {
    (name == "webui").then(|| Arc::new(mod_webui::WebUi::default()) as Arc<dyn Module>)
}

#[cfg(not(feature = "webui"))]
fn webui_module(_name: &str) -> Option<Arc<dyn Module>> {
    None
}

#[cfg(feature = "prometheus")]
fn prometheus_module(name: &str) -> Option<Arc<dyn Module>> {
    (name == "prometheus").then(|| Arc::new(mod_prometheus::Prometheus::default()) as Arc<dyn Module>)
}

#[cfg(not(feature = "prometheus"))]
fn prometheus_module(_name: &str) -> Option<Arc<dyn Module>> {
    None
}

#[cfg(feature = "grpc")]
fn grpc_module(name: &str) -> Option<Arc<dyn Module>> {
    (name == "grpc").then(|| Arc::new(mod_grpc::Grpc::default()) as Arc<dyn Module>)
}

#[cfg(not(feature = "grpc"))]
fn grpc_module(_name: &str) -> Option<Arc<dyn Module>> {
    None
}

#[cfg(feature = "ai")]
fn ai_module(name: &str) -> Option<Arc<dyn Module>> {
    (name == "ai").then(|| Arc::new(mod_ai::Ai::default()) as Arc<dyn Module>)
}

#[cfg(not(feature = "ai"))]
fn ai_module(_name: &str) -> Option<Arc<dyn Module>> {
    None
}

#[cfg(feature = "lua")]
fn lua_module(name: &str) -> Option<Arc<dyn Module>> {
    mod_lua::module(name)
}

#[cfg(not(feature = "lua"))]
fn lua_module(_name: &str) -> Option<Arc<dyn Module>> {
    None
}

/// For a module that exists but was left out of this build: the cargo
/// feature that brings it back.
fn feature_for(name: &str) -> Option<&'static str> {
    match name {
        "app_lua" if cfg!(not(feature = "lua")) => Some("lua"),
        "webui" if cfg!(not(feature = "webui")) => Some("webui"),
        "ai" if cfg!(not(feature = "ai")) => Some("ai"),
        "prometheus" if cfg!(not(feature = "prometheus")) => Some("prometheus"),
        "grpc" if cfg!(not(feature = "grpc")) => Some("grpc"),
        "http_client" | "http_async_client" if cfg!(not(feature = "http")) => Some("http"),
        _ => None,
    }
}

/// The optional Cargo features this binary was built with (`--version`).
fn features() -> Vec<&'static str> {
    [
        ("db-sqlite", cfg!(feature = "db-sqlite")),
        ("db-mysql", cfg!(feature = "db-mysql")),
        ("db-postgres", cfg!(feature = "db-postgres")),
        ("lua", cfg!(feature = "lua")),
        ("http", cfg!(feature = "http")),
        ("webui", cfg!(feature = "webui")),
        ("ai", cfg!(feature = "ai")),
        ("prometheus", cfg!(feature = "prometheus")),
        ("grpc", cfg!(feature = "grpc")),
        ("mimalloc", cfg!(feature = "mimalloc")),
    ]
    .into_iter()
    .filter_map(|(name, on)| on.then_some(name))
    .collect()
}

const USAGE: &str = "usage: ferrosip [check] [options]
       ferrosip schema [--markdown] [MODULE…]
       ferrosip fmt [--check] FILE.fsr|DIR…
       ferrosip import KAMAILIO.cfg [-o DIR] [--define NAME]…   a .cfg → ferrosip.toml + routes/main.fsr
       ferrosip lint [--config ferrosip.toml] [-f ROUTING] [--fix] [-W|-A|-D LINT]   clippy-style suggestions (lint --help)
       ferrosip test [options] [TEST.fsr…] [--filter NAME]   run the routing's `test` blocks
  --config FILE           ferrosip.toml: listeners, TLS, modules and their parameters; routing in [routing] entry
  --overlay FILE          merged over --config (repeatable; e.g. envs/prod.toml)
  --set PATH=VALUE        one value over both (repeatable; e.g. modules.txn.fr_timer=10s)
  --explain               with check: print the effective configuration and where each value came from
  --lowered               with check: print the .cfg a .fsr routing entry compiles to
  -f FILE                 routing script (default etc/ferrosip.cfg, or [routing] entry)
  -c, check               check the configuration (parse, load modules, parameters, fixups) and exit
  -V, --version           print the version and the optional features this binary was built with
  --define NAME[=VALUE]   preprocessor define, as #!define (repeatable; Kamailio -A)
  -l PROTO:IP:PORT        listen socket, repeatable; PROTO = udp|tcp|tls|ws|wss
                          (default: udp:127.0.0.1:5060 tcp:127.0.0.1:5060)
  -a IP                   IP to advertise in Via (default: bind address)
  -n N                    UDP workers per UDP socket (children)
  --tcp-readers N         TCP/TLS reader threads (tcp_children)
  --tcp-max-conns N       tcp_max_connections (default 4096)
  --tcp-accept-iplimit N  tcp_accept_iplimit: inbound connections per source IP (default 1024, 0 = no limit)
  --tcp-lifetime SECS     tcp_connection_lifetime (default 120)
  --tcp-wq-max BYTES      tcp_conn_wq_max (default 262144)
  --tls-cert PEM          certificate chain for tls:/wss: listeners
  --tls-key PEM           private key for --tls-cert
  --tls-ca PEM            CA bundle to verify servers on outbound TLS (and clients, see below)
  --tls-verify-client     require + verify client certificates on tls:/wss: (mutual TLS)
  --tls-sni NAME=CERT,KEY extra certificate chosen by SNI server name (repeatable)
  --tls-profile FILE      per-listener [server:IP:PORT] / per-peer [client:IP:PORT] TLS settings (Kamailio tls.cfg syntax)
  --tls-session-cache N   TLS server session cache entries (0 = no resumption by session id)
  --tls-tickets           issue stateless TLS session tickets
  --tcp-connect-timeout S tcp_connect_timeout (default 10)
  --tcp-keepalive SECS    enable TCP keep-alive probes after SECS idle
  --tcp-accept-aliases    honour Via ;alias (RFC 5923) connection reuse
  --ws-origin ORIGIN      allowed browser Origin for ws:/wss: (repeatable; default any)
  --ws-deflate            accept permessage-deflate (RFC 7692) on ws:/wss:
  --rpc-socket PATH       JSON-RPC control socket for ferroctl (default /tmp/ferrosip-rpc.sock; \"none\" disables)
  --shutdown-timeout SECS on SIGTERM/SIGINT, wait up to SECS for transactions in flight (default 5)
  -A HOST                 alias: also treat HOST as \"myself\" (repeatable)
  --debug LEVEL           log level: alert|crit|err|warn|notice|info|debug or -5..3 (default info)";

/// `ferrosip test`.
#[derive(Default)]
struct Test {
    /// Running the tests (spawning one child per test).
    parent: bool,
    /// A child: run test N (1-based).
    run: Option<usize>,
    /// Test files besides the routing's own.
    files: Vec<std::path::PathBuf>,
    filter: Option<String>,
}

struct Opts {
    cfg_file: String,
    /// `-f` given (else the file comes from ferrosip.toml's `[routing] entry`).
    cfg_file_set: bool,
    /// `--config ferrosip.toml`, `--overlay`, `--set`.
    toml: Option<std::path::PathBuf>,
    overlays: Vec<std::path::PathBuf>,
    sets: Vec<String>,
    /// `check --explain`: print the effective configuration.
    explain: bool,
    /// `check --lowered`: print the `.cfg` a `.fsr` entry compiles to.
    lowered: bool,
    test: Test,
    cfg: Config,
    rpc_socket: String,
    shutdown_timeout: Duration,
    check: bool,
    /// `--define NAME[=VALUE]` for the preprocessor (Kamailio `-A`).
    defines: Vec<(String, String)>,
    /// Settings given on the command line: config-file core parameters
    /// don't override them.
    set: std::collections::HashSet<&'static str>,
}

/// The modules `module_by_name` resolves itself (before the crates').
const BIN_MODULES: &[&str] = &["tm", "maxfwd", "usrloc", "registrar", "auth", "auth_db", "auth_ephemeral", "dialog", "dlgs", "b2bua"];

/// Every module in this build (`ferrosip schema`, implicit loading, and a
/// test that each one has a schema).
fn all_modules() -> Vec<&'static str> {
    let mut v: Vec<&'static str> = BIN_MODULES.to_vec();
    for names in [
        mod_sip::NAMES,
        mod_routing::NAMES,
        mod_limits::NAMES,
        mod_media::NAMES,
        mod_carrier::NAMES,
        mod_presence::NAMES,
        mod_extra::NAMES,
        mod_ims::NAMES,
        mod_async::NAMES,
        mod_ops::NAMES,
    ] {
        v.extend_from_slice(names);
    }
    #[cfg(feature = "lua")]
    v.extend_from_slice(mod_lua::NAMES);
    #[cfg(feature = "webui")]
    v.push("webui");
    #[cfg(feature = "ai")]
    v.push("ai");
    #[cfg(feature = "prometheus")]
    v.push("prometheus");
    #[cfg(feature = "grpc")]
    v.push("grpc");
    // Names a feature left out of this build don't resolve.
    v.retain(|m| module_by_name(m).is_some());
    v
}

/// For the config loader: unknown module, no schema, or its parameters.
#[allow(clippy::option_option, reason = "three states: unknown module, no schema, parameters")]
fn schema_of(name: &str) -> Option<Option<Vec<sip_core::schema::ParamSpec>>> {
    module_by_name(name).map(|m| m.params())
}

fn errors(file: &std::path::Path, e: Vec<String>) -> String {
    let n = e.len();
    format!("{}: {n} problem{}:\n  {}", file.display(), if n == 1 { "" } else { "s" }, e.join("\n  "))
}

/// Which module provides each script function and pseudo-variable
/// (`ferrosip schema --functions`, committed as functions.txt).
static FUNCTIONS: &str = include_str!("functions.txt");

/// Placeholder values for modules that refuse to register without them,
/// so their functions can be indexed (never used to run anything).
const INDEX_PARAMS: &[(&str, &[(&str, &str)])] = &[
    ("auth_db", &[("db_url", "text:///nonexistent")]),
    ("auth_ephemeral", &[("secret", "index")]),
    ("dispatcher", &[("list_file", "/dev/null")]),
    ("rtpengine", &[("rtpengine_sock", "udp:127.0.0.1:2223")]),
    ("siptrace", &[("duplicate_uri", "sip:127.0.0.1:9060")]),
    ("xhttp", &[("listen", "127.0.0.1:0")]),
    ("webui", &[("listen", "127.0.0.1:0"), ("user", "index"), ("password_hash", "sha256:x:0000000000000000000000000000000000000000000000000000000000000000")]),
    ("prometheus", &[("listen", "127.0.0.1:0")]),
    ("dialog", &[("profiles_no_value", "calls"), ("profiles_with_value", "caller")]),
];

/// With ferrosip.toml, a module loads when the routing script uses one of
/// its functions or variables (a plain .cfg still needs `loadmodule`, as
/// in Kamailio).
fn implicit_modules(plan: Vec<config::ModLoad>, ast: &sip_script::Ast, fsr: bool) -> Result<Vec<config::ModLoad>, String> {
    let uses = sip_script::uses(ast);
    let mut extra: Vec<(String, String)> = Vec::new();
    // .fsr names its modules (events, tables, namespaced calls): load them
    // like the others, dependencies first. A .cfg's loadmodules are its own.
    if fsr {
        for m in ast.modules.iter().filter(|m| !plan.iter().any(|p| &p.name == *m)) {
            extra.push((m.clone(), "used by the routing".into()));
        }
    }
    let have: Vec<String> = plan.iter().map(|m| m.name.clone()).chain(ast.modules.iter().cloned()).collect();
    let wanted = uses.functions.iter().map(|f| ("fn", f, format!("{f}()"))).chain(uses.pvs.iter().map(|p| ("pv", p, format!("${p}"))));
    for (kind, name, shown) in wanted {
        // A module already loaded that provides it (ims_registrar_scscf's
        // save, not registrar's) is the one used.
        let all = providers(kind, name);
        if all.iter().any(|m| have.iter().any(|h| h == m) || extra.iter().any(|(x, _)| x == m)) {
            continue;
        }
        if let Some(&m) = all.first() {
            extra.push((m.to_string(), format!("loaded for {shown}")));
        }
    }
    if extra.is_empty() { Ok(plan) } else { config::add_modules(plan, &extra, &schema_of) }
}

/// The namespace a module's functions are in for `.fsr`: its ferrosip
/// name (`registrar` → `location`), else its own.
fn fsr_namespace(m: &str) -> &str {
    config::ALIASES.iter().find(|a| a.always.contains(&m) || a.optional.contains(&m)).map_or(m, |a| a.name)
}

/// Every function signature in this build, by namespace.
fn fsr_env(features: std::collections::BTreeMap<String, fsr::Feature>) -> fsr::Env {
    let mut env = fsr::Env { features, ..Default::default() };
    for m in all_modules() {
        if let Some(sigs) = module_by_name(m).and_then(|x| x.functions()) {
            env.add_from(m, fsr_namespace(m), sigs);
        }
    }
    env
}

/// Preprocess and parse the script (errors as `file:line`); a `.fsr`
/// entry is compiled to the same tree.
fn load_script(file: &str, defines: &[(String, String)], features: &Features) -> Result<(sip_script::preprocess::Preprocessed, sip_script::Ast), String> {
    if std::path::Path::new(file).extension().is_some_and(|ext| ext.eq_ignore_ascii_case("fsr")) {
        let mut env = fsr_env(features.clone());
        env.toml_tables.clone_from(&lock(&TOML_TABLES));
        let extra = TEST_FILES.get();
        env.tests = extra.is_some();
        let out = fsr::compile_with(std::path::Path::new(file), extra.map_or(&[], Vec::as_slice), &env).map_err(|e| {
            let n = e.0.len();
            format!("{n} error{} in the routing:\n{e}", if n == 1 { "" } else { "s" })
        })?;
        let _ = TESTS.set(out.tests);
        return Ok((sip_script::preprocess::Preprocessed::plain(file), out.ast));
    }
    let pp = sip_script::preprocess::preprocess_file(file, defines)?;
    let ast = sip_script::parse(&pp.text).map_err(|e| pp.locate_error(&e))?;
    Ok((pp, ast))
}

type Features = std::collections::BTreeMap<String, fsr::Feature>;

/// Tables ferrosip.toml declares: a `.fsr` `shared table` of that name uses
/// it rather than declaring another.
static TOML_TABLES: std::sync::Mutex<std::collections::BTreeSet<String>> = std::sync::Mutex::new(std::collections::BTreeSet::new());

/// Set when testing: compile the `test` blocks, from these extra files too.
static TEST_FILES: std::sync::OnceLock<Vec<std::path::PathBuf>> = std::sync::OnceLock::new();
/// The tests the routing defines (with `TEST_FILES`).
static TESTS: std::sync::OnceLock<Vec<fsr::TestDef>> = std::sync::OnceLock::new();

/// `ferrosip test`: one child process per test (modules keep process-wide
/// state), each the same command line with `--run-test N`.
fn run_tests(cfg_file: &str, test: &Test) -> Result<(), String> {
    if !std::path::Path::new(cfg_file).extension().is_some_and(|ext| ext.eq_ignore_ascii_case("fsr")) {
        return Err(format!("ferrosip test: {cfg_file} is not a .fsr routing (tests are `test` blocks in .fsr files)"));
    }
    let tests = TESTS.get().cloned().unwrap_or_default();
    let picked: Vec<(usize, &fsr::TestDef)> =
        (1..).zip(tests.iter()).filter(|(_, t)| test.filter.as_ref().is_none_or(|f| t.name.contains(f.as_str()))).collect();
    if picked.is_empty() {
        return Err(if tests.is_empty() { "no `test \"…\" { … }` blocks found".into() } else { "no test matches --filter".into() });
    }
    // The command line, minus `test`, its files and --filter.
    let mut args: Vec<String> = Vec::new();
    let mut it = env::args().skip(1).peekable();
    if it.peek().is_some_and(|a| a == "test") {
        it.next();
    }
    while let Some(a) = it.next() {
        match a.as_str() {
            "--filter" => {
                it.next();
            }
            f if !f.starts_with('-') && test.files.iter().any(|p| p.as_os_str() == f) => {}
            _ => args.push(a),
        }
    }
    for f in &test.files {
        args.extend(["--test-file".into(), f.display().to_string()]);
    }
    let exe = env::current_exe().map_err(|e| e.to_string())?;
    let (mut passed, mut failed): (usize, usize) = (0, 0);
    let start = Instant::now();
    for (n, t) in &picked {
        let t0 = Instant::now();
        let out = process::Command::new(&exe).args(&args).args(["--run-test", &n.to_string()]).output().map_err(|e| e.to_string())?;
        let stdout = String::from_utf8_lossy(&out.stdout);
        let ms = t0.elapsed().as_millis();
        if out.status.success() {
            passed = passed.saturating_add(1);
            println!("ok    {} ({ms} ms)", t.name);
        } else {
            failed = failed.saturating_add(1);
            println!("FAIL  {}  ({})", t.name, t.at);
            for l in stdout.lines() {
                println!("      {l}");
            }
            if stdout.trim().is_empty() {
                let err = String::from_utf8_lossy(&out.stderr);
                for l in err.lines().rev().take(8).collect::<Vec<_>>().into_iter().rev() {
                    println!("      {l}");
                }
            }
        }
    }
    println!("\n{passed} passed, {failed} failed ({} ms)", start.elapsed().as_millis());
    if failed > 0 { Err(format!("{failed} test(s) failed")) } else { Ok(()) }
}

/// `ferrosip fmt [--check] PATH…`: format `.fsr` files in place
/// (directories: every `.fsr` under them). `--check` only lists the files
/// that would change, and fails if there are any.
fn fmt_fsr(args: &[String]) -> Result<(), String> {
    fn walk(p: &std::path::Path, out: &mut Vec<std::path::PathBuf>) -> Result<(), String> {
        if p.is_dir() {
            let mut entries: Vec<_> =
                std::fs::read_dir(p).map_err(|e| format!("{}: {e}", p.display()))?.filter_map(std::result::Result::ok).map(|e| e.path()).collect();
            entries.sort();
            for e in entries {
                walk(&e, out)?;
            }
        } else if p.extension().is_some_and(|x| x == "fsr") {
            out.push(p.to_path_buf());
        }
        Ok(())
    }
    let check = args.iter().any(|a| a == "--check");
    let paths: Vec<&String> = args.iter().filter(|a| !a.starts_with("--")).collect();
    if paths.is_empty() {
        return Err("usage: ferrosip fmt [--check] FILE.fsr|DIR…".into());
    }
    let mut files = Vec::new();
    for p in paths {
        let p = std::path::Path::new(p);
        if !p.exists() {
            return Err(format!("{}: no such file or directory", p.display()));
        }
        walk(p, &mut files)?;
    }
    let (mut changed, mut errs) = (Vec::new(), Vec::new());
    for f in files {
        let name = f.display().to_string();
        let src = std::fs::read_to_string(&f).map_err(|e| format!("{name}: {e}"))?;
        match fsr::parse(&src) {
            Err(e) => errs.push(fsr::render_error(&name, &src, e.span, &e.msg)),
            Ok(file) => {
                let out = fsr::fmt::format(&file);
                if out != src {
                    if !check {
                        std::fs::write(&f, &out).map_err(|e| format!("{name}: {e}"))?;
                    }
                    changed.push(name);
                }
            }
        }
    }
    for c in &changed {
        println!("{}{c}", if check { "would format " } else { "formatted " });
    }
    if !errs.is_empty() {
        return Err(errs.join("\n"));
    }
    if check && !changed.is_empty() {
        return Err(format!("{} file(s) need formatting", changed.len()));
    }
    Ok(())
}

/// What `cfg.reload` must not change: modules and their parameters.
fn signature(ast: &sip_script::Ast) -> Vec<String> {
    let mut v: Vec<String> = ast.modules.iter().map(|m| format!("loadmodule {m:?}")).collect();
    v.extend(ast.modparams.iter().map(|p| format!("modparam({:?}, {:?}, {:?})", p.module, p.name, p.value)));
    v
}

fn run() -> Result<(), String> {
    let args: Vec<String> = env::args().skip(1).collect();
    // After a subcommand: its own arguments.
    let rest = args.get(1..).unwrap_or_default();
    if args.first().is_some_and(|a| a == "schema") {
        return print_schema(rest);
    }
    if args.first().is_some_and(|a| a == "fmt") {
        return fmt_fsr(rest);
    }
    if args.first().is_some_and(|a| a == "import") {
        let code = import::main(rest)?;
        process::exit(code);
    }
    if args.first().is_some_and(|a| a == "lint") {
        let code = lint::main(rest)?;
        process::exit(code);
    }
    let mut o = opts()?;
    let toml = apply_toml(&mut o)?;
    let features = toml.as_ref().map_or_default(|(l, _)| config::features(l));
    if let Some((l, _)) = &toml {
        *lock(&TOML_TABLES) = config::htables(l);
    }
    if o.test.parent || o.test.run.is_some() {
        let _ = TEST_FILES.set(o.test.files.clone());
    }
    let (pp, ast) = load_script(&o.cfg_file, &o.defines, &features)?;
    if o.test.parent {
        return run_tests(&o.cfg_file, &o.test);
    }
    apply_core(&pp.core, &mut o)?;
    if o.cfg.listen.is_empty() {
        o.cfg.listen = vec![Listen::parse("udp:127.0.0.1:5060")?, Listen::parse("tcp:127.0.0.1:5060")?];
    }
    // modparam("tls", …) → TLS settings (before the transports start).
    let tls_params: Vec<(String, String)> = ast
        .modparams
        .iter()
        .filter(|p| p.module == "tls")
        .filter_map(|p| match &p.value {
            sip_script::RawArg::Str(s) => Some((p.name.clone(), s.clone())),
            sip_script::RawArg::Int(i) => Some((p.name.clone(), i.to_string())),
            sip_script::RawArg::Pv(_) => None,
        })
        .collect();
    compat::tls_settings(&tls_params, &mut o.cfg.tls);
    let Opts { cfg_file, cfg, rpc_socket, shutdown_timeout, check, defines, explain, lowered, test, toml: toml_file, overlays, sets, .. } = o;
    let toml_inputs = toml_file.map(|f| (f, overlays, sets));
    // A check opens no databases (like `kamailio -c`); nor do tests.
    sip_db::set_check_only(check || test.run.is_some());
    let (layered, mut plan) = match toml {
        Some((l, m)) => (Some(l), m),
        None => (None, Vec::new()),
    };
    // A .fsr names the modules it uses (with or without ferrosip.toml):
    // they load with their dependencies (registrar after usrloc). A .cfg
    // without ferrosip.toml loads exactly its own `loadmodule`s.
    if layered.is_some() || std::path::Path::new(&cfg_file).extension().is_some_and(|ext| ext.eq_ignore_ascii_case("fsr")) {
        plan = implicit_modules(plan, &ast, std::path::Path::new(&cfg_file).extension().is_some_and(|ext| ext.eq_ignore_ascii_case("fsr")))?;
    }
    let toml_inputs = toml_inputs.filter(|_| layered.is_some());

    let mut reg = Registry::default();
    reg.load(Arc::new(CoreModule))?;
    // ferrosip.toml's modules (dependency order), then the script's own
    // `loadmodule`s (script order).
    let mut order: Vec<String> = plan.iter().map(|m| m.name.clone()).collect();
    for m in &ast.modules {
        if !order.contains(m) {
            order.push(m.clone());
        }
    }
    // Kamailio allows `modparam("nathelper|registrar", …)`: the parameter
    // goes to each listed module that is loaded (at least one must be).
    let targets = |pm: &str, m: &str| pm.split('|').any(|n| n == m);
    if let Some(p) = ast.modparams.iter().find(|p| !order.iter().any(|m| targets(&p.module, m))) {
        return Err(format!("{}: modparam for module {:?} which is not loaded", pp.locate(p.line), p.module));
    }
    // Same order as Kamailio: modparams are applied, then mod_init runs, in
    // load order (so registrar must come after usrloc).
    for m in &order {
        let module = module_by_name(m).ok_or_else(|| match feature_for(m) {
            Some(f) => format!("module {m:?} was left out of this build (cargo feature `{f}`)"),
            None => format!("unknown module {m:?}"),
        })?;
        if let Some(pl) = plan.iter().find(|x| &x.name == m) {
            for (k, args, src, _) in &pl.params {
                // Parameters that add (tables, timers) take values from both.
                let adds = matches!((m.as_str(), k.as_str()), ("htable", "htable") | ("rtimer", "timer" | "exec"));
                if let Some(c) = ast.modparams.iter().find(|p| targets(&p.module, m) && p.name == *k).filter(|_| !adds) {
                    return Err(format!("{m} parameter {k:?} is set twice, in {src} and at {}: keep one", pp.locate(c.line)));
                }
                for a in args {
                    module.set_param(k, a).map_err(|e| format!("{src}: [modules] {m}.{k}: {e}"))?;
                }
            }
        }
        for p in ast.modparams.iter().filter(|p| targets(&p.module, m)) {
            let value = match &p.value {
                sip_script::RawArg::Str(s) => sip_core::Arg::Str(s.clone()),
                sip_script::RawArg::Int(i) => sip_core::Arg::Int(*i),
                sip_script::RawArg::Pv(v) => return Err(format!("{}: modparam values can't be variables ({v})", pp.locate(p.line))),
            };
            if let Err(e) = module.set_param(&p.name, &value) {
                if !compat::no_effect(m, &p.name) {
                    return Err(format!("{}: {e}", pp.locate(p.line)));
                }
                sip_core::module::param_no_effect(m, &p.name);
            }
        }
        reg.load(module).map_err(|e| format!("{cfg_file}: {m}: {e}"))?;
    }
    // A test: its functions, and the mocks it asks for.
    let harness = match test.run {
        Some(n) => {
            let t = TESTS.get().and_then(|t| t.get(n.checked_sub(1)?)).ok_or(format!("--run-test {n}: no such test"))?;
            let h = testing::Harness::new();
            testing::register(&mut reg, &h, &t.mocks).map_err(|e| format!("{}: {e}", t.at))?;
            Some((h, t.route.clone()))
        }
        None => None,
    };
    // All fixups run here; any config error aborts before we bind a socket.
    reg.check()?;
    let reg = Arc::new(reg);
    let engine = Live::new(Engine::compile(&ast, reg.clone()).map_err(|e| pp.locate_error(&e))?);
    if let Some((h, route)) = harness {
        engine.install();
        h.set_handler(engine.clone());
        // Timers and workers start as in a real run; servers that only take
        // inbound connections don't (a test opens no sockets, so a port in
        // use elsewhere can't fail it).
        let servers = ["prometheus", "webui", "evapi", "xhttp", "grpc"];
        for m in reg.modules.iter().filter(|m| !servers.contains(&m.name())) {
            m.clone().spawn(h.net.clone() as Arc<dyn Outbound>).map_err(|e| format!("{}: {e}", m.name()))?;
        }
        if reg.hub.run_route_with(&route, &*h.net, None, |_| {}).is_none() {
            return Err(format!("route[{route}] did not run"));
        }
        let (asserts, failures) = h.result();
        for f in &failures {
            println!("{f}");
        }
        if failures.is_empty() {
            sip_core::elog!("ferrosip: test passed ({asserts} assert(s))");
            process::exit(0);
        }
        process::exit(1);
    }
    if check {
        // Kamailio `-c`: everything up to (not including) binding sockets.
        // The TLS files are read, as startup would: missing ones fail a
        // ferrosip.toml check, and are a warning for a Kamailio .cfg (whose
        // tls.cfg usually names paths of the machine it runs on) and for
        // the check `ferrosip import` runs on what it wrote.
        if let Err(e) = sip_transport::load_tls(&cfg) {
            if toml_inputs.is_some() && std::env::var_os("FERROSIP_IMPORT_CHECK").is_none() {
                return Err(e);
            }
            sip_core::elog!("ferrosip: warning: {e} (startup would fail)");
        }
        if explain && let Some(l) = &layered {
            print!("{}", config::explain(l, &plan, &schema_of));
            let extra: Vec<&String> = ast.modules.iter().filter(|m| !plan.iter().any(|p| &p.name == *m)).collect();
            if !extra.is_empty() {
                println!("# Loaded by {cfg_file}: {}", extra.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(", "));
            }
        }
        if lowered {
            if !std::path::Path::new(&cfg_file).extension().is_some_and(|ext| ext.eq_ignore_ascii_case("fsr")) {
                return Err(format!("--lowered: {cfg_file} is not a .fsr file"));
            }
            print!("{}", fsr::print::to_cfg(&ast));
        }
        sip_core::elog!("ferrosip: {cfg_file}: config OK");
        return Ok(());
    }
    engine.install(); // failure_route / onreply_route callable from tm
    // cfg.reload: re-parse the script and swap in new routes (modules and
    // their parameters must be unchanged — they were applied at startup).
    let (live, file, sig) = (engine.clone(), cfg_file.clone(), signature(&ast));
    // With ferrosip.toml it also re-reads the file(s): parameters marked
    // reloadable are set on the running modules, the rest is reported as
    // needing a restart (and keeps its running value).
    let running = layered.as_ref().map(|l| Arc::new(std::sync::Mutex::new(config::Running::of(l, &plan))));
    let live_reg = reg.clone();
    reg.rpc.add("cfg.reload", "Reload routes, and the reloadable ferrosip.toml parameters", move |_| {
        let toml = match &toml_inputs {
            Some((f, overlays, sets)) => {
                let l = config::load(f, overlays, sets)?;
                let (s, m) = (config::settings(&l), config::modules(&l, &schema_of));
                match (s, m) {
                    (Ok(_), Ok(m)) => Some((l, m)),
                    (s, m) => return Err(errors(f, s.err().unwrap_or_default().into_iter().chain(m.err().unwrap_or_default()).collect())),
                }
            }
            None => None,
        };
        let features = toml.as_ref().map_or_default(|(l, _)| config::features(l));
        let (pp, new) = load_script(&file, &defines, &features)?;
        let now = signature(&new);
        if now != sig {
            let diff: Vec<String> = now
                .iter()
                .filter(|x| !sig.contains(x))
                .map(|x| format!("+ {x}"))
                .chain(sig.iter().filter(|x| !now.contains(x)).map(|x| format!("- {x}")))
                .collect();
            return Err(format!("loadmodule/modparam changed, restart needed: {}", diff.join("; ")));
        }
        let plan = match toml {
            Some((l, m)) => Some((l, implicit_modules(m, &new, std::path::Path::new(&file).extension().is_some_and(|ext| ext.eq_ignore_ascii_case("fsr")))?)),
            None => None,
        };
        // Routes first: if they don't compile, nothing changes.
        let r = live.reload(&new).map_err(|e| pp.locate_error(&e))?;
        let (Some((l, mods)), Some(running)) = (plan, &running) else {
            sip_core::log::log(sip_core::log::L_INFO, &format!("cfg.reload: {file} reloaded"));
            return Ok(r);
        };
        let mut run = lock(running);
        let diff = config::reload_diff(&run, &l, &mods, &schema_of);
        let (mut applied, mut restart) = (Vec::new(), diff.restart);
        for (m, k, args, shown) in diff.apply {
            let Some(module) = live_reg.modules.iter().find(|x| x.name() == m) else { continue };
            match args.iter().try_for_each(|a| module.set_param(&k, a)) {
                Ok(()) => {
                    applied.push(format!("{m}.{k} = {shown}"));
                    run.mods
                        .entry(m)
                        .or_default()
                        .insert(k, args.iter().map(|a| a.str().map_or_else(|_| a.int().map_or_default(|i| i.to_string()), |s| format!("{s:?}"))).collect());
                }
                Err(e) => restart.push(format!("{m}.{k} (not applied: {e})")),
            }
        }
        sip_core::log::log(
            sip_core::log::L_INFO,
            &format!(
                "cfg.reload: routes reloaded; applied: {}; needs restart: {}",
                if applied.is_empty() { "nothing".into() } else { applied.join(", ") },
                if restart.is_empty() { "nothing".into() } else { restart.join(", ") }
            ),
        );
        Ok(sip_core::serde_json::json!({"routes": r, "applied": applied, "needs_restart": restart}))
    });
    if rpc_socket != "none" {
        reg.rpc.serve_unix(&rpc_socket).map_err(|e| format!("rpc socket {rpc_socket}: {e}"))?;
    }

    // Registered before the transports start, so a signal during startup is
    // handled the same way.
    let mut signals = Signals::new([SIGTERM, SIGINT]).map_err(|e| format!("signal handlers: {e}"))?;
    let (net, _handles) = sip_transport::start(&cfg, engine.clone())?;
    for m in &reg.modules {
        m.clone().spawn(net.clone() as Arc<dyn Outbound>).map_err(|e| format!("{}: {e}", m.name()))?;
    }
    let mut listeners = Vec::new();
    for l in &cfg.listen {
        let workers = match l.proto {
            sip_core::Proto::Udp => format!("{} workers", cfg.udp_workers),
            _ => format!("{} readers", cfg.tcp.readers),
        };
        sip_core::elog!("ferrosip: listening on {}:{} ({workers})", l.proto.via_name().to_lowercase(), l.addr);
        listeners.push(sip_core::serde_json::json!({"proto": l.proto.via_name().to_lowercase(), "addr": l.addr.to_string(), "workers": workers}));
    }
    register_info_rpcs(&reg, &net, &cfg_file, listeners);
    // Transport and module threads run until the process exits; a panic in
    // one of them aborts (sip_core::panic). The main thread waits for a signal.
    let sig = signals.forever().next().unwrap_or(SIGTERM);
    graceful_shutdown(sig, signals, &reg, &net, shutdown_timeout, &rpc_socket);
    Ok(())
}

/// `core.info` (process, script, listeners, modules) and `core.connections`
/// (open TCP/TLS/WS connections): read-only views for ferroctl and the web UI.
fn register_info_rpcs(reg: &Registry, net: &Arc<sip_transport::Net>, cfg_file: &str, listeners: Vec<sip_core::serde_json::Value>) {
    use sip_core::serde_json::json;
    let modules: Vec<String> = reg.modules.iter().map(|m| m.name().to_string()).collect();
    let cfg_path = std::fs::canonicalize(cfg_file).map_or_else(|_| cfg_file.to_string(), |p| p.display().to_string());
    let started = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
    reg.rpc.add("core.info", "Process, script, listeners and modules", move |_| {
        // VmRSS / Threads from /proc (Linux); absent elsewhere.
        let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
        let field = |name: &str| -> Option<u64> { status.lines().find_map(|l| l.strip_prefix(name)).and_then(|v| v.split_whitespace().next()?.parse().ok()) };
        Ok(json!({
            "version": env!("CARGO_PKG_VERSION"),
            "pid": process::id(),
            "started": started,
            "rss_kb": field("VmRSS:"),
            "threads": field("Threads:"),
            "config": cfg_path,
            "listeners": listeners,
            "modules": modules,
            "log_level": sip_core::log::level(),
        }))
    });
    let net = net.clone();
    reg.rpc.add("core.connections", "Open TCP/TLS/WS connections", move |_| {
        let tcp = net.tcp();
        let (max, iplimit, lifetime) = tcp.limits();
        let conns: Vec<sip_core::serde_json::Value> = tcp
            .connections()
            .into_iter()
            .map(|c| {
                json!({
                    "id": c.id,
                    "proto": c.proto.via_name().to_lowercase(),
                    "peer": c.peer.to_string(),
                    "local": c.local.map(|a| a.to_string()),
                    "direction": if c.outbound { "out" } else { "in" },
                    "established": c.established,
                    "age_s": c.age_ms / 1000,
                    "idle_s": c.idle_ms / 1000,
                    "aliases": c.aliases.iter().map(std::string::ToString::to_string).collect::<Vec<_>>(),
                    "tls_version": c.tls_version,
                    "sni": c.sni,
                })
            })
            .collect();
        Ok(json!({
            "active": tcp.active_connections(),
            "max_connections": max,
            "accept_iplimit": iplimit,
            "lifetime_s": lifetime.as_secs(),
            "connections": conns,
        }))
    });
}

/// When a graceful shutdown stops waiting; `None`: a timeout too long to
/// represent (`--shutdown-timeout 18446744073709551615`) waits for as long as
/// work is in flight, instead of panicking on the overflow.
fn shutdown_deadline(timeout: Duration) -> Option<Instant> {
    Instant::now().checked_add(timeout)
}

/// SIGTERM/SIGINT: stop taking new work (new connections refused, initial
/// requests answered 503), let transactions in flight finish for up to
/// `timeout`, persist module state, close connections (TLS `close_notify`),
/// remove the control socket and exit 0. A second signal exits at once.
fn graceful_shutdown(sig: i32, mut signals: Signals, reg: &Registry, net: &sip_transport::Net, timeout: Duration, rpc_socket: &str) {
    let busy = || reg.modules.iter().map(|m| m.busy()).sum::<usize>();
    sip_core::elog!("ferrosip: signal {sig}: shutting down, {} transaction(s) in flight (waiting up to {}s)", busy(), timeout.as_secs());
    sip_core::shutdown::begin();
    std::thread::spawn(move || {
        if let Some(s) = signals.forever().next() {
            sip_core::elog!("ferrosip: signal {s} again: exiting now");
            process::exit(1);
        }
    });
    let deadline = shutdown_deadline(timeout);
    let mut left = busy();
    while left > 0 && deadline.is_none_or(|d| Instant::now() < d) {
        std::thread::sleep(Duration::from_millis(50));
        left = busy();
    }
    for m in &reg.modules {
        if sip_core::panic::catch(|| m.shutdown()).is_err() {
            sip_core::elog!("ferrosip: module {} failed to shut down cleanly", m.name());
        }
    }
    net.tcp().close_all();
    if rpc_socket != "none" {
        let _ = fs::remove_file(rpc_socket);
    }
    match left {
        0 => sip_core::elog!("ferrosip: stopped"),
        n => sip_core::elog!("ferrosip: stopped with {n} transaction(s) unfinished after {}s", timeout.as_secs()),
    }
    process::exit(0);
}

fn main() {
    // Panics outside a recoverable section (per message, RPC call, route
    // callback) abort instead of leaving the server half-running.
    sip_core::panic::install_hook();
    if let Err(e) = run() {
        sip_core::elog!("ferrosip: {e}");
        process::exit(1);
    }
}

#[cfg(test)]
mod tests;
