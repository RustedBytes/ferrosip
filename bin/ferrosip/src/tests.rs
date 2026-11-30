#[test]
fn huge_shutdown_timeout_does_not_overflow() {
    // Instant + Duration would overflow on SIGTERM with this timeout.
    assert_eq!(super::shutdown_deadline(std::time::Duration::from_secs(u64::MAX)), None);
    assert!(super::shutdown_deadline(std::time::Duration::from_secs(5)).is_some());
}

use super::*;
use sip_core::schema::{self, Ty, Value};

/// A value of the right type for `ty`, for probing `set_param`.
fn sample(ty: &Ty) -> Value {
    match ty {
        Ty::Str => Value::Str("x".into()),
        Ty::Int { min, max } => Value::Int((*min).max(0).min(*max)),
        Ty::Bool => Value::Bool(true),
        Ty::Duration(_) => Value::Str("2s".into()),
        Ty::Enum(v) => Value::Str(v[0].0.into()),
        Ty::List(t) => Value::List(vec![sample(t)]),
    }
}

#[test]
fn every_module_has_a_schema() {
    let missing: Vec<&str> = all_modules().into_iter().filter(|m| schema_of(m).flatten().is_none()).collect();
    assert!(missing.is_empty(), "{} module(s) without a schema: {}", missing.len(), missing.join(" "));
}

#[test]
fn schemas_match_the_modules() {
    for m in all_modules() {
        let Some(params) = schema_of(m).flatten() else { continue };
        let mut seen = std::collections::HashSet::new();
        for p in &params {
            assert!(seen.insert(p.name), "{m}.{}: declared twice", p.name);
            // The module knows the parameter (other errors are about the sample value).
            for a in schema::convert(p, &sample(&p.ty)).unwrap() {
                if let Err(e) = module_by_name(m).unwrap().set_param(p.name, &a) {
                    assert!(!(e.contains("unknown") && e.contains("parameter")), "{m}.{}: the module doesn't know it: {e}", p.name);
                }
            }
            // A default written as a value is a valid value.
            let typed = matches!(p.ty, Ty::Duration(_) | Ty::Bool | Ty::Enum(_)) || (matches!(p.ty, Ty::Int { .. }) && p.default.parse::<i64>().is_ok());
            if typed && !p.default.is_empty() {
                let v = match p.default.parse::<i64>() {
                    Ok(i) => Value::Int(i),
                    Err(_) => Value::Str(p.default.into()),
                };
                let args = schema::convert(p, &v).unwrap_or_else(|e| panic!("{m}.{} default {:?}: {e}", p.name, p.default));
                for a in args {
                    module_by_name(m).unwrap().set_param(p.name, &a).unwrap_or_else(|e| panic!("{m}.{} = default: {e}", p.name));
                }
            }
        }
    }
}

/// A sample `.fsr` value for an argument.
fn fsr_sample(p: &sip_core::sig::Param) -> String {
    use sip_core::sig::ArgTy;
    if !p.eg.is_empty() {
        return p.eg.to_string();
    }
    match p.ty {
        ArgTy::Str | ArgTy::Any => "\"x\"".into(),
        ArgTy::Int => "1".into(),
        ArgTy::Bool => "true".into(),
        ArgTy::Duration(_) => "2s".into(),
        ArgTy::Uri => "\"sip:alice@example.com\"".into(),
        ArgTy::Flag => "F".into(),
        ArgTy::Var => "v".into(),
        ArgTy::Enum(v) => format!("\"{}\"", v[0]),
    }
}

/// Every signature names a function its module exports, and a sample
/// call (all arguments, and only the required ones) lowers to
/// something the function's own fixup accepts.
#[test]
fn signatures_match_the_functions() {
    sip_db::set_check_only(true);
    let mut problems = Vec::new();
    for m in all_modules() {
        let Some(sigs) = module_by_name(m).and_then(|x| x.functions()) else { continue };
        let mut reg = Registry::default();
        reg.load(Arc::new(CoreModule)).unwrap();
        let mut chain = Vec::new();
        dep_chain(m, &mut chain);
        for d in chain {
            reg.load(index_module(d).unwrap()).unwrap();
        }
        reg.load(index_module(m).unwrap()).unwrap();
        let reg = Arc::new(reg);
        let mut seen = std::collections::HashSet::new();
        for s in &sigs {
            if !seen.insert((s.name, s.fsr)) {
                problems.push(format!("{m}: {} ({}) declared twice", s.name, s.fsr));
            }
            if !reg.exports().any(|(n, _)| n == s.name) {
                problems.push(format!("{m}: {}: no such function in the module", s.name));
                continue;
            }
            if s.fsr.is_empty() {
                continue;
            }
            let ns = s.ns.unwrap_or(fsr_namespace(m));
            let mut env = fsr::Env::default();
            env.add(fsr_namespace(m), [sip_core::sig::FnSig { allowed: sip_core::sig::ctx::ANY, ..*s }]);
            let required = s.params.iter().take_while(|p| !p.optional).count();
            for n in [s.params.len(), required] {
                let args: Vec<String> = s.params[..n].iter().map(fsr_sample).collect();
                let call = format!("{ns}.{}({})", s.fsr, args.join(", "));
                let call = if matches!(s.ret, sip_core::sig::Ret::Await(_)) { format!("let r = await {call}") } else { call };
                let src = format!("import {ns}\nflag F\nroute main(msg: Request) {{\n    {call}\n}}\n");
                let ast = match fsr::compile_source("sig.fsr", &src, &env) {
                    Ok(o) => o.ast,
                    Err(e) => {
                        problems.push(format!("{m}: {ns}.{}: {e}", s.fsr));
                        continue;
                    }
                };
                if let Err(e) = Engine::compile(&ast, reg.clone()) {
                    problems.push(format!("{m}: {ns}.{}({}) → {}: {e}", s.fsr, args.join(", "), fsr::print::to_cfg(&ast).lines().nth(3).unwrap_or("").trim()));
                }
            }
        }
    }
    assert!(problems.is_empty(), "{} problem(s):\n{}", problems.len(), problems.join("\n"));
}

/// Every exported function (functions.txt) has a signature in its
/// module, offered to `.fsr` or `hidden` with a reason.
#[test]
fn every_function_has_a_signature() {
    let mut missing: std::collections::BTreeMap<&str, Vec<&str>> = std::collections::BTreeMap::default();
    for l in FUNCTIONS.lines() {
        let mut w = l.split_whitespace();
        let (Some("fn"), Some(f), Some(m)) = (w.next(), w.next(), w.next()) else { continue };
        let Some(module) = module_by_name(m) else { continue };
        if !module.functions().unwrap_or_default().iter().any(|s| s.name == f) {
            missing.entry(m).or_default().push(f);
        }
    }
    let n: usize = missing.values().map(Vec::len).sum();
    let list: Vec<String> = missing.iter().map(|(m, fs)| format!("{m}: {}", fs.join(" "))).collect();
    assert!(missing.is_empty(), "{n} function(s) without a signature:\n{}", list.join("\n"));
}

#[test]
fn aliases_and_deps_name_real_modules() {
    for a in config::ALIASES {
        for m in a.always.iter().chain(a.optional) {
            assert!(module_by_name(m).is_some() || feature_for(m).is_some(), "alias {} → unknown module {m}", a.name);
        }
    }
    for (m, ds) in config::DEPS {
        for x in std::iter::once(m).chain(ds.iter()) {
            assert!(module_by_name(x).is_some() || feature_for(x).is_some(), "DEPS names unknown module {x}");
        }
    }
}
#[test]
fn dep_chain_is_deepest_first() {
    let chain = |m: &str| {
        let mut out = Vec::new();
        dep_chain(m, &mut out);
        out
    };
    assert_eq!(chain("pua_dialoginfo"), ["tm", "pua", "dialog"]);
    assert_eq!(chain("ims_registrar_scscf"), ["ims_usrloc_scscf", "cdp", "tm"]);
    assert_eq!(chain("rls"), ["tm", "presence"]);
    assert!(chain("sl").is_empty());
}

/// The modules a script's functions and variables load (with
/// ferrosip.toml), dependencies first.
fn implicit(src: &str, fsr: bool) -> Vec<(String, String)> {
    let ast = sip_script::parse(src).unwrap();
    implicit_modules(Vec::new(), &ast, fsr).unwrap().into_iter().map(|m| (m.name, m.why)).collect()
}

#[test]
fn functions_and_variables_load_their_modules() {
    let got = implicit("request_route { sl_send_reply(\"404\", \"x\"); $sht(t=>k) = 1; t_relay(); }", false);
    let names: Vec<&str> = got.iter().map(|(n, _)| n.as_str()).collect();
    assert!(names.contains(&"sl") && names.contains(&"htable") && names.contains(&"tm"), "{got:?}");
    let why = |m: &str| got.iter().find(|(n, _)| n == m).map_or_default(|(_, w)| w.as_str());
    assert_eq!(why("sl"), "loaded for sl_send_reply()");
    assert_eq!(why("htable"), "loaded for $sht");
    // registrar's lookup() needs usrloc, loaded before it.
    let got = implicit("request_route { if (lookup(\"location\")) { exit; } }", false);
    let names: Vec<&str> = got.iter().map(|(n, _)| n.as_str()).collect();
    let pos = |m: &str| names.iter().position(|n| *n == m);
    assert!(pos("usrloc").is_some() && pos("usrloc") < pos("registrar"), "{names:?}");
    assert!(implicit("request_route { exit; }", false).is_empty());
}

#[test]
fn a_loaded_module_that_provides_a_function_is_the_one_used() {
    // ims_registrar_scscf has its own save(): registrar is not added.
    let got = implicit("loadmodule \"ims_registrar_scscf\"\nrequest_route { save(\"location\"); }", false);
    assert!(!got.iter().any(|(n, _)| n == "registrar"), "{got:?}");
    // A .cfg's loadmodules are its own; an .fsr's are loaded like the others.
    assert!(implicit("loadmodule \"sl\"\nrequest_route { exit; }", false).is_empty());
    assert_eq!(implicit("loadmodule \"sl\"\nrequest_route { exit; }", true), [("sl".to_string(), "used by the routing".to_string())]);
}
