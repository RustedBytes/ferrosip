//! Helpers of the command path: request fingerprints (idempotent keys) and Route handling.

use super::*;

/// A stable hash (FNV-1a 64) of a command's semantic parameters, for
/// `submit_keyed`: the leg id an Originate may carry and credentials'
/// passwords don't count.
pub(super) fn fingerprint(cmd: &UaCommand) -> u64 {
    let canon = match cmd {
        UaCommand::Originate(o) => {
            let mut o = (**o).clone();
            o.leg = None;
            let user = o.credentials.take().map(|c| (c.username, c.realm));
            format!("originate|{o:?}|{user:?}")
        }
        other => format!("{other:?}"),
    };
    canon.bytes().fold(0xcbf2_9ce4_8422_2325u64, |h, b| (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3))
}

/// Request-URI and Route headers for a request with this target and route
/// set (RFC 3261 §12.2.1.1, strict-router compatibility included).
pub(super) fn route_request(target: &str, routes: &[String]) -> (String, Vec<String>) {
    match routes.first() {
        None => (target.to_string(), Vec::new()),
        Some(first) if is_loose(first) => (target.to_string(), routes.to_vec()),
        Some(first) => {
            let mut rest: Vec<String> = routes.iter().skip(1).cloned().collect();
            rest.push(format!("<{target}>"));
            (uri_of(first), rest)
        }
    }
}
