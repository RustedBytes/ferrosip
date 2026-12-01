//! Who may do what: the admin `token` may call everything; the
//! `read_token` may only watch (`Events`, `Stats`, the `List` methods,
//! `Control.ListMethods`) and run commands that only read.
//!
//! A command counts as read-only when every word of its name after the
//! module prefix is a reading word (`ul.dump`, `dlg.profile_get_size`,
//! `stats.get_statistics`). Any other word (`reload`, `set`, `end`, a word
//! of a command added later…) makes it admin-only: the list fails closed.

use tonic::{Request, Status};

/// The caller's role, put into each request by [`Auth`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Admin,
    Read,
}

/// Words a read-only command's name is made of.
const READ_WORDS: &[&str] = &[
    "active",
    "address",
    "alive",
    "all",
    "appearances",
    "blocklist",
    "briefing",
    "check",
    "client",
    "clients",
    "connections",
    "contacts",
    "count",
    "ctx",
    "dlg",
    "dump",
    "get",
    "gflags",
    "gws",
    "help",
    "impu",
    "info",
    "is",
    "list",
    "lists",
    "log",
    "lookup",
    "match",
    "method",
    "methods",
    "metrics",
    "peers",
    "pipes",
    "presentity",
    "print",
    "prob",
    "profile",
    "recent",
    "reg",
    "rules",
    "sessions",
    "show",
    "showcontacts",
    "showimpu",
    "size",
    "stats",
    "statistics",
    "status",
    "subscriptions",
    "tables",
    "tail",
    "top",
    "translate",
    "trusted",
    "uptime",
    "version",
    "watcher",
];

/// The words of a command name after its module: `dlg.profile_get_size` →
/// profile, get, size; `permissions.addressDump` → address, dump.
fn words(method: &str) -> Vec<String> {
    let name = method.split_once('.').map_or(method, |(_, n)| n);
    let mut out = vec![String::new()];
    for c in name.chars() {
        if c == '_' || c == '.' {
            out.push(String::new());
        } else if c.is_ascii_uppercase() {
            out.push(c.to_ascii_lowercase().to_string());
        } else if let Some(w) = out.last_mut() {
            w.push(c);
        }
    }
    out.retain(|w| !w.is_empty());
    out
}

/// May the read-only token run this command?
pub fn read_only(method: &str) -> bool {
    let w = words(method);
    method.contains('.') && !w.is_empty() && w.iter().all(|x| READ_WORDS.contains(&x.as_str()))
}

/// The role a request was given; admin when no token is configured.
pub fn role<T>(req: &Request<T>) -> Role {
    req.extensions().get::<Role>().copied().unwrap_or(Role::Admin)
}

/// Fails unless the request has the admin role.
pub fn need_admin<T>(req: &Request<T>) -> Result<(), Status> {
    if role(req) == Role::Admin { Ok(()) } else { Err(Status::permission_denied("this needs the admin token")) }
}

/// Constant-time comparison, for the bearer tokens.
fn same(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Checks `authorization: Bearer <token>` and records the role. With no
/// admin token configured every call is let through as admin.
#[derive(Clone)]
pub struct Auth {
    pub admin: std::sync::Arc<str>,
    pub read: std::sync::Arc<str>,
}

impl tonic::service::Interceptor for Auth {
    fn call(&mut self, mut req: Request<()>) -> Result<Request<()>, Status> {
        if self.admin.is_empty() {
            req.extensions_mut().insert(Role::Admin);
            return Ok(req);
        }
        let given = req.metadata().get("authorization").and_then(|v| v.to_str().ok()).and_then(|v| v.strip_prefix("Bearer ")).unwrap_or_default();
        // Both comparisons always run: the time taken doesn't say which matched.
        let (admin, read) = (same(given.as_bytes(), self.admin.as_bytes()), !self.read.is_empty() && same(given.as_bytes(), self.read.as_bytes()));
        let role = match (admin, read) {
            (true, _) => Role::Admin,
            (false, true) => Role::Read,
            (false, false) => return Err(Status::unauthenticated("bad or missing bearer token")),
        };
        req.extensions_mut().insert(role);
        Ok(req)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tonic::service::Interceptor;

    #[test]
    fn read_only_commands_are_made_of_reading_words() {
        for m in [
            "ul.dump",
            "ul.lookup",
            "dlg.list",
            "dlg.list_ctx",
            "dlg.dlg_list",
            "dlg.profile_get_size",
            "dlg.is_alive",
            "stats.get_statistics",
            "tm.stats",
            "core.info",
            "core.log_tail",
            "permissions.addressDump",
            "htable.listTables",
            "htable.get",
            "uac.reg_dump",
            "system.listMethods",
            "system.methodHelp",
            "prometheus.metrics",
            "rtpengine.show",
            "b2bua.list",
        ] {
            assert!(read_only(m), "{m}");
        }
        for m in [
            "cfg.reload",
            "cfg.set_now_int",
            "stats.reset_statistics",
            "dlg.end_dlg",
            "dlg.end_callid",
            "dlg.refer",
            "dlg.bridge_dlg",
            "dlg.set_state",
            "dlg.terminate_dlg",
            "ul.rm",
            "htable.store",
            "htable.load",
            "htable.delete",
            "htable.sets",
            "sipdump.enable",
            "corex.debug",
            "rtpengine.ping",
            "dispatcher.set_state",
            "cnxcc.kill_call",
            "permissions.addressReload",
            "uac.reg_refresh",
            "echo",
            "dlg.",
            "dlg.list_and_purge",
            "b2bua.connect",
            "b2bua.move",
            "b2bua.hangup",
        ] {
            assert!(!read_only(m), "{m}");
        }
    }

    fn req(auth: Option<&str>) -> Request<()> {
        let mut r = Request::new(());
        if let Some(a) = auth {
            r.metadata_mut().insert("authorization", a.parse().unwrap());
        }
        r
    }

    #[test]
    fn tokens_give_roles() {
        let mut open = Auth { admin: "".into(), read: "".into() };
        assert_eq!(role(&open.call(req(None)).unwrap()), Role::Admin, "no token configured");
        let mut a = Auth { admin: "adm1n".into(), read: "r3ad".into() };
        assert_eq!(role(&a.call(req(Some("Bearer adm1n"))).unwrap()), Role::Admin);
        assert_eq!(role(&a.call(req(Some("Bearer r3ad"))).unwrap()), Role::Read);
        for bad in [None, Some("Bearer adm1"), Some("Bearer adm1n!"), Some("adm1n"), Some("Basic adm1n"), Some("Bearer ")] {
            assert_eq!(a.call(req(bad)).unwrap_err().code(), tonic::Code::Unauthenticated, "{bad:?}");
        }
        let mut no_read = Auth { admin: "adm1n".into(), read: "".into() };
        assert_eq!(no_read.call(req(Some("Bearer "))).unwrap_err().code(), tonic::Code::Unauthenticated, "an empty read token matches nothing");
        let r = a.call(req(Some("Bearer r3ad"))).unwrap();
        assert_eq!(need_admin(&r).unwrap_err().code(), tonic::Code::PermissionDenied);
    }
}
