//! Serial forking over a contact list (`t_load_contacts`, `t_next_contacts`, `t_next_contact_flow`).

use super::*;

/// A contact for serial forking (R-URI or destination-set entry).
pub(crate) type Contact = sip_core::module::Branch;

pub(crate) type Item = std::collections::HashMap<String, Val>;

pub(crate) fn to_item(c: &Contact) -> Item {
    let mut m = Item::new();
    m.insert("uri".to_string(), Val::str(&c.uri));
    if let Some(q) = c.q {
        m.insert("q".to_string(), Val::Int(i64::from(q)));
    }
    if let Some(d) = c.dst {
        m.insert("dst_uri".to_string(), Val::Str(dest_to_str(&d)));
    }
    if let Some(p) = &c.path {
        m.insert("path".to_string(), Val::str(p));
    }
    if let Some(i) = &c.instance {
        m.insert("instance".to_string(), Val::str(i));
    }
    if let Some(r) = c.reg_id {
        m.insert("reg_id".to_string(), Val::Int(i64::from(r)));
    }
    m
}

pub(crate) fn from_item(m: &Item) -> Option<Contact> {
    let text = |k: &str| match m.get(k) {
        Some(Val::Str(s)) => Some(s.clone()),
        _ => None,
    };
    Some(Contact {
        uri: text("uri")?.into_bytes(),
        dst: text("dst_uri").and_then(|d| dest_from_str(&d)),
        q: match m.get("q") {
            Some(Val::Int(q)) => u16::try_from(*q).ok(),
            _ => None,
        },
        path: text("path").map(String::into_bytes),
        instance: text("instance").map(String::into_bytes),
        reg_id: match m.get("reg_id") {
            Some(Val::Int(r)) => u32::try_from(*r).ok(),
            _ => None,
        },
    })
}

/// Make `c` the R-URI target (`$ru`, `$du`, Path, flow).
pub(crate) fn set_ruri(ctx: &mut Ctx<'_, '_>, c: Contact) {
    ctx.ext.retain(|e| !e.is::<sip_core::module::RuriPath>() && !e.is::<sip_core::module::RuriFlow>());
    ctx.new_ruri = Some(c.uri);
    ctx.set_dst(c.dst);
    ctx.ruri_q = c.q;
    if let Some(p) = c.path {
        ctx.ext.push(Box::new(sip_core::module::RuriPath(p)));
    }
    ctx.ext.push(Box::new(sip_core::module::RuriFlow { instance: c.instance, reg_id: c.reg_id }));
}

/// `t_load_contacts()` modes (Kamailio's).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum LoadMode {
    /// Highest q first; equal q are forked in parallel.
    Standard,
    /// One contact at a time, in a random order weighted by q; contacts
    /// with q = 0 or none come last, one at a time.
    Proportional,
}

/// Nanoseconds since the epoch modulo 2^64 (the low bits of
/// `as_nanos()`): seed material only.
pub(crate) fn clock_seed() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs().wrapping_mul(1_000_000_000).wrapping_add(u64::from(d.subsec_nanos())))
}

/// Uniform in `0..n` (`n` > 0): xorshift, per thread.
pub(crate) fn rand_below(n: u64) -> u64 {
    thread_local! {
        static S: std::cell::Cell<u64> = std::cell::Cell::new({
            sip_core::fx_hash(&(clock_seed() ^ u64::from(branch_nonce())).to_le_bytes()) | 1
        });
    }
    S.with(|s| {
        let mut x = s.get();
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        s.set(x);
        x.checked_rem(n).unwrap_or(0)
    })
}

/// A contact's q for `t_load_contacts()`: none is Kamailio's
/// `Q_UNSPECIFIED` (-1), below every given q.
pub(crate) fn load_q(c: &Contact) -> i32 {
    c.q.map_or(-1, i32::from)
}

/// Proportional order (tm `t_serial.c)`: draw the contacts with q > 0 with
/// probability q / (sum of the q left); then the others (q = 0 or none)
/// in their order. Every contact is tried on its own.
pub(crate) fn proportional(mut all: Vec<Contact>, draw: &mut impl FnMut(u64) -> u64) -> Vec<Contact> {
    let q = |c: &Contact| u64::try_from(load_q(c)).unwrap_or(0);
    let backup: Vec<Contact> = all.iter().filter(|c| q(c) == 0).cloned().collect();
    all.retain(|c| q(c) > 0);
    let mut out = Vec::with_capacity(all.len().saturating_add(backup.len()));
    while !all.is_empty() {
        // q is at most 1000: the sum doesn't overflow.
        let mut n = draw(all.iter().map(q).sum());
        let i = all.iter().position(|c| match n.checked_sub(q(c)) {
            None => true, // n < q(c): this one
            Some(rest) => {
                n = rest;
                false
            }
        });
        out.push(all.remove(i.unwrap_or(0)));
    }
    out.extend(backup);
    out
}

/// `t_load_contacts([mode])` (tm `t_serial.c)`: R-URI + destination set
/// into the contacts XAVP, in the order they are tried, each item's
/// `q_flag` 1 where its group (forked in parallel) ends; the destination
/// set is cleared. A contact without q counts as -1 (Kamailio's
/// `Q_UNSPECIFIED`). Standard mode: highest q first, equal q in one group.
/// Proportional mode: the contacts with q > 0 one at a time in a random
/// order weighted by q, then the rest one at a time. Of several flows (RFC
/// 5626 reg-ids) of one `+sip.instance` only the first is a contact; the
/// others wait in the flows XAVP for `t_next_contact_flow()`. Does nothing
/// when there is a single target and no extra flows.
pub(crate) fn load_contacts(ctx: &mut Ctx<'_, '_>, avp: &str, flows_avp: &str, mode: LoadMode) -> i32 {
    let mut all: Vec<Contact> = Vec::new();
    let path = ctx.ext::<sip_core::module::RuriPath>().map(|p| p.0.clone()).filter(|p| !p.is_empty());
    let flow = ctx.ext::<sip_core::module::RuriFlow>().cloned().unwrap_or_default();
    all.push(Contact { uri: ctx.ruri().to_vec(), dst: ctx.dst, q: ctx.ruri_q, path, instance: flow.instance, reg_id: flow.reg_id });
    all.extend(ctx.branches.iter().cloned());
    let mut flows = Vec::new();
    let mut seen: Vec<Vec<u8>> = Vec::new();
    all.retain(|c| match (&c.instance, c.reg_id) {
        (Some(i), Some(r)) if r > 0 => {
            if seen.contains(i) {
                flows.push(c.clone());
                false
            } else {
                seen.push(i.clone());
                true
            }
        }
        _ => true,
    });
    if flows.is_empty() && all.len() < 2 {
        return 1;
    }
    let items = match mode {
        LoadMode::Standard => {
            all.sort_by_key(|c| std::cmp::Reverse(load_q(c))); // stable: equal q keep their order
            // Each with the next one (none after the last).
            let nexts = all.iter().skip(1).map(Some).chain([None]);
            all.iter().zip(nexts).map(|(c, next)| item(c, next.is_none_or(|nx| load_q(nx) != load_q(c)))).collect()
        }
        LoadMode::Proportional => proportional(all, &mut rand_below).iter().map(|c| item(c, true)).collect(),
    };
    let vars = ctx.ext_mut::<TxnVars>();
    vars.xavps.insert(avp.to_string(), items);
    if flows.is_empty() {
        vars.xavps.remove(flows_avp);
    } else {
        vars.xavps.insert(flows_avp.to_string(), flows.iter().map(to_item).collect());
    }
    ctx.branches.clear();
    1
}

/// A contacts XAVP item; `q_flag` 1 ends a group of parallel branches.
pub(crate) fn item(c: &Contact, last: bool) -> Item {
    let mut m = to_item(c);
    m.insert("q_flag".to_string(), Val::Int(last.into()));
    m
}

/// `t_next_contacts()`: the next group of the contacts XAVP (up to the
/// item marked `last`; without marks, the items of the highest q) becomes
/// the R-URI + destination set. 1 = loaded, -2 = nothing left.
pub(crate) fn next_contacts(ctx: &mut Ctx<'_, '_>, avp: &str) -> i32 {
    let Some(items) = ctx.ext_get_mut::<TxnVars>().and_then(|v| v.xavps.get_mut(avp)) else { return -2 };
    if items.is_empty() {
        return -2;
    }
    let q = |m: &Item| match m.get("q") {
        Some(Val::Int(q)) => *q,
        _ => 1000,
    };
    let n = match items.iter().position(|m| matches!(m.get("q_flag"), Some(Val::Int(l)) if *l != 0)) {
        Some(i) => i.saturating_add(1),
        None if items.iter().any(|m| m.contains_key("q_flag")) => items.len(),
        None => {
            let top = items.first().map(q);
            items.iter().take_while(|m| Some(q(m)) == top).count()
        }
    };
    let group: Vec<_> = items.drain(..n).collect();
    if items.is_empty() {
        ctx.ext_mut::<TxnVars>().xavps.remove(avp);
    }
    ctx.branches.clear();
    for (i, c) in group.iter().filter_map(from_item).enumerate() {
        if i == 0 {
            set_ruri(ctx, c);
        } else {
            ctx.branches.push(c);
        }
    }
    1
}

/// `t_next_contact_flow()` (`failure_route)`: the next flow (another reg-id
/// of a `+sip.instance`) becomes the R-URI. 1 = loaded, -1 = none left.
pub(crate) fn next_contact_flow(ctx: &mut Ctx<'_, '_>, flows_avp: &str) -> i32 {
    let Some(items) = ctx.ext_get_mut::<TxnVars>().and_then(|v| v.xavps.get_mut(flows_avp)) else { return -1 };
    if items.is_empty() {
        return -1;
    }
    let item = items.remove(0);
    let Some(c) = from_item(&item) else { return -1 };
    ctx.branches.clear();
    set_ruri(ctx, c);
    1
}
