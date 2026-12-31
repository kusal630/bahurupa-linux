//! In-memory activity: rolling DNS log, event feed, per-minute and hourly stats.

use crate::util::now_secs;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::Mutex;

pub const BUCKETS: usize = 60;
pub const HOURS: usize = 24;
/// Blocked events are retained separately so a burst of allowed queries or
/// proxy relays can never hide recent blocks from the Logs & Activity page.
pub const BLOCKED_EVENTS: usize = 300;
/// Recent blocked items retained per custom firewall rule.
pub const RULE_EVENTS: usize = 60;

/// Extract the firewall rule id from a block reason (`rule:<id>`).
pub fn rule_id_from_reason(reason: &str) -> Option<&str> {
    reason
        .strip_prefix("rule:")
        .map(|rest| rest.split(':').next().unwrap_or(""))
        .filter(|id| !id.is_empty())
}

/// Record one blocked item attributed to a custom firewall rule.
fn record_rule_event(
    g: &mut Inner,
    rule_id: &str,
    kind: &str,
    target: &str,
    app: Option<&str>,
    uid: Option<u32>,
    count: u64,
) {
    if rule_id.is_empty() || count == 0 {
        return;
    }
    *g.rule_blocked.entry(rule_id.to_string()).or_insert(0) += count;
    let entry = json!({
        "t": now_secs(),
        "kind": kind,
        "target": target,
        "action": "blocked",
        "app": app,
        "uid": uid,
        "count": count
    });
    let queue = g.rule_events.entry(rule_id.to_string()).or_default();
    queue.push_front(entry);
    while queue.len() > RULE_EVENTS {
        queue.pop_back();
    }
    if g.rule_events.len() > 256 {
        let mut keys: Vec<String> = g.rule_events.keys().cloned().collect();
        keys.sort();
        for old in keys.into_iter().take(g.rule_events.len().saturating_sub(200)) {
            g.rule_events.remove(&old);
        }
    }
}

#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
struct DomainAgg {
    count: u64,
    blocked: u64,
    apps: HashMap<String, u64>,
}

#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
struct Inner {
    log: VecDeque<Value>,
    blocked_log: VecDeque<Value>,
    events: VecDeque<Value>,
    blocked_events: VecDeque<Value>,
    buckets: VecDeque<(i64, u64, u64)>,
    hours: BTreeMap<i64, (u64, u64)>,
    by_type: BTreeMap<String, u64>,
    top_blocked: HashMap<String, u64>,
    /// Per blocked domain: counts grouped by originating application.
    top_blocked_apps: HashMap<String, HashMap<String, u64>>,
    /// Lifetime blocked DNS query count keyed by originating UID.
    blocked_by_uid: HashMap<String, u64>,
    /// Every queried domain (allowed and blocked) with source-app counts so
    /// Statistics can show who is requesting which domains.
    top_domains: HashMap<String, DomainAgg>,
    queries: u64,
    blocked: u64,
    dropped_packets: u64,
    relayed: u64,
    /// Lifetime blocked counts keyed by custom firewall rule id.
    rule_blocked: HashMap<String, u64>,
    /// Rolling list of recent blocks per custom firewall rule (newest first).
    rule_events: HashMap<String, VecDeque<Value>>,
    #[serde(skip)]
    dirty: bool,
}

pub struct Activity {
    inner: Mutex<Inner>,
    log_size: usize,
}

impl Activity {
    pub fn new(log_size: usize) -> Self {
        Self {
            inner: Mutex::new(Inner::default()),
            log_size: log_size.max(1),
        }
    }

    pub fn dns_query(&self, name: &str, qtype: &str, client: &str, blocked: bool, reason: Option<&str>) {
        self.dns_query_with_app(name, qtype, client, blocked, reason, None, None);
    }

    /// Record a DNS query together with the best-effort originating process
    /// (name and uid) so Statistics can show which app sent each blocked
    /// domain.
    #[allow(clippy::too_many_arguments)]
    pub fn dns_query_with_app(
        &self,
        name: &str,
        qtype: &str,
        client: &str,
        blocked: bool,
        reason: Option<&str>,
        app: Option<&str>,
        uid: Option<u32>,
    ) {
        let now = now_secs();
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.dirty = true;
        g.queries += 1;
        *g.by_type.entry(qtype.to_string()).or_insert(0) += 1;
        record_domain(&mut g, name, blocked, app);
        if blocked {
            g.blocked += 1;
            record_blocked_domain(&mut g, name, app);
            if let Some(uid) = uid {
                *g.blocked_by_uid.entry(uid.to_string()).or_insert(0) += 1;
            }
        }
        let minute = now - now % 60;
        if let Some(last) = g.buckets.back_mut() {
            if last.0 == minute {
                last.1 += 1;
                if blocked {
                    last.2 += 1;
                }
            } else {
                g.buckets.push_back((minute, 1, u64::from(blocked)));
            }
        } else {
            g.buckets.push_back((minute, 1, u64::from(blocked)));
        }
        while g.buckets.len() > BUCKETS {
            g.buckets.pop_front();
        }
        let hour = now - now % 3600;
        if g.hours.len() >= HOURS * 2 {
            let mut keys: Vec<i64> = g.hours.keys().copied().collect();
            keys.sort_unstable();
            for old in keys.into_iter().take(g.hours.len().saturating_sub(HOURS)) {
                g.hours.remove(&old);
            }
        }
        let entry = g.hours.entry(hour).or_insert((0, 0));
        entry.0 += 1;
        if blocked {
            entry.1 += 1;
        }
        let entry = json!({
            "t": now, "name": name, "type": qtype, "blocked": blocked,
            "reason": reason, "client": client, "app": app, "uid": uid
        });
        g.log.push_front(entry.clone());
        while g.log.len() > self.log_size {
            g.log.pop_back();
        }
        if blocked {
            g.blocked_log.push_front(entry);
            while g.blocked_log.len() > self.log_size {
                g.blocked_log.pop_back();
            }
            if let Some(rid) = reason.and_then(rule_id_from_reason) {
                let rid = rid.to_string();
                record_rule_event(&mut g, &rid, "dns", name, app, uid, 1);
            }
        }
        let event = json!({
            "t": now, "kind": "dns", "name": name,
            "action": if blocked { "blocked" } else { "allowed" },
            "reason": reason, "uid": uid, "app": app
        });
        if blocked {
            g.blocked_events.push_front(event.clone());
            while g.blocked_events.len() > BLOCKED_EVENTS {
                g.blocked_events.pop_back();
            }
        }
        g.events.push_front(event);
        while g.events.len() > 600 {
            g.events.pop_back();
        }
    }

    pub fn firewall_event(&self, uid: u32, app: &str, packets: u64) {
        if packets == 0 {
            return;
        }
        let now = now_secs();
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.dirty = true;
        g.dropped_packets += packets;
        let event = json!({
            "t": now, "kind": "firewall", "name": if app.is_empty() { format!("uid {uid}") } else { app.to_string() },
            "action": "blocked", "reason": format!("{packets} packets dropped"), "uid": uid, "app": app
        });
        g.events.push_front(event.clone());
        while g.events.len() > 600 {
            g.events.pop_back();
        }
        g.blocked_events.push_front(event);
        while g.blocked_events.len() > BLOCKED_EVENTS {
            g.blocked_events.pop_back();
        }
    }

    /// Record packet drops attributed to a custom firewall rule's iptables
    /// counter, exposing the rule's blocked traffic in Activity and per-rule
    /// statistics.
    pub fn firewall_rule_event(&self, rule_id: &str, packets: u64, bytes: u64) {
        if packets == 0 || rule_id.is_empty() {
            return;
        }
        let now = now_secs();
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.dirty = true;
        g.dropped_packets += packets;
        record_rule_event(
            &mut g,
            rule_id,
            "firewall",
            &format!("{packets} packets / {bytes} bytes dropped"),
            None,
            None,
            packets,
        );
        let event = json!({
            "t": now, "kind": "firewall", "name": format!("firewall rule {rule_id}"),
            "action": "blocked",
            "reason": format!("rule:{rule_id}: {packets} packets dropped"),
            "uid": Value::Null, "app": Value::Null
        });
        g.events.push_front(event.clone());
        while g.events.len() > 600 {
            g.events.pop_back();
        }
        g.blocked_events.push_front(event);
        while g.blocked_events.len() > BLOCKED_EVENTS {
            g.blocked_events.pop_back();
        }
    }

    pub fn proxy_event(&self, endpoint: &str, action: &str) {
        self.proxy_event_with_app(endpoint, action, None, None);
    }

    pub fn proxy_event_with_app(
        &self,
        endpoint: &str,
        action: &str,
        app: Option<&str>,
        uid: Option<u32>,
    ) {
        self.proxy_event_with_reason(endpoint, action, app, uid, None);
    }

    /// Proxy block with an explicit reason (`blocklist` or `rule:<id>`) so a
    /// custom firewall rule block is attributed to that rule.
    pub fn proxy_event_with_reason(
        &self,
        endpoint: &str,
        action: &str,
        app: Option<&str>,
        uid: Option<u32>,
        reason: Option<&str>,
    ) {
        let now = now_secs();
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.dirty = true;
        if action == "relayed" {
            g.relayed += 1;
        }
        if action == "blocked" {
            // Include proxy-blocked hosts in the Statistics "Top blocked
            // domains" list with the originating application. Strip the
            // trailing " (reason)" suffix used by the event label.
            let host = endpoint
                .split(" (")
                .next()
                .unwrap_or(endpoint)
                .trim();
            if !host.is_empty() {
                record_domain(&mut g, host, true, app);
                record_blocked_domain(&mut g, host, app);
            }
            if let Some(rid) = reason.and_then(rule_id_from_reason) {
                let rid = rid.to_string();
                record_rule_event(&mut g, &rid, "proxy", host, app, uid, 1);
            }
        }
        let reason_value = if action == "blocked" {
            Some(reason.unwrap_or("blocklist").to_string())
        } else {
            None
        };
        let event = json!({
            "t": now, "kind": "proxy", "name": endpoint, "action": action,
            "reason": reason_value,
            "uid": uid, "app": app
        });
        if action == "blocked" {
            g.blocked_events.push_front(event.clone());
            while g.blocked_events.len() > BLOCKED_EVENTS {
                g.blocked_events.pop_back();
            }
        }
        g.events.push_front(event);
        while g.events.len() > 600 {
            g.events.pop_back();
        }
    }

    /// Record a configuration/lifecycle event (for example a mode change) so
    /// the activity feed visibly reflects administrative actions.
    pub fn system_event(&self, message: &str) {
        let now = now_secs();
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.dirty = true;
        g.events.push_front(json!({
            "t": now, "kind": "system", "name": message, "action": "changed",
            "reason": Value::Null, "uid": Value::Null, "app": Value::Null
        }));
        while g.events.len() > 600 {
            g.events.pop_back();
        }
    }

    /// Save/restore durable state. Lock poisoning from a panic in another
    /// thread must never take down persistence or the daemon.
    pub fn snapshot_if_dirty(&self) -> Option<Value> {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if !g.dirty {
            return None;
        }
        g.dirty = false;
        match serde_json::to_value(&*g) {
            Ok(value) => Some(value),
            Err(_) => {
                g.dirty = true;
                None
            }
        }
    }

    pub fn mark_dirty(&self) {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.dirty = true;
    }

    pub fn snapshot(&self) -> Value {
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        serde_json::to_value(&*g).unwrap_or_else(|_| Value::Null)
    }

    /// Restore persisted logs/stats. Returns false (keeping current empty
    /// state) when the payload is corrupt or from an incompatible shape.
    pub fn restore(&self, value: &Value, log_size: usize) -> bool {
        let mut next: Inner = match serde_json::from_value(value.clone()) {
            Ok(v) => v,
            Err(_) => return false,
        };
        next.dirty = false;
        while next.log.len() > log_size {
            next.log.pop_back();
        }
        while next.blocked_log.len() > log_size {
            next.blocked_log.pop_back();
        }
        while next.events.len() > 600 {
            next.events.pop_back();
        }
        while next.blocked_events.len() > BLOCKED_EVENTS {
            next.blocked_events.pop_back();
        }
        while next.buckets.len() > BUCKETS {
            next.buckets.pop_front();
        }
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        *g = next;
        true
    }

    pub fn clear_log(&self) {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.dirty = true;
        g.log.clear();
        g.blocked_log.clear();
    }

    pub fn log(&self, limit: usize) -> Vec<Value> {
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.log.iter().take(limit).cloned().collect()
    }

    pub fn blocked_log(&self, limit: usize) -> Vec<Value> {
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.blocked_log.iter().take(limit).cloned().collect()
    }

    pub fn events(&self, limit: usize) -> Vec<Value> {
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.events.iter().take(limit).cloned().collect()
    }

    pub fn blocked_events(&self, limit: usize) -> Vec<Value> {
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.blocked_events.iter().take(limit).cloned().collect()
    }

    /// Blocked DNS query totals keyed by originating UID.
    pub fn blocked_counts_by_uid(&self) -> HashMap<u32, u64> {
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.blocked_by_uid
            .iter()
            .filter_map(|(uid, count)| uid.parse::<u32>().ok().map(|u| (u, *count)))
            .collect()
    }

    /// Most recent blocked DNS queries for each UID (newest first), for the
    /// per-app firewall rule cards and unblock actions.
    pub fn recent_blocked_by_uid(&self, per_uid: usize) -> HashMap<u32, Vec<Value>> {
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let mut out: HashMap<u32, Vec<Value>> = HashMap::new();
        for entry in g.blocked_log.iter() {
            let Some(uid) = entry.get("uid").and_then(|v| v.as_u64()) else {
                continue;
            };
            let uid = uid as u32;
            let list = out.entry(uid).or_default();
            if list.len() < per_uid {
                list.push(entry.clone());
            }
        }
        out
    }

    /// Recent DNS/TCP queries (allowed and blocked) with source app and UID.
    pub fn recent_queries(&self, limit: usize) -> Vec<Value> {
        self.log(limit.min(self.log_size))
    }

    /// Recent DNS queries grouped by originating UID (allowed and blocked),
    /// newest first. Used by the Applications page so it can show what each
    /// application requested and whether it was allowed or blocked.
    pub fn recent_queries_by_uid(&self, per_uid: usize) -> HashMap<u32, Vec<Value>> {
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let mut out: HashMap<u32, Vec<Value>> = HashMap::new();
        for entry in g.log.iter() {
            let Some(uid) = entry.get("uid").and_then(|v| v.as_u64()) else { continue; };
            let list = out.entry(uid as u32).or_default();
            if list.len() < per_uid {
                list.push(entry.clone());
            }
        }
        out
    }

    /// Counts of allowed and blocked DNS queries by UID across the retained
    /// query log.
    pub fn query_counts_by_uid(&self) -> HashMap<u32, (u64, u64)> {
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let mut out: HashMap<u32, (u64, u64)> = HashMap::new();
        for entry in g.log.iter() {
            let Some(uid) = entry.get("uid").and_then(|v| v.as_u64()) else { continue; };
            let slot = out.entry(uid as u32).or_insert((0, 0));
            if entry.get("blocked").and_then(|v| v.as_bool()).unwrap_or(false) {
                slot.1 += 1;
            } else {
                slot.0 += 1;
            }
        }
        out
    }

    /// Recent activity events (DNS, proxy, firewall) grouped by UID.
    pub fn recent_events_by_uid(&self, per_uid: usize) -> HashMap<u32, Vec<Value>> {
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let mut out: HashMap<u32, Vec<Value>> = HashMap::new();
        for entry in g.events.iter() {
            let Some(uid) = entry.get("uid").and_then(|v| v.as_u64()) else { continue; };
            let list = out.entry(uid as u32).or_default();
            if list.len() < per_uid {
                list.push(entry.clone());
            }
        }
        out
    }

    /// Per-rule blocked counts and recent blocked items for API/UI visibility.
    pub fn rule_stats(&self) -> Value {
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let mut keys: Vec<String> = g
            .rule_blocked
            .keys()
            .chain(g.rule_events.keys())
            .cloned()
            .collect();
        keys.sort();
        keys.dedup();
        let mut out = serde_json::Map::new();
        for id in keys {
            let blocked = g.rule_blocked.get(&id).copied().unwrap_or(0);
            let events: Vec<Value> = g
                .rule_events
                .get(&id)
                .map(|q| q.iter().cloned().collect())
                .unwrap_or_default();
            out.insert(
                id,
                json!({"blocked": blocked, "events": events}),
            );
        }
        Value::Object(out)
    }

    pub fn counters(&self) -> Value {
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        json!({"dropped_packets": g.dropped_packets, "relayed": g.relayed})
    }

    pub fn dns_stats(&self) -> Value {
        let now = now_secs();
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let total = g.queries;
        let blocked = g.blocked;
        let now_min = now - now % 60;
        let by_minute: HashMap<i64, (u64, u64)> =
            g.buckets.iter().map(|(t, total, blocked)| (*t, (*total, *blocked))).collect();
        let mut series = Vec::with_capacity(BUCKETS);
        for i in (0..BUCKETS).rev() {
            let minute = now_min - (i as i64) * 60;
            let (t, b) = by_minute.get(&minute).copied().unwrap_or((0, 0));
            series.push(json!({"t": minute, "total": t, "blocked": b}));
        }
        let now_hour = now - now % 3600;
        let mut hourly = Vec::with_capacity(HOURS);
        for i in (0..HOURS).rev() {
            let h = now_hour - (i as i64) * 3600;
            let (t, b) = g.hours.get(&h).copied().unwrap_or((0, 0));
            hourly.push(json!({"t": h, "total": t, "blocked": b}));
        }
        let mut top: Vec<(&String, &u64)> = g.top_blocked.iter().collect();
        top.sort_by(|a, b| b.1.cmp(a.1).then(a.0.cmp(b.0)));
        let top_blocked: Vec<Value> = top
            .into_iter()
            .take(10)
            .map(|(d, c)| {
                let apps: Vec<Value> = g
                    .top_blocked_apps
                    .get(d)
                    .map(|m| {
                        let mut v: Vec<(&String, &u64)> = m.iter().collect();
                        v.sort_by(|a, b| b.1.cmp(a.1).then(a.0.cmp(b.0)));
                        v.into_iter()
                            .take(5)
                            .map(|(app, n)| json!({"app": app, "count": n}))
                            .collect()
                    })
                    .unwrap_or_default();
                json!({"domain": d, "count": c, "apps": apps})
            })
            .collect();
        let mut domains: Vec<(&String, &DomainAgg)> = g.top_domains.iter().collect();
        domains.sort_by(|a, b| b.1.count.cmp(&a.1.count).then(a.0.cmp(b.0)));
        let top_domains: Vec<Value> = domains
            .into_iter()
            .take(12)
            .map(|(d, agg)| {
                let apps: Vec<Value> = sorted_app_counts(&agg.apps, 5)
                    .into_iter()
                    .map(|(app, n)| json!({"app": app, "count": n}))
                    .collect();
                json!({
                    "domain": d,
                    "count": agg.count,
                    "allowed": agg.count.saturating_sub(agg.blocked),
                    "blocked": agg.blocked,
                    "apps": apps
                })
            })
            .collect();
        let mut types: Vec<(&String, &u64)> = g.by_type.iter().collect();
        types.sort_by(|a, b| b.1.cmp(a.1).then(a.0.cmp(b.0)));
        let mut by_type = serde_json::Map::new();
        for (k, v) in types.into_iter().take(8) {
            by_type.insert(k.clone(), json!(v));
        }
        let last_hour = json!({
            "total": g.buckets.iter().map(|b| b.1).sum::<u64>(),
            "blocked": g.buckets.iter().map(|b| b.2).sum::<u64>()
        });
        let rate = if total > 0 { (1000.0 * blocked as f64 / total as f64).round() / 10.0 } else { 0.0 };
        json!({
            "queries": total, "blocked": blocked, "block_rate": rate,
            "series": series, "hourly": hourly, "top_blocked": top_blocked,
            "top_domains": top_domains,
            "by_type": Value::Object(by_type), "last_hour": last_hour,
            "rule_blocks": g.rule_blocked.clone()
        })
    }
}

fn domain_key(name: &str) -> String {
    if name.chars().count() > 90 {
        let mut s: String = name.chars().take(87).collect();
        s.push('…');
        s
    } else {
        name.to_string()
    }
}

fn source_label(app: Option<&str>) -> &str {
    app.map(str::trim)
        .filter(|a| !a.is_empty())
        .unwrap_or("Unknown app")
}

fn sorted_app_counts(map: &HashMap<String, u64>, limit: usize) -> Vec<(String, u64)> {
    let mut v: Vec<(&String, &u64)> = map.iter().collect();
    v.sort_by(|a, b| b.1.cmp(a.1).then(a.0.cmp(b.0)));
    v.into_iter()
        .take(limit)
        .map(|(app, n)| (app.clone(), *n))
        .collect()
}

/// Aggregate any DNS-domain request (allowed or blocked) with its source app.
fn record_domain(g: &mut Inner, name: &str, blocked: bool, app: Option<&str>) {
    let key = domain_key(name);
    let agg = g.top_domains.entry(key).or_default();
    agg.count += 1;
    if blocked {
        agg.blocked += 1;
    }
    *agg.apps.entry(source_label(app).to_string()).or_insert(0) += 1;
}

/// Aggregate one blocked domain and its originating application. Shared by
/// blocked DNS queries and proxy blocklist rejects.
fn record_blocked_domain(g: &mut Inner, name: &str, app: Option<&str>) {
    let key = domain_key(name);
    *g.top_blocked.entry(key.clone()).or_insert(0) += 1;
    *g.top_blocked_apps
        .entry(key)
        .or_default()
        .entry(source_label(app).to_string())
        .or_insert(0) += 1;
}
