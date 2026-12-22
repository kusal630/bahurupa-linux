//! In-memory activity: rolling DNS log, event feed, per-minute and hourly stats.

use crate::util::now_secs;
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::Mutex;

pub const BUCKETS: usize = 60;
pub const HOURS: usize = 24;

#[derive(Default)]
struct Inner {
    log: VecDeque<Value>,
    events: VecDeque<Value>,
    buckets: VecDeque<(i64, u64, u64)>,
    hours: BTreeMap<i64, (u64, u64)>,
    by_type: BTreeMap<String, u64>,
    top_blocked: HashMap<String, u64>,
    queries: u64,
    blocked: u64,
    dropped_packets: u64,
    relayed: u64,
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
        let now = now_secs();
        let mut g = self.inner.lock().unwrap();
        g.queries += 1;
        *g.by_type.entry(qtype.to_string()).or_insert(0) += 1;
        if blocked {
            g.blocked += 1;
            let key = if name.chars().count() > 90 {
                let mut s: String = name.chars().take(87).collect();
                s.push('…');
                s
            } else {
                name.to_string()
            };
            *g.top_blocked.entry(key).or_insert(0) += 1;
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
        g.log.push_front(json!({
            "t": now, "name": name, "type": qtype, "blocked": blocked,
            "reason": reason, "client": client
        }));
        while g.log.len() > self.log_size {
            g.log.pop_back();
        }
        g.events.push_front(json!({
            "t": now, "kind": "dns", "name": name,
            "action": if blocked { "blocked" } else { "allowed" },
            "reason": reason, "uid": Value::Null, "app": Value::Null
        }));
        while g.events.len() > 600 {
            g.events.pop_back();
        }
    }

    pub fn firewall_event(&self, uid: u32, app: &str, packets: u64) {
        if packets == 0 {
            return;
        }
        let now = now_secs();
        let mut g = self.inner.lock().unwrap();
        g.dropped_packets += packets;
        g.events.push_front(json!({
            "t": now, "kind": "firewall", "name": if app.is_empty() { format!("uid {uid}") } else { app.to_string() },
            "action": "blocked", "reason": format!("{packets} packets dropped"), "uid": uid, "app": app
        }));
        while g.events.len() > 600 {
            g.events.pop_back();
        }
    }

    pub fn proxy_event(&self, endpoint: &str, action: &str) {
        let now = now_secs();
        let mut g = self.inner.lock().unwrap();
        if action == "relayed" {
            g.relayed += 1;
        }
        g.events.push_front(json!({
            "t": now, "kind": "proxy", "name": endpoint, "action": action,
            "reason": Value::Null, "uid": Value::Null, "app": Value::Null
        }));
        while g.events.len() > 600 {
            g.events.pop_back();
        }
    }

    pub fn clear_log(&self) {
        self.inner.lock().unwrap().log.clear();
    }

    pub fn log(&self, limit: usize) -> Vec<Value> {
        let g = self.inner.lock().unwrap();
        g.log.iter().take(limit).cloned().collect()
    }

    pub fn events(&self, limit: usize) -> Vec<Value> {
        let g = self.inner.lock().unwrap();
        g.events.iter().take(limit).cloned().collect()
    }

    pub fn counters(&self) -> Value {
        let g = self.inner.lock().unwrap();
        json!({"dropped_packets": g.dropped_packets, "relayed": g.relayed})
    }

    pub fn dns_stats(&self) -> Value {
        let now = now_secs();
        let g = self.inner.lock().unwrap();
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
            .map(|(d, c)| json!({"domain": d, "count": c}))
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
            "by_type": Value::Object(by_type), "last_hour": last_hour
        })
    }
}
