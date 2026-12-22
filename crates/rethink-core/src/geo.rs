//! Offline country/ASN lookups backed by the free iptoasn.com dumps.
//!
//! Mirrors `src/rethinkd/geo.py`: ranges are held as sorted vectors with
//! deduplicated country/ASN/name tables, looked up with binary search, and
//! loaded lazily in a background thread so API calls never block.

use crate::http_client;
use flate2::read::GzDecoder;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::fs::File;
use std::net::IpAddr;
use std::io::{BufRead, BufReader, Read};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const URLS: &[&str] = &[
    "https://iptoasn.com/data/ip2asn-v4.tsv.gz",
    "https://iptoasn.com/data/ip2asn-v6.tsv.gz",
];

fn cache_dir() -> PathBuf {
    if let Ok(base) = std::env::var("XDG_CACHE_HOME") {
        if !base.trim().is_empty() {
            return PathBuf::from(base).join("rethinkd");
        }
    }
    let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".into());
    PathBuf::from(home).join(".cache/rethinkd")
}

use std::cmp::Ord;

struct RangeTable<T> {
    starts: Vec<T>,
    ends: Vec<T>,
    ccs: Vec<u32>,
    asns: Vec<u32>,
    names: Vec<u32>,
    cc_table: Vec<String>,
    asn_table: Vec<String>,
    name_table: Vec<String>,
    cc_idx: HashMap<String, u32>,
    asn_idx: HashMap<String, u32>,
    name_idx: HashMap<String, u32>,
}

impl<T> Default for RangeTable<T> {
    fn default() -> Self {
        Self {
            starts: Vec::new(),
            ends: Vec::new(),
            ccs: Vec::new(),
            asns: Vec::new(),
            names: Vec::new(),
            cc_table: Vec::new(),
            asn_table: Vec::new(),
            name_table: Vec::new(),
            cc_idx: HashMap::new(),
            asn_idx: HashMap::new(),
            name_idx: HashMap::new(),
        }
    }
}

impl<T: Copy + Ord> RangeTable<T> {
    fn add(&mut self, start: T, end: T, asn: &str, cc: &str, name: &str) {
        self.starts.push(start);
        self.ends.push(end);
        let cc_id = intern(&mut self.cc_table, &mut self.cc_idx, cc);
        let asn_id = intern(&mut self.asn_table, &mut self.asn_idx, asn);
        let name_id = intern(&mut self.name_table, &mut self.name_idx, name);
        self.ccs.push(cc_id);
        self.asns.push(asn_id);
        self.names.push(name_id);
    }

    fn lookup(&self, ip: T) -> (String, String, String) {
        if self.starts.is_empty() || ip < self.starts[0] || ip > *self.ends.last().unwrap() {
            return (String::new(), String::new(), String::new());
        }
        let idx = match self.starts.binary_search(&ip) {
            Ok(i) => i,
            Err(i) => i.saturating_sub(1),
        };
        if ip > self.ends[idx] {
            return (String::new(), String::new(), String::new());
        }
        (
            self.cc_table[self.ccs[idx] as usize].clone(),
            self.asn_table[self.asns[idx] as usize].clone(),
            self.name_table[self.names[idx] as usize].clone(),
        )
    }

    fn len(&self) -> usize {
        self.starts.len()
    }

    /// Free the temporary interning maps and spare capacity once parsing ends.
    fn seal(&mut self) {
        self.cc_idx = HashMap::new();
        self.asn_idx = HashMap::new();
        self.name_idx = HashMap::new();
        self.starts.shrink_to_fit();
        self.ends.shrink_to_fit();
        self.ccs.shrink_to_fit();
        self.asns.shrink_to_fit();
        self.names.shrink_to_fit();
        self.cc_table.shrink_to_fit();
        self.asn_table.shrink_to_fit();
        self.name_table.shrink_to_fit();
    }
}

fn intern(table: &mut Vec<String>, index: &mut HashMap<String, u32>, value: &str) -> u32 {
    if let Some(id) = index.get(value) {
        return *id;
    }
    let id = table.len() as u32;
    table.push(value.to_string());
    index.insert(value.to_string(), id);
    id
}

fn parse_v4(text: &str) -> Option<u32> {
    let ip: std::net::Ipv4Addr = text.trim().parse().ok()?;
    Some(u32::from(ip))
}

fn parse_v6(text: &str) -> Option<u128> {
    let ip: std::net::Ipv6Addr = text.trim().parse().ok()?;
    Some(u128::from(ip))
}

fn parse_dump<R: BufRead>(mut reader: R) -> (RangeTable<u32>, RangeTable<u128>) {
    let mut v4: RangeTable<u32> = RangeTable::default();
    let mut v6: RangeTable<u128> = RangeTable::default();
    let mut line = String::new();
    loop {
        line.clear();
        match reader.read_line(&mut line) {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        let mut parts = trimmed.split('\t');
        let (Some(start_raw), Some(end_raw), Some(asn_raw), Some(cc_raw), Some(name)) = (
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
        ) else {
            continue;
        };
        let asn_trim = asn_raw.trim();
        let asn = if !asn_trim.is_empty()
            && asn_trim != "0"
            && asn_trim.chars().all(|c| c.is_ascii_digit())
        {
            format!("AS{asn_trim}")
        } else {
            String::new()
        };
        let cc_upper = cc_raw.trim().to_ascii_uppercase();
        let cc = if cc_upper.len() == 2 { cc_upper } else { String::new() };
        let name = name.trim();
        if start_raw.contains('.') {
            if let (Some(start), Some(end)) = (parse_v4(start_raw), parse_v4(end_raw)) {
                v4.add(start, end, &asn, &cc, name);
            }
        } else if let (Some(start), Some(end)) = (parse_v6(start_raw), parse_v6(end_raw)) {
            v6.add(start, end, &asn, &cc, name);
        }
    }
    v4.seal();
    v6.seal();
    (v4, v6)
}

fn trim_heap() {
    // Parsing the dump builds temporary intern maps and line buffers. glibc
    // keeps those arenas resident unless asked to return free pages to the OS.
    #[cfg(target_os = "linux")]
    unsafe {
        libc::malloc_trim(0);
    }
}

fn ip_value(text: &str) -> Option<u128> {
    match text.trim().parse::<IpAddr>().ok()? {
        IpAddr::V4(v4) => Some(u32::from(v4) as u128),
        IpAddr::V6(v6) => Some(u128::from(v6)),
    }
}

struct Inner {
    v4: RangeTable<u32>,
    v6: RangeTable<u128>,
    countries: HashMap<String, u64>,
    asns_seen: HashMap<String, u64>,
    asn_names: HashMap<String, String>,
    pending: HashMap<String, u64>,
    seen: u64,
    state: String,
    error: Option<String>,
    updated_at: Option<i64>,
}

impl Default for Inner {
    fn default() -> Self {
        Self {
            v4: RangeTable::default(),
            v6: RangeTable::default(),
            countries: HashMap::new(),
            asns_seen: HashMap::new(),
            asn_names: HashMap::new(),
            pending: HashMap::new(),
            seen: 0,
            state: "idle".into(),
            error: None,
            updated_at: None,
        }
    }
}

pub struct Geo {
    inner: Arc<Mutex<Inner>>,
}

impl Default for Geo {
    fn default() -> Self {
        Self::new()
    }
}

fn now_secs() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

impl Geo {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(Inner::default())),
        }
    }

    fn lookup_locked(inner: &Inner, value: u128) -> (String, String, String) {
        if value <= u32::MAX as u128 {
            inner.v4.lookup(value as u32)
        } else {
            inner.v6.lookup(value)
        }
    }

    fn count_locked(&self, inner: &mut Inner, cc: &str, asn: &str, name: &str, count: u64) {
        if !cc.is_empty() {
            *inner.countries.entry(cc.to_string()).or_insert(0) += count;
        }
        if !asn.is_empty() && asn != "0" {
            *inner.asns_seen.entry(asn.to_string()).or_insert(0) += count;
            if !name.is_empty() {
                inner.asn_names.entry(asn.to_string()).or_insert_with(|| name.to_string());
            }
        }
    }

    pub fn record(&self, ips: &[String]) {
        if ips.is_empty() {
            return;
        }
        let mut g = self.inner.lock().unwrap();
        for raw in ips {
            g.seen += 1;
            let Some(value) = ip_value(raw) else { continue };
            if g.v4.len() > 0 || g.v6.len() > 0 {
                let (cc, asn, name) = Self::lookup_locked(&g, value);
                if name.is_empty() && cc.is_empty() && asn.is_empty() {
                    self.count_locked(&mut g, &cc, &asn, &name, 1);
                } else {
                    self.count_locked(&mut g, &cc, &asn, &name, 1);
                }
            } else if g.pending.len() < 50_000 || g.pending.contains_key(raw) {
                *g.pending.entry(raw.clone()).or_insert(0) += 1;
            }
        }
    }

    fn commit(&self, v4: RangeTable<u32>, v6: RangeTable<u128>, mtime: i64) -> bool {
        if v4.len() == 0 && v6.len() == 0 {
            return false;
        }
        let mut g = self.inner.lock().unwrap();
        g.v4 = v4;
        g.v6 = v6;
        g.updated_at = Some(mtime);
        let pending: Vec<(String, u64)> = g.pending.drain().collect();
        for (raw, count) in pending {
            let Some(value) = ip_value(&raw) else { continue };
            let (cc, asn, name) = Self::lookup_locked(&g, value);
            self.count_locked(&mut g, &cc, &asn, &name, count);
        }
        g.state = "ready".into();
        true
    }

    /// Start a background load when a local cache exists. Returns true once ready.
    pub fn ensure_loaded(&self) -> bool {
        let mut g = self.inner.lock().unwrap();
        if g.v4.len() > 0 || g.v6.len() > 0 {
            return true;
        }
        if g.state == "loading" || g.state == "downloading" {
            return false;
        }
        let dump = cache_dir().join("ip2asn.tsv");
        if !dump.exists() {
            return false;
        }
        g.state = "loading".into();
        drop(g);
        let inner = self.inner.clone();
        thread::Builder::new()
            .name("geo-load".into())
            .spawn(move || match File::open(&dump) {
                Ok(file) => {
                    let (v4, v6) = parse_dump(BufReader::new(file));
                    let mtime = std::fs::metadata(&dump)
                        .and_then(|m| m.modified())
                        .ok()
                        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                        .map(|d| d.as_secs() as i64)
                        .unwrap_or_else(now_secs);
                    let helper = Geo { inner: inner.clone() };
                    if !helper.commit(v4, v6, mtime) {
                        let mut g = inner.lock().unwrap();
                        g.state = "error".into();
                        g.error = Some("empty GeoIP cache".into());
                    }
                    trim_heap();
                }
                Err(e) => {
                    let mut g = inner.lock().unwrap();
                    g.state = "error".into();
                    g.error = Some(e.to_string().chars().take(200).collect());
                }
            })
            .ok();
        false
    }

    /// Download the dump in the background; returns true if a download started.
    pub fn refresh(&self, force: bool) -> bool {
        {
            let mut g = self.inner.lock().unwrap();
            if g.state == "downloading" {
                return false;
            }
            if (g.v4.len() > 0 || g.v6.len() > 0) && !force {
                return false;
            }
            g.state = "downloading".into();
            g.error = None;
        }
        let inner = self.inner.clone();
        let helper = Geo { inner: inner.clone() };
        thread::Builder::new()
            .name("geo-download".into())
            .spawn(move || {
                let result = (|| -> Result<(RangeTable<u32>, RangeTable<u128>), String> {
                    let dir = cache_dir();
                    std::fs::create_dir_all(&dir).map_err(|e| format!("cache dir: {e}"))?;
                    let mut combined = String::new();
                    for url in URLS {
                        let raw = http_client::fetch(url, "rethinkd/geo", Duration::from_secs(90), 64 * 1024 * 1024)?;
                        let mut dec = GzDecoder::new(&raw[..]);
                        let mut text = String::new();
                        dec.read_to_string(&mut text).map_err(|e| format!("gunzip {url}: {e}"))?;
                        combined.push_str(&text);
                        combined.push('\n');
                    }
                    let dump = dir.join("ip2asn.tsv");
                    std::fs::write(&dump, &combined).map_err(|e| format!("write cache: {e}"))?;
                    Ok(parse_dump(combined.as_bytes()))
                })();
                match result {
                    Ok((v4, v6)) => {
                        helper.commit(v4, v6, now_secs());
                        trim_heap();
                    }
                    Err(err) => {
                        let mut g = inner.lock().unwrap();
                        let has_data = g.v4.len() > 0 || g.v6.len() > 0;
                        g.state = if has_data { "ready".into() } else { "error".into() };
                        g.error = Some(err.chars().take(200).collect());
                    }
                }
            })
            .ok();
        true
    }

    pub fn stats(&self) -> Value {
        let loading = !self.ensure_loaded();
        let g = self.inner.lock().unwrap();
        let mut countries: Vec<(String, u64)> = g.countries.iter().map(|(k, v)| (k.clone(), *v)).collect();
        countries.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        let country_rows: Vec<Value> = countries
            .into_iter()
            .take(64)
            .map(|(cc, count)| json!({"cc": cc, "count": count}))
            .collect();
        let mut asns: Vec<(String, u64)> = g.asns_seen.iter().map(|(k, v)| (k.clone(), *v)).collect();
        asns.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        let asn_rows: Vec<Value> = asns
            .into_iter()
            .take(24)
            .map(|(asn, count)| {
                json!({
                    "asn": asn,
                    "name": g.asn_names.get(&asn).cloned().unwrap_or_default(),
                    "count": count
                })
            })
            .collect();
        json!({
            "state": g.state,
            "loading": loading,
            "error": g.error,
            "updated_at": g.updated_at,
            "source": "iptoasn.com",
            "seen": g.seen,
            "countries": country_rows,
            "asns": asn_rows,
            "rows": g.v4.len() + g.v6.len()
        })
    }
}
