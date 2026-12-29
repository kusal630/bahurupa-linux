//! Encrypted DNS / filtered-network bypass support.
//!
//! This is standards-based censorship circumvention: encrypted DNS (DoH/DoT)
//! with bootstrap IPs, endpoint health probing with automatic fallback, and
//! user-controlled TLS-wrapped proxies. It does not exploit any FortiGate
//! vulnerability. See `docs/research-dns-bypass.md` for what can and
//! cannot be bypassed.

use crate::config::BypassConfig;
use crate::dns::upstream::{doh_probe, dot_probe, plain_probe};
use serde_json::{json, Value};
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub struct Provider {
    pub id: &'static str,
    pub name: &'static str,
    pub doh: &'static str,
    pub dot: &'static str,
    pub plain: &'static str,
}

pub const PROVIDERS: &[Provider] = &[
    Provider {
        id: "cloudflare",
        name: "Cloudflare 1.1.1.1",
        doh: "https://cloudflare-dns.com/dns-query",
        dot: "tls://cloudflare-dns.com:853",
        plain: "1.1.1.1",
    },
    Provider {
        id: "google",
        name: "Google Public DNS",
        doh: "https://dns.google/dns-query",
        dot: "tls://dns.google:853",
        plain: "8.8.8.8",
    },
    Provider {
        id: "quad9",
        name: "Quad9",
        doh: "https://dns.quad9.net/dns-query",
        dot: "tls://dns.quad9.net:853",
        plain: "9.9.9.9",
    },
    Provider {
        id: "adguard",
        name: "AdGuard DNS",
        doh: "https://dns.adguard-dns.com/dns-query",
        dot: "tls://dns.adguard-dns.com:853",
        plain: "94.140.14.14",
    },
];

pub const TECHNIQUES: &[(&str, &str, bool)] = &[
    (
        "doh",
        "DNS-over-HTTPS on TCP/443 with bootstrap IPs. Blends with normal HTTPS and bypasses port-53 DNS filtering unless the resolver endpoint is blocked by SNI/IP or TLS is deep-inspected.",
        true,
    ),
    (
        "dot",
        "DNS-over-TLS on TCP/853. Works when port 853 is open; more likely to be blocked by port/application control, so it is a fallback only.",
        true,
    ),
    (
        "dns-hijack",
        "Redirect all system port-53 queries to rethinkd via iptables so apps that ignore DHCP DNS still use the encrypted upstream.",
        true,
    ),
    (
        "tls-proxy",
        "Route TCP through a user-supplied HTTPS (TLS-wrapped HTTP CONNECT) or SOCKS5-over-TLS proxy on 443 to blend with HTTPS and avoid plaintext proxy detection.",
        true,
    ),
    (
        "ech",
        "Encrypted ClientHello hides SNI, but FortiOS 8.x can block or strip ECH, and this rustls client does not advertise ECH. Treat as not guaranteed.",
        false,
    ),
    (
        "external-tunnel",
        "DPI-resistant tunnels (Xray/VLESS+REALITY, Shadowsocks, obfs4, WireGuard, Tor bridges) are the strongest option against application control, but must be run as external software; rethinkd can route the transparent proxy through them.",
        false,
    ),
];

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ProbeResult {
    pub kind: String,
    pub provider: String,
    pub url: String,
    pub ok: bool,
    pub latency_ms: f64,
    pub error: Option<String>,
}

pub struct Endpoint {
    pub kind: &'static str,
    pub provider: String,
    pub url: String,
}

/// Build the ordered candidate list for the configured preferences.
pub fn candidates(cfg: &BypassConfig) -> Vec<Endpoint> {
    let mut providers: Vec<&Provider> = if cfg.provider == "auto" || cfg.provider.is_empty() {
        PROVIDERS.iter().collect()
    } else {
        PROVIDERS.iter().filter(|p| p.id == cfg.provider).collect()
    };
    if providers.is_empty() {
        providers = PROVIDERS.iter().collect();
    }
    let mut out = Vec::new();
    if cfg.provider == "custom" || !cfg.custom_doh.trim().is_empty() {
        if !cfg.custom_doh.trim().is_empty() {
            out.push(Endpoint {
                kind: "doh",
                provider: "custom".into(),
                url: cfg.custom_doh.trim().to_string(),
            });
        }
    }
    let prefer_dot = cfg.prefer == "dot";
    if prefer_dot {
        if cfg.provider == "custom" && !cfg.custom_dot.trim().is_empty() {
            out.push(Endpoint {
                kind: "dot",
                provider: "custom".into(),
                url: cfg.custom_dot.trim().to_string(),
            });
        }
        for p in &providers {
            out.push(Endpoint { kind: "dot", provider: p.id.into(), url: p.dot.into() });
        }
        for p in &providers {
            out.push(Endpoint { kind: "doh", provider: p.id.into(), url: p.doh.into() });
        }
    } else {
        // DoH on 443 first (hardest to single out), then DoT on 853.
        for p in &providers {
            out.push(Endpoint { kind: "doh", provider: p.id.into(), url: p.doh.into() });
        }
        if cfg.provider == "custom" {
            if !cfg.custom_dot.trim().is_empty() {
                out.push(Endpoint {
                    kind: "dot",
                    provider: "custom".into(),
                    url: cfg.custom_dot.trim().to_string(),
                });
            }
        }
        for p in &providers {
            out.push(Endpoint { kind: "dot", provider: p.id.into(), url: p.dot.into() });
        }
    }
    if cfg.prefer == "plain" || cfg.prefer == "system" {
        for p in &providers {
            out.push(Endpoint { kind: "plain", provider: p.id.into(), url: p.plain.into() });
        }
    }
    out
}

pub struct ProbeReport {
    pub probes: Vec<ProbeResult>,
    pub selected: Option<ProbeResult>,
    pub started_at: i64,
    pub elapsed_ms: f64,
}

fn probe_one(endpoint: &Endpoint, timeout: Duration) -> ProbeResult {
    let start = Instant::now();
    let result = match endpoint.kind {
        "doh" => doh_probe(&endpoint.url, timeout),
        "dot" => dot_probe(&endpoint.url, timeout),
        _ => plain_probe(&endpoint.url, timeout),
    };
    let elapsed = start.elapsed();
    match result {
        Ok(_) => ProbeResult {
            kind: endpoint.kind.to_string(),
            provider: endpoint.provider.clone(),
            url: endpoint.url.clone(),
            ok: true,
            latency_ms: (elapsed.as_secs_f64() * 1000.0 * 10.0).round() / 10.0,
            error: None,
        },
        Err(err) => ProbeResult {
            kind: endpoint.kind.to_string(),
            provider: endpoint.provider.clone(),
            url: endpoint.url.clone(),
            ok: false,
            latency_ms: (elapsed.as_secs_f64() * 1000.0 * 10.0).round() / 10.0,
            error: Some(err.chars().take(240).collect()),
        },
    }
}

/// Probe candidates in order and stop at the first working endpoint (unless
/// `full` is set, in which case every candidate is tested so the UI can show
/// the complete picture).
pub fn probe_all(cfg: &BypassConfig, full: bool, timeout: Duration) -> ProbeReport {
    let started_at = crate::util::now_secs();
    let start = Instant::now();
    let list = candidates(cfg);
    let (tx, rx) = std::sync::mpsc::channel::<(usize, ProbeResult)>();
    let total = list.len();
    // Probe endpoints concurrently: one filtered/blackholed resolver must not
    // delay activation by seconds per candidate. The first working resolver
    // wins for activation; full probes wait for every endpoint for the UI.
    for (idx, endpoint) in list.into_iter().enumerate() {
        let tx = tx.clone();
        let _ = std::thread::spawn(move || {
            let result = probe_one(&endpoint, timeout);
            let _ = tx.send((idx, result));
        });
    }
    drop(tx);
    let mut ordered: Vec<Option<ProbeResult>> = vec![None; total];
    let mut probes = Vec::new();
    let mut selected: Option<ProbeResult> = None;
    let mut received = 0usize;
    while received < total {
        let (idx, result) = match rx.recv() {
            Ok(v) => v,
            Err(_) => break,
        };
        received += 1;
        if result.ok && selected.is_none() {
            selected = Some(result.clone());
        }
        if full {
            if let Some(slot) = ordered.get_mut(idx) {
                *slot = Some(result);
            }
        } else {
            probes.push(result);
            if selected.is_some() {
                break;
            }
        }
    }
    if full {
        probes = ordered.into_iter().flatten().collect();
    }
    ProbeReport {
        probes,
        selected,
        started_at,
        elapsed_ms: (start.elapsed().as_secs_f64() * 1000.0).round(),
    }
}

pub struct BypassManager {
    last: Mutex<Option<ProbeReport>>,
}

impl Default for BypassManager {
    fn default() -> Self {
        Self::new()
    }
}

impl BypassManager {
    pub fn new() -> Self {
        Self { last: Mutex::new(None) }
    }

    pub fn run_probe(&self, cfg: &BypassConfig, full: bool) -> ProbeReport {
        let report = probe_all(cfg, full, Duration::from_secs(6));
        let stash = ProbeReport {
            probes: report.probes.clone(),
            selected: report.selected.clone(),
            started_at: report.started_at,
            elapsed_ms: report.elapsed_ms,
        };
        *self.last.lock().unwrap() = Some(stash);
        report
    }

    pub fn record(&self, report: ProbeReport) {
        *self.last.lock().unwrap() = Some(report);
    }

    pub fn last_report(&self) -> Option<(Vec<ProbeResult>, Option<ProbeResult>, i64, f64)> {
        self.last
            .lock()
            .unwrap()
            .as_ref()
            .map(|r| (r.probes.clone(), r.selected.clone(), r.started_at, r.elapsed_ms))
    }

    pub fn status(&self, cfg: &BypassConfig) -> Value {
        let (probes, selected, last_at, elapsed) = match self.last_report() {
            Some((p, s, t, e)) => (p, s, t, e),
            None => (Vec::new(), None, cfg.last_probe_at, 0.0),
        };
        let prov: Vec<Value> = PROVIDERS
            .iter()
            .map(|p| json!({"id": p.id, "name": p.name, "doh": p.doh, "dot": p.dot}))
            .collect();
        let techniques: Vec<Value> = TECHNIQUES
            .iter()
            .map(|(id, desc, implemented)| json!({"id": id, "description": desc, "implemented": implemented}))
            .collect();
        json!({
            "config": cfg,
            "providers": prov,
            "probes": probes,
            "selected": selected,
            "last_probe_at": last_at,
            "elapsed_ms": elapsed,
            "techniques": techniques,
            "limitations": [
                "Cannot defeat full TLS deep inspection with a trusted CA or default-deny egress.",
                "Known DoH/DoT endpoints can be blocked by IP, SNI or application control; use a custom resolver or TLS-wrapped proxy.",
                "ECH is not implemented by this client and is stripped/blocked by FortiOS 8.x.",
                "DPI-resistant tunnels (VLESS+REALITY, Shadowsocks, obfs4, WireGuard) require external software."
            ]
        })
    }
}
