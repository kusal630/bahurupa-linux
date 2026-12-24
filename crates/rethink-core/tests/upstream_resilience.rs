//! Deterministic tests for DNS upstream hardening (no external network).

use rethink_core::dns::upstream::{
    doh_error_status, doh_exchange, fallback_dot_for_doh, Upstream,
};
use std::time::Duration;

#[test]
fn known_doh_providers_map_to_dot_fallbacks() {
    assert_eq!(
        fallback_dot_for_doh("https://dns.quad9.net/dns-query").as_deref(),
        Some("tls://dns.quad9.net:853")
    );
    assert_eq!(
        fallback_dot_for_doh("https://dns.google/dns-query").as_deref(),
        Some("tls://dns.google:853")
    );
    assert_eq!(
        fallback_dot_for_doh("https://cloudflare-dns.com/dns-query").as_deref(),
        Some("tls://cloudflare-dns.com:853")
    );
    assert_eq!(
        fallback_dot_for_doh("https://one.one.one.one/dns-query").as_deref(),
        Some("tls://one.one.one.one:853")
    );
    assert_eq!(
        fallback_dot_for_doh("https://dns.adguard-dns.com/dns-query").as_deref(),
        Some("tls://dns.adguard-dns.com:853")
    );

    // Host matching is case-insensitive, tolerates ports/trailing dots/query text.
    assert_eq!(
        fallback_dot_for_doh("https://DNS.Quad9.NET.:443/dns-query?x=1").as_deref(),
        Some("tls://dns.quad9.net:853")
    );
    assert_eq!(
        fallback_dot_for_doh("https://dns.quad9.net:8443/dns-query#frag").as_deref(),
        Some("tls://dns.quad9.net:853")
    );
}

#[test]
fn arbitrary_hosts_do_not_get_a_dot_fallback() {
    assert_eq!(fallback_dot_for_doh("https://resolver.example/dns-query"), None);
    assert_eq!(
        fallback_dot_for_doh("https://dns.quad9.net.example.com/dns-query"),
        None
    );
    assert_eq!(fallback_dot_for_doh("https://9.9.9.9/dns-query"), None);
    assert_eq!(fallback_dot_for_doh("http://dns.quad9.net/dns-query"), None);
    assert_eq!(fallback_dot_for_doh("tls://dns.quad9.net:853"), None);
    assert_eq!(fallback_dot_for_doh("not a url"), None);
    assert_eq!(fallback_dot_for_doh(""), None);
}

#[test]
fn doh_errors_parse_http_status_codes() {
    assert_eq!(
        doh_error_status("DoH HTTP 505 from https://dns.quad9.net/dns-query"),
        Some(505)
    );
    assert_eq!(
        doh_error_status(
            "DoH HTTP 505 from https://dns.quad9.net/dns-query: server rejected HTTP/1.1 (requires HTTP/2)"
        ),
        Some(505)
    );
    assert_eq!(
        doh_error_status("DoH HTTP 500 from https://resolver.example/dns-query"),
        Some(500)
    );
    assert_eq!(doh_error_status("DoH HTTP 404 from https://x/"), Some(404));
    assert_eq!(doh_error_status("timeout from 9.9.9.9"), None);
    assert_eq!(doh_error_status("DoH HTTP from https://x/"), None);
    assert_eq!(doh_error_status("DoH HTTP abc from https://x/"), None);
    assert_eq!(doh_error_status(""), None);
}

#[test]
fn non_https_doh_scheme_fails_before_network() {
    let err = doh_exchange(
        "ftp://127.0.0.1/dns-query",
        b"not-a-real-query",
        Duration::from_millis(10),
    )
    .unwrap_err();
    assert!(err.contains("unsupported url scheme"), "{err}");
}

#[test]
fn upstream_configure_validation_and_reset() {
    let up = Upstream::new();
    assert_eq!(up.kind(), "system");
    assert_eq!(up.url(), "");
    assert!(!up.endpoint().is_empty());

    assert!(up.configure("bogus", "x").is_err());
    assert!(up.configure("doh", "").is_err());
    assert!(up.configure("doh", "http://dns.quad9.net/dns-query").is_err());
    assert!(up.configure("dot", "https://dns.quad9.net/dns-query").is_err());
    assert!(up.configure("plain", "").is_err());

    up.configure("doh", "https://dns.quad9.net/dns-query").unwrap();
    assert_eq!(up.kind(), "doh");
    assert_eq!(up.url(), "https://dns.quad9.net/dns-query");
    assert_eq!(up.endpoint(), "https://dns.quad9.net/dns-query");

    // Reconfiguring replaces the previous configuration (and clears fallback state).
    up.configure("dot", "tls://dns.google:853").unwrap();
    assert_eq!(up.kind(), "dot");
    assert_eq!(up.url(), "tls://dns.google:853");
    assert_eq!(up.endpoint(), "tls://dns.google:853");
}
