//! Unit/integration tests for rethink-core public behaviour.

use rethink_core::activity::Activity;
use rethink_core::blocklists::{
    app_preset_catalog, normalise, normalise_domain_rule, normalise_rewrite_domain,
    normalise_rewrite_target, parse_auto, parse_list, BlocklistManager, BUILTIN, CATEGORIES,
    PRESETS,
};
use rethink_core::bypass::{candidates, BypassManager};
use rethink_core::config::{
    rotation_cooldown_secs, AppBypass, BypassConfig, ConfigStore, CustomList, ProxyRotationConfig,
};
use rethink_core::dns::wire::{
    answer_ips, build_query, build_reply, parse_query, qtype_id, qtype_name, rcode_of,
    rewrite_reply,
};
use rethink_core::firewall::{
    app_rules, app_rules_full, app_rules_with_bypass, dns_rules, dns_rules_with_bypass, family_of,
    is_lan_ip, listen_port, proxy_rules, Firewall,
};
use rethink_core::proxy::{
    domain_matches, fetch_public_ip_via_proxy, is_public_ip, is_transport_proxy_error,
    parse_proxies, parse_public_ip, peek_http_host, peek_sni, verify_tunnel,
};
use serde_json::json;
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn temp_dir(tag: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!(
        "rethink-core-test-{tag}-{}-{}-{n}",
        std::process::id(),
        rethink_core::config::now_secs()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn config_defaults_seed_categories_and_save_atomically() {
    let dir = temp_dir("cfg");
    let path = dir.join("config.json");
    let store = ConfigStore::new(&path, None);
    let snap = store.snapshot();
    assert!(snap.protected);
    assert_eq!(snap.firewall.policy, "allow");
    assert_eq!(snap.settings.listen, "127.0.0.1:8777");
    assert!(snap.dns.hijack);
    for cat in CATEGORIES {
        assert_eq!(snap.blocklists.categories.get(cat.id).copied(), Some(cat.default));
    }
    assert!(store.update(|c| c.firewall.policy = "block".into()).is_ok());
    let raw: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(raw["firewall"]["policy"], "block");
    assert!(!path.with_extension("tmp").exists());
    std::fs::remove_dir_all(dir).ok();
}

#[test]
#[cfg(unix)]
fn config_token_created_stable_rotated_and_group_readable() {
    use std::os::unix::fs::PermissionsExt;
    let dir = temp_dir("tok");
    let store = ConfigStore::new(dir.join("config.json"), None);
    let token = store.token();
    assert!(token.len() > 16);
    assert_eq!(store.token(), token);
    let mode = std::fs::metadata(store.token_path()).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o640);
    let rotated = store.rotate_token();
    assert_ne!(rotated, token);
    assert_eq!(store.token(), rotated);
    std::fs::remove_dir_all(dir).ok();
}

#[test]
fn config_corrupt_file_falls_back_to_defaults() {
    let dir = temp_dir("corrupt");
    let path = dir.join("config.json");
    std::fs::write(&path, "{not json").unwrap();
    let store = ConfigStore::new(&path, None);
    assert_eq!(store.snapshot().firewall.policy, "allow");
    assert!(std::fs::read_dir(&dir)
        .unwrap()
        .flatten()
        .any(|e| e.file_name().to_string_lossy().contains(".json.corrupt-")));
    std::fs::remove_dir_all(dir).ok();
}

#[test]
fn config_backup_recovers_settings_presets_bypasses_and_missing_main() {
    let dir = temp_dir("backup");
    let path = dir.join("config.json");
    let store = ConfigStore::new(&path, None);
    // First save: backed-up state A.
    store
        .update(|c| {
            c.settings.theme = "light".into();
            c.settings.start_protected = false;
            c.protected = false;
            c.firewall.policy = "block".into();
            c.firewall.apps.insert("1234".into(), "allow".into());
            c.firewall.app_presets.insert("1234".into(), "balanced".into());
            c.firewall
                .app_bypass
                .insert("1234".into(), AppBypass { dns: true, ..Default::default() });
            c.proxy.rotation.enabled = false;
            c.bypass.enabled = false;
        })
        .unwrap();
    assert!(!path.with_extension("json.bak").exists());
    // Second save: A becomes the backup, B is the live file.
    store
        .update(|c| {
            c.settings.theme = "dark".into();
            c.settings.start_protected = true;
            c.protected = true;
            c.firewall.apps.insert("1234".into(), "block".into());
        })
        .unwrap();
    let backup = path.with_extension("json.bak");
    assert!(backup.exists(), "last valid config backed up");
    let parsed: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&backup).unwrap()).unwrap();
    assert_eq!(parsed["settings"]["theme"], "light");
    assert_eq!(parsed["firewall"]["app_presets"]["1234"], "balanced");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o640);
        assert_eq!(std::fs::metadata(&backup).unwrap().permissions().mode() & 0o777, 0o640);
    }

    // Corrupt main file: settings recover from the backup, corrupt copy kept.
    std::fs::write(&path, "{\"protected\": tru").unwrap();
    let recovered = ConfigStore::new(&path, None);
    let snap = recovered.snapshot();
    assert_eq!(snap.settings.theme, "light");
    assert!(!snap.settings.start_protected);
    assert!(!snap.protected);
    assert_eq!(snap.firewall.policy, "block");
    assert_eq!(snap.firewall.apps.get("1234").map(String::as_str), Some("allow"));
    assert_eq!(snap.firewall.app_presets.get("1234").map(String::as_str), Some("balanced"));
    let bypass = snap.firewall.app_bypass.get("1234").copied().unwrap();
    assert!(bypass.dns);
    assert!(!bypass.firewall && !bypass.proxy && !bypass.hijack);
    assert!(!bypass.all() && bypass.any());
    assert!(std::fs::read_dir(&dir)
        .unwrap()
        .flatten()
        .any(|e| e.file_name().to_string_lossy().contains(".json.corrupt-")));

    // Missing main file (interrupted move/upgrade): restore from backup.
    let _ = std::fs::remove_file(&path);
    let restored = ConfigStore::new(&path, None);
    let snap = restored.snapshot();
    assert_eq!(snap.settings.theme, "light");
    assert_eq!(snap.firewall.app_presets.get("1234").map(String::as_str), Some("balanced"));
    assert!(snap.firewall.app_bypass.get("1234").unwrap().dns);
    std::fs::remove_dir_all(dir).ok();
}

#[test]
fn blocklist_per_app_presets_and_dns_bypass() {
    let catalog = app_preset_catalog();
    assert!(catalog.iter().any(|p| p["id"] == "balanced" && p["domains"].as_u64().unwrap() > 0));
    assert!(catalog.iter().all(|p| p["source"].as_str().unwrap_or("").len() > 8));

    let dir = temp_dir("app-presets");
    let mgr = BlocklistManager::new(dir.join("cache"));
    let mut cats = BTreeMap::new();
    for cat in CATEGORIES {
        cats.insert(cat.id.to_string(), false);
    }
    let block = vec!["blocked.test".to_string()];
    let allow = vec!["ok.tiktok.com".to_string(), "allowed.test".to_string()];
    mgr.configure(&cats, &[], &block, &allow, &BTreeMap::new());
    // No global list blocks social domains when categories are off and no preset is set.
    assert_eq!(mgr.check_for_app("tiktok.com", None, false), None);
    // A per-app preset blocks its curated domains without enabling global categories.
    assert_eq!(
        mgr.check_for_app("tiktok.com", Some("social"), false).as_deref(),
        Some("preset:social")
    );
    // Global allow rules (the Unblock action) win for every app and preset.
    assert_eq!(mgr.check_for_app("ok.tiktok.com", Some("social"), false), None);
    assert_eq!(mgr.check_for_app("sub.ok.tiktok.com", Some("social"), false), None);
    // Global rules still apply to apps with a preset.
    assert_eq!(
        mgr.check_for_app("x.blocked.test", Some("balanced"), false).as_deref(),
        Some("domain:block")
    );
    // DNS bypass skips global blocklists and per-app presets.
    assert_eq!(mgr.check_for_app("x.blocked.test", Some("social"), true), None);
    assert_eq!(mgr.check_for_app("tiktok.com", Some("social"), true), None);
    // Unknown presets are harmless (global filtering only).
    assert_eq!(mgr.check_for_app("x.blocked.test", Some("no-such-preset"), false).as_deref(), Some("domain:block"));
    std::fs::remove_dir_all(dir).ok();
}

#[test]
fn config_export_omits_token_and_import_validates() {
    let dir = temp_dir("import");
    let store = ConfigStore::new(dir.join("config.json"), None);
    store.update(|c| c.settings.listen = "127.0.0.1:19999".into()).unwrap();
    store.update(|c| c.settings.theme = "light".into()).unwrap();
    let exported = store.export_value();
    assert!(exported.get("token").is_none());
    assert!(exported.get("bypass").is_some());
    assert!(!exported.to_string().contains(&store.token()));

    // Unknown top-level key and non-object section are rejected.
    assert!(store.import_value(&json!({"nope": 1})).is_err());
    assert!(store.import_value(&json!({"proxy": "socks"})).is_err());
    assert!(store.import_value(&json!({"protected": "yes"})).is_err());

    // Import applies values, ignores settings.listen, clamps block_mode.
    store
        .import_value(&json!({
            "domains": {"block": ["via-import.test"], "allow": []},
            "dns": {"block_mode": "explode"},
            "settings": {"theme": "true-black", "listen": "0.0.0.0:1"}
        }))
        .unwrap();
    let snap = store.snapshot();
    assert_eq!(snap.domains.block, vec!["via-import.test".to_string()]);
    assert_eq!(snap.dns.block_mode, "sinkhole");
    assert_eq!(snap.settings.theme, "true-black");
    assert_eq!(snap.settings.listen, "127.0.0.1:19999");
    std::fs::remove_dir_all(dir).ok();
}

#[test]
fn activity_log_caps_and_counts() {
    let act = Activity::new(3);
    for i in 0..5 {
        act.dns_query(
            &format!("domain{i}.test"),
            "A",
            "127.0.0.1:53",
            i % 2 == 0,
            if i % 2 == 0 { Some("builtin") } else { None },
        );
    }
    assert_eq!(act.log(10).len(), 3);
    // Blocked queries keep their own retained ring even after allowed queries
    // evict them from the rolling query log.
    let blocked_log = act.blocked_log(10);
    assert_eq!(blocked_log.len(), 3);
    assert!(blocked_log.iter().all(|e| e["blocked"] == true));
    assert!(blocked_log.iter().any(|e| e["name"] == "domain0.test"));
    let blocked_events = act.blocked_events(10);
    assert_eq!(blocked_events.len(), 3);
    assert!(blocked_events.iter().all(|e| e["action"] == "blocked"));
    let stats = act.dns_stats();
    assert_eq!(stats["queries"], 5);
    assert_eq!(stats["blocked"], 3);
    assert!((stats["block_rate"].as_f64().unwrap() - 60.0).abs() < 0.001);
    assert_eq!(stats["series"].as_array().unwrap().len(), 60);
    assert_eq!(stats["hourly"].as_array().unwrap().len(), 24);
    // Firewall drops and mode changes show up in the activity feed.
    act.firewall_event(1000, "demo-app", 4);
    assert!(act.events(1)[0]["kind"] == "firewall");
    assert!(act.blocked_events(1)[0]["kind"] == "firewall");
    act.system_event("Filtering mode set to Firewall only");
    assert!(act.events(1)[0]["kind"] == "system");
    act.proxy_event("adult.test (category:adult)", "blocked");
    assert!(act.events(1)[0]["kind"] == "proxy");
    assert!(act.blocked_events(1)[0]["name"] == "adult.test (category:adult)");
    // Clearing the query log also clears the retained blocked query log.
    act.clear_log();
    assert!(act.log(10).is_empty());
    assert!(act.blocked_log(10).is_empty());
    assert_eq!(act.dns_stats()["blocked"], 3);
}

#[test]
fn activity_attributes_blocked_domains_to_source_apps() {
    let act = Activity::new(50);
    act.dns_query_with_app("tracker.test", "A", "127.0.0.1:40000", true, Some("adult"), Some("firefox"), Some(1000));
    act.dns_query_with_app("tracker.test", "AAAA", "127.0.0.1:40001", true, Some("adult"), Some("firefox"), Some(1000));
    act.dns_query_with_app("tracker.test", "A", "127.0.0.1:40002", true, Some("adult"), Some("curl"), Some(1000));
    act.dns_query_with_app("other.test", "A", "127.0.0.1:40003", true, Some("adult"), None, None);
    act.dns_query_with_app("allowed.test", "A", "127.0.0.1:40004", false, None, Some("firefox"), Some(1000));
    act.proxy_event_with_app("tracker.test (adult)", "blocked", Some("chrome"), Some(1000));

    let log = act.blocked_log(10);
    assert!(log.iter().any(|e| e["name"] == "tracker.test" && e["app"] == "firefox" && e["uid"] == 1000));
    assert_eq!(act.blocked_counts_by_uid().get(&1000).copied(), Some(3));
    let recent = act.recent_blocked_by_uid(2);
    assert_eq!(recent.get(&1000).map(Vec::len), Some(2));
    assert!(recent[&1000].iter().all(|e| e["uid"] == 1000));
    let queries = act.recent_queries(5);
    assert_eq!(queries.len(), 5);
    assert!(queries.iter().any(|q| q["name"] == "allowed.test" && q["blocked"] == false));
    let events = act.blocked_events(10);
    assert!(events.iter().any(|e| e["kind"] == "dns" && e["app"] == "firefox"));
    assert!(events.iter().any(|e| e["kind"] == "proxy" && e["app"] == "chrome"));

    let stats = act.dns_stats();
    let tracker = stats["top_blocked"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["domain"] == "tracker.test")
        .unwrap();
    let apps = tracker["apps"].as_array().unwrap();
    assert!(apps.iter().any(|a| a["app"] == "firefox" && a["count"] == 2), "{tracker}");
    assert!(apps.iter().any(|a| a["app"] == "curl" && a["count"] == 1), "{tracker}");
    assert!(apps.iter().any(|a| a["app"] == "chrome" && a["count"] == 1), "{tracker}");
    let other = stats["top_blocked"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["domain"] == "other.test")
        .unwrap();
    assert!(other["apps"]
        .as_array()
        .unwrap()
        .iter()
        .any(|a| a["app"] == "Unknown app" && a["count"] == 1), "{other}");

    let domains = stats["top_domains"].as_array().unwrap();
    let allowed = domains
        .iter()
        .find(|d| d["domain"] == "allowed.test")
        .expect("allowed domain in top_domains");
    assert_eq!(allowed["count"], 1);
    assert_eq!(allowed["allowed"], 1);
    assert_eq!(allowed["blocked"], 0);
    assert!(allowed["apps"]
        .as_array()
        .unwrap()
        .iter()
        .any(|a| a["app"] == "firefox" && a["count"] == 1), "{allowed}");
    let tracker_all = domains
        .iter()
        .find(|d| d["domain"] == "tracker.test")
        .expect("blocked domain in top_domains");
    assert_eq!(tracker_all["count"], 4);
    assert_eq!(tracker_all["blocked"], 4);
    assert_eq!(tracker_all["allowed"], 0);
    assert!(tracker_all["apps"]
        .as_array()
        .unwrap()
        .iter()
        .any(|a| a["app"] == "firefox" && a["count"] == 2), "{tracker_all}");
}

#[test]
fn dns_wire_query_and_block_replies() {
    let q = build_query(0x2222, "blocked.test", 1);
    let parsed = parse_query(&q).unwrap();
    assert_eq!(parsed.id, 0x2222);
    assert_eq!(parsed.questions[0].0, "blocked.test");
    assert_eq!(parsed.questions[0].1, 1);
    assert_eq!(qtype_name(1), "A");
    assert_eq!(qtype_id("AAAA"), Some(28));

    let sink = build_reply(&q, "sinkhole").unwrap();
    assert_eq!(rcode_of(&sink), 0);
    assert_eq!(answer_ips(&sink), vec!["0.0.0.0".to_string()]);

    let q6 = build_query(1, "v6.test", 28);
    let sink6 = build_reply(&q6, "sinkhole").unwrap();
    assert_eq!(answer_ips(&sink6), vec!["::".to_string()]);

    for (mode, rcode) in [("nxdomain", 3), ("servfail", 2), ("refused", 5)] {
        let reply = build_reply(&q, mode).unwrap();
        assert_eq!(rcode_of(&reply), rcode, "mode {mode}");
        assert!(answer_ips(&reply).is_empty());
    }
    // Malformed input is rejected.
    assert!(parse_query(&[0u8; 4]).is_err());
    assert!(build_reply(&[0u8; 4], "sinkhole").is_err());
}

#[test]
fn blocklists_normalise_parse_and_match() {
    assert_eq!(normalise("  Example.COM. "), Some("example.com".into()));
    assert_eq!(normalise("0.0.0.0 ads.example.com"), Some("ads.example.com".into()));
    assert_eq!(normalise("||ads.example.com^"), Some("ads.example.com".into()));
    assert_eq!(normalise("||ads.example.com^$third-party"), Some("ads.example.com".into()));
    assert_eq!(normalise("*.wild.example"), Some("wild.example".into()));
    assert_eq!(normalise("address=/ads.example.com/"), Some("ads.example.com".into()));
    assert_eq!(normalise("# comment"), None);
    assert_eq!(normalise(""), None);
    assert_eq!(normalise("bad..domain"), None);

    let hosts = parse_list("0.0.0.0 ads.test\n127.0.0.1 tracker.test\n::1 v6.test\n", "hosts");
    assert!(hosts.contains("ads.test"));
    assert!(hosts.contains("tracker.test"));
    assert!(hosts.contains("v6.test"));
    assert!(!hosts.contains("0.0.0.0"));
    let domains = parse_list("one.test\ntwo.test\n", "domains");
    assert!(domains.contains("one.test") && domains.contains("two.test"));
    let auto_hosts = parse_auto("0.0.0.0 ads.test\n127.0.0.1 tracker.test\n");
    assert!(auto_hosts.contains("ads.test") && auto_hosts.contains("tracker.test"));
    let auto_mixed = parse_auto("*.wild.example\n||ad.example^$third-party\nplain.example\n");
    assert!(auto_mixed.contains("wild.example"), "{auto_mixed:?}");
    assert!(auto_mixed.contains("ad.example"), "{auto_mixed:?}");
    assert!(auto_mixed.contains("plain.example"), "{auto_mixed:?}");
    let adblock = parse_list("||ad.example^$third-party\n@@good.example\n", "adblock");
    assert!(adblock.contains("ad.example"));
    assert!(!adblock.contains("good.example"));

    let dir = temp_dir("bl");
    let mgr = BlocklistManager::new(dir.join("cache"));
    let mut cats = BTreeMap::new();
    for cat in CATEGORIES {
        cats.insert(cat.id.to_string(), cat.default);
    }
    let block = vec!["blocked.test".to_string()];
    let allow = vec!["allowed.test".to_string(), "sub.blocked.test".to_string()];
    let preset_url = PRESETS[0].url.to_string();
    mgr.configure(
        &cats,
        &[
            CustomList { id: "c1".into(), url: "https://x/list".into(), enabled: true },
            CustomList { id: "p1".into(), url: preset_url.clone(), enabled: true },
        ],
        &block,
        &allow,
        &BTreeMap::new(),
    );
    assert!(BUILTIN.contains(&"doubleclick.net"));
    assert_eq!(mgr.check("doubleclick.net").as_deref(), Some("builtin"));
    assert_eq!(mgr.check("x.doubleclick.net").as_deref(), Some("builtin"));
    assert_eq!(mgr.check("blocked.test").as_deref(), Some("domain:block"));
    assert_eq!(mgr.check("sub.blocked.test"), None);
    assert_eq!(mgr.check("allowed.test"), None);
    assert_eq!(mgr.check("example.com"), None);
    let stats = mgr.stats();
    assert!(stats["categories"].as_array().unwrap().len() >= 7);
    assert!(stats["totals"]["domains"].as_u64().unwrap() >= BUILTIN.len() as u64);
    assert!(stats["categories"]
        .as_array()
        .unwrap()
        .iter()
        .all(|c| !c["description"].as_str().unwrap_or("").is_empty()));
    let presets = stats["presets"].as_array().unwrap();
    assert_eq!(presets.len(), PRESETS.len());
    let p0 = presets.iter().find(|p| p["id"] == PRESETS[0].id).unwrap();
    assert_eq!(p0["added"], true, "{p0}");
    assert_eq!(p0["custom_id"], "p1", "{p0}");
    let c = stats["custom"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == "p1")
        .unwrap();
    assert_eq!(c["name"], PRESETS[0].name, "{c}");
    std::fs::remove_dir_all(dir).ok();
}

#[test]
fn firewall_rule_generation_separates_families_and_dry_run() {
    assert_eq!(family_of("/usr/sbin/iptables"), 4);
    assert_eq!(family_of("/usr/sbin/ip6tables"), 6);
    assert_eq!(listen_port(&["127.0.0.42:5300".into()], 53), 5300);
    assert_eq!(listen_port(&[], 53), 53);
    assert!(is_lan_ip("192.168.1.20"));
    assert!(is_lan_ip("10.0.0.5"));
    assert!(is_lan_ip("127.0.0.1"));
    assert!(is_lan_ip("::1"));
    assert!(is_lan_ip("100.64.0.1"));
    assert!(is_lan_ip("100.109.96.22"));
    assert!(is_lan_ip("fd7a:115c:a1e0::947:6017"));
    assert!(!is_lan_ip("1.1.1.1"));

    let mut apps = BTreeMap::new();
    apps.insert("1000".to_string(), "block".to_string());
    apps.insert("1001".to_string(), "allow".to_string());
    let allow_policy = app_rules("allow", &apps, 0);
    assert!(allow_policy.iter().any(|r| r.contains(&"DROP".to_string())
        && r.contains(&"1000".to_string())));
    assert!(!allow_policy.iter().any(|r| r.contains(&"1001".to_string())));
    // Own UID is always exempted first.
    assert!(allow_policy[0].contains(&"0".to_string()));

    let block_policy = app_rules("block", &apps, 0);
    assert!(block_policy.iter().any(|r| r.contains(&"1001".to_string())
        && r.contains(&"RETURN".to_string())));
    let last = block_policy.last().unwrap();
    assert!(last.contains(&"DROP".to_string()));
    assert!(last.iter().any(|x| x == "rethink-default"));

    let denylist = vec!["203.0.113.0/24".to_string(), "2001:db8::/32".to_string()];
    let adv4 = app_rules_full("allow", &apps, 0, &denylist, true, 4);
    assert!(adv4.iter().any(|r| r.iter().any(|x| x == "rethink-quic")));
    assert!(adv4.iter().any(|r| r.contains(&"203.0.113.0/24".to_string())));
    assert!(!adv4.iter().any(|r| r.contains(&"2001:db8::/32".to_string())));
    let adv6 = app_rules_full("allow", &apps, 0, &denylist, true, 6);
    assert!(adv6.iter().any(|r| r.contains(&"2001:db8::/32".to_string())));
    assert!(!adv6.iter().any(|r| r.contains(&"203.0.113.0/24".to_string())));
    assert!(!app_rules_full("allow", &apps, 0, &denylist, false, 4)
        .iter()
        .any(|r| r.iter().any(|x| x == "rethink-quic")));

    // Per-app firewall bypass UIDs RETURN before QUIC/IP/policy drops.
    let bypass_rules = app_rules_with_bypass("block", &apps, 0, &[1000, 0], &denylist, true, 4);
    let bypass_idx = bypass_rules
        .iter()
        .position(|r| r.contains(&"rethink-app-bypass".to_string()) && r.contains(&"1000".to_string()))
        .expect("bypassed UID rule present");
    let drop_idx = bypass_rules
        .iter()
        .position(|r| r.contains(&"DROP".to_string()))
        .expect("policy drop present");
    assert!(bypass_idx < drop_idx);
    assert_eq!(
        bypass_rules
            .iter()
            .filter(|r| r.iter().any(|x| x == "rethink-app-bypass"))
            .count(),
        1,
        "own UID is not duplicated as a bypass rule"
    );

    let dns4 = dns_rules(5300, 0, 4);
    assert!(dns4.iter().any(|r| r.contains(&"127.0.0.0/8".to_string())));
    assert!(dns4.iter().filter(|r| r.contains(&"--to-ports".to_string())).count() == 2);
    // Tailscale MagicDNS and tailnet CIDRs must RETURN before DNS redirect.
    let dns_red = dns4.iter().position(|r| r.contains(&"REDIRECT".to_string())).unwrap();
    for needle in ["tailscale0", "100.64.0.0/10", "100.100.100.100/32"] {
        let idx = dns4.iter().position(|r| r.contains(&needle.to_string())).unwrap();
        assert!(idx < dns_red, "DNS Tailscale exempt {needle} must precede REDIRECT");
    }
    let dns_bypass = dns_rules_with_bypass(5300, 0, &[2000, 0, 2000], 4);
    let uid_idx = dns_bypass
        .iter()
        .position(|r| r.contains(&"2000".to_string()))
        .expect("DNS hijack bypass UID present");
    let redirect_idx = dns_bypass
        .iter()
        .position(|r| r.contains(&"REDIRECT".to_string()))
        .unwrap();
    assert!(uid_idx < redirect_idx);
    assert_eq!(
        dns_bypass.iter().filter(|r| r.contains(&"2000".to_string())).count(),
        1
    );
    let dns6 = dns_rules(5300, 0, 6);
    assert!(dns6.iter().any(|r| r.contains(&"::1/128".to_string())));
    assert!(!dns6.iter().any(|r| r.contains(&"127.0.0.0/8".to_string())));
    let dns6_red = dns6.iter().position(|r| r.contains(&"REDIRECT".to_string())).unwrap();
    let ts6_idx = dns6.iter().position(|r| r.contains(&"fd7a:115c:a1e0::/48".to_string())).unwrap();
    assert!(ts6_idx < dns6_red);

    let exempt = vec!["162.159.192.0/20".to_string(), "2606:4700:103::/48".to_string(), "bogus".to_string()];
    let proxy4 = proxy_rules(8080, 0, true, &exempt, &[124, 0, 124], 4);
    assert!(proxy4.iter().any(|r| r.contains(&"192.168.0.0/16".to_string())));
    assert!(proxy4.iter().any(|r| r.contains(&"8080".to_string())));
    // Tunnel endpoints on public Cloudflare ranges must RETURN before REDIRECT.
    let ret_idx = proxy4.iter().position(|r| r.contains(&"162.159.192.0/20".to_string())).unwrap();
    let red_idx = proxy4.iter().position(|r| r.contains(&"REDIRECT".to_string())).unwrap();
    assert!(ret_idx < red_idx);
    assert!(!proxy4.iter().any(|r| r.contains(&"2606:4700:103::/48".to_string())));
    assert!(!proxy4.iter().any(|r| r.contains(&"bogus".to_string())));
    // Exempt helper UIDs (e.g. Tor) return before REDIRECT; duplicates ignored.
    let uid_returns: Vec<&Vec<String>> = proxy4
        .iter()
        .filter(|r| r.contains(&"--uid-owner".to_string()) && r.contains(&"124".to_string()))
        .collect();
    assert_eq!(uid_returns.len(), 1);
    let uid_ret_idx = proxy4.iter().position(|r| r.contains(&"124".to_string())).unwrap();
    assert!(uid_ret_idx < red_idx);
    let proxy6 = proxy_rules(8080, 0, true, &exempt, &[124], 6);
    assert!(proxy6.iter().any(|r| r.contains(&"fc00::/7".to_string())));
    assert!(proxy6.iter().any(|r| r.contains(&"2606:4700:103::/48".to_string())));
    assert!(proxy6.iter().any(|r| r.contains(&"124".to_string()) && r.contains(&"RETURN".to_string())));
    assert!(!proxy6.iter().any(|r| r.contains(&"192.168.".to_string())));
    assert!(!proxy6.iter().any(|r| r.contains(&"162.159.192.0/20".to_string())));
    // Tailscale exemptions are always present, even with bypass_lan=false.
    let proxy4_no_lan = proxy_rules(8080, 0, false, &[], &[], 4);
    let no_lan_red = proxy4_no_lan.iter().position(|r| r.contains(&"REDIRECT".to_string())).unwrap();
    for needle in ["tailscale0", "100.64.0.0/10", "100.100.100.100/32"] {
        let idx = proxy4_no_lan.iter().position(|r| r.contains(&needle.to_string())).unwrap();
        assert!(idx < no_lan_red, "proxy Tailscale exempt {needle} must precede REDIRECT");
    }
    assert!(proxy6.iter().any(|r| r.contains(&"tailscale0".to_string())));
    assert!(proxy6.iter().any(|r| r.contains(&"fd7a:115c:a1e0::/48".to_string())));
    // App firewall also returns tailnet traffic before policy drops/QUIC block.
    let app4_ts = app_rules_full("block", &apps, 0, &[], true, 4);
    let app_drop = app4_ts.iter().position(|r| r.contains(&"rethink-default".to_string())).unwrap();
    let app_ts = app4_ts.iter().position(|r| r.contains(&"tailscale0".to_string())).unwrap();
    assert!(app_ts < app_drop);
    assert!(app4_ts.iter().any(|r| r.contains(&"100.64.0.0/10".to_string())));

    // A configured transparent proxy forces QUIC drops so browsers fall back
    // to TCP through the proxy even when firewall.block_quic is off.
    let dir=temp_dir("fw-quic");
    let store_q = std::sync::Arc::new(ConfigStore::new(dir.join("config.json"), None));
    store_q.update(|c| c.proxy.enabled = true).unwrap();
    let fw_q = Firewall::new(store_q, true);
    fw_q.set_listener_ready(true, true);
    let rules_q = fw_q.apply().unwrap();
    assert!(rules_q.iter().any(|r| r.iter().any(|x| x == "rethink-quic")));
    std::fs::remove_dir_all(dir).ok();

    // Dry-run firewall never executes iptables yet reports success.
    let dir = temp_dir("fw");
    let store = std::sync::Arc::new(ConfigStore::new(dir.join("config.json"), None));
    let fw = Firewall::new(store, true);
    let rules = fw.apply().unwrap();
    assert!(!rules.is_empty());
    assert!(rules.iter().any(|r| r.iter().any(|x| x == "REDIRECT")));
    assert_eq!(fw.last_error(), None);
    assert_eq!(fw.status()["dry_run"], serde_json::json!(true));
    // A dead/unbound DNS listener must never get a redirect installed.
    fw.set_dns_listener_ready(false);
    let no_dns = fw.apply().unwrap();
    assert!(!no_dns.iter().any(|r| r.iter().any(|x| x == "REDIRECT")));
    let cleared = fw.clear().unwrap();
    // Cleanup removes jumps and deletes our chains, not just flushes them.
    assert!(cleared.iter().any(|r| r.iter().any(|x| x == "-D")));
    assert!(cleared.iter().any(|r| r.iter().any(|x| x == "-X")));
    assert_eq!(fw.applied(), false);
    std::fs::remove_dir_all(dir).ok();
}

#[test]
fn proxy_sni_and_domain_matching() {
    fn hello(host: &str) -> Vec<u8> {
        let name = host.as_bytes();
        let mut body = Vec::new();
        body.push(0x01); // client_hello
        body.extend_from_slice(&[0, 0, 0]); // length placeholder
        body.extend_from_slice(&[0x03, 0x03]); // legacy version
        body.extend_from_slice(&[0u8; 32]); // random
        body.push(0); // session id len
        body.extend_from_slice(&2u16.to_be_bytes());
        body.extend_from_slice(&[0x13, 0x01]);
        body.push(1);
        body.push(0);
        let mut ext = Vec::new();
        // server_name extension (type 0)
        ext.extend_from_slice(&0u16.to_be_bytes());
        let entry_len = (name.len() + 3) as u16;
        ext.extend_from_slice(&(entry_len + 2).to_be_bytes());
        ext.extend_from_slice(&(entry_len).to_be_bytes());
        ext.push(0); // host_name
        ext.extend_from_slice(&(name.len() as u16).to_be_bytes());
        ext.extend_from_slice(name);
        body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
        body.extend_from_slice(&ext);
        let handshake_len = body.len() - 4;
        body[1] = ((handshake_len >> 16) & 0xff) as u8;
        body[2] = ((handshake_len >> 8) & 0xff) as u8;
        body[3] = (handshake_len & 0xff) as u8;
        let mut record = vec![0x16, 0x03, 0x01];
        record.extend_from_slice(&(body.len() as u16).to_be_bytes());
        record.extend_from_slice(&body);
        record
    }
    assert_eq!(peek_sni(&hello("Example.COM")).as_deref(), Some("example.com"));
    assert_eq!(peek_sni(&[0u8; 3]), None);
    assert_eq!(peek_sni(b"GET / HTTP/1.1\r\n"), None);
    assert_eq!(
        peek_http_host(b"GET /video HTTP/1.1\r\nHost: Example.COM:8080\r\n\r\n").as_deref(),
        Some("example.com")
    );
    assert_eq!(
        peek_http_host(b"POST / HTTP/1.0\r\nhost: ads.test\r\n").as_deref(),
        Some("ads.test")
    );
    assert_eq!(peek_http_host(b"GET / HTTP/1.1\r\n"), None);

    // SNI/Host enforcement uses the exact same configured blocklist manager as
    // DNS filtering (allow rules win, wildcard/regex rules work).
    let dir = temp_dir("proxy-block");
    let mgr = BlocklistManager::new(dir.join("cache"));
    let mut cats = BTreeMap::new();
    for cat in CATEGORIES {
        cats.insert(cat.id.to_string(), false);
    }
    mgr.configure(
        &cats,
        &[],
        &["pornhub.com".to_string(), "*.adult.test".to_string()],
        &["ok.pornhub.com".to_string()],
        &BTreeMap::new(),
    );
    assert_eq!(mgr.check("pornhub.com").as_deref(), Some("domain:block"));
    assert_eq!(mgr.check("video.adult.test").as_deref(), Some("domain:block"));
    assert_eq!(mgr.check("ok.pornhub.com"), None);
    std::fs::remove_dir_all(dir).ok();

    let patterns = vec!["*.local".to_string(), "bank.example".to_string(), ".internal".to_string()];
    assert!(domain_matches("printer.local", &patterns));
    assert!(domain_matches("bank.example", &patterns));
    assert!(domain_matches("svc.internal", &patterns));
    assert!(!domain_matches("example.com", &patterns));
    assert!(!domain_matches("notlocal", &patterns));
}

#[test]
fn proxy_import_parses_supported_formats() {
    let text = "\
# comment line
http://alice:s%40cret@proxy.example:8080#Office%20HTTP
socks5://bob:pw@10.0.0.2:1080
https://secure.example:443
socks5s://[2001:db8::1]:9443
plain.example:3128
user:pass@1.2.3.4:8888
ftp://unsupported.example:21
not a proxy
http://alice:s%40cret@proxy.example:8080#dup
";
    let parsed = parse_proxies(text);
    assert_eq!(parsed.len(), 6, "{parsed:?}");
    assert_eq!(parsed[0].kind, "http");
    assert_eq!(parsed[0].host, "proxy.example");
    assert_eq!(parsed[0].port, 8080);
    assert_eq!(parsed[0].username, "alice");
    assert_eq!(parsed[0].password, "s@cret");
    assert_eq!(parsed[0].name, "Office HTTP");
    assert_eq!(parsed[1].kind, "socks5");
    assert_eq!(parsed[1].host, "10.0.0.2");
    assert_eq!(parsed[2].kind, "https");
    assert_eq!(parsed[3].kind, "socks5s");
    assert_eq!(parsed[3].host, "2001:db8::1");
    assert_eq!(parsed[3].port, 9443);
    assert_eq!(parsed[4].kind, "http");
    assert_eq!(parsed[4].host, "plain.example");
    assert_eq!(parsed[5].username, "user");
    assert_eq!(parsed[5].password, "pass");

    // Comma / semicolon separated list.
    let list = parse_proxies("http://a.example:1, socks5://b.example:2; c.example:3");
    assert_eq!(list.len(), 3);
    assert_eq!(list[1].kind, "socks5");
    assert_eq!(list[2].kind, "http");

    // JSON array + config object + base64 subscription.
    let arr = parse_proxies(
        r#"[{"name":"One","type":"socks5","host":"s1.example","port":1080,"username":"u","password":"p"},
            {"type":"https","host":"h.example","port":"8443"}]"#,
    );
    assert_eq!(arr.len(), 2);
    assert_eq!(arr[0].name, "One");
    assert_eq!(arr[1].kind, "https");
    assert_eq!(arr[1].port, 8443);
    let cfg = parse_proxies(r#"{"proxy":{"type":"http","host":"c.example","port":8080}}"#);
    assert_eq!(cfg.len(), 1);
    assert_eq!(cfg[0].host, "c.example");
    let b64 = "aHR0cDovL3U6cEBiLmV4YW1wbGU6ODA4MApzb2NrczU6Ly9zLmV4YW1wbGU6MTA4MA==";
    let decoded = parse_proxies(b64);
    assert_eq!(decoded.len(), 2);
    assert_eq!(decoded[0].username, "u");
    assert_eq!(decoded[0].password, "p");
    assert_eq!(decoded[1].kind, "socks5");
    assert!(parse_proxies("nothing useful").is_empty());
}

fn spawn_echo_server() -> u16 {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            std::thread::spawn(move || {
                let mut s = stream;
                let mut buf = [0u8; 1024];
                while let Ok(n) = s.read(&mut buf) {
                    if n == 0 || s.write_all(&buf[..n]).is_err() {
                        break;
                    }
                }
            });
        }
    });
    port
}

fn relay_streams(a: TcpStream, b: TcpStream) {
    let (mut ar, mut aw) = (a.try_clone().unwrap(), a);
    let (mut br, mut bw) = (b.try_clone().unwrap(), b);
    let t = std::thread::spawn(move || {
        let _ = std::io::copy(&mut ar, &mut bw);
        let _ = bw.shutdown(std::net::Shutdown::Write);
    });
    let _ = std::io::copy(&mut br, &mut aw);
    let _ = aw.shutdown(std::net::Shutdown::Write);
    let _ = t.join();
}

fn spawn_http_connect_proxy(require_auth: Option<(&'static str, &'static str)>) -> u16 {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let require = require_auth;
            std::thread::spawn(move || {
                let mut client = stream;
                let _ = client.set_read_timeout(Some(Duration::from_secs(5)));
                let mut head = Vec::new();
                let mut byte = [0u8; 1];
                while head.len() < 16384 {
                    match client.read(&mut byte) {
                        Ok(0) => return,
                        Ok(_) => {
                            head.push(byte[0]);
                            if head.ends_with(b"\r\n\r\n") {
                                break;
                            }
                        }
                        Err(_) => return,
                    }
                }
                let text = String::from_utf8_lossy(&head).to_string();
                if let Some((user, pass)) = require {
                    // base64("user:pass") for the test credentials.
                    let expected = format!(
                        "Proxy-Authorization: Basic {}",
                        rethink_core::proxy::base64_encode(format!("{user}:{pass}").as_bytes())
                    );
                    if !text.to_ascii_lowercase().contains(&expected.to_ascii_lowercase()) {
                        let _ = client.write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n");
                        return;
                    }
                }
                let first = text.lines().next().unwrap_or("");
                let target = first.split_whitespace().nth(1).unwrap_or("");
                if let Ok(upstream) = TcpStream::connect(target) {
                    let _ = client.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n");
                    relay_streams(client, upstream);
                } else {
                    let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n");
                }
            });
        }
    });
    port
}

fn spawn_socks5_proxy(require_auth: Option<(&'static str, &'static str)>) -> u16 {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let require = require_auth;
            std::thread::spawn(move || {
                let mut client = stream;
                let _ = client.set_read_timeout(Some(Duration::from_secs(5)));
                let mut greeting = [0u8; 2];
                if client.read_exact(&mut greeting).is_err() || greeting[0] != 5 {
                    return;
                }
                let mut methods = vec![0u8; greeting[1] as usize];
                if client.read_exact(&mut methods).is_err() {
                    return;
                }
                if let Some((user, pass)) = require {
                    if !methods.contains(&2) {
                        let _ = client.write_all(&[5, 0xff]);
                        return;
                    }
                    let _ = client.write_all(&[5, 2]);
                    let mut ver = [0u8; 1];
                    if client.read_exact(&mut ver).is_err() || ver[0] != 1 {
                        return;
                    }
                    let mut ulen = [0u8; 1];
                    let _ = client.read_exact(&mut ulen);
                    let mut uname = vec![0u8; ulen[0] as usize];
                    let _ = client.read_exact(&mut uname);
                    let mut plen = [0u8; 1];
                    let _ = client.read_exact(&mut plen);
                    let mut passwd = vec![0u8; plen[0] as usize];
                    let _ = client.read_exact(&mut passwd);
                    if uname != user.as_bytes() || passwd != pass.as_bytes() {
                        let _ = client.write_all(&[1, 1]);
                        return;
                    }
                    let _ = client.write_all(&[1, 0]);
                } else {
                    let _ = client.write_all(&[5, 0]);
                }
                let mut req = [0u8; 4];
                if client.read_exact(&mut req).is_err() || req[0] != 5 || req[1] != 1 {
                    return;
                }
                let host = match req[3] {
                    1 => {
                        let mut b = [0u8; 4];
                        let _ = client.read_exact(&mut b);
                        std::net::Ipv4Addr::from(b).to_string()
                    }
                    4 => {
                        let mut b = [0u8; 16];
                        let _ = client.read_exact(&mut b);
                        std::net::Ipv6Addr::from(b).to_string()
                    }
                    3 => {
                        let mut l = [0u8; 1];
                        let _ = client.read_exact(&mut l);
                        let mut b = vec![0u8; l[0] as usize];
                        let _ = client.read_exact(&mut b);
                        String::from_utf8_lossy(&b).to_string()
                    }
                    _ => return,
                };
                let mut port_b = [0u8; 2];
                let _ = client.read_exact(&mut port_b);
                let port = u16::from_be_bytes(port_b);
                let target = format!("{}:{}", host, port);
                if let Ok(upstream) = TcpStream::connect(&target) {
                    let _ = client.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0]);
                    relay_streams(client, upstream);
                } else {
                    let _ = client.write_all(&[5, 4, 0, 1, 0, 0, 0, 0, 0, 0]);
                }
            });
        }
    });
    port
}

/// HTTP CONNECT proxy that answers the tunneled HTTP GET with a fixed IP body.
fn spawn_ip_echo_http_proxy(ip: &'static str) -> u16 {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            std::thread::spawn(move || {
                let mut client = stream;
                let _ = client.set_read_timeout(Some(Duration::from_secs(5)));
                let mut head = Vec::new();
                let mut b = [0u8; 1];
                while head.len() < 16384 {
                    match client.read(&mut b) {
                        Ok(0) => return,
                        Ok(_) => {
                            head.push(b[0]);
                            if head.ends_with(b"\r\n\r\n") {
                                break;
                            }
                        }
                        Err(_) => return,
                    }
                }
                let _ = client.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n");
                // Read the tunneled HTTP request before replying.
                let _ = client.set_read_timeout(Some(Duration::from_millis(500)));
                let mut get = Vec::new();
                let mut buf = [0u8; 512];
                loop {
                    match client.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => {
                            get.extend_from_slice(&buf[..n]);
                            if get.windows(4).any(|w| w == b"\r\n\r\n") || get.len() > 4096 {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
                let body = format!("{ip}\n");
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = client.write_all(resp.as_bytes());
                let _ = client.flush();
                let _ = client.shutdown(std::net::Shutdown::Write);
            });
        }
    });
    port
}

/// SOCKS5 proxy that ignores the requested target and serves a fixed IP on GET.
fn spawn_ip_echo_socks5_proxy(ip: &'static str) -> u16 {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            std::thread::spawn(move || {
                let mut client = stream;
                let _ = client.set_read_timeout(Some(Duration::from_secs(5)));
                let mut greeting = [0u8; 2];
                if client.read_exact(&mut greeting).is_err() || greeting[0] != 5 {
                    return;
                }
                let mut methods = vec![0u8; greeting[1] as usize];
                if client.read_exact(&mut methods).is_err() {
                    return;
                }
                if client.write_all(&[5, 0]).is_err() {
                    return;
                }
                let mut req = [0u8; 4];
                if client.read_exact(&mut req).is_err() || req[0] != 5 || req[1] != 1 {
                    return;
                }
                let addr_len = match req[3] {
                    1 => 4,
                    4 => 16,
                    3 => {
                        let mut l = [0u8; 1];
                        if client.read_exact(&mut l).is_err() {
                            return;
                        }
                        l[0] as usize
                    }
                    _ => return,
                };
                let mut addr = vec![0u8; addr_len];
                let mut port_b = [0u8; 2];
                if client.read_exact(&mut addr).is_err() || client.read_exact(&mut port_b).is_err() {
                    return;
                }
                if client.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).is_err() {
                    return;
                }
                let _ = client.set_read_timeout(Some(Duration::from_millis(500)));
                let mut get = Vec::new();
                let mut buf = [0u8; 512];
                loop {
                    match client.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => {
                            get.extend_from_slice(&buf[..n]);
                            if get.windows(4).any(|w| w == b"\r\n\r\n") || get.len() > 4096 {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
                let body = format!("{ip}\n");
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = client.write_all(resp.as_bytes());
                let _ = client.flush();
                let _ = client.shutdown(std::net::Shutdown::Write);
            });
        }
    });
    port
}

#[test]
fn proxy_tunnels_verify_http_socks5_and_auth() {
    let echo = spawn_echo_server();
    let timeout = Duration::from_secs(4);
    let http_port = spawn_http_connect_proxy(Some(("alice", "s3cret")));
    let (ms, detail) = verify_tunnel(
        "http", "127.0.0.1", http_port, "alice", "s3cret", "127.0.0.1", echo, timeout,
    )
    .expect("HTTP CONNECT tunnel should work");
    assert!(detail.contains("verified"), "{detail}: {ms} ms");
    // Wrong credentials must be rejected by the proxy handshake.
    assert!(verify_tunnel(
        "http", "127.0.0.1", http_port, "alice", "wrong", "127.0.0.1", echo, timeout
    )
    .is_err());

    let socks_port = spawn_socks5_proxy(Some(("bob", "hunter2")));
    let (_ms, detail) = verify_tunnel(
        "socks5", "127.0.0.1", socks_port, "bob", "hunter2", "127.0.0.1", echo, timeout,
    )
    .expect("SOCKS5 tunnel should work");
    assert!(detail.contains("verified"), "{detail}");
    assert!(verify_tunnel(
        "socks5", "127.0.0.1", socks_port, "bob", "nope", "127.0.0.1", echo, timeout
    )
    .is_err());

    let open_socks = spawn_socks5_proxy(None);
    let (_ms, detail) = verify_tunnel(
        "socks5", "127.0.0.1", open_socks, "", "", "127.0.0.1", echo, timeout,
    )
    .expect("no-auth SOCKS5 tunnel should work");
    assert!(detail.contains("verified"), "{detail}");

    // A closed target causes the proxy handshake to fail honestly.
    let unused = {
        let l = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        l.local_addr().unwrap().port()
    };
    assert!(verify_tunnel(
        "http", "127.0.0.1", spawn_http_connect_proxy(None), "", "", "127.0.0.1", unused, timeout
    )
    .is_err());
}

#[test]
fn public_ip_parsing_accepts_public_and_rejects_non_public() {
    assert_eq!(parse_public_ip("1.2.3.4\n").as_deref(), Some("1.2.3.4"));
    assert_eq!(parse_public_ip("{\"ip\":\"5.6.7.8\"}").as_deref(), Some("5.6.7.8"));
    assert_eq!(
        parse_public_ip("<html><body><div>Your IP: 8.8.4.4</div></body></html>").as_deref(),
        Some("8.8.4.4")
    );
    assert_eq!(
        parse_public_ip("2001:4860:4860::8888\n").as_deref(),
        Some("2001:4860:4860::8888")
    );
    assert_eq!(
        parse_public_ip("[2606:4700:4700::1111]").as_deref(),
        Some("2606:4700:4700::1111")
    );
    for bad in [
        "10.0.0.1",
        "127.0.0.1",
        "172.16.0.1",
        "192.168.1.1",
        "169.254.1.1",
        "100.64.0.1",
        "100.127.255.254",
        "0.0.0.0",
        "255.255.255.255",
        "203.0.113.10",
        "198.51.100.7",
        "192.0.2.1",
        "198.18.0.1",
        "192.0.0.8",
        "::1",
        "fe80::1",
        "fc00::1",
        "fd12:3456::1",
        "::ffff:127.0.0.1",
        "::ffff:10.0.0.1",
        "2001:db8::1",
        "not an ip",
        "",
    ] {
        assert_eq!(parse_public_ip(bad), None, "should reject {bad:?}");
    }
    assert!(is_public_ip("1.2.3.4".parse().unwrap()));
    assert!(!is_public_ip("192.168.0.1".parse().unwrap()));
}

#[test]
fn proxy_listen_port_defaults_to_dedicated_redirect_port() {
    let mut cfg = rethink_core::config::ProxyConfig::default();
    cfg.host = "127.0.0.1".into();
    cfg.port = 19050;
    cfg.local_port = 0;
    // Must never reuse the upstream port: a local SOCKS listener on 127.0.0.1:19050
    // (Tor/ss-local/wireproxy) would collide with our transparent listener.
    assert_eq!(cfg.listen_port(), 18080);
    cfg.local_port = 18123;
    assert_eq!(cfg.listen_port(), 18123);
}

#[test]
fn proxy_rotation_config_defaults_and_import_normalisation() {
    let defaults = ProxyRotationConfig::default();
    assert!(!defaults.enabled);
    assert_eq!(defaults.interval_secs, 1800);
    assert_eq!(defaults.last_at, 0);
    assert_eq!(defaults.next_at, 0);
    assert_eq!(defaults.last_index, -1);
    assert!(defaults.last_profile.is_empty());
    assert!(defaults.last_ip.is_empty());
    assert!(defaults.last_error.is_empty());

    // Backward-compatible config file without proxy.rotation gets defaults.
    let dir = temp_dir("rotcfg");
    let path = dir.join("config.json");
    std::fs::write(
        &path,
        r#"{"proxy":{"type":"socks5","host":"127.0.0.1","port":1080}}"#,
    )
    .unwrap();
    let store = ConfigStore::new(&path, None);
    let snap = store.snapshot();
    assert_eq!(snap.proxy.host, "127.0.0.1");
    assert_eq!(snap.proxy.rotation.interval_secs, 1800);
    assert_eq!(snap.proxy.rotation.last_index, -1);
    assert!(!snap.proxy.rotation.enabled);

    // Export includes the rotation block and survives a round-trip.
    let exported = store.export_value();
    assert!(exported["proxy"]["rotation"].is_object(), "{exported}");
    assert_eq!(exported["proxy"]["rotation"]["interval_secs"], 1800);
    store.import_value(&exported).unwrap();
    assert_eq!(store.snapshot().proxy.rotation.interval_secs, 1800);

    // Import clamps zero / oversized intervals and invalid last_index.
    store
        .import_value(&json!({"proxy": {"rotation": {"interval_secs": 0, "last_index": -9}}}))
        .unwrap();
    let rot = store.snapshot().proxy.rotation;
    assert_eq!(rot.interval_secs, 1800);
    assert_eq!(rot.last_index, -1);

    let max = 30u64 * 24 * 3600;
    store
        .import_value(&json!({"proxy": {"rotation": {"interval_secs": max + 100, "last_index": 2}}}))
        .unwrap();
    let rot = store.snapshot().proxy.rotation;
    assert_eq!(rot.interval_secs, max);
    assert_eq!(rot.last_index, 2);

    store
        .import_value(&json!({"proxy": {"rotation": {
            "enabled": true,
            "interval_secs": 123,
            "last_index": 1,
            "last_profile": "P1",
            "last_ip": "1.2.3.4",
            "last_error": "none"
        }}}))
        .unwrap();
    let rot = store.snapshot().proxy.rotation;
    assert!(rot.enabled);
    assert_eq!(rot.interval_secs, 123);
    assert_eq!(rot.last_index, 1);
    assert_eq!(rot.last_profile, "P1");
    assert_eq!(rot.last_ip, "1.2.3.4");
    // Reuse cooldown is one pool pass but capped at 2.5 hours so large pools
    // do not lock exits for a full day.
    assert_eq!(rotation_cooldown_secs(20, 1800), 150 * 60);
    assert_eq!(rotation_cooldown_secs(50, 1800), 150 * 60);
    assert_eq!(rotation_cooldown_secs(3, 1800), 3 * 1800);
    assert_eq!(rotation_cooldown_secs(2, 60), 120);
    std::fs::remove_dir_all(dir).ok();
}

#[test]
fn public_ip_via_mock_http_and_socks5_proxies() {
    let http_port = spawn_ip_echo_http_proxy("1.2.3.4");
    let ip = fetch_public_ip_via_proxy("http", "127.0.0.1", http_port, "", "", Duration::from_secs(4))
        .expect("HTTP proxy public IP");
    assert_eq!(ip, "1.2.3.4");

    let socks_port = spawn_ip_echo_socks5_proxy("5.6.7.8");
    let ip = fetch_public_ip_via_proxy(
        "socks5",
        "127.0.0.1",
        socks_port,
        "",
        "",
        Duration::from_secs(4),
    )
    .expect("SOCKS5 proxy public IP");
    assert_eq!(ip, "5.6.7.8");

    // A dead proxy fails fast instead of waiting for all IP-echo targets.
    let unused = {
        let l = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        l.local_addr().unwrap().port()
    };
    let started = Instant::now();
    let err =
        fetch_public_ip_via_proxy("http", "127.0.0.1", unused, "", "", Duration::from_secs(4))
            .unwrap_err();
    assert!(err.contains("public IP check failed"), "{err}");
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "dead proxy took {:?}",
        started.elapsed()
    );
}

#[test]
fn proxy_timeout_errors_are_readable_and_classified() {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        if let Ok((stream, _)) = listener.accept() {
            std::thread::sleep(Duration::from_secs(2));
            drop(stream);
        }
    });
    let started = Instant::now();
    let err = fetch_public_ip_via_proxy(
        "socks5",
        "127.0.0.1",
        port,
        "user",
        "pass",
        Duration::from_millis(300),
    )
    .unwrap_err();
    assert!(err.contains("timed out"), "{err}");
    assert!(!err.contains("os error 11"), "{err}");
    assert!(is_transport_proxy_error(&err), "{err}");
    assert!(started.elapsed() < Duration::from_secs(2), "{:?}", started.elapsed());
    // HTTP status replies from an echo service mean the tunnel worked, so an
    // endpoint failure must not be inferred from them; auth rejections are
    // profile-specific too.
    assert!(!is_transport_proxy_error(
        "public IP check failed via socks5://127.0.0.1:9050: api.ipify.org: HTTP 403 from api.ipify.org/"
    ));
    assert!(!is_transport_proxy_error("SOCKS5 auth failed"));
}

#[test]
fn bypass_candidates_preferences_and_status() {
    let cfg = BypassConfig::default();
    let cands = candidates(&cfg);
    let doh_count = cands.iter().filter(|e| e.kind == "doh").count();
    assert_eq!(doh_count, 4);
    assert!(cands.first().unwrap().kind == "doh");
    assert!(cands.first().unwrap().url.contains("cloudflare-dns.com"));

    let mut custom = BypassConfig::default();
    custom.provider = "custom".into();
    custom.custom_doh = "https://resolver.example/dns-query".into();
    let cands = candidates(&custom);
    assert_eq!(cands[0].provider, "custom");
    assert_eq!(cands[0].url, "https://resolver.example/dns-query");

    let mut dot = BypassConfig::default();
    dot.prefer = "dot".into();
    dot.provider = "quad9".into();
    let cands = candidates(&dot);
    assert_eq!(cands[0].kind, "dot");
    assert_eq!(cands[0].provider, "quad9");

    let mut plain = BypassConfig::default();
    plain.prefer = "plain".into();
    let cands = candidates(&plain);
    assert!(cands.iter().any(|e| e.kind == "plain"));

    let mgr = BypassManager::new();
    let status = mgr.status(&cfg);
    assert_eq!(status["config"]["prefer"], "doh");
    assert_eq!(status["providers"].as_array().unwrap().len(), 4);
    assert!(status["techniques"].as_array().unwrap().len() >= 4);
    assert!(status["limitations"].as_array().unwrap().len() >= 3);
    // Honest capability statements: ECH / deep-inspection limitations are listed.
    let text = status["limitations"].to_string();
    assert!(text.contains("deep inspection"));
    assert!(text.contains("ECH"));
}


#[test]
fn wildcard_regex_rules_and_dns_rewrites() {
    assert_eq!(normalise_domain_rule("*.Ads.Test").unwrap(), "*.ads.test");
    assert_eq!(normalise_domain_rule("plain.test").unwrap(), "plain.test");
    assert!(normalise_domain_rule("re:[").is_err());
    assert!(normalise_domain_rule("re:").is_err());
    assert_eq!(normalise_rewrite_domain("*.Home.Test").unwrap(), "*.home.test");
    assert_eq!(normalise_rewrite_target("192.0.2.9").unwrap(), "192.0.2.9");
    assert!(normalise_rewrite_target("999.1.1.1").is_err());

    let dir = temp_dir("rules");
    let mgr = BlocklistManager::new(dir.join("cache"));
    let mut cats = BTreeMap::new();
    for cat in CATEGORIES {
        cats.insert(cat.id.to_string(), cat.default);
    }
    let block = vec![
        "*.ads.test".to_string(),
        "re:^track\\d+\\.example\\.test$".to_string(),
    ];
    let allow = vec!["ok.ads.test".to_string()];
    let mut rewrites = BTreeMap::new();
    rewrites.insert("printer.lan".to_string(), "192.168.1.20".to_string());
    rewrites.insert("*.home.test".to_string(), "fd00::10".to_string());
    mgr.configure(&cats, &[], &block, &allow, &rewrites);
    assert_eq!(mgr.check("x.ads.test").as_deref(), Some("domain:block"));
    assert_eq!(mgr.check("deep.x.ads.test").as_deref(), Some("domain:block"));
    assert_eq!(mgr.check("ads.test"), None);
    assert_eq!(mgr.check("ok.ads.test"), None);
    assert_eq!(mgr.check("sub.ok.ads.test"), None);
    assert_eq!(mgr.check("track12.example.test").as_deref(), Some("domain:block"));
    assert_eq!(mgr.check("trackx.example.test"), None);
    assert_eq!(mgr.rewrite_target("printer.lan").as_deref(), Some("192.168.1.20"));
    assert_eq!(mgr.rewrite_target("laser.printer.lan").as_deref(), Some("192.168.1.20"));
    assert_eq!(mgr.rewrite_target("nas.home.test").as_deref(), Some("fd00::10"));
    assert_eq!(mgr.rewrite_target("a.b.home.test").as_deref(), Some("fd00::10"));
    assert_eq!(mgr.rewrite_target("home.test"), None);
    assert_eq!(mgr.rewrite_target("unrelated.test"), None);

    let q = build_query(7, "printer.lan", 1);
    let reply = rewrite_reply(&q, "192.168.1.20").unwrap();
    assert_eq!(rcode_of(&reply), 0);
    assert_eq!(answer_ips(&reply), vec!["192.168.1.20".to_string()]);
    let q6 = build_query(8, "nas.home.test", 28);
    let reply6 = rewrite_reply(&q6, "fd00::10").unwrap();
    assert_eq!(answer_ips(&reply6), vec!["fd00::10".to_string()]);
    // A query against an IPv6-only rewrite target is clean NODATA.
    let mismatch = rewrite_reply(&q, "fd00::10").unwrap();
    assert_eq!(rcode_of(&mismatch), 0);
    assert!(answer_ips(&mismatch).is_empty());
    assert!(rewrite_reply(&q, "not-an-ip").is_err());
    std::fs::remove_dir_all(dir).ok();
}
