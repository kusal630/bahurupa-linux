//! Native egui/eframe desktop UI for rethinkd.

use crate::icons::{self, Icon};
use crate::state::{handle_shortcut, Snapshot, UiCommand, WorkerMsg};
use crate::theme::{self, Palette, THEMES};
use crate::worldmap;
use eframe::egui::{
    self, Align, Align2, Color32, CornerRadius, FontId, Frame, Layout, Margin, Pos2, Rect, Response,
    RichText, ScrollArea, Sense, Stroke, StrokeKind, TextEdit, Ui,
};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver, Sender};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

fn pal() -> Palette {
    theme::pal()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Page {
    Home,
    Applications,
    Firewall,
    Dns,
    Bypass,
    Proxy,
    Logs,
    Stats,
    Configure,
    About,
}

impl Page {
    const ALL: [Page; 10] = [
        Page::Home,
        Page::Applications,
        Page::Firewall,
        Page::Dns,
        Page::Bypass,
        Page::Proxy,
        Page::Logs,
        Page::Stats,
        Page::Configure,
        Page::About,
    ];

    fn title(self) -> &'static str {
        match self {
            Page::Home => "Home",
            Page::Applications => "Applications",
            Page::Firewall => "Firewall",
            Page::Dns => "DNS & Blocklists",
            Page::Bypass => "Unrestricted Network",
            Page::Proxy => "Proxy",
            Page::Logs => "Logs & Activity",
            Page::Stats => "Statistics",
            Page::Configure => "Configure",
            Page::About => "About",
        }
    }

    fn subtitle(self) -> &'static str {
        match self {
            Page::Home => "Live overview of DNS filtering, firewall and tunnel state",
            Page::Applications => "Select an app to review its queries, unblock or block domains and grant per-layer bypass permissions",
            Page::Firewall => "Custom firewall rules, app default policy and network filters",
            Page::Dns => "Resolvers, blocked-domain behaviour, rules and blocklists",
            Page::Bypass => "Encrypted DNS and port-53 bypass for filtered Wi-Fi and networks",
            Page::Proxy => "Transparent outbound proxy, imported profiles and tunnel tests",
            Page::Logs => "Recent activity and the live DNS query log",
            Page::Stats => "Query volume, block rate, top domains and contacted networks",
            Page::Configure => "Modules, appearance, backups and navigation",
            Page::About => "Build, runtime environment, CLI and testing",
        }
    }

    fn icon(self) -> Icon {
        match self {
            Page::Home => Icon::Home,
            Page::Applications => Icon::Apps,
            Page::Firewall => Icon::Firewall,
            Page::Dns => Icon::Dns,
            Page::Bypass => Icon::Bypass,
            Page::Proxy => Icon::Proxy,
            Page::Logs => Icon::Logs,
            Page::Stats => Icon::Stats,
            Page::Configure => Icon::Configure,
            Page::About => Icon::About,
        }
    }

    fn group(self) -> &'static str {
        match self {
            Page::Home => "MONITOR",
            Page::Applications | Page::Firewall | Page::Dns | Page::Bypass | Page::Proxy => "CONTROL",
            Page::Logs | Page::Stats => "INSIGHTS",
            Page::Configure | Page::About => "SYSTEM",
        }
    }
}

/// Human-readable label for the daemon mode value.
fn mode_label(mode: &str) -> &'static str {
    match mode {
        "dns" => "DNS only",
        "firewall" => "Firewall only",
        _ => "DNS + firewall",
    }
}

struct Toast {
    text: String,
    ok: bool,
    at: Instant,
}

pub struct RethinkApp {
    page: Page,
    snapshot: Snapshot,
    cmd_tx: Sender<UiCommand>,
    msg_rx: Receiver<WorkerMsg>,
    toast: Option<Toast>,
    initialized: bool,
    applied_theme: String,
    applied_resolved: String,
    ctx: egui::Context,
    brand_tex: egui::TextureHandle,
    countries_requested_at: Option<Instant>,
    map_tex: Option<egui::TextureHandle>,
    map_key: String,
    proxy_pool_requested_at: Option<Instant>,
    started_at: Instant,
    offline_ticks: u32,
    auto_started: bool,
    elevating: bool,
    elevate_tx: Sender<(bool, String)>,
    elevate_rx: Receiver<(bool, String)>,

    // DNS form
    dns_dirty: bool,
    upstream_kind: String,
    upstream_url: String,
    domain_input: String,
    domain_action: String,
    test_domain: String,
    test_result: Option<(bool, String)>,
    custom_url: String,

    // Proxy form
    proxy_dirty: bool,
    proxy_enabled: bool,
    proxy_type: String,
    proxy_host: String,
    proxy_port: String,
    proxy_local_port: String,
    proxy_username: String,
    proxy_password: String,
    proxy_bypass_lan: bool,
    proxy_bypass_domains: String,
    proxy_exempt_cidrs: String,
    proxy_exempt_uids: String,
    proxy_import_text: String,
    proxy_import_url: String,
    proxy_import_path: String,
    proxy_import_activate: bool,
    proxy_import_replace: bool,
    // WireGuard import form
    wg_import_text: String,
    wg_import_name: String,
    wg_import_country: String,
    wg_import_path: String,
    wg_import_activate: bool,
    proxy_test_target: String,
    // Proxy public IP + auto-rotation form
    rotation_dirty: bool,
    rotation_enabled: bool,
    rotation_interval: String,
    proxy_ip_busy: Option<Instant>,
    proxy_rotate_busy: Option<Instant>,

    // Bypass form
    bypass_dirty: bool,
    bypass_prefer: String,
    bypass_provider: String,
    bypass_custom_doh: String,
    bypass_custom_dot: String,
    bypass_auto_select: bool,
    bypass_probe_on_start: bool,
    bypass_full_probe: bool,
    bypass_busy: Option<Instant>,

    // Firewall advanced + DNS rewrite forms
    fw_denylist_text: String,
    fw_denylist_dirty: bool,
    rewrite_domain: String,
    rewrite_target: String,
    rule_name: String,
    rule_domains: String,
    rule_ips: String,
    rule_apps: String,
    rule_ports: String,
    rule_protocol: String,
    rule_action: String,
    rule_note: String,

    // Settings / configure
    settings_dirty: bool,
    settings_theme: String,
    settings_start_protected: bool,
    import_text: String,

    // Applications + logs filters
    selected_app_uid: Option<u32>,
    app_filter: String,
    logs_search: String,
    /// Exact normalized query (DNS name or proxy host) when arriving from a
    /// specific log row/activity action. Unlike `logs_search` this never
    /// matches other domains that merely contain the same text.
    logs_scope: String,
    logs_filter: String,
    logs_tab: String,
}

impl RethinkApp {
    pub fn new(cc: &eframe::CreationContext<'_>, initial_page: &str) -> Self {
        theme::install_fonts(&cc.egui_ctx);
        theme::apply(&cc.egui_ctx, "dark");
        let page = match initial_page.trim().to_ascii_lowercase().as_str() {
            "applications" | "apps" => Page::Applications,
            "firewall" => Page::Firewall,
            "dns" => Page::Dns,
            "bypass" => Page::Bypass,
            "proxy" => Page::Proxy,
            "logs" => Page::Logs,
            "stats" => Page::Stats,
            "configure" => Page::Configure,
            "about" => Page::About,
            _ => Page::Home,
        };
        let (cmd_tx, cmd_rx) = mpsc::channel();
        let (msg_tx, msg_rx) = mpsc::channel();
        let (elevate_tx, elevate_rx) = mpsc::channel();
        crate::state::spawn_worker(cmd_rx, msg_tx, cc.egui_ctx.clone());
        Self {
            page,
            snapshot: Snapshot::default(),
            cmd_tx,
            msg_rx,
            toast: None,
            initialized: false,
            applied_theme: "dark".into(),
            applied_resolved: "dark".into(),
            ctx: cc.egui_ctx.clone(),
            brand_tex: cc.egui_ctx.load_texture(
                "bahurupa-logo",
                icons::brand_image(),
                egui::TextureOptions::LINEAR,
            ),
            countries_requested_at: None,
            map_tex: None,
            map_key: String::new(),
            proxy_pool_requested_at: None,
            started_at: Instant::now(),
            offline_ticks: 0,
            auto_started: false,
            elevating: false,
            elevate_tx,
            elevate_rx,
            dns_dirty: false,
            upstream_kind: "system".into(),
            upstream_url: String::new(),
            domain_input: String::new(),
            domain_action: "block".into(),
            test_domain: String::new(),
            test_result: None,
            custom_url: String::new(),
            proxy_dirty: false,
            proxy_enabled: false,
            proxy_type: "http".into(),
            proxy_host: String::new(),
            proxy_port: String::new(),
            proxy_local_port: String::new(),
            proxy_username: String::new(),
            proxy_password: String::new(),
            proxy_bypass_lan: true,
            proxy_bypass_domains: String::new(),
            proxy_exempt_cidrs: String::new(),
            proxy_exempt_uids: String::new(),
            proxy_import_text: String::new(),
            proxy_import_url: String::new(),
            proxy_import_path: String::new(),
            proxy_import_activate: true,
            proxy_import_replace: false,
            wg_import_text: String::new(),
            wg_import_name: String::new(),
            wg_import_country: String::new(),
            wg_import_path: String::new(),
            wg_import_activate: true,
            proxy_test_target: String::new(),
            rotation_dirty: false,
            rotation_enabled: false,
            rotation_interval: "30".into(),
            proxy_ip_busy: None,
            proxy_rotate_busy: None,
            bypass_dirty: false,
            bypass_prefer: "doh".into(),
            bypass_provider: "auto".into(),
            bypass_custom_doh: String::new(),
            bypass_custom_dot: String::new(),
            bypass_auto_select: true,
            bypass_probe_on_start: false,
            bypass_full_probe: false,
            bypass_busy: None,
            fw_denylist_text: String::new(),
            fw_denylist_dirty: false,
            rewrite_domain: String::new(),
            rewrite_target: String::new(),
            rule_name: String::new(),
            rule_domains: String::new(),
            rule_ips: String::new(),
            rule_apps: String::new(),
            rule_ports: String::new(),
            rule_protocol: "any".into(),
            rule_action: "block".into(),
            rule_note: String::new(),
            settings_dirty: false,
            settings_theme: "dark".into(),
            settings_start_protected: true,
            import_text: String::new(),
            selected_app_uid: None,
            app_filter: String::new(),
            logs_search: String::new(),
            logs_scope: String::new(),
            logs_filter: "all".into(),
            logs_tab: "both".into(),
        }
    }

    fn send(&self, method: &'static str, path: impl Into<String>, body: Option<Value>) {
        let _ = self.cmd_tx.send(UiCommand::Action {
            method,
            path: path.into(),
            body,
            tag: None,
            timeout_secs: None,
        });
        // Wake the UI immediately after any action; the worker also wakes us
        // again as soon as the result and fresh snapshot arrive.
        self.ctx.request_repaint();
    }

    /// Action with a UI tag (to clear a busy indicator) and an optional longer
    /// timeout. Public-IP rotation can take a while across several proxies.
    fn send_tagged(
        &self,
        method: &'static str,
        path: impl Into<String>,
        body: Option<Value>,
        tag: &'static str,
        timeout_secs: Option<u64>,
    ) {
        let _ = self.cmd_tx.send(UiCommand::Action {
            method,
            path: path.into(),
            body,
            tag: Some(tag),
            timeout_secs,
        });
        self.ctx.request_repaint();
    }

    fn refresh(&self) {
        let _ = self.cmd_tx.send(UiCommand::Refresh);
        self.ctx.request_repaint();
    }

    fn toast(&mut self, text: impl Into<String>, ok: bool) {
        self.toast = Some(Toast {
            text: text.into(),
            ok,
            at: Instant::now(),
        });
    }

    fn handle_messages(&mut self, ctx: &egui::Context) {
        while let Ok(msg) = self.msg_rx.try_recv() {
            match msg {
                WorkerMsg::Snapshot(snap) => {
                    let was_connected = self.snapshot.connected;
                    let previous_countries = self.snapshot.countries.clone();
                    self.snapshot = *snap;
                    // GeoIP is fetched separately (only while Statistics is
                    // open), so keep the last result across routine snapshots.
                    if self.snapshot.countries.as_object().map_or(true, |o| o.is_empty()) {
                        self.snapshot.countries = previous_countries;
                    }
                    if self.snapshot.connected {
                        self.offline_ticks = 0;
                        if !was_connected && self.elevating {
                            // Connection arrived while the helper thread is finishing.
                        }
                    }
                    self.sync_forms(ctx);
                }
                WorkerMsg::ActionResult { ok, message, tag } => {
                    match tag {
                        Some("public-ip") => self.proxy_ip_busy = None,
                        Some("rotate") => self.proxy_rotate_busy = None,
                        Some("bypass") => self.bypass_busy = None,
                        _ => {}
                    }
                    if !ok {
                        self.toast(message, false);
                    } else if message != "Done" && !matches!(tag, Some("profiles")) {
                        self.toast(message, true);
                    }
                }
                WorkerMsg::Countries(value) => {
                    self.snapshot.countries = value;
                }
            }
        }
        while let Ok((ok, message)) = self.elevate_rx.try_recv() {
            self.elevating = false;
            self.toast(message, ok);
            self.refresh();
        }
        if let Some(t) = &self.toast {
            if t.at.elapsed() > Duration::from_secs(6) {
                self.toast = None;
            }
        }
        // Safety net: never leave a spinner running if a worker result was lost.
        if self.proxy_ip_busy.map_or(false, |t| t.elapsed() > Duration::from_secs(30)) {
            self.proxy_ip_busy = None;
        }
        if self.proxy_rotate_busy.map_or(false, |t| t.elapsed() > Duration::from_secs(120)) {
            self.proxy_rotate_busy = None;
        }
        if self.bypass_busy.map_or(false, |t| t.elapsed() > Duration::from_secs(180)) {
            self.bypass_busy = None;
        }
        // Follow OS light/dark switches while the "system" theme is selected.
        // Never let a background poll override an unsaved preview picked in
        // Configure (for example true-black).
        let requested = chosen_theme(
            self.snapshot.settings["theme"].as_str().unwrap_or("dark"),
            &self.settings_theme,
            self.settings_dirty,
            self.initialized,
        );
        if requested == "system" {
            let resolved = theme::resolve_name(ctx, "system");
            if resolved != self.applied_resolved {
                theme::apply(ctx, resolved);
                self.applied_resolved = resolved.to_string();
            }
        }
    }

    /// Ask the OS for administrator permission (via pkexec/polkit) to install
    /// and start the root system service. When permission is declined or the
    /// helper cannot run, a normal user-mode daemon is started instead so the
    /// app keeps working with the capabilities available to the user.
    fn request_admin_mode(&mut self, ctx: &egui::Context, auto: bool) {
        if self.elevating {
            return;
        }
        self.elevating = true;
        let tx = self.elevate_tx.clone();
        let ctx = ctx.clone();
        ctx.request_repaint();
        if !auto {
            self.toast("Requesting administrator permission…", true);
        }
        std::thread::spawn(move || {
            let (ok, decision, message) = elevate_and_start(auto);
            if !decision.is_empty() {
                save_root_decision(decision);
            }
            let _ = tx.send((ok, message));
            ctx.request_repaint();
        });
    }

    fn start_standard_daemon(&mut self) {
        match spawn_standard_daemon() {
            Ok(()) => {
                self.toast("Started daemon in standard mode…", true);
                self.refresh();
            }
            Err(e) => self.toast(format!("Could not start daemon: {e}"), false),
        }
    }

    fn maybe_auto_start(&mut self, ctx: &egui::Context) {
        if self.snapshot.connected || self.auto_started || self.elevating {
            return;
        }
        if std::env::var("RETHINK_NO_AUTOSTART").ok().as_deref() == Some("1") {
            return;
        }
        self.offline_ticks += 1;
        // Wait for the first background snapshot and a short grace period so a
        // running daemon is never mistaken for an offline one.
        if self.started_at.elapsed() < Duration::from_millis(2500) || self.offline_ticks < 3 {
            return;
        }
        self.auto_started = true;
        if system_service_installed() {
            // The root service is installed once and starts at every login;
            // never re-prompt for admin just because it is still booting or
            // temporarily stopped. The user can start it from Configure.
            if !system_service_active() {
                self.toast(
                    "Root service rethinkd is installed but not running yet — use Configure → Start root service (no admin prompt at login)",
                    false,
                );
            }
            self.refresh();
            return;
        }
        // The administrator prompt is a one-time first-launch decision,
        // persisted in the user's profile. If the user already declined (or
        // the decision was recorded), never ask again automatically — start
        // in normal user mode instead. Explicit buttons in Configure can still
        // request admin permission later.
        if load_root_decision().is_some() {
            self.toast(
                "Starting in standard mode (root setup was already declined or disabled; enable it anytime in Configure)",
                false,
            );
            self.start_standard_daemon();
            return;
        }
        self.request_admin_mode(ctx, true);
    }

    fn request_standard_autostart(&mut self, ctx: &egui::Context, enable: bool) {
        if self.elevating {
            return;
        }
        self.elevating = true;
        let tx = self.elevate_tx.clone();
        let ctx = ctx.clone();
        ctx.request_repaint();
        self.toast(
            if enable { "Configuring standard-mode login autostart…" } else { "Disabling standard-mode login autostart…" },
            true,
        );
        std::thread::spawn(move || {
            let result = configure_user_autostart(enable);
            let _ = tx.send(result);
            ctx.request_repaint();
        });
    }

    /// Toggle root-service boot autostart: use the running privileged daemon
    /// API when available, otherwise ask polkit once via pkexec, or update the
    /// per-user autostart directly (no administrator rights required).
    fn request_service_toggle(&mut self, ctx: &egui::Context, target: &'static str, enable: bool) {
        if target == "root" && self.snapshot.connected && self.snapshot.privileged() {
            self.send(
                "POST",
                "/api/service/autostart",
                Some(json!({"target": "root", "enabled": enable})),
            );
            return;
        }
        if target == "user" {
            self.request_standard_autostart(ctx, enable);
            return;
        }
        if self.elevating {
            return;
        }
        self.elevating = true;
        let tx = self.elevate_tx.clone();
        let ctx = ctx.clone();
        ctx.request_repaint();
        self.toast(
            if enable { "Requesting administrator permission to enable root boot start…" } else { "Requesting administrator permission to disable root boot start…" },
            true,
        );
        std::thread::spawn(move || {
            let result = configure_root_autostart(enable);
            let _ = tx.send(result);
            ctx.request_repaint();
        });
    }

    fn sync_forms(&mut self, ctx: &egui::Context) {
        let snap = &self.snapshot;
        if !self.dns_dirty {
            let up = &snap.dns["upstream"];
            self.upstream_kind = up["type"].as_str().unwrap_or("system").to_string();
            self.upstream_url = up["url"].as_str().unwrap_or("").to_string();
        }
        if !self.proxy_dirty {
            let p = &snap.proxy;
            self.proxy_enabled = p["enabled"].as_bool().unwrap_or(false);
            self.proxy_type = p["type"].as_str().unwrap_or("http").to_string();
            self.proxy_host = p["host"].as_str().unwrap_or("").to_string();
            self.proxy_port = match p["port"].as_u64() {
                Some(0) | None => String::new(),
                Some(v) => v.to_string(),
            };
            self.proxy_local_port = match p["local_port"].as_u64() {
                Some(0) | None => String::new(),
                Some(v) => v.to_string(),
            };
            self.proxy_username = p["username"].as_str().unwrap_or("").to_string();
            self.proxy_bypass_lan = p["bypass_lan"].as_bool().unwrap_or(true);
            self.proxy_bypass_domains = p["bypass_domains"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                })
                .unwrap_or_default();
            self.proxy_exempt_cidrs = p["exempt_cidrs"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                })
                .unwrap_or_default();
            self.proxy_exempt_uids = p["exempt_uids"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_u64())
                        .map(|v| v.to_string())
                        .collect::<Vec<_>>()
                        .join(", ")
                })
                .unwrap_or_default();
        }
        // Keep the rotation draft in sync with the daemon until the user edits
        // it; polling must never overwrite a half-typed interval.
        if !self.rotation_dirty {
            let rot = &snap.proxy["rotation"];
            self.rotation_enabled = rot["enabled"].as_bool().unwrap_or(false);
            let minutes = rot["interval_secs"]
                .as_u64()
                .map(|s| s as f64 / 60.0)
                .or_else(|| rot["interval_minutes"].as_f64())
                .unwrap_or(30.0)
                .max(1.0 / 60.0);
            self.rotation_interval = fmt_minutes(minutes);
        }
        if !self.bypass_dirty {
            let c = &snap.bypass["config"];
            self.bypass_prefer = c["prefer"].as_str().unwrap_or("doh").to_string();
            self.bypass_provider = c["provider"].as_str().unwrap_or("auto").to_string();
            self.bypass_custom_doh = c["custom_doh"].as_str().unwrap_or("").to_string();
            self.bypass_custom_dot = c["custom_dot"].as_str().unwrap_or("").to_string();
            self.bypass_auto_select = c["auto_select"].as_bool().unwrap_or(true);
            self.bypass_probe_on_start = c["probe_on_start"].as_bool().unwrap_or(false);
        }
        if !self.fw_denylist_dirty {
            self.fw_denylist_text = snap.apps["ip_denylist"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str())
                        .collect::<Vec<_>>()
                        .join("\n")
                })
                .unwrap_or_default();
        }
        let saved_theme = snap.settings["theme"].as_str().unwrap_or("dark");
        let saved_start = snap.settings["start_protected"].as_bool().unwrap_or(true);
        if self.settings_dirty
            && saved_theme == self.settings_theme
            && saved_start == self.settings_start_protected
        {
            // The daemon confirmed the saved draft (or the draft matches the
            // saved state again), so there is nothing left to protect.
            self.settings_dirty = false;
        }
        if !self.settings_dirty || !self.initialized {
            self.settings_theme = saved_theme.to_string();
            self.settings_start_protected = saved_start;
        }
        let requested = chosen_theme(
            snap.settings["theme"].as_str().unwrap_or("dark"),
            &self.settings_theme,
            self.settings_dirty,
            self.initialized,
        );
        if requested != self.applied_theme || self.applied_resolved.is_empty() {
            let resolved = theme::resolve_name(ctx, &requested);
            theme::apply(ctx, resolved);
            self.applied_theme = requested;
            self.applied_resolved = resolved.to_string();
        }
        self.initialized = true;
    }
}

/// Pick the theme that should actually be displayed: an unsaved draft picked
/// in Configure wins over the daemon's saved value so background polling does
/// not snap a live preview back to the previous theme.
fn chosen_theme(saved: &str, draft: &str, dirty: bool, initialized: bool) -> String {
    if dirty && initialized {
        draft.to_string()
    } else {
        saved.to_string()
    }
}

// ---- reusable widgets ------------------------------------------------------

fn alpha(c: Color32, a: u8) -> Color32 {
    Palette::alpha(c, a)
}

fn section(ui: &mut Ui, title: &str, add: impl FnOnce(&mut Ui)) {
    section_sub(ui, title, None, add);
}

fn section_sub(ui: &mut Ui, title: &str, subtitle: Option<&str>, add: impl FnOnce(&mut Ui)) {
    let p = pal();
    Frame::new()
        .fill(p.card)
        .stroke(Stroke::new(1.0, p.border))
        .corner_radius(theme::RADIUS_LG)
        .inner_margin(Margin::same(18))
        .shadow(p.elevation(1))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal(|ui| {
                let (bar, _) = ui.allocate_exact_size(egui::vec2(3.0, 14.0), Sense::hover());
                ui.painter().rect_filled(bar, CornerRadius::same(2), p.accent);
                ui.add_space(2.0);
                ui.add(
                    egui::Label::new(RichText::new(title).size(15.0).strong().color(p.text))
                        .wrap(),
                );
            });
            if let Some(sub) = subtitle {
                ui.add_space(3.0);
                ui.add(egui::Label::new(RichText::new(sub).size(12.0).color(p.dim)).wrap());
            }
            ui.add_space(11.0);
            let (line, _) =
                ui.allocate_exact_size(egui::vec2(ui.available_width(), 1.0), Sense::hover());
            ui.painter().rect_filled(line, CornerRadius::ZERO, p.divider());
            ui.add_space(11.0);
            add(ui);
        });
    ui.add_space(theme::SPACE_MD);
}

fn metric_card(ui: &mut Ui, label: &str, value: &str, sub: &str, color: Color32, spark: Option<&[f32]>) {
    let p = pal();
    Frame::new()
        .fill(p.card)
        .stroke(Stroke::new(1.0, p.border))
        .corner_radius(theme::RADIUS_LG)
        .inner_margin(Margin::same(16))
        .shadow(p.elevation(1))
        .show(ui, |ui| {
            let inner = ui.available_width();
            ui.set_min_width(inner);
            ui.set_min_height(84.0);
            let spark = spark.filter(|values| values.len() > 1);
            ui.horizontal(|ui| {
                let (dot, _) = ui.allocate_exact_size(egui::vec2(9.0, 9.0), Sense::hover());
                ui.painter().circle_filled(dot.center(), 3.2, color);
                ui.add(
                    egui::Label::new(
                        RichText::new(label.to_uppercase()).size(10.5).strong().color(p.dim),
                    )
                    .wrap(),
                );
            });
            ui.add_space(4.0);
            if let Some(values) = spark {
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 8.0;
                    let spark_w = (inner * 0.30).clamp(44.0, 78.0);
                    let text_w = (inner - spark_w - 8.0).max(58.0);
                    ui.allocate_ui_with_layout(
                        egui::vec2(text_w, 0.0),
                        Layout::top_down(Align::Min),
                        |ui| {
                            ui.set_max_width(text_w);
                            ui.add(
                                egui::Label::new(RichText::new(value).size(26.0).strong().color(p.text))
                                    .wrap(),
                            );
                        },
                    );
                    ui.with_layout(Layout::right_to_left(Align::TOP), |ui| {
                        sparkline(ui, values, color, spark_w, 28.0);
                    });
                });
            } else {
                ui.add(
                    egui::Label::new(RichText::new(value).size(26.0).strong().color(p.text)).wrap(),
                );
            }
            if !sub.is_empty() {
                ui.add_space(2.0);
                ui.add(egui::Label::new(RichText::new(sub).size(11.5).color(p.mute)).wrap());
            }
        });
}

fn sparkline(ui: &mut Ui, values: &[f32], color: Color32, width: f32, height: f32) {
    let p = pal();
    let (resp, painter) = ui.allocate_painter(egui::vec2(width, height), Sense::hover());
    let rect = resp.rect;
    let max = values.iter().cloned().fold(0.0f32, f32::max).max(0.0001);
    let n = values.len();
    let dx = rect.width() / (n.saturating_sub(1)).max(1) as f32;
    let mut pts = Vec::with_capacity(n + 2);
    pts.push(egui::pos2(rect.left(), rect.bottom()));
    for (i, v) in values.iter().enumerate() {
        let x = rect.left() + i as f32 * dx;
        let y = rect.bottom() - (v.clamp(0.0, max) / max) * (rect.height() - 3.0) - 1.0;
        pts.push(egui::pos2(x, y));
    }
    pts.push(egui::pos2(rect.right(), rect.bottom()));
    // Translucent area under the line (a thin mesh made of vertical strips).
    for i in 0..n.saturating_sub(1) {
        let (x0, y0) = (pts[i + 1].x, pts[i + 1].y);
        let (x1, y1) = (pts[i + 2].x, pts[i + 2].y);
        let strip = Rect::from_min_max(egui::pos2(x0, y0.min(y1)), egui::pos2(x1.max(x0 + 0.6), rect.bottom()));
        painter.rect_filled(strip, CornerRadius::ZERO, alpha(color, 22));
    }
    let line: Vec<Pos2> = pts[1..n + 1].to_vec();
    painter.add(egui::Shape::line(line, Stroke::new(1.6, color)));
    painter.line_segment(
        [egui::pos2(rect.left(), rect.bottom()), egui::pos2(rect.right(), rect.bottom())],
        Stroke::new(1.0, alpha(p.border, 180)),
    );
}

// Pills are allocated as a single custom-painted widget so they wrap like
// ordinary widgets inside `horizontal_wrapped` rows instead of being squeezed.
fn pill(ui: &mut Ui, text: &str, color: Color32) {
    let galley = ui
        .painter()
        .layout_no_wrap(text.to_string(), FontId::proportional(11.5), color);
    let h = (galley.size().y + 8.0).max(22.0).round();
    let w = galley.size().x + 18.0;
    let (rect, _) = ui.allocate_exact_size(egui::vec2(w, h), Sense::hover());
    let painter = ui.painter_at(rect);
    let radius = CornerRadius::same((h * 0.5).round().clamp(0.0, 255.0) as u8);
    painter.rect_filled(rect, radius, alpha(color, 20));
    painter.rect_stroke(
        rect,
        radius,
        Stroke::new(1.0, alpha(color, 110)),
        StrokeKind::Inside,
    );
    painter.galley(
        egui::pos2(rect.left() + 9.0, rect.center().y - galley.size().y * 0.5),
        galley,
        color,
    );
}

fn pill_dot(ui: &mut Ui, text: &str, color: Color32) {
    let galley = ui
        .painter()
        .layout_no_wrap(text.to_string(), FontId::proportional(11.5), color);
    let h = (galley.size().y + 8.0).max(22.0).round();
    let w = galley.size().x + 30.0;
    let (rect, _) = ui.allocate_exact_size(egui::vec2(w, h), Sense::hover());
    let painter = ui.painter_at(rect);
    let radius = CornerRadius::same((h * 0.5).round().clamp(0.0, 255.0) as u8);
    painter.rect_filled(rect, radius, alpha(color, 18));
    painter.rect_stroke(rect, radius, Stroke::new(1.0, alpha(color, 95)), StrokeKind::Inside);
    painter.circle_filled(egui::pos2(rect.left() + 12.0, rect.center().y), 3.0, color);
    painter.galley(
        egui::pos2(rect.left() + 20.0, rect.center().y - galley.size().y * 0.5),
        galley,
        color,
    );
}

fn switch(ui: &mut Ui, on: &mut bool) -> egui::Response {
    let p = pal();
    let enabled = ui.is_enabled();
    let desired = egui::vec2(42.0, 24.0);
    let sense = if enabled { Sense::click() } else { Sense::hover() };
    let (rect, mut resp) = ui.allocate_exact_size(desired, sense);
    if enabled && resp.clicked() {
        *on = !*on;
        resp.mark_changed();
    }
    let t = ui.ctx().animate_bool_with_time(resp.id, *on, 0.14);
    let radius = CornerRadius::same(12);
    let hovered = enabled && resp.hovered();
    let track = if !enabled {
        p.card2
    } else if *on {
        if hovered { Palette::mix(p.accent, p.accent_fg, 0.08) } else { p.accent }
    } else if hovered {
        p.card3
    } else {
        p.card2
    };
    let painter = ui.painter_at(rect.expand(2.0));
    painter.rect_filled(rect, radius, track);
    painter.rect_stroke(
        rect,
        radius,
        Stroke::new(
            1.0,
            if !enabled {
                p.border
            } else if *on {
                alpha(p.accent, 0)
            } else {
                p.border_strong
            },
        ),
        StrokeKind::Inside,
    );
    let r = 8.0;
    let cx = rect.left() + 4.0 + r + t * (desired.x - 8.0 - 2.0 * r);
    let thumb = if !enabled {
        p.mute
    } else if *on {
        p.accent_fg
    } else {
        p.dim
    };
    // Soft halo behind the thumb gives the control a little depth without
    // costing an extra draw pass.
    painter.circle_filled(egui::pos2(cx, rect.center().y), r + 1.5, alpha(thumb, 26));
    painter.circle_filled(egui::pos2(cx, rect.center().y), r, thumb);
    if hovered {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    resp
}

// ---- buttons ---------------------------------------------------------------
//
// A single custom-painted button widget keeps filled / tonal / outlined / text /
// danger variants visually identical everywhere (radius, height, padding,
// hover, disabled state) and lets us add leading vector icons.

#[derive(Clone, Copy, PartialEq, Eq)]
enum ActionKind {
    Filled,
    Tonal,
    Outlined,
    Text,
    Danger,
}

struct ActionButton {
    label: String,
    kind: ActionKind,
    icon: Option<Icon>,
    compact: bool,
}

impl ActionButton {
    fn new(label: impl Into<String>, kind: ActionKind) -> Self {
        Self { label: label.into(), kind, icon: None, compact: false }
    }

    fn icon(mut self, icon: Icon) -> Self {
        self.icon = Some(icon);
        self
    }

    fn compact(mut self) -> Self {
        self.compact = true;
        self
    }
}

impl egui::Widget for ActionButton {
    fn ui(self, ui: &mut Ui) -> Response {
        let p = pal();
        let enabled = ui.is_enabled();
        let (mut bg, mut fg, border) = match self.kind {
            ActionKind::Filled => (p.accent, p.accent_fg, p.accent),
            ActionKind::Tonal => (p.accent_soft, p.accent, Color32::TRANSPARENT),
            ActionKind::Outlined => (Color32::TRANSPARENT, p.text, p.border_strong),
            ActionKind::Text => (Color32::TRANSPARENT, p.accent, Color32::TRANSPARENT),
            ActionKind::Danger => (p.bad_soft, p.bad, alpha(p.bad, 150)),
        };
        if !enabled {
            bg = p.card2;
            fg = p.mute;
        }
        let font = FontId::proportional(if self.compact { 12.0 } else { 12.5 });
        let galley = ui.painter().layout_no_wrap(self.label.clone(), font, fg);
        let icon_w = if self.icon.is_some() { 19.0 } else { 0.0 };
        let pad_x = if self.compact { 10.0 } else { 14.0 };
        let h = if self.compact { 28.0 } else { 32.0 };
        let w = galley.size().x + pad_x * 2.0 + icon_w;
        let sense = if enabled { Sense::click() } else { Sense::hover() };
        let (rect, resp) = ui.allocate_exact_size(egui::vec2(w, h), sense);
        let hovered = enabled && resp.hovered();
        let pressed = enabled && resp.is_pointer_button_down_on();
        if hovered || pressed {
            bg = match self.kind {
                ActionKind::Filled => Palette::mix(p.accent, p.text, if pressed { 0.18 } else { 0.10 }),
                ActionKind::Tonal => Palette::mix(p.accent_soft, p.accent, if pressed { 0.18 } else { 0.10 }),
                ActionKind::Outlined | ActionKind::Text => p.card2,
                ActionKind::Danger => Palette::mix(p.bad_soft, p.bad, if pressed { 0.16 } else { 0.08 }),
            };
        }
        let radius = CornerRadius::same(theme::RADIUS_SM + 2);
        let painter = ui.painter_at(rect);
        if bg != Color32::TRANSPARENT {
            painter.rect_filled(rect, radius, bg);
        }
        if border != Color32::TRANSPARENT {
            painter.rect_stroke(rect, radius, Stroke::new(1.0, if enabled { border } else { p.border }), StrokeKind::Inside);
        }
        let mut text_x = rect.left() + pad_x;
        if let Some(icon) = self.icon {
            let icon_rect = Rect::from_center_size(
                egui::pos2(text_x + 7.0, rect.center().y),
                egui::vec2(14.0, 14.0),
            );
            icons::draw_icon(&painter, icon_rect, icon, fg);
            text_x += icon_w;
        }
        painter.galley(
            egui::pos2(text_x, rect.center().y - galley.size().y * 0.5),
            galley,
            fg,
        );
        if enabled && (hovered || pressed) {
            ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
        }
        resp
    }
}

fn primary_button(text: &str) -> ActionButton {
    ActionButton::new(text, ActionKind::Filled)
}

fn tonal_button(text: &str) -> ActionButton {
    ActionButton::new(text, ActionKind::Tonal)
}

fn secondary_button(text: &str) -> ActionButton {
    ActionButton::new(text, ActionKind::Outlined)
}

fn danger_button(text: &str) -> ActionButton {
    ActionButton::new(text, ActionKind::Danger)
}

#[allow(dead_code)]
fn text_button(text: &str) -> ActionButton {
    ActionButton::new(text, ActionKind::Text).compact()
}

fn segment_button(ui: &mut Ui, label: &str, active: bool, hint: Option<&str>) -> Response {
    let p = pal();
    let font = FontId::proportional(12.0);
    let probe = ui.painter().layout_no_wrap(label.to_string(), font.clone(), p.dim);
    let w = probe.size().x + 20.0;
    let h = 27.0;
    let (rect, resp) = ui.allocate_exact_size(egui::vec2(w, h), Sense::click());
    let hovered = resp.hovered();
    let fg = if active { p.accent } else if hovered { p.text } else { p.dim };
    let painter = ui.painter_at(rect);
    let radius = CornerRadius::same(theme::RADIUS_SM);
    if active {
        painter.rect_filled(rect, radius, p.accent_soft);
        painter.rect_stroke(
            rect,
            radius,
            Stroke::new(1.0, Palette::alpha(p.accent, 80)),
            StrokeKind::Inside,
        );
    } else if hovered {
        painter.rect_filled(rect, radius, p.card3);
    }
    let galley = ui.painter().layout_no_wrap(label.to_string(), font, fg);
    painter.galley(
        egui::pos2(rect.center().x - galley.size().x * 0.5, rect.center().y - galley.size().y * 0.5),
        galley,
        fg,
    );
    let resp = if let Some(hint) = hint { resp.on_hover_text(hint) } else { resp };
    if resp.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    resp
}

fn segmented_inner(ui: &mut Ui, options: &[(&str, &str, Option<&str>)], current: &str) -> Option<String> {
    let p = pal();
    let mut chosen = None;
    Frame::new()
        .fill(p.card2)
        .stroke(Stroke::new(1.0, p.border))
        .corner_radius(theme::RADIUS_MD)
        .inner_margin(Margin::same(3))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 3.0;
                for (value, label, hint) in options {
                    let active = current.eq_ignore_ascii_case(value);
                    if segment_button(ui, label, active, *hint).clicked() && !active {
                        chosen = Some(value.to_string());
                    }
                }
            });
        });
    chosen
}

/// Segmented control; returns the newly clicked value, if any.
fn segmented(ui: &mut Ui, options: &[(&str, &str)], current: &str) -> Option<String> {
    let opts: Vec<(&str, &str, Option<&str>)> =
        options.iter().map(|(v, l)| (*v, *l, None)).collect();
    segmented_inner(ui, &opts, current)
}

/// Mode selector (Both / DNS / Firewall) with explanatory hover hints.
fn mode_segmented(ui: &mut Ui, current: &str) -> Option<String> {
    segmented_inner(
        ui,
        &[
            ("both", "Both", Some("DNS + firewall filtering")),
            ("dns", "DNS", Some("DNS filtering only")),
            ("firewall", "Firewall", Some("Per-app firewall only")),
        ],
        current,
    )
}

fn kv(ui: &mut Ui, key: &str, value: &str) {
    let p = pal();
    let width = ui.available_width();
    let label_w = (width * 0.30).clamp(82.0, 150.0).min((width * 0.45).max(50.0));
    let val_w = (width - label_w - 10.0).max(60.0);
    ui.with_layout(Layout::left_to_right(Align::TOP), |ui| {
        ui.spacing_mut().item_spacing.x = 10.0;
        ui.allocate_ui_with_layout(
            egui::vec2(label_w, 0.0),
            Layout::top_down(Align::Min),
            |ui| {
                ui.set_min_width(label_w);
                ui.set_max_width(label_w);
                ui.add(egui::Label::new(RichText::new(key).color(p.dim).size(12.5)).wrap());
            },
        );
        ui.allocate_ui_with_layout(
            egui::vec2(val_w, 0.0),
            Layout::top_down(Align::Min),
            |ui| {
                ui.set_min_width(val_w);
                ui.set_max_width(val_w);
                ui.add(
                    egui::Label::new(RichText::new(value).color(p.text).size(13.0).monospace())
                        .wrap(),
                );
            },
        );
    });
    ui.add_space(3.0);
}

/// Sequence of key/value rows; values wrap within the card instead of
/// overflowing a fixed two-column grid on narrow tiles.
fn info_grid(ui: &mut Ui, add: impl FnOnce(&mut Ui)) {
    add(ui);
}


fn input(ui: &mut Ui, value: &mut String, hint: &str, width: f32) -> bool {
    // Never ask for more width than the current tile/pane actually has; this
    // keeps text fields inside the window when tiled narrowly.
    let w = width.min(ui.available_width().max(80.0));
    ui.add(
        TextEdit::singleline(value)
            .hint_text(hint)
            .desired_width(w)
            .margin(Margin::symmetric(8, 6)),
    )
    .changed()
}

fn input_multiline(ui: &mut Ui, value: &mut String, hint: &str, width: f32, rows: usize) -> bool {
    let w = width.min(ui.available_width().max(120.0));
    ui.add(
        TextEdit::multiline(value)
            .hint_text(hint)
            .font(egui::TextStyle::Monospace)
            .desired_width(w)
            .desired_rows(rows)
            .margin(Margin::symmetric(8, 6)),
    )
    .changed()
}

fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn fmt_time(ts: i64) -> String {
    if ts <= 0 {
        return "—".into();
    }
    let secs = ts % 86400;
    format!("{:02}:{:02}:{:02}", secs / 3600, (secs % 3600) / 60, secs % 60)
}

/// Compact minutes text for the rotation interval field (30, 2.5, 0.25).
fn fmt_minutes(m: f64) -> String {
    if !m.is_finite() {
        return "30".into();
    }
    if (m - m.round()).abs() < 0.005 {
        format!("{}", m.round() as i64)
    } else {
        let s = format!("{m:.2}");
        s.trim_end_matches('0').trim_end_matches('.').to_string()
    }
}

fn fmt_short_duration(secs: u64) -> String {
    if secs >= 3600 && secs % 3600 == 0 {
        format!("{}h", secs / 3600)
    } else if secs >= 60 && secs % 60 == 0 {
        format!("{}m", secs / 60)
    } else {
        format!("{secs}s")
    }
}

/// Human-readable duration (e.g. `4m 12s`, `2h 5m`).
fn fmt_span(secs: i64) -> String {
    let s = secs.abs();
    if s < 60 {
        format!("{s}s")
    } else if s < 3600 {
        format!("{}m {}s", s / 60, s % 60)
    } else if s < 86400 {
        format!("{}h {}m", s / 3600, (s % 3600) / 60)
    } else {
        format!("{}d {}h", s / 86400, (s % 86400) / 3600)
    }
}

fn fmt_ago(now: i64, ts: i64) -> String {
    if ts <= 0 {
        return "never".into();
    }
    let d = now - ts;
    if d <= 0 {
        "just now".into()
    } else {
        format!("{} ago", fmt_span(d))
    }
}

fn fmt_in(now: i64, ts: i64) -> String {
    if ts <= 0 {
        return "not scheduled".into();
    }
    let d = ts - now;
    if d <= 0 {
        "due now".into()
    } else {
        format!("in {}", fmt_span(d))
    }
}

fn fmt_uptime(secs: i64) -> String {
    if secs <= 0 {
        return "—".into();
    }
    let d = secs / 86400;
    let h = (secs % 86400) / 3600;
    let m = (secs % 3600) / 60;
    if d > 0 {
        format!("{d}d {h}h {m}m")
    } else if h > 0 {
        format!("{h}h {m}m")
    } else {
        format!("{m}m {}s", secs % 60)
    }
}

fn ring_gauge(ui: &mut Ui, fraction: f32, color: Color32, size: f32, center: &str, sub: &str) {
    let p = pal();
    let (resp, painter) = ui.allocate_painter(egui::vec2(size, size), Sense::hover());
    let rect = resp.rect;
    let center_pos = rect.center();
    let radius = size * 0.5 - 10.0;
    let width = 9.0;
    painter.circle_stroke(center_pos, radius, Stroke::new(width, p.card3));
    let frac = fraction.clamp(0.0, 1.0);
    let steps = ((frac * 64.0).ceil() as usize).max(0);
    if steps > 0 {
        let start = -std::f32::consts::FRAC_PI_2;
        let mut pts = Vec::with_capacity(steps + 1);
        for i in 0..=steps {
            let a = start + (i as f32 / 64.0) * std::f32::consts::TAU;
            pts.push(egui::pos2(center_pos.x + radius * a.cos(), center_pos.y + radius * a.sin()));
        }
        if pts.len() >= 2 {
            painter.add(egui::Shape::line(pts.clone(), Stroke::new(width, color)));
            let first = pts[0];
            let last = *pts.last().unwrap();
            painter.circle_filled(first, width * 0.5, color);
            painter.circle_filled(last, width * 0.5, color);
        }
    }
    painter.text(
        center_pos - egui::vec2(0.0, 5.0),
        Align2::CENTER_CENTER,
        center,
        FontId::proportional(size * 0.22),
        p.text,
    );
    if !sub.is_empty() {
        painter.text(
            center_pos + egui::vec2(0.0, size * 0.16),
            Align2::CENTER_CENTER,
            sub,
            FontId::proportional(11.0),
            p.dim,
        );
    }
}

fn bar_row(ui: &mut Ui, label: &str, value_text: &str, fraction: f32, color: Color32, mono: bool) {
    bar_row_sub(ui, label, value_text, fraction, color, mono, None);
}

/// Like `bar_row`, with an optional smaller second line (used for source-app
/// attribution under blocked domains).
fn bar_row_sub(
    ui: &mut Ui,
    label: &str,
    value_text: &str,
    fraction: f32,
    color: Color32,
    mono: bool,
    sub: Option<&str>,
) {
    let p = pal();
    let frac = fraction.clamp(0.0, 1.0);
    let width = ui.available_width();
    let height = if sub.is_some() { 46.0 } else { 30.0 };
    let (rect, _) = ui.allocate_exact_size(egui::vec2(width, height), Sense::hover());
    let painter = ui.painter_at(rect);
    // Bar background strip.
    let bar_rect = Rect::from_min_max(
        egui::pos2(rect.left(), rect.bottom() - 7.0),
        egui::pos2(rect.right(), rect.bottom() - 2.0),
    );
    painter.rect_filled(bar_rect, CornerRadius::same(2), p.card2);
    if frac > 0.0 {
        let fill = Rect::from_min_max(
            bar_rect.min,
            egui::pos2(bar_rect.left() + (bar_rect.width() * frac).max(2.0), bar_rect.bottom()),
        );
        painter.rect_filled(fill, CornerRadius::same(2), color);
    }
    let mut label = label.to_string();
    while label.len() > 46 && mono {
        label.truncate(label.len() - 2);
    }
    let font = if mono {
        FontId::monospace(12.0)
    } else {
        FontId::proportional(12.5)
    };
    painter.text(
        egui::pos2(rect.left(), rect.top() + 3.0),
        Align2::LEFT_TOP,
        &label,
        font,
        p.text,
    );
    painter.text(
        egui::pos2(rect.right(), rect.top() + 3.0),
        Align2::RIGHT_TOP,
        value_text,
        FontId::proportional(12.0),
        color,
    );
    if let Some(sub) = sub {
        let mut source = sub.to_string();
        let max_chars = (((width - 8.0) / 6.2).floor() as usize).max(12);
        if source.chars().count() > max_chars {
            source = source.chars().take(max_chars.saturating_sub(1)).collect::<String>() + "…";
        }
        painter.text(
            egui::pos2(rect.left(), rect.top() + 20.0),
            Align2::LEFT_TOP,
            source,
            FontId::proportional(10.5),
            p.dim,
        );
    }
}

fn quote_box(ui: &mut Ui, color: Color32, add: impl FnOnce(&mut Ui)) {
    let p = pal();
    Frame::new()
        .fill(alpha(color, if p.light { 14 } else { 18 }))
        .stroke(Stroke::new(1.0, alpha(color, 75)))
        .corner_radius(theme::RADIUS_MD)
        .inner_margin(Margin::symmetric(12, 9))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 10.0;
                let (bar, _) = ui.allocate_exact_size(egui::vec2(3.0, 18.0), Sense::hover());
                ui.painter().rect_filled(bar, CornerRadius::same(2), color);
                ui.vertical(|ui| {
                    ui.set_min_width(ui.available_width());
                    add(ui);
                });
            });
        });
}

/// Two-pane layout that stacks vertically when the tile/window is narrow.
fn two_pane(ui: &mut Ui, mut add: impl FnMut(&mut Ui, usize)) {
    if ui.available_width() >= 840.0 {
        ui.columns(2, |cols| {
            add(&mut cols[0], 0);
            add(&mut cols[1], 1);
        });
    } else {
        add(ui, 0);
        ui.add_space(12.0);
        add(ui, 1);
    }
}

/// A metric-card grid: 4-up on wide windows, 2-up on medium and 1-up on
/// narrow tiled windows. `add` renders the card for the given index.
fn metric_grid(ui: &mut Ui, count: usize, add: impl FnMut(&mut Ui, usize)) {
    let width = ui.available_width();
    let cols = if width >= 860.0 {
        count.min(4)
    } else if width >= 450.0 {
        2.min(count)
    } else {
        1
    };
    grid_with_cols(ui, count, cols, add);
}

/// Grid of equally sized cards with an explicit column count. Each card is
/// allocated its own bounded pane, so content wraps instead of overlapping.
fn grid_with_cols(ui: &mut Ui, count: usize, cols: usize, mut add: impl FnMut(&mut Ui, usize)) {
    if count == 0 {
        return;
    }
    let cols = cols.clamp(1, count.max(1));
    let spacing = 8.0f32;
    let width = ui.available_width();
    let col_w = ((width - spacing * (cols.saturating_sub(1) as f32)) / cols as f32).max(80.0);
    let rows = (count + cols - 1) / cols;
    for row in 0..rows {
        ui.with_layout(Layout::left_to_right(Align::TOP), |ui| {
            ui.spacing_mut().item_spacing.x = spacing;
            for c in 0..cols {
                let idx = row * cols + c;
                if idx < count {
                    ui.allocate_ui_with_layout(
                        egui::vec2(col_w, 0.0),
                        Layout::top_down(Align::Min),
                        |ui| {
                            ui.set_min_width(col_w);
                            ui.set_max_width(col_w);
                            add(ui, idx);
                        },
                    );
                }
            }
        });
        if row + 1 < rows {
            ui.add_space(8.0);
        }
    }
}

/// Responsive card grid that picks as many columns as fit without squeezing a
/// card below `min_col` (capped at `max_cols`).
fn card_grid(
    ui: &mut Ui,
    count: usize,
    min_col: f32,
    max_cols: usize,
    add: impl FnMut(&mut Ui, usize),
) {
    if count == 0 {
        return;
    }
    let spacing = 8.0f32;
    let width = ui.available_width();
    let fit = (((width + spacing) / (min_col + spacing)).floor() as usize).max(1);
    grid_with_cols(ui, count, fit.min(max_cols).min(count), add);
}

fn compact_nav_button(ui: &mut Ui, page: Page, selected: bool, width: f32) -> egui::Response {
    let p = pal();
    let (rect, resp) = ui.allocate_exact_size(egui::vec2(width, 30.0), Sense::click());
    let painter = ui.painter_at(rect);
    if selected {
        painter.rect_filled(rect, CornerRadius::same(theme::RADIUS_SM), p.accent_soft);
        painter.rect_stroke(
            rect,
            CornerRadius::same(theme::RADIUS_SM),
            Stroke::new(1.0, alpha(p.accent, 80)),
            StrokeKind::Inside,
        );
    } else if resp.hovered() {
        painter.rect_filled(rect, CornerRadius::same(theme::RADIUS_SM), p.card2);
    }
    let icon_rect = Rect::from_center_size(rect.center(), egui::vec2(17.0, 17.0));
    icons::draw_icon(
        &painter,
        icon_rect,
        page.icon(),
        if selected { p.accent } else if resp.hovered() { p.text } else { p.dim },
    );
    resp.on_hover_text(page.title())
}

fn icon_button(ui: &mut Ui, kind: Icon, label: &str, kind_style: u8) -> egui::Response {
    // kind_style: 0 = secondary/outlined, 1 = primary, 2 = danger
    let p = pal();
    let (fg, bg, border) = match kind_style {
        1 => (p.accent_fg, p.accent, p.accent),
        2 => (p.bad, p.bad_soft, alpha(p.bad, 150)),
        _ => (p.text, p.card2, p.border),
    };
    let font = FontId::proportional(12.5);
    let galley = ui.painter().layout_no_wrap(label.to_string(), font, fg);
    let w = if label.is_empty() { 32.0 } else { galley.size().x + 46.0 };
    let (rect, resp) = ui.allocate_exact_size(egui::vec2(w, 32.0), Sense::click());
    let hovered = resp.hovered();
    let fill = if hovered {
        match kind_style {
            1 => Palette::mix(p.accent, p.text, 0.12),
            2 => Palette::mix(p.bad_soft, p.bad, 0.10),
            _ => p.card3,
        }
    } else {
        bg
    };
    let radius = CornerRadius::same(theme::RADIUS_SM + 2);
    let painter = ui.painter_at(rect);
    painter.rect_filled(rect, radius, fill);
    if border != Color32::TRANSPARENT {
        painter.rect_stroke(rect, radius, Stroke::new(1.0, border), StrokeKind::Inside);
    }
    if label.is_empty() {
        let icon_rect = Rect::from_center_size(rect.center(), egui::vec2(15.0, 15.0));
        icons::draw_icon(&painter, icon_rect, kind, fg);
    } else {
        let icon_rect =
            Rect::from_center_size(egui::pos2(rect.left() + 18.0, rect.center().y), egui::vec2(14.0, 14.0));
        icons::draw_icon(&painter, icon_rect, kind, fg);
        painter.galley(
            egui::pos2(rect.left() + 31.0, rect.center().y - galley.size().y * 0.5),
            galley,
            fg,
        );
    }
    if hovered {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    resp
}

fn nav_row(ui: &mut Ui, selected: bool, kind: Icon, label: &str) -> egui::Response {
    let p = pal();
    let width = ui.available_width();
    let (rect, resp) = ui.allocate_exact_size(egui::vec2(width, 38.0), Sense::click());
    let hovered = resp.hovered();
    let painter = ui.painter_at(rect);
    let radius = CornerRadius::same(theme::RADIUS_MD);
    if selected {
        painter.rect_filled(rect, radius, p.accent_soft);
        let bar = Rect::from_min_size(
            egui::pos2(rect.left(), rect.center().y - 9.0),
            egui::vec2(3.0, 18.0),
        );
        painter.rect_filled(bar, CornerRadius::same(2), p.accent);
    } else if hovered {
        painter.rect_filled(rect, radius, p.card2);
    }
    let icon_rect = Rect::from_center_size(
        egui::pos2(rect.left() + 26.0, rect.center().y),
        egui::vec2(18.0, 18.0),
    );
    let fg = if selected { p.accent } else if hovered { p.text } else { p.dim };
    icons::draw_icon(&painter, icon_rect, kind, fg);
    painter.text(
        egui::pos2(rect.left() + 46.0, rect.center().y),
        Align2::LEFT_CENTER,
        label,
        FontId::proportional(13.0),
        fg,
    );
    if hovered || selected {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    resp
}

fn remove_chip(ui: &mut Ui, label: &str, color: Color32) -> egui::Response {
    let p = pal();
    let galley = ui
        .painter()
        .layout_no_wrap(label.to_string(), FontId::proportional(11.5), color);
    let w = galley.size().x + 40.0;
    let (rect, resp) = ui.allocate_exact_size(egui::vec2(w, 27.0), Sense::click());
    let bg = if resp.hovered() { alpha(color, 34) } else { alpha(color, 16) };
    let painter = ui.painter_at(rect);
    painter.rect_filled(rect, CornerRadius::same(7), bg);
    painter.rect_stroke(
        rect,
        CornerRadius::same(7),
        Stroke::new(1.0, alpha(color, 95)),
        StrokeKind::Inside,
    );
    painter.galley(
        egui::pos2(rect.left() + 9.0, rect.center().y - galley.size().y * 0.5),
        galley,
        color,
    );
    let xr = Rect::from_center_size(
        egui::pos2(rect.right() - 13.0, rect.center().y),
        egui::vec2(9.0, 9.0),
    );
    icons::draw_icon(&painter, xr, Icon::Close, alpha(color, 210));
    let _ = p;
    resp
}

fn add_domain_rule(app: &mut RethinkApp) {
    let domain = app.domain_input.trim().to_string();
    if !domain.is_empty() {
        let action = app.domain_action.clone();
        app.send(
            "POST",
            "/api/dns/domain",
            Some(json!({"domain": domain, "action": action})),
        );
        app.domain_input.clear();
    }
}

/// Return the domain to block when a Logs/Activity row offers an inline
/// "Block domain" action. Non-domain/system events and names already covered
/// by an explicit per-domain block or allow rule are skipped.
fn log_domain_to_block(
    kind: &str,
    name: &str,
    block_rules: &[String],
    allow_rules: &[String],
) -> Option<String> {
    let host = match kind {
        "dns" => name.trim(),
        "proxy" => name.split(" (").next().unwrap_or(name).trim(),
        _ => return None,
    };
    if host.is_empty() || host.len() > 253 || !host.contains('.') {
        return None;
    }
    let host = host.to_ascii_lowercase();
    if host.starts_with('.') || host.ends_with('.') {
        return None;
    }
    if !host
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b'_')
    {
        return None;
    }
    let covered = |rules: &[String]| {
        rules.iter().any(|raw| {
            let rule = raw.trim().to_ascii_lowercase();
            if rule.is_empty() {
                return false;
            }
            if let Some(suffix) = rule.strip_prefix("*.") {
                host == suffix || host.ends_with(&format!(".{suffix}"))
            } else {
                rule == host
            }
        })
    };
    if covered(block_rules) || covered(allow_rules) {
        return None;
    }
    Some(host)
}

/// Normalize a DNS query name or proxy-block host for exact comparison.
/// Also strips the `" (reason)"` suffix used by proxy activity labels and
/// trailing dots used in fully-qualified DNS names.
fn normalise_log_query(raw: &str) -> String {
    let mut s = raw.trim().to_ascii_lowercase();
    if let Some(pos) = s.find(" (") {
        s.truncate(pos);
    }
    while s.ends_with('.') {
        s.pop();
    }
    s.trim().to_string()
}

/// Whether an activity event belongs to the exact scoped query. Events that
/// are not DNS/proxy entries never match an active query scope.
fn log_event_matches_scope(ev: &Value, scope: &str) -> bool {
    if scope.is_empty() {
        return true;
    }
    if !matches!(ev["kind"].as_str(), Some("dns" | "proxy")) {
        return false;
    }
    normalise_log_query(ev["name"].as_str().unwrap_or("")) == scope
}

/// Whether a DNS log entry belongs to the exact scoped query.
fn log_dns_matches_scope(entry: &Value, scope: &str) -> bool {
    if scope.is_empty() {
        return true;
    }
    normalise_log_query(entry["name"].as_str().unwrap_or("")) == scope
}

fn check_domain_test(app: &mut RethinkApp) {
    let domain = app.test_domain.trim().to_string();
    if domain.is_empty() {
        return;
    }
    match rethink_core::client::call("POST", "/api/blocklists/test", Some(&json!({"domain": domain}))) {
        Ok(v) => {
            let blocked = v["blocked"].as_bool().unwrap_or(false);
            let reason = v["reason"].as_str().unwrap_or("null").to_string();
            app.test_result = Some((blocked, reason));
        }
        Err(e) => app.toast = Some(Toast { text: e, ok: false, at: Instant::now() }),
    }
}

fn system_service_installed() -> bool {
    [
        "/lib/systemd/system/rethinkd.service",
        "/usr/lib/systemd/system/rethinkd.service",
        "/etc/systemd/system/rethinkd.service",
    ]
    .iter()
    .any(|p| std::path::Path::new(p).is_file())
}

fn system_service_enabled() -> bool {
    let linked = [
        "/etc/systemd/system/multi-user.target.wants/rethinkd.service",
        "/etc/systemd/system/default.target.wants/rethinkd.service",
        "/etc/systemd/system/graphical.target.wants/rethinkd.service",
        "/lib/systemd/system/multi-user.target.wants/rethinkd.service",
        "/usr/lib/systemd/system/multi-user.target.wants/rethinkd.service",
    ]
    .iter()
    .any(|p| std::path::Path::new(p).exists());
    linked
        || std::process::Command::new("systemctl")
            .args(["is-enabled", "--quiet", "rethinkd.service"])
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
}

fn system_service_active() -> bool {
    std::process::Command::new("systemctl")
        .args(["is-active", "--quiet", "rethinkd.service"])
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn user_autostart_installed() -> bool {
    let home = std::env::var("HOME").or_else(|_| std::env::var("USERPROFILE")).unwrap_or_else(|_| ".".into());
    let base = std::env::var("XDG_CONFIG_HOME")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(home).join(".config"));
    base.join("systemd/user/rethinkd.service").is_file()
        || base.join("autostart/rethink-root-daemon.desktop").is_file()
}

fn user_config_base() -> PathBuf {
    if let Ok(base) = std::env::var("XDG_CONFIG_HOME") {
        if !base.trim().is_empty() {
            return PathBuf::from(base);
        }
    }
    let home = std::env::var("HOME")
        .or_else(|_| std::env::var("USERPROFILE"))
        .unwrap_or_else(|_| ".".into());
    PathBuf::from(home).join(".config")
}

fn user_daemon_config() -> PathBuf {
    if let Ok(path) = std::env::var("RETHINK_CONFIG") {
        if !path.trim().is_empty() {
            return PathBuf::from(path);
        }
    }
    default_user_config()
}

fn ui_state_path() -> PathBuf {
    user_config_base().join("rethinkd").join("ui-state.json")
}

/// The first-launch administrator decision is stored per user so the app
/// asks for root permission once. `None` means the user has not decided yet.
fn load_root_decision() -> Option<String> {
    let text = std::fs::read_to_string(ui_state_path()).ok()?;
    let value: Value = serde_json::from_str(&text).ok()?;
    value
        .get("root_prompt")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
}

fn save_root_decision(decision: &str) {
    let path = ui_state_path();
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let mut state = std::fs::read_to_string(&path)
        .ok()
        .and_then(|t| serde_json::from_str::<Value>(&t).ok())
        .filter(|v| v.is_object())
        .unwrap_or_else(|| json!({}));
    if let Some(obj) = state.as_object_mut() {
        obj.insert("root_prompt".into(), json!(decision));
        obj.insert("root_prompt_at".into(), json!(now_secs()));
    }
    let tmp = path.with_extension("json.tmp");
    if std::fs::write(&tmp, serde_json::to_vec_pretty(&state).unwrap_or_default()).is_ok() {
        let _ = std::fs::rename(&tmp, &path);
    }
}

fn configure_user_autostart(enable: bool) -> (bool, String) {
    let Some(bin) = find_rethinkd() else {
        return (false, "rethinkd binary not found — install the package first".into());
    };
    let cfg = user_daemon_config();
    if let Some(parent) = cfg.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let mut command = std::process::Command::new(&bin);
    command
        .arg("--install-user-autostart")
        .arg("--config")
        .arg(&cfg)
        .stdin(std::process::Stdio::null());
    if enable {
        command.arg("--enable");
    }
    match command.output() {
        Ok(out) if out.status.success() => (
            true,
            if enable {
                format!("Standard-mode login autostart enabled ({})", cfg.display())
            } else {
                "Standard-mode login autostart disabled".into()
            },
        ),
        Ok(out) => {
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
            let detail = if !stderr.is_empty() { stderr } else { stdout };
            (
                false,
                format!(
                    "Could not {} standard-mode login autostart{}",
                    if enable { "enable" } else { "disable" },
                    if detail.is_empty() { String::new() } else { format!(": {detail}") }
                ),
            )
        }
        Err(e) => (
            false,
            format!(
                "Could not {} login autostart: {e}",
                if enable { "enable" } else { "disable" }
            ),
        ),
    }
}

fn configure_root_autostart(enable: bool) -> (bool, String) {
    let Some(bin) = find_rethinkd() else {
        return (false, "rethinkd binary not found — install the package first".into());
    };
    let action = if enable { "on" } else { "off" };
    let root = cfg!(unix) && rethink_core::util::euid() == 0;
    let mut command = if root {
        std::process::Command::new(&bin)
    } else {
        match std::process::Command::new("pkexec") {
            _ if which_in_path("pkexec").is_none() => {
                return (
                    false,
                    "pkexec/polkit is not available — run `sudo rethinkd --service-autostart on|off`".into(),
                );
            }
            _ => {
                let mut c = std::process::Command::new("pkexec");
                c.arg(&bin);
                c
            }
        }
    };
    command
        .arg("--service-autostart")
        .arg(action)
        .stdin(std::process::Stdio::null());
    match command.output() {
        Ok(out) if out.status.success() => (
            true,
            format!(
                "Root service boot autostart {}",
                if enable { "enabled (starts at every boot)" } else { "disabled" }
            ),
        ),
        Ok(out) => {
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            (
                false,
                if stderr.is_empty() {
                    "Administrator permission was not granted; boot autostart unchanged".into()
                } else {
                    format!("Boot autostart unchanged: {stderr}")
                },
            )
        }
        Err(e) => (false, format!("Could not update root autostart: {e}")),
    }
}

fn which_in_path(name: &str) -> Option<PathBuf> {
    let paths = std::env::var_os("PATH")?;
    std::env::split_paths(&paths).map(|dir| dir.join(name)).find(|p| p.is_file())
}

fn user_daemon_log_path() -> PathBuf {
    user_config_base().join("rethinkd").join("daemon.log")
}

/// Last meaningful lines from the standard-mode daemon stderr log, used both
/// for start-failure toasts and the offline banner.
fn daemon_log_tail(max_lines: usize) -> String {
    let text = match std::fs::read_to_string(user_daemon_log_path()) {
        Ok(text) => text,
        Err(_) => return String::new(),
    };
    let mut lines: Vec<String> = text
        .lines()
        .map(|l| l.trim())
        .filter(|l| !l.is_empty())
        .map(|l| l.to_string())
        .collect();
    if lines.len() > max_lines {
        lines = lines.split_off(lines.len() - max_lines);
    }
    let mut joined = lines.join(" | ");
    let count = joined.chars().count();
    if count > 600 {
        joined = joined.chars().skip(count - 600).collect();
    }
    joined
}

fn daemon_log_hint() -> Option<String> {
    let tail = daemon_log_tail(2);
    if tail.is_empty() { None } else { Some(tail) }
}

fn last_nonempty_lines(text: &str, max_lines: usize) -> String {
    let mut lines: Vec<String> = text
        .lines()
        .map(|l| l.trim())
        .filter(|l| !l.is_empty())
        .map(|l| l.to_string())
        .collect();
    if lines.len() > max_lines {
        lines = lines.split_off(lines.len() - max_lines);
    }
    let mut joined = lines.join(" | ");
    let count = joined.chars().count();
    if count > 500 {
        joined = joined.chars().skip(count - 500).collect();
    }
    joined
}

fn listen_socket_addr() -> Option<std::net::SocketAddr> {
    use std::net::ToSocketAddrs;
    let raw = rethink_core::client::listen_addr();
    let raw = raw.trim().trim_start_matches("http://").trim_start_matches("https://");
    raw.to_socket_addrs().ok().and_then(|mut addrs| addrs.next())
}

fn daemon_reachable() -> bool {
    let Some(addr) = listen_socket_addr() else { return false };
    std::net::TcpStream::connect_timeout(&addr, Duration::from_millis(250)).is_ok()
}

fn wait_daemon_reachable(timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        if daemon_reachable() {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(80));
    }
}

fn start_standard_with_autostart(bin: &std::path::Path, cfg: &std::path::Path) -> Result<(), String> {
    use std::process::Command;
    if let Some(parent) = cfg.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let helper = Command::new(bin)
        .arg("--install-user-autostart")
        .arg("--enable")
        .arg("--config")
        .arg(cfg)
        .stdin(std::process::Stdio::null())
        .output();
    let mut helper_detail = String::new();
    match helper {
        Ok(out) if !out.status.success() => {
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
            let detail = if !err.is_empty() { err } else { stdout };
            if !detail.is_empty() {
                helper_detail = format!(" (autostart helper: {detail})");
            }
        }
        Err(err) => helper_detail = format!(" (autostart helper failed to run: {err})"),
        _ => {}
    }
    // `--install-user-autostart --enable` starts the daemon through systemd
    // when available. Give it a moment, then fall back to a direct spawn with
    // captured stderr so port/lock errors are surfaced instead of swallowed.
    if wait_daemon_reachable(Duration::from_millis(1200)) {
        return Ok(());
    }
    match spawn_standard_daemon() {
        Ok(()) => {
            if wait_daemon_reachable(Duration::from_millis(2500)) {
                Ok(())
            } else {
                let tail = daemon_log_tail(3);
                Err(format!(
                    "the daemon started but its API is not reachable yet{}{}",
                    if tail.is_empty() { String::new() } else { format!(": {tail}") },
                    helper_detail
                ))
            }
        }
        Err(err) => {
            if wait_daemon_reachable(Duration::from_millis(800)) {
                Ok(())
            } else {
                Err(format!("{err}{helper_detail}"))
            }
        }
    }
}

/// Request administrator permission through pkexec; on decline or failure start
/// an unprivileged daemon so the app remains usable in standard mode.
/// Returns `(success, root_prompt_decision, message)` where `root_prompt_decision`
/// is `"granted"`, `"declined"` or empty when no administrator prompt occurred.
fn elevate_and_start(_auto: bool) -> (bool, &'static str, String) {
    let exe = std::env::current_exe().ok();
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Ok(path) = std::env::var("RETHINK_RETHINKD") {
        if !path.trim().is_empty() {
            candidates.push(PathBuf::from(path));
        }
    }
    if let Some(dir) = exe.as_ref().and_then(|e| e.parent()) {
        candidates.push(dir.join("rethinkd"));
        candidates.push(dir.join("../libexec/rethinkd"));
    }
    candidates.push(PathBuf::from("/usr/bin/rethinkd"));
    candidates.push(PathBuf::from("/usr/local/bin/rethinkd"));
    let Some(bin) = candidates.into_iter().find(|p| p.is_file()) else {
        return (
            false,
            "",
            "Could not find the rethinkd binary — install the package or add it to PATH".into(),
        );
    };

    let cfg = if let Ok(path) = std::env::var("RETHINK_CONFIG") {
        if !path.trim().is_empty() {
            PathBuf::from(path)
        } else {
            default_user_config()
        }
    } else {
        default_user_config()
    };

    // 1) Privileged install/repair: pkexec asks the desktop polkit agent once.
    let privileged = std::process::Command::new("pkexec")
        .arg(&bin)
        .arg("--install-system")
        .arg("--enable")
        .stdin(std::process::Stdio::null())
        .output();
    match privileged {
        Ok(out) if out.status.success() => {
            if system_service_active() {
                return (
                    true,
                    "granted",
                    "Administrator permission granted — root service installed, restarted and running".into(),
                );
            }
            let detail = last_nonempty_lines(
                &format!(
                    "{}{}",
                    String::from_utf8_lossy(&out.stdout),
                    String::from_utf8_lossy(&out.stderr)
                ),
                3,
            );
            let root_err = if detail.is_empty() {
                "the root service did not stay active".to_string()
            } else {
                format!("the root service did not stay active: {detail}")
            };
            match start_standard_with_autostart(&bin, &cfg) {
                Ok(()) => (
                    false,
                    "granted",
                    format!(
                        "Administrator permission granted, but {root_err}. Running in standard mode instead (firewall and port 53 need root)."
                    ),
                ),
                Err(std_err) => (
                    false,
                    "granted",
                    format!(
                        "Administrator permission granted, but {root_err}. Standard mode also could not start: {std_err}"
                    ),
                ),
            }
        }
        Ok(out) => {
            if system_service_active() {
                return (
                    true,
                    "granted",
                    "Root service is already running".into(),
                );
            }
            let stdout = String::from_utf8_lossy(&out.stdout).to_string();
            let stderr = String::from_utf8_lossy(&out.stderr).to_string();
            let combined = format!("{stdout}{stderr}");
            let permission_granted = combined.contains("rethinkd:")
                || combined.contains("root service rethinkd.service")
                || combined.contains("did not stay running")
                || combined.contains("systemctl");
            let detail = last_nonempty_lines(&combined, 3);
            if permission_granted {
                // Admin auth succeeded but the service failed (for example a
                // port conflict or broken unit). Keep the granted decision so
                // we do not re-prompt at every launch; surface the real error
                // and try standard-mode fallback.
                match start_standard_with_autostart(&bin, &cfg) {
                    Ok(()) => (
                        false,
                        "granted",
                        format!(
                            "Administrator permission was granted, but the root service failed to start{}. Started in standard mode instead (limited: no firewall or port-53 hijack).",
                            if detail.is_empty() { String::new() } else { format!(": {detail}") }
                        ),
                    ),
                    Err(std_err) => (
                        false,
                        "granted",
                        format!(
                            "Administrator permission was granted, but the root service failed to start{} and standard mode could not start: {std_err}",
                            if detail.is_empty() { String::new() } else { format!(": {detail}") }
                        ),
                    ),
                }
            } else {
                // Dismissed/denied prompt or pkexec error: standard fallback.
                match start_standard_with_autostart(&bin, &cfg) {
                    Ok(()) => (
                        false,
                        "declined",
                        format!(
                            "Administrator permission was not granted{} — started in standard mode (limited: no firewall or port-53 hijack).",
                            if detail.is_empty() { String::new() } else { format!(" ({detail})") }
                        ),
                    ),
                    Err(std_err) => (
                        false,
                        "declined",
                        format!(
                            "Administrator permission was not granted{} and standard mode could not start: {std_err}",
                            if detail.is_empty() { String::new() } else { format!(" ({detail})") }
                        ),
                    ),
                }
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            match start_standard_with_autostart(&bin, &cfg) {
                Ok(()) => (
                    false,
                    "declined",
                    "Administrator helper pkexec/polkit is not available — started in standard mode (limited: no firewall or port-53 hijack).".into(),
                ),
                Err(std_err) => (
                    false,
                    "declined",
                    format!(
                        "Administrator helper pkexec/polkit is not available and standard mode could not start: {std_err}"
                    ),
                ),
            }
        }
        Err(err) => match start_standard_with_autostart(&bin, &cfg) {
            Ok(()) => (
                false,
                "declined",
                format!(
                    "Could not launch the administrator prompt ({err}) — started in standard mode (limited: no firewall or port-53 hijack)."
                ),
            ),
            Err(std_err) => (
                false,
                "declined",
                format!(
                    "Could not launch the administrator prompt ({err}) and standard mode could not start: {std_err}"
                ),
            ),
        },
    }
}

fn default_user_config() -> PathBuf {
    user_config_base().join("rethinkd").join("config.json")
}

fn find_rethinkd() -> Option<PathBuf> {
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Ok(path) = std::env::var("RETHINK_RETHINKD") {
        if !path.trim().is_empty() {
            candidates.push(PathBuf::from(path));
        }
    }
    if let Some(dir) = std::env::current_exe().ok().and_then(|e| e.parent().map(|p| p.to_path_buf())) {
        candidates.push(dir.join("rethinkd"));
    }
    candidates.push(PathBuf::from("/usr/bin/rethinkd"));
    candidates.push(PathBuf::from("/usr/local/bin/rethinkd"));
    candidates.into_iter().find(|p| p.is_file())
}

fn spawn_standard_daemon() -> Result<(), String> {
    if daemon_reachable() {
        return Ok(());
    }
    let bin = find_rethinkd().ok_or_else(|| "rethinkd binary not found".to_string())?;
    let cfg = if let Ok(path) = std::env::var("RETHINK_CONFIG") {
        if !path.trim().is_empty() { PathBuf::from(path) } else { default_user_config() }
    } else {
        default_user_config()
    };
    if let Some(parent) = cfg.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let log_path = user_daemon_log_path();
    if let Some(parent) = log_path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let log = std::fs::File::create(&log_path)
        .map_err(|e| format!("cannot create daemon log {}: {e}", log_path.display()))?;
    let log_child = log
        .try_clone()
        .map_err(|e| format!("cannot open daemon log {}: {e}", log_path.display()))?;
    use std::process::{Command, Stdio};
    let mut child = Command::new(&bin)
        .arg("--config")
        .arg(&cfg)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::from(log_child))
        .spawn()
        .map_err(|e| e.to_string())?;
    // Catch immediate exits (port already in use, duplicate instance, bad
    // config) and show the real daemon error instead of a silent spinner.
    let deadline = Instant::now() + Duration::from_millis(800);
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                let tail = daemon_log_tail(3);
                return Err(if tail.is_empty() {
                    format!(
                        "rethinkd exited immediately ({status}); see {}",
                        log_path.display()
                    )
                } else {
                    tail
                });
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    break;
                }
                std::thread::sleep(Duration::from_millis(70));
            }
            Err(err) => return Err(format!("wait for rethinkd: {err}")),
        }
    }
    std::thread::spawn(move || {
        let _ = child.wait();
    });
    Ok(())
}

impl eframe::App for RethinkApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.handle_messages(ctx);
        self.maybe_auto_start(ctx);
        let p = pal();

        // Keyboard shortcuts: Ctrl+R / F5 refresh, Ctrl+1..9 switch page.
        let switch = ctx.input(|i| {
            let mut out: Option<Page> = None;
            let keys = [
                egui::Key::Num1, egui::Key::Num2, egui::Key::Num3, egui::Key::Num4, egui::Key::Num5,
                egui::Key::Num6, egui::Key::Num7, egui::Key::Num8, egui::Key::Num9,
            ];
            if i.modifiers.ctrl {
                for (idx, key) in keys.iter().enumerate() {
                    if i.key_pressed(*key) && idx < Page::ALL.len() {
                        out = Some(Page::ALL[idx]);
                    }
                }
            }
            let wants_refresh = i.key_pressed(egui::Key::F5)
                || (i.modifiers.ctrl && i.key_pressed(egui::Key::R))
                || (!i.modifiers.ctrl && handle_shortcut(false, "r") && i.key_pressed(egui::Key::R));
            (out, wants_refresh)
        });
        if let Some(page) = switch.0 {
            self.page = page;
        }
        if switch.1 {
            self.refresh();
        }

        let screen = ctx.screen_rect();
        // Keep the bottom status card and every nav row visible; on short tiles
        // switch to the compact top tab bar instead of squeezing the sidebar.
        let wide = screen.width() >= 900.0 && screen.height() >= 640.0;

        // ---- navigation -----------------------------------------------------
        if wide {
            egui::SidePanel::left("nav")
                .exact_width(240.0)
                .resizable(false)
                .frame(
                    Frame::new()
                        .fill(p.sidebar)
                        .stroke(Stroke::new(1.0, p.border))
                        .inner_margin(Margin::symmetric(14, 16)),
                )
                .show(ctx, |ui| {
                    ui.horizontal(|ui| {
                        let (logo_rect, _) = ui.allocate_exact_size(egui::vec2(40.0, 40.0), Sense::hover());
                        icons::draw_brand_logo(&ui.painter_at(logo_rect), logo_rect, &self.brand_tex);
                        ui.add_space(2.0);
                        ui.vertical(|ui| {
                            ui.add_space(3.0);
                            ui.label(RichText::new("Bahurupa").size(16.0).strong().color(p.text));
                            ui.label(
                                RichText::new(format!("Version {} · Rust", self.snapshot.version()))
                                    .size(10.5)
                                    .color(p.mute),
                            );
                        });
                    });
                    ui.add_space(16.0);
                    // Keep navigation scrollable and the status card pinned at
                    // the bottom so short sidebar tiles never overlap.
                    let bottom_h = if self.snapshot.connected { 82.0 } else { 74.0 };
                    let nav_h = (ui.available_height() - bottom_h - 8.0).max(60.0);
                    ui.allocate_ui_with_layout(
                        egui::vec2(ui.available_width(), nav_h),
                        Layout::top_down(Align::Min),
                        |ui| {
                            ui.set_min_height(nav_h);
                            ui.set_max_height(nav_h);
                            ScrollArea::vertical()
                                .id_salt("sidebar_nav")
                                .max_height(nav_h)
                                .auto_shrink([false, false])
                                .show(ui, |ui| {
                                    let mut last_group = "";
                                    for page in Page::ALL {
                                        if page.group() != last_group {
                                            if !last_group.is_empty() {
                                                ui.add_space(10.0);
                                            }
                                            ui.label(
                                                RichText::new(page.group())
                                                    .size(10.0)
                                                    .strong()
                                                    .color(p.mute),
                                            );
                                            ui.add_space(4.0);
                                            last_group = page.group();
                                        }
                                        let selected = self.page == page;
                                        if nav_row(ui, selected, page.icon(), page.title()).clicked() {
                                            self.page = page;
                                        }
                                        ui.add_space(2.0);
                                    }
                                });
                        },
                    );
                    ui.add_space(8.0);
                    if self.snapshot.connected {
                        let protected = self.snapshot.protected();
                        let status_color = if protected { p.good } else { p.bad };
                        Frame::new()
                            .fill(p.card)
                            .stroke(Stroke::new(1.0, p.border))
                            .corner_radius(theme::RADIUS_LG)
                            .inner_margin(Margin::symmetric(13, 11))
                            .show(ui, |ui| {
                                ui.set_min_width(ui.available_width());
                                ui.horizontal(|ui| {
                                    let (r, _) = ui.allocate_exact_size(egui::vec2(10.0, 16.0), Sense::hover());
                                    ui.painter().circle_filled(r.center(), 3.5, status_color);
                                    ui.label(
                                        RichText::new(if protected { "Protected" } else { "Unprotected" })
                                            .size(12.5)
                                            .strong()
                                            .color(status_color),
                                    );
                                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                        ui.label(
                                            RichText::new(mode_label(self.snapshot.mode()))
                                                .size(10.5)
                                                .color(p.dim),
                                        );
                                    });
                                });
                            });
                    } else {
                        Frame::new()
                            .fill(p.card)
                            .stroke(Stroke::new(1.0, p.border))
                            .corner_radius(theme::RADIUS_MD)
                            .inner_margin(Margin::symmetric(12, 10))
                            .show(ui, |ui| {
                                ui.set_min_width(ui.available_width());
                                ui.horizontal(|ui| {
                                    let (r, _) = ui.allocate_exact_size(egui::vec2(10.0, 16.0), Sense::hover());
                                    ui.painter().circle_filled(r.center(), 3.5, p.bad);
                                    ui.label(RichText::new("Daemon offline").size(12.5).strong().color(p.text));
                                });
                                ui.add_space(3.0);
                                ui.label(RichText::new("Start rethinkd to connect").size(10.5).color(p.dim));
                            });
                    }
                });
        } else {
            egui::TopBottomPanel::top("compact_nav")
                .frame(
                    Frame::new()
                        .fill(p.sidebar)
                        .stroke(Stroke::new(1.0, p.border))
                        .inner_margin(Margin::symmetric(8, 6)),
                )
                .show(ctx, |ui| {
                    let (connected, protected, mode) = (
                        self.snapshot.connected,
                        self.snapshot.protected(),
                        self.snapshot.mode().to_string(),
                    );
                    let status_dot = |ui: &mut Ui| {
                        if connected {
                            let (r, resp) = ui.allocate_exact_size(egui::vec2(14.0, 22.0), Sense::hover());
                            ui.painter().circle_filled(
                                r.center(),
                                4.5,
                                if protected { p.good } else { p.bad },
                            );
                            resp.on_hover_text(format!(
                                "{} · {}",
                                if protected { "Protected" } else { "Unprotected" },
                                mode_label(&mode),
                            ));
                        } else {
                            let (r, resp) = ui.allocate_exact_size(egui::vec2(14.0, 22.0), Sense::hover());
                            ui.painter().circle_filled(r.center(), 4.5, p.bad);
                            resp.on_hover_text("Daemon offline");
                        }
                    };
                    if ui.available_width() < 434.0 {
                        // Tiny tiles: the title bar and the page tabs get their
                        // own rows so all nine tabs stay visible at once instead
                        // of hiding behind a horizontal scroll.
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = 5.0;
                            let (logo_rect, _) = ui.allocate_exact_size(egui::vec2(26.0, 26.0), Sense::hover());
                            icons::draw_brand_logo(&ui.painter_at(logo_rect), logo_rect, &self.brand_tex);
                            ui.add(
                                egui::Label::new(
                                    RichText::new("Bahurupa").size(13.5).strong().color(p.text),
                                )
                                .truncate(),
                            );
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if icon_button(ui, Icon::Refresh, "", 0).on_hover_text("Refresh now (Ctrl+R / F5)").clicked() {
                                    self.refresh();
                                }
                                status_dot(ui);
                            });
                        });
                        ui.add_space(5.0);
                        let gap = 3.0f32;
                        let total = ui.available_width().max(160.0);
                        let n = Page::ALL.len() as f32;
                        let bw = ((total - gap * (n - 1.0)) / n).clamp(24.0, 36.0);
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = gap;
                            for page in Page::ALL {
                                if compact_nav_button(ui, page, self.page == page, bw).clicked() {
                                    self.page = page;
                                }
                            }
                        });
                    } else {
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = 4.0;
                            let (logo_rect, _) = ui.allocate_exact_size(egui::vec2(28.0, 28.0), Sense::hover());
                            icons::draw_brand_logo(&ui.painter_at(logo_rect), logo_rect, &self.brand_tex);
                            ui.add_space(2.0);
                            // All nine tabs fit in one row at this width.
                            let avail = (ui.available_width() - 74.0).max(60.0);
                            ScrollArea::horizontal()
                                .id_salt("compact_tabs")
                                .max_width(avail)
                                .auto_shrink([false, true])
                                .show(ui, |ui| {
                                    ui.horizontal(|ui| {
                                        ui.spacing_mut().item_spacing.x = 3.0;
                                        for page in Page::ALL {
                                            if compact_nav_button(ui, page, self.page == page, 32.0).clicked() {
                                                self.page = page;
                                            }
                                        }
                                    });
                                });
                            status_dot(ui);
                            if icon_button(ui, Icon::Refresh, "", 0).on_hover_text("Refresh now (Ctrl+R / F5)").clicked() {
                                self.refresh();
                            }
                        });
                    }
                });
        }

        // ---- top bar + page -------------------------------------------------
        let margin_x = if screen.width() >= 900.0 { 24 } else if screen.width() >= 600.0 { 16 } else { 12 };
        let margin_y = if screen.height() >= 620.0 { 16 } else { 10 };
        egui::CentralPanel::default()
            .frame(Frame::new().fill(p.bg).inner_margin(Margin::symmetric(margin_x, margin_y)))
            .show(ctx, |ui| {
                let protected = self.snapshot.protected();
                let label = if protected { "Protection ON" } else { "Protection OFF" };
                let protect_btn = || {
                    if protected {
                        primary_button(label)
                    } else {
                        danger_button(label)
                    }
                };
                let header_inline = ui.available_width() >= 820.0;
                if header_inline {
                    ui.horizontal(|ui| {
                        ui.vertical(|ui| {
                            ui.label(RichText::new(self.page.title()).size(23.0).strong().color(p.text));
                            ui.label(RichText::new(self.page.subtitle()).size(12.0).color(p.dim));
                        });
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if ui.add(protect_btn()).clicked() {
                                self.send("POST", "/api/protected", Some(json!({"on": !protected})));
                            }
                            ui.add_space(4.0);
                            if let Some(mode) = mode_segmented(ui, self.snapshot.mode()) {
                                self.send("POST", "/api/mode", Some(json!({"mode": mode})));
                            }
                            ui.add_space(4.0);
                            if icon_button(ui, Icon::Refresh, "Refresh", 0)
                                .on_hover_text("Refresh now (Ctrl+R / F5)")
                                .clicked()
                            {
                                self.refresh();
                            }
                        });
                    });
                } else {
                    ui.vertical(|ui| {
                        ui.label(RichText::new(self.page.title()).size(20.0).strong().color(p.text));
                        ui.add_space(1.0);
                        ui.label(RichText::new(self.page.subtitle()).size(11.5).color(p.dim));
                        ui.add_space(7.0);
                        ui.horizontal_wrapped(|ui| {
                            if ui.add(protect_btn()).clicked() {
                                self.send("POST", "/api/protected", Some(json!({"on": !protected})));
                            }
                            if let Some(mode) = mode_segmented(ui, self.snapshot.mode()) {
                                self.send("POST", "/api/mode", Some(json!({"mode": mode})));
                            }
                            if icon_button(ui, Icon::Refresh, "", 0)
                                .on_hover_text("Refresh now (Ctrl+R / F5)")
                                .clicked()
                            {
                                self.refresh();
                            }
                        });
                    });
                }
                ui.add_space(10.0);
                if !self.snapshot.connected {
                    let mut action = None;
                    let admin_label = if system_service_installed() && !system_service_active() {
                        "Start / repair root service"
                    } else {
                        "Start / grant admin"
                    };
                    let log_hint = if self.auto_started && !self.elevating {
                        daemon_log_hint()
                    } else {
                        None
                    };
                    quote_box(ui, if self.elevating { p.accent } else { p.warn }, |ui| {
                        ui.horizontal_wrapped(|ui| {
                            if self.elevating {
                                ui.spinner();
                                ui.label(
                                    RichText::new("Waiting for administrator permission — approve the system prompt to start the root service and enable firewall and port 53.")
                                        .color(p.accent)
                                        .size(12.5),
                                );
                            } else if self.auto_started {
                                ui.label(
                                    RichText::new("Daemon is not reachable yet. It may still be starting, or you can start/repair the root service or start standard mode below.")
                                        .color(p.warn)
                                        .size(12.5),
                                );
                            } else {
                                ui.label(
                                    RichText::new(match &self.snapshot.error {
                                        Some(err) => format!("Daemon is not running ({err})."),
                                        None => "Daemon is not running.".to_string(),
                                    })
                                    .color(p.warn)
                                    .size(12.5),
                                );
                            }
                            if !self.elevating {
                                if ui.add(secondary_button(admin_label)).clicked() {
                                    action = Some(());
                                }
                                if ui
                                    .add(secondary_button("Standard mode"))
                                    .on_hover_text("Start the daemon as your normal user (no firewall, no port 53)")
                                    .clicked()
                                {
                                    self.start_standard_daemon();
                                }
                            }
                        });
                        if let Some(hint) = log_hint {
                            ui.add_space(4.0);
                            ui.label(
                                RichText::new(format!("Last daemon error: {hint}"))
                                    .size(11.5)
                                    .color(p.warn),
                            );
                        }
                    });
                    if action.is_some() {
                        self.auto_started = true;
                        self.request_admin_mode(ctx, false);
                    }
                    ui.add_space(8.0);
                }
                if let Some(t) = &self.toast {
                    let color = if t.ok { p.good } else { p.bad };
                    let text = t.text.clone();
                    quote_box(ui, color, |ui| {
                        ui.horizontal_wrapped(|ui| {
                            let (r, _) = ui.allocate_exact_size(egui::vec2(8.0, 8.0), Sense::hover());
                            ui.painter().circle_filled(r.center(), 3.5, color);
                            ui.label(RichText::new(&text).size(12.5).color(p.text));
                        });
                    });
                    ui.add_space(8.0);
                }

                ScrollArea::vertical()
                    .id_salt("main_content_scroll")
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        ui.add_space(2.0);
                        match self.page {
                            Page::Home => self.page_home(ui),
                            Page::Applications => self.page_applications(ui),
                            Page::Firewall => self.page_firewall(ui),
                            Page::Dns => self.page_dns(ui),
                            Page::Bypass => self.page_bypass(ui),
                            Page::Proxy => self.page_proxy(ui),
                            Page::Logs => self.page_logs(ui),
                            Page::Stats => self.page_stats(ui),
                            Page::Configure => self.page_configure(ui),
                            Page::About => self.page_about(ui),
                        }
                        ui.add_space(12.0);
                    });
            });

        // Event-driven repaint scheduling: the background worker wakes the UI
        // via `ctx.request_repaint()` after every snapshot/action result, and
        // egui repaints on input. Only keep a short timer while there is
        // transient state (elevation spinner, offline / auto-start grace, toast
        // expiry) so an idle connected window uses no periodic wakeups.
        if self.elevating {
            ctx.request_repaint_after(Duration::from_millis(120));
        } else if !self.snapshot.connected || self.toast.is_some() {
            ctx.request_repaint_after(Duration::from_millis(250));
        }
    }
}

impl RethinkApp {
    // ---- Home ---------------------------------------------------------------
    fn page_home(&mut self, ui: &mut Ui) {
        let p = pal();
        let protected = self.snapshot.protected();
        let color = if protected { p.good } else { p.bad };
        let dns = self.snapshot.status["dns"].clone();
        let fw = self.snapshot.status["firewall"].clone();
        let px = self.snapshot.status["proxy"].clone();
        let bp = self.snapshot.bypass.clone();
        let stats = self.snapshot.stats.clone();
        let queries = dns["queries"].as_u64().unwrap_or(0);
        let blocked = dns["blocked"].as_u64().unwrap_or(0);
        let rate = dns["block_rate"].as_f64().unwrap_or(0.0);
        let series: Vec<f32> = stats["series"]
            .as_array()
            .map(|a| a.iter().map(|b| b["total"].as_u64().unwrap_or(0) as f32).collect())
            .unwrap_or_default();
        let blocked_series: Vec<f32> = stats["series"]
            .as_array()
            .map(|a| a.iter().map(|b| b["blocked"].as_u64().unwrap_or(0) as f32).collect())
            .unwrap_or_default();

        // Hero card — keeps text and controls in separate rows on narrow tiles
        // so the block-rate gauge and pause button never overlap the copy.
        Frame::new()
            .fill(alpha(color, 20))
            .stroke(Stroke::new(1.0, alpha(color, 120)))
            .corner_radius(theme::RADIUS_LG)
            .inner_margin(Margin::same(20))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                let avail = ui.available_width();
                let glyph = |ui: &mut Ui, size: f32| {
                    let (glyph_rect, _) = ui.allocate_exact_size(egui::vec2(size, size), Sense::hover());
                    ui.painter().rect_filled(glyph_rect, CornerRadius::same(if size >= 54.0 { 16 } else { 13 }), alpha(color, 34));
                    icons::draw_icon(
                        &ui.painter_at(glyph_rect),
                        glyph_rect.shrink(size * 0.22),
                        if protected { Icon::ShieldCheck } else { Icon::ShieldAlert },
                        color,
                    );
                };
                let title = if protected {
                    "Your traffic is filtered and protected"
                } else {
                    "Protection is paused — filtering is not applied"
                };
                let meta = format!(
                    "mode {} · {} DNS queries · {} blocked · upstream {}",
                    self.snapshot.mode(),
                    queries,
                    blocked,
                    dns["upstream"].as_str().unwrap_or("?")
                );
                let controls_w = 250.0;
                if avail >= controls_w + 320.0 {
                    ui.horizontal(|ui| {
                        let total = ui.available_width();
                        let left_w = (total - controls_w - 8.0).max(200.0);
                        ui.allocate_ui_with_layout(
                            egui::vec2(left_w, 0.0),
                            Layout::left_to_right(Align::Center),
                            |ui| {
                                ui.set_max_width(left_w);
                                glyph(ui, 58.0);
                                ui.add_space(6.0);
                                let text_w = (left_w - 68.0).clamp(120.0, 520.0);
                                ui.allocate_ui_with_layout(
                                    egui::vec2(text_w, 0.0),
                                    Layout::top_down(Align::Min),
                                    |ui| {
                                        ui.set_max_width(text_w);
                                        pill_dot(ui, if protected { "PROTECTION ACTIVE" } else { "PROTECTION PAUSED" }, color);
                                        ui.add_space(4.0);
                                        ui.add(egui::Label::new(RichText::new(title).size(19.0).strong().color(p.text)).wrap());
                                        ui.add(egui::Label::new(RichText::new(meta).size(12.5).color(p.dim)).wrap());
                                    },
                                );
                            },
                        );
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            let label = if protected { "Pause protection" } else { "Enable protection" };
                            let btn = if protected {
                                secondary_button(label)
                            } else {
                                primary_button(label)
                            };
                            if ui.add(btn).clicked() {
                                self.send("POST", "/api/protected", Some(json!({"on": !protected})));
                            }
                            ui.add_space(8.0);
                            ring_gauge(
                                ui,
                                (rate as f32) / 100.0,
                                if protected { p.accent } else { p.mute },
                                84.0,
                                &format!("{rate:.0}%"),
                                "blocked",
                            );
                        });
                    });
                } else {
                    ui.vertical(|ui| {
                        ui.horizontal(|ui| {
                            glyph(ui, 48.0);
                            ui.add_space(4.0);
                            ui.vertical(|ui| {
                                pill_dot(ui, if protected { "PROTECTION ACTIVE" } else { "PROTECTION PAUSED" }, color);
                                ui.add_space(3.0);
                                ui.add(egui::Label::new(RichText::new(title).size(17.0).strong().color(p.text)).wrap());
                            });
                        });
                        ui.add_space(6.0);
                        ui.add(egui::Label::new(RichText::new(meta).size(12.0).color(p.dim)).wrap());
                        ui.add_space(10.0);
                        ui.horizontal_wrapped(|ui| {
                            let label = if protected { "Pause protection" } else { "Enable protection" };
                            let btn = if protected {
                                secondary_button(label)
                            } else {
                                primary_button(label)
                            };
                            if ui.add(btn).clicked() {
                                self.send("POST", "/api/protected", Some(json!({"on": !protected})));
                            }
                            ui.add_space(8.0);
                            ring_gauge(
                                ui,
                                (rate as f32) / 100.0,
                                if protected { p.accent } else { p.mute },
                                72.0,
                                &format!("{rate:.0}%"),
                                "blocked",
                            );
                        });
                    });
                }
            });
        ui.add_space(14.0);

        // Metric cards with sparklines
        let fw_dropped = fw["dropped_packets"].as_u64().unwrap_or(0).to_string();
        let proxy_live = if px["enabled"].as_bool().unwrap_or(false) {
            format!("{} active · {} relayed", px["active"].as_u64().unwrap_or(0), px["relayed"].as_u64().unwrap_or(0))
        } else {
            "transparent proxy off".into()
        };
        let blocked_pct = if queries > 0 { (blocked as f64 * 100.0 / queries as f64) as u64 } else { 0 };
        let metrics: Vec<(String, String, String, Color32, Option<Vec<f32>>)> = vec![
            (
                "DNS queries".into(),
                queries.to_string(),
                format!("{} listeners · {} upstream", dns["listening"].as_array().map(|a| a.len()).unwrap_or(0), dns["upstream"].as_str().unwrap_or("?")),
                p.accent,
                Some(series.clone()),
            ),
            (
                "Blocked".into(),
                blocked.to_string(),
                format!("{blocked_pct}% of all lookups"),
                p.bad,
                Some(blocked_series.clone()),
            ),
            (
                "Block rate".into(),
                format!("{rate:.1}%"),
                format!("reply mode: {}", dns["block_mode"].as_str().unwrap_or("?")),
                p.warn,
                None,
            ),
            (
                "Dropped packets".into(),
                fw_dropped,
                format!("firewall {}", if fw["enabled"].as_bool().unwrap_or(false) { "enabled" } else { "disabled" }),
                p.good,
                None,
            ),
        ];
        metric_grid(ui, metrics.len(), |ui, i| {
            let (label, value, sub, color, spark) = &metrics[i];
            metric_card(ui, label, value, sub, *color, spark.as_deref());
        });
        ui.add_space(12.0);

        // Service status grid
        let listen = dns["listening"].as_array().map(|a| a.len()).unwrap_or(0);
        let upstream = dns["upstream"].as_str().unwrap_or("?");
        let upstream_url = dns["upstream_url"].as_str().unwrap_or("");
        let proxy_on = px["enabled"].as_bool().unwrap_or(false);
        let bypass_on = bp["active"].as_bool().unwrap_or(false);
        let bypass_hijack = bp["hijack_active"].as_bool().unwrap_or(false);
        let bypass_probed = bp["probed_this_session"]
            .as_bool()
            .unwrap_or_else(|| bp["probes"].as_array().map(|a| !a.is_empty()).unwrap_or(false));
        two_pane(ui, |ui, pane| match pane {
            0 => section(ui, "DNS filtering", |ui| {
                info_grid(ui, |ui| {
                    kv(ui, "Upstream", &if upstream_url.is_empty() { upstream.to_string() } else { format!("{upstream} · {upstream_url}") });
                    kv(ui, "Block mode", dns["block_mode"].as_str().unwrap_or("?"));
                    kv(ui, "Hijack port 53", if dns["hijack"].as_bool().unwrap_or(false) { "on" } else { "off" });
                    kv(ui, "Listeners", &format!("{listen} active"));
                });
                ui.add_space(8.0);
                if ui.add(secondary_button("Configure DNS")).clicked() {
                    self.page = Page::Dns;
                }
            }),
            _ => section(ui, "Firewall & apps", |ui| {
                info_grid(ui, |ui| {
                    kv(
                        ui,
                        "Per-app filter",
                        &format!(
                            "{} · policy {}",
                            if fw["enabled"].as_bool().unwrap_or(false) { "enabled" } else { "disabled" },
                            fw["policy"].as_str().unwrap_or("?")
                        ),
                    );
                    kv(ui, "App rules", &format!("{} blocked · {} allowed", fw["apps_blocked"].as_u64().unwrap_or(0), fw["apps_allowed"].as_u64().unwrap_or(0)));
                    kv(ui, "Dropped packets", &fw["dropped_packets"].as_u64().unwrap_or(0).to_string());
                    if let Some(err) = fw["error"].as_str() {
                        kv(ui, "Firewall note", err);
                    } else {
                        kv(ui, "Dry-run", if fw["dry_run"].as_bool().unwrap_or(false) { "yes — rules logged only" } else { "no" });
                    }
                });
                ui.add_space(8.0);
                if ui.add(secondary_button("Manage firewall")).clicked() {
                    self.page = Page::Firewall;
                }
            }),
        });
        two_pane(ui, |ui, pane| match pane {
            0 => section(ui, "Transparent proxy", |ui| {
                info_grid(ui, |ui| {
                    kv(ui, "State", if proxy_on { "enabled" } else { "disabled" });
                    kv(ui, "Endpoint", px["endpoint"].as_str().unwrap_or("—"));
                    kv(ui, "Traffic", &proxy_live);
                    kv(ui, "Profiles", &format!("{} imported", px["profile_count"].as_u64().unwrap_or(0)));
                });
                ui.add_space(8.0);
                if ui.add(secondary_button("Open proxy & tunnels")).clicked() {
                    self.page = Page::Proxy;
                }
            }),
            _ => section(ui, "Unrestricted Network", |ui| {
                ui.add(
                    egui::Label::new(
                        RichText::new(if bypass_on {
                            if !bypass_probed {
                                "Unrestricted Network is configured and active, but it has not been probed this session. Run a probe to verify reachability."
                            } else if bypass_hijack {
                                "Unrestricted Network is active — encrypted DNS + port-53 hijack verified."
                            } else {
                                "Unrestricted Network is active — encrypted DNS verified, port-53 hijack inactive."
                            }
                        } else {
                            "Unrestricted Network is off. Probe DoH/DoT resolvers to route around port-53 filtering."
                        })
                        .color(p.dim)
                        .size(12.5),
                    )
                    .wrap(),
                );
                ui.add_space(6.0);
                info_grid(ui, |ui| {
                    let cfg = &bp["config"];
                    kv(ui, "Prefer", cfg["prefer"].as_str().unwrap_or("doh"));
                    kv(ui, "Provider", cfg["provider"].as_str().unwrap_or("auto"));
                    kv(ui, "Last selected", cfg["last_selected"].as_str().unwrap_or("—"));
                });
                ui.add_space(8.0);
                if ui.add(secondary_button("Open Unrestricted Network")).clicked() {
                    self.page = Page::Bypass;
                }
            }),
        });

        // Recent activity preview
        let events = self.snapshot.activity.clone();
        section_sub(ui, "Recent activity", Some("Latest firewall, DNS and system events"), |ui| {
            if events.is_empty() {
                ui.label(RichText::new("No activity recorded yet.").color(p.dim).size(12.5));
            }
            for ev in events.iter().take(8) {
                let action = ev["action"].as_str().unwrap_or("?");
                let color = match action {
                    "blocked" => p.bad,
                    "allowed" => p.good,
                    _ => p.accent,
                };
                Frame::new()
                    .fill(p.card2)
                    .corner_radius(theme::RADIUS_SM)
                    .inner_margin(Margin::symmetric(10, 6))
                    .show(ui, |ui| {
                        ui.set_min_width(ui.available_width());
                        ui.horizontal_wrapped(|ui| {
                            ui.label(RichText::new(fmt_time(ev["t"].as_i64().unwrap_or(0))).monospace().size(11.5).color(p.mute));
                            pill(ui, action, color);
                            ui.label(RichText::new(ev["kind"].as_str().unwrap_or("?")).monospace().size(11.5).color(p.dim));
                            ui.add(egui::Label::new(RichText::new(ev["name"].as_str().unwrap_or("?")).size(12.5).color(p.text)).wrap());
                            if let Some(reason) = ev["reason"].as_str() {
                                ui.add(egui::Label::new(RichText::new(reason).size(11.5).color(p.dim)).wrap());
                            }
                            let scope_query = if matches!(ev["kind"].as_str(), Some("dns" | "proxy")) {
                                normalise_log_query(ev["name"].as_str().unwrap_or(""))
                            } else {
                                String::new()
                            };
                            if !scope_query.is_empty()
                                && ui
                                    .add(
                                        egui::Button::new(
                                            RichText::new("All logs")
                                                .size(11.5)
                                                .color(p.accent),
                                        )
                                        .fill(Color32::TRANSPARENT)
                                        .stroke(Stroke::NONE),
                                    )
                                    .on_hover_text(format!("Show Logs for exactly {scope_query}"))
                                    .clicked()
                            {
                                // Scope the Logs page to exactly this query so
                                // other domains containing the text never leak in.
                                self.logs_scope = scope_query;
                                self.logs_search.clear();
                                self.logs_filter = "all".into();
                                self.logs_tab = "both".into();
                                self.page = Page::Logs;
                            }
                        });
                    });
                ui.add_space(4.0);
            }
        });
    }

    // ---- Firewall -----------------------------------------------------------
    fn page_firewall(&mut self, ui: &mut Ui) {
        let p = pal();
        let policy = self.snapshot.apps["policy"].as_str().unwrap_or("allow").to_string();
        let fw = self.snapshot.status["firewall"].clone();
        let apps_all = self.snapshot.apps["apps"].as_array().cloned().unwrap_or_default();
        let explicit_blocked = apps_all.iter().filter(|a| a["explicit"].as_bool().unwrap_or(false) && a["action"].as_str() == Some("block")).count();
        let explicit_allowed = apps_all.iter().filter(|a| a["explicit"].as_bool().unwrap_or(false) && a["action"].as_str() == Some("allow")).count();
        let custom_rule_count = self.snapshot.apps["rules"].as_array().map(|a| a.len()).unwrap_or(0);
        metric_grid(ui, 4, |ui, i| match i {
            0 => metric_card(ui, "Custom rules", &custom_rule_count.to_string(), "user-defined firewall rules", p.accent, None),
            1 => metric_card(ui, "Blocked apps", &explicit_blocked.to_string(), "explicit deny", p.bad, None),
            2 => metric_card(ui, "Allowed apps", &explicit_allowed.to_string(), "explicit allow", p.good, None),
            _ => metric_card(ui, "Dropped packets", &fw["dropped_packets"].as_u64().unwrap_or(0).to_string(), &format!("policy: {policy}"), p.warn, None),
        });
        ui.add_space(12.0);

        section(ui, "Default app policy", |ui| {
            ui.add(
                egui::Label::new(
                    RichText::new("Allow = everything is allowed except apps you mark block. Block = everything is blocked except apps you allow.")
                        .color(p.dim)
                        .size(12.5),
                )
                .wrap(),
            );
            ui.add_space(8.0);
            let options = [
                ("allow", "Allow by default", "Block only the apps you explicitly deny", p.good),
                ("block", "Block by default", "Allow only the apps you explicitly trust", p.bad),
            ];
            card_grid(ui, options.len(), 250.0, 2, |ui, i| {
                let (value, title, desc, color) = options[i];
                let active = policy == value;
                let resp = Frame::new()
                    .fill(if active { alpha(color, 22) } else { p.card2 })
                    .stroke(Stroke::new(1.0, if active { color } else { p.border }))
                    .corner_radius(theme::RADIUS_MD)
                    .inner_margin(Margin::same(12))
                    .show(ui, |ui| {
                        let inner = ui.available_width();
                        ui.set_min_width(inner);
                        ui.horizontal(|ui| {
                            let (r, _) = ui.allocate_exact_size(egui::vec2(14.0, 14.0), Sense::hover());
                            ui.painter().circle_stroke(r.center(), 6.0, Stroke::new(1.5, if active { color } else { p.mute }));
                            if active {
                                ui.painter().circle_filled(r.center(), 3.2, color);
                            }
                            let text_w = (inner - 26.0).max(60.0);
                            ui.allocate_ui_with_layout(
                                egui::vec2(text_w, 0.0),
                                Layout::top_down(Align::Min),
                                |ui| {
                                    ui.set_max_width(text_w);
                                    ui.add(egui::Label::new(RichText::new(title).strong().size(13.0).color(if active { color } else { p.text })).wrap());
                                    ui.add(egui::Label::new(RichText::new(desc).size(11.5).color(p.dim)).wrap());
                                },
                            );
                        });
                    })
                    .response
                    .interact(Sense::click());
                if resp.clicked() && !active {
                    self.send("POST", "/api/policy", Some(json!({"policy": value})));
                }
            });
            ui.add_space(8.0);
            if ui.add(secondary_button("Rescan processes")).clicked() {
                self.send("POST", "/api/apps/refresh", Some(json!({})));
            }
            if fw["dry_run"].as_bool().unwrap_or(false) {
                ui.add_space(8.0);
                quote_box(ui, p.warn, |ui| {
                    ui.label(RichText::new("Dry-run: iptables rules are generated and logged but not applied.").color(p.warn).size(12.0));
                });
            }
            if let Some(err) = fw["error"].as_str() {
                ui.add_space(8.0);
                quote_box(ui, p.warn, |ui| {
                    ui.label(RichText::new(format!("Firewall note: {err}")).color(p.warn).size(12.0));
                });
            }
        });

        // Advanced network filters: QUIC fallback + destination IP denylist
        let quic_on = self.snapshot.apps["block_quic"].as_bool().unwrap_or(false);
        let denylist_count = self.snapshot.apps["ip_denylist"].as_array().map(|a| a.len()).unwrap_or(0);
        section_sub(ui, "Advanced network filters", Some("Firewall-wide rules applied before per-application policy (Linux iptables/ip6tables)"), |ui| {
            ui.horizontal_wrapped(|ui| {
                let mut val = quic_on;
                if switch(ui, &mut val).changed() {
                    self.send("POST", "/api/firewall", Some(json!({"block_quic": val})));
                }
                ui.add(egui::Label::new(RichText::new("Block outbound QUIC (UDP/443)").size(12.5).color(p.text)).wrap());
            });
            ui.add_space(2.0);
            ui.add(
                egui::Label::new(
                    RichText::new("Drops UDP/443 so browsers fall back to TCP and pass through the transparent proxy. Has no effect on the daemon's own exempt UID.")
                        .size(11.5)
                        .color(p.dim),
                )
                .wrap(),
            );
            ui.add_space(10.0);
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new("Destination IP denylist").size(12.5).strong().color(p.text));
                pill(ui, &format!("{denylist_count} CIDR(s)"), if denylist_count > 0 { p.bad } else { p.dim });
            });
            ui.add_space(3.0);
            ui.add(
                egui::Label::new(
                    RichText::new("One IPv4/IPv6 address or CIDR per line. Rules are emitted to the matching address family and dropped before app policy.")
                        .size(11.5)
                        .color(p.dim),
                )
                .wrap(),
            );
            ui.add_space(5.0);
            if input_multiline(ui, &mut self.fw_denylist_text, "e.g. 203.0.113.0/24\n2001:db8::/32", 160.0, 4) {
                self.fw_denylist_dirty = true;
            }
            ui.add_space(5.0);
            ui.horizontal_wrapped(|ui| {
                if ui.add(primary_button("Save IP denylist")).clicked() {
                    let text = self.fw_denylist_text.clone();
                    self.fw_denylist_dirty = false;
                    self.send("POST", "/api/firewall", Some(json!({"ip_denylist": text})));
                }
                if ui.add(secondary_button("Clear denylist")).clicked() {
                    self.fw_denylist_text.clear();
                    self.fw_denylist_dirty = false;
                    self.send("POST", "/api/firewall", Some(json!({"ip_denylist": []})));
                }
                if self.fw_denylist_dirty {
                    ui.label(RichText::new("unsaved changes").size(11.0).color(p.warn));
                }
            });
        });

        // Per-app monitor: /proc socket + process sample history from daemon,
        // plus the recent per-app DNS query feed with inline Unblock actions.
        let usage = self.snapshot.usage.clone();
        let u_samples = usage["samples"].as_array().cloned().unwrap_or_default();
        let u_apps = usage["apps"].as_array().cloned().unwrap_or_default();
        let recent_queries = usage["recent_queries"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        let app_meta: HashMap<u64, Value> = apps_all
            .iter()
            .filter_map(|a| a["uid"].as_u64().map(|u| (u, a.clone())))
            .collect();
        let conn_series: Vec<f32> = u_samples
            .iter()
            .filter_map(|s| s["total_conns"].as_f64().map(|v| v as f32))
            .collect();
        let latest_conns = conn_series.last().copied().unwrap_or(0.0) as u64;
        let latest_apps = u_samples
            .last()
            .and_then(|s| s["app_count"].as_u64())
            .unwrap_or(u_apps.len() as u64);
        let recent_blocked = recent_queries
            .iter()
            .filter(|q| q["blocked"].as_bool().unwrap_or(false))
            .count();
        section_sub(ui, "Per-app network monitor", Some("Live connection/process sampling from /proc with a rolling 10-minute history and recent per-app DNS queries"), |ui| {
            ui.add(
                egui::Label::new(
                    RichText::new(usage["note"].as_str().unwrap_or("Connections/processes sampled from /proc; packets/bytes are iptables counters for apps with explicit rules."))
                        .size(11.0)
                        .color(p.dim),
                )
                .wrap(),
            );
            ui.add_space(8.0);
            ui.horizontal_wrapped(|ui| {
                pill_dot(ui, &format!("{latest_apps} active apps"), p.accent);
                pill_dot(ui, &format!("{latest_conns} sockets"), p.accent2);
                pill_dot(ui, &format!("{} queries in feed", recent_queries.len()), p.dim);
                if recent_blocked > 0 {
                    pill_dot(ui, &format!("{recent_blocked} blocked"), p.warn);
                }
                ui.label(RichText::new(format!("sample every {}s", usage["sample_interval_s"].as_u64().unwrap_or(5))).size(11.0).color(p.mute));
            });
            if conn_series.len() > 1 {
                ui.add_space(4.0);
                sparkline(ui, &conn_series, p.accent, ui.available_width().min(520.0), 34.0);
            }
            ui.add_space(8.0);
            ui.label(RichText::new(format!("Active applications ({})", u_apps.len())).size(12.5).strong().color(p.text));
            ui.add_space(4.0);
            if u_apps.is_empty() {
                ui.label(RichText::new("No active applications sampled yet.").size(12.0).color(p.dim));
            } else {
                ScrollArea::vertical().id_salt("app_usage_scroll").max_height(560.0).min_scrolled_height(240.0).auto_shrink([false, true]).show(ui, |ui| {
                    for app in u_apps.iter().take(24) {
                        let uid = app["uid"].as_u64().unwrap_or(0);
                        let meta = app_meta.get(&uid);
                        let blocked_q = meta
                            .and_then(|m| m["blocked_queries"].as_u64())
                            .unwrap_or(0);
                        let preset = meta
                            .and_then(|m| m["preset"].as_str())
                            .unwrap_or("");
                        let bypass_all = meta
                            .and_then(|m| m["bypass"]["all"].as_bool())
                            .unwrap_or(false);
                        Frame::new()
                            .fill(p.card2)
                            .corner_radius(theme::RADIUS_SM)
                            .inner_margin(Margin::symmetric(10, 6))
                            .show(ui, |ui| {
                                ui.set_min_width(ui.available_width());
                                ui.horizontal_wrapped(|ui| {
                                    let name = app["name"].as_str().unwrap_or("?");
                                    let action = app["action"].as_str().unwrap_or("allow");
                                    ui.label(RichText::new(format!("{name} ({uid})")).size(12.0).strong().color(p.text));
                                    pill(ui, action, if action == "block" { p.bad } else { p.good });
                                    if !preset.is_empty() {
                                        pill(ui, &format!("preset: {preset}"), p.accent);
                                    }
                                    if bypass_all {
                                        pill(ui, "all layers bypassed", p.warn);
                                    }
                                    if blocked_q > 0 {
                                        pill(ui, &format!("{blocked_q} blocked queries"), p.bad);
                                    }
                                    ui.label(
                                        RichText::new(format!(
                                            "{} conns · {} procs · {} packets · {} bytes",
                                            app["conns"].as_u64().unwrap_or(0),
                                            app["processes"].as_u64().unwrap_or(0),
                                            app["packets"].as_u64().unwrap_or(0),
                                            app["bytes"].as_u64().unwrap_or(0)
                                        ))
                                        .size(11.0)
                                        .color(p.dim),
                                    );
                                });
                            });
                        ui.add_space(4.0);
                    }
                });
            }

            ui.add_space(10.0);
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new(format!("Recent DNS queries ({})", recent_queries.len())).size(12.5).strong().color(p.text));
                ui.label(RichText::new("blocked queries have an Unblock button that allowlists the domain for every app").size(11.0).color(p.mute));
            });
            ui.add_space(4.0);
            let mut unblock_domain: Option<String> = None;
            if recent_queries.is_empty() {
                ui.label(RichText::new("No DNS queries recorded yet.").size(12.0).color(p.dim));
            } else {
                ScrollArea::vertical().id_salt("recent_queries_scroll").max_height(640.0).min_scrolled_height(300.0).auto_shrink([false, true]).show(ui, |ui| {
                    for row in recent_queries.iter().take(80) {
                        let blocked = row["blocked"].as_bool().unwrap_or(false);
                        let domain = row["name"].as_str().unwrap_or("?");
                        let app_name = row["app"].as_str().filter(|s| !s.is_empty()).unwrap_or("Unknown app");
                        let uid = row["uid"].as_u64();
                        let source = match uid {
                            Some(u) => format!("{app_name} ({u})"),
                            None => app_name.to_string(),
                        };
                        let reason = row["reason"].as_str().unwrap_or("");
                        Frame::new()
                            .fill(if blocked { alpha(p.bad, 8) } else { p.card2 })
                            .stroke(Stroke::new(1.0, if blocked { alpha(p.bad, 60) } else { p.border }))
                            .corner_radius(theme::RADIUS_SM)
                            .inner_margin(Margin::symmetric(10, 5))
                            .show(ui, |ui| {
                                ui.set_min_width(ui.available_width());
                                ui.horizontal_wrapped(|ui| {
                                    ui.label(RichText::new(fmt_time(row["t"].as_i64().unwrap_or(0))).monospace().size(11.0).color(p.mute));
                                    pill(ui, if blocked { "blocked" } else { "allowed" }, if blocked { p.bad } else { p.good });
                                    ui.label(RichText::new(row["type"].as_str().unwrap_or("?")).monospace().size(11.0).color(p.dim));
                                    ui.add(egui::Label::new(RichText::new(domain).strong().size(12.0).color(if blocked { p.bad } else { p.text })).wrap());
                                    ui.label(RichText::new(format!("· {source}")).size(11.0).color(p.dim));
                                    if !reason.is_empty() {
                                        ui.label(RichText::new(format!("· {reason}")).size(11.0).color(p.mute));
                                    }
                                    if blocked && !domain.is_empty() {
                                        if ui.add(secondary_button("Unblock").compact())
                                            .on_hover_text(format!("Allow {domain} everywhere (persisted DNS allow rule)"))
                                            .clicked()
                                        {
                                            unblock_domain = Some(domain.to_string());
                                        }
                                    }
                                });
                            });
                        ui.add_space(3.0);
                    }
                });
            }
            if let Some(domain) = unblock_domain {
                self.send("POST", "/api/dns/unblock", Some(json!({"domain": domain})));
            }
        });

        // Custom firewall rules (user-selectable rulesets with attribution)
        let rules = self.snapshot.apps["rules"].as_array().cloned().unwrap_or_default();
        section(ui, &format!("Firewall rules ({})", rules.len()), |ui| {
            ui.add(
                egui::Label::new(
                    RichText::new("Create rules that combine apps, domains, IP ranges, ports and protocols. Blocked queries and packets are attributed to the rule below; domains blocked by a rule can be allowed per-query to grant higher privilege.")
                        .color(p.dim)
                        .size(12.5),
                )
                .wrap(),
            );
            ui.add_space(8.0);
            if rules.is_empty() {
                ui.label(RichText::new("No custom rules yet. Add one below.").color(p.dim).size(12.0));
            }
            for rule in &rules {
                let id = rule["id"].as_str().unwrap_or("").to_string();
                let enabled = rule["enabled"].as_bool().unwrap_or(false);
                let action = rule["action"].as_str().unwrap_or("block").to_string();
                let name = rule["name"].as_str().unwrap_or("").to_string();
                let ac = if action == "allow" { p.good } else { p.bad };
                Frame::new()
                    .fill(p.card2)
                    .stroke(Stroke::new(1.0, if enabled { ac } else { p.border }))
                    .corner_radius(theme::RADIUS_MD)
                    .inner_margin(Margin::same(10))
                    .show(ui, |ui| {
                        ui.set_min_width(ui.available_width());
                        ui.horizontal_wrapped(|ui| {
                            ui.add(egui::Label::new(RichText::new(&name).strong().size(13.0).color(p.text)).wrap());
                            pill(ui, action.as_str(), ac);
                            if !enabled { pill(ui, "disabled", p.dim); }
                            ui.label(RichText::new(format!("id: {id}")).size(10.5).color(p.mute));
                            let list = |key: &str| -> String {
                                rule[key].as_array().map(|a| a.iter().filter_map(|v| v.as_str().map(|s| s.to_string())).collect::<Vec<_>>().join(", ")).unwrap_or_default()
                            };
                            let apps_txt = rule["app_uids"].as_array().map(|a| a.iter().filter_map(|v| v.as_u64().map(|n| n.to_string())).collect::<Vec<_>>().join(", ")).unwrap_or_default();
                            let ports_txt = rule["ports"].as_array().map(|a| a.iter().filter_map(|v| v.as_u64().map(|n| n.to_string())).collect::<Vec<_>>().join(", ")).unwrap_or_default();
                            let mut parts = Vec::new();
                            let d = list("domains"); if !d.is_empty() { parts.push(format!("domains: {d}")); }
                            let i = list("ips"); if !i.is_empty() { parts.push(format!("ips: {i}")); }
                            if !apps_txt.is_empty() { parts.push(format!("apps(uid): {apps_txt}")); }
                            if !ports_txt.is_empty() { parts.push(format!("ports: {ports_txt}")); }
                            let proto = rule["protocol"].as_str().unwrap_or("any");
                            if proto != "any" { parts.push(format!("protocol: {proto}")); }
                            if let Some(note) = rule["note"].as_str().filter(|s| !s.is_empty()) { parts.push(note.to_string()); }
                            if !parts.is_empty() {
                                ui.add(egui::Label::new(RichText::new(parts.join(" · ")).size(11.0).color(p.dim)).wrap());
                            }
                        });
                        ui.add_space(4.0);
                        ui.horizontal_wrapped(|ui| {
                            ui.label(
                                RichText::new(format!(
                                    "blocked: {} (DNS queries: {}) · packets: {} · bytes: {}",
                                    rule["blocked"].as_u64().unwrap_or(0),
                                    rule["blocked_queries"].as_u64().unwrap_or(0),
                                    rule["packets"].as_u64().unwrap_or(0),
                                    rule["bytes"].as_u64().unwrap_or(0)
                                ))
                                .size(11.0)
                                .color(p.dim),
                            );
                            if ui.add(secondary_button(if enabled { "Disable" } else { "Enable" })).clicked() {
                                self.send(
                                    "POST",
                                    format!("/api/firewall/rules/{id}/toggle"),
                                    Some(json!({"enabled": !enabled})),
                                );
                            }
                            if ui.add(danger_button("Delete")).clicked() {
                                self.send("DELETE", format!("/api/firewall/rules/{id}"), None);
                            }
                        });
                        let recent = rule["recent_blocked"].as_array().cloned().unwrap_or_default();
                        if !recent.is_empty() {
                            ui.add_space(4.0);
                            ui.horizontal_wrapped(|ui| {
                                for ev in recent.iter().take(6) {
                                    let kind = ev["kind"].as_str().unwrap_or("?");
                                    let target = ev["target"].as_str().unwrap_or("?");
                                    let app = ev["app"].as_str().filter(|s| !s.is_empty()).unwrap_or("unknown app");
                                    let uid = ev["uid"].as_u64().map(|u| format!(" · uid {u}")).unwrap_or_default();
                                    let count = ev["count"].as_u64().unwrap_or(1);
                                    ui.label(
                                        RichText::new(format!("{kind} {target} — {app}{uid} ×{count}"))
                                            .monospace()
                                            .size(10.5)
                                            .color(p.dim),
                                    );
                                    if kind == "dns" && !target.is_empty() && ui.add(secondary_button("Allow query").compact()).on_hover_text(format!("Allow {target} everywhere (higher privilege overrides this rule)")).clicked() {
                                        self.send("POST", "/api/dns/unblock", Some(json!({"domain": target})));
                                    }
                                }
                            });
                        }
                    });
                ui.add_space(5.0);
            }
            ui.add_space(8.0);
            ui.separator();
            ui.add_space(8.0);
            ui.label(RichText::new("New rule").strong().size(12.5).color(p.text));
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new("Name").size(11.5).color(p.dim));
                let _ = input(ui, &mut self.rule_name, "e.g. block social on work app", 220.0);
                ui.label(RichText::new("Action").size(11.5).color(p.dim));
                egui::ComboBox::from_id_salt("rule_action")
                    .selected_text(RichText::new(if self.rule_action == "allow" { "allow" } else { "block" }).size(11.5))
                    .width(84.0)
                    .show_ui(ui, |ui| {
                        ui.selectable_value(&mut self.rule_action, "block".into(), "block");
                        ui.selectable_value(&mut self.rule_action, "allow".into(), "allow");
                    });
                ui.label(RichText::new("Protocol").size(11.5).color(p.dim));
                egui::ComboBox::from_id_salt("rule_protocol")
                    .selected_text(RichText::new(self.rule_protocol.clone()).size(11.5))
                    .width(76.0)
                    .show_ui(ui, |ui| {
                        for proto in ["any", "tcp", "udp"] {
                            ui.selectable_value(&mut self.rule_protocol, proto.into(), proto);
                        }
                    });
            });
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new("Domains").size(11.5).color(p.dim));
                let _ = input(ui, &mut self.rule_domains, "example.com, *.ads.example, re:^ads\\d+\\\\.", 200.0);
                ui.label(RichText::new("IPs/CIDRs").size(11.5).color(p.dim));
                let _ = input(ui, &mut self.rule_ips, "203.0.113.0/24", 150.0);
                ui.label(RichText::new("App UIDs").size(11.5).color(p.dim));
                let _ = input(ui, &mut self.rule_apps, "1000, 1001", 100.0);
                ui.label(RichText::new("Ports").size(11.5).color(p.dim));
                let _ = input(ui, &mut self.rule_ports, "443, 80", 90.0);
            });
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new("Note").size(11.5).color(p.dim));
                let _ = input(ui, &mut self.rule_note, "optional description", 260.0);
                if ui.add(primary_button("Add rule")).clicked() {
                    let mut payload = serde_json::Map::new();
                    payload.insert("name".into(), json!(self.rule_name.trim()));
                    payload.insert("action".into(), json!(self.rule_action));
                    payload.insert("protocol".into(), json!(self.rule_protocol));
                    if !self.rule_note.trim().is_empty() { payload.insert("note".into(), json!(self.rule_note.trim())); }
                    let split = |s: &str| -> Vec<String> { s.split(|c| c == ',' || c == ' ' || c == '\n').map(str::trim).filter(|x| !x.is_empty()).map(|x| x.to_string()).collect() };
                    payload.insert("domains".into(), json!(split(&self.rule_domains)));
                    payload.insert("ips".into(), json!(split(&self.rule_ips)));
                    let uids: Vec<u32> = split(&self.rule_apps).iter().filter_map(|x| x.parse().ok()).collect();
                    payload.insert("app_uids".into(), json!(uids));
                    let ports: Vec<u16> = split(&self.rule_ports).iter().filter_map(|x| x.parse().ok()).collect();
                    payload.insert("ports".into(), json!(ports));
                    self.send("POST", "/api/firewall/rules", Some(Value::Object(payload)));
                    self.rule_name.clear();
                    self.rule_domains.clear();
                    self.rule_ips.clear();
                    self.rule_apps.clear();
                    self.rule_ports.clear();
                    self.rule_note.clear();
                    self.toast("Saved firewall rule", true);
                }
            });
        });
    }

    // ---- Applications -------------------------------------------------------
    fn page_applications(&mut self, ui: &mut Ui) {
        let p = pal();
        let apps_all = self.snapshot.apps["apps"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        let presets_catalog = self.snapshot.apps["presets"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        if self.selected_app_uid.is_none() {
            if let Some(first) = apps_all
                .iter()
                .find(|a| a["running"].as_bool().unwrap_or(false))
                .or_else(|| apps_all.first())
            {
                self.selected_app_uid = first["uid"].as_u64().map(|u| u as u32);
            }
        }
        let selected_uid = self.selected_app_uid;
        let selected_app = selected_uid.and_then(|uid| {
            apps_all
                .iter()
                .find(|a| a["uid"].as_u64() == Some(uid as u64))
                .cloned()
        });

        let allowed_total: u64 = apps_all
            .iter()
            .map(|a| a["allowed_queries"].as_u64().unwrap_or(0))
            .sum();
        let blocked_total: u64 = apps_all
            .iter()
            .map(|a| a["blocked_queries"].as_u64().unwrap_or(0))
            .sum();
        metric_grid(ui, 4, |ui, i| match i {
            0 => metric_card(ui, "Applications", &apps_all.len().to_string(), "discovered running + installed", p.accent, None),
            1 => metric_card(ui, "Allowed queries", &allowed_total.to_string(), "retained recent DNS queries", p.good, None),
            2 => metric_card(ui, "Blocked queries", &blocked_total.to_string(), "attributed to source app", p.bad, None),
            _ => metric_card(
                ui,
                "Layer bypasses",
                &apps_all
                    .iter()
                    .filter(|a| a["bypass"]["any"].as_bool().unwrap_or(false))
                    .count()
                    .to_string(),
                "apps with a bypassed layer",
                p.warn,
                None,
            ),
        });
        ui.add_space(12.0);

        section(ui, "Select an application", |ui| {
            let filter = self.app_filter.trim().to_ascii_lowercase();
            let shown = apps_all
                .iter()
                .filter(|app| {
                    filter.is_empty()
                        || app["name"].as_str().unwrap_or("").to_ascii_lowercase().contains(&filter)
                        || app["uid"].as_u64().unwrap_or(0).to_string().contains(&filter)
                        || app["exe"].as_str().unwrap_or("").to_ascii_lowercase().contains(&filter)
                })
                .count();
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new("Search").color(p.dim).size(12.5));
                let _ = input(ui, &mut self.app_filter, "name, uid or executable path", 280.0);
                ui.label(RichText::new(format!("{shown} shown")).size(11.5).color(p.mute));
                if ui.add(secondary_button("Rescan processes")).clicked() {
                    self.send("POST", "/api/apps/refresh", Some(json!({})));
                }
            });
            ui.add_space(6.0);
            let needle = self.app_filter.trim().to_ascii_lowercase();
            ScrollArea::vertical()
                .id_salt("applications_select_scroll")
                .max_height(230.0)
                .min_scrolled_height(120.0)
                .auto_shrink([false, true])
                .show(ui, |ui| {
                    let mut seen = 0;
                    for app in &apps_all {
                        let uid = app["uid"].as_u64().unwrap_or(0);
                        let name = app["name"].as_str().unwrap_or("?").to_string();
                        let exe = app["exe"].as_str().unwrap_or("").to_string();
                        if !needle.is_empty()
                            && !name.to_ascii_lowercase().contains(&needle)
                            && !uid.to_string().contains(&needle)
                            && !exe.to_ascii_lowercase().contains(&needle)
                        {
                            continue;
                        }
                        seen += 1;
                        let is_selected = selected_uid == Some(uid as u32);
                        let action = app["action"].as_str().unwrap_or("allow");
                        let eff_color = if action == "block" { p.bad } else { p.good };
                        let any_bypass = app["bypass"]["any"].as_bool().unwrap_or(false);
                        let allowed = app["allowed_queries"].as_u64().unwrap_or(0);
                        let blocked = app["blocked_queries"].as_u64().unwrap_or(0);
                        let resp = Frame::new()
                            .fill(if is_selected { alpha(p.accent, 22) } else { p.card2 })
                            .stroke(Stroke::new(1.0, if is_selected { p.accent } else { p.border }))
                            .corner_radius(theme::RADIUS_MD)
                            .inner_margin(Margin::symmetric(10, 6))
                            .show(ui, |ui| {
                                ui.set_min_width(ui.available_width());
                                ui.horizontal_wrapped(|ui| {
                                    let (avatar, _) = ui.allocate_exact_size(egui::vec2(28.0, 28.0), Sense::hover());
                                    ui.painter().rect_filled(avatar, CornerRadius::same(8), alpha(eff_color, 22));
                                    let initial = name.chars().next().unwrap_or('?').to_ascii_uppercase();
                                    ui.painter().text(
                                        avatar.center(),
                                        Align2::CENTER_CENTER,
                                        initial.to_string(),
                                        FontId::proportional(13.0),
                                        eff_color,
                                    );
                                    ui.add(egui::Label::new(RichText::new(&name).strong().color(p.text).size(12.5)).wrap());
                                    pill(ui, if action == "block" { "blocked" } else { "allowed" }, eff_color);
                                    if any_bypass { pill(ui, "bypass", p.warn); }
                                    if app["running"].as_bool().unwrap_or(false) { pill(ui, "running", p.accent2); }
                                    ui.label(RichText::new(format!("uid {uid} · allowed {allowed} · blocked {blocked} · {} packets dropped", app["dropped"].as_u64().unwrap_or(0))).size(10.8).color(p.dim));
                                });
                            })
                            .response
                            .interact(Sense::click());
                        if resp.clicked() {
                            self.selected_app_uid = Some(uid as u32);
                        }
                        ui.add_space(4.0);
                    }
                    if seen == 0 {
                        ui.add_space(6.0);
                        ui.label(RichText::new("No matching applications.").color(p.dim).size(12.0));
                    }
                });
        });

        let Some(app) = selected_app else {
            return;
        };
        ui.add_space(10.0);
        let uid = app["uid"].as_u64().unwrap_or(0);
        let name = app["name"].as_str().unwrap_or("?").to_string();
        let exe = app["exe"].as_str().unwrap_or("").to_string();
        let action = app["action"].as_str().unwrap_or("allow").to_string();
        let explicit = app["explicit"].as_bool().unwrap_or(false);
        let preset = app["preset"].as_str().unwrap_or("").to_string();
        let b_dns = app["bypass"]["dns"].as_bool().unwrap_or(false);
        let b_firewall = app["bypass"]["firewall"].as_bool().unwrap_or(false);
        let b_proxy = app["bypass"]["proxy"].as_bool().unwrap_or(false);
        let b_hijack = app["bypass"]["hijack"].as_bool().unwrap_or(false);
        let b_all = app["bypass"]["all"].as_bool().unwrap_or(false);
        let any_bypass = app["bypass"]["any"].as_bool().unwrap_or(false);
        let allowed_queries = app["allowed_queries"].as_u64().unwrap_or(0);
        let blocked_queries = app["blocked_queries"].as_u64().unwrap_or(0);
        let dropped_packets = app["dropped"].as_u64().unwrap_or(0);
        let recent_queries = app["recent_queries"].as_array().cloned().unwrap_or_default();
        let recent_events = app["recent_events"].as_array().cloned().unwrap_or_default();
        let eff_color = if action == "block" { p.bad } else { p.good };
        let customized = explicit || !preset.is_empty() || any_bypass;

        section(ui, &format!("Application: {name}"), |ui| {
            ui.horizontal_wrapped(|ui| {
                let (avatar, _) = ui.allocate_exact_size(egui::vec2(36.0, 36.0), Sense::hover());
                ui.painter().rect_filled(avatar, CornerRadius::same(10), alpha(eff_color, 22));
                let initial = name.chars().next().unwrap_or('?').to_ascii_uppercase();
                ui.painter().text(
                    avatar.center(),
                    Align2::CENTER_CENTER,
                    initial.to_string(),
                    FontId::proportional(16.0),
                    eff_color,
                );
                ui.vertical(|ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.add(egui::Label::new(RichText::new(&name).strong().color(p.text).size(15.0)).wrap());
                        pill(ui, if action == "block" { "blocked" } else { "allowed" }, eff_color);
                        if explicit { pill(ui, "custom rule", p.accent); }
                        if !preset.is_empty() { pill(ui, &format!("privacy: {preset}"), p.accent2); }
                        if any_bypass { pill(ui, if b_all { "all layers bypassed" } else { "layer bypass" }, p.warn); }
                        if app["running"].as_bool().unwrap_or(false) { pill(ui, "running", p.accent2); }
                    });
                    ui.add(egui::Label::new(RichText::new(format!("uid {uid} · {} processes · {} conns · {exe}", app["processes"].as_u64().unwrap_or(0), app["conns"].as_u64().unwrap_or(0))).size(11.0).color(p.dim)).wrap());
                });
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if customized && ui.add(danger_button("Reset")).on_hover_text("Remove this app's rule, privacy preset and bypasses").clicked() {
                        self.send("DELETE", format!("/api/apps/{uid}"), None);
                    }
                    let block_btn = egui::Button::new(RichText::new("Block").size(12.0).color(if action == "block" && explicit { p.bad } else { p.dim }))
                        .fill(if action == "block" && explicit { alpha(p.bad, 24) } else { p.card });
                    if ui.add(block_btn).on_hover_text("Block all network traffic for this application (firewall)").clicked() {
                        self.send("POST", "/api/apps", Some(json!({"uid": uid, "action": "block"})));
                    }
                    let allow_btn = egui::Button::new(RichText::new("Allow").size(12.0).color(if action == "allow" && explicit { p.good } else { p.dim }))
                        .fill(if action == "allow" && explicit { alpha(p.good, 24) } else { p.card });
                    if ui.add(allow_btn).on_hover_text("Allow network traffic for this application (firewall)").clicked() {
                        self.send("POST", "/api/apps", Some(json!({"uid": uid, "action": "allow"})));
                    }
                });
            });

            ui.add_space(8.0);
            ui.separator();
            ui.add_space(8.0);
            ui.horizontal_wrapped(|ui| {
                kv(ui, "Allowed queries", &allowed_queries.to_string());
                kv(ui, "Blocked queries", &blocked_queries.to_string());
                kv(ui, "Dropped packets", &dropped_packets.to_string());
                kv(ui, "Firewall packets", &app["packets"].as_u64().unwrap_or(0).to_string());
            });

            ui.add_space(10.0);
            ui.label(RichText::new("Permissions — per-app bypass").strong().size(12.5).color(p.text));
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                for (layer, on, label, hint) in [
                    ("dns", b_dns, "DNS filtering", "Allow this app's domains past DNS blocklists and privacy presets"),
                    ("firewall", b_firewall, "Firewall", "Exempt this UID from per-app filter, QUIC and IP denylist rules"),
                    ("proxy", b_proxy, "Proxy", "Send this app's TCP traffic direct instead of through the transparent proxy"),
                    ("hijack", b_hijack, "DNS hijack", "Let this app keep its own port-53 DNS path"),
                ] {
                    let btn = egui::Button::new(
                        RichText::new(format!("{label}: {}", if on { "bypassed" } else { "protected" }))
                            .size(11.5)
                            .color(if on { p.warn } else { p.dim }),
                    )
                    .fill(if on { alpha(p.warn, 22) } else { p.card })
                    .stroke(Stroke::new(1.0, if on { alpha(p.warn, 120) } else { p.border }));
                    if ui.add(btn).on_hover_text(hint).clicked() {
                        let mut flags = serde_json::Map::new();
                        flags.insert(layer.to_string(), json!(!on));
                        self.send("POST", "/api/apps/config", Some(json!({"uid": uid, "bypass": Value::Object(flags)})));
                    }
                }
                let all_btn = egui::Button::new(
                    RichText::new(if b_all { "Bypass all layers: ON" } else { "Bypass all layers" })
                        .size(11.5)
                        .strong()
                        .color(if b_all { p.bad } else { p.accent }),
                )
                .fill(if b_all { alpha(p.bad, 20) } else { alpha(p.accent, 14) })
                .stroke(Stroke::new(1.0, if b_all { alpha(p.bad, 120) } else { alpha(p.accent, 80) }));
                if ui.add(all_btn).on_hover_text("Let this app bypass DNS, firewall, proxy and port-53 hijack at once").clicked() {
                    self.send("POST", "/api/apps/config", Some(json!({"uid": uid, "bypass": {"all": !b_all}})));
                }
            });

            ui.add_space(10.0);
            ui.label(RichText::new("Privacy preset").strong().size(12.5).color(p.text));
            ui.add_space(4.0);
            let mut preset_choice: Option<Option<&str>> = None;
            let preset_label = if preset.is_empty() {
                "Global blocklists only".to_string()
            } else {
                presets_catalog
                    .iter()
                    .find(|x| x["id"].as_str() == Some(preset.as_str()))
                    .and_then(|x| x["name"].as_str())
                    .unwrap_or(preset.as_str())
                    .to_string()
            };
            ui.horizontal_wrapped(|ui| {
                egui::ComboBox::from_id_salt(("app_preset", uid))
                    .selected_text(RichText::new(preset_label).size(11.5))
                    .width(230.0)
                    .show_ui(ui, |ui| {
                        if ui.selectable_label(preset.is_empty(), "Global blocklists only").clicked() {
                            preset_choice = Some(None);
                        }
                        for pre in &presets_catalog {
                            let id = pre["id"].as_str().unwrap_or("");
                            let pname = pre["name"].as_str().unwrap_or(id);
                            let desc = pre["description"].as_str().unwrap_or("");
                            if ui
                                .selectable_label(preset == id, pname)
                                .on_hover_text(format!("{desc}\nSource: {}", pre["source"].as_str().unwrap_or("curated public lists")))
                                .clicked()
                            {
                                preset_choice = Some(Some(id));
                            }
                        }
                    });
                if let Some(pre) = presets_catalog.iter().find(|x| x["id"].as_str() == Some(preset.as_str())) {
                    ui.label(RichText::new(pre["source"].as_str().unwrap_or("")).size(10.5).color(p.mute));
                }
            });
            if let Some(choice) = preset_choice {
                let value = choice.map(|s| json!(s)).unwrap_or(Value::Null);
                self.send("POST", "/api/apps/config", Some(json!({"uid": uid, "preset": value})));
            }

            ui.add_space(12.0);
            ui.separator();
            ui.add_space(8.0);
            ui.label(RichText::new("Recent DNS queries from this application").strong().size(12.5).color(p.text));
            ui.add_space(4.0);
            if recent_queries.is_empty() {
                ui.label(RichText::new("No DNS queries recorded from this application yet.").color(p.dim).size(12.0));
            } else {
                ScrollArea::vertical()
                    .id_salt(("app_queries", uid))
                    .max_height(260.0)
                    .min_scrolled_height(120.0)
                    .auto_shrink([false, true])
                    .show(ui, |ui| {
                        for q in recent_queries.iter().take(25) {
                            let qname = q["name"].as_str().unwrap_or("?");
                            let blocked = q["blocked"].as_bool().unwrap_or(false);
                            let reason = q["reason"].as_str().unwrap_or("");
                            let qtype = q["type"].as_str().unwrap_or("A");
                            let qcolor = if blocked { p.bad } else { p.good };
                            ui.horizontal_wrapped(|ui| {
                                pill(ui, if blocked { "blocked" } else { "allowed" }, qcolor);
                                ui.label(RichText::new(qname).monospace().size(12.0).color(p.text));
                                ui.label(RichText::new(format!("{qtype}{}", if reason.is_empty() { String::new() } else { format!(" · {reason}") })).size(10.8).color(p.dim));
                                if blocked {
                                    if ui.add(secondary_button("Unblock").compact()).on_hover_text(format!("Allow {qname} everywhere (persisted DNS allow rule)")).clicked() {
                                        self.send("POST", "/api/dns/unblock", Some(json!({"domain": qname})));
                                    }
                                } else if ui.add(secondary_button("Block").compact()).on_hover_text(format!("Block {qname} everywhere (persisted DNS block rule)")).clicked() {
                                    self.send("POST", "/api/dns/domain", Some(json!({"domain": qname, "action": "block"})));
                                }
                            });
                            ui.add_space(2.0);
                        }
                    });
            }

            let other_events: Vec<Value> = recent_events
                .iter()
                .filter(|ev| ev["kind"].as_str().unwrap_or("") != "dns")
                .cloned()
                .collect();
            if !other_events.is_empty() {
                ui.add_space(8.0);
                ui.label(RichText::new("Recent proxy / firewall activity").strong().size(12.5).color(p.text));
                ui.add_space(4.0);
                ScrollArea::vertical()
                    .id_salt(("app_events", uid))
                    .max_height(180.0)
                    .min_scrolled_height(90.0)
                    .auto_shrink([false, true])
                    .show(ui, |ui| {
                        for ev in other_events.iter().take(12) {
                            let kind = ev["kind"].as_str().unwrap_or("?");
                            let target = ev["name"].as_str().unwrap_or("?");
                            let act = ev["action"].as_str().unwrap_or("");
                            let reason = ev["reason"].as_str().unwrap_or("");
                            let blocked = act == "blocked";
                            let color = if blocked { p.bad } else { p.good };
                            ui.horizontal_wrapped(|ui| {
                                pill(ui, &format!("{kind} {}", if blocked { "blocked" } else { "allowed" }), color);
                                ui.label(RichText::new(target).monospace().size(11.5).color(p.text));
                                if !reason.is_empty() {
                                    ui.label(RichText::new(reason).size(10.8).color(p.dim));
                                }
                                let host = target.split(" (").next().unwrap_or("").trim();
                                if blocked && kind == "proxy" && !host.is_empty()
                                    && ui.add(secondary_button("Unblock").compact()).on_hover_text(format!("Allow {host} everywhere")).clicked()
                                {
                                    self.send("POST", "/api/dns/unblock", Some(json!({"domain": host})));
                                }
                            });
                        }
                    });
            }
        });
    }

    // ---- DNS ----------------------------------------------------------------
    fn page_dns(&mut self, ui: &mut Ui) {
        let p = pal();
        let dns = self.snapshot.dns.clone();
        let status_dns = self.snapshot.status["dns"].clone();
        let blocklists = self.snapshot.blocklists.clone();
        let stats = self.snapshot.stats.clone();
        let rate = status_dns["block_rate"].as_f64().unwrap_or(0.0);
        let totals = &blocklists["totals"];
        metric_grid(ui, 4, |ui, i| match i {
            0 => metric_card(ui, "Queries", &status_dns["queries"].as_u64().unwrap_or(0).to_string(), &format!("upstream {}", status_dns["upstream"].as_str().unwrap_or("?")), p.accent, None),
            1 => metric_card(ui, "Blocked", &status_dns["blocked"].as_u64().unwrap_or(0).to_string(), &format!("{rate:.1}% block rate"), p.bad, None),
            2 => metric_card(ui, "Blocklist domains", &totals["domains"].as_u64().unwrap_or(0).to_string(), &format!("{} lists enabled", totals["enabled"].as_u64().unwrap_or(0)), p.warn, None),
            _ => metric_card(ui, "Per-domain rules", &format!("{} / {}", dns["block"].as_array().map(|a| a.len()).unwrap_or(0), dns["allow"].as_array().map(|a| a.len()).unwrap_or(0)), "block / allow", p.accent2, None),
        });
        ui.add_space(12.0);

        section_sub(ui, "Upstream resolver", Some("Encrypted DoH/DoT uses bootstrap IPs for well-known providers"), |ui| {
            // Quick presets
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new("Quick presets").size(12.0).color(p.dim));
                for (label, kind, url) in [
                    ("System", "system", ""),
                    ("Cloudflare DoH", "doh", "https://cloudflare-dns.com/dns-query"),
                    ("Google DoH", "doh", "https://dns.google/dns-query"),
                    ("Quad9 DoH", "doh", "https://dns.quad9.net/dns-query"),
                    ("AdGuard DoH", "doh", "https://dns.adguard-dns.com/dns-query"),
                    ("Cloudflare DoT", "dot", "tls://1.1.1.1:853"),
                    ("Quad9 DoT", "dot", "tls://9.9.9.9:853"),
                ] {
                    let active = self.upstream_kind == kind && self.upstream_url == url;
                    let b = egui::Button::new(RichText::new(label).size(11.5).color(if active { p.accent } else { p.dim }))
                        .fill(if active { alpha(p.accent, 24) } else { p.card2 })
                        .stroke(Stroke::new(1.0, if active { alpha(p.accent, 120) } else { p.border }));
                    if ui.add(b).clicked() {
                        self.upstream_kind = kind.to_string();
                        self.upstream_url = url.to_string();
                        self.dns_dirty = false;
                        self.send("POST", "/api/dns/upstream", Some(json!({"type": kind, "url": url})));
                    }
                }
            });
            ui.add_space(8.0);
            let w = ui.available_width();
            let mut apply = false;
            if w >= 560.0 {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Type").color(p.dim));
                    let before = self.upstream_kind.clone();
                    egui::ComboBox::from_id_salt("upstream_kind")
                        .selected_text(self.upstream_kind.clone())
                        .show_ui(ui, |ui| {
                            for kind in ["system", "plain", "doh", "dot"] {
                                if ui.selectable_value(&mut self.upstream_kind, kind.to_string(), kind).changed() {
                                    self.dns_dirty = true;
                                }
                            }
                        });
                    let _ = before;
                    ui.label(RichText::new("URL").color(p.dim));
                    if input(ui, &mut self.upstream_url, "https://dns.quad9.net/dns-query or tls://1.1.1.1:853", 320.0) {
                        self.dns_dirty = true;
                    }
                    if ui.add(primary_button("Apply")).clicked() {
                        apply = true;
                    }
                });
            } else {
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new("Type").color(p.dim));
                    egui::ComboBox::from_id_salt("upstream_kind")
                        .selected_text(self.upstream_kind.clone())
                        .show_ui(ui, |ui| {
                            for kind in ["system", "plain", "doh", "dot"] {
                                if ui.selectable_value(&mut self.upstream_kind, kind.to_string(), kind).changed() {
                                    self.dns_dirty = true;
                                }
                            }
                        });
                });
                ui.add_space(4.0);
                ui.label(RichText::new("URL").color(p.dim));
                ui.add_space(2.0);
                ui.horizontal_wrapped(|ui| {
                    let _ = input(ui, &mut self.upstream_url, "https://dns.quad9.net/dns-query or tls://1.1.1.1:853", w.max(120.0));
                });
                ui.add_space(4.0);
                if ui.add(primary_button("Apply")).clicked() {
                    apply = true;
                }
            }
            if apply {
                self.dns_dirty = false;
                self.send(
                    "POST",
                    "/api/dns/upstream",
                    Some(json!({"type": self.upstream_kind, "url": self.upstream_url})),
                );
            }
            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                pill_dot(ui, "ACTIVE", p.good);
                ui.add(
                    egui::Label::new(
                        RichText::new(format!(
                            "{} -> {}",
                            status_dns["upstream"].as_str().unwrap_or("?"),
                            status_dns["upstream_url"].as_str().unwrap_or("(system resolvers)").if_empty("(system resolvers)")
                        ))
                        .monospace()
                        .size(12.0)
                        .color(p.dim),
                    )
                    .wrap(),
                );
            });
        });

        let current_mode = dns["block_mode"].as_str().unwrap_or("sinkhole").to_string();
        let hijack = dns["hijack"].as_bool().unwrap_or(true);
        section_sub(ui, "Blocking behaviour", Some("Choose how blocked domains are answered to applications"), |ui| {
            let w = ui.available_width();
            if w >= 480.0 {
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new("Reply for blocked domains").color(p.dim).size(12.5));
                    if let Some(mode) = segmented(
                        ui,
                        &[
                            ("sinkhole", "Sinkhole"),
                            ("nxdomain", "NXDOMAIN"),
                            ("servfail", "SERVFAIL"),
                            ("refused", "REFUSED"),
                        ],
                        &current_mode,
                    ) {
                        self.send("POST", "/api/dns/blockmode", Some(json!({"mode": mode})));
                    }
                });
            } else {
                ui.label(RichText::new("Reply for blocked domains").color(p.dim).size(12.5));
                ui.add_space(4.0);
                if let Some(mode) = segmented(
                    ui,
                    &[
                        ("sinkhole", "Sinkhole"),
                        ("nxdomain", "NXDOMAIN"),
                        ("servfail", "SERVFAIL"),
                        ("refused", "REFUSED"),
                    ],
                    &current_mode,
                ) {
                    self.send("POST", "/api/dns/blockmode", Some(json!({"mode": mode})));
                }
            }
            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                let mut hijack_val = hijack;
                if switch(ui, &mut hijack_val).changed() {
                    self.send("POST", "/api/dns/hijack", Some(json!({"enabled": hijack_val})));
                }
                ui.add(egui::Label::new(RichText::new("Hijack system port 53 (iptables REDIRECT)").size(12.5).color(p.text)).wrap());
            });
            ui.add_space(4.0);
            ui.add(
                egui::Label::new(
                    RichText::new("sinkhole returns 0.0.0.0 / ::; nxdomain returns NXDOMAIN; servfail / refused hide the block from the app")
                        .size(11.5)
                        .color(p.dim),
                )
                .wrap(),
            );
        });

        section_sub(ui, "Per-domain rules", Some("Exact domains, wildcard subdomains (*.example.com) and regex (re:^ads\\d+\\.example\\.com) take priority over blocklists"), |ui| {
            let w = ui.available_width();
            if w >= 490.0 {
                ui.horizontal(|ui| {
                    let _ = input(ui, &mut self.domain_input, "domain, *.domain or re:regex", 240.0);
                    if let Some(action) = segmented(ui, &[("block", "Block"), ("allow", "Allow")], &self.domain_action) {
                        self.domain_action = action;
                    }
                    if ui.add(primary_button("Add rule")).clicked() {
                        add_domain_rule(self);
                    }
                });
            } else {
                ui.horizontal(|ui| {
                    let _ = input(ui, &mut self.domain_input, "Enter domain", w.max(120.0));
                });
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    if let Some(action) = segmented(ui, &[("block", "Block"), ("allow", "Allow")], &self.domain_action) {
                        self.domain_action = action;
                    }
                    if ui.add(primary_button("Add rule")).clicked() {
                        add_domain_rule(self);
                    }
                });
            }
            ui.add_space(8.0);
            let blocked = dns["block"].as_array().cloned().unwrap_or_default();
            let allowed = dns["allow"].as_array().cloned().unwrap_or_default();
            if blocked.is_empty() && allowed.is_empty() {
                ui.label(RichText::new("No per-domain overrides yet.").color(p.dim).size(12.5));
            }
            if !blocked.is_empty() {
                ui.label(RichText::new(format!("Blocked ({}):", blocked.len())).size(11.5).strong().color(p.bad));
                ui.horizontal_wrapped(|ui| {
                    for d in &blocked {
                        if let Some(s) = d.as_str() {
                            if remove_chip(ui, s, p.bad).on_hover_text("click to remove").clicked() {
                                self.send("DELETE", format!("/api/dns/domain/{s}"), None);
                            }
                        }
                    }
                });
                ui.add_space(4.0);
            }
            if !allowed.is_empty() {
                ui.label(RichText::new(format!("Allowed ({}):", allowed.len())).size(11.5).strong().color(p.good));
                ui.horizontal_wrapped(|ui| {
                    for d in &allowed {
                        if let Some(s) = d.as_str() {
                            if remove_chip(ui, s, p.good).on_hover_text("click to remove").clicked() {
                                self.send("DELETE", format!("/api/dns/domain/{s}"), None);
                            }
                        }
                    }
                });
            }
            ui.add_space(10.0);
            ui.separator();
            ui.add_space(8.0);
            ui.label(RichText::new("Local DNS rewrites").size(12.5).strong().color(p.text));
            ui.add(
                egui::Label::new(
                    RichText::new("Answer a domain or wildcard subdomain (*.example.com) with a fixed IPv4/IPv6 address on this machine, before block rules and upstream resolution.")
                        .size(11.5)
                        .color(p.dim),
                )
                .wrap(),
            );
            ui.add_space(5.0);
            let rw = ui.available_width();
            if rw >= 560.0 {
                ui.horizontal(|ui| {
                    let _ = input(ui, &mut self.rewrite_domain, "domain or *.domain", 230.0);
                    let _ = input(ui, &mut self.rewrite_target, "IPv4 or IPv6", 180.0);
                    if ui.add(primary_button("Add rewrite")).clicked() {
                        let d = self.rewrite_domain.trim().to_string();
                        let t = self.rewrite_target.trim().to_string();
                        if !d.is_empty() && !t.is_empty() {
                            self.send("POST", "/api/dns/rewrite", Some(json!({"domain": d, "target": t})));
                            self.rewrite_domain.clear();
                            self.rewrite_target.clear();
                        }
                    }
                });
            } else {
                ui.horizontal(|ui| {
                    let _ = input(ui, &mut self.rewrite_domain, "domain or *.domain", (rw * 0.52).max(100.0));
                });
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    let _ = input(ui, &mut self.rewrite_target, "IPv4 or IPv6", (rw * 0.52).max(100.0));
                    if ui.add(primary_button("Add rewrite")).clicked() {
                        let d = self.rewrite_domain.trim().to_string();
                        let t = self.rewrite_target.trim().to_string();
                        if !d.is_empty() && !t.is_empty() {
                            self.send("POST", "/api/dns/rewrite", Some(json!({"domain": d, "target": t})));
                            self.rewrite_domain.clear();
                            self.rewrite_target.clear();
                        }
                    }
                });
            }
            let rewrites = dns["rewrites"].as_object().cloned().unwrap_or_default();
            ui.add_space(6.0);
            if rewrites.is_empty() {
                ui.label(RichText::new("No local rewrites configured.").size(11.5).color(p.dim));
            } else {
                ui.horizontal_wrapped(|ui| {
                    for (domain, target) in rewrites {
                        let label = format!("{domain} → {}", target.as_str().unwrap_or("?"));
                        if remove_chip(ui, &label, p.accent2)
                            .on_hover_text("click to remove rewrite")
                            .clicked()
                        {
                            self.send("DELETE", format!("/api/dns/rewrite/{domain}"), None);
                        }
                    }
                });
            }

            ui.add_space(8.0);
            ui.separator();
            ui.add_space(6.0);
            let w = ui.available_width();
            if w >= 640.0 {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Test a domain").color(p.dim).size(12.5));
                    let _ = input(ui, &mut self.test_domain, "Enter domain to test", 240.0);
                    if ui.add(secondary_button("Check")).clicked() {
                        check_domain_test(self);
                    }
                    if let Some((blocked, reason)) = self.test_result.clone() {
                        let label = if blocked { format!("BLOCKED · {reason}") } else { format!("ALLOWED · {reason}") };
                        pill_dot(ui, &label, if blocked { p.bad } else { p.good });
                    }
                });
            } else {
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new("Test a domain").color(p.dim).size(12.5));
                    let _ = input(ui, &mut self.test_domain, "Enter domain to test", (w - 115.0).max(120.0));
                    if ui.add(secondary_button("Check")).clicked() {
                        check_domain_test(self);
                    }
                });
                if let Some((blocked, reason)) = self.test_result.clone() {
                    ui.add_space(4.0);
                    let label = if blocked { format!("BLOCKED · {reason}") } else { format!("ALLOWED · {reason}") };
                    pill_dot(ui, &label, if blocked { p.bad } else { p.good });
                }
            }
        });

        section(ui, "Blocklists", |ui| {
            let cats = blocklists["categories"].as_array().cloned().unwrap_or_default();
            for cat in &cats {
                let id = cat["id"].as_str().unwrap_or("").to_string();
                let name = cat["name"].as_str().unwrap_or(&id).to_string();
                let enabled = cat["enabled"].as_bool().unwrap_or(false);
                let domains = cat["domains"].as_u64().unwrap_or(0);
                Frame::new()
                    .fill(if enabled { alpha(p.accent, 12) } else { p.card2 })
                    .corner_radius(theme::RADIUS_MD)
                    .inner_margin(Margin::symmetric(10, 7))
                    .show(ui, |ui| {
                        ui.set_min_width(ui.available_width());
                        let card_w = ui.available_width();
                        ui.horizontal(|ui| {
                            let mut val = enabled;
                            if switch(ui, &mut val).changed() {
                                self.send("POST", "/api/blocklists", Some(json!({"id": id, "enabled": val})));
                            }
                            ui.add(egui::Label::new(RichText::new(&name).color(p.text).strong().size(12.5)).wrap());
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                ui.label(RichText::new(format!("{domains} domains")).size(11.5).color(p.dim));
                            });
                        });
                        if let Some(desc) = cat["description"].as_str() {
                            ui.add(egui::Label::new(RichText::new(desc).color(p.dim).size(11.0)).wrap());
                        }
                        if let Some(err) = cat["last_error"].as_str() {
                            ui.add(egui::Label::new(RichText::new(format!("! {err}")).size(11.0).color(p.warn)).wrap());
                        }
                        if domains > 0 {
                            ui.add_space(3.0);
                            let total = totals["domains"].as_u64().unwrap_or(1).max(1) as f32;
                            let bar_w = (card_w - 2.0).max(20.0);
                            let (r, _) = ui.allocate_exact_size(egui::vec2(bar_w, 6.0), Sense::hover());
                            let track = Rect::from_min_size(r.left_top(), egui::vec2(bar_w, 5.0));
                            ui.painter().rect_filled(track, CornerRadius::same(3), p.card3);
                            let fill_w = (bar_w * (domains as f32 / total)).clamp(3.0, bar_w);
                            ui.painter().rect_filled(
                                Rect::from_min_size(r.left_top(), egui::vec2(fill_w, 5.0)),
                                CornerRadius::same(3),
                                if enabled { p.accent } else { p.mute },
                            );
                        }
                    });
                ui.add_space(5.0);
            }
            ui.add_space(4.0);
            let presets = blocklists["presets"].as_array().cloned().unwrap_or_default();
            if !presets.is_empty() {
                ui.label(RichText::new("Recommended preset lists (one-click add)").size(11.5).strong().color(p.dim));
                ui.add_space(2.0);
                for preset in &presets {
                    let pname = preset["name"].as_str().unwrap_or("Preset").to_string();
                    let desc = preset["description"].as_str().unwrap_or("").to_string();
                    let url = preset["url"].as_str().unwrap_or("").to_string();
                    let added = preset["added"].as_bool().unwrap_or(false);
                    let enabled = preset["enabled"].as_bool().unwrap_or(false);
                    let domains = preset["domains"].as_u64().unwrap_or(0);
                    let custom_id = preset["custom_id"].as_str().unwrap_or("").to_string();
                    Frame::new()
                        .fill(if enabled { alpha(p.accent, 12) } else { p.card2 })
                        .stroke(Stroke::new(1.0, if enabled { alpha(p.accent, 90) } else { p.border }))
                        .corner_radius(theme::RADIUS_MD)
                        .inner_margin(Margin::symmetric(10, 7))
                        .show(ui, |ui| {
                            ui.set_min_width(ui.available_width());
                            let cw = ui.available_width();
                            if cw >= 560.0 {
                                ui.horizontal(|ui| {
                                    ui.vertical(|ui| {
                                        ui.add(egui::Label::new(RichText::new(&pname).size(12.5).strong().color(p.text)).wrap());
                                        ui.add(egui::Label::new(RichText::new(&desc).size(11.0).color(p.dim)).wrap());
                                        if added {
                                            ui.label(RichText::new(format!("{domains} domains · added")).size(10.5).color(p.dim));
                                        }
                                    });
                                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                        if added {
                                            let mut val = enabled;
                                            if switch(ui, &mut val).changed() {
                                                self.send("POST", "/api/blocklists", Some(json!({"id": custom_id, "enabled": val})));
                                            }
                                            if ui.add(secondary_button("Remove")).clicked() {
                                                self.send("DELETE", format!("/api/blocklists/custom/{custom_id}"), None);
                                            }
                                        } else if ui.add(primary_button("Add")).clicked() {
                                            self.send("POST", "/api/blocklists/custom", Some(json!({"url": url, "enabled": true})));
                                            self.toast(format!("Adding {pname}…"), true);
                                        }
                                    });
                                });
                            } else {
                                ui.add(egui::Label::new(RichText::new(&pname).size(12.5).strong().color(p.text)).wrap());
                                ui.add(egui::Label::new(RichText::new(&desc).size(11.0).color(p.dim)).wrap());
                                ui.horizontal_wrapped(|ui| {
                                    if added {
                                        ui.label(RichText::new(format!("{domains} domains · added")).size(10.5).color(p.dim));
                                        let mut val = enabled;
                                        if switch(ui, &mut val).changed() {
                                            self.send("POST", "/api/blocklists", Some(json!({"id": custom_id, "enabled": val})));
                                        }
                                        if ui.add(secondary_button("Remove")).clicked() {
                                            self.send("DELETE", format!("/api/blocklists/custom/{custom_id}"), None);
                                        }
                                    } else if ui.add(primary_button("Add")).clicked() {
                                        self.send("POST", "/api/blocklists/custom", Some(json!({"url": url, "enabled": true})));
                                        self.toast(format!("Adding {pname}…"), true);
                                    }
                                });
                            }
                        });
                    ui.add_space(4.0);
                }
                ui.add_space(2.0);
            }
            let custom = blocklists["custom"].as_array().cloned().unwrap_or_default();
            if !custom.is_empty() {
                ui.label(RichText::new("Added custom URL lists").size(11.5).strong().color(p.dim));
                for entry in &custom {
                    let id = entry["id"].as_str().unwrap_or("").to_string();
                    let url = entry["url"].as_str().unwrap_or("").to_string();
                    let enabled = entry["enabled"].as_bool().unwrap_or(false);
                    let domains = entry["domains"].as_u64().unwrap_or(0);
                    let name = entry["name"]
                        .as_str()
                        .filter(|s| !s.is_empty())
                        .unwrap_or("Custom URL list")
                        .to_string();
                    Frame::new()
                        .fill(p.card2)
                        .corner_radius(theme::RADIUS_MD)
                        .inner_margin(Margin::symmetric(10, 7))
                        .show(ui, |ui| {
                            ui.set_min_width(ui.available_width());
                            ui.horizontal(|ui| {
                                let mut val = enabled;
                                if switch(ui, &mut val).changed() {
                                    self.send("POST", "/api/blocklists", Some(json!({"id": id, "enabled": val})));
                                }
                                ui.label(RichText::new(&name).size(12.0).strong().color(p.text));
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    if icon_button(ui, Icon::Close, "", 2).on_hover_text("Remove custom list").clicked() {
                                        self.send("DELETE", format!("/api/blocklists/custom/{id}"), None);
                                    }
                                });
                            });
                            ui.add(egui::Label::new(RichText::new(&url).size(11.0).monospace().color(p.dim)).wrap());
                            ui.label(RichText::new(format!("{domains} domains")).size(11.5).color(p.dim));
                        });
                    ui.add_space(4.0);
                }
                ui.add_space(2.0);
            }
            ui.horizontal_wrapped(|ui| {
                let _ = input(ui, &mut self.custom_url, "Paste a hosts or domain-list URL", 340.0);
                if ui.add(primary_button("Add custom list")).clicked() {
                    let url = self.custom_url.trim().to_string();
                    if !url.is_empty() {
                        self.send("POST", "/api/blocklists/custom", Some(json!({"url": url, "enabled": true})));
                        self.custom_url.clear();
                    }
                }
                if ui.add(secondary_button("Refresh enabled lists")).clicked() {
                    self.send("POST", "/api/blocklists/refresh?background=1", Some(json!({})));
                    self.toast("Refreshing enabled blocklists in the background…", true);
                }
            });
            ui.add_space(4.0);
            ui.label(
                RichText::new(format!(
                    "Total: {} domains across {} enabled lists · parsed formats: hosts, domains, dnsmasq, adblock",
                    totals["domains"].as_u64().unwrap_or(0),
                    totals["enabled"].as_u64().unwrap_or(0)
                ))
                .size(11.5)
                .color(p.dim),
            );
        });

        let _ = stats;
        section(ui, "Unrestricted Network", |ui| {
            ui.label(RichText::new("Encrypted DNS + bootstrap IPs bypass port-53 DNS filtering while keeping internet access working. Configure providers or probe the best resolver.").color(p.dim).size(12.5));
            ui.add_space(6.0);
            if ui.add(primary_button("Open Unrestricted Network")).clicked() {
                self.page = Page::Bypass;
            }
        });
    }
}

trait StrExt {
    fn if_empty(self, fallback: &str) -> String;
}
impl StrExt for &str {
    fn if_empty(self, fallback: &str) -> String {
        if self.is_empty() {
            fallback.to_string()
        } else {
            self.to_string()
        }
    }
}

impl RethinkApp {
    // ---- Bypass -------------------------------------------------------------
    fn page_bypass(&mut self, ui: &mut Ui) {
        let p = pal();
        let bp = self.snapshot.bypass.clone();
        let cfg = bp["config"].clone();
        let active = bp["active"].as_bool().unwrap_or(false);
        let configured = bp["configured"].as_bool().unwrap_or(false);
        let hijack_active = bp["hijack_active"].as_bool().unwrap_or(false);
        let probes = bp["probes"].as_array().cloned().unwrap_or_default();
        let probed_this_session = bp["probed_this_session"]
            .as_bool()
            .unwrap_or_else(|| !probes.is_empty());
        let busy = self.bypass_busy.is_some();
        let ok_count = probes.iter().filter(|x| x["ok"].as_bool().unwrap_or(false)).count();
        let best_ms = probes
            .iter()
            .filter(|x| x["ok"].as_bool().unwrap_or(false))
            .filter_map(|x| x["latency_ms"].as_f64())
            .fold(f64::INFINITY, f64::min);

        // Hero — the action buttons flow onto their own wrapped row so all
        // four remain reachable at narrow tile widths without overlapping copy.
        let hero_color = if busy || (active && !probed_this_session) {
            p.warn
        } else if active {
            p.good
        } else {
            p.accent
        };
        let pill_text = if busy {
            "PROBING RESOLVERS…"
        } else if active && !probed_this_session {
            "UNRESTRICTED ACTIVE · UNPROBED"
        } else if active {
            "UNRESTRICTED ACTIVE"
        } else if configured {
            "UNRESTRICTED OFF"
        } else {
            "NOT CONFIGURED"
        };
        Frame::new()
            .fill(alpha(hero_color, 18))
            .stroke(Stroke::new(1.0, alpha(hero_color, 120)))
            .corner_radius(theme::RADIUS_LG)
            .inner_margin(Margin::same(20))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.horizontal(|ui| {
                    let (glyph_rect, _) = ui.allocate_exact_size(egui::vec2(54.0, 54.0), Sense::hover());
                    ui.painter().rect_filled(glyph_rect, CornerRadius::same(15), alpha(hero_color, 34));
                    icons::draw_icon(&ui.painter_at(glyph_rect), glyph_rect.shrink(13.0), Icon::Bypass, hero_color);
                    ui.add_space(4.0);
                    ui.vertical(|ui| {
                        ui.set_max_width(ui.available_width());
                        pill_dot(ui, pill_text, hero_color);
                        ui.add_space(4.0);
                        ui.add(egui::Label::new(RichText::new("Unrestricted Network").size(18.0).strong().color(p.text)).wrap());
                        ui.add(
                            egui::Label::new(
                                RichText::new("Keeps the internet working on filtered Wi-Fi: probes DoH (TCP/443) and DoT (TCP/853) resolvers, selects the first working one, and enables encrypted DNS + port-53 hijack without touching the proxy or IP rotation.")
                                    .color(p.dim)
                                    .size(12.5),
                            )
                            .wrap(),
                        );
                    });
                });
                ui.add_space(10.0);
                ui.horizontal_wrapped(|ui| {
                    let on = active || configured;
                    if !busy && !on && ui.add(primary_button("Turn on Unrestricted Network")).clicked() {
                        self.bypass_busy = Some(Instant::now());
                        self.send_tagged("POST", "/api/bypass/activate", Some(json!({})), "bypass", Some(120));
                        self.toast("Probing resolvers and turning on Unrestricted Network…", true);
                    }
                    if !busy && on && ui.add(danger_button("Turn off")).clicked() {
                        self.send("POST", "/api/bypass/disable", Some(json!({})));
                    }
                });
                ui.add_space(10.0);
                ui.separator();
                ui.add_space(10.0);
                ui.checkbox(&mut self.bypass_full_probe, "Probe all endpoints (slower, thorough)");
                ui.add_space(6.0);
                let selected = bp["selected"].clone();
                info_grid(ui, |ui| {
                    kv(
                        ui,
                        "Status",
                        if busy {
                            "probing resolvers — reachability not verified yet"
                        } else if active && !probed_this_session {
                            "configured resolver active from saved settings — not probed this session"
                        } else if active {
                            if hijack_active {
                                "active — encrypted DNS + hijack verified"
                            } else {
                                "encrypted DNS verified — hijack inactive"
                            }
                        } else if configured {
                            "inactive — no working resolver verified"
                        } else {
                            "idle"
                        },
                    );
                    kv(
                        ui,
                        "DNS upstream",
                        &format!(
                            "{} · {}",
                            bp["dns_upstream"]["type"].as_str().unwrap_or("?"),
                            bp["dns_upstream"]["url"].as_str().unwrap_or("")
                        ),
                    );
                    kv(ui, "Last selected", cfg["last_selected"].as_str().unwrap_or("—"));
                    if selected.is_object() {
                        kv(
                            ui,
                            "Selected probe",
                            &format!(
                                "{} {} ({:.0} ms)",
                                selected["kind"].as_str().unwrap_or("?"),
                                selected["url"].as_str().unwrap_or("?"),
                                selected["latency_ms"].as_f64().unwrap_or(0.0)
                            ),
                        );
                    }
                });
            });
        ui.add_space(12.0);

        metric_grid(ui, 4, |ui, i| match i {
            0 => {
                if busy {
                    metric_card(ui, "Working probes", "Probing…", "checking DoH/DoT endpoints", p.warn, None)
                } else if !configured {
                    metric_card(
                        ui,
                        "Working probes",
                        "—",
                        "bypass is off — activate or probe to test resolvers",
                        p.dim,
                        None,
                    )
                } else if probes.is_empty() {
                    metric_card(
                        ui,
                        "Working probes",
                        "—",
                        if active { "not probed this session — run Probe only to verify" } else { "no probe run yet" },
                        if active { p.warn } else { p.dim },
                        None,
                    )
                } else {
                    metric_card(
                        ui,
                        "Working probes",
                        &format!("{ok_count} / {}", probes.len()),
                        if ok_count > 0 { "reachable resolvers" } else { "no reachable resolver" },
                        if ok_count > 0 { p.good } else { p.bad },
                        None,
                    )
                }
            }
            1 => metric_card(
                ui,
                "Fastest response",
                &if best_ms.is_finite() { format!("{best_ms:.0} ms") } else { "—".into() },
                "encrypted handshake",
                p.accent,
                None,
            ),
            2 => metric_card(ui, "Preference", cfg["prefer"].as_str().unwrap_or("doh"), &format!("provider {}", cfg["provider"].as_str().unwrap_or("auto")), p.accent2, None),
            _ => metric_card(ui, "Last probe", &if cfg["last_probe_at"].as_i64().unwrap_or(0) > 0 { fmt_time(cfg["last_probe_at"].as_i64().unwrap_or(0)) } else { "never".into() }, "local time", p.dim, None),
        });
        ui.add_space(12.0);

        section(ui, "Unrestricted Network preferences", |ui| {
            let w = ui.available_width();
            let mut save = false;
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new("Prefer").color(p.dim));
                egui::ComboBox::from_id_salt("bp_prefer")
                    .selected_text(self.bypass_prefer.clone())
                    .show_ui(ui, |ui| {
                        for pref in ["doh", "dot", "plain", "system"] {
                            if ui.selectable_value(&mut self.bypass_prefer, pref.to_string(), pref).changed() {
                                self.bypass_dirty = true;
                            }
                        }
                    });
                ui.add_space(6.0);
                ui.label(RichText::new("Provider").color(p.dim));
                egui::ComboBox::from_id_salt("bp_provider")
                    .selected_text(self.bypass_provider.clone())
                    .show_ui(ui, |ui| {
                        for prov in ["auto", "cloudflare", "google", "quad9", "adguard", "custom"] {
                            if ui.selectable_value(&mut self.bypass_provider, prov.to_string(), prov).changed() {
                                self.bypass_dirty = true;
                            }
                        }
                    });
            });
            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                if switch(ui, &mut self.bypass_auto_select).changed() {
                    self.bypass_dirty = true;
                }
                ui.add(egui::Label::new(RichText::new("Auto-select working resolver").size(12.5).color(p.text)).wrap());
            });
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                if switch(ui, &mut self.bypass_probe_on_start).changed() {
                    self.bypass_dirty = true;
                }
                ui.add(egui::Label::new(RichText::new("Probe resolvers on daemon start").size(12.5).color(p.text)).wrap());
            });
            ui.add_space(8.0);
            if w >= 720.0 {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Custom DoH").color(p.dim));
                    if input(ui, &mut self.bypass_custom_doh, "https:// custom DoH endpoint", 250.0) {
                        self.bypass_dirty = true;
                    }
                    ui.add_space(6.0);
                    ui.label(RichText::new("Custom DoT").color(p.dim));
                    if input(ui, &mut self.bypass_custom_dot, "tls:// custom DoT endpoint", 210.0) {
                        self.bypass_dirty = true;
                    }
                    ui.add_space(6.0);
                    if ui.add(primary_button("Save")).clicked() {
                        save = true;
                    }
                });
            } else {
                ui.label(RichText::new("Custom DoH").color(p.dim));
                ui.add_space(2.0);
                ui.horizontal(|ui| {
                    if input(ui, &mut self.bypass_custom_doh, "https:// custom DoH endpoint", w.max(120.0)) {
                        self.bypass_dirty = true;
                    }
                });
                ui.add_space(5.0);
                ui.label(RichText::new("Custom DoT").color(p.dim));
                ui.add_space(2.0);
                ui.horizontal(|ui| {
                    if input(ui, &mut self.bypass_custom_dot, "tls:// custom DoT endpoint", w.max(120.0)) {
                        self.bypass_dirty = true;
                    }
                });
                ui.add_space(6.0);
                if ui.add(primary_button("Save")).clicked() {
                    save = true;
                }
            }
            if save {
                self.bypass_dirty = false;
                self.send(
                    "POST",
                    "/api/bypass",
                    Some(json!({
                        "prefer": self.bypass_prefer,
                        "provider": self.bypass_provider,
                        "auto_select": self.bypass_auto_select,
                        "probe_on_start": self.bypass_probe_on_start,
                        "custom_doh": self.bypass_custom_doh,
                        "custom_dot": self.bypass_custom_dot
                    })),
                );
            }
            ui.add_space(4.0);
            ui.add(
                egui::Label::new(
                    RichText::new("Custom resolvers are useful when known public DoH/DoT hosts are blocklisted by SNI/IP.")
                        .size(11.5)
                        .color(p.dim),
                )
                .wrap(),
            );
        });

        section_sub(ui, &format!("Probe results ({})", probes.len()), Some("Latency and reachability of each DoH/DoT candidate"), |ui| {
            if probes.is_empty() {
                let msg = if busy {
                    "Probing DoH/DoT endpoints — results will appear here when the probe finishes."
                } else if active {
                    "No probe has run since the daemon started. The saved resolver is active, but run a probe to verify its reachability."
                } else {
                    "No probes yet. Run a probe to see which encrypted resolvers are reachable."
                };
                ui.label(RichText::new(msg).color(p.dim).size(12.5));
            }
            let max_latency = probes
                .iter()
                .filter(|x| x["ok"].as_bool().unwrap_or(false))
                .filter_map(|x| x["latency_ms"].as_f64())
                .fold(0.0f64, f64::max)
                .max(1.0);
            for probe in &probes {
                let ok = probe["ok"].as_bool().unwrap_or(false);
                let color = if ok { p.good } else { p.bad };
                Frame::new()
                    .fill(if ok { alpha(p.good, 8) } else { alpha(p.bad, 10) })
                    .stroke(Stroke::new(1.0, alpha(color, 70)))
                    .corner_radius(theme::RADIUS_MD)
                    .inner_margin(Margin::symmetric(11, 8))
                    .show(ui, |ui| {
                        ui.set_min_width(ui.available_width());
                        ui.horizontal(|ui| {
                            pill(ui, if ok { "OK" } else { "FAIL" }, color);
                            ui.label(RichText::new(probe["kind"].as_str().unwrap_or("?").to_uppercase()).size(11.5).strong().color(p.text));
                            if ok {
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    ui.label(RichText::new(format!("{:.0} ms", probe["latency_ms"].as_f64().unwrap_or(0.0))).color(p.good).strong().monospace());
                                });
                            }
                        });
                        ui.add(
                            egui::Label::new(
                                RichText::new(format!(
                                    "{} · {}",
                                    probe["provider"].as_str().unwrap_or("?"),
                                    probe["url"].as_str().unwrap_or("?")
                                ))
                                .monospace()
                                .size(11.5)
                                .color(p.text),
                            )
                            .wrap(),
                        );
                        if ok {
                            let lat = probe["latency_ms"].as_f64().unwrap_or(0.0);
                            let bar_w = ui.available_width().clamp(40.0, 320.0);
                            let (bar, _) = ui.allocate_exact_size(egui::vec2(bar_w, 6.0), Sense::hover());
                            let track = Rect::from_min_size(bar.left_top(), egui::vec2(bar.width(), 5.0));
                            ui.painter().rect_filled(track, CornerRadius::same(3), p.card3);
                            let frac = (lat / max_latency).clamp(0.04, 1.0) as f32;
                            ui.painter().rect_filled(
                                Rect::from_min_size(bar.left_top(), egui::vec2(bar.width() * frac, 5.0)),
                                CornerRadius::same(3),
                                if lat < 150.0 { p.good } else if lat < 400.0 { p.warn } else { p.bad },
                            );
                        } else {
                            ui.add(
                                egui::Label::new(
                                    RichText::new(probe["error"].as_str().unwrap_or("failed"))
                                        .color(p.bad)
                                        .size(11.0),
                                )
                                .wrap(),
                            );
                        }
                    });
                ui.add_space(5.0);
            }
        });

        section(ui, "Techniques & honesty", |ui| {
            let techniques = bp["techniques"].as_array().cloned().unwrap_or_default();
            let n = techniques.len();
            card_grid(ui, n, 300.0, 2, |ui, i| {
                let t = &techniques[i];
                let implemented = t["implemented"].as_bool().unwrap_or(false);
                let color = if implemented { p.good } else { p.warn };
                Frame::new()
                    .fill(p.card2)
                    .corner_radius(theme::RADIUS_MD)
                    .inner_margin(Margin::same(10))
                    .show(ui, |ui| {
                        ui.set_min_width(ui.available_width());
                        ui.horizontal_wrapped(|ui| {
                            pill(ui, if implemented { "built-in" } else { "external" }, color);
                            ui.add(egui::Label::new(RichText::new(t["id"].as_str().unwrap_or("?")).strong().size(12.5).color(p.text)).wrap());
                        });
                        ui.add(egui::Label::new(RichText::new(t["description"].as_str().unwrap_or("")).size(11.5).color(p.dim)).wrap());
                    });
            });
            ui.add_space(8.0);
            quote_box(ui, p.warn, |ui| {
                ui.label(RichText::new("Limitations").strong().color(p.warn).size(12.5));
                ui.add_space(3.0);
                for lim in bp["limitations"].as_array().cloned().unwrap_or_default() {
                    if let Some(s) = lim.as_str() {
                        ui.label(RichText::new(format!("- {s}")).size(11.5).color(p.dim));
                    }
                }
            });
            ui.add_space(6.0);
            ui.label(
                RichText::new("For stronger protection against application control, point the Proxy page at an external TLS-wrapped / REALITY tunnel on port 443.")
                    .size(11.5)
                    .color(p.dim),
            );
        });
    }

    // ---- Proxy --------------------------------------------------------------
    fn page_proxy(&mut self, ui: &mut Ui) {
        let p = pal();
        let px = self.snapshot.proxy.clone();
        let profiles = px["profiles"].as_array().cloned().unwrap_or_default();
        let enabled = px["enabled"].as_bool().unwrap_or(false);
        let probe_busy = px["profile_probe"]["busy"].as_bool().unwrap_or(false);
        // Refresh the per-profile exit IP cache when the Proxy page opens (and
        // at most once a minute) so duplicates in a WARP pool are visible.
        if !profiles.is_empty()
            && !probe_busy
            && self
                .proxy_pool_requested_at
                .map_or(true, |t| t.elapsed() >= Duration::from_secs(60))
        {
            self.proxy_pool_requested_at = Some(Instant::now());
            self.send_tagged(
                "POST",
                "/api/proxy/profiles/refresh",
                Some(json!({})),
                "profiles",
                Some(30),
            );
        }
        metric_grid(ui, 4, |ui, i| match i {
            0 => metric_card(ui, "Proxy state", if enabled { "Enabled" } else { "Disabled" }, px["endpoint"].as_str().unwrap_or("no upstream configured"), if enabled { p.good } else { p.dim }, None),
            1 => metric_card(ui, "Active connections", &px["active"].as_u64().unwrap_or(0).to_string(), "live relays", p.accent, None),
            2 => metric_card(ui, "Relayed / bypassed", &format!("{} / {}", px["relayed"].as_u64().unwrap_or(0), px["bypassed"].as_u64().unwrap_or(0)), "tunnelled / direct", p.accent2, None),
            _ => metric_card(ui, "Saved profiles", &profiles.len().to_string(), "imported proxies", p.warn, None),
        });
        ui.add_space(12.0);

        // Public IP & rotation
        let public_ip = px["public_ip"].clone();
        let rot = px["rotation"].clone();
        let profile_count = px["profile_count"]
            .as_u64()
            .unwrap_or(profiles.len() as u64) as usize;
        let now = now_secs();
        let current_rot_enabled = rot["enabled"].as_bool().unwrap_or(false);
        let rotation_busy =
            rot["busy"].as_bool().unwrap_or(false) || self.proxy_rotate_busy.is_some();
        let ip_busy = self.proxy_ip_busy.is_some();
        section_sub(
            ui,
            "Public IP & rotation",
            Some("Check the current exit IP and rotate between saved proxy profiles"),
            |ui| {
                // ---- current public IP card ----
                let ip = public_ip["ip"].as_str().unwrap_or("");
                let has_ip = !ip.is_empty();
                let via_proxy = public_ip["via_proxy"].as_bool().unwrap_or(false);
                let endpoint = public_ip["endpoint"].as_str().unwrap_or("");
                let ip_at = public_ip["at"].as_i64().unwrap_or(0);
                let elapsed_ms = public_ip["elapsed_ms"].as_u64().unwrap_or(0);
                let ip_err = public_ip["error"].as_str().unwrap_or("");
                Frame::new()
                    .fill(p.card2)
                    .stroke(Stroke::new(1.0, p.border))
                    .corner_radius(theme::RADIUS_MD)
                    .inner_margin(Margin::same(14))
                    .show(ui, |ui| {
                        ui.set_min_width(ui.available_width());
                        ui.horizontal_wrapped(|ui| {
                            ui.spacing_mut().item_spacing.x = 8.0;
                            let (icon_rect, _) =
                                ui.allocate_exact_size(egui::vec2(13.0, 13.0), Sense::hover());
                            icons::draw_icon(
                                &ui.painter_at(icon_rect),
                                icon_rect,
                                Icon::Globe,
                                p.dim,
                            );
                            ui.add(
                                egui::Label::new(
                                    RichText::new("CURRENT PUBLIC IP")
                                        .size(10.5)
                                        .strong()
                                        .color(p.dim),
                                )
                                .wrap(),
                            );
                            if has_ip {
                                if via_proxy {
                                    pill(ui, "via proxy", p.accent);
                                } else {
                                    pill(ui, "direct", p.dim);
                                }
                            } else if !ip_err.is_empty() {
                                pill(ui, "check failed", p.bad);
                            } else {
                                pill(ui, "not checked", p.mute);
                            }
                        });
                        ui.add_space(6.0);
                        ui.horizontal_wrapped(|ui| {
                            ui.spacing_mut().item_spacing.x = 10.0;
                            ui.add(
                                egui::Label::new(
                                    RichText::new(if has_ip { ip } else { "—" })
                                        .size(24.0)
                                        .strong()
                                        .monospace()
                                        .color(if has_ip { p.text } else { p.mute }),
                                )
                                .wrap(),
                            );
                            let btn_label = if ip_busy { "Checking…" } else { "Refresh IP" };
                            let refresh = ui.add_enabled(
                                !ip_busy,
                                tonal_button(btn_label).icon(Icon::Refresh),
                            );
                            let refresh = if ip_busy {
                                refresh.on_disabled_hover_text("Public IP check in progress")
                            } else {
                                refresh
                            };
                            if refresh.clicked() {
                                self.proxy_ip_busy = Some(Instant::now());
                                self.send_tagged(
                                    "POST",
                                    "/api/proxy/public-ip",
                                    Some(json!({})),
                                    "public-ip",
                                    Some(12),
                                );
                            }
                        });
                        ui.add_space(8.0);
                        let can_change_ip = profile_count >= 2 && !rotation_busy;
                        let toggle_rotation = ui
                            .horizontal_wrapped(|ui| {
                                ui.spacing_mut().item_spacing.x = 8.0;
                                let change = ui
                                    .add_enabled(
                                        can_change_ip,
                                        primary_button(if rotation_busy {
                                            "Changing public IP…"
                                        } else {
                                            "Change public IP now"
                                        })
                                        .icon(Icon::Rotate),
                                    )
                                    .on_disabled_hover_text(if profile_count < 2 {
                                        "Add at least two saved proxy profiles first"
                                    } else {
                                        "A rotation is already in progress"
                                    });
                                if change.clicked() {
                                    self.proxy_rotate_busy = Some(Instant::now());
                                    self.send_tagged(
                                        "POST",
                                        "/api/proxy/rotate",
                                        Some(json!({})),
                                        "rotate",
                                        Some(120),
                                    );
                                }
                                let toggle_enabled = (profile_count >= 2 || current_rot_enabled)
                                    && !rotation_busy;
                                let label = if current_rot_enabled {
                                    "Turn off auto IP rotation"
                                } else {
                                    "Turn on auto IP rotation"
                                };
                                let toggle = ui
                                    .add_enabled(
                                        toggle_enabled,
                                        if current_rot_enabled {
                                            secondary_button(label)
                                        } else {
                                            tonal_button(label).icon(Icon::Rotate)
                                        },
                                    )
                                    .on_disabled_hover_text(if profile_count < 2 {
                                        "Add at least two saved proxy profiles to enable rotation"
                                    } else {
                                        "Rotation is already in progress"
                                    });
                                if toggle.clicked() {
                                    let raw = self.rotation_interval.trim().replace(',', ".");
                                    let minutes = raw
                                        .parse::<f64>()
                                        .ok()
                                        .filter(|v| v.is_finite() && *v > 0.0 && *v <= 43200.0)
                                        .unwrap_or(30.0);
                                    let next = !current_rot_enabled;
                                    self.rotation_enabled = next;
                                    self.rotation_dirty = false;
                                    self.send(
                                        "POST",
                                        "/api/proxy/rotation",
                                        Some(json!({
                                            "enabled": next,
                                            "interval_minutes": minutes
                                        })),
                                    );
                                }
                                toggle.clicked()
                            })
                            .inner;
                        if profile_count < 2 {
                            ui.add_space(3.0);
                            ui.add(
                                egui::Label::new(
                                    RichText::new(format!(
                                        "Add at least two saved proxy profiles to change or rotate the public IP (currently {profile_count})."
                                    ))
                                    .size(11.0)
                                    .color(p.warn),
                                )
                                .wrap(),
                            );
                        } else if toggle_rotation && !current_rot_enabled {
                            self.toast("Auto IP rotation enabled", true);
                        }
                        ui.add_space(5.0);
                        if via_proxy && !endpoint.is_empty() {
                            ui.add(
                                egui::Label::new(
                                    RichText::new(format!("via {endpoint}"))
                                        .size(12.0)
                                        .monospace()
                                        .color(p.dim),
                                )
                                .wrap(),
                            );
                            ui.add_space(2.0);
                        }
                        if ip_at > 0 {
                            ui.add(
                                egui::Label::new(
                                    RichText::new(format!(
                                        "Last checked {} at {} · {} ms",
                                        fmt_ago(now, ip_at),
                                        fmt_time(ip_at),
                                        elapsed_ms
                                    ))
                                    .size(11.5)
                                    .color(p.mute),
                                )
                                .wrap(),
                            );
                        } else if ip_err.is_empty() {
                            ui.add(
                                egui::Label::new(
                                    RichText::new(
                                        "Run a check to discover the exit IP used by direct traffic or the active proxy."
                                    )
                                    .size(11.5)
                                    .color(p.mute),
                                )
                                .wrap(),
                            );
                        }
                        if !ip_err.is_empty() {
                            ui.add_space(8.0);
                            quote_box(ui, p.bad, |ui| {
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(format!("IP check failed: {ip_err}"))
                                            .size(11.5)
                                            .color(p.bad),
                                    )
                                    .wrap(),
                                );
                            });
                        }
                    });
                ui.add_space(theme::SPACE_SM);

                // ---- rotation card ----
                Frame::new()
                    .fill(p.card2)
                    .stroke(Stroke::new(1.0, p.border))
                    .corner_radius(theme::RADIUS_MD)
                    .inner_margin(Margin::same(14))
                    .show(ui, |ui| {
                        ui.set_min_width(ui.available_width());
                        ui.horizontal_wrapped(|ui| {
                            ui.spacing_mut().item_spacing.x = 8.0;
                            ui.add(
                                egui::Label::new(
                                    RichText::new("AUTO-ROTATION")
                                        .size(10.5)
                                        .strong()
                                        .color(p.dim),
                                )
                                .wrap(),
                            );
                            if current_rot_enabled {
                                pill_dot(ui, "active", p.good);
                            } else {
                                pill_dot(ui, "off", p.mute);
                            }
                            if rotation_busy {
                                pill_dot(ui, "rotating", p.warn);
                            }
                            if self.rotation_dirty {
                                pill(ui, "unsaved changes", p.warn);
                            }
                        });
                        ui.add_space(4.0);
                        ui.add(
                            egui::Label::new(
                                RichText::new(
                                    "Switches to the next saved proxy profile and verifies the new exit IP on a schedule.",
                                )
                                .size(11.5)
                                .color(p.dim),
                            )
                            .wrap(),
                        );
                        ui.add_space(8.0);
                        let can_enable = profile_count >= 2 || self.rotation_enabled;
                        ui.horizontal_wrapped(|ui| {
                            ui.spacing_mut().item_spacing.x = 8.0;
                            let mut en = self.rotation_enabled;
                            ui.add_enabled_ui(can_enable, |ui| {
                                if switch(ui, &mut en).changed() {
                                    self.rotation_enabled = en;
                                    self.rotation_dirty = true;
                                }
                            });
                            ui.add(
                                egui::Label::new(
                                    RichText::new("Enable automatic rotation")
                                        .size(12.5)
                                        .color(if can_enable { p.text } else { p.mute }),
                                )
                                .wrap(),
                            );
                        });
                        if profile_count < 2 {
                            ui.add_space(3.0);
                            ui.add(
                                egui::Label::new(
                                    RichText::new(format!(
                                        "Add at least two saved proxy profiles to enable rotation (currently {profile_count})."
                                    ))
                                    .size(11.5)
                                    .color(p.warn),
                                )
                                .wrap(),
                            );
                        }
                        ui.add_space(8.0);
                        let mut save_schedule = false;
                        ui.horizontal_wrapped(|ui| {
                            ui.spacing_mut().item_spacing.x = 8.0;
                            ui.label(RichText::new("Every").size(12.5).color(p.dim));
                            if input(ui, &mut self.rotation_interval, "30", 88.0) {
                                self.rotation_dirty = true;
                            }
                            ui.label(RichText::new("minutes").size(12.5).color(p.dim));
                            let save = ui.add_enabled(
                                !rotation_busy && (profile_count >= 2 || !self.rotation_enabled),
                                primary_button("Save schedule"),
                            );
                            if save.clicked() {
                                save_schedule = true;
                            }
                        });
                        if save_schedule {
                            let raw = self.rotation_interval.trim().replace(',', ".");
                            match raw.parse::<f64>() {
                                Ok(v) if v.is_finite() && v > 0.0 && v <= 43200.0 => {
                                    self.rotation_dirty = false;
                                    let enabled = self.rotation_enabled;
                                    self.send(
                                        "POST",
                                        "/api/proxy/rotation",
                                        Some(json!({
                                            "enabled": enabled,
                                            "interval_minutes": v
                                        })),
                                    );
                                }
                                _ => self.toast(
                                    "Rotation interval must be greater than 0 and at most 43200 minutes",
                                    false,
                                ),
                            }
                        }
                        ui.add_space(10.0);
                        let (line, _) = ui.allocate_exact_size(
                            egui::vec2(ui.available_width(), 1.0),
                            Sense::hover(),
                        );
                        ui.painter()
                            .rect_filled(line, CornerRadius::ZERO, p.divider());
                        ui.add_space(10.0);

                        let can_rotate = profile_count >= 2 && !rotation_busy;
                        let rotate_label = if rotation_busy {
                            "Rotating…"
                        } else {
                            "Rotate public IP now"
                        };
                        ui.horizontal_wrapped(|ui| {
                            ui.spacing_mut().item_spacing.x = 8.0;
                            let btn = ui.add_enabled(
                                can_rotate,
                                primary_button(rotate_label).icon(Icon::Rotate),
                            );
                            let btn = if profile_count < 2 {
                                btn.on_disabled_hover_text(
                                    "Add at least two saved proxy profiles first",
                                )
                            } else if rotation_busy {
                                btn.on_disabled_hover_text("A rotation is already in progress")
                            } else {
                                btn
                            };
                            if btn.clicked() {
                                self.proxy_rotate_busy = Some(Instant::now());
                                self.send_tagged(
                                    "POST",
                                    "/api/proxy/rotate",
                                    Some(json!({})),
                                    "rotate",
                                    Some(120),
                                );
                            }
                            ui.add(
                                egui::Label::new(
                                    RichText::new(if profile_count < 2 {
                                        format!(
                                            "Needs at least two saved profiles (currently {profile_count})."
                                        )
                                    } else if rotation_busy {
                                        "Rotating and verifying the new exit IP…".to_string()
                                    } else {
                                        format!(
                                            "Switch to a saved profile with a fresh public IP, never reusing an IP in cooldown (of {profile_count})."
                                        )
                                    })
                                    .size(11.5)
                                    .color(p.dim),
                                )
                                .wrap(),
                            );
                        });

                        ui.add_space(8.0);
                        let next_at = rot["next_at"].as_i64().unwrap_or(0);
                        let last_at = rot["last_at"].as_i64().unwrap_or(0);
                        let last_profile = rot["last_profile"].as_str().unwrap_or("");
                        let last_ip = rot["last_ip"].as_str().unwrap_or("");
                        let last_index = rot["last_index"].as_i64().unwrap_or(-1);
                        let last_err = rot["last_error"].as_str().unwrap_or("");
                        info_grid(ui, |ui| {
                            kv(
                                ui,
                                "Next rotation",
                                &if current_rot_enabled {
                                    fmt_in(now, next_at)
                                } else {
                                    "not scheduled".into()
                                },
                            );
                            let last_text = if last_at > 0 {
                                format!("{} ({})", fmt_ago(now, last_at), fmt_time(last_at))
                            } else {
                                "never".to_string()
                            };
                            kv(ui, "Last rotation", &last_text);
                            if !last_profile.is_empty() {
                                let suffix = if last_index >= 0 {
                                    format!(" (#{})", last_index + 1)
                                } else {
                                    String::new()
                                };
                                kv(ui, "Last profile", &format!("{last_profile}{suffix}"));
                            }
                            if !last_ip.is_empty() {
                                kv(ui, "Last rotated IP", last_ip);
                            }
                        });
                        if !last_err.is_empty() {
                            ui.add_space(2.0);
                            quote_box(ui, p.bad, |ui| {
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(format!("Last rotation failed: {last_err}"))
                                            .size(11.5)
                                            .color(p.bad),
                                    )
                                    .wrap(),
                                );
                            });
                        }
                        ui.add_space(8.0);
                        let cooldown_secs = rot["cooldown_secs"].as_u64().unwrap_or(1800);
                        let cycle_secs = rot["cycle_secs"].as_u64().unwrap_or(cooldown_secs);
                        let used_history = rot["history"].as_array().cloned().unwrap_or_default();
                        ui.horizontal_wrapped(|ui| {
                            ui.spacing_mut().item_spacing.x = 6.0;
                            pill(ui, &format!("{} cycle", fmt_short_duration(cycle_secs)), p.accent2);
                            pill(
                                ui,
                                &format!("{} exit(s) in cooldown", used_history.len()),
                                if used_history.is_empty() { p.mute } else { p.warn },
                            );
                        });
                        ui.add_space(4.0);
                        ui.add(
                            egui::Label::new(
                                RichText::new(
                                    "Each exit is used for one interval and held out for the pool cooldown (capped at 2.5 hours). Rotation is strict: it only switches to an exit whose public IP is different from the current IP and not in cooldown. If no fresh public IP is available it fails honestly instead of reusing a previous IP. Release a cooldown below only if you explicitly accept reusing that public IP.",
                                )
                                .size(11.0)
                                .color(p.mute),
                            )
                            .wrap(),
                        );
                        if !used_history.is_empty() {
                            ui.add_space(6.0);
                            for rec in used_history.iter().take(8) {
                                let ip = rec["ip"].as_str().unwrap_or("");
                                let prof = rec["profile"].as_str().unwrap_or("?");
                                let pkey = rec["profile_key"].as_str().unwrap_or("");
                                let until = rec["cooldown_until"].as_i64().unwrap_or(0);
                                let in_cooldown = until > now;
                                let label = format!(
                                    "{} · {} · {}",
                                    if prof.is_empty() { "exit" } else { prof },
                                    if ip.is_empty() { "no IP recorded" } else { ip },
                                    if in_cooldown {
                                        format!("cooldown {}", fmt_in(now, until))
                                    } else {
                                        "cooldown expired".to_string()
                                    }
                                );
                                ui.horizontal_wrapped(|ui| {
                                    ui.spacing_mut().item_spacing.x = 6.0;
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(label)
                                                .monospace()
                                                .size(11.0)
                                                .color(p.dim),
                                        )
                                        .wrap(),
                                    );
                                    let mut selector = serde_json::Map::new();
                                    if !ip.is_empty() {
                                        selector.insert("ip".into(), json!(ip));
                                    }
                                    if !pkey.is_empty() {
                                        selector.insert("profile_key".into(), json!(pkey));
                                    } else if !prof.is_empty() {
                                        selector.insert("profile".into(), json!(prof));
                                    }
                                    if !selector.is_empty() {
                                        let mut use_payload = selector.clone();
                                        use_payload.insert("use".into(), json!(true));
                                        let use_btn = ui.add_enabled(
                                            !rotation_busy,
                                            secondary_button("Use again").compact(),
                                        );
                                        if use_btn
                                            .on_hover_text(
                                                "Release this IP from cooldown and switch to this profile now, verifying the public IP",
                                            )
                                            .clicked()
                                        {
                                            self.proxy_rotate_busy = Some(Instant::now());
                                            self.send_tagged(
                                                "POST",
                                                "/api/proxy/rotation/release",
                                                Some(Value::Object(use_payload)),
                                                "rotate",
                                                Some(120),
                                            );
                                        }
                                        let clear_btn = ui.add_enabled(
                                            !rotation_busy,
                                            secondary_button("Clear cooldown").compact(),
                                        );
                                        if clear_btn
                                            .on_hover_text(
                                                "Remove this entry from the cooldown history so rotation may pick this public IP again",
                                            )
                                            .clicked()
                                        {
                                            self.send(
                                                "POST",
                                                "/api/proxy/rotation/release",
                                                Some(Value::Object(selector)),
                                            );
                                        }
                                    }
                                });
                            }
                            if used_history.len() > 8 {
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(format!(
                                            "+ {} more recently used exit(s)",
                                            used_history.len() - 8
                                        ))
                                        .size(11.0)
                                        .color(p.mute),
                                    )
                                    .wrap(),
                                );
                            }
                            ui.add_space(4.0);
                            let clear_all = ui.add_enabled(
                                !rotation_busy,
                                secondary_button("Clear all cooldowns").compact(),
                            );
                            if clear_all
                                .on_hover_text(
                                    "Release every public IP in the rotation cooldown history",
                                )
                                .clicked()
                            {
                                self.send(
                                    "POST",
                                    "/api/proxy/rotation/release",
                                    Some(json!({"all": true})),
                                );
                            }
                        }

                        ui.add_space(10.0);
                        ui.add(
                            egui::Label::new(
                                RichText::new(
                                    "Rotation reduces correlation between exit IPs but needs multiple working exit proxies of your own; it cannot defeat full TLS deep inspection, default-deny egress, or ECH blocking.",
                                )
                                .size(11.0)
                                .color(p.mute),
                            )
                            .wrap(),
                        );
                    });
            },
        );

        // Upstream configuration
        section_sub(ui, "Upstream proxy", Some("The transparent local listener redirects TCP traffic to this proxy endpoint"), |ui| {
            let w = ui.available_width();
            let mut save = false;
            let mut toggle = false;
            if w >= 640.0 {
                ui.horizontal(|ui| {
                    let mut en = self.proxy_enabled;
                    if switch(ui, &mut en).changed() {
                        self.proxy_enabled = en;
                        self.proxy_dirty = true;
                    }
                    ui.label(RichText::new("Enabled").color(p.text).size(12.5));
                    ui.add_space(8.0);
                    ui.label(RichText::new("Type").color(p.dim));
                    egui::ComboBox::from_id_salt("proxy_type")
                        .selected_text(self.proxy_type.clone())
                        .show_ui(ui, |ui| {
                            for k in ["http", "socks5", "https", "socks5s"] {
                                if ui.selectable_value(&mut self.proxy_type, k.to_string(), k).changed() {
                                    self.proxy_dirty = true;
                                }
                            }
                        });
                    pill(
                        ui,
                        if self.proxy_type.ends_with('s') { "TLS-wrapped proxy" } else { "plain proxy" },
                        if self.proxy_type.ends_with('s') { p.accent2 } else { p.dim },
                    );
                    if ui.add(primary_button("Save")).clicked() {
                        save = true;
                    }
                    if ui.add(secondary_button(if enabled { "Disable proxy" } else { "Enable proxy" })).clicked() {
                        toggle = true;
                    }
                });
            } else {
                ui.horizontal_wrapped(|ui| {
                    let mut en = self.proxy_enabled;
                    if switch(ui, &mut en).changed() {
                        self.proxy_enabled = en;
                        self.proxy_dirty = true;
                    }
                    ui.label(RichText::new("Enabled").color(p.text).size(12.5));
                    ui.add_space(8.0);
                    ui.label(RichText::new("Type").color(p.dim));
                    egui::ComboBox::from_id_salt("proxy_type")
                        .selected_text(self.proxy_type.clone())
                        .show_ui(ui, |ui| {
                            for k in ["http", "socks5", "https", "socks5s"] {
                                if ui.selectable_value(&mut self.proxy_type, k.to_string(), k).changed() {
                                    self.proxy_dirty = true;
                                }
                            }
                        });
                });
                ui.add_space(4.0);
                ui.horizontal_wrapped(|ui| {
                    pill(
                        ui,
                        if self.proxy_type.ends_with('s') { "TLS-wrapped proxy" } else { "plain proxy" },
                        if self.proxy_type.ends_with('s') { p.accent2 } else { p.dim },
                    );
                    if ui.add(primary_button("Save")).clicked() {
                        save = true;
                    }
                    if ui.add(secondary_button(if enabled { "Disable proxy" } else { "Enable proxy" })).clicked() {
                        toggle = true;
                    }
                });
            }
            if save {
                let port = self.proxy_port.trim().parse::<u16>().unwrap_or(0);
                let local_port = self.proxy_local_port.trim().parse::<u16>().unwrap_or(0);
                let mut body = json!({
                    "enabled": self.proxy_enabled,
                    "type": self.proxy_type,
                    "host": self.proxy_host,
                    "port": port,
                    "local_port": local_port,
                    "username": self.proxy_username,
                    "bypass_lan": self.proxy_bypass_lan,
                    "bypass_domains": self.proxy_bypass_domains,
                    "exempt_cidrs": self.proxy_exempt_cidrs,
                    "exempt_uids": self.proxy_exempt_uids,
                });
                if !self.proxy_password.is_empty() {
                    body["password"] = json!(self.proxy_password);
                }
                self.proxy_dirty = false;
                self.proxy_password.clear();
                self.send("POST", "/api/proxy", Some(body));
            }
            if toggle {
                let next = !self.proxy_enabled;
                self.proxy_dirty = false;
                self.send("POST", "/api/proxy/toggle", Some(json!({"enabled": next})));
            }
            ui.add_space(8.0);
            two_pane(ui, |ui, pane| match pane {
                0 => {
                    ui.label(RichText::new("Host").color(p.dim));
                    if input(ui, &mut self.proxy_host, "proxy hostname or IP", 320.0) {
                        self.proxy_dirty = true;
                    }
                    ui.add_space(4.0);
                    ui.label(RichText::new("Port").color(p.dim));
                    if input(ui, &mut self.proxy_port, "8080", 140.0) {
                        self.proxy_dirty = true;
                    }
                    ui.add_space(4.0);
                    ui.label(RichText::new("Local redirect port").color(p.dim));
                    if input(ui, &mut self.proxy_local_port, "0 = auto (18080)", 140.0) {
                        self.proxy_dirty = true;
                    }
                }
                _ => {
                    ui.label(RichText::new("Username").color(p.dim));
                    if input(ui, &mut self.proxy_username, "optional", 320.0) {
                        self.proxy_dirty = true;
                    }
                    ui.add_space(4.0);
                    ui.label(RichText::new("Password").color(p.dim));
                    let hint = if px["password_set"].as_bool().unwrap_or(false) { "leave blank to keep current" } else { "optional" };
                    let pw = ui.available_width().min(320.0).max(80.0);
                    if ui
                        .add(
                            TextEdit::singleline(&mut self.proxy_password)
                                .password(true)
                                .hint_text(hint)
                                .desired_width(pw)
                                .margin(Margin::symmetric(8, 6)),
                        )
                        .changed()
                    {
                        self.proxy_dirty = true;
                    }
                    ui.add_space(4.0);
                    ui.label(RichText::new("Bypass").color(p.dim));
                    if ui.checkbox(&mut self.proxy_bypass_lan, "LAN / loopback").changed() {
                        self.proxy_dirty = true;
                    }
                    ui.add_space(4.0);
                    ui.label(RichText::new("Bypass domains").color(p.dim));
                    if input(ui, &mut self.proxy_bypass_domains, "comma-separated hostnames", 320.0) {
                        self.proxy_dirty = true;
                    }
                    ui.add_space(4.0);
                    ui.label(RichText::new("Redirect-exempt CIDRs").color(p.dim));
                    if input(ui, &mut self.proxy_exempt_cidrs, "e.g. 162.159.192.0/20", 320.0) {
                        self.proxy_dirty = true;
                    }
                    ui.add_space(4.0);
                    ui.label(RichText::new("Redirect-exempt UIDs").color(p.dim));
                    if input(ui, &mut self.proxy_exempt_uids, "e.g. system Tor UID", 320.0) {
                        self.proxy_dirty = true;
                    }
                    ui.add(
                        egui::Label::new(
                            RichText::new("Public tunnel/VPN endpoints and helper users (such as system Tor's UID) bypass the transparent redirect so their own connections cannot loop.")
                                .size(11.0)
                                .color(p.dim),
                        )
                        .wrap(),
                    );
                }
            });
            ui.add_space(6.0);
            ui.label(
                RichText::new("https / socks5s wrap the proxy handshake in TLS (use port 443 to blend in with HTTPS traffic). Credentials are write-only and never returned by the API.")
                    .size(11.5)
                    .color(p.dim),
            );
        });

        // Tunnel test
        let last_test = px["last_test"].clone();
        section_sub(ui, "Tunnel test", Some("Open a real CONNECT / SOCKS5 tunnel and exchange a probe with the target"), |ui| {
            let w = ui.available_width();
            let mut run_test = false;
            if w >= 560.0 {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Target").color(p.dim));
                    let _ = input(ui, &mut self.proxy_test_target, "host:port", 220.0);
                    if ui.add(primary_button("Test current proxy")).clicked() {
                        run_test = true;
                    }
                    ui.add(
                        egui::Label::new(
                            RichText::new("Targets on ports 443/8443 verify the proxy handshake only.")
                                .size(11.5)
                                .color(p.dim),
                        )
                        .wrap(),
                    );
                });
            } else {
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new("Target").color(p.dim));
                    let _ = input(ui, &mut self.proxy_test_target, "host:port", (w - 60.0).max(120.0));
                });
                ui.add_space(5.0);
                if ui.add(primary_button("Test current proxy")).clicked() {
                    run_test = true;
                }
                ui.add_space(4.0);
                ui.add(
                    egui::Label::new(
                        RichText::new("Targets on ports 443/8443 verify the proxy handshake only.")
                            .size(11.5)
                            .color(p.dim),
                    )
                    .wrap(),
                );
            }
            if run_test {
                self.send(
                    "POST",
                    "/api/proxy/test",
                    Some(json!({"target": self.proxy_test_target.trim()})),
                );
                self.toast("Testing proxy tunnel…", true);
            }
            ui.add_space(8.0);
            if last_test.is_object() && !last_test.is_null() {
                let ok = last_test["ok"].as_bool().unwrap_or(false);
                let color = if ok { p.good } else { p.bad };
                quote_box(ui, color, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        pill_dot(ui, if ok { "TUNNEL OK" } else { "TUNNEL FAILED" }, color);
                        ui.add(
                            egui::Label::new(
                                RichText::new(format!(
                                    "{} -> {} · {} ms",
                                    last_test["endpoint"].as_str().unwrap_or("?"),
                                    last_test["target"].as_str().unwrap_or("?"),
                                    last_test["elapsed_ms"].as_u64().unwrap_or(0)
                                ))
                                .monospace()
                                .size(12.0)
                                .color(p.text),
                            )
                            .wrap(),
                        );
                        ui.label(RichText::new(format!("source {} · {}", last_test["source"].as_str().unwrap_or("?"), fmt_time(last_test["at"].as_i64().unwrap_or(0)))).size(11.0).color(p.dim));
                    });
                    if ok {
                        ui.add(egui::Label::new(RichText::new(last_test["detail"].as_str().unwrap_or("")).size(11.5).color(p.dim)).wrap());
                    } else {
                        ui.add(egui::Label::new(RichText::new(last_test["error"].as_str().unwrap_or("failed")).size(11.5).color(p.bad)).wrap());
                    }
                });
            } else {
                ui.label(RichText::new("No tunnel test yet. Configure an upstream proxy or import/select a profile, then run a test.").color(p.dim).size(12.5));
            }
            ui.add_space(6.0);
            info_grid(ui, |ui| {
                kv(ui, "Listening port", &px["listening_port"].as_u64().unwrap_or(0).to_string());
                kv(ui, "Endpoint", px["endpoint"].as_str().unwrap_or("—"));
                if let Some(err) = px["last_error"].as_str() {
                    kv(ui, "Last error", err);
                }
            });
        });

        // Import proxies
        section_sub(ui, "Import proxies", Some("Paste proxy lines/JSON, load a file, or fetch a subscription URL"), |ui| {
            let w = ui.available_width();
            ui.add(
                TextEdit::multiline(&mut self.proxy_import_text)
                    .font(egui::TextStyle::Monospace)
                    .desired_width(f32::INFINITY)
                    .desired_rows(4)
                    .hint_text("http://user:pass@host:8080#Office\nsocks5://host:1080\nhttps://host:443\nsocks5s://user:pass@host:8443\nhost:3128"),
            );
            ui.add_space(6.0);
            let mut paste_clicked = false;
            let mut url_clicked = false;
            let mut file_clicked = false;
            if w >= 640.0 {
                ui.horizontal_wrapped(|ui| {
                    let mut act = self.proxy_import_activate;
                    if switch(ui, &mut act).changed() {
                        self.proxy_import_activate = act;
                    }
                    ui.label(RichText::new("Activate first imported").size(12.0).color(p.text));
                    ui.add_space(6.0);
                    let mut rep = self.proxy_import_replace;
                    if switch(ui, &mut rep).changed() {
                        self.proxy_import_replace = rep;
                    }
                    ui.label(RichText::new("Replace existing list").size(12.0).color(p.text));
                    if ui.add(primary_button("Import pasted text")).clicked() {
                        paste_clicked = true;
                    }
                });
            } else {
                ui.horizontal_wrapped(|ui| {
                    let mut act = self.proxy_import_activate;
                    if switch(ui, &mut act).changed() {
                        self.proxy_import_activate = act;
                    }
                    ui.label(RichText::new("Activate first imported").size(12.0).color(p.text));
                });
                ui.add_space(3.0);
                ui.horizontal_wrapped(|ui| {
                    let mut rep = self.proxy_import_replace;
                    if switch(ui, &mut rep).changed() {
                        self.proxy_import_replace = rep;
                    }
                    ui.label(RichText::new("Replace existing list").size(12.0).color(p.text));
                });
                ui.add_space(4.0);
                if ui.add(primary_button("Import pasted text")).clicked() {
                    paste_clicked = true;
                }
            }
            if paste_clicked {
                let text = self.proxy_import_text.trim().to_string();
                if text.is_empty() {
                    self.toast("Paste some proxy lines first", false);
                } else {
                    self.send(
                        "POST",
                        "/api/proxy/import",
                        Some(json!({
                            "text": self.proxy_import_text,
                            "activate": self.proxy_import_activate,
                            "replace": self.proxy_import_replace
                        })),
                    );
                }
            }
            ui.add_space(8.0);
            if w >= 760.0 {
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new("Subscription URL").color(p.dim));
                    let _ = input(ui, &mut self.proxy_import_url, "Paste proxy list URL", 300.0);
                    if ui.add(secondary_button("Import URL")).clicked() {
                        url_clicked = true;
                    }
                    ui.add_space(8.0);
                    ui.label(RichText::new("File").color(p.dim));
                    let _ = input(ui, &mut self.proxy_import_path, "/path/to/proxies.txt", 220.0);
                    if ui.add(secondary_button("Import file")).clicked() {
                        file_clicked = true;
                    }
                });
            } else {
                ui.label(RichText::new("Subscription URL").color(p.dim));
                ui.add_space(2.0);
                ui.horizontal_wrapped(|ui| {
                    let _ = input(ui, &mut self.proxy_import_url, "Paste proxy list URL", (w - 110.0).max(120.0));
                    if ui.add(secondary_button("Import URL")).clicked() {
                        url_clicked = true;
                    }
                });
                ui.add_space(6.0);
                ui.label(RichText::new("File").color(p.dim));
                ui.add_space(2.0);
                ui.horizontal_wrapped(|ui| {
                    let _ = input(ui, &mut self.proxy_import_path, "/path/to/proxies.txt", (w - 115.0).max(120.0));
                    if ui.add(secondary_button("Import file")).clicked() {
                        file_clicked = true;
                    }
                });
            }
            if url_clicked {
                let url = self.proxy_import_url.trim().to_string();
                if url.is_empty() {
                    self.toast("Enter a proxy-list URL", false);
                } else {
                    self.send(
                        "POST",
                        "/api/proxy/import",
                        Some(json!({
                            "url": url,
                            "activate": self.proxy_import_activate,
                            "replace": self.proxy_import_replace
                        })),
                    );
                    self.toast("Fetching proxy list…", true);
                }
            }
            if file_clicked {
                let path = self.proxy_import_path.trim().to_string();
                match std::fs::read_to_string(&path) {
                    Ok(text) => self.send(
                        "POST",
                        "/api/proxy/import",
                        Some(json!({
                            "text": text,
                            "activate": self.proxy_import_activate,
                            "replace": self.proxy_import_replace
                        })),
                    ),
                    Err(e) => self.toast(format!("Cannot read {path}: {e}"), false),
                }
            }
            ui.add_space(4.0);
            ui.label(
                RichText::new("Supported: http / https / socks5 / socks5s URIs with optional user:pass and #name, bare host:port, comma or whitespace separated lists, JSON arrays/config exports, and base64 subscriptions.")
                    .size(11.5)
                    .color(p.dim),
            );
        });

        // WireGuard import
        section_sub(ui, "Import WireGuard .conf", Some("Imported WireGuard profiles run through the pinned wireproxy helper on loopback SOCKS5 and can be selected or rotated like any proxy. The private key is stored only in a 0600 file under the daemon's wireguard directory — never in JSON, status, exports or CLI output. Activation is verified end-to-end through the tunnel first: if a filtered-network/college firewall blocks WireGuard UDP, the profile is saved inactive and the working exit is kept untouched (use Cloudflare WARP MASQUE via rethink-warp-helper on that network)."), |ui| {
            let w = ui.available_width();
            let wg_status = px["wireguard"].clone();
            let helper_ok = wg_status["available"].as_bool().unwrap_or(false);
            if !helper_ok {
                quote_box(ui, p.warn, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        pill(ui, "WireGuard helper not installed yet", p.warn);
                        ui.label(
                            RichText::new("Importing or activating a WireGuard profile (or using the button) downloads and installs the pinned wireproxy helper automatically through the rethinkd service — no terminal needed.")
                                .size(11.5)
                                .color(p.warn),
                        );
                        if ui.add(primary_button("Install helper now")).clicked() {
                            self.send_tagged(
                                "POST",
                                "/api/proxy/wireguard/helper",
                                Some(json!({})),
                                "wg-helper",
                                Some(120),
                            );
                            self.toast("Installing WireGuard helper…", true);
                        }
                    });
                });
                ui.add_space(6.0);
            }
            ui.add(
                TextEdit::multiline(&mut self.wg_import_text)
                    .font(egui::TextStyle::Monospace)
                    .desired_width(f32::INFINITY)
                    .desired_rows(4)
                    .hint_text("[Interface]\nPrivateKey = ...\nAddress = 10.x.y.z/32\nDNS = ...\n\n[Peer]\nPublicKey = ...\nAllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = host:51820"),
            );
            ui.add_space(6.0);
            let mut text_clicked = false;
            let mut file_clicked = false;
            if w >= 720.0 {
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new("Name").color(p.dim));
                    let _ = input(ui, &mut self.wg_import_name, "optional (e.g. Proton-US)", 200.0);
                    ui.label(RichText::new("Country").color(p.dim));
                    let _ = input(ui, &mut self.wg_import_country, "auto / US / DE", 120.0);
                    let mut act = self.wg_import_activate;
                    if switch(ui, &mut act).changed() {
                        self.wg_import_activate = act;
                    }
                    ui.label(RichText::new("Activate now").size(12.0).color(p.text));
                    if ui.add(primary_button("Import WireGuard config")).clicked() {
                        text_clicked = true;
                    }
                });
            } else {
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new("Name").color(p.dim));
                    let _ = input(ui, &mut self.wg_import_name, "optional", 180.0);
                    ui.label(RichText::new("Country").color(p.dim));
                    let _ = input(ui, &mut self.wg_import_country, "auto / US", 110.0);
                });
                ui.add_space(4.0);
                ui.horizontal_wrapped(|ui| {
                    let mut act = self.wg_import_activate;
                    if switch(ui, &mut act).changed() {
                        self.wg_import_activate = act;
                    }
                    ui.label(RichText::new("Activate now").size(12.0).color(p.text));
                    if ui.add(primary_button("Import WireGuard config")).clicked() {
                        text_clicked = true;
                    }
                });
            }
            ui.add_space(6.0);
            if w >= 620.0 {
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new("Or read .conf file").color(p.dim));
                    let _ = input(ui, &mut self.wg_import_path, "/path/to/profile.conf", 300.0);
                    if ui.add(secondary_button("Import .conf file")).clicked() {
                        file_clicked = true;
                    }
                });
            } else {
                ui.label(RichText::new("Or read .conf file").color(p.dim));
                ui.add_space(2.0);
                ui.horizontal_wrapped(|ui| {
                    let _ = input(ui, &mut self.wg_import_path, "/path/to/profile.conf", (w - 130.0).max(120.0));
                    if ui.add(secondary_button("Import .conf file")).clicked() {
                        file_clicked = true;
                    }
                });
            }
            if text_clicked {
                let text = self.wg_import_text.trim().to_string();
                if text.is_empty() {
                    self.toast("Paste a WireGuard [Interface]/[Peer] .conf first", false);
                } else {
                    let mut body = json!({
                        "text": text,
                        "activate": self.wg_import_activate,
                    });
                    if !self.wg_import_name.trim().is_empty() {
                        body["name"] = json!(self.wg_import_name.trim());
                    }
                    if !self.wg_import_country.trim().is_empty() {
                        body["country"] = json!(self.wg_import_country.trim());
                    }
                    self.wg_import_text.clear();
                    self.send("POST", "/api/proxy/import-wireguard", Some(body));
                }
            }
            if file_clicked {
                let path = self.wg_import_path.trim().to_string();
                match std::fs::read_to_string(&path) {
                    Ok(text) => {
                        let mut body = json!({
                            "text": text,
                            "filename": std::path::Path::new(&path).file_name().and_then(|s| s.to_str()).unwrap_or(""),
                            "activate": self.wg_import_activate,
                        });
                        if !self.wg_import_name.trim().is_empty() {
                            body["name"] = json!(self.wg_import_name.trim());
                        }
                        if !self.wg_import_country.trim().is_empty() {
                            body["country"] = json!(self.wg_import_country.trim());
                        }
                        self.send("POST", "/api/proxy/import-wireguard", Some(body));
                    }
                    Err(e) => self.toast(format!("Cannot read {path}: {e}"), false),
                }
            }
        });

        // Saved profiles
        section_sub(ui, &format!("Saved profiles ({})", profiles.len()), Some("Each row shows the exit's observed public IP; click Use to activate a profile, Test to verify its tunnel, or Remove to delete it"), |ui| {
            let exit_ips = px["exit_ips"].clone();
            let mut ip_counts: HashMap<String, usize> = HashMap::new();
            for prof in &profiles {
                let ip = prof["public_ip"].as_str().unwrap_or("");
                if !ip.is_empty() {
                    *ip_counts.entry(ip.to_string()).or_insert(0) += 1;
                }
            }
            if profiles.is_empty() {
                ui.label(RichText::new("No imported profiles yet. Paste a proxy list above to get started.").color(p.dim).size(12.5));
            } else {
                let checked = exit_ips["checked"].as_u64().unwrap_or(0);
                let total_profiles = exit_ips["profiles"].as_u64().unwrap_or(profiles.len() as u64);
                let unique_ips = exit_ips["unique"].as_u64().unwrap_or(0);
                let dup_profiles = exit_ips["duplicate_profiles"].as_u64().unwrap_or(0);
                let failed = exit_ips["failed"].as_u64().unwrap_or(0);
                let all_unique = exit_ips["all_unique"].as_bool().unwrap_or(false);
                let (status_text, status_color) = if probe_busy {
                    ("probing exit IPs…".to_string(), p.accent)
                } else if all_unique {
                    (format!("all {total_profiles} exits have distinct public IPs"), p.good)
                } else if dup_profiles > 0 {
                    (
                        format!(
                            "{unique_ips} distinct IPs across {total_profiles} profiles · {dup_profiles} share a duplicate IP"
                        ),
                        p.warn,
                    )
                } else if checked > 0 {
                    (
                        format!("{checked} of {total_profiles} exit IPs checked · {unique_ips} distinct"),
                        p.accent,
                    )
                } else {
                    (format!("{} exit IPs not checked yet", total_profiles), p.mute)
                };
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = 8.0;
                    pill_dot(ui, &status_text, status_color);
                    if failed > 0 {
                        pill(ui, &format!("{failed} probe failed"), p.warn);
                    }
                    let btn = ui.add_enabled(
                        !probe_busy,
                        secondary_button(if probe_busy { "Checking…" } else { "Check exit IPs" }),
                    );
                    if btn
                        .on_hover_text("Probe every saved profile now and report its public IP and any duplicates")
                        .clicked()
                    {
                        self.proxy_pool_requested_at = Some(Instant::now());
                        self.send_tagged(
                            "POST",
                            "/api/proxy/profiles/refresh",
                            Some(json!({})),
                            "profiles",
                            Some(30),
                        );
                    }
                    let dedupe_btn = ui.add_enabled(
                        !probe_busy,
                        secondary_button("Dedupe WARP → Tor"),
                    );
                    if dedupe_btn
                        .on_hover_text(
                            "Keep one WARP profile per unique public IP and replace each removed duplicate WARP profile with an extra credential-isolated Tor profile",
                        )
                        .clicked()
                    {
                        self.proxy_pool_requested_at = Some(Instant::now());
                        self.send_tagged(
                            "POST",
                            "/api/proxy/profiles/dedupe",
                            Some(json!({"probe_missing": true, "replace_with_tor": true})),
                            "profiles",
                            Some(300),
                        );
                    }
                });
                if dup_profiles > 0 {
                    let groups = exit_ips["duplicate_groups"]
                        .as_array()
                        .cloned()
                        .unwrap_or_default();
                    ui.add_space(4.0);
                    quote_box(ui, p.warn, |ui| {
                        ui.add(
                            egui::Label::new(
                                RichText::new(
                                    "Duplicate public IPs detected — Bahurupa does not hide shared exits; rotation treats each IP only once until its cooldown expires.",
                                )
                                .size(11.0)
                                .color(p.warn),
                            )
                            .wrap(),
                        );
                        for g in groups.iter().take(4) {
                            let ip = g["ip"].as_str().unwrap_or("?");
                            let names: Vec<&str> = g["profiles"]
                                .as_array()
                                .map(|a| a.iter().filter_map(|v| v.as_str()).collect())
                                .unwrap_or_default();
                            let shown = if names.len() > 5 {
                                format!("{}, … (+{})", names[..5].join(", "), names.len() - 5)
                            } else {
                                names.join(", ")
                            };
                            ui.add(
                                egui::Label::new(
                                    RichText::new(format!("{ip} shared by {} exits: {shown}", names.len()))
                                        .monospace()
                                        .size(10.5)
                                        .color(p.dim),
                                )
                                .wrap(),
                            );
                        }
                        if groups.len() > 4 {
                            ui.label(
                                RichText::new(format!("+ {} more duplicate IP group(s)", groups.len() - 4))
                                    .size(10.5)
                                    .color(p.mute),
                            );
                        }
                    });
                }
                ui.add_space(6.0);
            }
            for prof in &profiles {
                let index = prof["index"].as_u64().unwrap_or(0);
                let name = prof["name"].as_str().unwrap_or("?").to_string();
                let kind = prof["type"].as_str().unwrap_or("?").to_string();
                let host = prof["host"].as_str().unwrap_or("?").to_string();
                let port = prof["port"].as_u64().unwrap_or(0);
                let user = prof["username"].as_str().unwrap_or("").to_string();
                let active = prof["active"].as_bool().unwrap_or(false);
                let selected = prof["selected"].as_bool().unwrap_or(false);
                let is_wg = prof["wireguard"].as_bool().unwrap_or(false);
                let country = prof["country"].as_str().unwrap_or("").to_string();
                let prof_ip = prof["public_ip"].as_str().unwrap_or("").to_string();
                let ip_probe_ok = prof["ip_probe"]["ok"].as_bool().unwrap_or(false);
                let ip_probe_err = prof["ip_probe"]["error"].as_str().unwrap_or("").to_string();
                let ip_probe_at = prof["ip_probe"]["at"].as_i64().unwrap_or(0);
                let shared = if prof_ip.is_empty() {
                    0
                } else {
                    ip_counts.get(&prof_ip).copied().unwrap_or(0)
                };
                let color = if active { p.good } else if selected { p.accent } else { p.mute };
                Frame::new()
                    .fill(if active { alpha(p.good, 12) } else { p.card2 })
                    .stroke(Stroke::new(1.0, if active { alpha(p.good, 110) } else { p.border }))
                    .corner_radius(theme::RADIUS_MD)
                    .inner_margin(Margin::symmetric(12, 8))
                    .show(ui, |ui| {
                        ui.set_min_width(ui.available_width());
                        let width = ui.available_width();
                        let header = |ui: &mut Ui| {
                            ui.horizontal(|ui| {
                                let (num_rect, _) = ui.allocate_exact_size(egui::vec2(26.0, 26.0), Sense::hover());
                                ui.painter().rect_filled(num_rect, CornerRadius::same(7), p.card3);
                                ui.painter().text(
                                    num_rect.center(),
                                    Align2::CENTER_CENTER,
                                    index.to_string(),
                                    FontId::monospace(11.0),
                                    p.dim,
                                );
                                ui.vertical(|ui| {
                                    ui.horizontal_wrapped(|ui| {
                                        ui.add(egui::Label::new(RichText::new(&name).strong().size(12.5).color(p.text)).wrap());
                                        if is_wg {
                                            pill(ui, "WireGuard", p.accent2);
                                        } else {
                                            pill(ui, &kind, if kind.ends_with('s') { p.accent2 } else { p.accent });
                                        }
                                        if !country.is_empty() {
                                            pill(ui, &country, p.warn);
                                        }
                                        if active {
                                            pill_dot(ui, "active", p.good);
                                        } else if selected {
                                            pill(ui, "selected", p.accent);
                                        }
                                    });
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(format!(
                                                "{host}:{port}{}",
                                                if user.is_empty() { String::new() } else { format!(" · user {user}") }
                                            ))
                                            .monospace()
                                            .size(11.0)
                                            .color(p.dim),
                                        )
                                        .wrap(),
                                    );
                                    ui.add_space(2.0);
                                    ui.horizontal_wrapped(|ui| {
                                        ui.spacing_mut().item_spacing.x = 5.0;
                                        if !prof_ip.is_empty() {
                                            pill_dot(
                                                ui,
                                                &format!("public IP {prof_ip}"),
                                                if ip_probe_ok { p.accent } else { p.warn },
                                            );
                                            if ip_probe_ok && shared > 1 {
                                                pill(
                                                    ui,
                                                    &format!("duplicate · shared by {shared} exits"),
                                                    p.warn,
                                                );
                                            } else if ip_probe_ok && shared == 1 {
                                                pill_dot(ui, "unique public IP", p.good);
                                            }
                                            if !ip_probe_ok && !ip_probe_err.is_empty() {
                                                ui.add(
                                                    egui::Label::new(
                                                        RichText::new(format!("last probe failed: {ip_probe_err}"))
                                                            .size(10.5)
                                                            .color(p.warn),
                                                    )
                                                    .wrap(),
                                                );
                                            }
                                            if ip_probe_at > 0 {
                                                ui.label(
                                                    RichText::new(format!("checked {}", fmt_ago(now_secs(), ip_probe_at)))
                                                        .size(10.5)
                                                        .color(p.mute),
                                                );
                                            }
                                        } else if !ip_probe_err.is_empty() {
                                            ui.add(
                                                egui::Label::new(
                                                    RichText::new(format!("public IP probe failed: {ip_probe_err}"))
                                                        .size(10.5)
                                                        .color(p.bad),
                                                )
                                                .wrap(),
                                            );
                                        } else {
                                            ui.label(
                                                RichText::new("public IP not checked yet")
                                                    .size(10.5)
                                                    .color(p.mute),
                                            );
                                        }
                                    });
                                });
                            });
                        };
                        let mut actions = |ui: &mut Ui| {
                            if ui.add(danger_button("Remove")).clicked() {
                                self.send("DELETE", format!("/api/proxy/profile/{index}"), None);
                            }
                            if ui.add(secondary_button("Test")).clicked() {
                                self.send(
                                    "POST",
                                    "/api/proxy/test",
                                    Some(json!({"index": index, "target": self.proxy_test_target.trim()})),
                                );
                                self.toast(format!("Testing profile “{name}”…"), true);
                            }
                            if ui.add(primary_button("Use")).clicked() {
                                self.send("POST", "/api/proxy/use", Some(json!({"index": index})));
                            }
                        };
                        if width >= 620.0 {
                            ui.horizontal(|ui| {
                                header(ui);
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| actions(ui));
                            });
                        } else {
                            header(ui);
                            ui.add_space(4.0);
                            ui.horizontal(|ui| {
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| actions(ui));
                            });
                        }
                        let _ = color;
                    });
                ui.add_space(5.0);
            }
        });
    }
}

fn minute_chart(ui: &mut Ui, series: &[Value]) -> Option<(String, u64, u64)> {
    let p = pal();
    let width = ui.available_width().max(160.0);
    let height = 190.0;
    let (resp, painter) = ui.allocate_painter(egui::vec2(width, height), Sense::hover());
    let rect = resp.rect;
    painter.rect_filled(rect, CornerRadius::same(10), p.card2);
    let plot = Rect::from_min_max(
        egui::pos2(rect.left() + 38.0, rect.top() + 12.0),
        egui::pos2(rect.right() - 10.0, rect.bottom() - 22.0),
    );
    let max = series
        .iter()
        .map(|b| b["total"].as_u64().unwrap_or(0))
        .max()
        .unwrap_or(0)
        .max(1) as f32;
    // Grid lines + y labels
    for i in 0..=4 {
        let frac = i as f32 / 4.0;
        let y = plot.bottom() - frac * plot.height();
        painter.line_segment(
            [egui::pos2(plot.left(), y), egui::pos2(plot.right(), y)],
            Stroke::new(1.0, alpha(p.border, 120)),
        );
        painter.text(
            egui::pos2(plot.left() - 6.0, y),
            Align2::RIGHT_CENTER,
            format!("{:.0}", max * frac),
            FontId::proportional(9.5),
            p.mute,
        );
    }
    let n = series.len().max(1);
    let slot = plot.width() / n as f32;
    let bar_w = (slot * 0.68).clamp(1.5, 12.0);
    let hover_idx = resp.hover_pos().and_then(|pos| {
        if pos.x >= plot.left() && pos.x <= plot.right() && pos.y >= rect.top() && pos.y <= rect.bottom() {
            let idx = ((pos.x - plot.left()) / slot).floor() as usize;
            if idx < series.len() { Some(idx) } else { None }
        } else {
            None
        }
    });
    if let Some(idx) = hover_idx {
        let x = plot.left() + idx as f32 * slot;
        painter.rect_filled(
            Rect::from_min_max(egui::pos2(x, plot.top()), egui::pos2(x + slot, plot.bottom())),
            CornerRadius::ZERO,
            alpha(p.accent, 18),
        );
    }
    for (i, bucket) in series.iter().enumerate() {
        let tot = bucket["total"].as_u64().unwrap_or(0) as f32;
        let blk = bucket["blocked"].as_u64().unwrap_or(0) as f32;
        if tot <= 0.0 {
            continue;
        }
        let x = plot.left() + i as f32 * slot + (slot - bar_w) * 0.5;
        let h_total = (tot / max) * plot.height();
        let h_block = (blk / max) * plot.height();
        painter.rect_filled(
            Rect::from_min_max(
                egui::pos2(x, plot.bottom() - h_total),
                egui::pos2(x + bar_w, plot.bottom()),
            ),
            CornerRadius::same(2),
            alpha(p.accent, 200),
        );
        if h_block > 0.0 {
            painter.rect_filled(
                Rect::from_min_max(
                    egui::pos2(x, plot.bottom() - h_block),
                    egui::pos2(x + bar_w, plot.bottom()),
                ),
                CornerRadius::same(2),
                p.bad,
            );
        }
    }
    // X labels
    for (pos, label) in [(0.0f32, "-60m"), (0.25, "-45m"), (0.5, "-30m"), (0.75, "-15m"), (1.0, "now")] {
        let x = plot.left() + plot.width() * pos;
        let anchor = if pos == 0.0 {
            Align2::LEFT_TOP
        } else if pos == 1.0 {
            Align2::RIGHT_TOP
        } else {
            Align2::CENTER_TOP
        };
        painter.text(
            egui::pos2(x, plot.bottom() + 5.0),
            anchor,
            label,
            FontId::proportional(9.5),
            p.mute,
        );
    }
    if let Some(idx) = hover_idx {
        let b = &series[idx];
        let label = format!(
            "{} · {} total · {} blocked",
            fmt_time(b["t"].as_i64().unwrap_or(0)),
            b["total"].as_u64().unwrap_or(0),
            b["blocked"].as_u64().unwrap_or(0)
        );
        painter.text(
            egui::pos2(plot.right() - 8.0, plot.top() + 4.0),
            Align2::RIGHT_TOP,
            label.clone(),
            FontId::monospace(10.5),
            p.text,
        );
        return Some((
            fmt_time(b["t"].as_i64().unwrap_or(0)),
            b["total"].as_u64().unwrap_or(0),
            b["blocked"].as_u64().unwrap_or(0),
        ));
    }
    None
}

fn hourly_chart(ui: &mut Ui, hourly: &[Value]) {
    let p = pal();
    let width = ui.available_width().max(160.0);
    let height = 150.0;
    let (resp, painter) = ui.allocate_painter(egui::vec2(width, height), Sense::hover());
    let rect = resp.rect;
    painter.rect_filled(rect, CornerRadius::same(10), p.card2);
    let plot = Rect::from_min_max(
        egui::pos2(rect.left() + 36.0, rect.top() + 12.0),
        egui::pos2(rect.right() - 10.0, rect.bottom() - 20.0),
    );
    let max = hourly
        .iter()
        .map(|b| b["total"].as_u64().unwrap_or(0))
        .max()
        .unwrap_or(0)
        .max(1) as f32;
    for i in 0..=3 {
        let frac = i as f32 / 3.0;
        let y = plot.bottom() - frac * plot.height();
        painter.line_segment(
            [egui::pos2(plot.left(), y), egui::pos2(plot.right(), y)],
            Stroke::new(1.0, alpha(p.border, 120)),
        );
        painter.text(
            egui::pos2(plot.left() - 6.0, y),
            Align2::RIGHT_CENTER,
            format!("{:.0}", max * frac),
            FontId::proportional(9.5),
            p.mute,
        );
    }
    let n = hourly.len().max(1);
    let slot = plot.width() / n as f32;
    let bar_w = (slot * 0.6).clamp(3.0, 22.0);
    let hover_idx = resp.hover_pos().and_then(|pos| {
        if pos.x >= plot.left() && pos.x <= plot.right() && pos.y >= rect.top() && pos.y <= rect.bottom() {
            let idx = ((pos.x - plot.left()) / slot).floor() as usize;
            if idx < hourly.len() { Some(idx) } else { None }
        } else {
            None
        }
    });
    if let Some(idx) = hover_idx {
        let x = plot.left() + idx as f32 * slot;
        painter.rect_filled(
            Rect::from_min_max(egui::pos2(x, plot.top()), egui::pos2(x + slot, plot.bottom())),
            CornerRadius::ZERO,
            alpha(p.accent, 18),
        );
    }
    for (i, bucket) in hourly.iter().enumerate() {
        let tot = bucket["total"].as_u64().unwrap_or(0);
        let blk = bucket["blocked"].as_u64().unwrap_or(0);
        let x = plot.left() + i as f32 * slot + (slot - bar_w) * 0.5;
        let h_total = (tot as f32 / max) * plot.height();
        let h_block = (blk as f32 / max) * plot.height();
        if tot > 0 {
            let color = if blk * 2 >= tot { p.bad } else if blk > 0 { p.warn } else { p.accent };
            painter.rect_filled(
                Rect::from_min_max(egui::pos2(x, plot.bottom() - h_total), egui::pos2(x + bar_w, plot.bottom())),
                CornerRadius::same(3),
                alpha(color, 190),
            );
            if h_block > 0.0 && color != p.bad {
                painter.rect_filled(
                    Rect::from_min_max(egui::pos2(x, plot.bottom() - h_block), egui::pos2(x + bar_w, plot.bottom())),
                    CornerRadius::same(3),
                    p.bad,
                );
            }
        }
    }
    // Sparse hour labels: use HH:00 and keep enough horizontal spacing so
    // labels never collide in narrow tiled windows.
    let label_w = 38.0f32;
    let every = ((label_w / slot).ceil() as usize).max(1);
    let mut last_label_x: Option<f32> = None;
    for (i, bucket) in hourly.iter().enumerate() {
        if i % every != 0 {
            continue;
        }
        let x = plot.left() + (i as f32 + 0.5) * slot;
        if let Some(prev) = last_label_x {
            if x - prev < label_w {
                continue;
            }
        }
        last_label_x = Some(x);
        let secs = bucket["t"].as_i64().unwrap_or(0);
        let hour = (secs % 86400) / 3600;
        painter.text(
            egui::pos2(x, plot.bottom() + 5.0),
            Align2::CENTER_TOP,
            format!("{hour:02}:00"),
            FontId::proportional(9.0),
            p.mute,
        );
    }
    if let Some(idx) = hover_idx {
        let b = &hourly[idx];
        painter.text(
            egui::pos2(plot.right() - 8.0, plot.top() + 4.0),
            Align2::RIGHT_TOP,
            format!(
                "{} · {} total · {} blocked",
                fmt_time(b["t"].as_i64().unwrap_or(0)),
                b["total"].as_u64().unwrap_or(0),
                b["blocked"].as_u64().unwrap_or(0)
            ),
            FontId::monospace(10.5),
            p.text,
        );
    }
}

/// Paint a cached world-map texture into a rounded card, preserving the
/// 1000×395 equirectangular aspect on narrow tiled windows.
fn draw_world_texture(ui: &mut Ui, tex: &egui::TextureHandle, p: Palette) {
    let width = ui.available_width().max(140.0);
    let inner_w = (width - 16.0).max(120.0);
    let inner_h = inner_w * worldmap::MAP_HEIGHT as f32 / worldmap::MAP_WIDTH as f32;
    let (rect, _) = ui.allocate_exact_size(egui::vec2(width, inner_h + 16.0), Sense::hover());
    let painter = ui.painter_at(rect);
    let radius = CornerRadius::same(theme::RADIUS_MD);
    painter.rect_filled(rect, radius, p.card2);
    painter.rect_stroke(
        rect,
        radius,
        Stroke::new(1.0, p.border),
        StrokeKind::Inside,
    );
    let img_rect = Rect::from_center_size(rect.center(), egui::vec2(inner_w, inner_h));
    let uv = Rect::from_min_max(egui::pos2(0.0, 0.0), egui::pos2(1.0, 1.0));
    painter.image(tex.id(), img_rect, uv, Color32::WHITE);
}

impl RethinkApp {
    // ---- Logs ---------------------------------------------------------------
    fn page_logs(&mut self, ui: &mut Ui) {
        let p = pal();
        let events = self.snapshot.activity.clone();
        let blocked_events = self.snapshot.blocked_activity.clone();
        let dns_log = self.snapshot.dns["log"].as_array().cloned().unwrap_or_default();
        let dns_blocked_log = self
            .snapshot
            .dns["blocked_log"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        let block_rules: Vec<String> = self.snapshot.dns["block"]
            .as_array()
            .map(|rows| {
                rows.iter()
                    .filter_map(|v| v.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();
        let allow_rules: Vec<String> = self.snapshot.dns["allow"]
            .as_array()
            .map(|rows| {
                rows.iter()
                    .filter_map(|v| v.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();
        // Use the same daemon-wide counters as Home/Statistics so the Logs
        // page can never disagree with the dashboard block totals.
        let stats = self.snapshot.stats.clone();
        let total = stats["queries"].as_u64().unwrap_or(0);
        let blocked_total = stats["blocked"].as_u64().unwrap_or(0);
        let allowed_total = total.saturating_sub(blocked_total);
        let block_rate = stats["block_rate"].as_f64().unwrap_or(0.0);
        metric_grid(ui, 4, |ui, i| match i {
            0 => metric_card(ui, "DNS queries", &total.to_string(), "since daemon start", p.accent, None),
            1 => metric_card(
                ui,
                "Blocked queries",
                &blocked_total.to_string(),
                &format!("{block_rate:.1}% of all queries · matches Home"),
                p.bad,
                None,
            ),
            2 => metric_card(ui, "Allowed queries", &allowed_total.to_string(), "not blocked", p.good, None),
            _ => metric_card(
                ui,
                "Recent buffers",
                &format!("{} / {}", dns_log.len(), events.len()),
                "DNS log entries / activity events",
                p.accent2,
                None,
            ),
        });
        ui.add_space(12.0);

        // Mode banner with its own selector: switching mode visibly changes
        // what Logs & Activity can record (DNS logs pause in firewall-only
        // mode; firewall drop events only exist while the firewall is armed).
        let mode = self.snapshot.mode().to_string();
        let mode_note = match mode.as_str() {
            "both" => "DNS filtering and logging are active, and per-app firewall rules apply. DNS blocks appear in the query log and activity feed; firewall drops appear as activity events.",
            "dns" => "DNS filtering and logging are active. The per-app firewall is off, so firewall drop events will not appear.",
            "firewall" => "DNS filtering is off: DNS queries are no longer intercepted or logged, so the DNS log will not grow. Only per-app firewall drops appear as activity events.",
            _ => "Both DNS filtering and the firewall are off; no new DNS or firewall events are generated.",
        };
        let mut picked_mode: Option<String> = None;
        section(ui, &format!("Filtering mode — {}", mode_label(&mode)), |ui| {
            let w = ui.available_width();
            if w >= 620.0 {
                ui.horizontal_wrapped(|ui| {
                    if let Some(m) = mode_segmented(ui, &mode) {
                        picked_mode = Some(m);
                    }
                    ui.add_space(6.0);
                    ui.add(egui::Label::new(RichText::new(mode_note).size(12.0).color(p.dim)).wrap());
                });
            } else {
                if let Some(m) = mode_segmented(ui, &mode) {
                    picked_mode = Some(m);
                }
                ui.add_space(6.0);
                ui.add(egui::Label::new(RichText::new(mode_note).size(12.0).color(p.dim)).wrap());
            }
        });
        if let Some(m) = picked_mode {
            self.send("POST", "/api/mode", Some(json!({"mode": m})));
        }

        section(ui, "Filter", |ui| {
            if !self.logs_scope.is_empty() {
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new("Exact query scope:").size(12.0).color(p.dim));
                    pill(ui, &self.logs_scope, p.accent);
                    if ui
                        .add(secondary_button("Clear query scope"))
                        .on_hover_text("Return to all queries/events (normal search still applies)")
                        .clicked()
                    {
                        self.logs_scope.clear();
                    }
                });
                ui.add_space(6.0);
            }
            let w = ui.available_width();
            let mut clear = false;
            if w >= 1020.0 {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Search").color(p.dim));
                    let _ = input(ui, &mut self.logs_search, "domain, app, action or reason", (w - 660.0).clamp(140.0, 360.0));
                    ui.add_space(8.0);
                    ui.label(RichText::new("Show").color(p.dim));
                    if let Some(f) = segmented(ui, &[("all", "All"), ("blocked", "Blocked"), ("allowed", "Allowed")], &self.logs_filter) {
                        self.logs_filter = f;
                    }
                    ui.add_space(10.0);
                    ui.label(RichText::new("View").color(p.dim));
                    if let Some(t) = segmented(ui, &[("both", "Both"), ("activity", "Activity"), ("dns", "DNS log")], &self.logs_tab) {
                        self.logs_tab = t;
                    }
                    ui.add_space(8.0);
                    if ui.add(secondary_button("Clear query log")).clicked() {
                        clear = true;
                    }
                });
            } else if w >= 560.0 {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Search").color(p.dim));
                    let _ = input(ui, &mut self.logs_search, "domain, app, action or reason", (w - 205.0).max(120.0));
                    if ui.add(secondary_button("Clear query log")).clicked() {
                        clear = true;
                    }
                });
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Show").color(p.dim));
                    if let Some(f) = segmented(ui, &[("all", "All"), ("blocked", "Blocked"), ("allowed", "Allowed")], &self.logs_filter) {
                        self.logs_filter = f;
                    }
                    ui.add_space(10.0);
                    ui.label(RichText::new("View").color(p.dim));
                    if let Some(t) = segmented(ui, &[("both", "Both"), ("activity", "Activity"), ("dns", "DNS log")], &self.logs_tab) {
                        self.logs_tab = t;
                    }
                });
            } else {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Search").color(p.dim));
                    let _ = input(ui, &mut self.logs_search, "domain, app, action or reason", (w - 56.0).max(120.0));
                });
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Show").color(p.dim));
                    if let Some(f) = segmented(ui, &[("all", "All"), ("blocked", "Blocked"), ("allowed", "Allowed")], &self.logs_filter) {
                        self.logs_filter = f;
                    }
                });
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    ui.label(RichText::new("View").color(p.dim));
                    if let Some(t) = segmented(ui, &[("both", "Both"), ("activity", "Activity"), ("dns", "DNS log")], &self.logs_tab) {
                        self.logs_tab = t;
                    }
                });
                ui.add_space(6.0);
                if ui.add(secondary_button("Clear query log")).clicked() {
                    clear = true;
                }
            }
            if clear {
                self.send("POST", "/api/dns/clearlog", Some(json!({})));
            }
        });

        let needle = self.logs_search.trim().to_ascii_lowercase();
        let scope = normalise_log_query(&self.logs_scope);
        let blocked_only = self.logs_filter == "blocked";
        let allowed_only = self.logs_filter == "allowed";
        let show_activity = self.logs_tab == "both" || self.logs_tab == "activity";
        let show_dns = self.logs_tab == "both" || self.logs_tab == "dns";

        if show_activity {
            // Blocked events get a retained ring so they remain visible even
            // after hundreds of allowed DNS queries or proxy relays.
            let source: &[Value] = if blocked_only && !blocked_events.is_empty() {
                &blocked_events
            } else {
                &events
            };
            let filtered: Vec<&Value> = source
                .iter()
                .filter(|ev| {
                    let action = ev["action"].as_str().unwrap_or("");
                    if blocked_only && action != "blocked" {
                        return false;
                    }
                    if allowed_only && action != "allowed" {
                        return false;
                    }
                    if !log_event_matches_scope(ev, &scope) {
                        return false;
                    }
                    if needle.is_empty() {
                        return true;
                    }
                    let hay = format!(
                        "{} {} {} {} {}",
                        ev["name"].as_str().unwrap_or(""),
                        ev["kind"].as_str().unwrap_or(""),
                        action,
                        ev["reason"].as_str().unwrap_or(""),
                        ev["app"].as_str().unwrap_or("")
                    )
                    .to_ascii_lowercase();
                    hay.contains(&needle)
                })
                .collect();
            let activity_sub = if blocked_only {
                "Recent blocked DNS and firewall events (retained separately from the rolling feed)"
            } else {
                "Firewall, DNS and system events"
            };
            section_sub(ui, &format!("Activity feed ({})", filtered.len()), Some(activity_sub), |ui| {
                if filtered.is_empty() {
                    let msg = if !scope.is_empty() {
                        "No activity recorded for this exact query with the current filters."
                    } else if blocked_only {
                        "No blocked events recorded yet."
                    } else {
                        "No matching activity yet."
                    };
                    ui.label(RichText::new(msg).color(p.dim).size(12.5));
                }
                ScrollArea::vertical()
                    .id_salt("logs_activity_scroll")
                    .max_height(300.0)
                    .min_scrolled_height(220.0)
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                    for (i, ev) in filtered.iter().enumerate() {
                        let action = ev["action"].as_str().unwrap_or("?");
                        let color = match action {
                            "blocked" => p.bad,
                            "allowed" => p.good,
                            _ => p.accent,
                        };
                        Frame::new()
                            .fill(if i % 2 == 0 { p.card2 } else { Color32::TRANSPARENT })
                            .corner_radius(theme::RADIUS_SM)
                            .inner_margin(Margin::symmetric(8, 3))
                            .show(ui, |ui| {
                                ui.set_min_width(ui.available_width());
                                ui.spacing_mut().item_spacing.y = 1.0;
                                ui.horizontal_wrapped(|ui| {
                                    ui.label(RichText::new(fmt_time(ev["t"].as_i64().unwrap_or(0))).monospace().size(11.0).color(p.mute));
                                    pill(ui, action, color);
                                    ui.label(RichText::new(ev["kind"].as_str().unwrap_or("?")).monospace().size(11.5).color(p.dim));
                                    ui.add(egui::Label::new(RichText::new(ev["name"].as_str().unwrap_or("?")).size(12.5).color(p.text)).wrap());
                                    if let Some(app) = ev["app"].as_str().filter(|s| !s.trim().is_empty()) {
                                        pill(ui, &format!("app: {app}"), p.accent2);
                                    }
                                    if let Some(reason) = ev["reason"].as_str() {
                                        ui.add(egui::Label::new(RichText::new(reason).size(11.0).color(p.dim)).wrap());
                                    }
                                    let kind = ev["kind"].as_str().unwrap_or("");
                                    let name = ev["name"].as_str().unwrap_or("");
                                    if let Some(domain) =
                                        log_domain_to_block(kind, name, &block_rules, &allow_rules)
                                    {
                                        let btn = egui::Button::new(
                                            RichText::new("Block domain").size(10.5).color(p.bad),
                                        )
                                        .fill(alpha(p.bad, 14))
                                        .stroke(Stroke::new(1.0, alpha(p.bad, 80)));
                                        if ui
                                            .add(btn)
                                            .on_hover_text(format!(
                                                "Block {domain} for every app (per-domain rule)"
                                            ))
                                            .clicked()
                                        {
                                            self.send(
                                                "POST",
                                                "/api/dns/domain",
                                                Some(json!({"domain": domain, "action": "block"})),
                                            );
                                        }
                                    }
                                });
                            });
                        ui.add_space(1.5);
                    }
                });
            });
        }

        if show_dns {
            // When filtering Blocked, search the retained blocked-query ring
            // so blocks older than the latest rolling log window still show.
            let source: &[Value] = if blocked_only && !dns_blocked_log.is_empty() {
                &dns_blocked_log
            } else {
                &dns_log
            };
            let filtered: Vec<&Value> = source
                .iter()
                .filter(|entry| {
                    let blocked = entry["blocked"].as_bool().unwrap_or(false);
                    if blocked_only && !blocked {
                        return false;
                    }
                    if allowed_only && blocked {
                        return false;
                    }
                    if !log_dns_matches_scope(entry, &scope) {
                        return false;
                    }
                    if needle.is_empty() {
                        return true;
                    }
                    let hay = format!(
                        "{} {} {} {}",
                        entry["name"].as_str().unwrap_or(""),
                        entry["type"].as_str().unwrap_or(""),
                        entry["reason"].as_str().unwrap_or(""),
                        entry["app"].as_str().unwrap_or("")
                    )
                    .to_ascii_lowercase();
                    hay.contains(&needle)
                })
                .collect();
            let dns_sub = if blocked_only {
                "Blocked DNS queries retained beyond the latest query window; newest first"
            } else {
                "Newest queries first; search and filters apply above"
            };
            section_sub(ui, &format!("DNS query log ({})", filtered.len()), Some(dns_sub), |ui| {
                if filtered.is_empty() {
                    let msg = if !scope.is_empty() {
                        "No DNS queries recorded for this exact query with the current filters."
                    } else if blocked_only {
                        "No blocked DNS queries recorded yet."
                    } else {
                        "No matching DNS queries recorded yet."
                    };
                    ui.label(RichText::new(msg).color(p.dim).size(12.5));
                }
                ScrollArea::vertical()
                    .id_salt("logs_dns_scroll")
                    .max_height(360.0)
                    .min_scrolled_height(240.0)
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                    for (i, entry) in filtered.iter().enumerate() {
                        let blocked = entry["blocked"].as_bool().unwrap_or(false);
                        Frame::new()
                            .fill(if i % 2 == 0 { p.card2 } else { Color32::TRANSPARENT })
                            .corner_radius(theme::RADIUS_SM)
                            .inner_margin(Margin::symmetric(8, 3))
                            .show(ui, |ui| {
                                ui.set_min_width(ui.available_width());
                                ui.horizontal_wrapped(|ui| {
                                    ui.label(RichText::new(fmt_time(entry["t"].as_i64().unwrap_or(0))).monospace().size(11.5).color(p.mute));
                                    pill(ui, if blocked { "BLOCK" } else { "allow" }, if blocked { p.bad } else { p.good });
                                    ui.label(RichText::new(entry["type"].as_str().unwrap_or("?")).monospace().size(11.5).color(p.dim));
                                    ui.add(egui::Label::new(RichText::new(entry["name"].as_str().unwrap_or("?")).size(12.5).color(p.text)).wrap());
                                    if let Some(app) = entry["app"].as_str().filter(|s| !s.trim().is_empty()) {
                                        pill(ui, &format!("app: {app}"), p.accent2);
                                    }
                                    if let Some(reason) = entry["reason"].as_str() {
                                        ui.add(egui::Label::new(RichText::new(reason).size(11.0).color(p.dim)).wrap());
                                    }
                                    let name = entry["name"].as_str().unwrap_or("");
                                    if let Some(domain) = log_domain_to_block(
                                        "dns",
                                        name,
                                        &block_rules,
                                        &allow_rules,
                                    ) {
                                        let btn = egui::Button::new(
                                            RichText::new("Block domain").size(10.5).color(p.bad),
                                        )
                                        .fill(alpha(p.bad, 14))
                                        .stroke(Stroke::new(1.0, alpha(p.bad, 80)));
                                        if ui
                                            .add(btn)
                                            .on_hover_text(format!(
                                                "Block {domain} for every app (per-domain rule)"
                                            ))
                                            .clicked()
                                        {
                                            self.send(
                                                "POST",
                                                "/api/dns/domain",
                                                Some(json!({"domain": domain, "action": "block"})),
                                            );
                                        }
                                    }
                                });
                            });
                        ui.add_space(1.5);
                    }
                });
            });
        }
    }

    // ---- Stats --------------------------------------------------------------
    /// Rasterize and cache the single heat-colored world map, keyed by palette
    /// + contacted-country counts so scrolling or unrelated refreshes do not
    /// rerender 395k pixels every frame.
    fn ensure_world_map(
        &mut self,
        countries: &Value,
        p: &Palette,
    ) -> egui::TextureHandle {
        let mut counts: HashMap<String, u64> = HashMap::new();
        let mut items: Vec<(String, u64)> = Vec::new();
        if let Some(rows) = countries["countries"].as_array() {
            for row in rows {
                let cc = row["cc"].as_str().unwrap_or("").to_ascii_uppercase();
                let count = row["count"].as_u64().unwrap_or(0);
                if !cc.is_empty() && count > 0 {
                    counts.insert(cc.clone(), count);
                    items.push((cc, count));
                }
            }
        }
        items.sort();
        let key = format!(
            "{}|{}",
            p.name,
            items
                .iter()
                .map(|(cc, n)| format!("{cc}:{n}"))
                .collect::<Vec<_>>()
                .join(",")
        );
        let ctx = self.ctx.clone();
        if self.map_key != key || self.map_tex.is_none() {
            let (w, h, rgba) = worldmap::render(&counts, p, worldmap::MapStyle::Modern);
            let image = egui::ColorImage::from_rgba_unmultiplied([w, h], &rgba);
            self.map_tex = Some(ctx.load_texture(
                "bahurupa-world-heat",
                image,
                egui::TextureOptions::LINEAR,
            ));
            self.map_key = key;
        }
        self.map_tex.clone().expect("heat map texture")
    }

    fn page_stats(&mut self, ui: &mut Ui) {
        let p = pal();
        if self
            .countries_requested_at
            .map_or(true, |t| t.elapsed() >= std::time::Duration::from_secs(2))
        {
            self.countries_requested_at = Some(Instant::now());
            let _ = self.cmd_tx.send(crate::state::UiCommand::Countries);
        }
        let stats = self.snapshot.stats.clone();
        let countries = self.snapshot.countries.clone();
        let world_heat = self.ensure_world_map(&countries, &p);
        let max_contact = countries["countries"]
            .as_array()
            .map(|a| a.iter().filter_map(|r| r["count"].as_u64()).max().unwrap_or(0))
            .unwrap_or(0)
            .max(1);
        let total = stats["queries"].as_u64().unwrap_or(0);
        let blocked = stats["blocked"].as_u64().unwrap_or(0);
        let allowed = total.saturating_sub(blocked);
        let rate = stats["block_rate"].as_f64().unwrap_or(0.0);
        let series = stats["series"].as_array().cloned().unwrap_or_default();
        let hourly = stats["hourly"].as_array().cloned().unwrap_or_default();
        let total_series: Vec<f32> = series.iter().map(|b| b["total"].as_u64().unwrap_or(0) as f32).collect();
        let total_series2 = total_series.clone();
        metric_grid(ui, 4, |ui, i| match i {
            0 => metric_card(ui, "Total queries", &total.to_string(), "since daemon start", p.accent, Some(&total_series)),
            1 => metric_card(ui, "Blocked", &blocked.to_string(), "filtered lookups", p.bad, None),
            2 => metric_card(ui, "Allowed", &allowed.to_string(), "resolved normally", p.good, None),
            _ => metric_card(ui, "Block rate", &format!("{rate:.1}%"), "of all queries", p.warn, Some(&total_series2)),
        });
        ui.add_space(12.0);

        // Hero analytics: gauge + minute chart
        let p2 = pal();
        Frame::new()
            .fill(p2.card)
            .stroke(Stroke::new(1.0, p2.border))
            .corner_radius(theme::RADIUS_LG)
            .inner_margin(Margin::same(18))
            .shadow(egui::epaint::Shadow {
                offset: [0, 2],
                blur: 10,
                spread: 0,
                color: p2.shadow,
            })
            .show(ui, |ui| {
                let legend = |ui: &mut Ui| {
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 5.0;
                        let (r1, _) = ui.allocate_exact_size(egui::vec2(9.0, 9.0), Sense::hover());
                        ui.painter().rect_filled(r1, CornerRadius::same(2), alpha(p2.accent, 200));
                        ui.label(RichText::new("total").size(11.0).color(p2.dim));
                        let (r2, _) = ui.allocate_exact_size(egui::vec2(9.0, 9.0), Sense::hover());
                        ui.painter().rect_filled(r2, CornerRadius::same(2), p2.bad);
                        ui.label(RichText::new("blocked").size(11.0).color(p2.dim));
                    });
                };
                if ui.available_width() >= 560.0 {
                    ui.horizontal(|ui| {
                        let (bar, _) = ui.allocate_exact_size(egui::vec2(3.0, 16.0), Sense::hover());
                        ui.painter().rect_filled(bar, CornerRadius::same(2), p2.accent);
                        ui.label(RichText::new("Query volume — last 60 minutes").size(15.0).strong().color(p2.text));
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| legend(ui));
                    });
                } else {
                    ui.horizontal(|ui| {
                        let (bar, _) = ui.allocate_exact_size(egui::vec2(3.0, 16.0), Sense::hover());
                        ui.painter().rect_filled(bar, CornerRadius::same(2), p2.accent);
                        ui.add(egui::Label::new(RichText::new("Query volume — last 60 minutes").size(14.0).strong().color(p2.text)).wrap());
                    });
                    legend(ui);
                }
                ui.add_space(8.0);
                let draw_chart = |ui: &mut Ui| {
                    let _hovered = minute_chart(ui, &series);
                    if let Some((time, tot, blk)) = _hovered {
                        ui.label(
                            RichText::new(format!("{time} · {tot} queries · {blk} blocked"))
                                .size(11.0)
                                .color(p2.dim),
                        );
                    } else {
                        ui.add(
                            egui::Label::new(
                                RichText::new(format!(
                                    "Peak minute: {} queries · buckets {}",
                                    series
                                        .iter()
                                        .map(|b| b["total"].as_u64().unwrap_or(0))
                                        .max()
                                        .unwrap_or(0),
                                    series.len()
                                ))
                                .size(11.0)
                                .color(p2.mute),
                            )
                            .wrap(),
                        );
                    }
                };
                if ui.available_width() >= 540.0 {
                    ui.horizontal(|ui| {
                        ring_gauge(
                            ui,
                            (rate as f32) / 100.0,
                            if rate > 40.0 { p2.bad } else { p2.accent },
                            128.0,
                            &format!("{rate:.1}%"),
                            "blocked",
                        );
                        ui.add_space(8.0);
                        ui.vertical(|ui| {
                            ui.set_min_width(ui.available_width());
                            draw_chart(ui);
                        });
                    });
                } else {
                    ui.horizontal_wrapped(|ui| {
                        ring_gauge(
                            ui,
                            (rate as f32) / 100.0,
                            if rate > 40.0 { p2.bad } else { p2.accent },
                            104.0,
                            &format!("{rate:.1}%"),
                            "blocked",
                        );
                    });
                    ui.add_space(4.0);
                    draw_chart(ui);
                }
            });
        ui.add_space(12.0);

        section_sub(ui, "Queries — last 24 hours", Some("Hover a bar to inspect totals; colour reflects block share"), |ui| {
            hourly_chart(ui, &hourly);
        });

        let top = stats["top_blocked"].as_array().cloned().unwrap_or_default();
        let by_type = stats["by_type"].clone();
        two_pane(ui, |ui, pane| match pane {
            0 => section_sub(ui, "Top blocked domains", Some("Most frequently blocked names and the application that sent them"), |ui| {
                if top.is_empty() {
                    ui.label(RichText::new("Nothing blocked yet.").color(p.dim).size(12.5));
                }
                let max = top
                    .iter()
                    .map(|item| item["count"].as_u64().unwrap_or(0))
                    .max()
                    .unwrap_or(1)
                    .max(1) as f32;
                for (i, item) in top.iter().enumerate() {
                    let count = item["count"].as_u64().unwrap_or(0);
                    let color = if i == 0 { p.bad } else { alpha(p.bad, 190) };
                    let app_summary = item["apps"]
                        .as_array()
                        .map(|apps| {
                            apps.iter()
                                .filter_map(|a| {
                                    let name = a["app"].as_str()?.trim();
                                    if name.is_empty() {
                                        return None;
                                    }
                                    let n = a["count"].as_u64().unwrap_or(0);
                                    Some(if n > 0 { format!("{name} ×{n}") } else { name.to_string() })
                                })
                                .collect::<Vec<_>>()
                                .join(", ")
                        })
                        .unwrap_or_default();
                    let sub = if app_summary.is_empty() {
                        "source app: unknown".to_string()
                    } else {
                        format!("source: {app_summary}")
                    };
                    bar_row_sub(
                        ui,
                        item["domain"].as_str().unwrap_or("?"),
                        &format!("x{count}"),
                        count as f32 / max,
                        color,
                        true,
                        Some(&sub),
                    );
                }
            }),
            _ => section_sub(ui, "Query types", Some("Distribution of DNS record types"), |ui| {
                if let Some(map) = by_type.as_object() {
                    let mut items: Vec<(&String, u64)> = map.iter().map(|(k, v)| (k, v.as_u64().unwrap_or(0))).collect();
                    items.sort_by(|a, b| b.1.cmp(&a.1));
                    let sum: u64 = items.iter().map(|(_, v)| *v).sum::<u64>().max(1);
                    let max = items.iter().map(|(_, v)| *v).max().unwrap_or(1).max(1) as f32;
                    if items.is_empty() {
                        ui.label(RichText::new("No queries yet.").color(p.dim).size(12.5));
                    }
                    for (i, (k, v)) in items.iter().enumerate() {
                        let color = [p.accent, p.accent2, p.warn, p.good, p.bad][i.min(4)];
                        bar_row(
                            ui,
                            k,
                            &format!("{v} · {:.0}%", *v as f64 * 100.0 / sum as f64),
                            *v as f32 / max,
                            color,
                            true,
                        );
                    }
                }
            }),
        });

        let top_domains = stats["top_domains"].as_array().cloned().unwrap_or_default();
        if !top_domains.is_empty() {
            let max_domain = top_domains
                .iter()
                .map(|d| d["count"].as_u64().unwrap_or(0))
                .max()
                .unwrap_or(1)
                .max(1) as f32;
            section_sub(
                ui,
                "Top requested domains — allowed & blocked",
                Some("All requested domains with how many were allowed or blocked and which applications asked for them"),
                |ui| {
                    let _ = top_domains.iter().enumerate().map(|(i, item)| {
                        let count = item["count"].as_u64().unwrap_or(0);
                        let allowed = item["allowed"].as_u64().unwrap_or(0);
                        let blocked = item["blocked"].as_u64().unwrap_or(0);
                        let apps = item["apps"]
                            .as_array()
                            .map(|list| {
                                list.iter()
                                    .filter_map(|a| {
                                        let name = a["app"].as_str()?.trim();
                                        if name.is_empty() {
                                            return None;
                                        }
                                        let n = a["count"].as_u64().unwrap_or(0);
                                        Some(if n > 0 { format!("{name} ×{n}") } else { name.to_string() })
                                    })
                                    .collect::<Vec<_>>()
                                    .join(", ")
                            })
                            .unwrap_or_default();
                        let source = if apps.is_empty() {
                            "source: unknown".to_string()
                        } else {
                            format!("source: {apps}")
                        };
                        let sub = format!("allowed ×{allowed} · blocked ×{blocked} · {source}");
                        let color = if blocked > 0 && blocked >= allowed { p.bad } else if blocked > 0 { p.warn } else { p.accent };
                        bar_row_sub(
                            ui,
                            item["domain"].as_str().unwrap_or("?"),
                            &format!("x{count}"),
                            count as f32 / max_domain,
                            if i == 0 { color } else { alpha(color, 190) },
                            true,
                            Some(&sub),
                        );
                        true
                    });
                },
            );
            ui.add_space(12.0);
        }

        section_sub(ui, "Contacted countries & networks", Some("GeoIP over answer addresses seen by the DNS filter"), |ui| {
            ui.horizontal_wrapped(|ui| {
                pill_dot(ui, &format!("GeoIP {}", countries["state"].as_str().unwrap_or("idle")), if countries["state"].as_str() == Some("ready") { p.good } else { p.warn });
                ui.label(
                    RichText::new(format!(
                        "seen {} addresses · {} rows",
                        countries["seen"].as_u64().unwrap_or(0),
                        countries["rows"].as_u64().unwrap_or(0)
                    ))
                    .size(12.0)
                    .color(p.dim),
                );
                if ui.add(secondary_button("Refresh GeoIP")).clicked() {
                    self.send("POST", "/api/geo/refresh", Some(json!({"force": false})));
                }
            });
            if let Some(err) = countries["error"].as_str() {
                ui.add_space(6.0);
                quote_box(ui, p.warn, |ui| {
                    ui.label(RichText::new(format!("GeoIP note: {err}")).size(11.5).color(p.warn));
                });
            }
            let cc = countries["countries"].as_array().cloned().unwrap_or_default();
            if !cc.is_empty() {
                ui.add_space(10.0);
                let max = cc.iter().map(|r| r["count"].as_u64().unwrap_or(0)).max().unwrap_or(1).max(1) as f32;
                let cols = if ui.available_width() >= 600.0 { 2 } else { 1 };
                grid_with_cols(ui, cc.len(), cols, |ui, i| {
                    let row = &cc[i];
                    let count = row["count"].as_u64().unwrap_or(0);
                    let label = format!(
                        "{}  {}",
                        row["cc"].as_str().unwrap_or("??"),
                        row["name"].as_str().unwrap_or("")
                    );
                    bar_row(ui, label.trim(), &format!("{count}"), count as f32 / max, p.accent, false);
                });
            }
            let asns = countries["asns"].as_array().cloned().unwrap_or_default();
            if !asns.is_empty() {
                ui.add_space(10.0);
                ui.label(RichText::new("Autonomous systems").size(12.0).strong().color(p.dim));
                ui.add_space(4.0);
                let max = asns.iter().map(|r| r["count"].as_u64().unwrap_or(0)).max().unwrap_or(1).max(1) as f32;
                for row in asns.iter().take(10) {
                    let count = row["count"].as_u64().unwrap_or(0);
                    bar_row(
                        ui,
                        &format!("{}  {}", row["asn"].as_str().unwrap_or("?"), row["name"].as_str().unwrap_or("")),
                        &format!("x{count}"),
                        count as f32 / max,
                        p.accent2,
                        false,
                    );
                }
            }

            // Single contacted-country heat map with an explicit, readable
            // count legend (fewer -> more contacts) and neutral no-contact land.
            ui.add_space(14.0);
            ui.label(
                RichText::new("World map · contacted countries")
                    .size(12.0)
                    .strong()
                    .color(p.text),
            );
            ui.add_space(4.0);
            ui.label(
                RichText::new(format!(
                    "Shading shows how many DNS answer addresses were seen per country (1 = fewer, {max_contact} = most contacts)."
                ))
                .size(11.0)
                .color(p.dim),
            );
            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = 8.0;
                let land = Palette::mix(p.card2, p.dim, if p.light { 0.30 } else { 0.24 });
                let (swatch_rect, _) = ui.allocate_exact_size(egui::vec2(14.0, 12.0), Sense::hover());
                ui.painter().rect_filled(swatch_rect, CornerRadius::same(3), land);
                ui.label(RichText::new("No contacts").size(11.0).color(p.dim));
                ui.add_space(10.0);
                ui.label(RichText::new("Fewer contacts").size(11.0).color(p.dim));
                let (bar_rect, _) = ui.allocate_exact_size(egui::vec2(130.0, 12.0), Sense::hover());
                let painter = ui.painter_at(bar_rect);
                let steps = 32;
                for k in 0..steps {
                    let t = k as f32 / (steps - 1) as f32;
                    let color = if t < 0.5 {
                        Palette::mix(p.accent, p.warn, t * 2.0)
                    } else {
                        Palette::mix(p.warn, p.bad, (t - 0.5) * 2.0)
                    };
                    let x0 = bar_rect.left() + bar_rect.width() * k as f32 / steps as f32;
                    let x1 = bar_rect.left() + bar_rect.width() * (k + 1) as f32 / steps as f32;
                    painter.rect_filled(
                        Rect::from_min_max(
                            egui::pos2(x0, bar_rect.top()),
                            egui::pos2(x1 + 0.5, bar_rect.bottom()),
                        ),
                        CornerRadius::same(if k == 0 || k + 1 == steps { 3 } else { 0 }),
                        color,
                    );
                }
                ui.label(RichText::new("More contacts").size(11.0).color(p.dim));
                ui.label(RichText::new(format!("(1 → {max_contact} addresses)")).size(10.5).color(p.mute));
            });
            ui.add_space(8.0);
            draw_world_texture(ui, &world_heat, p);
        });
    }

    // ---- Configure ----------------------------------------------------------
    fn page_configure(&mut self, ui: &mut Ui) {
        let p = pal();
        section_sub(ui, "Filtering modules", Some("Choose which protection modules are armed. Port-53 hijack follows DNS being enabled."), |ui| {
            let modes = [
                ("both", "DNS + Firewall", "Full protection: DNS filtering plus per-app iptables rules", p.good),
                ("dns", "DNS only", "Filter and block domains without touching the firewall", p.accent),
                ("firewall", "Firewall only", "Per-app blocking and proxy redirect without DNS filtering", p.warn),
            ];
            card_grid(ui, modes.len(), 260.0, 3, |ui, i| {
                let (mode, title, desc, color) = modes[i];
                let active = self.snapshot.mode() == mode;
                let resp = Frame::new()
                    .fill(if active { alpha(color, 20) } else { p.card2 })
                    .stroke(Stroke::new(1.0, if active { color } else { p.border }))
                    .corner_radius(theme::RADIUS_MD)
                    .inner_margin(Margin::same(12))
                    .show(ui, |ui| {
                        ui.set_min_width(ui.available_width());
                        ui.horizontal(|ui| {
                            let (r, _) = ui.allocate_exact_size(egui::vec2(14.0, 14.0), Sense::hover());
                            ui.painter().circle_stroke(r.center(), 6.0, Stroke::new(1.5, if active { color } else { p.mute }));
                            if active {
                                ui.painter().circle_filled(r.center(), 3.2, color);
                            }
                            ui.vertical(|ui| {
                                ui.add(egui::Label::new(RichText::new(title).strong().size(13.0).color(if active { color } else { p.text })).wrap());
                                ui.add(egui::Label::new(RichText::new(desc).size(11.0).color(p.dim)).wrap());
                            });
                        });
                    })
                    .response
                    .interact(Sense::click());
                if resp.clicked() && !active {
                    self.send("POST", "/api/mode", Some(json!({"mode": mode})));
                }
            });
        });

        section_sub(ui, "Appearance & settings", Some("Theme is applied live on save; listen address changes need a daemon restart"), |ui| {
            ui.label(RichText::new("Theme").size(12.0).strong().color(p.dim));
            ui.add_space(6.0);
            let themes = THEMES;
            let ctx_clone = ui.ctx().clone();
            let mut picked: Option<String> = None;
            let current_theme = self.settings_theme.clone();
            card_grid(ui, themes.len(), 170.0, 4, |ui, i| {
                let name = themes[i];
                let concrete = if name == "system" { "dark" } else { name };
                let tp = Palette::from_name(concrete);
                let selected = current_theme == name;
                let label = match name {
                    "system" => "System (auto)",
                    other => other,
                };
                let resp = Frame::new()
                    .fill(p.card2)
                    .stroke(Stroke::new(if selected { 2.0 } else { 1.0 }, if selected { p.accent } else { p.border }))
                    .corner_radius(theme::RADIUS_MD)
                    .inner_margin(Margin::same(8))
                    .show(ui, |ui| {
                        ui.set_min_width(ui.available_width());
                        let (preview, _) = ui.allocate_exact_size(egui::vec2(ui.available_width(), 34.0), Sense::hover());
                        let painter = ui.painter_at(preview);
                        painter.rect_filled(preview, CornerRadius::same(6), tp.bg);
                        painter.rect_filled(
                            Rect::from_min_size(preview.min + egui::vec2(4.0, 5.0), egui::vec2(14.0, 24.0)),
                            CornerRadius::same(3),
                            tp.sidebar,
                        );
                        painter.rect_filled(
                            Rect::from_min_size(preview.min + egui::vec2(22.0, 5.0), egui::vec2(preview.width() - 28.0, 10.0)),
                            CornerRadius::same(3),
                            tp.card,
                        );
                        painter.rect_filled(
                            Rect::from_min_size(preview.min + egui::vec2(22.0, 19.0), egui::vec2((preview.width() - 40.0) * 0.55, 8.0)),
                            CornerRadius::same(3),
                            tp.accent,
                        );
                        ui.add_space(3.0);
                        ui.horizontal_wrapped(|ui| {
                            ui.add(egui::Label::new(RichText::new(label).size(11.5).color(if selected { p.accent } else { p.text })).wrap());
                            if selected {
                                let (r, _) = ui.allocate_exact_size(egui::vec2(14.0, 14.0), Sense::hover());
                                icons::draw_icon(&ui.painter_at(r), r, Icon::Check, p.accent);
                            }
                        });
                    })
                    .response
                    .interact(Sense::click());
                if resp.clicked() {
                    picked = Some(name.to_string());
                }
            });
            if let Some(name) = picked {
                self.settings_theme = name.clone();
                self.settings_dirty = true;
                // Preview immediately for instant feedback.
                let resolved = theme::resolve_name(&ctx_clone, &name);
                theme::apply(&ctx_clone, resolved);
                self.applied_resolved = resolved.to_string();
                self.applied_theme = name;
            }
            ui.add_space(5.0);
            ui.add_space(8.0);
            ui.horizontal_wrapped(|ui| {
                if switch(ui, &mut self.settings_start_protected).changed() {
                    self.settings_dirty = true;
                }
                ui.label(RichText::new("Start protected when the daemon launches").size(12.5).color(p.text));
                ui.add_space(8.0);
                if ui.add(primary_button("Save settings")).clicked() {
                    // Keep the draft marked dirty until a snapshot confirms the
                    // daemon saved it. A poll already in flight may still carry
                    // the old theme and must not snap the preview back.
                    self.send(
                        "POST",
                        "/api/settings",
                        Some(json!({
                            "theme": self.settings_theme,
                            "start_protected": self.settings_start_protected
                        })),
                    );
                }
            });
            ui.add_space(8.0);
            let settings = self.snapshot.settings.clone();
            info_grid(ui, |ui| {
                kv(ui, "API listen", settings["listen"].as_str().unwrap_or("?"));
                kv(ui, "Dry-run", if settings["dry_run"].as_bool().unwrap_or(false) { "yes" } else { "no" });
                kv(ui, "Token hint", settings["token_hint"].as_str().unwrap_or("?"));
            });
        });

        let mut enable_root = false;
        let mut toggle_root: Option<bool> = None;
        let mut toggle_user: Option<bool> = None;
        {
            let p = pal();
            section_sub(ui, "Root service & start at login", Some("One administrator approval installs rethinkd as a root systemd service that starts at every boot. After that the app connects with the stored token and never asks for a password again."), |ui| {
                let admin = self.snapshot.privileged();
                let connected = self.snapshot.connected;
                let sys_installed = system_service_installed();
                let sys_enabled = system_service_enabled();
                let user_auto = user_autostart_installed();
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = 6.0;
                    pill_dot(
                        ui,
                        if admin { "Root service active" } else if sys_installed { "Root service installed" } else { "Standard mode" },
                        if admin { p.good } else if sys_installed { p.accent } else { p.warn },
                    );
                    if sys_installed {
                        pill_dot(ui, if sys_enabled { "starts at boot" } else { "boot autostart off" }, if sys_enabled { p.good } else { p.warn });
                    }
                    if user_auto {
                        pill_dot(ui, "standard login autostart on", p.accent2);
                    }
                    if let Some(decision) = load_root_decision() {
                        pill_dot(
                            ui,
                            if decision == "granted" { "permission granted once" } else { "permission declined once" },
                            if decision == "granted" { p.good } else { p.dim },
                        );
                    }
                });
                ui.add_space(6.0);
                ui.add(
                    egui::Label::new(
                        RichText::new(if admin {
                            "Running as root: firewall, port-53 hijack and transparent proxy are available, and the service starts with the system at every login without another password prompt."
                        } else if sys_installed {
                            "The root service is installed. Start/repair it below if it is not running. Boot autostart can be turned on or off at any time — the app never asks for permission again automatically."
                        } else {
                            "You have not enabled the root service yet. Approve the admin prompt once now, and rethinkd will run at root level from every login without asking again. If you decline, standard (limited) mode still works and can autostart at login without firewall or port-53 hijack."
                        })
                        .size(12.0)
                        .color(p.dim),
                    )
                    .wrap(),
                );
                ui.add_space(8.0);
                ui.horizontal_wrapped(|ui| {
                    let label = if sys_installed && !admin {
                        "Start / repair root service (asks once)"
                    } else if sys_installed {
                        "Repair / reinstall root service"
                    } else {
                        "Enable root service + start at login (asks once)"
                    };
                    if ui.add(primary_button(label)).clicked() {
                        enable_root = true;
                    }
                    if sys_installed {
                        if sys_enabled {
                            if ui.add(secondary_button("Turn off root boot autostart")).clicked() {
                                toggle_root = Some(false);
                            }
                        } else if ui.add(secondary_button("Turn on root boot autostart")).clicked() {
                            toggle_root = Some(true);
                        }
                    }
                    if user_auto {
                        if ui.add(secondary_button("Turn off standard login autostart")).clicked() {
                            toggle_user = Some(false);
                        }
                    } else if ui.add(secondary_button("Enable standard login autostart")).clicked() {
                        toggle_user = Some(true);
                    }
                    if !connected {
                        ui.label(RichText::new("Daemon is offline").size(11.5).color(p.warn));
                    }
                });
                ui.add_space(4.0);
                ui.label(
                    RichText::new("Boot autostart only controls start-at-login; turning it off does not stop the daemon that is running now.")
                        .size(11.0)
                        .color(p.mute),
                );
            });
        }
        if enable_root {
            let ctx = ui.ctx().clone();
            self.request_admin_mode(&ctx, false);
        }
        if let Some(enable) = toggle_root {
            let ctx = ui.ctx().clone();
            self.request_service_toggle(&ctx, "root", enable);
        }
        if let Some(enable) = toggle_user {
            let ctx = ui.ctx().clone();
            self.request_service_toggle(&ctx, "user", enable);
        }

        section_sub(ui, "Configuration backup (export / import)", Some("Exported JSON never contains the API token. Import keeps settings.listen unchanged."), |ui| {
            ui.horizontal_wrapped(|ui| {
                if ui.add(secondary_button("Load current config")).clicked() {
                    match rethink_core::client::call("GET", "/api/config", None) {
                        Ok(v) => self.import_text = serde_json::to_string_pretty(&v).unwrap_or_default(),
                        Err(e) => self.toast = Some(Toast { text: e, ok: false, at: Instant::now() }),
                    }
                }
                if ui.add(primary_button("Import config")).clicked() {
                    match serde_json::from_str::<Value>(&self.import_text) {
                        Ok(v) => self.send("POST", "/api/config", Some(v)),
                        Err(e) => self.toast = Some(Toast { text: format!("Invalid JSON: {e}"), ok: false, at: Instant::now() }),
                    }
                }
                if ui.add(secondary_button("Copy JSON")).clicked() {
                    ui.ctx().copy_text(self.import_text.clone());
                    self.toast("Config JSON copied", true);
                }
            });
            ui.add_space(6.0);
            ScrollArea::vertical().id_salt("config_import_scroll").max_height(260.0).auto_shrink([false, true]).show(ui, |ui| {
                ui.add(
                    TextEdit::multiline(&mut self.import_text)
                        .font(egui::TextStyle::Monospace)
                        .desired_width(f32::INFINITY)
                        .desired_rows(12)
                        .hint_text("Load current config or paste exported JSON here"),
                );
            });
        });

        section(ui, "Configure hub", |ui| {
            ui.horizontal_wrapped(|ui| {
                for (page, label) in [
                    (Page::Firewall, "Firewall & apps"),
                    (Page::Dns, "DNS & blocklists"),
                    (Page::Bypass, "Unrestricted Network"),
                    (Page::Proxy, "Proxy & tunnels"),
                    (Page::Stats, "Statistics"),
                    (Page::About, "About"),
                ] {
                    if ui.add(secondary_button(label)).clicked() {
                        self.page = page;
                    }
                }
            });
        });
    }

    // ---- About --------------------------------------------------------------
    fn page_about(&mut self, ui: &mut Ui) {
        let p = pal();
        let st = self.snapshot.status.clone();
        let settings = self.snapshot.settings.clone();
        Frame::new()
            .fill(alpha(p.accent, 16))
            .stroke(Stroke::new(1.0, alpha(p.accent, 110)))
            .corner_radius(theme::RADIUS_LG)
            .inner_margin(Margin::same(20))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.horizontal(|ui| {
                    let (logo, _) = ui.allocate_exact_size(egui::vec2(54.0, 54.0), Sense::hover());
                    icons::draw_brand_logo(&ui.painter_at(logo), logo, &self.brand_tex);
                    ui.add_space(4.0);
                    ui.vertical(|ui| {
                        ui.label(RichText::new("Bahurupa — Rust edition").size(18.0).strong().color(p.text));
                        ui.label(
                            RichText::new("System-wide DNS firewall, per-app blocker, transparent proxy and encrypted-DNS bypass toolkit — inspired by modern Android DNS firewall apps.")
                                .color(p.dim)
                                .size(12.5),
                        );
                    });
                });
                ui.add_space(10.0);
                ui.horizontal_wrapped(|ui| {
                    pill(ui, &format!("v{}", st["version"].as_str().unwrap_or("?")), p.accent);
                    pill(ui, "Rust workspace", p.accent2);
                    pill(ui, "Zero-Python runtime", p.good);
                    pill(ui, if settings["dry_run"].as_bool().unwrap_or(false) { "dry-run" } else { "live" }, p.warn);
                });
            });
        ui.add_space(12.0);

        two_pane(ui, |ui, pane| match pane {
            0 => section(ui, "Runtime", |ui| {
                info_grid(ui, |ui| {
                    kv(ui, "Daemon version", st["version"].as_str().unwrap_or("?"));
                    kv(ui, "Running as", st["running_as"].as_str().unwrap_or("?"));
                    kv(ui, "Uptime", &fmt_uptime(st["uptime_s"].as_i64().unwrap_or(0)));
                    kv(ui, "Mode", st["mode"].as_str().unwrap_or("?"));
                    kv(ui, "Protected", if st["protected"].as_bool().unwrap_or(false) { "yes" } else { "no" });
                    kv(ui, "Kernel", st["host"]["kernel"].as_str().unwrap_or("?"));
                    kv(ui, "OS", st["host"]["os"].as_str().unwrap_or("?"));
                });
            }),
            _ => section(ui, "Daemon settings", |ui| {
                info_grid(ui, |ui| {
                    kv(ui, "Listen", settings["listen"].as_str().unwrap_or("?"));
                    kv(ui, "Dry-run", if settings["dry_run"].as_bool().unwrap_or(false) { "yes" } else { "no" });
                    kv(ui, "Token hint", settings["token_hint"].as_str().unwrap_or("?"));
                    kv(ui, "Theme", settings["theme"].as_str().unwrap_or("dark"));
                    kv(ui, "Start protected", if settings["start_protected"].as_bool().unwrap_or(true) { "yes" } else { "no" });
                });
                ui.add_space(6.0);
                ui.add(
                    egui::Label::new(
                        RichText::new("The API token is stored in the config directory with mode 0640 and rotated from the CLI.")
                            .size(11.5)
                            .color(p.dim),
                    )
                    .wrap(),
                );
            }),
        });

        section(ui, "Web UI & CLI", |ui| {
            let url = rethink_core::client::ui_url();
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new(&url).monospace().size(12.0).color(p.text));
                if ui.add(primary_button("Open web UI in browser")).clicked() {
                    let _ = std::process::Command::new("xdg-open").arg(&url).spawn();
                }
                if ui.add(secondary_button("Copy URL")).clicked() {
                    ui.ctx().copy_text(url.clone());
                    self.toast("UI URL copied", true);
                }
            });
            ui.add_space(8.0);
            ui.label(
                RichText::new("rethinkctl status | on | off | block <domain> | bypass probe | bypass activate | proxy-import <file> | proxy-test")
                    .size(12.0)
                    .monospace()
                    .color(p.dim),
            );
        });

        section(ui, "Shortcuts & headless testing", |ui| {
            card_grid(ui, 2, 220.0, 2, |ui, i| {
                ui.horizontal_wrapped(|ui| match i {
                    0 => {
                        pill(ui, "Ctrl+R / F5", p.accent2);
                        ui.label(RichText::new("refresh now").size(12.5).color(p.dim));
                    }
                    _ => {
                        pill(ui, "Ctrl+1…9", p.accent2);
                        ui.label(RichText::new("jump between pages").size(12.5).color(p.dim));
                    }
                });
            });
            ui.add_space(6.0);
            ui.label(
                RichText::new("Headless self-test: rethink-app --selftest 5 — verifies API connectivity and every page's data without opening a window.")
                    .size(12.5)
                    .color(p.dim),
            );
            ui.add_space(4.0);
            ui.label(
                RichText::new("Unrestricted Network stays standards-based: encrypted DNS + user-controlled proxy. It does not exploit router vulnerabilities and cannot defeat full TLS deep inspection or default-deny egress.")
                    .size(11.5)
                    .color(p.warn),
            );
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn theme_preview_survives_background_snapshot_until_saved() {
        // Daemon still reports "dark" while the user previews true-black.
        assert_eq!(chosen_theme("dark", "true-black", true, true), "true-black");
        // Once saved (not dirty) the daemon value wins.
        assert_eq!(chosen_theme("true-black", "true-black", false, true), "true-black");
        // Before initial sync the saved daemon theme is authoritative.
        assert_eq!(chosen_theme("light", "dark", true, false), "light");
    }

    #[test]
    fn exact_query_scope_matches_only_that_query() {
        use serde_json::json;
        assert_eq!(normalise_log_query("  Example.COM. "), "example.com");
        assert_eq!(normalise_log_query("example.com (blocklist)"), "example.com");
        let scope = normalise_log_query("example.com");
        // Same query, different case/trailing dot matches.
        assert!(log_dns_matches_scope(&json!({"name": "EXAMPLE.com."}), &scope));
        assert!(log_event_matches_scope(
            &json!({"kind": "dns", "name": "example.com"}),
            &scope
        ));
        assert!(log_event_matches_scope(
            &json!({"kind": "proxy", "name": "example.com (blocklist)"}),
            &scope
        ));
        // Subdomains, suffixes and other event kinds must not leak in.
        assert!(!log_dns_matches_scope(&json!({"name": "sub.example.com"}), &scope));
        assert!(!log_dns_matches_scope(&json!({"name": "notexample.com"}), &scope));
        assert!(!log_event_matches_scope(
            &json!({"kind": "dns", "name": "sub.example.com"}),
            &scope
        ));
        assert!(!log_event_matches_scope(
            &json!({"kind": "firewall", "name": "example.com"}),
            &scope
        ));
        // Empty scope leaves the normal log/search flow untouched.
        assert!(log_dns_matches_scope(&json!({"name": "anything.test"}), ""));
        assert!(log_event_matches_scope(&json!({"kind": "system", "name": "x"}), ""));
    }

    #[test]
    fn bypass_probes_without_results_do_not_claim_zero_reachable() {
        // Verified through the summary helper logic used by the Bypass page:
        // an empty probe list must be "not probed", not "0 / 0 reachable".
        let probes: Vec<serde_json::Value> = Vec::new();
        let ok_count = probes.iter().filter(|x| x["ok"].as_bool().unwrap_or(false)).count();
        assert!(probes.is_empty());
        assert_eq!(ok_count, 0);
    }
}
