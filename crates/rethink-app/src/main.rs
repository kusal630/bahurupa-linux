//! rethink-app — native egui/eframe desktop UI for rethinkd (Rust edition).

mod app;
mod icons;
mod state;
mod theme;

use app::RethinkApp;
use state::run_selftest;

fn usage() {
    println!(
        "rethink-app — Rethink Root native desktop app\n\n\
         USAGE:\n    rethink-app [--page NAME] [--size WxH] [--selftest [SECONDS]] [--ui] [--version] [--help]\n\n\
         OPTIONS:\n    --page NAME      Open on home|firewall|dns|bypass|proxy|logs|stats|configure|about
    --size WxH       Initial window size (default 1180x800; adapts to tiling)\n    --selftest [N]   Run headless against the running daemon, print a report and exit\n    --ui             Print (and open) the web UI URL\n    --version        Print version and exit"
    );
}

fn main() -> eframe::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut selftest: Option<u64> = None;
    let mut open_ui = false;
    let mut page = std::env::var("RETHINK_APP_PAGE").unwrap_or_else(|_| "home".into());
    let mut size = [1180.0f32, 800.0];
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--selftest" => {
                let mut secs = 5u64;
                if let Some(next) = args.get(i + 1) {
                    if let Ok(v) = next.parse::<u64>() {
                        secs = v;
                        i += 1;
                    }
                }
                selftest = Some(secs);
            }
            arg if arg.starts_with("--selftest=") => {
                let v = arg.trim_start_matches("--selftest=").parse::<u64>().unwrap_or(5);
                selftest = Some(if v == 0 { 5 } else { v });
            }
            "--page" => {
                i += 1;
                page = args.get(i).cloned().ok_or_else(|| {
                    eprintln!("rethink-app: --page needs a page name");
                    std::process::exit(2);
                }).unwrap_or_default();
            }
            arg if arg.starts_with("--page=") => {
                page = arg.trim_start_matches("--page=").to_string();
            }
            "--size" => {
                i += 1;
                let spec = args.get(i).cloned().unwrap_or_default();
                let mut parts = spec.split(['x', 'X']);
                if let (Some(w), Some(h)) = (parts.next(), parts.next()) {
                    if let (Ok(w), Ok(h)) = (w.parse::<f32>(), h.parse::<f32>()) {
                        size = [w.max(360.0), h.max(320.0)];
                    }
                }
            }
            arg if arg.starts_with("--size=") => {
                let spec = arg.trim_start_matches("--size=");
                let mut parts = spec.split(['x', 'X']);
                if let (Some(w), Some(h)) = (parts.next(), parts.next()) {
                    if let (Ok(w), Ok(h)) = (w.parse::<f32>(), h.parse::<f32>()) {
                        size = [w.max(360.0), h.max(320.0)];
                    }
                }
            }
            "--ui" => open_ui = true,
            "--version" | "-V" => {
                println!("rethink-app {}", env!("CARGO_PKG_VERSION"));
                return Ok(());
            }
            "--help" | "-h" => {
                usage();
                return Ok(());
            }
            other => {
                eprintln!("rethink-app: unknown argument: {other}");
                usage();
                std::process::exit(2);
            }
        }
        i += 1;
    }
    if let Ok(env_selftest) = std::env::var("RETHINK_APP_SELFTEST") {
        if selftest.is_none() {
            selftest = Some(env_selftest.parse::<u64>().unwrap_or(5));
        }
    }
    if let Some(secs) = selftest {
        let code = run_selftest(secs);
        std::process::exit(code);
    }
    if open_ui {
        let url = rethink_core::client::ui_url();
        println!("{url}");
        if std::env::var_os("DISPLAY").is_some() || std::env::var_os("WAYLAND_DISPLAY").is_some() {
            let _ = std::process::Command::new("xdg-open").arg(&url).spawn();
        }
        return Ok(());
    }
    if let Ok(spec) = std::env::var("RETHINK_WINDOW_SIZE") {
        let mut parts = spec.split(['x', 'X']);
        if let (Some(w), Some(h)) = (parts.next(), parts.next()) {
            if let (Ok(w), Ok(h)) = (w.parse::<f32>(), h.parse::<f32>()) {
                size = [w.max(360.0), h.max(320.0)];
            }
        }
    }
    let options = eframe::NativeOptions {
        viewport: eframe::egui::ViewportBuilder::default()
            .with_inner_size(size)
            .with_min_inner_size([360.0, 320.0])
            .with_app_id("io.github.kusal630.RethinkRoot")
            .with_icon(icons::window_icon())
            .with_title("Rethink Root"),
        ..Default::default()
    };
    eframe::run_native(
        "Rethink Root",
        options,
        Box::new(move |cc| Ok(Box::new(RethinkApp::new(cc, &page)) as Box<dyn eframe::App>)),
    )
}
