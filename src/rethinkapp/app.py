"""Rethink Root — native GTK4/libadwaita desktop app for the rethinkd daemon.

Layout mirrors the Android app: a Home dashboard with a protection bar, cards
and a start/stop cluster, plus Firewall, DNS (blocklists + domain rules),
Logs, Stats, Proxy and Settings pages — all driven by the local HTTP API.
"""

from __future__ import annotations

import csv
import json
import os
import sys
import threading
import time
import urllib.parse
from datetime import datetime
from pathlib import Path

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, Gdk, Gio, GLib, Gtk, Pango  # noqa: E402

if "rethinkd" not in sys.modules:
    for candidate in (Path(__file__).resolve().parents[1], Path("/usr/lib/rethinkd")):
        if (candidate / "rethinkd").is_dir():
            sys.path.insert(0, str(candidate))
            break

from rethinkapp import worldmap

try:
    from rethinkd.client import ApiError, call, ui_url
except ImportError:  # pragma: no cover - exercised only on broken installs
    ApiError = RuntimeError  # type: ignore[assignment]
    call = None  # type: ignore[assignment]

    def ui_url() -> str:  # type: ignore[misc]
        return ""


APP_ID = "rs.rethinkroot.App"
POLL_SECONDS = 3
ICONS = {
    "home": "user-home-symbolic",
    "firewall": "security-high-symbolic",
    "dns": "network-server-symbolic",
    "logs": "view-list-symbolic",
    "stats": "utilities-system-monitor-symbolic",
    "proxy": "network-transmit-receive-symbolic",
    "about": "preferences-system-symbolic",
    "configure": "emblem-system-symbolic",
}
# Android-style bottom navigation: five tabs; firewall / dns / proxy hang off
# the Configure hub and are reached as sub-pages (with a back button).
TAB_ORDER = ("home", "stats", "logs", "configure", "about")
SUBPAGES = frozenset({"firewall", "dns", "proxy"})
PAGE_ORDER = ("home", "firewall", "dns", "logs", "stats", "proxy",
              "configure", "about")
PARENT_TAB = {name: ("configure" if name in SUBPAGES else name) for name in PAGE_ORDER}


# --------------------------------------------------------------------------- #
# design tokens (ported from the Android app's colors.xml / styles.xml)
# --------------------------------------------------------------------------- #
def _rgb(hex_value: str) -> tuple[int, int, int]:
    h = hex_value.lstrip("#")
    return tuple(int(h[i:i + 2], 16) for i in (0, 2, 4))  # type: ignore[return-value]


def _rgba(c: tuple[int, int, int], a: float = 1.0) -> str:
    return f"rgba({c[0]},{c[1]},{c[2]},{a})"


def _tint(c: tuple[int, int, int], f: float) -> tuple[int, int, int]:
    """Mix a colour towards white — M3 state layers are a light overlay."""
    return tuple(int(round(v + (255 - v) * f)) for v in c)  # type: ignore[return-value]


# accentGood #18ffff · accentBad #ff4081 · accentWarning #ffd149 ·
# colorPrimary #2d2f33 · navBarColor #1a1b1e · border #3f4145 ·
# primaryLightColorText #cac4d0 · buttonBackground #006f67
PALETTES: dict[str, dict] = {
    "dark": dict(bg=_rgb("121316"), surface=_rgb("2d2f33"), surface2=_rgb("3a3c41"),
                 nav=_rgb("1a1b1e"), border=_rgb("3f4145"), text=_rgb("ececee"),
                 dim=_rgb("cac4d0"), accent=_rgb("18ffff"), on_accent=_rgb("071012"),
                 bad=_rgb("ff4081"), warn=_rgb("ffd149"), chip=_rgb("006f67"),
                 chip_fg=_rgb("ffffff")),
    "light": dict(bg=_rgb("f4f4f6"), surface=_rgb("ffffff"), surface2=_rgb("ececed"),
                  nav=_rgb("ffffff"), border=_rgb("dcdce1"), text=_rgb("1a1b1e"),
                  dim=_rgb("5f6068"), accent=_rgb("005cb2"), on_accent=_rgb("ffffff"),
                  bad=_rgb("d81b60"), warn=_rgb("b27400"), chip=_rgb("006f67"),
                  chip_fg=_rgb("ffffff")),
    # AMOLED: Android's black theme keeps the container pair from the app
    # (colorSurfaceAmoled #121212 / container #1e1e1e) on a pure-black canvas
    "true-black": dict(bg=_rgb("000000"), surface=_rgb("121212"), surface2=_rgb("1e1e1e"),
                       nav=_rgb("000000"), border=_rgb("2c2d31"), text=_rgb("ececee"),
                       dim=_rgb("9d9da6"), accent=_rgb("4fc3f7"), on_accent=_rgb("001014"),
                       bad=_rgb("ff4081"), warn=_rgb("ffd149"), chip=_rgb("005751"),
                       chip_fg=_rgb("ffffff")),
    "light-plus": dict(bg=_rgb("f2f6f5"), surface=_rgb("ffffff"), surface2=_rgb("e8efee"),
                       nav=_rgb("ffffff"), border=_rgb("d5e0de"), text=_rgb("12211f"),
                       dim=_rgb("54625f"), accent=_rgb("21a095"), on_accent=_rgb("ffffff"),
                       bad=_rgb("d81b60"), warn=_rgb("b27400"), chip=_rgb("006f67"),
                       chip_fg=_rgb("ffffff")),
    "dark-plus": dict(bg=_rgb("0f1412"), surface=_rgb("243029"), surface2=_rgb("2f3d36"),
                      nav=_rgb("141b18"), border=_rgb("3a4a44"), text=_rgb("e9f2ef"),
                      dim=_rgb("c2d2cc"), accent=_rgb("00a859"), on_accent=_rgb("00150a"),
                      bad=_rgb("ff4081"), warn=_rgb("ffd149"), chip=_rgb("006f45"),
                      chip_fg=_rgb("ffffff")),
    "frost": dict(bg=_rgb("000000"), surface=_rgb("17181c"), surface2=_rgb("1f2126"),
                  nav=_rgb("050506"), border=_rgb("2b2d33"), text=_rgb("e6f4ff"),
                  dim=_rgb("9fb6c6"), accent=_rgb("4fc3f7"), on_accent=_rgb("001018"),
                  bad=_rgb("ff4081"), warn=_rgb("ffd149"), chip=_rgb("005577"),
                  chip_fg=_rgb("ffffff")),
}
PALETTE_ORDER = ("system", "light", "dark", "true-black", "light-plus", "dark-plus", "frost")


def palette(name: str) -> dict:
    """Resolve a palette name ('system' follows the libadwaita color scheme)."""
    if name == "system" or name not in PALETTES:
        dark = True
        try:
            dark = Adw.StyleManager.get_default().is_dark()
        except Exception:  # pragma: no cover - no display yet
            dark = True
        name = "dark" if dark else "light"
    return PALETTES[name]


def build_css(p: dict) -> str:
    """Full stylesheet for one palette (Android design language in GTK CSS)."""
    a = lambda c, x=1.0: _rgba(c, x)  # noqa: E731
    bg, surf, surf2 = p["bg"], p["surface"], p["surface2"]
    nav, border, text, dim = p["nav"], p["border"], p["text"], p["dim"]
    accent, on_accent, bad, warn = p["accent"], p["on_accent"], p["bad"], p["warn"]
    return f"""
@define-color rt_bg {a(bg)};
@define-color rt_surface {a(surf)};
@define-color rt_accent {a(accent)};
@define-color rt_bad {a(bad)};
@define-color rt_warn {a(warn)};

window, .background {{ background-color: {a(bg)}; color: {a(text)}; }}

/* ---- header ------------------------------------------------------------ */
headerbar, headerbar windowtitle, headerbar .title {{
  background-color: {a(bg)}; color: {a(text)}; box-shadow: none;
  border-bottom: 1px solid {a(border, 0.6)}; min-height: 44px;
}}
headerbar .title {{ font-size: 12pt; font-weight: 700; opacity: 0.92; }}
headerbar button {{ color: {a(text)}; background-color: transparent; border: none;
  border-radius: 999px; padding: 7px; min-width: 34px; min-height: 34px; }}
headerbar button:hover {{ background-color: {a(text, 0.08)}; }}
headerbar button:active {{ background-color: {a(text, 0.12)}; }}

/* ---- cards & text ------------------------------------------------------ */
.rt-card {{ padding: 14px 16px 16px 16px; border-radius: 16px;
            background-color: {a(surf)}; border: 1px solid {a(border, 0.45)}; }}
.rt-card.tight {{ padding: 12px 14px 13px 14px; min-height: 60px; }}
.rt-head {{ font-weight: 700; font-size: 9.5pt; letter-spacing: 1.4px;
            color: {a(dim, 0.9)}; }}
.rt-title {{ font-weight: 600; font-size: 11pt; color: {a(text)}; }}
.rt-num {{ font-family: monospace; font-size: 26px; font-weight: 700;
           color: {a(text)}; margin-top: 2px; }}
.rt-num.small {{ font-size: 17px; }}
.rt-sub {{ color: {a(dim, 0.92)}; font-size: 9.5pt; }}
.rt-muted {{ color: {a(dim, 0.7)}; }}
.ok {{ color: {a(accent)}; }}
.bad {{ color: {a(bad)}; }}
.rt-section {{ font-size: 9pt; font-weight: 700; color: {a(dim, 0.85)};
               letter-spacing: 1.2px; margin-top: 10px; }}

/* ---- protection bar ---------------------------------------------------- */
.rt-bar {{ padding: 11px 16px; border-radius: 14px; font-size: 12pt;
           font-weight: 700; letter-spacing: 2.2px; }}
.rt-bar.ok {{ background-color: {a(accent, 0.12)}; color: {a(accent)};
              border: 1px solid {a(accent, 0.35)}; }}
.rt-bar.off {{ background-color: {a(bad, 0.10)}; color: {a(bad, 0.9)};
               border: 1px solid {a(bad, 0.35)}; }}
/* the right-hand detail is prose, not status — tight tracking keeps
   "active 12h 3m · user (uid 1000)" on one line inside the 980px bar */
.rt-bar-info {{ letter-spacing: 0.3px; font-weight: 600; font-size: 11.5pt; }}

/* ---- chips / pills ----------------------------------------------------- */
.rt-pill {{ padding: 3px 10px; border-radius: 999px; font-size: 8.5pt;
            font-weight: 700; letter-spacing: 0.4px; }}
.rt-pill.ok {{ background-color: {a(accent, 0.16)}; color: {a(accent)}; }}
.rt-pill.bad {{ background-color: {a(bad, 0.16)}; color: {a(bad)}; }}
.rt-pill.warn {{ background-color: {a(warn, 0.16)}; color: {a(warn)}; }}
.rt-pill.dim {{ background-color: {a(surf2)}; color: {a(dim)}; }}
.rt-pill.accent {{ background-color: {a(accent, 0.18)}; color: {a(accent)}; }}
button.chip, .chip {{ border-radius: 999px; padding: 4px 12px; font-size: 9.5pt;
                     font-weight: 700; background-color: {a(surf2)};
                     color: {a(text)}; border: 1px solid {a(border, 0.7)}; }}
button.chip:checked, button.chip.active {{ background-color: {a(accent, 0.18)};
                     color: {a(accent)}; border-color: {a(accent, 0.5)}; }}
button.toggle_chip:checked {{ background-color: {a(accent, 0.18)};
                     color: {a(accent)}; border-color: {a(accent, 0.5)}; }}

/* ---- rows / lists ------------------------------------------------------ */
.rt-row {{ padding: 9px 6px; border-radius: 12px; }}
.rt-row.mini {{ padding: 4px 6px; }}
.rt-row:hover {{ background-color: {a(text, 0.06)}; }}
.rt-row:active {{ background-color: {a(text, 0.10)}; }}
.rt-sep {{ margin: 0; color: {a(border)}; opacity: 0.9; }}

/* ---- buttons (M3 tonal: full-radius container + state layers) ---------- */
button {{ color: {a(text)}; background-color: {a(surf2)}; border: none;
  border-radius: 20px; padding: 7px 18px; font-weight: 600; }}
button:hover {{ background-color: {a(_tint(surf2, 0.10))}; }}
button:active {{ background-color: {a(_tint(surf2, 0.18))}; }}
button:focus-visible {{ box-shadow: 0 0 0 2px {a(accent, 0.55)}; }}
/* M3 text button: no container, primary-coloured label */
button.flat {{ background-color: transparent; color: {a(accent)}; }}
button.flat:hover {{ background-color: {a(text, 0.08)}; }}
button.flat:active {{ background-color: {a(text, 0.12)}; }}
spinbutton button {{ background-color: transparent; border: none;
  border-radius: 999px; padding: 4px 6px; }}
.rt-link {{ font-weight: 700; color: {a(accent)}; }}
.rt-bigbtn {{ font-family: monospace; font-size: 13pt; font-weight: 700;
              letter-spacing: 4px; padding: 14px 30px; border-radius: 28px; }}
.rt-bigbtn.suggested-action {{ background-image: none;
              background-color: {a(accent)}; color: {a(on_accent)};
              border: none; }}
/* STOP and START share one look: without this rule libadwaita paints the
   destructive state with its own red background, so the button changes
   appearance (and appears to toggle a border) whenever protection flips. */
.rt-bigbtn.destructive-action {{ background-image: none;
              background-color: {a(accent)}; color: {a(on_accent)};
              border: none; }}
.rt-bigbtn.destructive-action:hover {{ background-image: none;
              background-color: {a(accent)}; color: {a(on_accent)};
              border: none; }}
button.suggested-action {{ background-image: none; background-color: {a(accent)};
              color: {a(on_accent)}; border: none; }}

/* ---- controls (M3) ------------------------------------------------------ */
/* switch: off = outline track + on-surface-variant thumb, on = primary track
   at 45% with a primary thumb — the Android switch, translated 1:1 */
switch {{ background-color: {a(border)}; border: none; min-width: 50px;
          min-height: 30px; border-radius: 999px; }}
switch:checked {{ background-color: rgb(255,0,0); }}
switch.on {{ background-color: rgb(0,255,0); }}
switch.on slider {{ background-color: rgb(0,0,255); }}
switch slider {{ background-color: {a(dim)}; border: none;
                 min-width: 24px; min-height: 24px; }}
switch:checked slider {{ background-color: {a(accent)}; }}
progressbar trough {{ background-color: {a(surf2)}; border-radius: 999px; }}
progressbar progress {{ background-color: {a(accent)}; border-radius: 999px; }}
entry {{ background-color: {a(surf2)}; border: 1px solid {a(border, 0.7)};
         border-radius: 10px; color: {a(text)}; padding: 7px 12px; }}
entry:focus {{ border-color: {a(accent, 0.7)};
               box-shadow: 0 0 0 1px {a(accent, 0.35)}; }}
dropdown, button.combo {{ background-color: {a(surf2)};
         border: 1px solid {a(border, 0.7)}; border-radius: 10px;
         color: {a(text)}; }}
dropdown:hover, button.combo:hover {{ background-color: {a(_tint(surf2, 0.10))}; }}
spinbutton {{ background-color: {a(surf2)}; border: 1px solid {a(border, 0.7)};
              border-radius: 10px; }}
scale trough {{ background-color: {a(surf2)}; border-radius: 999px; }}
scale highlight {{ background-color: {a(accent)}; }}
scale slider {{ background-color: {a(accent)}; border: none;
                min-width: 16px; min-height: 16px; }}

/* scrollbars: thin overlay thumb that only shows while scrolling */
scrollbar {{ background: transparent; }}
/* NB: `border: none` on this node makes GTK report a negative minimum size
   for every scrollbar slider ("GtkGizmo (slider) reported min width -8"). */
scrollbar slider {{ background-color: {a(text, 0.25)}; border-radius: 999px; }}
scrollbar slider:hover {{ background-color: {a(text, 0.45)}; }}
scrollbar.minimal, scrollbar.overlay.indicator {{ background: transparent; }}
scrollbar.overlay.indicator slider {{ opacity: 0.0; }}
scrollbar.overlay.indicator slider:hover,
scrollbar.overlay.indicator slider:active {{ opacity: 1.0; }}

/* ---- bottom navigation (Android BottomNavigationView) ------------------ */
.rt-navbar {{ background-color: {a(nav)}; border-top: 1px solid {a(border, 0.7)};
              padding: 6px 10px; }}
.rt-tab {{ background-color: transparent; border: none; border-radius: 14px;
           padding: 6px 14px 5px 14px; color: {a(dim)}; }}
.rt-tab:hover {{ background-color: {a(text, 0.07)}; }}
.rt-tab:checked, .rt-tab.active {{ background-color: {a(accent, 0.16)};
           color: {a(accent)}; }}
.rt-tab:checked label, .rt-tab.active label {{ color: {a(accent)}; font-weight: 700; }}
.rt-tab label {{ font-size: 8.5pt; font-weight: 600; letter-spacing: 0.3px; }}

/* ---- configure hub cards ----------------------------------------------- */
.rt-cfg {{ padding: 13px 14px; border-radius: 14px; background-color: {a(surf)};
           border: 1px solid {a(border, 0.5)}; }}
.rt-cfg:hover {{ background-color: {a(text, 0.06)}; }}
.rt-cfg:active {{ background-color: {a(text, 0.10)}; }}
.rt-cfg-ico {{ min-width: 40px; min-height: 40px; border-radius: 999px;
               background-color: {a(accent, 0.16)}; color: {a(accent)}; }}

/* ---- dock / cluster ---------------------------------------------------- */
.rt-dock {{ padding: 10px 18px; border-top: 1px solid {a(border, 0.7)};
            background-color: {a(nav)}; }}
.rt-side-btn {{ min-width: 52px; min-height: 52px; border-radius: 16px;
                background-color: {a(surf)}; border: 1px solid {a(border, 0.6)};
                color: {a(text)}; }}
.rt-side-btn:hover {{ background-color: {a(surf2)}; }}
.rt-ring {{ border-radius: 30px; padding: 3px; border: 2px solid {a(accent, 0.9)}; }}
.rt-ring.g1 {{ border-color: {a(accent)}; }}
.rt-ring.g2 {{ border-color: {a(_mix(accent))}; }}
.rt-ring.g3 {{ border-color: {a(_mix2(accent))}; }}

/* ---- 24 h heatmap (home) ------------------------------------------------ */
.rt-heat {{ min-height: 52px; }}
.rt-heat-fill {{ background-color: {a(accent, 0.55)}; border-radius: 3px 3px 0 0; min-height: 4px; }}
.rt-heat-fill.low {{ background-color: {a(accent, 0.28)}; }}
.rt-heat-block {{ background-color: {a(bad, 0.92)}; border-radius: 0 0 3px 3px; min-height: 3px; }}
.rt-heat-empty {{ background-color: {a(border, 0.55)}; border-radius: 3px; min-height: 3px; }}
.rt-heat-cell {{ padding: 0; }}

/* ---- capture marker (debug builds only) -------------------------------- */
.mk {{ opacity: 1.0; }}
.mk-home {{ background-color: #ff0000; }}
.mk-stats {{ background-color: #00ff00; }}
.mk-logs {{ background-color: #0000ff; }}
.mk-configure {{ background-color: #ffff00; }}
.mk-about {{ background-color: #ff00ff; }}
.mk-firewall {{ background-color: #00ffff; }}
.mk-dns {{ background-color: #ff8000; }}
.mk-proxy {{ background-color: #8000ff; }}

/* ---- surfaces: menus, popovers, dialogs, tooltips (M3) ------------------ */
popover > contents {{ background-color: {a(surf2)};
  border: 1px solid {a(border, 0.5)}; border-radius: 12px; padding: 6px; }}
popover.background > contents {{ background-color: {a(surf2)}; }}
menu {{ background-color: transparent; }}
menuitem {{ border-radius: 8px; padding: 6px 14px; }}
menuitem:hover, menuitem:selected {{ background-color: {a(text, 0.08)}; }}
tooltip {{ background-color: {a(text)}; color: {a(bg)}; border-radius: 6px;
  padding: 5px 9px; }}
tooltip label {{ color: {a(bg)}; }}
toast {{ background-color: {a(surf2)}; color: {a(text)};
  border: 1px solid {a(border, 0.5)}; border-radius: 12px; }}

/* ---- misc -------------------------------------------------------------- */
.rt-chart-rest {{ background-color: {a(surf2)}; border-radius: 3px; min-width: 4px; }}
.rt-chart-blocked {{ background-color: {a(bad)}; border-radius: 3px; min-width: 4px; }}
.rt-brand {{ font-weight: 800; letter-spacing: 1.6px; }}
.rt-dim {{ opacity: 0.35; }}
toast {{ background-color: {a(surf2)}; color: {a(text)}; }}
"""


def _mix(c: tuple[int, int, int]) -> tuple[int, int, int]:
    """Dimmed partner used by the START ring animation (bright → dim → dimmer)."""
    return (int(c[0] * 0.58), int(c[1] * 0.58), int(c[2] * 0.58))


def _mix2(c: tuple[int, int, int]) -> tuple[int, int, int]:
    return (int(c[0] * 0.30), int(c[1] * 0.30), int(c[2] * 0.30))


CSS = build_css(PALETTES["dark"])

# --------------------------------------------------------------------------- #
# small helpers
# --------------------------------------------------------------------------- #
def esc(value) -> str:
    return GLib.markup_escape_text(str(value))


def fmt_num(value) -> str:
    try:
        n = float(value or 0)
    except (TypeError, ValueError):
        return "0"
    if n >= 1_000_000:
        return f"{n / 1_000_000:.1f}M"
    if n >= 10_000:
        return f"{n / 1_000:.1f}k"
    if n >= 1000:
        return f"{n:,.0f}".replace(",", " ")
    return f"{int(n)}"


def fmt_duration(seconds) -> str:
    try:
        s = int(seconds or 0)
    except (TypeError, ValueError):
        return "0s"
    days, s = divmod(s, 86400)
    hours, s = divmod(s, 3600)
    mins, s = divmod(s, 60)
    if days:
        return f"{days}d {hours}h"
    if hours:
        return f"{hours}h {mins}m"
    if mins:
        return f"{mins}m {s}s"
    return f"{s}s"


def fmt_time(ts) -> str:
    try:
        return datetime.fromtimestamp(int(ts)).strftime("%H:%M:%S")
    except (TypeError, ValueError, OSError):
        return "--:--:--"


def brand_icon_file() -> str | None:
    """Locate the app logo (source checkout, installed package, hicolor)."""
    base = Path(__file__).resolve().parent.parent
    for candidate in (base / "rethinkd" / "ui" / "icon.svg",
                      Path("/usr/share/icons/hicolor/scalable/apps/rethink-root.svg")):
        if candidate.is_file():
            return str(candidate)
    return None


# GTK CSS silently ignores ``line-height`` (it parses but never applies), so
# prose gets its leading from Pango instead: an absolute line height in
# Pango units (1024ths of a pixel).  Values are ~1.55× the font pixel size,
# which is the Android/Material leading for the same type scale.
LINE_PX = {"rt-sub": 20, "rt-head": 21, "rt-title": 23, "rt-section": 21}


def set_line_height(widget: Gtk.Label, px: int) -> None:
    attrs = Pango.AttrList()
    attrs.insert(Pango.attr_line_height_new_absolute(int(px) * Pango.SCALE))
    widget.set_attributes(attrs)


def label(text, css=("",), xalign=0, wrap=False) -> Gtk.Label:
    widget = Gtk.Label(label=str(text), xalign=xalign, selectable=False)
    for cls in css:
        if cls:
            widget.add_css_class(cls)
    if "rt-pill" in css:
        widget.set_halign(Gtk.Align.START)
        widget.set_valign(Gtk.Align.CENTER)
    line_px = next((LINE_PX[c] for c in css if c in LINE_PX), None)
    if line_px is not None:
        set_line_height(widget, line_px)
    if wrap:
        widget.set_wrap(True)
        widget.set_wrap_mode(Pango.WrapMode.WORD_CHAR)
    return widget


def api(method, path, payload=None, ok=None, err=None, timeout=60.0) -> None:
    """Fire an API call on a worker thread; marshal callbacks to the UI loop."""

    def work() -> None:
        try:
            data = call(method, path, payload, timeout=timeout)
        except ApiError as exc:  # type: ignore[misc]
            if err is not None:
                GLib.idle_add(err, str(exc))
            return
        if ok is not None:
            GLib.idle_add(ok, data)
        GLib.idle_add(lambda: False)

    threading.Thread(target=work, daemon=True).start()


def chip(text, css="dim") -> Gtk.Label:
    widget = Gtk.Label(label=str(text))
    widget.add_css_class("rt-pill")
    widget.add_css_class(css)
    widget.set_halign(Gtk.Align.START)
    widget.set_valign(Gtk.Align.CENTER)
    return widget


CC_NAMES = {
    "US": "United States", "CN": "China", "GB": "United Kingdom", "RU": "Russia",
    "DE": "Germany", "FR": "France", "JP": "Japan", "KR": "South Korea",
    "IN": "India", "BR": "Brazil", "CA": "Canada", "AU": "Australia",
    "NL": "Netherlands", "SE": "Sweden", "NO": "Norway", "DK": "Denmark",
    "FI": "Finland", "PL": "Poland", "ES": "Spain", "IT": "Italy",
    "CH": "Switzerland", "AT": "Austria", "BE": "Belgium", "IE": "Ireland",
    "SG": "Singapore", "HK": "Hong Kong", "TW": "Taiwan", "IL": "Israel",
    "TR": "Turkey", "MX": "Mexico", "AR": "Argentina", "CL": "Chile",
    "ZA": "South Africa", "NZ": "New Zealand", "UA": "Ukraine",
    "CZ": "Czechia", "RO": "Romania", "PT": "Portugal", "GR": "Greece",
    "TH": "Thailand", "VN": "Vietnam", "ID": "Indonesia", "MY": "Malaysia",
    "PH": "Philippines", "PK": "Pakistan", "BD": "Bangladesh", "NG": "Nigeria",
    "EG": "Egypt", "SA": "Saudi Arabia", "AE": "UAE", "CO": "Colombia",
    "PE": "Peru", "HU": "Hungary", "BG": "Bulgaria", "SK": "Slovakia",
    "RS": "Serbia", "HR": "Croatia", "LT": "Lithuania", "LV": "Latvia",
    "EE": "Estonia", "IS": "Iceland", "LU": "Luxembourg", "BY": "Belarus",
    "KZ": "Kazakhstan", "IR": "Iran", "IQ": "Iraq", "KE": "Kenya",
    "MA": "Morocco", "DZ": "Algeria", "GH": "Ghana",
}


def flag(cc: str) -> str:
    """Regional-indicator flag emoji for an ISO-3166 alpha-2 code ('' if unknown)."""
    code = (cc or "").strip().upper()
    if len(code) != 2 or not code.isalpha():
        return ""
    return "".join(chr(0x1F1E6 + ord(ch) - 65) for ch in code)


def linked(*buttons: Gtk.Widget) -> Gtk.Box:
    box = Gtk.Box(spacing=0)
    box.add_css_class("linked")
    for btn in buttons:
        box.append(btn)
    return box


def toggle_chip(text: str, active=False) -> Gtk.ToggleButton:
    btn = Gtk.ToggleButton(label=text)
    btn.set_active(active)
    return btn


CONTENT_WIDTH = 980


def scroll_page(child: Gtk.Widget, width: int = CONTENT_WIDTH) -> Gtk.Widget:
    """Centered max-width content column (the Android 720dp layout) in a scroller.

    GTK CSS has no ``max-width``, so the column is capped in code: the child is
    asked for ``min(width, viewport - inset)`` every time the viewport changes.
    Without that cap a fixed ``width_request`` overflows a narrow viewport and
    pops a horizontal scrollbar on every page.
    """
    child.set_halign(Gtk.Align.CENTER)
    scroller = Gtk.ScrolledWindow(vexpand=True,
                                  hscrollbar_policy=Gtk.PolicyType.AUTOMATIC)
    scroller.set_child(child)

    def fit(*_a) -> None:
        available = scroller.get_hadjustment().get_page_size()
        margins = child.get_margin_start() + child.get_margin_end()
        if available > 1:
            cap = min(width - margins, available - margins - 4)
            child.set_size_request(max(240, int(cap)), -1)
        elif width:
            child.set_size_request(width, -1)

    scroller.get_hadjustment().connect("notify::page-size", fit)
    scroller.connect("realize", lambda *_a: GLib.idle_add(fit))
    fit()
    return scroller


def card(title: str, subtitle: str | None = None, extra: Gtk.Widget | None = None,
         tight: bool = False) -> tuple[Gtk.Box, Gtk.Box]:
    """Return (card widget, content box) — rows get appended to the content."""
    box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
    box.add_css_class("rt-card")
    if tight:
        box.add_css_class("tight")
    if title or extra is not None:
        head = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
        if title:
            head.append(label(title, ("rt-head",)))
        head.set_valign(Gtk.Align.CENTER)
        if subtitle:
            sub = label(subtitle, ("rt-sub",))
            sub.set_valign(Gtk.Align.CENTER)
            head.append(sub)
        if extra is not None:
            extra.set_valign(Gtk.Align.CENTER)
            spacer = Gtk.Box()
            spacer.set_hexpand(True)
            head.append(spacer)
            head.append(extra)
        box.append(head)
    content = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=0)
    box.append(content)
    return box, content


def row_widget(title, subtitle=None, suffix: Gtk.Widget | None = None,
               prefix: Gtk.Widget | None = None) -> Gtk.Box:
    box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
    box.add_css_class("rt-row")
    if prefix is not None:
        prefix.set_valign(Gtk.Align.CENTER)
        box.append(prefix)
    texts = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=3)
    texts.set_hexpand(True)
    title_lbl = label(title, ("rt-title",))
    title_lbl.set_ellipsize(Pango.EllipsizeMode.END)
    texts.append(title_lbl)
    if subtitle:
        sub = label(subtitle, ("rt-sub",))
        sub.set_ellipsize(Pango.EllipsizeMode.END)
        texts.append(sub)
    box.append(texts)
    if suffix is not None:
        suffix.set_valign(Gtk.Align.CENTER)
        box.append(suffix)
    return box


def _set_header(card_widget: Gtk.Widget, text: str) -> None:
    """Rewrite the title label of a card() widget."""
    child = card_widget.get_first_child()
    while child is not None and not isinstance(child, Gtk.Label):
        child = child.get_next_sibling()
    if child is not None:
        child.set_text(text)


def sep() -> Gtk.Separator:
    widget = Gtk.Separator(orientation=Gtk.Orientation.HORIZONTAL)
    widget.add_css_class("rt-sep")
    return widget


def spinner() -> Gtk.Spinner:
    widget = Gtk.Spinner()
    widget.set_valign(Gtk.Align.CENTER)
    return widget


def icon_button(icon: str, tooltip: str, on_click) -> Gtk.Button:
    btn = Gtk.Button(icon_name=icon, tooltip_text=tooltip)
    btn.connect("clicked", on_click)
    return btn


def clear(container: Gtk.Box) -> None:
    while (child := container.get_first_child()) is not None:
        container.remove(child)


def add_rows(container: Gtk.Box, rows: list[Gtk.Widget]) -> None:
    clear(container)
    for i, widget in enumerate(rows):
        if i:
            container.append(sep())
        container.append(widget)


def audit_labels(root: Gtk.Widget) -> list[str]:
    """Return prose labels whose text does not fit their allocation.

    Ellipsizing long data values (domains, URLs, ``rt-num`` counters) is a
    deliberate design choice; a multi-word UI copy string that gets cut off is
    a layout bug, so only those are reported.  Used by ``--selftest``.
    """
    out: list[str] = []

    def walk(widget: Gtk.Widget) -> None:
        if isinstance(widget, Gtk.Label):
            # ``get_width()`` is the widget's real allocation and reads 0 for
            # a label that has just been (re)built and not laid out yet;
            # ``get_allocation()`` still reports a stale size for those
            width = widget.get_width()
            if (width > 1 and not widget.get_wrap()
                    and not widget.has_css_class("rt-num")):
                lay = widget.get_layout()
                if lay is not None:
                    natural = lay.copy()
                    natural.set_ellipsize(Pango.EllipsizeMode.NONE)
                    natural.set_width(-1)
                    text_w, _height = natural.get_pixel_size()
                    text = widget.get_text() or ""
                    if text_w > width + 2 and " " in text:
                        out.append(f"{text[:32]!r} {text_w}>{width}")
        child = widget.get_first_child()
        while child is not None:
            walk(child)
            child = child.get_next_sibling()

    walk(root)
    return out


# --------------------------------------------------------------------------- #
# page base
# --------------------------------------------------------------------------- #
class Page:
    title = ""
    icon = "view-paged-symbolic"
    auto_refresh = False

    def __init__(self, win: "RethinkWindow") -> None:
        self.win = win
        self.data: dict = {}
        self.error: str | None = None
        self.widget: Gtk.Widget = self.build()

    # -- API sugar ---------------------------------------------------------
    def get(self, path, ok, err=None, timeout=30.0) -> None:
        api("GET", path, None,
            ok=lambda data: self._ok(data, ok),
            err=err or (lambda e: self._fail(e)), timeout=timeout)

    def post(self, path, payload, ok=None, err=None, timeout=60.0) -> None:
        api("POST", path, payload,
            ok=lambda data: self._ok(data, ok),
            err=err or (lambda e: self._fail(e)), timeout=timeout)

    def delete(self, path, ok=None, err=None) -> None:
        api("DELETE", path, None,
            ok=lambda data: self._ok(data, ok),
            err=err or (lambda e: self._fail(e)))

    def _ok(self, data, ok) -> None:
        self.error = None
        if ok is not None:
            ok(data)

    def _fail(self, message: str) -> None:
        self.error = message
        self.win.toast(message)

    # -- lifecycle ---------------------------------------------------------
    def build(self) -> Gtk.Widget:  # pragma: no cover - abstract
        raise NotImplementedError

    def _scroll(self, child: Gtk.Widget) -> Gtk.Widget:
        return scroll_page(child)

    def load(self) -> None:  # pragma: no cover - optional
        pass

    def refresh(self) -> None:
        self.load()


# --------------------------------------------------------------------------- #
# home
# --------------------------------------------------------------------------- #
class HomePage(Page):
    title = "Home"
    icon = ICONS["home"]

    def build(self) -> Gtk.Widget:
        root = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=14)
        root.set_margin_top(16)
        root.set_margin_bottom(8)
        root.set_margin_start(18)
        root.set_margin_end(18)

        # protection bar ---------------------------------------------------
        self.bar = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
        self.bar.add_css_class("rt-bar")
        self.bar.set_valign(Gtk.Align.CENTER)
        self.bar_icon = Gtk.Image.new_from_icon_name("security-high-symbolic")
        self.bar_icon.set_valign(Gtk.Align.CENTER)
        self.bar.append(self.bar_icon)
        self.bar_status = label("CHECKING…", ())
        self.bar_status.set_valign(Gtk.Align.CENTER)
        self.bar_info = label("", ())
        self.bar_info.add_css_class("rt-bar-info")
        self.bar_info.set_xalign(1)
        self.bar_info.set_valign(Gtk.Align.CENTER)
        self.bar_info.set_opacity(0.85)
        self.bar_info.set_ellipsize(Pango.EllipsizeMode.END)
        self.bar.append(self.bar_status)
        spacer = Gtk.Box()
        spacer.set_hexpand(True)
        self.bar.append(spacer)
        self.bar.append(self.bar_info)
        root.append(self.bar)

        # dimmable deck (Android dims everything below the bar when stopped)
        self.grid = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=14)

        # 24 h heatmap --------------------------------------------------------
        self.heat_card, heat_body = card("QUERIES · LAST 24 HOURS", extra=self._pill("hourly"))
        self.heat_strip = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=4)
        self.heat_strip.add_css_class("rt-heat")
        self.heat_strip.set_hexpand(True)
        heat_body.append(self.heat_strip)
        foot = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        foot.append(label("24 h ago", ("rt-sub",)))
        self.heat_peak = label("peak —", ("rt-sub",))
        heat_peak_box = Gtk.Box(spacing=8)
        heat_peak_box.set_hexpand(True)
        heat_peak_box.set_halign(Gtk.Align.CENTER)
        heat_peak_box.append(self.heat_peak)
        foot.append(heat_peak_box)
        now_l = label("now", ("rt-sub",))
        now_l.set_xalign(1.0)
        foot.append(now_l)
        heat_body.append(foot)
        self.heat_empty = label("no queries in the last 24 hours", ("rt-sub",))
        heat_body.append(self.heat_empty)
        self.heat_empty.set_visible(False)
        self.grid.append(self.heat_card)

        # row 1: DNS + last hour ------------------------------------------
        row1 = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=14)
        self.dns_card, dns_body = card("DNS", extra=self._pill())
        self.dns_num = label("—", ("rt-num",))
        dns_body.append(self.dns_num)
        dns_body.append(label("queries", ("rt-sub",)))
        dns_stats = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        self.dns_blocked = label("0 blocked", ("rt-pill", "dim"))
        self.dns_rate = label("0%", ("rt-pill", "dim"))
        dns_stats.append(self.dns_blocked)
        dns_stats.append(self.dns_rate)
        dns_body.append(dns_stats)
        self.dns_bar = Gtk.ProgressBar()
        self.dns_bar.set_valign(Gtk.Align.CENTER)
        dns_body.append(self.dns_bar)
        self.dns_up = label("upstream —", ("rt-sub",))
        self.dns_up.set_ellipsize(Pango.EllipsizeMode.END)
        dns_body.append(self.dns_up)
        self.dns_card.append(self._open("DNS settings", "dns"))
        row1.append(self.dns_card)
        self.dns_card.set_hexpand(True)

        self.hour_card, hour_body = card("LAST HOUR", extra=self._pill("60 min"))
        self.hour_num = label("—", ("rt-num",))
        hour_body.append(self.hour_num)
        hour_body.append(label("queries", ("rt-sub",)))
        self.hour_blocked = label("0 blocked", ("rt-pill", "dim"))
        hour_body.append(self.hour_blocked)
        self.hour_bar = Gtk.ProgressBar()
        hour_body.append(self.hour_bar)
        self.hour_top = label("top blocked —", ("rt-sub",))
        self.hour_top.set_ellipsize(Pango.EllipsizeMode.END)
        hour_body.append(self.hour_top)
        self.hour_card.append(self._open("Statistics", "stats"))
        row1.append(self.hour_card)
        self.hour_card.set_hexpand(True)
        self.grid.append(row1)

        # row 2: firewall + proxy -----------------------------------------
        row2 = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=14)
        self.fw_card, fw_body = card("FIREWALL", extra=self._pill())
        self.fw_num = label("—", ("rt-num",))
        fw_body.append(self.fw_num)
        fw_body.append(label("apps explicitly blocked", ("rt-sub",)))
        self.fw_policy = label("policy —", ("rt-pill", "dim"))
        fw_body.append(self.fw_policy)
        self.fw_dropped = label("0 packets dropped", ("rt-sub",))
        fw_body.append(self.fw_dropped)
        self.fw_card.append(self._open("Per-app firewall", "firewall"))
        row2.append(self.fw_card)
        self.fw_card.set_hexpand(True)

        self.proxy_switch = Gtk.Switch()
        self.proxy_switch.set_valign(Gtk.Align.CENTER)
        self.proxy_switch.set_halign(Gtk.Align.END)
        self.proxy_switch.connect("notify::active", self._on_proxy_switch)
        self.proxy_sync = False
        proxy_tools = Gtk.Box(spacing=8)
        proxy_tools.append(self._pill())
        proxy_tools.append(self.proxy_switch)
        self.proxy_card, proxy_body = card("PROXY", extra=proxy_tools)
        self.proxy_num = label("inactive", ("rt-num small",))
        proxy_body.append(self.proxy_num)
        self.proxy_sub = label("HTTP / SOCKS5 exit node", ("rt-sub",))
        proxy_body.append(self.proxy_sub)
        self.proxy_stats = label("0 relayed · 0 open", ("rt-sub",))
        proxy_body.append(self.proxy_stats)
        self.proxy_err = label("", ("rt-sub",))
        self.proxy_err.set_ellipsize(Pango.EllipsizeMode.END)
        proxy_body.append(self.proxy_err)
        self.proxy_card.append(self._open("Proxy settings", "proxy"))
        row2.append(self.proxy_card)
        self.proxy_card.set_hexpand(True)
        self.grid.append(row2)

        # row 3: apps + activity ------------------------------------------
        row3 = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=14)
        self.apps_card, apps_body = card("APPS", extra=self._pill("0 seen"))
        self.apps_num = label("—", ("rt-num",))
        apps_body.append(self.apps_num)
        apps_body.append(label("apps discovered from /proc", ("rt-sub",)))
        self.apps_chips = Gtk.Box(spacing=6)
        apps_body.append(self.apps_chips)
        self.apps_list = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=0)
        apps_body.append(self.apps_list)
        self.apps_card.append(self._open("Manage apps", "firewall"))
        row3.append(self.apps_card)
        self.apps_card.set_hexpand(True)

        self.act_card, act_body = card("RECENT ACTIVITY", extra=self._pill("live"))
        self.act_body = act_body
        self.act_hint = label("loading…", ("rt-sub",))
        act_body.append(self.act_hint)
        self.act_card.append(self._open("Open logs", "logs"))
        row3.append(self.act_card)
        self.act_card.set_hexpand(True)
        self.grid.append(row3)
        root.append(self.grid)

        # dock --------------------------------------------------------------
        dock = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
        dock.add_css_class("rt-dock")
        self.start_stop = Gtk.Button(label="STOP")
        self.start_stop.add_css_class("rt-bigbtn")
        self.start_stop.add_css_class("suggested-action")
        self.start_stop.connect("clicked", self._on_start_stop)
        self.ring = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=0)
        self.ring.add_css_class("rt-ring")
        self.ring.set_hexpand(True)
        self.ring.append(self.start_stop)
        dock.append(self.ring)
        self.start_stop.set_hexpand(True)
        self._ring_id: int | None = None
        self._ring_stage = 2
        self.pause_btn = Gtk.Button(icon_name="media-playback-pause-symbolic",
                                    tooltip_text="Pause protection for a while")
        self.pause_btn.add_css_class("pill")
        self.pause_btn.connect("clicked", self._on_pause)
        dock.append(self.pause_btn)
        refresh = Gtk.Button(icon_name="view-refresh-symbolic", tooltip_text="Refresh (Ctrl+R)")
        refresh.add_css_class("pill")
        refresh.connect("clicked", lambda *_: self.win.refresh_all())
        dock.append(refresh)
        web = Gtk.Button(label="Web UI")
        web.add_css_class("pill")
        web.connect("clicked", lambda *_: self.win.open_web_ui())
        dock.append(web)
        self.content_scroll = self._scroll(root)
        shell = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=0)
        shell.append(self.content_scroll)
        shell.append(dock)
        return shell

    # -- builders ----------------------------------------------------------
    def _pill(self, text="—") -> Gtk.Label:
        return chip(text, "dim")

    def _open(self, text: str, page: str, extra_widget: Gtk.Widget | None = None) -> Gtk.Box:
        box = Gtk.Box(spacing=8)
        if extra_widget is not None:
            extra_widget.set_valign(Gtk.Align.CENTER)
            box.append(extra_widget)
        btn = Gtk.Button(label=text)
        btn.add_css_class("flat")
        btn.add_css_class("rt-link")
        btn.set_halign(Gtk.Align.END)
        btn.connect("clicked", lambda *_: self.win.navigate(page))
        spacer = Gtk.Box()
        spacer.set_hexpand(True)
        box.append(spacer)
        box.append(btn)
        return box

    # -- data --------------------------------------------------------------
    def load(self) -> None:
        self.get("/api/activity?limit=8", ok=self._loaded_activity)
        self.get("/api/apps", ok=self._loaded_apps)
        self.get("/api/stats", ok=self._loaded_stats)
        self._paint_status()

    def _paint_status(self) -> None:
        st = self.win.status or {}
        dns = st.get("dns") or {}
        fw = st.get("firewall") or {}
        proxy = st.get("proxy") or {}
        protected = bool(st.get("protected"))
        self.bar.add_css_class("ok" if protected else "off")
        self.bar.remove_css_class("off" if protected else "ok")
        self.bar_status.set_text("PROTECTED · FILTERING" if protected else "STOPPED · NO FILTERING")
        info = (f"active {fmt_duration(st.get('uptime_s'))}" if protected else "filtering off")
        if st.get("running_as"):
            info += f" · {st['running_as']}"
        # the distro name lives in About — the bar keeps uptime + identity so
        # it never ellipsizes
        self.bar_info.set_text(info)

        queries = dns.get("queries", 0)
        blocked = dns.get("blocked", 0)
        listening = bool(dns.get("listening"))
        self.dns_num.set_text(fmt_num(queries))
        self.dns_blocked.set_text(f"{fmt_num(blocked)} blocked")
        rate = float(dns.get("block_rate") or 0)
        self.dns_rate.set_text(f"{rate:.1f}% blocked")
        self.dns_bar.set_fraction(min(1.0, max(0.0, rate / 100.0)))
        upstream = str(dns.get("upstream") or "system")
        up_url = str(dns.get("upstream_url") or "")
        self.dns_up.set_text(f"upstream {upstream}" + (f" · {up_url}" if up_url else ""))
        self._set_pill(self.dns_card, "Connected" if listening and protected else ("Listening" if listening else "Off"),
                       "ok" if listening else "bad")

        last_hour = dns.get("last_hour") or {}
        self.hour_num.set_text(fmt_num(last_hour.get("total", 0)))
        hb = int(last_hour.get("blocked", 0))
        self.hour_blocked.set_text(f"{fmt_num(hb)} blocked")
        ht = int(last_hour.get("total", 0)) or 1
        self.hour_bar.set_fraction(min(1.0, hb / ht))

        explicit = int(fw.get("apps_blocked", 0) or 0)
        self.fw_num.set_text(str(explicit))
        self.fw_policy.set_text(f"policy {str(fw.get('policy') or 'allow')}")
        self.fw_dropped.set_text(f"{fmt_num(fw.get('dropped_packets', 0))} packets dropped")
        self._set_pill(self.fw_card, "Enforcing" if fw.get("enabled") else "Off",
                       "ok" if fw.get("enabled") else "dim")

        self._set_pill(self.proxy_card, "Active" if proxy.get("enabled") else "Inactive",
                       "accent" if proxy.get("enabled") else "dim")
        self.proxy_num.set_text(str(proxy.get("endpoint") or "inactive"))
        if not proxy.get("enabled"):
            self.proxy_num.set_text("inactive")
        self.proxy_stats.set_text(f"{fmt_num(proxy.get('relayed', 0))} relayed · "
                                  f"{fmt_num(proxy.get('active_conns', 0))} open")
        self.proxy_sync = True
        self.proxy_switch.set_active(bool(proxy.get("enabled")))
        self.proxy_sync = False

        self.start_stop.set_label("STOP" if protected else "START")
        want = "destructive-action" if protected else "suggested-action"
        # only touch the style context when the state actually flips —
        # re-adding the classes on every 3s poll makes the button repaint
        for cls in ("suggested-action", "destructive-action"):
            if cls != want and cls in self.start_stop.get_css_classes():
                self.start_stop.remove_css_class(cls)
        if want not in self.start_stop.get_css_classes():
            self.start_stop.add_css_class(want)

        # Android: deck dims to 35 % while protection is off.  The ring only
        # spins while a start/stop request is in flight — a constantly
        # animating border reads as a flickering button.
        if protected:
            self.grid.remove_css_class("rt-dim")
        else:
            self.grid.add_css_class("rt-dim")
        self._set_ring(not self.start_stop.get_sensitive())

    # -- start ring --------------------------------------------------------
    def _set_ring(self, active: bool) -> None:
        if active and self._ring_id is None:
            self._ring_id = GLib.timeout_add(170, self._ring_tick)
        elif not active and self._ring_id is not None:
            GLib.source_remove(self._ring_id)
            self._ring_id = None
            self._ring_stage = 2
            for i in (1, 2, 3):
                self.ring.remove_css_class(f"g{i}")

    def _ring_tick(self) -> bool:
        if self._ring_id is None:
            return False
        self._ring_stage = (self._ring_stage % 3) + 1
        for i in (1, 2, 3):
            self.ring.remove_css_class(f"g{i}")
        self.ring.add_css_class(f"g{self._ring_stage}")
        return True

    def _set_pill(self, card_widget: Gtk.Box, text: str, css: str) -> None:
        head = card_widget.get_first_child()
        widget = None
        stack = [head]
        while stack and widget is None:
            node = stack.pop()
            child = node.get_first_child() if hasattr(node, "get_first_child") else None
            while child is not None:
                if isinstance(child, Gtk.Label) and child.has_css_class("rt-pill"):
                    widget = child
                    break
                stack.append(child)
                child = child.get_next_sibling()
        if widget is None:
            return
        widget.set_text(text)
        for cls in ("ok", "bad", "warn", "dim", "accent"):
            widget.remove_css_class(cls)
        widget.add_css_class(css)

    def _loaded_activity(self, data: dict) -> None:
        events = list(data.get("events") or [])
        clear(self.act_body)
        if not events:
            self.act_body.append(label("No activity yet", ("rt-sub",)))
            return
        for event in events[:6]:
            action = str(event.get("action") or "")
            blocked = action in ("blocked", "drop", "block")
            dot = Gtk.Label(label="●")
            dot.add_css_class("bad" if blocked else "ok")
            dot.set_opacity(1)
            box = row_widget(
                str(event.get("name") or "—"),
                f"{event.get('kind', '')} · {action} · {fmt_time(event.get('t'))}"
                + (f" · {event.get('reason')}" if event.get("reason") else ""),
                suffix=None,
                prefix=dot,
            )
            self.act_body.append(box)

    def _loaded_apps(self, data: dict) -> None:
        apps = list(data.get("apps") or [])
        policy = str(data.get("policy") or "allow")
        explicit = [a for a in apps if a.get("explicit")]
        blocked = [a for a in apps if str(a.get("action")) == "block"]
        self.apps_num.set_text(f"{len(explicit)}/{len(apps)}")
        clear(self.apps_chips)
        self.apps_chips.append(chip(f"{len(blocked)} blocked", "bad" if blocked else "dim"))
        self.apps_chips.append(chip(f"{len(apps) - len(blocked)} allowed", "ok"))
        self.apps_chips.append(chip(f"policy {policy}", "accent"))
        self._set_pill(self.apps_card, f"{len(apps)} seen", "dim")

        clear(self.apps_list)
        busy = sorted(apps, key=lambda a: -(int(a.get("conns") or 0)))[:5]
        if not busy:
            self.apps_list.append(label("No apps holding connections", ("rt-sub",)))
        for i, app in enumerate(busy):
            if i:
                self.apps_list.append(sep())
            action = str(app.get("action") or "allow")
            name = str(app.get("name") or f"uid {app.get('uid')}")
            self.apps_list.append(row_widget(
                name, f"{app.get('conns', 0)} conn · {fmt_num(app.get('packets', 0))} pkt",
                suffix=chip("block" if action == "block" else "allow",
                            "bad" if action == "block" else "ok")))

    def _paint_heatmap(self, data: dict) -> None:
        hourly = list(data.get("hourly") or [])
        peak = max([int(h.get("total") or 0) for h in hourly] or [0])
        total_all = sum(int(h.get("total") or 0) for h in hourly)
        blocked_all = sum(int(h.get("blocked") or 0) for h in hourly)
        clear(self.heat_strip)
        for slot in hourly:
            total = int(slot.get("total") or 0)
            blocked = int(slot.get("blocked") or 0)
            cell = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=0)
            cell.set_hexpand(True)
            cell.set_valign(Gtk.Align.END)
            cell.set_size_request(-1, 54)
            cell.add_css_class("rt-heat-cell")
            when = time.strftime("%H:00", time.localtime(int(slot.get("t") or 0)))
            cell.set_tooltip_text(f"{when} · {fmt_num(total)} queries · {fmt_num(blocked)} blocked")
            filler = Gtk.Box()
            filler.set_vexpand(True)
            cell.append(filler)
            if total and peak:
                px = max(4, int(round(46 * total / peak)))
                blk = int(round(px * blocked / total)) if total else 0
                allow = max(0, px - blk)
                if allow:
                    bar = Gtk.Box()
                    bar.set_size_request(-1, allow)
                    bar.add_css_class("rt-heat-fill")
                    if total / peak < 0.15:
                        bar.add_css_class("low")
                    cell.append(bar)
                if blk:
                    bar = Gtk.Box()
                    bar.set_size_request(-1, blk)
                    bar.add_css_class("rt-heat-block")
                    cell.append(bar)
            else:
                bar = Gtk.Box()
                bar.set_size_request(-1, 3)
                bar.add_css_class("rt-heat-empty")
                cell.append(bar)
            self.heat_strip.append(cell)
        self.heat_peak.set_text(f"peak {fmt_num(peak)}/h · {fmt_num(total_all)} queries · "
                                f"{fmt_num(blocked_all)} blocked")
        self.heat_empty.set_visible(not hourly or total_all == 0)
        if hourly and total_all:
            self._set_pill(self.heat_card, f"{fmt_num(blocked_all)} blocked", "dim")

    def _loaded_stats(self, data: dict) -> None:
        self._paint_heatmap(data)
        top = list(data.get("top_blocked") or [])
        if top:
            self.hour_top.set_text(f"top blocked {top[0].get('domain')} · {fmt_num(top[0].get('count'))}")
        page = self.win.pages.get("stats")
        if isinstance(page, StatsPage):
            page.accept(data)

    def _on_start_stop(self, *_a) -> None:
        st = self.win.status or {}
        target = not bool(st.get("protected"))
        self.start_stop.set_sensitive(False)
        self._set_ring(True)

        def done(_data) -> None:
            self.start_stop.set_sensitive(True)
            self.win.toast("Protection started" if target else "Protection stopped")
            self.win.poll(force=True)
            self.win.refresh_all()
            self._paint_status()

        def failed(message: str) -> None:
            self.start_stop.set_sensitive(True)
            self.win.toast(message)
            self._paint_status()

        api("POST", "/api/protected", {"on": target}, ok=done, err=failed)

    def _on_pause(self, *_a) -> None:
        dialog = Adw.MessageDialog.new(self.win, "Pause protection?",
                                       "Filtering stops now and restarts automatically. "
                                       "Keep the app open while paused.")
        dialog.add_response("cancel", "Cancel")
        dialog.add_response("5", "5 min")
        dialog.add_response("15", "15 min")
        dialog.add_response("60", "1 hour")
        dialog.set_response_appearance("15", Adw.ResponseAppearance.SUGGESTED)
        dialog.set_default_response("cancel")
        dialog.set_close_response("cancel")

        def confirmed(_d, response: str) -> None:
            if response == "cancel":
                return
            minutes = int(response)
            api("POST", "/api/protected", {"on": False},
                ok=lambda _x: self._paused(minutes),
                err=lambda e: self.win.toast(e))

        dialog.connect("response", confirmed)
        dialog.present()

    def _paused(self, minutes: int) -> None:
        self.win.toast(f"Paused for {minutes} min — it resumes automatically")
        self.win.poll(force=True)

        def resume() -> bool:
            api("POST", "/api/protected", {"on": True},
                ok=lambda _x: (self.win.toast("Protection resumed"),
                               self.win.poll(force=True), self.win.refresh_all()))
            return False

        GLib.timeout_add_seconds(minutes * 60, resume)

    def _on_proxy_switch(self, switch, _prop) -> None:
        if self.proxy_sync:
            return
        target = switch.get_active()
        def failed(message: str) -> None:
            self.win.toast(message)
            self.proxy_sync = True
            switch.set_active(not target)
            self.proxy_sync = False

        api("POST", "/api/proxy/toggle", {"enabled": target},
            ok=lambda _d: (self.win.toast("Proxy enabled" if target else "Proxy disabled"),
                           self.win.refresh_all()),
            err=failed)


# --------------------------------------------------------------------------- #
# firewall / apps
# --------------------------------------------------------------------------- #
class FirewallPage(Page):
    title = "Firewall"
    icon = ICONS["firewall"]

    def build(self) -> Gtk.Widget:
        root = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
        root.set_margin_top(16)
        root.set_margin_bottom(8)
        root.set_margin_start(18)
        root.set_margin_end(18)

        # policy card ------------------------------------------------------
        policy_row = Gtk.Box(spacing=10)
        self.allow_btn = Gtk.ToggleButton(label="Allow by default")
        self.block_btn = Gtk.ToggleButton(label="Block by default")
        self.allow_btn.connect("clicked", lambda *_: self._set_policy("allow"))
        self.block_btn.connect("clicked", lambda *_: self._set_policy("block"))
        policy_row.append(linked(self.allow_btn, self.block_btn))
        self.policy_hint = label("—", ("rt-sub",))
        self.policy_hint.set_valign(Gtk.Align.CENTER)
        policy_row.append(self.policy_hint)
        bulk = Gtk.Box(spacing=6)
        block_all = Gtk.Button(label="Block all")
        block_all.connect("clicked", self._bulk, "block", "Block every app?")
        allow_all = Gtk.Button(label="Allow all")
        allow_all.connect("clicked", self._bulk, "allow", "Allow every app?")
        reset = Gtk.Button(label="Reset rules")
        reset.connect("clicked", self._reset_all)
        for btn in (block_all, allow_all, reset):
            btn.add_css_class("flat")
            bulk.append(btn)
        spacer = Gtk.Box()
        spacer.set_hexpand(True)
        policy_row.append(spacer)
        policy_row.append(bulk)
        pcard, pbody = card("DEFAULT POLICY", extra=None)
        pbody.append(policy_row)
        self.policy_counts = label("scanning apps…", ("rt-sub",))
        pbody.append(self.policy_counts)
        root.append(pcard)

        # toolbar ----------------------------------------------------------
        tools = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10)
        self.search = Gtk.SearchEntry(placeholder_text="Search by name, uid or path")
        self.search.set_hexpand(True)
        self.search.connect("search-changed", self._on_search)
        bar = Gtk.Box(spacing=10)
        bar.append(self.search)
        self.spin = spinner()
        self.refresh_btn = icon_button("view-refresh-symbolic", "Rescan /proc", self._rescan)
        bar.append(self.refresh_btn)
        bar.append(self.spin)
        root.append(bar)

        chips = Gtk.Box(spacing=6)
        chips.add_css_class("rt-chips")
        self.filters: dict[str, Gtk.ToggleButton] = {}
        for i, (key, text) in enumerate((("all", "All"), ("allowed", "Allowed"),
                                         ("blocked", "Blocked"), ("explicit", "Explicit rules"))):
            btn = toggle_chip(text, active=(i == 0))
            btn.connect("toggled", self._on_filter, key)
            self.filters[key] = btn
            chips.append(btn)
        sort = Gtk.DropDown.new_from_strings(["Sort: name", "Sort: uid", "Sort: path"])
        sort.set_valign(Gtk.Align.CENTER)
        sort.connect("notify::selected", self._on_sort)
        spacer = Gtk.Box()
        spacer.set_hexpand(True)
        chips.append(spacer)
        chips.append(sort)
        self.sort_widget = sort
        root.append(chips)

        self.list = Gtk.ListBox(selection_mode=Gtk.SelectionMode.NONE)
        self.list.add_css_class("rt-card")
        self.list.set_valign(Gtk.Align.START)
        scroller = Gtk.ScrolledWindow(vexpand=True, hscrollbar_policy=Gtk.PolicyType.NEVER)
        scroller.set_child(self.list)
        root.append(scroller)
        return root

    # -- data --------------------------------------------------------------
    def load(self) -> None:
        self.spin.start()
        self.get("/api/apps", ok=self._loaded, err=lambda e: (self.spin.stop(), self._fail(e)))

    def _loaded(self, data: dict) -> None:
        self.spin.stop()
        self.data = dict(data)
        self.apps = list(data.get("apps") or [])
        self.policy = str(data.get("policy") or "allow")
        self.allow_btn.set_active(self.policy == "allow")
        self.block_btn.set_active(self.policy == "block")
        self.policy_hint.set_text(
            "only apps you block are filtered" if self.policy == "allow"
            else "everything is filtered except apps you allow")
        self.render()

    def render(self) -> None:
        apps = getattr(self, "apps", [])
        policy = getattr(self, "policy", "allow")
        needle = self.search.get_text().strip().lower()
        flt = next((k for k, b in self.filters.items() if b.get_active()), "all")
        sort_idx = int(self.sort_widget.get_selected() or 0)
        rows = []
        for app in apps:
            action = str(app.get("action") or "allow")
            explicit = bool(app.get("explicit"))
            if flt == "allowed" and action == "block":
                continue
            if flt == "blocked" and action != "block":
                continue
            if flt == "explicit" and not explicit:
                continue
            name = str(app.get("name") or f"uid {app.get('uid')}")
            exe = str(app.get("exe") or "")
            if needle and needle not in name.lower() and needle not in exe.lower() \
                    and needle not in str(app.get("uid")):
                continue
            rows.append((name, app))
        if sort_idx == 1:
            rows.sort(key=lambda r: int(r[1].get("uid") or 0))
        elif sort_idx == 2:
            rows.sort(key=lambda r: str(r[1].get("exe") or ""))
        else:
            rows.sort(key=lambda r: r[0].lower())

        clear(self.list)
        if not rows:
            empty = label("No apps match this filter", ("rt-sub",))
            empty.set_margin_top(24)
            empty.set_margin_bottom(24)
            holder = Gtk.Box()
            holder.append(empty)
            self.list.append(holder)
        for name, app in rows:
            self.list.append(self._row(name, app))

        blocked = sum(1 for a in apps if str(a.get("action")) == "block")
        explicit = sum(1 for a in apps if a.get("explicit"))
        self.policy_counts.set_text(
            f"{len(rows)} shown · {len(apps)} discovered · "
            f"{blocked} blocked ({explicit} with explicit rules) · policy {policy}")

    def _row(self, name: str, app: dict) -> Gtk.Widget:
        uid = int(app.get("uid") or 0)
        action = str(app.get("action") or "allow")
        exe = str(app.get("exe") or "")
        subtitle = (f"uid {uid} · {exe or 'no path'} · {app.get('conns', 0)} conn · "
                    f"{fmt_num(app.get('packets', 0))} pkt")
        if app.get("dropped"):
            subtitle += f" · {fmt_num(app.get('dropped'))} dropped"
        if app.get("explicit"):
            subtitle += " · explicit rule"
        switch = Gtk.Switch(active=action == "block")
        switch.set_valign(Gtk.Align.CENTER)
        switch.connect("notify::active", self._on_switch, app)
        info = icon_button("dialog-information-symbolic", "App details",
                           lambda *_a, a=app: self._details(a))
        info.add_css_class("flat")
        box = row_widget(name, subtitle, suffix=None, prefix=Gtk.Image.new_from_icon_name(
            "application-x-executable-symbolic"))
        tail = Gtk.Box(spacing=8)
        tail.append(info)
        tail.append(switch)
        box.append(tail)
        return box

    # -- actions -----------------------------------------------------------
    def _rescan(self, *_a) -> None:
        self.spin.start()
        self.post("/api/apps/refresh", {},
                  ok=lambda _d: self.load(),
                  err=lambda e: (self.spin.stop(), self._fail(e)))

    def _bulk(self, _btn, action: str, heading: str) -> None:
        dialog = Adw.MessageDialog.new(
            self.win, heading,
            "Explicit rules will be written for every discovered app. "
            "Use “Reset rules” to go back to the default policy only.")
        dialog.add_response("cancel", "Cancel")
        dialog.add_response("go", "Apply")
        dialog.set_response_appearance(
            "go", Adw.ResponseAppearance.DESTRUCTIVE if action == "block"
            else Adw.ResponseAppearance.SUGGESTED)
        dialog.set_default_response("cancel")
        dialog.set_close_response("cancel")
        dialog.connect("response", self._bulk_confirmed, action)
        dialog.present()

    def _bulk_confirmed(self, dialog, response: str, action: str) -> None:
        if response != "go":
            return
        apps = list(getattr(self, "apps", []))
        self.spin.start()

        def work() -> None:
            try:
                for app in apps:
                    call("POST", "/api/apps", {"uid": int(app["uid"]), "action": action})
            except ApiError as exc:  # type: ignore[misc]
                GLib.idle_add(self._fail, str(exc))
            GLib.idle_add(self.load)
            GLib.idle_add(lambda: False)

        threading.Thread(target=work, daemon=True).start()
        self.win.toast(f"Setting {len(apps)} apps to {action}…")

    def _on_search(self, *_a) -> None:
        if getattr(self, "_search_src", None):
            GLib.source_remove(self._search_src)
        self._search_src = GLib.timeout_add(150, self._search_fire)

    def _search_fire(self) -> bool:
        self._search_src = None
        self.render()
        return False

    def _on_filter(self, button, key: str) -> None:
        if button.get_active():
            for other, btn in self.filters.items():
                if other != key:
                    btn.set_active(False)
            self.render()

    def _on_sort(self, *_a) -> None:
        self.render()

    def _on_switch(self, switch, _prop, app: dict) -> None:
        want_block = switch.get_active()
        current = str(app.get("action")) == "block"
        if want_block == current:
            return
        uid = int(app.get("uid"))
        action = "block" if want_block else "allow"

        def done(_d) -> None:
            self.win.toast(f"{app.get('name') or uid}: {action}")
            self.load()

        def failed(message: str) -> None:
            self.win.toast(message)
            switch.set_active(not want_block)

        api("POST", "/api/apps", {"uid": uid, "action": action}, ok=done, err=failed)

    def _set_policy(self, policy: str) -> None:
        if getattr(self, "policy", None) == policy:
            return

        def done(_d) -> None:
            self.win.toast(f"Default policy: {policy}")
            self.load()

        api("POST", "/api/policy", {"policy": policy}, ok=done,
            err=lambda e: (self.win.toast(e), self.load()))

    def _reset_all(self, *_a) -> None:
        dialog = Adw.MessageDialog.new(self.win, "Reset every app rule?",
                                       "Explicit block/allow rules for all apps will be removed. "
                                       "The default policy stays unchanged.")
        dialog.add_response("cancel", "Cancel")
        dialog.add_response("reset", "Reset rules")
        dialog.set_response_appearance("reset", Adw.ResponseAppearance.DESTRUCTIVE)
        dialog.set_default_response("cancel")
        dialog.set_close_response("cancel")
        dialog.connect("response", self._reset_confirmed)
        dialog.present()

    def _reset_confirmed(self, dialog, response: str) -> None:
        if response != "reset":
            return
        uids = [int(a["uid"]) for a in getattr(self, "apps", []) if a.get("explicit")]
        self.spin.start()

        def work() -> None:
            try:
                for uid in uids:
                    call("DELETE", f"/api/apps/{uid}")
            except ApiError as exc:  # type: ignore[misc]
                GLib.idle_add(self._fail, str(exc))
            GLib.idle_add(self.load)
            GLib.idle_add(lambda: False)

        threading.Thread(target=work, daemon=True).start()
        self.win.toast(f"Removed {len(uids)} rules")

    def _details(self, app: dict) -> None:
        uid = int(app.get("uid") or 0)
        name = str(app.get("name") or f"uid {uid}")
        dialog = Adw.MessageDialog.new(self.win, esc(name), "")
        body = (f"uid {uid}\n{app.get('exe') or 'unknown path'}\n\n"
                f"action: {app.get('action')}  ·  explicit: {bool(app.get('explicit'))}\n"
                f"processes: {app.get('processes', 0)}  ·  connections: {app.get('conns', 0)}\n"
                f"packets: {fmt_num(app.get('packets', 0))}  ·  dropped: {fmt_num(app.get('dropped', 0))}")
        dialog.set_body(esc(body).replace("\n", "\n"))
        dialog.add_response("close", "Close")
        dialog.add_response("reset", "Reset rule")
        dialog.add_response("allow", "Allow")
        dialog.add_response("block", "Block")
        dialog.set_response_appearance("block", Adw.ResponseAppearance.DESTRUCTIVE)
        dialog.set_response_appearance("allow", Adw.ResponseAppearance.SUGGESTED)
        dialog.set_default_response("close")
        dialog.set_close_response("close")
        dialog.connect("response", self._detail_response, app)
        dialog.present()

    def _detail_response(self, dialog, response: str, app: dict) -> None:
        uid = int(app.get("uid") or 0)
        if response == "reset":
            self.delete(f"/api/apps/{uid}", ok=lambda _d: (self.win.toast("Rule removed"),
                                                           self.load()))
        elif response in ("allow", "block"):
            api("POST", "/api/apps", {"uid": uid, "action": response},
                ok=lambda _d: (self.win.toast(f"{app.get('name') or uid}: {response}"),
                               self.load()))


# --------------------------------------------------------------------------- #
# dns: upstream, domain rules, blocklists, tester
# --------------------------------------------------------------------------- #
UPSTREAMS = ("system", "doh", "dot", "plain")
UPSTREAM_LABELS = ("System DNS", "DNS over HTTPS", "DNS over TLS", "Plain (UDP/TCP)")
BLOCK_MODES = ("sinkhole", "nxdomain", "servfail", "refused")
BLOCK_MODE_LABELS = ("Sinkhole — 0.0.0.0", "NXDOMAIN", "SERVFAIL", "REFUSED")
MODES = ("both", "dns", "firewall")
MODE_LABELS = ("DNS + Firewall", "DNS only", "Firewall only")


class DnsPage(Page):
    title = "DNS"
    icon = ICONS["dns"]

    def build(self) -> Gtk.Widget:
        root = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=14)
        root.set_margin_top(16)
        root.set_margin_bottom(8)
        root.set_margin_start(18)
        root.set_margin_end(18)

        # upstream ---------------------------------------------------------
        self.apply_up = Gtk.Button(label="Apply")
        self.apply_up.add_css_class("suggested-action")
        self.apply_up.connect("clicked", self._apply_upstream)
        self.listen_lbl = label("", ("rt-sub",))
        self.listen_lbl.set_ellipsize(Pango.EllipsizeMode.END)
        up_tools = Gtk.Box(spacing=8)
        up_tools.append(self.listen_lbl)
        up_tools.append(self.apply_up)
        ucard, ubody = card("UPSTREAM RESOLVER", extra=up_tools)
        up_row = Gtk.Box(spacing=10)
        self.up_type = Gtk.DropDown.new_from_strings(list(UPSTREAM_LABELS))
        self.up_type.set_valign(Gtk.Align.CENTER)
        self.up_type.connect("notify::selected", self._on_upstream_type)
        up_row.append(self.up_type)
        self.up_url = Gtk.Entry(placeholder_text="https://dns.quad9.net/dns-query")
        self.up_url.set_hexpand(True)
        up_row.append(self.up_url)
        ubody.append(up_row)
        hijack_row = Gtk.Box(spacing=10)
        self.hijack = Gtk.Switch(valign=Gtk.Align.CENTER)
        self.hijack.connect("notify::active", self._on_hijack)
        self.hijack_sync = False
        self.hijack_lbl = label("Redirect all port 53 traffic into the local resolver", ("rt-sub",))
        hijack_row.append(self.hijack_lbl)
        hijack_row.append(self.hijack)
        ubody.append(hijack_row)
        root.append(ucard)

        # blocked answer ----------------------------------------------------
        mcard, mbody = card("BLOCKED ANSWER")
        mode_row = Gtk.Box(spacing=10)
        mode_lbl = label("Reply sent for every blocked domain", ("rt-sub",))
        mode_lbl.set_hexpand(True)
        mode_lbl.set_valign(Gtk.Align.CENTER)
        self.block_sync = False
        self.block_dd = Gtk.DropDown.new_from_strings(list(BLOCK_MODE_LABELS))
        self.block_dd.set_valign(Gtk.Align.CENTER)
        self.block_dd.connect("notify::selected", self._on_block_mode)
        mode_row.append(mode_lbl)
        mode_row.append(self.block_dd)
        mbody.append(mode_row)
        mbody.append(label(
            "sinkhole answers 0.0.0.0 · nxdomain says the name does not exist · "
            "servfail / refused hide the block entirely", ("rt-sub",)))
        root.append(mcard)

        # domain rules -----------------------------------------------------
        entry_row = Gtk.Box(spacing=8)
        self.domain = Gtk.Entry(placeholder_text="example.com")
        self.domain.set_hexpand(True)
        self.domain.connect("activate", lambda *_: self._add_domain("block"))
        entry_row.append(self.domain)
        block_btn = Gtk.Button(label="Block")
        block_btn.add_css_class("destructive-action")
        block_btn.connect("clicked", lambda *_: self._add_domain("block"))
        allow_btn = Gtk.Button(label="Allow")
        allow_btn.add_css_class("suggested-action")
        allow_btn.connect("clicked", lambda *_: self._add_domain("allow"))
        entry_row.append(block_btn)
        entry_row.append(allow_btn)
        self.rules_total = label("", ("rt-sub",))
        rcard, rbody = card("DOMAIN RULES", extra=self.rules_total)
        rbody.append(entry_row)
        self.rules_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=0)
        rbody.append(self.rules_box)
        root.append(rcard)

        # blocklists -------------------------------------------------------
        self.list_spin = spinner()
        refresh_btn = icon_button("view-refresh-symbolic", "Re-download all enabled lists",
                                  lambda *_: self._refresh_lists())
        self.lists_total = label("—", ("rt-sub",))
        head_tools = Gtk.Box(spacing=8)
        head_tools.append(self.lists_total)
        head_tools.append(refresh_btn)
        head_tools.append(self.list_spin)
        bcard, bbody = card("BLOCKLISTS", extra=head_tools)
        self.cats_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=0)
        bbody.append(self.cats_box)
        custom_head = Gtk.Box(spacing=8)
        custom_head.set_margin_top(12)
        custom_head.append(label("CUSTOM LISTS", ("rt-section",)))
        self.custom_total = label("", ("rt-sub",))
        custom_head.append(self.custom_total)
        bbody.append(custom_head)
        self.custom_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=0)
        bbody.append(self.custom_box)
        add_row = Gtk.Box(spacing=8)
        self.custom_url = Gtk.Entry(placeholder_text="https://example.com/list.txt")
        self.custom_url.set_hexpand(True)
        add_btn = Gtk.Button(icon_name="list-add-symbolic", tooltip_text="Add custom list")
        add_btn.connect("clicked", lambda *_: self._add_custom())
        self.custom_url.connect("activate", lambda *_: self._add_custom())
        add_row.append(self.custom_url)
        add_row.append(add_btn)
        bbody.append(add_row)
        root.append(bcard)

        # tester -----------------------------------------------------------
        test_row = Gtk.Box(spacing=8)
        self.test_domain = Gtk.Entry(placeholder_text="doubleclick.net")
        self.test_domain.set_hexpand(True)
        self.test_domain.connect("activate", lambda *_: self._test())
        test_btn = Gtk.Button(label="Test")
        test_btn.connect("clicked", lambda *_: self._test())
        test_row.append(self.test_domain)
        test_row.append(test_btn)
        self.test_result = label("Check whether a domain is blocked, and by what.", ("rt-sub",))
        self.test_result.set_wrap(True)
        tcard, tbody = card("TEST A DOMAIN")
        tbody.append(test_row)
        tbody.append(self.test_result)
        root.append(tcard)
        return self._scroll(root)

    # -- load --------------------------------------------------------------
    def load(self) -> None:
        self.get("/api/dns", ok=self._loaded_dns)
        self.get("/api/blocklists", ok=self._loaded_lists)

    def _loaded_dns(self, data: dict) -> None:
        self.data = dict(data)
        upstream = data.get("upstream") or {}
        kind = str(upstream.get("type") or "system")
        if kind in UPSTREAMS:
            self.up_type.set_selected(UPSTREAMS.index(kind))
        self.up_url.set_text(str(upstream.get("url") or ""))
        self.hijack_sync = True
        self.hijack.set_active(bool(data.get("hijack")))
        self.hijack_sync = False
        mode = str(data.get("block_mode") or "sinkhole")
        if mode in BLOCK_MODES:
            self.block_sync = True
            self.block_dd.set_selected(BLOCK_MODES.index(mode))
            self.block_sync = False
        self.listen_lbl.set_text(f"listening {data.get('listen') or '—'} · "
                                 f"{fmt_num(data.get('queries', 0))} queries · "
                                 f"{fmt_num(data.get('blocked', 0))} blocked")
        self._render_rules(data)

    def _render_rules(self, data: dict) -> None:
        clear(self.rules_box)
        blocked = list(data.get("block") or [])
        allowed = list(data.get("allow") or [])
        self.rules_total.set_text(f"{len(blocked)} blocked · {len(allowed)} allowed")
        if not blocked and not allowed:
            empty = label("No manual rules yet — add one above.", ("rt-sub",))
            empty.set_margin_top(6)
            empty.set_margin_bottom(6)
            self.rules_box.append(empty)
            return
        for kind, domains in (("bad", blocked), ("ok", allowed)):
            for domain in domains:
                suffix = Gtk.Box(spacing=6)
                suffix.append(chip("block" if kind == "bad" else "allow", kind))
                remove = icon_button("user-trash-symbolic", "Remove rule",
                                     lambda *_a, d=domain: self._remove_domain(d))
                remove.add_css_class("flat")
                suffix.append(remove)
                self.rules_box.append(row_widget(domain, None, suffix=suffix))
                self.rules_box.append(sep())

    def _loaded_lists(self, data: dict) -> None:
        self.data_lists = dict(data)
        cats = list(data.get("categories") or [])
        custom = list(data.get("custom") or [])
        totals = data.get("totals") or {}
        enabled = sum(1 for c in cats if c.get("enabled")) + \
            sum(1 for c in custom if c.get("enabled"))
        self.lists_total.set_text(
            f"{enabled} enabled · {fmt_num(totals.get('domains', 0))} domains")

        clear(self.cats_box)
        for i, cat in enumerate(cats):
            if i:
                self.cats_box.append(sep())
            domains = int(cat.get("domains") or 0)
            source = str(cat.get("source") or "").rsplit("/", 1)[-1]
            parts = []
            if domains:
                parts.append(f"{fmt_num(domains)} domains")
            if source:
                parts.append(source)
            subtitle = " · ".join(parts) or "no domain count yet"
            if cat.get("last_error"):
                subtitle += f" · error: {str(cat['last_error'])[:60]}"
            switch = Gtk.Switch(active=bool(cat.get("enabled")))
            switch.set_valign(Gtk.Align.CENTER)
            switch.connect("notify::active", self._on_cat_toggle, cat)
            self.cats_box.append(row_widget(str(cat.get("name") or cat.get("id")),
                                            subtitle, suffix=switch))

        clear(self.custom_box)
        if not custom:
            self.custom_box.append(label("No custom lists", ("rt-sub",)))
        for entry in custom:
            domains = int(entry.get("domains") or 0)
            subtitle = str(entry.get("url") or "")
            if domains:
                subtitle = f"{fmt_num(domains)} domains · {subtitle}"
            if entry.get("last_error"):
                subtitle += f" · error: {str(entry['last_error'])[:60]}"
            suffix = Gtk.Box(spacing=6)
            remove = icon_button("user-trash-symbolic", "Delete list",
                                 lambda *_a, cid=str(entry.get("id")): self._remove_custom(cid))
            remove.add_css_class("flat")
            suffix.append(remove)
            switch = Gtk.Switch(active=bool(entry.get("enabled")))
            switch.set_valign(Gtk.Align.CENTER)
            switch.connect("notify::active", self._on_custom_toggle, entry)
            suffix.append(switch)
            self.custom_box.append(row_widget(str(entry.get("url")), subtitle, suffix=suffix))

    # -- actions -----------------------------------------------------------
    def _on_upstream_type(self, *_a) -> None:
        pass  # applied explicitly with the Apply button

    def _apply_upstream(self, *_a) -> None:
        kind = UPSTREAMS[int(self.up_type.get_selected() or 0)]
        payload = {"type": kind, "url": self.up_url.get_text().strip()}
        self.apply_up.set_sensitive(False)
        self.post("/api/dns/upstream", payload,
                  ok=lambda _d: (self.apply_up.set_sensitive(True),
                                 self.win.toast("Upstream updated"), self.load()),
                  err=lambda e: (self.apply_up.set_sensitive(True), self._fail(e)))

    def _on_hijack(self, switch, _prop) -> None:
        if self.hijack_sync:
            return
        target = switch.get_active()
        self.post("/api/dns/hijack", {"enabled": target},
                  ok=lambda _d: (self.win.toast("Port 53 redirect " + ("on" if target else "off")),
                                 self.load()),
                  err=lambda e: (self._fail(e), setattr(self, "hijack_sync", True),
                                 switch.set_active(not target),
                                 setattr(self, "hijack_sync", False)))

    def _on_block_mode(self, dd, _prop) -> None:
        if getattr(self, "block_sync", False):
            return
        mode = BLOCK_MODES[int(dd.get_selected() or 0)]
        self.post("/api/dns/blockmode", {"mode": mode},
                  ok=lambda _d: (self.win.toast(f"Blocked answers: {mode}"), self.load()),
                  err=lambda e: (self._fail(e), self.load()))

    def _add_domain(self, action: str) -> None:
        domain = self.domain.get_text().strip().lower().lstrip(".")
        if not domain:
            self.win.toast("Enter a domain first")
            return
        self.post("/api/dns/domain", {"domain": domain, "action": action},
                  ok=lambda _d: (self.domain.set_text(""), self.win.toast(f"{domain}: {action}"),
                                 self.load()),
                  err=lambda e: self._fail(e))

    def _remove_domain(self, domain: str) -> None:
        self.delete(f"/api/dns/domain/{urllib.parse.quote(domain, safe='')}",
                    ok=lambda _d: (self.win.toast(f"Removed {domain}"), self.load()))

    def _on_cat_toggle(self, switch, _prop, cat: dict) -> None:
        target = switch.get_active()
        self.post("/api/blocklists", {"id": str(cat.get("id")), "enabled": target},
                  ok=lambda _d: self.load(),
                  err=lambda e: (self._fail(e), switch.set_active(not target)))

    def _on_custom_toggle(self, switch, _prop, entry: dict) -> None:
        target = switch.get_active()
        self.post("/api/blocklists", {"id": str(entry.get("id")), "enabled": target},
                  ok=lambda _d: self.load(),
                  err=lambda e: (self._fail(e), switch.set_active(not target)))

    def _add_custom(self) -> None:
        url = self.custom_url.get_text().strip()
        if not url.startswith(("http://", "https://")):
            self.win.toast("Enter an http(s) URL")
            return
        self.post("/api/blocklists/custom", {"url": url, "enabled": True},
                  ok=lambda _d: (self.custom_url.set_text(""), self.win.toast("List added"),
                                 self.load()))

    def _remove_custom(self, item_id: str) -> None:
        self.delete(f"/api/blocklists/custom/{urllib.parse.quote(item_id, safe='')}",
                    ok=lambda _d: (self.win.toast("List removed"), self.load()))

    def _refresh_lists(self, *_a) -> None:
        self.list_spin.start()
        self.post("/api/blocklists/refresh", {},
                  ok=lambda _d: (self.list_spin.stop(), self.win.toast("Lists refreshed"),
                                 self.load()),
                  err=lambda e: (self.list_spin.stop(), self._fail(e)),
                  timeout=300)

    def _test(self, *_a) -> None:
        domain = self.test_domain.get_text().strip()
        if not domain:
            return
        self.test_result.set_text("testing…")
        self.post("/api/blocklists/test", {"domain": domain},
                  ok=lambda d: self._test_done(domain, d),
                  err=lambda e: setattr(self.test_result, "label", f"error: {e}"))

    def _test_done(self, domain: str, data: dict) -> None:
        blocked = bool(data.get("blocked"))
        reason = data.get("reason")
        text = f"{domain} is {'BLOCKED' if blocked else 'ALLOWED'}"
        if reason:
            text += f" · {reason}"
        elif blocked:
            text += " · by an enabled list"
        self.test_result.set_text(text)
        self.test_result.add_css_class("bad" if blocked else "ok")


# --------------------------------------------------------------------------- #
# logs: DNS query log + activity feed
# --------------------------------------------------------------------------- #
class LogsPage(Page):
    title = "Logs"
    icon = ICONS["logs"]
    auto_refresh = True

    def build(self) -> Gtk.Widget:
        root = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
        root.set_margin_top(12)
        root.set_margin_bottom(8)
        root.set_margin_start(18)
        root.set_margin_end(18)

        self.stack = Gtk.Stack(transition_type=Gtk.StackTransitionType.CROSSFADE)
        switcher = Gtk.StackSwitcher(stack=self.stack)
        switcher.set_halign(Gtk.Align.CENTER)

        top = Gtk.Box(spacing=10)
        holder = Gtk.Box()
        holder.set_hexpand(True)
        holder.append(switcher)
        top.append(holder)
        self.search = Gtk.SearchEntry(placeholder_text="Search domains, apps, IPs")
        self.search.set_hexpand(True)
        self.search.connect("search-changed", self._on_search)
        top.append(self.search)
        self.export_btn = Gtk.Button(label="Export CSV")
        self.export_btn.connect("clicked", self._export_csv)
        top.append(self.export_btn)
        self.clear_btn = Gtk.Button(label="Clear DNS log")
        self.clear_btn.connect("clicked", self._clear_log)
        top.append(self.clear_btn)
        top.append(icon_button("view-refresh-symbolic", "Refresh (Ctrl+R)",
                               lambda *_: self.load()))
        root.append(top)

        # filters ----------------------------------------------------------
        self.dns_filter = "all"
        self.act_filter = "all"
        self.query = ""
        self.activity: list[dict] = []
        dns_chips = Gtk.Box(spacing=6)
        for key, text in (("all", "All"), ("blocked", "Blocked"), ("allowed", "Allowed")):
            btn = toggle_chip(text, active=(key == "all"))
            btn.connect("toggled", self._on_filter, "dns", key)
            dns_chips.append(btn)
        act_chips = Gtk.Box(spacing=6)
        for key, text in (("all", "All"), ("dns", "DNS"), ("firewall", "Firewall"),
                          ("proxy", "Proxy")):
            btn = toggle_chip(text, active=(key == "all"))
            btn.connect("toggled", self._on_filter, "act", key)
            act_chips.append(btn)
        self.dns_chips = dns_chips
        self.act_chips = act_chips

        dns_page = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10)
        dns_page.append(dns_chips)
        self.dns_list = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=0)
        dns_list_card = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
        dns_list_card.add_css_class("rt-card")
        dns_list_card.append(self.dns_list)
        dns_scroll = Gtk.ScrolledWindow(hscrollbar_policy=Gtk.PolicyType.NEVER)
        holder2 = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10)
        holder2.append(dns_page)
        holder2.append(dns_list_card)
        dns_scroll.set_child(holder2)
        dns_scroll.set_vexpand(True)
        self.stack.add_named(dns_scroll, "dns")
        self.stack.get_page(dns_scroll).set_title("DNS log")

        act_page = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10)
        act_page.append(act_chips)
        self.act_list = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=0)
        act_card_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
        act_card_box.add_css_class("rt-card")
        act_card_box.append(self.act_list)
        act_page.append(act_card_box)
        act_scroll = Gtk.ScrolledWindow(hscrollbar_policy=Gtk.PolicyType.NEVER)
        act_scroll.set_child(act_page)
        act_scroll.set_vexpand(True)
        self.stack.add_named(act_scroll, "activity")
        self.stack.get_page(act_scroll).set_title("Activity")
        self.stack.set_visible_child_name("dns")
        self.stack.connect("notify::visible-child-name", self._on_tab)
        root.append(self.stack)
        return root

    def _on_tab(self, *_a) -> None:
        on_dns = self.stack.get_visible_child_name() == "dns"
        self.clear_btn.set_sensitive(on_dns)
        self.export_btn.set_sensitive(on_dns)

    def _on_search(self, *_a) -> None:
        self.query = self.search.get_text().strip().lower()
        self._loaded_dns(self.data)
        self._render_activity()

    def load(self) -> None:
        self.get("/api/dns", ok=self._loaded_dns)
        self.get("/api/activity?limit=200", ok=self._loaded_activity)

    def _filtered_dns(self) -> list[dict]:
        """DNS log rows matching the current filter + search, capped at 200."""
        out: list[dict] = []
        for entry in list(getattr(self, "data", {}).get("log") or []):
            blocked = bool(entry.get("blocked"))
            if self.dns_filter == "blocked" and not blocked:
                continue
            if self.dns_filter == "allowed" and blocked:
                continue
            if self.query and self.query not in str(entry.get("name") or "").lower() \
                    and self.query not in str(entry.get("reason") or "").lower():
                continue
            out.append(entry)
            if len(out) >= 200:
                break
        return out

    def _loaded_dns(self, data: dict) -> None:
        self.data = dict(data)
        clear(self.dns_list)
        shown = 0
        for entry in self._filtered_dns():
            shown += 1
            blocked = bool(entry.get("blocked"))
            action = "block" if not blocked else "allow"
            btn = Gtk.Button(label=action)
            btn.add_css_class("flat")
            btn.add_css_class("pill")
            btn.connect("clicked", self._quick_rule, str(entry.get("name") or ""), action)
            dot = Gtk.Label(label="●")
            dot.add_css_class("bad" if blocked else "ok")
            subtitle = (f"{entry.get('type', 'A')} · {'blocked' if blocked else 'allowed'} · "
                        f"{entry.get('client') or '—'} · {fmt_time(entry.get('t'))}")
            if entry.get("reason"):
                subtitle += f" · {entry['reason']}"
            self.dns_list.append(row_widget(str(entry.get("name") or "—"), subtitle,
                                            suffix=btn, prefix=dot))
            self.dns_list.append(sep())
        if not shown:
            empty = label("No queries match this filter", ("rt-sub",))
            empty.set_margin_top(16)
            self.dns_list.append(empty)

    def _export_csv(self, *_a) -> None:
        rows = self._filtered_dns()
        if not rows:
            self.win.toast("No DNS log rows to export")
            return
        if not hasattr(Gtk, "FileDialog"):
            self.win.toast("GTK 4.10+ is required for file dialogs")
            return
        dialog = Gtk.FileDialog(title=f"Export {len(rows)} DNS log rows")
        dialog.set_initial_name(f"rethink-dns-log-{datetime.now():%Y%m%d-%H%M%S}.csv")
        dialog.save(self.win, None, lambda d, r, rows=rows: self._export_csv_done(d, r, rows))

    def _export_csv_done(self, dialog, result, rows: list[dict]) -> None:
        try:
            gfile = dialog.save_finish(result)
        except GLib.Error:
            return
        path = gfile.get_path() if gfile else None
        if not path:
            return
        try:
            with open(path, "w", newline="", encoding="utf-8") as fh:
                writer = csv.writer(fh)
                writer.writerow(["time", "domain", "type", "verdict", "reason", "client"])
                for entry in rows:
                    writer.writerow([
                        fmt_time(entry.get("t")),
                        entry.get("name") or "",
                        entry.get("type") or "A",
                        "blocked" if entry.get("blocked") else "allowed",
                        entry.get("reason") or "",
                        entry.get("client") or "",
                    ])
            self.win.toast(f"Exported {len(rows)} rows to {path}")
        except OSError as exc:
            self._fail(f"Export failed: {exc}")

    def _loaded_activity(self, data: dict) -> None:
        self.activity = list(data.get("events") or [])
        self._render_activity()

    def _render_activity(self) -> None:
        clear(self.act_list)
        shown = 0
        for event in getattr(self, "activity", []):
            if self.act_filter != "all" and str(event.get("kind")) != self.act_filter:
                continue
            if self.query and self.query not in str(event.get("name") or "").lower() \
                    and self.query not in str(event.get("reason") or "").lower() \
                    and self.query not in str(event.get("app") or "").lower():
                continue
            shown += 1
            if shown > 200:
                break
            action = str(event.get("action") or "")
            blocked = action in ("blocked", "drop", "block")
            dot = Gtk.Label(label="●")
            dot.add_css_class("bad" if blocked else "ok")
            subtitle = (f"{event.get('kind', '')} · {action} · {fmt_time(event.get('t'))}"
                        + (f" · {event.get('reason')}" if event.get("reason") else "")
                        + (f" · uid {event.get('uid')}" if event.get("uid") else ""))
            self.act_list.append(row_widget(str(event.get("name") or "—"), subtitle, prefix=dot))
            self.act_list.append(sep())
        if not shown:
            empty = label("No events match this filter", ("rt-sub",))
            empty.set_margin_top(16)
            self.act_list.append(empty)

    def _on_filter(self, button, group: str, key: str) -> None:
        if not button.get_active():
            return
        box = self.dns_chips if group == "dns" else self.act_chips
        for child in box:
            if isinstance(child, Gtk.ToggleButton) and child is not button:
                child.set_active(False)
        if group == "dns":
            self.dns_filter = key
            self._loaded_dns(self.data)
        else:
            self.act_filter = key
            self._render_activity()

    def _quick_rule(self, _btn, domain: str, action: str) -> None:
        if not domain:
            return
        api("POST", "/api/dns/domain", {"domain": domain, "action": action},
            ok=lambda _d: (self.win.toast(f"{domain}: {action}"), self.load()))

    def _clear_log(self, *_a) -> None:
        dialog = Adw.MessageDialog.new(self.win, "Clear the DNS query log?",
                                       "The in-memory query log will be emptied.")
        dialog.add_response("cancel", "Cancel")
        dialog.add_response("clear", "Clear log")
        dialog.set_response_appearance("clear", Adw.ResponseAppearance.DESTRUCTIVE)
        dialog.set_default_response("cancel")
        dialog.set_close_response("cancel")

        def confirmed(_d, response: str) -> None:
            if response == "clear":
                api("POST", "/api/dns/clearlog", {},
                    ok=lambda _x: (self.win.toast("Log cleared"), self.load()))

        dialog.connect("response", confirmed)
        dialog.present()


# --------------------------------------------------------------------------- #
# stats
# --------------------------------------------------------------------------- #
class StatsPage(Page):
    title = "Stats"
    icon = ICONS["stats"]
    auto_refresh = True

    def build(self) -> Gtk.Widget:
        root = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=14)
        root.set_margin_top(16)
        root.set_margin_bottom(8)
        root.set_margin_start(18)
        root.set_margin_end(18)

        tiles = Gtk.Box(spacing=14)
        self.tile_total, body = card("QUERIES · 60 MIN", tight=True)
        self.num_total = label("—", ("rt-num",))
        body.append(self.num_total)
        tiles.append(self.tile_total)
        self.tile_total.set_hexpand(True)
        self.tile_blocked, body = card("BLOCKED · 60 MIN", tight=True)
        self.num_blocked = label("—", ("rt-num",))
        body.append(self.num_blocked)
        tiles.append(self.tile_blocked)
        self.tile_blocked.set_hexpand(True)
        self.tile_rate, body = card("BLOCK RATE", tight=True)
        self.num_rate = label("—", ("rt-num",))
        body.append(self.num_rate)
        tiles.append(self.tile_rate)
        self.tile_rate.set_hexpand(True)
        self.tile_top, body = card("TOP BLOCKED", tight=True)
        self.num_top = label("—", ("rt-num small",))
        self.num_top.set_ellipsize(Pango.EllipsizeMode.END)
        body.append(self.num_top)
        tiles.append(self.tile_top)
        self.tile_top.set_hexpand(True)
        root.append(tiles)

        # -- world map (Android Stats tab) ---------------------------------
        self.map_card, map_body = card("CONTACTED COUNTRIES")
        self.map_status = chip("geoip idle", "dim")
        self.map_card.get_first_child().append(self.map_status)
        self.map_pic = Gtk.Picture()
        self.map_pic.set_content_fit(Gtk.ContentFit.CONTAIN)
        self.map_pic.set_hexpand(True)
        self.map_pic.set_size_request(-1, 330)
        self.map_pic.set_can_target(False)
        self.map_placeholder = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        self.map_placeholder.set_valign(Gtk.Align.CENTER)
        self.map_placeholder.set_halign(Gtk.Align.CENTER)
        self.map_placeholder.append(
            label("No GeoIP database yet — download it once to see the "
                  "countries and providers you contact.", ("rt-sub",)))
        self.map_placeholder.set_visible(False)
        self.geo_btn = Gtk.Button(label="Download GeoIP database")
        self.geo_btn.add_css_class("suggested-action")
        self.geo_btn.set_halign(Gtk.Align.CENTER)
        self.geo_btn.connect("clicked", self._on_geo_refresh)
        left = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        left.set_hexpand(True)
        left.append(self.map_pic)
        left.append(self.map_placeholder)
        left.append(self.geo_btn)
        self.countries_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=0)
        right = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=0)
        right.set_size_request(340, -1)
        right.append(label("TOP COUNTRIES", ("rt-section",)))
        right.append(self.countries_box)
        side = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=18)
        side.append(left)
        side.append(right)
        map_body.append(side)
        root.append(self.map_card)

        # -- chart ----------------------------------------------------------
        head_right = Gtk.Box(spacing=14)
        head_right.set_valign(Gtk.Align.CENTER)
        range_box = Gtk.Box(spacing=6)
        self.range_chips: dict[str, Gtk.ToggleButton] = {}
        for key, text in (("1h", "1 hour"), ("24h", "24 hours")):
            btn = toggle_chip(text, active=(key == "1h"))
            btn.connect("toggled", self._on_range, key)
            self.range_chips[key] = btn
            range_box.append(btn)
        head_right.append(range_box)
        self.legend = Gtk.Box(spacing=8)
        self.legend.append(chip("remaining", "dim"))
        self.legend.append(chip("blocked", "bad"))
        head_right.append(self.legend)
        chart_card, chart_body = card("QUERIES PER MINUTE — LAST HOUR",
                                      extra=head_right)
        self.chart_title = chart_card.get_first_child()
        self.chart_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
        self.chart_bars = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=3,
                                  valign=Gtk.Align.END)
        self.chart_bars.set_size_request(-1, 190)
        self.chart_axis = Gtk.Box(spacing=10)
        self.axis_from = label("60 minutes ago", ("rt-sub",))
        self.chart_peak = label("", ("rt-sub",))
        self.chart_peak.set_xalign(1)
        self.axis_to = label("now", ("rt-sub",))
        self.chart_axis.append(self.axis_from)
        mid = Gtk.Box()
        mid.set_hexpand(True)
        self.chart_axis.append(mid)
        self.chart_axis.append(self.chart_peak)
        self.chart_axis.append(self.axis_to)
        self.chart_box.append(self.chart_bars)
        self.chart_box.append(self.chart_axis)
        chart_body.append(self.chart_box)
        self.chart_empty = label("No queries in this window yet.", ("rt-sub",))
        chart_body.append(self.chart_empty)
        root.append(chart_card)

        cols = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=14)
        top_card, top_body = card("MOST BLOCKED DOMAINS")
        self.top_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=0)
        top_body.append(self.top_box)
        cols.append(top_card)
        top_card.set_hexpand(True)

        type_card, type_body = card("QUERY TYPES")
        self.type_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
        type_body.append(self.type_box)
        cols.append(type_card)
        type_card.set_hexpand(True)
        root.append(cols)

        prov_card, prov_body = card("CONTACTED PROVIDERS (ASN)")
        self.prov_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=0)
        prov_body.append(self.prov_box)
        root.append(prov_card)

        self.series: list[dict] = []
        self.hourly: list[dict] = []
        self.top_blocked: list[dict] = []
        self.by_type: dict = {}
        self.range = "1h"
        self._map_key = None
        return self._scroll(root)

    # -- range switch ------------------------------------------------------
    def _on_range(self, btn, key: str) -> None:
        if not btn.get_active():
            return
        self.range = key
        self._draw_bars()
        self._retitle()

    def _retitle(self) -> None:
        day = self.range == "24h"
        window = "· 24 H" if day else "· 60 MIN"
        _set_header(self.tile_total, f"QUERIES {window}")
        _set_header(self.tile_blocked, f"BLOCKED {window}")
        _set_header(self.chart_title,
                    "QUERIES PER HOUR — LAST 24 HOURS" if day
                    else "QUERIES PER MINUTE — LAST HOUR")
        self.axis_from.set_text("24 hours ago" if day else "60 minutes ago")
        self.chart_peak.set_text(
            f"peak {self._peak()}/{'hour' if day else 'min'}")

    def _points(self) -> list[dict]:
        return self.hourly if self.range == "24h" else self.series

    def _peak(self) -> int:
        return max([int(p.get("total") or 0) for p in self._points()] + [1])

    # -- data --------------------------------------------------------------
    def load(self) -> None:
        self.get("/api/stats", ok=self.accept)
        self.get("/api/stats/countries", ok=self._geo_ok, err=self._geo_fail)

    def accept(self, data: dict) -> None:
        self.data = dict(data)
        self.series = list(data.get("series") or [])
        self.hourly = list(data.get("hourly") or [])
        self.top_blocked = list(data.get("top_blocked") or [])
        self.by_type = dict(data.get("by_type") or {})
        points = self._points()
        total = sum(int(s.get("total") or 0) for s in points)
        blocked = sum(int(s.get("blocked") or 0) for s in points)
        self.num_total.set_text(fmt_num(total))
        self.num_blocked.set_text(fmt_num(blocked))
        self.num_rate.set_text(f"{(blocked / total * 100):.1f}%" if total else "0%")
        self.num_top.set_text(str(self.top_blocked[0].get("domain")) if self.top_blocked else "—")
        self._retitle()

        clear(self.top_box)
        if not self.top_blocked:
            self.top_box.append(label("Nothing blocked yet", ("rt-sub",)))
        for i, entry in enumerate(self.top_blocked[:10]):
            if i:
                self.top_box.append(sep())
            self.top_box.append(row_widget(str(entry.get("domain")),
                                           f"{fmt_num(entry.get('count'))} queries blocked",
                                           suffix=chip(f"{fmt_num(entry.get('count'))}", "bad")))

        clear(self.type_box)
        by_type = self.by_type
        type_total = sum(int(v or 0) for v in by_type.values()) or 1
        for name, count in sorted(by_type.items(), key=lambda kv: -int(kv[1] or 0))[:8]:
            value = int(count or 0)
            bar = Gtk.ProgressBar(fraction=min(1.0, value / type_total))
            bar.set_valign(Gtk.Align.CENTER)
            bar.set_size_request(150, -1)
            unit = "query" if value == 1 else "queries"
            self.type_box.append(row_widget(str(name), f"{fmt_num(value)} {unit} · "
                                           f"{value / type_total * 100:.1f}%", suffix=bar))
        self._draw_bars()

    # -- geo / world map ---------------------------------------------------
    def _geo_fail(self, message: str) -> None:
        # Older daemons (0.1.3 and below) have no geo endpoints — degrade quietly.
        if "404" in str(message):
            self.map_status.set_text("geoip needs daemon ≥ 0.1.5")
            self.map_status.set_css_classes(["rt-pill", "dim"])
            self.geo_btn.set_visible(False)
            return
        self._fail(message)

    def _on_geo_refresh(self, *_a) -> None:
        self.geo_btn.set_sensitive(False)
        self.map_status.set_text("downloading…")
        self.map_status.set_css_classes(["rt-pill", "warn"])
        self.post("/api/geo/refresh", {"force": True},
                  ok=lambda _d: self.win.toast("GeoIP download started"),
                  err=lambda e: (self.win.toast(e),
                                 self.geo_btn.set_sensitive(True)))

    def _geo_ok(self, data: dict) -> None:
        state = str(data.get("state") or "idle")
        loading = bool(data.get("loading"))
        error = data.get("error")
        rows = int(data.get("rows") or 0)
        countries = list(data.get("countries") or [])
        asns = list(data.get("asns") or [])
        has_db = bool(rows) and state == "ready"
        self.geo_btn.set_visible(state in ("idle", "error") and not rows)
        self.geo_btn.set_sensitive(state != "downloading")
        if state == "downloading":
            text, cls = "downloading…", "warn"
        elif loading or state == "loading":
            text, cls = "loading geoip…", "warn"
        elif error:
            text, cls = f"geoip error · {error[:40]}", "bad"
        elif has_db:
            text, cls = f"geoip ready · {fmt_num(rows)} ranges", "ok"
        else:
            text, cls = "geoip idle", "dim"
        self.map_status.set_text(text)
        self.map_status.set_css_classes(["rt-pill", cls])

        # once the database exists the world outline is always painted — an
        # empty contact list still deserves a map, not a blank card
        key = tuple((c.get("cc"), c.get("count")) for c in countries[:32])
        self.map_placeholder.set_visible(
            not has_db and not loading and state != "downloading")
        if has_db:
            if key != self._map_key:
                self._map_key = key
                counts = {str(c["cc"]).upper(): int(c.get("count") or 0)
                          for c in countries if c.get("cc")}
                self._paint_map(counts)
        else:
            self._map_key = None
            self.map_pic.set_paintable(None)

        clear(self.countries_box)
        if not countries:
            if has_db:
                self.countries_box.append(
                    label("No addresses resolved yet — traffic will appear "
                          "here.", ("rt-sub",), wrap=True))
        else:
            peak = max(int(c.get("count") or 0) for c in countries) or 1
            for i, entry in enumerate(countries[:8]):
                if i:
                    self.countries_box.append(sep())
                count = int(entry.get("count") or 0)
                cc = str(entry.get("cc") or "").upper()
                bar = Gtk.ProgressBar(fraction=count / peak)
                bar.set_valign(Gtk.Align.CENTER)
                bar.set_size_request(170, -1)
                row = row_widget(f"{flag(cc)}  {CC_NAMES.get(cc, cc)}",
                                 f"{cc} · {fmt_num(count)} addresses", suffix=bar)
                row.add_css_class("mini")
                self.countries_box.append(row)

        clear(self.prov_box)
        if not asns:
            self.prov_box.append(label(
                "No providers yet — resolved addresses are mapped to their "
                "autonomous system.", ("rt-sub",)))
        else:
            peak = max(int(a.get("count") or 0) for a in asns) or 1
            for i, entry in enumerate(asns[:8]):
                if i:
                    self.prov_box.append(sep())
                count = int(entry.get("count") or 0)
                name = str(entry.get("name") or "").strip()
                bar = Gtk.ProgressBar(fraction=count / peak)
                bar.set_valign(Gtk.Align.CENTER)
                bar.set_size_request(140, -1)
                row = row_widget(str(entry.get("asn")),
                                 (f"{name} · " if name else "") + f"{fmt_num(count)} lookups",
                                 suffix=bar)
                row.add_css_class("mini")
                self.prov_box.append(row)

    def _paint_map(self, counts: dict[str, int]) -> None:
        pal = palette(ui_theme())
        # land is painted on top of the card, so it needs its own tone —
        # using the card surface makes the continents invisible
        width, height, rgba = worldmap.render(
            counts, base=tuple(pal["surface2"]) + (255,),
            accent=tuple(pal["accent"]) + (255,))
        texture = Gdk.MemoryTexture.new(
            width, height, Gdk.MemoryFormat.R8G8B8A8,
            GLib.Bytes(rgba), width * 4)
        self.map_pic.set_paintable(texture)

    # -- chart -------------------------------------------------------------
    def _draw_bars(self) -> None:
        clear(self.chart_bars)
        series = self._points()
        peak = self._peak()
        self.chart_peak.set_text(f"peak {peak}/{'hour' if self.range == '24h' else 'min'}")
        self.chart_empty.set_visible(not series)
        self.chart_bars.set_visible(bool(series))
        height = 190
        for point in series:
            total = int(point.get("total") or 0)
            blocked = int(point.get("blocked") or 0)
            column = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=1)
            column.set_valign(Gtk.Align.END)
            column.set_hexpand(True)
            rest = max(0, total - blocked)
            h_rest = int(height * (rest / peak))
            h_block = int(height * (blocked / peak))
            if h_rest or not h_block:
                spacer = Gtk.Box()
                spacer.set_size_request(-1, max(h_rest, 1))
                spacer.add_css_class("rt-chart-rest")
                spacer.set_hexpand(True)
                column.append(spacer)
            if h_block:
                bar = Gtk.Box()
                bar.set_size_request(-1, max(h_block, 3))
                bar.add_css_class("rt-chart-blocked")
                bar.set_hexpand(True)
                column.append(bar)
            if not total:
                column.append(Gtk.Box())
            self.chart_bars.append(column)


# --------------------------------------------------------------------------- #
# proxy
# --------------------------------------------------------------------------- #
PROXY_TYPES = ("http", "socks5")


class ProxyPage(Page):
    title = "Proxy"
    icon = ICONS["proxy"]

    def build(self) -> Gtk.Widget:
        root = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=14)
        root.set_margin_top(16)
        root.set_margin_bottom(8)
        root.set_margin_start(18)
        root.set_margin_end(18)

        self.enable = Gtk.Switch()
        self.enable.set_valign(Gtk.Align.CENTER)
        self.enable.connect("notify::active", self._on_toggle)
        self.sync = False
        head_tools = Gtk.Box(spacing=8)
        self.proxy_pill = chip("inactive", "dim")
        head_tools.append(self.proxy_pill)
        head_tools.append(self.enable)
        scard, sbody = card("OUTBOUND PROXY", extra=head_tools)
        self.status_line = label("—", ("rt-num small",))
        sbody.append(self.status_line)
        self.status_sub = label("—", ("rt-sub",))
        sbody.append(self.status_sub)
        self.status_err = label("", ("rt-sub",))
        self.status_err.set_ellipsize(Pango.EllipsizeMode.END)
        sbody.append(self.status_err)
        root.append(scard)

        fcard, fbody = card("ENDPOINT")
        grid = Gtk.Grid(column_spacing=14, row_spacing=8)
        self.type = Gtk.DropDown.new_from_strings(list(PROXY_TYPES))
        self.type.set_valign(Gtk.Align.CENTER)
        self.host = Gtk.Entry(placeholder_text="proxy.example.com")
        self.port = Gtk.SpinButton.new_with_range(0, 65535, 1)
        self.user = Gtk.Entry(placeholder_text="optional")
        self.password = Gtk.PasswordEntry()
        self.password.set_show_peek_icon(True)
        if hasattr(self.password, "set_placeholder_text"):
            self.password.set_placeholder_text("optional")
        self.bypass = Gtk.Switch(valign=Gtk.Align.CENTER, halign=Gtk.Align.START)
        self.bypass.set_active(True)
        self.bypass_domains = Gtk.Entry(placeholder_text="*.local, 10.0.0.0/8")
        grid.attach(label("Protocol", ("rt-sub",)), 0, 0, 1, 1)
        grid.attach(self.type, 1, 0, 1, 1)
        grid.attach(label("Host", ("rt-sub",)), 2, 0, 1, 1)
        grid.attach(self.host, 3, 0, 1, 1)
        grid.attach(label("Port", ("rt-sub",)), 0, 1, 1, 1)
        grid.attach(self.port, 1, 1, 1, 1)
        grid.attach(label("Username", ("rt-sub",)), 2, 1, 1, 1)
        grid.attach(self.user, 3, 1, 1, 1)
        grid.attach(label("Password", ("rt-sub",)), 0, 2, 1, 1)
        grid.attach(self.password, 1, 2, 1, 1)
        grid.attach(label("Bypass LAN", ("rt-sub",)), 2, 2, 1, 1)
        grid.attach(self.bypass, 3, 2, 1, 1)
        grid.attach(label("Bypass domains", ("rt-sub",)), 0, 3, 1, 1)
        self.bypass_domains.set_hexpand(True)
        grid.attach(self.bypass_domains, 1, 3, 3, 1)
        fbody.append(grid)
        save_box = Gtk.Box(spacing=10)
        save = Gtk.Button(label="Save proxy settings")
        save.add_css_class("suggested-action")
        save.connect("clicked", lambda *_: self._save())
        save_box.append(save)
        fbody.append(save_box)
        root.append(fcard)
        return self._scroll(root)

    def load(self) -> None:
        self.get("/api/proxy", ok=self._loaded)

    def _loaded(self, data: dict) -> None:
        self.data = dict(data)
        kinds = list(PROXY_TYPES)
        kind = str(data.get("type") or "http")
        self.type.set_selected(kinds.index(kind) if kind in kinds else 0)
        self.host.set_text(str(data.get("host") or ""))
        self.port.set_value(int(data.get("port") or 0))
        self.user.set_text(str(data.get("username") or ""))
        self.bypass.set_active(bool(data.get("bypass_lan")))
        self.bypass_domains.set_text(", ".join(str(d) for d in (data.get("bypass_domains") or [])))
        self.sync = True
        self.enable.set_active(bool(data.get("enabled")))
        self.sync = False
        endpoint = str(data.get("endpoint") or "")
        if data.get("enabled"):
            self.status_line.set_text(endpoint or "active")
            self.status_sub.set_text(f"{data.get('type', 'http')} · "
                                     f"{fmt_num(data.get('relayed', 0))} relayed · "
                                     f"{fmt_num(data.get('active', 0))} open connections")
        else:
            self.status_line.set_text("inactive")
            self.status_sub.set_text("Traffic leaves this machine directly. "
                                     "Save an endpoint and enable it to route everything.")
        err = str(data.get("last_error") or "")
        self.status_err.set_text(f"error: {err[:90]}" if err else "")

    def _on_toggle(self, switch, _prop) -> None:
        if self.sync:
            return
        target = switch.get_active()
        self.post("/api/proxy/toggle", {"enabled": target},
                  ok=lambda _d: (self.win.toast("Proxy " + ("enabled" if target else "disabled")),
                                 self.load()),
                  err=lambda e: (self._fail(e), setattr(self, "sync", True),
                                 switch.set_active(not target),
                                 setattr(self, "sync", False)))

    def _save(self, *_a) -> None:
        password = self.password.get_text() if hasattr(self.password, "get_text") else ""
        payload = {
            "type": PROXY_TYPES[int(self.type.get_selected() or 0)],
            "host": self.host.get_text().strip(),
            "port": int(self.port.get_value()),
            "username": self.user.get_text().strip(),
            "bypass_lan": self.bypass.get_active(),
            "bypass_domains": [d.strip() for d in self.bypass_domains.get_text().split(",")
                               if d.strip()],
            "enabled": bool(self.data.get("enabled")),
        }
        if password:
            payload["password"] = password
        self.post("/api/proxy", payload,
                  ok=lambda _d: (self.win.toast("Proxy settings saved"),
                                 self.password.set_text(""), self.load()))


# --------------------------------------------------------------------------- #
# settings / about
# --------------------------------------------------------------------------- #
class SettingsPage(Page):
    title = "About"
    icon = ICONS["about"]

    def build(self) -> Gtk.Widget:
        root = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=14)
        root.set_margin_top(16)
        root.set_margin_bottom(8)
        root.set_margin_start(18)
        root.set_margin_end(18)

        hero = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=14)
        hero.set_halign(Gtk.Align.CENTER)
        hero.set_valign(Gtk.Align.CENTER)
        hero.set_margin_bottom(4)
        icon = brand_icon_file()
        if icon:
            mark = Gtk.Image.new_from_file(icon)
            mark.set_pixel_size(56)
            hero.append(mark)
        head = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2)
        head.set_valign(Gtk.Align.CENTER)
        title_lbl = label("Rethink Root", ("rt-title",))
        title_lbl.set_halign(Gtk.Align.START)
        head.append(title_lbl)
        sub_lbl = label("system-wide DNS firewall · local daemon · no telemetry",
                        ("rt-sub",))
        sub_lbl.set_halign(Gtk.Align.START)
        head.append(sub_lbl)
        hero.append(head)
        root.append(hero)

        acard, abody = card("APPEARANCE")
        theme_row = Gtk.Box(spacing=10)
        labels = {"system": "System", "light": "Light", "dark": "Dark",
                  "true-black": "True black", "light-plus": "Light plus",
                  "dark-plus": "Dark plus", "frost": "Frost"}
        self.theme = Gtk.DropDown.new_from_strings([labels[k] for k in PALETTE_ORDER])
        self.theme.set_valign(Gtk.Align.CENTER)
        self.theme.connect("notify::selected", self._on_theme)
        self.theme_sync = False
        theme_row.append(label("Theme", ("rt-sub",)))
        theme_row.append(self.theme)
        abody.append(theme_row)
        abody.append(sep())
        abody.append(label("seven themes, matching the Android app · "
                           "Ctrl+1…5 for tabs, Ctrl+B to go back", ("rt-sub",)))
        root.append(acard)

        dcard, dbody = card("DAEMON")
        self.start_protected = Gtk.Switch(valign=Gtk.Align.CENTER)
        self.start_protected.connect("notify::active", self._on_start_protected)
        self.start_sync = False
        dbody.append(row_widget("Start protected on boot",
                                "the service starts with protection enabled",
                                suffix=self.start_protected))
        dbody.append(sep())
        log_row = Gtk.Box(spacing=10)
        self.log_level = Gtk.DropDown.new_from_strings(["debug", "info", "warn"])
        self.log_level.set_valign(Gtk.Align.CENTER)
        self.log_level.connect("notify::selected", self._on_log_level)
        self.log_sync = False
        log_row.append(label("Log level", ("rt-sub",)))
        log_row.append(self.log_level)
        dbody.append(log_row)
        dbody.append(sep())
        self.listen_row = label("listen —", ("rt-sub",))
        dbody.append(self.listen_row)
        dbody.append(sep())
        self.mode_row = label("mode —", ("rt-sub",))
        dbody.append(self.mode_row)
        root.append(dcard)

        scard, sbody = card("SESSION")
        web_row = Gtk.Box(spacing=8)
        web_btn = Gtk.Button(label="Open web UI")
        web_btn.connect("clicked", lambda *_: self.win.open_web_ui())
        copy_btn = Gtk.Button(label="Copy URL")
        copy_btn.connect("clicked", lambda *_: self.win.copy_ui_url())
        web_row.append(web_btn)
        web_row.append(copy_btn)
        sbody.append(web_row)
        sbody.append(sep())
        self.token_row = label("token —", ("rt-sub",))
        sbody.append(self.token_row)
        root.append(scard)

        icard, ibody = card("ABOUT")
        self.info_rows = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=0)
        ibody.append(self.info_rows)
        link = Gtk.LinkButton(uri="https://github.com/kusal630/rethink-root-linux",
                              label="github.com/kusal630/rethink-root-linux")
        link.set_halign(Gtk.Align.START)
        ibody.append(link)
        ibody.append(label("Apache-2.0 · local daemon · no telemetry", ("rt-sub",)))
        root.append(icard)
        return self._scroll(root)

    def load(self) -> None:
        self.get("/api/settings", ok=self._loaded)
        self.get("/api/status", ok=self._loaded_status)

    def _loaded_status(self, data: dict) -> None:
        self.status = dict(data)
        self.win.status = data
        self.win.paint_header()
        if getattr(self, "data", None):
            self._render_info()

    def _render_info(self) -> None:
        data = self.data or {}
        st = getattr(self, "status", {}) or {}
        fw = st.get("firewall") or {}
        if fw.get("enabled"):
            firewall = "active" + (f" · {fw.get('error')}" if fw.get("error") else "")
        else:
            firewall = "off" + (f" · {fw.get('error')}" if fw.get("error") else "")
        host = st.get("host") or {}
        rows = [
            ("Version", str(data.get("version") or st.get("version") or "—")),
            ("Uptime", fmt_duration(up) if (up := (data.get("uptime_s")
                                    if data.get("uptime_s") is not None
                                    else st.get("uptime_s"))) is not None else "—"),
            ("Running as", str(st.get("running_as") or "—")),
            ("Kernel", str(host.get("kernel") or "—")),
            ("System", str(host.get("os") or "—")),
            ("Python", str(host.get("python") or "—")),
            ("UID", str(host.get("uid") if host.get("uid") is not None else "—")),
            ("Firewall", firewall),
        ]
        clear(self.info_rows)
        for i, (title, value) in enumerate(rows):
            if i:
                self.info_rows.append(sep())
            self.info_rows.append(row_widget(title, value))

    def _loaded(self, data: dict) -> None:
        self.data = dict(data)
        theme = ui_theme()
        self.theme_sync = True
        self.theme.set_selected(PALETTE_ORDER.index(theme)
                                if theme in PALETTE_ORDER else 0)
        self.theme_sync = False
        level = str(data.get("log_level") or "info")
        self.log_sync = True
        self.log_level.set_selected(["debug", "info", "warn"].index(level)
                                    if level in ("debug", "info", "warn") else 1)
        self.log_sync = False
        self.start_sync = True
        self.start_protected.set_active(bool(data.get("start_protected")))
        self.start_sync = False
        self.listen_row.set_text(f"API listen {data.get('listen', '—')} · "
                                 f"token {data.get('token_hint', '—')}…")
        mode = "dry-run (no iptables rules are installed)" if data.get("dry_run") else \
            "live (iptables + ip6tables)"
        self.mode_row.set_text(f"mode {mode}")
        self._render_info()
        self.token_row.set_text(f"API token {data.get('token_hint', '—')}… "
                                f"(stored in ~/.config/rethinkd/token)")

    def _on_theme(self, *_a) -> None:
        if self.theme_sync:
            return
        name = PALETTE_ORDER[int(self.theme.get_selected() or 0)]
        set_ui_theme(name)
        install_css(name)
        light = name in ("system", "light", "light-plus")
        Adw.StyleManager.get_default().set_color_scheme(
            Adw.ColorScheme.PREFER_LIGHT if name == "system"
            else Adw.ColorScheme.FORCE_LIGHT if light else Adw.ColorScheme.FORCE_DARK)
        self.post("/api/settings", {"theme": "light" if light else "dark"},
                  err=lambda e: self.win.toast(e))

    def _on_start_protected(self, switch, _prop) -> None:
        if self.start_sync:
            return
        target = switch.get_active()
        self.post("/api/settings", {"start_protected": target},
                  ok=lambda _d: self.win.toast("Start protected: " + ("on" if target else "off")),
                  err=lambda e: (self.win.toast(e), setattr(self, "start_sync", True),
                                 switch.set_active(not target),
                                 setattr(self, "start_sync", False)))

    def _on_log_level(self, *_a) -> None:
        if self.log_sync:
            return
        level = ("debug", "info", "warn")[int(self.log_level.get_selected() or 1)]
        self.post("/api/settings", {"log_level": level},
                  ok=lambda _d: self.win.toast(f"Log level: {level}"))


# --------------------------------------------------------------------------- #
# configure hub (Android: the "Configure" bottom tab)
# --------------------------------------------------------------------------- #
class ConfigurePage(Page):
    title = "Configure"
    icon = ICONS["configure"]

    def build(self) -> Gtk.Widget:
        root = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
        root.set_margin_top(18)
        root.set_margin_bottom(8)
        root.set_margin_start(18)
        root.set_margin_end(18)
        root.set_halign(Gtk.Align.FILL)

        hero, hbody = card("CONFIGURE")
        hbody.append(label("Network rules, DNS, proxy, logs and app info — "
                           "same sections as the Android Configure tab.",
                           ("rt-sub",)))
        root.append(hero)

        # filtering mode -----------------------------------------------------
        mcard, mbody = card("FILTERING MODE")
        chips = Gtk.Box(spacing=8)
        self._mode_sync = False
        self.mode_btns: dict[str, Gtk.ToggleButton] = {}
        for key, text in zip(MODES, MODE_LABELS):
            btn = toggle_chip(text)
            btn.connect("toggled", self._on_mode_btn, key)
            self.mode_btns[key] = btn
            chips.append(btn)
        mbody.append(chips)
        self.mode_hint = label("loading…", ("rt-sub",))
        mbody.append(self.mode_hint)
        root.append(mcard)

        for page, title, sub in (
            ("firewall", "Firewall",
             "Per-app IP rules · allow/block lists · policies · bulk actions"),
            ("dns", "DNS & blocklists",
             "Blocklists · local domain rules · custom lists · response codes"),
            ("proxy", "Proxy",
             "HTTP · HTTPS · SOCKS5 outbound proxy with bypass rules"),
            ("logs", "Logs",
             "DNS query log · live connection activity · CSV export"),
            ("about", "About & appearance",
             "Daemon status · seven themes · session · version"),
        ):
            root.append(self._link(page, title, sub))

        # backup / restore ---------------------------------------------------
        bcard, bbody = card("BACKUP")
        actions = Gtk.Box(spacing=8)
        export_btn = Gtk.Button(label="Export configuration")
        export_btn.connect("clicked", self._export_config)
        import_btn = Gtk.Button(label="Import configuration")
        import_btn.connect("clicked", self._import_config)
        actions.append(export_btn)
        actions.append(import_btn)
        bbody.append(actions)
        backup_hint = label(
            "Export writes blocklists, domain rules, policies, proxy and mode "
            "as JSON. Import replaces the current configuration (the API token "
            "is never exported).", ("rt-sub",), wrap=True)
        bbody.append(backup_hint)
        root.append(bcard)
        return self._scroll(root)

    def _link(self, page: str, title: str, sub: str) -> Gtk.Widget:
        btn = Gtk.Button()
        btn.add_css_class("rt-cfg")
        btn.set_halign(Gtk.Align.FILL)
        btn.connect("clicked", lambda *_a, target=page: self.win.navigate(target))
        box = Gtk.Box(spacing=14)
        ico_box = Gtk.Box()
        ico_box.set_size_request(42, 42)
        ico_box.add_css_class("rt-cfg-ico")
        ico_box.set_valign(Gtk.Align.CENTER)
        image = Gtk.Image.new_from_icon_name(ICONS.get(page, "go-next-symbolic"))
        image.set_pixel_size(19)
        image.set_valign(Gtk.Align.CENTER)
        image.set_halign(Gtk.Align.CENTER)
        ico_box.append(image)
        box.append(ico_box)
        texts = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=3)
        texts.set_valign(Gtk.Align.CENTER)
        texts.set_hexpand(True)
        texts.append(label(title, ("rt-title",)))
        texts.append(label(sub, ("rt-sub",)))
        box.append(texts)
        chev = Gtk.Image.new_from_icon_name("pan-end-symbolic")
        chev.set_valign(Gtk.Align.CENTER)
        chev.set_opacity(0.6)
        box.append(chev)
        btn.set_child(box)
        return btn

    # -- filtering mode -----------------------------------------------------
    def _on_mode_btn(self, button: Gtk.ToggleButton, key: str) -> None:
        if self._mode_sync or not button.get_active():
            return
        for other, btn in self.mode_btns.items():
            if other != key and btn.get_active():
                self._mode_sync = True
                btn.set_active(False)
                self._mode_sync = False
        self.post("/api/mode", {"mode": key},
                  ok=lambda _d: (self.win.toast(f"Mode: {MODE_LABELS[MODES.index(key)]}"),
                                 self.load()),
                  err=lambda e: (self._fail(e), self.load()))

    # -- backup / restore ---------------------------------------------------
    def _export_config(self, *_a) -> None:
        if not hasattr(Gtk, "FileDialog"):
            self.win.toast("GTK 4.10+ is required for file dialogs")
            return
        dialog = Gtk.FileDialog(title="Export configuration")
        dialog.set_initial_name("rethinkd-config.json")
        dialog.save(self.win, None, self._export_done)

    def _export_done(self, dialog, result) -> None:
        try:
            gfile = dialog.save_finish(result)
        except GLib.Error:
            return
        path = gfile.get_path() if gfile else None
        if not path:
            return

        def dump(data: dict) -> None:
            try:
                Path(path).write_text(
                    json.dumps(data, indent=2, sort_keys=True) + "\n",
                    encoding="utf-8")
                self.win.toast(f"Exported to {path}")
            except OSError as exc:
                self._fail(f"Export failed: {exc}")

        self.get("/api/config", ok=dump)

    def _import_config(self, *_a) -> None:
        if not hasattr(Gtk, "FileDialog"):
            self.win.toast("GTK 4.10+ is required for file dialogs")
            return
        dialog = Gtk.FileDialog(title="Import configuration")
        dialog.open(self.win, None, self._import_done)

    def _import_done(self, dialog, result) -> None:
        try:
            gfile = dialog.open_finish(result)
        except GLib.Error:
            return
        path = gfile.get_path() if gfile else None
        if not path:
            return
        try:
            data = json.loads(Path(path).read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            self._fail(f"Cannot read {path}: {exc}")
            return
        if not isinstance(data, dict):
            self._fail(f"{path} does not contain a configuration object")
            return
        box = Adw.MessageDialog.new(
            self.win, "Replace current configuration?",
            f"Import {path}? Blocklists, rules, policies, proxy and mode "
            "are replaced. The running protection is re-applied.")
        box.add_response("cancel", "Cancel")
        box.add_response("import", "Import")
        box.set_response_appearance("import", Adw.ResponseAppearance.DESTRUCTIVE)
        box.set_default_response("cancel")
        box.set_close_response("cancel")
        box.connect("response", self._import_confirmed, data)
        box.present()

    def _import_confirmed(self, _dialog, response: str, data: dict) -> None:
        if response != "import":
            return
        self.post("/api/config", data,
                  ok=lambda d: (self.win.toast(
                      f"Configuration imported (mode {d.get('mode', 'both')})"),
                      self.load()),
                  err=lambda e: (self._fail(e), self.load()))

    # -- load ---------------------------------------------------------------
    def load(self) -> None:
        self.get("/api/status", ok=self._loaded_status)

    def _loaded_status(self, data: dict) -> None:
        mode = str(data.get("mode") or "both")
        if mode not in self.mode_btns:
            mode = "both"
        self._mode_sync = True
        for key, btn in self.mode_btns.items():
            btn.set_active(key == mode)
        self._mode_sync = False
        dns = data.get("dns") or {}
        fw = data.get("firewall") or {}
        self.mode_hint.set_text(
            f"API mode «{mode}» · DNS resolver "
            f"{'running' if dns.get('enabled') else 'stopped'} · firewall "
            f"{'active' if fw.get('enabled') else 'inactive'}")


# --------------------------------------------------------------------------- #
# window
# --------------------------------------------------------------------------- #
class RethinkWindow(Adw.ApplicationWindow):
    def __init__(self, application) -> None:
        super().__init__(application=application, title="Rethink Root",
                         default_width=1280, default_height=820)
        # matches Icon= in packaging/rethinkd.desktop (hicolor: rethink-root.svg)
        self.set_icon_name("rethink-root")
        self.status: dict = {}
        self.current = "home"
        self.syncing = False
        self._code_nav = False

        self.pages: dict[str, Page] = {}

        overlay = Adw.ToastOverlay()
        self.overlay = overlay
        outer = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=0)
        overlay.set_child(outer)

        self.banner = Adw.Banner(title="Daemon not reachable — retrying…")
        self.banner.set_button_label("Retry")
        self.banner.connect("button-clicked", lambda *_: self.poll(force=True))
        self.banner.set_revealed(False)
        outer.append(self.banner)

        content = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=0)
        content.set_vexpand(True)
        # debug builds paint a page marker so screenshot checks can tell a
        # fresh frame from X11 leftovers of a previous window
        self._marker: Gtk.Box | None = None
        if os.environ.get("RETHINK_APP_DEBUG"):
            holder = Gtk.Overlay()
            holder.set_child(content)
            marker = Gtk.Box()
            marker.set_size_request(18, 18)
            marker.set_margin_start(6)
            marker.set_margin_top(6)
            marker.set_halign(Gtk.Align.START)
            marker.set_valign(Gtk.Align.START)
            marker.add_css_class("mk")
            marker.add_css_class("mk-home")
            self._marker = marker
            holder.add_overlay(marker)
            outer.append(holder)
        else:
            outer.append(content)

        # header ------------------------------------------------------------
        header = Adw.HeaderBar()
        self.back_btn = Gtk.Button(icon_name="pan-start-symbolic",
                                   tooltip_text="Back to Configure")
        self.back_btn.set_visible(False)
        self.back_btn.connect("clicked", lambda *_: self.navigate(
            PARENT_TAB.get(self.current, "home")))
        header.pack_start(self.back_btn)
        header.set_title_widget(Adw.WindowTitle.new("rethink root", "connecting…"))
        self.title_widget = header.get_title_widget()
        self.refresh_btn = Gtk.Button(icon_name="view-refresh-symbolic",
                                      tooltip_text="Refresh (Ctrl+R)")
        self.refresh_btn.connect("clicked", lambda *_: self.refresh_all())
        header.pack_end(self.refresh_btn)
        menu = Gio.Menu()
        menu.append("Open web UI", "win.web")
        menu.append("Copy web UI URL", "win.copy-url")
        menu.append("Firewall", "win.go-firewall")
        menu.append("Configure", "win.go-configure")
        menu.append("About", "win.go-settings")
        menu_btn = Gtk.MenuButton(icon_name="open-menu-symbolic", menu_model=menu)
        header.pack_end(menu_btn)
        content.append(header)

        self.stack = Gtk.Stack(transition_type=Gtk.StackTransitionType.CROSSFADE,
                               transition_duration=140)
        self.stack.set_vexpand(True)
        content.append(self.stack)

        # bottom navigation (Android BottomNavigationView) -------------------
        self.nav_bar = Gtk.CenterBox()
        self.nav_bar.add_css_class("rt-navbar")
        self.nav_inner = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        self.nav_bar.set_center_widget(self.nav_inner)
        outer.append(self.nav_bar)
        self.tabs: dict[str, Gtk.Button] = {}

        self.set_content(overlay)
        self.maximize()
        self._install_actions()
        self._build_pages()
        self._install_keys()

        self._poll_src = GLib.timeout_add_seconds(POLL_SECONDS, lambda: self.poll() or True)

    # -- construction ------------------------------------------------------
    def _build_pages(self) -> None:
        order = {
            "home": HomePage,
            "firewall": FirewallPage,
            "dns": DnsPage,
            "logs": LogsPage,
            "stats": StatsPage,
            "proxy": ProxyPage,
            "configure": ConfigurePage,
            "about": SettingsPage,
        }
        for name in PAGE_ORDER:
            page_cls = order[name]
            page = page_cls(self)
            self.pages[name] = page
            # the page fills the stack; scroll_page() caps the inner column so a
            # hard 980px request here would only force a horizontal scrollbar
            page.widget.set_halign(Gtk.Align.FILL)
            page.widget.set_hexpand(True)
            self.stack.add_named(page.widget, name)

        for name in TAB_ORDER:
            btn = Gtk.ToggleButton()
            btn.add_css_class("rt-tab")
            btn.set_tooltip_text(order[name].title)
            box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=3)
            image = Gtk.Image.new_from_icon_name(order[name].icon)
            image.set_pixel_size(20)
            image.set_valign(Gtk.Align.CENTER)
            box.append(image)
            box.append(label(order[name].title, ("rt-tab-label",)))
            btn.set_child(box)
            btn.connect("clicked", lambda _b, page=name: self.navigate(page))
            self.nav_inner.append(btn)
            self.tabs[name] = btn
        self._select_tab("home")

    def _install_actions(self) -> None:
        for name, handler in (
            ("web", lambda *_: self.open_web_ui()),
            ("copy-url", lambda *_: self.copy_ui_url()),
            ("go-firewall", lambda *_: self.navigate("firewall")),
            ("go-configure", lambda *_: self.navigate("configure")),
            ("go-settings", lambda *_: self.navigate("about")),
            ("refresh", lambda *_: self.refresh_all()),
        ):
            action = Gio.SimpleAction.new(name, None)
            action.connect("activate", handler)
            self.add_action(action)

    def _install_keys(self) -> None:
        controller = Gtk.EventControllerKey()
        controller.connect("key-pressed",
                           lambda _ctrl, keyval, _keycode, state: self._handle_key(keyval, state))
        self.add_controller(controller)

    def _handle_key(self, keyval: int, state) -> bool:
        """Ctrl+R/F/1..5/B and F5 — shared by the event controller and selftest."""
        # ModifierType lives in Gdk, not Gtk (Gtk.ModifierType raises
        # AttributeError on every Ctrl keypress in PyGObject/GTK4)
        ctrl = bool(state & Gtk.accelerator_get_default_mod_mask()
                    & Gdk.ModifierType.CONTROL_MASK)
        if ctrl and keyval in (ord("r"), ord("R")):
            self.refresh_all()
            return True
        if ctrl and keyval in (ord("f"), ord("F")):
            page = self.pages.get(self.current)
            if isinstance(page, FirewallPage):
                page.search.grab_focus()
                return True
            return False
        if ctrl and ord("1") <= keyval <= ord("5"):
            idx = keyval - ord("1")
            if idx < len(TAB_ORDER):
                self.navigate(TAB_ORDER[idx])
                return True
        if ctrl and keyval == ord("b"):
            if self.current in SUBPAGES:
                self.navigate(PARENT_TAB[self.current])
                return True
        if keyval in (Gdk.KEY_F5,):
            self.refresh_all()
            return True
        return False

    # -- navigation --------------------------------------------------------
    def _select_tab(self, name: str) -> None:
        tab = PARENT_TAB.get(name, name)
        for key, btn in self.tabs.items():
            active = (key == tab)
            btn.set_active(active)
            for cls in ("active",):
                if active:
                    btn.add_css_class(cls)
                else:
                    btn.remove_css_class(cls)

    def navigate(self, name: str, from_nav: bool = False) -> None:
        if name not in self.pages:
            return
        self.current = name
        self.stack.set_visible_child_name(name)
        self._select_tab(name)
        self.back_btn.set_visible(name in SUBPAGES)
        if self._marker is not None:
            for cls in [f"mk-{p}" for p in PAGE_ORDER]:
                self._marker.remove_css_class(cls)
            self._marker.add_css_class(f"mk-{name}")
        page = self.pages[name]
        page.load()
        self.paint_header()

    def current_page(self) -> str:
        return self.current

    def refresh_all(self) -> None:
        self.poll(force=True)
        page = self.pages.get(self.current)
        if page is not None:
            page.refresh()

    # -- api ---------------------------------------------------------------
    def api(self, method: str, path: str, payload=None, ok=None, err=None,
            timeout: float = 60.0) -> None:
        api(method, path, payload, ok=ok, err=err or self.toast, timeout=timeout)

    def toast(self, message: str) -> None:
        self.overlay.add_toast(Adw.Toast(title=esc(str(message)[:160]), timeout=4))

    def open_web_ui(self) -> None:
        url = ui_url()
        if not url:
            self.toast("Web UI URL unavailable")
            return
        Gtk.show_uri(self, url, 0)
        self.toast("Opened the web UI")

    def copy_ui_url(self) -> None:
        url = ui_url()
        if url:
            self.get_clipboard().set_text(url)
            self.toast("URL copied")

    # -- status ------------------------------------------------------------
    def poll(self, force: bool = False) -> bool:
        if self.syncing and not force:
            return True
        self.syncing = True
        api("GET", "/api/status", None, ok=self._status_ok, err=self._status_err, timeout=5.0)
        return True

    def _status_ok(self, data: dict) -> None:
        self.syncing = False
        self.status = data
        self.banner.set_revealed(False)
        self.paint_header()
        home = self.pages.get("home")
        if isinstance(home, HomePage):
            home._paint_status()
        if isinstance(self.pages.get(self.current), Page):
            page = self.pages[self.current]
            if getattr(page, "auto_refresh", False):
                page.load()

    def _status_err(self, message: str) -> None:
        self.syncing = False
        self.banner.set_title(esc(f"Daemon not reachable — {message[:90]}"))
        self.banner.set_revealed(True)

    def paint_header(self) -> None:
        st = self.status or {}
        protected = bool(st.get("protected"))
        dns = st.get("dns") or {}
        status_text = "PROTECTED" if protected else "STOPPED"
        subtitle = f"{status_text} · {fmt_num(dns.get('queries', 0))} queries"
        if st.get("version"):
            subtitle += f" · v{st['version']}"
        self.title_widget.set_subtitle(subtitle)


# --------------------------------------------------------------------------- #
# application
# --------------------------------------------------------------------------- #
_CSS_PROVIDER: Gtk.CssProvider | None = None
_CSS_THEME: str | None = None


def ui_theme() -> str:
    """Persisted UI palette name ('system' when unset/unknown)."""
    try:
        text = (Path.home() / ".config/rethinkd/ui-theme").read_text().strip()
    except OSError:
        return "system"
    return text if text in ("system",) or text in PALETTES else "system"


def set_ui_theme(name: str) -> None:
    try:
        path = Path.home() / ".config/rethinkd"
        path.mkdir(parents=True, exist_ok=True)
        (path / "ui-theme").write_text(name + "\n")
    except OSError:
        pass


def install_css(theme: str | None = None) -> None:
    """Install (or swap) the app stylesheet for the given palette name."""
    global _CSS_PROVIDER, _CSS_THEME
    display = Gdk.Display.get_default()
    if display is None:
        return
    if theme is None:
        theme = _CSS_THEME or ui_theme()
    if _CSS_PROVIDER is not None and theme == _CSS_THEME:
        return
    provider = Gtk.CssProvider()
    provider.load_from_data(build_css(palette(theme)).encode("utf-8"))
    if _CSS_PROVIDER is not None:
        Gtk.StyleContext.remove_provider_for_display(display, _CSS_PROVIDER)
    Gtk.StyleContext.add_provider_for_display(
        display, provider, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION)
    _CSS_PROVIDER = provider
    _CSS_THEME = theme


class RethinkApp(Adw.Application):
    def __init__(self) -> None:
        super().__init__(application_id=APP_ID, flags=Gio.ApplicationFlags.FLAGS_NONE)
        self.window: RethinkWindow | None = None
        self.connect("activate", self._activate)

    def _activate(self, _app) -> None:
        install_css(ui_theme())
        if self.window is None:
            self.window = RethinkWindow(application=self)
            self.window.poll(force=True)
            page = os.environ.get("RETHINK_APP_PAGE") or "home"
            self.window.navigate(page if page in self.window.pages else "home", from_nav=True)
        self.window.present()
        if os.environ.get("RETHINK_APP_DEBUG"):
            from rethinkd.client import listen_address as _la

            def _dbg() -> bool:
                _nat = self.window.get_native()
                _surf = _nat.get_surface() if _nat else None
                _xid = getattr(_surf, "get_xid", lambda: None)() if _surf else None
                print(f"app-debug pid={os.getpid()} page={self.window.current} "
                      f"stack={self.window.stack.get_visible_child_name()} "
                      f"listen={_la()} xid={hex(_xid) if isinstance(_xid, int) else _xid} "
                      f"visible={self.window.get_visible()} "
                      f"version={self.window.status.get('version')}", flush=True)
                return False
            GLib.idle_add(_dbg)

            # X11/XWayland can leave regions of a recycled window unpainted;
            # queue a full redraw so screenshot tools see the current page.
            if os.environ.get("RETHINK_APP_REPAINT"):
                def _repaint() -> bool:
                    self.window.queue_draw()
                    return True
                GLib.timeout_add(700, _repaint)

            scroll_px = os.environ.get("RETHINK_APP_SCROLL")
            if scroll_px:
                def _scroll_it() -> bool:
                    win = self.window
                    node = win.stack.get_visible_child()
                    found: Gtk.ScrolledWindow | None = None
                    stack = [node] if node is not None else []
                    while stack and found is None:
                        n = stack.pop()
                        if isinstance(n, Gtk.ScrolledWindow):
                            found = n
                            break
                        child = n.get_first_child() if n is not None else None
                        while child is not None:
                            stack.append(child)
                            child = child.get_next_sibling()
                    if found is not None:
                        adj = found.get_vadjustment()
                        adj.set_value(min(float(scroll_px), max(0.0, adj.get_upper() - adj.get_page_size())))
                        print(f"app-debug scrolled={adj.get_value():.0f} "
                              f"upper={adj.get_upper():.0f}", flush=True)
                    return False
                GLib.timeout_add(2500, _scroll_it)


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv if argv is None else argv)
    selftest = None
    cleaned: list[str] = []
    skip_next = False
    for i, arg in enumerate(argv):
        if skip_next:
            skip_next = False
            continue
        if arg == "--selftest":
            selftest = 5
            if i + 1 < len(argv) and argv[i + 1].isdigit():
                skip_next = True
                selftest = int(argv[i + 1])
        elif arg.startswith("--selftest="):
            try:
                selftest = int(arg.split("=", 1)[1]) or 5
            except ValueError:
                selftest = 5
        else:
            cleaned.append(arg)
    if selftest is not None:
        argv = cleaned
    env_selftest = os.environ.get("RETHINK_APP_SELFTEST")
    if env_selftest and selftest is None:
        try:
            selftest = int(env_selftest)
        except ValueError:
            selftest = 5

    # GLib must not warn about stray arguments passed to Gtk.Application
    sys.argv = [argv[0]] + [a for a in argv[1:] if not a.isdigit()]

    app = RethinkApp()
    if selftest:
        cut: list[str] = []

        def start_probes() -> bool:
            win = app.window
            if win:
                for name in PAGE_ORDER:
                    page = win.pages.get(name)
                    if page is not None:
                        page.load()
                logs = win.pages.get("logs")
                if logs is not None and getattr(logs, "stack", None) is not None:
                    logs.stack.set_visible_child_name("activity")
                    logs.stack.set_visible_child_name("dns")
                # visit every page and audit it while it is the visible one —
                # stacked-away pages carry stale allocations
                seen = [0]

                def audit_now(page, name) -> bool:
                    cut.extend(f"{name}:{item}" for item in audit_labels(page.widget))
                    return False

                def step() -> bool:
                    i = seen[0]
                    if i >= len(PAGE_ORDER):
                        return False
                    name = PAGE_ORDER[i]
                    seen[0] = i + 1
                    page = win.pages.get(name)
                    if page is not None:
                        win.navigate(name)
                        GLib.timeout_add(80, audit_now, page, name)
                    return True

                GLib.timeout_add(160, step)
            return False

        def quit_later() -> bool:
            win = app.window
            status = (win.status if win else {}) or {}
            parts = [
                f"connected={'version' in status}",
                f"version={status.get('version', '?')}",
                f"protected={status.get('protected', '?')}",
                f"pages={','.join(sorted(win.pages)) if win else ''}",
            ]
            errors = 0
            if win:
                fw = win.pages["firewall"]
                dns = win.pages["dns"]
                logs = win.pages["logs"]
                stats = win.pages["stats"]
                proxy = win.pages["proxy"]
                settings = win.pages["about"]
                home = win.pages["home"]
                for page in (fw, dns, logs, stats, proxy, settings, home,
                             win.pages["configure"]):
                    if page.error:
                        errors += 1
                        parts.append(f"err[{type(page).__name__}]={page.error}")
                parts += [
                    f"apps={len(getattr(fw, 'apps', []))}",
                    f"policy={getattr(fw, 'policy', '?')}",
                    f"cats={len((getattr(dns, 'data_lists', {}) or {}).get('categories', []))}",
                    f"domains={len((dns.data or {}).get('block', []))}",
                    f"log={len((logs.data or {}).get('log', []))}",
                    f"events={len(logs.activity if hasattr(logs, 'activity') else [])}",
                    f"series={len(stats.series)}",
                    f"top={len(stats.top_blocked)}",
                    f"proxy={bool((proxy.data or {}).get('enabled'))}",
                    f"settings={(settings.data or {}).get('version', '?')}",
                    f"errors={errors}",
                ]
                parts.append(f"trunc={len(cut)}")
                for item in cut[:4]:
                    parts.append(f"cut[{item}]")
                # exercise the real key handler (Ctrl+R handled, plain x ignored)
                parts.append(f"keys={win._handle_key(ord('r'), Gdk.ModifierType.CONTROL_MASK)}"
                             f"/{win._handle_key(ord('x'), 0)}")
            print("rethink-selftest:", " ".join(parts), flush=True)
            app.quit()
            return False

        GLib.timeout_add_seconds(max(1, selftest - 3), start_probes)
        GLib.timeout_add_seconds(max(3, selftest), quit_later)
    return app.run(argv)
