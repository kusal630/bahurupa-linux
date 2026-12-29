"""Offline country/ASN lookups for the "contacted countries" statistics.

The Android app resolves every resolved address against a bundled GeoIP
database and shows a world map on its Stats screen. On Linux there is no
system GeoIP database, so we download the free iptoasn.com dump (which
carries both the country and the autonomous system) once and cache it
locally; lookups are then pure in-memory binary searches.

    https://iptoasn.com/data/ip2asn-v4.tsv.gz
    https://iptoasn.com/data/ip2asn-v6.tsv.gz

The dump has ~720k ranges, so it is stored in compact ``array`` columns
with deduplicated country/ASN/name dictionaries (≈30 MB resident) and
loaded in the background — the API never blocks on it.
"""

from __future__ import annotations

import gzip
import os
import socket
import threading
import time
import urllib.request
from array import array
from bisect import bisect_right
from collections import Counter
from pathlib import Path
from typing import Any

URLS = (
    "https://iptoasn.com/data/ip2asn-v4.tsv.gz",
    "https://iptoasn.com/data/ip2asn-v6.tsv.gz",
)
PENDING_CAP = 50_000


def cache_dir() -> Path:
    base = os.environ.get("XDG_CACHE_HOME") or str(Path.home() / ".cache")
    return Path(base) / "rethinkd"


def _ip_bytes(value: bytes) -> int | None:
    """Parse a textual IPv4/IPv6 address (as bytes) to an int."""
    if b"." in value and b":" not in value:
        parts = value.split(b".")
        if len(parts) != 4:
            return None
        try:
            return (int(parts[0]) << 24) | (int(parts[1]) << 16) | \
                   (int(parts[2]) << 8) | int(parts[3])
        except ValueError:
            return None
    if b":" in value:
        try:
            return int.from_bytes(socket.inet_pton(
                socket.AF_INET6, value.decode("ascii", "ignore")), "big")
        except OSError:
            return None
    return None


def _ip_str(value: str) -> int | None:
    try:
        return int(__import__("ipaddress").ip_address(value))
    except ValueError:
        return None


class RangeTable:
    """Sorted IP ranges with deduplicated country/ASN/name columns."""

    def __init__(self, compact: bool = True) -> None:
        # IPv4 ranges fit a 64-bit array column; IPv6 needs full Python ints.
        self.starts: Any = array("Q") if compact else []
        self.ends: Any = array("Q") if compact else []
        self.cc_ids = array("I")
        self.asn_ids = array("I")
        self.name_ids = array("I")
        self.ccs: list[str] = []
        self.asns: list[str] = []
        self.names: list[str] = []
        self._cc_idx: dict[str, int] = {}
        self._asn_idx: dict[str, int] = {}
        self._name_idx: dict[str, int] = {}

    def add(self, start: int, end: int, asn: str, cc: str, name: str) -> None:
        self.starts.append(start)
        self.ends.append(end)
        cc_id = self._cc_idx.get(cc)
        if cc_id is None:
            cc_id = self._cc_idx[cc] = len(self.ccs)
            self.ccs.append(cc)
        asn_id = self._asn_idx.get(asn)
        if asn_id is None:
            asn_id = self._asn_idx[asn] = len(self.asns)
            self.asns.append(asn)
        name_id = self._name_idx.get(name)
        if name_id is None:
            name_id = self._name_idx[name] = len(self.names)
            self.names.append(name)
        self.cc_ids.append(cc_id)
        self.asn_ids.append(asn_id)
        self.name_ids.append(name_id)

    def __bool__(self) -> bool:
        return bool(self.starts)

    def lookup(self, ip: int) -> tuple[str, str, str]:
        if not self.starts or ip < self.starts[0] or ip > self.ends[-1]:
            return "", "", ""
        idx = bisect_right(self.starts, ip) - 1
        if idx < 0 or ip > self.ends[idx]:
            return "", "", ""
        return (self.ccs[self.cc_ids[idx]],
                self.asns[self.asn_ids[idx]],
                self.names[self.name_ids[idx]])


def _parse_dump(path: Path) -> tuple[RangeTable, RangeTable]:
    """Parse an iptoasn TSV dump into (v4, v6) sorted range tables."""
    v4, v6 = RangeTable(compact=True), RangeTable(compact=False)
    with path.open("rb") as handle:
        for line in handle:
            parts = line.rstrip(b"\n").split(b"\t")
            if len(parts) < 5:
                continue
            start = _ip_bytes(parts[0])
            end = _ip_bytes(parts[1])
            if start is None or end is None:
                continue
            asn = parts[2].decode("ascii", "replace")
            asn = f"AS{asn}" if asn.isdigit() and asn != "0" else ""
            cc = parts[3].decode("ascii", "replace").strip().upper()
            if len(cc) != 2:
                cc = ""
            name = parts[4].decode("utf-8", "replace").strip()
            (v4 if b"." in parts[0] else v6).add(start, end, asn, cc, name)
    return v4, v6


class Geo:
    """Thread-safe IP → (country, ASN) statistics with lazy download/load."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._v4 = RangeTable()
        self._v6 = RangeTable()
        self._countries: Counter[str] = Counter()
        self._asns_seen: Counter[str] = Counter()
        self._asn_names: dict[str, str] = {}
        self._pending: Counter[str] = Counter()
        self._seen = 0
        self._state = "idle"      # idle | downloading | loading | ready | error
        self._error: str | None = None
        self._updated_at: int | None = None
        self._worker: threading.Thread | None = None

    # -- lookup ----------------------------------------------------------
    def _lookup_locked(self, value: int, version: int) -> tuple[str, str, str]:
        table = self._v4 if version == 4 else self._v6
        return table.lookup(value)

    @staticmethod
    def _version_of(value: int) -> int:
        return 4 if value < (1 << 32) else 6

    def record(self, ips: list[str]) -> None:
        if not ips:
            return
        with self._lock:
            for raw in ips:
                self._seen += 1
                value = _ip_str(raw)
                if value is None:
                    continue
                if self._v4 or self._v6:
                    cc, asn, name = self._lookup_locked(value, self._version_of(value))
                    self._count_locked(cc, asn, name, 1)
                elif len(self._pending) < PENDING_CAP or raw in self._pending:
                    self._pending[raw] += 1

    def _count_locked(self, cc: str, asn: str, name: str, count: int) -> None:
        if cc:
            self._countries[cc] += count
        if asn and asn != "0":
            self._asns_seen[asn] += count
            if name:
                self._asn_names.setdefault(asn, name)

    # -- database --------------------------------------------------------
    def _commit(self, v4: RangeTable, v6: RangeTable, mtime: int | None) -> bool:
        if not v4 and not v6:
            return False
        with self._lock:
            self._v4, self._v6 = v4, v6
            self._updated_at = mtime or int(time.time())
            self._drain_locked()
            self._state = "ready"
        return True

    def _drain_locked(self) -> None:
        if not self._pending:
            return
        for raw, count in list(self._pending.items()):
            value = _ip_str(raw)
            if value is None:
                continue
            cc, asn, name = self._lookup_locked(value, self._version_of(value))
            self._count_locked(cc, asn, name, count)
        self._pending.clear()

    def _kick(self, target: str) -> None:
        thread = threading.Thread(target=target, daemon=True, name="geo")
        self._worker = thread
        thread.start()

    def ensure_loaded(self) -> bool:
        """Start a background load when the cache exists; True once ready."""
        with self._lock:
            if self._v4 or self._v6:
                return True
            if self._state in ("loading", "downloading"):
                return False
            if not (cache_dir() / "ip2asn.tsv").exists():
                return False
            self._state = "loading"
        self._kick(self._load_worker)
        return False

    def _load_worker(self) -> None:
        path = cache_dir() / "ip2asn.tsv"
        try:
            v4, v6 = _parse_dump(path)
            mtime = int(path.stat().st_mtime)
            self._commit(v4, v6, mtime)
        except Exception as exc:  # noqa: BLE001
            with self._lock:
                self._state = "error"
                self._error = str(exc)[:200]

    def refresh(self, force: bool = False) -> bool:
        """Download the database in the background; returns True if started."""
        with self._lock:
            if self._state == "downloading":
                return False
            if (self._v4 or self._v6) and not force:
                return False
            self._state = "downloading"
            self._error = None
        self._kick(self._download)
        return True

    def _download(self) -> None:
        try:
            path = cache_dir()
            path.mkdir(parents=True, exist_ok=True)
            with (path / "ip2asn.tsv").open("wb") as out:
                for url in URLS:
                    req = urllib.request.Request(url, headers={"User-Agent": "rethinkd/geo"})
                    with urllib.request.urlopen(req, timeout=90) as resp:
                        out.write(gzip.decompress(resp.read()))
                    out.write(b"\n")
            v4, v6 = _parse_dump(path / "ip2asn.tsv")
            self._commit(v4, v6, int((path / "ip2asn.tsv").stat().st_mtime))
            return
        except Exception as exc:  # noqa: BLE001 - surfaced through the API
            with self._lock:
                self._state = "error" if not (self._v4 or self._v6) else "ready"
                self._error = str(exc)[:200]

    # -- api -------------------------------------------------------------
    def stats(self) -> dict[str, Any]:
        loading = not self.ensure_loaded()
        with self._lock:
            countries = [{"cc": cc, "count": n}
                         for cc, n in self._countries.most_common(64)]
            asns = [{"asn": asn, "name": self._asn_names.get(asn, ""),
                     "count": n}
                    for asn, n in self._asns_seen.most_common(24)]
            return {
                "state": self._state,
                "loading": loading,
                "error": self._error,
                "updated_at": self._updated_at,
                "source": "iptoasn.com",
                "seen": self._seen,
                "countries": countries,
                "asns": asns,
                "rows": len(self._v4.starts) + len(self._v6.starts),
            }
