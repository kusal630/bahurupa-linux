"""In-memory activity: query log, per-minute stats, top blockers, event feed."""

from __future__ import annotations

import threading
import time
from collections import Counter, deque
from typing import Any

BUCKETS = 60  # one minute each → an hour of history
HOURS = 24    # one bucket per hour → a day of history (the Android heatmap)


class Activity:
    def __init__(self, log_size: int = 500) -> None:
        self._lock = threading.Lock()
        self._log: deque[dict[str, Any]] = deque(maxlen=log_size)
        self._events: deque[dict[str, Any]] = deque(maxlen=600)
        self._buckets: deque[dict[str, int]] = deque(maxlen=BUCKETS)
        self._hours: dict[int, dict[str, int]] = {}
        self._by_type: Counter[str] = Counter()
        self._top_blocked: Counter[str] = Counter()
        self._queries = 0
        self._blocked = 0
        self._dropped_packets = 0
        self._relayed = 0

    # -- writers ---------------------------------------------------------
    def dns_query(self, name: str, qtype_name: str, client: str, blocked: bool, reason: str | None) -> None:
        now = int(time.time())
        with self._lock:
            self._queries += 1
            self._by_type[qtype_name] += 1
            if blocked:
                self._blocked += 1
                key = name if len(name) < 90 else name[:87] + "…"
                self._top_blocked[key] += 1
            self._bucket(now, blocked)
            self._hour_bucket(now, blocked)
            self._log.appendleft(
                {"t": now, "name": name, "type": qtype_name, "blocked": blocked, "reason": reason, "client": client}
            )
            self._events.appendleft(
                {
                    "t": now,
                    "kind": "dns",
                    "name": name,
                    "action": "blocked" if blocked else "allowed",
                    "reason": reason,
                    "uid": None,
                    "app": None,
                }
            )

    def firewall_event(self, uid: int, app: str, packets: int) -> None:
        if packets <= 0:
            return
        now = int(time.time())
        with self._lock:
            self._dropped_packets += packets
            self._events.appendleft(
                {
                    "t": now,
                    "kind": "firewall",
                    "name": app or f"uid {uid}",
                    "action": "blocked",
                    "reason": f"{packets} packets dropped",
                    "uid": uid,
                    "app": app,
                }
            )

    def proxy_event(self, endpoint: str, action: str) -> None:
        now = int(time.time())
        with self._lock:
            if action == "relayed":
                self._relayed += 1
            self._events.appendleft(
                {
                    "t": now,
                    "kind": "proxy",
                    "name": endpoint,
                    "action": action,
                    "reason": None,
                    "uid": None,
                    "app": None,
                }
            )

    def _bucket(self, now: int, blocked: bool) -> None:
        minute = now - (now % 60)
        if self._buckets and self._buckets[-1]["t"] == minute:
            bucket = self._buckets[-1]
        else:
            bucket = {"t": minute, "total": 0, "blocked": 0}
            self._buckets.append(bucket)
        bucket["total"] += 1
        if blocked:
            bucket["blocked"] += 1

    def _hour_bucket(self, now: int, blocked: bool) -> None:
        hour = now - (now % 3600)
        bucket = self._hours.get(hour)
        if bucket is None:
            if len(self._hours) >= HOURS * 2:
                for old in sorted(self._hours)[: len(self._hours) - HOURS]:
                    self._hours.pop(old, None)
            bucket = {"t": hour, "total": 0, "blocked": 0}
            self._hours[hour] = bucket
        bucket["total"] += 1
        if blocked:
            bucket["blocked"] += 1

    def clear_log(self) -> None:
        with self._lock:
            self._log.clear()

    # -- readers ---------------------------------------------------------
    def log(self, limit: int = 200) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._log)[: max(0, limit)]

    def events(self, limit: int = 200) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._events)[: max(0, limit)]

    def dns_stats(self) -> dict[str, Any]:
        with self._lock:
            total, blocked = self._queries, self._blocked
            raw = list(self._buckets)
            top = [{"domain": d, "count": c} for d, c in self._top_blocked.most_common(10)]
            by_type = dict(self._by_type.most_common(8))
            last_hour = {"total": sum(b["total"] for b in raw), "blocked": sum(b["blocked"] for b in raw)}
        # align to 60 minute slots so the chart's x axis is honest (quiet
        # minutes show up as empty columns instead of compressing time)
        now = int(time.time())
        now_min = now - (now % 60)
        by_minute = {b["t"]: b for b in raw}
        series = []
        for i in range(BUCKETS - 1, -1, -1):
            minute = now_min - i * 60
            bucket = by_minute.get(minute)
            series.append({"t": minute,
                           "total": int(bucket["total"]) if bucket else 0,
                           "blocked": int(bucket["blocked"]) if bucket else 0})
        now_hour = int(time.time()) - (int(time.time()) % 3600)
        hourly = []
        for i in range(HOURS - 1, -1, -1):
            h = now_hour - i * 3600
            b = self._hours.get(h) or {"t": h, "total": 0, "blocked": 0}
            hourly.append({"t": h, "total": b["total"], "blocked": b["blocked"]})
        rate = round(100.0 * blocked / total, 1) if total else 0.0
        return {
            "queries": total,
            "blocked": blocked,
            "block_rate": rate,
            "series": series,
            "hourly": hourly,
            "top_blocked": top,
            "by_type": by_type,
            "last_hour": last_hour,
        }

    def counters(self) -> dict[str, int]:
        with self._lock:
            return {
                "dropped_packets": self._dropped_packets,
                "relayed": self._relayed,
            }
