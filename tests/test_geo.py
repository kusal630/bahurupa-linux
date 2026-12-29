"""GeoIP lookups (iptoasn cache), DNS answer parsing and the 24h heatmap."""

from __future__ import annotations

import ipaddress
import os
import struct
import tempfile
import time
import unittest
from pathlib import Path

import helpers  # noqa: F401  (puts src/ on sys.path)

from rethinkd import geo as geo_mod
from rethinkd.activity import Activity
from rethinkd.dns import wire


def query_bytes(name: str = "ads.example.com", qtype: int = 1) -> bytes:
    header = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
    qname = b"".join(bytes([len(label)]) + label.encode() for label in name.split(".")) + b"\x00"
    return header + qname + struct.pack("!HH", qtype, 1)


def reply_with(answers: list[tuple[int, bytes]]) -> bytes:
    """A reply message carrying the given (rtype, rdata) answers."""
    query = query_bytes()
    ident, flags, questions, qend = wire.parse_query(query)
    header = struct.pack("!HHHHHH", ident, flags | 0x8000, 1, len(answers), 0, 0)
    body = b"".join(
        struct.pack("!HHHIH", 0xC00C, rtype, 1, 60, len(rdata)) + rdata
        for rtype, rdata in answers
    )
    return header + query[12:qend] + body


class AnswerIpsTest(unittest.TestCase):
    def test_sinkhole_answer_is_reported(self):
        reply = wire.build_reply(query_bytes(), "sinkhole")
        self.assertEqual(wire.answer_ips(reply), ["0.0.0.0"])

    def test_parses_a_and_aaaa(self):
        a = ipaddress.IPv4Address("142.250.74.110").packed
        aaaa = ipaddress.IPv6Address("2607:f8b0:4004:800::200e").packed
        reply = reply_with([(1, a), (28, aaaa)])
        self.assertEqual(wire.answer_ips(reply),
                         ["142.250.74.110", "2607:f8b0:4004:800::200e"])

    def test_never_raises(self):
        self.assertEqual(wire.answer_ips(b"\x00"), [])
        self.assertEqual(wire.answer_ips(b"short"), [])


class GeoTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="rethinkd-geo-")
        self._old = os.environ.get("XDG_CACHE_HOME")
        os.environ["XDG_CACHE_HOME"] = self.tmp.name

    def tearDown(self):
        if self._old is None:
            os.environ.pop("XDG_CACHE_HOME", None)
        else:
            os.environ["XDG_CACHE_HOME"] = self._old
        self.tmp.cleanup()

    def _write_cache(self, lines: str) -> Path:
        path = geo_mod.cache_dir()
        path.mkdir(parents=True, exist_ok=True)
        file = path / "ip2asn.tsv"
        file.write_text(lines)
        return file

    def test_lookup_counts_countries_and_asns(self):
        self._write_cache(
            "1.0.0.0\t1.0.0.255\t13335\tAU\tCloudflare\n"
            "142.250.0.0\t142.250.255.255\t15169\tUS\tGoogle LLC\n"
        )
        table = geo_mod.Geo()
        table.ensure_loaded()
        table._load_worker()
        table.record(["1.0.0.1", "1.0.0.2", "142.250.1.1"])
        stats = table.stats()
        self.assertEqual(stats["rows"], 2)
        self.assertEqual([c["cc"] for c in stats["countries"]], ["AU", "US"])
        self.assertEqual(stats["countries"][0]["count"], 2)
        self.assertEqual(stats["countries"][1]["count"], 1)
        self.assertEqual(stats["asns"][0]["asn"], "AS13335")
        self.assertEqual(stats["asns"][0]["name"], "Cloudflare")

    def test_unresolved_addresses_are_drained_after_load(self):
        table = geo_mod.Geo()
        table.record(["8.8.8.8", "8.8.8.8"])
        self.assertEqual(table.stats()["countries"], [])
        self._write_cache("8.8.8.0\t8.8.8.255\t15169\tUS\tGoogle LLC\n")
        table.ensure_loaded()
        table._load_worker()
        stats = table.stats()
        self.assertEqual(stats["countries"], [{"cc": "US", "count": 2}])

    def test_unknown_ranges_are_not_counted(self):
        self._write_cache("1.0.0.0\t1.0.0.255\t13335\tAU\tCloudflare\n")
        table = geo_mod.Geo()
        table.ensure_loaded()
        table._load_worker()
        table.record(["203.0.113.9"])
        self.assertEqual(table.stats()["countries"], [])

    def test_refresh_reports_error_without_network(self):
        table = geo_mod.Geo()
        table._state = "error"
        table._error = "offline"
        stats = table.stats()
        self.assertEqual(stats["state"], "error")
        self.assertEqual(stats["error"], "offline")


class HourlyBucketTest(unittest.TestCase):
    def test_last_hour_is_counted_and_aligned(self):
        activity = Activity()
        activity.dns_query("example.com", "A", "127.0.0.1:1", False, None)
        hourly = activity.dns_stats()["hourly"]
        self.assertEqual(len(hourly), 24)
        self.assertEqual(hourly[-1]["total"], 1)
        self.assertEqual(hourly[-1]["t"], int(time.time()) - int(time.time()) % 3600)
        self.assertTrue(all(slot["total"] == 0 for slot in hourly[:-1]))

    def test_blocked_counted_separately(self):
        activity = Activity()
        activity.dns_query("a.com", "A", "c", True, "blocklist")
        activity.dns_query("b.com", "A", "c", False, None)
        last = activity.dns_stats()["hourly"][-1]
        self.assertEqual(last["total"], 2)
        self.assertEqual(last["blocked"], 1)


if __name__ == "__main__":
    unittest.main()
