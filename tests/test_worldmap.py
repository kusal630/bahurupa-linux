"""Offline world-map visualization: path data, parsing and rasterization."""

from __future__ import annotations

import sys
import time
import unittest
from pathlib import Path

# `python3 -m unittest tests.test_worldmap` from the repo root does not put
# tests/ on sys.path, while `make test` (cd tests && discover) does.  Do both
# so this file runs under either runner.
sys.path.insert(0, str(Path(__file__).resolve().parent))

import helpers  # noqa: F401  (puts src/ on sys.path)

from rethinkapp import worldmap

ACCENT = (24, 255, 255)
BRAZIL_FIRST_POINT = (351.5, 327.0)
LIGHTENED_BASE = (51, 53, 59, 255)  # (38, 40, 46) + 6% white, opaque


def px(data: bytes, x: int, y: int) -> tuple[int, int, int, int]:
    i = (y * worldmap.MAP_WIDTH + x) * 4
    return tuple(data[i : i + 4])


def bbox(code: str) -> tuple[int, int, int, int]:
    """Integer bounding box (left, top, right, bottom) of a country."""
    pts = [p for ring in worldmap.parse_path(worldmap.COUNTRIES[code]) for p in ring]
    xs = [p[0] for p in pts]
    ys = [p[1] for p in pts]
    return int(min(xs)), int(min(ys)), int(max(xs)), int(max(ys))


def alphas(data: bytes, box: tuple[int, int, int, int], rgb: tuple[int, int, int] = ACCENT) -> list[int]:
    """Alphas of every pixel inside ``box`` painted with the given RGB."""
    left, top, right, bottom = box
    out = []
    for y in range(top, bottom + 1):
        for x in range(left, right + 1):
            p = px(data, x, y)
            if p[:3] == rgb:
                out.append(p[3])
    return out


def count_diff(a: bytes, b: bytes, box: tuple[int, int, int, int]) -> int:
    left, top, right, bottom = box
    return sum(1 for y in range(top, bottom + 1) for x in range(left, right + 1) if px(a, x, y) != px(b, x, y))


class CountryDataTest(unittest.TestCase):
    """Sanity checks over the ported geometry dictionary."""

    def test_code_and_path_shape(self):
        self.assertGreater(len(worldmap.COUNTRIES), 150, "expected the full country table")
        for code, path in worldmap.COUNTRIES.items():
            self.assertRegex(code, r"^[A-Z]{2}$", f"bad country code {code!r}")
            self.assertTrue(path.strip(), f"{code} has empty path data")
            # compact ring format: digits, commas, spaces and '|' only
            self.assertNotRegex(path, r"[A-Za-z]", f"{code} looks like SVG, not compact rings")
            rings = worldmap.parse_path(path)
            self.assertGreaterEqual(len(rings), 1, f"{code} parsed to no rings")
            for ring in rings:
                self.assertGreaterEqual(len(ring), 3, f"{code} ring is degenerate")
                for x, y in ring:
                    self.assertGreaterEqual(x, 0.0)
                    self.assertGreaterEqual(y, 0.0)
                    self.assertLessEqual(x, float(worldmap.MAP_WIDTH))
                    self.assertLessEqual(y, float(worldmap.MAP_HEIGHT))

    def test_expected_countries_present(self):
        for code in ("US", "BR", "DE", "IN", "JP", "AU", "CN", "RU", "XK"):
            self.assertIn(code, worldmap.COUNTRIES, f"missing {code}")
        self.assertEqual(len(worldmap.COUNTRIES), 167)

    def test_compact_rings_are_dequantized(self):
        # raw coordinate 703,654 with QUANT_SCALE 2 -> 351.5, 327.0
        first = worldmap.parse_path(worldmap.COUNTRIES["BR"])[0][0]
        self.assertEqual(first, BRAZIL_FIRST_POINT)
        self.assertEqual(worldmap.COUNTRIES["BR"].split("|")[0].split()[0], "703,654")


class ParsePathTest(unittest.TestCase):
    """parse_path() understands real SVG path data as well as compact rings."""

    def test_move_line_cubic_close(self):
        rings = worldmap.parse_path("M 10 20 L 30 40 C 50 60 70 80 90 100 Z")
        self.assertEqual(len(rings), 1)
        # explicit points plus 16 flattened cubic samples
        self.assertEqual(len(rings[0]), 18)
        self.assertEqual(rings[0][0], (10.0, 20.0))
        self.assertEqual(rings[0][1], (30.0, 40.0))
        self.assertEqual(rings[0][-1], (90.0, 100.0))

    def test_relative_and_implicit_commands(self):
        rings = worldmap.parse_path("m 0 0 h 10 v 10 z m 20 20 l 5 5 z")
        # second subpath is only 2 points, so it is dropped
        self.assertEqual(len(rings), 1)
        self.assertEqual(rings[0], ((0.0, 0.0), (10.0, 0.0), (10.0, 10.0)))
        rings = worldmap.parse_path("M 0 0 L 10 0 L 10 10 Z M 20 20 L 30 20 L 30 30 Z")
        self.assertEqual(len(rings), 2)
        self.assertEqual(rings[1][0], (20.0, 20.0))
        # a number following a moveto is an implicit lineto
        rings = worldmap.parse_path("M 5 5 15 5 15 15 Z")
        self.assertEqual(rings[0], ((5.0, 5.0), (15.0, 5.0), (15.0, 15.0)))

    def test_more_commands_flattened(self):
        self.assertEqual(len(worldmap.parse_path("M 0 0 Q 5 10 10 0 Z")[0]), 17)
        self.assertEqual(len(worldmap.parse_path("M 0 0 T 10 0 Z")[0]), 17)
        # moveto + lineto + 16 cubic samples
        self.assertEqual(len(worldmap.parse_path("M 0 0 L 5 0 S 10 5 10 10 Z")[0]), 18)
        # the smooth-cubic control point reflects off (5, 0)
        self.assertGreater(worldmap.parse_path("M 0 0 L 5 0 S 10 5 10 10 Z")[0][2][0], 5.0)

    def test_open_subpath_is_kept(self):
        rings = worldmap.parse_path("M 0 0 L 10 0 L 10 10")
        self.assertEqual(rings[0], ((0.0, 0.0), (10.0, 0.0), (10.0, 10.0)))

    def test_unsupported_command_raises(self):
        with self.assertRaises(ValueError) as ctx:
            worldmap.parse_path("M 0 0 A 5 5 0 0 1 10 10")
        self.assertIn("A", str(ctx.exception))
        with self.assertRaises(ValueError):
            worldmap.parse_path("M 0 0 R 1 1")

    def test_bad_input_raises(self):
        with self.assertRaises(ValueError):  # not a moveto
            worldmap.parse_path("L 0 0")
        with self.assertRaises(ValueError):
            worldmap.parse_path("10 20 bad")
        with self.assertRaises(ValueError):  # trailing number after closepath
            worldmap.parse_path("M 0 0 Z 5 5")
        with self.assertRaises(ValueError):  # missing coordinate
            worldmap.parse_path("M 0")

    def test_empty_input(self):
        self.assertEqual(worldmap.parse_path(""), [])
        self.assertEqual(worldmap.parse_path("   "), [])
        self.assertEqual(worldmap.parse_path("  |  | "), [])


class RenderTest(unittest.TestCase):
    """render() rasterizes to RGBA8888 and colors countries by count."""

    def test_buffer_geometry(self):
        width, height, data = worldmap.render({})
        self.assertEqual(width, worldmap.MAP_WIDTH)
        self.assertEqual(height, worldmap.MAP_HEIGHT)
        self.assertEqual(len(data), width * height * 4)

    def test_every_country_is_rasterized(self):
        # index 0 is background; every other value is a country that got pixels
        present = set(worldmap._index_buffer())
        self.assertIn(0, present, "no ocean pixels")
        self.assertEqual(len(present), len(worldmap.COUNTRIES) + 1, "some country was dropped")

    def test_ocean_transparent_land_opaque(self):
        _, _, data = worldmap.render({})
        # mid-Pacific and mid-Atlantic are ocean
        self.assertEqual(px(data, 100, 200), (0, 0, 0, 0))
        self.assertEqual(px(data, 430, 200), (0, 0, 0, 0))
        # land is a solid, plausible share of the plate carree sheet
        land = sum(1 for i in range(3, len(data), 4) if data[i] == 255)
        self.assertGreater(land, 80_000, "far too little land drawn")
        self.assertLess(land, 300_000, "ocean got painted over")

    def test_base_land_color(self):
        _, _, data = worldmap.render({})
        first = next(
            tuple(data[i : i + 4]) for i in range(0, len(data), 4) if data[i + 3] == 255
        )
        self.assertEqual(first, LIGHTENED_BASE)

    def test_accent_tints_counted_countries(self):
        _, _, plain = worldmap.render({})
        _, _, hot = worldmap.render({"BR": 100})
        box = bbox("BR")
        self.assertGreater(count_diff(plain, hot, box), 1000, "Brazil pixels did not change")
        # the accent color at full alpha shows up inside the country
        self.assertIn(255, alphas(hot, box), "no full-alpha accent pixel found in Brazil")
        # ocean and other countries are untouched
        self.assertEqual(px(hot, 100, 200), (0, 0, 0, 0))
        self.assertEqual(count_diff(plain, hot, bbox("AU")), 0)

    def test_alpha_scales_with_count(self):
        _, _, top = worldmap.render({"BR": 100, "US": 40})
        _, _, mid = worldmap.render({"BR": 40, "US": 100})
        # both are count/max, so BR is 255/40 in one render and 40/100 in the other
        self.assertEqual(set(alphas(top, bbox("BR"))), {255})
        self.assertEqual(set(alphas(mid, bbox("BR"))), {102})  # 40/100 * 255

    def test_min_alpha_floor(self):
        _, _, data = worldmap.render({"BR": 1, "US": 100})
        # count/max = 0.01 is floored to 0.25 so a lone connection still shows
        self.assertEqual(set(alphas(data, bbox("BR"))), {64})

    def test_max_count_override(self):
        _, _, data = worldmap.render({"BR": 1}, max_count=4)
        self.assertEqual(set(alphas(data, bbox("BR"))), {64})  # 1/4 * 255

    def test_all_base_when_no_counts(self):
        _, _, empty = worldmap.render({})
        _, _, zero = worldmap.render({"BR": 0, "US": -5, "ZZ": 3})
        self.assertEqual(empty, zero)

    def test_case_insensitive_and_unknown_codes(self):
        _, _, upper = worldmap.render({"BR": 100})
        self.assertEqual(
            worldmap.render({"br": 100}),
            (worldmap.MAP_WIDTH, worldmap.MAP_HEIGHT, upper),
        )
        self.assertEqual(worldmap.render({"ZZ": 100}), worldmap.render({}))

    def test_custom_colors(self):
        _, _, data = worldmap.render({"BR": 100}, base=(0, 0, 0, 255), accent=(255, 0, 0, 255))
        self.assertIn(255, alphas(data, bbox("BR"), (255, 0, 0)), "accent not applied")
        _, _, base_only = worldmap.render({}, base=(1, 2, 3, 200))
        land = next(
            tuple(base_only[i : i + 4]) for i in range(0, len(base_only), 4) if base_only[i + 3]
        )
        # base keeps its own alpha and is lightened by 6% white
        self.assertEqual(land, (16, 17, 18, 200))

    def test_deterministic(self):
        self.assertEqual(worldmap.render({"US": 3, "DE": 1}), worldmap.render({"US": 3, "DE": 1}))
        self.assertNotEqual(worldmap.render({"US": 3}), worldmap.render({"DE": 3}))

    def test_render_is_fast(self):
        started = time.perf_counter()
        for _ in range(3):
            worldmap.render({"US": 1, "BR": 1, "DE": 1})
        elapsed = time.perf_counter() - started
        self.assertLess(elapsed, 2.0, f"three renders took {elapsed:.3f}s")


if __name__ == "__main__":
    unittest.main()
