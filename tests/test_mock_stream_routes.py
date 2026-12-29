#!/usr/bin/env python3
"""HTTP behaviour of the stream routes, not just the engine behind them.

`test_stream_engine.py` pins selection; these pin what a caller sees. The route that matters here is
`/stream/profile`: its mode comes from `GUL_STREAM_MODE`, and only `tag` has a decoded allow-list. A value naming
another mode used to raise inside the handler — the connection dropped and the service log got a traceback — so a
caller had no way to learn which knob was wrong. It must answer with the reason instead, and the routes that do not
need the allow-list must keep working.
"""

import json
import os
import shutil
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.request

TESTS_DIR = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(TESTS_DIR)
sys.path.insert(0, TESTS_DIR)
TOOLS_DIR = os.path.join(ROOT, "tools")
if TOOLS_DIR not in sys.path:
    sys.path.insert(0, TOOLS_DIR)

import mod_packs  # noqa: E402
import stream_engine  # noqa: E402
import test_mock_branch_b as base  # noqa: E402


def get(server, path):
    try:
        with urllib.request.urlopen("http://127.0.0.1:%d%s" % (server.port, path), timeout=20) as response:
            return response.status, response.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read()


def post(server, path, payload=None, raw=None):
    data = raw if raw is not None else json.dumps(payload).encode("utf-8")
    request = urllib.request.Request(
        "http://127.0.0.1:%d%s" % (server.port, path), data=data,
        method="POST", headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(request, timeout=20) as response:
            return response.status, response.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read()


class StreamRouteTest(unittest.TestCase):
    def _server(self, extra_env=None):
        server = base.MockStartSessionServer(extra_env or {})
        self.addCleanup(server.close)
        return server

    def test_the_profile_answers_for_the_default_mode(self):
        server = self._server()
        status, body = get(server, "/stream/profile")
        self.assertEqual(status, 200)
        profile = json.loads(body.decode("utf-8"))
        self.assertEqual(profile["mode"], "tag")
        self.assertEqual(profile["pool_size"], 22)
        self.assertIn("rotation_seed", profile)

    def test_an_undecoded_mode_answers_with_the_reason(self):
        server = self._server({"GUL_STREAM_MODE": "bitball"})
        status, body = get(server, "/stream/profile")
        self.assertEqual(status, 400, body[:120])
        error = json.loads(body.decode("utf-8"))["error"]
        self.assertIn("bitball", error)
        self.assertIn("decoded modes: tag", error)

        # The rotation does not consult the allow-list, so it must keep answering.
        for path in ("/channels/x/mods", "/channels/x/mods/current"):
            status, _body = get(server, path)
            self.assertEqual(status, 200, path)


class AudienceOverrideRouteTest(unittest.TestCase):
    SLOT_KEYS = {"mod", "slot", "started_at", "ends_at", "remaining", "duration"}

    def _server(self, extra_env=None):
        server = base.MockStartSessionServer(extra_env or {})
        self.addCleanup(server.close)
        return server

    def test_no_audience_rotation_response_unchanged(self):
        server = self._server()
        status, body = get(server, "/channels/local/mods/current")
        self.assertEqual(status, 200)
        current = json.loads(body.decode("utf-8"))
        self.assertEqual(set(current), {"mod"})
        if current["mod"] is not None:
            self.assertEqual(set(current["mod"]), self.SLOT_KEYS)
            self.assertGreater(current["mod"]["remaining"], 0)
        status, body = get(server, "/channels/local/mods")
        self.assertEqual(status, 200)
        mods = json.loads(body.decode("utf-8"))
        self.assertEqual(mods["source"], "rotation")
        self.assertTrue(mods["slots"])
        for slot in mods["slots"]:
            self.assertEqual(set(slot), self.SLOT_KEYS)
        self.assertEqual([s["slot"] for s in mods["slots"]],
                         sorted(s["slot"] for s in mods["slots"]))

    def test_audience_override_drives_current_and_queue_until_cleared(self):
        server = self._server()
        mod = "game_mod_floor_is_lava"
        started = time.time() - 1.0
        ends = started + 60.0
        override = {"channel": "local", "mod": mod, "poll_id": "a1",
                    "started_at": started, "ends_at": ends}
        status, body = post(server, "/audience/override", override)
        self.assertEqual(status, 200, body)
        reply = json.loads(body.decode("utf-8"))
        self.assertTrue(reply["ok"])
        self.assertEqual(reply["channel"], "local")
        self.assertEqual(reply["mod"], mod)
        self.assertEqual(reply["started_at"], started)
        self.assertEqual(reply["ends_at"], ends)

        status, body = get(server, "/channels/local/mods/current")
        self.assertEqual(status, 200)
        current = json.loads(body.decode("utf-8"))["mod"]
        self.assertIsNotNone(current)
        self.assertEqual(set(current), self.SLOT_KEYS)
        self.assertEqual(current["mod"], mod)
        self.assertEqual(current["slot"], 1)
        self.assertEqual(current["started_at"], started)
        self.assertEqual(current["ends_at"], ends)
        self.assertEqual(current["duration"], 60)
        self.assertGreater(current["remaining"], 0)

        status, body = get(server, "/channels/local/mods")
        self.assertEqual(status, 200)
        mods = json.loads(body.decode("utf-8"))
        self.assertEqual(mods["source"], "audience")
        self.assertEqual(len({s["slot"] for s in mods["slots"]}),
                         len(mods["slots"]))
        forced = [s for s in mods["slots"] if s["mod"] == mod]
        self.assertEqual(len(forced), 1)
        self.assertEqual(set(forced[0]), self.SLOT_KEYS)
        self.assertEqual(forced[0]["slot"], 1)
        self.assertEqual(forced[0]["started_at"], started)
        self.assertEqual(forced[0]["ends_at"], ends)

        status, body = post(server, "/audience/override/clear",
                            {"channel": "local"})
        self.assertEqual(status, 200, body)
        cleared = json.loads(body.decode("utf-8"))
        self.assertEqual((cleared["ok"], cleared["channel"], cleared["cleared"]),
                         (True, "local", True))
        status, body = get(server, "/channels/local/mods")
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body.decode("utf-8"))["source"],
                         "rotation")
        status, body = get(server, "/channels/local/mods/current")
        self.assertEqual(status, 200)
        self.assertIn("mod", json.loads(body.decode("utf-8")))
        status, body = post(server, "/audience/override/clear",
                            {"channel": "local"})
        self.assertEqual(status, 200)
        self.assertFalse(json.loads(body.decode("utf-8"))["cleared"])

    def test_audience_override_rejects_bad_body_expires_and_falls_back_to_rotation(self):
        server = self._server()
        bad = [
            (b"{not json", 400),
            (b"[]", 400),
            (json.dumps({"channel": "", "mod": "game_mod_floor_is_lava",
                         "started_at": 1, "ends_at": 61}).encode(), 400),
            (json.dumps({"channel": "local", "mod": "game_mod_unknown",
                         "started_at": 1, "ends_at": 61}).encode(), 400),
            (json.dumps({"channel": "local", "mod": "game_mod_floor_is_lava",
                         "started_at": "x", "ends_at": 61}).encode(), 400),
            (json.dumps({"channel": "local", "mod": "game_mod_floor_is_lava",
                         "started_at": 0, "ends_at": 30}).encode(), 400),
            (json.dumps({"channel": "local", "mod": "game_mod_floor_is_lava",
                         "started_at": 10 ** 400, "ends_at": 10 ** 400 + 60}).encode(), 400),
        ]
        for raw, expected in bad:
            status, body = post(server, "/audience/override", raw=raw)
            self.assertEqual(status, expected, (raw, body))
            self.assertIn("error", json.loads(body.decode("utf-8")))
        status, body = post(server, "/audience/override/clear", raw=b"{")
        self.assertEqual(status, 400)
        self.assertIn("error", json.loads(body.decode("utf-8")))
        status, body = post(server, "/audience/override/clear", payload={})
        self.assertEqual(status, 400)

        request = urllib.request.Request(
            "http://127.0.0.1:%d/audience/override" % server.port, method="GET")
        with self.assertRaises(urllib.error.HTTPError) as caught:
            urllib.request.urlopen(request, timeout=20)
        try:
            self.assertEqual(caught.exception.code, 405)
            self.assertEqual(json.loads(caught.exception.read().decode("utf-8")),
                             {"error": "method not allowed"})
        finally:
            caught.exception.close()

        mod = "game_mod_floor_is_lava"
        started = time.time() - 61.0
        ends = started + 60.0
        status, body = post(server, "/audience/override", {
            "channel": "local", "mod": mod, "poll_id": "old",
            "started_at": started, "ends_at": ends})
        self.assertEqual(status, 200, body)
        status, body = get(server, "/channels/local/mods")
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body.decode("utf-8"))["source"],
                         "rotation")
        status, body = get(server, "/channels/local/mods/current")
        self.assertEqual(status, 200)
        current = json.loads(body.decode("utf-8"))["mod"]
        if current is not None:
            self.assertNotEqual(current["started_at"], started)
            self.assertNotEqual(current["ends_at"], ends)
        status, body = post(server, "/audience/override/clear",
                            {"channel": "local"})
        self.assertEqual(status, 200)
        self.assertIn(json.loads(body.decode("utf-8"))["cleared"], (True, False))


class ModPackRouteTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="mock_pack_routes_")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self._count = 0

    def _write(self, value, name=None):
        self._count += 1
        path = os.path.join(self.tmp, name or ("pack%d.json" % self._count))
        if isinstance(value, bytes):
            with open(path, "wb") as handle:
                handle.write(value)
        elif isinstance(value, str):
            with open(path, "w", encoding="utf-8") as handle:
                handle.write(value)
        else:
            with open(path, "w", encoding="utf-8") as handle:
                json.dump(value, handle)
        return path

    def _pack(self, mods, window=12.5, pack_id="route-pack"):
        document = {
            "schema_version": 1,
            "game_build": mod_packs.GAME_BUILD,
            "id": pack_id,
            "timing": {"poll_window_seconds": window},
            "mods": mods,
        }
        return self._write(document, pack_id + ".json")

    def _server(self, extra_env=None):
        server = base.MockStartSessionServer(extra_env or {})
        self.addCleanup(server.close)
        return server

    @staticmethod
    def _json(body):
        return json.loads(body.decode("utf-8"))

    def test_stock_profile_adds_pack_metadata_without_changing_fields(self):
        server = self._server()
        status, body = get(server, "/stream/profile")
        self.assertEqual(status, 200, body[:200])
        profile = self._json(body)
        self.assertEqual(set(profile), set(stream_engine.profile()) | {"pack"})
        pack_info = profile["pack"]
        self.assertEqual(set(pack_info),
                         {"id", "schema_version", "game_build", "hash"})
        self.assertEqual(pack_info["id"], "stock")
        self.assertEqual(pack_info["schema_version"], 1)
        self.assertEqual(pack_info["game_build"], mod_packs.GAME_BUILD)
        self.assertRegex(pack_info["hash"], r"^[0-9a-f]{64}$")
        self.assertEqual(pack_info, mod_packs.load_pack(None).describe())
        without_pack = dict(profile)
        without_pack.pop("pack")
        self.assertEqual(without_pack, stream_engine.profile())
        self.assertEqual(profile["mode"], "tag")
        self.assertEqual(profile["window"], 25)
        self.assertEqual(profile["pool_size"], 22)

        seeded = self._server({"GUL_ROTATION_SEED": "8", "GUL_STREAM_SEED": "7"})
        status, body = get(seeded, "/stream/profile")
        self.assertEqual(status, 200)
        seeded_profile = self._json(body)
        self.assertEqual(seeded_profile["seed"], 7)
        self.assertEqual(seeded_profile["rotation_seed"], 8)
        self.assertEqual(seeded_profile["pack"]["id"], "stock")

        blank = self._server({"GUL_MOD_PACK": "   "})
        status, body = get(blank, "/stream/profile")
        self.assertEqual(status, 200, body[:200])
        self.assertEqual(self._json(body)["pack"]["id"], "stock")

    def test_custom_pack_drives_profile_rotation_and_poll_routes(self):
        path = self._pack([
            {"id": "game_mod_pleb", "duration": 4, "weight": 2, "group": 1},
            {"id": "game_mod_floor_is_lava", "duration": 5, "weight": 2, "group": 2},
            {"id": "game_mod_make_it_rain", "duration": 3, "weight": 2, "group": 3},
        ], window=12.5, pack_id="route-pack")
        pack = mod_packs.load_pack(path)
        server = self._server({"GUL_MOD_PACK": path,
                               "GUL_ROTATION_SEED": "3",
                               "GUL_STREAM_SEED": "2"})
        status, body = get(server, "/stream/profile")
        self.assertEqual(status, 200, body[:200])
        profile = self._json(body)
        self.assertEqual(profile["pack"], pack.describe())
        self.assertEqual(profile["window"], 12.5)
        self.assertEqual(profile["pool_size"], 3)
        self.assertEqual(profile["mods"], [
            {"mod": m, "duration": pack.duration(m),
             "weight": pack.weight(m), "slot": pack.group(m)}
            for m in pack.order
        ])
        self.assertEqual(profile["rules"]["duration_seconds"], {"min": 3, "max": 5})
        self.assertEqual(profile["rules"]["weight_range"], {"min": 2, "max": 2})
        self.assertEqual(profile["rules"]["vote_window_seconds"], 12.5)
        self.assertEqual((profile["seed"], profile["rotation_seed"]), (2, 3))

        status, body = get(server, "/channels/x/mods")
        self.assertEqual(status, 200, body[:200])
        mods = self._json(body)
        self.assertEqual(mods["source"], "rotation")
        self.assertTrue(mods["slots"])
        for slot in mods["slots"]:
            self.assertIn(slot["mod"], pack.order)
            self.assertEqual(slot["slot"], pack.group(slot["mod"]))
            self.assertEqual(slot["duration"], pack.duration(slot["mod"]))
            self.assertIn(slot["slot"], {1, 2, 3})
        status, body = get(server, "/channels/x/mods/current")
        self.assertEqual(status, 200, body[:200])
        current = self._json(body)["mod"]
        self.assertIsNotNone(current)
        self.assertIn(current["mod"], pack.order)
        self.assertEqual(current["slot"], pack.group(current["mod"]))
        self.assertEqual(current["duration"], pack.duration(current["mod"]))

        status, body = post(server, "/polls/create", {})
        self.assertEqual(status, 200, body[:200])
        created = self._json(body)
        options = created["options"]
        self.assertEqual(len(options), 3)
        self.assertEqual(set(options), set(pack.order))
        channel = created["channel"]
        status, body = get(server, "/channels/%s/poll" % channel)
        self.assertEqual(status, 200, body[:200])
        poll_state = self._json(body)
        self.assertEqual(set(poll_state["options"]), set(pack.order))
        self.assertEqual(set(poll_state["votes"]), set(pack.order))
        self.assertLessEqual(poll_state["remaining"], 12)
        status, body = post(server, "/vote/", {"option": options[0]})
        self.assertEqual(status, 200, body[:200])
        self.assertTrue(self._json(body)["accepted"])
        status, body = post(server, "/vote/", {"option": "game_mod_shady_business"})
        self.assertEqual(status, 200, body[:200])
        self.assertFalse(self._json(body)["accepted"])

    def test_env_window_override_and_undecoded_mode_keep_behaviour(self):
        path = self._pack([
            {"id": "game_mod_pleb", "duration": 4, "weight": 2, "group": 1},
            {"id": "game_mod_floor_is_lava", "duration": 5, "weight": 2, "group": 2},
            {"id": "game_mod_make_it_rain", "duration": 3, "weight": 2, "group": 3},
        ], window=12.5, pack_id="window-pack")
        pack = mod_packs.load_pack(path)
        server = self._server({"GUL_MOD_PACK": path,
                               "GUL_STREAM_WINDOW": "9"})
        status, body = get(server, "/stream/profile")
        self.assertEqual(status, 200, body[:200])
        profile = self._json(body)
        self.assertEqual(profile["window"], 9)
        self.assertEqual(profile["rules"]["vote_window_seconds"], 9)
        status, body = post(server, "/polls/create", {})
        self.assertEqual(status, 200, body[:200])
        created = self._json(body)
        status, body = get(server, "/channels/%s/poll" % created["channel"])
        self.assertEqual(status, 200, body[:200])
        poll_state = self._json(body)
        self.assertGreater(poll_state["remaining"], 0)
        self.assertLessEqual(poll_state["remaining"], 9)

        mode_server = self._server({"GUL_MOD_PACK": path,
                                    "GUL_STREAM_MODE": "bitball"})
        status, body = get(mode_server, "/stream/profile")
        self.assertEqual(status, 400, body[:200])
        error = self._json(body)["error"]
        self.assertIn("bitball", error)
        self.assertIn("decoded modes: tag", error)
        for route in ("/channels/x/mods", "/channels/x/mods/current"):
            status, body = get(mode_server, route)
            self.assertEqual(status, 200, (route, body[:200]))
        status, body = get(mode_server, "/channels/x/mods")
        for slot in self._json(body)["slots"]:
            self.assertIn(slot["mod"], pack.order)
            self.assertEqual(slot["slot"], pack.group(slot["mod"]))

    def test_invalid_explicit_pack_refuses_stream_routes_without_fallback(self):
        bad_doc = {
            "schema_version": 2,
            "game_build": mod_packs.GAME_BUILD,
            "id": "bad",
            "timing": {"poll_window_seconds": 25},
            "mods": [{"id": "game_mod_pleb", "duration": 4,
                      "weight": 2, "group": 1}],
        }
        bad_path = self._write(bad_doc, "bad.json")
        server = self._server({"GUL_MOD_PACK": bad_path, "GUL_STREAM": "1"})

        def assert_refused(method, path, payload=None, expect_accepted=False):
            if method == "GET":
                status, body = get(server, path)
            else:
                status, body = post(server, path, payload)
            self.assertEqual(status, 400, (method, path, body[:200]))
            reply = self._json(body)
            if expect_accepted:
                self.assertFalse(reply["accepted"])
            self.assertIn("error", reply)
            self.assertIn("invalid mod pack", reply["error"])
            return reply["error"]

        assert_refused("GET", "/stream/profile")
        assert_refused("POST", "/polls/create", {})
        assert_refused("POST", "/audience/override", {
            "channel": "local", "mod": "game_mod_floor_is_lava",
            "started_at": 1, "ends_at": 61})
        assert_refused("GET", "/channels/x/mods")
        assert_refused("GET", "/channels/x/mods/current")
        assert_refused("GET", "/channels/x/poll")
        assert_refused("POST", "/vote/", {"option": "game_mod_floor_is_lava"},
                       expect_accepted=True)
        assert_refused("GET", "/polls/devuser/updates/1")
        channels_error = assert_refused("GET", "/channels")
        self.assertIn("schema_version", channels_error)
        status, body = post(server, "/audience/override/clear", {"channel": "local"})
        self.assertEqual(status, 200, body[:200])
        self.assertTrue(self._json(body)["ok"])
        status, _body = get(server, "/parties")
        self.assertEqual(status, 200)
        assert_refused("GET", "/stream/profile")

        plain = self._server({"GUL_MOD_PACK": bad_path})
        status, body = get(plain, "/channels")
        self.assertEqual(status, 200, body[:200])
        self.assertEqual(self._json(body), {"live_channels": []})
        status, body = post(plain, "/audience/override/clear", {"channel": "local"})
        self.assertEqual(status, 200, body[:200])
        status, _body = get(plain, "/parties")
        self.assertEqual(status, 200)

        malformed = self._write("{not json", "malformed.json")
        malformed_server = self._server({"GUL_MOD_PACK": malformed})
        status, body = get(malformed_server, "/stream/profile")
        self.assertEqual(status, 400, body[:200])
        self.assertIn("invalid mod pack", self._json(body)["error"])

    def test_override_validates_against_pack_duration_group_and_optional_hash(self):
        path = self._pack([
            {"id": "game_mod_floor_is_lava", "duration": 5, "weight": 2, "group": 2},
            {"id": "game_mod_pleb", "duration": 4, "weight": 2, "group": 1},
        ], pack_id="override-pack")
        pack = mod_packs.load_pack(path)
        server = self._server({"GUL_MOD_PACK": path})
        mod = "game_mod_floor_is_lava"
        started = time.time() - 1.0
        base_body = {"channel": "local", "mod": mod, "poll_id": "a1",
                     "started_at": started}

        status, body = post(server, "/audience/override",
                            dict(base_body, ends_at=started + 60.0))
        self.assertEqual(status, 400, body[:200])
        self.assertIn("error", self._json(body))

        status, body = post(server, "/audience/override",
                            dict(base_body, ends_at=started + 5.0))
        self.assertEqual(status, 200, body[:200])
        self.assertTrue(self._json(body)["ok"])

        status, body = post(server, "/audience/override",
                            dict(base_body, ends_at=started + 5.0,
                                 pack_hash="0" * 64))
        self.assertEqual(status, 400, body[:200])
        self.assertIn("pack_hash", self._json(body)["error"])

        status, body = post(server, "/audience/override",
                            dict(base_body, ends_at=started + 5.0,
                                 pack_hash=pack.pack_hash))
        self.assertEqual(status, 200, body[:200])
        self.assertTrue(self._json(body)["ok"])

        status, body = get(server, "/channels/local/mods")
        self.assertEqual(status, 200, body[:200])
        mods = self._json(body)
        self.assertEqual(mods["source"], "audience")
        forced = [s for s in mods["slots"] if s["mod"] == mod]
        self.assertEqual(len(forced), 1)
        self.assertEqual(forced[0]["slot"], 2)
        self.assertEqual(forced[0]["duration"], 5)
        status, body = get(server, "/channels/local/mods/current")
        self.assertEqual(status, 200, body[:200])
        current = self._json(body)["mod"]
        self.assertEqual(current["mod"], mod)
        self.assertEqual(current["slot"], 2)
        self.assertEqual(current["duration"], 5)
        status, body = post(server, "/audience/override/clear", {"channel": "local"})
        self.assertEqual(status, 200, body[:200])
        self.assertTrue(self._json(body)["cleared"])

    def test_stock_override_accepts_non_tag_mod_and_explicit_pack_rejects_it(self):
        shady = "game_mod_shady_business"
        started = time.time() - 1.0
        body_for = lambda ends: {"channel": "local", "mod": shady,
                                 "poll_id": "a1", "started_at": started,
                                 "ends_at": ends}
        stock = self._server()
        status, body = post(stock, "/audience/override",
                            body_for(started + 60.0))
        self.assertEqual(status, 400, body[:200])
        status, body = post(stock, "/audience/override",
                            body_for(started + 45.0))
        self.assertEqual(status, 200, body[:200])
        status, body = get(stock, "/channels/local/mods")
        self.assertEqual(status, 200, body[:200])
        mods = self._json(body)
        self.assertEqual(mods["source"], "audience")
        forced = [s for s in mods["slots"] if s["mod"] == shady]
        self.assertEqual(len(forced), 1)
        self.assertEqual((forced[0]["slot"], forced[0]["duration"]), (3, 45))
        status, body = get(stock, "/channels/local/mods/current")
        current = self._json(body)["mod"]
        self.assertEqual(current["mod"], shady)
        self.assertEqual((current["slot"], current["duration"]), (3, 45))
        status, body = post(stock, "/audience/override/clear", {"channel": "local"})
        self.assertEqual(status, 200, body[:200])

        omitting_path = self._pack([
            {"id": "game_mod_pleb", "duration": 4, "weight": 2, "group": 1},
        ], pack_id="omitting")
        omitting = self._server({"GUL_MOD_PACK": omitting_path})
        status, body = post(omitting, "/audience/override",
                            body_for(started + 45.0))
        self.assertEqual(status, 400, body[:200])
        self.assertIn("not in the active pack", self._json(body)["error"])

        including_path = self._pack([
            {"id": shady, "duration": 7, "weight": 2, "group": 4},
            {"id": "game_mod_pleb", "duration": 4, "weight": 2, "group": 1},
        ], pack_id="including")
        including = self._server({"GUL_MOD_PACK": including_path})
        status, body = post(including, "/audience/override",
                            body_for(started + 45.0))
        self.assertEqual(status, 400, body[:200])
        status, body = post(including, "/audience/override",
                            body_for(started + 7.0))
        self.assertEqual(status, 200, body[:200])
        status, body = get(including, "/channels/local/mods")
        self.assertEqual(status, 200, body[:200])
        mods = self._json(body)
        forced = [s for s in mods["slots"] if s["mod"] == shady]
        self.assertEqual(len(forced), 1)
        self.assertEqual((forced[0]["slot"], forced[0]["duration"]), (4, 7))
        status, body = get(including, "/channels/local/mods/current")
        current = self._json(body)["mod"]
        self.assertEqual(current["mod"], shady)
        self.assertEqual((current["slot"], current["duration"]), (4, 7))
        status, body = post(including, "/audience/override/clear",
                            {"channel": "local"})
        self.assertEqual(status, 200, body[:200])


if __name__ == "__main__":
    unittest.main()
