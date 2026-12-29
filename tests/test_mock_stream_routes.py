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
import sys
import time
import unittest
import urllib.error
import urllib.request

TESTS_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, TESTS_DIR)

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


if __name__ == "__main__":
    unittest.main()
