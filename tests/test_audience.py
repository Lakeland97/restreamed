#!/usr/bin/env python3
"""Offline loopback tests for tools/audience.py.

Real-mock cases start the stock mock on an ephemeral loopback port with a wall-clock-anchored
audience session; time-travel cases keep the real audience HTTP server and inject a fake clock
and fake mock client, so no test waits for a poll window or a mod duration.
"""
import contextlib
import http.client
import json
import os
import re
import socket
import subprocess
import sys
import threading
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request

TESTS_DIR = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(TESTS_DIR)
TOOLS = os.path.join(ROOT, "tools")
for path in (TESTS_DIR, TOOLS):
    if path not in sys.path:
        sys.path.insert(0, path)

import audience  # noqa: E402
import stream_engine as se  # noqa: E402
import test_mock_branch_b as base  # noqa: E402


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def http_call(method, url, body=None, headers=None, opener=None):
    opener = opener or urllib.request.build_opener()
    request = urllib.request.Request(url, data=body, method=method,
                                     headers=headers or {})
    try:
        with opener.open(request, timeout=10) as response:
            return (response.status,
                    {k.lower(): v for k, v in response.headers.items()},
                    response.read(),
                    response.headers.get_all("Set-Cookie") or [])
    except urllib.error.HTTPError as exc:
        try:
            return (exc.code,
                    {k.lower(): v for k, v in exc.headers.items()},
                    exc.read(),
                    exc.headers.get_all("Set-Cookie") or [])
        finally:
            exc.close()


COOKIE_RE = re.compile(
    r"^audience_voter=([0-9a-f]{32}); Path=/; HttpOnly; SameSite=Lax$")


def cookie_from(set_cookies):
    for header in set_cookies:
        match = COOKIE_RE.match(header)
        if match:
            return match.group(1)
    return None


def cookie_header(value):
    return "audience_voter=" + value


def closed_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


class FakeClock:
    def __init__(self, value=1000.0):
        self.value = float(value)

    def __call__(self):
        return self.value


class FakeMockClient:
    """A loopback-free mock stand-in that records call order and models the override routes."""

    def __init__(self, clock):
        self.base_url = "http://fake-mock"
        self.clock = clock
        self.override = None
        self.calls = []
        self.fail_next_post = False
        self.rotation = se.Rotation(seed=1)

    def _active(self, now):
        entry = self.override
        if entry is None:
            return None
        if not entry["started_at"] <= now < entry["ends_at"]:
            return None
        return entry

    def _slot(self, now):
        entry = self._active(now)
        if entry is None:
            return self.rotation.active_slot(now)
        mod = entry["mod"]
        return {
            "mod": mod,
            "slot": se.BINGO_GROUP[mod],
            "started_at": entry["started_at"],
            "ends_at": entry["ends_at"],
            "remaining": max(0, int(entry["ends_at"] - now)),
            "duration": se.CATALOGUE[mod][0],
        }

    def _mods(self, now):
        state = self.rotation.state(now)
        entry = self._active(now)
        if entry is None:
            return {"source": "rotation", "slots": state["slots"]}
        slot = self._slot(now)
        slots = []
        replaced = False
        for old in state["slots"]:
            if old["slot"] == slot["slot"]:
                slots.append(slot)
                replaced = True
            else:
                slots.append(old)
        if not replaced:
            slots.append(slot)
        slots.sort(key=lambda item: item["slot"])
        return {"source": "audience", "slots": slots}

    def post(self, path, payload):
        self.calls.append(("POST", path, dict(payload)))
        if self.fail_next_post:
            self.fail_next_post = False
            return {"ok": False, "error": "forced failure"}
        if path == "/audience/override":
            mod = payload.get("mod")
            started = payload.get("started_at")
            ends = payload.get("ends_at")
            if (not isinstance(payload.get("channel"), str)
                    or mod not in se.CATALOGUE
                    or not isinstance(payload.get("poll_id"), str)
                    or not isinstance(started, (int, float))
                    or not isinstance(ends, (int, float))
                    or abs((ends - started) - se.CATALOGUE[mod][0]) > 0.001):
                raise audience.MockError("invalid override payload")
            self.override = {
                "mod": mod, "poll_id": payload["poll_id"],
                "started_at": started, "ends_at": ends,
            }
            return {"ok": True, "channel": payload["channel"], "mod": mod,
                    "started_at": started, "ends_at": ends}
        if path == "/audience/override/clear":
            if not isinstance(payload.get("channel"), str):
                raise audience.MockError("invalid clear payload")
            cleared = self.override is not None
            self.override = None
            return {"ok": True, "channel": payload["channel"],
                    "cleared": cleared}
        raise audience.MockError("unknown mock POST path")

    def get(self, path):
        self.calls.append(("GET", path, None))
        now = self.clock()
        if path.endswith("/mods/current"):
            return {"mod": self._slot(now)}
        if path.endswith("/mods"):
            return self._mods(now)
        raise audience.MockError("unknown mock GET path")


class AudienceHttpTest(unittest.TestCase):
    def _mock(self, extra_env=None):
        mock = base.MockStartSessionServer(extra_env or {})
        self.addCleanup(mock.close)
        return mock

    def _audience(self, mock_url, **kwargs):
        server = audience.AudienceServer(host="127.0.0.1", port=0,
                                         mock_url=mock_url, **kwargs)
        server.start()
        self.addCleanup(server.stop)
        return server

    def _real_server(self, session=None, **kwargs):
        mock = self._mock()
        base_url = "http://127.0.0.1:%d" % mock.port
        if session is None:
            session = se.AudienceSession(
                "local", seed=1, window=60.0, audience=0, options=3)
        server = self._audience(base_url, session=session, clock=time.time,
                                **kwargs)
        return mock, server

    @staticmethod
    def _url(server, path):
        return server.url.rstrip("/") + path

    @staticmethod
    def _prepared_session(now=None, mod="game_mod_floor_is_lava"):
        if now is None:
            now = time.time()
        duration = se.CATALOGUE[mod][0]
        started = now - 1.0
        return se.AudienceSession(
            "local", seed=1, window=60.0, audience=0, options=3,
            override={"mod": mod, "poll_id": "seed1", "started_at": started,
                      "ends_at": started + duration})

    def test_page_shows_current_queue_tallies_and_remaining(self):
        mock, server = self._real_server(session=self._prepared_session())
        status, headers, body, cookies = http_call("GET", self._url(server, "/"))
        self.assertEqual(status, 200)
        self.assertEqual(headers.get("content-type"),
                         "text/html; charset=utf-8")
        voter = cookie_from(cookies)
        self.assertIsNotNone(voter, cookies)
        text = body.decode("utf-8")
        status, _headers, state_body, _cookies = http_call(
            "GET", self._url(server, "/api/state"),
            headers={"Cookie": cookie_header(voter)})
        self.assertEqual(status, 200)
        state = json.loads(state_body.decode("utf-8"))
        self.assertEqual(state["current"]["mod"], "game_mod_floor_is_lava")
        for needle in (
                "Current mod", "game_mod_floor_is_lava", "Next",
                "Vote for the next mod", "Remaining:",
                "Not voted yet", "one vote per viewer per poll",
                '<meta http-equiv="refresh" content="1">',
                '<form method="post" action="/vote">',
                'name="option"', "audience"):
            self.assertIn(needle, text)
        for option in state["poll"]["options"]:
            self.assertIn(option, text)
            self.assertIn('value="%s"' % option, text)
        self.assertIn('value="%s"' % state["poll"]["poll_id"], text)
        if state["next"]:
            self.assertIn(state["next"][0]["mod"], text)
        self.assertIn("<style>", text)
        self.assertNotIn("<script", text.lower())

    def test_api_state_current_and_queue_match_mock_routes(self):
        mock, server = self._real_server(session=self._prepared_session())
        status, _headers, body, cookies = http_call(
            "GET", self._url(server, "/api/state"))
        self.assertEqual(status, 200)
        self.assertIsNotNone(cookie_from(cookies))
        state = json.loads(body.decode("utf-8"))
        self.assertEqual(state["channel"], "local")
        self.assertTrue(state["mock"]["reachable"])
        self.assertIsNone(state["mock"]["error"])
        self.assertEqual(state["source"], "audience")
        current = state["current"]
        self.assertEqual(set(current), {"mod", "slot", "started_at",
                                        "ends_at", "remaining", "duration"})
        self.assertEqual(current["mod"], "game_mod_floor_is_lava")
        self.assertEqual(current["slot"], 1)
        self.assertGreater(current["remaining"], 0)
        self.assertEqual(state["override"]["mod"], current["mod"])
        self.assertGreater(state["override"]["remaining"], 0)
        self.assertEqual(state["queue"][0], current)
        self.assertEqual(state["next"], state["queue"][1:])
        rest = state["queue"][1:]
        self.assertEqual(rest, sorted(rest, key=lambda item: (item["ends_at"],
                                                              item["slot"])))
        for entry in state["queue"]:
            self.assertEqual(set(entry), {"mod", "slot", "started_at",
                                          "ends_at", "remaining", "duration"})
        self.assertTrue(state["viewer"]["can_vote"])

        mock_url = "http://127.0.0.1:%d" % mock.port
        status, _headers, mock_current_body, _cookies = http_call(
            "GET", mock_url + "/channels/local/mods/current")
        self.assertEqual(status, 200)
        mock_current = json.loads(mock_current_body.decode("utf-8"))["mod"]
        self.assertIsNotNone(mock_current)
        for key in ("mod", "slot", "started_at", "ends_at", "duration"):
            self.assertEqual(mock_current[key], current[key], key)
        self.assertGreater(mock_current["remaining"], 0)
        self.assertLessEqual(abs(mock_current["remaining"] - current["remaining"]), 1)

        status, _headers, mock_mods_body, _cookies = http_call(
            "GET", mock_url + "/channels/local/mods")
        self.assertEqual(status, 200)
        mock_mods = json.loads(mock_mods_body.decode("utf-8"))
        self.assertEqual(mock_mods["source"], "audience")
        matching = [slot for slot in mock_mods["slots"]
                    if slot["mod"] == current["mod"] and slot["slot"] == current["slot"]]
        self.assertEqual(len(matching), 1)
        for key in ("mod", "slot", "started_at", "ends_at", "duration"):
            self.assertEqual(matching[0][key], current[key], key)

    def test_json_vote_sets_cookie_and_updates_tally(self):
        _mock, server = self._real_server()
        status, _headers, body, cookies = http_call(
            "GET", self._url(server, "/api/state"))
        self.assertEqual(status, 200)
        reader_cookie = cookie_from(cookies)
        self.assertIsNotNone(reader_cookie)
        state = json.loads(body.decode("utf-8"))
        poll_id = state["poll"]["poll_id"]
        option = state["poll"]["options"][0]
        payload = json.dumps({"option": option, "poll_id": poll_id}).encode()
        status, headers, body, cookies = http_call(
            "POST", self._url(server, "/api/vote"), body=payload,
            headers={"Content-Type": "application/json"})
        self.assertEqual(status, 200, body)
        self.assertEqual(headers.get("content-type"),
                         "application/json; charset=utf-8")
        voter = cookie_from(cookies)
        self.assertIsNotNone(voter, cookies)
        reply = json.loads(body.decode("utf-8"))
        self.assertTrue(reply["ok"])
        self.assertTrue(reply["changed"])
        self.assertEqual(reply["poll_id"], poll_id)
        self.assertEqual(reply["voted_for"], option)
        self.assertEqual(reply["state"]["viewer"]["voted_for"], option)
        self.assertEqual(reply["state"]["poll"]["votes"][option], 1)
        self.assertEqual(reply["state"]["poll"]["total_votes"], 1)
        status, _headers, body, _cookies = http_call(
            "GET", self._url(server, "/api/state"),
            headers={"Cookie": cookie_header(voter)})
        self.assertEqual(status, 200)
        later = json.loads(body.decode("utf-8"))
        self.assertEqual(later["viewer"]["voted_for"], option)
        self.assertEqual(later["poll"]["votes"][option], 1)

    def test_revote_replaces_choice_and_repeat_is_idempotent(self):
        _mock, server = self._real_server()
        status, _headers, body, cookies = http_call(
            "GET", self._url(server, "/api/state"))
        self.assertEqual(status, 200)
        voter = cookie_from(cookies)
        state = json.loads(body.decode("utf-8"))
        poll_id = state["poll"]["poll_id"]
        first, second = state["poll"]["options"][:2]
        headers = {"Content-Type": "application/json",
                   "Cookie": cookie_header(voter)}

        def vote(option):
            return http_call(
                "POST", self._url(server, "/api/vote"),
                body=json.dumps({"option": option, "poll_id": poll_id}).encode(),
                headers=headers)

        status, _headers, body, _cookies = vote(first)
        self.assertEqual(status, 200)
        reply = json.loads(body.decode("utf-8"))
        self.assertTrue(reply["changed"])
        self.assertEqual(reply["state"]["poll"]["votes"][first], 1)

        status, _headers, body, _cookies = vote(second)
        self.assertEqual(status, 200)
        reply = json.loads(body.decode("utf-8"))
        self.assertTrue(reply["changed"])
        self.assertEqual(reply["state"]["poll"]["votes"][first], 0)
        self.assertEqual(reply["state"]["poll"]["votes"][second], 1)
        self.assertEqual(reply["state"]["poll"]["total_votes"], 1)
        self.assertEqual(reply["state"]["viewer"]["voted_for"], second)

        status, _headers, body, _cookies = vote(second)
        self.assertEqual(status, 200)
        reply = json.loads(body.decode("utf-8"))
        self.assertFalse(reply["changed"])
        self.assertEqual(reply["state"]["poll"]["total_votes"], 1)

    def test_concurrent_same_viewer_keeps_one_vote(self):
        _mock, server = self._real_server()
        status, _headers, body, cookies = http_call(
            "GET", self._url(server, "/api/state"))
        self.assertEqual(status, 200)
        voter = cookie_from(cookies)
        state = json.loads(body.decode("utf-8"))
        poll_id = state["poll"]["poll_id"]
        option = state["poll"]["options"][0]
        barrier = threading.Barrier(8)
        results = []
        errors = []

        def worker():
            try:
                barrier.wait(timeout=10)
                status, _headers, body, _cookies = http_call(
                    "POST", self._url(server, "/api/vote"),
                    body=json.dumps({"option": option, "poll_id": poll_id}).encode(),
                    headers={"Content-Type": "application/json",
                             "Cookie": cookie_header(voter)})
                results.append((status, json.loads(body.decode("utf-8"))))
            except Exception as exc:  # pragma: no cover - surfaced by assertion
                errors.append(exc)

        threads = [threading.Thread(target=worker) for _ in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(10)
        self.assertEqual(errors, [])
        self.assertEqual(len(results), 8)
        for status, reply in results:
            self.assertEqual(status, 200)
            self.assertTrue(reply["ok"])
        status, _headers, body, _cookies = http_call(
            "GET", self._url(server, "/api/state"),
            headers={"Cookie": cookie_header(voter)})
        state = json.loads(body.decode("utf-8"))
        self.assertEqual(state["poll"]["total_votes"], 1)
        self.assertEqual(state["poll"]["votes"][option], 1)
        self.assertEqual(state["viewer"]["voted_for"], option)

    def test_form_vote_redirects_and_counts_once_per_cookie(self):
        _mock, server = self._real_server()
        opener = urllib.request.build_opener(NoRedirect)
        status, _headers, body, cookies = http_call(
            "GET", self._url(server, "/api/state"))
        self.assertEqual(status, 200)
        voter = cookie_from(cookies)
        state = json.loads(body.decode("utf-8"))
        poll_id = state["poll"]["poll_id"]
        option = state["poll"]["options"][0]
        form = urllib.parse.urlencode({"poll_id": poll_id,
                                       "option": option}).encode()

        def post_form(cookie_value):
            headers = {"Content-Type": "application/x-www-form-urlencoded"}
            if cookie_value:
                headers["Cookie"] = cookie_header(cookie_value)
            return http_call("POST", self._url(server, "/vote"), body=form,
                             headers=headers, opener=opener)

        status, headers, body, _cookies = post_form(voter)
        self.assertEqual(status, 303)
        self.assertEqual(headers.get("location"), "/")
        self.assertEqual(body, b"")
        status, _headers, body, _cookies = http_call(
            "GET", self._url(server, "/api/state"),
            headers={"Cookie": cookie_header(voter)})
        state = json.loads(body.decode("utf-8"))
        self.assertEqual(state["viewer"]["voted_for"], option)
        self.assertEqual(state["poll"]["total_votes"], 1)
        self.assertEqual(state["poll"]["votes"][option], 1)

        status, _headers, body, _cookies = post_form(voter)
        self.assertEqual(status, 303)
        status, _headers, body, _cookies = http_call(
            "GET", self._url(server, "/api/state"),
            headers={"Cookie": cookie_header(voter)})
        self.assertEqual(json.loads(body.decode("utf-8"))["poll"]["total_votes"], 1)

        status, _headers, body, cookies = http_call(
            "GET", self._url(server, "/api/state"))
        other = cookie_from(cookies)
        self.assertNotEqual(other, voter)
        status, _headers, body, _cookies = post_form(other)
        self.assertEqual(status, 303)
        status, _headers, body, _cookies = http_call(
            "GET", self._url(server, "/api/state"),
            headers={"Cookie": cookie_header(other)})
        state = json.loads(body.decode("utf-8"))
        self.assertEqual(state["poll"]["total_votes"], 2)
        self.assertEqual(state["poll"]["votes"][option], 2)

    def test_invalid_option_malformed_body_and_stale_poll_are_rejected(self):
        _mock, server = self._real_server()
        status, _headers, body, cookies = http_call(
            "GET", self._url(server, "/api/state"))
        self.assertEqual(status, 200)
        voter = cookie_from(cookies)
        state = json.loads(body.decode("utf-8"))
        poll_id = state["poll"]["poll_id"]
        option = state["poll"]["options"][0]
        headers = {"Content-Type": "application/json",
                   "Cookie": cookie_header(voter)}

        def post_json(raw, expect_status, expect_error=None):
            status, _headers, body, _cookies = http_call(
                "POST", self._url(server, "/api/vote"), body=raw, headers=headers)
            self.assertEqual(status, expect_status, (raw, body))
            reply = json.loads(body.decode("utf-8"))
            self.assertFalse(reply["ok"])
            self.assertIn("error", reply)
            if expect_error is not None:
                self.assertIn(expect_error, reply["error"])
            return reply

        post_json(b"{not json", 400)
        post_json(b"[]", 400)
        post_json(json.dumps({"poll_id": poll_id}).encode(), 400)
        post_json(json.dumps({"option": 7, "poll_id": poll_id}).encode(), 400)
        post_json(json.dumps({"option": "game_mod_unknown",
                              "poll_id": poll_id}).encode(), 400, "invalid")
        post_json(json.dumps({"option": option, "poll_id": "a999"}).encode(),
                  409, "poll changed")
        status, _headers, body, _cookies = http_call(
            "POST", self._url(server, "/api/vote"),
            body=json.dumps({"option": "x" * 5000,
                             "poll_id": poll_id}).encode(), headers=headers)
        self.assertEqual(status, 413, body)
        self.assertIn("too large", json.loads(body.decode("utf-8"))["error"])

        status, headers, body, _cookies = http_call(
            "GET", self._url(server, "/api/vote"))
        self.assertEqual(status, 405)
        self.assertIn("error", json.loads(body.decode("utf-8")))
        status, headers, body, _cookies = http_call(
            "GET", self._url(server, "/api/missing"))
        self.assertEqual(status, 404)
        self.assertEqual(headers.get("content-type"),
                         "application/json; charset=utf-8")
        status, _headers, body, _cookies = http_call(
            "GET", self._url(server, "/missing"))
        self.assertEqual(status, 404)
        self.assertNotIn("application/json", _headers.get("content-type", ""))

        status, headers, body, _cookies = http_call(
            "POST", self._url(server, "/vote"),
            body=urllib.parse.urlencode({"poll_id": poll_id,
                                         "option": "game_mod_unknown"}).encode(),
            headers={"Content-Type": "application/x-www-form-urlencoded",
                     "Cookie": cookie_header(voter)})
        self.assertEqual(status, 400)
        self.assertEqual(headers.get("content-type"), "text/html; charset=utf-8")
        self.assertIn("invalid", body.decode("utf-8"))

        port = urllib.parse.urlsplit(server.url).port
        for length in ("nope", "-1"):
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
            try:
                conn.putrequest("POST", "/api/vote")
                conn.putheader("Content-Type", "application/json")
                conn.putheader("Content-Length", length)
                conn.endheaders()
                response = conn.getresponse()
                self.assertEqual(response.status, 400, length)
                response.read()
            finally:
                conn.close()

    def test_rollover_pushes_winner_to_mock_and_expires_to_rotation(self):
        clock = FakeClock(1000.0)
        fake = FakeMockClient(clock)
        session = se.AudienceSession("local", seed=1, window=10.0,
                                     audience=0, options=3)
        server = self._audience("http://fake-mock", session=session,
                                clock=clock, mock_client=fake)
        status, _headers, body, cookies = http_call(
            "GET", self._url(server, "/api/state"))
        self.assertEqual(status, 200)
        voter = cookie_from(cookies)
        state = json.loads(body.decode("utf-8"))
        poll_id = state["poll"]["poll_id"]
        option = state["poll"]["options"][0]
        self.assertEqual(fake.calls[0][:2],
                         ("POST", "/audience/override/clear"))
        self.assertEqual(fake.calls[1][:2],
                         ("POST", "/audience/override/clear"))
        self.assertEqual(fake.calls[2][:2],
                         ("GET", "/channels/local/mods/current"))
        self.assertEqual(fake.calls[3][:2],
                         ("GET", "/channels/local/mods"))

        clock.value = 1001.0
        status, _headers, body, _cookies = http_call(
            "POST", self._url(server, "/api/vote"),
            body=json.dumps({"option": option, "poll_id": poll_id}).encode(),
            headers={"Content-Type": "application/json",
                     "Cookie": cookie_header(voter)})
        self.assertEqual(status, 200, body)
        self.assertTrue(json.loads(body.decode("utf-8"))["ok"])

        clock.value = 1010.0
        fake.fail_next_post = True
        status, _headers, body, _cookies = http_call(
            "GET", self._url(server, "/api/state"),
            headers={"Cookie": cookie_header(voter)})
        self.assertEqual(status, 200)
        state = json.loads(body.decode("utf-8"))
        self.assertIsNotNone(state["mock"]["error"])
        self.assertTrue(state["mock"]["reachable"])
        self.assertEqual(state["override"]["mod"], option)
        self.assertIsNone(fake.override)
        self.assertEqual(state["source"], "rotation")

        status, _headers, body, _cookies = http_call(
            "GET", self._url(server, "/api/state"),
            headers={"Cookie": cookie_header(voter)})
        self.assertEqual(status, 200)
        state = json.loads(body.decode("utf-8"))
        self.assertIsNone(state["mock"]["error"])
        self.assertEqual(state["source"], "audience")
        self.assertEqual(state["current"]["mod"], option)
        self.assertEqual(state["override"]["mod"], option)
        self.assertEqual(state["override"]["started_at"], 1010.0)
        self.assertEqual(state["override"]["ends_at"],
                         1010.0 + se.CATALOGUE[option][0])
        self.assertEqual(fake.override["mod"], option)
        tail = [(call[0], call[1]) for call in fake.calls[-3:]]
        self.assertEqual(tail, [
            ("POST", "/audience/override"),
            ("GET", "/channels/local/mods/current"),
            ("GET", "/channels/local/mods"),
        ])

        ends_at = state["override"]["ends_at"]
        clock.value = ends_at
        status, _headers, body, _cookies = http_call(
            "GET", self._url(server, "/api/state"),
            headers={"Cookie": cookie_header(voter)})
        self.assertEqual(status, 200)
        state = json.loads(body.decode("utf-8"))
        self.assertIsNone(state["override"])
        self.assertEqual(state["source"], "rotation")
        self.assertIsNone(fake.override)
        self.assertEqual(fake.calls[-3][:2],
                         ("POST", "/audience/override/clear"))
        self.assertEqual(fake.calls[-2][:2],
                         ("GET", "/channels/local/mods/current"))
        self.assertEqual(fake.calls[-1][:2],
                         ("GET", "/channels/local/mods"))
        self.assertEqual(state["poll"]["closed"], False)
        self.assertIsNone(state["poll"]["winner"])

    def test_no_votes_keeps_rotation_and_empty_state(self):
        mock, server = self._real_server()
        status, _headers, body, cookies = http_call(
            "GET", self._url(server, "/api/state"))
        self.assertEqual(status, 200)
        voter = cookie_from(cookies)
        state = json.loads(body.decode("utf-8"))
        self.assertEqual(state["source"], "rotation")
        self.assertIsNone(state["override"])
        self.assertIsNone(state["poll"]["leader"])
        self.assertEqual(state["poll"]["total_votes"], 0)
        self.assertFalse(state["poll"]["closed"])
        self.assertIsNone(state["poll"]["winner"])
        self.assertTrue(state["viewer"]["can_vote"])
        self.assertIsNotNone(state["current"])
        self.assertEqual(state["queue"][0], state["current"])
        self.assertEqual(state["next"], state["queue"][1:])
        rest = state["queue"][1:]
        self.assertEqual(rest, sorted(rest, key=lambda item: (item["ends_at"],
                                                              item["slot"])))
        mock_url = "http://127.0.0.1:%d" % mock.port
        status, _headers, body, _cookies = http_call(
            "GET", mock_url + "/channels/local/mods")
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body.decode("utf-8"))["source"], "rotation")
        status, _headers, body, _cookies = http_call(
            "GET", self._url(server, "/"), headers={"Cookie": cookie_header(voter)})
        self.assertEqual(status, 200)
        self.assertIn("Current mod", body.decode("utf-8"))

    def test_mock_unreachable_page_still_serves_with_error_flag(self):
        port = closed_port()
        base_url = "http://127.0.0.1:%d" % port
        clock = time.time
        plain = se.AudienceSession("local", seed=1, window=60.0,
                                   audience=0, options=3)
        server = self._audience(base_url, session=plain, clock=clock)
        status, _headers, body, cookies = http_call(
            "GET", self._url(server, "/api/state"))
        self.assertEqual(status, 200)
        self.assertIsNotNone(cookie_from(cookies))
        state = json.loads(body.decode("utf-8"))
        self.assertFalse(state["mock"]["reachable"])
        self.assertTrue(state["mock"]["error"])
        self.assertIsNone(state["current"])
        self.assertEqual(state["queue"], [])
        self.assertEqual(state["next"], [])
        self.assertIsNone(state["override"])
        self.assertTrue(state["viewer"]["can_vote"])
        status, _headers, body, _cookies = http_call(
            "GET", self._url(server, "/"))
        self.assertEqual(status, 200)
        self.assertIn("error", body.decode("utf-8").lower())

        now = time.time()
        mod = "game_mod_floor_is_lava"
        started = now - 5.0
        prepared = se.AudienceSession(
            "local", seed=1, window=60.0, audience=0, options=3,
            override={"mod": mod, "poll_id": "seed1", "started_at": started,
                      "ends_at": started + se.CATALOGUE[mod][0]})
        server2 = self._audience(base_url, session=prepared, clock=clock)
        status, _headers, body, _cookies = http_call(
            "GET", self._url(server2, "/api/state"))
        self.assertEqual(status, 200)
        state = json.loads(body.decode("utf-8"))
        self.assertFalse(state["mock"]["reachable"])
        self.assertTrue(state["mock"]["error"])
        self.assertIsNotNone(state["current"])
        self.assertEqual(state["current"]["mod"], mod)
        self.assertEqual(state["queue"], [state["current"]])
        self.assertEqual(state["next"], [])
        self.assertEqual(state["override"]["mod"], mod)
        status, _headers, body, _cookies = http_call(
            "GET", self._url(server2, "/"))
        self.assertEqual(status, 200)
        self.assertIn(mod, body.decode("utf-8"))

    def test_stop_clears_mock_override_and_leaves_no_thread(self):
        clock = FakeClock(1000.0)
        fake = FakeMockClient(clock)
        started = 999.0
        mod = "game_mod_floor_is_lava"
        session = se.AudienceSession(
            "local", seed=1, window=60.0, audience=0, options=3,
            override={"mod": mod, "poll_id": "seed1", "started_at": started,
                      "ends_at": started + se.CATALOGUE[mod][0]})
        before = threading.active_count()
        server = audience.AudienceServer(
            host="127.0.0.1", port=0, mock_url="http://fake-mock",
            channel="local", session=session, clock=clock,
            mock_client=fake)
        self.addCleanup(server.stop)
        server.start()
        status, _headers, body, _cookies = http_call(
            "GET", self._url(server, "/api/state"))
        self.assertEqual(status, 200)
        state = json.loads(body.decode("utf-8"))
        self.assertEqual(state["current"]["mod"], mod)
        self.assertEqual(fake.override["mod"], mod)
        self.assertEqual(fake.calls[0][:2],
                         ("POST", "/audience/override/clear"))
        self.assertTrue(any(call[:2] == ("POST", "/audience/override")
                            for call in fake.calls))
        thread = server._http_thread
        self.assertIsNotNone(thread)
        self.assertTrue(thread.is_alive())
        server.stop()
        self.assertIsNone(fake.override)
        self.assertEqual(fake.calls[-1][:2],
                         ("POST", "/audience/override/clear"))
        self.assertFalse(thread.is_alive())
        self.assertEqual(threading.active_count(), before)
        calls_after_stop = len(fake.calls)
        server.stop()  # idempotent second stop; cleanup calls it again too
        self.assertEqual(len(fake.calls), calls_after_stop)
        self.assertEqual(threading.active_count(), before)

    def test_stop_joins_handlers_before_final_clear(self):
        class BlockingService:
            def __init__(self):
                self.entered = threading.Event()
                self.release = threading.Event()
                self.cleared = threading.Event()
                self.order = []
                self.clear_calls = 0

            def state(self, voter=None):
                self.order.append("handler-enter")
                self.entered.set()
                self.release.wait(5)
                self.order.append("handler-exit")
                return {"channel": "local"}

            def clear_mock(self):
                self.clear_calls += 1
                self.order.append("clear")
                self.cleared.set()
                return None

        service = BlockingService()
        server = audience.AudienceServer(
            host="127.0.0.1", port=0, mock_url="http://fake-mock",
            service=service)
        self.addCleanup(server.stop)
        server.start()
        self.assertEqual(service.clear_calls, 1)  # startup clear
        service.order.clear()
        service.clear_calls = 0
        service.cleared.clear()

        worker_result = []
        worker_errors = []

        def fetch_state():
            try:
                worker_result.append(http_call(
                    "GET", self._url(server, "/api/state")))
            except Exception as exc:  # pragma: no cover - surfaced below
                worker_errors.append(exc)

        worker = threading.Thread(target=fetch_state)
        worker.start()
        self.assertTrue(service.entered.wait(5))

        shutdown_called = threading.Event()
        original_shutdown = server._httpd.shutdown

        def wrapped_shutdown():
            shutdown_called.set()
            return original_shutdown()

        server._httpd.shutdown = wrapped_shutdown
        stopper = threading.Thread(target=server.stop)
        try:
            stopper.start()
            self.assertTrue(shutdown_called.wait(5))
            self.assertFalse(service.cleared.is_set())
            self.assertEqual(service.order, ["handler-enter"])
        finally:
            service.release.set()
            stopper.join(5)
            worker.join(5)
        self.assertFalse(stopper.is_alive())
        self.assertFalse(worker.is_alive())
        self.assertEqual(worker_errors, [])
        self.assertEqual(worker_result[0][0], 200)
        self.assertEqual(service.clear_calls, 1)
        self.assertEqual(service.order,
                         ["handler-enter", "handler-exit", "clear"])

    def test_bind_failure_does_not_clear_mock_override(self):
        clock = FakeClock(1000.0)
        fake = FakeMockClient(clock)
        session = se.AudienceSession("local", seed=1, window=60.0,
                                     audience=0, options=3)
        before = threading.active_count()
        with socket.socket() as blocker:
            blocker.bind(("127.0.0.1", 0))
            blocker.listen(1)
            port = blocker.getsockname()[1]
            server = audience.AudienceServer(
                host="127.0.0.1", port=port, mock_url="http://fake-mock",
                channel="local", session=session, clock=clock,
                mock_client=fake)
            self.addCleanup(server.stop)
            with self.assertRaises(audience.AudienceError) as caught:
                server.start()
        self.assertIn("bind", str(caught.exception).lower())
        self.assertEqual(fake.calls, [])
        self.assertIsNone(server._http_thread)
        self.assertFalse(server._running)
        server.stop()
        self.assertEqual(fake.calls, [])
        self.assertEqual(threading.active_count(), before)


class AudienceCliTest(unittest.TestCase):
    def test_help_lists_options_and_defaults_match_env(self):
        env = {"GUL_STREAM_WINDOW": "40", "GUL_STREAM_AUDIENCE": "3",
               "GUL_STREAM_SEED": "7", "GUL_STREAM_CHANNEL": "stream-chan"}
        parser = audience.build_parser(env=env)
        args = parser.parse_args([])
        self.assertEqual(args.bind, "127.0.0.1")
        self.assertEqual(args.port, 8100)
        self.assertIsNone(args.advertise)
        self.assertEqual(args.mock, "http://127.0.0.1:8096")
        self.assertEqual(args.channel, "stream-chan")
        self.assertEqual(args.window, 40.0)
        self.assertEqual(args.audience, 3)
        self.assertEqual(args.seed, 7)
        self.assertEqual(args.options, 3)

        proc_env = dict(os.environ)
        proc_env.update(env)
        result = subprocess.run(
            [sys.executable, os.path.join(TOOLS, "audience.py"), "--help"],
            capture_output=True, text=True, timeout=30, env=proc_env)
        self.assertEqual(result.returncode, 0, result.stderr)
        text = result.stdout + result.stderr
        for option in ("--bind", "--port", "--advertise", "--mock", "--channel",
                       "--window", "--audience", "--seed", "--options"):
            self.assertIn(option, text)
        for value in ("127.0.0.1", "8100", "stream-chan", "40.0", "3", "7",
                      "http://127.0.0.1:8096"):
            self.assertIn(value, text)

    def test_url_uses_advertise_and_rejects_wildcard_without_it(self):
        self.assertEqual(audience.audience_url("127.0.0.1", 8100),
                         "http://127.0.0.1:8100/")
        self.assertEqual(audience.audience_url("127.0.0.1", 8100, "vote.lan"),
                         "http://vote.lan:8100/")
        self.assertEqual(audience.audience_url("0.0.0.0", 8100, "192.168.1.20"),
                         "http://192.168.1.20:8100/")
        for wildcard in ("0.0.0.0", "::", "::0", "[::]", "*"):
            with self.assertRaises(ValueError):
                audience.audience_url(wildcard, 8100)
        for bad_port in (0, -1, 70000, True, "8100"):
            with self.assertRaises(ValueError):
                audience.audience_url("127.0.0.1", bad_port)
        with self.assertRaises(ValueError):
            audience.audience_url("0.0.0.0", 8100, "")
        with self.assertRaises(ValueError):
            audience.audience_url("0.0.0.0", 8100, "0.0.0.0")

        result = subprocess.run(
            [sys.executable, os.path.join(TOOLS, "audience.py"),
             "--bind", "0.0.0.0", "--port", "0"],
            capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("advertise", result.stderr.lower())
        self.assertNotIn("Traceback", result.stderr)

    def test_non_finite_window_is_rejected(self):
        for bad in ("nan", "inf", "-inf"):
            with self.assertRaises(ValueError):
                audience.env_window({"GUL_STREAM_WINDOW": bad})
        result = subprocess.run(
            [sys.executable, os.path.join(TOOLS, "audience.py"),
             "--window", "nan", "--port", "0"],
            capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("window", result.stderr.lower())
        self.assertNotIn("Traceback", result.stderr)
        proc_env = dict(os.environ)
        proc_env["GUL_STREAM_WINDOW"] = "inf"
        result = subprocess.run(
            [sys.executable, os.path.join(TOOLS, "audience.py"), "--help"],
            capture_output=True, text=True, timeout=30, env=proc_env)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("GUL_STREAM_WINDOW", result.stderr)
        self.assertNotIn("Traceback", result.stderr)


if __name__ == "__main__":
    unittest.main()
