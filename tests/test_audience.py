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
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request
from unittest import mock

TESTS_DIR = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(TESTS_DIR)
TOOLS = os.path.join(ROOT, "tools")
for path in (TESTS_DIR, TOOLS):
    if path not in sys.path:
        sys.path.insert(0, path)

import audience  # noqa: E402
import mod_packs  # noqa: E402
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


class AudiencePackTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="aud_pack_test_")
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

    def _pack(self, mods, window=12.5, pack_id="aud-pack"):
        document = {
            "schema_version": 1,
            "game_build": mod_packs.GAME_BUILD,
            "id": pack_id,
            "timing": {"poll_window_seconds": window},
            "mods": mods,
        }
        return self._write(document, pack_id + ".json")

    def _mock(self, extra_env=None):
        mock_server = base.MockStartSessionServer(extra_env or {})
        self.addCleanup(mock_server.close)
        return mock_server

    def _audience(self, mock_url, **kwargs):
        server = audience.AudienceServer(host="127.0.0.1", port=0,
                                         mock_url=mock_url, **kwargs)
        server.start()
        self.addCleanup(server.stop)
        return server

    @staticmethod
    def _url(server, path):
        return server.url.rstrip("/") + path

    @staticmethod
    def _internal_prepared(offset=1.0, mod="game_mod_floor_is_lava",
                           duration=None, pack=None, window=60.0):
        now = time.time()
        if duration is None:
            duration = se.CATALOGUE[mod][0]
        started = now - offset
        return se.AudienceSession(
            "local", seed=1, window=window, audience=0, options=3, pack=pack,
            override={"mod": mod, "poll_id": "seed1", "started_at": started,
                      "ends_at": started + duration})

    def test_audience_uses_pack_options_window_profile_and_override_duration(self):
        path = self._pack([
            {"id": "game_mod_floor_is_lava", "duration": 4, "weight": 2, "group": 2},
            {"id": "game_mod_pleb", "duration": 5, "weight": 2, "group": 1},
            {"id": "game_mod_make_it_rain", "duration": 3, "weight": 2, "group": 3},
        ], window=12.5, pack_id="aud-pack")
        pack = mod_packs.load_pack(path)
        mock_server = self._mock({"GUL_MOD_PACK": path})
        mock_url = "http://127.0.0.1:%d" % mock_server.port

        with mock.patch.dict(os.environ,
                             {"GUL_MOD_PACK": "", "GUL_STREAM_WINDOW": ""},
                             clear=False):
            server = self._audience(mock_url, mod_pack=path, audience=0)
        service = server.service
        self.assertEqual(service.session.window, 12.5)
        self.assertEqual(service.pack.id, "aud-pack")
        self.assertEqual(service.pack.pack_hash, pack.pack_hash)
        self.assertEqual(service.pack.describe(), pack.describe())

        status, _headers, body, _cookies = http_call(
            "GET", self._url(server, "/api/state"))
        self.assertEqual(status, 200, body[:200])
        state = json.loads(body.decode("utf-8"))
        self.assertEqual(state["pack"], pack.describe())
        self.assertTrue(set(state["poll"]["options"]).issubset(pack.order))
        status, _headers, mock_profile, _cookies = http_call(
            "GET", mock_url + "/stream/profile")
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(mock_profile.decode("utf-8"))["pack"],
                         pack.describe())

        status, _headers, body, _cookies = http_call("GET", self._url(server, "/"))
        self.assertEqual(status, 200)
        text = body.decode("utf-8")
        self.assertIn("Rules pack:", text)
        self.assertIn(pack.id, text)
        self.assertIn(pack.pack_hash[:12], text)

        recorded = []

        class RecordingClient(audience.UrllibMockClient):
            def post(self, route, payload):
                recorded.append((route, dict(payload)))
                return super().post(route, payload)

        session = self._internal_prepared(mod="game_mod_floor_is_lava",
                                          duration=4, pack=pack, window=12.5)
        override_server = self._audience(
            mock_url, session=session, mod_pack=path,
            mock_client=RecordingClient(mock_url))
        status, _headers, body, _cookies = http_call(
            "GET", self._url(override_server, "/api/state"))
        self.assertEqual(status, 200, body[:200])
        state = json.loads(body.decode("utf-8"))
        self.assertIsNone(state["mock"]["error"])
        self.assertEqual(state["source"], "audience")
        self.assertEqual(state["current"]["mod"], "game_mod_floor_is_lava")
        self.assertEqual(state["current"]["duration"], 4)
        self.assertEqual(state["current"]["slot"], 2)
        payloads = [payload for route, payload in recorded
                    if route == "/audience/override"]
        self.assertTrue(payloads)
        self.assertEqual(payloads[-1]["pack_hash"], pack.pack_hash)
        status, _headers, mods_body, _cookies = http_call(
            "GET", mock_url + "/channels/local/mods")
        self.assertEqual(status, 200)
        mods = json.loads(mods_body.decode("utf-8"))
        self.assertEqual(mods["source"], "audience")
        forced = [s for s in mods["slots"] if s["mod"] == "game_mod_floor_is_lava"]
        self.assertEqual(len(forced), 1)
        self.assertEqual(forced[0]["duration"], 4)
        self.assertEqual(forced[0]["slot"], 2)

        def legacy_session():
            return se.AudienceSession("local", seed=1, window=60.0,
                                      audience=0, options=3)

        clock = FakeClock()
        with self.assertRaises(ValueError) as caught:
            audience.AudienceService(channel="local", mod_pack=path,
                                     session=legacy_session(), clock=clock,
                                     mock_client=FakeMockClient(clock))
        self.assertIn("prepared session pack", str(caught.exception))
        with self.assertRaises(ValueError) as caught:
            audience.AudienceServer(host="127.0.0.1", port=0,
                                    mock_url="http://fake-mock",
                                    mod_pack=path, session=legacy_session(),
                                    clock=clock,
                                    mock_client=FakeMockClient(clock))
        self.assertIn("prepared session pack", str(caught.exception))
        other_path = self._pack([
            {"id": "game_mod_pleb", "duration": 5, "weight": 2, "group": 1},
        ], pack_id="other-pack")
        other_pack = mod_packs.load_pack(other_path)
        other_session = se.AudienceSession("local", seed=1, window=60.0,
                                           audience=0, options=3,
                                           pack=other_pack)
        with self.assertRaises(ValueError) as caught:
            audience.AudienceService(channel="local", mod_pack=path,
                                     session=other_session, clock=clock,
                                     mock_client=FakeMockClient(clock))
        self.assertIn("prepared session pack", str(caught.exception))

        with mock.patch.dict(os.environ,
                             {"GUL_MOD_PACK": "", "GUL_STREAM_WINDOW": ""},
                             clear=False):
            service = audience.AudienceService(
                channel="local", session=legacy_session(), clock=clock,
                mock_client=FakeMockClient(clock))
        self.assertIs(service.pack, mod_packs.STOCK_PACK)
        self.assertFalse(service.pack.explicit)
        self.assertEqual(service.state()["pack"], mod_packs.STOCK_PACK.describe())

    def test_explicit_stock_content_pack_refuses_legacy_and_stock_sessions(self):
        path = os.path.join(self.tmp, "stock-copy.json")
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(mod_packs.STOCK_PACK.to_json())
        pack = mod_packs.load_pack(path)
        self.assertTrue(pack.explicit)
        self.assertFalse(mod_packs.STOCK_PACK.explicit)
        self.assertEqual(pack.pack_hash, mod_packs.STOCK_PACK.pack_hash)
        clock = FakeClock()
        recording = FakeMockClient(clock)
        legacy = se.AudienceSession("local", seed=1, window=60.0, audience=0,
                                    options=3)
        with self.assertRaises(ValueError) as caught:
            audience.AudienceService(channel="local", mod_pack=path,
                                     session=legacy, clock=clock,
                                     mock_client=recording)
        self.assertIn("prepared session pack", str(caught.exception))
        self.assertEqual(recording.calls, [])
        stock_session = se.AudienceSession(
            "local", seed=1, window=60.0, audience=0, options=3,
            pack=mod_packs.STOCK_PACK)
        with self.assertRaises(ValueError) as caught:
            audience.AudienceService(channel="local", mod_pack=path,
                                     session=stock_session, clock=clock,
                                     mock_client=recording)
        self.assertIn("prepared session pack", str(caught.exception))
        self.assertEqual(recording.calls, [])

    def test_prepared_session_pack_is_reused_without_explicit_selection(self):
        path = self._pack([
            {"id": "game_mod_pleb", "duration": 4, "weight": 2, "group": 1},
            {"id": "game_mod_make_it_rain", "duration": 3, "weight": 2, "group": 3},
            {"id": "game_mod_floor_is_lava", "duration": 5, "weight": 2, "group": 2},
        ], window=12.5, pack_id="session-pack")
        pack = mod_packs.load_pack(path)
        session = se.AudienceSession("local", seed=1, window=60.0, audience=0,
                                     options=3, pack=pack)
        clock = FakeClock()
        fake = FakeMockClient(clock)
        with mock.patch.dict(os.environ,
                             {"GUL_MOD_PACK": "", "GUL_STREAM_WINDOW": ""},
                             clear=False):
            service = audience.AudienceService(
                channel="local", session=session, clock=clock,
                mock_client=fake)
        self.assertIs(service.pack, pack)
        self.assertIs(service.pack, session.pack)
        self.assertEqual(service.state()["pack"], pack.describe())

    def test_pack_selection_flag_env_and_invalid_pack_cli_refusal(self):
        path = self._pack([
            {"id": "game_mod_pleb", "duration": 4, "weight": 2, "group": 1},
            {"id": "game_mod_make_it_rain", "duration": 3, "weight": 2, "group": 3},
            {"id": "game_mod_floor_is_lava", "duration": 5, "weight": 2, "group": 2},
        ], window=12.5, pack_id="cli-pack")
        parser = audience.build_parser(
            env={"GUL_MOD_PACK": path, "GUL_STREAM_WINDOW": "40"})
        args = parser.parse_args([])
        self.assertEqual(args.mod_pack, path)
        self.assertEqual(args.window, 40.0)
        self.assertIn("--mod-pack", parser.format_help())

        clean_env = {k: v for k, v in os.environ.items()
                     if not k.startswith("GUL_")}
        help_env = dict(clean_env)
        help_env.update({"GUL_MOD_PACK": path, "GUL_STREAM_WINDOW": "40",
                         "COLUMNS": "400"})
        result = subprocess.run(
            [sys.executable, os.path.join(TOOLS, "audience.py"), "--help"],
            capture_output=True, text=True, timeout=30, env=help_env)
        self.assertEqual(result.returncode, 0, result.stderr)
        help_text = result.stdout + result.stderr
        self.assertIn("--mod-pack", help_text)
        self.assertIn(path, help_text)
        self.assertIn("40.0", help_text)

        parser2 = audience.build_parser(env={"GUL_MOD_PACK": path})
        args2 = parser2.parse_args([])
        self.assertEqual(args2.mod_pack, path)
        self.assertIsNone(args2.window)
        clock = FakeClock()
        with mock.patch.dict(os.environ,
                             {"GUL_MOD_PACK": "", "GUL_STREAM_WINDOW": ""},
                             clear=False):
            service = audience.AudienceService(
                channel="local", mod_pack=args2.mod_pack, window=args2.window,
                audience=0, clock=clock, mock_client=FakeMockClient(clock))
        self.assertEqual(service.pack.id, "cli-pack")
        self.assertEqual(service.session.window, 12.5)
        with mock.patch.dict(os.environ,
                             {"GUL_MOD_PACK": path, "GUL_STREAM_WINDOW": ""},
                             clear=False):
            env_service = audience.AudienceService(
                channel="local", audience=0, clock=clock,
                mock_client=FakeMockClient(clock))
        self.assertEqual(env_service.pack.id, "cli-pack")
        self.assertEqual(env_service.session.window, 12.5)

        script = os.path.join(TOOLS, "audience.py")
        missing = os.path.join(self.tmp, "missing.json")
        bad = self._write("{not json", "bad.json")
        cases = [
            (["--mod-pack", missing, "--port", "0"], {}),
            (["--mod-pack", bad, "--port", "0"], {}),
            (["--port", "0"], {"GUL_MOD_PACK": bad}),
        ]
        for argv, extra_env in cases:
            env = dict(clean_env)
            env.update(extra_env)
            result = subprocess.run([sys.executable, script] + argv,
                                    capture_output=True, text=True,
                                    timeout=30, env=env)
            self.assertEqual(result.returncode, 1,
                             (argv, result.stdout, result.stderr))
            self.assertIn("error:", result.stderr)
            self.assertIn("mod pack", result.stderr)
            self.assertNotIn("Traceback", result.stderr)
            self.assertNotIn("audience:", result.stdout)

    def test_pack_override_hash_mismatch_surfaces_mock_error(self):
        path = self._pack([
            {"id": "game_mod_floor_is_lava", "duration": 60, "weight": 4, "group": 1},
            {"id": "game_mod_pleb", "duration": 4, "weight": 2, "group": 1},
        ], window=60.0, pack_id="hash-pack")
        pack = mod_packs.load_pack(path)
        mock_server = self._mock()
        mock_url = "http://127.0.0.1:%d" % mock_server.port
        session = self._internal_prepared(
            mod="game_mod_floor_is_lava", duration=60, pack=pack, window=60.0)
        server = self._audience(mock_url, session=session, mod_pack=path)
        for _ in range(2):
            status, _headers, body, _cookies = http_call(
                "GET", self._url(server, "/api/state"))
            self.assertEqual(status, 200, body[:200])
            state = json.loads(body.decode("utf-8"))
            self.assertTrue(state["mock"]["reachable"])
            error = state["mock"]["error"]
            self.assertIsNotNone(error)
            self.assertIn("400", error)
            self.assertTrue("pack_hash" in error or "active pack" in error, error)
            self.assertEqual(state["source"], "rotation")
            self.assertEqual(state["pack"], pack.describe())

    def test_stock_override_fallback_accepts_non_tag_mod_and_explicit_pack_rejects(self):
        shady = "game_mod_shady_business"
        clock = FakeClock()
        clean = {"GUL_MOD_PACK": "", "GUL_STREAM_WINDOW": ""}
        stock_mock = self._mock()
        stock_url = "http://127.0.0.1:%d" % stock_mock.port

        legacy = self._internal_prepared(mod=shady, duration=45)
        with mock.patch.dict(os.environ, clean, clear=False):
            server = self._audience(stock_url, session=legacy)
        status, _headers, body, _cookies = http_call(
            "GET", self._url(server, "/api/state"))
        self.assertEqual(status, 200, body[:200])
        state = json.loads(body.decode("utf-8"))
        self.assertIsNone(state["mock"]["error"])
        self.assertEqual(state["source"], "audience")
        self.assertEqual(state["current"]["mod"], shady)
        self.assertEqual(state["current"]["slot"], 3)
        self.assertEqual(state["current"]["duration"], 45)

        closed_url = "http://127.0.0.1:%d" % closed_port()
        legacy_offline = self._internal_prepared(mod=shady, duration=45)
        with mock.patch.dict(os.environ, clean, clear=False):
            offline = self._audience(closed_url, session=legacy_offline,
                                     clock=time.time)
        status, _headers, body, _cookies = http_call(
            "GET", self._url(offline, "/api/state"))
        self.assertEqual(status, 200, body[:200])
        state = json.loads(body.decode("utf-8"))
        self.assertFalse(state["mock"]["reachable"])
        self.assertEqual(state["current"]["mod"], shady)
        self.assertEqual(state["current"]["slot"], 3)
        self.assertEqual(state["current"]["duration"], 45)

        omitting_path = self._pack([
            {"id": "game_mod_pleb", "duration": 4, "weight": 2, "group": 1},
        ], pack_id="omit-pack")
        omitting_pack = mod_packs.load_pack(omitting_path)
        with self.assertRaises(ValueError):
            se.AudienceSession(
                "local", seed=1, window=60.0, audience=0, options=3,
                pack=omitting_pack,
                override={"mod": shady, "started_at": 0, "ends_at": 45})
        before_threads = threading.active_count()
        recording = FakeMockClient(clock)
        with self.assertRaises(ValueError) as caught:
            audience.AudienceService(channel="local",
                                     mod_pack=omitting_path,
                                     session=se.AudienceSession(
                                         "local", seed=1, window=60.0,
                                         audience=0, options=3),
                                     clock=clock, mock_client=recording)
        self.assertIn("prepared session pack", str(caught.exception))
        self.assertEqual(recording.calls, [])
        with self.assertRaises(ValueError) as caught:
            audience.AudienceServer(
                host="127.0.0.1", port=0, mock_url="http://fake-mock",
                mod_pack=omitting_path, clock=clock,
                session=se.AudienceSession("local", seed=1, window=60.0,
                                           audience=0, options=3),
                mock_client=recording)
        self.assertIn("prepared session pack", str(caught.exception))
        self.assertEqual(recording.calls, [])
        self.assertEqual(threading.active_count(), before_threads)

        omitting_mock = self._mock({"GUL_MOD_PACK": omitting_path})
        omitting_url = "http://127.0.0.1:%d" % omitting_mock.port
        stock_session = self._internal_prepared(mod=shady, duration=45)
        with mock.patch.dict(os.environ, clean, clear=False):
            mismatch = self._audience(omitting_url, session=stock_session)
        status, _headers, body, _cookies = http_call(
            "GET", self._url(mismatch, "/api/state"))
        self.assertEqual(status, 200, body[:200])
        state = json.loads(body.decode("utf-8"))
        error = state["mock"]["error"]
        self.assertIsNotNone(error)
        self.assertIn("400", error)
        self.assertTrue("pack_hash" in error or "active pack" in error, error)
        self.assertEqual(state["source"], "rotation")
        self.assertEqual(state["pack"], mod_packs.STOCK_PACK.describe())

        including_path = self._pack([
            {"id": shady, "duration": 7, "weight": 2, "group": 4},
            {"id": "game_mod_pleb", "duration": 4, "weight": 2, "group": 1},
        ], pack_id="include-pack")
        including_pack = mod_packs.load_pack(including_path)
        with self.assertRaises(ValueError):
            se.AudienceSession(
                "local", seed=1, window=60.0, audience=0, options=3,
                pack=including_pack,
                override={"mod": shady, "started_at": 0, "ends_at": 45})
        including_mock = self._mock({"GUL_MOD_PACK": including_path})
        including_url = "http://127.0.0.1:%d" % including_mock.port
        session = self._internal_prepared(
            mod=shady, duration=7, pack=including_pack)
        including_server = self._audience(
            including_url, session=session, mod_pack=including_path)
        status, _headers, body, _cookies = http_call(
            "GET", self._url(including_server, "/api/state"))
        self.assertEqual(status, 200, body[:200])
        state = json.loads(body.decode("utf-8"))
        self.assertIsNone(state["mock"]["error"])
        self.assertEqual(state["source"], "audience")
        self.assertEqual(state["current"]["mod"], shady)
        self.assertEqual(state["current"]["slot"], 4)
        self.assertEqual(state["current"]["duration"], 7)
        status, _headers, mock_mods, _cookies = http_call(
            "GET", including_url + "/channels/local/mods")
        self.assertEqual(status, 200, mock_mods[:200])
        mods = json.loads(mock_mods.decode("utf-8"))
        self.assertEqual(mods["source"], "audience")
        forced = [s for s in mods["slots"] if s["mod"] == shady]
        self.assertEqual(len(forced), 1)
        self.assertEqual((forced[0]["slot"], forced[0]["duration"]), (4, 7))

        session_offline = self._internal_prepared(
            mod=shady, duration=7, pack=including_pack)
        offline_including = self._audience(
            closed_url, session=session_offline, mod_pack=including_path)
        status, _headers, body, _cookies = http_call(
            "GET", self._url(offline_including, "/api/state"))
        self.assertEqual(status, 200, body[:200])
        state = json.loads(body.decode("utf-8"))
        self.assertFalse(state["mock"]["reachable"])
        self.assertEqual(state["current"]["mod"], shady)
        self.assertEqual(state["current"]["slot"], 4)
        self.assertEqual(state["current"]["duration"], 7)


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
