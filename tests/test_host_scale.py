#!/usr/bin/env python3
"""Offline loopback tests for host services, capacity and room-per-match records.

No game, no external network and no user-home writes: the room service, UDP
relay, mock service and audience seams run on ephemeral loopback ports or with
injected fakes, and every socket/server/thread/temp dir is closed in cleanup.
"""
import contextlib
import http.client
import io
import json
import os
import socket
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

TESTS_DIR = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(TESTS_DIR)
TOOLS = os.path.join(ROOT, "tools")
if TOOLS not in sys.path:
    sys.path.insert(0, TOOLS)

import launcher  # noqa: E402
import rooms_relay  # noqa: E402


class FakeClock:
    def __init__(self, now=1000.0):
        self.now = now

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds


def udp_socket(timeout=2.0):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 0))
    sock.settimeout(timeout)
    return sock


def recv_udp(sock, timeout=2.0):
    sock.settimeout(timeout)
    return sock.recvfrom(65535)


def wait_for(testcase, predicate, timeout=2.0, interval=0.02):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        value = predicate()
        if value:
            return value
        time.sleep(interval)
    testcase.fail("condition not met within %.1fs" % timeout)


def start_service(testcase, **kwargs):
    kwargs.setdefault("http_bind", "127.0.0.1")
    kwargs.setdefault("http_port", 0)
    kwargs.setdefault("udp_bind", "127.0.0.1")
    kwargs.setdefault("udp_port", 0)
    service = rooms_relay.RoomService(**kwargs)
    service.start()
    testcase.addCleanup(service.stop)
    return service


def http_request(service, method, path, body=None, headers=None):
    conn = http.client.HTTPConnection("127.0.0.1", service.http_port,
                                      timeout=5)
    request_headers = dict(headers or {})
    payload = None
    if body is not None:
        if isinstance(body, (dict, list)):
            payload = json.dumps(body).encode("utf-8")
        elif isinstance(body, str):
            payload = body.encode("utf-8")
        else:
            payload = body
        request_headers.setdefault("Content-Type", "application/json")
        request_headers["Content-Length"] = str(len(payload))
    try:
        conn.request(method, path, body=payload, headers=request_headers)
        response = conn.getresponse()
        raw = response.read()
        parsed = json.loads(raw.decode("utf-8")) if raw else None
        return response.status, dict(response.getheaders()), parsed
    finally:
        conn.close()


def free_loopback_port():
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]
    finally:
        sock.close()


CREATE_KEYS = {"code", "token", "ttl", "heartbeat", "relay", "game",
               "max_joiners"}
LOOKUP_KEYS = {"code", "ttl", "expires_in", "players", "max_joiners",
               "relay", "game"}
BROWSER_KEYS = {"code", "ttl", "expires_in", "players", "reserved",
                "occupancy", "max_joiners", "queue", "state", "relay", "game"}
TICKET_KEYS = {"ticket", "code", "state", "position", "queue", "occupancy",
               "max_joiners"}
LEAVE_KEYS = {"ok", "code", "ticket", "left", "queue", "occupancy",
              "max_joiners"}


class CapacityLimitsTest(unittest.TestCase):
    def test_room_service_http_listen_backlog_handles_client_bursts(self):
        # socketserver's default listen backlog of 5 resets clients when several
        # queue workers open connections at once (8 concurrent workers produced
        # ConnectionResetError/BrokenPipeError in stress runs); the mock and
        # audience servers already raise it, so the room service must too.
        self.assertGreaterEqual(rooms_relay.RoomHTTPServer.request_queue_size, 64)
        service = start_service(self)
        self.assertIsInstance(service._httpd, rooms_relay.RoomHTTPServer)
        self.assertTrue(service._httpd.daemon_threads)

    def test_capacity_bounds_validation_defaults_and_cli(self):
        self.assertEqual(rooms_relay.MAX_PLAYERS, 16)
        self.assertEqual(rooms_relay.DEFAULT_MAX_JOINERS, 16)
        self.assertEqual(rooms_relay.DEFAULT_MAX_QUEUE, 16)
        self.assertEqual(rooms_relay.DEFAULT_MATCH_PORT_MIN, 7900)
        self.assertEqual(rooms_relay.DEFAULT_MATCH_PORT_MAX, 7999)
        self.assertEqual(rooms_relay.validate_max_joiners(1), 1)
        self.assertEqual(rooms_relay.validate_max_joiners(16), 16)
        clock = FakeClock()
        for bad in (0, 17, -1, True, "2", 1.5):
            with self.assertRaises(rooms_relay.RelayError, msg=repr(bad)):
                rooms_relay.validate_max_joiners(bad)
            with self.assertRaises(rooms_relay.RelayError, msg=repr(bad)):
                rooms_relay.Rooms(clock=clock, max_joiners=bad)
            with self.assertRaises(rooms_relay.RelayError, msg=repr(bad)):
                rooms_relay.RoomService(http_port=0, udp_port=0,
                                        max_joiners=bad)
            with self.assertRaises(rooms_relay.RelayError, msg=repr(bad)):
                rooms_relay.Room("ABC234", "0" * 32, "127.0.0.1", 7777, 60.0,
                                 bad, clock=clock)
        with self.assertRaises(rooms_relay.RelayError):
            rooms_relay.Rooms(clock=clock, max_joiners=2).create(max_joiners=3)
        with self.assertRaises(rooms_relay.RelayError):
            rooms_relay.Rooms(clock=clock, max_joiners=3).create(max_joiners=4)
        for valid in (1, 16):
            room = rooms_relay.Rooms(clock=clock).create(max_joiners=valid)
            self.assertEqual(room.max_joiners, valid)
        defaulted = rooms_relay.Rooms(clock=clock, max_joiners=2).create()
        self.assertEqual(defaulted.max_joiners, 2)

        parser = rooms_relay.build_parser()
        serve = parser.parse_args(["serve"])
        self.assertEqual(serve.max_joiners, 16)
        self.assertEqual(serve.match_port_min, 7900)
        self.assertEqual(serve.match_port_max, 7999)
        help_text = parser.format_help()
        serve_help = None
        for action in parser._subparsers._group_actions:
            for choice in action.choices.items():
                if choice[0] == "serve":
                    serve_help = choice[1].format_help()
        self.assertIsNotNone(serve_help)
        for word in ("--max-joiners", "--match-port-min", "--match-port-max"):
            self.assertIn(word, serve_help)
        self.assertTrue(help_text)
        err = io.StringIO()
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            result = rooms_relay.main(
                ["serve", "--max-joiners", "0", "--http-port", "0"])
        self.assertEqual(result, 1)
        self.assertIn("error:", err.getvalue())
        self.assertNotIn("Traceback", err.getvalue())
        err = io.StringIO()
        with contextlib.redirect_stdout(io.StringIO()), \
                contextlib.redirect_stderr(err):
            result = rooms_relay.main(
                ["serve", "--match-port-min", "8000", "--match-port-max",
                 "7900", "--http-port", "0"])
        self.assertEqual(result, 1)
        self.assertIn("error:", err.getvalue())
        self.assertNotIn("Traceback", err.getvalue())
        with self.assertRaises(rooms_relay.RelayError):
            rooms_relay.RoomService(http_port=0, udp_port=7788, udp_span=32,
                                    match_port_min=7800, match_port_max=7850)
        with self.assertRaises(rooms_relay.RelayError):
            rooms_relay.RoomService(http_port=0, udp_port=0,
                                    match_port_min=1,
                                    match_port_max=1025)
        with self.assertRaises(rooms_relay.RelayError):
            rooms_relay.RoomService(http_port=0, udp_port=0,
                                    match_port_min=0,
                                    match_port_max=10)
        with self.assertRaises(rooms_relay.RelayError):
            rooms_relay.RoomService(http_port=0, udp_port=0,
                                    match_port_min=7900,
                                    match_port_max=65536)

    def test_per_room_capacity_flows_to_browser_queue_and_existing_shapes(self):
        service = start_service(self, max_joiners=16)
        status, _headers, defaulted = http_request(
            service, "POST", "/rooms", {"game_port": 7801})
        self.assertEqual(status, 201)
        self.assertEqual(set(defaulted), CREATE_KEYS)
        self.assertEqual(defaulted["max_joiners"], 16)
        status, _headers, created = http_request(
            service, "POST", "/rooms", {"game_port": 7802, "max_joiners": 3})
        self.assertEqual(status, 201)
        self.assertEqual(set(created), CREATE_KEYS)
        self.assertEqual(created["max_joiners"], 3)
        code = created["code"]
        status, _headers, lookup = http_request(service, "GET", "/rooms/" + code)
        self.assertEqual(status, 200)
        self.assertEqual(set(lookup), LOOKUP_KEYS)
        self.assertEqual(lookup["max_joiners"], 3)
        self.assertEqual(lookup["game"], {"host": "127.0.0.1", "port": 7802})
        status, _headers, listing = http_request(service, "GET", "/rooms")
        self.assertEqual(status, 200)
        self.assertEqual(set(listing), {"rooms", "count", "max_rooms"})
        self.assertEqual(listing["count"], 2)
        entry = [item for item in listing["rooms"]
                 if item["code"] == code][0]
        self.assertEqual(set(entry), BROWSER_KEYS)
        self.assertEqual((entry["max_joiners"], entry["state"],
                          entry["occupancy"], entry["queue"]),
                         (3, "open", 0, 0))
        tickets = []
        for index in range(4):
            status, _headers, ticket = http_request(
                service, "POST", "/rooms/%s/queue" % code, {})
            self.assertEqual(status, 201)
            self.assertEqual(set(ticket), TICKET_KEYS)
            self.assertEqual(ticket["max_joiners"], 3)
            tickets.append(ticket)
        self.assertEqual([t["state"] for t in tickets],
                         ["admitted", "admitted", "admitted", "queued"])
        self.assertEqual(tickets[3]["position"], 0)
        self.assertEqual(tickets[3]["queue"], 1)
        self.assertEqual(tickets[3]["occupancy"], 3)
        status, _headers, listing = http_request(service, "GET", "/rooms")
        entry = [item for item in listing["rooms"]
                 if item["code"] == code][0]
        self.assertEqual((entry["reserved"], entry["occupancy"],
                          entry["queue"], entry["state"]),
                         (3, 3, 1, "full"))
        status, _headers, left = http_request(
            service, "DELETE", "/rooms/%s/queue/%s" % (code,
                                                       tickets[0]["ticket"]))
        self.assertEqual(status, 200)
        self.assertEqual(set(left), LEAVE_KEYS)
        self.assertEqual((left["left"], left["occupancy"], left["queue"],
                          left["max_joiners"]),
                         ("admitted", 3, 0, 3))
        status, _headers, promoted = http_request(
            service, "GET", "/rooms/%s/queue/%s" % (code, tickets[3]["ticket"]))
        self.assertEqual(status, 200)
        self.assertEqual(promoted["state"], "admitted")

        for bad in (0, 17, True, "3", 1.5, None):
            status, _headers, error = http_request(
                service, "POST", "/rooms", {"max_joiners": bad})
            self.assertEqual(status, 400, repr(bad))
            self.assertIn("error", error)
        status, _headers, health = http_request(service, "GET", "/")
        self.assertEqual(status, 200)
        self.assertEqual(health["ok"], True)
        small = start_service(self, max_joiners=2)
        status, _headers, error = http_request(
            small, "POST", "/rooms", {"max_joiners": 3})
        self.assertEqual(status, 400)
        self.assertIn("error", error)
        status, _headers, accepted = http_request(
            small, "POST", "/rooms", {"max_joiners": 2})
        self.assertEqual(status, 201)
        self.assertEqual(accepted["max_joiners"], 2)

    def test_sixteen_joiner_relay_and_concurrent_bookkeeping_bounded(self):
        service = start_service(self, max_joiners=16, max_queue=16)
        game = udp_socket()
        self.addCleanup(game.close)
        status, _headers, created = http_request(
            service, "POST", "/rooms",
            {"game_host": "127.0.0.1", "game_port": game.getsockname()[1]})
        self.assertEqual(status, 201)
        self.assertEqual(created["max_joiners"], 16)
        code = created["code"]
        relay = (created["relay"]["host"], created["relay"]["port"])
        joiners = []
        for index in range(16):
            sock = udp_socket()
            self.addCleanup(sock.close)
            joiners.append(sock)
        for index, sock in enumerate(joiners):
            sock.sendto(b"j%02d" % index, relay)
        received = {}
        for _ in range(16):
            data, source = recv_udp(game, timeout=3.0)
            received[data] = source
        self.assertEqual(set(received), {b"j%02d" % i for i in range(16)})
        self.assertEqual(len(set(received.values())), 16)

        def landed():
            status, _headers, lookup = http_request(
                service, "GET", "/rooms/" + code)
            return status == 200 and lookup["players"] == 16

        wait_for(self, landed, timeout=3.0)
        status, _headers, listing = http_request(service, "GET", "/rooms")
        self.assertEqual(status, 200)
        entry = [item for item in listing["rooms"]
                 if item["code"] == code][0]
        self.assertEqual((entry["players"], entry["occupancy"], entry["state"],
                          entry["max_joiners"]),
                         (16, 16, "full", 16))
        status, _headers, queued = http_request(
            service, "POST", "/rooms/%s/queue" % code, {})
        self.assertEqual(status, 201)
        self.assertEqual((queued["state"], queued["position"],
                          queued["queue"], queued["occupancy"]),
                         ("queued", 0, 1, 16))
        status, _headers, left = http_request(
            service, "DELETE", "/rooms/%s/queue/%s" % (code, queued["ticket"]))
        self.assertEqual(status, 200)

        errors = []
        statuses = []
        lock = threading.Lock()

        def worker(worker_id):
            try:
                for iteration in range(4):
                    status, _headers, payload = http_request(
                        service, "POST", "/rooms/%s/queue" % code,
                        {"player": "q%d-%d" % (worker_id, iteration)})
                    with lock:
                        statuses.append(status)
                    if status != 201:
                        with lock:
                            errors.append(("queue", status, payload))
                        return
                    status, _headers, _ticket = http_request(
                        service, "GET", "/rooms/%s/queue/%s"
                        % (code, payload["ticket"]))
                    with lock:
                        statuses.append(status)
                    if status != 200:
                        with lock:
                            errors.append(("status", status))
                        return
                    status, _headers, _listing = http_request(
                        service, "GET", "/rooms")
                    with lock:
                        statuses.append(status)
                    if status != 200:
                        with lock:
                            errors.append(("list", status))
                        return
                    status, _headers, _left = http_request(
                        service, "DELETE", "/rooms/%s/queue/%s"
                        % (code, payload["ticket"]))
                    with lock:
                        statuses.append(status)
                    if status != 200:
                        with lock:
                            errors.append(("leave", status))
                        return
            except Exception as exc:  # pragma: no cover - failure detail
                with lock:
                    errors.append(("exception", repr(exc)))

        threads = [threading.Thread(target=worker, args=(index,), daemon=True)
                   for index in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(10.0)
            self.assertFalse(thread.is_alive(), "worker thread still running")
        self.assertEqual(errors, [])
        self.assertTrue(all(status in (200, 201) for status in statuses))
        status, _headers, listing = http_request(service, "GET", "/rooms")
        entry = [item for item in listing["rooms"]
                 if item["code"] == code][0]
        self.assertLessEqual(entry["occupancy"], 16)
        self.assertLessEqual(entry["queue"], 16)
        self.assertEqual(entry["occupancy"], 16)


MATCH_KEYS = {"id", "room_code", "state", "max_joiners", "instance",
              "relay", "ttl", "expires_in"}


class MatchLifecycleTest(unittest.TestCase):
    def test_match_allocate_register_lookup_and_release_by_room_code(self):
        clock = FakeClock()
        service = start_service(self, clock=clock, advertise="relay.example",
                                match_port_min=7900, match_port_max=7901)
        status, _headers, created = http_request(
            service, "POST", "/matches",
            {"game_host": "127.0.0.1", "max_joiners": 4, "ttl": 30.0})
        self.assertEqual(status, 201, created)
        self.assertEqual(set(created), {"room", "match"})
        room = created["room"]
        match = created["match"]
        self.assertEqual(set(room), CREATE_KEYS)
        self.assertEqual(set(match), MATCH_KEYS)
        self.assertEqual(match["id"], "mt1")
        self.assertEqual(match["room_code"], room["code"])
        self.assertEqual(match["state"], "allocated")
        self.assertEqual(match["max_joiners"], 4)
        self.assertEqual(match["ttl"], 30.0)
        self.assertEqual(match["instance"]["host"], "127.0.0.1")
        self.assertIn(match["instance"]["port"], (7900, 7901))
        self.assertEqual(match["instance"]["port"], 7900)
        self.assertNotIn("token", json.dumps(match))
        self.assertNotIn(room["token"], json.dumps(match))
        self.assertEqual(set(match["instance"]), {"host", "port"})
        self.assertEqual(set(match["relay"]), {"host", "port"})
        self.assertEqual(match["relay"]["host"], "relay.example")
        self.assertEqual(room["relay"]["host"], "relay.example")
        self.assertEqual(match["relay"]["port"], room["relay"]["port"])
        code = room["code"]
        token = room["token"]

        status, _headers, lookup = http_request(
            service, "GET", "/rooms/" + code)
        self.assertEqual(status, 200)
        self.assertEqual(set(lookup), LOOKUP_KEYS)
        self.assertEqual(lookup["game"]["port"], match["instance"]["port"])
        self.assertEqual(lookup["relay"]["host"], "relay.example")
        self.assertEqual(lookup["relay"]["port"], match["relay"]["port"])
        status, _headers, by_match = http_request(
            service, "GET", "/rooms/%s/match" % code)
        self.assertEqual(status, 200)
        self.assertEqual(set(by_match), MATCH_KEYS)
        self.assertEqual(by_match, match)
        self.assertNotIn("token", json.dumps(by_match))
        self.assertNotIn(token, json.dumps(by_match))

        clock.advance(20.0)
        status, _headers, beaten = http_request(
            service, "POST", "/rooms/%s/heartbeat" % code,
            headers={"X-Room-Token": token})
        self.assertEqual(status, 200)
        self.assertAlmostEqual(beaten["expires_in"], 30.0, places=3)
        clock.advance(15.0)
        status, _headers, still = http_request(
            service, "GET", "/rooms/%s/match" % code)
        self.assertEqual(status, 200)
        self.assertEqual(still["id"], match["id"])
        status, _headers, listing = http_request(service, "GET", "/rooms")
        self.assertEqual(status, 200)
        self.assertEqual([item["code"] for item in listing["rooms"]], [code])
        self.assertNotIn("token", json.dumps(listing))

        wrong = "0" * 32
        status, _headers, _error = http_request(
            service, "DELETE", "/rooms/" + code,
            headers={"X-Room-Token": wrong})
        self.assertEqual(status, 403)
        status, _headers, _error = http_request(
            service, "DELETE", "/rooms/" + code)
        self.assertEqual(status, 403)
        status, _headers, _body = http_request(
            service, "DELETE", "/rooms/" + code,
            headers={"X-Room-Token": token})
        self.assertEqual(status, 204)
        for path in ("/rooms/" + code, "/rooms/%s/match" % code):
            status, _headers, _error = http_request(service, "GET", path)
            self.assertEqual(status, 404, path)
        status, _headers, error = http_request(
            service, "GET", "/rooms/%s/match" % code)
        self.assertEqual(error, {"error": "unknown match"})
        status, _headers, listing = http_request(service, "GET", "/rooms")
        self.assertEqual(listing["rooms"], [])
        status, _headers, second = http_request(
            service, "POST", "/matches", {"game_port": None})
        self.assertEqual(status, 400)
        status, _headers, second = http_request(
            service, "POST", "/matches", {"ttl": 30.0})
        self.assertEqual(status, 201, second)
        self.assertEqual(second["match"]["instance"]["port"], 7900)
        self.assertNotEqual(second["match"]["id"], match["id"])
        self.assertEqual(second["match"]["room_code"],
                         second["room"]["code"])

    def test_match_port_exhaustion_expiry_and_timeout_release(self):
        clock = FakeClock()
        service = start_service(self, clock=clock, match_port_min=7905,
                                match_port_max=7905)
        status, _headers, first = http_request(
            service, "POST", "/matches", {"ttl": 30.0})
        self.assertEqual(status, 201)
        self.assertEqual(first["match"]["instance"]["port"], 7905)
        code = first["room"]["code"]
        token = first["room"]["token"]
        status, _headers, error = http_request(
            service, "POST", "/matches", {"ttl": 30.0})
        self.assertEqual(status, 503)
        self.assertEqual(error, {"error": "no match ports available"})

        status, _headers, plain = http_request(
            service, "POST", "/rooms", {"game_port": 7777})
        self.assertEqual(status, 201)
        status, _headers, error = http_request(
            service, "GET", "/rooms/%s/match" % plain["code"])
        self.assertEqual(status, 404)
        self.assertEqual(error, {"error": "unknown match"})

        clock.advance(20.0)
        status, _headers, _beaten = http_request(
            service, "POST", "/rooms/%s/heartbeat" % code,
            headers={"X-Room-Token": token})
        self.assertEqual(status, 200)
        clock.advance(20.0)
        status, _headers, alive = http_request(
            service, "GET", "/rooms/%s/match" % code)
        self.assertEqual(status, 200)
        self.assertEqual(alive["id"], first["match"]["id"])
        status, _headers, error = http_request(
            service, "POST", "/matches", {"ttl": 30.0})
        self.assertEqual(status, 503)
        self.assertEqual(error, {"error": "no match ports available"})

        clock.advance(11.0)
        status, _headers, error = http_request(
            service, "GET", "/rooms/%s/match" % code)
        self.assertEqual(status, 404)
        self.assertEqual(error, {"error": "unknown match"})
        status, _headers, error = http_request(
            service, "GET", "/rooms/" + code)
        self.assertEqual(status, 404)
        self.assertEqual(error, {"error": "unknown room"})
        status, _headers, reused = http_request(
            service, "POST", "/matches", {"ttl": 30.0})
        self.assertEqual(status, 201, reused)
        self.assertEqual(reused["match"]["instance"]["port"], 7905)
        self.assertNotEqual(reused["match"]["id"], first["match"]["id"])

        bounded = start_service(self, clock=FakeClock(), max_rooms=1,
                                match_port_min=7906, match_port_max=7907)
        status, _headers, _one = http_request(
            bounded, "POST", "/matches", {"ttl": 30.0})
        self.assertEqual(status, 201)
        status, _headers, error = http_request(
            bounded, "POST", "/matches", {"ttl": 30.0})
        self.assertEqual(status, 503)
        self.assertEqual(error, {"error": "service full"})

    def test_match_explicit_port_registration_and_duplicate_conflict(self):
        service = start_service(self, match_port_min=7900,
                                match_port_max=7901, max_joiners=4)
        status, _headers, created = http_request(
            service, "POST", "/matches", {"game_port": 7777})
        self.assertEqual(status, 201, created)
        self.assertEqual(created["match"]["instance"]["port"], 7777)
        self.assertEqual(created["match"]["max_joiners"], 4)
        status, _headers, error = http_request(
            service, "POST", "/matches", {"game_port": 7777})
        self.assertEqual(status, 409)
        self.assertEqual(error, {"error": "match port already in use"})
        for port in (0, 65536, True, "7777", 7777.0, None):
            status, _headers, error = http_request(
                service, "POST", "/matches", {"game_port": port})
            self.assertEqual(status, 400, repr(port))
            self.assertIn("error", error)
        status, _headers, outside = http_request(
            service, "POST", "/matches", {"game_port": 65500})
        self.assertEqual(status, 201, outside)
        self.assertEqual(outside["match"]["instance"]["port"], 65500)
        status, _headers, legacy = http_request(
            service, "POST", "/rooms", {"game_port": 7777})
        self.assertEqual(status, 201, legacy)
        status, _headers, other = http_request(
            service, "POST", "/matches", {"game_port": 7778,
                                          "max_joiners": 4})
        self.assertEqual(status, 201, other)
        for bad in (0, 5, True, "2", 1.5, None):
            status, _headers, error = http_request(
                service, "POST", "/matches",
                {"game_port": 7780, "max_joiners": bad})
            self.assertEqual(status, 400, repr(bad))
            self.assertIn("error", error)
        status, _headers, error = http_request(
            service, "POST", "/matches", {"game_port": 7780,
                                          "max_joiners": 4})
        self.assertEqual(status, 201, error)

    def test_match_api_validation_methods_body_limit_and_no_token_leak(self):
        clock = FakeClock()
        service = start_service(self, clock=clock, match_port_min=7900,
                                match_port_max=7901)
        for body in ("{not json", "[]", "null", '"text"'):
            status, _headers, error = http_request(
                service, "POST", "/matches", body)
            self.assertEqual(status, 400, body)
            self.assertIn("error", error)
        for body in ({"foo": 1}, {"game_port": 7900, "extra": True},
                     {"game_host": "a b"}, {"game_host": ""},
                     {"game_host": None}, {"ttl": 0.1}, {"ttl": 4000},
                     {"ttl": "60"}, {"ttl": True}, {"ttl": None},
                     {"max_joiners": 0}, {"max_joiners": 17},
                     {"max_joiners": None}, {"max_joiners": True}):
            status, _headers, error = http_request(
                service, "POST", "/matches", body)
            self.assertEqual(status, 400, repr(body))
            self.assertIn("error", error)
        with socket.create_connection(("127.0.0.1", service.http_port),
                                      timeout=5) as sock:
            sock.sendall(b"POST /matches HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                         b"Content-Length: 5000\r\n\r\n")
            raw = b""
            while True:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                raw += chunk
        self.assertIn(b" 413 ", raw.split(b"\r\n", 1)[0])
        self.assertIn(b"body too large", raw)

        status, headers, error = http_request(service, "GET", "/matches")
        self.assertEqual(status, 405)
        self.assertEqual(headers.get("Allow"), "POST")
        self.assertEqual(error, {"error": "method not allowed"})
        status, _headers, error = http_request(service, "POST", "/matches/x")
        self.assertEqual(status, 404)
        self.assertEqual(error, {"error": "not found"})
        status, _headers, error = http_request(service, "GET", "/matches/x")
        self.assertEqual(status, 404)

        status, _headers, room = http_request(
            service, "POST", "/rooms", {"game_port": 7890})
        self.assertEqual(status, 201)
        code = room["code"]
        status, headers, error = http_request(
            service, "POST", "/rooms/%s/match" % code)
        self.assertEqual(status, 405)
        self.assertEqual(headers.get("Allow"), "GET")
        self.assertEqual(error, {"error": "method not allowed"})
        status, _headers, error = http_request(
            service, "GET", "/rooms/%s/match" % code)
        self.assertEqual(status, 404)
        self.assertEqual(error, {"error": "unknown match"})
        for bad_code in ("zzzz", "ABC23", "ABC10O", "ABC2345"):
            status, _headers, error = http_request(
                service, "GET", "/rooms/%s/match" % bad_code)
            self.assertEqual(status, 400, bad_code)
            self.assertIn("error", error)
        status, _headers, error = http_request(
            service, "GET", "/rooms/ABC234/match")
        self.assertEqual(status, 404)
        self.assertEqual(error, {"error": "unknown match"})

        status, _headers, created = http_request(
            service, "POST", "/matches")
        self.assertEqual(status, 201, created)
        self.assertEqual(set(created), {"room", "match"})
        code = created["room"]["code"]
        token = created["room"]["token"]
        check = created["match"]
        self.assertNotIn("token", json.dumps(check))
        self.assertNotIn(token, json.dumps(check))
        status, _headers, lookup = http_request(
            service, "GET", "/rooms/" + code)
        self.assertEqual(status, 200)
        self.assertEqual(set(lookup), LOOKUP_KEYS)
        self.assertNotIn(token, json.dumps(lookup))
        self.assertNotIn("token", json.dumps(lookup))
        status, _headers, match = http_request(
            service, "GET", "/rooms/%s/match" % code)
        self.assertEqual(status, 200)
        self.assertNotIn(token, json.dumps(match))
        self.assertNotIn("token", json.dumps(match))
        status, _headers, listing = http_request(service, "GET", "/rooms")
        self.assertEqual(status, 200)
        self.assertNotIn(token, json.dumps(listing))
        self.assertNotIn("token", json.dumps(listing))
        status, _headers, error = http_request(
            service, "POST", "/rooms/%s/heartbeat" % code,
            headers={"X-Room-Token": "0" * 32})
        self.assertEqual(status, 403)
        self.assertNotIn(token, json.dumps(error))

        clock.advance(61.0)
        status, _headers, error = http_request(
            service, "GET", "/rooms/%s/match" % code)
        self.assertEqual(status, 404)
        self.assertEqual(error, {"error": "unknown match"})
        status, _headers, health = http_request(service, "GET", "/")
        self.assertEqual(status, 200)
        self.assertEqual(health["ok"], True)

    def test_host_match_client_roundtrip_heartbeat_and_cleanup(self):
        service = start_service(self, match_port_min=7910,
                                match_port_max=7912)
        created = rooms_relay.create_match(
            service.base_url, game_host="127.0.0.1", game_port=7777,
            ttl=30.0, max_joiners=4)
        self.assertEqual(set(created), {"room", "match"})
        self.assertEqual(set(created["room"]), CREATE_KEYS)
        self.assertEqual(set(created["match"]), MATCH_KEYS)
        self.assertEqual(created["match"]["max_joiners"], 4)
        self.assertEqual(created["match"]["instance"],
                         {"host": "127.0.0.1", "port": 7777})
        code = created["room"]["code"]
        token = created["room"]["token"]
        found = rooms_relay.lookup_match(service.base_url, code)
        self.assertEqual(found["id"], created["match"]["id"])
        self.assertEqual(found["room_code"], code)
        self.assertEqual(found["instance"], created["match"]["instance"])
        self.assertEqual(found["state"], "allocated")
        self.assertEqual(found["max_joiners"], 4)
        with self.assertRaises(rooms_relay.PortInUse):
            rooms_relay.create_match(service.base_url, game_port=7777,
                                     ttl=30.0)
        with self.assertRaises(rooms_relay.UnknownRoom):
            rooms_relay.lookup_match(service.base_url, "ABC234")
        rooms_relay.delete_room(service.base_url, code, token)
        with self.assertRaises(rooms_relay.UnknownRoom):
            rooms_relay.lookup_match(service.base_url, code)
        autos = []
        for _ in range(3):
            autos.append(rooms_relay.create_match(service.base_url, ttl=30.0))
        self.assertEqual(
            [item["match"]["instance"]["port"] for item in autos],
            [7910, 7911, 7912])
        with self.assertRaises(rooms_relay.ServiceFull):
            rooms_relay.create_match(service.base_url, ttl=30.0)
        for item in autos:
            rooms_relay.delete_room(service.base_url, item["room"]["code"],
                                    item["room"]["token"])

        service2 = start_service(self, match_port_min=7920,
                                 match_port_max=7922, max_joiners=4)
        host = rooms_relay.HostMatch(
            service2.base_url, game_host="127.0.0.1", ttl=0.9,
            max_joiners=3)
        host.start()
        try:
            self.assertEqual(len(host.code), rooms_relay.CODE_LEN)
            self.assertEqual(host.relay_host, "127.0.0.1")
            self.assertIsInstance(host.relay_port, int)
            self.assertGreater(host.relay_port, 0)
            self.assertTrue(host.match_id.startswith("mt"))
            self.assertIn(host.match_port, (7920, 7921, 7922))
            self.assertEqual(host.service_url, service2.base_url)
            match = rooms_relay.lookup_match(service2.base_url, host.code)
            self.assertEqual(match["id"], host.match_id)
            self.assertEqual(match["max_joiners"], 3)
            self.assertEqual(match["instance"],
                             {"host": "127.0.0.1", "port": host.match_port})
            expiry0 = service2.rooms.get(host.code).expires_at

            def extended():
                try:
                    return service2.rooms.get(host.code).expires_at > expiry0
                except rooms_relay.RelayError:
                    return False

            wait_for(self, extended, timeout=3.0)
        finally:
            host.stop()
        host.stop()
        self.assertTrue(host._heartbeat_thread is None
                        or not host._heartbeat_thread.is_alive())
        alive = [thread.name for thread in threading.enumerate()
                 if thread.name == "match-heartbeat-%s" % host.code]
        self.assertEqual(alive, [])
        with self.assertRaises(rooms_relay.UnknownRoom):
            rooms_relay.lookup_match(service2.base_url, host.code)
        status, _headers, _error = http_request(
            service2, "GET", "/rooms/" + host.code)
        self.assertEqual(status, 404)

        host_room = rooms_relay.HostRoom(
            service2.base_url, game_host="127.0.0.1", game_port=7801,
            max_joiners=2)
        host_room.start()
        try:
            self.assertEqual(host_room.room["max_joiners"], 2)
            self.assertEqual(host_room.room["game"]["port"], 7801)
        finally:
            host_room.stop()
        default_room = rooms_relay.HostRoom(
            service2.base_url, game_host="127.0.0.1", game_port=7802)
        default_room.start()
        try:
            self.assertEqual(default_room.room["max_joiners"], 4)
        finally:
            default_room.stop()
        alive = [thread.name for thread in threading.enumerate()
                 if thread.name.startswith("room-heartbeat-")]
        self.assertEqual(alive, [])


class HostServicesTest(unittest.TestCase):
    def test_host_no_game_starts_mock_audience_prints_and_cleans_state(self):
        with tempfile.TemporaryDirectory() as tmp:
            config_path = os.path.join(tmp, "config", "launcher.json")
            calls = []
            service_calls = []
            audience_calls = []
            captured = {}

            class FakeService:
                def __init__(self, **kwargs):
                    self.kwargs = kwargs
                    self.pid = 424242
                    self.identity = {"platform": "posix", "started": "s",
                                     "command": "mock"}
                    self.process = None
                    self.stopped = 0

                def stop(self, timeout=5.0):
                    self.stopped += 1
                    calls.append("service-stop")

            class FakeAudience:
                def __init__(self, **kwargs):
                    self.kwargs = kwargs
                    self.url = "http://127.0.0.1:8100/"
                    self.started = 0
                    self.stopped = 0

                def start(self):
                    self.started += 1
                    calls.append("audience-start")

                def stop(self):
                    self.stopped += 1
                    calls.append("audience-stop")

            service_holder = {}
            audience_holder = {}

            def service_factory(**kwargs):
                service_calls.append(kwargs)
                obj = FakeService(**kwargs)
                service_holder["obj"] = obj
                return obj

            def audience_factory(**kwargs):
                audience_calls.append(kwargs)
                obj = FakeAudience(**kwargs)
                audience_holder["obj"] = obj
                return obj

            def wait_fn():
                captured["state"] = launcher.read_session_state(config_path)
                calls.append("wait")

            def bad_prepare(*args, **kwargs):
                raise AssertionError("prepare must not be called")

            def bad_popen(*args, **kwargs):
                raise AssertionError("game must not be spawned")

            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                result = launcher.run_host(
                    config_path, None, {}, no_game=True, audience=True,
                    audience_channel="local", prepare_fn=bad_prepare,
                    service_factory=service_factory, popen=bad_popen,
                    audience_factory=audience_factory, wait_fn=wait_fn)
            self.assertEqual(result, 0)
            self.assertEqual(len(service_calls), 1)
            svc = service_calls[0]
            logs_dir = os.path.join(os.path.dirname(config_path), "logs")
            self.assertEqual(svc["host"], "127.0.0.1")
            self.assertEqual(svc["port"], 8096)
            self.assertEqual(svc["base_url"], "http://127.0.0.1:8096")
            self.assertEqual(svc["game_host"], "127.0.0.1")
            self.assertEqual(svc["game_port"], 7777)
            self.assertEqual(svc["bind"], "0.0.0.0")
            self.assertEqual(svc["ready_timeout"], 10.0)
            self.assertEqual(svc["log_path"],
                             os.path.join(logs_dir, "mock_appserver.log"))
            self.assertEqual(len(audience_calls), 1)
            self.assertEqual(audience_calls[0]["mock_url"],
                             "http://127.0.0.1:8096")
            state = captured["state"]
            self.assertEqual(state["role"], "host-services")
            self.assertNotIn("game", state)
            self.assertTrue(state["owner"])
            self.assertEqual(state["base_url"], "http://127.0.0.1:8096")
            self.assertEqual(state["game_host"], "127.0.0.1")
            self.assertEqual(state["game_port"], 7777)
            self.assertEqual(state["service"]["pid"], 424242)
            self.assertEqual(state["service"]["port"], 8096)
            output = out.getvalue()
            self.assertIn("services host: no game process", output)
            self.assertIn("mock service: http://127.0.0.1:8096", output)
            self.assertIn("audience: http://127.0.0.1:8100/", output)
            self.assertNotIn("hosting at", output)
            self.assertNotIn("join address", output)
            self.assertNotIn("join --host", output)
            self.assertEqual(service_holder["obj"].stopped, 1)
            self.assertEqual(audience_holder["obj"].started, 1)
            self.assertEqual(audience_holder["obj"].stopped, 1)
            self.assertEqual(calls, ["audience-start", "wait",
                                     "audience-stop", "service-stop"])
            self.assertFalse(os.path.exists(
                os.path.join(os.path.dirname(config_path), "session.json")))

    def test_host_no_game_keyboard_interrupt_cleans_up_and_propagates(self):
        with tempfile.TemporaryDirectory() as tmp:
            config_path = os.path.join(tmp, "config", "launcher.json")
            calls = []
            captured = {}

            class FakeService:
                def __init__(self, **kwargs):
                    self.pid = 424242
                    self.identity = {"platform": "posix", "started": "s",
                                     "command": "mock"}
                    self.process = None

                def stop(self, timeout=5.0):
                    calls.append("service-stop")

            class FakeAudience:
                def __init__(self, **kwargs):
                    self.url = "http://127.0.0.1:8100/"

                def start(self):
                    calls.append("audience-start")

                def stop(self):
                    calls.append("audience-stop")

            class FakeMatch:
                def __init__(self, **kwargs):
                    captured["room_kwargs"] = kwargs
                    self.service_url = kwargs["service_url"]
                    self.code = "ABC234"
                    self.relay_host = "10.0.0.9"
                    self.relay_port = 7788
                    self.match_id = "mt7"
                    self.match_port = 7907

                def start(self):
                    calls.append("room-start")

                def stop(self):
                    calls.append("room-stop")

            def wait_fn():
                captured["state"] = launcher.read_session_state(config_path)
                raise KeyboardInterrupt()

            def bad_prepare(*args, **kwargs):
                raise AssertionError("prepare must not be called")

            def bad_popen(*args, **kwargs):
                raise AssertionError("game must not be spawned")

            def service_factory(**kwargs):
                calls.append("service-start")
                return FakeService(**kwargs)

            def audience_factory(**kwargs):
                return FakeAudience(**kwargs)

            with contextlib.redirect_stdout(io.StringIO()):
                with self.assertRaises(KeyboardInterrupt):
                    launcher.run_host(
                        config_path, None, {}, no_game=True, audience=True,
                        audience_channel="local",
                        room_service="http://127.0.0.1:8098",
                        room_factory=lambda **kw: FakeMatch(**kw),
                        prepare_fn=bad_prepare,
                        service_factory=service_factory, popen=bad_popen,
                        audience_factory=audience_factory, wait_fn=wait_fn)
            self.assertIn("room-start", calls)
            self.assertIn("room-stop", calls)
            self.assertIn("audience-stop", calls)
            self.assertIn("service-stop", calls)
            self.assertEqual(captured["room_kwargs"]["game_port"], None)
            self.assertEqual(captured["room_kwargs"]["game_host"],
                             "127.0.0.1")
            state = captured["state"]
            self.assertEqual(state["role"], "host-services")
            self.assertEqual(state["game_port"], 7907)
            self.assertNotIn("game", state)
            self.assertFalse(os.path.exists(
                os.path.join(os.path.dirname(config_path), "session.json")))

    def test_host_no_game_match_room_registers_prints_and_releases(self):
        with tempfile.TemporaryDirectory() as tmp:
            def bad_prepare(*args, **kwargs):
                raise AssertionError("prepare must not be called")

            def bad_popen(*args, **kwargs):
                raise AssertionError("game must not be spawned")

            cfgp = os.path.join(tmp, "cli", "launcher.json")
            os.makedirs(os.path.dirname(cfgp))
            with open(cfgp, "w", encoding="utf-8") as handle:
                json.dump({"game_port": 7777,
                           "room_service_url": "http://127.0.0.1:8098"},
                          handle)
            captured = {}

            def fake_run_host(*args, **kwargs):
                captured["args"] = args
                captured["kwargs"] = kwargs
                return 0

            with mock.patch.object(launcher, "run_host", fake_run_host):
                result = launcher.main(["host", "--no-game", "--config", cfgp])
            self.assertEqual(result, 0)
            self.assertIsNone(captured["kwargs"]["game_port"])
            self.assertIs(captured["kwargs"]["no_game"], True)
            self.assertIsNone(captured["args"][1])
            self.assertEqual(captured["args"][2]["game_port"], 7777)
            self.assertEqual(captured["args"][2]["room_service_url"],
                             "http://127.0.0.1:8098")
            captured.clear()
            with mock.patch.object(launcher, "run_host", fake_run_host):
                result = launcher.main(
                    ["host", "--no-game", "--config", cfgp, "--game-port",
                     "7902", "--max-joiners", "4"])
            self.assertEqual(result, 0)
            self.assertEqual(captured["kwargs"]["game_port"], 7902)
            self.assertEqual(captured["kwargs"]["max_joiners"], 4)
            self.assertIs(captured["kwargs"]["no_game"], True)

            service = start_service(self, match_port_min=7900,
                                    match_port_max=7901)
            port = free_loopback_port()
            base_url = "http://127.0.0.1:%d" % port
            cfgp2 = os.path.join(tmp, "run", "launcher.json")
            os.makedirs(os.path.dirname(cfgp2))
            with open(cfgp2, "w", encoding="utf-8") as handle:
                json.dump({"service_host": "127.0.0.1",
                           "service_port": port,
                           "game_host": "127.0.0.1",
                           "game_port": 7777,
                           "room_service_url": service.base_url}, handle)
            config = launcher.load_config(cfgp2)
            self.assertEqual(config["game_port"], 7777)
            service_runs = []
            service_objs = []
            states = []
            room_calls = []
            created_rooms = []
            live = []

            class FakeService:
                def __init__(self, **kwargs):
                    self.kwargs = kwargs
                    self.pid = 424242
                    self.identity = {"platform": "posix", "started": "s",
                                     "command": "mock"}
                    self.process = None
                    self.stopped = 0

                def stop(self, timeout=5.0):
                    self.stopped += 1

            def service_factory(**kwargs):
                service_runs.append(kwargs)
                obj = FakeService(**kwargs)
                service_objs.append(obj)
                return obj

            def room_factory(**kwargs):
                room_calls.append(kwargs)
                room = rooms_relay.HostMatch(**kwargs)
                created_rooms.append(room)
                return room

            def wait_fn():
                states.append(launcher.read_session_state(cfgp2))
                live_code = created_rooms[0].code
                s1, _h1, r1 = http_request(
                    service, "GET", "/rooms/" + live_code)
                s2, _h2, m1 = http_request(
                    service, "GET", "/rooms/%s/match" % live_code)
                live.append((s1, r1, s2, m1))

            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                result = launcher.run_host(
                    cfgp2, None, config, no_game=True,
                    room_service=service.base_url, max_joiners=4,
                    service_factory=service_factory, room_factory=room_factory,
                    wait_fn=wait_fn, audience=False, prepare_fn=bad_prepare,
                    popen=bad_popen)
            self.assertEqual(result, 0)
            self.assertEqual(len(service_runs), 1)
            svc = service_runs[0]
            allocated = svc["game_port"]
            self.assertIn(allocated, (7900, 7901))
            self.assertNotEqual(allocated, 7777)
            self.assertEqual(svc["game_host"], "127.0.0.1")
            self.assertEqual(svc["port"], port)
            self.assertEqual(svc["base_url"], base_url)
            self.assertEqual(len(room_calls), 1)
            self.assertIsNone(room_calls[0]["game_port"])
            self.assertEqual(room_calls[0]["game_host"], "127.0.0.1")
            self.assertEqual(room_calls[0]["service_url"], service.base_url)
            self.assertEqual(room_calls[0]["max_joiners"], 4)
            self.assertEqual(len(created_rooms), 1)
            room = created_rooms[0]
            self.assertEqual(room.match_port, allocated)
            self.assertEqual(len(states), 1)
            state = states[0]
            self.assertEqual(state["role"], "host-services")
            self.assertNotIn("game", state)
            self.assertEqual(state["game_port"], allocated)
            self.assertEqual(state["service"]["port"], port)
            self.assertEqual(state["base_url"], base_url)
            output = out.getvalue()
            self.assertIn("room code: %s" % room.code, output)
            self.assertIn("relay: %s:%d" % (room.relay_host, room.relay_port),
                          output)
            self.assertIn("match: mt1 port %d" % allocated, output)
            self.assertIn("join from another client: python3 tools/launcher.py "
                          "join --room %s --room-service %s"
                          % (room.code, service.base_url), output)
            self.assertIn("services host: no game process", output)
            self.assertIn("mock service: %s" % base_url, output)
            self.assertNotIn("hosting at", output)
            self.assertNotIn("join address", output)
            self.assertNotIn("join --host", output)
            self.assertEqual(service_objs[0].stopped, 1)
            self.assertEqual((live[0][0], live[0][2]), (200, 200))
            self.assertEqual(live[0][1]["game"]["port"], allocated)
            self.assertEqual(live[0][3]["instance"]["port"], allocated)
            code = room.code
            status, _headers, _error = http_request(
                service, "GET", "/rooms/" + code)
            self.assertEqual(status, 404)
            status, _headers, _error = http_request(
                service, "GET", "/rooms/%s/match" % code)
            self.assertEqual(status, 404)
            self.assertFalse(os.path.exists(
                os.path.join(os.path.dirname(cfgp2), "session.json")))
            bridges = [thread.name for thread in threading.enumerate()
                       if thread.name.startswith(("room-bridge-",
                                                  "match-heartbeat-"))]
            self.assertEqual(bridges, [])

            service_runs.clear()
            service_objs.clear()
            states.clear()
            room_calls.clear()
            created_rooms.clear()
            live.clear()
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                result = launcher.run_host(
                    cfgp2, None, config, no_game=True,
                    room_service=service.base_url, game_port=7901,
                    max_joiners=4, service_factory=service_factory,
                    room_factory=room_factory, wait_fn=wait_fn,
                    audience=False, prepare_fn=bad_prepare, popen=bad_popen)
            self.assertEqual(result, 0)
            self.assertEqual(len(service_runs), 1)
            self.assertEqual(service_runs[0]["game_port"], 7901)
            self.assertEqual(service_runs[0]["game_host"], "127.0.0.1")
            self.assertEqual(len(room_calls), 1)
            self.assertEqual(room_calls[0]["game_port"], 7901)
            self.assertEqual(room_calls[0]["max_joiners"], 4)
            self.assertEqual(len(created_rooms), 1)
            self.assertEqual(created_rooms[0].match_port, 7901)
            self.assertEqual(states[0]["game_port"], 7901)
            self.assertEqual(states[0]["role"], "host-services")
            self.assertNotIn("game", states[0])
            self.assertIn("match: mt2 port 7901", out.getvalue())
            self.assertEqual((live[0][0], live[0][2]), (200, 200))
            self.assertEqual(live[0][1]["game"]["port"], 7901)
            self.assertEqual(live[0][3]["instance"]["port"], 7901)
            self.assertEqual(live[0][3]["id"], "mt2")
            code2 = created_rooms[0].code
            self.assertEqual(service_objs[0].stopped, 1)
            status, _headers, _error = http_request(
                service, "GET", "/rooms/" + code2)
            self.assertEqual(status, 404)
            status, _headers, _error = http_request(
                service, "GET", "/rooms/%s/match" % code2)
            self.assertEqual(status, 404)
            self.assertFalse(os.path.exists(
                os.path.join(os.path.dirname(cfgp2), "session.json")))

            side_calls = []

            def spy_service(**kwargs):
                side_calls.append(("service", kwargs))
                raise AssertionError("service must not start")

            def spy_room(**kwargs):
                side_calls.append(("room", kwargs))
                raise AssertionError("room must not be created")

            for bad in (0, 17, True):
                with self.assertRaises(launcher.LauncherError) as caught:
                    launcher.run_host(
                        cfgp2, None, config, no_game=True,
                        room_service=service.base_url, max_joiners=bad,
                        service_factory=spy_service, room_factory=spy_room,
                        audience=False, prepare_fn=bad_prepare,
                        popen=bad_popen)
                self.assertIn("max-joiners", str(caught.exception))
                self.assertEqual(side_calls, [])
            with self.assertRaises(launcher.LauncherError) as caught:
                launcher.run_host(
                    cfgp2, None, {"service_host": "127.0.0.1",
                                  "service_port": port},
                    no_game=True, max_joiners=4,
                    service_factory=spy_service, room_factory=spy_room,
                    audience=False, prepare_fn=bad_prepare, popen=bad_popen)
            self.assertIn("--max-joiners requires a room service",
                          str(caught.exception))
            self.assertEqual(side_calls, [])
            with self.assertRaises(launcher.LauncherError) as caught:
                launcher.run_host(
                    cfgp2, None, {"service_host": "127.0.0.1",
                                  "service_port": port,
                                  "room_service_url":
                                      "http://127.0.0.1:1"},
                    no_game=True, service_factory=spy_service,
                    audience=False, prepare_fn=bad_prepare, popen=bad_popen)
            self.assertIn("cannot create match", str(caught.exception))
            self.assertEqual(side_calls, [])
            self.assertFalse(os.path.exists(
                os.path.join(os.path.dirname(cfgp2), "session.json")))

            def boom_service(**kwargs):
                side_calls.append(("service", kwargs))
                raise launcher.LauncherError("mock boom")

            side_calls.clear()
            created_rooms.clear()
            room_calls.clear()
            with self.assertRaises(launcher.LauncherError):
                launcher.run_host(
                    cfgp2, None, config, no_game=True,
                    room_service=service.base_url,
                    service_factory=boom_service, room_factory=room_factory,
                    audience=False, prepare_fn=bad_prepare, popen=bad_popen)
            self.assertEqual(len(created_rooms), 1)
            boom_code = created_rooms[0].code
            status, _headers, _error = http_request(
                service, "GET", "/rooms/" + boom_code)
            self.assertEqual(status, 404)
            status, _headers, _error = http_request(
                service, "GET", "/rooms/%s/match" % boom_code)
            self.assertEqual(status, 404)
            self.assertEqual(len(side_calls), 1)
            self.assertFalse(os.path.exists(
                os.path.join(os.path.dirname(cfgp2), "session.json")))

    def test_host_no_game_real_mock_lifecycle_and_stop_cleans_session(self):
        with tempfile.TemporaryDirectory() as tmp:
            config_path = os.path.join(tmp, "config", "launcher.json")
            port = free_loopback_port()
            base_url = "http://127.0.0.1:%d" % port
            result = {}

            def runner():
                try:
                    result["rc"] = launcher.run_host(
                        config_path, None,
                        {"service_host": "127.0.0.1", "service_port": port},
                        no_game=True)
                except BaseException as exc:  # pragma: no cover - failure detail
                    result["exc"] = exc

            thread = threading.Thread(target=runner, daemon=True)
            thread.start()
            try:
                def ready():
                    state = launcher.read_session_state(config_path)
                    return (state is not None
                            and launcher.service_health(base_url))

                wait_for(self, ready, timeout=10.0)
                state = launcher.read_session_state(config_path)
                self.assertEqual(state["role"], "host-services")
                self.assertNotIn("game", state)
                self.assertEqual(state["base_url"], base_url)
                self.assertEqual(state["service"]["port"], port)
                self.assertIsInstance(state["service"]["pid"], int)
                self.assertTrue(launcher.service_health(base_url))
                stop = launcher.stop_session(config_path)
                self.assertTrue(stop["ok"], stop)
                self.assertEqual([item["role"] for item in stop["stopped"]],
                                 ["service"])
                thread.join(10.0)
                self.assertFalse(thread.is_alive(),
                                 "no-game supervisor did not exit after stop")
                self.assertEqual(result.get("rc"), 0, result)
                self.assertNotIn("exc", result)
                self.assertIsNone(launcher.read_session_state(config_path))

                def closed():
                    try:
                        with socket.create_connection(
                                ("127.0.0.1", port), timeout=0.2):
                            return False
                    except OSError:
                        return True

                wait_for(self, closed, timeout=5.0)
            finally:
                if thread.is_alive():
                    with contextlib.suppress(Exception):
                        launcher.stop_session(config_path)
                    thread.join(5.0)

    def test_host_no_game_cli_help_and_skips_game_install_requirement(self):
        parser = launcher.build_parser()
        args = parser.parse_args(["host", "--no-game"])
        self.assertIs(args.no_game, True)
        self.assertIsNone(args.max_joiners)
        args = parser.parse_args(["host", "--no-game", "--max-joiners", "4"])
        self.assertEqual(args.max_joiners, 4)
        parser_out = io.StringIO()
        with contextlib.redirect_stdout(parser_out):
            help_result = launcher.main(["host", "--help"])
        self.assertEqual(help_result, 0)
        self.assertIn("--no-game", parser_out.getvalue())
        self.assertIn("--max-joiners", parser_out.getvalue())
        with tempfile.TemporaryDirectory() as tmp:
            config_path = os.path.join(tmp, "launcher.json")
            out = io.StringIO()
            err = io.StringIO()
            with contextlib.redirect_stdout(out), \
                    contextlib.redirect_stderr(err):
                result = launcher.main([
                    "host", "--no-game", "--service-host", "0.0.0.0",
                    "--config", config_path])
            self.assertEqual(result, 1)
            self.assertIn("error:", err.getvalue())
            self.assertIn("service host", err.getvalue())
            self.assertNotIn("install not found", err.getvalue().lower())
            self.assertNotIn("Streamline install not found",
                             err.getvalue())


if __name__ == "__main__":
    unittest.main()
