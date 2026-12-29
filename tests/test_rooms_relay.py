#!/usr/bin/env python3
"""Offline loopback tests for tools/rooms_relay.py.

No game and no external network: the HTTP service and the UDP relay run on
ephemeral loopback ports, and every room, joiner and game endpoint is a local
socket the test owns. Datagrams are polled with bounded timeouts instead of
fixed sleeps.
"""
import contextlib
import http.client
import io
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest

TESTS_DIR = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(TESTS_DIR)
TOOLS = os.path.join(ROOT, "tools")
if TOOLS not in sys.path:
    sys.path.insert(0, TOOLS)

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


def assert_quiet(testcase, sock, window=0.3):
    sock.settimeout(window)
    with testcase.assertRaises(socket.timeout):
        sock.recvfrom(65535)


def wait_for(testcase, predicate, timeout=2.0, interval=0.02):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        value = predicate()
        if value:
            return value
        time.sleep(interval)
    testcase.fail("condition not met within %.1fs" % timeout)


class RoomModelTest(unittest.TestCase):
    def test_codes_are_six_unambiguous_chars_and_normalised(self):
        clock = FakeClock()
        rooms = rooms_relay.Rooms(clock=clock)
        codes = set()
        for _ in range(20):
            room = rooms.create()
            self.assertEqual(len(room.code), rooms_relay.CODE_LEN)
            self.assertTrue(all(ch in rooms_relay.CODE_ALPHABET
                                for ch in room.code), room.code)
            self.assertNotIn(room.code, codes)
            codes.add(room.code)
        self.assertEqual(len(room.token), 32)
        self.assertTrue(all(ch in "0123456789abcdef" for ch in room.token))
        self.assertEqual(rooms_relay.normalize_code(" ABC234 "), "ABC234")
        self.assertEqual(rooms_relay.normalize_code("abc-234"), "ABC234")
        self.assertEqual(rooms_relay.normalize_code("abc 234"), "ABC234")
        for bad in ("", "ABC23", "ABC2345", "ABC10O", "ABC23-", None, 123456):
            with self.assertRaises(rooms_relay.RelayError):
                rooms_relay.normalize_code(bad)

    def test_create_lookup_heartbeat_delete_roundtrip(self):
        rooms = rooms_relay.Rooms(clock=FakeClock())
        room = rooms.create(game_host="127.0.0.1", game_port=7801, ttl=30.0)
        self.assertIs(rooms.get(room.code), room)
        self.assertEqual(room.game_host, "127.0.0.1")
        self.assertEqual(room.game_port, 7801)
        self.assertEqual(room.ttl, 30.0)
        self.assertEqual(room.max_joiners, rooms_relay.DEFAULT_MAX_JOINERS)
        heartbeated = rooms.heartbeat(room.code, room.token)
        self.assertIs(heartbeated, room)
        self.assertIs(rooms.delete(room.code, room.token), room)
        self.assertTrue(room.expired)
        with self.assertRaises(rooms_relay.UnknownRoom):
            rooms.get(room.code)
        with self.assertRaises(rooms_relay.UnknownRoom):
            rooms.heartbeat(room.code, room.token)
        with self.assertRaises(rooms_relay.UnknownRoom):
            rooms.delete(room.code, room.token)

    def test_ttl_expiry_lazy_and_by_sweep(self):
        clock = FakeClock()
        rooms = rooms_relay.Rooms(clock=clock)
        first = rooms.create(ttl=10.0)
        second = rooms.create(ttl=30.0)
        clock.advance(15.0)
        with self.assertRaises(rooms_relay.UnknownRoom):
            rooms.get(first.code)
        self.assertTrue(first.expired)
        self.assertEqual(rooms.sweep(), [])
        self.assertEqual(len(rooms), 1)
        clock.advance(16.0)
        self.assertEqual([room.code for room in rooms.sweep()], [second.code])
        self.assertTrue(second.expired)
        self.assertEqual(rooms.sweep(), [])
        self.assertEqual(len(rooms), 0)

    def test_bad_token_and_unknown_code_raise_typed_errors(self):
        rooms = rooms_relay.Rooms(clock=FakeClock())
        room = rooms.create()
        with self.assertRaises(rooms_relay.UnknownRoom):
            rooms.get("ABC234")
        with self.assertRaises(rooms_relay.RelayError):
            rooms.get("not-a-code")
        wrong = "0" * 32
        with self.assertRaises(rooms_relay.BadToken):
            rooms.heartbeat(room.code, wrong)
        with self.assertRaises(rooms_relay.BadToken):
            rooms.delete(room.code, wrong)
        with self.assertRaises(rooms_relay.BadToken):
            rooms.heartbeat(room.code, None)
        self.assertIs(rooms.get(room.code), room)
        self.assertFalse(room.expired)

    def test_heartbeat_refreshes_expiry(self):
        clock = FakeClock()
        rooms = rooms_relay.Rooms(clock=clock)
        room = rooms.create(ttl=10.0)
        clock.advance(8.0)
        rooms.heartbeat(room.code, room.token)
        clock.advance(8.0)
        self.assertIs(rooms.get(room.code), room)
        clock.advance(3.0)
        with self.assertRaises(rooms_relay.UnknownRoom):
            rooms.get(room.code)

    def test_code_collision_retries(self):
        clock = FakeClock()
        codes = iter(["ABC234", "ABC234", "DEF567"])
        rooms = rooms_relay.Rooms(clock=clock, code_factory=lambda: next(codes))
        first = rooms.create()
        second = rooms.create()
        self.assertEqual(first.code, "ABC234")
        self.assertEqual(second.code, "DEF567")
        stuck = rooms_relay.Rooms(clock=clock, code_factory=lambda: "ABC234")
        stuck.create()
        with self.assertRaises(rooms_relay.RelayError):
            stuck.create()

    def test_joiner_table_is_bounded(self):
        rooms = rooms_relay.Rooms(clock=FakeClock(), max_joiners=3)
        room = rooms.create()
        evicted = []
        for index in range(5):
            evicted.extend(room.note_joiner(("127.0.0.1", 5000 + index)))
        self.assertEqual(evicted, [("127.0.0.1", 5000), ("127.0.0.1", 5001)])
        self.assertEqual(list(room.joiners),
                         [("127.0.0.1", 5002), ("127.0.0.1", 5003),
                          ("127.0.0.1", 5004)])
        self.assertEqual(room.note_joiner(("127.0.0.1", 5002)), [])
        self.assertEqual(list(room.joiners),
                         [("127.0.0.1", 5003), ("127.0.0.1", 5004),
                          ("127.0.0.1", 5002)])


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


class HttpServiceTest(unittest.TestCase):
    def test_health_create_and_lookup_shapes(self):
        service = start_service(self)
        status, _headers, health = http_request(service, "GET", "/")
        self.assertEqual(status, 200)
        self.assertEqual(health, {"ok": True, "rooms": 0})
        status, _headers, created = http_request(
            service, "POST", "/rooms",
            {"game_host": "127.0.0.1", "game_port": 7801, "ttl": 30.0})
        self.assertEqual(status, 201)
        self.assertEqual(set(created), {"code", "token", "ttl", "heartbeat", "relay",
                                        "game", "max_joiners"})
        self.assertEqual(len(created["code"]), rooms_relay.CODE_LEN)
        self.assertEqual(len(created["token"]), 32)
        self.assertEqual(created["ttl"], 30.0)
        self.assertEqual(created["heartbeat"], 10.0)
        self.assertEqual(created["game"], {"host": "127.0.0.1", "port": 7801})
        self.assertEqual(created["max_joiners"], rooms_relay.DEFAULT_MAX_JOINERS)
        self.assertEqual(created["relay"]["host"], "127.0.0.1")
        self.assertIsInstance(created["relay"]["port"], int)
        self.assertGreater(created["relay"]["port"], 0)
        status, _headers, lookup = http_request(
            service, "GET", "/rooms/" + created["code"])
        self.assertEqual(status, 200)
        self.assertEqual(set(lookup), {"code", "ttl", "expires_in", "players",
                                       "max_joiners", "relay", "game"})
        self.assertNotIn("token", lookup)
        self.assertEqual(lookup["code"], created["code"])
        self.assertEqual(lookup["relay"], created["relay"])
        self.assertEqual(lookup["players"], 0)
        self.assertGreater(lookup["expires_in"], 0)
        self.assertLessEqual(lookup["expires_in"], 30.0)
        status, _headers, health = http_request(service, "GET", "/")
        self.assertEqual((status, health["rooms"]), (200, 1))
        status, _headers, defaults = http_request(service, "POST", "/rooms", {})
        self.assertEqual(status, 201)
        self.assertEqual(defaults["game"],
                         {"host": "127.0.0.1", "port": 7777})
        self.assertEqual(defaults["ttl"], rooms_relay.DEFAULT_TTL)

    def test_lookup_hides_token_and_rejects_bad_token(self):
        service = start_service(self)
        _status, _headers, created = http_request(service, "POST", "/rooms", {})
        code = created["code"]
        status, _headers, lookup = http_request(service, "GET", "/rooms/" + code)
        self.assertEqual(status, 200)
        self.assertNotIn("token", lookup)
        self.assertNotIn("token", json.dumps(lookup))
        wrong = "0" * 32
        status, _headers, error = http_request(
            service, "POST", "/rooms/%s/heartbeat" % code,
            headers={"X-Room-Token": wrong})
        self.assertEqual(status, 403)
        self.assertIn("token", error["error"])
        status, _headers, _error = http_request(
            service, "POST", "/rooms/%s/heartbeat" % code)
        self.assertEqual(status, 403)
        status, _headers, _error = http_request(
            service, "DELETE", "/rooms/" + code, headers={"X-Room-Token": wrong})
        self.assertEqual(status, 403)
        status, _headers, lookup = http_request(service, "GET", "/rooms/" + code)
        self.assertEqual(status, 200)

    def test_heartbeat_refreshes_and_delete_closes(self):
        clock = FakeClock()
        service = start_service(self, clock=clock)
        _status, _headers, created = http_request(
            service, "POST", "/rooms", {"ttl": 10.0})
        code, token = created["code"], created["token"]
        clock.advance(8.0)
        status, _headers, beaten = http_request(
            service, "POST", "/rooms/%s/heartbeat" % code,
            headers={"X-Room-Token": token})
        self.assertEqual(status, 200)
        self.assertEqual(beaten["code"], code)
        self.assertAlmostEqual(beaten["expires_in"], 10.0, places=3)
        clock.advance(9.0)
        status, _headers, lookup = http_request(service, "GET", "/rooms/" + code)
        self.assertEqual(status, 200)
        self.assertGreater(lookup["expires_in"], 0)
        clock.advance(2.0)
        status, _headers, error = http_request(service, "GET", "/rooms/" + code)
        self.assertEqual(status, 404)
        self.assertEqual(error, {"error": "unknown room"})
        _status, _headers, second = http_request(service, "POST", "/rooms", {})
        status, _headers, _body = http_request(
            service, "DELETE", "/rooms/" + second["code"],
            headers={"X-Room-Token": second["token"]})
        self.assertEqual(status, 204)
        status, _headers, _error = http_request(
            service, "GET", "/rooms/" + second["code"])
        self.assertEqual(status, 404)
        status, _headers, _error = http_request(
            service, "DELETE", "/rooms/" + second["code"],
            headers={"X-Room-Token": second["token"]})
        self.assertEqual(status, 404)

    def test_malformed_json_unknown_code_and_wrong_method(self):
        service = start_service(self)
        for body in ("{not json", "[]", "null", '"text"'):
            status, _headers, error = http_request(service, "POST", "/rooms", body)
            self.assertEqual(status, 400, body)
            self.assertIn("error", error)
        for body in ({"game_port": 0}, {"game_port": 70000},
                     {"game_port": True}, {"game_port": "7777"},
                     {"ttl": 0.1}, {"ttl": 4000}, {"ttl": "60"},
                     {"game_host": ""}, {"game_host": "a b"}, {"game_host": 7}):
            status, _headers, error = http_request(service, "POST", "/rooms", body)
            self.assertEqual(status, 400, body)
            self.assertIn("error", error)
        status, _headers, error = http_request(service, "GET", "/rooms/zzzz")
        self.assertEqual(status, 400)
        self.assertIn("error", error)
        status, _headers, error = http_request(service, "GET", "/rooms/ABC234")
        self.assertEqual(status, 404)
        self.assertEqual(error, {"error": "unknown room"})
        status, headers, error = http_request(service, "PUT", "/rooms")
        self.assertEqual(status, 405)
        self.assertIn("POST", headers.get("Allow", ""))
        self.assertEqual(error, {"error": "method not allowed"})
        _status, _headers, created = http_request(service, "POST", "/rooms", {})
        status, headers, _error = http_request(
            service, "PUT", "/rooms/" + created["code"])
        self.assertEqual(status, 405)
        self.assertEqual(headers.get("Allow"), "GET, DELETE")
        status, headers, _error = http_request(
            service, "GET", "/rooms/%s/heartbeat" % created["code"])
        self.assertEqual(status, 405)
        self.assertEqual(headers.get("Allow"), "POST")
        status, _headers, error = http_request(service, "GET", "/nope")
        self.assertEqual(status, 404)
        self.assertEqual(error, {"error": "not found"})

    def test_oversized_body_is_413(self):
        service = start_service(self)
        with socket.create_connection(("127.0.0.1", service.http_port),
                                      timeout=5) as sock:
            sock.sendall(b"POST /rooms HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                         b"Content-Length: 5000\r\n\r\n")
            raw = b""
            while True:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                raw += chunk
        self.assertIn(b" 413 ", raw.split(b"\r\n", 1)[0])
        self.assertIn(b"body too large", raw)

    def test_create_beyond_max_rooms_is_503(self):
        service = start_service(self, max_rooms=1)
        status, _headers, _created = http_request(service, "POST", "/rooms", {})
        self.assertEqual(status, 201)
        status, _headers, error = http_request(service, "POST", "/rooms", {})
        self.assertEqual(status, 503)
        self.assertEqual(error, {"error": "service full"})

    def test_advertise_host_comes_from_request_host(self):
        service = start_service(self)
        status, _headers, created = http_request(
            service, "POST", "/rooms", {},
            headers={"Host": "relay.example:8098"})
        self.assertEqual(status, 201)
        self.assertEqual(created["relay"]["host"], "relay.example")
        status, _headers, lookup = http_request(
            service, "GET", "/rooms/" + created["code"])
        self.assertEqual(status, 200)
        self.assertEqual(lookup["relay"]["host"], "relay.example")
        advertised = start_service(self, advertise="10.0.0.9")
        _status, _headers, created = http_request(advertised, "POST", "/rooms", {})
        self.assertEqual(created["relay"]["host"], "10.0.0.9")


class RelayUdpTest(unittest.TestCase):
    def _room(self, service, game_port, **fields):
        payload = {"game_host": "127.0.0.1", "game_port": game_port}
        payload.update(fields)
        status, _headers, created = http_request(service, "POST", "/rooms", payload)
        self.assertEqual(status, 201)
        return created

    def _relay(self, created):
        return (created["relay"]["host"], created["relay"]["port"])

    def _send_control(self, sock, relay, text):
        sock.sendto(rooms_relay.PREFIX + text.encode("ascii"), relay)

    def test_direct_mode_forwards_both_ways(self):
        service = start_service(self)
        game = udp_socket()
        self.addCleanup(game.close)
        joiner = udp_socket()
        self.addCleanup(joiner.close)
        created = self._room(service, game.getsockname()[1])
        relay = self._relay(created)
        joiner.sendto(b"hello", relay)
        data, source = recv_udp(game)
        self.assertEqual(data, b"hello")
        self.assertNotEqual(source, relay)
        game.sendto(b"world", source)
        data, _source = recv_udp(joiner)
        self.assertEqual(data, b"world")

    def test_boundaries_empty_small_large_both_ways(self):
        service = start_service(self)
        game = udp_socket()
        self.addCleanup(game.close)
        joiner = udp_socket()
        self.addCleanup(joiner.close)
        created = self._room(service, game.getsockname()[1])
        relay = self._relay(created)
        payloads = [b"", b"\x00", b"x", b"y" * 1400, b"z" * 9000]
        source = None
        for payload in payloads:
            joiner.sendto(payload, relay)
            data, source = recv_udp(game)
            self.assertEqual(data, payload)
            game.sendto(data, source)
            reply, _addr = recv_udp(joiner)
            self.assertEqual(reply, payload)
        self.assertIsNotNone(source)

    def test_direct_mode_two_joiners_are_distinct_toward_the_host(self):
        service = start_service(self)
        game = udp_socket()
        self.addCleanup(game.close)
        first = udp_socket()
        self.addCleanup(first.close)
        second = udp_socket()
        self.addCleanup(second.close)
        created = self._room(service, game.getsockname()[1])
        relay = self._relay(created)
        first.sendto(b"one", relay)
        second.sendto(b"two", relay)
        received = {}
        for _ in range(2):
            data, source = recv_udp(game)
            received[data] = source
        self.assertEqual(set(received), {b"one", b"two"})
        self.assertNotEqual(received[b"one"], received[b"two"])
        game.sendto(b"reply-one", received[b"one"])
        game.sendto(b"reply-two", received[b"two"])
        self.assertEqual(recv_udp(first)[0], b"reply-one")
        self.assertEqual(recv_udp(second)[0], b"reply-two")
        assert_quiet(self, first, 0.2)

    def test_joiner_cap_evicts_oldest_and_keeps_others(self):
        service = start_service(self, max_joiners=2)
        game = udp_socket()
        self.addCleanup(game.close)
        joiners = [udp_socket() for _ in range(3)]
        for sock in joiners:
            self.addCleanup(sock.close)
        created = self._room(service, game.getsockname()[1])
        relay = self._relay(created)
        sources = {}
        for index, sock in enumerate(joiners):
            sock.sendto(b"j%d" % index, relay)
            data, source = recv_udp(game)
            sources[data] = source
        self.assertEqual(len(set(sources.values())), 3)
        status, _headers, lookup = http_request(
            service, "GET", "/rooms/" + created["code"])
        self.assertEqual((status, lookup["players"]), (200, 2))
        game.sendto(b"to-second", sources[b"j1"])
        game.sendto(b"to-third", sources[b"j2"])
        self.assertEqual(recv_udp(joiners[1])[0], b"to-second")
        self.assertEqual(recv_udp(joiners[2])[0], b"to-third")
        game.sendto(b"to-evicted", sources[b"j0"])
        assert_quiet(self, joiners[0], 0.3)

    def test_expired_room_endpoint_is_silent_and_service_survives(self):
        service = start_service(self)
        game = udp_socket()
        self.addCleanup(game.close)
        joiner = udp_socket()
        self.addCleanup(joiner.close)
        created = self._room(service, game.getsockname()[1], ttl=0.5)
        relay = self._relay(created)
        joiner.sendto(b"before", relay)
        self.assertEqual(recv_udp(game)[0], b"before")

        def gone():
            status, _headers, _body = http_request(
                service, "GET", "/rooms/" + created["code"])
            return status == 404

        wait_for(self, gone, timeout=3.0)
        joiner.sendto(b"after", relay)
        assert_quiet(self, game, 0.4)
        status, _headers, health = http_request(service, "GET", "/")
        self.assertEqual(status, 200)
        self.assertEqual(health["rooms"], 0)
        replacement = self._room(service, game.getsockname()[1])
        self.assertNotEqual(replacement["code"], created["code"])
        joiner.sendto(b"new-room", self._relay(replacement))
        self.assertEqual(recv_udp(game)[0], b"new-room")

    def test_host_rebinding_from_new_control_address(self):
        service = start_service(self)
        game = udp_socket()
        self.addCleanup(game.close)
        joiner = udp_socket()
        self.addCleanup(joiner.close)
        first_control = udp_socket()
        self.addCleanup(first_control.close)
        second_control = udp_socket()
        self.addCleanup(second_control.close)
        created = self._room(service, game.getsockname()[1])
        relay = self._relay(created)
        token = created["token"]
        joiner.sendto(b"early", relay)
        self.assertEqual(recv_udp(game)[0], b"early")
        self._send_control(first_control, relay, "H " + token)
        self.assertTrue(recv_udp(first_control)[0].startswith(
            rooms_relay.PREFIX + b"OK"))
        self._send_control(second_control, relay, "H " + token)
        self.assertTrue(recv_udp(second_control)[0].startswith(
            rooms_relay.PREFIX + b"OK"))
        joiner.sendto(b"hello", relay)
        notice, _addr = recv_udp(second_control)
        self.assertEqual(
            notice, rooms_relay.PREFIX + b"N 127.0.0.1:" +
            ("%d" % joiner.getsockname()[1]).encode("ascii"))
        assert_quiet(self, first_control, 0.2)
        joiner.sendto(b"again", relay)
        repeated, _addr = recv_udp(second_control)
        self.assertEqual(repeated, notice)

    def test_flow_rebinds_from_new_source_without_becoming_a_joiner(self):
        service = start_service(self)
        game = udp_socket()
        self.addCleanup(game.close)
        joiner = udp_socket()
        self.addCleanup(joiner.close)
        control = udp_socket()
        self.addCleanup(control.close)
        first = udp_socket()
        self.addCleanup(first.close)
        second = udp_socket()
        self.addCleanup(second.close)
        created = self._room(service, game.getsockname()[1])
        relay = self._relay(created)
        token = created["token"]
        self._send_control(control, relay, "H " + token)
        recv_udp(control)
        joiner.sendto(b"first", relay)
        recv_udp(control)
        peer = "127.0.0.1:%d" % joiner.getsockname()[1]
        self._send_control(first, relay, "F %s %s" % (token, peer))
        self.assertEqual(recv_udp(first)[0], rooms_relay.PREFIX + b"OK")
        self.assertEqual(recv_udp(first)[0], b"first")
        self._send_control(second, relay, "F %s %s" % (token, peer))
        self.assertEqual(recv_udp(second)[0], rooms_relay.PREFIX + b"OK")
        first.sendto(b"stale", relay)
        assert_quiet(self, joiner, 0.3)
        second.sendto(b"fresh", relay)
        self.assertEqual(recv_udp(joiner)[0], b"fresh")
        status, _headers, lookup = http_request(
            service, "GET", "/rooms/" + created["code"])
        self.assertEqual((status, lookup["players"]), (200, 1))

    def test_flow_registration_requires_known_joiner_and_token(self):
        service = start_service(self)
        game = udp_socket()
        self.addCleanup(game.close)
        joiner = udp_socket()
        self.addCleanup(joiner.close)
        control = udp_socket()
        self.addCleanup(control.close)
        flow = udp_socket()
        self.addCleanup(flow.close)
        unknown = udp_socket()
        self.addCleanup(unknown.close)
        created = self._room(service, game.getsockname()[1])
        relay = self._relay(created)
        token = created["token"]
        self._send_control(control, relay, "H " + token)
        recv_udp(control)
        joiner.sendto(b"waiting", relay)
        recv_udp(control)
        peer = "127.0.0.1:%d" % joiner.getsockname()[1]
        self._send_control(flow, relay, "F %s %s" % ("0" * 32, peer))
        assert_quiet(self, flow, 0.3)
        self._send_control(flow, relay, "F %s 127.0.0.1:%d"
                           % (token, unknown.getsockname()[1]))
        assert_quiet(self, flow, 0.3)
        self._send_control(flow, relay, "F %s %s" % (token, peer))
        self.assertEqual(recv_udp(flow)[0], rooms_relay.PREFIX + b"OK")
        self.assertEqual(recv_udp(flow)[0], b"waiting")
        joiner.sendto(b"live", relay)
        self.assertEqual(recv_udp(flow)[0], b"live")

    def test_pending_deque_flushes_in_order(self):
        service = start_service(self)
        game = udp_socket()
        self.addCleanup(game.close)
        joiner = udp_socket()
        self.addCleanup(joiner.close)
        control = udp_socket()
        self.addCleanup(control.close)
        flow = udp_socket()
        self.addCleanup(flow.close)
        created = self._room(service, game.getsockname()[1])
        relay = self._relay(created)
        token = created["token"]
        self._send_control(control, relay, "H " + token)
        recv_udp(control)
        for index in range(10):
            joiner.sendto(b"p%d" % index, relay)
        time.sleep(0.2)
        peer = "127.0.0.1:%d" % joiner.getsockname()[1]
        self._send_control(flow, relay, "F %s %s" % (token, peer))
        self.assertEqual(recv_udp(flow)[0], rooms_relay.PREFIX + b"OK")
        flushed = [recv_udp(flow)[0] for _ in range(rooms_relay.PENDING_LIMIT)]
        self.assertEqual(flushed, [b"p%d" % index for index in range(2, 10)])


def wait_pinned(testcase, service, code, timeout=2.0):
    def pinned():
        room = service._room_objs.get(code)
        return room is not None and room.control_peer is not None

    wait_for(testcase, pinned, timeout=timeout)


class BridgeTest(unittest.TestCase):
    def _room(self, service, game_port, **fields):
        payload = {"game_host": "127.0.0.1", "game_port": game_port}
        payload.update(fields)
        status, _headers, created = http_request(service, "POST", "/rooms", payload)
        self.assertEqual(status, 201)
        return created

    def _bridge(self, service, room, game, control=0.15, token=None):
        if token is not None:
            room = dict(room)
            room["token"] = token
        bridge = rooms_relay.RoomBridge(
            service.base_url, room,
            local=("127.0.0.1", game.getsockname()[1]),
            control=control)
        bridge.start()
        self.addCleanup(bridge.stop)
        return bridge

    def _pinned_room(self, service, game, control=0.15, token=None):
        created = self._room(service, game.getsockname()[1])
        bridge = self._bridge(service, created, game, control=control)
        wait_pinned(self, service, created["code"])
        return created, bridge

    def test_control_pins_host_and_acknowledges(self):
        service = start_service(self)
        game = udp_socket()
        self.addCleanup(game.close)
        joiner = udp_socket()
        self.addCleanup(joiner.close)
        created = self._room(service, game.getsockname()[1])
        relay = (created["relay"]["host"], created["relay"]["port"])
        control = udp_socket()
        self.addCleanup(control.close)
        control.sendto(rooms_relay.PREFIX + ("H %s" % created["token"]).encode("ascii"),
                       relay)
        ack, _addr = recv_udp(control)
        self.assertEqual(ack, rooms_relay.PREFIX + b"OK " + created["code"].encode("ascii"))
        joiner.sendto(b"hello", relay)
        notice, _addr = recv_udp(control)
        self.assertEqual(notice, rooms_relay.PREFIX + b"N 127.0.0.1:" +
                         ("%d" % joiner.getsockname()[1]).encode("ascii"))

    def test_flow_registration_requires_token(self):
        service = start_service(self)
        game = udp_socket()
        self.addCleanup(game.close)
        joiner = udp_socket()
        self.addCleanup(joiner.close)
        control = udp_socket()
        self.addCleanup(control.close)
        flow = udp_socket()
        self.addCleanup(flow.close)
        created = self._room(service, game.getsockname()[1])
        relay = (created["relay"]["host"], created["relay"]["port"])
        control.sendto(rooms_relay.PREFIX + ("H %s" % created["token"]).encode("ascii"),
                       relay)
        recv_udp(control)
        joiner.sendto(b"first", relay)
        recv_udp(control)
        peer = "127.0.0.1:%d" % joiner.getsockname()[1]
        flow.sendto(rooms_relay.PREFIX + ("F %s %s" % ("0" * 32, peer)).encode("ascii"),
                    relay)
        assert_quiet(self, flow, 0.3)
        flow.sendto(rooms_relay.PREFIX + ("F %s %s" % (created["token"], peer)).encode("ascii"),
                    relay)
        self.assertEqual(recv_udp(flow)[0], rooms_relay.PREFIX + b"OK")
        self.assertEqual(recv_udp(flow)[0], b"first")

    def test_first_datagram_is_buffered_until_flow_registration(self):
        service = start_service(self)
        game = udp_socket()
        self.addCleanup(game.close)
        joiner = udp_socket()
        self.addCleanup(joiner.close)
        _created, bridge = self._pinned_room(service, game)
        relay = (service._room_objs[_created["code"]].relay_host,
                 service._room_objs[_created["code"]].udp_port)
        joiner.sendto(b"first-blood", relay)
        self.assertEqual(recv_udp(game)[0], b"first-blood")
        assert_quiet(self, game, 0.3)
        self.assertTrue(bridge.is_alive())

    def test_pending_flush_preserves_order(self):
        service = start_service(self)
        game = udp_socket()
        self.addCleanup(game.close)
        joiner = udp_socket()
        self.addCleanup(joiner.close)
        created, _bridge = self._pinned_room(service, game)
        relay = (created["relay"]["host"], created["relay"]["port"])
        for payload in (b"one", b"two", b"three"):
            joiner.sendto(payload, relay)
        self.assertEqual([recv_udp(game)[0] for _ in range(3)],
                         [b"one", b"two", b"three"])

    def test_bridge_keeps_joiners_distinct_toward_the_game(self):
        service = start_service(self)
        game = udp_socket()
        self.addCleanup(game.close)
        first = udp_socket()
        self.addCleanup(first.close)
        second = udp_socket()
        self.addCleanup(second.close)
        created, _bridge = self._pinned_room(service, game)
        relay = (created["relay"]["host"], created["relay"]["port"])
        first.sendto(b"one", relay)
        second.sendto(b"two", relay)
        sources = {}
        for _ in range(2):
            data, source = recv_udp(game)
            sources[data] = source
        self.assertEqual(set(sources), {b"one", b"two"})
        self.assertNotEqual(sources[b"one"], sources[b"two"])
        game.sendto(b"reply-one", sources[b"one"])
        game.sendto(b"reply-two", sources[b"two"])
        self.assertEqual(recv_udp(first)[0], b"reply-one")
        self.assertEqual(recv_udp(second)[0], b"reply-two")
        assert_quiet(self, first, 0.2)

    def test_bridge_forwards_game_replies_to_the_right_joiner(self):
        service = start_service(self)
        game = udp_socket()
        self.addCleanup(game.close)
        first = udp_socket()
        self.addCleanup(first.close)
        second = udp_socket()
        self.addCleanup(second.close)
        created, _bridge = self._pinned_room(service, game)
        relay = (created["relay"]["host"], created["relay"]["port"])
        first.sendto(b"one", relay)
        second.sendto(b"two", relay)
        sources = {}
        for _ in range(2):
            data, source = recv_udp(game)
            sources[data] = source
        game.sendto(b"for-first", sources[b"one"])
        self.assertEqual(recv_udp(first)[0], b"for-first")
        assert_quiet(self, second, 0.3)

    def test_bridge_ignores_bad_token_control(self):
        service = start_service(self)
        absorb = udp_socket()
        self.addCleanup(absorb.close)
        game = udp_socket()
        self.addCleanup(game.close)
        joiner = udp_socket()
        self.addCleanup(joiner.close)
        created = self._room(service, absorb.getsockname()[1])
        bridge = self._bridge(service, created, game, token="0" * 32)
        time.sleep(0.3)
        joiner.sendto(b"nope", (created["relay"]["host"], created["relay"]["port"]))
        assert_quiet(self, game, 0.5)
        self.assertTrue(bridge.is_alive())
        self.assertIsNone(service._room_objs[created["code"]].control_peer)


class RoomClientTest(unittest.TestCase):
    def test_create_lookup_heartbeat_delete(self):
        service = start_service(self)
        created = rooms_relay.create_room(
            service.base_url, game_host="127.0.0.1", game_port=7801, ttl=30.0)
        self.assertEqual(set(created),
                         {"code", "token", "ttl", "heartbeat", "relay", "game",
                          "max_joiners"})
        lookup = rooms_relay.lookup_room(service.base_url, created["code"])
        self.assertEqual(lookup["code"], created["code"])
        self.assertNotIn("token", lookup)
        beaten = rooms_relay.heartbeat_room(
            service.base_url, created["code"], created["token"])
        self.assertEqual(beaten["code"], created["code"])
        self.assertGreater(beaten["expires_in"], 0)
        self.assertIsNone(rooms_relay.delete_room(
            service.base_url, created["code"], created["token"]))
        with self.assertRaises(rooms_relay.UnknownRoom):
            rooms_relay.lookup_room(service.base_url, created["code"])

    def test_client_error_messages_are_user_facing(self):
        service = start_service(self, max_rooms=1)
        first = rooms_relay.create_room(service.base_url)
        with self.assertRaises(rooms_relay.RelayError) as caught:
            rooms_relay.create_room(service.base_url)
        self.assertIn("service full", str(caught.exception))
        with self.assertRaises(rooms_relay.UnknownRoom) as caught:
            rooms_relay.lookup_room(service.base_url, "ABC234")
        self.assertIn("unknown room", str(caught.exception))
        rooms_relay.delete_room(service.base_url, first["code"], first["token"])
        created = rooms_relay.create_room(service.base_url)
        with self.assertRaises(rooms_relay.BadToken) as caught:
            rooms_relay.heartbeat_room(service.base_url, created["code"], "0" * 32)
        self.assertIn("token", str(caught.exception))
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            probe.bind(("127.0.0.1", 0))
            closed_port = probe.getsockname()[1]
        with self.assertRaises(rooms_relay.RelayError) as caught:
            rooms_relay.lookup_room("http://127.0.0.1:%d" % closed_port, "ABC234")
        self.assertIn("unreachable", str(caught.exception))


class RoomsRelayCliTest(unittest.TestCase):
    def test_help_and_serve_defaults(self):
        parser = rooms_relay.build_parser()
        serve = parser.parse_args(["serve"])
        self.assertEqual(serve.command, "serve")
        self.assertEqual(serve.http_bind, "0.0.0.0")
        self.assertEqual(serve.http_port, 8098)
        self.assertEqual(serve.udp_bind, "0.0.0.0")
        self.assertEqual(serve.udp_port, 7788)
        self.assertEqual(serve.udp_span, 32)
        self.assertEqual(serve.ttl, 60.0)
        self.assertEqual(serve.max_joiners, 16)
        self.assertEqual(serve.max_rooms, 64)
        self.assertIsNone(serve.advertise)
        bridge = parser.parse_args(["bridge", "--service", "http://127.0.0.1:8098"])
        self.assertEqual(bridge.command, "bridge")
        self.assertEqual(bridge.service, "http://127.0.0.1:8098")
        self.assertIsNone(bridge.room)
        self.assertIsNone(bridge.token)
        self.assertEqual(bridge.local, "127.0.0.1:7777")
        self.assertEqual(bridge.ttl, 60.0)
        self.assertEqual(bridge.control, 5.0)
        help_text = parser.format_help()
        for word in ("serve", "bridge"):
            self.assertIn(word, help_text)
        result = subprocess.run(
            [sys.executable, os.path.join(TOOLS, "rooms_relay.py"), "--help"],
            capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)
        for word in ("serve", "bridge"):
            self.assertIn(word, result.stdout)
        serve_help = subprocess.run(
            [sys.executable, os.path.join(TOOLS, "rooms_relay.py"), "serve", "--help"],
            capture_output=True, text=True, timeout=30)
        self.assertEqual(serve_help.returncode, 0, serve_help.stderr)
        for word in ("--http-port", "--udp-port", "--udp-span", "--max-joiners",
                     "--max-rooms", "--advertise", "--ttl"):
            self.assertIn(word, serve_help.stdout)
        bridge_help = subprocess.run(
            [sys.executable, os.path.join(TOOLS, "rooms_relay.py"), "bridge", "--help"],
            capture_output=True, text=True, timeout=30)
        self.assertEqual(bridge_help.returncode, 0, bridge_help.stderr)
        for word in ("--service", "--room", "--token", "--local", "--control"):
            self.assertIn(word, bridge_help.stdout)
        with contextlib.redirect_stdout(io.StringIO()), \
                contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(rooms_relay.main(["--help"]), 0)
            self.assertEqual(rooms_relay.main(["serve", "--http-port", "nope"]), 2)


class RoomBrowserQueueTest(unittest.TestCase):
    BROWSER_KEYS = {"code", "ttl", "expires_in", "players", "reserved", "occupancy",
                    "max_joiners", "queue", "state", "relay", "game"}
    TICKET_KEYS = {"ticket", "code", "state", "position", "queue", "occupancy",
                   "max_joiners"}

    def _codes(self):
        codes = iter(["ZZZZZZ", "AAAAAA", "MMMMMM", "BBBBBB", "CCCCCC"])
        return lambda: next(codes)

    def _create_room(self, service, game_port=7801, **fields):
        payload = {"game_host": "127.0.0.1", "game_port": game_port, "ttl": 30.0}
        payload.update(fields)
        status, _headers, created = http_request(service, "POST", "/rooms", payload)
        self.assertEqual(status, 201, created)
        return created

    def _queue(self, service, code, body=None, expected=201):
        status, headers, payload = http_request(
            service, "POST", "/rooms/%s/queue" % code, body)
        self.assertEqual(status, expected, payload)
        return headers, payload

    def test_room_list_lists_live_rooms_sorted_bounded_and_unchanged_lookup_shape(self):
        clock = FakeClock(1000.0)
        service = start_service(self, clock=clock, max_rooms=3, max_joiners=2,
                                code_factory=self._codes())
        created = [self._create_room(service) for _ in range(3)]
        self.assertEqual([room["code"] for room in created],
                         ["ZZZZZZ", "AAAAAA", "MMMMMM"])
        self.assertEqual(set(created[0]), {"code", "token", "ttl", "heartbeat", "relay",
                                           "game", "max_joiners"})
        status, _headers, lookup = http_request(
            service, "GET", "/rooms/" + created[0]["code"])
        self.assertEqual(status, 200)
        self.assertEqual(set(lookup), {"code", "ttl", "expires_in", "players",
                                       "max_joiners", "relay", "game"})
        status, _headers, listing = http_request(service, "GET", "/rooms")
        self.assertEqual(status, 200)
        self.assertEqual(set(listing), {"rooms", "count", "max_rooms"})
        self.assertEqual((listing["count"], listing["max_rooms"]), (3, 3))
        self.assertEqual([entry["code"] for entry in listing["rooms"]],
                         ["AAAAAA", "MMMMMM", "ZZZZZZ"])
        for entry in listing["rooms"]:
            self.assertEqual(set(entry), self.BROWSER_KEYS)
            self.assertNotIn("token", entry)
            self.assertNotIn("token", json.dumps(entry))
            self.assertEqual(entry["state"], "open")
            self.assertEqual((entry["players"], entry["reserved"], entry["occupancy"],
                              entry["queue"]), (0, 0, 0, 0))
            self.assertEqual(entry["ttl"], 30.0)
            self.assertEqual(entry["max_joiners"], 2)
            self.assertGreater(entry["expires_in"], 0)
            self.assertLessEqual(entry["expires_in"], 30.0)
            self.assertEqual(entry["game"], {"host": "127.0.0.1", "port": 7801})
            self.assertIsInstance(entry["relay"]["port"], int)
            self.assertGreater(entry["relay"]["port"], 0)
        status, _headers, limited = http_request(service, "GET", "/rooms?limit=2")
        self.assertEqual(status, 200)
        self.assertEqual(limited["count"], 2)
        self.assertEqual([entry["code"] for entry in limited["rooms"]],
                         ["AAAAAA", "MMMMMM"])
        for query in ("?limit=0", "?limit=99", "?limit=abc", "?limit=-1",
                      "?limit=1&limit=2", "?limit=1&foo=2", "?limit=1.5", "?limit="):
            status, _headers, error = http_request(service, "GET", "/rooms" + query)
            self.assertEqual(status, 400, query)
            self.assertIn("error", error)
        clock.advance(31.0)
        status, _headers, listing = http_request(service, "GET", "/rooms")
        self.assertEqual(status, 200)
        self.assertEqual((listing["rooms"], listing["count"]), ([], 0))
        status, _headers, _error = http_request(
            service, "GET", "/rooms/" + created[0]["code"])
        self.assertEqual(status, 404)
        empty_service = start_service(self)
        status, _headers, empty = http_request(empty_service, "GET", "/rooms")
        self.assertEqual(status, 200)
        self.assertEqual((empty["rooms"], empty["count"]), ([], 0))

    def test_room_list_rejects_non_ascii_limit_digits(self):
        service = start_service(self, max_rooms=3, code_factory=self._codes())
        self._create_room(service)
        for suffix in ("%C2%B2", "%C2%B9", "%D9%A1"):
            status, _headers, error = http_request(
                service, "GET", "/rooms?limit=" + suffix)
            self.assertEqual(status, 400, suffix)
            self.assertIn("error", error)
        status, _headers, listed = http_request(service, "GET", "/rooms?limit=1")
        self.assertEqual(status, 200)
        self.assertEqual(listed["count"], 1)

    def test_room_list_rejects_oversized_limit_digits(self):
        service = start_service(self, max_rooms=3, code_factory=self._codes())
        self._create_room(service)
        oversized = "9" * 5000
        status, _headers, error = http_request(
            service, "GET", "/rooms?limit=" + oversized)
        self.assertEqual(status, 400)
        self.assertIn("error", error)
        status, _headers, listed = http_request(service, "GET", "/rooms?limit=1")
        self.assertEqual(status, 200)
        self.assertEqual(listed["count"], 1)

    def test_deep_json_body_returns_400(self):
        service = start_service(self, max_rooms=3, code_factory=self._codes())
        created = self._create_room(service)
        deep_body = (b"[" * 1000) + (b"]" * 1000)
        allowed = ("invalid JSON body", "request body must be a JSON object")
        status, _headers, error = http_request(
            service, "POST", "/rooms/%s/queue" % created["code"], deep_body)
        self.assertEqual(status, 400)
        self.assertIn(error.get("error"), allowed)
        status, _headers, error = http_request(service, "POST", "/rooms", deep_body)
        self.assertEqual(status, 400)
        self.assertIn(error.get("error"), allowed)

    def test_queue_admits_until_capacity_then_queues_fifo(self):
        service = start_service(self, max_joiners=2, max_queue=2, max_rooms=3,
                                code_factory=self._codes())
        created = self._create_room(service)
        code = created["code"]
        _headers, first = self._queue(service, code)
        self.assertEqual(set(first), self.TICKET_KEYS)
        self.assertEqual((first["code"], first["state"], first["position"],
                          first["queue"], first["occupancy"], first["max_joiners"]),
                         (code, "admitted", None, 0, 1, 2))
        self.assertEqual(len(first["ticket"]), 32)
        self.assertTrue(all(ch in "0123456789abcdef" for ch in first["ticket"]))
        _headers, second = self._queue(service, code, None)
        self.assertEqual((second["state"], second["position"], second["queue"],
                          second["occupancy"]), ("admitted", None, 0, 2))
        _headers, third = self._queue(service, code, {})
        self.assertEqual((third["state"], third["position"], third["queue"],
                          third["occupancy"]), ("queued", 0, 1, 2))
        _headers, fourth = self._queue(service, code, {})
        self.assertEqual((fourth["state"], fourth["position"], fourth["queue"],
                          fourth["occupancy"]), ("queued", 1, 2, 2))
        _headers, error = self._queue(service, code, {}, expected=503)
        self.assertEqual(error, {"error": "room queue is full"})

        status, _headers, listed = http_request(service, "GET", "/rooms")
        self.assertEqual(status, 200)
        entry = listed["rooms"][0]
        self.assertEqual((entry["players"], entry["reserved"], entry["occupancy"],
                          entry["queue"], entry["state"]), (0, 2, 2, 2, "full"))
        status, _headers, checked = http_request(
            service, "GET", "/rooms/%s/queue/%s" % (code, third["ticket"]))
        self.assertEqual(status, 200)
        self.assertEqual((checked["ticket"], checked["state"], checked["position"],
                          checked["queue"], checked["occupancy"]),
                         (third["ticket"], "queued", 0, 2, 2))
        status, _headers, checked = http_request(
            service, "GET", "/rooms/%s/queue/%s" % (code, first["ticket"]))
        self.assertEqual(status, 200)
        self.assertEqual((checked["state"], checked["position"]), ("admitted", None))

        second_room = self._create_room(service)
        _headers, valid = self._queue(service, second_room["code"],
                                      {"player": "valid.Player-1_2"})
        self.assertEqual((valid["state"], valid["occupancy"]), ("admitted", 1))
        for bad_player in ("a b", "x" * 65, 123, True, [], "", "a/b"):
            status, _headers, error = http_request(
                service, "POST", "/rooms/%s/queue" % second_room["code"],
                {"player": bad_player})
            self.assertEqual(status, 400, repr(bad_player))
            self.assertIn("error", error)
        status, _headers, listed = http_request(service, "GET", "/rooms")
        entry = [room for room in listed["rooms"]
                 if room["code"] == second_room["code"]][0]
        self.assertEqual(entry["reserved"], 1)

    def test_queue_leave_frees_seat_and_promotes_waiting_head(self):
        service = start_service(self, max_joiners=2, max_queue=2, max_rooms=3,
                                code_factory=self._codes())
        code = self._create_room(service)["code"]
        tickets = [self._queue(service, code, {})[1]["ticket"] for _ in range(4)]
        status, _headers, left = http_request(
            service, "DELETE", "/rooms/%s/queue/%s" % (code, tickets[0]))
        self.assertEqual(status, 200)
        self.assertEqual(set(left), {"ok", "code", "ticket", "left", "queue",
                                     "occupancy", "max_joiners"})
        self.assertEqual((left["ok"], left["code"], left["ticket"], left["left"],
                          left["queue"], left["occupancy"], left["max_joiners"]),
                         (True, code, tickets[0], "admitted", 1, 2, 2))
        status, _headers, promoted = http_request(
            service, "GET", "/rooms/%s/queue/%s" % (code, tickets[2]))
        self.assertEqual(status, 200)
        self.assertEqual((promoted["state"], promoted["position"]),
                         ("admitted", None))
        status, _headers, waiting = http_request(
            service, "GET", "/rooms/%s/queue/%s" % (code, tickets[3]))
        self.assertEqual((waiting["state"], waiting["position"]), ("queued", 0))
        status, _headers, dropped = http_request(
            service, "DELETE", "/rooms/%s/queue/%s" % (code, tickets[3]))
        self.assertEqual(status, 200)
        self.assertEqual((dropped["left"], dropped["queue"], dropped["occupancy"]),
                         ("queue", 0, 2))
        status, _headers, error = http_request(
            service, "GET", "/rooms/%s/queue/%s" % (code, tickets[3]))
        self.assertEqual((status, error), (404, {"error": "unknown ticket"}))
        status, _headers, error = http_request(
            service, "DELETE", "/rooms/%s/queue/%s" % (code, tickets[0]))
        self.assertEqual((status, error), (404, {"error": "unknown ticket"}))
        status, _headers, error = http_request(
            service, "GET", "/rooms/%s/queue/%s" % (code, "0" * 32))
        self.assertEqual((status, error), (404, {"error": "unknown ticket"}))
        status, _headers, error = http_request(
            service, "GET", "/rooms/ABC234/queue/%s" % tickets[0])
        self.assertEqual((status, error), (404, {"error": "unknown room"}))
        status, _headers, error = http_request(
            service, "POST", "/rooms/zzzz/queue", {})
        self.assertEqual(status, 400)
        self.assertIn("error", error)
        for ticket in tickets[1:3]:
            status, _headers, _body = http_request(
                service, "DELETE", "/rooms/%s/queue/%s" % (code, ticket))
            self.assertEqual(status, 200)
        status, _headers, listed = http_request(service, "GET", "/rooms")
        entry = listed["rooms"][0]
        self.assertEqual((entry["players"], entry["reserved"], entry["occupancy"],
                          entry["queue"], entry["state"]), (0, 0, 0, 0, "open"))

    def test_udp_joiners_count_toward_capacity_and_queue_state(self):
        service = start_service(self, max_joiners=1, max_rooms=3, code_factory=self._codes())
        game = udp_socket()
        self.addCleanup(game.close)
        joiner = udp_socket()
        self.addCleanup(joiner.close)
        created = self._create_room(service, game_port=game.getsockname()[1])
        relay = (created["relay"]["host"], created["relay"]["port"])
        joiner.sendto(b"hi", relay)
        self.assertEqual(recv_udp(game)[0], b"hi")

        def occupied():
            status, _headers, listing = http_request(service, "GET", "/rooms")
            if status != 200 or not listing["rooms"]:
                return None
            if listing["rooms"][0]["players"] == 1:
                return listing["rooms"][0]
            return None

        entry = wait_for(self, occupied, timeout=3.0)
        self.assertEqual((entry["reserved"], entry["occupancy"], entry["state"]),
                         (0, 1, "full"))
        _headers, queued = self._queue(service, created["code"], {})
        self.assertEqual((queued["state"], queued["position"], queued["queue"],
                          queued["occupancy"]), ("queued", 0, 1, 1))
        status, _headers, listed = http_request(service, "GET", "/rooms")
        entry = listed["rooms"][0]
        self.assertEqual((entry["players"], entry["reserved"], entry["occupancy"],
                          entry["queue"], entry["state"]), (1, 0, 1, 1, "full"))

        rooms = rooms_relay.Rooms(max_joiners=1, clock=FakeClock())
        room = rooms.create()
        room.note_joiner(("127.0.0.1", 5001))
        self.assertEqual(room.occupancy(), 1)
        self.assertFalse(room.has_capacity())

    def test_udp_joiner_arriving_while_reservations_held_respects_capacity(self):
        service = start_service(self, max_joiners=2, max_queue=2, max_rooms=3,
                                code_factory=self._codes())
        game = udp_socket()
        self.addCleanup(game.close)
        first = self._create_room(service, game_port=game.getsockname()[1])
        relay = (first["relay"]["host"], first["relay"]["port"])
        self._queue(service, first["code"], {})
        joiner_a = udp_socket()
        self.addCleanup(joiner_a.close)
        joiner_a.sendto(b"fromA", relay)
        self.assertEqual(recv_udp(game)[0], b"fromA")
        room_obj = service._room_objs[first["code"]]
        wait_for(self, lambda: len(room_obj.joiners) == 1, timeout=3.0)
        self.assertEqual(list(room_obj.joiners), [joiner_a.getsockname()])

        def first_full():
            status, _headers, listed = http_request(service, "GET", "/rooms")
            if status != 200:
                return None
            entry = [item for item in listed["rooms"] if item["code"] == first["code"]]
            if entry and entry[0]["players"] == 1 and entry[0]["reserved"] == 1:
                return entry[0]
            return None

        entry = wait_for(self, first_full, timeout=3.0)
        self.assertEqual((entry["occupancy"], entry["state"]), (2, "full"))

        joiner_b = udp_socket()
        self.addCleanup(joiner_b.close)
        joiner_b.sendto(b"fromB", relay)
        self.assertEqual(recv_udp(game)[0], b"fromB")
        wait_for(self, lambda: list(room_obj.joiners) == [joiner_b.getsockname()],
                 timeout=3.0)
        self.assertEqual(room_obj.join_cap(), 1)
        self.assertEqual(room_obj.occupancy(), 2)

        game2 = udp_socket()
        self.addCleanup(game2.close)
        second = self._create_room(service, game_port=game2.getsockname()[1])
        relay2 = (second["relay"]["host"], second["relay"]["port"])
        self._queue(service, second["code"], {})
        self._queue(service, second["code"], {})
        room2 = service._room_objs[second["code"]]
        self.assertEqual(room2.join_cap(), 0)
        self.assertFalse(room2.has_capacity())
        joiner_c = udp_socket()
        self.addCleanup(joiner_c.close)
        joiner_c.sendto(b"fromC", relay2)
        assert_quiet(self, game2, 0.3)

        def second_full():
            status, _headers, listed = http_request(service, "GET", "/rooms")
            if status != 200:
                return None
            entry = [item for item in listed["rooms"] if item["code"] == second["code"]]
            if entry and entry[0]["reserved"] == 2 and entry[0]["players"] == 0:
                return entry[0]
            return None

        entry = wait_for(self, second_full, timeout=3.0)
        self.assertEqual((entry["occupancy"], entry["state"], entry["queue"]),
                         (2, "full", 0))
        self.assertNotIn(joiner_c.getsockname(), room2.joiners)
        self.assertEqual(list(room2.joiners), [])
        relay_thread = service._threads[second["code"]]
        wait_for(self, lambda: (not relay_thread._pending
                                and joiner_c.getsockname() not in relay_thread._v_by_joiner),
                 timeout=3.0)
        self.assertLessEqual(room2.occupancy(), room2.max_joiners)

        game3 = udp_socket()
        self.addCleanup(game3.close)
        third = self._create_room(service, game_port=game3.getsockname()[1])
        relay3 = (third["relay"]["host"], third["relay"]["port"])
        control = udp_socket()
        self.addCleanup(control.close)
        control.sendto(rooms_relay.PREFIX + ("H %s" % third["token"]).encode("ascii"),
                       relay3)
        self.assertTrue(recv_udp(control)[0].startswith(rooms_relay.PREFIX + b"OK"))
        room3 = service._room_objs[third["code"]]
        wait_for(self, lambda: room3.control_peer is not None, timeout=3.0)
        self._queue(service, third["code"], {})
        self._queue(service, third["code"], {})
        self.assertEqual(room3.join_cap(), 0)
        joiner_d = udp_socket()
        self.addCleanup(joiner_d.close)
        joiner_d.sendto(b"fromD", relay3)
        assert_quiet(self, control, 0.3)
        assert_quiet(self, game3, 0.3)
        self.assertNotIn(joiner_d.getsockname(), room3.joiners)
        self.assertEqual(list(room3.joiners), [])
        status, _headers, listed = http_request(service, "GET", "/rooms")
        entry = [item for item in listed["rooms"] if item["code"] == third["code"]][0]
        self.assertEqual((entry["players"], entry["reserved"], entry["occupancy"],
                          entry["state"]), (0, 2, 2, "full"))

    def test_udp_ingress_prunes_expired_reservations_without_http(self):
        clock = FakeClock(1000.0)
        service = start_service(self, clock=clock, max_joiners=1, max_queue=2,
                                max_rooms=2, code_factory=self._codes())
        game = udp_socket()
        self.addCleanup(game.close)
        created = self._create_room(service, game_port=game.getsockname()[1], ttl=300.0)
        code = created["code"]
        _headers, reserved = self._queue(service, code, {})
        self.assertEqual((reserved["state"], reserved["occupancy"]), ("admitted", 1))
        room_obj = service._room_objs[code]
        self.assertEqual(room_obj.join_cap(), 0)
        clock.advance(61.0)
        joiner = udp_socket()
        self.addCleanup(joiner.close)
        relay = (created["relay"]["host"], created["relay"]["port"])
        joiner.sendto(b"after-ttl", relay)
        self.assertEqual(recv_udp(game, timeout=2.0)[0], b"after-ttl")
        wait_for(self, lambda: joiner.getsockname() in room_obj.joiners, timeout=2.0)
        self.assertEqual(len(room_obj.admitted), 0)
        self.assertEqual(room_obj.join_cap(), 1)
        self.assertEqual(room_obj.occupancy(), 1)
        status, _headers, listed = http_request(service, "GET", "/rooms")
        entry = listed["rooms"][0]
        self.assertEqual((entry["players"], entry["reserved"], entry["occupancy"],
                          entry["state"]), (1, 0, 1, "full"))

        model_clock = FakeClock(1000.0)
        rooms = rooms_relay.Rooms(max_joiners=1, max_queue=2, clock=model_clock,
                                  code_factory=self._codes())
        room_model = rooms.create(ttl=300.0)
        first = rooms.join_queue(room_model.code, None)
        model_clock.advance(30.0)
        second = rooms.join_queue(room_model.code, None)
        self.assertEqual((first["state"], second["state"]), ("admitted", "queued"))
        model_clock.advance(31.0)
        addr = ("127.0.0.1", 5999)
        evicted = room_model.note_joiner(addr)
        self.assertEqual(evicted, [addr])
        self.assertNotIn(addr, room_model.joiners)
        self.assertNotIn(first["ticket"], room_model.admitted)
        self.assertIn(second["ticket"], room_model.admitted)
        self.assertEqual(len(room_model.admitted), 1)
        self.assertEqual(room_model.occupancy(), 1)

    def test_ticket_ttl_expires_and_promotes_and_queue_bound(self):
        clock = FakeClock(1000.0)
        service = start_service(self, clock=clock, max_joiners=1, max_queue=2,
                                max_rooms=3, code_factory=self._codes())
        code = self._create_room(service, ttl=300.0)["code"]
        admitted = self._queue(service, code, {})[1]
        self.assertEqual((admitted["state"], admitted["occupancy"]), ("admitted", 1))
        clock.advance(30.0)
        queued = self._queue(service, code, {})[1]
        self.assertEqual((queued["state"], queued["position"]), ("queued", 0))
        clock.advance(31.0)
        status, _headers, promoted = http_request(
            service, "GET", "/rooms/%s/queue/%s" % (code, queued["ticket"]))
        self.assertEqual(status, 200)
        self.assertEqual((promoted["state"], promoted["position"],
                          promoted["queue"], promoted["occupancy"]),
                         ("admitted", None, 0, 1))
        _headers, third = self._queue(service, code, {})
        self.assertEqual((third["state"], third["position"]), ("queued", 0))
        _headers, fourth = self._queue(service, code, {})
        self.assertEqual((fourth["state"], fourth["position"]), ("queued", 1))
        _headers, error = self._queue(service, code, {}, expected=503)
        self.assertEqual(error, {"error": "room queue is full"})
        clock.advance(61.0)
        status, _headers, error = http_request(
            service, "GET", "/rooms/%s/queue/%s" % (code, third["ticket"]))
        self.assertEqual((status, error), (404, {"error": "unknown ticket"}))
        status, _headers, listed = http_request(service, "GET", "/rooms")
        entry = listed["rooms"][0]
        self.assertEqual((entry["reserved"], entry["queue"], entry["occupancy"],
                          entry["state"]), (0, 0, 0, "open"))
        status, _headers, fresh = http_request(
            service, "POST", "/rooms/%s/queue" % code, {})
        self.assertEqual((status, fresh["state"], fresh["occupancy"]),
                         (201, "admitted", 1))

        custom_clock = FakeClock(2000.0)
        custom = start_service(self, clock=custom_clock, max_joiners=1, max_queue=1,
                               ticket_ttl=5.0, max_rooms=2, code_factory=self._codes())
        custom_code = self._create_room(custom)["code"]
        _headers, custom_first = self._queue(custom, custom_code, {})
        custom_clock.advance(2.0)
        _headers, custom_second = self._queue(custom, custom_code, {})
        self.assertEqual(custom_second["state"], "queued")
        self._queue(custom, custom_code, {}, expected=503)
        custom_clock.advance(4.0)
        status, _headers, custom_promoted = http_request(
            custom, "GET", "/rooms/%s/queue/%s" % (custom_code, custom_second["ticket"]))
        self.assertEqual(status, 200)
        self.assertEqual(custom_promoted["state"], "admitted")
        status, _headers, custom_third = http_request(
            custom, "POST", "/rooms/%s/queue" % custom_code, {})
        self.assertEqual((status, custom_third["state"]), (201, "queued"))
        self.assertEqual(rooms_relay.DEFAULT_MAX_QUEUE, 16)
        self.assertEqual(rooms_relay.QUEUE_TICKET_TTL, 60.0)

    def test_queue_api_validation_unknown_room_methods_and_body_limit(self):
        service = start_service(self, max_joiners=2, max_queue=2, max_rooms=3,
                                code_factory=self._codes())
        code = self._create_room(service)["code"]
        status, _headers, error = http_request(service, "POST", "/rooms/zzzz/queue", {})
        self.assertEqual(status, 400)
        self.assertIn("error", error)
        status, _headers, error = http_request(service, "GET", "/rooms/zzzz/queue/abc")
        self.assertEqual(status, 400)
        status, _headers, error = http_request(service, "POST", "/rooms/ABC234/queue", {})
        self.assertEqual((status, error), (404, {"error": "unknown room"}))
        status, _headers, error = http_request(service, "GET", "/rooms/ABC234/queue/abc")
        self.assertEqual((status, error), (404, {"error": "unknown room"}))
        for method, path, allow in (
                ("PUT", "/rooms/%s/queue" % code, "POST"),
                ("DELETE", "/rooms/%s/queue" % code, "POST"),
                ("PUT", "/rooms/%s/queue/%s" % (code, "0" * 32), "GET, DELETE"),
                ("POST", "/rooms/%s/queue/%s" % (code, "0" * 32), "GET, DELETE"),
                ("PATCH", "/rooms", "GET, POST")):
            status, headers, error = http_request(service, method, path, {})
            self.assertEqual(status, 405, path)
            self.assertEqual(headers.get("Allow"), allow, path)
            self.assertEqual(error, {"error": "method not allowed"})
        for raw in ("{bad", "[]", "null", '"text"'):
            status, _headers, error = http_request(
                service, "POST", "/rooms/%s/queue" % code, raw)
            self.assertEqual(status, 400, raw)
            self.assertIn("error", error)
        status, _headers, error = http_request(
            service, "POST", "/rooms/%s/queue" % code,
            b'{"player":"' + b"x" * 5000 + b'"}')
        self.assertEqual((status, error), (413, {"error": "body too large"}))
        for bad_player in (123, "a b", "x" * 65, True, [], ""):
            status, _headers, error = http_request(
                service, "POST", "/rooms/%s/queue" % code, {"player": bad_player})
            self.assertEqual(status, 400, repr(bad_player))
        status, _headers, accepted = http_request(
            service, "POST", "/rooms/%s/queue" % code, {"player": "ok.name-1_2"})
        self.assertEqual((status, accepted["state"]), (201, "admitted"))
        for method in ("GET", "DELETE"):
            status, _headers, error = http_request(
                service, method, "/rooms/%s/queue/%s" % (code, "0" * 32))
            self.assertEqual((status, error), (404, {"error": "unknown ticket"}))
        for path in ("/rooms/%s/queue/%s/extra" % (code, "0" * 32),
                     "/rooms/%s/bogus" % code, "/nope"):
            status, _headers, error = http_request(service, "GET", path)
            self.assertEqual((status, error), (404, {"error": "not found"}), path)
        status, _headers, health = http_request(service, "GET", "/")
        self.assertEqual((status, health), (200, {"ok": True, "rooms": 1}))
