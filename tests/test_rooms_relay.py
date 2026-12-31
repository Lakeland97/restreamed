#!/usr/bin/env python3
"""Offline loopback tests for tools/rooms_relay.py.

No game and no external network: the HTTP service and the UDP relay run on
ephemeral loopback ports, and every room, joiner and game endpoint is a local
socket the test owns. Datagrams are polled with bounded timeouts instead of
fixed sleeps.
"""
import argparse
import collections
import concurrent.futures
import contextlib
import http.client
import io
import ipaddress
import json
import os
import select
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock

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


def drain_udp(sock):
    sock.setblocking(False)
    drained = 0
    try:
        while True:
            try:
                sock.recvfrom(65535)
            except OSError:
                break
            drained += 1
    finally:
        sock.settimeout(2.0)
    return drained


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


def _generate_self_signed_cert(directory, san="IP:127.0.0.1,DNS:localhost"):
    if shutil.which("openssl") is None:
        raise AssertionError(
            "openssl CLI is required to generate TLS test certificates")
    cert = os.path.join(directory, "cert.pem")
    key = os.path.join(directory, "key.pem")
    result = subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
         "-keyout", key, "-out", cert, "-days", "2",
         "-subj", "/CN=localhost",
         "-addext", "subjectAltName=" + san],
        capture_output=True, text=True, timeout=30)
    if result.returncode != 0:
        raise AssertionError(
            "openssl failed to generate a TLS test certificate: %s"
            % (result.stderr or result.stdout))
    return cert, key


def https_request(service, method, path, body=None, headers=None, context=None):
    conn = http.client.HTTPSConnection(
        "127.0.0.1", service.http_port, timeout=5, context=context)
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


class RelayModerationTest(unittest.TestCase):
    BROWSER_KEYS = {"code", "ttl", "expires_in", "players", "reserved", "occupancy",
                    "max_joiners", "queue", "state", "relay", "game"}
    LOOKUP_KEYS = {"code", "ttl", "expires_in", "players", "max_joiners",
                   "relay", "game"}
    CREATE_KEYS = {"code", "token", "ttl", "heartbeat", "relay", "game",
                   "max_joiners"}
    MODERATION_KEYS = {"code", "scope", "joiners", "joiner_count", "bans",
                       "ban_count", "max_bans"}

    def _raw_request(self, service, payload):
        with socket.create_connection(("127.0.0.1", service.http_port),
                                      timeout=5) as sock:
            sock.sendall(payload)
            chunks = []
            while True:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                chunks.append(chunk)
        return b"".join(chunks)

    def _assert_token_free(self, token, payload):
        self.assertNotIn(token, json.dumps(payload))

    def test_moderation_api_auth_validation_methods_and_token_safety(self):
        self.assertEqual(rooms_relay.MAX_BANS_PER_ROOM, 64)
        self.assertEqual(rooms_relay.DEFAULT_BAN_TTL, 300.0)
        self.assertEqual(rooms_relay.MIN_BAN_TTL, 1.0)
        self.assertEqual(rooms_relay.MAX_BAN_TTL, 3600.0)
        self.assertEqual(rooms_relay.MAX_MOD_REASON, 200)
        validate_peer = rooms_relay.validate_peer_address
        self.assertEqual(validate_peer("127.0.0.1:7777"), "127.0.0.1:7777")
        for bad in (None, "", 123, True, [], "127.0.0.1", "127.0.0.1:",
                    "127.0.0.1:0", "127.0.0.1:65536", "127.0.0.1:-1",
                    "127.0.0.1:abc", "127.0.0.1:7777:1", "::1",
                    "[::1]:7777", "localhost:7777", " 127.0.0.1:7777",
                    "127.0.0.1:7777 ", "127.0.0.1:7777\n",
                    "127.0.0.1:77\x00", "999.0.0.1:7777",
                    "127.0.0.01:7777"):
            with self.assertRaises(rooms_relay.RelayError, msg=repr(bad)):
                validate_peer(bad)
        validate_reason = rooms_relay.validate_ban_reason
        self.assertEqual(validate_reason(""), "")
        self.assertEqual(validate_reason("   "), "")
        self.assertEqual(validate_reason("  spam  "), "spam")
        self.assertEqual(validate_reason("x" * 200), "x" * 200)
        for bad in (None, 123, True, [], "bad\nreason", "bad\x00",
                    "bad\x7f", "x" * 201):
            with self.assertRaises(rooms_relay.RelayError, msg=repr(bad)):
                validate_reason(bad)
        validate_ttl = rooms_relay.validate_ban_ttl
        for good in (1, 300, 3600, 1.0, 300.0):
            self.assertEqual(validate_ttl(good), float(good))
        for bad in (0, -1, 3601, True, False, "60", None,
                    float("nan"), float("inf"), 10 ** 400):
            with self.assertRaises(rooms_relay.RelayError, msg=repr(bad)):
                validate_ttl(bad)
        token = "abcdef0123456789abcdef0123456789"
        self.assertTrue(rooms_relay._token_matches(token, token))
        self.assertFalse(rooms_relay._token_matches(token, "0" * 32))
        self.assertFalse(rooms_relay._token_matches(None, token))
        self.assertFalse(rooms_relay._token_matches("t\xe9", token))
        self.assertFalse(rooms_relay._token_matches("\u00e9", token))

        service = start_service(self)
        status, _headers, created = http_request(
            service, "POST", "/rooms",
            {"game_host": "127.0.0.1", "game_port": 7801, "ttl": 30})
        self.assertEqual(status, 201)
        self.assertEqual(set(created), self.CREATE_KEYS)
        code, token = created["code"], created["token"]
        auth = {"X-Room-Token": token}
        wrong_auth = {"X-Room-Token": "0" * 32}

        for raw in (
                ("GET /rooms/%s/moderation HTTP/1.0\r\nHost: 127.0.0.1\r\n"
                 "X-Room-Token: \xff\xfe\r\n\r\n" % code).encode("latin-1"),
                ("POST /rooms/%s/heartbeat HTTP/1.0\r\nHost: 127.0.0.1\r\n"
                 "X-Room-Token: \xff\xfe\r\nContent-Length: 0\r\n\r\n"
                 % code).encode("latin-1"),
                ("DELETE /rooms/%s HTTP/1.0\r\nHost: 127.0.0.1\r\n"
                 "X-Room-Token: \xff\xfe\r\n\r\n" % code).encode("latin-1")):
            raw_response = self._raw_request(service, raw)
            first_line = raw_response.split(b"\r\n", 1)[0]
            self.assertIn(b" 403 ", first_line, first_line)
            self.assertNotIn(b" 500 ", first_line, first_line)
            self.assertIn(b'"bad room token"', raw_response)

        peer = "127.0.0.1:20001"
        peer_q = urllib.parse.quote(peer, safe="")
        endpoints = (
            ("POST", "/rooms/%s/kick" % code, {"peer": peer}),
            ("POST", "/rooms/%s/ban" % code, {"peer": peer}),
            ("DELETE", "/rooms/%s/ban/%s" % (code, peer_q), None),
            ("GET", "/rooms/%s/moderation" % code, None),
        )
        for headers in (wrong_auth, {}):
            for method, path, body in endpoints:
                status, _h, error = http_request(
                    service, method, path, body, headers=headers)
                self.assertEqual(status, 403, (method, path, headers))
                self.assertEqual(error, {"error": "bad room token"})
        for bad_code in ("zzzz", "ABC"):
            for method, path, body in (
                    ("POST", "/rooms/%s/kick" % bad_code, {"peer": peer}),
                    ("POST", "/rooms/%s/ban" % bad_code, {"peer": peer}),
                    ("DELETE", "/rooms/%s/ban/%s" % (bad_code, peer_q), None),
                    ("GET", "/rooms/%s/moderation" % bad_code, None)):
                status, _h, error = http_request(
                    service, method, path, body, headers=auth)
                self.assertEqual(status, 400, (method, path))
                self.assertIn("error", error)
        unknown = "ZZZZZZ"
        for method, path, body in (
                ("POST", "/rooms/%s/kick" % unknown, {"peer": peer}),
                ("POST", "/rooms/%s/ban" % unknown, {"peer": peer}),
                ("DELETE", "/rooms/%s/ban/%s" % (unknown, peer_q), None),
                ("GET", "/rooms/%s/moderation" % unknown, None)):
            status, _h, error = http_request(
                service, method, path, body, headers=auth)
            self.assertEqual((status, error), (404, {"error": "unknown room"}),
                             (method, path))
        for raw_body in ("{not json", "[]", "null", '"text"', '""'):
            for path in ("/rooms/%s/kick" % code, "/rooms/%s/ban" % code):
                status, _h, error = http_request(
                    service, "POST", path, raw_body, headers=auth)
                self.assertEqual(status, 400, raw_body)
                self.assertIn("error", error)
        for body in ({"peer": 1}, {}, {"peer": peer, "extra": 1},
                     {"extra": 1}, {"peer": None}, {"peer": "::1"},
                     {"peer": "[::1]:7777"}, {"peer": "localhost:7777"},
                     {"peer": "127.0.0.1:0"}, {"peer": "127.0.0.1:65536"},
                     {"peer": "127.0.0.1: 7777"}, {"peer": "127.0.0.1:7777\n"}):
            status, _h, error = http_request(
                service, "POST", "/rooms/%s/ban" % code, body, headers=auth)
            self.assertEqual(status, 400, body)
            self.assertIn("error", error)
        for body in ({"reason": 5}, {"reason": None}, {"reason": "bad\n"},
                     {"reason": "x" * 201}):
            body = dict(body, peer=peer)
            status, _h, error = http_request(
                service, "POST", "/rooms/%s/ban" % code, body, headers=auth)
            self.assertEqual(status, 400, body)
            self.assertIn("error", error)
        for ttl in (0, -1, 3601, True, "60", None):
            status, _h, error = http_request(
                service, "POST", "/rooms/%s/ban" % code,
                {"peer": peer, "ttl": ttl}, headers=auth)
            self.assertEqual(status, 400, repr(ttl))
            self.assertIn("error", error)
        status, _h, error = http_request(
            service, "POST", "/rooms/%s/ban" % code,
            {"peer": peer, "ttl": 10 ** 400}, headers=auth)
        self.assertEqual(status, 400)
        self.assertIn("error", error)
        status, _h, health = http_request(service, "GET", "/")
        self.assertEqual((status, health), (200, {"ok": True, "rooms": 1}))
        for path in ("/rooms/%s/kick" % code, "/rooms/%s/ban" % code):
            raw = ("POST %s HTTP/1.0\r\nHost: 127.0.0.1\r\n"
                   "X-Room-Token: %s\r\n\r\n" % (path, token)).encode("ascii")
            raw_response = self._raw_request(service, raw)
            first_line = raw_response.split(b"\r\n", 1)[0]
            self.assertIn(b" 400 ", first_line, first_line)
            self.assertIn(b'"error"', raw_response)
        status, _h, error = http_request(
            service, "POST", "/rooms/%s/kick" % code, {"peer": peer},
            headers=auth)
        self.assertEqual((status, error), (404, {"error": "unknown peer"}))
        status, _h, error = http_request(
            service, "DELETE", "/rooms/%s/ban/%s" % (code, peer_q),
            headers=auth)
        self.assertEqual((status, error), (404, {"error": "unknown ban"}))
        status, _h, error = http_request(
            service, "POST", "/rooms/%s/ban" % code,
            b'{"peer":"127.0.0.1:20001","reason":"' + b"x" * 5000 + b'"}',
            headers=auth)
        self.assertEqual((status, error), (413, {"error": "body too large"}))
        for method, path, allow in (
                ("GET", "/rooms/%s/kick" % code, "POST"),
                ("GET", "/rooms/%s/ban" % code, "POST"),
                ("POST", "/rooms/%s/moderation" % code, "GET"),
                ("PUT", "/rooms/%s/moderation" % code, "GET"),
                ("DELETE", "/rooms/%s/moderation" % code, "GET"),
                ("HEAD", "/rooms/%s/moderation" % code, "GET"),
                ("GET", "/rooms/%s/ban/%s" % (code, peer_q), "DELETE"),
                ("POST", "/rooms/%s/ban/%s" % (code, peer_q), "DELETE"),
                ("PUT", "/rooms/%s/ban/%s" % (code, peer_q), "DELETE"),
                ("PATCH", "/rooms/%s/ban/%s" % (code, peer_q), "DELETE"),
                ("HEAD", "/rooms/%s/ban/%s" % (code, peer_q), "DELETE")):
            status, headers, error = http_request(
                service, method, path, None, headers=auth)
            self.assertEqual(status, 405, (method, path))
            self.assertEqual(headers.get("Allow"), allow, (method, path))
            if method != "HEAD":
                self.assertEqual(error, {"error": "method not allowed"})
        for path in ("/rooms/%s/kick/x" % code, "/rooms/%s/bogus" % code):
            status, _h, error = http_request(service, "POST", path, {},
                                              headers=auth)
            self.assertEqual((status, error), (404, {"error": "not found"}), path)
        status, _h, health = http_request(service, "GET", "/")
        self.assertEqual(status, 200)

        responses = []
        status, _h, banned = http_request(
            service, "POST", "/rooms/%s/ban" % code,
            {"peer": peer, "reason": " spam ", "ttl": 60}, headers=auth)
        self.assertEqual(status, 201)
        self.assertEqual(set(banned), {"ok", "ban", "ban_count", "max_bans"})
        self.assertIs(banned["ok"], True)
        self.assertEqual((banned["ban_count"], banned["max_bans"]), (1, 64))
        self.assertEqual(set(banned["ban"]),
                         {"peer", "reason", "ttl", "expires_in"})
        self.assertEqual(banned["ban"]["peer"], peer)
        self.assertEqual(banned["ban"]["reason"], "spam")
        self.assertEqual(banned["ban"]["ttl"], 60.0)
        self.assertGreater(banned["ban"]["expires_in"], 0)
        self.assertLessEqual(banned["ban"]["expires_in"], 60.0)
        responses.append(banned)
        status, _h, refreshed = http_request(
            service, "POST", "/rooms/%s/ban" % code, {"peer": peer},
            headers=auth)
        self.assertEqual(status, 201)
        self.assertEqual(refreshed["ban"]["peer"], peer)
        self.assertEqual(refreshed["ban"]["reason"], "")
        self.assertEqual(refreshed["ban"]["ttl"], 300.0)
        self.assertEqual((refreshed["ban_count"], refreshed["max_bans"]),
                         (1, 64))
        responses.append(refreshed)
        status, _h, moderation = http_request(
            service, "GET", "/rooms/%s/moderation" % code, headers=auth)
        self.assertEqual(status, 200)
        self.assertEqual(set(moderation), self.MODERATION_KEYS)
        self.assertEqual((moderation["code"], moderation["scope"]),
                         (code, "udp-relay"))
        self.assertEqual((moderation["joiners"], moderation["joiner_count"]),
                         ([], 0))
        self.assertEqual((moderation["ban_count"], moderation["max_bans"]),
                         (1, 64))
        self.assertEqual(len(moderation["bans"]), 1)
        self.assertEqual(set(moderation["bans"][0]),
                         {"peer", "reason", "ttl", "expires_in"})
        self.assertEqual(moderation["bans"][0]["peer"], peer)
        self.assertEqual(moderation["bans"][0]["reason"], "")
        self.assertEqual(moderation["bans"][0]["ttl"], 300.0)
        responses.append(moderation)
        status, _h, unbanned = http_request(
            service, "DELETE", "/rooms/%s/ban/%s" % (code, peer_q),
            headers=auth)
        self.assertEqual(status, 200)
        self.assertEqual(set(unbanned), {"ok", "peer", "ban_count", "max_bans"})
        self.assertIs(unbanned["ok"], True)
        self.assertEqual((unbanned["peer"], unbanned["ban_count"],
                          unbanned["max_bans"]), (peer, 0, 64))
        responses.append(unbanned)
        status, _h, error = http_request(
            service, "DELETE", "/rooms/%s/ban/%s" % (code, peer_q),
            headers=auth)
        self.assertEqual((status, error), (404, {"error": "unknown ban"}))
        responses.append(error)
        status, _h, error = http_request(
            service, "POST", "/rooms/%s/kick" % code, {"peer": peer},
            headers=auth)
        responses.append(error)
        status, _h, lookup = http_request(service, "GET", "/rooms/" + code)
        self.assertEqual(status, 200)
        self.assertEqual(set(lookup), self.LOOKUP_KEYS)
        responses.append(lookup)
        status, _h, listing = http_request(service, "GET", "/rooms")
        self.assertEqual(status, 200)
        responses.append(listing)
        for payload in responses:
            self._assert_token_free(token, payload)
        self._assert_token_free(
            token, {key: value for key, value in created.items()
                    if key != "token"})
        self.assertEqual(rooms_relay.normalize_code(" %s " % code.lower()),
                         code)
        status, _h, lowered = http_request(
            service, "GET", "/rooms/%s/moderation" % code.lower(),
            headers=auth)
        self.assertEqual(status, 200)
        self.assertEqual(lowered["code"], code)

    def test_ban_ttl_pruning_capacity_bounds_and_room_lifecycle(self):
        clock = FakeClock(1000.0)
        service = start_service(self, clock=clock)
        game = udp_socket()
        self.addCleanup(game.close)
        banned = udp_socket()
        self.addCleanup(banned.close)
        status, _h, created = http_request(
            service, "POST", "/rooms",
            {"game_host": "127.0.0.1", "game_port": game.getsockname()[1],
             "ttl": 3600})
        self.assertEqual(status, 201)
        code, token = created["code"], created["token"]
        auth = {"X-Room-Token": token}
        relay = (created["relay"]["host"], created["relay"]["port"])
        banned.sendto(b"join", relay)
        data, _source = recv_udp(game)
        self.assertEqual(data, b"join")
        peer = "127.0.0.1:%d" % banned.getsockname()[1]
        room_obj = service._room_objs[code]
        wait_for(self, lambda: banned.getsockname() in room_obj.joiners,
                 timeout=3.0)
        drain_udp(game)
        status, _h, banned_resp = http_request(
            service, "POST", "/rooms/%s/ban" % code,
            {"peer": peer, "ttl": 5}, headers=auth)
        self.assertEqual(status, 201)
        self.assertEqual(banned_resp["ban_count"], 1)
        self.assertEqual(banned_resp["ban"]["ttl"], 5.0)
        self.assertAlmostEqual(banned_resp["ban"]["expires_in"], 5.0,
                               places=3)
        status, _h, moderation = http_request(
            service, "GET", "/rooms/%s/moderation" % code, headers=auth)
        self.assertEqual(status, 200)
        self.assertEqual(moderation["ban_count"], 1)
        self.assertAlmostEqual(moderation["bans"][0]["expires_in"], 5.0,
                               places=3)
        drain_udp(game)
        banned.sendto(b"blocked", relay)
        assert_quiet(self, game, 0.3)
        clock.advance(4.0)
        status, _h, moderation = http_request(
            service, "GET", "/rooms/%s/moderation" % code, headers=auth)
        self.assertEqual(status, 200)
        self.assertEqual(moderation["ban_count"], 1)
        self.assertAlmostEqual(moderation["bans"][0]["expires_in"], 1.0,
                               places=3)
        drain_udp(game)
        banned.sendto(b"still-blocked", relay)
        assert_quiet(self, game, 0.3)
        clock.advance(1.1)
        drain_udp(game)
        banned.sendto(b"after-expiry", relay)
        data, _source = recv_udp(game)
        self.assertEqual(data, b"after-expiry")
        status, _h, moderation = http_request(
            service, "GET", "/rooms/%s/moderation" % code, headers=auth)
        self.assertEqual(status, 200)
        self.assertEqual(moderation["ban_count"], 0)
        self.assertEqual(moderation["bans"], [])
        self.assertEqual(moderation["joiners"], [peer])

        for index, port in enumerate(range(21000, 21064)):
            status, _h, resp = http_request(
                service, "POST", "/rooms/%s/ban" % code,
                {"peer": "127.0.0.1:%d" % port, "ttl": 5.0}, headers=auth)
            self.assertEqual(status, 201, port)
            self.assertEqual(resp["ban_count"], index + 1)
        status, _h, error = http_request(
            service, "POST", "/rooms/%s/ban" % code,
            {"peer": "127.0.0.1:21064", "ttl": 5.0}, headers=auth)
        self.assertEqual((status, error), (503, {"error": "ban list is full"}))
        status, _h, upserted = http_request(
            service, "POST", "/rooms/%s/ban" % code,
            {"peer": "127.0.0.1:21000", "reason": "updated", "ttl": 5.0},
            headers=auth)
        self.assertEqual(status, 201)
        self.assertEqual(upserted["ban_count"], 64)
        self.assertEqual(upserted["ban"]["reason"], "updated")
        self.assertEqual(len(room_obj.bans), 64)
        status, _h, lookup = http_request(service, "GET", "/rooms/" + code)
        self.assertEqual(status, 200)
        self.assertEqual(set(lookup), self.LOOKUP_KEYS)
        self.assertEqual(lookup["players"], 1)
        status, _h, listing = http_request(service, "GET", "/rooms")
        self.assertEqual(status, 200)
        entry = [item for item in listing["rooms"]
                 if item["code"] == code][0]
        self.assertEqual(set(entry), self.BROWSER_KEYS)
        self.assertEqual((entry["players"], entry["occupancy"]), (1, 1))
        self.assertNotIn("bans", entry)
        self.assertNotIn("joiners", entry)
        self.assertNotIn("moderation", entry)
        status, _h, unbanned = http_request(
            service, "DELETE", "/rooms/%s/ban/%s"
            % (code, urllib.parse.quote("127.0.0.1:21000", safe="")),
            headers=auth)
        self.assertEqual(status, 200)
        self.assertEqual(unbanned["ban_count"], 63)
        status, _h, added = http_request(
            service, "POST", "/rooms/%s/ban" % code,
            {"peer": "127.0.0.1:21064", "ttl": 5.0}, headers=auth)
        self.assertEqual(status, 201)
        self.assertEqual(added["ban_count"], 64)
        clock.advance(5.1)
        status, _h, after_expiry = http_request(
            service, "POST", "/rooms/%s/ban" % code,
            {"peer": "127.0.0.1:21065", "ttl": 5.0}, headers=auth)
        self.assertEqual(status, 201)
        self.assertEqual(after_expiry["ban_count"], 1)
        self.assertEqual(len(room_obj.bans), 1)

        status, _h, _body = http_request(
            service, "DELETE", "/rooms/" + code, headers=auth)
        self.assertEqual(status, 204)
        status, _h, error = http_request(
            service, "GET", "/rooms/%s/moderation" % code, headers=auth)
        self.assertEqual((status, error), (404, {"error": "unknown room"}))
        status, _h, fresh = http_request(
            service, "POST", "/rooms",
            {"game_host": "127.0.0.1", "game_port": game.getsockname()[1],
             "ttl": 30})
        self.assertEqual(status, 201)
        status, _h, moderation = http_request(
            service, "GET", "/rooms/%s/moderation" % fresh["code"],
            headers={"X-Room-Token": fresh["token"]})
        self.assertEqual(status, 200)
        self.assertEqual((moderation["ban_count"], moderation["bans"]),
                         (0, []))
        status, _h, expiring = http_request(
            service, "POST", "/rooms",
            {"game_host": "127.0.0.1", "game_port": game.getsockname()[1],
             "ttl": 10})
        self.assertEqual(status, 201)
        exp_auth = {"X-Room-Token": expiring["token"]}
        status, _h, _resp = http_request(
            service, "POST", "/rooms/%s/ban" % expiring["code"],
            {"peer": "127.0.0.1:22000", "ttl": 30}, headers=exp_auth)
        self.assertEqual(status, 201)
        clock.advance(11.0)
        status, _h, error = http_request(
            service, "GET", "/rooms/%s/moderation" % expiring["code"],
            headers=exp_auth)
        self.assertEqual((status, error), (404, {"error": "unknown room"}))
        status, _h, error = http_request(
            service, "GET", "/rooms/" + expiring["code"])
        self.assertEqual((status, error), (404, {"error": "unknown room"}))
        status, _h, empty = http_request(
            service, "POST", "/rooms",
            {"game_host": "127.0.0.1", "game_port": game.getsockname()[1],
             "ttl": 30})
        self.assertEqual(status, 201)
        status, _h, moderation = http_request(
            service, "GET", "/rooms/%s/moderation" % empty["code"],
            headers={"X-Room-Token": empty["token"]})
        self.assertEqual(status, 200)
        self.assertEqual(moderation["ban_count"], 0)

    def test_moderation_visibility_lists_peers_bans_and_counts_without_tokens(self):
        service = start_service(self)
        game = udp_socket()
        self.addCleanup(game.close)
        first = udp_socket()
        self.addCleanup(first.close)
        second = udp_socket()
        self.addCleanup(second.close)
        status, _h, created = http_request(
            service, "POST", "/rooms",
            {"game_host": "127.0.0.1", "game_port": game.getsockname()[1],
             "ttl": 30})
        self.assertEqual(status, 201)
        self.assertEqual(set(created), self.CREATE_KEYS)
        code, token = created["code"], created["token"]
        auth = {"X-Room-Token": token}
        relay = (created["relay"]["host"], created["relay"]["port"])
        first.sendto(b"one", relay)
        second.sendto(b"two", relay)
        received = {}
        for _ in range(2):
            data, source = recv_udp(game)
            received[data] = source
        self.assertEqual(set(received), {b"one", b"two"})
        room_obj = service._room_objs[code]
        wait_for(self, lambda: len(room_obj.joiners) == 2, timeout=3.0)
        p1 = "127.0.0.1:%d" % first.getsockname()[1]
        p2 = "127.0.0.1:%d" % second.getsockname()[1]
        drain_udp(game)
        drain_udp(first)
        drain_udp(second)
        status, _h, moderation = http_request(
            service, "GET", "/rooms/%s/moderation" % code, headers=auth)
        self.assertEqual(status, 200)
        self.assertEqual(set(moderation), self.MODERATION_KEYS)
        self.assertEqual((moderation["code"], moderation["scope"]),
                         (code, "udp-relay"))
        self.assertEqual(moderation["joiners"], sorted([p1, p2]))
        self.assertEqual(moderation["joiner_count"], 2)
        self.assertEqual((moderation["bans"], moderation["ban_count"],
                          moderation["max_bans"]), ([], 0, 64))
        self._assert_token_free(token, moderation)
        status, _h, banned = http_request(
            service, "POST", "/rooms/%s/ban" % code,
            {"peer": p1, "reason": "  rude ", "ttl": 30}, headers=auth)
        self.assertEqual(status, 201)
        self._assert_token_free(token, banned)
        status, _h, moderation = http_request(
            service, "GET", "/rooms/%s/moderation" % code, headers=auth)
        self.assertEqual(status, 200)
        self.assertEqual(moderation["joiners"], [p2])
        self.assertEqual(moderation["joiner_count"], 1)
        self.assertEqual(moderation["ban_count"], 1)
        self.assertEqual(len(moderation["bans"]), 1)
        self.assertEqual(moderation["bans"][0]["peer"], p1)
        self.assertEqual(moderation["bans"][0]["reason"], "rude")
        self.assertEqual(moderation["bans"][0]["ttl"], 30.0)
        self.assertGreater(moderation["bans"][0]["expires_in"], 0)
        self.assertLessEqual(moderation["bans"][0]["expires_in"], 30.0)
        drain_udp(game)
        first.sendto(b"banned-after", relay)
        assert_quiet(self, game, 0.3)
        status, _h, lookup = http_request(service, "GET", "/rooms/" + code)
        self.assertEqual(status, 200)
        self.assertEqual(set(lookup), self.LOOKUP_KEYS)
        self.assertEqual(lookup["players"], 1)
        self._assert_token_free(token, lookup)
        status, _h, listing = http_request(service, "GET", "/rooms")
        self.assertEqual(status, 200)
        entry = [item for item in listing["rooms"]
                 if item["code"] == code][0]
        self.assertEqual(set(entry), self.BROWSER_KEYS)
        self.assertEqual((entry["players"], entry["occupancy"]), (1, 1))
        self.assertEqual(entry["state"], "open")
        self._assert_token_free(token, listing)
        status, _h, error = http_request(
            service, "GET", "/rooms/%s/moderation" % code)
        self.assertEqual((status, error), (403, {"error": "bad room token"}))
        self._assert_token_free(
            token, {key: value for key, value in created.items()
                    if key != "token"})
        for peer in (p2, "127.0.0.1:20001"):
            status, _h, resp = http_request(
                service, "POST", "/rooms/%s/ban" % code,
                {"peer": peer, "ttl": 30}, headers=auth)
            self.assertEqual(status, 201)
            self._assert_token_free(token, resp)
        status, _h, moderation = http_request(
            service, "GET", "/rooms/%s/moderation" % code, headers=auth)
        self.assertEqual(status, 200)
        self.assertEqual(moderation["joiners"], [])
        self.assertEqual(moderation["joiner_count"], 0)
        self.assertEqual(moderation["ban_count"], 3)
        self.assertEqual([entry["peer"] for entry in moderation["bans"]],
                         sorted([p1, p2, "127.0.0.1:20001"]))
        self._assert_token_free(token, moderation)
        status, _h, lookup = http_request(service, "GET", "/rooms/" + code)
        self.assertEqual(status, 200)
        self.assertEqual(lookup["players"], 0)

    def _create_room(self, service, game_port, **fields):
        if hasattr(game_port, "getsockname"):
            game_port = game_port.getsockname()[1]
        payload = {"game_host": "127.0.0.1", "game_port": game_port,
                   "ttl": 60}
        payload.update(fields)
        status, _headers, created = http_request(
            service, "POST", "/rooms", payload)
        self.assertEqual(status, 201, created)
        return created

    def _send_control(self, sock, relay, text):
        sock.sendto(rooms_relay.PREFIX + text.encode("ascii"), relay)

    def test_kick_direct_and_bridge_evicts_flow_frees_seat_and_reconnect(self):
        service = start_service(self)
        game = udp_socket()
        self.addCleanup(game.close)
        a = udp_socket()
        self.addCleanup(a.close)
        b = udp_socket()
        self.addCleanup(b.close)
        created = self._create_room(service, game)
        code, token = created["code"], created["token"]
        auth = {"X-Room-Token": token}
        relay = (created["relay"]["host"], created["relay"]["port"])
        fmt_a = "127.0.0.1:%d" % a.getsockname()[1]
        fmt_b = "127.0.0.1:%d" % b.getsockname()[1]
        a.sendto(b"a-hello", relay)
        data, src_a = recv_udp(game)
        self.assertEqual(data, b"a-hello")
        b.sendto(b"b-hello", relay)
        data, src_b = recv_udp(game)
        self.assertEqual(data, b"b-hello")
        self.assertNotEqual(src_a, src_b)
        game.sendto(b"a-reply", src_a)
        self.assertEqual(recv_udp(a)[0], b"a-reply")
        game.sendto(b"b-reply", src_b)
        self.assertEqual(recv_udp(b)[0], b"b-reply")
        status, _h, moderation = http_request(
            service, "GET", "/rooms/%s/moderation" % code, headers=auth)
        self.assertEqual(status, 200)
        self.assertEqual(moderation["joiners"], sorted([fmt_a, fmt_b]))
        drain_udp(game)
        drain_udp(a)
        drain_udp(b)
        status, _h, kick = http_request(
            service, "POST", "/rooms/%s/kick" % code, {"peer": fmt_a},
            headers=auth)
        self.assertEqual(status, 200)
        self.assertEqual(kick, {"ok": True, "peer": fmt_a, "joiners": 1,
                                "occupancy": 1})
        status, _h, lookup = http_request(service, "GET", "/rooms/" + code)
        self.assertEqual((status, lookup["players"]), (200, 1))
        relay_thread = service._threads[code]
        addr_a = a.getsockname()
        addr_b = b.getsockname()
        wait_for(self, lambda: addr_a not in relay_thread._v_by_joiner,
                 timeout=3.0)
        drain_udp(a)
        game.sendto(b"old-reply", src_a)
        assert_quiet(self, a, 0.3)
        drain_udp(b)
        game.sendto(b"b-reply-2", src_b)
        self.assertEqual(recv_udp(b)[0], b"b-reply-2")
        drain_udp(game)
        b.sendto(b"b-after-kick", relay)
        data, src_b2 = recv_udp(game)
        self.assertEqual(data, b"b-after-kick")
        drain_udp(a)
        drain_udp(game)
        a.sendto(b"a-back", relay)
        data, src_a_new = recv_udp(game)
        self.assertEqual(data, b"a-back")
        self.assertNotEqual(src_a_new, src_a)
        status, _h, moderation = http_request(
            service, "GET", "/rooms/%s/moderation" % code, headers=auth)
        self.assertEqual(status, 200)
        self.assertEqual(moderation["joiners"], sorted([fmt_a, fmt_b]))
        game.sendto(b"reply-a2", src_a_new)
        self.assertEqual(recv_udp(a)[0], b"reply-a2")
        drain_udp(game)
        b.sendto(b"b-still", relay)
        data, _src = recv_udp(game)
        self.assertEqual(data, b"b-still")
        drain_udp(game)
        drain_udp(a)
        drain_udp(b)
        room_obj = service._room_objs[code]
        old_gen = room_obj.joiners[addr_a]["gen"]
        old_source = src_a_new
        status, _h, kick2 = http_request(
            service, "POST", "/rooms/%s/kick" % code, {"peer": fmt_a},
            headers=auth)
        self.assertEqual(status, 200)
        a.sendto(b"a-immediate", relay)
        data, src_immediate = recv_udp(game)
        self.assertEqual(data, b"a-immediate")
        self.assertNotEqual(src_immediate, old_source)
        new_gen = room_obj.joiners[addr_a]["gen"]
        self.assertGreater(new_gen, old_gen)
        status, _h, moderation = http_request(
            service, "GET", "/rooms/%s/moderation" % code, headers=auth)
        self.assertEqual(status, 200)
        self.assertEqual(moderation["joiners"], sorted([fmt_a, fmt_b]))
        drain_udp(a)
        game.sendto(b"stale-immediate-reply", old_source)
        assert_quiet(self, a, 0.3)
        drain_udp(game)
        b.sendto(b"b-after-immediate", relay)
        data, _src = recv_udp(game)
        self.assertEqual(data, b"b-after-immediate")

        created_b = self._create_room(service, game)
        code_b, token_b = created_b["code"], created_b["token"]
        auth_b = {"X-Room-Token": token_b}
        relay_b = (created_b["relay"]["host"], created_b["relay"]["port"])
        control = udp_socket()
        self.addCleanup(control.close)
        joiner_a = udp_socket()
        self.addCleanup(joiner_a.close)
        joiner_b = udp_socket()
        self.addCleanup(joiner_b.close)
        flow_a = udp_socket()
        self.addCleanup(flow_a.close)
        flow_b = udp_socket()
        self.addCleanup(flow_b.close)
        self._send_control(control, relay_b, "H " + token_b)
        self.assertEqual(recv_udp(control)[0],
                         rooms_relay.PREFIX + b"OK " + code_b.encode("ascii"))
        ja_addr = joiner_a.getsockname()
        jb_addr = joiner_b.getsockname()
        ja = "127.0.0.1:%d" % ja_addr[1]
        jb = "127.0.0.1:%d" % jb_addr[1]
        joiner_a.sendto(b"a0", relay_b)
        self.assertEqual(recv_udp(control)[0],
                         rooms_relay.PREFIX + ("N " + ja).encode("ascii"))
        self._send_control(flow_a, relay_b, "F %s %s" % (token_b, ja))
        self.assertEqual(recv_udp(flow_a)[0], rooms_relay.PREFIX + b"OK")
        self.assertEqual(recv_udp(flow_a)[0], b"a0")
        joiner_b.sendto(b"b0", relay_b)
        self.assertEqual(recv_udp(control)[0],
                         rooms_relay.PREFIX + ("N " + jb).encode("ascii"))
        self._send_control(flow_b, relay_b, "F %s %s" % (token_b, jb))
        self.assertEqual(recv_udp(flow_b)[0], rooms_relay.PREFIX + b"OK")
        self.assertEqual(recv_udp(flow_b)[0], b"b0")
        joiner_a.sendto(b"a-live", relay_b)
        self.assertEqual(recv_udp(flow_a)[0], b"a-live")
        joiner_b.sendto(b"b-live", relay_b)
        self.assertEqual(recv_udp(flow_b)[0], b"b-live")
        flow_a.sendto(b"reply-a", relay_b)
        self.assertEqual(recv_udp(joiner_a)[0], b"reply-a")
        flow_b.sendto(b"reply-b", relay_b)
        self.assertEqual(recv_udp(joiner_b)[0], b"reply-b")
        drain_udp(flow_a)
        drain_udp(flow_b)
        drain_udp(joiner_a)
        drain_udp(joiner_b)
        drain_udp(control)
        status, _h, kick = http_request(
            service, "POST", "/rooms/%s/kick" % code_b, {"peer": ja},
            headers=auth_b)
        self.assertEqual(status, 200)
        self.assertEqual((kick["joiners"], kick["occupancy"]), (1, 1))
        relay_thread_b = service._threads[code_b]
        wait_for(self, lambda: (ja_addr not in relay_thread_b._flows
                                and ja_addr not in relay_thread_b._pending
                                and flow_a.getsockname()
                                not in relay_thread_b._flow_by_addr),
                 timeout=3.0)
        drain_udp(joiner_a)
        flow_a.sendto(b"stale-reply-a", relay_b)
        assert_quiet(self, joiner_a, 0.3)
        drain_udp(flow_b)
        drain_udp(joiner_b)
        joiner_b.sendto(b"b-ok", relay_b)
        self.assertEqual(recv_udp(flow_b)[0], b"b-ok")
        flow_b.sendto(b"reply-b-ok", relay_b)
        self.assertEqual(recv_udp(joiner_b)[0], b"reply-b-ok")
        drain_udp(control)
        drain_udp(flow_a)
        joiner_a.sendto(b"a-pending", relay_b)
        self.assertEqual(recv_udp(control)[0],
                         rooms_relay.PREFIX + ("N " + ja).encode("ascii"))
        assert_quiet(self, flow_a, 0.3)
        flow_a_new = udp_socket()
        self.addCleanup(flow_a_new.close)
        self._send_control(flow_a_new, relay_b, "F %s %s" % (token_b, ja))
        self.assertEqual(recv_udp(flow_a_new)[0], rooms_relay.PREFIX + b"OK")
        self.assertEqual(recv_udp(flow_a_new)[0], b"a-pending")
        joiner_a.sendto(b"a-live2", relay_b)
        self.assertEqual(recv_udp(flow_a_new)[0], b"a-live2")
        flow_a_new.sendto(b"reply-a2", relay_b)
        self.assertEqual(recv_udp(joiner_a)[0], b"reply-a2")

        created_c = self._create_room(service, game)
        code_c, token_c = created_c["code"], created_c["token"]
        auth_c = {"X-Room-Token": token_c}
        relay_c = (created_c["relay"]["host"], created_c["relay"]["port"])
        control_c = udp_socket()
        self.addCleanup(control_c.close)
        a_sock = udp_socket()
        self.addCleanup(a_sock.close)
        flow_old = udp_socket()
        self.addCleanup(flow_old.close)
        self._send_control(control_c, relay_c, "H " + token_c)
        self.assertEqual(recv_udp(control_c)[0],
                         rooms_relay.PREFIX + b"OK " + code_c.encode("ascii"))
        a_addr = a_sock.getsockname()
        peer = "127.0.0.1:%d" % a_addr[1]
        a_sock.sendto(b"old0", relay_c)
        self.assertEqual(recv_udp(control_c)[0],
                         rooms_relay.PREFIX + ("N " + peer).encode("ascii"))
        self._send_control(flow_old, relay_c, "F %s %s" % (token_c, peer))
        self.assertEqual(recv_udp(flow_old)[0], rooms_relay.PREFIX + b"OK")
        self.assertEqual(recv_udp(flow_old)[0], b"old0")
        a_sock.sendto(b"old1", relay_c)
        self.assertEqual(recv_udp(flow_old)[0], b"old1")
        drain_udp(control_c)
        room_c = service._room_objs[code_c]
        old_gen = room_c.joiners[a_addr]["gen"]
        flow_old_addr = flow_old.getsockname()
        status, _h, kick = http_request(
            service, "POST", "/rooms/%s/kick" % code_c, {"peer": peer},
            headers=auth_c)
        self.assertEqual(status, 200)
        a_sock.sendto(b"fresh1", relay_c)
        a_sock.sendto(b"fresh2", relay_c)
        notices = [recv_udp(control_c)[0] for _ in range(2)]
        self.assertEqual(notices, [rooms_relay.PREFIX + ("N " + peer).encode("ascii")] * 2)
        assert_quiet(self, flow_old, 0.3)
        relay_thread_c = service._threads[code_c]
        wait_for(self, lambda: (a_addr in relay_thread_c._pending
                                and len(relay_thread_c._pending[a_addr]["items"]) == 2),
                 timeout=3.0)
        pending_entry = relay_thread_c._pending[a_addr]
        new_gen = room_c.joiners[a_addr]["gen"]
        self.assertGreater(new_gen, old_gen)
        self.assertEqual(pending_entry["gen"], new_gen)
        self.assertEqual(list(pending_entry["items"]),
                         [b"fresh1", b"fresh2"])
        self.assertNotIn(a_addr, relay_thread_c._flows)
        drain_udp(a_sock)
        flow_old.sendto(b"old-flow-reply", relay_c)
        assert_quiet(self, a_sock, 0.3)
        status, _h, kick = http_request(
            service, "POST", "/rooms/%s/kick" % code_c, {"peer": peer},
            headers=auth_c)
        self.assertEqual(status, 200)
        a_sock.sendto(b"newest", relay_c)
        self.assertEqual(recv_udp(control_c)[0],
                         rooms_relay.PREFIX + ("N " + peer).encode("ascii"))
        wait_for(self, lambda: (a_addr in relay_thread_c._pending
                                and list(relay_thread_c._pending[a_addr]["items"])
                                == [b"newest"]),
                 timeout=3.0)
        newest_gen = room_c.joiners[a_addr]["gen"]
        self.assertGreater(newest_gen, new_gen)
        entry = relay_thread_c._pending[a_addr]
        self.assertEqual(entry["gen"], newest_gen)
        self.assertEqual(list(entry["items"]), [b"newest"])
        flow_new = udp_socket()
        self.addCleanup(flow_new.close)
        self._send_control(flow_new, relay_c, "F %s %s" % (token_c, peer))
        self.assertEqual(recv_udp(flow_new)[0], rooms_relay.PREFIX + b"OK")
        self.assertEqual(recv_udp(flow_new)[0], b"newest")
        assert_quiet(self, flow_new, 0.3)
        self.assertEqual(relay_thread_c._flows[a_addr]["addr"],
                         flow_new.getsockname())
        self.assertEqual(relay_thread_c._flows[a_addr]["gen"], newest_gen)
        self.assertEqual(relay_thread_c._flow_by_addr[flow_new.getsockname()],
                         (a_addr, newest_gen))
        self.assertNotIn(a_addr, relay_thread_c._pending)
        self.assertNotEqual(flow_new.getsockname(), flow_old_addr)
        self.assertNotIn(flow_old_addr, relay_thread_c._flow_by_addr)
        a_sock.sendto(b"after-f", relay_c)
        self.assertEqual(recv_udp(flow_new)[0], b"after-f")
        flow_new.sendto(b"reply-new", relay_c)
        self.assertEqual(recv_udp(a_sock)[0], b"reply-new")

        created_d = self._create_room(service, game)
        code_d, token_d = created_d["code"], created_d["token"]
        relay_d = (created_d["relay"]["host"], created_d["relay"]["port"])
        bad = udp_socket()
        self.addCleanup(bad.close)
        peer_d_sock = udp_socket()
        self.addCleanup(peer_d_sock.close)
        peer_d_sock.sendto(b"d-live", relay_d)
        data, src_d = recv_udp(game)
        self.assertEqual(data, b"d-live")
        game.sendto(b"d-reply", src_d)
        self.assertEqual(recv_udp(peer_d_sock)[0], b"d-reply")
        drain_udp(game)
        drain_udp(peer_d_sock)
        peer_d_sock_addr = peer_d_sock.getsockname()
        peer_d = "127.0.0.1:%d" % peer_d_sock_addr[1]
        token_d_bytes = token_d.encode("ascii")
        for frame in (
                rooms_relay.PREFIX + b"H " + b"\xff\xfe",
                rooms_relay.PREFIX + b"H",
                rooms_relay.PREFIX + b"H " + token_d_bytes + b" extra",
                rooms_relay.PREFIX + b"F " + b"\xff\xfe "
                + peer_d.encode("ascii"),
                rooms_relay.PREFIX + b"F " + token_d_bytes + b" badpeer"):
            bad.sendto(frame, relay_d)
        assert_quiet(self, bad, 0.3)
        relay_thread_d = service._threads[code_d]
        room_d = service._room_objs[code_d]
        self.assertTrue(relay_thread_d.is_alive())
        self.assertIs(service._threads[code_d], relay_thread_d)
        self.assertIs(service._room_objs[code_d], room_d)
        self.assertIsNone(room_d.control_peer)
        peer_d_sock.sendto(b"d-after", relay_d)
        data, src_d2 = recv_udp(game)
        self.assertEqual(data, b"d-after")
        game.sendto(b"d-reply2", src_d2)
        self.assertEqual(recv_udp(peer_d_sock)[0], b"d-reply2")

        created_m = self._create_room(service, game)
        code_m, token_m = created_m["code"], created_m["token"]
        relay_m = (created_m["relay"]["host"], created_m["relay"]["port"])
        control_m = udp_socket()
        self.addCleanup(control_m.close)
        bad_m = udp_socket()
        self.addCleanup(bad_m.close)
        joiner_m = udp_socket()
        self.addCleanup(joiner_m.close)
        flow_m = udp_socket()
        self.addCleanup(flow_m.close)
        self._send_control(control_m, relay_m, "H " + token_m)
        self.assertEqual(recv_udp(control_m)[0],
                         rooms_relay.PREFIX + b"OK " + code_m.encode("ascii"))
        m_addr = joiner_m.getsockname()
        peer_m = "127.0.0.1:%d" % m_addr[1]
        joiner_m.sendto(b"m0", relay_m)
        self.assertEqual(recv_udp(control_m)[0],
                         rooms_relay.PREFIX + ("N " + peer_m).encode("ascii"))
        self._send_control(flow_m, relay_m, "F %s %s" % (token_m, peer_m))
        self.assertEqual(recv_udp(flow_m)[0], rooms_relay.PREFIX + b"OK")
        self.assertEqual(recv_udp(flow_m)[0], b"m0")
        drain_udp(control_m)
        drain_udp(flow_m)
        drain_udp(joiner_m)
        room_m = service._room_objs[code_m]
        relay_thread_m = service._threads[code_m]
        pinned = control_m.getsockname()
        self.assertEqual(room_m.control_peer, pinned)
        flow_m_addr = flow_m.getsockname()
        m_gen = room_m.joiners[m_addr]["gen"]
        token_m_bytes = token_m.encode("ascii")
        for frame in (
                rooms_relay.PREFIX + b"H " + b"\xff\xfe",
                rooms_relay.PREFIX + b"H",
                rooms_relay.PREFIX + b"H " + token_m_bytes + b" extra",
                rooms_relay.PREFIX + b"F " + b"\xff\xfe "
                + peer_m.encode("ascii"),
                rooms_relay.PREFIX + b"F " + token_m_bytes + b" badpeer"):
            bad_m.sendto(frame, relay_m)
        assert_quiet(self, bad_m, 0.3)
        self.assertTrue(relay_thread_m.is_alive())
        self.assertIs(service._threads[code_m], relay_thread_m)
        self.assertIs(service._room_objs[code_m], room_m)
        self.assertEqual(room_m.control_peer, pinned)
        self.assertEqual(relay_thread_m._flows[m_addr]["addr"], flow_m_addr)
        self.assertEqual(relay_thread_m._flows[m_addr]["gen"], m_gen)
        self.assertEqual(relay_thread_m._flow_by_addr[flow_m_addr],
                         (m_addr, m_gen))
        joiner_m.sendto(b"m-after", relay_m)
        self.assertEqual(recv_udp(flow_m)[0], b"m-after")
        flow_m.sendto(b"reply-m", relay_m)
        self.assertEqual(recv_udp(joiner_m)[0], b"reply-m")
        drain_udp(control_m)
        self._send_control(control_m, relay_m, "H " + token_m)
        self.assertEqual(recv_udp(control_m)[0],
                         rooms_relay.PREFIX + b"OK " + code_m.encode("ascii"))

        created_q = self._create_room(service, game, max_joiners=2)
        code_q, token_q = created_q["code"], created_q["token"]
        auth_q = {"X-Room-Token": token_q}
        relay_q = (created_q["relay"]["host"], created_q["relay"]["port"])
        p1 = udp_socket()
        self.addCleanup(p1.close)
        p2 = udp_socket()
        self.addCleanup(p2.close)
        p3 = udp_socket()
        self.addCleanup(p3.close)
        fmt_p1 = "127.0.0.1:%d" % p1.getsockname()[1]
        drain_udp(game)
        p1.sendto(b"p1", relay_q)
        self.assertEqual(recv_udp(game)[0], b"p1")
        p2.sendto(b"p2", relay_q)
        self.assertEqual(recv_udp(game)[0], b"p2")
        room_q = service._room_objs[code_q]
        wait_for(self, lambda: len(room_q.joiners) == 2, timeout=3.0)
        drain_udp(game)
        status, _h, queued = http_request(
            service, "POST", "/rooms/%s/queue" % code_q, {}, headers=auth_q)
        self.assertEqual(status, 201)
        self.assertEqual((queued["state"], queued["position"],
                          queued["queue"], queued["occupancy"]),
                         ("queued", 0, 1, 2))
        status, _h, kick = http_request(
            service, "POST", "/rooms/%s/kick" % code_q, {"peer": fmt_p1},
            headers=auth_q)
        self.assertEqual(status, 200)
        self.assertEqual(set(kick), {"ok", "peer", "joiners", "occupancy"})
        self.assertEqual((kick["joiners"], kick["occupancy"]), (1, 2))
        status, _h, lookup = http_request(service, "GET", "/rooms/" + code_q)
        self.assertEqual((status, lookup["players"]), (200, 1))
        status, _h, ticket_state = http_request(
            service, "GET", "/rooms/%s/queue/%s" % (code_q, queued["ticket"]))
        self.assertEqual(status, 200)
        self.assertEqual((ticket_state["state"], ticket_state["position"],
                          ticket_state["queue"], ticket_state["occupancy"]),
                         ("admitted", None, 0, 2))
        status, _h, listing = http_request(service, "GET", "/rooms")
        entry = [item for item in listing["rooms"]
                 if item["code"] == code_q][0]
        self.assertEqual((entry["players"], entry["reserved"],
                          entry["occupancy"], entry["queue"], entry["state"]),
                         (1, 1, 2, 0, "full"))
        drain_udp(game)
        drain_udp(p3)
        p3.sendto(b"new-peer", relay_q)
        data, src_p3 = recv_udp(game)
        self.assertEqual(data, b"new-peer")
        wait_for(self, lambda: list(room_q.joiners) == [p3.getsockname()],
                 timeout=3.0)
        game.sendto(b"reply-p3", src_p3)
        self.assertEqual(recv_udp(p3)[0], b"reply-p3")

    def test_ban_enforced_on_direct_and_bridge_ingress_until_unban(self):
        service = start_service(self)
        game = udp_socket()
        self.addCleanup(game.close)
        a = udp_socket()
        self.addCleanup(a.close)
        b = udp_socket()
        self.addCleanup(b.close)
        c = udp_socket()
        self.addCleanup(c.close)
        created = self._create_room(service, game)
        code, token = created["code"], created["token"]
        auth = {"X-Room-Token": token}
        relay = (created["relay"]["host"], created["relay"]["port"])
        fmt_a = "127.0.0.1:%d" % a.getsockname()[1]
        fmt_b = "127.0.0.1:%d" % b.getsockname()[1]
        fmt_c = "127.0.0.1:%d" % c.getsockname()[1]
        a.sendto(b"a-join", relay)
        data, src_a = recv_udp(game)
        self.assertEqual(data, b"a-join")
        b.sendto(b"b-join", relay)
        data, src_b = recv_udp(game)
        self.assertEqual(data, b"b-join")
        drain_udp(game)
        drain_udp(a)
        drain_udp(b)
        status, _h, banned = http_request(
            service, "POST", "/rooms/%s/ban" % code,
            {"peer": fmt_a, "reason": "cheat", "ttl": 60}, headers=auth)
        self.assertEqual(status, 201)
        self.assertEqual(set(banned), {"ok", "ban", "ban_count", "max_bans"})
        self.assertEqual(set(banned["ban"]),
                         {"peer", "reason", "ttl", "expires_in"})
        self.assertEqual(banned["ban"]["peer"], fmt_a)
        self.assertEqual(banned["ban"]["reason"], "cheat")
        self.assertEqual(banned["ban"]["ttl"], 60.0)
        self.assertEqual((banned["ban_count"], banned["max_bans"]), (1, 64))
        self._assert_token_free(token, banned)
        status, _h, lookup = http_request(service, "GET", "/rooms/" + code)
        self.assertEqual((status, lookup["players"]), (200, 1))
        relay_thread = service._threads[code]
        addr_a = a.getsockname()
        wait_for(self, lambda: addr_a not in relay_thread._v_by_joiner,
                 timeout=3.0)
        drain_udp(a)
        game.sendto(b"stale-a-reply", src_a)
        assert_quiet(self, a, 0.3)
        drain_udp(game)
        drain_udp(b)
        b.sendto(b"b-after-ban", relay)
        data, src_b2 = recv_udp(game)
        self.assertEqual(data, b"b-after-ban")
        game.sendto(b"reply-b", src_b2)
        self.assertEqual(recv_udp(b)[0], b"reply-b")
        drain_udp(game)
        a.sendto(b"banned-a-1", relay)
        a.sendto(b"banned-a-2", relay)
        assert_quiet(self, game, 0.3)
        status, _h, moderation = http_request(
            service, "GET", "/rooms/%s/moderation" % code, headers=auth)
        self.assertEqual(status, 200)
        self.assertEqual(moderation["joiners"], [fmt_b])
        self.assertEqual((moderation["joiner_count"], moderation["ban_count"]),
                         (1, 1))
        self.assertEqual(moderation["bans"][0]["peer"], fmt_a)
        self.assertEqual(moderation["bans"][0]["reason"], "cheat")
        self.assertEqual(moderation["bans"][0]["ttl"], 60.0)
        self.assertGreater(moderation["bans"][0]["expires_in"], 0)
        self._assert_token_free(token, moderation)
        status, _h, ban_c = http_request(
            service, "POST", "/rooms/%s/ban" % code,
            {"peer": fmt_c, "ttl": 30}, headers=auth)
        self.assertEqual(status, 201)
        self.assertEqual(ban_c["ban_count"], 2)
        self._assert_token_free(token, ban_c)
        drain_udp(game)
        c.sendto(b"c-banned", relay)
        assert_quiet(self, game, 0.3)
        status, _h, moderation = http_request(
            service, "GET", "/rooms/%s/moderation" % code, headers=auth)
        self.assertEqual(status, 200)
        self.assertEqual(moderation["joiners"], [fmt_b])
        self.assertEqual(moderation["ban_count"], 2)
        self.assertEqual([entry["peer"] for entry in moderation["bans"]],
                         sorted([fmt_a, fmt_c]))
        status, _h, unbanned = http_request(
            service, "DELETE", "/rooms/%s/ban/%s"
            % (code, urllib.parse.quote(fmt_a, safe="")), headers=auth)
        self.assertEqual(status, 200)
        self.assertEqual(set(unbanned), {"ok", "peer", "ban_count", "max_bans"})
        self.assertIs(unbanned["ok"], True)
        self.assertEqual((unbanned["peer"], unbanned["ban_count"],
                          unbanned["max_bans"]), (fmt_a, 1, 64))
        self._assert_token_free(token, unbanned)
        drain_udp(game)
        drain_udp(a)
        a.sendto(b"a-unbanned", relay)
        data, src_a_new = recv_udp(game)
        self.assertEqual(data, b"a-unbanned")
        self.assertNotEqual(src_a_new, src_a)
        game.sendto(b"reply-a-unbanned", src_a_new)
        self.assertEqual(recv_udp(a)[0], b"reply-a-unbanned")
        drain_udp(game)
        drain_udp(b)
        b.sendto(b"b-unaffected", relay)
        data, src_b3 = recv_udp(game)
        self.assertEqual(data, b"b-unaffected")
        game.sendto(b"reply-b2", src_b3)
        self.assertEqual(recv_udp(b)[0], b"reply-b2")
        status, _h, moderation = http_request(
            service, "GET", "/rooms/%s/moderation" % code, headers=auth)
        self.assertEqual(status, 200)
        self.assertEqual(moderation["joiners"], sorted([fmt_a, fmt_b]))
        self.assertEqual(moderation["ban_count"], 1)
        self.assertEqual(moderation["bans"][0]["peer"], fmt_c)
        self._assert_token_free(token, moderation)

        created_b = self._create_room(service, game)
        code_b, token_b = created_b["code"], created_b["token"]
        auth_b = {"X-Room-Token": token_b}
        relay_b = (created_b["relay"]["host"], created_b["relay"]["port"])
        control = udp_socket()
        self.addCleanup(control.close)
        ja_sock = udp_socket()
        self.addCleanup(ja_sock.close)
        jb_sock = udp_socket()
        self.addCleanup(jb_sock.close)
        flow_a = udp_socket()
        self.addCleanup(flow_a.close)
        flow_b = udp_socket()
        self.addCleanup(flow_b.close)
        self._send_control(control, relay_b, "H " + token_b)
        self.assertEqual(recv_udp(control)[0],
                         rooms_relay.PREFIX + b"OK " + code_b.encode("ascii"))
        ja_addr = ja_sock.getsockname()
        jb_addr = jb_sock.getsockname()
        ja = "127.0.0.1:%d" % ja_addr[1]
        jb = "127.0.0.1:%d" % jb_addr[1]
        ja_sock.sendto(b"a0", relay_b)
        self.assertEqual(recv_udp(control)[0],
                         rooms_relay.PREFIX + ("N " + ja).encode("ascii"))
        self._send_control(flow_a, relay_b, "F %s %s" % (token_b, ja))
        self.assertEqual(recv_udp(flow_a)[0], rooms_relay.PREFIX + b"OK")
        self.assertEqual(recv_udp(flow_a)[0], b"a0")
        jb_sock.sendto(b"b0", relay_b)
        self.assertEqual(recv_udp(control)[0],
                         rooms_relay.PREFIX + ("N " + jb).encode("ascii"))
        self._send_control(flow_b, relay_b, "F %s %s" % (token_b, jb))
        self.assertEqual(recv_udp(flow_b)[0], rooms_relay.PREFIX + b"OK")
        self.assertEqual(recv_udp(flow_b)[0], b"b0")
        ja_sock.sendto(b"a-live", relay_b)
        self.assertEqual(recv_udp(flow_a)[0], b"a-live")
        jb_sock.sendto(b"b-live", relay_b)
        self.assertEqual(recv_udp(flow_b)[0], b"b-live")
        flow_a.sendto(b"reply-a", relay_b)
        self.assertEqual(recv_udp(ja_sock)[0], b"reply-a")
        flow_b.sendto(b"reply-b", relay_b)
        self.assertEqual(recv_udp(jb_sock)[0], b"reply-b")
        drain_udp(control)
        drain_udp(flow_a)
        drain_udp(flow_b)
        drain_udp(ja_sock)
        drain_udp(jb_sock)
        status, _h, banned_b = http_request(
            service, "POST", "/rooms/%s/ban" % code_b,
            {"peer": ja, "reason": "bridge-ban", "ttl": 60}, headers=auth_b)
        self.assertEqual(status, 201)
        self.assertEqual(banned_b["ban_count"], 1)
        self._assert_token_free(token_b, banned_b)
        drain_udp(control)
        drain_udp(flow_a)
        ja_sock.sendto(b"a-banned", relay_b)
        assert_quiet(self, control, 0.3)
        assert_quiet(self, flow_a, 0.3)
        drain_udp(ja_sock)
        flow_a.sendto(b"old-flow-reply", relay_b)
        assert_quiet(self, ja_sock, 0.3)
        relay_thread_b = service._threads[code_b]
        wait_for(self, lambda: (ja_addr not in relay_thread_b._flows
                                and ja_addr not in relay_thread_b._pending),
                 timeout=3.0)
        drain_udp(flow_b)
        drain_udp(jb_sock)
        jb_sock.sendto(b"b-bridge", relay_b)
        self.assertEqual(recv_udp(flow_b)[0], b"b-bridge")
        flow_b.sendto(b"reply-b-bridge", relay_b)
        self.assertEqual(recv_udp(jb_sock)[0], b"reply-b-bridge")
        drain_udp(flow_a)
        self._send_control(flow_a, relay_b, "F %s %s" % (token_b, ja))
        assert_quiet(self, flow_a, 0.3)
        self.assertNotIn(ja_addr, relay_thread_b._flows)
        self.assertNotIn(flow_a.getsockname(), relay_thread_b._flow_by_addr)
        status, _h, moderation = http_request(
            service, "GET", "/rooms/%s/moderation" % code_b, headers=auth_b)
        self.assertEqual(status, 200)
        self.assertEqual(moderation["joiners"], [jb])
        self.assertEqual(moderation["ban_count"], 1)
        status, _h, unbanned = http_request(
            service, "DELETE", "/rooms/%s/ban/%s"
            % (code_b, urllib.parse.quote(ja, safe="")), headers=auth_b)
        self.assertEqual(status, 200)
        self.assertEqual(unbanned["ban_count"], 0)
        self._assert_token_free(token_b, unbanned)
        status, _h, moderation = http_request(
            service, "GET", "/rooms/%s/moderation" % code_b, headers=auth_b)
        self.assertEqual(status, 200)
        self.assertEqual(moderation["joiners"], [jb])
        self.assertEqual(moderation["ban_count"], 0)
        drain_udp(control)
        drain_udp(flow_a)
        drain_udp(ja_sock)
        ja_sock.sendto(b"a-unbanned0", relay_b)
        self.assertEqual(recv_udp(control)[0],
                         rooms_relay.PREFIX + ("N " + ja).encode("ascii"))
        assert_quiet(self, flow_a, 0.3)
        flow_a2 = udp_socket()
        self.addCleanup(flow_a2.close)
        self._send_control(flow_a2, relay_b, "F %s %s" % (token_b, ja))
        self.assertEqual(recv_udp(flow_a2)[0], rooms_relay.PREFIX + b"OK")
        self.assertEqual(recv_udp(flow_a2)[0], b"a-unbanned0")
        ja_sock.sendto(b"a-live3", relay_b)
        self.assertEqual(recv_udp(flow_a2)[0], b"a-live3")
        flow_a2.sendto(b"reply-a3", relay_b)
        self.assertEqual(recv_udp(ja_sock)[0], b"reply-a3")
        status, _h, moderation = http_request(
            service, "GET", "/rooms/%s/moderation" % code_b, headers=auth_b)
        self.assertEqual(status, 200)
        self.assertEqual(moderation["joiners"], sorted([ja, jb]))
        self.assertEqual((moderation["ban_count"], moderation["bans"]),
                         (0, []))

        created_c = self._create_room(service, game)
        code_c, token_c = created_c["code"], created_c["token"]
        auth_c = {"X-Room-Token": token_c}
        relay_c = (created_c["relay"]["host"], created_c["relay"]["port"])
        control_c = udp_socket()
        self.addCleanup(control_c.close)
        ka_sock = udp_socket()
        self.addCleanup(ka_sock.close)
        kb_sock = udp_socket()
        self.addCleanup(kb_sock.close)
        kflow_a = udp_socket()
        self.addCleanup(kflow_a.close)
        kflow_b = udp_socket()
        self.addCleanup(kflow_b.close)
        self._send_control(control_c, relay_c, "H " + token_c)
        self.assertEqual(recv_udp(control_c)[0],
                         rooms_relay.PREFIX + b"OK " + code_c.encode("ascii"))
        ka_addr = ka_sock.getsockname()
        kb_addr = kb_sock.getsockname()
        ka = "127.0.0.1:%d" % ka_addr[1]
        kb = "127.0.0.1:%d" % kb_addr[1]
        ka_sock.sendto(b"ka0", relay_c)
        self.assertEqual(recv_udp(control_c)[0],
                         rooms_relay.PREFIX + ("N " + ka).encode("ascii"))
        self._send_control(kflow_a, relay_c, "F %s %s" % (token_c, ka))
        self.assertEqual(recv_udp(kflow_a)[0], rooms_relay.PREFIX + b"OK")
        self.assertEqual(recv_udp(kflow_a)[0], b"ka0")
        kb_sock.sendto(b"b-pending", relay_c)
        self.assertEqual(recv_udp(control_c)[0],
                         rooms_relay.PREFIX + ("N " + kb).encode("ascii"))
        drain_udp(control_c)
        drain_udp(kflow_a)
        room_c = service._room_objs[code_c]
        relay_thread_c = service._threads[code_c]
        self.assertEqual(list(relay_thread_c._pending[kb_addr]["items"]),
                         [b"b-pending"])
        responses = []
        status, _h, kick_c = http_request(
            service, "POST", "/rooms/%s/kick" % code_c, {"peer": ka},
            headers=auth_c)
        self.assertEqual(status, 200)
        responses.append(kick_c)
        kflow_a.sendto(rooms_relay.PREFIX + ("F %s %s" % (token_c, ka))
                       .encode("ascii"), relay_c)
        assert_quiet(self, kflow_a, 0.3)
        wait_for(self, lambda: (ka_addr not in relay_thread_c._flows
                                and kflow_a.getsockname()
                                not in relay_thread_c._flow_by_addr),
                 timeout=3.0)
        self.assertIn(kflow_a.getsockname(), relay_thread_c._retired)
        self.assertNotIn(ka_addr, relay_thread_c._pending)
        self.assertEqual(list(relay_thread_c._pending[kb_addr]["items"]),
                         [b"b-pending"])
        self._send_control(kflow_b, relay_c, "F %s %s" % (token_c, kb))
        self.assertEqual(recv_udp(kflow_b)[0], rooms_relay.PREFIX + b"OK")
        self.assertEqual(recv_udp(kflow_b)[0], b"b-pending")
        status, _h, ban_c = http_request(
            service, "POST", "/rooms/%s/ban" % code_c,
            {"peer": kb, "ttl": 60}, headers=auth_c)
        self.assertEqual(status, 201)
        responses.append(ban_c)
        kflow_b.sendto(rooms_relay.PREFIX + ("F %s %s" % (token_c, kb))
                       .encode("ascii"), relay_c)
        assert_quiet(self, kflow_b, 0.3)
        wait_for(self, lambda: (kb_addr not in relay_thread_c._flows
                                and kflow_b.getsockname()
                                not in relay_thread_c._flow_by_addr),
                 timeout=3.0)
        self.assertIn(kflow_b.getsockname(), relay_thread_c._retired)
        self.assertNotIn(kb_addr, relay_thread_c._pending)
        status, _h, moderation = http_request(
            service, "GET", "/rooms/%s/moderation" % code_c, headers=auth_c)
        self.assertEqual(status, 200)
        responses.append(moderation)
        self.assertEqual(moderation["joiners"], [])
        self.assertEqual(moderation["ban_count"], 1)
        self.assertEqual(moderation["bans"][0]["peer"], kb)
        for payload in responses:
            self._assert_token_free(token_c, payload)
        drain_udp(control_c)
        self._send_control(control_c, relay_c, "H " + token_c)
        self.assertEqual(recv_udp(control_c)[0],
                         rooms_relay.PREFIX + b"OK " + code_c.encode("ascii"))

    def test_moderation_concurrent_packets_and_actions_bounded(self):
        service = start_service(self)
        game = udp_socket()
        self.addCleanup(game.close)
        created = self._create_room(service, game, ttl=300, max_joiners=4)
        code, token = created["code"], created["token"]
        auth = {"X-Room-Token": token}
        relay = (created["relay"]["host"], created["relay"]["port"])
        joiners = [udp_socket() for _ in range(4)]
        for sock in joiners:
            self.addCleanup(sock.close)
        peers = ["127.0.0.1:%d" % sock.getsockname()[1] for sock in joiners]
        stop_event = threading.Event()
        workers = []

        def worker(sock, index):
            seq = 0
            while not stop_event.is_set():
                try:
                    sock.sendto(b"w%d-%d" % (index, seq), relay)
                except OSError:
                    break
                seq += 1
                stop_event.wait(0.005)

        for index in range(3):
            thread = threading.Thread(target=worker,
                                      args=(joiners[index], index), daemon=True)
            thread.start()
            workers.append(thread)

        def stop_workers():
            stop_event.set()
            for thread in workers:
                thread.join(2.0)

        self.addCleanup(stop_workers)
        for cycle in range(8):
            p0 = peers[cycle % len(peers)]
            p1 = peers[(cycle + 1) % len(peers)]
            actions = (
                ("POST", "/rooms/%s/ban" % code,
                 {"peer": p0, "reason": "busy", "ttl": 60}, {201}),
                ("POST", "/rooms/%s/kick" % code, {"peer": p1},
                 {200, 404}),
                ("DELETE", "/rooms/%s/ban/%s"
                 % (code, urllib.parse.quote(p0, safe="")), None,
                 {200, 404}),
                ("GET", "/rooms/%s/moderation" % code, None, {200}),
                ("GET", "/rooms/%s" % code, None, {200}),
                ("GET", "/rooms", None, {200}),
                ("GET", "/", None, {200}),
            )
            for method, path, body, allowed in actions:
                status, _headers, payload = http_request(
                    service, method, path, body, headers=auth)
                self.assertIn(status, allowed,
                              (method, path, status, payload))
                self.assertIsInstance(payload, dict, (method, path, payload))
                self._assert_token_free(token, payload)
                if path == "/rooms/%s/moderation" % code:
                    self.assertEqual(set(payload), self.MODERATION_KEYS)
                    self.assertEqual(payload["scope"], "udp-relay")
                    self.assertEqual(payload["joiner_count"],
                                     len(payload["joiners"]))
                    self.assertEqual(payload["ban_count"], len(payload["bans"]))
                    self.assertLessEqual(payload["joiner_count"], 4)
                    self.assertLessEqual(payload["ban_count"], 64)
                    self.assertEqual(payload["max_bans"], 64)
                elif path == "/rooms/%s" % code:
                    self.assertEqual(set(payload), self.LOOKUP_KEYS)
                    self.assertLessEqual(payload["players"], 4)
                elif path == "/rooms":
                    self.assertEqual(set(payload),
                                     {"rooms", "count", "max_rooms"})
                    for entry in payload["rooms"]:
                        self.assertEqual(set(entry), self.BROWSER_KEYS)
                        self.assertLessEqual(entry["players"], 4)
                        self.assertLessEqual(entry["occupancy"], 4)
                elif path == "/":
                    self.assertIs(payload.get("ok"), True)
                elif status == 201:
                    self.assertEqual(set(payload), {"ok", "ban", "ban_count",
                                                    "max_bans"})
                    self.assertLessEqual(payload["ban_count"], 64)
                elif status == 200 and method == "POST":
                    self.assertEqual(set(payload), {"ok", "peer", "joiners",
                                                    "occupancy"})
                    self.assertLessEqual(payload["joiners"], 4)
                    self.assertLessEqual(payload["occupancy"], 4)
                elif status == 200 and method == "DELETE":
                    self.assertEqual(set(payload), {"ok", "peer", "ban_count",
                                                    "max_bans"})
                    self.assertLessEqual(payload["ban_count"], 64)
        stop_event.set()
        for thread in workers:
            thread.join(5.0)
            self.assertFalse(thread.is_alive())

        def drain_all():
            return sum(drain_udp(sock) for sock in [game] + joiners)

        def wait_marker(marker, timeout=3.0):
            stale = 0
            deadline = time.monotonic() + timeout
            game.settimeout(0.02)
            try:
                while time.monotonic() < deadline:
                    try:
                        data, _addr = game.recvfrom(65535)
                    except socket.timeout:
                        continue
                    if data == marker:
                        return stale
                    stale += 1
            finally:
                game.settimeout(2.0)
            self.fail("sentinel marker was not forwarded")

        sentinel = udp_socket()
        self.addCleanup(sentinel.close)
        clean_rounds = 0
        attempts = 0
        while clean_rounds < 2 and attempts < 6:
            attempts += 1
            stale = drain_all()
            marker = b"sentinel-%d" % attempts
            sentinel.sendto(marker, relay)
            stale += wait_marker(marker)
            stale += drain_all()
            clean_rounds = clean_rounds + 1 if stale == 0 else 0
        self.assertEqual(clean_rounds, 2)
        drain_udp(game)
        joiners[0].sendto(b"pre-ban-p0", relay)
        self.assertEqual(recv_udp(game)[0], b"pre-ban-p0")
        drain_udp(game)
        joiners[1].sendto(b"pre-ban-p1", relay)
        self.assertEqual(recv_udp(game)[0], b"pre-ban-p1")
        drain_udp(game)
        status, _h, banned_final = http_request(
            service, "POST", "/rooms/%s/ban" % code,
            {"peer": peers[0], "reason": "final", "ttl": 60}, headers=auth)
        self.assertEqual(status, 201)
        self._assert_token_free(token, banned_final)
        drain_udp(game)
        joiners[0].sendto(b"post-ban-p0", relay)
        assert_quiet(self, game, 0.3)
        drain_udp(game)
        joiners[1].sendto(b"post-ban-p1", relay)
        self.assertEqual(recv_udp(game)[0], b"post-ban-p1")
        relay_thread = service._threads[code]
        room_obj = service._room_objs[code]
        p0_addr = joiners[0].getsockname()

        def maps_bounded():
            return (len(relay_thread._flows) <= 4
                    and len(relay_thread._v_by_joiner) <= 4
                    and len(relay_thread._pending) <= 4
                    and len(relay_thread._flow_by_addr) <= 4
                    and len(relay_thread._v_owner) <= 4
                    and len(room_obj.bans) <= 64
                    and room_obj.occupancy() <= 4)

        wait_for(self, lambda: (p0_addr not in relay_thread._v_by_joiner
                                and maps_bounded()), timeout=3.0)
        status, _h, health = http_request(service, "GET", "/")
        self.assertEqual(status, 200)
        self.assertIs(health.get("ok"), True)


class RelayRateLimitTest(unittest.TestCase):
    def _capture_main(self, argv):
        out = io.StringIO()
        err = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = rooms_relay.main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_rate_limit_constants_validation_cli_and_service_options(self):
        self.assertEqual(rooms_relay.DEFAULT_HTTP_RATE, 100.0)
        self.assertEqual(rooms_relay.DEFAULT_HTTP_BURST, 256.0)
        self.assertEqual(rooms_relay.DEFAULT_UDP_RATE, 500.0)
        self.assertEqual(rooms_relay.DEFAULT_UDP_BURST, 500.0)
        self.assertEqual(rooms_relay.DEFAULT_RATE_TABLE_CAP, 1024)
        self.assertEqual(rooms_relay.MIN_RATE, 0.01)
        self.assertEqual(rooms_relay.MAX_RATE, 100000.0)
        self.assertEqual(rooms_relay.MIN_BURST, 1.0)
        self.assertEqual(rooms_relay.MAX_BURST, 1000000.0)
        self.assertEqual(rooms_relay.MAX_RATE_TABLE_CAP, 65536)

        validate_rate = rooms_relay.validate_rate
        for good in (0.01, 1, 100.0, 100000):
            self.assertEqual(validate_rate(good, "http rate"), float(good))
        for bad in (0, -1, 100000.1, True, False, "1", None,
                    float("nan"), float("inf"), float("-inf"), 10 ** 400):
            with self.assertRaises(rooms_relay.RelayError, msg=repr(bad)):
                validate_rate(bad, "http rate")
        with self.assertRaises(rooms_relay.RelayError) as caught:
            validate_rate(0, "http rate")
        self.assertEqual(
            str(caught.exception),
            "http rate must be between 0.01 and 100000 per second")

        validate_burst = rooms_relay.validate_burst
        for good in (1, 256.0, 1000000):
            self.assertEqual(validate_burst(good, "http burst"), float(good))
        for bad in (0, 0.5, -1, 1000000.1, True, "1", None,
                    float("nan"), float("inf"), 10 ** 400):
            with self.assertRaises(rooms_relay.RelayError, msg=repr(bad)):
                validate_burst(bad, "http burst")
        with self.assertRaises(rooms_relay.RelayError) as caught:
            validate_burst(0, "http burst")
        self.assertEqual(
            str(caught.exception), "http burst must be between 1 and 1000000")

        validate_cap = rooms_relay.validate_rate_table_cap
        for good in (1, 1024, 65536):
            self.assertEqual(validate_cap(good), good)
        for bad in (0, -1, 65537, True, 1.0, "1", None, 10 ** 400):
            with self.assertRaises(rooms_relay.RelayError, msg=repr(bad)):
                validate_cap(bad)
        with self.assertRaises(rooms_relay.RelayError) as caught:
            validate_cap(0)
        self.assertEqual(
            str(caught.exception),
            "rate table cap must be an integer between 1 and 65536")

        clock = FakeClock(1000.0)
        limiter = rooms_relay.TokenBucketLimiter(
            2, 2, capacity=1, clock=clock)
        self.assertEqual(limiter.rate, 2.0)
        self.assertEqual(limiter.burst, 2.0)
        self.assertEqual(limiter.capacity, 1)
        self.assertEqual(limiter.idle_ttl, 1.0)
        for kwargs in ({"rate": 0, "burst": 2},
                       {"rate": 2, "burst": 0},
                       {"rate": 2, "burst": 2, "capacity": 0},
                       {"rate": 2, "burst": 2, "clock": None},
                       {"rate": 2, "burst": 2, "clock": 5}):
            with self.assertRaises(rooms_relay.RelayError, msg=repr(kwargs)):
                rooms_relay.TokenBucketLimiter(**kwargs)

        service = rooms_relay.RoomService(
            http_port=0, udp_port=0, http_rate=0.5, http_burst=1,
            udp_rate=2, udp_burst=2, rate_table_cap=3)
        self.assertEqual(service.http_rate, 0.5)
        self.assertEqual(service.http_burst, 1.0)
        self.assertEqual(service.udp_rate, 2.0)
        self.assertEqual(service.udp_burst, 2.0)
        self.assertEqual(service.rate_table_cap, 3)
        self.assertIsInstance(service.http_limiter,
                              rooms_relay.TokenBucketLimiter)
        self.assertEqual(service.http_limiter.rate, 0.5)
        self.assertEqual(service.http_limiter.burst, 1.0)
        self.assertEqual(service.http_limiter.capacity, 3)
        self.assertEqual(len(service.http_limiter), 0)
        self.assertIsNone(service._httpd)
        self.assertIsNone(service._http_thread)
        self.assertIsNone(service._janitor_thread)
        for kwarg, bad in (("http_rate", 0), ("http_burst", 0),
                           ("udp_rate", float("nan")),
                           ("udp_burst", -1),
                           ("rate_table_cap", 0)):
            with self.assertRaises(rooms_relay.RelayError, msg=kwarg):
                rooms_relay.RoomService(
                    http_port=0, udp_port=0, **{kwarg: bad})

        parser = rooms_relay.build_parser()
        serve = parser.parse_args(["serve"])
        self.assertEqual(serve.http_rate, 100.0)
        self.assertEqual(serve.http_burst, 256.0)
        self.assertEqual(serve.udp_rate, 500.0)
        self.assertEqual(serve.udp_burst, 500.0)
        self.assertEqual(serve.rate_table_cap, 1024)
        flags = parser.parse_args([
            "serve", "--http-rate", "12.5", "--http-burst", "40",
            "--udp-rate", "20", "--udp-burst", "30",
            "--rate-table-cap", "7"])
        self.assertEqual(flags.http_rate, 12.5)
        self.assertEqual(flags.http_burst, 40.0)
        self.assertEqual(flags.udp_rate, 20.0)
        self.assertEqual(flags.udp_burst, 30.0)
        self.assertEqual(flags.rate_table_cap, 7)
        help_code, help_out, _help_err = self._capture_main(
            ["serve", "--help"])
        self.assertEqual(help_code, 0)
        for flag in ("--http-rate", "--http-burst", "--udp-rate",
                     "--udp-burst", "--rate-table-cap"):
            self.assertIn(flag, help_out)
        for argv in (
                ["serve", "--http-rate", "0", "--http-port", "0"],
                ["serve", "--http-rate", "nan", "--http-port", "0"],
                ["serve", "--http-rate", "inf", "--http-port", "0"],
                ["serve", "--http-rate", "1e400", "--http-port", "0"],
                ["serve", "--http-burst", "-1", "--http-port", "0"],
                ["serve", "--udp-rate", "nan", "--http-port", "0"],
                ["serve", "--udp-burst", "0", "--http-port", "0"],
                ["serve", "--rate-table-cap", "0", "--http-port", "0"],
                ["serve", "--rate-table-cap", "65537", "--http-port", "0"]):
            code, _out, err = self._capture_main(argv)
            self.assertEqual(code, 1, argv)
            self.assertIn("error:", err, argv)
            self.assertNotIn("Traceback", err, argv)
        code, _out, err = self._capture_main(
            ["serve", "--http-rate", "nope"])
        self.assertEqual(code, 2)
        self.assertNotIn("Traceback", err)

    def test_rate_limit_table_bounds_pruning_lru_and_thread_safety(self):
        clock = FakeClock(1000.0)
        limiter = rooms_relay.TokenBucketLimiter(
            rate=2.0, burst=2.0, capacity=8, clock=clock)
        self.assertEqual(limiter.allow("A"), (True, 0))
        self.assertEqual(limiter.allow("A"), (True, 0))
        self.assertEqual(limiter.allow("A"), (False, 1))
        self.assertEqual(len(limiter), 1)

        lru = rooms_relay.TokenBucketLimiter(
            rate=1.0, burst=1.0, capacity=2, clock=clock)
        self.assertEqual(lru.allow("A"), (True, 0))
        self.assertEqual(lru.allow("B"), (True, 0))
        self.assertEqual(lru.allow("A"), (False, 1))
        self.assertEqual(lru.allow("C"), (True, 0))
        self.assertEqual(len(lru), 2)
        self.assertEqual(lru.allow("A"), (False, 1))
        self.assertEqual(lru.allow("D"), (True, 0))
        self.assertEqual(lru.allow("A"), (False, 1))
        self.assertEqual(lru.allow("E"), (True, 0))
        self.assertEqual(len(lru), 2)
        for index in range(100):
            self.assertEqual(lru.allow("churn-%d" % index), (True, 0))
            self.assertLessEqual(len(lru), 2)

        expiry = rooms_relay.TokenBucketLimiter(
            rate=2.0, burst=2.0, capacity=2, clock=clock)
        self.assertEqual(expiry.idle_ttl, 1.0)
        self.assertEqual(expiry.allow("A"), (True, 0))
        self.assertEqual(expiry.allow("B"), (True, 0))
        self.assertEqual(len(expiry), 2)
        clock.advance(1.0)
        self.assertEqual(expiry.allow("C"), (True, 0))
        self.assertEqual(len(expiry), 1)
        self.assertEqual(expiry.allow("A"), (True, 0))

        retry = rooms_relay.TokenBucketLimiter(
            rate=0.5, burst=1.0, capacity=4, clock=clock)
        self.assertEqual(retry.allow("K"), (True, 0))
        denied = retry.allow("K")
        self.assertEqual(denied, (False, 2))
        self.assertIsInstance(denied[1], int)
        self.assertGreaterEqual(denied[1], 1)
        clock.advance(1.0)
        denied = retry.allow("K")
        self.assertEqual(denied, (False, 1))
        self.assertIsInstance(denied[1], int)
        self.assertGreaterEqual(denied[1], 1)
        clock.advance(1.0)
        self.assertEqual(retry.allow("K"), (True, 0))

        backwards_clock = FakeClock(1000.0)
        backwards = rooms_relay.TokenBucketLimiter(
            rate=1.0, burst=1.0, capacity=4, clock=backwards_clock)
        self.assertEqual(backwards.allow("K"), (True, 0))
        backwards_clock.now -= 5
        self.assertEqual(backwards.allow("K"), (False, 1))
        backwards_clock.now += 6
        self.assertEqual(backwards.allow("K"), (True, 0))

        clear = rooms_relay.TokenBucketLimiter(
            rate=1.0, burst=2.0, capacity=4, clock=clock)
        self.assertEqual(clear.allow("K"), (True, 0))
        self.assertEqual(len(clear), 1)
        clear.clear()
        self.assertEqual(len(clear), 0)
        self.assertEqual(clear.allow("K"), (True, 0))
        self.assertEqual(clear.allow("K"), (True, 0))
        self.assertEqual(clear.allow("K"), (False, 1))

        shared = rooms_relay.TokenBucketLimiter(
            rate=1.0, burst=20.0, capacity=4, clock=lambda: 500.0)
        results = []
        errors = []
        lock = threading.Lock()
        barrier = threading.Barrier(8)

        def worker():
            try:
                barrier.wait(timeout=5.0)
                local = [shared.allow("shared") for _ in range(10)]
                with lock:
                    results.extend(local)
            except Exception as exc:
                with lock:
                    errors.append(exc)

        threads = [threading.Thread(target=worker, daemon=True)
                   for _ in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(5.0)
            self.assertFalse(thread.is_alive())
        self.assertEqual(errors, [])
        self.assertEqual(len(results), 80)
        allowed = [item for item in results if item[0]]
        denied = [item for item in results if not item[0]]
        self.assertEqual(len(allowed), 20)
        self.assertEqual(len(denied), 60)
        for ok, retry_after in allowed:
            self.assertIs(ok, True)
            self.assertEqual(retry_after, 0)
        for ok, retry_after in denied:
            self.assertIs(ok, False)
            self.assertIsInstance(retry_after, int)
            self.assertGreaterEqual(retry_after, 1)
        self.assertEqual(len(shared), 1)

        distinct = rooms_relay.TokenBucketLimiter(
            rate=1.0, burst=20.0, capacity=4, clock=lambda: 500.0)
        distinct_results = []
        distinct_errors = []
        barrier2 = threading.Barrier(8)

        def distinct_worker(index):
            try:
                barrier2.wait(timeout=5.0)
                local = [distinct.allow("k-%d-%d" % (index, step))
                         for step in range(10)]
                with lock:
                    distinct_results.extend(local)
            except Exception as exc:
                with lock:
                    distinct_errors.append(exc)

        threads = [threading.Thread(target=distinct_worker, args=(index,),
                                    daemon=True)
                   for index in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(5.0)
            self.assertFalse(thread.is_alive())
        self.assertEqual(distinct_errors, [])
        self.assertEqual(len(distinct_results), 80)
        self.assertLessEqual(len(distinct), 4)

    def test_http_rate_limit_429_retry_after_refill_and_no_state_change(self):
        clock = FakeClock(1000.0)
        service = start_service(self, clock=clock, http_rate=0.5,
                                http_burst=1.0, rate_table_cap=8)

        def spoof(index):
            address = "203.0.113.%d" % index
            return {"X-Forwarded-For": address,
                    "Forwarded": "for=%s" % address,
                    "X-Real-IP": address}

        status, headers, payload = http_request(
            service, "GET", "/", headers=spoof(1))
        self.assertEqual(status, 200)
        self.assertEqual(payload, {"ok": True, "rooms": 0})
        self.assertNotIn("Retry-After", headers)

        status, headers, payload = http_request(
            service, "GET", "/", headers=spoof(2))
        self.assertEqual(status, 429)
        self.assertEqual(payload, {"error": "rate limit exceeded"})
        self.assertEqual(headers["Retry-After"], "2")
        self.assertTrue(headers["Retry-After"].isdigit())
        self.assertIn("application/json", headers.get("Content-Type", ""))
        self.assertNotIn("token", json.dumps(payload).lower())
        self.assertEqual(len(service.http_limiter), 1)
        self.assertEqual(service.rooms.count(), 0)

        status, _headers, payload = http_request(
            service, "POST", "/rooms", {}, headers=spoof(3))
        self.assertEqual(status, 429)
        self.assertEqual(payload, {"error": "rate limit exceeded"})
        self.assertEqual(service.rooms.count(), 0)

        status, headers, _payload = http_request(
            service, "HEAD", "/nonexistent", headers=spoof(4))
        self.assertEqual(status, 429)
        self.assertTrue(headers["Retry-After"].isdigit())
        self.assertGreaterEqual(int(headers["Retry-After"]), 1)

        status, headers, payload = http_request(
            service, "GET", "/nope", headers=spoof(5))
        self.assertEqual(status, 429)
        self.assertEqual(payload, {"error": "rate limit exceeded"})
        self.assertTrue(headers["Retry-After"].isdigit())

        clock.advance(1.0)
        status, headers, payload = http_request(
            service, "GET", "/", headers=spoof(6))
        self.assertEqual(status, 429)
        self.assertEqual(payload, {"error": "rate limit exceeded"})
        self.assertEqual(headers["Retry-After"], "1")
        clock.advance(0.5)
        status, headers, _payload = http_request(
            service, "GET", "/", headers=spoof(7))
        self.assertEqual(status, 429)
        self.assertEqual(headers["Retry-After"], "1")
        clock.advance(0.5)
        status, _headers, payload = http_request(
            service, "GET", "/", headers=spoof(8))
        self.assertEqual(status, 200)
        self.assertEqual(payload, {"ok": True, "rooms": 0})
        status, headers, payload = http_request(
            service, "GET", "/", headers=spoof(9))
        self.assertEqual(status, 429)
        self.assertEqual(payload, {"error": "rate limit exceeded"})
        self.assertEqual(headers["Retry-After"], "2")

        clock.advance(2.0)
        status, _headers, created = http_request(
            service, "POST", "/rooms", {}, headers=spoof(10))
        self.assertEqual(status, 201)
        self.assertEqual(set(created),
                         {"code", "token", "ttl", "heartbeat", "relay",
                          "game", "max_joiners"})
        code = created["code"]
        token = created["token"]
        auth = dict(spoof(11))
        auth["X-Room-Token"] = token
        status, headers, payload = http_request(
            service, "DELETE", "/rooms/" + code, headers=auth)
        self.assertEqual(status, 429)
        self.assertEqual(payload, {"error": "rate limit exceeded"})
        self.assertTrue(headers["Retry-After"].isdigit())
        self.assertEqual(service.rooms.count(), 1)
        clock.advance(2.0)
        status, _headers, lookup = http_request(
            service, "GET", "/rooms/" + code, headers=spoof(12))
        self.assertEqual(status, 200)
        self.assertEqual(lookup.get("code"), code)
        clock.advance(2.0)
        status, _headers, _payload = http_request(
            service, "DELETE", "/rooms/" + code, headers=auth)
        self.assertEqual(status, 204)
        self.assertEqual(service.rooms.count(), 0)
        self.assertEqual(len(service.http_limiter), 1)

    def test_udp_rate_limit_drops_excess_recovers_and_preserves_moderation(self):
        clock = FakeClock(1000.0)
        service = start_service(self, clock=clock, udp_rate=2.0,
                                udp_burst=2.0, rate_table_cap=3)
        game = udp_socket()
        self.addCleanup(game.close)
        a = udp_socket()
        self.addCleanup(a.close)
        b = udp_socket()
        self.addCleanup(b.close)
        c = udp_socket()
        self.addCleanup(c.close)
        status, _headers, created = http_request(
            service, "POST", "/rooms",
            {"game_host": "127.0.0.1", "game_port": game.getsockname()[1],
             "ttl": 300})
        self.assertEqual(status, 201)
        code, token = created["code"], created["token"]
        auth = {"X-Room-Token": token}
        relay = (created["relay"]["host"], created["relay"]["port"])
        relay_thread = service._threads[code]
        room_obj = service._room_objs[code]
        self.assertEqual(relay_thread._udp_limiter.rate, 2.0)
        self.assertEqual(relay_thread._udp_limiter.burst, 2.0)
        self.assertEqual(relay_thread._udp_limiter.capacity, 3)
        addr_a = a.getsockname()
        addr_b = b.getsockname()
        addr_c = c.getsockname()
        fmt_a = rooms_relay.format_peer(addr_a)
        fmt_b = rooms_relay.format_peer(addr_b)
        fmt_c = rooms_relay.format_peer(addr_c)

        for payload in (b"a1", b"a2", b"a3"):
            a.sendto(payload, relay)
        received = {recv_udp(game)[0] for _ in range(2)}
        self.assertEqual(received, {b"a1", b"a2"})
        assert_quiet(self, game, 0.3)

        b.sendto(b"b1", relay)
        self.assertEqual(recv_udp(game)[0], b"b1")
        for _ in range(2):
            c.sendto(rooms_relay.PREFIX + b"H bad", relay)
        c.sendto(b"c0", relay)
        b.sendto(b"b2", relay)
        self.assertEqual(recv_udp(game)[0], b"b2")
        assert_quiet(self, game, 0.3)
        self.assertNotIn(addr_c, room_obj.joiners)
        self.assertEqual(drain_udp(c), 0)
        self.assertLessEqual(len(relay_thread._udp_limiter), 3)

        clock.advance(0.5)
        c.sendto(b"c1", relay)
        a.sendto(b"a4", relay)
        a.sendto(b"a5", relay)
        received = {recv_udp(game)[0] for _ in range(2)}
        self.assertEqual(received, {b"c1", b"a4"})
        assert_quiet(self, game, 0.3)
        self.assertIn(addr_c, room_obj.joiners)
        self.assertLessEqual(len(relay_thread._udp_limiter), 3)

        status, _headers, moderation = http_request(
            service, "GET", "/rooms/%s/moderation" % code, headers=auth)
        self.assertEqual(status, 200)
        self.assertEqual(set(moderation),
                         {"code", "scope", "joiners", "joiner_count",
                          "bans", "ban_count", "max_bans"})
        self.assertEqual(moderation["scope"], "udp-relay")
        self.assertEqual(set(moderation["joiners"]),
                         {fmt_a, fmt_b, fmt_c})
        self.assertEqual(moderation["joiner_count"], 3)
        self.assertNotIn(token, json.dumps(moderation))

        status, _headers, banned = http_request(
            service, "POST", "/rooms/%s/ban" % code,
            {"peer": fmt_a, "reason": "flood", "ttl": 60}, headers=auth)
        self.assertEqual(status, 201)
        self.assertNotIn(token, json.dumps(banned))
        wait_for(self, lambda: addr_a not in relay_thread._v_by_joiner,
                 timeout=3.0)
        clock.advance(1.0)
        a.sendto(b"a6", relay)
        b.sendto(b"b3", relay)
        self.assertEqual(recv_udp(game)[0], b"b3")
        assert_quiet(self, game, 0.3)
        self.assertNotIn(addr_a, room_obj.joiners)

        status, _headers, unbanned = http_request(
            service, "DELETE",
            "/rooms/%s/ban/%s"
            % (code, urllib.parse.quote(fmt_a, safe="")), headers=auth)
        self.assertEqual(status, 200)
        self.assertNotIn(token, json.dumps(unbanned))
        clock.advance(1.0)
        a.sendto(b"a7", relay)
        self.assertEqual(recv_udp(game)[0], b"a7")
        wait_for(self, lambda: addr_a in room_obj.joiners, timeout=3.0)
        status, _headers, moderation = http_request(
            service, "GET", "/rooms/%s/moderation" % code, headers=auth)
        self.assertEqual(status, 200)
        self.assertEqual(set(moderation["joiners"]),
                         {fmt_a, fmt_b, fmt_c})
        self.assertNotIn(token, json.dumps(moderation))
        b.sendto(b"b4", relay)
        self.assertEqual(recv_udp(game)[0], b"b4")

        status, _headers, kicked = http_request(
            service, "POST", "/rooms/%s/kick" % code,
            {"peer": fmt_a}, headers=auth)
        self.assertEqual(status, 200)
        self.assertNotIn(token, json.dumps(kicked))
        wait_for(self, lambda: addr_a not in relay_thread._v_by_joiner,
                 timeout=3.0)
        clock.advance(1.0)
        a.sendto(b"a8", relay)
        self.assertEqual(recv_udp(game)[0], b"a8")
        wait_for(self, lambda: addr_a in room_obj.joiners, timeout=3.0)
        self.assertLessEqual(len(relay_thread._udp_limiter), 3)

    def test_udp_bridge_rate_limit_before_pending_and_control(self):
        clock = FakeClock(1000.0)
        service = start_service(self, clock=clock, udp_rate=2.0,
                                udp_burst=2.0, rate_table_cap=4)
        control = udp_socket()
        self.addCleanup(control.close)
        a = udp_socket()
        self.addCleanup(a.close)
        b = udp_socket()
        self.addCleanup(b.close)
        flow = udp_socket()
        self.addCleanup(flow.close)
        status, _headers, created = http_request(
            service, "POST", "/rooms",
            {"game_host": "127.0.0.1", "game_port": 7801, "ttl": 300})
        self.assertEqual(status, 201)
        code, token = created["code"], created["token"]
        relay = (created["relay"]["host"], created["relay"]["port"])
        relay_thread = service._threads[code]
        room_obj = service._room_objs[code]
        self.assertEqual(relay_thread._udp_limiter.rate, 2.0)
        self.assertEqual(relay_thread._udp_limiter.burst, 2.0)
        self.assertEqual(relay_thread._udp_limiter.capacity, 4)
        addr_a = a.getsockname()
        addr_b = b.getsockname()
        fmt_a = rooms_relay.format_peer(addr_a)
        fmt_b = rooms_relay.format_peer(addr_b)

        control.sendto(rooms_relay.PREFIX + b"H " + token.encode("ascii"),
                       relay)
        self.assertEqual(recv_udp(control)[0],
                         rooms_relay.PREFIX + b"OK " + code.encode("ascii"))
        wait_pinned(self, service, code)
        drain_udp(control)

        for payload in (b"p1", b"p2", b"p3"):
            a.sendto(payload, relay)
        for _ in range(2):
            self.assertEqual(recv_udp(control)[0],
                             rooms_relay.PREFIX + b"N "
                             + fmt_a.encode("ascii"))
        assert_quiet(self, control, 0.3)
        self.assertEqual(
            list(relay_thread._pending[addr_a]["items"]),
            [b"p1", b"p2"])
        self.assertIn(addr_a, room_obj.joiners)

        flow.sendto(rooms_relay.PREFIX + b"F " + token.encode("ascii")
                    + b" " + fmt_a.encode("ascii"), relay)
        self.assertEqual(recv_udp(flow)[0], rooms_relay.PREFIX + b"OK")
        self.assertEqual(recv_udp(flow)[0], b"p1")
        self.assertEqual(recv_udp(flow)[0], b"p2")
        assert_quiet(self, flow, 0.3)

        a.sendto(b"p4", relay)
        b.sendto(b"b1", relay)
        self.assertEqual(recv_udp(control)[0],
                         rooms_relay.PREFIX + b"N " + fmt_b.encode("ascii"))
        assert_quiet(self, flow, 0.3)
        self.assertNotIn(addr_a, relay_thread._pending)

        clock.advance(0.5)
        a.sendto(b"p5", relay)
        self.assertEqual(recv_udp(flow)[0], b"p5")
        assert_quiet(self, flow, 0.3)

        flow.sendto(b"reply-a", relay)
        flow.sendto(b"reply-a2", relay)
        self.assertEqual(recv_udp(a)[0], b"reply-a")
        self.assertEqual(recv_udp(a)[0], b"reply-a2")
        flow.sendto(b"reply-a3", relay)
        assert_quiet(self, a, 0.3)
        clock.advance(0.5)
        flow.sendto(b"reply-a4", relay)
        self.assertEqual(recv_udp(a)[0], b"reply-a4")

        control.sendto(rooms_relay.PREFIX + b"H " + token.encode("ascii"),
                       relay)
        self.assertEqual(recv_udp(control)[0],
                         rooms_relay.PREFIX + b"OK " + code.encode("ascii"))
        self.assertLessEqual(len(relay_thread._udp_limiter), 4)
        self.assertLessEqual(len(relay_thread._pending), 4)
        self.assertLessEqual(len(relay_thread._flows), 4)
        self.assertLessEqual(len(relay_thread._flow_by_addr), 4)
        self.assertLessEqual(len(relay_thread._v_by_joiner), 4)


class RelayBanScopeTest(unittest.TestCase):
    BROWSER_KEYS = {"code", "ttl", "expires_in", "players", "reserved",
                    "occupancy", "max_joiners", "queue", "state", "relay",
                    "game"}
    LOOKUP_KEYS = {"code", "ttl", "expires_in", "players", "max_joiners",
                   "relay", "game"}
    CREATE_KEYS = {"code", "token", "ttl", "heartbeat", "relay", "game",
                   "max_joiners"}
    MODERATION_KEYS = {"code", "scope", "joiners", "joiner_count", "bans",
                       "ban_count", "max_bans"}
    BAN_RESPONSE_KEYS = {"ok", "ban", "ban_count", "max_bans"}
    BAN_ENTRY_KEYS = {"peer", "reason", "ttl", "expires_in"}
    UNBAN_RESPONSE_KEYS = {"ok", "peer", "ban_count", "max_bans"}
    PEER_ERROR = "peer must be an IPv4 address and port like 127.0.0.1:7777"
    HOST_BITS_ERROR = "CIDR address has host bits set"

    def _raw_request(self, service, payload):
        with socket.create_connection(("127.0.0.1", service.http_port),
                                      timeout=5) as sock:
            sock.sendall(payload)
            chunks = []
            while True:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                chunks.append(chunk)
        return b"".join(chunks)

    def _assert_token_free(self, token, payload):
        self.assertNotIn(token, json.dumps(payload))

    def _create_room(self, service, game_port, **fields):
        if hasattr(game_port, "getsockname"):
            game_port = game_port.getsockname()[1]
        payload = {"game_host": "127.0.0.1", "game_port": game_port,
                   "ttl": 60}
        payload.update(fields)
        status, _headers, created = http_request(
            service, "POST", "/rooms", payload)
        self.assertEqual(status, 201, created)
        return created

    def test_ban_target_validation_canonicalization_and_error_texts(self):
        self.assertEqual(rooms_relay.MAX_BAN_TARGET_LEN, 21)
        self.assertEqual(rooms_relay.MIN_CIDR_PREFIX, 8)
        self.assertEqual(rooms_relay.MAX_CIDR_PREFIX, 32)
        self.assertEqual(
            rooms_relay.BAN_TARGET_ERROR,
            "peer must be an IPv4 address, address:port or IPv4 CIDR")
        self.assertEqual(
            rooms_relay.CIDR_PREFIX_ERROR,
            "CIDR prefix must be between 8 and 32")
        self.assertEqual(rooms_relay.CIDR_HOST_BITS_ERROR,
                         self.HOST_BITS_ERROR)
        validate = rooms_relay.validate_ban_target
        for value, canonical in (
                ("127.0.0.1:7777", "127.0.0.1:7777"),
                ("127.0.0.1", "127.0.0.1"),
                ("10.0.0.0/24", "10.0.0.0/24"),
                ("10.0.0.0/8", "10.0.0.0/8"),
                ("10.0.0.0/30", "10.0.0.0/30"),
                ("10.0.0.5/32", "10.0.0.5/32"),
                ("192.168.1.0/24", "192.168.1.0/24")):
            self.assertEqual(validate(value), canonical)
        for bad in (None, 123, True, [], "", " "):
            with self.assertRaises(rooms_relay.RelayError,
                                   msg=repr(bad)) as caught:
                validate(bad)
            self.assertEqual(str(caught.exception),
                             rooms_relay.BAN_TARGET_ERROR, repr(bad))
        for bad in ("10.0.0.0/0", "10.0.0.0/7", "10.0.0.0/33"):
            with self.assertRaises(rooms_relay.RelayError,
                                   msg=repr(bad)) as caught:
                validate(bad)
            self.assertEqual(str(caught.exception),
                             rooms_relay.CIDR_PREFIX_ERROR, repr(bad))
        with self.assertRaises(rooms_relay.RelayError) as caught:
            validate("10.0.0.1/24")
        self.assertEqual(str(caught.exception), self.HOST_BITS_ERROR)
        for bad in ("127.0.0.1:0", "127.0.0.1:65536", "127.0.0.1:-1",
                    "127.0.0.1:abc", "127.0.0.1:7777:1", "::1",
                    "[::1]:7777"):
            with self.assertRaises(rooms_relay.RelayError,
                                   msg=repr(bad)) as caught:
                validate(bad)
            self.assertEqual(str(caught.exception), self.PEER_ERROR,
                             repr(bad))
        for bad in ("localhost", "999.0.0.1", "127.0.0.01", "127.1",
                    "2001:db8::/32", "127.0.0.1 ", " 127.0.0.1",
                    "127.0.0.1\n", "127.0.0.1\x00", "10.0.0.0/08",
                    "10.0.0.0/+24", "10.0.0.0/", "/24", "10.0.0.0/24/1",
                    "10.0.0.0:80/24", "10.0.0.0.0/24", "1" * 22,
                    "1" * 5000, "\u00e9", "10.0.0.0/2\xb2"):
            with self.assertRaises(rooms_relay.RelayError,
                                   msg=repr(bad)) as caught:
                validate(bad)
            self.assertEqual(str(caught.exception),
                             rooms_relay.BAN_TARGET_ERROR, repr(bad))
        validate_peer = rooms_relay.validate_peer_address
        with self.assertRaises(rooms_relay.RelayError) as caught:
            validate_peer("127.0.0.1")
        self.assertEqual(str(caught.exception), self.PEER_ERROR)
        self.assertEqual(validate_peer("127.0.0.1:7777"),
                         "127.0.0.1:7777")

    def test_ban_target_api_shapes_auth_encoded_cidr_unban_and_visibility(self):
        service = start_service(self)
        created = self._create_room(service, 7801, ttl=300)
        self.assertEqual(set(created), self.CREATE_KEYS)
        code, token = created["code"], created["token"]
        auth = {"X-Room-Token": token}
        wrong_auth = {"X-Room-Token": "0" * 32}
        base = "/rooms/%s" % code
        responses = []

        for index, (target, reason) in enumerate((
                ("127.0.0.1", "  addr  "),
                ("127.0.0.0/24", ""),
                ("127.0.0.1/32", ""),
                ("127.0.0.1:20001", "")), start=1):
            payload = {"peer": target}
            if reason:
                payload["reason"] = reason
            status, _h, banned = http_request(
                service, "POST", base + "/ban", payload, headers=auth)
            self.assertEqual(status, 201, target)
            self.assertEqual(set(banned), self.BAN_RESPONSE_KEYS)
            self.assertEqual(set(banned["ban"]), self.BAN_ENTRY_KEYS)
            self.assertEqual(banned["ban"]["peer"], target)
            self.assertEqual(banned["ban"]["reason"],
                             "addr" if reason else "")
            self.assertEqual(banned["ban"]["ttl"], 300.0)
            self.assertGreater(banned["ban"]["expires_in"], 0)
            self.assertLessEqual(banned["ban"]["expires_in"], 300.0)
            self.assertEqual((banned["ban_count"], banned["max_bans"]),
                             (index, 64))
            self._assert_token_free(token, banned)
            responses.append(banned)

        status, _h, upserted = http_request(
            service, "POST", base + "/ban",
            {"peer": "127.0.0.1/32", "reason": "refreshed", "ttl": 60},
            headers=auth)
        self.assertEqual(status, 201)
        self.assertEqual(set(upserted), self.BAN_RESPONSE_KEYS)
        self.assertEqual(upserted["ban"]["peer"], "127.0.0.1/32")
        self.assertEqual(upserted["ban"]["reason"], "refreshed")
        self.assertEqual(upserted["ban"]["ttl"], 60.0)
        self.assertEqual(upserted["ban_count"], 4)
        responses.append(upserted)

        status, _h, moderation = http_request(
            service, "GET", base + "/moderation", headers=auth)
        self.assertEqual(status, 200)
        self.assertEqual(set(moderation), self.MODERATION_KEYS)
        self.assertEqual((moderation["code"], moderation["scope"]),
                         (code, "udp-relay"))
        self.assertEqual(
            [entry["peer"] for entry in moderation["bans"]],
            sorted(["127.0.0.1", "127.0.0.0/24", "127.0.0.1/32",
                    "127.0.0.1:20001"]))
        for entry in moderation["bans"]:
            self.assertEqual(set(entry), self.BAN_ENTRY_KEYS)
        self.assertEqual((moderation["ban_count"], moderation["max_bans"]),
                         (4, 64))
        self.assertEqual((moderation["joiners"], moderation["joiner_count"]),
                         ([], 0))
        self._assert_token_free(token, moderation)
        responses.append(moderation)

        for field in ("target", "ip", "cidr", "kind"):
            status, _h, error = http_request(
                service, "POST", base + "/ban",
                {"peer": "127.0.0.1", field: "x"}, headers=auth)
            self.assertEqual(status, 400, field)
            self.assertEqual(error,
                             {"error": "unknown field: %s" % field})

        bad_targets = (
            ("10.0.0.1/24", self.HOST_BITS_ERROR),
            ("10.0.0.0/7", rooms_relay.CIDR_PREFIX_ERROR),
            ("10.0.0.0/33", rooms_relay.CIDR_PREFIX_ERROR),
            ("2001:db8::/32", rooms_relay.BAN_TARGET_ERROR),
            ("127.0.0.1 ", rooms_relay.BAN_TARGET_ERROR),
            ("127.0.0.1\n", rooms_relay.BAN_TARGET_ERROR),
            ("\u00e9", rooms_relay.BAN_TARGET_ERROR),
            ("1" * 22, rooms_relay.BAN_TARGET_ERROR),
            ("127.0.0.1:0", self.PEER_ERROR),
            ("localhost", rooms_relay.BAN_TARGET_ERROR),
        )
        for target, expected_error in bad_targets:
            status, _h, error = http_request(
                service, "POST", base + "/ban", {"peer": target},
                headers=auth)
            self.assertEqual(status, 400, target)
            self.assertEqual(error, {"error": expected_error}, target)

        encoded_cidr = urllib.parse.quote("127.0.0.0/24", safe="")
        endpoints = (
            ("POST", base + "/ban", {"peer": "127.0.0.1"}),
            ("DELETE", base + "/ban/" + encoded_cidr, None),
            ("GET", base + "/moderation", None),
        )
        for headers in (wrong_auth, {}):
            for method, path, body in endpoints:
                status, _h, error = http_request(
                    service, method, path, body, headers=headers)
                self.assertEqual(status, 403, (method, path, headers))
                self.assertEqual(error, {"error": "bad room token"})

        for raw in (
                ("DELETE %s/ban/127.0.0.0%%2F24 HTTP/1.0\r\n"
                 "Host: 127.0.0.1\r\nX-Room-Token: \xff\xfe\r\n\r\n"
                 % base).encode("latin-1"),
                ("GET %s/moderation HTTP/1.0\r\nHost: 127.0.0.1\r\n"
                 "X-Room-Token: \xff\xfe\r\n\r\n"
                 % base).encode("latin-1")):
            raw_response = self._raw_request(service, raw)
            first_line = raw_response.split(b"\r\n", 1)[0]
            self.assertIn(b" 403 ", first_line, first_line)
            self.assertNotIn(b" 500 ", first_line, first_line)
            self.assertIn(b'"bad room token"', raw_response)

        status, _h, unbanned = http_request(
            service, "DELETE", base + "/ban/" + encoded_cidr, headers=auth)
        self.assertEqual(status, 200)
        self.assertEqual(set(unbanned), self.UNBAN_RESPONSE_KEYS)
        self.assertIs(unbanned["ok"], True)
        self.assertEqual((unbanned["peer"], unbanned["ban_count"],
                          unbanned["max_bans"]), ("127.0.0.0/24", 3, 64))
        self._assert_token_free(token, unbanned)
        responses.append(unbanned)

        status, _h, readded = http_request(
            service, "POST", base + "/ban", {"peer": "127.0.0.0/24"},
            headers=auth)
        self.assertEqual(status, 201)
        self.assertEqual(readded["ban_count"], 4)
        status, _h, unbanned_lower = http_request(
            service, "DELETE", base + "/ban/127.0.0.0%2f24", headers=auth)
        self.assertEqual(status, 200)
        self.assertEqual((unbanned_lower["peer"],
                          unbanned_lower["ban_count"]), ("127.0.0.0/24", 3))

        status, _h, error = http_request(
            service, "DELETE", base + "/ban/127.0.0.0/24", headers=auth)
        self.assertEqual((status, error), (404, {"error": "not found"}))
        status, _h, error = http_request(
            service, "DELETE", base + "/ban/" + encoded_cidr + "/x",
            headers=auth)
        self.assertEqual((status, error), (404, {"error": "not found"}))
        status, _h, error = http_request(
            service, "DELETE", base + "/ban/%2e%2e", headers=auth)
        self.assertEqual(status, 400)
        self.assertIn("error", error)
        # double-encoded slash unquotes to %2F and fails target validation
        status, _h, error = http_request(
            service, "DELETE", base + "/ban/127.0.0.0%252F24", headers=auth)
        self.assertEqual(status, 400)
        self.assertEqual(error, {"error": rooms_relay.BAN_TARGET_ERROR})
        for bad_segment in (urllib.parse.quote("\u00e9", safe=""),
                            "1" * 22):
            status, _h, error = http_request(
                service, "DELETE", base + "/ban/" + bad_segment,
                headers=auth)
            self.assertEqual(status, 400, bad_segment)
            self.assertIn("error", error)

        status, _h, error = http_request(
            service, "DELETE", base + "/ban/10.9.9.9", headers=auth)
        self.assertEqual((status, error), (404, {"error": "unknown ban"}))
        status, _h, error = http_request(
            service, "DELETE", base + "/ban/10.9.9.0%2F24", headers=auth)
        self.assertEqual((status, error), (404, {"error": "unknown ban"}))
        status, _h, error = http_request(
            service, "POST", "/rooms/zzzz/ban", {"peer": "127.0.0.1"},
            headers=auth)
        self.assertEqual(status, 400)
        self.assertIn("error", error)
        status, _h, error = http_request(
            service, "GET", "/rooms/ZZZZZZ/moderation", headers=auth)
        self.assertEqual((status, error), (404, {"error": "unknown room"}))

        status, _h, error = http_request(
            service, "POST", base + "/kick", {"peer": "127.0.0.1"},
            headers=auth)
        self.assertEqual(status, 400)
        self.assertIn("error", error)
        status, _h, error = http_request(
            service, "POST", base + "/kick", {"peer": "127.0.0.1:20001"},
            headers=auth)
        self.assertEqual((status, error), (404, {"error": "unknown peer"}))
        status, _h, lookup = http_request(service, "GET", base)
        self.assertEqual(status, 200)
        self.assertEqual(set(lookup), self.LOOKUP_KEYS)
        self._assert_token_free(token, lookup)
        for payload in responses:
            self._assert_token_free(token, payload)

    def test_ban_target_matching_boundaries_ports_and_model_lifecycle(self):
        clock = FakeClock(1000.0)
        rooms = rooms_relay.Rooms(clock=clock)
        room = rooms.create(ttl=300.0)
        cidr_resp = room.add_ban("192.168.1.0/30", "net", 60)
        self.assertEqual(set(cidr_resp), self.BAN_RESPONSE_KEYS)
        self.assertEqual(set(cidr_resp["ban"]), self.BAN_ENTRY_KEYS)
        self.assertEqual(cidr_resp["ban"]["peer"], "192.168.1.0/30")
        room.add_ban("203.0.113.7/32", "host", 60)
        room.add_ban("10.1.2.3", "addr", 60)
        room.add_ban("10.2.3.4:5000", "peer", 60)
        self.assertEqual(len(room.bans), 4)

        for addr in (("192.168.1.0", 4000), ("192.168.1.1", 4001),
                     ("192.168.1.3", 65535), ("203.0.113.7", 1),
                     ("10.1.2.3", 1), ("10.1.2.3", 65535),
                     ("10.2.3.4", 5000)):
            self.assertTrue(room.banned_peer(addr), addr)
        for addr in (("192.168.1.4", 4000), ("192.168.0.255", 4000),
                     ("203.0.113.8", 1), ("10.1.2.4", 1),
                     ("10.2.3.4", 5001), ("10.2.3.5", 5000)):
            self.assertFalse(room.banned_peer(addr), addr)
        self.assertTrue(room.banned_peer("192.168.1.1:4001"))
        self.assertTrue(room.banned_peer("192.168.1.0/30"))
        self.assertTrue(room.banned_peer("10.1.2.3"))
        self.assertFalse(room.banned_peer("192.168.1.4:4000"))
        self.assertFalse(room.banned_peer("not-an-ip:4000"))

        self.assertEqual(room.note_joiner(("192.168.1.1", 4001)), [])
        self.assertNotIn(("192.168.1.1", 4001), room.joiners)
        self.assertIsNone(room.active_generation(("192.168.1.1", 4001)))
        self.assertEqual(room.note_joiner(("10.9.9.9", 4003)), [])
        self.assertIn(("10.9.9.9", 4003), room.joiners)
        self.assertIsNotNone(room.active_generation(("10.9.9.9", 4003)))

        rooms2 = rooms_relay.Rooms(clock=clock, max_joiners=3)
        room2 = rooms2.create(ttl=300.0)
        self.assertEqual(room2.note_joiner(("192.168.1.1", 4001)), [])
        self.assertEqual(room2.note_joiner(("192.168.1.2", 4002)), [])
        self.assertEqual(room2.note_joiner(("10.9.9.9", 4003)), [])
        queued = rooms2.join_queue(room2.code, player="queued")
        self.assertEqual((queued["state"], queued["position"],
                          queued["occupancy"]), ("queued", 0, 3))
        self.assertEqual(room2.add_ban("192.168.1.0/30", "net", 60)[
            "ban_count"], 1)
        self.assertEqual(list(room2.joiners), [("10.9.9.9", 4003)])
        self.assertEqual(room2.occupancy(), 2)
        ticket_state = rooms2.queue_status(room2.code, queued["ticket"])
        self.assertEqual(ticket_state["state"], "admitted")
        self.assertIsNone(ticket_state["position"])
        self.assertIn(queued["ticket"], room2.admitted)
        self.assertEqual(len(room2.queue), 0)

        room3 = rooms.create(ttl=300.0)
        for target in ("10.1.2.3", "10.1.2.3/32", "10.1.2.3:5000",
                       "10.1.2.0/24"):
            resp = room3.add_ban(target, "dup", 60)
            self.assertEqual(resp["ban"]["peer"], target)
        self.assertEqual(sorted(room3.bans),
                         sorted(["10.1.2.3", "10.1.2.3/32",
                                 "10.1.2.3:5000", "10.1.2.0/24"]))
        refreshed = room3.add_ban("10.1.2.3/32", "new", 90)
        self.assertEqual(refreshed["ban_count"], 4)
        self.assertEqual(refreshed["ban"]["reason"], "new")
        self.assertEqual(refreshed["ban"]["ttl"], 90.0)
        room3.remove_ban("10.1.2.3")
        self.assertTrue(room3.banned_peer(("10.1.2.3", 1)))
        room3.remove_ban("10.1.2.3/32")
        self.assertTrue(room3.banned_peer(("10.1.2.3", 1)))
        room3.remove_ban("10.1.2.0/24")
        self.assertFalse(room3.banned_peer(("10.1.2.3", 1)))
        self.assertTrue(room3.banned_peer(("10.1.2.3", 5000)))
        with self.assertRaises(rooms_relay.UnknownPeer):
            room3.remove_ban("10.1.2.3")
        room3.remove_ban("10.1.2.3:5000")
        self.assertFalse(room3.banned_peer(("10.1.2.3", 5000)))

        room4 = rooms.create(ttl=300.0)
        room4.add_ban("10.7.0.0/24", "ttl", 5)
        self.assertTrue(room4.banned_peer(("10.7.0.1", 4000)))
        clock.advance(4.0)
        self.assertTrue(room4.banned_peer(("10.7.0.1", 4000)))
        clock.advance(1.1)
        self.assertFalse(room4.banned_peer(("10.7.0.1", 4000)))
        self.assertEqual(room4.moderation_view()["ban_count"], 0)
        room4.add_ban("10.8.0.1", "old", 5)
        clock.advance(5.1)
        resp = room4.add_ban("10.8.0.2", "fresh", 30)
        self.assertEqual(resp["ban_count"], 1)
        self.assertEqual(sorted(room4.bans), ["10.8.0.2"])
        room4.add_ban("10.8.0.0/24", "old", 5)
        clock.advance(5.1)
        with self.assertRaises(rooms_relay.UnknownPeer):
            room4.remove_ban("10.8.0.0/24")
        self.assertEqual(room4.moderation_view()["ban_count"], 1)
        room4.add_ban("10.11.0.5", "ingress", 5)
        clock.advance(5.1)
        self.assertEqual(room4.note_joiner(("10.11.0.5", 4000)), [])
        self.assertIn(("10.11.0.5", 4000), room4.joiners)

    def test_loopback_address_ban_blocks_new_source_port_and_exact_peer_contrast(self):
        service = start_service(self)
        game = udp_socket()
        self.addCleanup(game.close)
        a = udp_socket()
        self.addCleanup(a.close)
        created = self._create_room(service, game, ttl=60)
        code, token = created["code"], created["token"]
        auth = {"X-Room-Token": token}
        relay = (created["relay"]["host"], created["relay"]["port"])
        base = "/rooms/%s" % code
        room_obj = service._room_objs[code]
        relay_thread = service._threads[code]
        addr_a = a.getsockname()
        fmt_a = "127.0.0.1:%d" % addr_a[1]

        a.sendto(b"a-join", relay)
        data, src_a = recv_udp(game)
        self.assertEqual(data, b"a-join")
        wait_for(self, lambda: addr_a in room_obj.joiners, timeout=3.0)
        drain_udp(game)
        drain_udp(a)

        status, _h, banned_exact = http_request(
            service, "POST", base + "/ban",
            {"peer": fmt_a, "reason": "port", "ttl": 60}, headers=auth)
        self.assertEqual(status, 201)
        self.assertEqual(set(banned_exact), self.BAN_RESPONSE_KEYS)
        self.assertEqual(set(banned_exact["ban"]), self.BAN_ENTRY_KEYS)
        self.assertEqual(banned_exact["ban"]["peer"], fmt_a)
        self._assert_token_free(token, banned_exact)
        wait_for(self, lambda: (addr_a not in room_obj.joiners
                                and addr_a not in relay_thread._v_by_joiner),
                 timeout=3.0)
        drain_udp(game)
        drain_udp(a)
        game.sendto(b"stale-a-reply", src_a)
        assert_quiet(self, a, 0.3)
        a.sendto(b"a-old-port-blocked", relay)
        assert_quiet(self, game, 0.3)

        a2 = udp_socket()
        self.addCleanup(a2.close)
        addr_a2 = a2.getsockname()
        a2.sendto(b"a2-new-port", relay)
        data, src_a2 = recv_udp(game)
        self.assertEqual(data, b"a2-new-port")
        self.assertNotEqual(src_a2, src_a)
        wait_for(self, lambda: addr_a2 in room_obj.joiners, timeout=3.0)
        drain_udp(game)
        drain_udp(a)
        a.sendto(b"a-old-port-still-blocked", relay)
        assert_quiet(self, game, 0.3)
        game.sendto(b"reply-a2", src_a2)
        self.assertEqual(recv_udp(a2)[0], b"reply-a2")
        drain_udp(a2)

        status, _h, unbanned_exact = http_request(
            service, "DELETE",
            base + "/ban/" + urllib.parse.quote(fmt_a, safe=""),
            headers=auth)
        self.assertEqual(status, 200)
        self.assertEqual(set(unbanned_exact), self.UNBAN_RESPONSE_KEYS)
        self.assertEqual((unbanned_exact["peer"],
                          unbanned_exact["ban_count"]), (fmt_a, 0))
        drain_udp(game)
        drain_udp(a2)
        a2.sendto(b"a2-live-before-addr-ban", relay)
        data, src_a2_live = recv_udp(game)
        self.assertEqual(data, b"a2-live-before-addr-ban")
        wait_for(self, lambda: addr_a2 in room_obj.joiners, timeout=3.0)
        drain_udp(game)

        status, _h, banned_addr = http_request(
            service, "POST", base + "/ban",
            {"peer": "127.0.0.1", "reason": "address", "ttl": 60},
            headers=auth)
        self.assertEqual(status, 201)
        self.assertEqual(set(banned_addr), self.BAN_RESPONSE_KEYS)
        self.assertEqual(banned_addr["ban"]["peer"], "127.0.0.1")
        self.assertEqual(banned_addr["ban"]["reason"], "address")
        self.assertEqual(banned_addr["ban_count"], 1)
        self._assert_token_free(token, banned_addr)
        wait_for(self, lambda: (addr_a2 not in room_obj.joiners
                                and addr_a2 not in relay_thread._v_by_joiner),
                 timeout=3.0)
        drain_udp(game)
        drain_udp(a2)
        game.sendto(b"stale-a2-reply", src_a2_live)
        assert_quiet(self, a2, 0.3)

        a3 = udp_socket()
        self.addCleanup(a3.close)
        addr_a3 = a3.getsockname()
        drain_udp(game)
        a.sendto(b"a-old-port-after-addr-ban", relay)
        a2.sendto(b"a2-same-port-after-addr-ban", relay)
        a3.sendto(b"a3-new-port-after-addr-ban", relay)
        assert_quiet(self, game, 0.3)
        self.assertNotIn(addr_a, room_obj.joiners)
        self.assertNotIn(addr_a2, room_obj.joiners)
        self.assertNotIn(addr_a3, room_obj.joiners)

        status, _h, moderation = http_request(
            service, "GET", base + "/moderation", headers=auth)
        self.assertEqual(status, 200)
        self.assertEqual(set(moderation), self.MODERATION_KEYS)
        self.assertEqual(moderation["joiners"], [])
        self.assertEqual(moderation["ban_count"], 1)
        self.assertEqual(moderation["bans"][0]["peer"], "127.0.0.1")
        self._assert_token_free(token, moderation)

        seat_gate = udp_socket()
        self.addCleanup(seat_gate.close)
        created_small = self._create_room(service, game, ttl=60,
                                          max_joiners=1)
        code_small, token_small = created_small["code"], created_small["token"]
        auth_small = {"X-Room-Token": token_small}
        base_small = "/rooms/%s" % code_small
        relay_small = (created_small["relay"]["host"],
                       created_small["relay"]["port"])
        room_small = service._room_objs[code_small]
        seat_addr = seat_gate.getsockname()
        drain_udp(game)
        drain_udp(seat_gate)
        seat_gate.sendto(b"seat-join", relay_small)
        self.assertEqual(recv_udp(game)[0], b"seat-join")
        wait_for(self, lambda: seat_addr in room_small.joiners, timeout=3.0)
        status, _h, ticket = http_request(
            service, "POST", base_small + "/queue", {"player": "queued"})
        self.assertEqual(status, 201)
        self.assertEqual((ticket["state"], ticket["position"],
                          ticket["occupancy"]), ("queued", 0, 1))
        status, _h, banned_small = http_request(
            service, "POST", base_small + "/ban",
            {"peer": "127.0.0.1", "ttl": 60}, headers=auth_small)
        self.assertEqual(status, 201)
        self.assertEqual(banned_small["ban_count"], 1)
        status, _h, lookup_small = http_request(
            service, "GET", base_small)
        self.assertEqual(status, 200)
        self.assertEqual(set(lookup_small), self.LOOKUP_KEYS)
        self.assertEqual((lookup_small["players"],
                          lookup_small["max_joiners"]), (0, 1))
        status, _h, listing = http_request(service, "GET", "/rooms")
        self.assertEqual(status, 200)
        entry = [item for item in listing["rooms"]
                 if item["code"] == code_small][0]
        self.assertEqual(set(entry), self.BROWSER_KEYS)
        self.assertEqual((entry["players"], entry["reserved"],
                          entry["occupancy"], entry["queue"], entry["state"]),
                         (0, 1, 1, 0, "full"))
        status, _h, promoted = http_request(
            service, "GET", base_small + "/queue/" + ticket["ticket"])
        self.assertEqual(status, 200)
        self.assertEqual((promoted["state"], promoted["position"]),
                         ("admitted", None))
        self.assertNotIn(seat_addr, room_small.joiners)

        status, _h, unbanned_addr = http_request(
            service, "DELETE", base + "/ban/127.0.0.1", headers=auth)
        self.assertEqual(status, 200)
        self.assertEqual(set(unbanned_addr), self.UNBAN_RESPONSE_KEYS)
        self.assertEqual((unbanned_addr["peer"],
                          unbanned_addr["ban_count"]), ("127.0.0.1", 0))
        self._assert_token_free(token, unbanned_addr)
        drain_udp(game)
        drain_udp(a2)
        drain_udp(a3)
        a2.sendto(b"a2-after-unban", relay)
        data, src_a2_new = recv_udp(game)
        self.assertEqual(data, b"a2-after-unban")
        a3.sendto(b"a3-after-unban", relay)
        data, src_a3_new = recv_udp(game)
        self.assertEqual(data, b"a3-after-unban")
        game.sendto(b"reply-a2-after", src_a2_new)
        self.assertEqual(recv_udp(a2)[0], b"reply-a2-after")
        game.sendto(b"reply-a3-after", src_a3_new)
        self.assertEqual(recv_udp(a3)[0], b"reply-a3-after")
        wait_for(self, lambda: (addr_a2 in room_obj.joiners
                                and addr_a3 in room_obj.joiners), timeout=3.0)
        status, _h, moderation = http_request(
            service, "GET", base + "/moderation", headers=auth)
        self.assertEqual(status, 200)
        self.assertEqual(moderation["ban_count"], 0)
        self.assertEqual(moderation["bans"], [])
        self.assertEqual(moderation["joiners"],
                         sorted(["127.0.0.1:%d" % addr_a2[1],
                                 "127.0.0.1:%d" % addr_a3[1]]))
        self._assert_token_free(token, moderation)

    def test_bridge_cidr_ban_teardown_and_host_control_while_banned(self):
        service = start_service(self)
        game = udp_socket()
        self.addCleanup(game.close)
        control = udp_socket()
        self.addCleanup(control.close)
        a = udp_socket()
        self.addCleanup(a.close)
        flow = udp_socket()
        self.addCleanup(flow.close)
        created = self._create_room(service, game, ttl=60)
        code, token = created["code"], created["token"]
        auth = {"X-Room-Token": token}
        relay = (created["relay"]["host"], created["relay"]["port"])
        base = "/rooms/%s" % code
        room_obj = service._room_objs[code]
        relay_thread = service._threads[code]
        addr_a = a.getsockname()
        flow_addr = flow.getsockname()
        ja = "127.0.0.1:%d" % addr_a[1]
        responses = []

        control.sendto(rooms_relay.PREFIX + ("H %s" % token).encode("ascii"),
                       relay)
        ack, _src = recv_udp(control)
        self.assertEqual(ack, rooms_relay.PREFIX + b"OK "
                         + code.encode("ascii"))
        wait_for(self, lambda: room_obj.control_peer == control.getsockname(),
                 timeout=3.0)
        a.sendto(b"a0", relay)
        notice, _src = recv_udp(control)
        self.assertEqual(notice, rooms_relay.PREFIX
                         + ("N %s" % ja).encode("ascii"))
        flow.sendto(rooms_relay.PREFIX
                    + ("F %s %s" % (token, ja)).encode("ascii"), relay)
        self.assertEqual(recv_udp(flow)[0], rooms_relay.PREFIX + b"OK")
        self.assertEqual(recv_udp(flow)[0], b"a0")
        a.sendto(b"a-live", relay)
        self.assertEqual(recv_udp(flow)[0], b"a-live")
        flow.sendto(b"reply-a", relay)
        self.assertEqual(recv_udp(a)[0], b"reply-a")
        drain_udp(control)
        drain_udp(flow)
        drain_udp(a)
        drain_udp(game)

        status, _h, banned = http_request(
            service, "POST", base + "/ban",
            {"peer": "127.0.0.0/8", "reason": "cidr", "ttl": 60},
            headers=auth)
        self.assertEqual(status, 201)
        self.assertEqual(set(banned), self.BAN_RESPONSE_KEYS)
        self.assertEqual(set(banned["ban"]), self.BAN_ENTRY_KEYS)
        self.assertEqual(banned["ban"]["peer"], "127.0.0.0/8")
        self.assertEqual(banned["ban_count"], 1)
        self._assert_token_free(token, banned)
        responses.append(banned)
        wait_for(self, lambda: (addr_a not in room_obj.joiners
                                and addr_a not in relay_thread._flows
                                and addr_a not in relay_thread._pending
                                and flow_addr not in relay_thread._flow_by_addr),
                 timeout=3.0)
        drain_udp(control)
        drain_udp(flow)
        drain_udp(a)
        drain_udp(game)
        flow.sendto(b"old-flow-reply", relay)
        assert_quiet(self, a, 0.3)
        a2 = udp_socket()
        self.addCleanup(a2.close)
        a.sendto(b"a-banned-old", relay)
        a2.sendto(b"a-banned-new", relay)
        assert_quiet(self, control, 0.3)
        assert_quiet(self, flow, 0.3)
        assert_quiet(self, game, 0.3)
        self.assertEqual(list(room_obj.joiners), [])
        flow.sendto(rooms_relay.PREFIX
                    + ("F %s %s" % (token, ja)).encode("ascii"), relay)
        assert_quiet(self, flow, 0.3)
        self.assertNotIn(addr_a, relay_thread._flows)

        drain_udp(control)
        control.sendto(rooms_relay.PREFIX + ("H %s" % token).encode("ascii"),
                       relay)
        ack2, _src = recv_udp(control)
        self.assertEqual(ack2, rooms_relay.PREFIX + b"OK "
                         + code.encode("ascii"))
        status, _h, moderation = http_request(
            service, "GET", base + "/moderation", headers=auth)
        self.assertEqual(status, 200)
        self.assertEqual((moderation["ban_count"], moderation["joiners"]),
                         (1, []))
        self.assertEqual(moderation["bans"][0]["peer"], "127.0.0.0/8")
        self._assert_token_free(token, moderation)
        responses.append(moderation)

        status, _h, unbanned = http_request(
            service, "DELETE",
            base + "/ban/" + urllib.parse.quote("127.0.0.0/8", safe=""),
            headers=auth)
        self.assertEqual(status, 200)
        self.assertEqual(set(unbanned), self.UNBAN_RESPONSE_KEYS)
        self.assertEqual((unbanned["peer"], unbanned["ban_count"]),
                         ("127.0.0.0/8", 0))
        self._assert_token_free(token, unbanned)
        responses.append(unbanned)

        flow2 = udp_socket()
        self.addCleanup(flow2.close)
        drain_udp(control)
        drain_udp(a)
        drain_udp(flow2)
        a.sendto(b"u1", relay)
        self.assertEqual(recv_udp(control)[0],
                         rooms_relay.PREFIX + ("N %s" % ja).encode("ascii"))
        a.sendto(b"u2", relay)
        self.assertEqual(recv_udp(control)[0],
                         rooms_relay.PREFIX + ("N %s" % ja).encode("ascii"))
        self.assertEqual(list(relay_thread._pending[addr_a]["items"]),
                         [b"u1", b"u2"])
        flow2.sendto(rooms_relay.PREFIX
                     + ("F %s %s" % (token, ja)).encode("ascii"), relay)
        self.assertEqual(recv_udp(flow2)[0], rooms_relay.PREFIX + b"OK")
        self.assertEqual(recv_udp(flow2)[0], b"u1")
        self.assertEqual(recv_udp(flow2)[0], b"u2")
        assert_quiet(self, flow2, 0.3)
        flow2.sendto(b"reply-after", relay)
        self.assertEqual(recv_udp(a)[0], b"reply-after")
        status, _h, moderation = http_request(
            service, "GET", base + "/moderation", headers=auth)
        self.assertEqual(status, 200)
        self.assertEqual(moderation["ban_count"], 0)
        self.assertEqual(moderation["bans"], [])
        self.assertEqual(moderation["joiners"], [ja])
        self._assert_token_free(token, moderation)
        responses.append(moderation)
        for payload in responses:
            self._assert_token_free(token, payload)

    def test_ban_targets_capacity_upsert_ttl_room_lifecycle_and_concurrent_api(self):
        service = start_service(self, clock=FakeClock(1000.0))
        created = self._create_room(service, 7801, ttl=3600)
        code, token = created["code"], created["token"]
        auth = {"X-Room-Token": token}
        base = "/rooms/%s" % code
        room_obj = service._room_objs[code]
        targets = (["127.0.0.1:%d" % port for port in range(23000, 23022)]
                   + ["10.20.0.%d" % octet for octet in range(0, 21)]
                   + ["10.30.%d.0/24" % index for index in range(0, 21)])
        self.assertEqual(len(targets), 64)
        self.assertEqual(len(set(targets)), 64)
        for index, target in enumerate(targets, start=1):
            status, _h, resp = http_request(
                service, "POST", base + "/ban",
                {"peer": target, "reason": "mix", "ttl": 300}, headers=auth)
            self.assertEqual(status, 201, target)
            self.assertEqual(resp["ban"]["peer"], target)
            self.assertEqual(resp["ban_count"], index)
        self.assertEqual(len(room_obj.bans), 64)
        for extra in ("127.0.0.1:23022", "10.20.0.21", "10.30.21.0/24"):
            status, _h, error = http_request(
                service, "POST", base + "/ban",
                {"peer": extra, "ttl": 300}, headers=auth)
            self.assertEqual((status, error),
                             (503, {"error": "ban list is full"}), extra)
        for target, reason, ttl in (
                ("127.0.0.1:23000", "u-peer", 60),
                ("10.20.0.0", "u-addr", 90),
                ("10.30.0.0/24", "u-cidr", 120)):
            status, _h, upserted = http_request(
                service, "POST", base + "/ban",
                {"peer": target, "reason": reason, "ttl": ttl}, headers=auth)
            self.assertEqual(status, 201, target)
            self.assertEqual(upserted["ban_count"], 64)
            self.assertEqual(upserted["ban"]["peer"], target)
            self.assertEqual(upserted["ban"]["reason"], reason)
            self.assertEqual(upserted["ban"]["ttl"], float(ttl))
        self.assertEqual(len(room_obj.bans), 64)
        status, _h, unbanned = http_request(
            service, "DELETE",
            base + "/ban/" + urllib.parse.quote("10.30.0.0/24", safe=""),
            headers=auth)
        self.assertEqual(status, 200)
        self.assertEqual((unbanned["peer"], unbanned["ban_count"]),
                         ("10.30.0.0/24", 63))
        status, _h, added = http_request(
            service, "POST", base + "/ban",
            {"peer": "10.50.0.0/24", "ttl": 300}, headers=auth)
        self.assertEqual(status, 201)
        self.assertEqual(added["ban_count"], 64)
        self.assertEqual(len(room_obj.bans), 64)

        created_dup = self._create_room(service, 7801, ttl=3600)
        base_dup = "/rooms/%s" % created_dup["code"]
        auth_dup = {"X-Room-Token": created_dup["token"]}
        for index, target in enumerate(
                ("10.40.0.1", "10.40.0.1/32", "10.40.0.1:4444"), start=1):
            status, _h, resp = http_request(
                service, "POST", base_dup + "/ban",
                {"peer": target, "ttl": 300}, headers=auth_dup)
            self.assertEqual(status, 201, target)
            self.assertEqual(resp["ban"]["peer"], target)
            self.assertEqual(resp["ban_count"], index)

        clock = FakeClock(2000.0)
        service_ttl = start_service(self, clock=clock)
        game = udp_socket()
        self.addCleanup(game.close)
        joiner = udp_socket()
        self.addCleanup(joiner.close)
        created_ttl = self._create_room(service_ttl, game, ttl=3600)
        code_ttl, token_ttl = created_ttl["code"], created_ttl["token"]
        auth_ttl = {"X-Room-Token": token_ttl}
        base_ttl = "/rooms/%s" % code_ttl
        relay_ttl = (created_ttl["relay"]["host"],
                     created_ttl["relay"]["port"])
        status, _h, banned_ttl = http_request(
            service_ttl, "POST", base_ttl + "/ban",
            {"peer": "127.0.0.1", "ttl": 5}, headers=auth_ttl)
        self.assertEqual(status, 201)
        self.assertEqual(banned_ttl["ban"]["peer"], "127.0.0.1")
        drain_udp(game)
        joiner.sendto(b"blocked-1", relay_ttl)
        assert_quiet(self, game, 0.3)
        clock.advance(4.0)
        drain_udp(game)
        joiner.sendto(b"blocked-2", relay_ttl)
        assert_quiet(self, game, 0.3)
        clock.advance(1.1)
        drain_udp(game)
        joiner.sendto(b"after-expiry", relay_ttl)
        self.assertEqual(recv_udp(game)[0], b"after-expiry")
        status, _h, moderation = http_request(
            service_ttl, "GET", base_ttl + "/moderation", headers=auth_ttl)
        self.assertEqual(status, 200)
        self.assertEqual(moderation["ban_count"], 0)

        status, _h, _resp = http_request(
            service_ttl, "POST", base_ttl + "/ban",
            {"peer": "127.0.0.1", "ttl": 5}, headers=auth_ttl)
        self.assertEqual(status, 201)
        clock.advance(5.1)
        status, _h, added_prune = http_request(
            service_ttl, "POST", base_ttl + "/ban",
            {"peer": "10.60.0.0/24", "ttl": 30}, headers=auth_ttl)
        self.assertEqual(status, 201)
        self.assertEqual(added_prune["ban_count"], 1)
        self.assertEqual(added_prune["ban"]["peer"], "10.60.0.0/24")
        for target in ("10.61.0.1", "10.62.0.0/24"):
            status, _h, added_mixed = http_request(
                service_ttl, "POST", base_ttl + "/ban",
                {"peer": target, "ttl": 300}, headers=auth_ttl)
            self.assertEqual(status, 201, target)
        self.assertEqual(added_mixed["ban_count"], 3)
        status, _h, _b = http_request(
            service_ttl, "DELETE", base_ttl, headers=auth_ttl)
        self.assertEqual(status, 204)
        status, _h, error = http_request(
            service_ttl, "GET", base_ttl + "/moderation", headers=auth_ttl)
        self.assertEqual((status, error), (404, {"error": "unknown room"}))
        created_fresh = self._create_room(service_ttl, game, ttl=3600)
        status, _h, fresh_mod = http_request(
            service_ttl, "GET",
            "/rooms/%s/moderation" % created_fresh["code"],
            headers={"X-Room-Token": created_fresh["token"]})
        self.assertEqual(status, 200)
        self.assertEqual((fresh_mod["ban_count"], fresh_mod["bans"]),
                         (0, []))

        created_exp = self._create_room(service_ttl, game, ttl=10)
        exp_code = created_exp["code"]
        exp_auth = {"X-Room-Token": created_exp["token"]}
        for target in ("10.63.0.1", "10.64.0.0/24"):
            status, _h, _b = http_request(
                service_ttl, "POST", "/rooms/%s/ban" % exp_code,
                {"peer": target, "ttl": 30}, headers=exp_auth)
            self.assertEqual(status, 201, target)
        clock.advance(11.0)
        status, _h, error = http_request(
            service_ttl, "GET", "/rooms/%s/moderation" % exp_code,
            headers=exp_auth)
        self.assertEqual((status, error), (404, {"error": "unknown room"}))
        status, _h, error = http_request(
            service_ttl, "GET", "/rooms/" + exp_code)
        self.assertEqual((status, error), (404, {"error": "unknown room"}))
        created_after = self._create_room(service_ttl, game, ttl=3600)
        status, _h, after_mod = http_request(
            service_ttl, "GET",
            "/rooms/%s/moderation" % created_after["code"],
            headers={"X-Room-Token": created_after["token"]})
        self.assertEqual(status, 200)
        self.assertEqual(after_mod["ban_count"], 0)

        service_conc = start_service(self)
        created_conc = self._create_room(service_conc, 7801, ttl=3600)
        code_conc, token_conc = created_conc["code"], created_conc["token"]
        auth_conc = {"X-Room-Token": token_conc}
        base_conc = "/rooms/%s" % code_conc
        room_conc = service_conc._room_objs[code_conc]
        statuses = []
        errors = []
        status_lock = threading.Lock()

        def worker(index):
            try:
                for step in range(8):
                    if step % 2 == 0:
                        target = "10.70.%d.%d" % (index, step)
                    else:
                        target = "10.71.%d.0/24" % (index * 8 + step)
                    quoted = urllib.parse.quote(target, safe="")
                    actions = (
                        ("POST", base_conc + "/ban",
                         {"peer": target, "ttl": 60}),
                        ("GET", base_conc + "/moderation", None),
                        ("DELETE", base_conc + "/ban/" + quoted, None),
                        ("GET", base_conc, None),
                    )
                    for method, path, body in actions:
                        status, _h, payload = http_request(
                            service_conc, method, path, body,
                            headers=auth_conc)
                        expected = 201 if method == "POST" else 200
                        with status_lock:
                            statuses.append((status, method, path))
                            if status != expected:
                                errors.append(
                                    (expected, status, method, path,
                                     payload))
                            elif path == base_conc + "/moderation":
                                if payload.get("ban_count", 65) > 64:
                                    errors.append(("ban_count", payload))
                            if token_conc in json.dumps(payload):
                                errors.append(("token", method, path))
            except Exception as exc:
                with status_lock:
                    errors.append(repr(exc))

        threads = [threading.Thread(target=worker, args=(index,),
                                    daemon=True)
                   for index in range(2)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(10.0)
            self.assertFalse(thread.is_alive())
        self.assertEqual(errors, [])
        self.assertEqual({status for status, _m, _p in statuses}, {200, 201})
        self.assertEqual(len(statuses), 2 * 8 * 4)
        self.assertLessEqual(len(room_conc.bans), 64)
        status, _h, health = http_request(service_conc, "GET", "/")
        self.assertEqual((status, health), (200, {"ok": True, "rooms": 1}))


class _StubHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def _respond(self):
        length = int(self.headers.get("Content-Length") or 0)
        if length:
            self.rfile.read(length)
        status, body = self.server.responses.popleft()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_GET = _respond
    do_POST = _respond
    do_DELETE = _respond


def start_stub_http(testcase, responses=()):
    server = ThreadingHTTPServer(("127.0.0.1", 0), _StubHandler)
    server.daemon_threads = True
    server.responses = collections.deque(responses)
    thread = threading.Thread(target=server.serve_forever, daemon=True)

    def cleanup():
        server.shutdown()
        server.server_close()
        thread.join(5)

    thread.start()
    testcase.addCleanup(cleanup)
    return server, "http://127.0.0.1:%d" % server.server_address[1]


def _mutated(fixture, **changes):
    copy = dict(fixture)
    copy.update(changes)
    return copy


class RoomQueueClientTest(unittest.TestCase):
    BROWSER_KEYS = {"code", "ttl", "expires_in", "players", "reserved", "occupancy",
                    "max_joiners", "queue", "state", "relay", "game"}
    TICKET_KEYS = {"ticket", "code", "state", "position", "queue", "occupancy",
                   "max_joiners"}
    ENTRY = {"code": "ABC234", "state": "open",
             "ttl": 30.0, "expires_in": 1.0, "players": 0, "reserved": 0,
             "occupancy": 0, "max_joiners": 1, "queue": 0,
             "relay": {"host": "127.0.0.1", "port": 7788},
             "game": {"host": "127.0.0.1", "port": 7801}}
    TICKET_REPLY = {"ticket": "a" * 32, "code": "ABC234", "state": "admitted",
                    "position": None, "queue": 0, "occupancy": 1,
                    "max_joiners": 2}
    LEAVE_REPLY = {"ok": True, "code": "ABC234", "ticket": "a" * 32,
                   "left": "admitted", "queue": 0, "occupancy": 0,
                   "max_joiners": 2}
    ROOMS_REPLY = {"rooms": [], "count": 0, "max_rooms": 1}

    def test_client_list_rooms_order_limit_empty_and_trailing_slash(self):
        codes = iter(["ZZZZZZ", "AAAAAA", "MMMMMM"])
        service = start_service(self, max_rooms=3,
                                code_factory=lambda: next(codes))
        base = service.base_url
        created = [rooms_relay.create_room(base, game_port=7801)
                   for _ in range(3)]
        self.assertEqual([room["code"] for room in created],
                         ["ZZZZZZ", "AAAAAA", "MMMMMM"])
        reply = rooms_relay.list_rooms(base)
        self.assertEqual(reply["count"], 3)
        self.assertEqual(reply["max_rooms"], 3)
        self.assertEqual([entry["code"] for entry in reply["rooms"]],
                         ["AAAAAA", "MMMMMM", "ZZZZZZ"])
        for entry in reply["rooms"]:
            self.assertEqual(set(entry), self.BROWSER_KEYS)
            self.assertNotIn("token", entry)
        dumped = json.dumps(reply)
        for room in created:
            self.assertNotIn(room["token"], dumped)
        for url in (base + "/", "  " + base + "  ", "  " + base + "/  "):
            self.assertEqual(rooms_relay.list_rooms(url)["count"], 3)
        self.assertEqual(
            [entry["code"] for entry in rooms_relay.list_rooms(base, limit=2)["rooms"]],
            ["AAAAAA", "MMMMMM"])
        self.assertEqual(rooms_relay.list_rooms(base, limit=None)["count"], 3)
        for room in created:
            rooms_relay.delete_room(base, room["code"], room["token"])
        self.assertEqual(rooms_relay.list_rooms(base),
                         {"rooms": [], "count": 0, "max_rooms": 3})
        with mock.patch.object(rooms_relay.urllib.request, "urlopen",
                               side_effect=AssertionError("unexpected HTTP")) as urlopen:
            for bad in (False, True, 0, -1, "2"):
                with self.assertRaises(rooms_relay.RelayError) as caught:
                    rooms_relay.list_rooms(base, limit=bad)
                self.assertEqual(str(caught.exception),
                                 "limit must be a positive integer")
            self.assertEqual(urlopen.call_count, 0)
        with self.assertRaises(rooms_relay.RelayError) as caught:
            rooms_relay.list_rooms(base, limit=99)
        self.assertEqual(str(caught.exception),
                         "limit must be between 1 and 3")
        entry = dict(self.ENTRY)
        with mock.patch.object(rooms_relay, "_request") as request:
            reply = {"rooms": [entry], "count": 1, "max_rooms": 3}
            request.return_value = reply
            self.assertIs(rooms_relay.list_rooms(base), reply)
            malformed = [
                {"rooms": "bad", "count": 0, "max_rooms": 3},
                {"rooms": [], "count": True, "max_rooms": 3},
            ]
            for changes in (
                    {"expires_in": True}, {"ttl": True},
                    {"code": "ABC 234"}, {"code": "ABC234\n"}):
                malformed.append({"rooms": [_mutated(entry, **changes)],
                                  "count": 1, "max_rooms": 3})
            for missing in ("relay", "code"):
                mutated = dict(entry)
                del mutated[missing]
                malformed.append({"rooms": [mutated], "count": 1,
                                  "max_rooms": 3})
            for changes in (
                    {"relay": {"host": "bad host", "port": 7788}},
                    {"game": {"host": "bad\nhost", "port": 7801}},
                    {"relay": {"host": "127.0.0.1", "port": True}},
                    {"relay": {"host": "127.0.0.1", "port": 70000}}):
                malformed.append({"rooms": [_mutated(entry, **changes)],
                                  "count": 1, "max_rooms": 3})
            for bad_reply in malformed:
                request.return_value = bad_reply
                with self.assertRaises(rooms_relay.RelayError) as caught:
                    rooms_relay.list_rooms(base)
                self.assertEqual(
                    str(caught.exception),
                    "room service returned an invalid room list reply")
            request.reset_mock()
            request.return_value = {"rooms": [], "count": 0, "max_rooms": 3}
            rooms_relay.list_rooms("http://127.0.0.1:8098", timeout=3.5)
            request.assert_called_once_with(
                "http://127.0.0.1:8098", "GET", "/rooms", timeout=3.5)

    def test_client_join_queue_admit_wait_status_promote_and_leave(self):
        service = start_service(self, max_joiners=1, max_queue=2,
                                max_rooms=3, code_factory=lambda: "ABC234")
        base = service.base_url
        created = rooms_relay.create_room(base, game_port=7801, ttl=30.0)
        code = "ABC234"
        self.assertEqual(created["code"], code)
        first = rooms_relay.join_queue(base, " abc-234 ", player=None)
        self.assertEqual(set(first), self.TICKET_KEYS)
        self.assertRegex(first["ticket"], r"^[0-9a-f]{32}$")
        self.assertEqual(first["code"], code)
        self.assertEqual(first["state"], "admitted")
        self.assertIsNone(first["position"])
        self.assertEqual(first["queue"], 0)
        self.assertEqual(first["occupancy"], 1)
        self.assertEqual(first["max_joiners"], 1)
        second = rooms_relay.join_queue(base, code, player="ok.name-1_2")
        self.assertEqual(second["state"], "queued")
        self.assertEqual(second["position"], 0)
        self.assertEqual(second["queue"], 1)
        self.assertEqual(second["occupancy"], 1)
        self.assertEqual(second["max_joiners"], 1)
        self.assertNotEqual(second["ticket"], first["ticket"])
        third = rooms_relay.join_queue(base, code)
        self.assertEqual(third["state"], "queued")
        self.assertEqual(third["position"], 1)
        self.assertEqual(third["queue"], 2)
        self.assertEqual(third["occupancy"], 1)
        with self.assertRaises(rooms_relay.ServiceFull) as caught:
            rooms_relay.join_queue(base, code)
        self.assertNotIsInstance(caught.exception, rooms_relay.QueueFull)
        self.assertEqual(str(caught.exception), "room queue is full")
        self.assertEqual(caught.exception.status, 503)
        status = rooms_relay.queue_status(base, code, first["ticket"])
        self.assertEqual(
            (status["state"], status["position"], status["queue"],
             status["occupancy"], status["max_joiners"]),
            ("admitted", None, 2, 1, 1))
        status = rooms_relay.queue_status(base, code, second["ticket"])
        self.assertEqual(
            (status["state"], status["position"], status["queue"],
             status["occupancy"]),
            ("queued", 0, 2, 1))
        status = rooms_relay.queue_status(base, code, third["ticket"])
        self.assertEqual(
            (status["state"], status["position"], status["queue"],
             status["occupancy"]),
            ("queued", 1, 2, 1))
        left = rooms_relay.leave_queue(base, code, first["ticket"])
        self.assertEqual(left, {
            "ok": True, "code": code, "ticket": first["ticket"],
            "left": "admitted", "queue": 1, "occupancy": 1,
            "max_joiners": 1})
        status = rooms_relay.queue_status(base, code, second["ticket"])
        self.assertEqual(
            (status["state"], status["position"], status["queue"],
             status["occupancy"]),
            ("admitted", None, 1, 1))
        status = rooms_relay.queue_status(base, code, third["ticket"])
        self.assertEqual(
            (status["state"], status["position"], status["queue"],
             status["occupancy"]),
            ("queued", 0, 1, 1))
        left = rooms_relay.leave_queue(base, code, second["ticket"])
        self.assertEqual(left, {
            "ok": True, "code": code, "ticket": second["ticket"],
            "left": "admitted", "queue": 0, "occupancy": 1,
            "max_joiners": 1})
        status = rooms_relay.queue_status(base, code, third["ticket"])
        self.assertEqual(
            (status["state"], status["position"], status["queue"],
             status["occupancy"]),
            ("admitted", None, 0, 1))
        left = rooms_relay.leave_queue(base, code, third["ticket"])
        self.assertEqual(left, {
            "ok": True, "code": code, "ticket": third["ticket"],
            "left": "admitted", "queue": 0, "occupancy": 0,
            "max_joiners": 1})
        with self.assertRaises(rooms_relay.UnknownRoom) as caught:
            rooms_relay.queue_status(base, code, third["ticket"])
        self.assertEqual(str(caught.exception), "unknown ticket")
        unknown = "0" * 32
        for call in (lambda: rooms_relay.queue_status(base, code, unknown),
                     lambda: rooms_relay.leave_queue(base, code, unknown)):
            with self.assertRaises(rooms_relay.UnknownRoom) as caught:
                call()
            self.assertEqual(str(caught.exception), "unknown ticket")
        with self.assertRaises(rooms_relay.UnknownRoom) as caught:
            rooms_relay.queue_status(base, "ZZZZZZ", first["ticket"])
        self.assertEqual(str(caught.exception), "unknown room")
        with self.assertRaises(rooms_relay.RelayError) as caught:
            rooms_relay.join_queue(base, "zzzz")
        self.assertEqual(
            str(caught.exception),
            "room code must be 6 characters from "
            "23456789ABCDEFGHJKMNPQRSTUVWXYZ")
        for bad_player in ("", "a b", "x" * 65, 123, True, []):
            with self.assertRaises(rooms_relay.RelayError) as caught:
                rooms_relay.join_queue(base, code, player=bad_player)
            self.assertEqual(
                str(caught.exception),
                "player must match ^[A-Za-z0-9_.-]{1,64}$")
        self.assertIsNone(rooms_relay.Rooms._valid_player("alice"))
        self.assertIsNone(rooms_relay.Rooms._valid_player(None))
        with self.assertRaises(rooms_relay.RelayError) as caught:
            rooms_relay.Rooms._valid_player("a b")
        self.assertEqual(
            str(caught.exception),
            "player must match ^[A-Za-z0-9_.-]{1,64}$")

    def test_client_queue_local_validation_and_no_http_on_bad_input(self):
        base = "http://127.0.0.1:8098"
        with mock.patch.object(rooms_relay.urllib.request, "urlopen",
                               side_effect=AssertionError("unexpected HTTP")) as urlopen:
            for bad in (False, True, 0, -1, "2"):
                with self.assertRaises(rooms_relay.RelayError) as caught:
                    rooms_relay.list_rooms(base, limit=bad)
                self.assertEqual(str(caught.exception),
                                 "limit must be a positive integer")
            with self.assertRaises(rooms_relay.RelayError) as caught:
                rooms_relay.join_queue(base, None)
            self.assertEqual(str(caught.exception), "room code is required")
            for bad_code in ("", "zzzz"):
                with self.assertRaises(rooms_relay.RelayError) as caught:
                    rooms_relay.join_queue(base, bad_code)
                self.assertEqual(
                    str(caught.exception),
                    "room code must be 6 characters from "
                    "23456789ABCDEFGHJKMNPQRSTUVWXYZ")
            for bad_player in ("", "a b", "x" * 65, 123, True, []):
                with self.assertRaises(rooms_relay.RelayError) as caught:
                    rooms_relay.join_queue(base, "ABC234", player=bad_player)
                self.assertEqual(
                    str(caught.exception),
                    "player must match ^[A-Za-z0-9_.-]{1,64}$")
            for bad_ticket in (None, "", "abc", "0" * 31, "0" * 33,
                               "a" * 31 + "A", "../" + "0" * 29, 123):
                for call in (
                        lambda ticket=bad_ticket: rooms_relay.queue_status(
                            base, "ABC234", ticket),
                        lambda ticket=bad_ticket: rooms_relay.leave_queue(
                            base, "ABC234", ticket)):
                    with self.assertRaises(rooms_relay.RelayError) as caught:
                        call()
                    self.assertEqual(
                        str(caught.exception),
                        "ticket must be 32 lowercase hex characters")
            for call in (
                    lambda: rooms_relay.queue_status(base, "zzzz", "0" * 32),
                    lambda: rooms_relay.leave_queue(base, "zzzz", "0" * 32)):
                with self.assertRaises(rooms_relay.RelayError) as caught:
                    call()
                self.assertEqual(
                    str(caught.exception),
                    "room code must be 6 characters from "
                    "23456789ABCDEFGHJKMNPQRSTUVWXYZ")
            self.assertEqual(urlopen.call_count, 0)
        ticket_reply = dict(self.TICKET_REPLY)
        leave_reply = dict(self.LEAVE_REPLY)
        rooms_reply = dict(self.ROOMS_REPLY)
        entry = dict(self.ENTRY)
        with mock.patch.object(rooms_relay, "_request") as request:
            request.return_value = ticket_reply
            self.assertIs(
                rooms_relay.join_queue(base, " abc-234 ", player=None,
                                       timeout=4.0),
                ticket_reply)
            request.assert_called_once_with(
                base, "POST", "/rooms/ABC234/queue", {}, timeout=4.0)
            request.reset_mock()
            request.return_value = ticket_reply
            self.assertIs(
                rooms_relay.join_queue(base, "ABC234", player="alice"),
                ticket_reply)
            request.assert_called_once_with(
                base, "POST", "/rooms/ABC234/queue", {"player": "alice"},
                timeout=10.0)
            request.reset_mock()
            request.return_value = ticket_reply
            self.assertIs(
                rooms_relay.queue_status(base, "abc-234", "a" * 32,
                                         timeout=2.5),
                ticket_reply)
            request.assert_called_once_with(
                base, "GET", "/rooms/ABC234/queue/" + "a" * 32,
                timeout=2.5)
            request.reset_mock()
            request.return_value = leave_reply
            self.assertIs(
                rooms_relay.leave_queue(base, "ABC234", "a" * 32,
                                        timeout=2.5),
                leave_reply)
            request.assert_called_once_with(
                base, "DELETE", "/rooms/ABC234/queue/" + "a" * 32,
                timeout=2.5)
            request.reset_mock()
            request.return_value = rooms_reply
            self.assertIs(
                rooms_relay.list_rooms(base, limit=2, timeout=3.0),
                rooms_reply)
            request.assert_called_once_with(
                base, "GET", "/rooms?limit=2", timeout=3.0)
            request.reset_mock()
            request.return_value = rooms_reply
            self.assertIs(rooms_relay.list_rooms(base), rooms_reply)
            request.assert_called_once_with(
                base, "GET", "/rooms", timeout=10.0)
            request.reset_mock()
            rooms_fixture = {"rooms": [entry], "count": 1, "max_rooms": 1}
            request.return_value = rooms_fixture
            self.assertIs(rooms_relay.list_rooms(base), rooms_fixture)
            request.reset_mock()
            request.return_value = ticket_reply
            self.assertIs(
                rooms_relay.join_queue(base, "ABC234"), ticket_reply)
            self.assertIs(
                rooms_relay.queue_status(base, "ABC234", "a" * 32),
                ticket_reply)
            request.reset_mock()
            request.return_value = leave_reply
            self.assertIs(
                rooms_relay.leave_queue(base, "ABC234", "a" * 32),
                leave_reply)
            request.reset_mock()
            request.return_value = dict(rooms_reply)
            self.assertIs(rooms_relay.list_rooms(base), request.return_value)
            malformed_rooms = [
                {"rooms": "bad", "count": 0, "max_rooms": 1},
                {"rooms": [], "count": True, "max_rooms": 1},
            ]
            for changes in (
                    {"expires_in": True}, {"ttl": True},
                    {"code": "ABC 234"}, {"code": "ABC234\n"},
                    {"relay": {"host": "bad host", "port": 7788}},
                    {"game": {"host": "bad\nhost", "port": 7801}},
                    {"relay": {"host": "127.0.0.1", "port": True}},
                    {"relay": {"host": "127.0.0.1", "port": 0}},
                    {"relay": {"host": "127.0.0.1", "port": 70000}}):
                malformed_rooms.append(
                    {"rooms": [_mutated(entry, **changes)], "count": 1,
                     "max_rooms": 1})
            for missing in ("relay", "code"):
                mutated = dict(entry)
                del mutated[missing]
                malformed_rooms.append(
                    {"rooms": [mutated], "count": 1, "max_rooms": 1})
            for bad_reply in malformed_rooms:
                request.return_value = bad_reply
                with self.assertRaises(rooms_relay.RelayError) as caught:
                    rooms_relay.list_rooms(base)
                self.assertEqual(
                    str(caught.exception),
                    "room service returned an invalid room list reply")
            malformed_tickets = []
            for changes in (
                    {"ticket": "A" * 32}, {"ticket": "abc"},
                    {"ticket": "0" * 31}, {"ticket": "0" * 33},
                    {"ticket": None}, {"code": "ABC 234"},
                    {"code": "ABC234\n"}, {"state": "pending"},
                    {"position": -1}, {"position": True},
                    {"state": "admitted", "position": 0},
                    {"state": "queued", "position": None},
                    {"queue": True}, {"occupancy": -1},
                    {"max_joiners": 0}):
                malformed_tickets.append(_mutated(ticket_reply, **changes))
            for bad_reply in malformed_tickets:
                request.return_value = bad_reply
                for call in (
                        lambda: rooms_relay.join_queue(base, "ABC234"),
                        lambda: rooms_relay.queue_status(
                            base, "ABC234", "a" * 32)):
                    with self.assertRaises(rooms_relay.RelayError) as caught:
                        call()
                    self.assertEqual(
                        str(caught.exception),
                        "room service returned an invalid queue reply")
            malformed_leaves = []
            for changes in (
                    {"ok": False}, {"ok": 1}, {"left": "queued"},
                    {"ticket": "A" * 32}, {"ticket": "abc"},
                    {"code": "ABC 234"}, {"code": "ABC234\n"},
                    {"queue": True}, {"queue": -1}, {"max_joiners": 0}):
                malformed_leaves.append(_mutated(leave_reply, **changes))
            for bad_reply in malformed_leaves:
                request.return_value = bad_reply
                with self.assertRaises(rooms_relay.RelayError) as caught:
                    rooms_relay.leave_queue(base, "ABC234", "a" * 32)
                self.assertEqual(
                    str(caught.exception),
                    "room service returned an invalid leave reply")
        with self.assertRaises(rooms_relay.RelayError) as caught:
            rooms_relay.list_rooms("http://[bad")
        self.assertIn("room service unreachable at http://[bad",
                      str(caught.exception))
        with self.assertRaises(rooms_relay.RelayError) as caught:
            rooms_relay.join_queue("http://[bad", "ABC234")
        self.assertIn("room service unreachable at http://[bad",
                      str(caught.exception))

    def test_client_queue_error_mapping_429_unreachable_malformed_and_timeout(self):
        server, base = start_stub_http(self)
        def expect(status, body, call, error_class, message):
            server.responses.append((status, body))
            with self.assertRaises(error_class) as caught:
                call()
            self.assertEqual(type(caught.exception), error_class)
            self.assertEqual(str(caught.exception), message)

        expect(200, b"not json",
               lambda: rooms_relay.list_rooms(base),
               rooms_relay.RelayError,
               "room service returned an invalid reply")
        expect(200, b"not json",
               lambda: rooms_relay.queue_status(base, "ABC234", "a" * 32),
               rooms_relay.RelayError,
               "room service returned an invalid reply")
        server.responses.append(
            (200, b'{"rooms": [], "count": 0, "max_rooms": 1}'))
        self.assertEqual(rooms_relay.list_rooms(base),
                         {"rooms": [], "count": 0, "max_rooms": 1})
        expect(200, b'{"rooms": [], "count": "many", "max_rooms": 1}',
               lambda: rooms_relay.list_rooms(base),
               rooms_relay.RelayError,
               "room service returned an invalid room list reply")
        expect(400, b'{"error": "boom"}',
               lambda: rooms_relay.list_rooms(base),
               rooms_relay.RelayError, "boom")
        expect(403, b'{"error": "bad room token"}',
               lambda: rooms_relay.list_rooms(base),
               rooms_relay.BadToken, "bad room token")
        expect(404, b'{"error": "unknown ticket"}',
               lambda: rooms_relay.queue_status(base, "ABC234", "a" * 32),
               rooms_relay.UnknownRoom, "unknown ticket")
        expect(409, b'{"error": "match port already in use"}',
               lambda: rooms_relay.join_queue(base, "ABC234"),
               rooms_relay.PortInUse, "match port already in use")
        expect(413, b'{"error": "body too large"}',
               lambda: rooms_relay.join_queue(base, "ABC234"),
               rooms_relay.BodyTooLarge, "body too large")
        expect(429, b'{"error": "rate limit exceeded"}',
               lambda: rooms_relay.list_rooms(base),
               rooms_relay.RelayError, "rate limit exceeded")
        expect(503, b'{"error": "room queue is full"}',
               lambda: rooms_relay.join_queue(base, "ABC234"),
               rooms_relay.ServiceFull, "room queue is full")
        expect(400, json.dumps({"error": "x" * 1000}).encode(),
               lambda: rooms_relay.list_rooms(base),
               rooms_relay.RelayError, "x" * 297 + "...")
        expect(400, json.dumps({"error": "x" * 5000}).encode(),
               lambda: rooms_relay.list_rooms(base),
               rooms_relay.RelayError,
               "room service returned HTTP 400")
        expect(400, b"oops",
               lambda: rooms_relay.list_rooms(base),
               rooms_relay.RelayError,
               "room service returned HTTP 400")
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            probe.bind(("127.0.0.1", 0))
            closed_port = probe.getsockname()[1]
        closed_url = "http://127.0.0.1:%d" % closed_port
        for call in (
                lambda: rooms_relay.list_rooms(closed_url),
                lambda: rooms_relay.join_queue(closed_url, "ABC234")):
            with self.assertRaises(rooms_relay.RelayError) as caught:
                call()
            self.assertIn("room service unreachable at %s" % closed_url,
                          str(caught.exception))
        with mock.patch.object(rooms_relay.urllib.request, "urlopen",
                               side_effect=socket.timeout("timed out")) as urlopen:
            with self.assertRaises(rooms_relay.RelayError) as caught:
                rooms_relay.list_rooms("http://127.0.0.1:8098")
            self.assertIn("room service unreachable at",
                          str(caught.exception))
            self.assertEqual(urlopen.call_args[1].get("timeout"), 10.0)
            with self.assertRaises(rooms_relay.RelayError) as caught:
                rooms_relay.queue_status(
                    "http://127.0.0.1:8098", "ABC234", "a" * 32,
                    timeout=2.5)
            self.assertIn("unreachable", str(caught.exception))
            self.assertEqual(urlopen.call_args[1].get("timeout"), 2.5)


class _CapturingStubHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def _respond(self):
        length = int(self.headers.get("Content-Length") or 0)
        if length:
            self.rfile.read(length)
        self.server.requests.append(
            (self.command, self.path, dict(self.headers)))
        response = self.server.responses.popleft()
        status, body = response[0], response[1]
        extra = response[2] if len(response) > 2 else {}
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        for key, value in extra.items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body)

    do_GET = _respond
    do_POST = _respond
    do_DELETE = _respond


def start_capture_stub(testcase, responses=()):
    server = ThreadingHTTPServer(("127.0.0.1", 0), _CapturingStubHandler)
    server.daemon_threads = True
    server.responses = collections.deque(responses)
    server.requests = []
    thread = threading.Thread(target=server.serve_forever, daemon=True)

    def cleanup():
        server.shutdown()
        server.server_close()
        thread.join(5)

    thread.start()
    testcase.addCleanup(cleanup)
    return server, "http://127.0.0.1:%d" % server.server_address[1]


class RelayModerationClientTest(unittest.TestCase):
    TOKEN = "a" * 32
    WRONG = "0" * 32
    KICK_KEYS = {"ok", "peer", "joiners", "occupancy"}
    BAN_KEYS = {"ok", "ban", "ban_count", "max_bans"}
    BAN_ENTRY_KEYS = {"peer", "reason", "ttl", "expires_in"}
    UNBAN_KEYS = {"ok", "peer", "ban_count", "max_bans"}
    MODERATION_KEYS = {"code", "scope", "joiners", "joiner_count", "bans",
                       "ban_count", "max_bans"}
    KICK_REPLY = {"ok": True, "peer": "127.0.0.1:7777",
                  "joiners": 0, "occupancy": 0}
    BAN_ENTRY = {"peer": "127.0.0.1", "reason": "spam",
                 "ttl": 60.0, "expires_in": 59.5}
    BAN_REPLY = {"ok": True, "ban": BAN_ENTRY, "ban_count": 1,
                 "max_bans": 64}
    UNBAN_REPLY = {"ok": True, "peer": "127.0.0.1", "ban_count": 0,
                   "max_bans": 64}
    MODERATION_REPLY = {"code": "ABC234", "scope": "udp-relay",
                        "joiners": ["127.0.0.1:7777"],
                        "joiner_count": 1, "bans": [BAN_ENTRY],
                        "ban_count": 1, "max_bans": 64}

    def test_moderation_client_kick_ban_unban_roundtrip_and_udp_joiners(self):
        service = start_service(self, max_joiners=2, max_queue=2,
                                max_rooms=3, code_factory=lambda: "ABC234")
        base = service.base_url
        created = rooms_relay.create_room(base, game_port=7801, ttl=60.0)
        code = created["code"]
        token = created["token"]
        self.assertEqual(code, "ABC234")
        relay = (created["relay"]["host"], created["relay"]["port"])
        first = udp_socket()
        self.addCleanup(first.close)
        second = udp_socket()
        self.addCleanup(second.close)
        first.sendto(b"join", relay)
        second.sendto(b"join", relay)
        room = service.rooms.get(code)
        first_addr = first.getsockname()
        second_addr = second.getsockname()
        wait_for(self, lambda: first_addr in room.joiners
                 and second_addr in room.joiners, timeout=3.0)
        peer1 = "127.0.0.1:%d" % first_addr[1]
        peer2 = "127.0.0.1:%d" % second_addr[1]

        kicked = rooms_relay.kick_peer(base, " abc-234 ", token, peer1)
        self.assertEqual(kicked, {"ok": True, "peer": peer1,
                                  "joiners": 1, "occupancy": 1})
        self.assertEqual(set(kicked), self.KICK_KEYS)
        self.assertNotIn(first_addr, room.joiners)
        self.assertNotIn(token, json.dumps(kicked))

        banned = rooms_relay.ban_peer(base, code, token, peer2,
                                      reason="  spam  ", ttl=60)
        self.assertEqual(set(banned), self.BAN_KEYS)
        self.assertIs(banned["ok"], True)
        self.assertEqual(set(banned["ban"]), self.BAN_ENTRY_KEYS)
        self.assertEqual(banned["ban"]["peer"], peer2)
        self.assertEqual(banned["ban"]["reason"], "spam")
        self.assertEqual(banned["ban"]["ttl"], 60.0)
        self.assertGreater(banned["ban"]["expires_in"], 0)
        self.assertLessEqual(banned["ban"]["expires_in"], 60.0)
        self.assertEqual((banned["ban_count"], banned["max_bans"]),
                         (1, 64))
        self.assertNotIn(token, json.dumps(banned))

        view = rooms_relay.get_moderation(base, code, token)
        self.assertEqual(set(view), self.MODERATION_KEYS)
        self.assertEqual((view["code"], view["scope"]),
                         ("ABC234", "udp-relay"))
        self.assertEqual((view["joiners"], view["joiner_count"]), ([], 0))
        self.assertEqual(len(view["bans"]), 1)
        self.assertEqual(set(view["bans"][0]), self.BAN_ENTRY_KEYS)
        self.assertEqual(view["bans"][0]["peer"], peer2)
        self.assertEqual(view["bans"][0]["reason"], "spam")
        self.assertEqual(view["bans"][0]["ttl"], 60.0)
        self.assertGreater(view["bans"][0]["expires_in"], 0)
        self.assertLessEqual(view["bans"][0]["expires_in"], 60.0)
        self.assertEqual((view["ban_count"], view["max_bans"]), (1, 64))
        self.assertNotIn(token, json.dumps(view))

        default_ban = rooms_relay.ban_peer(base, code, token, "127.0.0.1")
        self.assertEqual(default_ban["ban"]["peer"], "127.0.0.1")
        self.assertEqual(default_ban["ban"]["reason"], "")
        self.assertEqual(default_ban["ban"]["ttl"], 300.0)
        self.assertEqual(default_ban["ban_count"], 2)
        self.assertNotIn(token, json.dumps(default_ban))
        view = rooms_relay.get_moderation(base, code, token)
        self.assertEqual([entry["peer"] for entry in view["bans"]],
                         sorted(["127.0.0.1", peer2]))

        unbanned = rooms_relay.unban_peer(base, code, token, "127.0.0.1")
        self.assertEqual(set(unbanned), self.UNBAN_KEYS)
        self.assertIs(unbanned["ok"], True)
        self.assertEqual((unbanned["peer"], unbanned["ban_count"],
                          unbanned["max_bans"]), ("127.0.0.1", 1, 64))
        self.assertNotIn(token, json.dumps(unbanned))
        unbanned = rooms_relay.unban_peer(base, code, token, peer2)
        self.assertEqual((unbanned["peer"], unbanned["ban_count"]),
                         (peer2, 0))
        self.assertNotIn(token, json.dumps(unbanned))
        view = rooms_relay.get_moderation(base, code, token)
        self.assertEqual((view["bans"], view["ban_count"]), ([], 0))

    def test_moderation_client_cidr_unban_encoding_and_request_shapes(self):
        base = "http://127.0.0.1:8098"
        token = self.TOKEN
        with mock.patch.object(rooms_relay, "_request") as request:
            request.return_value = self.KICK_REPLY
            result = rooms_relay.kick_peer(
                base, " abc-234 ", token, "127.0.0.1:7777",
                timeout=3.5, ca_file="ca.pem")
            self.assertIs(result, self.KICK_REPLY)
            request.assert_called_once_with(
                base, "POST", "/rooms/ABC234/kick", {"peer": "127.0.0.1:7777"},
                headers={"X-Room-Token": token}, timeout=3.5,
                ca_file="ca.pem")
            request.reset_mock()

            request.return_value = self.BAN_REPLY
            result = rooms_relay.ban_peer(base, "abc-234", token,
                                          "10.0.0.0/24")
            self.assertIs(result, self.BAN_REPLY)
            request.assert_called_once_with(
                base, "POST", "/rooms/ABC234/ban",
                {"peer": "10.0.0.0/24", "reason": "", "ttl": 300.0},
                headers={"X-Room-Token": token}, timeout=10.0)
            request.reset_mock()

            request.return_value = self.BAN_REPLY
            result = rooms_relay.ban_peer(
                base, "ABC234", token, "127.0.0.1:20001",
                reason=" spam ", ttl=60, timeout=2.0)
            self.assertIs(result, self.BAN_REPLY)
            request.assert_called_once_with(
                base, "POST", "/rooms/ABC234/ban",
                {"peer": "127.0.0.1:20001", "reason": "spam", "ttl": 60.0},
                headers={"X-Room-Token": token}, timeout=2.0)
            request.reset_mock()

            request.return_value = self.UNBAN_REPLY
            result = rooms_relay.unban_peer(base, "ABC234", token,
                                            "10.0.0.0/24")
            self.assertIs(result, self.UNBAN_REPLY)
            request.assert_called_once_with(
                base, "DELETE", "/rooms/ABC234/ban/10.0.0.0%2F24",
                headers={"X-Room-Token": token}, timeout=10.0)
            request.reset_mock()

            request.return_value = self.UNBAN_REPLY
            result = rooms_relay.unban_peer(base, "abc-234", token,
                                            "127.0.0.1:20001",
                                            timeout=4.25)
            self.assertIs(result, self.UNBAN_REPLY)
            request.assert_called_once_with(
                base, "DELETE", "/rooms/ABC234/ban/127.0.0.1%3A20001",
                headers={"X-Room-Token": token}, timeout=4.25)
            request.reset_mock()

            request.return_value = self.UNBAN_REPLY
            result = rooms_relay.unban_peer(base, "ABC234", token,
                                            "127.0.0.1")
            self.assertIs(result, self.UNBAN_REPLY)
            request.assert_called_once_with(
                base, "DELETE", "/rooms/ABC234/ban/127.0.0.1",
                headers={"X-Room-Token": token}, timeout=10.0)
            request.reset_mock()

            request.return_value = self.MODERATION_REPLY
            result = rooms_relay.get_moderation(
                base, "abc-234", token, timeout=2.5, ca_file="ca.pem")
            self.assertIs(result, self.MODERATION_REPLY)
            request.assert_called_once_with(
                base, "GET", "/rooms/ABC234/moderation",
                headers={"X-Room-Token": token}, timeout=2.5,
                ca_file="ca.pem")

        service = start_service(self)
        loop_base = service.base_url
        created = rooms_relay.create_room(loop_base, game_port=7801, ttl=60.0)
        code, token = created["code"], created["token"]
        banned = rooms_relay.ban_peer(loop_base, code, token, "10.0.0.0/24")
        self.assertEqual((banned["ban"]["peer"], banned["ban_count"]),
                         ("10.0.0.0/24", 1))
        banned = rooms_relay.ban_peer(loop_base, code, token,
                                      "127.0.0.1:20001")
        self.assertEqual((banned["ban"]["peer"], banned["ban_count"]),
                         ("127.0.0.1:20001", 2))
        view = rooms_relay.get_moderation(loop_base, code, token)
        self.assertEqual([entry["peer"] for entry in view["bans"]],
                         sorted(["10.0.0.0/24", "127.0.0.1:20001"]))
        unbanned = rooms_relay.unban_peer(loop_base, code, token,
                                          "10.0.0.0/24")
        self.assertEqual((unbanned["peer"], unbanned["ban_count"]),
                         ("10.0.0.0/24", 1))
        unbanned = rooms_relay.unban_peer(loop_base, code, token,
                                          "127.0.0.1:20001")
        self.assertEqual((unbanned["peer"], unbanned["ban_count"]),
                         ("127.0.0.1:20001", 0))
        with self.assertRaises(rooms_relay.UnknownRoom) as caught:
            rooms_relay.unban_peer(loop_base, code, token, "127.0.0.1:20001")
        self.assertEqual(str(caught.exception), "unknown ban")
        self.assertEqual(caught.exception.status, 404)
        with mock.patch.object(rooms_relay, "_request",
                               side_effect=AssertionError("unexpected HTTP")) as request:
            with self.assertRaises(rooms_relay.RelayError) as caught:
                rooms_relay.ban_peer(loop_base, "ABC234", self.TOKEN,
                                     "10.0.0.1/24")
            self.assertEqual(str(caught.exception),
                             rooms_relay.CIDR_HOST_BITS_ERROR)
            self.assertEqual(request.call_count, 0)

    def test_moderation_client_local_validation_and_no_http(self):
        base = "http://127.0.0.1:8098"
        token = self.TOKEN
        with mock.patch.object(
                rooms_relay.urllib.request, "urlopen",
                side_effect=AssertionError("unexpected HTTP")) as urlopen:
            with mock.patch.object(
                    rooms_relay, "_request",
                    wraps=rooms_relay._request) as request:
                for bad_code in (None, 123, True, []):
                    for call in (
                            lambda code=bad_code: rooms_relay.kick_peer(
                                base, code, token, "127.0.0.1:7777"),
                            lambda code=bad_code: rooms_relay.ban_peer(
                                base, code, token, "127.0.0.1"),
                            lambda code=bad_code: rooms_relay.unban_peer(
                                base, code, token, "127.0.0.1"),
                            lambda code=bad_code: rooms_relay.get_moderation(
                                base, code, token)):
                        with self.assertRaises(rooms_relay.RelayError) as caught:
                            call()
                        self.assertEqual(str(caught.exception),
                                         "room code is required")
                for bad_code in ("", "zzzz", "ABC23"):
                    for call in (
                            lambda code=bad_code: rooms_relay.kick_peer(
                                base, code, token, "127.0.0.1:7777"),
                            lambda code=bad_code: rooms_relay.ban_peer(
                                base, code, token, "127.0.0.1"),
                            lambda code=bad_code: rooms_relay.unban_peer(
                                base, code, token, "127.0.0.1"),
                            lambda code=bad_code: rooms_relay.get_moderation(
                                base, code, token)):
                        with self.assertRaises(rooms_relay.RelayError) as caught:
                            call()
                        self.assertEqual(
                            str(caught.exception),
                            "room code must be 6 characters from "
                            "23456789ABCDEFGHJKMNPQRSTUVWXYZ")

                peer_error = (
                    "peer must be an IPv4 address and port like "
                    "127.0.0.1:7777")
                for bad_peer in (
                        None, 123, True, [], "", "127.0.0.1",
                        "127.0.0.1:0", "127.0.0.1:65536",
                        "127.0.0.1:abc", "localhost:7777", "::1",
                        "[::1]:7777", "127.0.0.1:7777\n",
                        " 127.0.0.1:7777"):
                    with self.assertRaises(rooms_relay.RelayError) as caught:
                        rooms_relay.kick_peer(base, "ABC234", token, bad_peer)
                    self.assertEqual(str(caught.exception), peer_error,
                                     repr(bad_peer))

                bad_targets = (
                    (None, rooms_relay.BAN_TARGET_ERROR),
                    (123, rooms_relay.BAN_TARGET_ERROR),
                    (True, rooms_relay.BAN_TARGET_ERROR),
                    ([], rooms_relay.BAN_TARGET_ERROR),
                    ("", rooms_relay.BAN_TARGET_ERROR),
                    ("localhost", rooms_relay.BAN_TARGET_ERROR),
                    ("2001:db8::/32", rooms_relay.BAN_TARGET_ERROR),
                    ("127.0.0.1 ", rooms_relay.BAN_TARGET_ERROR),
                    ("127.0.0.1\n", rooms_relay.BAN_TARGET_ERROR),
                    ("\u00e9", rooms_relay.BAN_TARGET_ERROR),
                    ("1" * 22, rooms_relay.BAN_TARGET_ERROR),
                    ("10.0.0.0/0", rooms_relay.CIDR_PREFIX_ERROR),
                    ("10.0.0.0/7", rooms_relay.CIDR_PREFIX_ERROR),
                    ("10.0.0.0/33", rooms_relay.CIDR_PREFIX_ERROR),
                    ("10.0.0.1/24", rooms_relay.CIDR_HOST_BITS_ERROR),
                    ("127.0.0.1:0", peer_error),
                    ("127.0.0.1:65536", peer_error),
                )
                for bad_target, expected in bad_targets:
                    for call in (
                            lambda target=bad_target: rooms_relay.ban_peer(
                                base, "ABC234", token, target),
                            lambda target=bad_target: rooms_relay.unban_peer(
                                base, "ABC234", token, target)):
                        with self.assertRaises(rooms_relay.RelayError) as caught:
                            call()
                        self.assertEqual(str(caught.exception), expected,
                                         repr(bad_target))

                for bad_reason in (None, 123, True, []):
                    with self.assertRaises(rooms_relay.RelayError) as caught:
                        rooms_relay.ban_peer(base, "ABC234", token,
                                             "127.0.0.1", reason=bad_reason)
                    self.assertEqual(str(caught.exception),
                                     "reason must be a string")
                for bad_reason in ("bad\n", "bad\x00", "bad\x7f"):
                    with self.assertRaises(rooms_relay.RelayError) as caught:
                        rooms_relay.ban_peer(base, "ABC234", token,
                                             "127.0.0.1", reason=bad_reason)
                    self.assertEqual(
                        str(caught.exception),
                        "reason must not contain control characters")
                with self.assertRaises(rooms_relay.RelayError) as caught:
                    rooms_relay.ban_peer(base, "ABC234", token, "127.0.0.1",
                                         reason="x" * 201)
                self.assertEqual(str(caught.exception),
                                 "reason must be at most 200 characters")

                for bad_ttl in (0, -1, 3601, True, False, "60", None,
                                float("nan"), float("inf"), 10 ** 400):
                    with self.assertRaises(rooms_relay.RelayError) as caught:
                        rooms_relay.ban_peer(base, "ABC234", token,
                                             "127.0.0.1", ttl=bad_ttl)
                    self.assertEqual(
                        str(caught.exception),
                        "ban ttl must be between 1.0 and 3600 seconds",
                        repr(bad_ttl))

                token_error = "room token must be 32 lowercase hex characters"
                for bad_token in (
                        None, "", 123, True, [], "A" * 32, "0" * 31,
                        "0" * 33, "../" + "0" * 29, "0" * 31 + "\n",
                        "t\xe9", "0" * 31 + " "):
                    calls = (
                        lambda value=bad_token: rooms_relay.kick_peer(
                            base, "ABC234", value, "127.0.0.1:7777"),
                        lambda value=bad_token: rooms_relay.ban_peer(
                            base, "ABC234", value, "127.0.0.1"),
                        lambda value=bad_token: rooms_relay.unban_peer(
                            base, "ABC234", value, "127.0.0.1"),
                        lambda value=bad_token: rooms_relay.get_moderation(
                            base, "ABC234", value),
                    )
                    for call in calls:
                        with self.assertRaises(rooms_relay.RelayError) as caught:
                            call()
                        message = str(caught.exception)
                        self.assertEqual(message, token_error)
                        if bad_token:
                            self.assertNotIn(str(bad_token), message)
                self.assertEqual(urlopen.call_count, 0)
                self.assertEqual(request.call_count, 0)

    def test_moderation_client_reply_validation_strict_and_token_free(self):
        base = "http://127.0.0.1:8098"
        token = self.TOKEN
        with mock.patch.object(rooms_relay, "_request") as request:
            request.return_value = self.KICK_REPLY
            self.assertIs(
                rooms_relay.kick_peer(base, "ABC234", token,
                                      "127.0.0.1:7777"),
                self.KICK_REPLY)
            request.return_value = self.BAN_REPLY
            self.assertIs(
                rooms_relay.ban_peer(base, "ABC234", token, "127.0.0.1"),
                self.BAN_REPLY)
            request.return_value = self.UNBAN_REPLY
            self.assertIs(
                rooms_relay.unban_peer(base, "ABC234", token, "127.0.0.1"),
                self.UNBAN_REPLY)
            request.return_value = self.MODERATION_REPLY
            self.assertIs(
                rooms_relay.get_moderation(base, "ABC234", token),
                self.MODERATION_REPLY)

            kick_bad = [None, [], "x"]
            for missing in ("ok", "peer", "joiners", "occupancy"):
                mutated = dict(self.KICK_REPLY)
                del mutated[missing]
                kick_bad.append(mutated)
            for changes in (
                    {"extra": 1}, {"token": token},
                    {"ok": False}, {"ok": 1}, {"ok": "true"},
                    {"joiners": True}, {"occupancy": True},
                    {"joiners": -1}, {"occupancy": -1},
                    {"joiners": 0.0}, {"occupancy": 1.5},
                    {"peer": "127.0.0.1"}, {"peer": "localhost:7777"},
                    {"peer": "[::1]:7777"}, {"peer": "127.0.0.1:0"},
                    {"peer": "127.0.0.1:7777\n"},
                    {"joiners": 2, "occupancy": 1}):
                kick_bad.append(_mutated(self.KICK_REPLY, **changes))
            for bad in kick_bad:
                request.return_value = bad
                with self.assertRaises(rooms_relay.RelayError) as caught:
                    rooms_relay.kick_peer(base, "ABC234", token,
                                          "127.0.0.1:7777")
                self.assertEqual(
                    type(caught.exception), rooms_relay.RelayError)
                self.assertEqual(
                    str(caught.exception),
                    "room service returned an invalid kick reply")
                self.assertNotIn(token, str(caught.exception))

            ban_entry_bad = [None, [], "x"]
            for missing in ("peer", "reason", "ttl", "expires_in"):
                mutated = dict(self.BAN_ENTRY)
                del mutated[missing]
                ban_entry_bad.append(mutated)
            for changes in (
                    {"extra": 1},
                    {"peer": "127.0.0.1:0"}, {"peer": "localhost"},
                    {"peer": "127.0.0.1 "}, {"peer": "10.0.0.1/24"},
                    {"reason": 123}, {"reason": "bad\n"},
                    {"reason": "bad\x00"}, {"reason": "x" * 201},
                    {"reason": " spam "},
                    {"ttl": True}, {"ttl": float("nan")},
                    {"ttl": float("inf")}, {"ttl": 0}, {"ttl": 3601},
                    {"ttl": "60"},
                    {"expires_in": True}, {"expires_in": -1},
                    {"expires_in": float("nan")},
                    {"expires_in": float("inf")}):
                ban_entry_bad.append(_mutated(self.BAN_ENTRY, **changes))
            ban_bad = [None, [], "x"]
            for missing in ("ok", "ban", "ban_count", "max_bans"):
                mutated = dict(self.BAN_REPLY)
                del mutated[missing]
                ban_bad.append(mutated)
            for changes in (
                    {"extra": 1}, {"token": token},
                    {"ok": False}, {"ok": 1}, {"ok": "true"},
                    {"ban_count": True}, {"ban_count": -1},
                    {"ban_count": 1.0}, {"ban_count": 0},
                    {"max_bans": True}, {"max_bans": 0},
                    {"max_bans": -1}, {"max_bans": 64.0},
                    {"ban_count": 2, "max_bans": 1}):
                ban_bad.append(_mutated(self.BAN_REPLY, **changes))
            for entry in ban_entry_bad:
                ban_bad.append(_mutated(self.BAN_REPLY, ban=entry))
            ban_bad.append(_mutated(
                self.BAN_REPLY,
                ban=_mutated(self.BAN_ENTRY, reason=token)))
            for bad in ban_bad:
                request.return_value = bad
                with self.assertRaises(rooms_relay.RelayError) as caught:
                    rooms_relay.ban_peer(base, "ABC234", token, "127.0.0.1")
                self.assertEqual(
                    type(caught.exception), rooms_relay.RelayError)
                self.assertEqual(
                    str(caught.exception),
                    "room service returned an invalid ban reply")
                self.assertNotIn(token, str(caught.exception))

            unban_bad = [None, [], "x"]
            for missing in ("ok", "peer", "ban_count", "max_bans"):
                mutated = dict(self.UNBAN_REPLY)
                del mutated[missing]
                unban_bad.append(mutated)
            for changes in (
                    {"extra": 1}, {"token": token},
                    {"ok": False}, {"ok": 1}, {"ok": "true"},
                    {"peer": "127.0.0.1:0"}, {"peer": "localhost"},
                    {"peer": "127.0.0.1 "}, {"peer": "10.0.0.1/24"},
                    {"peer": 123}, {"ban_count": True},
                    {"ban_count": -1}, {"ban_count": 1.0},
                    {"max_bans": True}, {"max_bans": 0},
                    {"max_bans": -1}, {"max_bans": 64.0},
                    {"ban_count": 2, "max_bans": 1}):
                unban_bad.append(_mutated(self.UNBAN_REPLY, **changes))
            for bad in unban_bad:
                request.return_value = bad
                with self.assertRaises(rooms_relay.RelayError) as caught:
                    rooms_relay.unban_peer(base, "ABC234", token, "127.0.0.1")
                self.assertEqual(
                    type(caught.exception), rooms_relay.RelayError)
                self.assertEqual(
                    str(caught.exception),
                    "room service returned an invalid unban reply")
                self.assertNotIn(token, str(caught.exception))

            moderation_bad = [None, [], "x"]
            for missing in ("code", "scope", "joiners", "joiner_count",
                            "bans", "ban_count", "max_bans"):
                mutated = dict(self.MODERATION_REPLY)
                del mutated[missing]
                moderation_bad.append(mutated)
            for changes in (
                    {"extra": 1}, {"token": token},
                    {"code": "ABC23"}, {"code": "abc234"},
                    {"code": "ABC234\n"}, {"code": 123},
                    {"scope": "room"}, {"scope": None},
                    {"joiners": "127.0.0.1:7777"}, {"joiners": None},
                    {"joiners": ["localhost:7777"]},
                    {"joiners": ["127.0.0.1"]}, {"joiners": [123]},
                    {"joiner_count": True}, {"joiner_count": -1},
                    {"joiner_count": 1.0}, {"joiner_count": 0},
                    {"joiner_count": 2},
                    {"bans": "bad"}, {"bans": None}, {"bans": [None]},
                    {"bans": [token]},
                    {"bans": [_mutated(self.BAN_ENTRY, ttl=True)]},
                    {"ban_count": True}, {"ban_count": -1},
                    {"ban_count": 1.0}, {"ban_count": 0},
                    {"ban_count": 2},
                    {"max_bans": True}, {"max_bans": 0},
                    {"max_bans": -1}, {"max_bans": 64.0}):
                moderation_bad.append(
                    _mutated(self.MODERATION_REPLY, **changes))
            moderation_bad.append(_mutated(
                self.MODERATION_REPLY,
                bans=[_mutated(self.BAN_ENTRY, reason=token)]))
            moderation_bad.append(_mutated(
                self.MODERATION_REPLY,
                bans=[self.BAN_ENTRY, self.BAN_ENTRY],
                ban_count=2, max_bans=1))
            for bad in moderation_bad:
                request.return_value = bad
                with self.assertRaises(rooms_relay.RelayError) as caught:
                    rooms_relay.get_moderation(base, "ABC234", token)
                self.assertEqual(
                    type(caught.exception), rooms_relay.RelayError)
                self.assertEqual(
                    str(caught.exception),
                    "room service returned an invalid moderation reply")
                self.assertNotIn(token, str(caught.exception))

    def test_moderation_client_error_mapping_statuses_and_errors(self):
        server, base = start_capture_stub(self)
        token = self.TOKEN
        out = io.StringIO()
        err = io.StringIO()

        def expect(status, body, call, error_class, message, extra=None,
                   cause_none=False):
            if extra is None:
                server.responses.append((status, body))
            else:
                server.responses.append((status, body, extra))
            with self.assertRaises(error_class) as caught:
                call()
            exc = caught.exception
            self.assertIs(type(exc), error_class)
            self.assertEqual(str(exc), message)
            self.assertEqual(exc.status, error_class.status)
            self.assertNotIn(token, str(exc))
            if cause_none:
                self.assertIsNone(exc.__cause__)

        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            for call in (
                    lambda: rooms_relay.kick_peer(
                        base, "ABC234", token, "127.0.0.1:7777"),
                    lambda: rooms_relay.ban_peer(
                        base, "ABC234", token, "127.0.0.1"),
                    lambda: rooms_relay.unban_peer(
                        base, "ABC234", token, "10.0.0.0/24"),
                    lambda: rooms_relay.get_moderation(
                        base, "ABC234", token)):
                expect(400, b'{"error": "boom"}', call,
                       rooms_relay.RelayError, "boom")
            expect(403, b'{"error": "bad room token"}',
                   lambda: rooms_relay.get_moderation(base, "ABC234", token),
                   rooms_relay.BadToken, "bad room token")
            expect(404, b'{"error": "unknown peer"}',
                   lambda: rooms_relay.kick_peer(
                       base, "ABC234", token, "127.0.0.1:7777"),
                   rooms_relay.UnknownRoom, "unknown peer")
            expect(404, b'{"error": "unknown ban"}',
                   lambda: rooms_relay.unban_peer(
                       base, "ABC234", token, "10.0.0.0/24"),
                   rooms_relay.UnknownRoom, "unknown ban")
            expect(404, b'{"error": "unknown room"}',
                   lambda: rooms_relay.get_moderation(base, "ABC234", token),
                   rooms_relay.UnknownRoom, "unknown room")
            expect(405, b'{"error": "method not allowed"}',
                   lambda: rooms_relay.kick_peer(
                       base, "ABC234", token, "127.0.0.1:7777"),
                   rooms_relay.RelayError, "method not allowed",
                   extra={"Allow": "DELETE"})
            expect(413, b'{"error": "body too large"}',
                   lambda: rooms_relay.ban_peer(
                       base, "ABC234", token, "127.0.0.1"),
                   rooms_relay.BodyTooLarge, "body too large")
            expect(429, b'{"error": "rate limit exceeded"}',
                   lambda: rooms_relay.get_moderation(base, "ABC234", token),
                   rooms_relay.RelayError, "rate limit exceeded")
            expect(503, b'{"error": "ban list is full"}',
                   lambda: rooms_relay.ban_peer(
                       base, "ABC234", token, "127.0.0.1"),
                   rooms_relay.ServiceFull, "ban list is full")
            expect(400, json.dumps({"error": "x" * 1000}).encode(),
                   lambda: rooms_relay.get_moderation(base, "ABC234", token),
                   rooms_relay.RelayError, "x" * 297 + "...")
            expect(400, json.dumps({"error": "x" * 5000}).encode(),
                   lambda: rooms_relay.get_moderation(base, "ABC234", token),
                   rooms_relay.RelayError, "room service returned HTTP 400")
            expect(200, b"not json",
                   lambda: rooms_relay.get_moderation(base, "ABC234", token),
                   rooms_relay.RelayError,
                   "room service returned an invalid reply")
            expect(200, b'{"ok": false}',
                   lambda: rooms_relay.kick_peer(
                       base, "ABC234", token, "127.0.0.1:7777"),
                   rooms_relay.RelayError,
                   "room service returned an invalid kick reply")
            echo_body = json.dumps({"error": token + " leaked"}).encode()
            expect(400, echo_body,
                   lambda: rooms_relay.get_moderation(base, "ABC234", token),
                   rooms_relay.RelayError, "[redacted] leaked",
                   cause_none=True)
            expect(403, echo_body,
                   lambda: rooms_relay.get_moderation(base, "ABC234", token),
                   rooms_relay.BadToken, "[redacted] leaked",
                   cause_none=True)
            expect(503, echo_body,
                   lambda: rooms_relay.get_moderation(base, "ABC234", token),
                   rooms_relay.ServiceFull, "[redacted] leaked",
                   cause_none=True)
        self.assertNotIn(token, out.getvalue())
        self.assertNotIn(token, err.getvalue())

        captured_paths = [(method, path)
                          for method, path, _headers in server.requests]
        for method, path in (
                ("POST", "/rooms/ABC234/kick"),
                ("POST", "/rooms/ABC234/ban"),
                ("DELETE", "/rooms/ABC234/ban/10.0.0.0%2F24"),
                ("GET", "/rooms/ABC234/moderation")):
            self.assertIn((method, path), captured_paths)
        self.assertGreaterEqual(len(server.requests), 4)
        for method, path, headers in server.requests:
            header_value = None
            for key, value in headers.items():
                if key.lower() == "x-room-token":
                    header_value = value
                    break
            self.assertEqual(header_value, token, (method, path))

        service = start_service(self)
        loop_base = service.base_url
        created = rooms_relay.create_room(loop_base, game_port=7801, ttl=60.0)
        code, real_token = created["code"], created["token"]
        wrong = self.WRONG
        for call in (
                lambda: rooms_relay.kick_peer(
                    loop_base, code, wrong, "127.0.0.1:7777"),
                lambda: rooms_relay.ban_peer(
                    loop_base, code, wrong, "127.0.0.1"),
                lambda: rooms_relay.unban_peer(
                    loop_base, code, wrong, "127.0.0.1"),
                lambda: rooms_relay.get_moderation(loop_base, code, wrong)):
            with self.assertRaises(rooms_relay.BadToken) as caught:
                call()
            self.assertIs(type(caught.exception), rooms_relay.BadToken)
            self.assertEqual(str(caught.exception), "bad room token")
            self.assertEqual(caught.exception.status, 403)
            self.assertNotIn(wrong, str(caught.exception))
            self.assertNotIn(real_token, str(caught.exception))
        for call in (
                lambda: rooms_relay.kick_peer(
                    loop_base, "ZZZZZZ", real_token, "127.0.0.1:7777"),
                lambda: rooms_relay.ban_peer(
                    loop_base, "ZZZZZZ", real_token, "127.0.0.1"),
                lambda: rooms_relay.unban_peer(
                    loop_base, "ZZZZZZ", real_token, "127.0.0.1"),
                lambda: rooms_relay.get_moderation(
                    loop_base, "ZZZZZZ", real_token)):
            with self.assertRaises(rooms_relay.UnknownRoom) as caught:
                call()
            self.assertIs(type(caught.exception), rooms_relay.UnknownRoom)
            self.assertEqual(str(caught.exception), "unknown room")
            self.assertEqual(caught.exception.status, 404)
            self.assertNotIn(real_token, str(caught.exception))
        with self.assertRaises(rooms_relay.UnknownRoom) as caught:
            rooms_relay.kick_peer(loop_base, code, real_token,
                                  "127.0.0.1:7777")
        self.assertEqual(str(caught.exception), "unknown peer")
        self.assertEqual(caught.exception.status, 404)
        self.assertNotIn(real_token, str(caught.exception))
        with self.assertRaises(rooms_relay.UnknownRoom) as caught:
            rooms_relay.unban_peer(loop_base, code, real_token,
                                   "127.0.0.1")
        self.assertEqual(str(caught.exception), "unknown ban")
        self.assertEqual(caught.exception.status, 404)
        self.assertNotIn(real_token, str(caught.exception))

        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            probe.bind(("127.0.0.1", 0))
            closed_port = probe.getsockname()[1]
        closed_url = "http://127.0.0.1:%d" % closed_port
        with self.assertRaises(rooms_relay.RelayError) as caught:
            rooms_relay.get_moderation(closed_url, "ABC234", token)
        self.assertIn("room service unreachable at %s" % closed_url,
                      str(caught.exception))
        self.assertNotIn(token, str(caught.exception))
        with mock.patch.object(
                rooms_relay.urllib.request, "urlopen",
                side_effect=socket.timeout("timed out")) as urlopen:
            with self.assertRaises(rooms_relay.RelayError) as caught:
                rooms_relay.kick_peer(
                    base, "ABC234", token, "127.0.0.1:7777", timeout=2.5)
            self.assertIn("unreachable", str(caught.exception))
            self.assertNotIn(token, str(caught.exception))
            self.assertEqual(urlopen.call_args[1].get("timeout"), 2.5)
        with self.assertRaises(rooms_relay.RelayError) as caught:
            rooms_relay.get_moderation("http://[bad", "ABC234", token)
        self.assertIn("room service unreachable at http://[bad",
                      str(caught.exception))
        self.assertNotIn(token, str(caught.exception))

    def test_moderation_client_https_ca_and_http_ignored(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        cert, key = _generate_self_signed_cert(tmp.name)
        service = start_service(
            self, tls_cert=cert, tls_key=key,
            max_joiners=2, max_queue=2, max_rooms=3)
        base = service.base_url
        self.assertTrue(base.startswith("https://"))
        created = rooms_relay.create_room(
            base, game_host="127.0.0.1", game_port=7801, ttl=60.0,
            ca_file=cert)
        code, token = created["code"], created["token"]
        sock = udp_socket()
        self.addCleanup(sock.close)
        sock.sendto(b"join",
                    (created["relay"]["host"], created["relay"]["port"]))
        sock_addr = sock.getsockname()
        wait_for(self, lambda: sock_addr in service.rooms.get(code).joiners,
                 timeout=3.0)
        peer = "127.0.0.1:%d" % sock_addr[1]
        kicked = rooms_relay.kick_peer(base, code, token, peer, ca_file=cert)
        self.assertEqual(kicked, {"ok": True, "peer": peer,
                                  "joiners": 0, "occupancy": 0})
        banned = rooms_relay.ban_peer(
            base, code, token, "10.0.0.0/24", reason="block", ttl=30,
            ca_file=cert)
        self.assertEqual(set(banned), self.BAN_KEYS)
        self.assertIs(banned["ok"], True)
        self.assertEqual(banned["ban"]["peer"], "10.0.0.0/24")
        self.assertEqual(banned["ban"]["reason"], "block")
        self.assertEqual(banned["ban"]["ttl"], 30.0)
        self.assertGreater(banned["ban"]["expires_in"], 0)
        self.assertLessEqual(banned["ban"]["expires_in"], 30.0)
        self.assertEqual((banned["ban_count"], banned["max_bans"]), (1, 64))
        view = rooms_relay.get_moderation(base, code, token, ca_file=cert)
        self.assertEqual(set(view), self.MODERATION_KEYS)
        self.assertEqual((view["code"], view["scope"]), (code, "udp-relay"))
        self.assertEqual((view["joiners"], view["joiner_count"]), ([], 0))
        self.assertEqual((view["ban_count"], view["max_bans"]), (1, 64))
        self.assertEqual(len(view["bans"]), 1)
        self.assertEqual(view["bans"][0]["peer"], "10.0.0.0/24")
        self.assertEqual(view["bans"][0]["reason"], "block")
        self.assertEqual(view["bans"][0]["ttl"], 30.0)
        unbanned = rooms_relay.unban_peer(
            base, code, token, "10.0.0.0/24", ca_file=cert)
        self.assertEqual(set(unbanned), self.UNBAN_KEYS)
        self.assertIs(unbanned["ok"], True)
        self.assertEqual(
            (unbanned["peer"], unbanned["ban_count"], unbanned["max_bans"]),
            ("10.0.0.0/24", 0, 64))
        for payload in (kicked, banned, view, unbanned):
            self.assertNotIn(token, json.dumps(payload))

        tmp2 = tempfile.TemporaryDirectory()
        self.addCleanup(tmp2.cleanup)
        cert2, _key2 = _generate_self_signed_cert(tmp2.name)
        for ca_arg in (None, cert2):
            with self.assertRaises(rooms_relay.RelayError) as caught:
                rooms_relay.get_moderation(base, code, token, ca_file=ca_arg)
            message = str(caught.exception)
            self.assertTrue(message.startswith(
                "room service TLS certificate verification failed at "),
                message)
            self.assertLessEqual(len(message), 400)
            self.assertNotIn(token, message)
            self.assertNotIn("Traceback", message)

        with mock.patch.object(
                rooms_relay.urllib.request, "urlopen",
                side_effect=AssertionError("unexpected HTTP")):
            for bad in ("", 123):
                with self.assertRaises(rooms_relay.RelayError) as caught:
                    rooms_relay.get_moderation(base, code, token,
                                               ca_file=bad)
                self.assertEqual(str(caught.exception),
                                 "CA file must be a non-empty path")
                self.assertNotIn(token, str(caught.exception))
            missing = os.path.join(tmp.name, "missing-ca.pem")
            with self.assertRaises(rooms_relay.RelayError) as caught:
                rooms_relay.get_moderation(base, code, token, ca_file=missing)
            self.assertEqual(str(caught.exception),
                             "CA file is not readable")
            self.assertNotIn(missing, str(caught.exception))
            malformed = os.path.join(tmp.name, "malformed.pem")
            with open(malformed, "wb") as handle:
                handle.write(b"not a cert\n")
            with self.assertRaises(rooms_relay.RelayError) as caught:
                rooms_relay.get_moderation(base, code, token,
                                           ca_file=malformed)
            self.assertEqual(str(caught.exception),
                             "CA file is not a valid certificate bundle")
            self.assertNotIn("not a cert", str(caught.exception))

        plain = start_service(self, max_joiners=2, max_queue=2, max_rooms=8)
        http_base = plain.base_url
        self.assertTrue(http_base.startswith("http://"))
        room = rooms_relay.create_room(http_base, game_port=7801)
        with mock.patch.object(
                rooms_relay.urllib.request, "urlopen",
                wraps=rooms_relay.urllib.request.urlopen) as urlopen_spy:
            view = rooms_relay.get_moderation(
                http_base, room["code"], room["token"])
            self.assertEqual(urlopen_spy.call_count, 1)
            self.assertNotIn("context", urlopen_spy.call_args.kwargs)
            self.assertEqual(view["code"], room["code"])
            self.assertNotIn(room["token"], json.dumps(view))

        missing_ca = os.path.join(tmp.name, "missing-http-ca.pem")
        for ca_value in (missing_ca, "", 123):
            created = rooms_relay.create_room(
                http_base, game_port=7801, ttl=60.0)
            code = created["code"]
            token = created["token"]
            sock = udp_socket()
            self.addCleanup(sock.close)
            sock.sendto(b"join",
                        (created["relay"]["host"], created["relay"]["port"]))
            sock_addr = sock.getsockname()
            wait_for(self, lambda code=code, sock_addr=sock_addr:
                     sock_addr in plain.rooms.get(code).joiners, timeout=3.0)
            peer = "127.0.0.1:%d" % sock_addr[1]
            kicked = rooms_relay.kick_peer(
                http_base, code, token, peer, ca_file=ca_value)
            self.assertEqual(kicked, {"ok": True, "peer": peer,
                                      "joiners": 0, "occupancy": 0})
            banned = rooms_relay.ban_peer(
                http_base, code, token, "10.0.0.0/24", ca_file=ca_value)
            self.assertEqual(set(banned), self.BAN_KEYS)
            self.assertIs(banned["ok"], True)
            self.assertEqual(banned["ban"]["peer"], "10.0.0.0/24")
            self.assertEqual((banned["ban_count"], banned["max_bans"]),
                             (1, 64))
            view = rooms_relay.get_moderation(
                http_base, code, token, ca_file=ca_value)
            self.assertEqual(set(view), self.MODERATION_KEYS)
            self.assertEqual((view["code"], view["scope"]),
                             (code, "udp-relay"))
            self.assertEqual((view["joiners"], view["joiner_count"]),
                             ([], 0))
            self.assertEqual((view["ban_count"], view["max_bans"]),
                             (1, 64))
            self.assertEqual(view["bans"][0]["peer"], "10.0.0.0/24")
            unbanned = rooms_relay.unban_peer(
                http_base, code, token, "10.0.0.0/24", ca_file=ca_value)
            self.assertEqual(set(unbanned), self.UNBAN_KEYS)
            self.assertIs(unbanned["ok"], True)
            self.assertEqual(
                (unbanned["peer"], unbanned["ban_count"],
                 unbanned["max_bans"]), ("10.0.0.0/24", 0, 64))
            for payload in (kicked, banned, view, unbanned):
                self.assertNotIn(token, json.dumps(payload))

    def test_host_room_moderation_methods_and_not_started(self):
        service = start_service(self)
        base = service.base_url
        host = rooms_relay.HostRoom(
            base, game_host="127.0.0.1", game_port=7801, ttl=30.0)
        self.addCleanup(host.stop)
        with mock.patch.object(
                rooms_relay.urllib.request, "urlopen",
                side_effect=AssertionError("unexpected HTTP")) as urlopen:
            for call in (
                    lambda: host.kick("127.0.0.1:7777"),
                    lambda: host.ban("127.0.0.1"),
                    lambda: host.unban("127.0.0.1"),
                    lambda: host.moderation()):
                with self.assertRaises(rooms_relay.RelayError) as caught:
                    call()
                self.assertEqual(type(caught.exception),
                                 rooms_relay.RelayError)
                self.assertEqual(str(caught.exception),
                                 "the room has not been created")
            self.assertEqual(urlopen.call_count, 0)

        host.start()
        sock = udp_socket()
        self.addCleanup(sock.close)
        sock.sendto(b"join", (host.relay_host, host.relay_port))
        sock_addr = sock.getsockname()
        wait_for(self, lambda: sock_addr in service.rooms.get(
            host.code).joiners, timeout=3.0)
        peer = "127.0.0.1:%d" % sock_addr[1]
        token = host.room["token"]
        kicked = host.kick(peer)
        self.assertEqual(kicked, {"ok": True, "peer": peer,
                                  "joiners": 0, "occupancy": 0})
        banned = host.ban(peer, reason=" spam ", ttl=30)
        self.assertEqual(set(banned), self.BAN_KEYS)
        self.assertIs(banned["ok"], True)
        self.assertEqual(set(banned["ban"]), self.BAN_ENTRY_KEYS)
        self.assertEqual(banned["ban"]["peer"], peer)
        self.assertEqual(banned["ban"]["reason"], "spam")
        self.assertEqual(banned["ban"]["ttl"], 30.0)
        self.assertGreater(banned["ban"]["expires_in"], 0)
        self.assertLessEqual(banned["ban"]["expires_in"], 30.0)
        self.assertEqual((banned["ban_count"], banned["max_bans"]), (1, 64))
        view = host.moderation()
        self.assertEqual(view["code"], host.code)
        self.assertEqual(view["scope"], "udp-relay")
        self.assertEqual((view["joiners"], view["joiner_count"]), ([], 0))
        self.assertEqual((view["ban_count"], view["max_bans"]), (1, 64))
        self.assertEqual(len(view["bans"]), 1)
        self.assertEqual(view["bans"][0]["peer"], peer)
        self.assertEqual(view["bans"][0]["reason"], "spam")
        self.assertEqual(view["bans"][0]["ttl"], 30.0)
        unbanned = host.unban(peer)
        self.assertEqual(unbanned, {"ok": True, "peer": peer,
                                    "ban_count": 0, "max_bans": 64})
        for payload in (kicked, banned, view, unbanned):
            self.assertNotIn(token, json.dumps(payload))
        code = host.code
        host.stop()
        with self.assertRaises(rooms_relay.UnknownRoom):
            rooms_relay.lookup_room(base, code)

        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        ca_path = os.path.join(tmp.name, "ca.pem")
        host2 = rooms_relay.HostRoom(base, ca_file=ca_path)
        self.addCleanup(host2.stop)
        host2.start()
        code2 = host2.code
        token2 = host2.room["token"]
        out = io.StringIO()
        err = io.StringIO()
        with mock.patch.multiple(
                rooms_relay,
                kick_peer=mock.DEFAULT,
                ban_peer=mock.DEFAULT,
                unban_peer=mock.DEFAULT,
                get_moderation=mock.DEFAULT) as mocks:
            mocks["kick_peer"].return_value = dict(self.KICK_REPLY)
            mocks["ban_peer"].return_value = dict(self.BAN_REPLY)
            mocks["unban_peer"].return_value = dict(self.UNBAN_REPLY)
            mocks["get_moderation"].return_value = dict(self.MODERATION_REPLY)
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                self.assertEqual(
                    host2.kick("127.0.0.1:7777", timeout=3.5),
                    self.KICK_REPLY)
                self.assertEqual(
                    host2.ban("127.0.0.1", reason="x", ttl=60, timeout=2.0),
                    self.BAN_REPLY)
                self.assertEqual(
                    host2.unban("127.0.0.1", timeout=1.5),
                    self.UNBAN_REPLY)
                self.assertEqual(
                    host2.moderation(timeout=2.5),
                    self.MODERATION_REPLY)
            mocks["kick_peer"].assert_called_once_with(
                base, code2, token2, "127.0.0.1:7777", timeout=3.5,
                ca_file=ca_path)
            mocks["ban_peer"].assert_called_once_with(
                base, code2, token2, "127.0.0.1", reason="x", ttl=60,
                timeout=2.0, ca_file=ca_path)
            mocks["unban_peer"].assert_called_once_with(
                base, code2, token2, "127.0.0.1", timeout=1.5,
                ca_file=ca_path)
            mocks["get_moderation"].assert_called_once_with(
                base, code2, token2, timeout=2.5, ca_file=ca_path)
        self.assertNotIn(token2, out.getvalue())
        self.assertNotIn(token2, err.getvalue())

        for name in ("kick", "ban", "unban", "moderation"):
            self.assertFalse(hasattr(rooms_relay.HostMatch, name))
        host_match = rooms_relay.HostMatch(base)
        for name in ("kick", "ban", "unban", "moderation"):
            self.assertFalse(hasattr(host_match, name))
        unstarted = rooms_relay.HostRoom(base)
        self.assertIsNone(unstarted.code)
        self.assertIsNone(unstarted.relay_host)
        self.assertIsNone(unstarted.relay_port)
        self.assertIsNone(unstarted.room)
        with self.assertRaises(rooms_relay.RelayError) as caught:
            unstarted.start_bridge()
        self.assertEqual(str(caught.exception),
                         "the room has not been created")


class RelayTrustedProxyTest(unittest.TestCase):
    def _capture_main(self, argv):
        out = io.StringIO()
        err = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = rooms_relay.main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_trusted_proxy_constants_validation_service_and_cli(self):
        self.assertEqual(rooms_relay.MAX_TRUSTED_PROXIES, 64)
        self.assertEqual(rooms_relay.MAX_TRUSTED_PROXY_LEN, 64)
        self.assertEqual(rooms_relay.MAX_FORWARDED_HEADER_LEN, 1024)
        self.assertEqual(rooms_relay.MAX_FORWARDED_ENTRIES, 64)
        self.assertEqual(rooms_relay.MAX_CLIENT_IP_LEN, 45)
        self.assertEqual(
            rooms_relay.TRUSTED_PROXY_ERROR,
            "trusted proxy must be an IPv4 or IPv6 address or CIDR network")
        self.assertEqual(
            rooms_relay.TRUSTED_PROXY_HOST_BITS_ERROR,
            "trusted proxy CIDR has host bits set")
        self.assertEqual(
            rooms_relay.TRUSTED_PROXIES_TYPE_ERROR,
            "trusted_proxies must be an iterable of IP addresses or "
            "CIDR networks")
        self.assertEqual(
            rooms_relay.TRUSTED_PROXIES_LIMIT_ERROR,
            "trusted_proxies must contain at most 64 entries")

        validate = rooms_relay.validate_trusted_proxy
        for raw, canonical in (
                ("127.0.0.1", "127.0.0.1/32"),
                ("127.0.0.1/32", "127.0.0.1/32"),
                ("10.0.0.0/8", "10.0.0.0/8"),
                ("0.0.0.0/0", "0.0.0.0/0"),
                ("2001:0db8::1", "2001:db8::1/128"),
                ("2001:0db8::/32", "2001:db8::/32"),
                ("::1", "::1/128"),
                ("::/0", "::/0")):
            self.assertEqual(validate(raw), canonical, raw)
        for bad in (
                None, 123, True, [], b"",
                "", " ", "127.0.0.1 ", " 127.0.0.1", "127.0.0.1\n",
                "127.0.0.1\x00", "127.0.0.1\t", "127.0.0.1:8080",
                "127.0.0.1:0", "[::1]", "fe80::1%eth0", "localhost", "127.1",
                "127.0.0.01", "999.0.0.1", "1.2.3.4/33", "::/129",
                "1.2.3.4/+24", "10.0.0.0/024", "/24", "10.0.0.0/",
                "10.0.0.0/255.255.255.0", "10.0.0.0/24/1", "10.0.0.0:80/24",
                "\u00e9", "1" * 65, "1" * 5000):
            with self.assertRaises(rooms_relay.RelayError, msg=repr(bad)):
                validate(bad)
        with self.assertRaises(rooms_relay.RelayError) as caught:
            validate("nope")
        self.assertEqual(str(caught.exception),
                         rooms_relay.TRUSTED_PROXY_ERROR)
        for host_bits in ("10.0.0.1/8", "2001:db8::1/32"):
            with self.assertRaises(rooms_relay.RelayError) as caught:
                validate(host_bits)
            self.assertEqual(str(caught.exception),
                             rooms_relay.TRUSTED_PROXY_HOST_BITS_ERROR)

        validate_all = rooms_relay.validate_trusted_proxies
        self.assertEqual(validate_all(None), ())
        self.assertEqual(validate_all([]), ())
        self.assertEqual(validate_all(()), ())
        self.assertEqual(
            validate_all(("127.0.0.1",)),
            (ipaddress.IPv4Network("127.0.0.1/32"),))
        self.assertEqual(
            validate_all(["127.0.0.1", "127.0.0.1/32", "10.0.0.0/8",
                          "2001:db8::/32"]),
            (ipaddress.IPv4Network("127.0.0.1/32"),
             ipaddress.IPv4Network("10.0.0.0/8"),
             ipaddress.IPv6Network("2001:db8::/32")))
        self.assertEqual(
            validate_all(item for item in ["127.0.0.1", "10.0.0.0/8"]),
            (ipaddress.IPv4Network("127.0.0.1/32"),
             ipaddress.IPv4Network("10.0.0.0/8")))
        self.assertEqual(
            set(validate_all({"127.0.0.1", "10.0.0.0/8"})),
            {ipaddress.IPv4Network("127.0.0.1/32"),
             ipaddress.IPv4Network("10.0.0.0/8")})
        for bad in ("127.0.0.1", b"127.0.0.1", {}, 123):
            with self.assertRaises(rooms_relay.RelayError,
                                   msg=repr(bad)) as caught:
                validate_all(bad)
            self.assertEqual(str(caught.exception),
                             rooms_relay.TRUSTED_PROXIES_TYPE_ERROR)
        for bad in ([None], [123], [b"127.0.0.1"], ["bad"], ["10.0.0.1/8"]):
            with self.assertRaises(rooms_relay.RelayError, msg=repr(bad)):
                validate_all(bad)
        full = ["10.0.%d.0/24" % index for index in range(64)]
        self.assertEqual(len(validate_all(full)), 64)
        with self.assertRaises(rooms_relay.RelayError) as caught:
            validate_all(full + ["192.168.0.0/16"])
        self.assertEqual(str(caught.exception),
                         rooms_relay.TRUSTED_PROXIES_LIMIT_ERROR)
        pulled = []

        def flood():
            for index in range(100):
                pulled.append(index)
                yield "10.%d.0.0/16" % (index % 250)

        with self.assertRaises(rooms_relay.RelayError) as caught:
            validate_all(flood())
        self.assertEqual(str(caught.exception),
                         rooms_relay.TRUSTED_PROXIES_LIMIT_ERROR)
        self.assertLessEqual(len(pulled), 65)

        service = rooms_relay.RoomService(
            http_port=0, udp_port=0,
            trusted_proxies=["127.0.0.1", "10.0.0.0/8", "2001:db8::/32"])
        self.assertEqual(service.trusted_proxies, (
            ipaddress.IPv4Network("127.0.0.1/32"),
            ipaddress.IPv4Network("10.0.0.0/8"),
            ipaddress.IPv6Network("2001:db8::/32")))
        self.assertIsNone(service._httpd)
        self.assertIsNone(service._http_thread)
        self.assertIsNone(service._janitor_thread)
        self.assertEqual(
            rooms_relay.RoomService(
                http_port=0, udp_port=0).trusted_proxies, ())
        self.assertEqual(
            rooms_relay.RoomService(
                http_port=0, udp_port=0,
                trusted_proxies=None).trusted_proxies, ())
        for bad in ("127.0.0.1", ["bad"], ["10.0.0.1/8"],
                    ["10.0.%d.0/24" % index for index in range(65)]):
            with self.assertRaises(rooms_relay.RelayError,
                                   msg=repr(bad)[:80]):
                rooms_relay.RoomService(
                    http_port=0, udp_port=0, trusted_proxies=bad)

        parser = rooms_relay.build_parser()
        self.assertEqual(parser.parse_args(["serve"]).trusted_proxies, [])
        flags = parser.parse_args([
            "serve", "--trusted-proxy", "127.0.0.1",
            "--trusted-proxy", "10.0.0.0/8",
            "--trusted-proxy", "2001:0db8::1"])
        self.assertEqual(flags.trusted_proxies,
                         ["127.0.0.1/32", "10.0.0.0/8", "2001:db8::1/128"])
        self.assertEqual(parser.parse_args(["serve"]).trusted_proxies, [])
        dupes = parser.parse_args([
            "serve", "--trusted-proxy", "127.0.0.1",
            "--trusted-proxy", "127.0.0.1/32"])
        self.assertEqual(dupes.trusted_proxies,
                         ["127.0.0.1/32", "127.0.0.1/32"])
        self.assertEqual(
            rooms_relay.RoomService(
                http_port=0, udp_port=0,
                trusted_proxies=dupes.trusted_proxies).trusted_proxies,
            (ipaddress.IPv4Network("127.0.0.1/32"),))
        max_raw = ["--trusted-proxy", "127.0.0.1"] * 64
        self.assertEqual(
            len(parser.parse_args(["serve"] + max_raw).trusted_proxies), 64)
        help_code, help_out, _help_err = self._capture_main(
            ["serve", "--help"])
        self.assertEqual(help_code, 0)
        self.assertIn("--trusted-proxy", help_out)
        self.assertIn("X-Forwarded-For", help_out)
        self.assertTrue("repeatable" in help_out or "max 64" in help_out)
        for bad in ("nope", "127.0.0.1:80", "[::1]", "fe80::1%eth0",
                    " 127.0.0.1", "10.0.0.1/8", "127.0.0.1/33", "1" * 65):
            code, _out, err = self._capture_main(
                ["serve", "--trusted-proxy", bad])
            self.assertEqual(code, 2, bad)
            self.assertIn("error:", err, bad)
            self.assertNotIn("Traceback", err, bad)
        code, _out, err = self._capture_main(
            ["serve"] + ["--trusted-proxy", "127.0.0.1"] * 65)
        self.assertEqual(code, 2)
        self.assertIn("error:", err)
        self.assertNotIn("Traceback", err)

    def test_client_ip_resolution_chain_parsing_and_fallbacks(self):
        class _Headers:
            def __init__(self, values=None):
                self.values = dict(values or {})
                self.calls = []

            def get_all(self, name):
                self.calls.append(name)
                for key, value in self.values.items():
                    if key.lower() == name.lower():
                        return list(value)
                return None

        class _ExplodingHeaders:
            def get_all(self, name):
                raise AssertionError("headers must not be read")

        resolve = rooms_relay.resolve_client_ip
        self.assertEqual(
            resolve("127.0.0.1", _ExplodingHeaders(), ()), "127.0.0.1")
        trusted = rooms_relay.validate_trusted_proxies(["10.0.0.0/8"])
        self.assertEqual(
            resolve("203.0.113.5", _ExplodingHeaders(), trusted),
            "203.0.113.5")
        ignores = _Headers({
            "X-Forwarded-For": ["203.0.113.10, 10.0.0.1"],
            "Forwarded": ["for=203.0.113.20"],
            "X-Real-IP": ["203.0.113.30"],
        })
        self.assertEqual(resolve("203.0.113.5", ignores, trusted),
                         "203.0.113.5")
        self.assertEqual(ignores.calls, [])
        for lines in (["203.0.113.10"], ["bad, ,"],
                      ["10.0.0.1", "203.0.113.10"]):
            headers = _Headers({"X-Forwarded-For": lines})
            self.assertEqual(resolve("203.0.113.5", headers, trusted),
                             "203.0.113.5")
            self.assertEqual(headers.calls, [])

        nets = rooms_relay.validate_trusted_proxies([
            "127.0.0.1/32", "10.0.0.0/8", "10.0.1.0/24",
            "2001:db8::1/128"])

        def resolved(lines, peer="127.0.0.1", trusted_nets=nets):
            configured = (_Headers({"X-Forwarded-For": list(lines)})
                          if lines is not None else _Headers())
            return resolve(peer, configured, trusted_nets), configured

        for lines, expected in (
                (["203.0.113.10"], "203.0.113.10"),
                (["203.0.113.10, 10.0.0.5, 10.0.1.7"], "203.0.113.10"),
                (["203.0.113.10, 198.51.100.20"], "198.51.100.20"),
                (["198.51.100.1, 198.51.100.2, 10.0.0.5"], "198.51.100.2"),
                (["10.0.0.1, 10.0.1.2"], "127.0.0.1"),
                (None, "127.0.0.1"),
                ([], "127.0.0.1"),
                (["   "], "127.0.0.1"),
                (["10.0.0.1, 203.0.113.20", "10.0.0.2"], "203.0.113.20"),
                ([" 203.0.113.9 , 10.0.0.1 "], "203.0.113.9"),
                (["203.0.113.9\t, 10.0.0.1"], "127.0.0.1"),
                (["203.0.113.9\n"], "127.0.0.1"),
                (["203.0.113.9\x00"], "127.0.0.1")):
            value, headers = resolved(lines)
            self.assertEqual(value, expected, lines)
            self.assertEqual(headers.calls, ["X-Forwarded-For"])
        self.assertEqual(resolve("127.0.0.1", None, nets), "127.0.0.1")

        v6nets = rooms_relay.validate_trusted_proxies([
            "2001:db8::1/128", "10.0.0.0/8", "127.0.0.1/32"])
        self.assertEqual(
            resolved(["2001:db8:1::5, 2001:db8::1"],
                     peer="2001:db8::1", trusted_nets=v6nets)[0],
            "2001:db8:1::5")
        self.assertEqual(
            resolved(["2001:0db8:0000:0000:0000:0000:0000:0005, "
                      "2001:db8::1"],
                     peer="2001:0db8::1", trusted_nets=v6nets)[0],
            "2001:db8::5")
        self.assertEqual(
            resolved(["fe80::1%eth0"], peer="2001:db8::1",
                     trusted_nets=v6nets)[0],
            "2001:db8::1")
        self.assertEqual(
            resolved(["203.0.113.10"], peer="10.0.0.5",
                     trusted_nets=rooms_relay.validate_trusted_proxies(
                         ["2001:db8::/32"]))[0],
            "10.0.0.5")
        self.assertEqual(
            resolved(["203.0.113.10"], peer="2001:db8::5",
                     trusted_nets=rooms_relay.validate_trusted_proxies(
                         ["10.0.0.0/8"]))[0],
            "2001:db8::5")
        self.assertEqual(
            resolve("fe80::1%eth0", _ExplodingHeaders(), v6nets),
            "fe80::1%eth0")
        self.assertEqual(
            resolve("not-an-ip", _ExplodingHeaders(), nets), "not-an-ip")

        for value in (
                "203.0.113.9, , 10.0.0.1",
                "203.0.113.9,",
                ",203.0.113.9",
                "bad",
                "203.0.113.9:80",
                "[2001:db8::1]",
                '"203.0.113.9"',
                "203.0.113.0/24",
                "localhost",
                "127.0.0.01",
                "999.1.1.1",
                "203.0.113.9\x00",
                "203.0.113.9\t10.0.0.1",
                "203.0.113.9\u00e9",
                "1" * 46,
                "203.0.113.9, bad",
                "bad, 203.0.113.9"):
            self.assertEqual(resolved([value])[0], "127.0.0.1", repr(value))

        full = ["10.0.0.%d" % index for index in range(1, 64)]
        full.append("203.0.113.77")
        self.assertEqual(len(full), 64)
        self.assertEqual(resolved([",".join(full)])[0], "203.0.113.77")
        overflow = ["10.0.0.%d" % index for index in range(1, 65)]
        overflow.append("203.0.113.77")
        self.assertEqual(len(overflow), 65)
        self.assertEqual(resolved([",".join(overflow)])[0], "127.0.0.1")
        exact = "203.0.113.9" + " " * (1024 - len("203.0.113.9"))
        self.assertEqual(len(exact), 1024)
        self.assertEqual(resolved([exact])[0], "203.0.113.9")
        overlong = "203.0.113.9" + " " * (1025 - len("203.0.113.9"))
        self.assertEqual(len(overlong), 1025)
        self.assertEqual(resolved([overlong])[0], "127.0.0.1")

        other = _Headers({
            "X-Forwarded-For": ["203.0.113.10"],
            "Forwarded": ["for=198.51.100.1"],
            "X-Real-IP": ["198.51.100.2"],
        })
        self.assertEqual(resolve("127.0.0.1", other, nets),
                         "203.0.113.10")
        self.assertEqual(other.calls, ["X-Forwarded-For"])
        only_other = _Headers({"Forwarded": ["for=198.51.100.1"],
                               "X-Real-IP": ["198.51.100.2"]})
        self.assertEqual(resolve("127.0.0.1", only_other, nets),
                         "127.0.0.1")
        self.assertEqual(only_other.calls, ["X-Forwarded-For"])

    def test_http_trusted_proxy_per_client_buckets_refill_and_no_echo(self):
        clock = FakeClock(1000.0)
        service = start_service(
            self, clock=clock,
            trusted_proxies=["127.0.0.1/32", "10.0.0.0/8"],
            http_rate=0.5, http_burst=1.0, rate_table_cap=8)

        def headers_for(value):
            return {"X-Forwarded-For": value}

        status, headers, payload = http_request(
            service, "GET", "/", headers=headers_for("203.0.113.10"))
        self.assertEqual(status, 200)
        self.assertEqual(payload, {"ok": True, "rooms": 0})
        self.assertNotIn("Retry-After", headers)
        self.assertEqual(len(service.http_limiter), 1)

        status, headers, payload = http_request(
            service, "GET", "/", headers=headers_for("203.0.113.10"))
        self.assertEqual(status, 429)
        self.assertEqual(payload, {"error": "rate limit exceeded"})
        self.assertEqual(headers["Retry-After"], "2")
        self.assertTrue(headers["Retry-After"].isdigit())
        self.assertIn("application/json", headers.get("Content-Type", ""))
        text = json.dumps(payload)
        self.assertNotIn("token", text.lower())
        self.assertNotIn("203.0.113", text)
        for value in headers.values():
            self.assertNotIn("203.0.113", value)

        status, _headers, payload = http_request(
            service, "GET", "/", headers=headers_for("203.0.113.11"))
        self.assertEqual(status, 200)
        self.assertEqual(len(service.http_limiter), 2)
        status, _headers, payload = http_request(
            service, "GET", "/", headers=headers_for("203.0.113.11"))
        self.assertEqual(status, 429)
        self.assertEqual(payload, {"error": "rate limit exceeded"})

        chain = "203.0.113.12, 10.1.2.3, 10.1.2.4"
        status, _headers, payload = http_request(
            service, "GET", "/", headers=headers_for(chain))
        self.assertEqual(status, 200)
        self.assertEqual(len(service.http_limiter), 3)
        status, headers, payload = http_request(
            service, "GET", "/", headers=headers_for(chain))
        self.assertEqual(status, 429)
        self.assertEqual(headers["Retry-After"], "2")
        status, headers, payload = http_request(
            service, "GET", "/",
            headers=headers_for("198.51.100.1, 203.0.113.12"))
        self.assertEqual(status, 429)
        self.assertEqual(payload, {"error": "rate limit exceeded"})
        self.assertEqual(len(service.http_limiter), 3)

        status, _headers, payload = http_request(
            service, "GET", "/", headers=headers_for("10.1.2.5, 10.1.2.6"))
        self.assertEqual(status, 200)
        self.assertEqual(len(service.http_limiter), 4)
        status, headers, payload = http_request(
            service, "GET", "/", headers=headers_for("10.1.2.5, 10.1.2.6"))
        self.assertEqual(status, 429)
        self.assertEqual(headers["Retry-After"], "2")

        status, headers, payload = http_request(
            service, "GET", "/",
            headers=headers_for("203.0.113.20, , 10.0.0.1"))
        self.assertEqual(status, 429)
        self.assertEqual(payload, {"error": "rate limit exceeded"})
        self.assertEqual(len(service.http_limiter), 4)

        status, _headers, payload = http_request(
            service, "POST", "/rooms", {},
            headers=headers_for("203.0.113.10"))
        self.assertEqual(status, 429)
        self.assertEqual(payload, {"error": "rate limit exceeded"})
        self.assertEqual(service.rooms.count(), 0)

        status, headers, _payload = http_request(
            service, "HEAD", "/nonexistent",
            headers=headers_for("203.0.113.10"))
        self.assertEqual(status, 429)
        self.assertTrue(headers["Retry-After"].isdigit())

        status, headers, payload = http_request(
            service, "GET", "/nope", headers=headers_for("203.0.113.10"))
        self.assertEqual(status, 429)
        self.assertEqual(payload, {"error": "rate limit exceeded"})
        self.assertTrue(headers["Retry-After"].isdigit())

        clock.advance(2.0)
        status, _headers, payload = http_request(
            service, "GET", "/", headers=headers_for("203.0.113.10"))
        self.assertEqual(status, 200)
        self.assertEqual(payload, {"ok": True, "rooms": 0})
        status, headers, payload = http_request(
            service, "GET", "/", headers=headers_for("203.0.113.10"))
        self.assertEqual(status, 429)
        self.assertEqual(payload, {"error": "rate limit exceeded"})
        self.assertEqual(headers["Retry-After"], "2")

        # The 2 s advance also pruned the peer bucket, which now holds one
        # fresh token: health with an all-trusted chain keys on the peer.
        status, _headers, payload = http_request(
            service, "GET", "/", headers=headers_for("10.1.2.5, 10.1.2.6"))
        self.assertEqual(status, 200)
        self.assertEqual(payload, {"ok": True, "rooms": 0})
        self.assertEqual(service.rooms.count(), 0)
        status, _headers, payload = http_request(
            service, "GET", "/", headers=headers_for("10.1.2.5, 10.1.2.6"))
        self.assertEqual(status, 429)
        self.assertEqual(service.rooms.count(), 0)

        # Another advance refills client A for the first allowed POST.
        clock.advance(2.0)
        status, _headers, created = http_request(
            service, "POST", "/rooms", {},
            headers=headers_for("203.0.113.10"))
        self.assertEqual(status, 201)
        self.assertEqual(set(created),
                         {"code", "token", "ttl", "heartbeat", "relay",
                          "game", "max_joiners"})
        self.assertEqual(service.rooms.count(), 1)
        status, _headers, payload = http_request(
            service, "GET", "/", headers=headers_for("203.0.113.10"))
        self.assertEqual(status, 429)
        self.assertLessEqual(len(service.http_limiter), 8)

    def test_http_untrusted_peer_and_unconfigured_ignore_forwarding_headers(self):
        clock = FakeClock(1000.0)
        service = start_service(
            self, clock=clock, trusted_proxies=["10.0.0.0/8"],
            http_rate=0.5, http_burst=1.0)
        self.assertEqual(service.trusted_proxies,
                         (ipaddress.IPv4Network("10.0.0.0/8"),))

        status, headers, payload = http_request(
            service, "GET", "/", headers={
                "X-Forwarded-For": "203.0.113.1",
                "Forwarded": "for=203.0.113.2",
                "X-Real-IP": "203.0.113.3"})
        self.assertEqual(status, 200)
        self.assertEqual(payload, {"ok": True, "rooms": 0})
        self.assertNotIn("Retry-After", headers)
        self.assertEqual(len(service.http_limiter), 1)
        self.assertEqual(list(service.http_limiter._buckets),
                         ["127.0.0.1"])
        for index, spoofed in enumerate((
                {"X-Forwarded-For": "198.51.100.1"},
                {"X-Forwarded-For": "bad, ,",
                 "Forwarded": "for=198.51.100.2",
                 "X-Real-IP": "198.51.100.3"})):
            status, headers, payload = http_request(
                service, "GET", "/", headers=spoofed)
            self.assertEqual(status, 429, index)
            self.assertEqual(payload, {"error": "rate limit exceeded"})
            self.assertEqual(headers["Retry-After"], "2")
            self.assertTrue(headers["Retry-After"].isdigit())
            self.assertIn("application/json",
                          headers.get("Content-Type", ""))
            for value in headers.values():
                self.assertNotIn("198.51.100", value)
            self.assertNotIn("token", json.dumps(payload).lower())
            self.assertEqual(len(service.http_limiter), 1)
            self.assertEqual(list(service.http_limiter._buckets),
                             ["127.0.0.1"])
        self.assertEqual(service.rooms.count(), 0)

        for trusted in (None, []):
            other = start_service(
                self, clock=FakeClock(1000.0), trusted_proxies=trusted,
                http_rate=0.5, http_burst=1.0)
            self.assertEqual(other.trusted_proxies, ())
            status, _headers, payload = http_request(
                other, "GET", "/", headers={
                    "X-Forwarded-For": "203.0.113.1",
                    "Forwarded": "for=203.0.113.2",
                    "X-Real-IP": "203.0.113.3"})
            self.assertEqual(status, 200)
            self.assertEqual(payload, {"ok": True, "rooms": 0})
            status, headers, payload = http_request(
                other, "GET", "/",
                headers={"X-Forwarded-For": "203.0.113.1"})
            self.assertEqual(status, 429)
            self.assertEqual(payload, {"error": "rate limit exceeded"})
            self.assertEqual(headers["Retry-After"], "2")
            self.assertEqual(len(other.http_limiter), 1)
            self.assertEqual(list(other.http_limiter._buckets),
                             ["127.0.0.1"])
            self.assertEqual(other.rooms.count(), 0)

    def test_http_trusted_proxy_chain_ipv6_multiline_fallbacks_and_table_cap(self):
        clock = FakeClock(1000.0)
        service = start_service(
            self, clock=clock,
            trusted_proxies=["127.0.0.1/32", "10.0.0.0/8",
                             "2001:db8::1/128"],
            http_rate=0.5, http_burst=1.0, rate_table_cap=16)

        def get(value=None, extra=None):
            headers = dict(extra or {})
            if value is not None:
                headers["X-Forwarded-For"] = value
            return http_request(service, "GET", "/", headers=headers)

        chain = "203.0.113.30, 10.0.0.5, 10.0.1.7"
        status, _headers, payload = get(chain)
        self.assertEqual(status, 200)
        status, headers, payload = get(chain)
        self.assertEqual(status, 429)
        self.assertEqual(headers["Retry-After"], "2")
        status, _headers, payload = get("198.51.100.1, 203.0.113.30")
        self.assertEqual(status, 429)
        self.assertEqual(payload, {"error": "rate limit exceeded"})

        status, _headers, payload = get("203.0.113.40, 203.0.113.41")
        self.assertEqual(status, 200)
        status, _headers, payload = get("198.51.100.9, 203.0.113.41")
        self.assertEqual(status, 429)
        status, _headers, payload = get("203.0.113.41")
        self.assertEqual(status, 429)

        status, _headers, payload = get("10.1.1.1, 10.1.1.2")
        self.assertEqual(status, 200)
        status, headers, payload = get("10.2.2.2, 10.2.2.3")
        self.assertEqual(status, 429)
        self.assertEqual(payload, {"error": "rate limit exceeded"})

        status, headers, payload = get("203.0.113.50, , 10.0.0.1")
        self.assertEqual(status, 429)
        self.assertEqual(payload, {"error": "rate limit exceeded"})

        clock.advance(2.0)
        status, _headers, payload = get("203.0.113.51")
        self.assertEqual(status, 200)

        status, _headers, payload = get("2001:db8:1::5, 2001:db8::1")
        self.assertEqual(status, 200)
        status, headers, payload = get(
            "2001:0db8:0001:0000:0000:0000:0000:0005, 2001:db8::1")
        self.assertEqual(status, 429)
        self.assertEqual(payload, {"error": "rate limit exceeded"})
        status, _headers, payload = get("2001:db8:1::6, 2001:db8::1")
        self.assertEqual(status, 429)
        self.assertEqual(payload, {"error": "rate limit exceeded"})
        status, _headers, payload = get("2001:db8:2::6, 2001:db8::1")
        self.assertEqual(status, 200)
        status, _headers, payload = get("203.0.113.51")
        self.assertEqual(status, 429)
        self.assertLessEqual(len(service.http_limiter), 16)

        sock = socket.create_connection(("127.0.0.1", service.http_port),
                                        timeout=5)
        try:
            sock.sendall(
                b"GET / HTTP/1.0\r\n"
                b"Host: 127.0.0.1\r\n"
                b"X-Forwarded-For: 10.0.0.1\r\n"
                b"X-Forwarded-For: 203.0.113.61, 10.0.0.2\r\n"
                b"\r\n")
            chunks = []
            while True:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                chunks.append(chunk)
        finally:
            sock.close()
        raw = b"".join(chunks).decode("iso-8859-1")
        status_line = raw.split("\r\n", 1)[0]
        self.assertTrue(status_line.startswith("HTTP/1.0 200"), status_line)
        status, headers, payload = get("203.0.113.61")
        self.assertEqual(status, 429)
        self.assertEqual(payload, {"error": "rate limit exceeded"})

        status, _headers, payload = get(
            None, extra={"Forwarded": "for=203.0.113.99",
                         "X-Real-IP": "203.0.113.99"})
        self.assertEqual(status, 200)
        status, headers, payload = get(
            None, extra={"Forwarded": "for=203.0.113.98",
                         "X-Real-IP": "203.0.113.98"})
        self.assertEqual(status, 429)
        self.assertEqual(payload, {"error": "rate limit exceeded"})
        for value in headers.values():
            self.assertNotIn("203.0.113", value)
        self.assertNotIn("203.0.113", json.dumps(payload))

        capped = start_service(
            self, clock=FakeClock(1000.0),
            trusted_proxies=["127.0.0.1/32"],
            http_rate=0.5, http_burst=1.0, rate_table_cap=2)
        status, _headers, payload = http_request(
            capped, "GET", "/",
            headers={"X-Forwarded-For": "203.0.113.71"})
        self.assertEqual(status, 200)
        status, _headers, payload = http_request(
            capped, "GET", "/",
            headers={"X-Forwarded-For": "203.0.113.71"})
        self.assertEqual(status, 429)
        status, _headers, payload = http_request(
            capped, "GET", "/",
            headers={"X-Forwarded-For": "203.0.113.72"})
        self.assertEqual(status, 200)
        status, _headers, payload = http_request(
            capped, "GET", "/",
            headers={"X-Forwarded-For": "203.0.113.73"})
        self.assertEqual(status, 200)
        self.assertLessEqual(len(capped.http_limiter), 2)
        status, _headers, payload = http_request(
            capped, "GET", "/",
            headers={"X-Forwarded-For": "203.0.113.71"})
        self.assertEqual(status, 200)
        self.assertLessEqual(len(capped.http_limiter), 2)


class RelayTlsTest(unittest.TestCase):
    def _capture_main(self, argv):
        out = io.StringIO()
        err = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = rooms_relay.main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_tls_config_validation_cli_base_url_and_no_key_logs(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = tmp.name
        dir1 = os.path.join(root, "pair1")
        dir2 = os.path.join(root, "pair2")
        os.makedirs(dir1)
        os.makedirs(dir2)
        cert, key = _generate_self_signed_cert(dir1)
        cert2, key2 = _generate_self_signed_cert(dir2)
        self.assertNotEqual(cert, cert2)
        malformed_cert = os.path.join(root, "bad-cert.pem")
        malformed_key = os.path.join(root, "bad-key.pem")
        with open(malformed_cert, "wb") as handle:
            handle.write(b"not a pem\n")
        with open(malformed_key, "wb") as handle:
            handle.write(b"not a key\n")
        missing = os.path.join(root, "missing.pem")
        directory = os.path.join(root, "a-directory")
        os.makedirs(directory)
        with open(key, "r", encoding="utf-8") as handle:
            key_text = handle.read()
        self.assertIn("PRIVATE KEY", key_text)
        key_body = [line for line in key_text.splitlines()
                    if line and not line.startswith("-----")][0]
        self.assertTrue(key_body)

        default_service = rooms_relay.RoomService(http_port=0, udp_port=0)
        self.assertIsNone(default_service._tls_context)
        self.assertIsNone(default_service.base_url)
        self.assertIsNone(default_service.tls_cert)
        self.assertIsNone(default_service.tls_key)

        bad_configs = (
            ({"tls_cert": cert},
             "TLS requires both tls_cert and tls_key"),
            ({"tls_key": key},
             "TLS requires both tls_cert and tls_key"),
            ({"tls_cert": "", "tls_key": None},
             "TLS requires both tls_cert and tls_key"),
            ({"tls_cert": "", "tls_key": ""},
             "tls_cert and tls_key must be file paths"),
            ({"tls_cert": 123, "tls_key": key},
             "tls_cert and tls_key must be file paths"),
            ({"tls_cert": True, "tls_key": key},
             "tls_cert and tls_key must be file paths"),
            ({"tls_cert": missing, "tls_key": key},
             "TLS certificate file is not readable"),
            ({"tls_cert": cert, "tls_key": missing},
             "TLS key file is not readable"),
            ({"tls_cert": directory, "tls_key": key},
             "TLS certificate file is not readable"),
            ({"tls_cert": cert, "tls_key": directory},
             "TLS key file is not readable"),
            ({"tls_cert": malformed_cert, "tls_key": key},
             "invalid TLS certificate or key"),
            ({"tls_cert": cert, "tls_key": malformed_key},
             "invalid TLS certificate or key"),
            ({"tls_cert": cert, "tls_key": key2},
             "invalid TLS certificate or key"),
        )
        baseline_threads = threading.active_count()
        for kwargs, message in bad_configs:
            with self.assertRaises(rooms_relay.RelayError) as caught:
                rooms_relay.RoomService(http_port=0, udp_port=0, **kwargs)
            self.assertEqual(str(caught.exception), message, kwargs)
            text = str(caught.exception)
            self.assertNotIn("PRIVATE KEY", text)
            self.assertNotIn(key_body, text)
            self.assertNotIn(key_text, text)
        self.assertEqual(threading.active_count(), baseline_threads)
        for name in ("rooms-http", "rooms-janitor"):
            self.assertFalse(any(thread.name == name
                                 for thread in threading.enumerate()))
        check_service = rooms_relay.RoomService(http_port=0, udp_port=0)
        self.assertIsNone(check_service._httpd)
        self.assertIsNone(check_service.http_port_actual)

        service = start_service(self, tls_cert=cert, tls_key=key)
        self.assertEqual(service.base_url,
                         "https://127.0.0.1:%d" % service.http_port_actual)
        self.assertIsNotNone(service._tls_context)
        self.assertEqual(service._tls_context.minimum_version,
                         ssl.TLSVersion.TLSv1_2)
        self.assertIs(service._httpd.tls_context, service._tls_context)
        self.assertEqual(service.tls_cert, cert)
        self.assertEqual(service.tls_key, key)

        parser = rooms_relay.build_parser()
        serve = parser.parse_args(["serve"])
        self.assertIsNone(serve.tls_cert)
        self.assertIsNone(serve.tls_key)
        serve = parser.parse_args(
            ["serve", "--tls-cert", cert, "--tls-key", key])
        self.assertEqual(serve.tls_cert, cert)
        self.assertEqual(serve.tls_key, key)
        code, out, err = self._capture_main(["serve", "--help"])
        self.assertEqual(code, 0, err)
        self.assertIn("--tls-cert", out)
        self.assertIn("--tls-key", out)
        code, out, err = self._capture_main(["bridge", "--help"])
        self.assertEqual(code, 0, err)
        self.assertIn("--service-ca", out)

        def free_port():
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
                probe.bind(("127.0.0.1", 0))
                return probe.getsockname()[1]

        def assert_port_unbound(port):
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
                probe.bind(("127.0.0.1", port))

        common = ["--http-bind", "127.0.0.1", "--udp-port", "0"]
        for argv in (["serve", "--tls-cert", cert],
                     ["serve", "--tls-key", key]):
            port = free_port()
            code, out, err = self._capture_main(
                argv + common + ["--http-port", str(port)])
            self.assertEqual(code, 2, (argv, err))
            self.assertIn("error:", err)
            self.assertIn("serve requires both --tls-cert and --tls-key", err)
            self.assertNotIn("Traceback", out + err)
            self.assertNotIn(key_body, out + err)
            assert_port_unbound(port)

        load_command_failures = (
            ["serve", "--tls-cert", missing, "--tls-key", key],
            ["serve", "--tls-cert", cert, "--tls-key", missing],
            ["serve", "--tls-cert", malformed_cert, "--tls-key", key],
            ["serve", "--tls-cert", cert, "--tls-key", malformed_key],
            ["serve", "--tls-cert", cert, "--tls-key", key2],
            ["serve", "--tls-cert", "", "--tls-key", ""],
        )
        for argv in load_command_failures:
            port = free_port()
            code, out, err = self._capture_main(
                argv + common + ["--http-port", str(port)])
            self.assertEqual(code, 1, (argv, err))
            self.assertIn("error:", err)
            self.assertNotIn("Traceback", out + err)
            self.assertNotIn("PRIVATE KEY", out + err)
            self.assertNotIn(key_body, out + err)
            assert_port_unbound(port)

        out = io.StringIO()
        err = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = rooms_relay.main(["serve", "--tls-cert", cert])
        self.assertEqual(code, 2)
        self.assertNotIn("Traceback", out.getvalue() + err.getvalue())

    def test_tls_https_api_plaintext_handshake_isolation_floor_and_concurrency(self):
        out_buf = io.StringIO()
        err_buf = io.StringIO()
        with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
            tmp = tempfile.TemporaryDirectory()
            self.addCleanup(tmp.cleanup)
            cert, key = _generate_self_signed_cert(tmp.name)
            with open(key, "r", encoding="utf-8") as handle:
                key_text = handle.read()
            key_body = [line for line in key_text.splitlines()
                        if line and not line.startswith("-----")][0]
            service = start_service(self, tls_cert=cert, tls_key=key)
            ctx = ssl.create_default_context(cafile=cert)

            status, _headers, health = https_request(
                service, "GET", "/", context=ctx)
            self.assertEqual(status, 200)
            self.assertEqual(health, {"ok": True, "rooms": 0})
            status, _headers, created = https_request(
                service, "POST", "/rooms",
                {"game_port": 7801, "ttl": 30.0}, context=ctx)
            self.assertEqual(status, 201)
            self.assertEqual(set(created),
                             {"code", "token", "ttl", "heartbeat", "relay",
                              "game", "max_joiners"})
            code = created["code"]
            status, _headers, lookup = https_request(
                service, "GET", "/rooms/" + code, context=ctx)
            self.assertEqual(status, 200)
            self.assertNotIn("token", lookup)
            self.assertNotIn(created["token"], json.dumps(lookup))
            status, _headers, listing = https_request(
                service, "GET", "/rooms", context=ctx)
            self.assertEqual(status, 200)
            self.assertEqual(listing["count"], 1)
            self.assertNotIn(created["token"], json.dumps(listing))
            status, _headers, payload = https_request(
                service, "DELETE", "/rooms/" + code,
                headers={"X-Room-Token": created["token"]}, context=ctx)
            self.assertIn(status, (200, 204))
            self.assertIsNone(payload)
            status, _headers, payload = https_request(
                service, "GET", "/rooms/" + code, context=ctx)
            self.assertEqual(status, 404)

            plain = socket.create_connection(
                ("127.0.0.1", service.http_port), timeout=2)
            try:
                plain.sendall(
                    b"GET / HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n")
                plain.settimeout(2)
                try:
                    data = plain.recv(4096)
                except OSError:
                    data = b""
            finally:
                plain.close()
            self.assertEqual(data, b"")
            status, _headers, health = https_request(
                service, "GET", "/", context=ctx)
            self.assertEqual(status, 200)
            self.assertEqual(health, {"ok": True, "rooms": 0})

            for _ in range(3):
                raw = socket.create_connection(
                    ("127.0.0.1", service.http_port), timeout=2)
                try:
                    raw.sendall(b"\x00\x01garbage not tls\r\n")
                except OSError:
                    pass
                finally:
                    raw.close()

            raw = socket.create_connection(
                ("127.0.0.1", service.http_port), timeout=2)
            try:
                bad_ctx = ssl.create_default_context()
                try:
                    tls = bad_ctx.wrap_socket(
                        raw, server_hostname="127.0.0.1",
                        do_handshake_on_connect=False)
                except (ssl.SSLError, OSError):
                    tls = None
                else:
                    try:
                        with self.assertRaises((ssl.SSLError, OSError)):
                            tls.do_handshake()
                    finally:
                        tls.close()
            finally:
                try:
                    raw.close()
                except OSError:
                    pass

            service._httpd.tls_handshake_timeout = 0.25
            baseline = threading.active_count()
            stalled = socket.create_connection(
                ("127.0.0.1", service.http_port), timeout=2)
            stalled.settimeout(2)
            start = time.monotonic()
            try:
                try:
                    data = stalled.recv(4096)
                except OSError:
                    data = b""
            finally:
                stalled.close()
            stalled_elapsed = time.monotonic() - start
            self.assertEqual(data, b"")
            self.assertGreaterEqual(stalled_elapsed, 0.15)
            self.assertLessEqual(stalled_elapsed, 2.0)

            trickle = socket.create_connection(
                ("127.0.0.1", service.http_port), timeout=2)
            trickle.settimeout(2)
            start = time.monotonic()
            closed_at = None
            try:
                trickle.sendall(b"\x16\x03\x01\x40")
                for _ in range(17):
                    time.sleep(0.08)
                    try:
                        trickle.sendall(b"\x00")
                    except OSError:
                        closed_at = time.monotonic()
                        break
                    ready = select.select([trickle], [], [], 0)[0]
                    if ready:
                        try:
                            peek = trickle.recv(1, socket.MSG_PEEK)
                        except OSError:
                            closed_at = time.monotonic()
                            break
                        if peek == b"":
                            closed_at = time.monotonic()
                            break
                if closed_at is None:
                    trickle.settimeout(2)
                    try:
                        data = trickle.recv(4096)
                        if data == b"":
                            closed_at = time.monotonic()
                    except OSError:
                        closed_at = time.monotonic()
            finally:
                trickle.close()
            self.assertIsNotNone(closed_at)
            trickle_elapsed = closed_at - start
            self.assertGreaterEqual(trickle_elapsed, 0.2)
            self.assertLessEqual(trickle_elapsed, 1.5)

            status, _headers, health = https_request(
                service, "GET", "/", context=ctx)
            self.assertEqual(status, 200)
            self.assertEqual(health, {"ok": True, "rooms": 0})

            for payload in (b"GET / HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n",
                            b"not tls at all\r\n"):
                raw = socket.create_connection(
                    ("127.0.0.1", service.http_port), timeout=2)
                try:
                    raw.sendall(payload)
                    raw.settimeout(0.5)
                    try:
                        raw.recv(4096)
                    except OSError:
                        pass
                finally:
                    raw.close()
            wait_for(self, lambda: threading.active_count() <= baseline + 1,
                     timeout=3.0)

            with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
                results = list(pool.map(
                    lambda _index: https_request(
                        service, "GET", "/",
                        context=ssl.create_default_context(cafile=cert)),
                    range(8)))
            for status, _headers, health in results:
                self.assertEqual(status, 200)
                self.assertEqual(health, {"ok": True, "rooms": 0})
            status, _headers, health = https_request(
                service, "GET", "/", context=ctx)
            self.assertEqual(status, 200)

            refused = False
            try:
                low = ssl.create_default_context(cafile=cert)
                low.minimum_version = ssl.TLSVersion.TLSv1
                low.maximum_version = ssl.TLSVersion.TLSv1_1
                low.check_hostname = True
                low.verify_mode = ssl.CERT_REQUIRED
            except ValueError:
                refused = True
            if not refused:
                raw = socket.create_connection(
                    ("127.0.0.1", service.http_port), timeout=2)
                tls = None
                try:
                    with self.assertRaises((ssl.SSLError, OSError)):
                        tls = low.wrap_socket(
                            raw, server_hostname="127.0.0.1",
                            do_handshake_on_connect=False)
                        tls.do_handshake()
                finally:
                    if tls is not None:
                        tls.close()
                    raw.close()
            status, _headers, health = https_request(
                service, "GET", "/", context=ctx)
            self.assertEqual(status, 200)
            self.assertEqual(service._tls_context.minimum_version,
                             ssl.TLSVersion.TLSv1_2)

        captured = out_buf.getvalue() + err_buf.getvalue()
        self.assertNotIn("Traceback", captured)
        self.assertNotIn("PRIVATE KEY", captured)
        self.assertNotIn(key_body, captured)

    def test_https_client_helpers_roundtrip_and_http_unchanged(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        cert, key = _generate_self_signed_cert(tmp.name)
        service = start_service(
            self, tls_cert=cert, tls_key=key,
            max_joiners=1, max_queue=2, max_rooms=3)
        base = service.base_url
        self.assertTrue(base.startswith("https://"))
        created = rooms_relay.create_room(
            base, game_host="127.0.0.1", game_port=7801, ttl=30.0,
            ca_file=cert)
        self.assertEqual(set(created),
                         {"code", "token", "ttl", "heartbeat", "relay",
                          "game", "max_joiners"})
        code = created["code"]
        token = created["token"]
        lookup = rooms_relay.lookup_room(base, code, ca_file=cert)
        self.assertEqual(lookup["code"], code)
        self.assertNotIn("token", lookup)
        self.assertEqual(
            rooms_relay.heartbeat_room(
                base, code, token, ca_file=cert)["code"], code)
        listing = rooms_relay.list_rooms(base, ca_file=cert)
        self.assertEqual([entry["code"] for entry in listing["rooms"]],
                         [code])
        self.assertNotIn(token, json.dumps(listing))
        limited = rooms_relay.list_rooms(base, limit=1, ca_file=cert)
        self.assertEqual(limited["count"], 1)
        first = rooms_relay.join_queue(
            base, code, player="alice", ca_file=cert)
        self.assertEqual(first["state"], "admitted")
        second = rooms_relay.join_queue(base, code, ca_file=cert)
        self.assertEqual(second["state"], "queued")
        self.assertEqual(
            rooms_relay.queue_status(
                base, code, first["ticket"], ca_file=cert)["state"],
            "admitted")
        left = rooms_relay.leave_queue(
            base, code, first["ticket"], ca_file=cert)
        self.assertEqual(left["left"], "admitted")
        self.assertEqual(
            rooms_relay.queue_status(
                base, code, second["ticket"], ca_file=cert)["state"],
            "admitted")
        rooms_relay.leave_queue(base, code, second["ticket"], ca_file=cert)
        self.assertIsNone(rooms_relay.delete_room(
            base, code, token, ca_file=cert))
        with self.assertRaises(rooms_relay.UnknownRoom):
            rooms_relay.lookup_room(base, code, ca_file=cert)
        match_data = rooms_relay.create_match(
            base, game_host="127.0.0.1", ca_file=cert)
        self.assertEqual(set(match_data), {"room", "match"})
        match_room = match_data["room"]
        self.assertEqual(
            rooms_relay.lookup_match(
                base, match_room["code"], ca_file=cert)["id"],
            match_data["match"]["id"])
        rooms_relay.delete_room(
            base, match_room["code"], match_room["token"], ca_file=cert)
        self.assertEqual(
            rooms_relay._request(base, "GET", "/", ca_file=cert),
            {"ok": True, "rooms": 0})

        with mock.patch.object(
                rooms_relay.urllib.request, "urlopen",
                side_effect=socket.timeout("timed out")) as urlopen:
            with self.assertRaises(rooms_relay.RelayError) as caught:
                rooms_relay._request("https://127.0.0.1:8098", "GET", "/")
            self.assertIn("unreachable", str(caught.exception))
        context = urlopen.call_args.kwargs["context"]
        self.assertIsInstance(context, ssl.SSLContext)
        self.assertTrue(context.check_hostname)
        self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)
        self.assertEqual(context.minimum_version,
                         ssl.TLSVersion.TLSv1_2)
        for ca_arg in (None, cert):
            client_ctx = rooms_relay._ssl_context_for(ca_arg)
            self.assertTrue(client_ctx.check_hostname)
            self.assertEqual(client_ctx.verify_mode, ssl.CERT_REQUIRED)
            self.assertEqual(client_ctx.minimum_version,
                             ssl.TLSVersion.TLSv1_2)

        plain = start_service(self)
        http_base = plain.base_url
        self.assertTrue(http_base.startswith("http://"))
        with mock.patch.object(
                rooms_relay.urllib.request, "urlopen",
                wraps=rooms_relay.urllib.request.urlopen) as urlopen_spy:
            room = rooms_relay.create_room(http_base, game_port=7801)
            self.assertEqual(
                rooms_relay.lookup_room(http_base, room["code"])["code"],
                room["code"])
            rooms_relay.delete_room(
                http_base, room["code"], room["token"])
            rooms_relay.list_rooms(http_base)
            self.assertGreaterEqual(urlopen_spy.call_count, 4)
            for call in urlopen_spy.call_args_list:
                self.assertNotIn("context", call.kwargs)
        listed = rooms_relay.list_rooms(http_base, ca_file="")
        self.assertEqual(listed["count"], 0)
        listed = rooms_relay.list_rooms(http_base, ca_file=123)
        self.assertEqual(listed["count"], 0)
        missing = os.path.join(tmp.name, "missing-ca.pem")
        room = rooms_relay.create_room(http_base, ca_file=missing)
        rooms_relay.delete_room(
            http_base, room["code"], room["token"], ca_file=missing)

    def test_https_client_trust_failures_hostname_ca_and_errors(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = tmp.name
        d1 = os.path.join(root, "pair1")
        d2 = os.path.join(root, "pair2")
        d3 = os.path.join(root, "pair3")
        os.makedirs(d1)
        os.makedirs(d2)
        os.makedirs(d3)
        cert, key = _generate_self_signed_cert(
            d1, san="IP:127.0.0.1,DNS:localhost")
        cert2, key2 = _generate_self_signed_cert(d2, san="DNS:localhost")
        cert3, _key3 = _generate_self_signed_cert(
            d3, san="IP:127.0.0.1,DNS:localhost")
        with open(key, "r", encoding="utf-8") as handle:
            key_text = handle.read()
        key_body = [line for line in key_text.splitlines()
                    if line and not line.startswith("-----")][0]
        service = start_service(self, tls_cert=cert, tls_key=key)
        base = service.base_url
        dns_service = start_service(self, tls_cert=cert2, tls_key=key2)
        dns_base = dns_service.base_url
        failure_messages = []

        with self.assertRaises(rooms_relay.RelayError) as caught:
            rooms_relay.list_rooms(dns_base, ca_file=cert2)
        message = str(caught.exception)
        self.assertIn("TLS certificate verification failed", message)
        self.assertIn("mismatch", message.lower())
        self.assertLessEqual(len(message), 400)
        self.assertNotIn("PRIVATE KEY", message)
        failure_messages.append(message)

        for call in (
                lambda: rooms_relay.list_rooms(base),
                lambda: rooms_relay.create_room(base),
                lambda: rooms_relay._request(base, "GET", "/")):
            with self.assertRaises(rooms_relay.RelayError) as caught:
                call()
            message = str(caught.exception)
            self.assertTrue(
                message.startswith(
                    "room service TLS certificate verification failed at "),
                message)
            normalized = message.lower().replace("-", " ")
            self.assertIn("self signed", normalized)
            self.assertLessEqual(len(message), 400)
            self.assertEqual(message.count("Traceback"), 0)
            self.assertNotIn(key_body, message)
            failure_messages.append(message)

        with self.assertRaises(rooms_relay.RelayError) as caught:
            rooms_relay.lookup_room(base, "ABC234", ca_file=cert3)
        message = str(caught.exception)
        self.assertIn("TLS certificate verification failed", message)
        self.assertLessEqual(len(message), 400)
        self.assertNotIn("PRIVATE KEY", message)
        failure_messages.append(message)

        plain = start_service(self)
        https_plain = "https://127.0.0.1:%d" % plain.http_port
        with self.assertRaises(rooms_relay.RelayError) as caught:
            rooms_relay.create_room(https_plain, ca_file=cert)
        message = str(caught.exception)
        self.assertTrue(
            "TLS handshake failed" in message
            or "room service unreachable at" in message, message)
        self.assertLessEqual(len(message), 400)
        self.assertNotIn("Traceback", message)
        failure_messages.append(message)

        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            probe.bind(("127.0.0.1", 0))
            closed_port = probe.getsockname()[1]
        closed_url = "https://127.0.0.1:%d" % closed_port
        with self.assertRaises(rooms_relay.RelayError) as caught:
            rooms_relay.create_room(closed_url, ca_file=cert)
        self.assertTrue(
            str(caught.exception).startswith(
                "room service unreachable at %s" % closed_url),
            str(caught.exception))
        failure_messages.append(str(caught.exception))

        with mock.patch.object(
                rooms_relay.urllib.request, "urlopen",
                side_effect=AssertionError("unexpected HTTP")):
            for bad in ("", "   ", 123, True):
                with self.assertRaises(rooms_relay.RelayError) as caught:
                    rooms_relay.list_rooms(base, ca_file=bad)
                self.assertEqual(str(caught.exception),
                                 "CA file must be a non-empty path")
            missing = os.path.join(root, "missing.pem")
            malformed = os.path.join(root, "malformed.pem")
            with open(malformed, "wb") as handle:
                handle.write(b"not a cert\n")
            unreadable = os.path.join(root, "unreadable.pem")
            with open(unreadable, "wb") as handle:
                handle.write(b"unreadable\n")
            os.chmod(unreadable, 0)
            bad_paths = [missing, root]
            if getattr(os, "geteuid", lambda: 1)() != 0:
                bad_paths.append(unreadable)
            for path in bad_paths:
                with self.assertRaises(rooms_relay.RelayError) as caught:
                    rooms_relay.list_rooms(base, ca_file=path)
                self.assertEqual(str(caught.exception),
                                 "CA file is not readable")
                self.assertNotIn(path, str(caught.exception))
            with self.assertRaises(rooms_relay.RelayError) as caught:
                rooms_relay.list_rooms(base, ca_file=malformed)
            self.assertEqual(str(caught.exception),
                             "CA file is not a valid certificate bundle")
            self.assertNotIn("not a cert", str(caught.exception))

        with self.assertRaises(rooms_relay.RelayError) as caught:
            rooms_relay._request("http://[bad", "GET", "/")
        self.assertIn("room service unreachable at http://[bad",
                      str(caught.exception))
        with self.assertRaises(rooms_relay.RelayError) as caught:
            rooms_relay._request("https://[bad", "GET", "/")
        self.assertIn("room service unreachable at https://[bad",
                      str(caught.exception))

        for message in failure_messages:
            self.assertNotIn("PRIVATE KEY", message)
            self.assertNotIn(key_body, message)
            self.assertNotIn("\n", message)

    def test_https_client_classes_host_room_host_match_bridge(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        cert, key = _generate_self_signed_cert(tmp.name)
        with open(key, "r", encoding="utf-8") as handle:
            key_text = handle.read()
        key_body = [line for line in key_text.splitlines()
                    if line and not line.startswith("-----")][0]
        service = start_service(
            self, tls_cert=cert, tls_key=key,
            match_port_min=7900, match_port_max=7999, max_joiners=4)
        base = service.base_url

        host_room = rooms_relay.HostRoom(
            base, game_host="127.0.0.1", game_port=7801, ttl=0.9,
            ca_file=cert)
        self.addCleanup(host_room.stop)
        host_room.start()
        room_code = host_room.code
        self.assertEqual(len(room_code), rooms_relay.CODE_LEN)
        looked_up = rooms_relay.lookup_room(base, room_code, ca_file=cert)
        self.assertEqual(looked_up["code"], room_code)
        self.assertNotIn("token", looked_up)
        expiry0 = service.rooms.get(room_code).expires_at

        def extended_room():
            try:
                return service.rooms.get(room_code).expires_at > expiry0
            except rooms_relay.RelayError:
                return False

        wait_for(self, extended_room, timeout=3.0)
        bridge = host_room.start_bridge()
        self.assertTrue(bridge.is_alive())
        self.assertEqual(bridge.ca_file, cert)
        host_room.stop()
        with self.assertRaises(rooms_relay.UnknownRoom):
            rooms_relay.lookup_room(base, room_code, ca_file=cert)
        wait_for(self, lambda: not any(
            thread.name in ("room-heartbeat-%s" % room_code,
                            "room-bridge-%s" % room_code)
            for thread in threading.enumerate()), timeout=2.0)
        host_room.stop()
        self.assertFalse(bridge.is_alive())

        host_match = rooms_relay.HostMatch(
            base, game_host="127.0.0.1", ttl=0.9, ca_file=cert)
        self.addCleanup(host_match.stop)
        host_match.start()
        match_code = host_match.code
        self.assertTrue(host_match.match_id.startswith("mt"))
        self.assertTrue(7900 <= host_match.match_port <= 7999)
        expiry0 = service.rooms.get(match_code).expires_at

        def extended_match():
            try:
                return service.rooms.get(match_code).expires_at > expiry0
            except rooms_relay.RelayError:
                return False

        wait_for(self, extended_match, timeout=3.0)
        host_match.stop()
        with self.assertRaises(rooms_relay.UnknownRoom):
            rooms_relay.lookup_match(base, match_code, ca_file=cert)
        wait_for(self, lambda: not any(
            thread.name == "match-heartbeat-%s" % match_code
            for thread in threading.enumerate()), timeout=2.0)

        rooms_before = len(service.rooms)
        bad_room = rooms_relay.HostRoom(base, ttl=0.9)
        with self.assertRaises(rooms_relay.RelayError) as caught:
            bad_room.start()
        self.assertIn("TLS certificate verification failed",
                      str(caught.exception))
        self.assertIsNone(bad_room._heartbeat_thread)
        bad_match = rooms_relay.HostMatch(base, ca_file=None)
        with self.assertRaises(rooms_relay.RelayError) as caught:
            bad_match.start()
        self.assertIn("TLS certificate verification failed",
                      str(caught.exception))
        self.assertIsNone(bad_match._heartbeat_thread)
        self.assertEqual(len(service.rooms), rooms_before)

        fake_room = {
            "code": "ABC234", "token": "0" * 32,
            "relay": {"host": "127.0.0.1", "port": 7788},
            "heartbeat": 60.0,
        }
        bridge_fixture = rooms_relay.RoomBridge(
            base, fake_room, local=("127.0.0.1", 7777), ca_file=cert)
        self.assertEqual(bridge_fixture.ca_file, cert)
        self.assertEqual(bridge_fixture.local_addr, ("127.0.0.1", 7777))
        bridge_fixture.stop()

        parser = rooms_relay.build_parser()
        parsed = parser.parse_args(["bridge", "--service", base])
        self.assertIsNone(parsed.service_ca)
        parsed = parser.parse_args(
            ["bridge", "--service", base, "--service-ca", cert])
        self.assertEqual(parsed.service_ca, cert)
        code, out, err = self._capture_main(["bridge", "--help"])
        self.assertEqual(code, 0, err)
        self.assertIn("--service-ca", out)

        code, out, err = self._capture_main(["bridge", "--service", base])
        self.assertEqual(code, 1, (out, err))
        self.assertIn("error:", err)
        self.assertIn("TLS certificate verification failed", err)
        self.assertNotIn("Traceback", out + err)
        self.assertNotIn("PRIVATE KEY", out + err)
        self.assertNotIn(key_body, out + err)
        missing = os.path.join(tmp.name, "missing-ca.pem")
        code, out, err = self._capture_main(
            ["bridge", "--service", base, "--service-ca", missing])
        self.assertEqual(code, 1, (out, err))
        self.assertIn("error:", err)
        self.assertIn("CA file is not readable", err)
        self.assertNotIn("Traceback", out + err)
        self.assertNotIn("PRIVATE KEY", out + err)
        self.assertNotIn(key_body, out + err)

        captured = {}

        class FakeBridge:
            def __init__(self, *args, **kwargs):
                captured["init_args"] = args
                captured["init_kwargs"] = kwargs

            def start(self):
                captured["started"] = True

            def stop(self):
                captured["stopped"] = True

        out = io.StringIO()
        with mock.patch.object(
                rooms_relay, "create_room",
                return_value=dict(fake_room)) as create_room_mock:
            with mock.patch.object(
                    rooms_relay, "delete_room") as delete_room_mock:
                with mock.patch.object(rooms_relay, "RoomBridge", FakeBridge):
                    with mock.patch.object(
                            rooms_relay.time, "sleep",
                            side_effect=KeyboardInterrupt):
                        with contextlib.redirect_stdout(out):
                            with self.assertRaises(KeyboardInterrupt):
                                rooms_relay._run_bridge(argparse.Namespace(
                                    service=base, room=None, token=None,
                                    local="127.0.0.1:7777", ttl=30.0,
                                    control=5.0, service_ca=cert))
        self.assertEqual(
            create_room_mock.call_args.kwargs["ca_file"], cert)
        self.assertEqual(captured["init_kwargs"]["ca_file"], cert)
        self.assertTrue(captured["started"])
        self.assertTrue(captured["stopped"])
        self.assertEqual(delete_room_mock.call_args.kwargs["ca_file"], cert)
        printed = out.getvalue()
        self.assertIn("room code: ABC234", printed)
        self.assertIn("token: " + "0" * 32, printed)
        self.assertIn("relay: 127.0.0.1:7788", printed)
        wait_for(self, lambda: not any(
            thread.name == "rooms-heartbeat"
            for thread in threading.enumerate()), timeout=2.0)
        self.assertNotIn("PRIVATE KEY", printed)
        self.assertNotIn(key_body, printed)


class RelayRateBudgetTest(unittest.TestCase):
    def _capture_main(self, argv):
        out = io.StringIO()
        err = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = rooms_relay.main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_rate_limit_key_ipv6_prefix_normalization_and_fallbacks(self):
        key = rooms_relay.rate_limit_key
        self.assertEqual(key("127.0.0.1"), "127.0.0.1")
        self.assertEqual(key("203.0.113.5"), "203.0.113.5")
        self.assertIsNone(key(None))
        self.assertEqual(key(123), 123)
        for fallback in ("", "not-an-ip", "203.0.113.5:80", "fe80::1%eth0",
                         "2001:db8::/64", "[2001:db8::1]", " 2001:db8::1",
                         "1" * 46):
            self.assertEqual(key(fallback), fallback, fallback)
        for raw in ("2001:db8:1:2:aaaa:bbbb:cccc:dddd",
                    "2001:0db8:0001:0002::1",
                    "2001:DB8:1:2::1",
                    "2001:db8:1:2::",
                    "2001:db8:1:2:ffff:ffff:ffff:ffff",
                    "2001:db8:1:2::0"):
            self.assertEqual(key(raw), "2001:db8:1:2::/64", raw)
        self.assertEqual(key("2001:db8:1:3::1"), "2001:db8:1:3::/64")
        self.assertNotEqual(key("2001:db8:1:2::1"), key("2001:db8:1:3::1"))
        self.assertEqual(key("::1"), "::/64")
        self.assertEqual(key("fe80::1"), "fe80::/64")
        self.assertEqual(key("fd00::1"), "fd00::/64")
        self.assertEqual(key("::ffff:203.0.113.5"), "::/64")
        self.assertEqual(key("::ffff:203.0.113.5"),
                         key("::ffff:203.0.113.6"))
        self.assertEqual(key("::ffff:203.0.113.5"), key("::1"))
        self.assertNotEqual(key("::ffff:203.0.113.5"), "203.0.113.5")

    def test_http_ipv6_prefix_buckets_trusted_proxy_and_ipv4_unchanged(self):
        clock = FakeClock(1000.0)
        service = start_service(
            self, clock=clock,
            trusted_proxies=["127.0.0.1/32", "2001:db8::1/128",
                             "10.0.0.0/8"],
            http_rate=0.5, http_burst=1.0, rate_table_cap=8)

        def get(value=None):
            headers = {"X-Forwarded-For": value} if value is not None else {}
            return http_request(service, "GET", "/", headers=headers)

        status, headers, payload = get("2001:db8:1:2::5, 10.0.0.1")
        self.assertEqual(status, 200)
        self.assertEqual(payload, {"ok": True, "rooms": 0})
        buckets = list(service.http_limiter._buckets)
        self.assertEqual(buckets, ["2001:db8:1:2::/64"])
        self.assertNotIn("2001:db8:1:2::5", buckets)

        status, headers, payload = get("2001:0DB8:0001:0002::9, 10.0.0.1")
        self.assertEqual(status, 429)
        self.assertEqual(payload, {"error": "rate limit exceeded"})
        self.assertEqual(headers["Retry-After"], "2")
        self.assertTrue(headers["Retry-After"].isdigit())
        self.assertIn("application/json", headers.get("Content-Type", ""))
        self.assertEqual(list(service.http_limiter._buckets),
                         ["2001:db8:1:2::/64"])
        for value in headers.values():
            self.assertNotIn("2001:db8", value)
        self.assertNotIn("2001:db8", json.dumps(payload))

        status, _headers, payload = get("2001:db8:1:3::5, 10.0.0.1")
        self.assertEqual(status, 200)
        self.assertEqual(set(service.http_limiter._buckets),
                         {"2001:db8:1:2::/64", "2001:db8:1:3::/64"})
        self.assertEqual(len(service.http_limiter), 2)

        clock.advance(2.0)
        status, _headers, payload = get("2001:db8:1:2::dead, 10.0.0.1")
        self.assertEqual(status, 200)
        self.assertEqual(list(service.http_limiter._buckets),
                         ["2001:db8:1:2::/64"])
        self.assertEqual(len(service.http_limiter), 1)

        status, _headers, payload = get("203.0.113.10, 10.0.0.1")
        self.assertEqual(status, 200)
        self.assertEqual(set(service.http_limiter._buckets),
                         {"2001:db8:1:2::/64", "203.0.113.10"})
        status, headers, payload = get("203.0.113.10, 10.0.0.1")
        self.assertEqual(status, 429)
        self.assertEqual(payload, {"error": "rate limit exceeded"})
        self.assertEqual(headers["Retry-After"], "2")

        clock.advance(2.0)
        status, _headers, payload = get("2001:db8:1:2::5, , bad")
        self.assertEqual(status, 200)
        self.assertEqual(list(service.http_limiter._buckets),
                         ["127.0.0.1"])
        status, headers, payload = get("2001:db8:1:2::5, , bad")
        self.assertEqual(status, 429)
        self.assertEqual(payload, {"error": "rate limit exceeded"})
        self.assertEqual(headers["Retry-After"], "2")

        clock.advance(2.0)
        status, _headers, payload = get("::ffff:203.0.113.5, 10.0.0.1")
        self.assertEqual(status, 200)
        self.assertEqual(list(service.http_limiter._buckets), ["::/64"])
        self.assertNotIn("203.0.113.5",
                         list(service.http_limiter._buckets))
        status, headers, payload = get("::ffff:203.0.113.6, 10.0.0.1")
        self.assertEqual(status, 429)
        self.assertEqual(payload, {"error": "rate limit exceeded"})
        self.assertEqual(headers["Retry-After"], "2")
        status, headers, payload = get("::1, 10.0.0.1")
        self.assertEqual(status, 429)
        self.assertEqual(payload, {"error": "rate limit exceeded"})
        self.assertEqual(list(service.http_limiter._buckets), ["::/64"])
        self.assertEqual(len(service.http_limiter), 1)
        self.assertEqual(service.rooms.count(), 0)

    def test_http_global_budget_config_validation_constructor_cli_and_help(self):
        self.assertEqual(
            rooms_relay.GLOBAL_BUDGET_PARTIAL_ERROR,
            "http_global_rate and http_global_burst must both be set or "
            "both be omitted")
        self.assertEqual(rooms_relay.HTTP_GLOBAL_KEY, "global")

        validate = rooms_relay.validate_http_global_budget
        self.assertEqual(validate(None, None), (None, None))
        self.assertEqual(validate(10, 20), (10.0, 20.0))
        self.assertEqual(validate(0.01, 1), (0.01, 1.0))
        self.assertEqual(validate(100000, 1000000), (100000.0, 1000000.0))
        for rate, burst in ((10, None), (None, 20)):
            with self.assertRaises(rooms_relay.RelayError) as caught:
                validate(rate, burst)
            self.assertEqual(str(caught.exception),
                             rooms_relay.GLOBAL_BUDGET_PARTIAL_ERROR)
        rate_error = ("http global rate must be between 0.01 and 100000 "
                      "per second")
        burst_error = "http global burst must be between 1 and 1000000"
        for bad in (0, -1, 100000.1, True, "1", float("nan"),
                    float("inf"), 10 ** 400, 0.009):
            with self.assertRaises(rooms_relay.RelayError,
                                   msg=repr(bad)) as caught:
                validate(bad, 10)
            self.assertEqual(str(caught.exception), rate_error, repr(bad))
        for bad in (0, 0.5, -1, 1000000.1, True, "1", float("nan"),
                    float("inf"), 10 ** 400):
            with self.assertRaises(rooms_relay.RelayError,
                                   msg=repr(bad)) as caught:
                validate(10, bad)
            self.assertEqual(str(caught.exception), burst_error, repr(bad))

        service = rooms_relay.RoomService(http_port=0, udp_port=0)
        self.assertIsNone(service.http_global_rate)
        self.assertIsNone(service.http_global_burst)
        self.assertIsNone(service.http_global_limiter)
        service = rooms_relay.RoomService(
            http_global_rate=2, http_global_burst=3,
            http_port=0, udp_port=0)
        self.assertEqual(service.http_global_rate, 2.0)
        self.assertEqual(service.http_global_burst, 3.0)
        self.assertIsInstance(service.http_global_limiter,
                              rooms_relay.TokenBucketLimiter)
        self.assertEqual(service.http_global_limiter.rate, 2.0)
        self.assertEqual(service.http_global_limiter.burst, 3.0)
        self.assertEqual(service.http_global_limiter.capacity, 1)
        self.assertEqual(len(service.http_global_limiter), 0)
        self.assertIsNone(service._httpd)
        self.assertIsNone(service._http_thread)
        self.assertIsNone(service._janitor_thread)
        with self.assertRaises(rooms_relay.RelayError) as caught:
            rooms_relay.RoomService(
                http_global_rate=10, http_port=0, udp_port=0)
        self.assertEqual(str(caught.exception),
                         rooms_relay.GLOBAL_BUDGET_PARTIAL_ERROR)
        with self.assertRaises(rooms_relay.RelayError) as caught:
            rooms_relay.RoomService(
                http_global_rate=0, http_global_burst=10,
                http_port=0, udp_port=0)
        self.assertEqual(str(caught.exception), rate_error)
        with self.assertRaises(rooms_relay.RelayError) as caught:
            rooms_relay.RoomService(
                http_global_rate=10, http_global_burst=0,
                http_port=0, udp_port=0)
        self.assertEqual(str(caught.exception), burst_error)

        parser = rooms_relay.build_parser()
        defaults = parser.parse_args(["serve"])
        self.assertIsNone(defaults.http_global_rate)
        self.assertIsNone(defaults.http_global_burst)
        parsed = parser.parse_args([
            "serve", "--http-global-rate", "12.5",
            "--http-global-burst", "40"])
        self.assertEqual(parsed.http_global_rate, 12.5)
        self.assertEqual(parsed.http_global_burst, 40.0)
        code, out, _err = self._capture_main(["serve", "--help"])
        self.assertEqual(code, 0)
        self.assertIn("--http-global-rate", out)
        self.assertIn("--http-global-burst", out)
        self.assertIn("disabled", out)

        one_sided = [
            ["serve", "--http-global-rate", "10", "--http-port", "0"],
            ["serve", "--http-global-burst", "10", "--http-port", "0"],
        ]
        for argv in one_sided:
            code, _out, err = self._capture_main(argv)
            self.assertEqual(code, 2, argv)
            self.assertIn("error:", err, argv)
            self.assertIn(rooms_relay.GLOBAL_BUDGET_PARTIAL_ERROR, err,
                          argv)
            self.assertNotIn("Traceback", err, argv)

        bad_pairs = [
            (["--http-global-rate", "0", "--http-global-burst", "10"],
             rate_error),
            (["--http-global-rate", "-1", "--http-global-burst", "10"],
             rate_error),
            (["--http-global-rate", "inf", "--http-global-burst", "10"],
             rate_error),
            (["--http-global-rate", "10", "--http-global-burst", "0"],
             burst_error),
            (["--http-global-rate", "10", "--http-global-burst", "nan"],
             burst_error),
            (["--http-global-rate", "10", "--http-global-burst", "1000000.1"],
             burst_error),
        ]
        for flags, message in bad_pairs:
            argv = ["serve"] + flags + ["--http-port", "0"]
            code, _out, err = self._capture_main(argv)
            self.assertEqual(code, 2, argv)
            self.assertIn("error:", err, argv)
            self.assertIn(message, err, argv)
            self.assertNotIn("Traceback", err, argv)

        for argv in (
                ["serve", "--http-global-rate", "nope"],
                ["serve", "--http-global-burst", "nope"]):
            code, _out, err = self._capture_main(argv)
            self.assertEqual(code, 2, argv)
            self.assertNotIn("Traceback", err, argv)

        for argv in (
                ["serve", "--http-rate", "0", "--http-port", "0"],
                ["serve", "--http-burst", "-1", "--http-port", "0"]):
            code, _out, err = self._capture_main(argv)
            self.assertEqual(code, 1, argv)
            self.assertIn("error:", err, argv)
            self.assertNotIn("Traceback", err, argv)
        code, _out, err = self._capture_main(["serve", "--http-rate", "nope"])
        self.assertEqual(code, 2)
        self.assertNotIn("Traceback", err)

    def test_token_bucket_allow_pair_atomic_refill_and_max_retry_after(self):
        clock = FakeClock(1000.0)
        g = rooms_relay.TokenBucketLimiter(0.25, 1, capacity=1, clock=clock)
        c = rooms_relay.TokenBucketLimiter(0.5, 1, capacity=8, clock=clock)
        self.assertEqual(g.allow_pair("global", c, "A"), (True, 0))
        self.assertEqual(g._buckets["global"], (0.0, 1000.0))
        self.assertEqual(c._buckets["A"], (0.0, 1000.0))
        self.assertEqual(g.allow_pair("global", c, "A"), (False, 4))
        self.assertEqual(g._buckets["global"], (0.0, 1000.0))
        self.assertEqual(c._buckets["A"], (0.0, 1000.0))
        clock.advance(2.0)
        self.assertEqual(g.allow_pair("global", c, "A"), (False, 2))
        self.assertEqual(g._buckets["global"], (0.0, 1000.0))
        self.assertNotIn("A", c._buckets)
        clock.advance(2.0)
        self.assertEqual(g.allow_pair("global", c, "A"), (True, 0))
        self.assertEqual(g._buckets["global"], (0.0, 1004.0))
        self.assertEqual(c._buckets["A"], (0.0, 1004.0))
        self.assertEqual(g.allow_pair("global", c, "A"), (False, 4))
        self.assertEqual(g._buckets["global"], (0.0, 1004.0))
        self.assertEqual(c._buckets["A"], (0.0, 1004.0))

        clock = FakeClock(1000.0)
        g = rooms_relay.TokenBucketLimiter(1, 2, capacity=1, clock=clock)
        c = rooms_relay.TokenBucketLimiter(0.5, 1, capacity=8, clock=clock)
        self.assertEqual(g.allow_pair("global", c, "A"), (True, 0))
        self.assertEqual(c._buckets["A"], (0.0, 1000.0))
        self.assertEqual(g.allow_pair("global", c, "A"), (False, 2))
        self.assertEqual(g._buckets["global"], (1.0, 1000.0))
        self.assertEqual(c._buckets["A"], (0.0, 1000.0))
        self.assertEqual(g.allow_pair("global", c, "B"), (True, 0))
        self.assertEqual(g._buckets["global"], (0.0, 1000.0))
        self.assertEqual(g.allow_pair("global", c, "C"), (False, 1))
        self.assertEqual(len(c), 2)
        self.assertEqual(list(c._buckets), ["A", "B"])
        self.assertEqual(g.allow_pair("global", c, "B"), (False, 2))
        clock.advance(1.0)
        self.assertEqual(g.allow_pair("global", c, "B"), (False, 1))
        self.assertNotIn("C", c._buckets)
        self.assertEqual(g._buckets["global"], (0.0, 1000.0))
        self.assertEqual(g.allow_pair("global", c, "D"), (True, 0))
        self.assertEqual(len(c), 3)
        self.assertEqual(list(c._buckets), ["A", "B", "D"])
        self.assertNotIn("C", c._buckets)
        self.assertEqual(len(g), 1)

        clock = FakeClock(1000.0)
        g = rooms_relay.TokenBucketLimiter(1.0, 2.0, capacity=1, clock=clock)
        c = rooms_relay.TokenBucketLimiter(1.0, 2.0, capacity=2, clock=clock)
        self.assertEqual(g.allow_pair("global", c, "A"), (True, 0))
        self.assertEqual(g.allow_pair("global", c, "B"), (True, 0))
        self.assertEqual(g._buckets["global"], (0.0, 1000.0))
        self.assertEqual(len(c), 2)
        self.assertEqual(g.allow_pair("global", c, "C"), (False, 1))
        self.assertEqual(len(c), 2)
        self.assertEqual(list(c._buckets), ["A", "B"])
        self.assertNotIn("C", c._buckets)
        clock.advance(1.0)
        self.assertEqual(g.allow_pair("global", c, "C"), (True, 0))
        self.assertEqual(len(c), 2)
        self.assertEqual(list(c._buckets), ["B", "C"])
        self.assertEqual(len(g), 1)

        clock = FakeClock(1000.0)
        limiter = rooms_relay.TokenBucketLimiter(1, 2, capacity=1, clock=clock)
        with self.assertRaises(ValueError) as caught:
            limiter.allow_pair("a", limiter, "b")
        self.assertEqual(str(caught.exception),
                         "allow_pair requires distinct limiters")
        self.assertEqual(len(limiter), 0)
        self.assertEqual(list(limiter._buckets), [])

        shared = rooms_relay.TokenBucketLimiter(
            rate=1.0, burst=20.0, capacity=1, clock=lambda: 500.0)
        clients = rooms_relay.TokenBucketLimiter(
            rate=10.0, burst=100.0, capacity=8, clock=lambda: 500.0)
        results = []
        errors = []
        lock = threading.Lock()
        barrier = threading.Barrier(8)

        def worker(index):
            try:
                barrier.wait(timeout=5.0)
                local = [shared.allow_pair(
                    "global", clients, "k-%d-%d" % (index, step))
                    for step in range(10)]
                with lock:
                    results.extend(local)
            except Exception as exc:
                with lock:
                    errors.append(exc)

        threads = [threading.Thread(target=worker, args=(index,),
                                    daemon=True)
                   for index in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(5.0)
            self.assertFalse(thread.is_alive())
        self.assertEqual(errors, [])
        self.assertEqual(len(results), 80)
        allowed = [item for item in results if item[0]]
        denied = [item for item in results if not item[0]]
        self.assertEqual(len(allowed), 20)
        self.assertEqual(len(denied), 60)
        for ok, retry_after in allowed:
            self.assertIs(ok, True)
            self.assertEqual(retry_after, 0)
        for ok, retry_after in denied:
            self.assertIs(ok, False)
            self.assertIsInstance(retry_after, int)
            self.assertGreaterEqual(retry_after, 1)
        self.assertEqual(len(shared), 1)
        self.assertLessEqual(len(clients), 8)

        clock = FakeClock(1000.0)
        plain = rooms_relay.TokenBucketLimiter(0.5, 1, clock=clock)
        self.assertEqual(plain.allow("x"), (True, 0))
        self.assertEqual(plain.allow("x"), (False, 2))

    def test_http_global_budget_enforces_all_clients_recovers_and_no_state_change(
            self):
        clock = FakeClock(1000.0)
        service = start_service(
            self, clock=clock, trusted_proxies=["127.0.0.1/32"],
            http_rate=1.0, http_burst=10.0,
            http_global_rate=1.0, http_global_burst=2.0,
            rate_table_cap=8)

        def request(method, path, address, body=None, token=None):
            headers = {"X-Forwarded-For": address}
            if token is not None:
                headers["X-Room-Token"] = token
            return http_request(service, method, path, body=body,
                                headers=headers)

        status, _headers, created = request(
            "POST", "/rooms", "203.0.113.1", body={})
        self.assertEqual(status, 201)
        self.assertEqual(service.rooms.count(), 1)
        code = created["code"]
        token = created["token"]
        self.assertEqual(service.http_global_limiter._buckets["global"],
                         (1.0, 1000.0))
        self.assertEqual(service.http_limiter._buckets["203.0.113.1"],
                         (9.0, 1000.0))

        status, _headers, payload = request(
            "GET", "/", "203.0.113.2")
        self.assertEqual(status, 200)
        self.assertEqual(payload, {"ok": True, "rooms": 1})
        self.assertEqual(service.http_global_limiter._buckets["global"],
                         (0.0, 1000.0))

        status, headers, payload = request(
            "GET", "/", "203.0.113.3")
        self.assertEqual(status, 429)
        self.assertEqual(payload, {"error": "rate limit exceeded"})
        self.assertEqual(headers["Retry-After"], "1")
        self.assertTrue(headers["Retry-After"].isdigit())
        self.assertIn("application/json", headers.get("Content-Type", ""))
        self.assertEqual(len(service.http_limiter), 2)
        self.assertEqual(set(service.http_limiter._buckets),
                         {"203.0.113.1", "203.0.113.2"})
        self.assertNotIn("203.0.113.3", service.http_limiter._buckets)
        self.assertEqual(len(service.http_global_limiter), 1)
        self.assertEqual(list(service.http_global_limiter._buckets),
                         ["global"])
        self.assertEqual(service.rooms.count(), 1)
        for value in headers.values():
            self.assertNotIn("203.0.113", value)
        self.assertNotIn("203.0.113", json.dumps(payload))
        self.assertNotIn("token", json.dumps(payload).lower())

        status, headers, payload = request("GET", "/", "203.0.113.2")
        self.assertEqual(status, 429)
        self.assertEqual(payload, {"error": "rate limit exceeded"})
        self.assertTrue(headers["Retry-After"].isdigit())
        status, headers, payload = request("GET", "/nope", "203.0.113.2")
        self.assertEqual(status, 429)
        self.assertEqual(payload, {"error": "rate limit exceeded"})
        self.assertTrue(headers["Retry-After"].isdigit())
        status, headers, _payload = request("HEAD", "/", "203.0.113.1")
        self.assertEqual(status, 429)
        self.assertTrue(headers["Retry-After"].isdigit())
        status, headers, payload = request(
            "POST", "/rooms", "203.0.113.1", body={})
        self.assertEqual(status, 429)
        self.assertEqual(payload, {"error": "rate limit exceeded"})
        self.assertEqual(service.rooms.count(), 1)
        status, headers, payload = request(
            "DELETE", "/rooms/" + code, "203.0.113.1", token=token)
        self.assertEqual(status, 429)
        self.assertEqual(payload, {"error": "rate limit exceeded"})
        self.assertIsNotNone(service.rooms.get(code))
        self.assertEqual(service.rooms.count(), 1)
        self.assertEqual(service.http_limiter._buckets["203.0.113.1"],
                         (9.0, 1000.0))
        self.assertEqual(service.http_limiter._buckets["203.0.113.2"],
                         (9.0, 1000.0))
        self.assertEqual(len(service.http_limiter), 2)

        clock.advance(1.0)
        status, _headers, payload = request("GET", "/", "203.0.113.4")
        self.assertEqual(status, 200)
        self.assertEqual(payload, {"ok": True, "rooms": 1})
        status, headers, payload = request("GET", "/", "203.0.113.5")
        self.assertEqual(status, 429)
        self.assertEqual(payload, {"error": "rate limit exceeded"})
        self.assertEqual(headers["Retry-After"], "1")
        self.assertNotIn("203.0.113.5", service.http_limiter._buckets)

        clock.advance(1.0)
        self.assertEqual(service.http_limiter._buckets["203.0.113.1"],
                         (9.0, 1000.0))
        status, _headers, payload = request(
            "DELETE", "/rooms/" + code, "203.0.113.1", token=token)
        self.assertEqual(status, 204)
        self.assertIsNone(payload)
        self.assertEqual(service.http_limiter._buckets["203.0.113.1"],
                         (9.0, 1002.0))
        self.assertEqual(service.rooms.count(), 0)

        clock = FakeClock(1000.0)
        isolated = start_service(
            self, clock=clock, trusted_proxies=["127.0.0.1/32"],
            http_rate=0.5, http_burst=1.0,
            http_global_rate=1.0, http_global_burst=10.0)

        def isolated_get(address):
            return http_request(
                isolated, "GET", "/",
                headers={"X-Forwarded-For": address})

        status, headers, payload = isolated_get("203.0.113.20")
        self.assertEqual(status, 200)
        self.assertEqual(payload, {"ok": True, "rooms": 0})
        self.assertEqual(isolated.rooms.count(), 0)
        status, headers, payload = isolated_get("203.0.113.20")
        self.assertEqual(status, 429)
        self.assertEqual(payload, {"error": "rate limit exceeded"})
        self.assertEqual(headers["Retry-After"], "2")
        self.assertTrue(headers["Retry-After"].isdigit())
        self.assertEqual(isolated.rooms.count(), 0)
        self.assertEqual(isolated.http_global_limiter._buckets["global"],
                         (9.0, 1000.0))
        status, _headers, payload = isolated_get("203.0.113.21")
        self.assertEqual(status, 200)
        self.assertEqual(payload, {"ok": True, "rooms": 0})
        self.assertEqual(len(isolated.http_global_limiter), 1)
        self.assertEqual(len(isolated.http_limiter), 2)
        for value in headers.values():
            self.assertNotIn("203.0.113", value)
        self.assertNotIn("203.0.113", json.dumps(payload))
        self.assertEqual(isolated.rooms.count(), 0)

    def test_http_global_budget_atomic_ipv6_retry_and_default_off(self):
        clock = FakeClock(1000.0)
        service = start_service(
            self, clock=clock, trusted_proxies=["127.0.0.1/32"],
            http_rate=0.5, http_burst=1.0,
            http_global_rate=1.0, http_global_burst=2.0,
            rate_table_cap=8)

        def get(address):
            return http_request(
                service, "GET", "/",
                headers={"X-Forwarded-For": address})

        status, _headers, payload = get("2001:db8:1:2::5")
        self.assertEqual(status, 200)
        self.assertEqual(payload, {"ok": True, "rooms": 0})
        self.assertEqual(list(service.http_limiter._buckets),
                         ["2001:db8:1:2::/64"])
        self.assertEqual(service.http_global_limiter._buckets["global"],
                         (1.0, 1000.0))

        status, headers, payload = get("2001:db8:1:2::9")
        self.assertEqual(status, 429)
        self.assertEqual(payload, {"error": "rate limit exceeded"})
        self.assertEqual(headers["Retry-After"], "2")
        self.assertEqual(service.http_global_limiter._buckets["global"],
                         (1.0, 1000.0))

        status, _headers, payload = get("203.0.113.10")
        self.assertEqual(status, 200)
        self.assertEqual(payload, {"ok": True, "rooms": 0})
        self.assertEqual(service.http_global_limiter._buckets["global"],
                         (0.0, 1000.0))
        self.assertEqual(set(service.http_limiter._buckets),
                         {"2001:db8:1:2::/64", "203.0.113.10"})

        status, headers, payload = get("203.0.113.11")
        self.assertEqual(status, 429)
        self.assertEqual(payload, {"error": "rate limit exceeded"})
        self.assertEqual(headers["Retry-After"], "1")
        self.assertNotIn("203.0.113.11", service.http_limiter._buckets)
        self.assertEqual(len(service.http_limiter), 2)
        self.assertEqual(len(service.http_global_limiter), 1)
        self.assertEqual(service.rooms.count(), 0)

        clock.advance(1.0)
        status, _headers, payload = get("203.0.113.11")
        self.assertEqual(status, 200)
        self.assertEqual(payload, {"ok": True, "rooms": 0})
        self.assertIn("203.0.113.11", service.http_limiter._buckets)
        self.assertEqual(service.http_global_limiter._buckets["global"],
                         (0.0, 1001.0))
        self.assertEqual(service.rooms.count(), 0)

        clock = FakeClock(1000.0)
        both = start_service(
            self, clock=clock, trusted_proxies=["127.0.0.1/32"],
            http_rate=0.25, http_burst=3.0,
            http_global_rate=0.0625, http_global_burst=3.0,
            rate_table_cap=8)

        def both_get():
            return http_request(
                both, "GET", "/",
                headers={"X-Forwarded-For": "203.0.113.20"})

        for _ in range(3):
            status, _headers, payload = both_get()
            self.assertEqual(status, 200)
            self.assertEqual(payload, {"ok": True, "rooms": 0})
        self.assertEqual(both.http_global_limiter._buckets["global"],
                         (0.0, 1000.0))
        self.assertEqual(both.http_limiter._buckets["203.0.113.20"],
                         (0.0, 1000.0))
        status, headers, payload = both_get()
        self.assertEqual(status, 429)
        self.assertEqual(payload, {"error": "rate limit exceeded"})
        self.assertEqual(headers["Retry-After"], "16")
        self.assertEqual(len(both.http_limiter), 1)
        self.assertEqual(len(both.http_global_limiter), 1)
        self.assertEqual(both.rooms.count(), 0)

        clock.advance(2.0)
        status, headers, payload = both_get()
        self.assertEqual(status, 429)
        self.assertEqual(payload, {"error": "rate limit exceeded"})
        self.assertEqual(headers["Retry-After"], "14")
        self.assertEqual(both.http_global_limiter._buckets["global"],
                         (0.0, 1000.0))
        self.assertEqual(both.http_limiter._buckets["203.0.113.20"],
                         (0.0, 1000.0))

        clock.advance(2.0)
        status, headers, payload = both_get()
        self.assertEqual(status, 429)
        self.assertEqual(payload, {"error": "rate limit exceeded"})
        self.assertEqual(headers["Retry-After"], "12")
        self.assertEqual(both.http_limiter._buckets["203.0.113.20"],
                         (0.0, 1000.0))
        self.assertEqual(both.http_global_limiter._buckets["global"],
                         (0.0, 1000.0))

        for advance, expected in ((2.0, "10"), (2.0, "8"), (2.0, "6")):
            clock.advance(advance)
            status, headers, payload = both_get()
            self.assertEqual(status, 429, expected)
            self.assertEqual(payload, {"error": "rate limit exceeded"})
            self.assertEqual(headers["Retry-After"], expected)
            self.assertEqual(len(both.http_limiter), 1)
            self.assertEqual(len(both.http_global_limiter), 1)
            self.assertEqual(both.rooms.count(), 0)

        clock.advance(2.0)
        status, headers, payload = both_get()
        self.assertEqual(status, 429)
        self.assertEqual(payload, {"error": "rate limit exceeded"})
        self.assertEqual(headers["Retry-After"], "4")
        self.assertNotIn("203.0.113.20", both.http_limiter._buckets)
        self.assertEqual(both.http_global_limiter._buckets["global"],
                         (0.0, 1000.0))

        clock.advance(2.0)
        status, headers, payload = both_get()
        self.assertEqual(status, 429)
        self.assertEqual(payload, {"error": "rate limit exceeded"})
        self.assertEqual(headers["Retry-After"], "2")
        self.assertNotIn("203.0.113.20", both.http_limiter._buckets)

        clock.advance(2.0)
        status, _headers, payload = both_get()
        self.assertEqual(status, 200)
        self.assertEqual(payload, {"ok": True, "rooms": 0})
        self.assertEqual(list(both.http_limiter._buckets),
                         ["203.0.113.20"])
        self.assertEqual(both.http_limiter._buckets["203.0.113.20"],
                         (2.0, 1016.0))
        self.assertEqual(both.http_global_limiter._buckets["global"],
                         (0.0, 1016.0))
        self.assertEqual(both.rooms.count(), 0)

        default = start_service(
            self, clock=FakeClock(1000.0), http_rate=0.5, http_burst=1.0)
        self.assertIsNone(default.http_global_limiter)
        self.assertIsNone(default.http_global_rate)
        self.assertIsNone(default.http_global_burst)
        status, _headers, payload = http_request(default, "GET", "/")
        self.assertEqual(status, 200)
        self.assertEqual(payload, {"ok": True, "rooms": 0})
        self.assertEqual(list(default.http_limiter._buckets), ["127.0.0.1"])
        status, headers, payload = http_request(default, "GET", "/")
        self.assertEqual(status, 429)
        self.assertEqual(payload, {"error": "rate limit exceeded"})
        self.assertEqual(headers["Retry-After"], "2")
        self.assertEqual(default.rooms.count(), 0)





