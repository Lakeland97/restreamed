#!/usr/bin/env python3
"""Offline tests for server-issued sessions, the account store and moderation.

The mock runs as a subprocess on an ephemeral loopback port; every store uses a
temporary directory and every server is closed in cleanup. No game, no network
outside 127.0.0.1 and no state under the user's home or the repository.
"""
import base64
import contextlib
import hashlib
import hmac
import http.client
import io
import json
import os
import re
import shutil
import sqlite3
import stat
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
if TESTS_DIR not in sys.path:
    sys.path.insert(0, TESTS_DIR)
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)
TOOLS_DIR = os.path.join(ROOT, "tools")
if TOOLS_DIR not in sys.path:
    sys.path.insert(0, TOOLS_DIR)

import accounts  # noqa: E402
import test_mock_branch_b as base  # noqa: E402


def _b64(data):
    return base64.urlsafe_b64encode(data).decode("ascii")


def _sign_token(secret, header, payload, header_raw=None, payload_raw=None):
    header_bytes = header_raw if header_raw is not None else json.dumps(
        header, separators=(",", ":"), sort_keys=True).encode("utf-8")
    payload_bytes = payload_raw if payload_raw is not None else json.dumps(
        payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    hb, pb = _b64(header_bytes), _b64(payload_bytes)
    key = secret.encode("utf-8") if isinstance(secret, str) else secret
    sig = hmac.new(key, ("%s.%s" % (hb, pb)).encode("ascii"), hashlib.sha256).digest()
    return "%s.%s.%s" % (hb, pb, _b64(sig))


def raw_request(server, method, path, data=None, headers=None):
    request = urllib.request.Request(
        "http://127.0.0.1:%d%s" % (server.port, path), data=data, method=method,
        headers=dict(headers or {}))
    try:
        response = urllib.request.urlopen(request, timeout=20)
    except urllib.error.HTTPError as exc:
        try:
            body = exc.read()
        finally:
            exc.close()
        return exc.code, body
    with response:
        return response.status, response.read()


def http_json(server, method, path, body=None, token=None, headers=None, raw=None):
    request_headers = dict(headers or {})
    data = None
    if raw is not None:
        data = raw
    elif body is not None:
        data = json.dumps(body).encode("utf-8")
    if data is not None:
        request_headers.setdefault("Content-Type", "application/json")
    if token is not None:
        request_headers.setdefault("Authorization", "Bearer " + token)
    status, payload = raw_request(server, method, path, data=data,
                                  headers=request_headers)
    if not payload:
        return status, None
    try:
        return status, json.loads(payload.decode("utf-8"))
    except ValueError:
        return status, payload


def remoting_call(server, op, token=None, body=b"__x=nah", headers=None):
    request_headers = {"Content-Type": "application/x-www-form-urlencoded"}
    request_headers.update(headers or {})
    if token is not None:
        request_headers["Authorization"] = "Bearer " + token
    return raw_request(server, "POST", "/remoting/appserver/%s" % op, data=body,
                       headers=request_headers)


def start_session_record(server):
    status, raw = remoting_call(server, "startSession")
    if status != 200:
        raise AssertionError("startSession returned %d: %r" % (status, raw[:120]))
    return base._parse_reply(raw).return_val


def start_session_tracking(server, tracking):
    body = urllib.parse.urlencode({
        "__x": "naoy17:trackingSessionIDy32:%sgh" % tracking,
    }).encode()
    status, raw = remoting_call(server, "startSession", body=body)
    if status != 200:
        raise AssertionError("startSession returned %d: %r" % (status, raw[:120]))
    return base._parse_reply(raw).return_val


def auth_check_session(server, token=None):
    status, payload = http_json(server, "GET", "/auth/check", token=token)
    if status != 200:
        raise AssertionError("auth/check returned %d: %r" % (status, payload))
    return payload["playerIID"], payload["pgsToken"], payload


def _mix_case_header(server, path, header_name, header_value):
    connection = http.client.HTTPConnection("127.0.0.1", server.port, timeout=20)
    try:
        connection.request("GET", path, headers={header_name: header_value})
        response = connection.getresponse()
        response.read()
        return response.status
    finally:
        connection.close()


class SessionTokenTest(unittest.TestCase):
    def test_issue_verify_roundtrip_and_claims(self):
        authority = accounts.SessionAuthority()
        token = authority.issue("player1")
        claims = authority.verify(token)
        self.assertEqual(set(claims), {"user", "iat", "exp", "jti"})
        self.assertEqual(claims["user"], "player1")
        self.assertIsInstance(claims["iat"], int)
        self.assertIsInstance(claims["exp"], int)
        self.assertIsNot(claims["iat"], True)
        self.assertEqual(claims["exp"] - claims["iat"], accounts.DEFAULT_SESSION_TTL)
        self.assertRegex(claims["jti"], r"^[0-9a-f]{32}$")
        other = authority.issue("player1")
        self.assertNotEqual(other, token)
        self.assertNotEqual(authority.verify(other)["jti"], claims["jti"])
        self.assertEqual(authority.verify(other)["user"], "player1")

        short = authority.issue("player1", ttl=10)
        short_claims = authority.verify(short)
        self.assertEqual(short_claims["exp"] - short_claims["iat"], 10)
        at_time = authority.issue("player1", now=123.9, ttl=5)
        at_claims = authority.verify(at_time, now=125)
        self.assertEqual((at_claims["iat"], at_claims["exp"]), (123, 128))
        self.assertEqual(authority.verify(authority.issue("p", ttl=accounts.MAX_SESSION_TTL))["user"], "p")

        for bad_user in ("", "x" * (accounts.MAX_USER_CLAIM + 1), "bad\nname", 123, None):
            with self.assertRaises(accounts.AccountError):
                authority.issue(bad_user)
        for bad_ttl in (0, -1, accounts.MAX_SESSION_TTL + 1, True, "10"):
            with self.assertRaises(accounts.AccountError):
                authority.issue("player1", ttl=bad_ttl)
        for bad_secret in ("", "x" * 257, "bad\nsecret", 5):
            with self.assertRaises(accounts.AccountError):
                accounts.SessionAuthority(secret=bad_secret)
        for bad_max in (0, -1, True, "2"):
            with self.assertRaises(accounts.AccountError):
                accounts.SessionAuthority(max_revoked=bad_max)

    def test_deep_json_token_payload_raises_token_error(self):
        header = _b64(json.dumps({"alg": "HS256", "typ": "JWT"},
                                 separators=(",", ":"), sort_keys=True).encode("utf-8"))
        deep_payload = _b64((b"[" * 1000) + (b"]" * 1000))
        token = "%s.%s.%s" % (header, deep_payload, _b64(b"\x00" * 32))
        self.assertLessEqual(len(token), accounts.MAX_TOKEN_LEN)
        authority = accounts.SessionAuthority()
        with self.assertRaises(accounts.TokenError):
            authority.verify(token)

    def test_default_secret_and_env_override_are_explicit(self):
        self.assertTrue(isinstance(accounts.DEFAULT_SESSION_SECRET, str))
        self.assertTrue(accounts.DEFAULT_SESSION_SECRET)
        self.assertEqual(accounts.env_secret({}), accounts.DEFAULT_SESSION_SECRET)
        self.assertEqual(accounts.env_secret({"GUL_SESSION_SECRET": "  x  "}), "x")
        self.assertEqual(accounts.env_secret({"GUL_SESSION_SECRET": "   "}),
                         accounts.DEFAULT_SESSION_SECRET)
        self.assertEqual(accounts.env_secret({"GUL_SESSION_SECRET": ""}),
                         accounts.DEFAULT_SESSION_SECRET)

        default_auth = accounts.SessionAuthority()
        custom_auth = accounts.SessionAuthority(secret="x")
        default_token = default_auth.issue("player1")
        custom_token = custom_auth.issue("player1")
        self.assertEqual(custom_auth.verify(custom_token)["user"], "player1")
        with self.assertRaises(accounts.TokenError):
            custom_auth.verify(default_token)
        with self.assertRaises(accounts.TokenError):
            default_auth.verify(custom_token)

    def test_rejects_malformed_and_tampered_tokens(self):
        authority = accounts.SessionAuthority(secret="s")
        good = authority.issue("player1")
        header_b64, payload_b64, sig_b64 = good.split(".")

        payload = json.loads(base64.urlsafe_b64decode(payload_b64))
        payload["user"] = "player2"
        tampered_payload = "%s.%s.%s" % (header_b64, _b64(json.dumps(
            payload, separators=(",", ":"), sort_keys=True).encode("utf-8")), sig_b64)
        with self.assertRaises(accounts.TokenError):
            authority.verify(tampered_payload)
        flipped = "A" if sig_b64[0] != "A" else "B"
        with self.assertRaises(accounts.TokenError):
            authority.verify("%s.%s.%s%s" % (header_b64, payload_b64, flipped, sig_b64[1:]))

        bad_shapes = [
            "", "a.b", "a.b.c.d", "a..c", ".b.c", "a.b.", good + ".x",
            "!!!.@@@.###", "é.é.é", "x" * (accounts.MAX_TOKEN_LEN + 1),
            None, 123, b"a.b.c",
        ]
        for token in bad_shapes:
            with self.assertRaises(accounts.TokenError, msg=repr(token)[:60]):
                authority.verify(token)

        header = {"alg": "HS256", "typ": "JWT"}
        payload = {"user": "player1", "iat": 100, "exp": 200, "jti": "a" * 32}
        malformed = [
            (_sign_token("s", header, payload, header_raw=b"not json"),),
            (_sign_token("s", header, payload, header_raw=b"[]"),),
            (_sign_token("s", {"alg": "none", "typ": "JWT"}, payload),),
            (_sign_token("s", {"alg": "HS256"}, payload),),
            (_sign_token("s", {"alg": "HS256", "typ": "JWT", "kid": "1"}, payload),),
            (_sign_token("s", header, payload, payload_raw=b"not json"),),
            (_sign_token("s", header, payload, payload_raw=b"[]"),),
            (_sign_token("s", header, {"user": "player1", "iat": 100, "exp": 200}),),
            (_sign_token("s", header, dict(payload, extra=1)),),
            (_sign_token("s", header, dict(payload, iat=True)),),
            (_sign_token("s", header, dict(payload, exp="200")),),
            (_sign_token("s", header, dict(payload, iat=300, exp=200)),),
            (_sign_token("s", header, dict(payload, exp=100)),),
            (_sign_token("s", header, dict(payload, user="")),),
            (_sign_token("s", header, dict(payload, user="bad\nname")),),
            (_sign_token("s", header, dict(payload, user="x" * 129)),),
            (_sign_token("s", header, dict(payload, user=7)),),
            (_sign_token("s", header, dict(payload, jti="short")),),
            (_sign_token("s", header, dict(payload, jti="A" * 32)),),
            (_sign_token("s", header, dict(payload, jti="a" * 32 + "\n")),),
            (_sign_token("s", header, dict(payload, jti=7)),),
        ]
        for (token,) in malformed:
            with self.assertRaises(accounts.TokenError, msg=token[:90]):
                authority.verify(token, now=150)
        self.assertEqual(authority.verify(_sign_token("s", header, payload), now=150)["user"],
                         "player1")

    def test_expiry_boundary_and_injected_clock(self):
        now = [1000]
        authority = accounts.SessionAuthority(clock=lambda: now[0])
        token = authority.issue("player1")
        claims = authority.verify(token)
        self.assertEqual(claims["exp"], 1000 + accounts.DEFAULT_SESSION_TTL)
        self.assertEqual(authority.verify(token, now=claims["exp"] - 1)["user"], "player1")
        with self.assertRaises(accounts.TokenError) as caught:
            authority.verify(token, now=claims["exp"])
        self.assertIn("expired", str(caught.exception))
        now[0] = claims["exp"]
        with self.assertRaises(accounts.TokenError):
            authority.verify(token)
        now[0] = claims["exp"] + 500
        with self.assertRaises(accounts.TokenError):
            authority.verify(token)
        fresh = authority.issue("player1", now=now[0], ttl=1)
        self.assertEqual(authority.verify(fresh, now=now[0])["user"], "player1")
        with self.assertRaises(accounts.TokenError):
            authority.verify(fresh, now=now[0] + 1)

    def test_revoke_jti_is_scoped_and_bounded(self):
        authority = accounts.SessionAuthority(clock=lambda: 1000, max_revoked=2)
        first = authority.issue("a")
        second = authority.issue("b")
        third = authority.issue("c")
        first_claims = authority.verify(first)
        second_claims = authority.verify(second)
        third_claims = authority.verify(third)
        authority.revoke(first)
        with self.assertRaises(accounts.TokenError) as caught:
            authority.verify(first)
        self.assertIn("revoked", str(caught.exception))
        self.assertEqual(authority.verify(second)["user"], "b")
        self.assertEqual(authority.verify(third)["user"], "c")
        authority.revoke(first)
        authority.revoke_claims(first_claims)
        authority.revoke_claims(second_claims)
        with self.assertRaises(accounts.SessionError) as caught:
            authority.revoke_claims(third_claims)
        self.assertEqual(str(caught.exception), "revocation list full")
        self.assertEqual(authority.verify(third)["user"], "c")

        # An expired revocation entry is pruned before the cap is checked.
        auth2 = accounts.SessionAuthority(clock=lambda: 1000, max_revoked=1)
        short = auth2.issue("short", ttl=10)
        long_token = auth2.issue("long", ttl=100)
        auth2.revoke(short)
        with self.assertRaises(accounts.TokenError):
            auth2.verify(short, now=1000)
        auth2.revoke(long_token, now=1010)
        with self.assertRaises(accounts.TokenError):
            auth2.verify(long_token, now=1010)

        # Concurrent verify/revoke bursts leave the shared map consistent.
        auth3 = accounts.SessionAuthority(clock=lambda: 5000, max_revoked=64)
        tokens = [auth3.issue("u%d" % index) for index in range(20)]
        errors = []
        unexpected = []

        def revoker(chosen):
            try:
                for _ in range(30):
                    try:
                        auth3.revoke(chosen)
                    except accounts.TokenError:
                        pass
            except Exception as exc:  # pragma: no cover - failure path
                unexpected.append(exc)

        def verifier():
            try:
                for _ in range(40):
                    for token in tokens:
                        try:
                            auth3.verify(token)
                        except accounts.TokenError:
                            pass
            except Exception as exc:  # pragma: no cover - failure path
                unexpected.append(exc)

        threads = [threading.Thread(target=revoker, args=(tokens[index],))
                   for index in range(4)]
        threads += [threading.Thread(target=verifier) for _ in range(4)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(20)
        self.assertFalse(any(thread.is_alive() for thread in threads))
        self.assertEqual(unexpected, [])
        for token in tokens[:4]:
            with self.assertRaises(accounts.TokenError):
                auth3.verify(token)
        for token in tokens[4:]:
            self.assertTrue(auth3.verify(token)["user"].startswith("u"))

    def test_token_is_three_segment_with_user_claim_for_client(self):
        authority = accounts.SessionAuthority()
        token = authority.issue("player1")
        parts = token.split(".")
        self.assertEqual(len(parts), 3)
        for part in parts:
            self.assertTrue(part)
            self.assertRegex(part, r"^[A-Za-z0-9_=-]+$")
        self.assertLessEqual(len(token), accounts.MAX_TOKEN_LEN)
        header = json.loads(base64.urlsafe_b64decode(parts[0]))
        self.assertEqual(header, {"alg": "HS256", "typ": "JWT"})
        payload = json.loads(base64.urlsafe_b64decode(parts[1]))
        self.assertEqual(set(payload), {"user", "iat", "exp", "jti"})
        self.assertEqual(payload["user"], "player1")

        # The client decodes the middle segment as base64url JSON and reads `user`; no signature check.
        middle = parts[1]
        client_payload = json.loads(base64.urlsafe_b64decode(
            middle + "=" * (-len(middle) % 4)))
        self.assertEqual(client_payload["user"], "player1")

        expected_sig = _b64(hmac.new(accounts.DEFAULT_SESSION_SECRET.encode("utf-8"),
                                     ("%s.%s" % (parts[0], parts[1])).encode("ascii"),
                                     hashlib.sha256).digest())
        self.assertEqual(parts[2], expected_sig)


PROFILE_KEYS = {"player_iid", "display_name", "level", "xp", "xp_total",
                "xp_for_next_level", "matches_played", "wins", "created_at", "updated_at"}
MATCH_KEYS = {"id", "at", "mode", "result", "score", "xp_awarded", "level", "xp",
              "xp_total", "xp_for_next_level"}
BAN_KEYS = {"host", "player", "reason", "at"}
REPORT_KEYS = {"id", "at", "host", "room", "reporter", "target", "reason", "status"}
MATCH_VIEW_KEYS = {"id", "host", "capacity", "members", "member_count", "full"}


class FakeClock:
    def __init__(self, now=1000.0):
        self.now = now

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds


class AccountStoreTest(unittest.TestCase):
    def _tmpdir(self):
        directory = tempfile.TemporaryDirectory(prefix="accounts_store_")
        self.addCleanup(directory.cleanup)
        return directory.name

    def test_memory_store_creates_default_profile_without_file(self):
        store = accounts.AccountStore(path=None)
        self.assertIsNone(store.path)
        profile = store.get_profile("player1")
        self.assertEqual(set(profile), PROFILE_KEYS)
        self.assertEqual(profile["player_iid"], "player1")
        self.assertEqual(profile["display_name"], "player1")
        self.assertEqual(profile["level"], 1)
        self.assertEqual(profile["xp"], 0)
        self.assertEqual(profile["xp_total"], 0)
        self.assertEqual(profile["xp_for_next_level"], 100)
        self.assertEqual(profile["matches_played"], 0)
        self.assertEqual(profile["wins"], 0)
        profile["display_name"] = "Mutated"
        self.assertEqual(store.get_profile("player1")["display_name"], "player1")

        blank = accounts.AccountStore(path="   ", max_profiles=1)
        self.assertIsNone(blank.path)
        blank.get_profile("only")
        self.assertEqual(blank.list_matches("ghost"), ([], accounts.MAX_HISTORY))
        with self.assertRaises(accounts.LimitError):
            blank.get_profile("ghost")

    def test_profile_display_name_update_and_validation(self):
        store = accounts.AccountStore(path=None)
        store.get_profile("p1")
        updated = store.update_profile("p1", "  Alice  ")
        self.assertEqual(set(updated), PROFILE_KEYS)
        self.assertEqual(updated["display_name"], "Alice")
        self.assertEqual(store.get_profile("p1")["display_name"], "Alice")
        for bad in ("", "   ", "x" * 33, "bad\nname", "bad\tname", "bad\x00name", None, 123):
            with self.assertRaises(accounts.ValidationError, msg=repr(bad)):
                store.update_profile("p1", bad)
            self.assertEqual(store.get_profile("p1")["display_name"], "Alice")
        self.assertEqual(store.update_profile("p1", "A" * 32)["display_name"], "A" * 32)

    def test_record_match_updates_progression_and_history_bounds(self):
        store = accounts.AccountStore(path=None)
        profile, match = store.record_match("p1", "tag", "win", 10)
        self.assertEqual(set(profile), PROFILE_KEYS)
        self.assertEqual(set(match), MATCH_KEYS)
        self.assertEqual((profile["level"], profile["xp"], profile["xp_total"]),
                         (2, 0, 100))
        self.assertEqual(profile["xp_for_next_level"], 100)
        self.assertEqual((profile["matches_played"], profile["wins"]), (1, 1))
        self.assertEqual((match["id"], match["mode"], match["result"], match["score"]),
                         ("m1", "tag", "win", 10))
        self.assertEqual(match["xp_awarded"], 100)
        self.assertEqual((match["level"], match["xp"], match["xp_total"]),
                         (2, 0, 100))
        self.assertEqual(match["xp_for_next_level"], 100)

        profile, match = store.record_match("p1", "tag", "loss", 0)
        self.assertEqual((profile["level"], profile["xp"], profile["xp_total"]),
                         (2, 25, 125))
        self.assertEqual((profile["matches_played"], profile["wins"]), (2, 1))
        self.assertEqual((match["id"], match["xp_awarded"]), ("m2", 25))

        for bad_mode in ("BAD", "", "a" * 33, "a b", "tag\n", None, 5):
            with self.assertRaises(accounts.ValidationError, msg=repr(bad_mode)):
                store.record_match("p1", bad_mode, "win", 0)
        for bad_result in ("draw", "", None, 1):
            with self.assertRaises(accounts.ValidationError, msg=repr(bad_result)):
                store.record_match("p1", "tag", bad_result, 0)
        for bad_score in (-1, 1000001, True, "5", None):
            with self.assertRaises(accounts.ValidationError, msg=repr(bad_score)):
                store.record_match("p1", "tag", "win", bad_score)
        self.assertEqual(store.get_profile("p1")["matches_played"], 2)

        many = accounts.AccountStore(path=None)
        for index in range(55):
            many.record_match("p2", "tag", "win" if index % 2 == 0 else "loss", index)
        final = many.get_profile("p2")
        self.assertEqual(final["matches_played"], 55)
        self.assertEqual(final["wins"], 28)
        self.assertEqual(final["xp_total"], 28 * 100 + 27 * 25)
        self.assertEqual(final["level"], 1 + (28 * 100 + 27 * 25) // 100)
        self.assertEqual(final["xp"], (28 * 100 + 27 * 25) % 100)
        default_matches, history_limit = many.list_matches("p2")
        self.assertEqual(history_limit, 50)
        self.assertEqual(len(default_matches), accounts.DEFAULT_HISTORY_LIMIT)
        self.assertEqual(default_matches[0]["id"], "m55")
        self.assertEqual(default_matches[-1]["id"], "m36")
        all_matches, _limit = many.list_matches("p2", 50)
        self.assertEqual(len(all_matches), 50)
        ids = [entry["id"] for entry in all_matches]
        self.assertEqual(ids, ["m%d" % number for number in range(55, 5, -1)])
        for bad_limit in (0, -1, 51, True, "1"):
            with self.assertRaises(accounts.ValidationError, msg=repr(bad_limit)):
                many.list_matches("p2", bad_limit)
        self.assertEqual([entry["id"] for entry in many.list_matches("p2", 1)[0]], ["m55"])

    def test_atomic_save_reload_and_no_temp_files(self):
        directory = self._tmpdir()
        path = os.path.join(directory, "store.json")
        store = accounts.AccountStore(path=path)
        store.update_profile("p1", "  Alice  ")
        store.record_match("p1", "tag", "win", 3)
        reloaded = accounts.AccountStore(path=path)
        self.assertFalse(reloaded.recovered)
        self.assertEqual(reloaded.get_profile("p1")["display_name"], "Alice")
        matches, _limit = reloaded.list_matches("p1")
        self.assertEqual([match["id"] for match in matches], ["m1"])
        with open(path, "r", encoding="utf-8") as handle:
            document = json.load(handle)
        self.assertEqual(document["schema_version"], 1)
        self.assertEqual(set(document), {"schema_version", "profiles", "bans", "reports",
                                         "report_seq"})
        leftovers = [name for name in os.listdir(directory)
                     if name.endswith(".tmp") or name.startswith(".accounts-")]
        self.assertEqual(leftovers, [])
        if os.name == "posix":
            self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)

    def test_save_side_size_limit_refuses_and_rolls_back(self):
        directory = self._tmpdir()
        path = os.path.join(directory, "store.json")
        seed = accounts.AccountStore(path=path)
        seed.get_profile("p1")
        seed.record_match("p1", "tag", "win", 1)
        with open(path, "rb") as handle:
            before_bytes = handle.read()
        self.assertGreater(len(before_bytes), 0)

        store = accounts.AccountStore(path=path, max_bytes=len(before_bytes) + 10)
        self.assertFalse(store.recovered)
        profile_before = store.get_profile("p1")
        matches_before, _limit = store.list_matches("p1", 50)
        with self.assertRaises(accounts.LimitError) as caught:
            store.update_profile("p1", "x" * 32)
        self.assertIn("exceeds max bytes", str(caught.exception))
        self.assertEqual(store.get_profile("p1"), profile_before)
        self.assertEqual(store.list_matches("p1", 50)[0], matches_before)
        with open(path, "rb") as handle:
            self.assertEqual(handle.read(), before_bytes)

        with self.assertRaises(accounts.LimitError):
            store.record_match("p1", "tag", "win", 2)
        self.assertEqual(store.get_profile("p1"), profile_before)
        self.assertEqual(store.list_matches("p1", 50)[0], matches_before)
        with open(path, "rb") as handle:
            self.assertEqual(handle.read(), before_bytes)

        with self.assertRaises(accounts.LimitError):
            store.add_report("h", "room", "rep", "tgt", "reason")
        self.assertEqual(store.list_reports("h"), [])
        with open(path, "rb") as handle:
            self.assertEqual(handle.read(), before_bytes)
        leftovers = [name for name in os.listdir(directory)
                     if name.endswith(".tmp") or name.startswith(".accounts-")]
        self.assertEqual(leftovers, [])

        fresh_path = os.path.join(directory, "new", "store.json")
        fresh = accounts.AccountStore(path=fresh_path, max_bytes=128)
        with self.assertRaises(accounts.LimitError):
            fresh.get_profile("p1")
        self.assertFalse(os.path.exists(fresh_path))
        self.assertFalse(os.path.exists(os.path.dirname(fresh_path)))
        self.assertEqual([name for name in os.listdir(directory)
                          if name.endswith(".tmp") or name.startswith(".accounts-")], [])

    def _max_shape_document(self):
        profiles = {}
        for index in range(256):
            xp_total = 0
            wins = 0
            history = []
            for number in range(1, 51):
                result = "win" if number % 2 == 1 else "loss"
                award = accounts.WIN_XP if result == "win" else accounts.LOSS_XP
                xp_total += award
                if result == "win":
                    wins += 1
                history.append({
                    "id": "m%d" % number,
                    "at": 1000 + number,
                    "mode": "tag",
                    "result": result,
                    "score": number,
                    "xp_awarded": award,
                    "level": 1 + xp_total // accounts.XP_PER_LEVEL,
                    "xp": xp_total % accounts.XP_PER_LEVEL,
                    "xp_total": xp_total,
                    "xp_for_next_level": accounts.XP_PER_LEVEL,
                })
            player_iid = "p%03d" % index
            profiles[player_iid] = {
                "player_iid": player_iid,
                "display_name": "P%03d" % index,
                "created_at": 1000 + index,
                "updated_at": 2000 + index,
                "level": 1 + xp_total // accounts.XP_PER_LEVEL,
                "xp": xp_total % accounts.XP_PER_LEVEL,
                "xp_total": xp_total,
                "xp_for_next_level": accounts.XP_PER_LEVEL,
                "matches_played": 50,
                "wins": wins,
                "match_seq": 50,
                "history": history,
            }
        bans = [{"host": "h%03d" % (index % 4), "player": "b%03d" % index,
                 "reason": "" if index % 3 == 0 else "reason %d" % index,
                 "at": 3000 + index} for index in range(128)]
        reports = [{"id": "rp%d" % (index + 1), "at": 4000 + index,
                    "host": "h%03d" % (index % 4), "room": "room%d" % (index % 8),
                    "reporter": "r%03d" % index, "target": "t%03d" % index,
                    "reason": "report %d" % index, "status": "open"}
                   for index in range(128)]
        return {"schema_version": 1, "profiles": profiles, "bans": bans,
                "reports": reports, "report_seq": 128}

    def test_max_shape_document_saves_and_reloads_without_quarantine(self):
        directory = self._tmpdir()
        path = os.path.join(directory, "store.json")
        document = self._max_shape_document()
        encoded = (json.dumps(document, sort_keys=True, separators=(",", ":"),
                              ensure_ascii=False) + "\n").encode("utf-8")
        self.assertLessEqual(len(encoded), accounts.MAX_STORE_BYTES)
        with open(path, "wb") as handle:
            handle.write(encoded)
        store = accounts.AccountStore(path=path)
        self.assertFalse(store.recovered)
        self.assertFalse(os.path.exists(path + ".corrupt"))
        profile = store.get_profile("p000")
        self.assertEqual(profile["display_name"], "P000")
        self.assertEqual(profile["matches_played"], 50)
        matches, _limit = store.list_matches("p000", 50)
        self.assertEqual(len(matches), 50)
        self.assertEqual((matches[0]["id"], matches[-1]["id"]), ("m50", "m1"))
        self.assertEqual(len(store.list_bans("h000")), 32)
        reports = store.list_reports("h000", 128)
        self.assertEqual(len(reports), 32)
        self.assertEqual(reports[0]["id"], "rp125")
        store.update_profile("p000", "Renamed")
        with open(path, "rb") as handle:
            saved = handle.read()
        self.assertLessEqual(len(saved), accounts.MAX_STORE_BYTES)
        reloaded = accounts.AccountStore(path=path)
        self.assertFalse(reloaded.recovered)
        self.assertFalse(os.path.exists(path + ".corrupt"))
        self.assertEqual(reloaded.get_profile("p000")["display_name"], "Renamed")
        self.assertEqual(len(reloaded.list_matches("p000", 50)[0]), 50)

    def test_corrupt_store_is_quarantined_and_recovered_empty(self):
        directory = self._tmpdir()
        path = os.path.join(directory, "store.json")
        original = b"{not json at all"
        with open(path, "wb") as handle:
            handle.write(original)
        store = accounts.AccountStore(path=path)
        self.assertTrue(store.recovered)
        self.assertIn("json", store.recovered_reason.lower())
        self.assertEqual(store.list_matches("ghost"), ([], accounts.MAX_HISTORY))
        self.assertFalse(os.path.exists(path))
        with open(path + ".corrupt", "rb") as handle:
            self.assertEqual(handle.read(), original)
        created = store.get_profile("p1")
        self.assertEqual(created["display_name"], "p1")
        self.assertTrue(os.path.exists(path))
        with open(path, "r", encoding="utf-8") as handle:
            self.assertEqual(json.load(handle)["schema_version"], 1)

        second = b"[1, 2]"
        with open(path, "wb") as handle:
            handle.write(second)
        replaced = accounts.AccountStore(path=path)
        self.assertTrue(replaced.recovered)
        with open(path + ".corrupt", "rb") as handle:
            self.assertEqual(handle.read(), second)

    def test_wrong_schema_oversized_and_non_object_are_quarantined(self):
        directory = self._tmpdir()
        cases = {
            "schema": json.dumps({"schema_version": 2, "profiles": {}, "bans": [],
                                  "reports": [], "report_seq": 0}).encode("utf-8"),
            "list": b"[]",
            "utf8": b"\xff\xfe\xff",
            "extra": json.dumps({"schema_version": 1, "profiles": {}, "bans": [],
                                 "reports": [], "report_seq": 0, "extra": 1}).encode("utf-8"),
        }
        for index, (name, content) in enumerate(cases.items()):
            with self.subTest(name):
                path = os.path.join(directory, "%s.json" % name)
                with open(path, "wb") as handle:
                    handle.write(content)
                store = accounts.AccountStore(path=path)
                self.assertTrue(store.recovered, name)
                self.assertTrue(store.recovered_reason)
                self.assertFalse(os.path.exists(path), name)
                with open(path + ".corrupt", "rb") as handle:
                    self.assertEqual(handle.read(), content, name)
        oversized_path = os.path.join(directory, "oversized.json")
        content = b'{"schema_version":1}' + b" " * 220
        with open(oversized_path, "wb") as handle:
            handle.write(content)
        oversized = accounts.AccountStore(path=oversized_path, max_bytes=128)
        self.assertTrue(oversized.recovered)
        self.assertTrue("max bytes" in oversized.recovered_reason
                        or "size" in oversized.recovered_reason)
        with open(oversized_path + ".corrupt", "rb") as handle:
            self.assertEqual(handle.read(), content)

    def test_deep_json_store_file_is_quarantined(self):
        directory = self._tmpdir()
        path = os.path.join(directory, "deep.json")
        content = (b"[" * 1000) + (b"]" * 1000)
        with open(path, "wb") as handle:
            handle.write(content)
        store = accounts.AccountStore(path=path)
        self.assertTrue(store.recovered)
        self.assertFalse(os.path.exists(path))
        with open(path + ".corrupt", "rb") as handle:
            self.assertEqual(handle.read(), content)
        created = store.get_profile("p1")
        self.assertEqual(created["player_iid"], "p1")

    def test_trailing_newline_ids_and_modes_rejected(self):
        directory = self._tmpdir()
        base_doc = {
            "schema_version": 1,
            "profiles": {
                "p1": {
                    "player_iid": "p1",
                    "display_name": "P1",
                    "created_at": 1000,
                    "updated_at": 1000,
                    "level": 1,
                    "xp": 0,
                    "xp_total": 0,
                    "xp_for_next_level": 100,
                    "matches_played": 1,
                    "wins": 1,
                    "match_seq": 1,
                    "history": [{
                        "id": "m1", "at": 1000, "mode": "tag", "result": "win",
                        "score": 1, "xp_awarded": 100, "level": 2, "xp": 0,
                        "xp_total": 100, "xp_for_next_level": 100}],
                }
            },
            "bans": [],
            "reports": [],
            "report_seq": 0,
        }
        healthy_path = os.path.join(directory, "healthy.json")
        with open(healthy_path, "wb") as handle:
            handle.write(json.dumps(base_doc, sort_keys=True).encode("utf-8"))
        healthy = accounts.AccountStore(path=healthy_path)
        self.assertFalse(healthy.recovered)

        def with_mode(value):
            document = json.loads(json.dumps(base_doc))
            document["profiles"]["p1"]["history"][0]["mode"] = value
            return document

        def with_match_id(value):
            document = json.loads(json.dumps(base_doc))
            document["profiles"]["p1"]["history"][0]["id"] = value
            return document

        report_doc = json.loads(json.dumps(base_doc))
        profile = report_doc["profiles"]["p1"]
        profile["matches_played"] = 0
        profile["wins"] = 0
        profile["match_seq"] = 0
        profile["history"] = []
        report_doc["reports"] = [{
            "id": "rp1\n", "at": 1000, "host": "h", "room": "room",
            "reporter": "a", "target": "b", "reason": "why", "status": "open"}]
        report_doc["report_seq"] = 1

        cases = {
            "mode": with_mode("tag\n"),
            "match_id": with_match_id("m1\n"),
            "report_id": report_doc,
        }
        for name, document in cases.items():
            with self.subTest(name):
                path = os.path.join(directory, name + ".json")
                content = json.dumps(document, sort_keys=True).encode("utf-8")
                with open(path, "wb") as handle:
                    handle.write(content)
                store = accounts.AccountStore(path=path)
                self.assertTrue(store.recovered, name)
                self.assertFalse(os.path.exists(path), name)
                with open(path + ".corrupt", "rb") as handle:
                    self.assertEqual(handle.read(), content, name)
        memory = accounts.AccountStore(path=None)
        with self.assertRaises(accounts.ValidationError):
            memory.record_match("p1", "tag\n", "win", 0)

    def test_profile_ban_and_report_limits_refuse_without_silent_drops(self):
        directory = self._tmpdir()
        path = os.path.join(directory, "store.json")
        store = accounts.AccountStore(path=path, max_profiles=1, max_bans=2, max_reports=2)
        store.get_profile("p1")
        with self.assertRaises(accounts.LimitError) as caught:
            store.get_profile("p2")
        self.assertEqual(str(caught.exception), "profile limit reached")
        self.assertEqual(store.list_matches("p2"), ([], accounts.MAX_HISTORY))

        first = store.add_ban("h", "p1", "one")
        self.assertEqual(set(first), BAN_KEYS)
        self.assertEqual(first["reason"], "one")
        store.add_ban("h", "p2", "two")
        updated = store.add_ban("h", "p1", "updated")
        self.assertEqual(updated["reason"], "updated")
        self.assertEqual([ban["player"] for ban in store.list_bans("h")], ["p1", "p2"])
        with self.assertRaises(accounts.LimitError) as caught:
            store.add_ban("h2", "p3", "three")
        self.assertEqual(str(caught.exception), "ban list full")
        self.assertEqual(len(store.list_bans("h")), 2)
        self.assertEqual(store.list_bans("h2"), [])

        for bad in ("x" * 201, "bad\nreason", "bad\x00reason", None, 5, True, []):
            with self.assertRaises(accounts.ValidationError, msg=repr(bad)):
                store.add_ban("h", "p1", bad)
        self.assertEqual([ban["player"] for ban in store.list_bans("h")], ["p1", "p2"])
        with self.assertRaises(accounts.ValidationError):
            store.add_ban("same", "same", "x")
        for bad_id in ("", "x" * 129, "bad\nid"):
            with self.assertRaises(accounts.ValidationError):
                store.add_ban(bad_id, "p1", "x")

        first_report = store.add_report("h", "room", "rep", "tgt", "first")
        self.assertEqual(set(first_report), REPORT_KEYS)
        self.assertEqual((first_report["id"], first_report["status"]), ("rp1", "open"))
        store.add_report("h", "room", "rep", "tgt2", "second")
        with self.assertRaises(accounts.LimitError) as caught:
            store.add_report("h", "room", "rep", "tgt3", "third")
        self.assertEqual(str(caught.exception), "report queue full")
        self.assertEqual(len(store.list_reports("h")), 2)
        for bad in ("", "   ", "x" * 201, "bad\nreason", None, 5):
            with self.assertRaises(accounts.ValidationError, msg=repr(bad)):
                store.add_report("h", "room", "rep", "tgt", bad)
        with self.assertRaises(accounts.ValidationError):
            store.add_report("h", "room", "same", "same", "reason")
        for bad_room in ("", "x" * 65, "bad\nroom", None, 5):
            with self.assertRaises(accounts.ValidationError, msg=repr(bad_room)):
                store.add_report("h", bad_room, "rep", "tgt", "reason")
        self.assertEqual(len(store.list_reports("h")), 2)
        self.assertEqual([item["id"] for item in store.list_reports("h", limit=1)], ["rp2"])
        for bad_limit in (0, 3, True, "1"):
            with self.assertRaises(accounts.ValidationError):
                store.list_reports("h", limit=bad_limit)
        self.assertEqual(store.list_bans("other"), [])
        self.assertEqual(store.list_reports("other"), [])

    def test_bans_and_reports_persist_with_host_scope_and_order(self):
        directory = self._tmpdir()
        path = os.path.join(directory, "store.json")
        clock = FakeClock(100.0)
        store = accounts.AccountStore(path=path, clock=clock)
        store.add_ban("hostA", "p1", "r1")
        clock.advance(5)
        store.add_ban("hostA", "p2", "r2")
        clock.advance(5)
        store.add_ban("hostA", "p3", "r3")
        store.add_ban("hostB", "p1", "rb")
        self.assertEqual([ban["player"] for ban in store.list_bans("hostA")],
                         ["p3", "p2", "p1"])
        self.assertTrue(all(ban["host"] == "hostA" for ban in store.list_bans("hostA")))
        self.assertEqual([ban["player"] for ban in store.list_bans("hostB")], ["p1"])
        self.assertTrue(store.is_banned("hostA", "p3"))
        self.assertFalse(store.is_banned("hostB", "p3"))
        clock.now = 200.0
        store.add_ban("hostA", "p4", "r4")
        store.add_ban("hostA", "p0", "r0")
        store.add_ban("hostA", "p1", "r1new")
        expected = ["p0", "p1", "p4", "p3", "p2"]
        self.assertEqual([ban["player"] for ban in store.list_bans("hostA")], expected)
        reloaded = accounts.AccountStore(path=path, clock=clock)
        self.assertFalse(reloaded.recovered)
        self.assertEqual([ban["player"] for ban in reloaded.list_bans("hostA")], expected)
        self.assertEqual(reloaded.list_bans("hostA")[1]["reason"], "r1new")

        reloaded.add_report("hostA", "room1", "rep1", "tgt1", "why1")
        clock.advance(5)
        reloaded.add_report("hostA", "room1", "rep1", "tgt2", "why2")
        reloaded.add_report("hostB", "room2", "rep2", "tgt3", "why3")
        self.assertEqual([item["id"] for item in reloaded.list_reports("hostA")],
                         ["rp2", "rp1"])
        self.assertEqual([item["id"] for item in reloaded.list_reports("hostB")], ["rp3"])
        self.assertEqual([item["id"] for item in reloaded.list_reports("hostA", limit=1)],
                         ["rp2"])
        again = accounts.AccountStore(path=path, clock=clock)
        self.assertEqual([item["id"] for item in again.list_reports("hostA")],
                         ["rp2", "rp1"])
        clock.advance(1)
        fourth = again.add_report("hostA", "room1", "rep1", "tgt4", "why4")
        self.assertEqual(fourth["id"], "rp4")
        self.assertEqual([item["id"] for item in again.list_reports("hostA")],
                         ["rp4", "rp2", "rp1"])

    def test_store_error_for_directory_or_unwritable_path(self):
        directory = self._tmpdir()
        with self.assertRaises(accounts.StoreError):
            accounts.AccountStore(path=directory)
        nested = os.path.join(directory, "nested", "sub", "store.json")
        store = accounts.AccountStore(path=nested)
        store.get_profile("p1")
        self.assertTrue(os.path.exists(nested))
        if os.name != "posix" or os.geteuid() == 0:
            return
        readonly = os.path.join(directory, "readonly")
        os.mkdir(readonly)
        os.chmod(readonly, 0o500)
        self.addCleanup(os.chmod, readonly, 0o700)
        blocked_path = os.path.join(readonly, "store.json")
        blocked = accounts.AccountStore(path=blocked_path)
        with self.assertRaises(accounts.StoreError):
            blocked.get_profile("p1")
        self.assertFalse(os.path.exists(blocked_path))
        self.assertEqual(os.listdir(readonly), [])
        deeper = os.path.join(readonly, "missing", "store.json")
        with self.assertRaises(accounts.StoreError):
            accounts.AccountStore(path=deeper).get_profile("p1")


class ModerationServiceTest(unittest.TestCase):
    def _tmpdir(self):
        directory = tempfile.TemporaryDirectory(prefix="accounts_moderation_")
        self.addCleanup(directory.cleanup)
        return directory.name

    def test_host_authority_capacity_and_kick(self):
        store = accounts.AccountStore(path=None)
        service = accounts.ModerationService(store)
        match = service.create_match("host")
        self.assertEqual(set(match), MATCH_VIEW_KEYS)
        self.assertEqual((match["id"], match["host"], match["capacity"]), ("m1", "host", 4))
        self.assertEqual((match["members"], match["member_count"], match["full"]),
                         (["host"], 1, False))
        for bad_capacity in (0, 17, True, "4", -1, [], 1.5):
            with self.assertRaises(accounts.ValidationError, msg=repr(bad_capacity)):
                service.create_match("host", bad_capacity)
        capped = accounts.ModerationService(store, max_capacity=2, default_capacity=2)
        small = capped.create_match("host")
        self.assertEqual(small["capacity"], 2)
        with self.assertRaises(accounts.ValidationError):
            capped.create_match("host", 3)

        joined = service.join_match("p1", "m1")
        self.assertEqual(joined["members"], ["host", "p1"])
        self.assertEqual(joined["member_count"], 2)
        service.join_match("p2", "m1")
        full = service.join_match("p3", "m1")
        self.assertEqual((full["member_count"], full["full"]), (4, True))
        with self.assertRaises(accounts.ConflictError) as caught:
            service.join_match("p4", "m1")
        self.assertEqual(str(caught.exception), "match full")
        self.assertEqual(service.join_match("p1", "m1")["member_count"], 4)
        self.assertEqual(service.get_match("p1", "m1")["member_count"], 4)
        with self.assertRaises(accounts.ForbiddenError):
            service.get_match("outsider", "m1")

        with self.assertRaises(accounts.ForbiddenError) as caught:
            service.kick("p1", "m1", "p2")
        self.assertEqual(str(caught.exception), "host only")
        with self.assertRaises(accounts.ForbiddenError):
            service.kick("outsider", "m1", "p1")
        with self.assertRaises(accounts.ValidationError):
            service.kick("host", "m1", "host")
        with self.assertRaises(accounts.NotFoundError):
            service.kick("host", "m1", "nobody")
        kicked = service.kick("host", "m1", "p1")
        self.assertEqual(kicked["members"], ["host", "p2", "p3"])
        self.assertEqual(service.join_match("p1", "m1")["member_count"], 4)
        with self.assertRaises(accounts.ForbiddenError):
            service.close_match("p1", "m1")
        service.close_match("host", "m1")
        for call in (lambda: service.get_match("host", "m1"),
                     lambda: service.join_match("host", "m1"),
                     lambda: service.kick("host", "m1", "p2"),
                     lambda: service.ban("host", "m1", "p2"),
                     lambda: service.close_match("host", "m1"),
                     lambda: service.report("host", "m1", "p2", "why")):
            with self.assertRaises(accounts.NotFoundError):
                call()

        limited = accounts.ModerationService(store, max_matches=1)
        first = limited.create_match("h")
        with self.assertRaises(accounts.ConflictError) as caught:
            limited.create_match("h")
        self.assertEqual(str(caught.exception), "match limit reached")
        limited.close_match("h", first["id"])
        second = limited.create_match("h")
        self.assertEqual(second["id"], "m2")

    def test_ban_blocks_join_and_report_queue_is_host_scoped_and_bounded(self):
        directory = self._tmpdir()
        path = os.path.join(directory, "store.json")
        clock = FakeClock(100.0)
        store = accounts.AccountStore(path=path, clock=clock, max_reports=2)
        service = accounts.ModerationService(store, clock=clock)
        first = service.create_match("H1")
        second = service.create_match("H2")
        service.join_match("T", first["id"])
        match, ban = service.ban("H1", first["id"], "T", "cheat")
        self.assertEqual(set(ban), BAN_KEYS)
        self.assertEqual((ban["host"], ban["player"], ban["reason"]), ("H1", "T", "cheat"))
        self.assertEqual(match["members"], ["H1"])
        with self.assertRaises(accounts.ForbiddenError) as caught:
            service.join_match("T", first["id"])
        self.assertEqual(str(caught.exception), "banned")
        self.assertEqual(service.join_match("T", second["id"])["members"], ["H2", "T"])

        reloaded_store = accounts.AccountStore(path=path, clock=clock, max_reports=2)
        self.assertFalse(reloaded_store.recovered)
        reloaded = accounts.ModerationService(reloaded_store, clock=clock)
        fresh = reloaded.create_match("H1")
        with self.assertRaises(accounts.ForbiddenError):
            reloaded.join_match("T", fresh["id"])
        bans = reloaded.list_bans("H1")
        self.assertEqual([(item["host"], item["player"], item["reason"]) for item in bans],
                         [("H1", "T", "cheat")])
        self.assertEqual(reloaded.list_bans("H2"), [])
        self.assertEqual(reloaded.list_bans("T"), [])
        with self.assertRaises(accounts.ValidationError):
            reloaded.ban("H1", fresh["id"], "H1")
        self.assertEqual(reloaded.ban("H1", fresh["id"], "P9", "   ")[1]["reason"], "")
        self.assertEqual(reloaded.ban("H1", fresh["id"], "P10")[1]["reason"], "")
        for bad_reason in ("x" * 201, "bad\nreason", "bad\x00reason", None, 5, True, []):
            with self.assertRaises(accounts.ValidationError, msg=repr(bad_reason)):
                reloaded.ban("H1", fresh["id"], "P11", bad_reason)
        self.assertNotIn("P11", [item["player"] for item in reloaded.list_bans("H1")])

        room = reloaded.create_match("H1")
        reloaded.join_match("T2", room["id"])
        reported = reloaded.report("H1", room["id"], "T2", "host report")
        self.assertEqual(set(reported), REPORT_KEYS)
        self.assertEqual((reported["host"], reported["room"], reported["reporter"],
                          reported["target"], reported["status"]),
                         ("H1", room["id"], "H1", "T2", "open"))
        second_report = reloaded.report("T2", room["id"], "H1", "member report")
        reports = reloaded.list_reports("H1")
        self.assertEqual([item["id"] for item in reports],
                         [second_report["id"], reported["id"]])
        self.assertEqual(reloaded.list_reports("H2"), [])
        self.assertEqual(reloaded.list_reports("T2"), [])
        self.assertEqual([item["id"] for item in reloaded.list_reports("H1", limit=1)],
                         [second_report["id"]])
        with self.assertRaises(accounts.ValidationError):
            reloaded.report("H1", room["id"], "H1", "self")
        with self.assertRaises(accounts.ForbiddenError):
            reloaded.report("O", room["id"], "H1", "outsider")
        with self.assertRaises(accounts.NotFoundError):
            reloaded.report("H1", room["id"], "O", "missing")
        for bad_reason in ("", "   ", "x" * 201, "bad\nreason", None, 5):
            with self.assertRaises(accounts.ValidationError, msg=repr(bad_reason)):
                reloaded.report("T2", room["id"], "H1", bad_reason)
        with self.assertRaises(accounts.LimitError) as caught:
            reloaded.report("T2", room["id"], "H1", "third")
        self.assertEqual(str(caught.exception), "report queue full")
        self.assertEqual([item["id"] for item in reloaded.list_reports("H1")],
                         [second_report["id"], reported["id"]])
        self.assertEqual(service.list_reports("unknown"), [])


class MockSessionAuthTest(unittest.TestCase):
    def _server(self, extra_env=None):
        server = base.MockStartSessionServer(extra_env or {})
        self.addCleanup(server.close)
        return server

    def _tmpdir(self):
        directory = tempfile.TemporaryDirectory(prefix="accounts_mock_")
        self.addCleanup(directory.cleanup)
        return directory.name

    def test_stock_mode_keeps_unsigned_jwt_and_disables_new_routes(self):
        directory = self._tmpdir()
        store_path = os.path.join(directory, "store.json")
        server = self._server({"GUL_ACCOUNT_STORE": store_path})
        unsigned = "x." + base64.urlsafe_b64encode(b'{"user":"devuser"}').decode("ascii") + ".z"
        status, payload = http_json(server, "GET", "/auth/check")
        self.assertEqual(status, 200)
        self.assertEqual(payload["body"], unsigned)
        self.assertEqual(payload["playerIID"], "devuser")

        pinned = "x.eyJ1c2VyIjoicGlubmVkIn0.z"
        pinned_server = self._server({"GUL_JWT": pinned})
        status, payload = http_json(pinned_server, "GET", "/auth/check")
        self.assertEqual(status, 200)
        self.assertEqual(payload["body"], pinned)

        keyed = self._server({"GUL_IID": "", "GUL_NAME": ""})
        first = start_session_tracking(keyed, "A" * 32)
        again = start_session_tracking(keyed, "A" * 32)
        second = start_session_tracking(keyed, "B" * 32)
        self.assertEqual(first["playerIID"], again["playerIID"])
        self.assertNotEqual(first["playerIID"], second["playerIID"])

        for method, path in (("GET", "/accounts/profile"),
                             ("POST", "/moderation/matches"),
                             ("POST", "/sessions/revoke")):
            status, payload = http_json(server, method, path, body={} if method == "POST" else None)
            self.assertEqual(status, 404, path)
            self.assertEqual(payload, {"error": "session auth disabled"})
        status, payload = http_json(server, "GET", "/nope")
        self.assertEqual((status, payload), (200, {}))
        self.assertFalse(os.path.exists(store_path))

    def test_auth_mode_issues_signed_session_and_protects_bearer_routes(self):
        server = self._server({"GUL_SESSION_AUTH": "1", "GUL_RCONF": "1"})
        record = start_session_record(server)
        token = record["pgsToken"]
        iid = record["playerIID"]
        self.assertEqual(len(token.split(".")), 3)
        claims = accounts.SessionAuthority(secret=accounts.DEFAULT_SESSION_SECRET).verify(token)
        self.assertEqual(claims["user"], iid)

        status, payload = http_json(server, "GET", "/auth/check", token=token)
        self.assertEqual(status, 200)
        self.assertEqual(payload["playerIID"], iid)
        self.assertEqual(payload["body"], token)
        self.assertEqual(payload["pgsToken"], token)

        status, payload = http_json(server, "GET", "/users/%s/updates/1" % iid, token=token)
        self.assertEqual(status, 200)
        status, payload = http_json(server, "GET", "/parties", token=token)
        self.assertEqual((status, payload.get("id") is not None), (200, True))
        status, payload = http_json(server, "GET", "/remoting-config", token=token)
        self.assertEqual(status, 200)
        self.assertEqual(payload["playerIID"], iid)
        status, payload = http_json(server, "GET", "/accounts/profile", token=token)
        self.assertEqual(status, 200)
        self.assertEqual(payload["profile"]["player_iid"], iid)

        for path in ("/users/%s/updates/1" % iid, "/parties", "/remoting-config",
                     "/accounts/profile"):
            status, payload = http_json(server, "GET", path)
            self.assertEqual(status, 401, path)
            self.assertEqual(payload, {"error": "unauthorized"}, path)

        tracking = "T" * 32
        first = start_session_tracking(server, tracking)
        second = start_session_tracking(server, tracking)
        self.assertNotEqual(first["playerIID"], second["playerIID"])
        self.assertNotEqual(first["pgsToken"], second["pgsToken"])
        authority = accounts.SessionAuthority(secret=accounts.DEFAULT_SESSION_SECRET)
        self.assertEqual(authority.verify(first["pgsToken"])["user"], first["playerIID"])
        self.assertEqual(authority.verify(second["pgsToken"])["user"], second["playerIID"])

    def test_untrusted_tracking_cookie_path_and_unsigned_jwt_rejected(self):
        server = self._server({"GUL_SESSION_AUTH": "1", "GUL_IID": "player1",
                               "GUL_NAME": "Player1"})
        first_id, first_token, _first_payload = auth_check_session(server)
        second_id, second_token, _second_payload = auth_check_session(server)
        self.assertNotEqual(first_id, second_id)

        status, payload = http_json(server, "GET", "/users/%s/updates/1" % second_id,
                                    token=first_token)
        self.assertEqual(status, 200)
        self.assertEqual(payload["users"][0]["id"], first_id)
        status, payload = http_json(server, "GET", "/users/%s/updates/1" % first_id,
                                    token=second_token)
        self.assertEqual(status, 200)
        self.assertEqual(payload["users"][0]["id"], second_id)

        unsigned = "x." + base64.urlsafe_b64encode(b'{"user":"player1"}').decode("ascii") + ".z"
        status, payload = http_json(server, "GET", "/users/player1/updates/1", token=unsigned)
        self.assertEqual((status, payload), (401, {"error": "unauthorized"}))
        status, payload = http_json(server, "GET", "/auth/check", token=unsigned)
        self.assertEqual((status, payload), (401, {"error": "unauthorized"}))
        status, payload = http_json(server, "GET", "/parties",
                                    headers={"Cookie": "hns_session=sess-forged123"})
        self.assertEqual((status, payload), (401, {"error": "unauthorized"}))
        status, payload = http_json(server, "GET", "/parties")
        self.assertEqual((status, payload), (401, {"error": "unauthorized"}))

        record = start_session_record(server)
        self.assertTrue(record["pgsToken"])
        claims = accounts.SessionAuthority(
            secret=accounts.DEFAULT_SESSION_SECRET).verify(record["pgsToken"])
        self.assertEqual(claims["user"], record["playerIID"])
        self.assertNotEqual(record["playerIID"], first_id)

        fresh_id, fresh_token, _payload = auth_check_session(server)
        self.assertNotIn(fresh_id, {first_id, second_id, record["playerIID"]})
        self.assertEqual(accounts.SessionAuthority(
            secret=accounts.DEFAULT_SESSION_SECRET).verify(fresh_token)["user"], fresh_id)

        ops_server = self._server({"GUL_SESSION_AUTH": "1", "GUL_IID": "player1",
                                   "GUL_NAME": "Player1", "GUL_OP_CTX_OPS": "checkVersion"})
        status, raw = remoting_call(ops_server, "checkVersion")
        self.assertEqual(status, 401)
        self.assertEqual(json.loads(raw.decode("utf-8")), {"error": "unauthorized"})
        for leaked in (b"devuser", b"Player1", b"player1"):
            self.assertNotIn(leaked, raw)
        for op in ("getConfig", "doHandshake"):
            status, raw = remoting_call(ops_server, op)
            self.assertEqual(status, 200, op)
            self.assertTrue(raw.startswith(b"hxr"), op)
            for leaked in (b"devuser", b"Player1", b"player1", b"pgsToken"):
                self.assertNotIn(leaked, raw, (op, leaked))
        op_iid, op_token, _payload = auth_check_session(ops_server)
        status, raw = remoting_call(ops_server, "checkVersion", token=op_token)
        self.assertEqual(status, 200)
        self.assertIn(op_iid.encode("utf-8"), raw)
        self.assertIn(b"pgsToken", raw)

        ctx_server = self._server({"GUL_SESSION_AUTH": "1", "GUL_IID": "player1",
                                   "GUL_NAME": "Player1", "GUL_CTX_INTO_CONFIG": "1"})
        status, raw = remoting_call(ctx_server, "doHandshake")
        self.assertEqual(status, 401)
        self.assertEqual(json.loads(raw.decode("utf-8")), {"error": "unauthorized"})
        for leaked in (b"devuser", b"Player1", b"player1"):
            self.assertNotIn(leaked, raw)
        ctx_iid, ctx_token, _payload = auth_check_session(ctx_server)
        status, raw = remoting_call(ctx_server, "doHandshake", token=ctx_token)
        self.assertEqual(status, 200)
        self.assertIn(ctx_iid.encode("utf-8"), raw)
        self.assertIn(b"pgsToken", raw)

    def test_reserved_prefixes_require_bearer_before_public_suffixes(self):
        server = self._server({"GUL_SESSION_AUTH": "1"})
        paths = (
            "/accounts/stream/profile",
            "/moderation/stream/profile",
            "/accounts/channels/local/mods",
            "/accounts/channels/local/poll",
            "/moderation/games/streamline/active_user",
            "/sessions/stream/profile",
        )
        for path in paths:
            status, payload = http_json(server, "GET", path)
            self.assertEqual((status, payload), (401, {"error": "unauthorized"}), path)
            status, payload = http_json(server, "POST", path, body={})
            self.assertEqual((status, payload), (401, {"error": "unauthorized"}), path)
        unsigned = "x." + base64.urlsafe_b64encode(b'{"user":"player1"}').decode("ascii") + ".z"
        status, payload = http_json(server, "GET", "/accounts/stream/profile", token=unsigned)
        self.assertEqual((status, payload), (401, {"error": "unauthorized"}))
        _iid, token, _payload = auth_check_session(server)
        for path in paths:
            status, payload = http_json(server, "GET", path, token=token)
            self.assertEqual((status, payload), (404, {"error": "not found"}), path)
        off_server = self._server()
        for path in paths:
            status, payload = http_json(off_server, "GET", path)
            self.assertEqual((status, payload), (404, {"error": "session auth disabled"}), path)

    def test_unsupported_delete_and_patch_are_refused(self):
        off_server = self._server()
        status, payload = http_json(off_server, "DELETE", "/user")
        self.assertIn(status, (405, 501))
        if status == 405:
            self.assertEqual(payload, {"error": "method not allowed"})
        status, payload = http_json(off_server, "PATCH", "/nope")
        self.assertIn(status, (405, 501))
        if status == 405:
            self.assertEqual(payload, {"error": "method not allowed"})
        status, payload = http_json(off_server, "DELETE", "/accounts/profile")
        self.assertEqual((status, payload), (404, {"error": "session auth disabled"}))

        server = self._server({"GUL_SESSION_AUTH": "1"})
        _iid, token, _payload = auth_check_session(server)
        status, payload = http_json(server, "PATCH", "/user", token=token)
        self.assertEqual((status, payload), (405, {"error": "method not allowed"}))
        status, payload = http_json(server, "DELETE", "/nope", token=token)
        self.assertEqual((status, payload), (405, {"error": "method not allowed"}))
        status, payload = http_json(server, "PATCH", "/parties")
        self.assertEqual((status, payload), (401, {"error": "unauthorized"}))
        status, payload = http_json(server, "PATCH", "/stream/profile")
        self.assertEqual((status, payload), (405, {"error": "method not allowed"}))
        status, payload = http_json(server, "POST", "/moderation/matches", body={},
                                    token=token)
        self.assertEqual(status, 201)
        match_id = payload["match"]["id"]
        status, payload = http_json(server, "DELETE", "/moderation/matches/%s" % match_id,
                                    token=token)
        self.assertEqual(status, 200)
        self.assertEqual(payload, {"ok": True, "closed": match_id})
        status, payload = http_json(server, "GET", "/moderation/matches/%s" % match_id,
                                    token=token)
        self.assertEqual((status, payload), (404, {"error": "unknown match"}))

    def test_mixed_public_paths_do_not_bypass_auth_gate(self):
        server = self._server({"GUL_SESSION_AUTH": "1", "GUL_STREAM_CHANNEL": "chan"})
        status, payload = http_json(server, "POST", "/polls/create")
        self.assertEqual((status, payload), (401, {"error": "unauthorized"}))
        for method, path in (("GET", "/channels/local/mods/polls/create"),
                             ("POST", "/channels/local/mods/polls/create"),
                             ("GET", "/channels/local/poll/polls/create")):
            status, payload = http_json(server, method, path)
            self.assertEqual((status, payload), (401, {"error": "unauthorized"}),
                             (method, path))
        for path in ("/channels/local/mods/remoting/appserver/postTrackingInfo",
                     "/channels/local/mods/remoting/appserver/clientHeartbeat"):
            status, raw = raw_request(
                server, "POST", path, data=b"__x=nah",
                headers={"Content-Type": "application/x-www-form-urlencoded"})
            self.assertEqual(status, 401, path)
            self.assertEqual(json.loads(raw.decode("utf-8")), {"error": "unauthorized"})
        status, _payload = http_json(server, "GET", "/channels/chan/poll")
        self.assertEqual(status, 200)
        with open(server._log_path, "r", encoding="utf-8", errors="replace") as handle:
            log_text = handle.read()
        self.assertNotIn("(polls/create ->", log_text)
        for path in ("/stream/profile", "/channels/local/mods",
                     "/channels/local/mods/current", "/channels/local/poll",
                     "/games/streamline/active_user"):
            status, payload = http_json(server, "GET", path)
            self.assertEqual(status, 200, path)
        for op in ("doHandshake", "checkVersion", "getOpenServer"):
            status, raw = remoting_call(server, op)
            self.assertEqual(status, 200, op)
            self.assertTrue(raw.startswith(b"hxr"), op)

    def test_reserved_issuance_paths_require_bearer_without_minting(self):
        server = self._server({"GUL_SESSION_AUTH": "1"})
        paths = (
            "/accounts/startSession",
            "/accounts/startSessionForFakePlayerID",
            "/sessions/startSession",
            "/moderation/startSession",
            "/accounts/auth/check",
            "/sessions/auth/check",
            "/moderation/auth/check",
            "/channels/local/mods/startSession",
            "/channels/local/mods/auth/check",
        )
        for path in paths:
            status, payload = http_json(server, "GET", path)
            self.assertEqual((status, payload), (401, {"error": "unauthorized"}), path)
        with open(server._log_path, "r", encoding="utf-8", errors="replace") as handle:
            log_text = handle.read()
        self.assertNotIn("IDENTITY ", log_text)
        self.assertNotIn("(auth/check ->", log_text)
        status, payload = http_json(server, "GET", "/auth/check")
        self.assertEqual(status, 200)
        self.assertEqual(payload["playerIID"], "player1")
        self.assertEqual(payload["displayName"], "Player1")
        claims = accounts.SessionAuthority(
            secret=accounts.DEFAULT_SESSION_SECRET).verify(payload["pgsToken"])
        self.assertEqual(claims["user"], "player1")

    def test_invalid_session_secret_returns_clean_json_error(self):
        for secret in ("x" * 257, "leak-me\nsecret"):
            with self.subTest(length=len(secret)):
                server = self._server({"GUL_SESSION_AUTH": "1",
                                       "GUL_SESSION_SECRET": secret})
                status, payload = http_json(server, "GET", "/auth/check")
                self.assertEqual(status, 500)
                self.assertIsInstance(payload, dict)
                self.assertTrue(payload.get("error", "").startswith("accounts: "), payload)
                self.assertNotIn(secret, payload["error"])
                self.assertNotIn("leak-me", payload["error"])
                status, payload = http_json(server, "GET", "/stream/profile")
                self.assertEqual(status, 200)
                with open(server._log_path, "r", encoding="utf-8",
                          errors="replace") as handle:
                    log_text = handle.read()
                self.assertNotIn(secret, log_text)
                self.assertNotIn("leak-me", log_text)
                self.assertIn("accounts refused", log_text)

    def test_deep_json_bearer_token_returns_401_json(self):
        server = self._server({"GUL_SESSION_AUTH": "1"})
        header = _b64(json.dumps({"alg": "HS256", "typ": "JWT"},
                                 separators=(",", ":"), sort_keys=True).encode("utf-8"))
        deep_payload = _b64((b"[" * 1000) + (b"]" * 1000))
        token = "%s.%s.%s" % (header, deep_payload, _b64(b"\x00" * 32))
        self.assertLessEqual(len(token), accounts.MAX_TOKEN_LEN)
        status, payload = http_json(server, "GET", "/accounts/profile", token=token)
        self.assertEqual((status, payload), (401, {"error": "unauthorized"}))

    def test_tampered_expired_wrong_secret_and_revoked_tokens_rejected(self):
        server = self._server({"GUL_SESSION_AUTH": "1"})
        iid, token, _payload = auth_check_session(server)
        header_b64, payload_b64, sig_b64 = token.split(".")
        payload = json.loads(base64.urlsafe_b64decode(payload_b64))
        payload["user"] = "player2"
        bad_payload = "%s.%s.%s" % (
            header_b64,
            base64.urlsafe_b64encode(json.dumps(payload, separators=(",", ":"),
                                                sort_keys=True).encode("utf-8")).decode("ascii"),
            sig_b64)
        for bad in (bad_payload, token[:-1] + ("A" if token[-1] != "A" else "B")):
            status, reply = http_json(server, "GET", "/accounts/profile", token=bad)
            self.assertEqual((status, reply), (401, {"error": "unauthorized"}))

        expired = accounts.SessionAuthority(secret=accounts.DEFAULT_SESSION_SECRET,
                                            clock=lambda: 1000).issue("player1")
        status, reply = http_json(server, "GET", "/accounts/profile", token=expired)
        self.assertEqual((status, reply), (401, {"error": "unauthorized"}))
        wrong_secret = accounts.SessionAuthority(secret="other-secret").issue("player1")
        status, reply = http_json(server, "GET", "/accounts/profile", token=wrong_secret)
        self.assertEqual((status, reply), (401, {"error": "unauthorized"}))

        secret_server = self._server({"GUL_SESSION_AUTH": "1",
                                      "GUL_SESSION_SECRET": "server-secret"})
        status, reply = http_json(secret_server, "GET", "/accounts/profile", token=token)
        self.assertEqual((status, reply), (401, {"error": "unauthorized"}))
        secret_iid, secret_token, _payload = auth_check_session(secret_server)
        claims = accounts.SessionAuthority(secret="server-secret").verify(secret_token)
        self.assertEqual(claims["user"], secret_iid)
        with self.assertRaises(accounts.TokenError):
            accounts.SessionAuthority(secret=accounts.DEFAULT_SESSION_SECRET).verify(secret_token)
        status, payload = http_json(secret_server, "GET", "/accounts/profile", token=secret_token)
        self.assertEqual((status, payload["profile"]["player_iid"]), (200, secret_iid))

        revoke_server = self._server({"GUL_SESSION_AUTH": "1"})
        first_id, first_token, _payload = auth_check_session(revoke_server)
        second_id, second_token, _payload = auth_check_session(revoke_server)
        status, payload = http_json(revoke_server, "POST", "/sessions/revoke",
                                    body={}, token=first_token)
        self.assertEqual(status, 200)
        self.assertEqual(payload, {"ok": True, "revoked": True, "user": first_id})
        status, payload = http_json(revoke_server, "GET", "/accounts/profile", token=first_token)
        self.assertEqual((status, payload), (401, {"error": "unauthorized"}))
        status, _payload = http_json(revoke_server, "GET", "/parties", token=second_token)
        self.assertEqual(status, 200)
        status, payload = http_json(revoke_server, "POST", "/sessions/revoke",
                                    token=second_token)
        self.assertEqual(status, 200)
        self.assertEqual(payload, {"ok": True, "revoked": True, "user": second_id})
        status, payload = http_json(revoke_server, "GET", "/accounts/profile", token=second_token)
        self.assertEqual((status, payload), (401, {"error": "unauthorized"}))

    def test_auth_mode_public_routes_auth_check_and_redacted_logs(self):
        server = self._server({"GUL_SESSION_AUTH": "1"})
        status, payload = http_json(server, "GET", "/stream/profile")
        self.assertEqual(status, 200)
        self.assertEqual(payload["mode"], "tag")
        for path in ("/channels/local/mods", "/channels/local/mods/current",
                     "/channels/local/poll", "/games/streamline/active_user"):
            status, payload = http_json(server, "GET", path)
            self.assertEqual(status, 200, path)
        status, payload = http_json(server, "POST", "/audience/override", body={
            "channel": "local", "mod": "game_mod_pleb", "poll_id": "",
            "started_at": 1000.0, "ends_at": 1000.0 + 15.0})
        self.assertEqual(status, 200, payload)
        status, payload = http_json(server, "POST", "/audience/override/clear",
                                    body={"channel": "local"})
        self.assertEqual(status, 200, payload)
        for op in ("doHandshake", "checkVersion", "getOpenServer"):
            status, raw = remoting_call(server, op)
            self.assertEqual(status, 200, op)
            self.assertTrue(raw.startswith(b"hxr"), op)
            for leaked in (b"devuser", b"Player1", b"player1", b"pgsToken"):
                self.assertNotIn(leaked, raw, (op, leaked))
        status, payload = http_json(server, "GET", "/channels")
        self.assertEqual((status, payload), (401, {"error": "unauthorized"}))
        status, payload = http_json(server, "GET", "/accounts/profile")
        self.assertEqual((status, payload), (401, {"error": "unauthorized"}))
        for method, path in (("PATCH", "/accounts/profile"),
                             ("DELETE", "/moderation/matches/m1"),
                             ("PATCH", "/moderation/bans"),
                             ("PUT", "/accounts/matches")):
            status, payload = http_json(server, method, path)
            self.assertEqual((status, payload), (401, {"error": "unauthorized"}), path)

        first_id, first_token, _payload = auth_check_session(server)
        second_id, second_token, _payload = auth_check_session(server)
        self.assertNotEqual(first_id, second_id)
        authority = accounts.SessionAuthority(secret=accounts.DEFAULT_SESSION_SECRET)
        self.assertEqual(authority.verify(first_token)["user"], first_id)
        self.assertEqual(authority.verify(second_token)["user"], second_id)

        log_server = self._server({"GUL_SESSION_AUTH": "1"})
        _log_id, log_token, _payload = auth_check_session(log_server)
        status, _payload = http_json(log_server, "GET", "/accounts/profile", token=log_token)
        self.assertEqual(status, 200)
        status = _mix_case_header(log_server, "/accounts/profile", "aUtHoRiZaTiOn",
                                  "Bearer " + log_token)
        self.assertEqual(status, 200)
        with open(log_server._log_path, "r", encoding="utf-8", errors="replace") as handle:
            log_text = handle.read()
        self.assertNotIn(log_token, log_text)
        self.assertNotIn("Bearer " + log_token, log_text)
        self.assertIn("H Authorization: <redacted>", log_text)


class MockAccountRoutesTest(unittest.TestCase):
    def _server(self, extra_env=None):
        server = base.MockStartSessionServer(extra_env or {})
        self.addCleanup(server.close)
        return server

    def _tmpdir(self):
        directory = tempfile.TemporaryDirectory(prefix="accounts_routes_")
        self.addCleanup(directory.cleanup)
        return directory.name

    def test_profile_read_update_and_own_only(self):
        server = self._server({"GUL_SESSION_AUTH": "1"})
        first_id, first_token, _payload = auth_check_session(server)
        second_id, second_token, _payload = auth_check_session(server)
        self.assertNotEqual(first_id, second_id)

        status, payload = http_json(server, "GET", "/accounts/profile", token=first_token)
        self.assertEqual(status, 200)
        profile = payload["profile"]
        self.assertEqual(set(profile), PROFILE_KEYS)
        self.assertEqual(profile["player_iid"], first_id)
        self.assertEqual(profile["display_name"], "Player1")
        self.assertEqual((profile["level"], profile["xp"], profile["xp_total"]), (1, 0, 0))
        self.assertEqual(profile["xp_for_next_level"], 100)
        self.assertEqual((profile["matches_played"], profile["wins"]), (0, 0))

        status, payload = http_json(server, "POST", "/accounts/profile",
                                    body={"displayName": " Alice "}, token=first_token)
        self.assertEqual(status, 200)
        self.assertEqual(payload["ok"], True)
        self.assertEqual(payload["profile"]["display_name"], "Alice")
        status, payload = http_json(server, "GET", "/accounts/profile", token=first_token)
        self.assertEqual(payload["profile"]["display_name"], "Alice")

        status, payload = http_json(server, "GET", "/accounts/profile", token=second_token)
        self.assertEqual(status, 200)
        self.assertEqual(payload["profile"]["display_name"], "Player2")
        self.assertNotEqual(payload["profile"]["display_name"], "Alice")

        bad_bodies = [
            {"displayName": "Bob", "playerIID": second_id},
            {"playerIID": second_id},
            {"displayName": "   "},
            {"displayName": "x" * 33},
            {"displayName": "bad\nname"},
            {"displayName": 123},
            {},
        ]
        for body in bad_bodies:
            status, payload = http_json(server, "POST", "/accounts/profile", body=body,
                                        token=first_token)
            self.assertEqual(status, 400, body)
            self.assertIn("error", payload)
        status, payload = http_json(server, "GET", "/accounts/profile", token=first_token)
        self.assertEqual(payload["profile"]["display_name"], "Alice")

        status, payload = http_json(server, "GET", "/accounts/profile")
        self.assertEqual((status, payload), (401, {"error": "unauthorized"}))
        off_server = self._server()
        status, payload = http_json(off_server, "GET", "/accounts/profile")
        self.assertEqual((status, payload), (404, {"error": "session auth disabled"}))

    def test_match_recording_history_and_persistence_across_restart(self):
        directory = self._tmpdir()
        store_path = os.path.join(directory, "store.json")
        server = self._server({"GUL_SESSION_AUTH": "1", "GUL_ACCOUNT_STORE": store_path})
        first_id, first_token, _payload = auth_check_session(server)
        second_id, second_token, _payload = auth_check_session(server)
        status, payload = http_json(server, "POST", "/accounts/profile",
                                    body={"displayName": "Alice"}, token=first_token)
        self.assertEqual(status, 200)

        status, payload = http_json(server, "POST", "/accounts/matches",
                                    body={"mode": "tag", "result": "win", "score": 5},
                                    token=first_token)
        self.assertEqual(status, 200)
        self.assertEqual(payload["ok"], True)
        match = payload["match"]
        self.assertEqual(set(match), MATCH_KEYS)
        self.assertEqual((match["id"], match["mode"], match["result"], match["score"]),
                         ("m1", "tag", "win", 5))
        self.assertEqual(match["xp_awarded"], 100)
        self.assertEqual((match["level"], match["xp"], match["xp_total"],
                          match["xp_for_next_level"]), (2, 0, 100, 100))
        profile = payload["profile"]
        self.assertEqual((profile["level"], profile["xp"], profile["xp_total"]), (2, 0, 100))
        self.assertEqual((profile["matches_played"], profile["wins"]), (1, 1))

        status, payload = http_json(server, "POST", "/accounts/matches",
                                    body={"mode": "tag", "result": "loss", "score": 0},
                                    token=first_token)
        self.assertEqual(status, 200)
        self.assertEqual((payload["match"]["id"], payload["match"]["xp_awarded"]),
                         ("m2", 25))
        self.assertEqual((payload["profile"]["level"], payload["profile"]["xp"],
                          payload["profile"]["xp_total"]), (2, 25, 125))
        self.assertEqual((payload["profile"]["matches_played"], payload["profile"]["wins"]),
                         (2, 1))

        status, payload = http_json(server, "GET", "/accounts/matches?limit=1",
                                    token=first_token)
        self.assertEqual(status, 200)
        self.assertEqual([item["id"] for item in payload["matches"]], ["m2"])
        self.assertEqual((payload["count"], payload["limit"], payload["history_limit"]),
                         (1, 1, 50))
        status, payload = http_json(server, "GET", "/accounts/matches", token=first_token)
        self.assertEqual(status, 200)
        self.assertEqual([item["id"] for item in payload["matches"]], ["m2", "m1"])
        self.assertEqual((payload["count"], payload["limit"], payload["history_limit"]),
                         (2, 20, 50))

        bad_bodies = [
            {"mode": "BAD MODE", "result": "win", "score": 1},
            {"mode": "", "result": "win", "score": 1},
            {"mode": "x" * 33, "result": "win", "score": 1},
            {"mode": "tag", "result": "draw", "score": 1},
            {"mode": "tag", "result": "win", "score": -1},
            {"mode": "tag", "result": "win", "score": 1000001},
            {"mode": "tag", "result": "win", "score": "5"},
            {"mode": "tag", "result": "win", "score": True},
            {"mode": "tag", "result": "win", "score": 1, "xp": 9999},
            {"mode": "tag", "result": "win"},
        ]
        for body in bad_bodies:
            status, payload = http_json(server, "POST", "/accounts/matches", body=body,
                                        token=first_token)
            self.assertEqual(status, 400, body)
            self.assertIn("error", payload)
        for query in ("?limit=0", "?limit=51", "?limit=abc", "?limit=1&limit=2", "?limit="):
            status, payload = http_json(server, "GET", "/accounts/matches" + query,
                                        token=first_token)
            self.assertEqual(status, 400, query)

        for index in range(55):
            status, payload = http_json(server, "POST", "/accounts/matches",
                                        body={"mode": "tag", "result": "win",
                                              "score": index}, token=second_token)
            self.assertEqual(status, 200, index)
        status, payload = http_json(server, "GET", "/accounts/matches?limit=50",
                                    token=second_token)
        self.assertEqual(status, 200)
        self.assertEqual(payload["count"], 50)
        ids = [item["id"] for item in payload["matches"]]
        self.assertEqual((ids[0], ids[-1]), ("m55", "m6"))
        status, payload = http_json(server, "GET", "/accounts/profile", token=second_token)
        self.assertEqual((payload["profile"]["matches_played"],
                          payload["profile"]["wins"]), (55, 55))

        server.close()
        with open(store_path, "r", encoding="utf-8") as handle:
            document = json.load(handle)
        self.assertEqual(document["schema_version"], 1)
        self.assertIn(first_id, document["profiles"])

        restarted = self._server({"GUL_SESSION_AUTH": "1", "GUL_ACCOUNT_STORE": store_path})
        restarted_id, restarted_token, _payload = auth_check_session(restarted)
        self.assertEqual(restarted_id, first_id)
        status, payload = http_json(restarted, "GET", "/accounts/profile",
                                    token=restarted_token)
        self.assertEqual(status, 200)
        profile = payload["profile"]
        self.assertEqual(profile["display_name"], "Alice")
        self.assertEqual((profile["level"], profile["xp"], profile["xp_total"]), (2, 25, 125))
        self.assertEqual((profile["matches_played"], profile["wins"]), (2, 1))
        status, payload = http_json(restarted, "GET", "/accounts/matches",
                                    token=restarted_token)
        self.assertEqual([item["id"] for item in payload["matches"]], ["m2", "m1"])

    def test_oversized_limit_digits_return_400(self):
        server = self._server({"GUL_SESSION_AUTH": "1"})
        _iid, token, _payload = auth_check_session(server)
        oversized = "9" * 5000
        for path in ("/accounts/matches", "/moderation/reports"):
            status, payload = http_json(server, "GET", path + "?limit=" + oversized,
                                        token=token)
            self.assertEqual(status, 400, path)
            self.assertEqual(payload, {"error": "invalid limit"})
        status, payload = http_json(server, "GET", "/accounts/matches?limit=1",
                                    token=token)
        self.assertEqual(status, 200)
        self.assertEqual(payload["limit"], 1)

    def test_deep_json_body_returns_400(self):
        server = self._server({"GUL_SESSION_AUTH": "1"})
        _iid, token, _payload = auth_check_session(server)
        deep_body = (b"[" * 1000) + (b"]" * 1000)
        for path in ("/accounts/profile", "/accounts/matches", "/moderation/matches"):
            status, payload = http_json(server, "POST", path, raw=deep_body, token=token)
            self.assertEqual(status, 400, path)
            self.assertIn(payload.get("error"),
                          ("invalid JSON body", "request body must be a JSON object"),
                          path)

    def test_corrupt_store_over_http_and_limit_responses(self):
        directory = self._tmpdir()
        corrupt_path = os.path.join(directory, "corrupt.json")
        original = b"{broken json"
        with open(corrupt_path, "wb") as handle:
            handle.write(original)
        server = self._server({"GUL_SESSION_AUTH": "1", "GUL_ACCOUNT_STORE": corrupt_path})
        _iid, token, _payload = auth_check_session(server)
        status, payload = http_json(server, "GET", "/accounts/profile", token=token)
        self.assertEqual(status, 200)
        self.assertEqual(payload["profile"]["player_iid"], "player1")
        with open(corrupt_path + ".corrupt", "rb") as handle:
            self.assertEqual(handle.read(), original)
        with open(server._log_path, "r", encoding="utf-8", errors="replace") as handle:
            log_text = handle.read()
        self.assertIn("account store recovered", log_text)

        blocked_dir = os.path.join(directory, "blocked")
        os.mkdir(blocked_dir)
        blocked_server = self._server({"GUL_SESSION_AUTH": "1",
                                       "GUL_ACCOUNT_STORE": blocked_dir})
        _blocked_id, blocked_token, _payload = auth_check_session(blocked_server)
        status, payload = http_json(blocked_server, "GET", "/accounts/profile",
                                    token=blocked_token)
        self.assertEqual(status, 503)
        self.assertIn("error", payload)
        status, _payload = http_json(blocked_server, "GET", "/stream/profile")
        self.assertEqual(status, 200)

        full_path = os.path.join(directory, "full.json")
        builder = accounts.AccountStore(path=full_path, max_profiles=accounts.MAX_PROFILES)
        for index in range(accounts.MAX_PROFILES):
            builder.get_profile("seed%03d" % index)
        full_server = self._server({"GUL_SESSION_AUTH": "1",
                                    "GUL_ACCOUNT_STORE": full_path})
        _full_id, full_token, _payload = auth_check_session(full_server)
        status, payload = http_json(full_server, "GET", "/accounts/profile",
                                    token=full_token)
        self.assertEqual(status, 409)
        self.assertEqual(payload, {"error": "profile limit reached"})
        with open(full_server._log_path, "r", encoding="utf-8", errors="replace") as handle:
            self.assertIn("account store limit", handle.read())
        status, _payload = http_json(full_server, "GET", "/stream/profile")
        self.assertEqual(status, 200)

        status, payload = http_json(server, "POST", "/accounts/matches",
                                    raw=b'{"mode":"tag","result":"win","score":1,"pad":"'
                                        + b"x" * 9000 + b'"}', token=token)
        self.assertEqual((status, payload), (413, {"error": "body too large"}))
        for raw in (b"{bad", b"[1, 2]"):
            status, payload = http_json(server, "POST", "/accounts/matches", raw=raw,
                                        token=token)
            self.assertEqual(status, 400, raw)
            self.assertIn("error", payload)
        for method, path in (("PUT", "/accounts/profile"),
                             ("DELETE", "/accounts/matches"),
                             ("PATCH", "/accounts/profile"),
                             ("PUT", "/accounts/matches")):
            status, payload = http_json(server, method, path, token=token)
            self.assertEqual(status, 405, path)
            self.assertEqual(payload, {"error": "method not allowed"})
        status, payload = http_json(server, "PATCH", "/accounts/profile")
        self.assertEqual((status, payload), (401, {"error": "unauthorized"}))
        status, payload = http_json(server, "GET", "/accounts/unknown", token=token)
        self.assertEqual((status, payload), (404, {"error": "not found"}))


class MockModerationTest(unittest.TestCase):
    def _server(self, extra_env=None):
        server = base.MockStartSessionServer(extra_env or {})
        self.addCleanup(server.close)
        return server

    def _tmpdir(self):
        directory = tempfile.TemporaryDirectory(prefix="accounts_moderation_mock_")
        self.addCleanup(directory.cleanup)
        return directory.name

    def _sessions(self, server, count):
        sessions = []
        for _ in range(count):
            iid, token, _payload = auth_check_session(server)
            sessions.append((iid, token))
        return sessions

    def test_host_creates_match_joins_and_capacity_enforced(self):
        server = self._server({"GUL_SESSION_AUTH": "1"})
        (host_id, host_token), (member_id, member_token), (other_id, other_token) = \
            self._sessions(server, 3)
        status, payload = http_json(server, "POST", "/moderation/matches", body={},
                                    token=host_token)
        self.assertEqual(status, 201)
        match = payload["match"]
        self.assertEqual(set(match), MATCH_VIEW_KEYS)
        self.assertEqual((match["id"], match["host"], match["capacity"]),
                         ("m1", host_id, 4))
        self.assertEqual((match["members"], match["member_count"], match["full"]),
                         ([host_id], 1, False))
        status, payload = http_json(server, "POST", "/moderation/matches/m1/join",
                                    body={}, token=member_token)
        self.assertEqual(status, 200)
        self.assertEqual(payload["match"]["members"], [host_id, member_id])
        self.assertEqual(payload["match"]["member_count"], 2)
        status, payload = http_json(server, "POST", "/moderation/matches/m1/join",
                                    token=member_token)
        self.assertEqual(status, 200)
        self.assertEqual(payload["match"]["member_count"], 2)
        status, payload = http_json(server, "GET", "/moderation/matches/m1",
                                    token=host_token)
        self.assertEqual(status, 200)
        self.assertEqual(payload["match"]["members"], [host_id, member_id])
        status, payload = http_json(server, "GET", "/moderation/matches/m1",
                                    token=member_token)
        self.assertEqual(status, 200)
        status, payload = http_json(server, "GET", "/moderation/matches/m1",
                                    token=other_token)
        self.assertEqual((status, payload), (403, {"error": "member only"}))

        for body in ({"capacity": 0}, {"capacity": 17}, {"capacity": True},
                     {"capacity": "4"}, {"capacity": None},
                     {"capacity": 1, "extra": 1}, {"foo": 1}):
            status, payload = http_json(server, "POST", "/moderation/matches",
                                        body=body, token=host_token)
            self.assertEqual(status, 400, body)
            self.assertIn("error", payload)
        status, payload = http_json(server, "POST", "/moderation/matches",
                                    body={"capacity": 1}, token=host_token)
        self.assertEqual(status, 201)
        single = payload["match"]
        self.assertEqual((single["capacity"], single["full"], single["member_count"]),
                         (1, True, 1))
        status, payload = http_json(server, "POST", "/moderation/matches/%s/join" % single["id"],
                                    body={}, token=member_token)
        self.assertEqual((status, payload), (409, {"error": "match full"}))
        for path in ("/moderation/matches/m99", "/moderation/matches/m99/join"):
            method = "GET" if path.endswith("m99") else "POST"
            status, payload = http_json(server, method, path, body={} if method == "POST" else None,
                                        token=host_token)
            self.assertEqual(status, 404, path)

    def test_kick_removes_member_only_host_can_kick(self):
        server = self._server({"GUL_SESSION_AUTH": "1"})
        (host_id, host_token), (member_id, member_token), (_other_id, other_token) = \
            self._sessions(server, 3)
        _status, payload = http_json(server, "POST", "/moderation/matches", body={},
                                     token=host_token)
        match_id = payload["match"]["id"]
        http_json(server, "POST", "/moderation/matches/%s/join" % match_id, body={},
                  token=member_token)

        status, payload = http_json(server, "POST",
                                    "/moderation/matches/%s/kick" % match_id,
                                    body={"player": host_id}, token=member_token)
        self.assertEqual((status, payload), (403, {"error": "host only"}))
        status, payload = http_json(server, "POST",
                                    "/moderation/matches/%s/kick" % match_id,
                                    body={"player": member_id}, token=other_token)
        self.assertEqual((status, payload), (403, {"error": "host only"}))
        for method, path, body in (
                ("DELETE", "/moderation/matches/%s" % match_id, None),
                ("POST", "/moderation/matches/%s/close" % match_id, {})):
            status, payload = http_json(server, method, path, body=body, token=member_token)
            self.assertEqual(status, 403, path)
            self.assertEqual(payload, {"error": "host only"})

        status, payload = http_json(server, "POST",
                                    "/moderation/matches/%s/kick" % match_id,
                                    body={"player": host_id}, token=host_token)
        self.assertEqual(status, 400)
        self.assertIn("error", payload)
        status, payload = http_json(server, "POST",
                                    "/moderation/matches/%s/kick" % match_id,
                                    body={"player": "nobody"}, token=host_token)
        self.assertEqual((status, payload), (404, {"error": "not a member"}))
        status, payload = http_json(server, "POST", "/moderation/matches/m99/kick",
                                    body={"player": member_id}, token=host_token)
        self.assertEqual((status, payload), (404, {"error": "unknown match"}))
        status, payload = http_json(server, "POST",
                                    "/moderation/matches/%s/kick" % match_id,
                                    body={}, token=host_token)
        self.assertEqual(status, 400)
        status, payload = http_json(server, "POST",
                                    "/moderation/matches/%s/kick" % match_id,
                                    body={"player": member_id, "extra": 1}, token=host_token)
        self.assertEqual(status, 400)

        status, payload = http_json(server, "POST",
                                    "/moderation/matches/%s/kick" % match_id,
                                    body={"player": member_id}, token=host_token)
        self.assertEqual(status, 200)
        self.assertEqual((payload["ok"], payload["kicked"]), (True, member_id))
        self.assertEqual(payload["match"]["members"], [host_id])
        status, payload = http_json(server, "POST",
                                    "/moderation/matches/%s/join" % match_id, body={},
                                    token=member_token)
        self.assertEqual(status, 200)
        self.assertEqual(payload["match"]["members"], [host_id, member_id])

        status, payload = http_json(server, "DELETE", "/moderation/matches/%s" % match_id,
                                    token=host_token)
        self.assertEqual(status, 200)
        self.assertEqual(payload, {"ok": True, "closed": match_id})
        status, payload = http_json(server, "GET", "/moderation/matches/%s" % match_id,
                                    token=host_token)
        self.assertEqual((status, payload), (404, {"error": "unknown match"}))
        status, payload = http_json(server, "POST", "/moderation/matches/m99/close",
                                    body={}, token=host_token)
        self.assertEqual((status, payload), (404, {"error": "unknown match"}))

        status, payload = http_json(server, "POST", "/moderation/matches", body={},
                                    token=host_token)
        second_id = payload["match"]["id"]
        status, payload = http_json(server, "POST",
                                    "/moderation/matches/%s/close" % second_id,
                                    body={"extra": 1}, token=host_token)
        self.assertEqual(status, 400)
        status, payload = http_json(server, "POST",
                                    "/moderation/matches/%s/close" % second_id,
                                    body={}, token=host_token)
        self.assertEqual(status, 200)
        self.assertEqual(payload, {"ok": True, "closed": second_id})

    def test_ban_persists_blocks_join_and_is_host_scoped(self):
        directory = self._tmpdir()
        store_path = os.path.join(directory, "store.json")
        env = {"GUL_SESSION_AUTH": "1", "GUL_ACCOUNT_STORE": store_path}
        server = self._server(env)
        (host_id, host_token), (member_id, member_token), (other_id, other_token) = \
            self._sessions(server, 3)
        _status, payload = http_json(server, "POST", "/moderation/matches", body={},
                                     token=host_token)
        match_id = payload["match"]["id"]
        http_json(server, "POST", "/moderation/matches/%s/join" % match_id, body={},
                  token=member_token)
        status, payload = http_json(
            server, "POST", "/moderation/matches/%s/ban" % match_id,
            body={"player": member_id, "reason": "spam"}, token=host_token)
        self.assertEqual(status, 200)
        self.assertEqual(payload["ok"], True)
        self.assertEqual(payload["banned"], member_id)
        self.assertEqual(set(payload["ban"]), BAN_KEYS)
        self.assertEqual((payload["ban"]["host"], payload["ban"]["player"],
                          payload["ban"]["reason"]), (host_id, member_id, "spam"))
        self.assertEqual(payload["match"]["members"], [host_id])
        status, payload = http_json(server, "POST",
                                    "/moderation/matches/%s/join" % match_id, body={},
                                    token=member_token)
        self.assertEqual((status, payload), (403, {"error": "banned"}))

        status, payload = http_json(server, "POST",
                                    "/moderation/matches/%s/ban" % match_id,
                                    body={"player": host_id}, token=host_token)
        self.assertEqual(status, 400)
        status, payload = http_json(server, "POST",
                                    "/moderation/matches/%s/ban" % match_id,
                                    body={"player": other_id}, token=host_token)
        self.assertEqual(status, 200)
        self.assertEqual(payload["ban"]["reason"], "")
        status, payload = http_json(server, "POST",
                                    "/moderation/matches/%s/ban" % match_id,
                                    body={"player": other_id, "reason": "   "}, token=host_token)
        self.assertEqual(status, 200)
        self.assertEqual(payload["ban"]["reason"], "")
        for bad_reason in ("x" * 201, "bad\nreason", "bad\x00reason", None, 5, []):
            status, payload = http_json(server, "POST",
                                        "/moderation/matches/%s/ban" % match_id,
                                        body={"player": member_id, "reason": bad_reason},
                                        token=host_token)
            self.assertEqual(status, 400, repr(bad_reason))
        status, payload = http_json(server, "POST",
                                    "/moderation/matches/%s/ban" % match_id,
                                    body={}, token=host_token)
        self.assertEqual(status, 400)

        status, payload = http_json(server, "POST", "/moderation/matches", body={},
                                    token=other_token)
        other_match = payload["match"]["id"]
        status, payload = http_json(server, "POST",
                                    "/moderation/matches/%s/join" % other_match, body={},
                                    token=member_token)
        self.assertEqual(status, 200)
        self.assertEqual(payload["match"]["members"], [other_id, member_id])

        server.close()
        restarted = self._server(env)
        (r_host_id, r_host_token), (r_member_id, r_member_token), (r_other_id, r_other_token) = \
            self._sessions(restarted, 3)
        self.assertEqual((r_host_id, r_member_id, r_other_id),
                         (host_id, member_id, other_id))
        status, payload = http_json(restarted, "GET", "/moderation/bans",
                                    token=r_host_token)
        self.assertEqual(status, 200)
        self.assertEqual(payload["limit"], 128)
        rows = payload["bans"]
        self.assertTrue(rows)
        self.assertTrue(all(row["host"] == r_host_id for row in rows))
        self.assertEqual({(row["player"], row["reason"]) for row in rows},
                         {(r_member_id, "spam"), (r_other_id, "")})
        _status, payload = http_json(restarted, "POST", "/moderation/matches", body={},
                                     token=r_host_token)
        restarted_match = payload["match"]["id"]
        status, payload = http_json(restarted, "POST",
                                    "/moderation/matches/%s/join" % restarted_match,
                                    body={}, token=r_member_token)
        self.assertEqual((status, payload), (403, {"error": "banned"}))
        status, payload = http_json(restarted, "GET", "/moderation/bans",
                                    token=r_other_token)
        self.assertEqual(status, 200)
        self.assertEqual(payload, {"bans": [], "limit": 128})
        _status, payload = http_json(restarted, "POST", "/moderation/matches", body={},
                                     token=r_other_token)
        second_match = payload["match"]["id"]
        status, payload = http_json(restarted, "POST",
                                    "/moderation/matches/%s/join" % second_match,
                                    body={}, token=r_member_token)
        self.assertEqual(status, 200)
        self.assertEqual(payload["match"]["members"], [r_other_id, r_member_id])

    def test_reports_are_queued_and_only_host_lists_them(self):
        server = self._server({"GUL_SESSION_AUTH": "1"})
        (host_id, host_token), (member_id, member_token), (other_id, other_token) = \
            self._sessions(server, 3)
        _status, payload = http_json(server, "POST", "/moderation/matches", body={},
                                     token=host_token)
        match_id = payload["match"]["id"]
        http_json(server, "POST", "/moderation/matches/%s/join" % match_id, body={},
                  token=member_token)
        status, payload = http_json(
            server, "POST", "/moderation/matches/%s/report" % match_id,
            body={"target": host_id, "reason": "cheating"}, token=member_token)
        self.assertEqual(status, 200)
        self.assertEqual(payload["ok"], True)
        first = payload["report"]
        self.assertEqual(set(first), REPORT_KEYS)
        self.assertEqual((first["id"], first["host"], first["room"], first["reporter"],
                          first["target"], first["reason"], first["status"]),
                         ("rp1", host_id, match_id, member_id, host_id, "cheating", "open"))
        status, payload = http_json(
            server, "POST", "/moderation/matches/%s/report" % match_id,
            body={"target": member_id, "reason": "teamkill"}, token=host_token)
        self.assertEqual(status, 200)
        second = payload["report"]
        self.assertEqual((second["id"], second["reporter"], second["target"]),
                         ("rp2", host_id, member_id))

        status, payload = http_json(server, "GET", "/moderation/reports", token=host_token)
        self.assertEqual(status, 200)
        self.assertEqual([item["id"] for item in payload["reports"]], ["rp2", "rp1"])
        self.assertEqual((payload["count"], payload["limit"]), (2, 128))
        self.assertTrue(all(item["host"] == host_id for item in payload["reports"]))
        status, payload = http_json(server, "GET", "/moderation/reports?limit=1",
                                    token=host_token)
        self.assertEqual(status, 200)
        self.assertEqual([item["id"] for item in payload["reports"]], ["rp2"])
        self.assertEqual((payload["count"], payload["limit"]), (1, 1))
        for query in ("?limit=0", "?limit=129", "?limit=abc", "?limit=1&limit=2"):
            status, payload = http_json(server, "GET", "/moderation/reports" + query,
                                        token=host_token)
            self.assertEqual(status, 400, query)
        for token in (member_token, other_token):
            status, payload = http_json(server, "GET", "/moderation/reports", token=token)
            self.assertEqual(status, 200)
            self.assertEqual(payload, {"reports": [], "count": 0, "limit": 128})

        _status, payload = http_json(server, "POST", "/moderation/matches", body={},
                                     token=other_token)
        other_match = payload["match"]["id"]
        http_json(server, "POST", "/moderation/matches/%s/join" % other_match, body={},
                  token=member_token)
        status, payload = http_json(
            server, "POST", "/moderation/matches/%s/report" % other_match,
            body={"target": other_id, "reason": "afk"}, token=member_token)
        self.assertEqual(status, 200)
        third = payload["report"]
        self.assertEqual((third["host"], third["room"], third["id"]),
                         (other_id, other_match, "rp3"))
        status, payload = http_json(server, "GET", "/moderation/reports", token=other_token)
        self.assertEqual([item["id"] for item in payload["reports"]], ["rp3"])
        self.assertEqual(payload["count"], 1)
        status, payload = http_json(server, "GET", "/moderation/reports", token=member_token)
        self.assertEqual(payload["reports"], [])

        status, payload = http_json(
            server, "POST", "/moderation/matches/%s/report" % match_id,
            body={"target": host_id, "reason": "self"}, token=host_token)
        self.assertEqual(status, 400)
        status, payload = http_json(
            server, "POST", "/moderation/matches/%s/report" % match_id,
            body={"target": host_id, "reason": "outsider"}, token=other_token)
        self.assertEqual((status, payload), (403, {"error": "member only"}))
        status, payload = http_json(
            server, "POST", "/moderation/matches/%s/report" % match_id,
            body={"target": "nobody", "reason": "missing"}, token=member_token)
        self.assertEqual((status, payload), (404, {"error": "not a member"}))
        for body in ({"target": host_id, "reason": ""},
                     {"target": host_id, "reason": "   "},
                     {"target": host_id, "reason": "x" * 201},
                     {"target": host_id},
                     {"target": host_id, "reason": "ok", "extra": 1},
                     {"target": host_id, "reason": None},
                     {"target": host_id, "reason": 5}):
            status, payload = http_json(
                server, "POST", "/moderation/matches/%s/report" % match_id,
                body=body, token=member_token)
            self.assertEqual(status, 400, body)
        status, payload = http_json(server, "GET", "/moderation/reports", token=host_token)
        self.assertEqual([item["id"] for item in payload["reports"]], ["rp2", "rp1"])

    def test_accounts_runtime_publishes_store_and_moderation_atomically(self):
        import mock_appserver as mock
        created = threading.Event()
        release = threading.Event()
        real_moderation = accounts.ModerationService

        class SlowModeration(real_moderation):
            def __init__(self, *args, **kwargs):
                created.set()
                release.wait(5.0)
                real_moderation.__init__(self, *args, **kwargs)

        saved_state = mock._accounts_state
        saved_store = os.environ.get("GUL_ACCOUNT_STORE")
        mock._accounts_state = None
        os.environ.pop("GUL_ACCOUNT_STORE", None)
        accounts.ModerationService = SlowModeration
        try:
            results = {}

            def first():
                results["first"] = mock._accounts_runtime()

            worker = threading.Thread(target=first)
            worker.start()
            self.assertTrue(created.wait(5.0), "moderation construction did not start")

            def second():
                results["second"] = mock._accounts_runtime()

            reader = threading.Thread(target=second)
            reader.start()
            reader.join(0.2)
            self.assertTrue(reader.is_alive(),
                            "reader observed the runtime before moderation was published")
            release.set()
            worker.join(5.0)
            reader.join(5.0)
            self.assertFalse(worker.is_alive())
            self.assertFalse(reader.is_alive())
            self.assertIsNotNone(results["first"]["store"])
            self.assertIsNotNone(results["first"]["moderation"])
            self.assertIs(results["first"]["store"], results["second"]["store"])
            self.assertIs(results["first"]["moderation"], results["second"]["moderation"])
        finally:
            release.set()
            accounts.ModerationService = real_moderation
            mock._accounts_state = saved_state
            if saved_store is None:
                os.environ.pop("GUL_ACCOUNT_STORE", None)
            else:
                os.environ["GUL_ACCOUNT_STORE"] = saved_store

    def test_moderation_disabled_bad_json_methods_and_unauthorized(self):
        off_server = self._server()
        for method, path in (("POST", "/moderation/matches"), ("GET", "/moderation/bans")):
            status, payload = http_json(off_server, method, path,
                                        body={} if method == "POST" else None)
            self.assertEqual((status, payload), (404, {"error": "session auth disabled"}))

        server = self._server({"GUL_SESSION_AUTH": "1"})
        for method, path in (("GET", "/moderation/bans"),
                             ("POST", "/moderation/matches"),
                             ("DELETE", "/moderation/matches/m1"),
                             ("PATCH", "/moderation/matches/m1"),
                             ("PUT", "/moderation/matches"),
                             ("POST", "/sessions/revoke"),
                             ("GET", "/sessions/revoke")):
            status, payload = http_json(server, method, path,
                                        body={} if method == "POST" else None)
            self.assertEqual((status, payload), (401, {"error": "unauthorized"}), path)

        _host_id, host_token, _payload = auth_check_session(server)
        for raw in (b"{bad", b"[1]"):
            status, payload = http_json(server, "POST", "/moderation/matches", raw=raw,
                                        token=host_token)
            self.assertEqual(status, 400, raw)
            self.assertIn("error", payload)
        status, payload = http_json(server, "POST", "/moderation/matches",
                                    raw=b'{"capacity":1,"pad":"' + b"x" * 9000 + b'"}',
                                    token=host_token)
        self.assertEqual((status, payload), (413, {"error": "body too large"}))
        for method, path, body in (
                ("PUT", "/moderation/matches", {}),
                ("PATCH", "/moderation/bans", None),
                ("POST", "/moderation/bans", {}),
                ("DELETE", "/moderation/reports", None),
                ("PUT", "/sessions/revoke", {}),
                ("PATCH", "/sessions/revoke", {})):
            status, payload = http_json(server, method, path, body=body, token=host_token)
            self.assertEqual(status, 405, path)
            self.assertEqual(payload, {"error": "method not allowed"})
        for raw in (b"{bad", b'{"extra": 1}'):
            status, payload = http_json(server, "POST", "/sessions/revoke", raw=raw,
                                        token=host_token)
            self.assertEqual(status, 400, raw)

        _status, payload = http_json(server, "POST", "/moderation/matches", body={},
                                     token=host_token)
        match_id = payload["match"]["id"]
        for method, path in (
                ("PATCH", "/moderation/matches/%s" % match_id),
                ("PUT", "/moderation/matches/%s/join" % match_id),
                ("DELETE", "/moderation/matches/%s/join" % match_id),
                ("GET", "/moderation/matches/%s/close" % match_id)):
            status, payload = http_json(server, method, path,
                                        body={} if method == "PUT" else None,
                                        token=host_token)
            self.assertEqual(status, 405, path)
            self.assertEqual(payload, {"error": "method not allowed"})
        for method in ("GET", "POST"):
            status, payload = http_json(server, method,
                                        "/moderation/matches/%s/bogus" % match_id,
                                        body={} if method == "POST" else None,
                                        token=host_token)
            self.assertEqual((status, payload), (404, {"error": "not found"}))
        for path in ("/moderation/nope", "/sessions/nope", "/accounts/nope"):
            status, payload = http_json(server, "GET", path, token=host_token)
            self.assertEqual((status, payload), (404, {"error": "not found"}), path)
        status, payload = http_json(server, "POST",
                                    "/moderation/matches/%s/join" % match_id,
                                    body={"extra": 1}, token=host_token)
        self.assertEqual(status, 400)
        status, payload = http_json(server, "GET", "/parties", token=host_token)
        self.assertEqual(status, 200)
        self.assertIn("id", payload)


class AccountStoreSqliteTest(unittest.TestCase):
    def _tmpdir(self):
        directory = tempfile.TemporaryDirectory(prefix="accounts_sqlite_")
        self.addCleanup(directory.cleanup)
        return directory.name

    def _open(self, path=None, backend="json", **kwargs):
        store = accounts.AccountStore(path=path, backend=backend, **kwargs)
        self.addCleanup(store.close)
        return store

    def _server(self, extra_env=None):
        server = base.MockStartSessionServer(extra_env or {})
        self.addCleanup(server.close)
        return server

    def _capture(self, function):
        try:
            return ("ok", function())
        except Exception as exc:
            return ("error", type(exc).__name__, str(exc))

    def _profile_match_sequence(self, store, clock):
        results = []

        def call(function):
            results.append(self._capture(function))

        call(lambda: store.get_profile("p1", default_display_name="  Default  "))
        first = store.get_profile("p1")
        first["display_name"] = "Mutated"
        call(lambda: store.get_profile("p1"))
        clock.advance(1)
        call(lambda: store.update_profile("p1", "  Alice  "))
        clock.advance(1)
        call(lambda: store.update_profile("newuser", "Bob"))
        call(lambda: store.update_profile("newuser", "Alice"))
        clock.advance(1)
        call(lambda: store.record_match("p1", "tag", "win", 10))
        clock.advance(1)
        call(lambda: store.record_match("p1", "tag", "loss", 0))
        clock.advance(1)
        profile, match = store.record_match("p1", "duel", "win", 55)
        match["score"] = 99999
        results.append(("ok", profile, match))
        call(lambda: store.list_matches("p1"))
        call(lambda: store.list_matches("p1", 2))
        call(lambda: store.list_matches("ghost"))
        call(lambda: store.list_matches("p1", 0))
        call(lambda: store.list_matches("p1", 51))
        call(lambda: store.list_matches("p1", True))
        for index in range(55):
            clock.advance(1)
            store.record_match("p2", "tag", "win" if index % 2 == 0 else "loss", index)
        results.append(("trim", store.get_profile("p2"),
                        store.list_matches("p2"), store.list_matches("p2", 50),
                        store.list_matches("p2", 1)))
        rows = store.list_matches("p2", 5)[0]
        rows[0]["score"] = -1
        results.append(("copy-check", store.list_matches("p2", 5)[0]))

        small_clock = FakeClock(200.0)
        small = accounts.AccountStore(path=None, clock=small_clock, backend=store.backend,
                                      max_profiles=2, max_history=3)
        self.addCleanup(small.close)
        small_results = []
        for name in ("s1", "s2", "s3"):
            small_clock.advance(1)
            small_results.append(self._capture(lambda name=name: small.get_profile(name)))
        for index in range(5):
            small_clock.advance(1)
            small.record_match("s1", "tag", "win", index)
        small_results.append(("matches", small.list_matches("s1", 3)))
        small_results.append(("default-limit", self._capture(lambda: small.list_matches("s1"))))
        results.append(("small", small_results))
        return results

    def test_backend_selection_validation_schema_and_default_json(self):
        default = self._open(None)
        self.assertEqual(default.backend, "json")
        self.assertIsNone(default.path)
        self.assertEqual(self._open(None, backend=None).backend, "json")
        self.assertEqual(self._open(None, backend="").backend, "json")
        self.assertEqual(self._open(None, backend="   ").backend, "json")
        self.assertEqual(self._open(None, backend=" SQLITE ").backend, "sqlite")
        self.assertEqual(self._open(None, backend="Json").backend, "json")
        positional = accounts.AccountStore(
            None, FakeClock(1.0), accounts.MAX_PROFILES, accounts.MAX_HISTORY,
            accounts.MAX_BANS, accounts.MAX_REPORTS, accounts.MAX_STORE_BYTES, "json")
        self.addCleanup(positional.close)
        self.assertEqual(positional.backend, "json")

        previous = os.environ.get("GUL_ACCOUNT_STORE_BACKEND")
        os.environ["GUL_ACCOUNT_STORE_BACKEND"] = "sqlite"
        try:
            direct = accounts.AccountStore()
            self.addCleanup(direct.close)
            self.assertEqual(direct.backend, "json")
        finally:
            if previous is None:
                del os.environ["GUL_ACCOUNT_STORE_BACKEND"]
            else:
                os.environ["GUL_ACCOUNT_STORE_BACKEND"] = previous

        directory = self._tmpdir()
        bad_path = os.path.join(directory, "untouched", "store.sqlite")
        existing = os.path.join(directory, "existing.sqlite")
        with open(existing, "wb") as handle:
            handle.write(b"not a sqlite database")
        for backend in ("xml", "sqlite3", 123, True, [], {}, 1.5):
            for path in (bad_path, existing):
                with self.assertRaises(accounts.ValidationError) as caught:
                    accounts.AccountStore(path=path, backend=backend)
                self.assertEqual(str(caught.exception), "backend must be json or sqlite")
        self.assertFalse(os.path.exists(os.path.dirname(bad_path)))
        self.assertTrue(os.path.exists(existing))
        self.assertFalse(os.path.exists(existing + ".corrupt"))

        for backend in ("json", "sqlite"):
            memory = self._open(None, backend=backend)
            self.assertEqual(memory.get_profile("p1")["player_iid"], "p1")
            self.assertFalse(memory.recovered)
            self.assertIsNone(memory.recovered_reason)

        path = os.path.join(directory, "nested", "store.sqlite")
        clock = FakeClock(500.0)
        store = self._open(path, backend="sqlite", clock=clock)
        self.assertEqual(store.backend, "sqlite")
        self.assertFalse(os.path.exists(path))
        self.assertFalse(os.path.exists(os.path.dirname(path)))
        self.assertEqual(store.list_matches("ghost"), ([], accounts.MAX_HISTORY))
        self.assertEqual(store.list_bans("host"), [])
        self.assertEqual(store.list_reports("host"), [])
        self.assertFalse(os.path.exists(path))
        store.get_profile("p1")
        self.assertTrue(os.path.exists(path))
        if os.name == "posix":
            self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
        raw = sqlite3.connect(path)
        try:
            tables = {row[0] for row in raw.execute(
                "SELECT name FROM sqlite_master WHERE type='table' "
                "AND name NOT LIKE 'sqlite_%'")}
            indexes = {row[0] for row in raw.execute(
                "SELECT name FROM sqlite_master WHERE type='index' "
                "AND name NOT LIKE 'sqlite_%'")}
            meta = dict(raw.execute("SELECT key, value FROM meta"))
            page_size = raw.execute("PRAGMA page_size").fetchone()[0]
            journal = raw.execute("PRAGMA journal_mode").fetchone()[0]
        finally:
            raw.close()
        self.assertEqual(tables, {"meta", "profiles", "matches", "bans", "reports"})
        self.assertEqual(indexes, {"idx_bans_host_order", "idx_reports_host_seq"})
        self.assertEqual(meta, {"schema_version": 1, "report_seq": 0})
        self.assertEqual(page_size, 4096)
        self.assertEqual(journal.lower(), "delete")
        self.assertEqual([name for name in os.listdir(os.path.dirname(path))
                          if name != "store.sqlite"], [])

        json_path = os.path.join(directory, "store.json")
        json_store = self._open(json_path, backend="json", clock=FakeClock(500.0))
        json_store.get_profile("p1")
        with open(json_path, "r", encoding="utf-8") as handle:
            document = json.load(handle)
        self.assertEqual(set(document),
                         {"schema_version", "profiles", "bans", "reports", "report_seq"})
        self.assertEqual(document["schema_version"], 1)
        self.assertEqual(sorted(os.listdir(directory)),
                         ["existing.sqlite", "nested", "store.json"])

    def test_sqlite_profile_match_parity_and_limits(self):
        directory = self._tmpdir()
        json_clock = FakeClock(1000.0)
        sqlite_clock = FakeClock(1000.0)
        json_store = self._open(os.path.join(directory, "json.json"), backend="json",
                                clock=json_clock)
        sqlite_store = self._open(os.path.join(directory, "sqlite.sqlite"), backend="sqlite",
                                  clock=sqlite_clock)
        self.assertEqual(self._profile_match_sequence(json_store, json_clock),
                         self._profile_match_sequence(sqlite_store, sqlite_clock))
        self.assertEqual(json_store.get_profile("p1"), sqlite_store.get_profile("p1"))
        self.assertEqual(json_store.get_profile("p2"), sqlite_store.get_profile("p2"))
        self.assertEqual(json_store.list_matches("p2", 50),
                         sqlite_store.list_matches("p2", 50))
        for backend in ("json", "sqlite"):
            store = self._open(None, backend=backend)
            self.assertEqual(store.max_bytes, accounts.MAX_STORE_BYTES)

    def _ban_report_sequence(self, store, clock):
        results = []

        def call(function):
            results.append(self._capture(function))

        clock.advance(1)
        call(lambda: store.add_ban("hostA", "p1", "r1"))
        clock.advance(5)
        call(lambda: store.add_ban("hostA", "p2", ""))
        clock.advance(5)
        call(lambda: store.add_ban("hostA", "p3"))
        call(lambda: store.add_ban("hostB", "p1", "rb"))
        call(lambda: store.list_bans("hostA"))
        call(lambda: store.list_bans("hostB"))
        call(lambda: store.list_bans("missing"))
        call(lambda: store.is_banned("hostA", "p3"))
        call(lambda: store.is_banned("hostB", "p3"))
        clock.now = 200.0
        call(lambda: store.add_ban("hostA", "p4", "r4"))
        call(lambda: store.add_ban("hostA", "p0", "r0"))
        call(lambda: store.add_ban("hostA", "p1", "r1new"))
        call(lambda: store.list_bans("hostA"))
        ban = store.add_ban("hostA", "p5", "r5")
        ban["reason"] = "Mutated"
        call(lambda: store.list_bans("hostA"))
        call(lambda: store.add_ban("same", "same", "x"))
        call(lambda: store.add_report("hostA", "room1", "rep1", "tgt1", "why1"))
        clock.advance(5)
        call(lambda: store.add_report("hostA", "room1", "rep1", "tgt2", "why2"))
        call(lambda: store.add_report("hostB", "room2", "rep2", "tgt3", "why3"))
        call(lambda: store.list_reports("hostA"))
        call(lambda: store.list_reports("hostA", limit=1))
        call(lambda: store.list_reports("hostB"))
        call(lambda: store.list_reports("missing"))
        for bad in (0, 129, True, "1"):
            call(lambda bad=bad: store.list_reports("hostA", limit=bad))
        report = store.add_report("hostA", "room1", "rep1", "tgt4", "why4")
        report["reason"] = "Mutated"
        call(lambda: store.list_reports("hostA"))

        capped_clock = FakeClock(300.0)
        capped = accounts.AccountStore(path=None, clock=capped_clock, backend=store.backend,
                                       max_bans=2, max_reports=2)
        self.addCleanup(capped.close)
        cap_results = []
        for args in (("h1", "b1", "one"), ("h2", "b2", "two"), ("h3", "b3", "three")):
            capped_clock.advance(1)
            cap_results.append(self._capture(lambda args=args: capped.add_ban(*args)))
        capped_clock.advance(1)
        cap_results.append(("upsert-at-cap", capped.add_ban("h1", "b1", "updated")))
        cap_results.append(("list", capped.list_bans("h1"), capped.list_bans("h2")))
        for index in range(3):
            capped_clock.advance(1)
            cap_results.append(self._capture(
                lambda index=index: capped.add_report(
                    "h", "room", "rep", "tgt%d" % index, "r")))
        cap_results.append(("reports", capped.list_reports("h"),
                            capped.list_reports("h", limit=1)))
        results.append(("capped", cap_results))
        return results

    def test_sqlite_ban_report_parity_cross_host_order_and_limits(self):
        directory = self._tmpdir()
        json_clock = FakeClock(100.0)
        sqlite_clock = FakeClock(100.0)
        json_store = self._open(os.path.join(directory, "json.json"), backend="json",
                                clock=json_clock)
        sqlite_store = self._open(os.path.join(directory, "sqlite.sqlite"), backend="sqlite",
                                  clock=sqlite_clock)
        self.assertEqual(self._ban_report_sequence(json_store, json_clock),
                         self._ban_report_sequence(sqlite_store, sqlite_clock))
        self.assertEqual(json_store.list_bans("hostA"), sqlite_store.list_bans("hostA"))
        self.assertEqual(json_store.list_bans("hostB"), sqlite_store.list_bans("hostB"))
        self.assertEqual(json_store.list_reports("hostA"), sqlite_store.list_reports("hostA"))
        self.assertEqual(json_store.list_reports("hostB"), sqlite_store.list_reports("hostB"))
        self.assertEqual(json_store.is_banned("hostA", "p1"),
                         sqlite_store.is_banned("hostA", "p1"))

    def test_sqlite_invalid_inputs_match_json_errors(self):
        directory = self._tmpdir()
        json_store = self._open(os.path.join(directory, "json.json"), backend="json",
                                clock=FakeClock(100.0))
        sqlite_store = self._open(os.path.join(directory, "sqlite.sqlite"), backend="sqlite",
                                  clock=FakeClock(100.0))
        for store in (json_store, sqlite_store):
            store.get_profile("p1")
            store.record_match("p1", "tag", "win", 5)
            store.add_ban("h", "p1", "reason")
            store.add_report("h", "room", "rep", "tgt", "why")

        def snapshot(store):
            return (store.get_profile("p1"), store.list_matches("p1", 50),
                    store.list_bans("h"), store.is_banned("h", "p1"),
                    store.list_reports("h"))

        bad_calls = []
        for bad_id in ("", "x" * 129, "bad\nid", None, 123, b"id"):
            bad_calls.append(lambda s, value=bad_id: s.get_profile(value))
            bad_calls.append(lambda s, value=bad_id: s.update_profile(value, "Name"))
            bad_calls.append(lambda s, value=bad_id: s.list_matches(value))
            bad_calls.append(lambda s, value=bad_id: s.list_bans(value))
            bad_calls.append(lambda s, value=bad_id: s.is_banned(value, "p1"))
            bad_calls.append(lambda s, value=bad_id: s.is_banned("h", value))
            bad_calls.append(lambda s, value=bad_id: s.add_ban(value, "p1", "r"))
            bad_calls.append(lambda s, value=bad_id: s.add_ban("h", value, "r"))
            bad_calls.append(lambda s, value=bad_id: s.add_report(value, "room", "rep", "tgt", "why"))
            bad_calls.append(lambda s, value=bad_id: s.add_report("h", "room", value, "tgt", "why"))
            bad_calls.append(lambda s, value=bad_id: s.list_reports(value))
        for bad_name in ("", "   ", "x" * 33, "bad\nname", "bad\tname", "bad\x00name",
                         None, 123, True, []):
            bad_calls.append(lambda s, value=bad_name: s.update_profile("p1", value))
        for bad_mode in ("BAD", "", "a" * 33, "a b", "tag\n", None, 5, True, []):
            bad_calls.append(lambda s, value=bad_mode: s.record_match("p1", value, "win", 0))
        for bad_result in ("draw", "", None, 1, True, []):
            bad_calls.append(lambda s, value=bad_result: s.record_match("p1", "tag", value, 0))
        for bad_score in (-1, 1000001, True, "5", None, 1.5, []):
            bad_calls.append(lambda s, value=bad_score: s.record_match("p1", "tag", "win", value))
        for bad_limit in (0, -1, 51, True, "1", None, 1.5):
            bad_calls.append(lambda s, value=bad_limit: s.list_matches("p1", value))
        for bad_limit in (0, -1, 129, True, "1", 1.5):
            bad_calls.append(lambda s, value=bad_limit: s.list_reports("h", value))
        bad_calls.append(lambda s: s.add_ban("same", "same", "r"))
        for bad_reason in ("x" * 201, "bad\nreason", "bad\x00reason", None, 5, True, []):
            bad_calls.append(lambda s, value=bad_reason: s.add_ban("h", "other", value))
            bad_calls.append(lambda s, value=bad_reason: s.add_report(
                "h", "room", "rep", "other", value))
        for bad_room in ("", "   ", "x" * 65, "bad\nroom", None, 5, []):
            bad_calls.append(lambda s, value=bad_room: s.add_report(
                "h", value, "rep", "other", "why"))
        bad_calls.append(lambda s: s.add_report("h", "room", "same", "same", "why"))

        before_json = snapshot(json_store)
        before_sqlite = snapshot(sqlite_store)
        self.assertEqual(before_json, before_sqlite)
        for index, call in enumerate(bad_calls):
            json_result = self._capture(lambda: call(json_store))
            sqlite_result = self._capture(lambda: call(sqlite_store))
            self.assertEqual(json_result, sqlite_result, "call %d" % index)
            self.assertEqual(json_result[0], "error", (index, json_result))
            self.assertEqual(self._capture(lambda: snapshot(json_store))[1], before_json,
                             "json state changed by call %d" % index)
            self.assertEqual(self._capture(lambda: snapshot(sqlite_store))[1], before_sqlite,
                             "sqlite state changed by call %d" % index)


    # -- SQLite fixture helpers ----------------------------------------------
    def _meta_inserts(self, schema_version=1, report_seq=0, include_report_seq=True,
                      extra=()):
        inserts = [
            ("INSERT INTO meta (key, value) VALUES ('schema_version', ?)",
             (schema_version,)),
        ]
        if include_report_seq:
            inserts.append(
                ("INSERT INTO meta (key, value) VALUES ('report_seq', ?)", (report_seq,)))
        inserts.extend(extra)
        return inserts

    def _make_db(self, path, ddl=None, inserts=(), page_size=4096,
                 foreign_keys=True, final=()):
        if os.path.exists(path):
            os.unlink(path)
        conn = sqlite3.connect(path, isolation_level=None)
        try:
            conn.execute("PRAGMA page_size = %d" % page_size)
            conn.execute("PRAGMA journal_mode = DELETE")
            conn.execute("PRAGMA foreign_keys = %s" % ("ON" if foreign_keys else "OFF"))
            conn.execute("BEGIN IMMEDIATE")
            for statement in (accounts._SQLITE_DDL if ddl is None else ddl):
                conn.execute(statement)
            for statement, params in inserts:
                conn.execute(statement, params)
            conn.execute("COMMIT")
            for statement in final:
                conn.execute(statement)
        finally:
            conn.close()
        return path

    def _seed_canonical(self, path, document, **kwargs):
        inserts = []
        for profile in document["profiles"].values():
            inserts.append((
                "INSERT INTO profiles (" + ", ".join(
                    ("player_iid", "display_name", "created_at", "updated_at", "level",
                     "xp", "xp_total", "xp_for_next_level", "matches_played", "wins",
                     "match_seq")) + ") VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                (profile["player_iid"], profile["display_name"], profile["created_at"],
                 profile["updated_at"], profile["level"], profile["xp"],
                 profile["xp_total"], profile["xp_for_next_level"],
                 profile["matches_played"], profile["wins"], profile["match_seq"])))
            for entry in profile["history"]:
                seq = int(entry["id"][1:])
                inserts.append((
                    "INSERT INTO matches (player_iid, seq, at, mode, result, score, "
                    "xp_awarded, level, xp, xp_total, xp_for_next_level) "
                    "VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                    (profile["player_iid"], seq, entry["at"], entry["mode"],
                     entry["result"], entry["score"], entry["xp_awarded"],
                     entry["level"], entry["xp"], entry["xp_total"],
                     entry["xp_for_next_level"])))
        for ban in document["bans"]:
            inserts.append((
                "INSERT INTO bans (host, player, reason, at) VALUES (?,?,?,?)",
                (ban["host"], ban["player"], ban["reason"], ban["at"])))
        for report in document["reports"]:
            seq = int(report["id"][2:])
            inserts.append((
                "INSERT INTO reports (seq, at, host, room, reporter, target, reason, "
                "status) VALUES (?,?,?,?,?,?,?,?)",
                (seq, report["at"], report["host"], report["room"], report["reporter"],
                 report["target"], report["reason"], report["status"])))
        inserts.extend(self._meta_inserts(document["schema_version"],
                                         document["report_seq"]))
        return self._make_db(path, inserts=inserts, **kwargs)

    def _ddl_replace(self, old, new):
        statements = []
        replaced = False
        for statement in accounts._SQLITE_DDL:
            if not replaced and old in statement:
                statement = statement.replace(old, new, 1)
                replaced = True
            statements.append(statement)
        self.assertTrue(replaced, old)
        return statements

    def _write_bytes(self, path, data):
        with open(path, "wb") as handle:
            handle.write(data)
        return len(data)

    def _ddl_without(self, substring):
        statements = [statement for statement in accounts._SQLITE_DDL
                      if substring not in statement]
        self.assertLess(len(statements), len(accounts._SQLITE_DDL))
        return statements

    def _gapped_document(self):
        entries = []
        for number, xp_total in ((1, 25), (50, 1250), (100, 2500)):
            entries.append({
                "id": "m%d" % number, "at": 1000 + number, "mode": "tag",
                "result": "loss", "score": 0, "xp_awarded": 25,
                "level": 1 + xp_total // 100, "xp": xp_total % 100,
                "xp_total": xp_total, "xp_for_next_level": 100})
        return {
            "schema_version": 1,
            "profiles": {"p1": {
                "player_iid": "p1", "display_name": "P1", "created_at": 1000,
                "updated_at": 2000, "level": 26, "xp": 0, "xp_total": 2500,
                "xp_for_next_level": 100, "matches_played": 100, "wins": 0,
                "match_seq": 100, "history": entries}},
            "bans": [], "reports": [], "report_seq": 0}

    def _max_shape_document(self):
        profiles = {}
        for index in range(256):
            xp_total = 0
            wins = 0
            history = []
            for number in range(1, 51):
                result = "win" if number % 2 == 1 else "loss"
                award = accounts.WIN_XP if result == "win" else accounts.LOSS_XP
                xp_total += award
                if result == "win":
                    wins += 1
                history.append({
                    "id": "m%d" % number,
                    "at": 1000 + number,
                    "mode": "tag",
                    "result": result,
                    "score": number,
                    "xp_awarded": award,
                    "level": 1 + xp_total // accounts.XP_PER_LEVEL,
                    "xp": xp_total % accounts.XP_PER_LEVEL,
                    "xp_total": xp_total,
                    "xp_for_next_level": accounts.XP_PER_LEVEL,
                })
            player_iid = "p%03d" % index
            profiles[player_iid] = {
                "player_iid": player_iid,
                "display_name": "P%03d" % index,
                "created_at": 1000 + index,
                "updated_at": 2000 + index,
                "level": 1 + xp_total // accounts.XP_PER_LEVEL,
                "xp": xp_total % accounts.XP_PER_LEVEL,
                "xp_total": xp_total,
                "xp_for_next_level": accounts.XP_PER_LEVEL,
                "matches_played": 50,
                "wins": wins,
                "match_seq": 50,
                "history": history,
            }
        bans = [{"host": "h%03d" % (index % 4), "player": "b%03d" % index,
                 "reason": "" if index % 3 == 0 else "reason %d" % index,
                 "at": 3000 + index} for index in range(128)]
        reports = [{"id": "rp%d" % (index + 1), "at": 4000 + index,
                    "host": "h%03d" % (index % 4), "room": "room%d" % (index % 8),
                    "reporter": "r%03d" % index, "target": "t%03d" % index,
                    "reason": "report %d" % index, "status": "open"}
                   for index in range(128)]
        return {"schema_version": 1, "profiles": profiles, "bans": bans,
                "reports": reports, "report_seq": 128}

    def test_sqlite_persists_across_close_reopen_and_moderation_service(self):
        directory = self._tmpdir()
        path = os.path.join(directory, "store.sqlite")
        clock = FakeClock(1000.0)
        store = accounts.AccountStore(path=path, clock=clock, backend="sqlite")
        self.addCleanup(store.close)
        store.update_profile("p1", "  Alice  ")
        clock.advance(5)
        store.record_match("p1", "tag", "win", 3)
        clock.advance(5)
        store.add_ban("host", "p2", "cheat")
        clock.advance(5)
        store.add_report("host", "room", "rep", "tgt", "why")
        clock.advance(5)
        store.get_profile("p3")
        profile = store.get_profile("p1")
        matches = store.list_matches("p1", 50)
        bans = store.list_bans("host")
        reports = store.list_reports("host")
        store.close()
        store.close()
        self.assertFalse(os.path.exists(path + "-journal"))
        reloaded = self._open(path, backend="sqlite", clock=clock)
        self.assertFalse(reloaded.recovered)
        self.assertIsNone(reloaded.recovered_reason)
        self.assertEqual(reloaded.get_profile("p1"), profile)
        self.assertEqual(reloaded.list_matches("p1", 50), matches)
        self.assertEqual(reloaded.list_bans("host"), bans)
        self.assertEqual(reloaded.list_reports("host"), reports)
        self.assertEqual(reloaded.get_profile("p3")["display_name"], "p3")
        clock.advance(5)
        second_profile, second_match = reloaded.record_match("p1", "tag", "loss", 4)
        self.assertEqual(second_match["id"], "m2")
        self.assertEqual(second_profile["matches_played"], 2)
        clock.advance(5)
        second_report = reloaded.add_report("host", "room", "rep", "tgt2", "why2")
        self.assertEqual(second_report["id"], "rp2")
        reloaded.close()
        self.assertEqual(sorted(os.listdir(directory)), ["store.sqlite"])

        corrupt_bytes = b"this is not a sqlite database" * 100
        with open(path, "wb") as handle:
            handle.write(corrupt_bytes)
        self.assertEqual(reloaded.list_matches("p1"), ([], accounts.MAX_HISTORY))
        self.assertTrue(reloaded.recovered)
        self.assertTrue(reloaded.recovered_reason)
        self.assertFalse(os.path.exists(path))
        with open(path + ".corrupt", "rb") as handle:
            self.assertEqual(handle.read(), corrupt_bytes)
        created = reloaded.get_profile("fresh")
        self.assertEqual(created["player_iid"], "fresh")
        reloaded.close()
        healthy = self._open(path, backend="sqlite")
        self.assertFalse(healthy.recovered)
        self.assertIsNone(healthy.recovered_reason)
        self.assertEqual(healthy.get_profile("fresh")["player_iid"], "fresh")
        self.assertEqual(healthy.list_matches("p1"), ([], accounts.MAX_HISTORY))
        healthy.close()

        document = self._gapped_document()
        json_path = os.path.join(directory, "gapped.json")
        sqlite_path = os.path.join(directory, "gapped.sqlite")
        with open(json_path, "wb") as handle:
            handle.write(json.dumps(document, sort_keys=True).encode("utf-8"))
        self._seed_canonical(sqlite_path, document)
        json_store = self._open(json_path, backend="json", clock=FakeClock(3000.0),
                                max_history=50)
        sqlite_store = self._open(sqlite_path, backend="sqlite", clock=FakeClock(3000.0),
                                  max_history=50)
        self.assertFalse(sqlite_store.recovered)
        self.assertEqual(json_store.record_match("p1", "tag", "win", 7),
                         sqlite_store.record_match("p1", "tag", "win", 7))
        self.assertEqual(json_store.list_matches("p1", 50),
                         sqlite_store.list_matches("p1", 50))
        self.assertEqual([item["id"] for item in sqlite_store.list_matches("p1", 50)[0]],
                         ["m101", "m100", "m50", "m1"])
        json_store.close()
        sqlite_store.close()

        json_small = os.path.join(directory, "gapped_small.json")
        sqlite_small = os.path.join(directory, "gapped_small.sqlite")
        with open(json_small, "wb") as handle:
            handle.write(json.dumps(document, sort_keys=True).encode("utf-8"))
        self._seed_canonical(sqlite_small, document)
        small_json = self._open(json_small, backend="json", clock=FakeClock(4000.0),
                                max_history=3)
        small_sqlite = self._open(sqlite_small, backend="sqlite",
                                  clock=FakeClock(4000.0), max_history=3)
        self.assertEqual(small_json.record_match("p1", "tag", "win", 1),
                         small_sqlite.record_match("p1", "tag", "win", 1))
        self.assertEqual([item["id"] for item in small_sqlite.list_matches("p1", 3)[0]],
                         ["m101", "m100", "m50"])
        self.assertEqual(small_json.list_matches("p1", 3),
                         small_sqlite.list_matches("p1", 3))
        small_json.close()
        small_sqlite.close()
        big_json = self._open(json_small, backend="json", clock=FakeClock(5000.0),
                              max_history=10)
        big_sqlite = self._open(sqlite_small, backend="sqlite",
                                clock=FakeClock(5000.0), max_history=10)
        self.assertEqual(big_json.record_match("p1", "tag", "win", 2),
                         big_sqlite.record_match("p1", "tag", "win", 2))
        self.assertEqual(big_json.list_matches("p1", 10),
                         big_sqlite.list_matches("p1", 10))
        self.assertEqual([item["id"] for item in big_sqlite.list_matches("p1", 10)[0]],
                         ["m102", "m101", "m100", "m50"])
        big_json.close()
        big_sqlite.close()

        mod_path = os.path.join(directory, "mod.sqlite")
        mod_clock = FakeClock(200.0)
        mod_store = self._open(mod_path, backend="sqlite", clock=mod_clock)
        service = accounts.ModerationService(mod_store, clock=mod_clock)
        match = service.create_match("H1")
        service.join_match("T", match["id"])
        service.join_match("T2", match["id"])
        _view, ban = service.ban("H1", match["id"], "T", "cheat")
        self.assertEqual(ban["reason"], "cheat")
        with self.assertRaises(accounts.ForbiddenError):
            service.join_match("T", match["id"])
        other = service.create_match("H2")
        service.join_match("T", other["id"])
        reported = service.report("T2", match["id"], "H1", "why")
        self.assertEqual(reported["host"], "H1")
        mod_store.close()
        reopened_store = self._open(mod_path, backend="sqlite", clock=mod_clock)
        self.assertFalse(reopened_store.recovered)
        reopened_service = accounts.ModerationService(reopened_store, clock=mod_clock)
        with self.assertRaises(accounts.NotFoundError):
            reopened_service.get_match("H1", match["id"])
        fresh = reopened_service.create_match("H1")
        self.assertEqual(fresh["id"], "m1")
        with self.assertRaises(accounts.ForbiddenError):
            reopened_service.join_match("T", fresh["id"])
        self.assertEqual([item["player"] for item in reopened_service.list_bans("H1")],
                         ["T"])
        self.assertEqual([item["id"] for item in reopened_service.list_reports("H1")],
                         [reported["id"]])
        self.assertEqual(reopened_service.list_bans("H2"), [])
        self.assertEqual(reopened_service.list_reports("T"), [])
        reopened_store.close()
        self.assertEqual(sorted(os.listdir(directory)),
                         ["gapped.json", "gapped.sqlite", "gapped_small.json",
                          "gapped_small.sqlite", "mod.sqlite", "store.sqlite",
                          "store.sqlite.corrupt"])

    def test_sqlite_corrupt_and_wrong_schema_quarantine(self):
        directory = self._tmpdir()
        cases = []

        def add_case(name, maker, reason_part):
            path = os.path.join(directory, "%02d_%s.sqlite" % (len(cases), name))
            options = {}
            if isinstance(maker, tuple) and maker and maker[0] == "max_bytes":
                options["max_bytes"] = maker[1]
                maker = maker[2]
            maker(path)
            cases.append((name, path, reason_part, options))

        add_case("not_sqlite", lambda p: self._write_bytes(
            p, b"not a sqlite database" * 200), "database")
        valid_path = os.path.join(directory, "valid_for_truncate.sqlite")
        self._make_db(valid_path, inserts=self._meta_inserts())
        with open(valid_path, "rb") as handle:
            valid_bytes = handle.read()
        add_case("truncated", lambda p: self._write_bytes(
            p, valid_bytes[:len(valid_bytes) // 3]), "database")
        add_case("missing_table", lambda p: self._make_db(
            p, ddl=self._ddl_without("bans"), inserts=self._meta_inserts()), "schema")
        add_case("missing_column", lambda p: self._make_db(
            p, ddl=self._ddl_replace("    wins INTEGER NOT NULL,\n", ""),
            inserts=self._meta_inserts()), "schema")
        add_case("extra_column", lambda p: self._make_db(
            p, ddl=self._ddl_replace("match_seq INTEGER NOT NULL",
                                     "match_seq INTEGER NOT NULL,\n    extra TEXT"),
            inserts=self._meta_inserts()), "schema")
        add_case("wrong_type", lambda p: self._make_db(
            p, ddl=self._ddl_replace("display_name TEXT NOT NULL",
                                     "display_name INTEGER NOT NULL"),
            inserts=self._meta_inserts()), "schema")
        add_case("wrong_not_null", lambda p: self._make_db(
            p, ddl=self._ddl_replace("display_name TEXT NOT NULL",
                                     "display_name TEXT"),
            inserts=self._meta_inserts()), "schema")
        add_case("wrong_pk_order", lambda p: self._make_db(
            p, ddl=self._ddl_replace("PRIMARY KEY (player_iid, seq)",
                                     "PRIMARY KEY (seq, player_iid)"),
            inserts=self._meta_inserts()), "schema")
        nullable_inserts = self._meta_inserts() + [(
            "INSERT INTO profiles (player_iid, display_name, created_at, updated_at, "
            "level, xp, xp_total, xp_for_next_level, matches_played, wins, match_seq) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (None, "P", 1000, 1000, 1, 0, 0, 100, 0, 0, 0))]
        add_case("nullable_pk_null_row", lambda p: self._make_db(
            p, ddl=self._ddl_replace("player_iid TEXT NOT NULL PRIMARY KEY",
                                     "player_iid TEXT PRIMARY KEY"),
            inserts=nullable_inserts), "schema")
        add_case("missing_fk", lambda p: self._make_db(
            p, ddl=self._ddl_replace(
                "PRIMARY KEY (player_iid, seq),\n    FOREIGN KEY (player_iid) "
                "REFERENCES profiles(player_iid) ON DELETE CASCADE",
                "PRIMARY KEY (player_iid, seq)"),
            inserts=self._meta_inserts()), "schema")
        add_case("wrong_fk_action", lambda p: self._make_db(
            p, ddl=self._ddl_replace("ON DELETE CASCADE", "ON DELETE SET NULL"),
            inserts=self._meta_inserts()), "schema")
        add_case("missing_without_rowid", lambda p: self._make_db(
            p, ddl=self._ddl_replace(
                "CREATE TABLE meta (key TEXT PRIMARY KEY, value INTEGER NOT NULL) "
                "WITHOUT ROWID",
                "CREATE TABLE meta (key TEXT PRIMARY KEY, value INTEGER NOT NULL)"),
            inserts=self._meta_inserts()), "schema")
        add_case("extra_without_rowid", lambda p: self._make_db(
            p, ddl=self._ddl_replace("match_seq INTEGER NOT NULL\n  )",
                                     "match_seq INTEGER NOT NULL\n  ) WITHOUT ROWID"),
            inserts=self._meta_inserts()), "schema")
        add_case("missing_index", lambda p: self._make_db(
            p, ddl=self._ddl_without("idx_bans_host_order"),
            inserts=self._meta_inserts()), "schema")
        add_case("extra_index", lambda p: self._make_db(
            p, ddl=list(accounts._SQLITE_DDL) + [
                "CREATE INDEX idx_extra ON bans(at)"],
            inserts=self._meta_inserts()), "schema")
        add_case("wrong_index_sort", lambda p: self._make_db(
            p, ddl=self._ddl_replace(
                "CREATE INDEX idx_reports_host_seq ON reports(host, seq DESC)",
                "CREATE INDEX idx_reports_host_seq ON reports(host, seq ASC)"),
            inserts=self._meta_inserts()), "schema")
        add_case("nonunique_index", lambda p: self._make_db(
            p, ddl=self._ddl_replace("CREATE INDEX idx_bans_host_order",
                                     "CREATE UNIQUE INDEX idx_bans_host_order"),
            inserts=self._meta_inserts()), "schema")
        add_case("partial_index", lambda p: self._make_db(
            p, ddl=self._ddl_replace(
                "CREATE INDEX idx_reports_host_seq ON reports(host, seq DESC)",
                "CREATE INDEX idx_reports_host_seq ON reports(host, seq DESC) "
                "WHERE host IS NOT NULL"),
            inserts=self._meta_inserts()), "schema")
        add_case("pk_collation_nocase", lambda p: self._make_db(
            p, ddl=self._ddl_replace("player_iid TEXT NOT NULL PRIMARY KEY",
                                     "player_iid TEXT NOT NULL PRIMARY KEY COLLATE NOCASE"),
            inserts=self._meta_inserts()), "schema")
        add_case("index_collation_nocase", lambda p: self._make_db(
            p, ddl=self._ddl_replace(
                "CREATE INDEX idx_bans_host_order ON bans(host, at DESC, player ASC)",
                "CREATE INDEX idx_bans_host_order ON bans(host COLLATE NOCASE, "
                "at DESC, player ASC)"),
            inserts=self._meta_inserts()), "schema")
        add_case("page_size_1024", lambda p: self._make_db(
            p, page_size=1024, inserts=self._meta_inserts()), "page size")
        add_case("journal_wal", lambda p: self._make_db(
            p, inserts=self._meta_inserts(),
            final=("PRAGMA journal_mode = WAL",)), "journal mode")
        orphan_inserts = self._meta_inserts() + [
            ("INSERT INTO profiles (player_iid, display_name, created_at, updated_at, "
             "level, xp, xp_total, xp_for_next_level, matches_played, wins, match_seq) "
             "VALUES (?,?,?,?,?,?,?,?,?,?,?)",
             ("p1", "P1", 1000, 1000, 1, 0, 0, 100, 0, 0, 0)),
            ("INSERT INTO matches (player_iid, seq, at, mode, result, score, xp_awarded, "
             "level, xp, xp_total, xp_for_next_level) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
             ("ghost", 1, 1000, "tag", "win", 0, 100, 2, 0, 100, 100))]
        add_case("orphan_match", lambda p: self._make_db(
            p, inserts=orphan_inserts, foreign_keys=False), "orphan")
        add_case("missing_meta_key", lambda p: self._make_db(
            p, inserts=self._meta_inserts(include_report_seq=False)), "schema")
        add_case("extra_meta_key", lambda p: self._make_db(
            p, inserts=self._meta_inserts(extra=[
                ("INSERT INTO meta (key, value) VALUES ('extra', ?)", (1,))])), "schema")
        add_case("schema_version_2", lambda p: self._make_db(
            p, inserts=self._meta_inserts(schema_version=2)), "schema version")
        invalid_profile_inserts = self._meta_inserts() + [(
            "INSERT INTO profiles (player_iid, display_name, created_at, updated_at, "
            "level, xp, xp_total, xp_for_next_level, matches_played, wins, match_seq) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            ("p1", "P1", 1000, 1000, 2, 0, 150, 100, 0, 0, 0))]
        add_case("invalid_profile_row", lambda p: self._make_db(
            p, inserts=invalid_profile_inserts), "schema")
        invalid_report_inserts = self._meta_inserts() + [(
            "INSERT INTO reports (seq, at, host, room, reporter, target, reason, status) "
            "VALUES (?,?,?,?,?,?,?,?)",
            (1, 1000, "h", "room", "rep", "tgt", "why", "closed"))]
        add_case("invalid_report_row", lambda p: self._make_db(
            p, inserts=invalid_report_inserts), "schema")

        for name, path, reason_part, options in cases:
            with self.subTest(name):
                with open(path, "rb") as handle:
                    original = handle.read()
                store = accounts.AccountStore(path=path, backend="sqlite", **options)
                self.addCleanup(store.close)
                self.assertTrue(store.recovered, name)
                self.assertIsNotNone(store.recovered_reason, name)
                self.assertIn(reason_part.lower(),
                              store.recovered_reason.lower(), (name, store.recovered_reason))
                self.assertFalse(os.path.exists(path), name)
                with open(path + ".corrupt", "rb") as handle:
                    self.assertEqual(handle.read(), original, name)
                for suffix in ("-journal", "-wal", "-shm"):
                    self.assertFalse(os.path.exists(path + suffix), (name, suffix))
                store.close()

        oversized_path = os.path.join(directory, "oversized.sqlite")
        self._seed_canonical(oversized_path, self._max_shape_document())
        self.assertGreater(os.path.getsize(oversized_path), 65536)
        with open(oversized_path, "rb") as handle:
            oversized_bytes = handle.read()
        oversized = self._open(oversized_path, backend="sqlite", max_bytes=65536)
        self.assertTrue(oversized.recovered)
        self.assertIn("exceeds max bytes", oversized.recovered_reason)
        self.assertFalse(os.path.exists(oversized_path))
        with open(oversized_path + ".corrupt", "rb") as handle:
            self.assertEqual(handle.read(), oversized_bytes)
        created = oversized.get_profile("p1")
        self.assertEqual(created["player_iid"], "p1")
        self.assertTrue(os.path.exists(oversized_path))
        with open(oversized_path + ".corrupt", "rb") as handle:
            self.assertEqual(handle.read(), oversized_bytes)
        raw = sqlite3.connect(oversized_path)
        try:
            self.assertEqual(dict(raw.execute("SELECT key, value FROM meta")),
                             {"schema_version": 1, "report_seq": 0})
        finally:
            raw.close()
        oversized.close()

        backup_path = os.path.join(directory, "backup.sqlite")
        first = b"first corrupt payload" * 20
        second = b"second corrupt payload" * 20
        with open(backup_path, "wb") as handle:
            handle.write(first)
        first_store = self._open(backup_path, backend="sqlite")
        self.assertTrue(first_store.recovered)
        first_store.close()
        with open(backup_path, "wb") as handle:
            handle.write(second)
        second_store = self._open(backup_path, backend="sqlite")
        self.assertTrue(second_store.recovered)
        second_store.close()
        with open(backup_path + ".corrupt", "rb") as handle:
            self.assertEqual(handle.read(), second)

        healthy_path = os.path.join(directory, "healthy.sqlite")
        self._make_db(healthy_path, inserts=self._meta_inserts())
        healthy = self._open(healthy_path, backend="sqlite")
        self.assertFalse(healthy.recovered)
        self.assertIsNone(healthy.recovered_reason)
        self.assertTrue(os.path.exists(healthy_path))
        self.assertFalse(os.path.exists(healthy_path + ".corrupt"))
        healthy.close()

        block_path = os.path.join(directory, "blocked.sqlite")
        block_bytes = b"broken" * 100
        with open(block_path, "wb") as handle:
            handle.write(block_bytes)
        os.mkdir(block_path + ".corrupt")
        with open(os.path.join(block_path + ".corrupt", "keep"), "wb") as handle:
            handle.write(b"x")
        with self.assertRaises(accounts.StoreError) as caught:
            accounts.AccountStore(path=block_path, backend="sqlite")
        self.assertIn("cannot quarantine", str(caught.exception))
        self.assertTrue(os.path.exists(block_path))
        os.unlink(os.path.join(block_path + ".corrupt", "keep"))
        os.rmdir(block_path + ".corrupt")

        lock_path = os.path.join(directory, "healthy_lock.sqlite")
        lock_store = self._open(lock_path, backend="sqlite")
        self.assertFalse(lock_store.recovered)
        lock_store.get_profile("p1")
        lock_store._sqlite._conn.execute("PRAGMA busy_timeout = 25")
        blocker = sqlite3.connect(lock_path, isolation_level=None, timeout=5.0)
        try:
            blocker.execute("BEGIN IMMEDIATE")
            with self.assertRaises(accounts.StoreError) as caught:
                lock_store.add_ban("h", "p1", "r")
            self.assertIn("locked", str(caught.exception).lower())
            self.assertFalse(os.path.exists(lock_path + ".corrupt"))
            blocker.execute("ROLLBACK")
        finally:
            blocker.close()
        self.assertFalse(lock_store.recovered)
        self.assertEqual(lock_store.add_ban("h", "p1", "r")["player"], "p1")
        lock_store.close()

        io_path = os.path.join(directory, "healthy_io.sqlite")
        io_store = self._open(io_path, backend="sqlite")
        io_store.get_profile("p1")
        real_conn = io_store._sqlite._conn

        class _IOConn:
            def __init__(self, real):
                self._real = real

            def execute(self, sql, *args, **kwargs):
                if "INSERT INTO bans" in sql:
                    raise sqlite3.OperationalError("disk I/O error")
                return self._real.execute(sql, *args, **kwargs)

            def __getattr__(self, name):
                return getattr(self._real, name)

        io_store._sqlite._conn = _IOConn(real_conn)
        try:
            with self.assertRaises(accounts.StoreError) as caught:
                io_store.add_ban("h", "p1", "r")
            self.assertIn("disk i/o error", str(caught.exception).lower())
        finally:
            io_store._sqlite._conn = real_conn
            if real_conn.in_transaction:
                real_conn.execute("ROLLBACK")
        self.assertFalse(os.path.exists(io_path + ".corrupt"))
        self.assertTrue(os.path.exists(io_path))
        io_store.close()

        if os.name == "posix" and os.geteuid() != 0:
            unreadable_path = os.path.join(directory, "healthy_unreadable.sqlite")
            self._make_db(unreadable_path, inserts=self._meta_inserts())
            os.chmod(unreadable_path, 0o000)
            self.addCleanup(os.chmod, unreadable_path, 0o600)
            with self.assertRaises(accounts.StoreError):
                accounts.AccountStore(path=unreadable_path, backend="sqlite")
            self.assertTrue(os.path.exists(unreadable_path))
            self.assertFalse(os.path.exists(unreadable_path + ".corrupt"))

            readonly_path = os.path.join(directory, "healthy_readonly.sqlite")
            self._make_db(readonly_path, inserts=self._meta_inserts())
            os.chmod(readonly_path, 0o400)
            self.addCleanup(os.chmod, readonly_path, 0o600)
            readonly_store = self._open(readonly_path, backend="sqlite")
            with self.assertRaises(accounts.StoreError):
                readonly_store.add_ban("h", "p1", "r")
            self.assertFalse(os.path.exists(readonly_path + ".corrupt"))
            self.assertTrue(os.path.exists(readonly_path))
            readonly_store.close()

    def _invalid_match_seq_fixture(self, path, seq_value):
        inserts = self._meta_inserts() + [
            ("INSERT INTO profiles (player_iid, display_name, created_at, updated_at, "
             "level, xp, xp_total, xp_for_next_level, matches_played, wins, match_seq) "
             "VALUES (?,?,?,?,?,?,?,?,?,?,?)",
             ("p1", "P1", 1000, 1000, 1, 25, 25, 100, 1, 0, 1)),
            ("INSERT INTO matches (player_iid, seq, at, mode, result, score, xp_awarded, "
             "level, xp, xp_total, xp_for_next_level) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
             ("p1", seq_value, 1000, "tag", "loss", 0, 25, 1, 25, 25, 100)),
        ]
        return self._make_db(path, inserts=inserts)

    def _assert_invalid_match_seq_quarantined(self, seq_value, name):
        directory = self._tmpdir()
        path = os.path.join(directory, "%s.sqlite" % name)
        self._invalid_match_seq_fixture(path, seq_value)
        with open(path, "rb") as handle:
            original = handle.read()
        store = self._open(path, backend="sqlite")
        self.assertTrue(store.recovered, name)
        self.assertIsNotNone(store.recovered_reason, name)
        self.assertIn("schema", store.recovered_reason.lower(),
                      (name, store.recovered_reason))
        self.assertNotIn("typeerror", store.recovered_reason.lower(),
                         (name, store.recovered_reason))
        self.assertFalse(os.path.exists(path), name)
        with open(path + ".corrupt", "rb") as handle:
            self.assertEqual(handle.read(), original, name)
        for suffix in ("-journal", "-wal", "-shm"):
            self.assertFalse(os.path.exists(path + suffix), (name, suffix))
        created = store.get_profile("fresh")
        self.assertEqual(created["player_iid"], "fresh")
        self.assertTrue(os.path.exists(path), name)
        raw = sqlite3.connect(path)
        try:
            meta = dict(raw.execute("SELECT key, value FROM meta"))
            tables = {row[0] for row in raw.execute(
                "SELECT name FROM sqlite_master WHERE type='table' "
                "AND name NOT LIKE 'sqlite_%'")}
            indexes = {row[0] for row in raw.execute(
                "SELECT name FROM sqlite_master WHERE type='index' "
                "AND name NOT LIKE 'sqlite_%'")}
        finally:
            raw.close()
        self.assertEqual(meta, {"schema_version": 1, "report_seq": 0})
        self.assertEqual(tables, {"meta", "profiles", "matches", "bans", "reports"})
        self.assertEqual(indexes, {"idx_bans_host_order", "idx_reports_host_seq"})
        with open(path + ".corrupt", "rb") as handle:
            self.assertEqual(handle.read(), original, name)
        store.close()
        healthy = self._open(path, backend="sqlite")
        self.assertFalse(healthy.recovered)
        self.assertIsNone(healthy.recovered_reason)
        self.assertEqual(healthy.get_profile("fresh")["display_name"], "fresh")
        healthy.close()

    def test_sqlite_text_match_seq_is_quarantined(self):
        self._assert_invalid_match_seq_quarantined("text-seq", "match_seq_text")

    def test_sqlite_blob_match_seq_is_quarantined(self):
        self._assert_invalid_match_seq_quarantined(b"blob-seq", "match_seq_blob")

    def test_sqlite_real_match_seq_is_quarantined(self):
        self._assert_invalid_match_seq_quarantined(1.5, "match_seq_real")

    def test_sqlite_max_bytes_rolls_back_and_cleans_up(self):
        directory = self._tmpdir()
        clock = FakeClock(100.0)
        schema_path = os.path.join(directory, "schema_probe.sqlite")
        self._make_db(schema_path, inserts=self._meta_inserts())
        cap = os.path.getsize(schema_path)

        def verify_cap_failure(kind, path, before_check, trigger, expected_substring):
            store = self._open(path, backend="sqlite", clock=clock, max_bytes=cap)
            before = before_check(store)
            with self.assertRaises(accounts.LimitError) as caught:
                trigger(store)
            self.assertEqual(str(caught.exception), "account store exceeds max bytes")
            self.assertEqual(before_check(store), before)
            self.assertLessEqual(os.path.getsize(path), cap)
            store.close()
            reopened = self._open(path, backend="sqlite", clock=clock, max_bytes=cap)
            self.assertFalse(reopened.recovered)
            self.assertEqual(before_check(reopened), before)
            reopened.close()
            return store

        record_path = os.path.join(directory, "cap_record.sqlite")
        record_store = self._open(record_path, backend="sqlite", clock=clock, max_bytes=cap)
        record_store.record_match("p1", "tag", "win", 0)
        failed = False
        for attempt in range(4):
            player = "p%d" % attempt
            for index in range(60):
                clock.advance(1)
                before_profile = record_store.get_profile(player)
                before_matches = record_store.list_matches(player, 50)
                try:
                    record_store.record_match(player, "tag", "win", index)
                except accounts.LimitError as exc:
                    self.assertEqual(str(exc), "account store exceeds max bytes")
                    self.assertEqual(record_store.get_profile(player), before_profile)
                    self.assertEqual(record_store.list_matches(player, 50), before_matches)
                    self.assertLessEqual(os.path.getsize(record_path), cap)
                    record_store.close()
                    reopened = self._open(record_path, backend="sqlite", clock=clock,
                                          max_bytes=cap)
                    self.assertFalse(reopened.recovered)
                    self.assertEqual(reopened.get_profile(player), before_profile)
                    self.assertEqual(reopened.list_matches(player, 50), before_matches)
                    reopened.close()
                    failed = True
                    break
            if failed:
                break
        self.assertTrue(failed, "record_match never reached the page cap")
        record_store.close()

        ban_path = os.path.join(directory, "cap_ban.sqlite")
        ban_store = self._open(ban_path, backend="sqlite", clock=clock, max_bytes=cap)
        ban_failed = False
        for index in range(140):
            player = ("b%04d" % index).ljust(128, "x")
            before_bans = ban_store.list_bans("h")
            try:
                ban_store.add_ban("h", player, "r" * 200)
            except accounts.LimitError as exc:
                self.assertEqual(str(exc), "account store exceeds max bytes")
                self.assertEqual(ban_store.list_bans("h"), before_bans)
                self.assertFalse(ban_store.is_banned("h", player))
                self.assertLessEqual(os.path.getsize(ban_path), cap)
                ban_store.close()
                reopened = self._open(ban_path, backend="sqlite", clock=clock,
                                      max_bytes=cap)
                self.assertFalse(reopened.recovered)
                self.assertEqual(reopened.list_bans("h"), before_bans)
                reopened.close()
                ban_failed = True
                break
        self.assertTrue(ban_failed, "add_ban never reached the page cap")
        ban_store.close()

        report_path = os.path.join(directory, "cap_report.sqlite")
        report_store = self._open(report_path, backend="sqlite", clock=clock,
                                  max_bytes=cap)
        report_failed = False
        for index in range(140):
            target = ("t%04d" % index).ljust(128, "x")
            reporter = "rep".ljust(128, "y")
            room = "room".ljust(64, "z")
            before_reports = report_store.list_reports("h")
            try:
                report_store.add_report("h", room, reporter, target, "why" * 50)
            except accounts.LimitError as exc:
                self.assertEqual(str(exc), "account store exceeds max bytes")
                self.assertEqual(report_store.list_reports("h"), before_reports)
                report_store.close()
                raw = sqlite3.connect(report_path)
                try:
                    seq = raw.execute(
                        "SELECT value FROM meta WHERE key = 'report_seq'").fetchone()[0]
                finally:
                    raw.close()
                self.assertEqual(seq, len(before_reports))
                self.assertLessEqual(os.path.getsize(report_path), cap)
                reopened = self._open(report_path, backend="sqlite", clock=clock,
                                      max_bytes=cap)
                self.assertFalse(reopened.recovered)
                self.assertEqual(reopened.list_reports("h"), before_reports)
                reopened.close()
                report_failed = True
                break
        self.assertTrue(report_failed, "add_report never reached the page cap")
        report_store.close()

        profile_path = os.path.join(directory, "cap_profile.sqlite")
        profile_store = self._open(profile_path, backend="sqlite", clock=clock,
                                   max_bytes=cap)
        profile_failed = False
        succeeded = 0
        first_player = ("u%04d" % 0).ljust(128, "x")
        first_name = ("Name%04d" % 0).ljust(32, "y")
        for index in range(260):
            player = ("u%04d" % index).ljust(128, "x")
            display_name = ("Name%04d" % index).ljust(32, "y")
            try:
                profile_store.update_profile(player, display_name)
            except accounts.LimitError as exc:
                self.assertEqual(str(exc), "account store exceeds max bytes")
                profile_store.close()
                raw = sqlite3.connect(profile_path)
                try:
                    count = raw.execute("SELECT COUNT(*) FROM profiles").fetchone()[0]
                    present = raw.execute(
                        "SELECT 1 FROM profiles WHERE player_iid = ?",
                        (player,)).fetchone()
                finally:
                    raw.close()
                self.assertEqual(count, succeeded)
                self.assertIsNone(present)
                self.assertLessEqual(os.path.getsize(profile_path), cap)
                reopened = self._open(profile_path, backend="sqlite", clock=clock,
                                      max_bytes=cap)
                self.assertFalse(reopened.recovered)
                self.assertEqual(reopened.get_profile(first_player)["display_name"],
                                 first_name)
                reopened.close()
                profile_failed = True
                break
            succeeded += 1
        self.assertTrue(profile_failed, "update_profile never reached the page cap")
        profile_store.close()

        for tiny in (128, 8192, 45055):
            root = os.path.join(directory, "tiny_%d" % tiny)
            os.mkdir(root)
            nested = os.path.join(root, "created", "deeper", "store.sqlite")
            tiny_store = self._open(nested, backend="sqlite", clock=clock, max_bytes=tiny)
            with self.assertRaises(accounts.LimitError) as caught:
                tiny_store.get_profile("p1")
            self.assertEqual(str(caught.exception), "account store exceeds max bytes")
            self.assertFalse(os.path.exists(os.path.join(root, "created")))
            self.assertEqual(os.listdir(root), [])
            direct = os.path.join(root, "direct.sqlite")
            direct_store = self._open(direct, backend="sqlite", clock=clock,
                                      max_bytes=tiny)
            with self.assertRaises(accounts.LimitError):
                direct_store.get_profile("p1")
            self.assertEqual(os.listdir(root), [])
            memory = self._open(None, backend="sqlite", clock=clock, max_bytes=tiny)
            with self.assertRaises(accounts.LimitError):
                memory.get_profile("p1")
            memory.close()
            tiny_store.close()
            direct_store.close()

        max_document = self._max_shape_document()
        max_path = os.path.join(directory, "max_shape.sqlite")
        started = time.monotonic()
        self._seed_canonical(max_path, max_document)
        self.assertLessEqual(os.path.getsize(max_path), accounts.MAX_STORE_BYTES)
        max_store = self._open(max_path, backend="sqlite")
        self.assertFalse(max_store.recovered)
        self.assertFalse(os.path.exists(max_path + ".corrupt"))
        profile = max_store.get_profile("p000")
        self.assertEqual(profile["display_name"], "P000")
        self.assertEqual(profile["matches_played"], 50)
        matches, _limit = max_store.list_matches("p000", 50)
        self.assertEqual(len(matches), 50)
        self.assertEqual((matches[0]["id"], matches[-1]["id"]), ("m50", "m1"))
        self.assertEqual(len(max_store.list_bans("h000")), 32)
        reports = max_store.list_reports("h000", 128)
        self.assertEqual(len(reports), 32)
        self.assertEqual(reports[0]["id"], "rp125")
        max_store.update_profile("p000", "Renamed")
        self.assertLessEqual(os.path.getsize(max_path), accounts.MAX_STORE_BYTES)
        max_store.close()
        reloaded = self._open(max_path, backend="sqlite")
        self.assertFalse(reloaded.recovered)
        self.assertEqual(reloaded.get_profile("p000")["display_name"], "Renamed")
        self.assertEqual(len(reloaded.list_matches("p000", 50)[0]), 50)
        reloaded.close()
        self.assertLess(time.monotonic() - started, 30.0)

        lock_path = os.path.join(directory, "lock_begin.sqlite")
        lock_store = self._open(lock_path, backend="sqlite", clock=clock)
        lock_store.get_profile("p1")
        lock_store._sqlite._conn.execute("PRAGMA busy_timeout = 25")
        blocker = sqlite3.connect(lock_path, isolation_level=None, timeout=5.0)
        try:
            blocker.execute("BEGIN IMMEDIATE")
            with self.assertRaises(accounts.StoreError) as caught:
                lock_store.update_profile("p1", "Blocked")
            self.assertIn("locked", str(caught.exception).lower())
            self.assertNotIn("rollback", str(caught.exception).lower())
            self.assertFalse(isinstance(caught.exception, accounts.LimitError))
            self.assertFalse(os.path.exists(lock_path + ".corrupt"))
            self.assertFalse(lock_store.recovered)
            blocker.execute("ROLLBACK")
        finally:
            blocker.close()
        self.assertEqual(lock_store.update_profile("p1", "Unblocked")["display_name"],
                         "Unblocked")
        lock_store.close()

        class _FlakyConn:
            def __init__(self, real, marker, error_factory):
                self._real = real
                self._marker = marker
                self._error_factory = error_factory

            def execute(self, sql, *args, **kwargs):
                if self._marker in sql:
                    raise self._error_factory()
                if sql.strip().upper().startswith("ROLLBACK"):
                    raise sqlite3.OperationalError("simulated rollback failure")
                return self._real.execute(sql, *args, **kwargs)

            def __getattr__(self, name):
                return getattr(self._real, name)

        for marker, original_sql, original_error, expected_type, expected_text in (
                ("INSERT INTO bans", "add_ban", "database is locked",
                 accounts.StoreError, "account store error: database is locked"),
                ("INSERT INTO reports", "add_report", "database or disk is full",
                 accounts.LimitError, "account store exceeds max bytes")):
            flaky_path = os.path.join(directory, "flaky_%s.sqlite" % original_sql)
            flaky_store = self._open(flaky_path, backend="sqlite", clock=clock)
            flaky_store.get_profile("p1")
            real_conn = flaky_store._sqlite._conn
            proxy = _FlakyConn(real_conn, marker,
                               lambda text=original_error: sqlite3.OperationalError(text))
            flaky_store._sqlite._conn = proxy
            try:
                if original_sql == "add_ban":
                    call = lambda: flaky_store.add_ban("h", "p1", "r")
                else:
                    call = lambda: flaky_store.add_report(
                        "h", "room", "rep", "tgt", "why")
                with self.assertRaises(expected_type) as caught:
                    call()
                self.assertEqual(str(caught.exception), expected_text)
                self.assertNotIn("simulated rollback", str(caught.exception))
                self.assertFalse(os.path.exists(flaky_path + ".corrupt"))
            finally:
                flaky_store._sqlite._conn = real_conn
                if real_conn.in_transaction:
                    real_conn.execute("ROLLBACK")
            self.assertFalse(os.path.exists(flaky_path + ".corrupt"))
            if original_sql == "add_ban":
                self.assertEqual(flaky_store.add_ban("h", "p1", "after")["reason"],
                                 "after")
            else:
                self.assertEqual(
                    flaky_store.add_report("h", "room", "rep", "tgt", "after")["id"],
                    "rp1")
            flaky_store.close()


    def _normalize_http(self, value):
        if isinstance(value, dict):
            normalized = {}
            for key, item in value.items():
                if key in ("at", "created_at", "updated_at"):
                    self.assertIsInstance(item, int)
                    self.assertNotIsInstance(item, bool)
                    normalized[key] = "<time>"
                elif key in ("pgsToken", "body"):
                    self.assertIsInstance(item, str)
                    normalized[key] = "<token>"
                else:
                    normalized[key] = self._normalize_http(item)
            return normalized
        if isinstance(value, list):
            return [self._normalize_http(item) for item in value]
        return value

    def test_mock_sqlite_http_parity_persistence_threads_and_env_validation(self):
        directory = self._tmpdir()
        json_path = os.path.join(directory, "store.json")
        sqlite_path = os.path.join(directory, "store.sqlite")
        json_server = self._server({"GUL_SESSION_AUTH": "1",
                                    "GUL_ACCOUNT_STORE": json_path})
        sqlite_server = self._server({"GUL_SESSION_AUTH": "1",
                                      "GUL_ACCOUNT_STORE": sqlite_path,
                                      "GUL_ACCOUNT_STORE_BACKEND": "sqlite"})

        sessions = []
        for _ in range(2):
            json_id, json_token, _payload = auth_check_session(json_server)
            sqlite_id, sqlite_token, _payload = auth_check_session(sqlite_server)
            self.assertEqual(json_id, sqlite_id)
            sessions.append((json_token, sqlite_token, sqlite_id))
        (json_one, sqlite_one, player_one), (json_two, sqlite_two, player_two) = sessions

        def compare(method, path, body=None, json_token=None, sqlite_token=None,
                    raw=None):
            json_result = http_json(json_server, method, path, body=body,
                                    token=json_token, raw=raw)
            sqlite_result = http_json(sqlite_server, method, path, body=body,
                                      token=sqlite_token, raw=raw)
            self.assertEqual(json_result[0], sqlite_result[0], (method, path))
            self.assertEqual(self._normalize_http(json_result[1]),
                             self._normalize_http(sqlite_result[1]), (method, path))
            return sqlite_result

        compare("GET", "/accounts/profile", json_token=json_one,
                sqlite_token=sqlite_one)
        compare("POST", "/accounts/profile", body={"displayName": " Alice "},
                json_token=json_one, sqlite_token=sqlite_one)
        compare("GET", "/accounts/profile", json_token=json_two,
                sqlite_token=sqlite_two)
        compare("POST", "/accounts/matches",
                body={"mode": "tag", "result": "win", "score": 5},
                json_token=json_one, sqlite_token=sqlite_one)
        compare("POST", "/accounts/matches",
                body={"mode": "tag", "result": "loss", "score": 0},
                json_token=json_one, sqlite_token=sqlite_one)
        compare("GET", "/accounts/matches?limit=1", json_token=json_one,
                sqlite_token=sqlite_one)
        compare("GET", "/accounts/matches", json_token=json_one,
                sqlite_token=sqlite_one)
        status, payload = compare("POST", "/moderation/matches", body={},
                                  json_token=json_one, sqlite_token=sqlite_one)
        self.assertEqual(status, 201)
        match_id = payload["match"]["id"]
        compare("GET", "/moderation/matches/%s" % match_id, json_token=json_one,
                sqlite_token=sqlite_one)
        compare("POST", "/moderation/matches/%s/join" % match_id, body={},
                json_token=json_two, sqlite_token=sqlite_two)
        compare("POST", "/moderation/matches/%s/report" % match_id,
                body={"target": player_one, "reason": "why"},
                json_token=json_two, sqlite_token=sqlite_two)
        compare("POST", "/moderation/matches/%s/ban" % match_id,
                body={"player": player_two, "reason": "cheat"},
                json_token=json_one, sqlite_token=sqlite_one)
        compare("GET", "/moderation/bans", json_token=json_one,
                sqlite_token=sqlite_one)
        compare("GET", "/moderation/reports", json_token=json_one,
                sqlite_token=sqlite_one)
        compare("GET", "/moderation/matches/%s" % match_id, json_token=json_one,
                sqlite_token=sqlite_one)
        status, payload = compare("POST", "/moderation/matches/%s/join" % match_id,
                                  body={}, json_token=json_two,
                                  sqlite_token=sqlite_two)
        self.assertEqual(status, 403)
        compare("GET", "/auth/check", json_token=json_one, sqlite_token=sqlite_one)

        self.assertTrue(os.path.exists(json_path))
        self.assertTrue(os.path.exists(sqlite_path))
        with open(json_path, "r", encoding="utf-8") as handle:
            json_document = json.load(handle)
        self.assertEqual(json_document["schema_version"], 1)
        with open(sqlite_path, "rb") as handle:
            self.assertTrue(handle.read(16).startswith(b"SQLite format 3"))
        if os.name == "posix":
            self.assertEqual(stat.S_IMODE(os.stat(sqlite_path).st_mode), 0o600)
        raw = sqlite3.connect(sqlite_path)
        try:
            tables = {row[0] for row in raw.execute(
                "SELECT name FROM sqlite_master WHERE type='table' "
                "AND name NOT LIKE 'sqlite_%'")}
            indexes = {row[0] for row in raw.execute(
                "SELECT name FROM sqlite_master WHERE type='index' "
                "AND name NOT LIKE 'sqlite_%'")}
            meta = dict(raw.execute("SELECT key, value FROM meta"))
        finally:
            raw.close()
        self.assertEqual(tables, {"meta", "profiles", "matches", "bans", "reports"})
        self.assertEqual(indexes, {"idx_bans_host_order", "idx_reports_host_seq"})
        self.assertEqual(meta["schema_version"], 1)
        self.assertEqual(meta["report_seq"], 1)
        self.assertFalse(os.path.exists(sqlite_path + ".corrupt"))

        status, payload = http_json(sqlite_server, "GET", "/accounts/profile")
        self.assertEqual((status, payload), (401, {"error": "unauthorized"}))
        status, payload = http_json(sqlite_server, "PATCH", "/accounts/profile",
                                    token=sqlite_one)
        self.assertEqual((status, payload), (405, {"error": "method not allowed"}))
        status, payload = http_json(sqlite_server, "PUT", "/accounts/matches",
                                    token=sqlite_one)
        self.assertEqual((status, payload), (405, {"error": "method not allowed"}))
        status, payload = http_json(
            sqlite_server, "POST", "/accounts/matches",
            raw=b'{"mode":"tag","result":"win","score":1,"pad":"' + b"x" * 9000 + b'"}',
            token=sqlite_one)
        self.assertEqual((status, payload), (413, {"error": "body too large"}))
        status, payload = http_json(sqlite_server, "POST", "/accounts/matches",
                                    raw=b"{bad", token=sqlite_one)
        self.assertEqual(status, 400)
        status, payload = http_json(sqlite_server, "GET", "/accounts/unknown",
                                    token=sqlite_one)
        self.assertEqual((status, payload), (404, {"error": "not found"}))
        status, _payload = http_json(sqlite_server, "GET", "/stream/profile")
        self.assertEqual(status, 200)

        thread_sessions = []
        for _ in range(6):
            _iid, token, _payload = auth_check_session(sqlite_server)
            thread_sessions.append(token)
        status, payload = http_json(sqlite_server, "POST", "/moderation/matches",
                                    body={"capacity": 8}, token=sqlite_one)
        self.assertEqual(status, 201)
        threaded_match = payload["match"]["id"]
        thread_errors = []
        thread_statuses = []
        status_lock = threading.Lock()
        barrier = threading.Barrier(len(thread_sessions))

        def http_worker(index, token):
            try:
                barrier.wait(timeout=20)
                for step in range(5):
                    status, payload = http_json(
                        sqlite_server, "POST", "/accounts/matches",
                        body={"mode": "tag", "result": "win", "score": step},
                        token=token)
                    with status_lock:
                        thread_statuses.append(status)
                    if status != 200:
                        thread_errors.append((index, step, status, payload))
                for method, path, body in (
                        ("POST", "/accounts/profile",
                         {"displayName": "Thread%d" % index}),
                        ("POST", "/moderation/matches/%s/join" % threaded_match, {}),
                        ("POST", "/moderation/matches/%s/report" % threaded_match,
                         {"target": player_one, "reason": "report %d" % index})):
                    status, payload = http_json(sqlite_server, method, path,
                                                body=body, token=token)
                    with status_lock:
                        thread_statuses.append(status)
                    if status != 200:
                        thread_errors.append((index, path, status, payload))
            except Exception as exc:
                thread_errors.append((index, type(exc).__name__, str(exc)))

        threads = [threading.Thread(target=http_worker, args=(index, token))
                   for index, token in enumerate(thread_sessions)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(30)
        self.assertFalse(any(thread.is_alive() for thread in threads))
        self.assertEqual(thread_errors, [])
        self.assertTrue(all(status == 200 for status in thread_statuses))
        for index, token in enumerate(thread_sessions):
            status, payload = http_json(sqlite_server, "GET", "/accounts/profile",
                                        token=token)
            self.assertEqual(status, 200)
            self.assertEqual(payload["profile"]["display_name"], "Thread%d" % index)
            self.assertEqual((payload["profile"]["matches_played"],
                              payload["profile"]["wins"]), (5, 5))
            status, payload = http_json(sqlite_server, "GET",
                                        "/accounts/matches?limit=5", token=token)
            self.assertEqual(status, 200)
            self.assertEqual([item["id"] for item in payload["matches"]],
                             ["m5", "m4", "m3", "m2", "m1"])
        status, payload = http_json(sqlite_server, "GET", "/moderation/reports",
                                    token=sqlite_one)
        self.assertEqual(status, 200)
        self.assertEqual(payload["count"], 7)
        self.assertEqual(payload["reports"][0]["id"], "rp7")
        status, payload = http_json(sqlite_server, "GET",
                                    "/moderation/matches/%s" % threaded_match,
                                    token=sqlite_one)
        self.assertEqual(status, 200)
        self.assertEqual(payload["match"]["member_count"], 7)
        self.assertFalse(os.path.exists(sqlite_path + ".corrupt"))
        self.assertEqual([name for name in os.listdir(directory)
                          if name.endswith(("-journal", "-wal", "-shm"))], [])

        sqlite_server.close()
        restarted = self._server({"GUL_SESSION_AUTH": "1",
                                  "GUL_ACCOUNT_STORE": sqlite_path,
                                  "GUL_ACCOUNT_STORE_BACKEND": "sqlite"})
        restarted_id, restarted_token, _payload = auth_check_session(restarted)
        self.assertEqual(restarted_id, player_one)
        status, payload = http_json(restarted, "GET", "/accounts/profile",
                                    token=restarted_token)
        self.assertEqual(status, 200)
        self.assertEqual(payload["profile"]["display_name"], "Alice")
        self.assertEqual((payload["profile"]["matches_played"],
                          payload["profile"]["wins"]), (2, 1))
        status, payload = http_json(restarted, "GET", "/accounts/matches",
                                    token=restarted_token)
        self.assertEqual([item["id"] for item in payload["matches"]], ["m2", "m1"])
        status, payload = http_json(restarted, "GET", "/moderation/bans",
                                    token=restarted_token)
        self.assertEqual(status, 200)
        self.assertEqual([item["player"] for item in payload["bans"]], [player_two])
        status, payload = http_json(restarted, "GET", "/moderation/reports",
                                    token=restarted_token)
        self.assertEqual(status, 200)
        self.assertEqual(payload["count"], 7)
        status, payload = http_json(restarted, "GET",
                                    "/moderation/matches/%s" % match_id,
                                    token=restarted_token)
        self.assertEqual((status, payload), (404, {"error": "unknown match"}))
        status, payload = http_json(restarted, "POST", "/moderation/matches",
                                    body={}, token=restarted_token)
        self.assertEqual(status, 201)
        self.assertEqual(payload["match"]["id"], "m1")

        for bad in ("xml", "sqlite3"):
            bad_path = os.path.join(directory, "bad_%s.sqlite" % bad)
            bad_server = self._server({"GUL_SESSION_AUTH": "1",
                                       "GUL_ACCOUNT_STORE": bad_path,
                                       "GUL_ACCOUNT_STORE_BACKEND": bad})
            token = accounts.SessionAuthority(
                secret=accounts.DEFAULT_SESSION_SECRET).issue("player1")
            status, payload = http_json(bad_server, "GET", "/accounts/profile",
                                        token=token)
            self.assertEqual((status, payload),
                             (500, {"error": "accounts: backend must be json or sqlite"}))
            status, payload = http_json(bad_server, "GET", "/auth/check")
            self.assertEqual((status, payload),
                             (500, {"error": "accounts: backend must be json or sqlite"}))
            status, _payload = http_json(bad_server, "GET", "/stream/profile")
            self.assertEqual(status, 200)
            with open(bad_server._log_path, "r", encoding="utf-8",
                      errors="replace") as handle:
                log_text = handle.read()
            self.assertIn("accounts refused", log_text)
            self.assertNotIn("Traceback", log_text)
            self.assertNotIn(bad, log_text)
            self.assertFalse(os.path.exists(bad_path))
            self.assertFalse(os.path.exists(bad_path + ".corrupt"))

        for backend_value in ("", "   ", None):
            blank_path = os.path.join(directory, "blank_%s.json" %
                                       ("unset" if backend_value is None
                                        else str(len(backend_value))))
            if backend_value is None:
                env = {"GUL_SESSION_AUTH": "1", "GUL_ACCOUNT_STORE": blank_path}
            else:
                env = {"GUL_SESSION_AUTH": "1", "GUL_ACCOUNT_STORE": blank_path,
                       "GUL_ACCOUNT_STORE_BACKEND": backend_value}
            blank_server = self._server(env)
            blank_id, blank_token, _payload = auth_check_session(blank_server)
            status, payload = http_json(blank_server, "GET", "/accounts/profile",
                                        token=blank_token)
            self.assertEqual(status, 200)
            self.assertEqual(payload["profile"]["player_iid"], blank_id)
            with open(blank_path, "rb") as handle:
                raw_bytes = handle.read()
            self.assertFalse(raw_bytes.startswith(b"SQLite format 3"))
            document = json.loads(raw_bytes.decode("utf-8"))
            self.assertEqual(document["schema_version"], 1)
            self.assertIn(blank_id, document["profiles"])
            self.assertFalse(os.path.exists(blank_path + ".corrupt"))


    def _run_direct_threads(self, store, thread_count=6, per_thread=5):
        barrier = threading.Barrier(thread_count)
        errors = []

        def worker(index):
            try:
                barrier.wait(timeout=20)
                for step in range(per_thread):
                    player = "tp%d" % index
                    store.update_profile(player, "Name %d-%d" % (index, step))
                    store.get_profile(player)
                    store.record_match(
                        player, "tag", "win" if (index + step) % 2 == 0 else "loss",
                        step)
                    store.add_ban("host%d" % (index % 3),
                                  "bp%d_%d" % (index, step), "r%d" % step)
                    store.add_report("host%d" % (index % 3), "room%d" % (step % 2),
                                     "rep%d" % index, "tgt%d_%d" % (index, step),
                                     "why %d" % step)
            except Exception as exc:
                errors.append((index, type(exc).__name__, str(exc)))

        threads = [threading.Thread(target=worker, args=(index,))
                   for index in range(thread_count)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(30)
        self.assertFalse(any(thread.is_alive() for thread in threads))
        self.assertEqual(errors, [])
        for index in range(thread_count):
            profile = store.get_profile("tp%d" % index)
            self.assertEqual(profile["matches_played"], per_thread)
            self.assertEqual(profile["wins"],
                             sum(1 for step in range(per_thread)
                                 if (index + step) % 2 == 0))
            matches, _limit = store.list_matches("tp%d" % index, per_thread)
            self.assertEqual([item["id"] for item in matches],
                             ["m%d" % number for number in range(per_thread, 0, -1)])
            self.assertEqual([item["score"] for item in matches],
                             list(range(per_thread - 1, -1, -1)))
        total_reports = 0
        for host in range(3):
            expected = sum(1 for index in range(thread_count)
                           if index % 3 == host) * per_thread
            self.assertEqual(len(store.list_bans("host%d" % host)), expected)
            reports = store.list_reports("host%d" % host, 128)
            self.assertEqual(len(reports), expected)
            total_reports += len(reports)
        self.assertEqual(total_reports, thread_count * per_thread)

    def test_sqlite_thread_safety_and_moderation_ops(self):
        directory = self._tmpdir()
        clock = FakeClock(500.0)
        path = os.path.join(directory, "threads.sqlite")
        store = self._open(path, backend="sqlite", clock=clock)
        self._run_direct_threads(store)
        self.assertLessEqual(os.path.getsize(path), accounts.MAX_STORE_BYTES)
        store.close()
        reopened = self._open(path, backend="sqlite", clock=clock)
        self.assertFalse(reopened.recovered)
        self.assertEqual(reopened.get_profile("tp0")["matches_played"], 5)
        self.assertEqual(len(reopened.list_bans("host0")), 10)
        self.assertEqual(len(reopened.list_reports("host0", 128)), 10)
        reopened.close()
        memory = self._open(None, backend="sqlite", clock=clock)
        self._run_direct_threads(memory)
        memory.close()

        mod_path = os.path.join(directory, "mod_threads.sqlite")
        mod_clock = FakeClock(700.0)
        mod_store = self._open(mod_path, backend="sqlite", clock=mod_clock)
        service = accounts.ModerationService(mod_store, clock=mod_clock)
        match = service.create_match("H", capacity=8)
        match_id = match["id"]
        player_count = 6
        errors = []
        barrier = threading.Barrier(player_count)

        def join_worker(index):
            try:
                barrier.wait(timeout=20)
                service.join_match("P%d" % index, match_id)
            except Exception as exc:
                errors.append((index, type(exc).__name__, str(exc)))

        threads = [threading.Thread(target=join_worker, args=(index,))
                   for index in range(player_count)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(30)
        self.assertFalse(any(thread.is_alive() for thread in threads))
        self.assertEqual(errors, [])
        self.assertEqual(service.get_match("H", match_id)["member_count"],
                         player_count + 1)

        barrier = threading.Barrier(player_count)

        def action_worker(index):
            try:
                barrier.wait(timeout=20)
                service.report("P%d" % index, match_id, "H", "report %d" % index)
                service.ban("H", match_id, "X%d" % index, "ban %d" % index)
            except Exception as exc:
                errors.append((index, type(exc).__name__, str(exc)))

        threads = [threading.Thread(target=action_worker, args=(index,))
                   for index in range(player_count)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(30)
        self.assertFalse(any(thread.is_alive() for thread in threads))
        self.assertEqual(errors, [])
        self.assertEqual(len(service.list_reports("H", 128)), player_count)
        self.assertEqual(len(service.list_bans("H")), player_count)
        mod_store.close()
        reopened_store = self._open(mod_path, backend="sqlite", clock=mod_clock)
        self.assertFalse(reopened_store.recovered)
        reopened_service = accounts.ModerationService(reopened_store, clock=mod_clock)
        with self.assertRaises(accounts.NotFoundError):
            reopened_service.get_match("H", match_id)
        fresh = reopened_service.create_match("H", capacity=8)
        self.assertEqual(fresh["id"], "m1")
        with self.assertRaises(accounts.ForbiddenError):
            reopened_service.join_match("X0", fresh["id"])
        self.assertEqual(len(reopened_service.list_bans("H")), player_count)
        self.assertEqual(len(reopened_service.list_reports("H", 128)), player_count)
        self.assertEqual(reopened_service.list_bans("other"), [])
        self.assertEqual(reopened_service.list_reports("other"), [])
        reopened_store.close()
        self.assertEqual(sorted(os.listdir(directory)),
                         ["mod_threads.sqlite", "threads.sqlite"])

    # -- account-store migration/backup CLI -----------------------------------
    def _run_cli_main(self, argv):
        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = accounts.main(list(argv))
        return code, stdout.getvalue(), stderr.getvalue()

    def _run_cli_process(self, *args):
        process = subprocess.run(
            [sys.executable, os.path.join(TOOLS_DIR, "accounts.py")] + list(args),
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=60)
        return process.returncode, process.stdout, process.stderr

    def test_cli_help_argparse_errors_and_import_guard(self):
        code, out, err = self._run_cli_process("--help")
        self.assertEqual(code, 0)
        for word in ("migrate", "backup", "verify"):
            self.assertIn(word, out)
        code, out, err = self._run_cli_process("migrate", "--help")
        self.assertEqual(code, 0)
        for flag in ("--source", "--source-backend", "--target", "--target-backend",
                     "--force"):
            self.assertIn(flag, out)
        code, out, err = self._run_cli_process("backup", "--help")
        self.assertEqual(code, 0)
        for flag in ("--source", "--source-backend", "--target", "--force"):
            self.assertIn(flag, out)
        code, out, err = self._run_cli_process("verify", "--help")
        self.assertEqual(code, 0)
        for flag in ("--target", "--checksum-file"):
            self.assertIn(flag, out)
        code, out, err = self._run_cli_process()
        self.assertEqual(code, 2)
        self.assertIn("usage", err.lower())
        self.assertIn("error", err.lower())
        self.assertNotIn("Traceback", out + err)
        for args in (("frobnicate",),
                     ("migrate", "--source", "a", "--source-backend", "xml",
                      "--target", "b", "--target-backend", "sqlite"),
                     ("migrate", "--source", "a", "--source-backend", "json",
                      "--target", "b")):
            code, out, err = self._run_cli_process(*args)
            self.assertEqual(code, 2, args)
            self.assertIn("usage", err.lower(), args)
            self.assertNotIn("Traceback", out + err)
        code, out, err = self._run_cli_main(["--help"])
        self.assertEqual(code, 0)
        self.assertIn("migrate", out)
        env = dict(os.environ)
        env["PYTHONPATH"] = TOOLS_DIR + os.pathsep + env.get("PYTHONPATH", "")
        imported = subprocess.run(
            [sys.executable, "-c", "import accounts"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            env=env, cwd=os.path.dirname(TOOLS_DIR), timeout=60)
        self.assertEqual(imported.returncode, 0, imported.stderr)
        self.assertEqual(imported.stdout, "")
        self.assertEqual(imported.stderr, "")
        directory = self._tmpdir()
        missing = os.path.join(directory, "missing.json")
        target = os.path.join(directory, "out.sqlite")
        code, out, err = self._run_cli_main(
            ["migrate", "--source", missing, "--source-backend", "json",
             "--target", target, "--target-backend", "sqlite"])
        self.assertEqual(code, 1)
        self.assertIn("error:", err)
        self.assertNotIn("Traceback", out + err)
        self.assertFalse(os.path.exists(target))
        directory_source = os.path.join(directory, "source_dir")
        os.mkdir(directory_source)
        code, out, err = self._run_cli_main(
            ["migrate", "--source", directory_source, "--source-backend", "json",
             "--target", target, "--target-backend", "sqlite"])
        self.assertEqual(code, 1)
        self.assertIn("error:", err)
        self.assertNotIn("Traceback", out + err)
        self.assertFalse(os.path.exists(target))
        code, out, err = self._run_cli_main(
            ["migrate", "--source", "   ", "--source-backend", "json",
             "--target", target, "--target-backend", "sqlite"])
        self.assertEqual(code, 1)
        self.assertIn("error:", err)
        self.assertNotIn("Traceback", out + err)
        sentinel = "SENTINEL_DISPLAY_SECRET_12345"
        corrupt = os.path.join(directory, "corrupt.json")
        self._write_bytes(corrupt, (
            '{"schema_version": 1, "profiles": {"p1": {"display_name": "%s"'
            % sentinel).encode("utf-8"))
        code, out, err = self._run_cli_main(
            ["migrate", "--source", corrupt, "--source-backend", "json",
             "--target", target, "--target-backend", "sqlite"])
        self.assertEqual(code, 1)
        self.assertIn("error:", err)
        self.assertNotIn("Traceback", out + err)
        self.assertNotIn(sentinel, out + err)
        self.assertFalse(os.path.exists(target))
        self.assertFalse(os.path.exists(corrupt + ".corrupt"))

    def test_json_to_sqlite_to_json_preserves_records_order_ids_and_future_ops(self):
        directory = self._tmpdir()
        source = os.path.join(directory, "source.json")
        clock = FakeClock(1000.0)
        store = self._open(source, backend="json", clock=clock)
        store.get_profile("p1", default_display_name="  Alice  ")
        store.get_profile("p2", default_display_name="Alice")
        store.get_profile("p3")
        clock.advance(5)
        store.record_match("p1", "tag", "win", 10)
        clock.advance(5)
        store.record_match("p1", "duel", "loss", 0)
        clock.advance(5)
        store.record_match("p2", "tag", "win", 5)
        store.update_profile("p2", "Alice")
        store.add_ban("hostA", "p1", "reason1")
        store.add_ban("hostB", "p1", "reasonB")
        store.add_ban("hostA", "p2", "")
        store.add_ban("hostA", "p3", "reason3")
        store.add_report("hostA", "room1", "rep1", "tgt1", "why1")
        store.add_report("hostB", "room2", "rep2", "tgt2", "why2")
        store.add_report("hostA", "room1", "rep1", "tgt3", "why3")
        for index in range(55):
            clock.advance(1)
            store.record_match("p4", "tag", "win" if index % 2 == 0 else "loss",
                               index)
        with open(source, "rb") as handle:
            source_bytes = handle.read()
        source_document = json.loads(source_bytes.decode("utf-8"))
        source_profiles = {key: store.get_profile(key)
                           for key in source_document["profiles"]}
        source_matches = {key: store.list_matches(key, 50)
                          for key in source_document["profiles"]}
        source_bans = {host: store.list_bans(host) for host in ("hostA", "hostB")}
        source_reports = {host: store.list_reports(host)
                          for host in ("hostA", "hostB")}
        sqlite_target = os.path.join(directory, "nested", "target.sqlite")
        code, out, err = self._run_cli_main(
            ["migrate", "--source", source, "--source-backend", "json",
             "--target", sqlite_target, "--target-backend", "sqlite"])
        self.assertEqual(code, 0, err)
        self.assertIn("migrated:", out)
        self.assertIn("records:", out)
        self.assertIn("4 profile(s)", out)
        self.assertTrue(os.path.exists(sqlite_target))
        self.assertFalse(os.path.exists(source + ".corrupt"))
        if os.name == "posix":
            self.assertEqual(stat.S_IMODE(os.stat(sqlite_target).st_mode), 0o600)
        self.assertEqual(os.listdir(os.path.dirname(sqlite_target)),
                         ["target.sqlite"])
        with open(source, "rb") as handle:
            self.assertEqual(handle.read(), source_bytes)
        loaded = self._open(sqlite_target, backend="sqlite", clock=FakeClock(5000.0))
        self.assertFalse(loaded.recovered)
        self.assertIsNone(loaded.recovered_reason)
        for key in source_profiles:
            self.assertEqual(loaded.get_profile(key), source_profiles[key], key)
            self.assertEqual(loaded.list_matches(key, 50), source_matches[key], key)
        for host in source_bans:
            self.assertEqual(loaded.list_bans(host), source_bans[host], host)
        for host in source_reports:
            self.assertEqual(loaded.list_reports(host), source_reports[host], host)
        loaded.close()
        raw = sqlite3.connect(sqlite_target)
        try:
            meta = dict(raw.execute("SELECT key, value FROM meta"))
            profile_seqs = dict(raw.execute(
                "SELECT player_iid, match_seq FROM profiles"))
            match_counts = dict(raw.execute(
                "SELECT player_iid, COUNT(*) FROM matches GROUP BY player_iid"))
            report_seqs = [row[0] for row in raw.execute(
                "SELECT seq FROM reports ORDER BY seq")]
        finally:
            raw.close()
        self.assertEqual(meta, {"schema_version": 1,
                                "report_seq": source_document["report_seq"]})
        self.assertEqual(profile_seqs, {
            key: source_document["profiles"][key]["match_seq"]
            for key in source_document["profiles"]})
        self.assertEqual(match_counts, {
            key: len(source_document["profiles"][key]["history"])
            for key in source_document["profiles"]
            if source_document["profiles"][key]["history"]})
        self.assertEqual(report_seqs, [1, 2, 3])
        json_target = os.path.join(directory, "nested2", "roundtrip.json")
        code, out, err = self._run_cli_main(
            ["migrate", "--source", sqlite_target, "--source-backend", "sqlite",
             "--target", json_target, "--target-backend", "json"])
        self.assertEqual(code, 0, err)
        self.assertIn("migrated:", out)
        with open(json_target, "rb") as handle:
            roundtrip = json.loads(handle.read().decode("utf-8"))
        self.assertEqual(roundtrip["schema_version"], 1)
        self.assertEqual(roundtrip["report_seq"], source_document["report_seq"])
        for key in source_document["profiles"]:
            self.assertEqual(roundtrip["profiles"][key]["match_seq"],
                             source_document["profiles"][key]["match_seq"])
        self.assertEqual(list(roundtrip["profiles"]),
                         sorted(source_document["profiles"]))
        reloaded = self._open(json_target, backend="json", clock=FakeClock(6000.0))
        self.assertFalse(reloaded.recovered)
        for key in source_profiles:
            self.assertEqual(reloaded.get_profile(key), source_profiles[key], key)
            self.assertEqual(reloaded.list_matches(key, 50), source_matches[key], key)
        for host in source_bans:
            self.assertEqual(reloaded.list_bans(host), source_bans[host], host)
        for host in source_reports:
            self.assertEqual(reloaded.list_reports(host), source_reports[host], host)
        reloaded.close()
        future_source = os.path.join(directory, "future_source.json")
        future_target = os.path.join(directory, "future_target.sqlite")
        with open(future_source, "wb") as handle:
            handle.write(source_bytes)
        with open(sqlite_target, "rb") as handle:
            sqlite_bytes = handle.read()
        with open(future_target, "wb") as handle:
            handle.write(sqlite_bytes)
        source_store = self._open(future_source, backend="json",
                                  clock=FakeClock(7000.0))
        target_store = self._open(future_target, backend="sqlite",
                                  clock=FakeClock(7000.0))
        results = []
        for current in (source_store, target_store):
            rows = [current.update_profile("p1", "Renamed"),
                    current.record_match("p1", "duel", "win", 7),
                    current.add_ban("hostC", "p1", "r"),
                    current.add_report("hostA", "room9", "rep1", "tgt9", "why9"),
                    current.get_profile("p1"), current.list_matches("p1", 50),
                    current.list_bans("hostC"), current.list_reports("hostA")]
            results.append(rows)
        self.assertEqual(results[0], results[1])
        self.assertEqual(results[0][1][1]["id"], "m3")
        self.assertEqual(results[0][3]["id"], "rp4")
        self.assertEqual(results[0][5][0][0]["id"], "m3")
        source_store.close()
        target_store.close()

    def test_lone_surrogate_values_rejected_cleanly_on_both_backends(self):
        directory = self._tmpdir()
        bad = "bad\ud800value"
        for backend, suffix in (("json", ".json"), ("sqlite", ".sqlite")):
            path = os.path.join(directory, "surrogate" + suffix)
            store = self._open(path, backend=backend, clock=FakeClock(100.0))
            store.update_profile("p1", "Good")
            with self.assertRaises(accounts.ValidationError) as caught:
                store.update_profile("p1", bad)
            self.assertIn("valid UTF-8", str(caught.exception))
            self.assertEqual(store.get_profile("p1")["display_name"], "Good")
            for call in (
                lambda: store.update_profile(bad, "Name"),
                lambda: store.get_profile(bad),
                lambda: store.list_matches(bad),
                lambda: store.add_ban(bad, "p1", "r"),
                lambda: store.add_ban("host", bad, "r"),
                lambda: store.add_ban("host", "p1", bad),
                lambda: store.add_report(bad, "room", "rep", "tgt", "why"),
                lambda: store.add_report("host", bad, "rep", "tgt", "why"),
                lambda: store.add_report("host", "room", bad, "tgt", "why"),
                lambda: store.add_report("host", "room", "rep", bad, "why"),
                lambda: store.add_report("host", "room", "rep", "tgt", bad),
            ):
                with self.assertRaises(accounts.ValidationError) as caught:
                    call()
                self.assertIn("valid UTF-8", str(caught.exception))
            profile = store.get_profile("p2", default_display_name=bad)
            self.assertEqual(profile["display_name"], "p2")
            store.update_profile("p2", "Still Good")
            store.close()
            reopened = self._open(path, backend=backend, clock=FakeClock(200.0))
            self.assertFalse(reopened.recovered)
            self.assertEqual(reopened.get_profile("p1")["display_name"], "Good")
            self.assertEqual(reopened.get_profile("p2")["display_name"], "Still Good")
            reopened.close()
        # A JSON store carrying an escaped lone surrogate quarantines on load.
        valid = os.path.join(directory, "escaped_source.json")
        store = self._open(valid, backend="json", clock=FakeClock(300.0))
        store.update_profile("p1", "Good")
        store.close()
        escaped = os.path.join(directory, "escaped.json")
        with open(valid, "rb") as handle:
            raw = handle.read().replace(b'"Good"', b'"bad\\ud800value"')
        self.assertIn(b"\\ud800", raw)
        with open(escaped, "wb") as handle:
            handle.write(raw)
        loaded = self._open(escaped, backend="json", clock=FakeClock(300.0))
        self.assertTrue(loaded.recovered)
        self.assertIn("valid UTF-8", loaded.recovered_reason)
        self.assertTrue(os.path.isfile(escaped + ".corrupt"))
        self.assertEqual(loaded.list_bans("host"), [])

    def test_verify_rejects_non_regular_checksum_path(self):
        if not hasattr(os, "mkfifo"):
            self.skipTest("mkfifo unavailable")
        directory = self._tmpdir()
        target = os.path.join(directory, "store.json")
        store = self._open(target, backend="json", clock=FakeClock(100.0))
        store.update_profile("p1", "Good")
        store.close()
        code, out, err = self._run_cli_main(
            ["backup", "--source", target, "--source-backend", "json",
             "--target", os.path.join(directory, "copy.json")])
        self.assertEqual(code, 0, err)
        fifo = os.path.join(directory, "checksum.fifo")
        os.mkfifo(fifo)
        code, out, err = self._run_cli_main(
            ["verify", "--target", os.path.join(directory, "copy.json"),
             "--checksum-file", fifo])
        self.assertEqual(code, 1)
        self.assertIn("not a regular file", err)
        self.assertNotIn("Traceback", out + err)

    def test_same_backend_migration_empty_and_leading_zero_canonicalization(self):
        directory = self._tmpdir()
        empty_json = os.path.join(directory, "empty.json")
        self._write_bytes(empty_json, accounts._encode_store_document(
            accounts._empty_state()))
        empty_sqlite = os.path.join(directory, "empty.sqlite")
        code, out, err = self._run_cli_main(
            ["migrate", "--source", empty_json, "--source-backend", "json",
             "--target", empty_sqlite, "--target-backend", "sqlite"])
        self.assertEqual(code, 0, err)
        loaded = self._open(empty_sqlite, backend="sqlite")
        self.assertFalse(loaded.recovered)
        self.assertEqual(loaded.list_bans("h"), [])
        self.assertEqual(loaded.list_reports("h"), [])
        self.assertEqual(loaded.list_matches("p1"), ([], accounts.MAX_HISTORY))
        loaded.close()
        raw = sqlite3.connect(empty_sqlite)
        try:
            self.assertEqual(dict(raw.execute("SELECT key, value FROM meta")),
                             {"schema_version": 1, "report_seq": 0})
            for table in ("profiles", "matches", "bans", "reports"):
                self.assertEqual(
                    raw.execute("SELECT COUNT(*) FROM " + table).fetchone()[0], 0)
        finally:
            raw.close()
        empty_back_json = os.path.join(directory, "empty_roundtrip.json")
        code, out, err = self._run_cli_main(
            ["migrate", "--source", empty_sqlite, "--source-backend", "sqlite",
             "--target", empty_back_json, "--target-backend", "json"])
        self.assertEqual(code, 0, err)
        with open(empty_back_json, "rb") as handle:
            empty_document = json.loads(handle.read().decode("utf-8"))
        self.assertEqual(empty_document, accounts._empty_state())
        gapped = self._gapped_document()
        for entry, match_id in zip(gapped["profiles"]["p1"]["history"],
                                   ("m01", "m50", "m0100")):
            entry["id"] = match_id

        def report(report_id, host, room, reporter, target, reason, at):
            return {"id": report_id, "at": at, "host": host, "room": room,
                    "reporter": reporter, "target": target, "reason": reason,
                    "status": "open"}

        gapped["reports"] = [
            report("rp01", "h", "room", "rep", "tgt1", "why", 10),
            report("rp7", "h", "room", "rep", "tgt2", "why", 11)]
        gapped["report_seq"] = 7
        gapped_source = os.path.join(directory, "leading.json")
        gapped_payload = (json.dumps(gapped, sort_keys=True, separators=(",", ":"),
                                     ensure_ascii=False) + "\n").encode("utf-8")
        self._write_bytes(gapped_source, gapped_payload)
        weird_sqlite = os.path.join(directory, "store #?.sqlite")
        code, out, err = self._run_cli_main(
            ["migrate", "--source", gapped_source, "--source-backend", "json",
             "--target", weird_sqlite, "--target-backend", "sqlite"])
        self.assertEqual(code, 0, err)
        with open(gapped_source, "rb") as handle:
            self.assertEqual(handle.read(), gapped_payload)
        loaded = self._open(weird_sqlite, backend="sqlite")
        self.assertFalse(loaded.recovered)
        self.assertEqual(loaded.get_profile("p1")["player_iid"], "p1")
        entries, limit = loaded.list_matches("p1", 50)
        self.assertEqual(limit, 50)
        self.assertEqual([entry["id"] for entry in entries],
                         ["m100", "m50", "m1"])
        self.assertEqual([entry["xp_total"] for entry in entries],
                         [2500, 1250, 25])
        reports = loaded.list_reports("h")
        self.assertEqual([item["id"] for item in reports], ["rp7", "rp1"])
        loaded.close()
        raw = sqlite3.connect(weird_sqlite)
        try:
            self.assertEqual([row[0] for row in raw.execute(
                "SELECT seq FROM matches WHERE player_iid = 'p1' ORDER BY seq")],
                [1, 50, 100])
            self.assertEqual([row[0] for row in raw.execute(
                "SELECT seq FROM reports ORDER BY seq")], [1, 7])
            self.assertEqual(raw.execute(
                "SELECT match_seq FROM profiles WHERE player_iid = 'p1'"
            ).fetchone()[0], 100)
            self.assertEqual(dict(raw.execute("SELECT key, value FROM meta")),
                             {"schema_version": 1, "report_seq": 7})
        finally:
            raw.close()
        roundtrip_json = os.path.join(directory, "leading_roundtrip.json")
        code, out, err = self._run_cli_main(
            ["migrate", "--source", weird_sqlite, "--source-backend", "sqlite",
             "--target", roundtrip_json, "--target-backend", "json"])
        self.assertEqual(code, 0, err)
        with open(roundtrip_json, "rb") as handle:
            roundtrip_doc = json.loads(handle.read().decode("utf-8"))
        self.assertEqual([entry["id"] for entry in
                          roundtrip_doc["profiles"]["p1"]["history"]],
                         ["m1", "m50", "m100"])
        self.assertEqual([item["id"] for item in roundtrip_doc["reports"]],
                         ["rp1", "rp7"])
        self.assertEqual(roundtrip_doc["profiles"]["p1"]["match_seq"], 100)
        self.assertEqual(roundtrip_doc["report_seq"], 7)
        duplicate = json.loads(gapped_payload.decode("utf-8"))
        duplicate["reports"] = [
            report("rp1", "h", "room", "rep", "tgt1", "why", 10),
            report("rp01", "h", "room", "rep", "tgt2", "why", 11)]
        duplicate["report_seq"] = 1
        dup_source = os.path.join(directory, "dup.json")
        dup_payload = (json.dumps(duplicate, sort_keys=True, separators=(",", ":"),
                                  ensure_ascii=False) + "\n").encode("utf-8")
        self._write_bytes(dup_source, dup_payload)
        dup_target = os.path.join(directory, "dup.sqlite")
        code, out, err = self._run_cli_main(
            ["migrate", "--source", dup_source, "--source-backend", "json",
             "--target", dup_target, "--target-backend", "sqlite"])
        self.assertEqual(code, 1)
        self.assertIn("duplicate report sequence", err)
        self.assertNotIn("Traceback", out + err)
        self.assertFalse(os.path.exists(dup_target))
        self.assertFalse(os.path.exists(dup_source + ".corrupt"))
        with open(dup_source, "rb") as handle:
            self.assertEqual(handle.read(), dup_payload)
        self.assertEqual([name for name in os.listdir(directory)
                          if name.startswith(".accounts-")], [])
        for order, ids in (("forward", ["rp1", "rp01"]),
                           ("reverse", ["rp01", "rp1"])):
            doc = json.loads(dup_payload.decode("utf-8"))
            doc["reports"] = [
                report(report_id, "h", "room", "rep", "tgt%d" % index, "why",
                       10 + index)
                for index, report_id in enumerate(ids)]
            src_path = os.path.join(directory, "dup_%s.json" % order)
            payload = (json.dumps(doc, sort_keys=True, separators=(",", ":"),
                                  ensure_ascii=False) + "\n").encode("utf-8")
            self._write_bytes(src_path, payload)
            out_path = os.path.join(directory, "dup_%s_out.json" % order)
            code, out, err = self._run_cli_main(
                ["migrate", "--source", src_path, "--source-backend", "json",
                 "--target", out_path, "--target-backend", "json"])
            self.assertEqual(code, 0, err)
            with open(out_path, "rb") as handle:
                result = json.loads(handle.read().decode("utf-8"))
            self.assertEqual([item["id"] for item in result["reports"]], ids, order)
            self.assertEqual([item["id"] for item in result["reports"]],
                             [item["id"] for item in doc["reports"]], order)
            json_loaded = self._open(out_path, backend="json")
            self.assertFalse(json_loaded.recovered)
            listed = json_loaded.list_reports("h")
            self.assertEqual(sorted(item["id"] for item in listed),
                             ["rp01", "rp1"])
            json_loaded.close()
            self.assertFalse(os.path.exists(src_path + ".corrupt"))
        self.assertEqual([name for name in os.listdir(directory)
                          if name.endswith(".corrupt")], [])

    def test_overwrite_force_same_path_permissions_and_atomic_cleanup(self):
        directory = self._tmpdir()
        source = os.path.join(directory, "source.json")
        source_store = self._open(source, backend="json", clock=FakeClock(100.0))
        source_store.get_profile("p1")
        source_store.add_ban("h", "p2", "r")
        with open(source, "rb") as handle:
            source_bytes = handle.read()
        existing = os.path.join(directory, "existing.json")
        old_bytes = b'{"old": true}\n'
        self._write_bytes(existing, old_bytes)
        code, out, err = self._run_cli_main(
            ["migrate", "--source", source, "--source-backend", "json",
             "--target", existing, "--target-backend", "json"])
        self.assertEqual(code, 1)
        self.assertIn("target already exists (use --force)", err)
        self.assertNotIn("Traceback", out + err)
        with open(existing, "rb") as handle:
            self.assertEqual(handle.read(), old_bytes)
        self.assertEqual([name for name in os.listdir(directory)
                          if name.startswith(".accounts-")], [])
        code, out, err = self._run_cli_main(
            ["migrate", "--source", source, "--source-backend", "json",
             "--target", existing, "--target-backend", "json", "--force"])
        self.assertEqual(code, 0, err)
        with open(existing, "rb") as handle:
            replaced = handle.read()
        self.assertNotEqual(replaced, old_bytes)
        self.assertEqual(json.loads(replaced.decode("utf-8"))["profiles"]["p1"]
                         ["player_iid"], "p1")
        if os.name == "posix":
            self.assertEqual(stat.S_IMODE(os.stat(existing).st_mode), 0o600)
        self.assertEqual([name for name in os.listdir(directory)
                          if name.startswith(".accounts-")], [])
        code, out, err = self._run_cli_main(
            ["migrate", "--source", source, "--source-backend", "json",
             "--target", source, "--target-backend", "sqlite", "--force"])
        self.assertEqual(code, 1)
        self.assertIn("source and target must differ", err)
        with open(source, "rb") as handle:
            self.assertEqual(handle.read(), source_bytes)
        if os.name == "posix":
            for maker in ("symlink", "hardlink"):
                link = os.path.join(directory, "link_%s.json" % maker)
                try:
                    if maker == "symlink":
                        os.symlink(source, link)
                    else:
                        os.link(source, link)
                except (OSError, NotImplementedError):
                    continue
                code, out, err = self._run_cli_main(
                    ["migrate", "--source", source, "--source-backend", "json",
                     "--target", link, "--target-backend", "json", "--force"])
                self.assertEqual(code, 1, maker)
                self.assertIn("source and target must differ", err)
                with open(source, "rb") as handle:
                    self.assertEqual(handle.read(), source_bytes)
        target_dir = os.path.join(directory, "target_dir")
        os.mkdir(target_dir)
        code, out, err = self._run_cli_main(
            ["migrate", "--source", source, "--source-backend", "json",
             "--target", target_dir, "--target-backend", "sqlite", "--force"])
        self.assertEqual(code, 1)
        self.assertIn("target path is a directory", err)
        self.assertTrue(os.path.isdir(target_dir))
        nested_sqlite = os.path.join(directory, "created", "deep", "out.sqlite")
        code, out, err = self._run_cli_main(
            ["migrate", "--source", source, "--source-backend", "json",
             "--target", nested_sqlite, "--target-backend", "sqlite"])
        self.assertEqual(code, 0, err)
        self.assertTrue(os.path.isfile(nested_sqlite))
        if os.name == "posix":
            self.assertEqual(stat.S_IMODE(os.stat(nested_sqlite).st_mode), 0o600)
        self.assertEqual(os.listdir(os.path.dirname(nested_sqlite)), ["out.sqlite"])
        fresh_json = os.path.join(directory, "fresh_fail", "nested", "out.json")
        with mock.patch.object(accounts.os, "replace", side_effect=OSError("disk full")):
            code, out, err = self._run_cli_main(
                ["migrate", "--source", source, "--source-backend", "json",
                 "--target", fresh_json, "--target-backend", "json"])
        self.assertEqual(code, 1)
        self.assertIn("cannot write account store", err)
        self.assertIn("disk full", err)
        self.assertNotIn("Traceback", out + err)
        self.assertFalse(os.path.exists(fresh_json))
        self.assertFalse(os.path.exists(os.path.join(directory, "fresh_fail")))
        fresh_sqlite = os.path.join(directory, "fresh_sqlite_fail", "out.sqlite")
        with mock.patch.object(accounts.os, "replace", side_effect=OSError("disk full")):
            code, out, err = self._run_cli_main(
                ["migrate", "--source", source, "--source-backend", "json",
                 "--target", fresh_sqlite, "--target-backend", "sqlite"])
        self.assertEqual(code, 1)
        self.assertIn("cannot write account store", err)
        self.assertNotIn("Traceback", out + err)
        self.assertFalse(os.path.exists(fresh_sqlite))
        self.assertFalse(os.path.exists(
            os.path.join(directory, "fresh_sqlite_fail")))
        preserved = os.path.join(directory, "preserved.json")
        self._write_bytes(preserved, old_bytes)
        with mock.patch.object(accounts.os, "replace", side_effect=OSError("disk full")):
            code, out, err = self._run_cli_main(
                ["migrate", "--source", source, "--source-backend", "json",
                 "--target", preserved, "--target-backend", "json", "--force"])
        self.assertEqual(code, 1)
        with open(preserved, "rb") as handle:
            self.assertEqual(handle.read(), old_bytes)
        self.assertEqual([name for name in os.listdir(directory)
                          if name.startswith(".accounts-")], [])
        self.assertEqual([name for name in os.listdir(directory)
                          if name.endswith(".corrupt")], [])

    def test_corrupt_json_and_sqlite_sources_fail_without_quarantine_or_target(self):
        sentinel = "SENTINEL_ACCOUNT_VALUE"
        empty_payload = accounts._encode_store_document(accounts._empty_state())

        def write_bytes_maker(payload):
            def maker(path):
                self._write_bytes(path, payload)
            return maker

        def doc_maker(mutator):
            def maker(path):
                document = accounts._empty_state()
                mutator(document)
                self._write_bytes(path, accounts._encode_store_document(document))
            return maker

        def bad_rows_maker(path):
            document = self._gapped_document()
            document["profiles"]["p1"]["display_name"] = sentinel
            document["profiles"]["p1"]["wins"] = 1000
            document["bans"] = [{"host": "h", "player": "p1",
                                 "reason": sentinel, "at": 1}]
            self._write_bytes(path, accounts._encode_store_document(document))

        def oversized_json(path):
            self._write_bytes(path, b" " * (accounts.MAX_STORE_BYTES + 16))

        json_cases = [
            ("bad_utf8", write_bytes_maker(b"\xff\xfe{}")),
            ("duplicate_keys",
             write_bytes_maker(b'{"schema_version":1,"profiles":{},"profiles":{}}')),
            ("syntax_error", write_bytes_maker(b'{"schema_version": 1, "profiles": {')),
            ("wrong_schema", doc_maker(
                lambda doc: doc.__setitem__("schema_version", 2))),
            ("wrong_shape", doc_maker(
                lambda doc: doc.__setitem__("profiles", []))),
            ("invalid_rows", bad_rows_maker),
            ("oversized", oversized_json),
        ]
        valid_doc = self._gapped_document()

        def truncated_maker(path):
            self._seed_canonical(path, valid_doc)
            with open(path, "rb") as handle:
                data = handle.read()
            self._write_bytes(path, data[:max(1, len(data) // 3)])

        def not_sqlite_maker(path):
            self._write_bytes(path, b"this is not a sqlite database" * 100)

        def missing_table_maker(path):
            self._make_db(path, ddl=self._ddl_without("bans"),
                          inserts=self._meta_inserts())

        def wrong_column_maker(path):
            self._make_db(path, ddl=self._ddl_replace(
                "display_name TEXT NOT NULL", "display_name INTEGER NOT NULL"),
                inserts=self._meta_inserts())

        def wrong_page_maker(path):
            self._make_db(path, page_size=1024, inserts=self._meta_inserts())

        def wrong_journal_maker(path):
            self._make_db(path, inserts=self._meta_inserts(),
                          final=("PRAGMA journal_mode = WAL",))

        def orphan_maker(path):
            inserts = self._meta_inserts() + [
                ("INSERT INTO profiles (player_iid, display_name, created_at, "
                 "updated_at, level, xp, xp_total, xp_for_next_level, matches_played, "
                 "wins, match_seq) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                 ("p1", "P1", 1000, 1000, 1, 0, 0, 100, 0, 0, 0)),
                ("INSERT INTO matches (player_iid, seq, at, mode, result, score, "
                 "xp_awarded, level, xp, xp_total, xp_for_next_level) "
                 "VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                 ("ghost", 1, 1000, "tag", "win", 0, 100, 2, 0, 100, 100))]
            self._make_db(path, inserts=inserts, foreign_keys=False)

        def typed_seq_maker(seq_value):
            def maker(path):
                inserts = self._meta_inserts() + [
                    ("INSERT INTO profiles (player_iid, display_name, created_at, "
                     "updated_at, level, xp, xp_total, xp_for_next_level, "
                     "matches_played, wins, match_seq) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                     ("p1", "P1", 1000, 1000, 1, 25, 25, 100, 1, 0, 1)),
                    ("INSERT INTO matches (player_iid, seq, at, mode, result, score, "
                     "xp_awarded, level, xp, xp_total, xp_for_next_level) "
                     "VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                     ("p1", seq_value, 1000, "tag", "loss", 0, 25, 1, 25, 25, 100))]
                self._make_db(path, inserts=inserts)
            return maker

        def invalid_meta_maker(path):
            self._make_db(path, inserts=self._meta_inserts(schema_version=2))

        def missing_meta_maker(path):
            self._make_db(path, inserts=self._meta_inserts(include_report_seq=False))

        def invalid_profile_row_maker(path):
            inserts = self._meta_inserts() + [
                ("INSERT INTO profiles (player_iid, display_name, created_at, "
                 "updated_at, level, xp, xp_total, xp_for_next_level, matches_played, "
                 "wins, match_seq) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                 ("p1", "P1", 1000, 1000, 2, 0, 150, 100, 0, 0, 0))]
            self._make_db(path, inserts=inserts)

        def oversized_sqlite(path):
            self._make_db(path, inserts=self._meta_inserts())
            with open(path, "ab") as handle:
                handle.write(b"\0" * accounts.MAX_STORE_BYTES)

        sqlite_cases = [
            ("not_sqlite", not_sqlite_maker),
            ("truncated", truncated_maker),
            ("missing_table", missing_table_maker),
            ("wrong_column", wrong_column_maker),
            ("wrong_page_size", wrong_page_maker),
            ("wrong_journal", wrong_journal_maker),
            ("orphan_match", orphan_maker),
            ("typed_seq_text", typed_seq_maker("text-seq")),
            ("typed_seq_blob", typed_seq_maker(b"blob-seq")),
            ("typed_seq_real", typed_seq_maker(1.5)),
            ("invalid_meta", invalid_meta_maker),
            ("missing_meta_key", missing_meta_maker),
            ("invalid_profile_row", invalid_profile_row_maker),
            ("oversized_sqlite", oversized_sqlite),
        ]
        all_cases = ([("json", name, maker) for name, maker in json_cases] +
                     [("sqlite", name, maker) for name, maker in sqlite_cases])
        for backend, name, maker in all_cases:
            with self.subTest(backend=backend, name=name):
                case_dir = self._tmpdir()
                suffix = ".json" if backend == "json" else ".sqlite"
                source = os.path.join(case_dir, "source" + suffix)
                maker(source)
                with open(source, "rb") as handle:
                    original = handle.read()
                before = sorted(os.listdir(case_dir))
                if backend == "json":
                    target = os.path.join(case_dir, "target.sqlite")
                    target_backend = "sqlite"
                else:
                    target = os.path.join(case_dir, "target.json")
                    target_backend = "json"
                code, out, err = self._run_cli_main(
                    ["migrate", "--source", source, "--source-backend", backend,
                     "--target", target, "--target-backend", target_backend])
                self.assertEqual(code, 1, (name, out, err))
                self.assertTrue(err.startswith("error:"), (name, err))
                self.assertNotIn("Traceback", out + err)
                self.assertNotIn(sentinel, out + err)
                self.assertFalse(os.path.exists(target), name)
                self.assertFalse(os.path.exists(source + ".corrupt"), name)
                with open(source, "rb") as handle:
                    self.assertEqual(handle.read(), original, name)
                self.assertEqual(sorted(os.listdir(case_dir)), before, name)
        for backend, name in (("json", "bad_utf8"), ("json", "oversized"),
                              ("sqlite", "not_sqlite"),
                              ("sqlite", "truncated"),
                              ("sqlite", "typed_seq_text")):
            source_case = (dict(json_cases) if backend == "json"
                           else dict(sqlite_cases))[name]
            case_dir = self._tmpdir()
            suffix = ".json" if backend == "json" else ".sqlite"
            source = os.path.join(case_dir, "source" + suffix)
            source_case(source)
            with open(source, "rb") as handle:
                original = handle.read()
            before = sorted(os.listdir(case_dir))
            target = os.path.join(case_dir, "backup_out" + suffix)
            code, out, err = self._run_cli_main(
                ["backup", "--source", source, "--source-backend", backend,
                 "--target", target])
            self.assertEqual(code, 1, (name, out, err))
            self.assertTrue(err.startswith("error:"), (name, err))
            self.assertNotIn("Traceback", out + err)
            self.assertFalse(os.path.exists(target), name)
            self.assertFalse(os.path.exists(target + ".sha256"), name)
            self.assertFalse(os.path.exists(source + ".corrupt"), name)
            with open(source, "rb") as handle:
                self.assertEqual(handle.read(), original, name)
            self.assertEqual(sorted(os.listdir(case_dir)), before, name)
        sub_dir = self._tmpdir()
        sub_source = os.path.join(sub_dir, "bad.json")
        self._write_bytes(sub_source, b'{"schema_version": 1, "profiles": {')
        sub_target = os.path.join(sub_dir, "out.sqlite")
        code, out, err = self._run_cli_process(
            "migrate", "--source", sub_source, "--source-backend", "json",
            "--target", sub_target, "--target-backend", "sqlite")
        self.assertEqual(code, 1)
        self.assertIn("error:", err)
        self.assertNotIn("Traceback", out + err)
        self.assertFalse(os.path.exists(sub_target))
        dir_source = os.path.join(sub_dir, "dir_source")
        os.mkdir(dir_source)
        code, out, err = self._run_cli_main(
            ["migrate", "--source", dir_source, "--source-backend", "json",
             "--target", sub_target, "--target-backend", "sqlite"])
        self.assertEqual(code, 1)
        self.assertIn("error:", err)
        self.assertFalse(os.path.exists(sub_target))
        if os.name == "posix" and os.geteuid() != 0:
            unread_dir = self._tmpdir()
            unread_source = os.path.join(unread_dir, "unreadable.json")
            payload = accounts._encode_store_document(accounts._empty_state())
            self._write_bytes(unread_source, payload)
            os.chmod(unread_source, 0o000)
            try:
                code, out, err = self._run_cli_main(
                    ["migrate", "--source", unread_source, "--source-backend",
                     "json", "--target", os.path.join(unread_dir, "out.sqlite"),
                     "--target-backend", "sqlite"])
                self.assertEqual(code, 1)
                self.assertIn("error:", err)
                self.assertNotIn("Traceback", out + err)
                self.assertFalse(os.path.exists(
                    os.path.join(unread_dir, "out.sqlite")))
                self.assertFalse(os.path.exists(unread_source + ".corrupt"))
                self.assertEqual(sorted(os.listdir(unread_dir)), ["unreadable.json"])
            finally:
                os.chmod(unread_source, 0o600)
            with open(unread_source, "rb") as handle:
                self.assertEqual(handle.read(), payload)

    def test_backup_json_and_sqlite_consistent_copy_checksum_and_verify(self):
        directory = self._tmpdir()
        json_doc = self._gapped_document()
        for entry, match_id in zip(json_doc["profiles"]["p1"]["history"],
                                   ("m01", "m50", "m0100")):
            entry["id"] = match_id
        json_doc["reports"] = [{
            "id": "rp01", "at": 10, "host": "h", "room": "room",
            "reporter": "rep", "target": "tgt", "reason": "why",
            "status": "open"}]
        json_doc["report_seq"] = 1
        json_source = os.path.join(directory, "source.json")
        source_bytes = (json.dumps(json_doc, indent=2, sort_keys=True,
                                   ensure_ascii=False) + "\n").encode("utf-8")
        self._write_bytes(json_source, source_bytes)
        json_digest = hashlib.sha256(source_bytes).hexdigest()
        json_target = os.path.join(directory, "café.json")
        code, out, err = self._run_cli_main(
            ["backup", "--source", json_source, "--source-backend", "json",
             "--target", json_target])
        self.assertEqual(code, 0, err)
        self.assertIn("backup:", out)
        self.assertIn("records:", out)
        self.assertIn("sha256: " + json_digest, out)
        self.assertIn("checksum: " + json_target + ".sha256", out)
        with open(json_source, "rb") as handle:
            self.assertEqual(handle.read(), source_bytes)
        with open(json_target, "rb") as handle:
            self.assertEqual(handle.read(), source_bytes)
        if os.name == "posix":
            self.assertEqual(stat.S_IMODE(os.stat(json_target).st_mode), 0o600)
            self.assertEqual(
                stat.S_IMODE(os.stat(json_target + ".sha256").st_mode), 0o600)
        expected_sidecar = ("%s  %s\n" % (
            json_digest, os.path.basename(json_target))).encode("utf-8")
        with open(json_target + ".sha256", "rb") as handle:
            self.assertEqual(handle.read(), expected_sidecar)
        loaded_json = self._open(json_target, backend="json")
        self.assertFalse(loaded_json.recovered)
        self.assertEqual(loaded_json.get_profile("p1")["display_name"], "P1")
        entries, _ = loaded_json.list_matches("p1", 50)
        self.assertEqual([entry["id"] for entry in entries],
                         ["m0100", "m50", "m01"])
        self.assertEqual([item["id"] for item in loaded_json.list_reports("h")],
                         ["rp01"])
        loaded_json.close()
        sqlite_source = os.path.join(directory, "store #?.sqlite")
        clock = FakeClock(2000.0)
        sqlite_store = self._open(sqlite_source, backend="sqlite", clock=clock)
        sqlite_store.update_profile("p1", "Alice")
        clock.advance(5)
        sqlite_store.record_match("p1", "tag", "win", 11)
        clock.advance(5)
        sqlite_store.add_ban("hostA", "p2", "reason")
        clock.advance(5)
        sqlite_store.add_report("hostA", "room", "rep", "tgt", "why")
        with open(sqlite_source, "rb") as handle:
            sqlite_source_sha = hashlib.sha256(handle.read()).hexdigest()
        expected_profile = sqlite_store.get_profile("p1")
        expected_matches = sqlite_store.list_matches("p1", 50)
        expected_bans = sqlite_store.list_bans("hostA")
        expected_reports = sqlite_store.list_reports("hostA")
        sqlite_target = os.path.join(directory, "café #?.sqlite")
        code, out, err = self._run_cli_main(
            ["backup", "--source", sqlite_source, "--source-backend", "sqlite",
             "--target", sqlite_target])
        self.assertEqual(code, 0, err)
        self.assertIn("backup:", out)
        self.assertIn("records:", out)
        self.assertIn("checksum: " + sqlite_target + ".sha256", out)
        with open(sqlite_source, "rb") as handle:
            self.assertEqual(hashlib.sha256(handle.read()).hexdigest(),
                             sqlite_source_sha)
        with open(sqlite_target, "rb") as handle:
            target_bytes = handle.read()
        target_digest = hashlib.sha256(target_bytes).hexdigest()
        self.assertIn("sha256: " + target_digest, out)
        if os.name == "posix":
            self.assertEqual(stat.S_IMODE(os.stat(sqlite_target).st_mode), 0o600)
            self.assertEqual(
                stat.S_IMODE(os.stat(sqlite_target + ".sha256").st_mode), 0o600)
        expected_sqlite_sidecar = ("%s  %s\n" % (
            target_digest, os.path.basename(sqlite_target))).encode("utf-8")
        with open(sqlite_target + ".sha256", "rb") as handle:
            self.assertEqual(handle.read(), expected_sqlite_sidecar)
        for suffix in ("-journal", "-wal", "-shm"):
            self.assertFalse(os.path.exists(sqlite_target + suffix))
            self.assertFalse(os.path.exists(sqlite_source + suffix))
        backed_up = self._open(sqlite_target, backend="sqlite",
                               clock=FakeClock(9000.0))
        self.assertFalse(backed_up.recovered)
        self.assertEqual(backed_up.get_profile("p1"), expected_profile)
        self.assertEqual(backed_up.list_matches("p1", 50), expected_matches)
        self.assertEqual(backed_up.list_bans("hostA"), expected_bans)
        self.assertEqual(backed_up.list_reports("hostA"), expected_reports)
        backed_up.close()
        raw = sqlite3.connect(sqlite_target)
        try:
            self.assertEqual(raw.execute("PRAGMA page_size").fetchone()[0], 4096)
            self.assertEqual(
                str(raw.execute("PRAGMA journal_mode").fetchone()[0]).lower(),
                "delete")
        finally:
            raw.close()
        sqlite_store.close()
        closed_target = os.path.join(directory, "closed_backup.sqlite")
        code, out, err = self._run_cli_main(
            ["backup", "--source", sqlite_source, "--source-backend", "sqlite",
             "--target", closed_target])
        self.assertEqual(code, 0, err)
        closed_loaded = self._open(closed_target, backend="sqlite",
                                   clock=FakeClock(9000.0))
        self.assertFalse(closed_loaded.recovered)
        self.assertEqual(closed_loaded.get_profile("p1"), expected_profile)
        self.assertEqual(closed_loaded.list_matches("p1", 50), expected_matches)
        self.assertEqual(closed_loaded.list_bans("hostA"), expected_bans)
        self.assertEqual(closed_loaded.list_reports("hostA"), expected_reports)
        closed_loaded.close()
        leftovers = [name for name in os.listdir(directory)
                     if name.startswith(".accounts-") or name.endswith(".corrupt")
                     or any(name.endswith(suffix)
                            for suffix in ("-journal", "-wal", "-shm"))]
        self.assertEqual(leftovers, [])
        names_before = sorted(os.listdir(directory))
        code, out, err = self._run_cli_main(
            ["verify", "--target", json_target, "--checksum-file",
             json_target + ".sha256"])
        self.assertEqual(code, 0, err)
        self.assertIn("verified: " + json_target + " sha256 " + json_digest, out)
        code, out, err = self._run_cli_main(
            ["verify", "--target", sqlite_target, "--checksum-file",
             sqlite_target + ".sha256"])
        self.assertEqual(code, 0, err)
        self.assertIn("verified: " + sqlite_target + " sha256 " + target_digest,
                      out)
        self.assertEqual(sorted(os.listdir(directory)), names_before)
        with open(json_target, "ab") as handle:
            handle.write(b"x")
        tampered_bytes = source_bytes + b"x"
        with open(json_target, "rb") as handle:
            self.assertEqual(handle.read(), tampered_bytes)
        code, out, err = self._run_cli_main(
            ["verify", "--target", json_target, "--checksum-file",
             json_target + ".sha256"])
        self.assertEqual(code, 1)
        self.assertIn("checksum mismatch", err)
        self.assertIn("expected " + json_digest, err)
        self.assertNotIn("Traceback", out + err)
        with open(json_target, "rb") as handle:
            self.assertEqual(handle.read(), tampered_bytes)
        checks_dir = os.path.join(directory, "checks")
        os.mkdir(checks_dir)
        digest_bytes = json_digest.encode("ascii")
        name_bytes = os.path.basename(json_target).encode("utf-8")
        bad_checks = [
            ("malformed", b"not a checksum\n"),
            ("wrong_basename", digest_bytes + b"  other.json\n"),
            ("crlf", digest_bytes + b"  " + name_bytes + b"\r\n"),
            ("embedded_newline", digest_bytes + b"  " + name_bytes + b"\nextra\n"),
            ("invalid_utf8", digest_bytes + b"  caf\xff.json\n"),
            ("control_basename", digest_bytes + b"  caf\x01.json\n"),
            ("double_newline", digest_bytes + b"  " + name_bytes + b"\n\n"),
            ("missing_newline", digest_bytes + b"  " + name_bytes),
            ("extra_fields", digest_bytes + b"  " + name_bytes + b" extra\n"),
            ("too_large", b"a" * 5000),
            ("empty", b""),
            ("uppercase_hex", json_digest.upper().encode("ascii") + b"  "
             + name_bytes + b"\n"),
        ]
        for label, payload in bad_checks:
            path = os.path.join(checks_dir, label + ".sha256")
            self._write_bytes(path, payload)
            code, out, err = self._run_cli_main(
                ["verify", "--target", json_target, "--checksum-file", path])
            self.assertEqual(code, 1, label)
            self.assertTrue(err.startswith("error:"), (label, err))
            self.assertNotIn("Traceback", out + err)
            if label == "wrong_basename":
                self.assertIn("names a different file", err)
            with open(path, "rb") as handle:
                self.assertEqual(handle.read(), payload, label)
            with open(json_target, "rb") as handle:
                self.assertEqual(handle.read(), tampered_bytes, label)
        missing_checks = os.path.join(checks_dir, "missing.sha256")
        code, out, err = self._run_cli_main(
            ["verify", "--target", json_target, "--checksum-file",
             missing_checks])
        self.assertEqual(code, 1)
        self.assertIn("error:", err)
        self.assertNotIn("Traceback", out + err)
        self.assertFalse(os.path.exists(missing_checks))

    def test_backup_refuses_overwrite_same_path_and_bad_checksum_cleanup(self):
        directory = self._tmpdir()
        source = os.path.join(directory, "source.json")
        store = self._open(source, backend="json", clock=FakeClock(100.0))
        store.get_profile("p1")
        store.record_match("p1", "tag", "win", 3)
        with open(source, "rb") as handle:
            source_bytes = handle.read()
        sqlite_source = os.path.join(directory, "source.sqlite")
        sqlite_store = self._open(sqlite_source, backend="sqlite",
                                  clock=FakeClock(100.0))
        sqlite_store.get_profile("p1")
        sqlite_store.add_ban("h", "p2", "r")
        sqlite_store.close()
        existing_target = os.path.join(directory, "existing.json")
        old_target = b"old target bytes\n"
        self._write_bytes(existing_target, old_target)
        code, out, err = self._run_cli_main(
            ["backup", "--source", source, "--source-backend", "json",
             "--target", existing_target])
        self.assertEqual(code, 1)
        self.assertIn("target already exists (use --force)", err)
        with open(existing_target, "rb") as handle:
            self.assertEqual(handle.read(), old_target)
        self.assertFalse(os.path.exists(existing_target + ".sha256"))
        sidecar_only = os.path.join(directory, "sidecar_only.json")
        old_sidecar = b"old sidecar bytes\n"
        self._write_bytes(sidecar_only + ".sha256", old_sidecar)
        code, out, err = self._run_cli_main(
            ["backup", "--source", source, "--source-backend", "json",
             "--target", sidecar_only])
        self.assertEqual(code, 1)
        self.assertIn("checksum file already exists (use --force)", err)
        self.assertFalse(os.path.exists(sidecar_only))
        with open(sidecar_only + ".sha256", "rb") as handle:
            self.assertEqual(handle.read(), old_sidecar)
        code, out, err = self._run_cli_main(
            ["backup", "--source", source, "--source-backend", "json",
             "--target", existing_target, "--force"])
        self.assertEqual(code, 0, err)
        with open(existing_target, "rb") as handle:
            self.assertEqual(handle.read(), source_bytes)
        digest = hashlib.sha256(source_bytes).hexdigest()
        with open(existing_target + ".sha256", "rb") as handle:
            self.assertEqual(handle.read(), ("%s  %s\n" % (
                digest, os.path.basename(existing_target))).encode("utf-8"))
        code, out, err = self._run_cli_main(
            ["backup", "--source", source, "--source-backend", "json",
             "--target", source, "--force"])
        self.assertEqual(code, 1)
        self.assertIn("source and target must differ", err)
        conflict_source = os.path.join(directory, "conflict.sha256")
        self._write_bytes(conflict_source, source_bytes)
        conflict_target = os.path.join(directory, "conflict")
        code, out, err = self._run_cli_main(
            ["backup", "--source", conflict_source, "--source-backend", "json",
             "--target", conflict_target, "--force"])
        self.assertEqual(code, 1)
        self.assertIn("source and checksum file must differ", err)
        self.assertFalse(os.path.exists(conflict_target))
        if os.name == "posix":
            alias_target = os.path.join(directory, "alias")
            self._write_bytes(alias_target, source_bytes)
            alias_sidecar = alias_target + ".sha256"
            try:
                os.symlink(alias_target, alias_sidecar)
            except (OSError, NotImplementedError):
                alias_sidecar = None
            if alias_sidecar is not None:
                code, out, err = self._run_cli_main(
                    ["backup", "--source", source, "--source-backend", "json",
                     "--target", alias_target, "--force"])
                self.assertEqual(code, 1)
                self.assertIn("target and checksum file must differ", err)
                with open(alias_target, "rb") as handle:
                    self.assertEqual(handle.read(), source_bytes)
        target_dir = os.path.join(directory, "target_dir")
        os.mkdir(target_dir)
        code, out, err = self._run_cli_main(
            ["backup", "--source", source, "--source-backend", "json",
             "--target", target_dir, "--force"])
        self.assertEqual(code, 1)
        self.assertIn("target path is a directory", err)
        checksum_dir_base = os.path.join(directory, "checksum_dir_base")
        os.mkdir(checksum_dir_base + ".sha256")
        code, out, err = self._run_cli_main(
            ["backup", "--source", source, "--source-backend", "json",
             "--target", checksum_dir_base, "--force"])
        self.assertEqual(code, 1)
        self.assertIn("checksum path is a directory", err)
        self.assertFalse(os.path.exists(checksum_dir_base))
        for label, bad_name in (("newline", "bad\nstore.sqlite"),
                                ("cr", "bad\rstore.sqlite"),
                                ("control", "bad\x01store.sqlite")):
            bad_target = os.path.join(directory, bad_name)
            code, out, err = self._run_cli_main(
                ["backup", "--source", source, "--source-backend", "json",
                 "--target", bad_target])
            self.assertEqual(code, 1, label)
            self.assertIn(
                "checksum basename must be valid UTF-8 without control characters",
                err)
            self.assertNotIn("Traceback", out + err)
            self.assertFalse(os.path.exists(bad_target + ".sha256"))
            self.assertFalse(os.path.exists(bad_target))
        surrogate_target = os.path.join(directory, "bad\ud800.json")
        code, out, err = self._run_cli_main(
            ["backup", "--source", source, "--source-backend", "json",
             "--target", surrogate_target])
        self.assertEqual(code, 1)
        self.assertIn(
            "checksum basename must be valid UTF-8 without control characters", err)
        self.assertNotIn("Traceback", out + err)
        unicode_target = os.path.join(directory, "café.sqlite")
        code, out, err = self._run_cli_main(
            ["backup", "--source", sqlite_source, "--source-backend", "sqlite",
             "--target", unicode_target])
        self.assertEqual(code, 0, err)
        code, out, err = self._run_cli_main(
            ["verify", "--target", unicode_target, "--checksum-file",
             unicode_target + ".sha256"])
        self.assertEqual(code, 0, err)
        self.assertIn("verified:", out)
        nested_target = os.path.join(directory, "nested", "deep", "out.json")
        code, out, err = self._run_cli_main(
            ["backup", "--source", source, "--source-backend", "json",
             "--target", nested_target])
        self.assertEqual(code, 0, err)
        self.assertTrue(os.path.isfile(nested_target))
        if os.name == "posix":
            self.assertEqual(stat.S_IMODE(os.stat(nested_target).st_mode), 0o600)
            self.assertEqual(
                stat.S_IMODE(os.stat(nested_target + ".sha256").st_mode), 0o600)
        self.assertEqual(sorted(os.listdir(os.path.dirname(nested_target))),
                         ["out.json", "out.json.sha256"])
        corrupt_dir = self._tmpdir()
        corrupt_source = os.path.join(corrupt_dir, "corrupt.json")
        corrupt_payload = b'{"schema_version": 1, "profiles": {'
        self._write_bytes(corrupt_source, corrupt_payload)
        corrupt_target = os.path.join(corrupt_dir, "out.json")
        code, out, err = self._run_cli_main(
            ["backup", "--source", corrupt_source, "--source-backend", "json",
             "--target", corrupt_target])
        self.assertEqual(code, 1)
        self.assertIn("error:", err)
        self.assertNotIn("Traceback", out + err)
        self.assertFalse(os.path.exists(corrupt_target))
        self.assertFalse(os.path.exists(corrupt_target + ".sha256"))
        self.assertFalse(os.path.exists(corrupt_source + ".corrupt"))
        with open(corrupt_source, "rb") as handle:
            self.assertEqual(handle.read(), corrupt_payload)
        self.assertEqual(sorted(os.listdir(corrupt_dir)), ["corrupt.json"])
        fail_dir = self._tmpdir()
        fail_target = os.path.join(fail_dir, "created", "out.json")
        with mock.patch.object(accounts.os, "replace",
                               side_effect=OSError("disk full")):
            code, out, err = self._run_cli_main(
                ["backup", "--source", source, "--source-backend", "json",
                 "--target", fail_target])
        self.assertEqual(code, 1)
        self.assertIn("cannot write account store", err)
        self.assertNotIn("Traceback", out + err)
        self.assertEqual(os.listdir(fail_dir), [])
        self.assertFalse(os.path.exists(os.path.join(fail_dir, "created")))
        sidecar_fail_target = os.path.join(fail_dir, "fresh_sidecar.json")
        real_replace = os.replace
        checksum_path = sidecar_fail_target + ".sha256"
        state = {"failed": False}

        def sidecar_fail(src, dst):
            if not state["failed"] and dst == checksum_path:
                state["failed"] = True
                raise OSError("sidecar publish failed")
            return real_replace(src, dst)

        with mock.patch.object(accounts.os, "replace", side_effect=sidecar_fail):
            code, out, err = self._run_cli_main(
                ["backup", "--source", source, "--source-backend", "json",
                 "--target", sidecar_fail_target])
        self.assertEqual(code, 1)
        self.assertTrue(state["failed"])
        self.assertIn("cannot write account store", err)
        self.assertNotIn("Traceback", out + err)
        self.assertFalse(os.path.exists(sidecar_fail_target))
        self.assertFalse(os.path.exists(checksum_path))
        self.assertEqual([name for name in os.listdir(fail_dir)
                          if name.startswith(".accounts-")], [])
        pair_dir = self._tmpdir()
        pair_target = os.path.join(pair_dir, "pair.json")
        pair_checksum = pair_target + ".sha256"
        old_pair_target = b"old pair target bytes\n"
        old_pair_checksum = b"old pair checksum bytes\n"
        self._write_bytes(pair_target, old_pair_target)
        self._write_bytes(pair_checksum, old_pair_checksum)
        state = {"failed": False}

        def pair_sidecar_fail(src, dst):
            if not state["failed"] and dst == pair_checksum:
                state["failed"] = True
                raise OSError("sidecar publish failed")
            return real_replace(src, dst)

        with mock.patch.object(accounts.os, "replace",
                               side_effect=pair_sidecar_fail):
            code, out, err = self._run_cli_main(
                ["backup", "--source", source, "--source-backend", "json",
                 "--target", pair_target, "--force"])
        self.assertEqual(code, 1)
        self.assertTrue(state["failed"])
        self.assertIn("cannot write account store", err)
        self.assertNotIn("Traceback", out + err)
        with open(pair_target, "rb") as handle:
            self.assertEqual(handle.read(), old_pair_target)
        with open(pair_checksum, "rb") as handle:
            self.assertEqual(handle.read(), old_pair_checksum)
        self.assertEqual(sorted(os.listdir(pair_dir)),
                         ["pair.json", "pair.json.sha256"])
        state = {"failed": False}

        def pair_target_fail(src, dst):
            if not state["failed"] and dst == pair_target:
                state["failed"] = True
                raise OSError("target publish failed")
            return real_replace(src, dst)

        with mock.patch.object(accounts.os, "replace",
                               side_effect=pair_target_fail):
            code, out, err = self._run_cli_main(
                ["backup", "--source", source, "--source-backend", "json",
                 "--target", pair_target, "--force"])
        self.assertEqual(code, 1)
        self.assertTrue(state["failed"])
        with open(pair_target, "rb") as handle:
            self.assertEqual(handle.read(), old_pair_target)
        with open(pair_checksum, "rb") as handle:
            self.assertEqual(handle.read(), old_pair_checksum)
        self.assertEqual(sorted(os.listdir(pair_dir)),
                         ["pair.json", "pair.json.sha256"])
        code, out, err = self._run_cli_main(
            ["backup", "--source", corrupt_source, "--source-backend", "json",
             "--target", pair_target, "--force"])
        self.assertEqual(code, 1)
        with open(pair_target, "rb") as handle:
            self.assertEqual(handle.read(), old_pair_target)
        with open(pair_checksum, "rb") as handle:
            self.assertEqual(handle.read(), old_pair_checksum)
        self.assertEqual(sorted(os.listdir(pair_dir)),
                         ["pair.json", "pair.json.sha256"])
        verify_dir = self._tmpdir()
        verify_target = os.path.join(verify_dir, "file.json")
        self._write_bytes(verify_target, source_bytes)
        missing_dir_checksum = os.path.join(verify_dir, "nodir", "x.sha256")
        code, out, err = self._run_cli_main(
            ["verify", "--target", verify_target,
             "--checksum-file", missing_dir_checksum])
        self.assertEqual(code, 1)
        self.assertIn("error:", err)
        self.assertNotIn("Traceback", out + err)
        self.assertFalse(os.path.exists(os.path.join(verify_dir, "nodir")))
        self.assertEqual(sorted(os.listdir(verify_dir)), ["file.json"])
        checksum_file = os.path.join(verify_dir, "file.json.sha256")
        self._write_bytes(checksum_file, ("%s  %s\n" % (
            digest, os.path.basename(verify_target))).encode("utf-8"))
        before_names = sorted(os.listdir(verify_dir))
        with open(verify_target, "rb") as handle:
            before_target = handle.read()
        with open(checksum_file, "rb") as handle:
            before_checksum = handle.read()
        code, out, err = self._run_cli_main(
            ["verify", "--target", verify_target, "--checksum-file",
             checksum_file])
        self.assertEqual(code, 0, err)
        self.assertEqual(sorted(os.listdir(verify_dir)), before_names)
        with open(verify_target, "rb") as handle:
            self.assertEqual(handle.read(), before_target)
        with open(checksum_file, "rb") as handle:
            self.assertEqual(handle.read(), before_checksum)

    def test_cli_max_shape_limits_int64_and_json_cap(self):
        directory = self._tmpdir()
        max_doc = self._max_shape_document()
        source_payload = accounts._encode_store_document(max_doc)
        self.assertLessEqual(len(source_payload), accounts.MAX_STORE_BYTES)
        self.assertGreater(len(source_payload), 1000000)
        max_source = os.path.join(directory, "max_shape.json")
        self._write_bytes(max_source, source_payload)
        max_sqlite = os.path.join(directory, "max_shape.sqlite")
        code, out, err = self._run_cli_main(
            ["migrate", "--source", max_source, "--source-backend", "json",
             "--target", max_sqlite, "--target-backend", "sqlite"])
        self.assertEqual(code, 0, err)
        self.assertIn("256 profile(s)", out)
        self.assertIn("12800 match(es)", out)
        self.assertIn("128 ban(s)", out)
        self.assertIn("128 report(s)", out)
        self.assertTrue(os.path.isfile(max_sqlite))
        self.assertLessEqual(os.path.getsize(max_sqlite), accounts.MAX_STORE_BYTES)
        if os.name == "posix":
            self.assertEqual(stat.S_IMODE(os.stat(max_sqlite).st_mode), 0o600)
        loaded = self._open(max_sqlite, backend="sqlite")
        self.assertFalse(loaded.recovered)
        self.assertIsNone(loaded.recovered_reason)
        self.assertEqual(loaded.get_profile("p000")["player_iid"], "p000")
        sample_history = loaded.list_matches("p000", 50)[0]
        expected_history = list(reversed(
            max_doc["profiles"]["p000"]["history"]))
        self.assertEqual(sample_history, expected_history)
        sample_bans = loaded.list_bans("h000")
        expected_bans = sorted(
            [ban for ban in max_doc["bans"] if ban["host"] == "h000"],
            key=lambda ban: (-ban["at"], ban["player"]))
        self.assertEqual(sample_bans, expected_bans)
        sample_reports = loaded.list_reports("h000")
        expected_reports = sorted(
            [item for item in max_doc["reports"] if item["host"] == "h000"],
            key=lambda item: int(item["id"][2:]), reverse=True)
        self.assertEqual(sample_reports, expected_reports)
        loaded.close()
        raw = sqlite3.connect(max_sqlite)
        try:
            counts = {table: raw.execute(
                "SELECT COUNT(*) FROM " + table).fetchone()[0]
                for table in ("profiles", "matches", "bans", "reports")}
            meta = dict(raw.execute("SELECT key, value FROM meta"))
        finally:
            raw.close()
        self.assertEqual(counts, {"profiles": 256, "matches": 12800,
                                  "bans": 128, "reports": 128})
        self.assertEqual(meta, {"schema_version": 1, "report_seq": 128})
        self.assertEqual([name for name in os.listdir(directory)
                          if name.startswith(".accounts-") or
                          name.endswith((".corrupt", "-journal", "-wal", "-shm"))],
                         [])
        max_json = os.path.join(directory, "max_shape_roundtrip.json")
        code, out, err = self._run_cli_main(
            ["migrate", "--source", max_sqlite, "--source-backend", "sqlite",
             "--target", max_json, "--target-backend", "json"])
        self.assertEqual(code, 0, err)
        self.assertLessEqual(os.path.getsize(max_json), accounts.MAX_STORE_BYTES)
        if os.name == "posix":
            self.assertEqual(stat.S_IMODE(os.stat(max_json).st_mode), 0o600)
        with open(max_json, "rb") as handle:
            roundtrip_payload = handle.read()
        roundtrip_doc = json.loads(roundtrip_payload.decode("utf-8"))
        self.assertEqual(accounts._canonical_document(roundtrip_doc),
                         accounts._canonical_document(max_doc))
        reloaded = self._open(max_json, backend="json")
        self.assertFalse(reloaded.recovered)
        self.assertEqual(reloaded.list_matches("p000", 50)[0], expected_history)
        self.assertEqual(reloaded.get_profile("p255")["display_name"], "P255")
        reloaded.close()
        self.assertEqual([name for name in os.listdir(directory)
                          if name.startswith(".accounts-") or
                          name.endswith((".corrupt", "-journal", "-wal", "-shm"))],
                         [])

        def minimal_profile_doc(**overrides):
            profile = {
                "player_iid": "p1", "display_name": "P1", "created_at": 0,
                "updated_at": 0, "level": 1, "xp": 0, "xp_total": 0,
                "xp_for_next_level": 100, "matches_played": 0, "wins": 0,
                "match_seq": 0, "history": []}
            profile.update(overrides)
            return {"schema_version": 1, "profiles": {"p1": profile},
                    "bans": [], "reports": [], "report_seq": 0}

        big_target = os.path.join(directory, "int64.sqlite")
        for label, overrides in (("match_seq", {"match_seq": 2 ** 63}),
                                 ("created_at", {"created_at": 2 ** 63})):
            big_source = os.path.join(directory, "int64_%s.json" % label)
            self._write_bytes(big_source, accounts._encode_store_document(
                minimal_profile_doc(**overrides)))
            code, out, err = self._run_cli_main(
                ["migrate", "--source", big_source, "--source-backend", "json",
                 "--target", big_target, "--target-backend", "sqlite"])
            self.assertEqual(code, 1, label)
            self.assertIn("SQLite integer out of range", err)
            self.assertNotIn("Traceback", out + err)
            self.assertFalse(os.path.exists(big_target))
            self.assertFalse(os.path.exists(big_source + ".corrupt"))
        surrogate_doc = minimal_profile_doc(display_name="bad\ud800name")
        surrogate_source = os.path.join(directory, "surrogate.json")
        surrogate_payload = (json.dumps(
            surrogate_doc, sort_keys=True, separators=(",", ":"),
            ensure_ascii=True) + "\n").encode("utf-8")
        self.assertIn(b"\\ud800", surrogate_payload)
        self._write_bytes(surrogate_source, surrogate_payload)
        for target_backend, suffix in (("sqlite", ".sqlite"), ("json", ".json")):
            surrogate_target = os.path.join(directory,
                                            "surrogate_out" + suffix)
            code, out, err = self._run_cli_main(
                ["migrate", "--source", surrogate_source, "--source-backend",
                 "json", "--target", surrogate_target, "--target-backend",
                 target_backend])
            self.assertEqual(code, 1, target_backend)
            self.assertIn("error:", err)
            self.assertNotIn("Traceback", out + err)
            self.assertFalse(os.path.exists(surrogate_target))
            self.assertFalse(os.path.exists(surrogate_source + ".corrupt"))
        over_source = os.path.join(directory, "over.json")
        base_payload = accounts._encode_store_document(accounts._empty_state())
        self._write_bytes(over_source,
                          base_payload + b" " * (accounts.MAX_STORE_BYTES + 1))
        over_target = os.path.join(directory, "over_out.sqlite")
        code, out, err = self._run_cli_main(
            ["migrate", "--source", over_source, "--source-backend", "json",
             "--target", over_target, "--target-backend", "sqlite"])
        self.assertEqual(code, 1)
        self.assertIn("exceeds max bytes", err)
        self.assertNotIn("Traceback", out + err)
        self.assertFalse(os.path.exists(over_target))
        self.assertFalse(os.path.exists(over_source + ".corrupt"))
        sqlite_over = os.path.join(directory, "over.sqlite")
        self._make_db(sqlite_over, inserts=self._meta_inserts())
        with open(sqlite_over, "ab") as handle:
            handle.write(b"\0" * accounts.MAX_STORE_BYTES)
        self.assertGreater(os.path.getsize(sqlite_over), accounts.MAX_STORE_BYTES)
        sqlite_over_target = os.path.join(directory, "over_sqlite_out.json")
        code, out, err = self._run_cli_main(
            ["migrate", "--source", sqlite_over, "--source-backend", "sqlite",
             "--target", sqlite_over_target, "--target-backend", "json"])
        self.assertEqual(code, 1)
        self.assertIn("exceeds max bytes", err)
        self.assertNotIn("Traceback", out + err)
        self.assertFalse(os.path.exists(sqlite_over_target))
        self.assertFalse(os.path.exists(sqlite_over + ".corrupt"))
        self.assertEqual([name for name in os.listdir(directory)
                          if name.startswith(".accounts-") or
                          name.endswith((".corrupt", "-journal", "-wal", "-shm"))],
                         [])



if __name__ == "__main__":
    unittest.main()
