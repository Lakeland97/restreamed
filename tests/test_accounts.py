#!/usr/bin/env python3
"""Offline tests for server-issued sessions, the account store and moderation.

The mock runs as a subprocess on an ephemeral loopback port; every store uses a
temporary directory and every server is closed in cleanup. No game, no network
outside 127.0.0.1 and no state under the user's home or the repository.
"""
import base64
import hashlib
import hmac
import http.client
import json
import os
import re
import shutil
import stat
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.parse
import urllib.request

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


if __name__ == "__main__":
    unittest.main()
