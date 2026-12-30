#!/usr/bin/env python3
"""Server-issued sessions, a bounded account store and moderation primitives.

Stdlib only, Python 3.9 or newer, import-safe (importing performs no I/O and
never touches the user's home directory). Three parts, plus a maintenance CLI:

  * SessionAuthority issues and verifies HS256 JWT-shaped tokens whose payload
    keeps the `user` claim the client decodes. Verification checks the exact
    shape, signature, expiry and a bounded in-memory revocation set.
  * AccountStore keeps profiles/progression/match history and host-scoped bans
    and reports in a JSON schema-version-1 document (the default, atomic replace
    and `.corrupt` quarantine) or an optional SQLite schema-version-1 database
    selected with `backend="sqlite"` (transactions, page-capped file,
    `.corrupt` quarantine). A store path is optional (in-memory when unset).
  * ModerationService keeps in-memory matches and delegates persistent bans and
    reports to the store; host authority is checked on mutations and listings
    are self-scoped reads.

Running the file directly provides `migrate` (JSON <-> SQLite or same-backend
copy), `backup` (verified copy with a SHA-256 sidecar) and `verify`; see
`python3 tools/accounts.py --help`.
"""
import argparse
import base64
import binascii
import copy
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import sys
import tempfile
import threading
import time
from pathlib import Path

SCHEMA_VERSION = 1
DEFAULT_SESSION_SECRET = "restreamed-dev-session-secret"
DEFAULT_SESSION_TTL = 3600
MAX_SESSION_TTL = 86400
MAX_TOKEN_LEN = 4096
MAX_REVOKED = 4096
MAX_USER_CLAIM = 128
MAX_STORE_BYTES = 4 * 1024 * 1024
MAX_PROFILES = 256
MAX_HISTORY = 50
DEFAULT_HISTORY_LIMIT = 20
MAX_BANS = 128
MAX_REPORTS = 128
MAX_DISPLAY_NAME = 32
MAX_MODE_LEN = 32
MAX_REASON = 200
MAX_MATCH_SCORE = 1000000
XP_PER_LEVEL = 100
WIN_XP = 100
LOSS_XP = 25
MAX_MODERATION_MATCHES = 64
DEFAULT_MATCH_CAPACITY = 4
MAX_MATCH_CAPACITY = 16
SQLITE_SCHEMA_VERSION = 1
SQLITE_PAGE_SIZE = 4096
SQLITE_BUSY_TIMEOUT_MS = 5000
JSON_BACKEND = "json"
SQLITE_BACKEND = "sqlite"
_BACKENDS = (JSON_BACKEND, SQLITE_BACKEND)

_SQLITE_DDL = (
    "CREATE TABLE meta (key TEXT PRIMARY KEY, value INTEGER NOT NULL) WITHOUT ROWID",
    """CREATE TABLE profiles (
    player_iid TEXT NOT NULL PRIMARY KEY,
    display_name TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    level INTEGER NOT NULL,
    xp INTEGER NOT NULL,
    xp_total INTEGER NOT NULL,
    xp_for_next_level INTEGER NOT NULL,
    matches_played INTEGER NOT NULL,
    wins INTEGER NOT NULL,
    match_seq INTEGER NOT NULL
  )""",
    """CREATE TABLE matches (
    player_iid TEXT NOT NULL,
    seq INTEGER NOT NULL,
    at INTEGER NOT NULL,
    mode TEXT NOT NULL,
    result TEXT NOT NULL,
    score INTEGER NOT NULL,
    xp_awarded INTEGER NOT NULL,
    level INTEGER NOT NULL,
    xp INTEGER NOT NULL,
    xp_total INTEGER NOT NULL,
    xp_for_next_level INTEGER NOT NULL,
    PRIMARY KEY (player_iid, seq),
    FOREIGN KEY (player_iid) REFERENCES profiles(player_iid) ON DELETE CASCADE
  )""",
    """CREATE TABLE bans (
    host TEXT NOT NULL,
    player TEXT NOT NULL,
    reason TEXT NOT NULL,
    at INTEGER NOT NULL,
    PRIMARY KEY (host, player)
  )""",
    """CREATE TABLE reports (
    seq INTEGER PRIMARY KEY,
    at INTEGER NOT NULL,
    host TEXT NOT NULL,
    room TEXT NOT NULL,
    reporter TEXT NOT NULL,
    target TEXT NOT NULL,
    reason TEXT NOT NULL,
    status TEXT NOT NULL
  )""",
    "CREATE INDEX idx_bans_host_order ON bans(host, at DESC, player ASC)",
    "CREATE INDEX idx_reports_host_seq ON reports(host, seq DESC)",
)

_MAX_SECRET = 256
_JTI = re.compile(r"^[0-9a-f]{32}\Z")
_MODE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}\Z")
_PLAYER = re.compile(r"^[A-Za-z0-9_.-]{1,64}\Z")
_B64URL = re.compile(r"^[A-Za-z0-9_-]+={0,2}\Z")


class AccountError(ValueError):
    """Base class for account/session/store/moderation failures."""


class SessionError(AccountError):
    """A session authority failure."""


class TokenError(SessionError):
    """A malformed, tampered, expired or revoked session token."""


class StoreError(AccountError):
    """An account store I/O or persistence failure."""


class LimitError(StoreError):
    """A bounded store collection or encoded document exceeds its limit."""


class ValidationError(AccountError):
    """An invalid input value or request shape."""


class ForbiddenError(AccountError):
    """An authority or membership refusal."""


class NotFoundError(AccountError):
    """A missing match, member or ticket."""


class ConflictError(AccountError):
    """A capacity, match-limit or state conflict."""


def _has_control(value):
    for ch in value:
        code = ord(ch)
        if code < 32 or code == 127:
            return True
    return False


def _valid_utf8(value):
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True


def _is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def _valid_id(value, label):
    if not isinstance(value, str) or not value or len(value) > MAX_USER_CLAIM:
        raise ValidationError("%s must be a non-empty string of at most %d chars"
                              % (label, MAX_USER_CLAIM))
    if _has_control(value):
        raise ValidationError("%s must not contain control characters" % label)
    if not _valid_utf8(value):
        raise ValidationError("%s must be valid UTF-8" % label)
    return value


def _valid_display_name(value):
    if not isinstance(value, str):
        raise ValidationError("display name must be a string")
    if _has_control(value):
        raise ValidationError("display name must not contain control characters")
    if not _valid_utf8(value):
        raise ValidationError("display name must be valid UTF-8")
    name = value.strip()
    if not name or len(name) > MAX_DISPLAY_NAME:
        raise ValidationError("display name must be 1-%d characters" % MAX_DISPLAY_NAME)
    return name


def _sanitize_display_name(player_iid):
    text = "".join(ch for ch in player_iid
                   if ord(ch) >= 32 and ord(ch) != 127 and _valid_utf8(ch)).strip()
    if len(text) > MAX_DISPLAY_NAME:
        text = text[:MAX_DISPLAY_NAME]
    return text or "Player"


def env_secret(env=None):
    """The session signing secret from GUL_SESSION_SECRET, or the dev default."""
    source = os.environ if env is None else env
    value = (source.get("GUL_SESSION_SECRET") or "").strip()
    return value or DEFAULT_SESSION_SECRET


class SessionAuthority:
    """Issues, verifies and revokes HS256 JWT-shaped session tokens."""

    def __init__(self, secret=None, ttl=DEFAULT_SESSION_TTL, clock=time.time,
                 max_revoked=MAX_REVOKED):
        if secret is None:
            secret = DEFAULT_SESSION_SECRET
        if not isinstance(secret, str) or not secret or len(secret) > _MAX_SECRET:
            raise ValidationError("session secret must be a non-empty string of at most %d chars"
                                  % _MAX_SECRET)
        if _has_control(secret):
            raise ValidationError("session secret must not contain control characters")
        if not _valid_utf8(secret):
            raise ValidationError("session secret must be valid UTF-8")
        if not _is_int(ttl) or not 1 <= ttl <= MAX_SESSION_TTL:
            raise ValidationError("session ttl must be an integer between 1 and %d"
                                  % MAX_SESSION_TTL)
        if not _is_int(max_revoked) or max_revoked < 1:
            raise ValidationError("max_revoked must be a positive integer")
        self._secret = secret
        self._ttl = ttl
        self._clock = clock
        self._max_revoked = max_revoked
        self._revoked = {}
        self._lock = threading.RLock()

    def _now(self, now):
        if now is None:
            return int(self._clock())
        if isinstance(now, bool) or not isinstance(now, (int, float)):
            raise ValidationError("clock value must be a number")
        return int(now)

    def _valid_ttl(self, ttl):
        if not _is_int(ttl) or not 1 <= ttl <= MAX_SESSION_TTL:
            raise ValidationError("session ttl must be an integer between 1 and %d"
                                  % MAX_SESSION_TTL)
        return ttl

    def _sign(self, signing_input):
        digest = hmac.new(self._secret.encode("utf-8"), signing_input.encode("ascii"),
                          hashlib.sha256).digest()
        return base64.urlsafe_b64encode(digest).decode("ascii")

    def issue(self, user, now=None, ttl=None):
        if not isinstance(user, str) or not user or len(user) > MAX_USER_CLAIM:
            raise ValidationError("user must be a non-empty string of at most %d chars"
                                  % MAX_USER_CLAIM)
        if _has_control(user):
            raise ValidationError("user must not contain control characters")
        ttl_value = self._ttl if ttl is None else self._valid_ttl(ttl)
        iat = self._now(now)
        header = {"alg": "HS256", "typ": "JWT"}
        payload = {"user": user, "iat": iat, "exp": iat + ttl_value,
                   "jti": secrets.token_hex(16)}
        header_b64 = base64.urlsafe_b64encode(
            json.dumps(header, separators=(",", ":"), sort_keys=True).encode("utf-8")
        ).decode("ascii")
        payload_b64 = base64.urlsafe_b64encode(
            json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
        ).decode("ascii")
        signing_input = "%s.%s" % (header_b64, payload_b64)
        return "%s.%s" % (signing_input, self._sign(signing_input))

    def _decode_segment(self, segment):
        if not segment or not _B64URL.match(segment):
            raise TokenError("invalid token encoding")
        try:
            decoded = base64.b64decode(segment.encode("ascii"), altchars=b"-_",
                                       validate=True)
        except (binascii.Error, ValueError):
            raise TokenError("invalid token encoding")
        return decoded

    def _loads_strict(self, data):
        def pairs(items):
            result = {}
            for key, value in items:
                if key in result:
                    raise ValueError("duplicate key")
                result[key] = value
            return result
        try:
            text = data.decode("utf-8")
            return json.loads(text, object_pairs_hook=pairs)
        except (UnicodeDecodeError, ValueError, RecursionError):
            raise TokenError("invalid token JSON")

    def _verify(self, token, now=None, check_revoked=True):
        if not isinstance(token, str) or not token or len(token) > MAX_TOKEN_LEN:
            raise TokenError("invalid token length")
        if not token.isascii():
            raise TokenError("invalid token encoding")
        parts = token.split(".")
        if len(parts) != 3 or any(not part for part in parts):
            raise TokenError("invalid token shape")
        header_b64, payload_b64, sig_b64 = parts
        header = self._loads_strict(self._decode_segment(header_b64))
        if header != {"alg": "HS256", "typ": "JWT"}:
            raise TokenError("unsupported token header")
        payload = self._loads_strict(self._decode_segment(payload_b64))
        if not isinstance(payload, dict) or set(payload) != {"user", "iat", "exp", "jti"}:
            raise TokenError("invalid token claims")
        user, iat, exp, jti = payload["user"], payload["iat"], payload["exp"], payload["jti"]
        if not isinstance(user, str) or not user or len(user) > MAX_USER_CLAIM:
            raise TokenError("invalid token user")
        if _has_control(user):
            raise TokenError("invalid token user")
        if not _is_int(iat) or not _is_int(exp) or exp <= iat:
            raise TokenError("invalid token timestamps")
        if not isinstance(jti, str) or not _JTI.match(jti):
            raise TokenError("invalid token id")
        expected = self._sign("%s.%s" % (header_b64, payload_b64))
        if not hmac.compare_digest(sig_b64.encode("ascii"), expected.encode("ascii")):
            raise TokenError("bad token signature")
        current = self._now(now)
        if current >= exp:
            raise TokenError("token expired")
        if check_revoked:
            with self._lock:
                self._prune_locked(current)
                revoked = jti in self._revoked
            if revoked:
                raise TokenError("token revoked")
        return {"user": user, "iat": iat, "exp": exp, "jti": jti}

    def verify(self, token, now=None):
        return self._verify(token, now=now, check_revoked=True)

    def _prune_locked(self, now):
        for jti in [key for key, exp in self._revoked.items() if exp <= now]:
            del self._revoked[jti]

    def revoke_claims(self, claims, now=None):
        if not isinstance(claims, dict) or "jti" not in claims or "exp" not in claims:
            raise TokenError("invalid token claims")
        jti, exp = claims["jti"], claims["exp"]
        if not isinstance(jti, str) or not _JTI.match(jti) or not _is_int(exp):
            raise TokenError("invalid token claims")
        current = self._now(now)
        with self._lock:
            self._prune_locked(current)
            if jti in self._revoked:
                return
            if len(self._revoked) >= self._max_revoked:
                raise SessionError("revocation list full")
            self._revoked[jti] = exp

    def revoke(self, token, now=None):
        claims = self._verify(token, now=now, check_revoked=False)
        self.revoke_claims(claims, now=now)
        return claims


_PROFILE_KEYS = ("player_iid", "display_name", "created_at", "updated_at", "level", "xp",
                 "xp_total", "xp_for_next_level", "matches_played", "wins", "match_seq",
                 "history")
_PROFILE_DOC_KEYS = frozenset(_PROFILE_KEYS)
_PUBLIC_PROFILE_KEYS = ("player_iid", "display_name", "level", "xp", "xp_total",
                        "xp_for_next_level", "matches_played", "wins", "created_at",
                        "updated_at")
_MATCH_ENTRY_KEYS = frozenset({"id", "at", "mode", "result", "score", "xp_awarded",
                               "level", "xp", "xp_total", "xp_for_next_level"})
_BAN_KEYS = frozenset({"host", "player", "reason", "at"})
_REPORT_KEYS = frozenset({"id", "at", "host", "room", "reporter", "target", "reason",
                          "status"})
_DOC_KEYS = frozenset({"schema_version", "profiles", "bans", "reports", "report_seq"})
_MATCH_ID = re.compile(r"^m([0-9]+)\Z")
_REPORT_ID = re.compile(r"^rp([0-9]+)\Z")


def _empty_state():
    return {"schema_version": SCHEMA_VERSION, "profiles": {}, "bans": [], "reports": [],
            "report_seq": 0}


def _encode_store_document(document):
    return (json.dumps(document, sort_keys=True, separators=(",", ":"),
                       ensure_ascii=False) + "\n").encode("utf-8")


def _json_no_duplicates(items):
    result = {}
    for key, value in items:
        if key in result:
            raise ValueError("duplicate key %r" % key)
        result[key] = value
    return result


def _validate_ban_reason(reason):
    if not isinstance(reason, str):
        raise ValidationError("reason must be a string")
    if _has_control(reason):
        raise ValidationError("reason must not contain control characters")
    if not _valid_utf8(reason):
        raise ValidationError("reason must be valid UTF-8")
    stripped = reason.strip()
    if len(stripped) > MAX_REASON:
        raise ValidationError("reason must be at most %d characters" % MAX_REASON)
    return stripped


def _validate_report_reason(reason):
    if not isinstance(reason, str):
        raise ValidationError("reason must be a string")
    if _has_control(reason):
        raise ValidationError("reason must not contain control characters")
    if not _valid_utf8(reason):
        raise ValidationError("reason must be valid UTF-8")
    stripped = reason.strip()
    if not stripped or len(stripped) > MAX_REASON:
        raise ValidationError("reason must be 1-%d characters" % MAX_REASON)
    return stripped


def _validate_room(room):
    if not isinstance(room, str) or _has_control(room):
        raise ValidationError("room must be a non-empty string of at most 64 chars")
    if not _valid_utf8(room):
        raise ValidationError("room must be valid UTF-8")
    stripped = room.strip()
    if not stripped or len(stripped) > 64:
        raise ValidationError("room must be a non-empty string of at most 64 chars")
    return stripped


def _public_profile(profile):
    return {key: copy.deepcopy(profile[key]) for key in _PUBLIC_PROFILE_KEYS}


def _initial_display_name(player_iid, default_display_name=None):
    if default_display_name is not None:
        try:
            return _valid_display_name(default_display_name)
        except ValidationError:
            pass
    return _sanitize_display_name(player_iid)


def _new_profile_document(player_iid, display_name, now):
    return {
        "player_iid": player_iid,
        "display_name": display_name,
        "created_at": now,
        "updated_at": now,
        "level": 1,
        "xp": 0,
        "xp_total": 0,
        "xp_for_next_level": XP_PER_LEVEL,
        "matches_played": 0,
        "wins": 0,
        "match_seq": 0,
        "history": [],
    }


def _validate_non_negative_int(value, label):
    if not _is_int(value) or value < 0:
        raise ValidationError("%s must be a non-negative integer" % label)
    return value


def _validate_document(doc, max_profiles, max_history, max_bans, max_reports):
    if not isinstance(doc, dict) or set(doc) != _DOC_KEYS:
        raise ValidationError("invalid top-level document shape")
    if not _is_int(doc["schema_version"]) or doc["schema_version"] != SCHEMA_VERSION:
        raise ValidationError("unsupported schema version")
    profiles = doc["profiles"]
    if not isinstance(profiles, dict) or len(profiles) > max_profiles:
        raise ValidationError("invalid profiles map")
    for key, profile in profiles.items():
        _valid_id(key, "player_iid")
        if not isinstance(profile, dict) or set(profile) != _PROFILE_DOC_KEYS:
            raise ValidationError("invalid profile shape")
        if profile["player_iid"] != key:
            raise ValidationError("profile key mismatch")
        if _valid_display_name(profile["display_name"]) != profile["display_name"]:
            raise ValidationError("invalid profile display name")
        _validate_non_negative_int(profile["created_at"], "created_at")
        _validate_non_negative_int(profile["updated_at"], "updated_at")
        xp_total = _validate_non_negative_int(profile["xp_total"], "xp_total")
        if not _is_int(profile["xp"]) or not 0 <= profile["xp"] < XP_PER_LEVEL:
            raise ValidationError("invalid xp")
        if profile["xp"] != xp_total % XP_PER_LEVEL:
            raise ValidationError("xp does not match xp_total")
        if not _is_int(profile["level"]) or profile["level"] != 1 + xp_total // XP_PER_LEVEL:
            raise ValidationError("invalid level")
        if (not _is_int(profile["xp_for_next_level"])
                or profile["xp_for_next_level"] != XP_PER_LEVEL):
            raise ValidationError("invalid xp_for_next_level")
        matches_played = _validate_non_negative_int(profile["matches_played"], "matches_played")
        wins = _validate_non_negative_int(profile["wins"], "wins")
        if wins > matches_played:
            raise ValidationError("wins exceed matches_played")
        match_seq = _validate_non_negative_int(profile["match_seq"], "match_seq")
        if match_seq < matches_played:
            raise ValidationError("invalid match_seq")
        history = profile["history"]
        if not isinstance(history, list) or len(history) > max_history:
            raise ValidationError("invalid history")
        last_number = 0
        for entry in history:
            if not isinstance(entry, dict) or set(entry) != _MATCH_ENTRY_KEYS:
                raise ValidationError("invalid history entry shape")
            match_id = entry["id"]
            if not isinstance(match_id, str):
                raise ValidationError("invalid match id")
            match = _MATCH_ID.match(match_id)
            if match is None:
                raise ValidationError("invalid match id")
            number = int(match.group(1))
            if number < 1 or number <= last_number or number > match_seq:
                raise ValidationError("invalid match id order")
            last_number = number
            _validate_non_negative_int(entry["at"], "match at")
            if not isinstance(entry["mode"], str) or not _MODE.match(entry["mode"]):
                raise ValidationError("invalid match mode")
            if entry["result"] not in ("win", "loss"):
                raise ValidationError("invalid match result")
            if (not _is_int(entry["score"]) or not 0 <= entry["score"] <= MAX_MATCH_SCORE):
                raise ValidationError("invalid match score")
            expected_award = WIN_XP if entry["result"] == "win" else LOSS_XP
            if entry["xp_awarded"] != expected_award:
                raise ValidationError("invalid xp_awarded")
            entry_total = _validate_non_negative_int(entry["xp_total"], "entry xp_total")
            if entry_total < expected_award:
                raise ValidationError("invalid entry xp_total")
            if not _is_int(entry["xp"]) or entry["xp"] != entry_total % XP_PER_LEVEL:
                raise ValidationError("invalid entry xp")
            if not _is_int(entry["level"]) or entry["level"] != 1 + entry_total // XP_PER_LEVEL:
                raise ValidationError("invalid entry level")
            if (not _is_int(entry["xp_for_next_level"])
                    or entry["xp_for_next_level"] != XP_PER_LEVEL):
                raise ValidationError("invalid entry xp_for_next_level")
    bans = doc["bans"]
    if not isinstance(bans, list) or len(bans) > max_bans:
        raise ValidationError("invalid bans list")
    seen_bans = set()
    for ban in bans:
        if not isinstance(ban, dict) or set(ban) != _BAN_KEYS:
            raise ValidationError("invalid ban shape")
        host = _valid_id(ban["host"], "host")
        player = _valid_id(ban["player"], "player")
        if host == player:
            raise ValidationError("ban host equals player")
        if not isinstance(ban["reason"], str) or _has_control(ban["reason"]):
            raise ValidationError("invalid ban reason")
        if len(ban["reason"]) > MAX_REASON or ban["reason"] != ban["reason"].strip():
            raise ValidationError("invalid ban reason")
        _validate_non_negative_int(ban["at"], "ban at")
        key = (host, player)
        if key in seen_bans:
            raise ValidationError("duplicate ban")
        seen_bans.add(key)
    reports = doc["reports"]
    if not isinstance(reports, list) or len(reports) > max_reports:
        raise ValidationError("invalid reports list")
    seen_reports = set()
    max_report_id = 0
    for report in reports:
        if not isinstance(report, dict) or set(report) != _REPORT_KEYS:
            raise ValidationError("invalid report shape")
        report_id = report["id"]
        if not isinstance(report_id, str):
            raise ValidationError("invalid report id")
        match = _REPORT_ID.match(report_id)
        if match is None:
            raise ValidationError("invalid report id")
        number = int(match.group(1))
        if number < 1 or report_id in seen_reports:
            raise ValidationError("invalid report id")
        seen_reports.add(report_id)
        max_report_id = max(max_report_id, number)
        _validate_non_negative_int(report["at"], "report at")
        _valid_id(report["host"], "host")
        _valid_id(report["reporter"], "reporter")
        _valid_id(report["target"], "target")
        if report["reporter"] == report["target"]:
            raise ValidationError("report reporter equals target")
        _validate_room(report["room"])
        if _validate_report_reason(report["reason"]) != report["reason"]:
            raise ValidationError("invalid report reason")
        if report["status"] != "open":
            raise ValidationError("invalid report status")
    report_seq = _validate_non_negative_int(doc["report_seq"], "report_seq")
    if max_report_id > report_seq:
        raise ValidationError("report_seq below report ids")
    return doc


def _normalize_backend(backend):
    if backend is None:
        return JSON_BACKEND
    if not isinstance(backend, str):
        raise ValidationError("backend must be json or sqlite")
    value = backend.strip().lower()
    if not value:
        return JSON_BACKEND
    if value not in _BACKENDS:
        raise ValidationError("backend must be json or sqlite")
    return value


class AccountStore:
    """Bounded account store: JSON document (default) or optional SQLite backend."""

    def __init__(self, path=None, clock=time.time, max_profiles=MAX_PROFILES,
                 max_history=MAX_HISTORY, max_bans=MAX_BANS, max_reports=MAX_REPORTS,
                 max_bytes=MAX_STORE_BYTES, backend="json"):
        if not callable(clock):
            raise ValidationError("clock must be callable")
        for label, value in (("max_profiles", max_profiles), ("max_history", max_history),
                             ("max_bans", max_bans), ("max_reports", max_reports),
                             ("max_bytes", max_bytes)):
            if not _is_int(value) or value < 1:
                raise ValidationError("%s must be a positive integer" % label)
        self.clock = clock
        self.max_profiles = max_profiles
        self.max_history = max_history
        self.max_bans = max_bans
        self.max_reports = max_reports
        self.max_bytes = max_bytes
        self.backend = _normalize_backend(backend)
        self.path = self._normalize_path(path)
        self._lock = threading.RLock()
        self._state = _empty_state()
        self._sqlite = None
        self.recovered = False
        self.recovered_reason = None
        if self.backend == SQLITE_BACKEND:
            self._state = None
            self._sqlite = _SqliteAccountStore(self)
            self.recovered = self._sqlite.recovered
            self.recovered_reason = self._sqlite.recovered_reason
            return
        if self.path is not None and os.path.exists(self.path):
            self._load_existing()

    @staticmethod
    def _normalize_path(path):
        if path is None:
            return None
        raw = os.fspath(path)
        if isinstance(raw, bytes):
            raw = raw.decode("utf-8")
        if not isinstance(raw, str):
            raise StoreError("account store path must be a string")
        stripped = raw.strip()
        return stripped or None

    def _load_existing(self):
        path = self.path
        if os.path.isdir(path):
            raise StoreError("account store path is a directory: %s" % path)
        try:
            with open(path, "rb") as handle:
                data = handle.read(self.max_bytes + 1)
        except OSError as exc:
            raise StoreError("cannot read account store: %s" % exc)
        reason = None
        document = None
        if len(data) > self.max_bytes:
            reason = "store exceeds max bytes (%d)" % self.max_bytes
        else:
            try:
                text = data.decode("utf-8")
            except UnicodeDecodeError:
                reason = "invalid UTF-8"
            else:
                try:
                    document = json.loads(text, object_pairs_hook=_json_no_duplicates)
                except (ValueError, RecursionError) as exc:
                    reason = "invalid JSON: %s" % exc
                else:
                    try:
                        _validate_document(document, self.max_profiles, self.max_history,
                                           self.max_bans, self.max_reports)
                    except (ValidationError, TypeError, ValueError) as exc:
                        reason = "invalid schema: %s" % exc
        if reason is None:
            self._state = document
            return
        try:
            os.replace(path, path + ".corrupt")
        except OSError as exc:
            raise StoreError("cannot quarantine account store: %s" % exc)
        self.recovered = True
        self.recovered_reason = reason
        self._state = _empty_state()

    def _encode_state(self, state):
        return _encode_store_document(state)

    def _save_candidate_locked(self, candidate):
        payload = self._encode_state(candidate)
        if len(payload) > self.max_bytes:
            raise LimitError("account store exceeds max bytes")
        if self.path is not None:
            parent = os.path.dirname(os.path.abspath(self.path))
            temp_path = None
            try:
                os.makedirs(parent, exist_ok=True)
                fd, temp_path = tempfile.mkstemp(prefix=".accounts-", suffix=".tmp",
                                                 dir=parent)
                try:
                    with os.fdopen(fd, "wb") as handle:
                        handle.write(payload)
                        handle.flush()
                        os.fsync(handle.fileno())
                    try:
                        os.chmod(temp_path, 0o600)
                    except OSError:
                        pass
                    os.replace(temp_path, self.path)
                    temp_path = None
                finally:
                    if temp_path is not None:
                        try:
                            os.unlink(temp_path)
                        except OSError:
                            pass
            except OSError as exc:
                raise StoreError("cannot write account store: %s" % exc)
        self._state = candidate

    def get_profile(self, player_iid, default_display_name=None):
        if self._sqlite is not None:
            return self._sqlite.get_profile(player_iid, default_display_name)
        player_iid = _valid_id(player_iid, "player_iid")
        with self._lock:
            existing = self._state["profiles"].get(player_iid)
            if existing is not None:
                return _public_profile(existing)
            if len(self._state["profiles"]) >= self.max_profiles:
                raise LimitError("profile limit reached")
            candidate = copy.deepcopy(self._state)
            now = int(self.clock())
            profile = _new_profile_document(
                player_iid, _initial_display_name(player_iid, default_display_name), now)
            candidate["profiles"][player_iid] = profile
            self._save_candidate_locked(candidate)
            return _public_profile(profile)

    def update_profile(self, player_iid, display_name):
        if self._sqlite is not None:
            return self._sqlite.update_profile(player_iid, display_name)
        player_iid = _valid_id(player_iid, "player_iid")
        display_name = _valid_display_name(display_name)
        with self._lock:
            candidate = copy.deepcopy(self._state)
            profile = candidate["profiles"].get(player_iid)
            now = int(self.clock())
            if profile is None:
                if len(candidate["profiles"]) >= self.max_profiles:
                    raise LimitError("profile limit reached")
                profile = _new_profile_document(
                    player_iid, _initial_display_name(player_iid), now)
                candidate["profiles"][player_iid] = profile
            profile["display_name"] = display_name
            profile["updated_at"] = now
            self._save_candidate_locked(candidate)
            return _public_profile(profile)

    def record_match(self, player_iid, mode, result, score):
        if self._sqlite is not None:
            return self._sqlite.record_match(player_iid, mode, result, score)
        player_iid = _valid_id(player_iid, "player_iid")
        if not isinstance(mode, str) or not _MODE.match(mode):
            raise ValidationError("mode must match ^[a-z0-9][a-z0-9_-]{0,31}$")
        if result not in ("win", "loss"):
            raise ValidationError("result must be win or loss")
        if not _is_int(score) or not 0 <= score <= MAX_MATCH_SCORE:
            raise ValidationError("score must be an integer between 0 and %d"
                                  % MAX_MATCH_SCORE)
        with self._lock:
            candidate = copy.deepcopy(self._state)
            profile = candidate["profiles"].get(player_iid)
            now = int(self.clock())
            if profile is None:
                if len(candidate["profiles"]) >= self.max_profiles:
                    raise LimitError("profile limit reached")
                profile = _new_profile_document(
                    player_iid, _initial_display_name(player_iid), now)
                candidate["profiles"][player_iid] = profile
            award = WIN_XP if result == "win" else LOSS_XP
            profile["xp_total"] += award
            profile["level"] = 1 + profile["xp_total"] // XP_PER_LEVEL
            profile["xp"] = profile["xp_total"] % XP_PER_LEVEL
            profile["xp_for_next_level"] = XP_PER_LEVEL
            profile["match_seq"] += 1
            profile["matches_played"] += 1
            if result == "win":
                profile["wins"] += 1
            match = {
                "id": "m%d" % profile["match_seq"],
                "at": now,
                "mode": mode,
                "result": result,
                "score": score,
                "xp_awarded": award,
                "level": profile["level"],
                "xp": profile["xp"],
                "xp_total": profile["xp_total"],
                "xp_for_next_level": profile["xp_for_next_level"],
            }
            profile["history"].append(match)
            if len(profile["history"]) > self.max_history:
                profile["history"] = profile["history"][-self.max_history:]
            profile["updated_at"] = now
            self._save_candidate_locked(candidate)
            return _public_profile(profile), copy.deepcopy(match)

    def list_matches(self, player_iid, limit=DEFAULT_HISTORY_LIMIT):
        if self._sqlite is not None:
            return self._sqlite.list_matches(player_iid, limit)
        player_iid = _valid_id(player_iid, "player_iid")
        if not _is_int(limit) or not 1 <= limit <= self.max_history:
            raise ValidationError("limit must be an integer between 1 and %d"
                                  % self.max_history)
        with self._lock:
            profile = self._state["profiles"].get(player_iid)
            if profile is None:
                return [], self.max_history
            matches = [copy.deepcopy(entry) for entry in reversed(profile["history"])]
            return matches[:limit], self.max_history

    def add_ban(self, host, player, reason=""):
        if self._sqlite is not None:
            return self._sqlite.add_ban(host, player, reason)
        host = _valid_id(host, "host")
        player = _valid_id(player, "player")
        if host == player:
            raise ValidationError("host and player must differ")
        reason = _validate_ban_reason(reason)
        with self._lock:
            candidate = copy.deepcopy(self._state)
            bans = candidate["bans"]
            now = int(self.clock())
            existing = None
            for ban in bans:
                if ban["host"] == host and ban["player"] == player:
                    existing = ban
                    break
            if existing is not None:
                existing["reason"] = reason
                existing["at"] = now
                result = existing
            else:
                if len(bans) >= self.max_bans:
                    raise LimitError("ban list full")
                result = {"host": host, "player": player, "reason": reason, "at": now}
                bans.append(result)
            self._save_candidate_locked(candidate)
            return copy.deepcopy(result)

    def list_bans(self, host):
        if self._sqlite is not None:
            return self._sqlite.list_bans(host)
        host = _valid_id(host, "host")
        with self._lock:
            rows = [copy.deepcopy(ban) for ban in self._state["bans"]
                    if ban["host"] == host]
        rows.sort(key=lambda ban: (-ban["at"], ban["player"]))
        return rows

    def is_banned(self, host, player):
        if self._sqlite is not None:
            return self._sqlite.is_banned(host, player)
        host = _valid_id(host, "host")
        player = _valid_id(player, "player")
        with self._lock:
            return any(ban["host"] == host and ban["player"] == player
                       for ban in self._state["bans"])

    def add_report(self, host, room, reporter, target, reason):
        if self._sqlite is not None:
            return self._sqlite.add_report(host, room, reporter, target, reason)
        host = _valid_id(host, "host")
        reporter = _valid_id(reporter, "reporter")
        target = _valid_id(target, "target")
        if reporter == target:
            raise ValidationError("reporter and target must differ")
        room = _validate_room(room)
        reason = _validate_report_reason(reason)
        with self._lock:
            if len(self._state["reports"]) >= self.max_reports:
                raise LimitError("report queue full")
            candidate = copy.deepcopy(self._state)
            candidate["report_seq"] += 1
            report = {
                "id": "rp%d" % candidate["report_seq"],
                "at": int(self.clock()),
                "host": host,
                "room": room,
                "reporter": reporter,
                "target": target,
                "reason": reason,
                "status": "open",
            }
            candidate["reports"].append(report)
            self._save_candidate_locked(candidate)
            return copy.deepcopy(report)

    def list_reports(self, host, limit=None):
        if self._sqlite is not None:
            return self._sqlite.list_reports(host, limit)
        host = _valid_id(host, "host")
        if limit is None:
            limit = self.max_reports
        elif not _is_int(limit) or not 1 <= limit <= self.max_reports:
            raise ValidationError("limit must be an integer between 1 and %d"
                                  % self.max_reports)
        with self._lock:
            rows = [copy.deepcopy(report) for report in self._state["reports"]
                    if report["host"] == host]
        rows.sort(key=lambda report: int(report["id"][2:]), reverse=True)
        return rows[:limit]

    def close(self):
        """Release resources; idempotent (a JSON store holds no open handle)."""
        if self._sqlite is not None:
            self._sqlite.close()


class _InvalidSqliteStore(Exception):
    """Internal marker for a quarantinable SQLite file problem."""


class _SqliteAccountStore:
    """SQLite schema-version-1 implementation behind AccountStore.

    One connection per store guarded by the AccountStore RLock; every mutation
    runs in one explicit transaction with guarded rollback and a pre-commit
    page cap check.
    """

    _PROFILE_COLUMNS = ("player_iid", "display_name", "created_at", "updated_at", "level",
                        "xp", "xp_total", "xp_for_next_level", "matches_played", "wins",
                        "match_seq")
    _PROFILE_SELECT = ", ".join(_PROFILE_COLUMNS)
    _TABLE_INFO = {
        "meta": [
            ("key", "TEXT", 1, None, 1),
            ("value", "INTEGER", 1, None, 0),
        ],
        "profiles": [
            ("player_iid", "TEXT", 1, None, 1),
            ("display_name", "TEXT", 1, None, 0),
            ("created_at", "INTEGER", 1, None, 0),
            ("updated_at", "INTEGER", 1, None, 0),
            ("level", "INTEGER", 1, None, 0),
            ("xp", "INTEGER", 1, None, 0),
            ("xp_total", "INTEGER", 1, None, 0),
            ("xp_for_next_level", "INTEGER", 1, None, 0),
            ("matches_played", "INTEGER", 1, None, 0),
            ("wins", "INTEGER", 1, None, 0),
            ("match_seq", "INTEGER", 1, None, 0),
        ],
        "matches": [
            ("player_iid", "TEXT", 1, None, 1),
            ("seq", "INTEGER", 1, None, 2),
            ("at", "INTEGER", 1, None, 0),
            ("mode", "TEXT", 1, None, 0),
            ("result", "TEXT", 1, None, 0),
            ("score", "INTEGER", 1, None, 0),
            ("xp_awarded", "INTEGER", 1, None, 0),
            ("level", "INTEGER", 1, None, 0),
            ("xp", "INTEGER", 1, None, 0),
            ("xp_total", "INTEGER", 1, None, 0),
            ("xp_for_next_level", "INTEGER", 1, None, 0),
        ],
        "bans": [
            ("host", "TEXT", 1, None, 1),
            ("player", "TEXT", 1, None, 2),
            ("reason", "TEXT", 1, None, 0),
            ("at", "INTEGER", 1, None, 0),
        ],
        "reports": [
            ("seq", "INTEGER", 0, None, 1),
            ("at", "INTEGER", 1, None, 0),
            ("host", "TEXT", 1, None, 0),
            ("room", "TEXT", 1, None, 0),
            ("reporter", "TEXT", 1, None, 0),
            ("target", "TEXT", 1, None, 0),
            ("reason", "TEXT", 1, None, 0),
            ("status", "TEXT", 1, None, 0),
        ],
    }
    _INDEX_LIST = {
        "meta": {("sqlite_autoindex_meta_1", 1, "pk", 0)},
        "profiles": {("sqlite_autoindex_profiles_1", 1, "pk", 0)},
        "matches": {("sqlite_autoindex_matches_1", 1, "pk", 0)},
        "bans": {("idx_bans_host_order", 0, "c", 0),
                 ("sqlite_autoindex_bans_1", 1, "pk", 0)},
        "reports": {("idx_reports_host_seq", 0, "c", 0)},
    }
    _INDEX_XINFO = {
        "sqlite_autoindex_meta_1": [("key", 0)],
        "sqlite_autoindex_profiles_1": [("player_iid", 0)],
        "sqlite_autoindex_matches_1": [("player_iid", 0), ("seq", 0)],
        "sqlite_autoindex_bans_1": [("host", 0), ("player", 0)],
        "idx_bans_host_order": [("host", 0), ("at", 1), ("player", 0)],
        "idx_reports_host_seq": [("host", 0), ("seq", 1)],
    }

    def __init__(self, store):
        self.store = store
        self._lock = store._lock
        self._conn = None
        self.recovered = False
        self.recovered_reason = None
        if self.store.path is not None and os.path.exists(self.store.path):
            with self._lock:
                self._open_existing_locked()

    # -- open validation / recovery ------------------------------------------
    def _set_recovery(self, recovered, reason):
        self.recovered = recovered
        self.recovered_reason = reason
        self.store.recovered = recovered
        self.store.recovered_reason = reason

    @staticmethod
    def _close_quietly(conn):
        if conn is not None:
            try:
                conn.close()
            except sqlite3.Error:
                pass

    @staticmethod
    def _is_quarantine_error(message):
        lower = message.lower()
        return any(marker in lower for marker in (
            "file is not a database", "database disk image is malformed", "malformed",
            "not a database", "corrupt", "could not decode", "no such collation sequence"))

    def _quarantine_locked(self, reason):
        path = self.store.path
        self._close_quietly(self._conn)
        self._conn = None
        try:
            os.replace(path, path + ".corrupt")
        except OSError as exc:
            raise StoreError("cannot quarantine account store: %s" % exc)
        for suffix in ("-journal", "-wal", "-shm"):
            sidecar = path + suffix
            try:
                os.unlink(sidecar)
            except FileNotFoundError:
                pass
            except OSError as exc:
                raise StoreError("cannot remove account store sidecar: %s" % exc)
        self._set_recovery(True, reason)

    def _open_existing_locked(self):
        path = self.store.path
        if os.path.isdir(path):
            raise StoreError("account store path is a directory: %s" % path)
        try:
            size = os.path.getsize(path)
        except OSError as exc:
            raise StoreError("cannot read account store: %s" % exc)
        if size > self.store.max_bytes:
            self._quarantine_locked("store exceeds max bytes (%d)" % self.store.max_bytes)
            return
        try:
            with open(path, "rb"):
                pass
        except OSError as exc:
            raise StoreError("cannot read account store: %s" % exc)
        try:
            conn = sqlite3.connect(path, timeout=5.0, isolation_level=None,
                                   check_same_thread=False)
        except sqlite3.Error as exc:
            raise StoreError("cannot open account store: %s" % exc)
        try:
            conn.execute("PRAGMA query_only = ON")
            self._validate_database_locked(conn)
        except _InvalidSqliteStore as exc:
            self._close_quietly(conn)
            self._quarantine_locked(str(exc))
            return
        except (TypeError, ValueError, KeyError) as exc:
            self._close_quietly(conn)
            self._quarantine_locked("invalid SQLite schema: %s" % exc)
            return
        except sqlite3.Error as exc:
            self._close_quietly(conn)
            message = str(exc)
            if self._is_quarantine_error(message):
                if "collation" in message.lower():
                    reason = "invalid SQLite schema: %s" % exc
                else:
                    reason = "invalid SQLite database: %s" % exc
                self._quarantine_locked(reason)
                return
            raise StoreError("cannot open account store: %s" % exc)
        except Exception:
            self._close_quietly(conn)
            raise
        try:
            conn.execute("PRAGMA query_only = OFF")
            conn.execute("PRAGMA foreign_keys = ON")
            conn.execute("PRAGMA busy_timeout = %d" % SQLITE_BUSY_TIMEOUT_MS)
            conn.execute("PRAGMA synchronous = FULL")
            conn.execute("PRAGMA max_page_count = %d"
                         % max(1, self.store.max_bytes // SQLITE_PAGE_SIZE))
        except sqlite3.Error as exc:
            self._close_quietly(conn)
            raise StoreError("cannot open account store: %s" % exc)
        self._conn = conn
        self._set_recovery(False, None)

    def _validate_database_locked(self, conn):
        _validate_sqlite_document(conn, self.store.max_profiles, self.store.max_history,
                                  self.store.max_bans, self.store.max_reports)

    # -- connection lifecycle -------------------------------------------------
    def _ensure_readable_locked(self):
        if self._conn is None and self.store.path is not None:
            if os.path.exists(self.store.path):
                self._open_existing_locked()
        return self._conn

    def _ensure_writable_locked(self):
        if self._conn is not None:
            return
        path = self.store.path
        if path is not None and os.path.exists(path):
            self._open_existing_locked()
            if self._conn is not None:
                return
        created_dirs = []
        created_file = False
        conn = None
        try:
            if path is None:
                target = ":memory:"
            else:
                parent = os.path.dirname(os.path.abspath(path))
                missing = []
                current = parent
                while current and not os.path.exists(current):
                    missing.append(current)
                    upper = os.path.dirname(current)
                    if upper == current:
                        break
                    current = upper
                for directory in reversed(missing):
                    os.mkdir(directory)
                    created_dirs.append(directory)
                fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600)
                os.close(fd)
                created_file = True
                target = path
            conn = sqlite3.connect(target, timeout=5.0, isolation_level=None,
                                   check_same_thread=False)
            conn.execute("PRAGMA page_size = %d" % SQLITE_PAGE_SIZE)
            conn.execute("PRAGMA journal_mode = DELETE")
            conn.execute("PRAGMA max_page_count = %d"
                         % max(1, self.store.max_bytes // SQLITE_PAGE_SIZE))
            conn.execute("PRAGMA foreign_keys = ON")
            conn.execute("PRAGMA synchronous = FULL")
            conn.execute("PRAGMA busy_timeout = %d" % SQLITE_BUSY_TIMEOUT_MS)
            conn.execute("BEGIN IMMEDIATE")
            for statement in _SQLITE_DDL:
                conn.execute(statement)
            conn.execute("INSERT INTO meta (key, value) VALUES ('schema_version', ?)",
                         (SQLITE_SCHEMA_VERSION,))
            conn.execute("INSERT INTO meta (key, value) VALUES ('report_seq', ?)", (0,))
            self._check_page_cap(conn)
            conn.execute("COMMIT")
        except Exception as exc:
            if conn is not None:
                self._rollback_quietly(conn)
                try:
                    conn.close()
                except sqlite3.Error:
                    pass
            if created_file and path is not None:
                try:
                    os.unlink(path)
                except OSError:
                    pass
                for suffix in ("-journal", "-wal", "-shm"):
                    try:
                        os.unlink(path + suffix)
                    except OSError:
                        pass
            for directory in reversed(created_dirs):
                try:
                    os.rmdir(directory)
                except OSError:
                    pass
            raise self._map_write_error(exc)
        self._conn = conn
        if path is not None:
            try:
                os.chmod(path, 0o600)
            except OSError:
                pass

    @staticmethod
    def _rollback_quietly(conn):
        try:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
        except sqlite3.Error:
            pass

    def _check_page_cap(self, conn):
        page_count = conn.execute("PRAGMA page_count").fetchone()[0]
        page_size = conn.execute("PRAGMA page_size").fetchone()[0]
        if page_count * page_size > self.store.max_bytes:
            raise LimitError("account store exceeds max bytes")

    def _map_write_error(self, exc):
        if isinstance(exc, LimitError):
            return exc
        if isinstance(exc, sqlite3.Error):
            if "full" in str(exc).lower():
                return LimitError("account store exceeds max bytes")
            return StoreError("cannot write account store: %s" % exc)
        if isinstance(exc, OSError):
            return StoreError("cannot write account store: %s" % exc)
        return exc

    def _raise_mutation_error(self, exc):
        if isinstance(exc, LimitError):
            raise exc
        if isinstance(exc, sqlite3.Error):
            if "full" in str(exc).lower():
                raise LimitError("account store exceeds max bytes")
            raise StoreError("account store error: %s" % exc)
        raise exc

    def _run_mutation(self, action):
        with self._lock:
            self._ensure_writable_locked()
            conn = self._conn
            try:
                conn.execute("BEGIN IMMEDIATE")
            except sqlite3.Error as exc:
                self._raise_mutation_error(exc)
            try:
                result = action(conn)
                self._check_page_cap(conn)
                conn.execute("COMMIT")
            except (ValidationError, LimitError):
                self._rollback_quietly(conn)
                raise
            except sqlite3.Error as exc:
                self._rollback_quietly(conn)
                self._raise_mutation_error(exc)
            except Exception:
                self._rollback_quietly(conn)
                raise
            return result

    def close(self):
        with self._lock:
            if self._conn is not None:
                conn = self._conn
                self._conn = None
                conn.close()

    # -- row helpers ----------------------------------------------------------
    def _profile_from_row(self, row):
        return dict(zip(self._PROFILE_COLUMNS, row))

    def _select_profile(self, conn, player_iid):
        row = conn.execute(
            "SELECT " + self._PROFILE_SELECT + " FROM profiles WHERE player_iid = ?",
            (player_iid,)).fetchone()
        if row is None:
            return None
        return self._profile_from_row(row)

    def _insert_profile(self, conn, profile):
        conn.execute(
            "INSERT INTO profiles (" + self._PROFILE_SELECT + ") "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            tuple(profile[key] for key in self._PROFILE_COLUMNS))

    def _update_profile_row(self, conn, profile):
        conn.execute(
            "UPDATE profiles SET display_name = ?, updated_at = ?, level = ?, xp = ?, "
            "xp_total = ?, xp_for_next_level = ?, matches_played = ?, wins = ?, "
            "match_seq = ? WHERE player_iid = ?",
            (profile["display_name"], profile["updated_at"], profile["level"],
             profile["xp"], profile["xp_total"], profile["xp_for_next_level"],
             profile["matches_played"], profile["wins"], profile["match_seq"],
             profile["player_iid"]))

    @staticmethod
    def _match_from_row(row):
        seq = row[0]
        if not _is_int(seq):
            raise _InvalidSqliteStore("invalid SQLite schema: invalid match sequence")
        return {"id": "m%d" % seq, "at": row[1], "mode": row[2], "result": row[3],
                "score": row[4], "xp_awarded": row[5], "level": row[6], "xp": row[7],
                "xp_total": row[8], "xp_for_next_level": row[9]}

    @staticmethod
    def _report_from_row(row):
        seq = row[0]
        if not _is_int(seq):
            raise _InvalidSqliteStore("invalid SQLite schema: invalid report sequence")
        return {"id": "rp%d" % seq, "at": row[1], "host": row[2], "room": row[3],
                "reporter": row[4], "target": row[5], "reason": row[6],
                "status": row[7]}

    # -- operations -----------------------------------------------------------
    def get_profile(self, player_iid, default_display_name=None):
        player_iid = _valid_id(player_iid, "player_iid")

        def action(conn):
            profile = self._select_profile(conn, player_iid)
            if profile is not None:
                return _public_profile(profile)
            count = conn.execute("SELECT COUNT(*) FROM profiles").fetchone()[0]
            if count >= self.store.max_profiles:
                raise LimitError("profile limit reached")
            now = int(self.store.clock())
            profile = _new_profile_document(
                player_iid, _initial_display_name(player_iid, default_display_name), now)
            self._insert_profile(conn, profile)
            return _public_profile(profile)

        return self._run_mutation(action)

    def update_profile(self, player_iid, display_name):
        player_iid = _valid_id(player_iid, "player_iid")
        display_name = _valid_display_name(display_name)

        def action(conn):
            profile = self._select_profile(conn, player_iid)
            now = int(self.store.clock())
            if profile is None:
                count = conn.execute("SELECT COUNT(*) FROM profiles").fetchone()[0]
                if count >= self.store.max_profiles:
                    raise LimitError("profile limit reached")
                profile = _new_profile_document(
                    player_iid, _initial_display_name(player_iid), now)
                profile["display_name"] = display_name
                profile["updated_at"] = now
                self._insert_profile(conn, profile)
            else:
                profile["display_name"] = display_name
                profile["updated_at"] = now
                self._update_profile_row(conn, profile)
            return _public_profile(profile)

        return self._run_mutation(action)

    def record_match(self, player_iid, mode, result, score):
        player_iid = _valid_id(player_iid, "player_iid")
        if not isinstance(mode, str) or not _MODE.match(mode):
            raise ValidationError("mode must match ^[a-z0-9][a-z0-9_-]{0,31}$")
        if result not in ("win", "loss"):
            raise ValidationError("result must be win or loss")
        if not _is_int(score) or not 0 <= score <= MAX_MATCH_SCORE:
            raise ValidationError("score must be an integer between 0 and %d"
                                  % MAX_MATCH_SCORE)

        def action(conn):
            profile = self._select_profile(conn, player_iid)
            now = int(self.store.clock())
            is_new = profile is None
            if is_new:
                count = conn.execute("SELECT COUNT(*) FROM profiles").fetchone()[0]
                if count >= self.store.max_profiles:
                    raise LimitError("profile limit reached")
                profile = _new_profile_document(
                    player_iid, _initial_display_name(player_iid), now)
            award = WIN_XP if result == "win" else LOSS_XP
            profile["xp_total"] += award
            profile["level"] = 1 + profile["xp_total"] // XP_PER_LEVEL
            profile["xp"] = profile["xp_total"] % XP_PER_LEVEL
            profile["xp_for_next_level"] = XP_PER_LEVEL
            profile["match_seq"] += 1
            profile["matches_played"] += 1
            if result == "win":
                profile["wins"] += 1
            match = {
                "id": "m%d" % profile["match_seq"],
                "at": now,
                "mode": mode,
                "result": result,
                "score": score,
                "xp_awarded": award,
                "level": profile["level"],
                "xp": profile["xp"],
                "xp_total": profile["xp_total"],
                "xp_for_next_level": profile["xp_for_next_level"],
            }
            profile["updated_at"] = now
            if is_new:
                self._insert_profile(conn, profile)
            else:
                self._update_profile_row(conn, profile)
            conn.execute(
                "INSERT INTO matches (player_iid, seq, at, mode, result, score, xp_awarded, "
                "level, xp, xp_total, xp_for_next_level) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                (player_iid, profile["match_seq"], match["at"], match["mode"],
                 match["result"], match["score"], match["xp_awarded"], match["level"],
                 match["xp"], match["xp_total"], match["xp_for_next_level"]))
            conn.execute(
                "DELETE FROM matches WHERE player_iid = ? AND seq NOT IN ("
                "SELECT seq FROM matches WHERE player_iid = ? ORDER BY seq DESC LIMIT ?)",
                (player_iid, player_iid, self.store.max_history))
            return _public_profile(profile), copy.deepcopy(match)

        return self._run_mutation(action)

    def list_matches(self, player_iid, limit=DEFAULT_HISTORY_LIMIT):
        player_iid = _valid_id(player_iid, "player_iid")
        if not _is_int(limit) or not 1 <= limit <= self.store.max_history:
            raise ValidationError("limit must be an integer between 1 and %d"
                                  % self.store.max_history)
        with self._lock:
            conn = self._ensure_readable_locked()
            if conn is None:
                return [], self.store.max_history
            try:
                exists = conn.execute(
                    "SELECT 1 FROM profiles WHERE player_iid = ?",
                    (player_iid,)).fetchone()
                if exists is None:
                    return [], self.store.max_history
                rows = conn.execute(
                    "SELECT seq, at, mode, result, score, xp_awarded, level, xp, xp_total, "
                    "xp_for_next_level FROM matches WHERE player_iid = ? "
                    "ORDER BY seq DESC LIMIT ?",
                    (player_iid, limit)).fetchall()
            except sqlite3.Error as exc:
                self._raise_mutation_error(exc)
            try:
                entries = [self._match_from_row(row) for row in rows]
            except _InvalidSqliteStore as exc:
                raise StoreError("account store error: %s" % exc)
            return entries, self.store.max_history

    def add_ban(self, host, player, reason=""):
        host = _valid_id(host, "host")
        player = _valid_id(player, "player")
        if host == player:
            raise ValidationError("host and player must differ")
        reason = _validate_ban_reason(reason)

        def action(conn):
            now = int(self.store.clock())
            existing = conn.execute(
                "SELECT 1 FROM bans WHERE host = ? AND player = ?",
                (host, player)).fetchone()
            if existing is not None:
                conn.execute(
                    "UPDATE bans SET reason = ?, at = ? WHERE host = ? AND player = ?",
                    (reason, now, host, player))
                return {"host": host, "player": player, "reason": reason, "at": now}
            count = conn.execute("SELECT COUNT(*) FROM bans").fetchone()[0]
            if count >= self.store.max_bans:
                raise LimitError("ban list full")
            conn.execute(
                "INSERT INTO bans (host, player, reason, at) VALUES (?,?,?,?)",
                (host, player, reason, now))
            return {"host": host, "player": player, "reason": reason, "at": now}

        return self._run_mutation(action)

    def list_bans(self, host):
        host = _valid_id(host, "host")
        with self._lock:
            conn = self._ensure_readable_locked()
            if conn is None:
                return []
            try:
                rows = conn.execute(
                    "SELECT host, player, reason, at FROM bans WHERE host = ? "
                    "ORDER BY at DESC, player ASC", (host,)).fetchall()
            except sqlite3.Error as exc:
                self._raise_mutation_error(exc)
            return [{"host": row[0], "player": row[1], "reason": row[2], "at": row[3]}
                    for row in rows]

    def is_banned(self, host, player):
        host = _valid_id(host, "host")
        player = _valid_id(player, "player")
        with self._lock:
            conn = self._ensure_readable_locked()
            if conn is None:
                return False
            try:
                row = conn.execute(
                    "SELECT 1 FROM bans WHERE host = ? AND player = ? LIMIT 1",
                    (host, player)).fetchone()
            except sqlite3.Error as exc:
                self._raise_mutation_error(exc)
            return row is not None

    def add_report(self, host, room, reporter, target, reason):
        host = _valid_id(host, "host")
        reporter = _valid_id(reporter, "reporter")
        target = _valid_id(target, "target")
        if reporter == target:
            raise ValidationError("reporter and target must differ")
        room = _validate_room(room)
        reason = _validate_report_reason(reason)

        def action(conn):
            count = conn.execute("SELECT COUNT(*) FROM reports").fetchone()[0]
            if count >= self.store.max_reports:
                raise LimitError("report queue full")
            row = conn.execute(
                "SELECT value FROM meta WHERE key = 'report_seq'").fetchone()
            if row is None or not _is_int(row[0]) or row[0] < 0:
                raise StoreError("account store error: invalid report sequence")
            seq = row[0] + 1
            conn.execute("UPDATE meta SET value = ? WHERE key = 'report_seq'", (seq,))
            now = int(self.store.clock())
            report = {"id": "rp%d" % seq, "at": now, "host": host, "room": room,
                      "reporter": reporter, "target": target, "reason": reason,
                      "status": "open"}
            conn.execute(
                "INSERT INTO reports (seq, at, host, room, reporter, target, reason, status) "
                "VALUES (?,?,?,?,?,?,?,?)",
                (seq, now, host, room, reporter, target, reason, "open"))
            return copy.deepcopy(report)

        return self._run_mutation(action)

    def list_reports(self, host, limit=None):
        host = _valid_id(host, "host")
        if limit is None:
            limit = self.store.max_reports
        elif not _is_int(limit) or not 1 <= limit <= self.store.max_reports:
            raise ValidationError("limit must be an integer between 1 and %d"
                                  % self.store.max_reports)
        with self._lock:
            conn = self._ensure_readable_locked()
            if conn is None:
                return []
            try:
                rows = conn.execute(
                    "SELECT seq, at, host, room, reporter, target, reason, status "
                    "FROM reports WHERE host = ? ORDER BY seq DESC LIMIT ?",
                    (host, limit)).fetchall()
            except sqlite3.Error as exc:
                self._raise_mutation_error(exc)
            try:
                return [self._report_from_row(row) for row in rows]
            except _InvalidSqliteStore as exc:
                raise StoreError("account store error: %s" % exc)


def _validate_sqlite_document(conn, max_profiles, max_history, max_bans, max_reports):
    page_size = conn.execute("PRAGMA page_size").fetchone()[0]
    if page_size != SQLITE_PAGE_SIZE:
        raise _InvalidSqliteStore("invalid SQLite schema: unsupported page size")
    journal = conn.execute("PRAGMA journal_mode").fetchone()[0]
    if str(journal).lower() != "delete":
        raise _InvalidSqliteStore("invalid SQLite schema: unsupported journal mode")
    check_rows = conn.execute("PRAGMA quick_check").fetchall()
    if check_rows != [("ok",)]:
        detail = check_rows[0][0] if check_rows and check_rows[0] else "failed"
        raise _InvalidSqliteStore("invalid SQLite database: quick_check: %s" % detail)
    master = conn.execute(
        "SELECT type, name, tbl_name, sql FROM sqlite_master").fetchall()
    tables = {}
    indexes = {}
    for type_, name, tbl_name, sql_text in master:
        if name.startswith("sqlite_"):
            continue
        if type_ == "table":
            tables[name] = sql_text or ""
        elif type_ == "index":
            indexes[name] = (tbl_name, sql_text or "")
        else:
            raise _InvalidSqliteStore("invalid SQLite schema: unexpected object")
    table_info = _SqliteAccountStore._TABLE_INFO
    if set(tables) != set(table_info):
        raise _InvalidSqliteStore("invalid SQLite schema: tables")
    expected_index_tables = {"idx_bans_host_order": "bans",
                             "idx_reports_host_seq": "reports"}
    if set(indexes) != set(expected_index_tables):
        raise _InvalidSqliteStore("invalid SQLite schema: indexes")
    for index_name, table_name in expected_index_tables.items():
        if indexes[index_name][0] != table_name:
            raise _InvalidSqliteStore("invalid SQLite schema: index table")
    if re.search(r"\bWITHOUT\s+ROWID\b", tables["meta"], re.I) is None:
        raise _InvalidSqliteStore("invalid SQLite schema: meta must be WITHOUT ROWID")
    for table in ("profiles", "matches", "bans", "reports"):
        if re.search(r"\bWITHOUT\s+ROWID\b", tables[table], re.I) is not None:
            raise _InvalidSqliteStore(
                "invalid SQLite schema: %s must not be WITHOUT ROWID" % table)
    collate_sql = list(tables.values()) + [value[1] for value in indexes.values()]
    for sql_text in collate_sql:
        for match in re.finditer(
                r"\bCOLLATE\s+[\"'`\[]?([A-Za-z_][A-Za-z0-9_]*)", sql_text, re.I):
            if match.group(1).upper() != "BINARY":
                raise _InvalidSqliteStore("invalid SQLite schema: unsupported collation")
    for table, expected in table_info.items():
        info = conn.execute("PRAGMA table_info(%s)" % table).fetchall()
        actual = [(row[1], row[2], row[3], row[4], row[5]) for row in info]
        if actual != expected:
            raise _InvalidSqliteStore(
                "invalid SQLite schema: table %s definition" % table)
    fk_rows = conn.execute("PRAGMA foreign_key_list(matches)").fetchall()
    expected_fk = [(0, 0, "profiles", "player_iid", "player_iid", "NO ACTION",
                    "CASCADE", "NONE")]
    if fk_rows != expected_fk:
        raise _InvalidSqliteStore("invalid SQLite schema: matches foreign key")
    for table in ("meta", "profiles", "bans", "reports"):
        if conn.execute("PRAGMA foreign_key_list(%s)" % table).fetchall():
            raise _InvalidSqliteStore("invalid SQLite schema: unexpected foreign key")
    for table, expected_rows in _SqliteAccountStore._INDEX_LIST.items():
        actual = set()
        for row in conn.execute("PRAGMA index_list(%s)" % table).fetchall():
            actual.add((row[1], row[2], row[3], row[4]))
        if actual != expected_rows:
            raise _InvalidSqliteStore(
                "invalid SQLite schema: index list for %s" % table)
    for index_name, expected_keys in _SqliteAccountStore._INDEX_XINFO.items():
        xinfo = conn.execute("PRAGMA index_xinfo(%s)" % index_name).fetchall()
        keys = [(row[2], row[3]) for row in xinfo if row[5] == 1]
        if keys != expected_keys:
            raise _InvalidSqliteStore(
                "invalid SQLite schema: index columns for %s" % index_name)
        for row in xinfo:
            if row[5] == 1 and (row[2] is None or str(row[4]).upper() != "BINARY"):
                raise _InvalidSqliteStore("invalid SQLite schema: unsupported collation")
    orphan = conn.execute(
        "SELECT 1 FROM matches WHERE player_iid NOT IN "
        "(SELECT player_iid FROM profiles) LIMIT 1").fetchone()
    if orphan is not None:
        raise _InvalidSqliteStore("invalid SQLite schema: orphan match rows")
    if conn.execute("PRAGMA foreign_key_check").fetchall():
        raise _InvalidSqliteStore("invalid SQLite schema: foreign key check failed")
    meta_rows = conn.execute("SELECT key, value FROM meta").fetchall()
    meta = {}
    for key, value in meta_rows:
        meta[key] = value
    if set(meta) != {"schema_version", "report_seq"} or len(meta_rows) != 2:
        raise _InvalidSqliteStore("invalid SQLite schema: meta keys")
    schema_version = meta["schema_version"]
    if not _is_int(schema_version) or schema_version != SQLITE_SCHEMA_VERSION:
        raise _InvalidSqliteStore("invalid SQLite schema: unsupported schema version")
    try:
        profiles = {}
        profile_select = ", ".join(_SqliteAccountStore._PROFILE_COLUMNS)
        for row in conn.execute(
                "SELECT " + profile_select + " FROM profiles").fetchall():
            profile = dict(zip(_SqliteAccountStore._PROFILE_COLUMNS, row))
            player_iid = profile["player_iid"]
            profile["history"] = []
            if isinstance(player_iid, str):
                history_rows = conn.execute(
                    "SELECT seq, at, mode, result, score, xp_awarded, level, xp, "
                    "xp_total, xp_for_next_level FROM matches "
                    "WHERE player_iid = ? ORDER BY seq ASC",
                    (player_iid,)).fetchall()
                for history_row in history_rows:
                    profile["history"].append(
                        _SqliteAccountStore._match_from_row(history_row))
            profiles[player_iid] = profile
        bans = []
        for row in conn.execute(
                "SELECT host, player, reason, at FROM bans").fetchall():
            bans.append({"host": row[0], "player": row[1], "reason": row[2],
                         "at": row[3]})
        reports = []
        for row in conn.execute(
                "SELECT seq, at, host, room, reporter, target, reason, status "
                "FROM reports ORDER BY seq ASC").fetchall():
            reports.append(_SqliteAccountStore._report_from_row(row))
        document = {"schema_version": SCHEMA_VERSION, "profiles": profiles,
                    "bans": bans, "reports": reports,
                    "report_seq": meta["report_seq"]}
        _validate_document(document, max_profiles, max_history, max_bans, max_reports)
    except _InvalidSqliteStore:
        raise
    except (ValidationError, TypeError, ValueError, KeyError) as exc:
        raise _InvalidSqliteStore("invalid SQLite schema: %s" % exc)
    return document


def _public_match(match):
    members = list(match["members"])
    return {
        "id": match["id"],
        "host": match["host"],
        "capacity": match["capacity"],
        "members": members,
        "member_count": len(members),
        "full": len(members) >= match["capacity"],
    }


class ModerationService:
    """In-memory moderation matches with persistent host-scoped bans/reports."""

    def __init__(self, store, clock=time.time, max_matches=MAX_MODERATION_MATCHES,
                 default_capacity=DEFAULT_MATCH_CAPACITY,
                 max_capacity=MAX_MATCH_CAPACITY):
        if store is None:
            raise ValidationError("store is required")
        if not callable(clock):
            raise ValidationError("clock must be callable")
        for label, value in (("max_matches", max_matches),
                             ("default_capacity", default_capacity),
                             ("max_capacity", max_capacity)):
            if not _is_int(value) or value < 1:
                raise ValidationError("%s must be a positive integer" % label)
        if default_capacity > max_capacity:
            raise ValidationError("default_capacity exceeds max_capacity")
        self._store = store
        self._clock = clock
        self._max_matches = max_matches
        self._default_capacity = default_capacity
        self._max_capacity = max_capacity
        self._matches = {}
        self._seq = 0
        self._lock = threading.RLock()

    def _lookup_locked(self, match_id):
        if not isinstance(match_id, str) or match_id not in self._matches:
            raise NotFoundError("unknown match")
        return self._matches[match_id]

    def create_match(self, host, capacity=None):
        host = _valid_id(host, "host")
        if capacity is None:
            capacity = self._default_capacity
        elif not _is_int(capacity) or not 1 <= capacity <= self._max_capacity:
            raise ValidationError("capacity must be an integer between 1 and %d"
                                  % self._max_capacity)
        with self._lock:
            if len(self._matches) >= self._max_matches:
                raise ConflictError("match limit reached")
            self._seq += 1
            match = {"id": "m%d" % self._seq, "host": host, "capacity": capacity,
                     "members": [host]}
            self._matches[match["id"]] = match
            return _public_match(match)

    def get_match(self, caller, match_id):
        caller = _valid_id(caller, "caller")
        with self._lock:
            match = self._lookup_locked(match_id)
            if caller not in match["members"]:
                raise ForbiddenError("member only")
            return _public_match(match)

    def join_match(self, caller, match_id):
        caller = _valid_id(caller, "caller")
        with self._lock:
            match = self._lookup_locked(match_id)
            if self._store.is_banned(match["host"], caller):
                raise ForbiddenError("banned")
            if caller in match["members"]:
                return _public_match(match)
            if len(match["members"]) >= match["capacity"]:
                raise ConflictError("match full")
            match["members"].append(caller)
            return _public_match(match)

    def kick(self, host_caller, match_id, player):
        host_caller = _valid_id(host_caller, "host")
        player = _valid_id(player, "player")
        with self._lock:
            match = self._lookup_locked(match_id)
            if host_caller != match["host"]:
                raise ForbiddenError("host only")
            if player == match["host"] or player == host_caller:
                raise ValidationError("cannot kick host")
            if player not in match["members"]:
                raise NotFoundError("not a member")
            match["members"].remove(player)
            return _public_match(match)

    def ban(self, host_caller, match_id, player, reason=""):
        host_caller = _valid_id(host_caller, "host")
        player = _valid_id(player, "player")
        with self._lock:
            match = self._lookup_locked(match_id)
            if host_caller != match["host"]:
                raise ForbiddenError("host only")
            if player == match["host"] or player == host_caller:
                raise ValidationError("cannot ban host")
            ban = self._store.add_ban(match["host"], player, reason)
            if player in match["members"]:
                match["members"].remove(player)
            return _public_match(match), ban

    def report(self, caller, match_id, target, reason):
        caller = _valid_id(caller, "caller")
        target = _valid_id(target, "target")
        with self._lock:
            match = self._lookup_locked(match_id)
            if caller not in match["members"]:
                raise ForbiddenError("member only")
            if target not in match["members"]:
                raise NotFoundError("not a member")
            if target == caller:
                raise ValidationError("cannot report yourself")
            return self._store.add_report(match["host"], match_id, caller, target, reason)

    def close_match(self, host_caller, match_id):
        host_caller = _valid_id(host_caller, "host")
        with self._lock:
            match = self._lookup_locked(match_id)
            if host_caller != match["host"]:
                raise ForbiddenError("host only")
            del self._matches[match_id]

    def list_bans(self, host):
        return self._store.list_bans(host)

    def list_reports(self, host, limit=None):
        return self._store.list_reports(host, limit=limit)


# -- CLI: migration, backup and checksum verification ------------------------

def _normalize_cli_path(path):
    if path is None:
        raise StoreError("account store path must not be empty")
    raw = os.fspath(path)
    if isinstance(raw, bytes):
        try:
            raw = raw.decode("utf-8")
        except UnicodeDecodeError:
            raise StoreError("account store path must not be empty")
    if not isinstance(raw, str) or not raw.strip():
        raise StoreError("account store path must not be empty")
    return raw


def _require_regular_file(path):
    if os.path.isdir(path):
        raise StoreError("account store path is a directory: %s" % path)
    if not os.path.exists(path):
        raise StoreError("cannot read account store: %s" % path)
    if not os.path.isfile(path):
        raise StoreError("account store path is not a regular file: %s" % path)


def _read_json_file_bytes(path, max_bytes=MAX_STORE_BYTES):
    _require_regular_file(path)
    try:
        size = os.path.getsize(path)
    except OSError as exc:
        raise StoreError("cannot read account store: %s" % exc)
    if size > max_bytes:
        raise LimitError("account store exceeds max bytes (%d)" % max_bytes)
    try:
        with open(path, "rb") as handle:
            data = handle.read(max_bytes + 1)
    except OSError as exc:
        raise StoreError("cannot read account store: %s" % exc)
    if len(data) > max_bytes:
        raise LimitError("account store exceeds max bytes (%d)" % max_bytes)
    return data


def _parse_json_store_bytes(data, max_profiles=MAX_PROFILES, max_history=MAX_HISTORY,
                            max_bans=MAX_BANS, max_reports=MAX_REPORTS):
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise ValidationError("invalid JSON account store: invalid UTF-8")
    try:
        document = json.loads(text, object_pairs_hook=_json_no_duplicates)
    except (ValueError, RecursionError) as exc:
        raise ValidationError("invalid JSON account store: %s" % exc)
    try:
        _validate_document(document, max_profiles, max_history, max_bans, max_reports)
    except (ValidationError, TypeError, ValueError) as exc:
        raise ValidationError("invalid JSON account store: %s" % exc)
    return document


def _load_json_store_readonly(path, max_profiles=MAX_PROFILES, max_history=MAX_HISTORY,
                              max_bans=MAX_BANS, max_reports=MAX_REPORTS,
                              max_bytes=MAX_STORE_BYTES):
    data = _read_json_file_bytes(path, max_bytes=max_bytes)
    return _parse_json_store_bytes(data, max_profiles=max_profiles,
                                    max_history=max_history, max_bans=max_bans,
                                    max_reports=max_reports)


def _load_sqlite_store_readonly(path, max_profiles=MAX_PROFILES,
                                max_history=MAX_HISTORY, max_bans=MAX_BANS,
                                max_reports=MAX_REPORTS,
                                max_bytes=MAX_STORE_BYTES):
    _require_regular_file(path)
    try:
        size = os.path.getsize(path)
    except OSError as exc:
        raise StoreError("cannot read account store: %s" % exc)
    if size > max_bytes:
        raise LimitError("account store exceeds max bytes (%d)" % max_bytes)
    try:
        with open(path, "rb") as handle:
            header = handle.read(20)
    except OSError as exc:
        raise StoreError("cannot read account store: %s" % exc)
    # A WAL-mode database opened read-only creates -shm/-wal sidecar files in
    # the source directory on Linux and newer SQLite builds, which would
    # mutate a corrupt source. Reject it from the file header's format
    # write/read version bytes before SQLite opens it; valid stores are
    # schema-v1 DELETE-journal databases.
    if (len(header) >= 20 and header[:16] == b"SQLite format 3\x00"
            and (header[18] == 2 or header[19] == 2)):
        raise ValidationError(
            "invalid SQLite account store: invalid SQLite schema: "
            "unsupported journal mode")
    try:
        conn = sqlite3.connect(Path(os.path.abspath(path)).as_uri() + "?mode=ro",
                               uri=True, timeout=5.0)
    except sqlite3.Error as exc:
        raise StoreError("cannot read account store: %s" % exc)
    try:
        try:
            conn.execute("PRAGMA busy_timeout = %d" % SQLITE_BUSY_TIMEOUT_MS)
            conn.execute("PRAGMA query_only = ON")
            conn.execute("BEGIN")
            document = _validate_sqlite_document(conn, max_profiles, max_history,
                                                 max_bans, max_reports)
            conn.execute("ROLLBACK")
            return document
        except _InvalidSqliteStore as exc:
            raise ValidationError("invalid SQLite account store: %s" % exc)
        except sqlite3.DatabaseError as exc:
            message = str(exc)
            if _SqliteAccountStore._is_quarantine_error(message):
                if "collation" in message.lower():
                    detail = "invalid SQLite schema: %s" % exc
                else:
                    detail = "invalid SQLite database: %s" % exc
                raise ValidationError("invalid SQLite account store: %s" % detail)
            raise StoreError("cannot read account store: %s" % exc)
        except sqlite3.Error as exc:
            raise StoreError("cannot read account store: %s" % exc)
        except (TypeError, ValueError, KeyError) as exc:
            raise ValidationError(
                "invalid SQLite account store: invalid SQLite schema: %s" % exc)
    finally:
        try:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
        except sqlite3.Error:
            pass
        try:
            conn.close()
        except sqlite3.Error:
            pass


def _ensure_utf8_document(value):
    if isinstance(value, str):
        try:
            value.encode("utf-8")
        except UnicodeEncodeError:
            raise ValidationError("account store contains a string that is not valid UTF-8")
    elif isinstance(value, dict):
        for key, item in value.items():
            _ensure_utf8_document(key)
            _ensure_utf8_document(item)
    elif isinstance(value, (list, tuple)):
        for item in value:
            _ensure_utf8_document(item)


def _canonical_document(document):
    profiles = {}
    for player_iid in sorted(document["profiles"]):
        profile = copy.deepcopy(document["profiles"][player_iid])
        profile["history"] = sorted(
            profile["history"],
            key=lambda entry: int(_MATCH_ID.match(entry["id"]).group(1)))
        profiles[player_iid] = profile
    bans = sorted(copy.deepcopy(document["bans"]),
                  key=lambda ban: (ban["host"], -ban["at"], ban["player"]))
    reports = sorted(copy.deepcopy(document["reports"]),
                     key=lambda report: int(_REPORT_ID.match(report["id"]).group(1)))
    return {"schema_version": document["schema_version"], "profiles": profiles,
            "bans": bans, "reports": reports, "report_seq": document["report_seq"]}


def _check_sqlite_integer(value, label):
    if not _is_int(value) or value < 0 or value > 2 ** 63 - 1:
        raise ValidationError("SQLite integer out of range: %s" % label)
    return value


def _sqlite_ready_document(document):
    profiles = {}
    for player_iid in sorted(document["profiles"]):
        profile = document["profiles"][player_iid]
        for field in ("created_at", "updated_at", "level", "xp", "xp_total",
                      "xp_for_next_level", "matches_played", "wins", "match_seq"):
            _check_sqlite_integer(profile[field], field)
        new_profile = copy.deepcopy(profile)
        history = []
        for entry in profile["history"]:
            number = int(_MATCH_ID.match(entry["id"]).group(1))
            _check_sqlite_integer(number, "match seq")
            for field in ("at", "score", "xp_awarded", "level", "xp", "xp_total",
                          "xp_for_next_level"):
                _check_sqlite_integer(entry[field], "match " + field)
            new_entry = copy.deepcopy(entry)
            new_entry["id"] = "m%d" % number
            history.append(new_entry)
        new_profile["history"] = history
        profiles[player_iid] = new_profile
    bans = []
    for ban in document["bans"]:
        _check_sqlite_integer(ban["at"], "ban at")
        bans.append(copy.deepcopy(ban))
    reports = []
    seen_report_numbers = set()
    for report in document["reports"]:
        number = int(_REPORT_ID.match(report["id"]).group(1))
        if number in seen_report_numbers:
            raise ValidationError("duplicate report sequence number %d" % number)
        seen_report_numbers.add(number)
        _check_sqlite_integer(number, "report seq")
        _check_sqlite_integer(report["at"], "report at")
        new_report = copy.deepcopy(report)
        new_report["id"] = "rp%d" % number
        reports.append(new_report)
    _check_sqlite_integer(document["report_seq"], "report_seq")
    return _canonical_document(
        {"schema_version": document["schema_version"], "profiles": profiles,
         "bans": bans, "reports": reports, "report_seq": document["report_seq"]})


def _record_counts(document):
    matches = sum(len(profile["history"])
                  for profile in document["profiles"].values())
    return (len(document["profiles"]), matches, len(document["bans"]),
            len(document["reports"]))


def _same_path(first, second):
    if os.path.abspath(first) == os.path.abspath(second):
        return True
    try:
        if os.path.exists(first) and os.path.exists(second):
            return os.path.samefile(first, second)
    except OSError:
        pass
    try:
        return os.path.realpath(first) == os.path.realpath(second)
    except OSError:
        return False


def _control_char_free(text):
    for ch in text:
        code = ord(ch)
        if code < 0x20 or 0x7F <= code <= 0x9F:
            return False
    return True


def _checksum_basename(target):
    name = os.path.basename(target)
    message = "checksum basename must be valid UTF-8 without control characters"
    if not name:
        raise ValidationError(message)
    try:
        name.encode("utf-8")
    except UnicodeEncodeError:
        raise ValidationError(message)
    if not _control_char_free(name):
        raise ValidationError(message)
    return name


def _sha256_file(path):
    digest = hashlib.sha256()
    try:
        with open(path, "rb") as handle:
            while True:
                block = handle.read(65536)
                if not block:
                    break
                digest.update(block)
    except OSError as exc:
        raise StoreError("cannot read account store: %s" % exc)
    return digest.hexdigest()


def _unlink_quietly(path):
    if path is None:
        return
    try:
        os.unlink(path)
    except OSError:
        pass


def _remove_empty_dirs(directories):
    for directory in reversed(list(directories)):
        try:
            os.rmdir(directory)
        except OSError:
            pass


def _ensure_parent_dir(path):
    parent = os.path.dirname(os.path.abspath(path))
    missing = []
    current = parent
    while current and not os.path.exists(current):
        missing.append(current)
        upper = os.path.dirname(current)
        if upper == current:
            break
        current = upper
    created = []
    try:
        for directory in reversed(missing):
            os.mkdir(directory)
            created.append(directory)
    except OSError as exc:
        _remove_empty_dirs(created)
        raise StoreError("cannot write account store: %s" % exc)
    return created


def _fsync_path(path):
    fd = os.open(path, os.O_RDWR)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _write_temp_bytes(parent, payload):
    fd, temp_path = tempfile.mkstemp(prefix=".accounts-", suffix=".tmp", dir=parent)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
    except Exception:
        _unlink_quietly(temp_path)
        raise
    try:
        os.chmod(temp_path, 0o600)
    except OSError:
        pass
    return temp_path


def _write_json_target(document, target_path, max_bytes=MAX_STORE_BYTES):
    payload = _encode_store_document(document)
    if len(payload) > max_bytes:
        raise LimitError("account store exceeds max bytes")
    created_dirs = []
    temp_path = None
    try:
        created_dirs = _ensure_parent_dir(target_path)
        parent = os.path.dirname(os.path.abspath(target_path))
        temp_path = _write_temp_bytes(parent, payload)
        staged = _load_json_store_readonly(temp_path)
        if _canonical_document(staged) != document:
            raise StoreError("cannot write account store: staged validation mismatch")
        os.replace(temp_path, target_path)
        temp_path = None
    except Exception as exc:
        _unlink_quietly(temp_path)
        _remove_empty_dirs(created_dirs)
        if isinstance(exc, OSError):
            raise StoreError("cannot write account store: %s" % exc)
        raise


def _write_sqlite_target(document, target_path, max_bytes=MAX_STORE_BYTES):
    created_dirs = []
    temp_path = None
    conn = None
    try:
        created_dirs = _ensure_parent_dir(target_path)
        parent = os.path.dirname(os.path.abspath(target_path))
        fd, temp_path = tempfile.mkstemp(prefix=".accounts-", suffix=".tmp", dir=parent)
        os.close(fd)
        conn = sqlite3.connect(temp_path, timeout=5.0, isolation_level=None)
        conn.execute("PRAGMA page_size = %d" % SQLITE_PAGE_SIZE)
        conn.execute("PRAGMA journal_mode = DELETE")
        conn.execute("PRAGMA max_page_count = %d"
                     % max(1, max_bytes // SQLITE_PAGE_SIZE))
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("PRAGMA synchronous = FULL")
        conn.execute("PRAGMA busy_timeout = %d" % SQLITE_BUSY_TIMEOUT_MS)
        conn.execute("BEGIN IMMEDIATE")
        for statement in _SQLITE_DDL:
            conn.execute(statement)
        conn.execute("INSERT INTO meta (key, value) VALUES ('schema_version', ?)",
                     (SQLITE_SCHEMA_VERSION,))
        conn.execute("INSERT INTO meta (key, value) VALUES ('report_seq', ?)",
                     (document["report_seq"],))
        profile_columns = _SqliteAccountStore._PROFILE_COLUMNS
        profile_select = ", ".join(profile_columns)
        placeholders = ",".join("?" for _ in profile_columns)
        for profile in document["profiles"].values():
            conn.execute("INSERT INTO profiles (" + profile_select + ") VALUES ("
                         + placeholders + ")",
                         tuple(profile[key] for key in profile_columns))
            for entry in profile["history"]:
                number = int(_MATCH_ID.match(entry["id"]).group(1))
                conn.execute(
                    "INSERT INTO matches (player_iid, seq, at, mode, result, score, "
                    "xp_awarded, level, xp, xp_total, xp_for_next_level) "
                    "VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                    (profile["player_iid"], number, entry["at"], entry["mode"],
                     entry["result"], entry["score"], entry["xp_awarded"],
                     entry["level"], entry["xp"], entry["xp_total"],
                     entry["xp_for_next_level"]))
        for ban in document["bans"]:
            conn.execute("INSERT INTO bans (host, player, reason, at) VALUES (?,?,?,?)",
                         (ban["host"], ban["player"], ban["reason"], ban["at"]))
        for report in document["reports"]:
            seq = int(_REPORT_ID.match(report["id"]).group(1))
            conn.execute(
                "INSERT INTO reports (seq, at, host, room, reporter, target, reason, "
                "status) VALUES (?,?,?,?,?,?,?,?)",
                (seq, report["at"], report["host"], report["room"],
                 report["reporter"], report["target"], report["reason"],
                 report["status"]))
        page_count = conn.execute("PRAGMA page_count").fetchone()[0]
        page_size = conn.execute("PRAGMA page_size").fetchone()[0]
        if page_count * page_size > max_bytes:
            raise LimitError("account store exceeds max bytes")
        conn.execute("COMMIT")
        conn.close()
        conn = None
        _fsync_path(temp_path)
        try:
            os.chmod(temp_path, 0o600)
        except OSError:
            pass
        staged = _load_sqlite_store_readonly(temp_path)
        if _canonical_document(staged) != document:
            raise StoreError("cannot write account store: staged validation mismatch")
        os.replace(temp_path, target_path)
        temp_path = None
    except Exception as exc:
        if conn is not None:
            try:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            try:
                conn.close()
            except sqlite3.Error:
                pass
        if temp_path is not None:
            for path in (temp_path, temp_path + "-journal", temp_path + "-wal",
                         temp_path + "-shm"):
                _unlink_quietly(path)
        _remove_empty_dirs(created_dirs)
        if isinstance(exc, LimitError):
            raise
        if isinstance(exc, sqlite3.Error):
            if "full" in str(exc).lower():
                raise LimitError("account store exceeds max bytes")
            raise StoreError("cannot write account store: %s" % exc)
        if isinstance(exc, OSError):
            raise StoreError("cannot write account store: %s" % exc)
        raise


def _stage_sqlite_backup(source_path, temp_path):
    conn = None
    dest = None
    try:
        conn = sqlite3.connect(Path(os.path.abspath(source_path)).as_uri() + "?mode=ro",
                               uri=True, timeout=5.0)
        conn.execute("PRAGMA busy_timeout = %d" % SQLITE_BUSY_TIMEOUT_MS)
        conn.execute("PRAGMA query_only = ON")
        dest = sqlite3.connect(temp_path, timeout=5.0, isolation_level=None)
        conn.backup(dest)
    except sqlite3.Error as exc:
        raise StoreError("cannot read account store: %s" % exc)
    finally:
        for handle in (dest, conn):
            if handle is not None:
                try:
                    handle.close()
                except sqlite3.Error:
                    pass


def _parse_checksum_file(checksum_path, expected_basename):
    if os.path.isdir(checksum_path):
        raise StoreError("invalid checksum file: path is a directory")
    if not os.path.isfile(checksum_path):
        raise StoreError("invalid checksum file: path is not a regular file")
    try:
        with open(checksum_path, "rb") as handle:
            data = handle.read(4097)
    except OSError as exc:
        raise StoreError("invalid checksum file: %s" % exc)
    if len(data) > 4096:
        raise StoreError("invalid checksum file: too large")
    if not data.endswith(b"\n") or data.count(b"\n") != 1 or b"\r" in data:
        raise StoreError("invalid checksum file: malformed line")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise StoreError("invalid checksum file: invalid UTF-8")
    match = re.fullmatch(r"([0-9a-f]{64})  ([^\r\n]+)\n", text)
    if match is None:
        raise StoreError("invalid checksum file: malformed line")
    expected, name = match.group(1), match.group(2)
    if not _control_char_free(name):
        raise StoreError(
            "invalid checksum file: checksum basename must be valid UTF-8 "
            "without control characters")
    if name != expected_basename:
        raise StoreError("checksum file names a different file: %s" % name)
    return expected


def _print_records(document):
    profiles, matches, bans, reports = _record_counts(document)
    print("records: %d profile(s), %d match(es), %d ban(s), %d report(s)"
          % (profiles, matches, bans, reports))


def _run_migrate(args):
    source_path = _normalize_cli_path(args.source)
    target_path = _normalize_cli_path(args.target)
    _require_regular_file(source_path)
    if _same_path(source_path, target_path):
        raise StoreError("source and target must differ")
    if os.path.isdir(target_path):
        raise StoreError("target path is a directory: %s" % target_path)
    if os.path.lexists(target_path) and not args.force:
        raise StoreError("target already exists (use --force): %s" % target_path)
    if args.source_backend == JSON_BACKEND:
        document = _load_json_store_readonly(source_path)
    else:
        document = _load_sqlite_store_readonly(source_path)
    _ensure_utf8_document(document)
    if args.target_backend == SQLITE_BACKEND:
        ready = _sqlite_ready_document(document)
        _write_sqlite_target(ready, target_path)
    else:
        canonical = _canonical_document(document)
        _write_json_target(canonical, target_path)
    print("migrated: %s (%s) -> %s (%s)"
          % (source_path, args.source_backend, target_path, args.target_backend))
    _print_records(document)
    return 0


def _run_backup(args):
    source_path = _normalize_cli_path(args.source)
    target_path = _normalize_cli_path(args.target)
    checksum_path = target_path + ".sha256"
    force = args.force
    _require_regular_file(source_path)
    basename = _checksum_basename(target_path)
    if _same_path(source_path, target_path):
        raise StoreError("source and target must differ")
    if _same_path(source_path, checksum_path):
        raise StoreError("source and checksum file must differ")
    if _same_path(target_path, checksum_path):
        raise StoreError("target and checksum file must differ")
    if os.path.isdir(target_path):
        raise StoreError("target path is a directory: %s" % target_path)
    if os.path.isdir(checksum_path):
        raise StoreError("checksum path is a directory: %s" % checksum_path)
    if os.path.lexists(target_path) and not force:
        raise StoreError("target already exists (use --force): %s" % target_path)
    if os.path.lexists(checksum_path) and not force:
        raise StoreError("checksum file already exists (use --force): %s" % checksum_path)

    source_bytes = None
    source_counts = None
    if args.source_backend == JSON_BACKEND:
        source_bytes = _read_json_file_bytes(source_path)
        document = _parse_json_store_bytes(source_bytes)
        source_counts = _record_counts(document)
    else:
        document = _load_sqlite_store_readonly(source_path)
        source_counts = _record_counts(document)

    created_dirs = []
    target_tmp = None
    checksum_tmp = None
    old_backups = []
    published = []
    try:
        created_dirs = _ensure_parent_dir(target_path)
        parent = os.path.dirname(os.path.abspath(target_path))
        if args.source_backend == JSON_BACKEND:
            digest = hashlib.sha256(source_bytes).hexdigest()
            target_tmp = _write_temp_bytes(parent, source_bytes)
            staged_document = _load_json_store_readonly(target_tmp)
            if _sha256_file(target_tmp) != digest:
                raise StoreError("cannot write account store: staged validation mismatch")
        else:
            fd, target_tmp = tempfile.mkstemp(prefix=".accounts-", suffix=".tmp",
                                              dir=parent)
            os.close(fd)
            _stage_sqlite_backup(source_path, target_tmp)
            _fsync_path(target_tmp)
            try:
                os.chmod(target_tmp, 0o600)
            except OSError:
                pass
            staged_document = _load_sqlite_store_readonly(target_tmp)
            if _record_counts(staged_document) != source_counts:
                raise StoreError("cannot write account store: staged validation mismatch")
            digest = _sha256_file(target_tmp)
        sidecar = ("%s  %s\n" % (digest, basename)).encode("utf-8")
        checksum_tmp = _write_temp_bytes(parent, sidecar)
        for old_path in (target_path, checksum_path):
            if os.path.lexists(old_path):
                fd, old_backup = tempfile.mkstemp(prefix=".accounts-old-",
                                                  suffix=".tmp", dir=parent)
                os.close(fd)
                try:
                    os.replace(old_path, old_backup)
                except OSError:
                    _unlink_quietly(old_backup)
                    raise
                old_backups.append((old_path, old_backup))
        os.replace(target_tmp, target_path)
        target_tmp = None
        published.append(target_path)
        os.replace(checksum_tmp, checksum_path)
        checksum_tmp = None
        published.append(checksum_path)
        for _, old_backup in old_backups:
            _unlink_quietly(old_backup)
        old_backups = []
    except BaseException as exc:
        for path in reversed(published):
            _unlink_quietly(path)
        restore_error = None
        for old_path, old_backup in reversed(old_backups):
            try:
                os.replace(old_backup, old_path)
            except OSError as restore_exc:
                if restore_error is None:
                    restore_error = (old_path, old_backup, restore_exc)
        if target_tmp is not None:
            for suffix in ("", "-journal", "-wal", "-shm"):
                _unlink_quietly(target_tmp + suffix)
        _unlink_quietly(checksum_tmp)
        _remove_empty_dirs(created_dirs)
        if restore_error is not None:
            old_path, old_backup, restore_exc = restore_error
            raise StoreError("cannot restore %s from %s: %s"
                             % (old_path, old_backup, restore_exc))
        if isinstance(exc, OSError):
            raise StoreError("cannot write account store: %s" % exc)
        if isinstance(exc, sqlite3.Error):
            raise StoreError("cannot write account store: %s" % exc)
        raise

    print("backup: %s (%s) -> %s (%s)"
          % (source_path, args.source_backend, target_path, args.source_backend))
    _print_records(document)
    print("sha256: %s" % digest)
    print("checksum: %s" % checksum_path)
    return 0


def _run_verify(args):
    target_path = _normalize_cli_path(args.target)
    checksum_path = _normalize_cli_path(args.checksum_file)
    expected_basename = _checksum_basename(target_path)
    _require_regular_file(target_path)
    expected = _parse_checksum_file(checksum_path, expected_basename)
    actual = _sha256_file(target_path)
    if not hmac.compare_digest(expected, actual):
        raise StoreError("checksum mismatch for %s: expected %s, got %s"
                         % (target_path, expected, actual))
    print("verified: %s sha256 %s" % (target_path, actual))
    return 0


def build_parser():
    parser = argparse.ArgumentParser(
        prog="accounts.py",
        description="Migrate and back up the account store (JSON or SQLite). "
                    "Default limits: 4 MiB, 256 profiles, 50 history entries per "
                    "profile, 128 bans and 128 reports.")
    subparsers = parser.add_subparsers(dest="command")
    migrate = subparsers.add_parser(
        "migrate",
        help="copy a valid JSON or SQLite account store to a target backend",
        description="Copy a valid JSON or SQLite account store to a target backend "
                    "with validation. The source is read read-only and never modified. "
                    "An existing target requires --force; source and target must differ. "
                    "Default limits apply: 4 MiB, 256 profiles, 50 history entries per "
                    "profile, 128 bans and 128 reports.")
    migrate.add_argument("--source", required=True, metavar="PATH")
    migrate.add_argument("--source-backend", required=True,
                         choices=(JSON_BACKEND, SQLITE_BACKEND))
    migrate.add_argument("--target", required=True, metavar="PATH")
    migrate.add_argument("--target-backend", required=True,
                         choices=(JSON_BACKEND, SQLITE_BACKEND))
    migrate.add_argument("--force", action="store_true",
                         help="replace an existing target")
    backup = subparsers.add_parser(
        "backup",
        help="write a verified copy and SHA-256 checksum sidecar",
        description="Write a verified copy of a JSON or SQLite account store and a "
                    "<target>.sha256 checksum sidecar. SQLite uses the consistent backup "
                    "API; JSON copies the validated exact bytes. An existing target or "
                    "checksum file requires --force. Default limits apply: 4 MiB, "
                    "256 profiles, 50 history entries per profile, 128 bans and 128 reports.")
    backup.add_argument("--source", required=True, metavar="PATH")
    backup.add_argument("--source-backend", required=True,
                        choices=(JSON_BACKEND, SQLITE_BACKEND))
    backup.add_argument("--target", required=True, metavar="PATH")
    backup.add_argument("--force", action="store_true",
                        help="replace an existing target and checksum file")
    verify = subparsers.add_parser(
        "verify",
        help="verify a file against a checksum line written by backup",
        description="Verify a file against a checksum line written by backup; performs "
                    "no writes.")
    verify.add_argument("--target", required=True, metavar="PATH")
    verify.add_argument("--checksum-file", required=True, metavar="PATH")
    return parser


def main(argv=None):
    parser = build_parser()
    try:
        args = parser.parse_args(sys.argv[1:] if argv is None else list(argv))
    except SystemExit as exc:
        code = exc.code
        if code is None:
            return 0
        if isinstance(code, int):
            return code
        return 2
    if args.command is None:
        parser.print_usage(sys.stderr)
        print("accounts.py: error: a command is required (migrate, backup or verify)",
              file=sys.stderr)
        return 2
    try:
        if args.command == "migrate":
            return _run_migrate(args)
        if args.command == "backup":
            return _run_backup(args)
        if args.command == "verify":
            return _run_verify(args)
        parser.print_usage(sys.stderr)
        print("accounts.py: error: a command is required (migrate, backup or verify)",
              file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("error: interrupted", file=sys.stderr)
        return 130
    except (AccountError, OSError, sqlite3.Error, UnicodeError, OverflowError) as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
