#!/usr/bin/env python3
"""Server-issued sessions, a bounded JSON account store and moderation primitives.

Stdlib only, Python 3.9 or newer, import-safe (importing performs no I/O and
never touches the user's home directory). Three parts:

  * SessionAuthority issues and verifies HS256 JWT-shaped tokens whose payload
    keeps the `user` claim the client decodes. Verification checks the exact
    shape, signature, expiry and a bounded in-memory revocation set.
  * AccountStore keeps profiles/progression/match history and host-scoped bans
    and reports in a JSON schema-version-1 document with atomic replace and
    `.corrupt` quarantine. A store path is optional (in-memory when unset).
  * ModerationService keeps in-memory matches and delegates persistent bans and
    reports to the store; host authority is checked on mutations and listings
    are self-scoped reads.
"""
import base64
import binascii
import copy
import hashlib
import hmac
import json
import os
import re
import secrets
import tempfile
import threading
import time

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


def _is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def _valid_id(value, label):
    if not isinstance(value, str) or not value or len(value) > MAX_USER_CLAIM:
        raise ValidationError("%s must be a non-empty string of at most %d chars"
                              % (label, MAX_USER_CLAIM))
    if _has_control(value):
        raise ValidationError("%s must not contain control characters" % label)
    return value


def _valid_display_name(value):
    if not isinstance(value, str):
        raise ValidationError("display name must be a string")
    if _has_control(value):
        raise ValidationError("display name must not contain control characters")
    name = value.strip()
    if not name or len(name) > MAX_DISPLAY_NAME:
        raise ValidationError("display name must be 1-%d characters" % MAX_DISPLAY_NAME)
    return name


def _sanitize_display_name(player_iid):
    text = "".join(ch for ch in player_iid if ord(ch) >= 32 and ord(ch) != 127).strip()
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
    stripped = reason.strip()
    if len(stripped) > MAX_REASON:
        raise ValidationError("reason must be at most %d characters" % MAX_REASON)
    return stripped


def _validate_report_reason(reason):
    if not isinstance(reason, str):
        raise ValidationError("reason must be a string")
    if _has_control(reason):
        raise ValidationError("reason must not contain control characters")
    stripped = reason.strip()
    if not stripped or len(stripped) > MAX_REASON:
        raise ValidationError("reason must be 1-%d characters" % MAX_REASON)
    return stripped


def _validate_room(room):
    if not isinstance(room, str) or _has_control(room):
        raise ValidationError("room must be a non-empty string of at most 64 chars")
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


class AccountStore:
    """Bounded JSON account store (schema version 1) with atomic saves."""

    def __init__(self, path=None, clock=time.time, max_profiles=MAX_PROFILES,
                 max_history=MAX_HISTORY, max_bans=MAX_BANS, max_reports=MAX_REPORTS,
                 max_bytes=MAX_STORE_BYTES):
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
        self.path = self._normalize_path(path)
        self._lock = threading.RLock()
        self._state = _empty_state()
        self.recovered = False
        self.recovered_reason = None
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
        return (json.dumps(state, sort_keys=True, separators=(",", ":"),
                           ensure_ascii=False) + "\n").encode("utf-8")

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
        host = _valid_id(host, "host")
        with self._lock:
            rows = [copy.deepcopy(ban) for ban in self._state["bans"]
                    if ban["host"] == host]
        rows.sort(key=lambda ban: (-ban["at"], ban["player"]))
        return rows

    def is_banned(self, host, player):
        host = _valid_id(host, "host")
        player = _valid_id(player, "player")
        with self._lock:
            return any(ban["host"] == host and ban["player"] == player
                       for ban in self._state["bans"])

    def add_report(self, host, room, reporter, target, reason):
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
