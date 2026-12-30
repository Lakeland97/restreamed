#!/usr/bin/env python3
"""Mock Streamline appserver — speaks haxe.remoting (`__x` in, `hxr`+serialized out).

Iterate the reply shapes until the client walks the login state machine to the menu.
Every request is logged raw AND decoded (via tools/haxe_ser.py).

Per-client identity
-------------------
One mock can serve several clients (LAN test). Each login gets its own identity, keyed by
data the client sends — never by source IP:

  * the `trackingSessionID` in the `startSession` body, or the `streamline_session_id` the
    client repeats on `postTrackingInfo`; and
  * the `hns_session` cookie the mock issues (`GUL_COOKIES=1`), which carries that identity
    through later keyless legs such as the PGS party and the user watcher.

A keyless `startSession` still gets a fresh identity; with `GUL_COOKIES=1` the cookie on that
reply carries it forward. The identity is stable for the rest of that login: `displayName`,
`playerIID`, `accountID`, `pgsToken`, the `accounts` records and every PGS field come from
the same record.

Knobs (single-client test overrides):

  GUL_NAME_PREFIX  display-name prefix for auto-assigned identities (default `Player`,
                   giving `Player1`/`player1`, `Player2`/`player2`, ...)
  GUL_IID          pin playerIID for every session (disables auto assignment)
  GUL_NAME         pin displayName for every session (pair with GUL_IID)
  GUL_JWT          pin the PGS token for every session
  GUL_COOKIES=1    issue the per-identity `hns_session` cookie
"""
import base64
import hashlib
import json
import math
import os
import sys
import threading
import time
import urllib.parse
import re
import zlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

# Round 6/R789: any 3-segment JWT with payload {"user":...} passes checkPGSAuthToken (no signature
# check). Keep base64 padding — the client's segment decoder is stricter than a lenient one.
# Working login configuration baked in as defaults (see the public tree for the rationale).
_WORKING_DEFAULTS = {
    "GUL_BIND": "0.0.0.0",
    "GUL_DSUR_B_OPS": "startSession",
    "GUL_DSUR_HX": "1",
    "GUL_DSUR_HX_PURPOSE": "game",
    "GUL_DSUR_HX_TEMPLATE": "1",
    "GUL_DSUR_HX_TAIL": "0",
    "GUL_HS_MODE": "resultdsur",
    "GUL_CTX_PROVIDER_ENUM": "1",
    "GUL_CTX_PROVIDER_IDX": "2",
    "GUL_USER_POLL_DELAY": "10",
    "GUL_TRACK_DELAY": "0",
    "GUL_M_DRM": "3",
    "GUL_IID_TEMPLATE": "player",
    "GUL_IID_TEMPLATE_BLOB": "player",
    "GUL_URL_ACTION": "join",
    "GUL_TRACK_STYLE": "result",
    "GUL_NOCL": "0",
}
for _name, _value in _WORKING_DEFAULTS.items():
    os.environ.setdefault(_name, _value)


def _env_flag(name):
    """A knob the README bills as on/off. "0", "false", "no" and the empty string are off."""
    return os.environ.get(name, "").strip().lower() not in ("", "0", "false", "no")

_DEV_JWT = "x." + base64.urlsafe_b64encode(b'{"user":"devuser"}').decode() + ".z"

SESSION_CTX = {
    "sessionID": "s1", "timeOffset": 0, "trackingID": "t1",
    "provider": "twitch", "m_providerString": "twitch",
    # R792: the client reads these names off the session/account records (found by scanning the
    # three functions that reference the "accounts" literal): pgsToken/accounts/displayName/
    # playerIID/accountID/provider on the account record, and appAccountID/appProvider/pgsPlayerID/
    # pgsPlayerToken/playerSessionID/gameSessionID/isHost/lastPlayerLevel/... on the player record.
    # Send the superset: extra fields are harmless on an anon object, missing ones caused
    # "accounts not in the datastore".
    "accounts": [{"provider": "twitch", "id": "devuser", "providerString": "twitch",
                  "accountID": "a1", "displayName": "DevUser", "pgsToken": _DEV_JWT}],
    "playerIID": "devuser", "accountID": "a1", "displayName": "DevUser",
    "pgsToken": _DEV_JWT,
    "appAccountID": "a1", "appProvider": "twitch",
    "pgsPlayerID": "devuser", "pgsPlayerToken": _DEV_JWT,
    "playerSessionID": "s1", "gameSessionID": "g1",
    "isHost": False, "hideHUD": False, "pgsExternalMode": False,
    "extraLoginOptions": {},
    # Progression. The client's home-UI builder sets its persisted `PlayedFirstQuickMatch` flag when
    # either progression getter reads > 1.0 or > 0 (0x14067E0F4-0x14067E156), and that flag is what
    # binds the tutorial SKIP control — so a profile served with a level above 1 (or any XP inside a
    # level) leaves the one-shot state on the next home build. The defaults keep a fresh profile.
    "lastPlayerLevel": int(os.environ.get("GUL_PLAYER_LEVEL", "1")),
    "lastXpIntoLevel": int(os.environ.get("GUL_PLAYER_XP", "0")),
    "lastXpForNextLevel": int(os.environ.get("GUL_PLAYER_XP_NEXT", "100")),
}

# The party payload is one of the few web legs the client fetches, and a party carries its members'
# accounts: GUL_PGS_ACCOUNTS adds the account records under both the plain and the m_ name.
# The party is built per request from the caller's identity (see `pgs_party()` below).
_PGS_ACCOUNTS = os.environ.get("GUL_PGS_ACCOUNTS", "1") == "1"

# --- PGS user roles (the NEW MATCH broadcaster gate) -------------------------------------------
# `roles` is not a session-context or appserver field: it is a key of the *PGS user record* the
# client's user watcher long-polls (`GET {pgs}users/<id>/updates/<stamp>` -> {"users":[{...}]}).
# The client takes users[0], stores it as `ModelWatcher.model` and reads `model.roles`.
#
# `HomePlayMenu.onHost` (FUN_140630e50) only reaches the map picker when that array contains
# "broadcaster" (predicate A, FUN_1407d54c0: `SLGameInstance.userWatcher(+0x30).model(+0x8)
# .roles.indexOf("broadcaster") >= 0`); otherwise it creates the Streamote onboarding widget.
# `LoggedInPlayer.isBroadcaster` (FUN_140d46bc0) runs the same test on the player's own watcher.
#
# GUL_PGS_ROLES is a comma-separated list, empty by default so the served bytes stay unchanged:
#   GUL_PGS_ROLES=broadcaster   -> "roles": ["broadcaster"] in every users[0] record
_PGS_ROLES = [item.strip() for item in os.environ.get("GUL_PGS_ROLES", "").split(",") if item.strip()]

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "tools"))
import accounts  # noqa: E402
import haxe_ser  # noqa: E402


class _ThreadRequestState:
    """Request-scoped state for a threaded server.

    `ThreadingHTTPServer` serves every request on its own thread, and requests run in parallel by default
    (`GUL_SERIALIZE=1` restores the old handler-wide lock). Everything a request needs to answer *as itself*
    therefore lives here: body, cookie, current op, and the resolved identity. Sharing any of them is not
    theoretical — with a shared identity the concurrent-login test returns duplicate `playerIID`s, which on a
    two-client LAN test presents as two players colliding rather than as an error.
    """

    def __init__(self, defaults=None):
        self._defaults = dict(defaults or {})
        self._local = threading.local()

    def _data(self):
        data = getattr(self._local, "data", None)
        if data is None:
            data = dict(self._defaults)
            self._local.data = data
        return data

    def get(self, key, default=None):
        return self._data().get(key, default)

    def __getitem__(self, key):
        return self._data()[key]

    def __setitem__(self, key, value):
        self._data()[key] = value

    def __contains__(self, key):
        return key in self._data()

    def update(self, *args, **kwargs):
        self._data().update(*args, **kwargs)

    def clear(self):
        self._local.data = dict(self._defaults)
from haxe_ser import HxEnum  # noqa: E402

LOG_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "runtime", "mock_appserver.log")
BASE = os.environ.get("GUL_BASE", "http://127.0.0.1:8096")  # must match the pak URL port

# doHandshake reply — field cluster recovered from the exe's string table (API_SURFACE.md).
HANDSHAKE = {    "api": BASE,
    "privateApi": BASE,
    "configApi": BASE,
    "privateApiKey": "community-key",
    "gameID": "252850",
    # R788: pgsServer/pgsFrontend are consumed by the client's PGS credentials code as a URL
    # *prefix* ("auth/check?state=..."), and unlike the appserver base it does not insert a
    # separator of its own. With a bare host:port the built URL is "...:8096auth/check", libcurl
    # never connects, and the client parks in "checking credentials" with no request on the wire.
    "pgsServer": BASE + "/",
    "pgsFrontend": BASE + "/",
    # Round 23: regions[0] as String for region setup (FUN_14089cc90/FUN_140a5bb60). Tested [] and
    # ["us-east-1"] under a FIXED latch (GUL_STRTOKEN=0, GUL_TRACK_DELAY=10) — BOTH silent. Ruled out
    # as the gate; keep one region for realism (matches the real server, avoids null-region string ops).
    "availableRegions": ["us-east-1"],
    "motd": "Streamline community server",
    "twitchClientId": "",
    "fuelVendorId": "",
    "quickmatchDisabled": False,
    "disableQuickmatch": False,
    "quickmatchMinPlayers": 1,
    "serverEnvironment": os.environ.get("GUL_SERVER_ENV", "local"),
    "clientTtlSecs": 60,
    "hostedAutojoinCooldownSecs": int(os.environ.get("GUL_COOLDOWN", "10")),
    "joinLinksEnabled": False,
    "pgsMaintenance": False,
    # Round 6+: must be a DRMType enum instance, NOT a bool. Table (Round 7, byte-verified):
    # 0=Steam (needs SDK — stalls), 1=Twitch, 2=PGSDev (web auth branch), 3=FakeID = BYPASS.
    # GUL_M_DRM lets fan-out instances test variants.
    # Round 739: DRMType.FakeID DECLARES 1 ARG (the validator message order is reversed —
    # "expected <our arg count>, got <declared arity>" — so "expected 0, got 1" meant WE
    # sent 0 args and FakeID wants 1). Wire: j<name>:3:1<arg value>.
    "m_drm": HxEnum("model.service.drm.DRMType", int(os.environ.get("GUL_M_DRM", "3")),
                    args=[os.environ.get("GUL_M_DRM_ARG", "restrea1")]),
    "lowCcu": False,
    "publicConfig": {},
    "hostedDataTtlSecs": 60,
    "shutdownDelaySecs": 0,
    "hostWaitTimeoutSecs": 60,
    "nohostWaitTimeoutSecs": 60,
}

# GUL_FAKE_PLAYER: the client's own dev path. sl.config.ClientConfigManager has fakePlayerID and
# pgsDevToken fields, and the private appserver API declares startSessionForFakePlayerID /
# loadPlayerFromFakePlayerID, so a session for a fake player may need no server-side content at all.
# Gated so the benign config stays the default.
# GUL_CTX_EXTRA: extra JSON merged into the served session context, and GUL_CTX_DROP: a comma list of
# fields to remove. Used to sweep the session context's shape, since the branch-B elements feed the
# container rather than the session datastore (R864/R865) and the accounts entry therefore has to come
# from the client acting on this config.
if os.environ.get("GUL_CTX_EXTRA"):
    SESSION_CTX.update(json.loads(os.environ["GUL_CTX_EXTRA"]))
# The context's `provider` (and each account record's) is the enum model.component.player.AccountProvider,
# whose constructors are Fake and Twitch - the field table for the context lists provider among its named
# fields, and the client casts it to that enum type. Sending the string "twitch" fails that cast.
if os.environ.get("GUL_CTX_PROVIDER_ENUM"):
    _prov = HxEnum("model.component.player.AccountProvider",
                   int(os.environ.get("GUL_CTX_PROVIDER_IDX", "1")), [])
    SESSION_CTX["provider"] = _prov
    for _acct in SESSION_CTX.get("accounts", []):
        if isinstance(_acct, dict):
            _acct["provider"] = _prov

# The client reads config fields by name (it reads "drm" exactly that way), and the session-context
# accessors are among the names it looks up. Merging the context's fields into the served config tests
# whether the context is built from the config rather than from an op's reply value.
# The context builder (FUN_140d36830) reads the context's fields under the names trackingID,
# displayName, accountID, playerIID, timeOffset, m_providerString, sessionID and **m_accounts** - the
# account array is `m_accounts`, while every mock reply has sent it as `accounts`. So the builder reads
# null for the accounts and never creates the blob the getter then asks the datastore for
# ("accounts not in the datastore"). GUL_CTX_M_ACCOUNTS mirrors the array under that name.
if os.environ.get("GUL_CTX_M_ACCOUNTS", "1") == "1":
    SESSION_CTX["m_accounts"] = SESSION_CTX.get("accounts", [])

# The context builder FUN_140d36830 names exactly the fields it wants - trackingID, displayName,
# accountID, playerIID, timeOffset, m_providerString, sessionID, m_accounts - while the mock's context also
# carries the *player record*'s fields (appAccountID, pgsPlayerID, playerSessionID, isHost, hideHUD, ...),
# which belong to a different object. GUL_CTX_MINIMAL keeps only the builder's own list, on the theory that
# the desynchronisation comes from a value or field the context should not have.
if os.environ.get("GUL_CTX_MINIMAL") == "1":
    keep = ("trackingID", "displayName", "accountID", "playerIID", "timeOffset",
            "m_providerString", "sessionID", "m_accounts")
    for _k in list(SESSION_CTX):
        if _k not in keep:
            SESSION_CTX.pop(_k, None)

if os.environ.get("GUL_CTX_INTO_CONFIG"):
    for _k, _v in SESSION_CTX.items():
        HANDSHAKE.setdefault(_k, _v)

if os.environ.get("GUL_CTX_DROP"):
    for _f in os.environ["GUL_CTX_DROP"].split(","):
        SESSION_CTX.pop(_f.strip(), None)

# ---------------------------------------------------------------------------
# Per-session identity
#
# The mock serves several clients from one process. A single global `devuser` made every
# client the same player (and collided in the host's contestant map), so identity is now
# allocated per login and looked up by a client-sent key:
#
#   * `trackingSessionID` (startSession) / `streamline_session_id` (postTrackingInfo),
#   * the `hns_session` cookie the mock issues, or
#   * `/users/<player>/...`, which selects a known identity by its playerIID or display name (a path
#     naming an unknown player is a lookup miss, not a new identity — the path cannot mint one).
#
# Source IP is never used. `GUL_IID`/`GUL_NAME` pin one identity for single-client tests.
# ---------------------------------------------------------------------------
_CTX_DROPPED = frozenset(
    f.strip() for f in os.environ.get("GUL_CTX_DROP", "").split(",") if f.strip())

_NAME_PREFIX = os.environ.get("GUL_NAME_PREFIX", "Player")
_IID_OVERRIDE = os.environ.get("GUL_IID") or ""
_NAME_OVERRIDE = os.environ.get("GUL_NAME") or ""
_JWT_OVERRIDE = os.environ.get("GUL_JWT") or ""
_SESSION_AUTH = os.environ.get("GUL_SESSION_AUTH", "0") == "1"

_identity_lock = threading.Lock()
_streams_lock = threading.Lock()
_push_lock = threading.Lock()
_log_lock = threading.Lock()
# The handler used to serialise every request to stop HTTP/1.1 pipelining from interleaving response
# bodies. With HTTP/1.0 + `Connection: close` each request has its own socket, so that interleaving is
# structurally impossible; keeping the lock only adds a cross-client stall (a held long-poll blocks every
# other leg, up to GUL_USER_WATCH_HOLD). Parallel is the default; GUL_SERIALIZE=1 restores the old lock
# for a client that is found to pipeline on one socket.
_SERIALIZE_REQUESTS = os.environ.get("GUL_SERIALIZE", "0") != "0"
_identities = {}          # lookup key -> identity
_identity_by_iid = {}     # playerIID -> identity
_identity_by_name = {}    # displayName -> identity
_identity_seq = 0


def _slug(text):
    return re.sub(r"[^a-z0-9]+", "", text.lower()) or "player"


_accounts_state = None
_accounts_lock = threading.Lock()


def _accounts_runtime():
    """Lazily build the auth-mode authority, store and moderation as one immutable snapshot."""
    global _accounts_state
    state = _accounts_state
    if state is not None:
        return state
    with _accounts_lock:
        state = _accounts_state
        if state is not None:
            return state
        secret = (os.environ.get("GUL_SESSION_SECRET", "").strip()
                  or accounts.DEFAULT_SESSION_SECRET)
        authority = accounts.SessionAuthority(secret=secret)
        path = (os.environ.get("GUL_ACCOUNT_STORE") or "").strip() or None
        backend = os.environ.get("GUL_ACCOUNT_STORE_BACKEND", "json")
        store = None
        moderation = None
        store_error = None
        try:
            store = accounts.AccountStore(path=path, backend=backend)
        except accounts.StoreError as exc:
            store_error = str(exc)
        else:
            moderation = accounts.ModerationService(store)
        state = {"authority": authority, "store": store, "moderation": moderation,
                 "store_error": store_error}
        _accounts_state = state
        if store is not None and store.recovered:
            slog("    (account store recovered: %s)" % store.recovered_reason)
        return state


def _identity_jwt(iid):
    if _SESSION_AUTH:
        return _accounts_runtime()["authority"].issue(iid)
    if _JWT_OVERRIDE:
        return _JWT_OVERRIDE
    payload = json.dumps({"user": iid}, separators=(",", ":")).encode("utf-8")
    return "x." + base64.urlsafe_b64encode(payload).decode() + ".z"


def _new_identity_locked(key):
    global _identity_seq
    _identity_seq += 1
    number = _identity_seq
    iid = _slug(_NAME_PREFIX) + str(number)
    ident = {
        "key": key,
        "iid": iid,
        "name": "%s%d" % (_NAME_PREFIX, number),
        "accountID": "a%d" % number,
        "jwt": _identity_jwt(iid),
        "cookie": "sess-" + hashlib.sha1(
            ("%s:%d" % (key, number)).encode()).hexdigest()[:24],
    }
    _identity_by_iid.setdefault(iid, ident)
    _identity_by_name.setdefault(ident["name"], ident)
    # Bind the cookie we will issue for this identity, so later keyless legs resolve it even
    # though the login request itself carried no cookie.
    _identities["cookie:" + ident["cookie"]] = ident
    return ident


_LOGIN_SERIAL = 0
_LOGIN_SERIAL_LOCK = threading.Lock()


def _next_login_key():
    """A key for a login that carried no session id or cookie.

    It must not come from the clock: `time_ns()` can return the same value to two threads, and concurrent keyless
    logins that share a key share an identity — twenty simultaneous logins all came out as `player1` on
    2026-11-09. A counter under a lock is unique per process and keeps the names allocatable in order.
    """
    global _LOGIN_SERIAL
    with _LOGIN_SERIAL_LOCK:
        _LOGIN_SERIAL += 1
        return "login:%d" % _LOGIN_SERIAL


def _identity_for_key(key):
    with _identity_lock:
        ident = _identities.get(key)
        if ident is None:
            ident = _new_identity_locked(key)
            _identities[key] = ident
        return ident


def _override_identity():
    iid = _IID_OVERRIDE or "devuser"
    name = _NAME_OVERRIDE or "DevUser"
    return {"key": "override", "iid": iid, "name": name, "accountID": "a1",
            "jwt": None if _SESSION_AUTH else _identity_jwt(iid), "cookie": "dev1"}


_DEFAULT_IDENTITY = _override_identity() if (_IID_OVERRIDE or _NAME_OVERRIDE) else {
    "key": "default", "iid": "devuser", "name": "DevUser", "accountID": "a1",
    "jwt": None if _SESSION_AUTH else _identity_jwt("devuser"), "cookie": "dev1"}


_PARTY_SEEN = {}


def _note_party_member(ident):
    """Remember identities as they are seen, so one party can list every live client."""
    with _identity_lock:
        _PARTY_SEEN[ident["iid"]] = (ident, time.time())


def party_members(window=None):
    """Identities seen inside the party window, newest first, current identity included."""
    if window is None:
        window = int(os.environ.get("GUL_PGS_PARTY_WINDOW", "300"))
    cutoff = time.time() - window
    with _identity_lock:
        live = [(at, ident) for ident, at in
                ((ident, at) for ident, at in _PARTY_SEEN.values()) if at >= cutoff]
    live.sort(key=lambda item: item[0], reverse=True)
    members = [ident for _, ident in live]
    current = current_identity()
    if all(m["iid"] != current["iid"] for m in members):
        members.insert(0, current)
    return members


class AuthRequired(Exception):
    """Auth mode request reached an identity read without a valid bearer."""


def current_identity():
    # Per-request identity is thread-local (`_RAW_REQ`); when a request resolved none, the fallback is the fixed
    # default. There is deliberately no process-wide "current identity": one would hand a keyless request another
    # client's session. In auth mode there is no fallback identity at all.
    identity = _RAW_REQ.get("identity")
    if identity is not None:
        _note_party_member(identity)
        return identity
    if _SESSION_AUTH:
        raise AuthRequired()
    if _IID_OVERRIDE or _NAME_OVERRIDE:
        return _override_identity()
    return _DEFAULT_IDENTITY


def _iid():
    return current_identity()["iid"]


def _name():
    return current_identity()["name"]


def _account_id():
    return current_identity()["accountID"]


def _jwt():
    return current_identity()["jwt"]


def _account_record(ident, provider="twitch"):
    record = {"provider": provider, "id": ident["iid"], "providerString": "twitch",
              "accountID": ident["accountID"], "displayName": ident["name"],
              "pgsToken": ident["jwt"]}
    if os.environ.get("GUL_ACCOUNT_STREAMOTE") == "1":
        record["isStreamoteMember"] = True
    return record


def session_context():
    """The shared session context with this request's identity substituted in."""
    ident = current_identity()
    ctx = dict(SESSION_CTX)
    fields = {
        "displayName": ident["name"], "playerIID": ident["iid"],
        "accountID": ident["accountID"], "pgsToken": ident["jwt"],
        "appAccountID": ident["accountID"], "pgsPlayerID": ident["iid"],
        "pgsPlayerToken": ident["jwt"],
    }
    for name, value in fields.items():
        if name in ctx and name not in _CTX_DROPPED:
            ctx[name] = value
    provider = ctx.get("provider", "twitch")
    account = _account_record(ident, provider)
    if "accounts" in ctx and "accounts" not in _CTX_DROPPED:
        ctx["accounts"] = [account]
    if "m_accounts" in ctx and "m_accounts" not in _CTX_DROPPED:
        ctx["m_accounts"] = [dict(account)]
    if os.environ.get("GUL_CTX_ECHO_SESSION"):
        sid = client_session_id()
        if sid:
            for name in ("sessionID", "m_sessionID", "trackingID", "m_trackingID",
                         "tracking_id", "session_id"):
                if name in ctx:
                    ctx[name] = sid
    return ctx


def handshake_context():
    """HANDSHAKE, with this request's identity when GUL_CTX_INTO_CONFIG is in play."""
    if not os.environ.get("GUL_CTX_INTO_CONFIG") or not _RAW_REQ.get("identity_explicit"):
        return HANDSHAKE
    merged = dict(HANDSHAKE)
    dynamic = session_context()
    for name in ("displayName", "playerIID", "accountID", "pgsToken", "accounts",
                 "m_accounts", "appAccountID", "pgsPlayerID", "pgsPlayerToken"):
        if name in dynamic:
            merged[name] = dynamic[name]
    return merged


def player_session_record():
    """Reply for `loadPlayerFromSession`: the handshake config plus this player's own record.

    `LoggedInPlayer.loadPlayerFromAppServer` copies `returnVal.pgsToken` into its own field at
    `+0x20` and only *then* calls `verifyWithPGS`, which returns before issuing its `user` GET when
    that token is empty (`0x140D4889B`). The handshake config alone carries no token, so answering
    this op with the config left the chain stuck at its first step.
    """
    record = dict(HANDSHAKE)
    dynamic = session_context()
    for name in ("displayName", "playerIID", "accountID", "pgsToken", "accounts", "m_accounts",
                 "appAccountID", "pgsPlayerID", "pgsPlayerToken", "playerSessionID",
                 "gameSessionID", "provider", "providerString",
                 "lastPlayerLevel", "lastXpIntoLevel", "lastXpForNextLevel"):
        if name in dynamic:
            record[name] = dynamic[name]
    return record


def pgs_party():
    ident = current_identity()
    party_id = os.environ.get("GUL_PGS_PARTY_ID", "p1")
    owner = ident["iid"]
    if os.environ.get("GUL_PGS_PARTY_OWNER_RECORD") == "1":
        owner = {"id": ident["iid"], "playerIID": ident["iid"], "accountID": ident["accountID"],
                 "displayName": ident["name"], "provider": "twitch"}
    party = {"id": party_id, "owner": owner, "partyMax": 4, "users": [],
             "activePartyID": party_id, "invite_only": False}
    if _PGS_ACCOUNTS:
        members = party_members()
        party["accounts"] = [_account_record(m) for m in members]
        party["m_accounts"] = [dict(a) for a in party["accounts"]]
        party["users"] = [{"id": m["iid"], "playerIID": m["iid"],
                           "accountID": m["accountID"],
                           "displayName": m["name"], "provider": "twitch"} for m in members]
    return party


# The client runs one long-poll watcher per PGS resource (`ModelWatcher`), and every reply is read
# through that resource model's generated accessor: `getFirstUser`, `getFirstParty`,
# `getFirstChannel`, `getFirstPoll`, `getFirstWager`, `getFirstBingo`, plus scoreboards and flash
# sales. Those accessors read the reply object's plural key, so `parties/<id>/updates` must answer
# `{"parties": [...]}` — the single users-shaped watcher branch answered `{"users": [...]}` for
# every resource, which gives the other watchers a null model. Accessor table and addresses:
# runtime/WATCHER_KEYS.md.
WATCH_RESOURCE_KEYS = {
    "users": "users",
    "parties": "parties",
    "channels": "channels",
    "polls": "polls",
    "wagers": "wagers",
    "bingos": "bingos",
    "flash_sales": "flash_sales",
    "scoreboards": "scoreboards",
}

_WATCH_PATH = re.compile(r"^/?([A-Za-z_]+)/[^/]+/updates(?:/|$)")
_USER_RESOURCE = re.compile(r"(?:^|/)user/?$")


def watch_resource(path):
    """Resource of a ModelWatcher long-poll path: `parties/p1/updates/5` -> "parties"."""
    match = _WATCH_PATH.match(path)
    if match and match.group(1) in WATCH_RESOURCE_KEYS:
        return match.group(1)
    return "users"


def live_channel_record(channel):
    """One live channel, shared by `GET /channels` and the channels watcher."""
    viewers = int(os.environ.get("GUL_STREAM_VIEWERS", "42"))
    return {
        "id": channel, "channel_id": channel, "name": channel,
        "title": "Streamline", "game": "Streamline",
        "displayName": channel, "providerString": "twitch",
        "viewer_count": viewers, "viewers": viewers, "count": viewers,
        "is_live": True, "live": True,
        "url": "https://www.twitch.tv/%s" % channel,
        "thumbnail": "", "preview": "",
    }


def user_record(next_stamp=None):
    """The PGS user record, shared by the user watcher and the `user` resource GET.

    `verifyWithPGS`'s continuation starts the channel watcher from this record (`users[0].roles` must
    contain `broadcaster`), so the same object has to be served on both legs.
    """
    ident = current_identity()
    iid = ident["iid"]
    user = {
        "id": iid,
        "playerIID": iid,
        "accountID": ident["accountID"],
        "displayName": ident["name"],
        "provider": "twitch",
        "providerString": "twitch",
        "active_party": os.environ.get("GUL_PGS_PARTY_ID", ""),
        "activePartyID": os.environ.get("GUL_PGS_PARTY_ID", ""),
    }
    if _PGS_ROLES:
        # Array of Strings, never a serialized token: these legs are plain JSON and the client
        # runs Array.indexOf("broadcaster") / a contains() over it.
        user["roles"] = list(_PGS_ROLES)
    if next_stamp is not None:
        # keep the watcher's field order (cursor first) so the served bytes do not change
        user = dict(update_stamp=next_stamp, **user)
    return user


def watcher_model(resource, next_stamp):
    """One model object for a resource watcher, carrying the cursor field `update_stamp`.

    The field set is what the mock can support statically; the key the client looks the object up
    by is the part that matters (see WATCH_RESOURCE_KEYS), and the model is never empty.
    """
    if resource == "parties":
        model = dict(pgs_party())
    elif resource == "channels":
        model = live_channel_record(_stream_channel_key())
    elif resource == "polls":
        channel = _stream_channel_key()
        state = _stream_for(channel).state(time.time())
        model = {"id": state.get("poll_id") or "poll-1", "channel": channel}
        for field in ("poll_id", "options", "votes", "remaining", "closed", "winner"):
            if field in state:
                model[field] = state[field]
    else:
        model = {"id": "%s-1" % resource}
    model["update_stamp"] = next_stamp
    return model


_STREAMS = {}


def _stream_channel_key():
    return os.environ.get("GUL_STREAM_CHANNEL") or current_identity()["iid"]


def _active_pack():
    """The active rules pack: GUL_MOD_PACK when set and non-blank, else the stock pack."""
    import mod_packs
    raw = (os.environ.get("GUL_MOD_PACK") or "").strip()
    return mod_packs.load_pack(raw or None)


def _stream_profile():
    import stream_engine
    pack = _active_pack()
    window = int(os.environ["GUL_STREAM_WINDOW"]) if "GUL_STREAM_WINDOW" in os.environ else None
    return stream_engine.profile(
        mode=os.environ.get("GUL_STREAM_MODE", "tag"),
        window=window,
        audience=int(os.environ.get("GUL_STREAM_AUDIENCE", "14")),
        seed=int(os.environ.get("GUL_STREAM_SEED", "1")),
        rotation_seed=int(os.environ.get("GUL_ROTATION_SEED", "1")),
        pack=pack,
    )


_ROTATIONS = {}
_AUDIENCE = {}


def _audience_channel(value):
    if not isinstance(value, str) or not value.strip() or len(value) > 128:
        return None
    return value


def _override_rules(pack):
    """Override membership/duration/slot: explicit packs restrict to their mods; stock keeps all catalogue mods."""
    import stream_engine
    if pack.explicit:
        return {
            "member": lambda mod: pack.has_mod(mod),
            "duration": lambda mod: pack.duration(mod),
            "slot": lambda mod: pack.group(mod),
        }
    return {
        "member": lambda mod: mod in stream_engine.CATALOGUE,
        "duration": lambda mod: stream_engine.CATALOGUE[mod][0],
        "slot": lambda mod: stream_engine.BINGO_GROUP[mod],
    }


def _validate_audience_override(body):
    if not isinstance(body, dict):
        return None, "request body must be a JSON object"
    channel = _audience_channel(body.get("channel"))
    if channel is None:
        return None, "channel must be a non-empty string (max 128 chars)"
    pack = _active_pack()
    rules = _override_rules(pack)
    mod = body.get("mod")
    if not isinstance(mod, str) or not rules["member"](mod):
        if pack.explicit:
            return None, "mod is not in the active pack"
        return None, "mod is not catalogued"
    if "pack_hash" in body:
        if not isinstance(body["pack_hash"], str) or body["pack_hash"] != pack.pack_hash:
            return None, "pack_hash does not match the active pack"
    poll_id = body.get("poll_id", "")
    if poll_id is None:
        poll_id = ""
    if not isinstance(poll_id, str):
        return None, "poll_id must be a string"
    started_at = body.get("started_at")
    ends_at = body.get("ends_at")
    for name, number in (("started_at", started_at), ("ends_at", ends_at)):
        if isinstance(number, bool) or not isinstance(number, (int, float)):
            return None, "%s must be a number" % name
        try:
            finite = math.isfinite(float(number))
        except OverflowError:      # an arbitrary-precision JSON integer larger than a float can hold
            finite = False
        if not finite:
            return None, "%s must be finite" % name
    if not ends_at > started_at:
        return None, "ends_at must be after started_at"
    expected = rules["duration"](mod)
    if abs((ends_at - started_at) - expected) > 0.001:
        if pack.explicit:
            return None, "duration must match the active pack"
        return None, "duration must match the catalogue"
    return {"channel": channel, "mod": mod, "poll_id": poll_id,
            "started_at": started_at, "ends_at": ends_at}, None


def _audience_slot(channel, now):
    pack = _active_pack()
    rules = _override_rules(pack)
    with _streams_lock:
        entry = _AUDIENCE.get(channel)
        if entry is None:
            return None
        if now >= entry["ends_at"]:
            _AUDIENCE.pop(channel, None)
            return None
        if now < entry["started_at"]:
            return None
        mod = entry["mod"]
        return {
            "mod": mod,
            "slot": rules["slot"](mod),
            "started_at": entry["started_at"],
            "ends_at": entry["ends_at"],
            "remaining": max(0, int(entry["ends_at"] - now)),
            "duration": rules["duration"](mod),
        }


def _rotation_for(channel):
    with _streams_lock:
        if channel not in _ROTATIONS:
            import stream_engine
            _ROTATIONS[channel] = stream_engine.Rotation(
                seed=int(os.environ.get("GUL_ROTATION_SEED", "1")),
                pack=_active_pack())
        return _ROTATIONS[channel]


def _stream_for(channel):
    with _streams_lock:
        if channel not in _STREAMS:
            import stream_engine
            pack = _active_pack()
            if "GUL_STREAM_WINDOW" in os.environ:
                window = int(os.environ["GUL_STREAM_WINDOW"])
            else:
                window = pack.poll_window_seconds
            _STREAMS[channel] = stream_engine.StreamSession(
                channel,
                seed=int(os.environ.get("GUL_STREAM_SEED", "1")),
                window=window,
                audience=int(os.environ.get("GUL_STREAM_AUDIENCE", "14")),
                pack=pack,
            )
        return _STREAMS[channel]


def _cookie_token():
    for part in _RAW_REQ.get("cookie", "").split(";"):
        key, sep, value = part.strip().partition("=")
        if sep and key == "hns_session":
            return value
    return ""


def _session_token():
    try:
        body = urllib.parse.unquote_plus(_RAW_REQ.get("body", ""))
    except Exception:
        return ""
    for field in ("trackingSessionID", "streamline_session_id"):
        # The wire form is `y<length>:<value>`; honour the declared length so a following
        # serialization byte cannot become part of the key.
        match = re.search(field + r"y(\d+):", body)
        if not match:
            continue
        length = int(match.group(1))
        token = body[match.end():match.end() + length]
        if re.fullmatch(r"[A-Za-z0-9_-]+", token):
            return token
    return ""


def _path_identity(path):
    match = re.search(r"/users/([^/]+)/updates(?:/|$)", path)
    if not match:
        return None
    wanted = urllib.parse.unquote(match.group(1))
    with _identity_lock:
        return _identity_by_iid.get(wanted) or _identity_by_name.get(wanted)


_PRELOGIN_OPS = frozenset(("doHandshake", "checkVersion", "getConfig", "getOpenServer",
                           "getServerIp", "processUrl", "getCurrentIP"))
_RESERVED_PREFIXES = ("/accounts", "/moderation", "/sessions")
_REMOTING_PATH = re.compile(r"^/remoting/(?:[^/]+/)?[^/]+/?\Z")
_AUTH_CHECK_PATH = re.compile(r"^/auth/check/?\Z")
_PUBLIC_PATH_PATTERNS = (
    re.compile(r"^/stream/profile/?\Z"),
    re.compile(r"^/games/streamline/active_user/?\Z"),
    re.compile(r"^/channels/[^/]+/(?:mods|mods/current|poll)/?\Z"),
)


def _reserved_prefix(path):
    for prefix in _RESERVED_PREFIXES:
        if path == prefix or path.startswith(prefix + "/"):
            return prefix
    return None


def _is_remoting_path(path):
    return _REMOTING_PATH.match(path) is not None


def _is_auth_check_path(path):
    return _AUTH_CHECK_PATH.match(path) is not None


def _requires_auth_identity(path, op, is_remoting):
    if any(pattern.match(path) for pattern in _PUBLIC_PATH_PATTERNS):
        return False
    if is_remoting and op in _PRELOGIN_OPS:
        return False
    return True


def _bearer_token(header):
    if not isinstance(header, str) or not header.strip():
        return None, "invalid authorization header"
    parts = header.strip().split()
    if len(parts) != 2 or parts[0].lower() != "bearer" or not parts[1]:
        return None, "invalid authorization header"
    return parts[1], None


def _select_identity_auth(path, op):
    header = _RAW_REQ.get("authorization", "") or ""
    if _RAW_REQ.get("authorization_present") or header.strip():
        token, error = _bearer_token(header)
        if token is None:
            _RAW_REQ["auth_error"] = error
            return None
        try:
            claims = _accounts_runtime()["authority"].verify(token)
        except accounts.SessionError as exc:
            _RAW_REQ["auth_error"] = str(exc)
            return None
        with _identity_lock:
            ident = _identity_by_iid.get(claims["user"])
        if ident is None:
            _RAW_REQ["auth_error"] = "unknown session user"
            return None
        _RAW_REQ["identity"] = ident
        _RAW_REQ["send_cookie"] = True
        _RAW_REQ["identity_explicit"] = True
        _RAW_REQ["auth_claims"] = claims
        _RAW_REQ["auth_token"] = token
        return ident
    if _reserved_prefix(path):
        _RAW_REQ["auth_error"] = "session token required"
        return None
    if (_is_remoting_path(path)
            and op in ("startSession", "startSessionForFakePlayerID")):
        ident = _identity_for_key(_next_login_key())
        _RAW_REQ["identity"] = ident
        _RAW_REQ["send_cookie"] = True
        _RAW_REQ["identity_explicit"] = True
        return ident
    if _is_auth_check_path(path):
        ident = _identity_for_key(_next_login_key())
        _RAW_REQ["identity"] = ident
        _RAW_REQ["send_cookie"] = True
        _RAW_REQ["identity_explicit"] = True
        return ident
    _RAW_REQ["auth_error"] = "session token required"
    return None


def _select_identity(path, op):
    """Pick this request's identity from a client-sent key; never from the source IP."""
    _RAW_REQ["identity"] = None
    _RAW_REQ["send_cookie"] = False
    _RAW_REQ["identity_explicit"] = False
    _RAW_REQ["auth_claims"] = None
    _RAW_REQ["auth_error"] = None
    _RAW_REQ["auth_token"] = None
    if _SESSION_AUTH:
        return _select_identity_auth(path, op)
    if _IID_OVERRIDE or _NAME_OVERRIDE:
        _RAW_REQ["identity"] = _override_identity()
        _RAW_REQ["send_cookie"] = True
        _RAW_REQ["identity_explicit"] = True
        return _RAW_REQ["identity"]

    cookie = _cookie_token()
    token = _session_token()
    ident = None
    if token:
        ident = _identity_for_key("session:" + token)
        if cookie:
            with _identity_lock:
                _identities["cookie:" + cookie] = ident
    elif cookie:
        ident = _identity_for_key("cookie:" + cookie)
    if ident is not None:
        _RAW_REQ["identity"] = ident
        _RAW_REQ["send_cookie"] = True
        _RAW_REQ["identity_explicit"] = True
        return ident

    if op in ("startSession", "startSessionForFakePlayerID"):
        # A login with no tracking id still gets a fresh identity; the cookie issued on
        # this reply is what carries it to the next request.
        ident = _identity_for_key(_next_login_key())
        _RAW_REQ["identity"] = ident
        _RAW_REQ["send_cookie"] = True
        _RAW_REQ["identity_explicit"] = True
        return ident

    ident = _path_identity(path)
    if ident is None:
        with _identity_lock:
            if len(_identity_by_iid) == 1:
                ident = next(iter(_identity_by_iid.values()))
    if ident is not None:
        _RAW_REQ["identity"] = ident
    return ident


if os.environ.get("GUL_FAKE_PLAYER"):
    HANDSHAKE["fakePlayerID"] = os.environ["GUL_FAKE_PLAYER"]
    HANDSHAKE["pgsDevToken"] = os.environ.get("GUL_JWT", "x.eyJ1c2VyIjoiZGV2dXNlciJ9.z")

def _track_reply():
    """postTrackingInfo reply shapes. R785: the client's response layer parses the
    remoting body and needs the stream to satisfy the same grammar as doHandshake's.

    Live evidence (cf9.dmp): a SINGLE value ('oY6:statusY2:okg', 16 chars) made the
    client read one more value past the end → 'Invalid char \\0 at position 16' from
    FUN_141039c50 → Fatal error. Both later shapes below parse cleanly but the run then
    dies earlier (before CheckingAuth); see MODLOG R785.

      result   (default) [null echo][model.Result.Success(DSUR)] — the same envelope
               every other op serves and the one doHandshake demonstrably delivers with.
      object             [null echo][{"status":"ok"}]
      objtrail           [{"status":"ok"}][null]
      single             [{"status":"ok"}]  (the known-fatal one-value form)
    """
    # One-shot entity re-push after login. The client applies cosmetics once, from
    # startAppServerSessionForDRM, before the HOME pawn exists; the apply is silently
    # skipped when GetPawn() is null and never retried. A branch-B datastore update on a
    # post-LoggedIn tracking reply reaches onPlayerDataReceivedFromAppServer again, now
    # with a live pawn, and applies the same player entity.
    global _TRACK_PLAYER_PUSHED
    if os.environ.get("GUL_TRACK_PUSH_PLAYER") == "1":
        with _push_lock:
            fire = not _TRACK_PLAYER_PUSHED
            if fire:
                try:
                    body = urllib.parse.unquote_plus(_RAW_REQ.get("body", ""))
                except Exception:
                    body = ""
                if "LoggedIn" in body:
                    _TRACK_PLAYER_PUSHED = True
                else:
                    fire = False
        if fire:
            return _dsur(None)
    style = os.environ.get("GUL_TRACK_STYLE", "result")
    if style == "object":
        return haxe_ser.serialize(None) + haxe_ser.serialize({"status": "ok"})
    if style == "objtrail":
        return haxe_ser.serialize({"status": "ok"}) + haxe_ser.serialize(None)
    if style == "single":
        return haxe_ser.serialize({"status": "ok"})
    # The proven envelope: the exact bytes doHandshake uses — [null][Result.Success(<V-form
    # DSUR instance>)]. Every reply the client is known to handle is [<aux>][model.Result]:
    # the two other envelopes below put a plain object where a Result enum is expected
    # (that is what the R785 Fix-A/Fix-B runs died on: AV, then a secondary WIL
    # ResultException from C:\Windows\System32\fcon.dll on the crash-reporting path).
    if os.environ.get("GUL_TRACK_HX"):
        # postTrackingInfo is the one op the client calls over and over *before* the player lookup, so it is
        # the only "early and repeated" place branch-B elements can ride. Its reply is normally the same
        # branch-A envelope as doHandshake; this answers it through the op path instead, where the branch
        # choice (GUL_DSUR_B_OPS) and the element knobs apply. CURRENT_OP is already "postTrackingInfo".
        return _dsur(session_context())
    if os.environ.get("GUL_TRACK_CTX"):
        # postTrackingInfo is the op the client calls most, and its reply is the one envelope proven to be
        # handled. Carrying the session context here tests whether this, rather than the op whose name
        # suggests it, is what seeds the session datastore.
        return haxe_ser.handshake_result_dsur(session_context())
    return haxe_ser.handshake_result_dsur(None)


# op -> reply value (serialized inside hxr). None = serialized null (void).
    # op -> callable returning a SERIALIZED fragment (after 'hxr'), or a plain value.
    # Per DECOMPILE_NOTES: all remoting results must be model.Result enums; only
    # postTrackingInfo's value is provably unused (V10) so it stays a plain object.
# The op being served, set for the duration of each request. Lets the branch choice depend on which op
# the reply belongs to, which matters because branch A delivers the session context (Success(returnVal))
# while branch B drops it and delivers the inflated elements instead: the client may need the context on
# the op that seeds its session datastore and the elements on the op that loads the player.
_CURRENT_OP = _ThreadRequestState({"op": ""})


def _set_current_op(op):
    _CURRENT_OP["op"] = op


def _current_op():
    return _CURRENT_OP.get("op", "")


def _branch_b_for_current_op():
    ops = os.environ.get("GUL_DSUR_B_OPS")
    if ops is not None:
        wanted = [o.strip() for o in ops.split(",") if o.strip()]
        return _current_op() in wanted
    return bool(os.environ.get("GUL_DSUR_B"))


# Auxiliary ops the client calls before the session starts (checkVersion, getConfig, getOpenServer,
# getServerIp). The mock answers them with null; GUL_OP_CTX_OPS lists ops that should answer with the
# session context instead, since the context that seeds the datastore has to arrive on one of them.
OP_CTX_OPS = lambda: [o.strip() for o in os.environ.get("GUL_OP_CTX_OPS", "").split(",") if o.strip()]


def _inline_level_entries():
    """The `[level, xpRequired, rewards]` triples the inline XP payload serves. Never empty.

    An empty `levelEntries` array faults in the client (see `_inline_xp_reply`), so the default is one entry that
    both fires the `level > 1.0` arm and passes the loop's threshold test. `GUL_DSUR_HX_INLINE_LEVELS` replaces it
    with a JSON list of triples or objects.
    """
    configured = json.loads(os.environ.get("GUL_DSUR_HX_INLINE_LEVELS", "[]"))
    entries = []
    for item in configured:
        if isinstance(item, dict):
            values = [item.get("level", 2), item.get("xpRequired", 0), item.get("rewards") or []]
        else:
            values = (list(item) + [[]])[:3]
        entries.append([int(values[0]), int(values[1]), values[2]])
    return entries or [[2, 0, []]]


def _inline_xp_reply(payload):
    """The reply that serves the local player with a non-zero advancement `xp`.

    A server cannot move the session record's progression — the client writes those fields *from* its own
    component — but the entity graph is applied field by field by name, so an inline component instance is the
    one server-side route to the home UI's flag condition (`PlayedFirstQuickMatch`, set when either progression
    getter reads above 1.0 or above 0).

    The component's declared order is `[xp, levelEntries, maxLevel]`. `levelEntries` must hold **at least one
    entry**: the level getter sets its cursor to null when the count is zero and then reads `[cursor+8]`
    (`0x140BD2EB4` -> `0x140BD2EF4`), so an empty array faults exactly like a null one. The default entry is
    `level = 2, xpRequired = 0, rewards = []`, which both fires the `level > 1.0` arm and keeps the loop's
    threshold comparison true; `GUL_DSUR_HX_INLINE_LEVELS` replaces it with a JSON list of
    `[level, xpRequired, rewards]` triples.
    """
    import hxinflate
    ent = hxinflate.Decl("model.entity.ModelEntity", custom=True)
    adv = hxinflate.Decl("model.component.advancement.AdvancementComponent", custom=False,
                         fields=["xp", "levelEntries", "maxLevel"])
    lvl = hxinflate.Decl("model.component.advancement.LevelEntry", custom=False,
                         fields=["level", "xpRequired", "rewards"])

    entries = _inline_level_entries()
    levels = [hxinflate.Instance(values=values, decl=lvl) for values in entries]
    adv_inst = hxinflate.Instance(
        values=[int(os.environ["GUL_DSUR_HX_INLINE_XP"]), levels,
                int(os.environ.get("GUL_DSUR_HX_INLINE_MAXLEVEL", "2"))],
        decl=adv)
    body = [_iid(), os.environ.get("GUL_IID_TEMPLATE", "player"), {}, None, None,
            json.loads(os.environ.get("GUL_DSUR_HX_N6", '["x"]')), adv_inst]
    body += [""] * int(os.environ.get("GUL_DSUR_HX_TAIL", "1"))
    blob = hxinflate.type_cache([ent, adv, lvl], purpose="game")
    ents = [hxinflate.object_stream(hxinflate.Instance(values=body, decl=ent), purpose="game")]
    slog("    (inline AdvancementComponent: xp=%s levelEntries=%s)"
         % (os.environ["GUL_DSUR_HX_INLINE_XP"], os.environ.get("GUL_DSUR_HX_INLINE_LEVELS", "[]")))
    return haxe_ser.dsur_branch_b(payload, ents, blob, ())


def _dsur(payload):
    """Reply for an appserver op: DSUR branch A normally, branch B when GUL_DSUR_B is set.

    R792: branch A (empty updatedEntities) delivers Success(returnVal) unchanged and never touches
    the client's SessionDataStore, so 'accounts not in the datastore' kills the session start.
    Branch B hands entityTypeInfo to the client's inflater as the pushed entity updates. The
    shapes are env-driven so they can be iterated without editing code:
      GUL_DSUR_B=1
      GUL_DSUR_ENTITIES   JSON, what updatedEntities holds (only its LENGTH selects the branch)
      GUL_DSUR_BLOB_JSON  JSON, serialized into the entityTypeInfo string (the inflated payload)
    """
    if os.environ.get("GUL_DSUR_HX_INLINE_XP"):
        # One knob, one purpose: serve the inline-xp entity pair whatever else is configured.
        return _inline_xp_reply(payload)
    direct_ops = os.environ.get("GUL_DSUR_DIRECT_OPS")
    if os.environ.get("GUL_DSUR_DIRECT") or (
            direct_ops is not None and _current_op() in [o.strip() for o in direct_ops.split(",") if o.strip()]):
        # The payload itself as Success(value): what the local-player code reads its named fields off,
        # rather than a DSUR whose returnVal holds them. GUL_DSUR_DIRECT_VALUE=null sends a plain
        # Success(null), which is the differential test of whether the reply is processed at all before
        # the gate: if the gate is unchanged, nothing this op returns can matter.
        if os.environ.get("GUL_DSUR_DIRECT_VALUE") == "null":
            return haxe_ser.result_success(None)
        if os.environ.get("GUL_DSUR_DIRECT_VALUE") == "array":
            return haxe_ser.result_success([1, 2])
        return haxe_ser.result_success(payload)
    if _branch_b_for_current_op():
        ent_strs = os.environ.get("GUL_DSUR_ENTITIES_STR")
        raw = os.environ.get("GUL_DSUR_BLOB_RAW")
        im = os.environ.get("GUL_DSUR_BLOB_INTMAP")
        extra = ()
        if _env_flag("GUL_DSUR_HX"):
            # Spec-aware branch B (DECOMPILE_NOTES R-spec): entityTypeInfo is the external type
            # cache stream and updatedEntities is an Array<String> of separately serialized objects,
            # each read with {typeInflater: cache, skipHeader: true}. Built by tools/hxinflate.py.
            # GUL_DSUR_HX_CLASSES: JSON list of {"class","custom","fields","body"[,"base","version"]}
            # one declaration + one serialized instance per entry, in order (cache indices 0..n-1).
            import hxinflate
            if os.environ.get("GUL_DSUR_HX_CONTAINER"):
                # The entity-holding object: a ContainerComponent whose blob id (per R823) is
                # "container_<container_>". It carries its own type cache for inflating what it
                # holds, so the shape is: name, the loaded entities keyed by iid, that cache text.
                ent4 = hxinflate.Decl("model.entity.ModelEntity", custom=True)
                cont = hxinflate.Decl("model.component.container.ContainerComponent", custom=False,
                                      fields=["container_", "m_loadedEntities", "m_numLoadedEntities",
                                              "m_inflaterTypeCache"])
                ent_body = [_iid(), "player", {}, None, None, None, ""]
                ent_inst = hxinflate.Instance(values=ent_body, decl=ent4)
                blob = hxinflate.type_cache([ent4, cont], purpose=None)
                cont_inst = hxinflate.Instance(
                    values=["gul", {_iid(): ent_inst}, 1, blob],
                    decl=cont)
                ents = [hxinflate.object_stream(cont_inst)]
                return haxe_ser.dsur_branch_b(payload, ents, blob, ())
            if os.environ.get("GUL_DSUR_HX_ACCOUNTS"):
                # The datastore entry the login flow asks for is named "accounts", and the session
                # config carries accounts as an Array of {id, accountID, displayName, pgsToken}
                # records. Push exactly that as its own element, alongside the safe player entity, so
                # the value type is the one the config already uses.
                ent3 = hxinflate.Decl("model.entity.ModelEntity", custom=True)
                body3 = [_iid(), "player", {}, None, None, None, ""]
                acct = {"id": _iid(),
                        "accountID": _account_id(),
                        "displayName": _name(),
                        "pgsToken": _jwt()}
                blob = hxinflate.type_cache([ent3], purpose=None)
                ents = [hxinflate.object_stream(hxinflate.Instance(values=body3, decl=ent3)),
                        hxinflate.object_stream([acct])]
                return haxe_ser.dsur_branch_b(payload, ents, blob, ())
            if os.environ.get("GUL_DSUR_HX_TEMPLATE"):
                # Push a ModelEntityTemplate blob alongside the entity, so templateID resolves.
                # Shape per the game's own compiled data (TPLC blob in the pak):
                #   V model.tpl.ModelEntityTemplate :i-1:z:f: 4:
                #     componentDefinitions componentHash params templateID :
                # Non-custom, and the componentDefinitions entries are ComponentDefinition objects
                # with fields autoConstruct, name, Data.
                ent2 = hxinflate.Decl("model.entity.ModelEntity", custom=True)
                tpl = hxinflate.Decl("model.tpl.ModelEntityTemplate", custom=False,
                                     fields=["componentDefinitions", "componentHash", "params",
                                             "templateID"])
                cdef = hxinflate.Decl(
                    "model.tpl.ComponentDefinition", custom=False,
                    fields=json.loads(os.environ.get(
                        "GUL_DSUR_HX_CDEF_FIELDS",
                        '["autoConstruct","name","templateData"]')))
                comp_defs = {}
                if not _env_flag("GUL_DSUR_HX_EMPTY_TEMPLATE"):
                    # Field-name candidates come from the class's hxcpp name table; the values here
                    # are also overridable so a variant is an env change rather than an edit.
                    # templateData carries a ComponentPropertyDefinition instance, not a map: the
                    # game's own blob shows a nested V instance there, declared custom = t (so it
                    # serializes itself and the declaration carries no field list).
                    prop_custom = os.environ.get("GUL_DSUR_HX_PROP_CUSTOM", "1") != "0"
                    prop = hxinflate.Decl(
                        "model.tpl.ComponentPropertyDefinition", custom=prop_custom,
                        fields=[] if prop_custom else ["property"])
                    prop_values = json.loads(os.environ.get("GUL_DSUR_HX_PROP_VALUES",
                                                            "[null,null]"))
                    if os.environ.get("GUL_DSUR_HX_PROP_ENTITY"):
                        # The container holds entities (m_loadedEntities), so the entity belongs inside
                        # the component's property rather than merely beside it: value 1 of the nested
                        # definition becomes a map from iid to the entity instance itself. The body
                        # stays at two values, which is the arity the client demands (R841).
                        ent_inst2 = hxinflate.Instance(
                            values=[_iid(), tid,
                                    {}, None, None, None, ""], decl=ent2)
                        second = os.environ.get("GUL_DSUR_HX_PROP_SECOND")
                        prop_values = [{_iid(): ent_inst2},
                                       json.loads(second) if second else None]
                    prop_inst = hxinflate.Instance(values=prop_values, decl=prop)
                    # FUN_1410583a0 iterates cdef.templateData as an Array and hands each
                    # element to FUN_141057200 as a String. An object instance there is read as
                    # an array header and crashes; default to the safe empty array.
                    if os.environ.get("GUL_DSUR_HX_PROP_ARRAY", "1") != "0":
                        template_value = json.loads(os.environ.get(
                            "GUL_DSUR_HX_PROP_ARRAY_VALUE", "[]"))
                    else:
                        template_value = prop_inst
                    # A list of component class names, so a template's component set can be bisected
                    # one entry at a time; each gets the same definition shape.
                    comp_names = json.loads(os.environ.get(
                        "GUL_DSUR_HX_COMPONENTS",
                        json.dumps([os.environ.get("GUL_DSUR_HX_COMPONENT",
                                                   "component.player.AccountComponent")])))
                    # GUL_DSUR_HX_BAGS: {componentClass: {field: value}} - each definition's
                    # templateData becomes that component's own field bag, which is what
                    # getComponentData hands to the component's construction (R868). Falls back to the
                    # single shared property body when unset.
                    bags = json.loads(os.environ.get("GUL_DSUR_HX_BAGS", "{}"))
                    for cname in comp_names:
                        if bags.get(cname):
                            # The game's own TPLC declaration (and FUN_14104f510's boot order)
                            # serializes exactly autoConstruct, name, templateData; m_class is not
                            # on the wire. Values before R925 were positionally shifted, so the
                            # component received the Bool as its template data.
                            cdef_bag = hxinflate.Instance(
                                values=[True, cname, bags[cname]], decl=cdef)
                            comp_defs[cname] = cdef_bag
                            continue
                        cdef_inst = hxinflate.Instance(
                            values=json.loads(os.environ.get("GUL_DSUR_HX_CDEF_VALUES",
                                '[true,"component.player.AccountComponent",null]')),
                            decl=cdef)
                        # substitute the nested property instance and this component's own class name
                        no_prop = os.environ.get("GUL_DSUR_HX_NO_PROP") == "1"
                        cdef_inst.values = [
                            None if (v is None and no_prop)
                            else (template_value if v is None
                                  else (cname if v == "component.player.AccountComponent" else v))
                            for v in cdef_inst.values]
                        comp_defs[cname] = cdef_inst
                tid = os.environ.get("GUL_IID_TEMPLATE", "player")
                tpl_inst = hxinflate.Instance(
                    values=[comp_defs, "", {}, os.environ.get("GUL_IID_TEMPLATE_BLOB", tid)], decl=tpl)
                body2 = [_iid(), tid, {}, None, None, None, ""]
                ent_fields = os.environ.get("GUL_DSUR_HX_ENTITY_FIELDS")
                if ent_fields:
                    # The entity's StringMap (body value 3) as *named fields*. The session-context
                    # reader looks its fields up by name (accounts, pgsToken, displayName, playerIID,
                    # accountID, provider, session), and a datastore blob is addressed by the entity's
                    # own name, so an entity named "accounts" carrying these fields is the shape that
                    # would satisfy that reader.
                    body2[2] = json.loads(ent_fields)
                extra_decls = []
                if os.environ.get("GUL_DSUR_HX_MAP_COMPONENT") == "1":
                    # The entity's StringMap (body value 3) may be the component carrier: a map from
                    # component class to an inline instance, instead of (or as well as) the inline
                    # convention. Only tested now because the rest of the payload is accepted (R855).
                    mcls = hxinflate.Decl("model.component.player.AccountComponent", custom=False,
                                          fields=["accountProvider", "playerID", "isSecondaryAccount",
                                                  "linkedAccount", "overriddenPlayerIID", "renamedTo",
                                                  "pgsToken", "icons"])
                    minst = hxinflate.Instance(
                        values=[None, _iid(), False, None,
                                _iid(), None,
                                _jwt(), None],
                        decl=mcls)
                    body2[2] = {"component.player.AccountComponent": minst}
                    extra_decls.append(mcls)
                if os.environ.get("GUL_DSUR_HX_TEMPLATE_INLINE") == "1":
                    # A templated entity may need its components' *instances* as well as the template
                    # that declares them. Pair the template's component with an inline instance of the
                    # same class, using a class whose body is known (AccountComponent, non-custom).
                    icls = hxinflate.Decl("model.component.player.AccountComponent", custom=False,
                                          fields=["accountProvider", "playerID", "isSecondaryAccount",
                                                  "linkedAccount", "overriddenPlayerIID", "renamedTo",
                                                  "pgsToken", "icons"])
                    iinst = hxinflate.Instance(
                        values=[None, _iid(), False, None,
                                _iid(), None,
                                _jwt(), None],
                        decl=icls)
                    extra_decls.append(icls)
                    body2 = [_iid(), tid, {}, None, None,
                             json.loads(os.environ.get("GUL_DSUR_HX_N6", '["x"]')), iinst]
                # ModelEntity.hxUnserialize reads exactly seven top-level values; the seventh is the
                # entity's componentHash. When it equals the template's componentHash, awaken returns
                # Success before creating any components. This is the minimal devuser carrier.
                component_hash = os.environ.get("GUL_DSUR_HX_COMPONENT_HASH")
                tail_default = "1"
                if os.environ.get("GUL_DSUR_HX_TEMPLATE_INLINE") != "1" and component_hash is not None:
                    body2[6] = component_hash
                    tail_default = "0"
                body2 += [""] * int(os.environ.get("GUL_DSUR_HX_TAIL", tail_default))
                blob = hxinflate.type_cache([ent2, tpl, cdef] + extra_decls,
                                           purpose=os.environ.get("GUL_DSUR_HX_PURPOSE", "game"))
                # branch-B updatedEntities are inflated one by one and dyncast to model.ModelEntity
                # (FUN_1411f73a0). A ModelEntityTemplate there cannot cast and reaches awaken(null),
                # which is the C++ EH crash. Templates must not be sent as elements; the client
                # resolves templates from its own template store, so an entity templateID must name
                # one the client already knows (for example PGSFakePlayer).
                tids = json.loads(os.environ.get("GUL_DSUR_HX_TEMPLATE_IDS",
                                                 json.dumps([os.environ.get("GUL_IID_TEMPLATE_BLOB", tid)])))
                # Applied last: the INLINE path rebuilds body2, so the entity's named fields must be
                # set after every branch that touches it.
                ent_fields = os.environ.get("GUL_DSUR_HX_ENTITY_FIELDS")
                if ent_fields:
                    body2[2] = json.loads(ent_fields)
                ents = []
                element_purpose = os.environ.get("GUL_DSUR_HX_PURPOSE", "game")
                if os.environ.get("GUL_DSUR_HX_TEMPLATE_ELEMENTS") == "1":
                    for one in tids:
                        ents.append(hxinflate.object_stream(
                            hxinflate.Instance(values=[comp_defs, "", {}, one], decl=tpl),
                            purpose=element_purpose))
                ents.append(hxinflate.object_stream(
                    hxinflate.Instance(values=body2, decl=ent2),
                    purpose=element_purpose))
                # Additional entities can ride the same reply. Each one must still be a
                # ModelEntity and carries its own templateID/componentHash; the account entity
                # is the next datastore key the login asks for.
                for spec in json.loads(os.environ.get("GUL_DSUR_HX_EXTRA_ENTITIES", "[]")):
                    body_extra = [spec["iid"], spec["template"], {}, None, None, None,
                                  spec["hash"]]
                    ents.append(hxinflate.object_stream(
                        hxinflate.Instance(values=body_extra, decl=ent2),
                        purpose=element_purpose))
                # A comma list of extra entity names, each appended as a full entity (built by the same
                # path, so the shape parses). One probe can then satisfy every candidate blob id at once,
                # and the gate's message - which names the *next* missing id - reports progress.
                for one_iid in [x.strip() for x in os.environ.get(
                        "GUL_DSUR_HX_EXTRA_IIDS", "").split(",") if x.strip()]:
                    body4 = list(body2)
                    body4[0] = one_iid
                    exf = os.environ.get("GUL_DSUR_HX_EXTRA_FIELDS")
                    if exf:
                        body4[2] = json.loads(exf)
                    ents.append(hxinflate.object_stream(
                        hxinflate.Instance(values=body4, decl=ent2),
                        purpose=element_purpose))
                extra_iid = os.environ.get("GUL_DSUR_HX_EXTRA_IID")
                if extra_iid:
                    # A second entity, built by the very same path as the first (so its shape parses),
                    # named by the knob and optionally carrying its own named fields. This is how an
                    # entity named "accounts" can exist beside the player's own without hand-writing a
                    # fragment whose arity is guesswork.
                    body3 = list(body2)
                    body3[0] = extra_iid
                    ex_fields = os.environ.get("GUL_DSUR_HX_EXTRA_FIELDS")
                    if ex_fields:
                        body3[2] = json.loads(ex_fields)
                    ents.append(hxinflate.object_stream(
                        hxinflate.Instance(values=body3, decl=ent2),
                        purpose=element_purpose))
                extra = os.environ.get("GUL_DSUR_HX_EXTRA_ELEMENT")
                if extra:
                    # An extra branch-B element, spliced verbatim: used to test whether a second
                    # element named "accounts" writes the datastore entry the login gate asks for.
                    ents.append(hxinflate.RawFragment(extra))
                return haxe_ser.dsur_branch_b(payload, ents, blob, ())
            if os.environ.get("GUL_DSUR_HX_INLINE_COMPONENT"):
                # Components are NOT acceptable as standalone elements (they crash the push path),
                # so an account rides inside the entity's own stream: ModelEntity body value #6 is a
                # container whose length gates an inline component read (docs/model-entity-wire.md
                # section 1), the instances follow it, and the trailing String stays last.
                ent = hxinflate.Decl("model.entity.ModelEntity", custom=True)
                comp = hxinflate.Decl(
                    "model.component.player.AccountComponent", custom=False,
                    fields=["accountProvider", "playerID", "isSecondaryAccount", "linkedAccount",
                            "overriddenPlayerIID", "renamedTo", "pgsToken", "icons"])
                comp_inst = hxinflate.Instance(
                    values=[None, _iid(), False, None,
                            _iid(), None,
                            _jwt(), None],
                    decl=comp)
                body = [_iid(),
                        os.environ.get("GUL_IID_TEMPLATE", "player"), {}, None, None,
                        json.loads(os.environ.get("GUL_DSUR_HX_N6", '["x"]')), comp_inst]
                body += [""] * int(os.environ.get("GUL_DSUR_HX_TAIL", "1"))
                blob = hxinflate.type_cache([ent, comp], purpose="game")
                ents = [hxinflate.object_stream(hxinflate.Instance(values=body, decl=ent),
                                                purpose="game")]
                return haxe_ser.dsur_branch_b(payload, ents, blob, ())
            specs_raw = os.environ.get("GUL_DSUR_HX_CLASSES")
            if specs_raw:
                specs = json.loads(specs_raw)
            else:
                specs = [{"class": os.environ.get("GUL_DSUR_HX_CLASS", "model.entity.ModelEntity"),
                          "custom": True,
                          "body": json.loads(os.environ.get("GUL_DSUR_HX_BODY", "[]"))}]
            decls, ents = [], []
            for sp in specs:
                d = hxinflate.Decl(sp["class"], base=sp.get("base", -1), version=sp.get("version", 0),
                                   custom=sp.get("custom", True), fields=sp.get("fields", ()))
                decls.append(d)
                ents.append(hxinflate.object_stream(
                    hxinflate.Instance(values=sp.get("body", []), decl=d)))
            blob = hxinflate.type_cache(decls, purpose=None)
        else:
            ents_raw = os.environ.get("GUL_DSUR_ENTITIES_RAW")
            ents = haxe_ser.RawFragment(ents_raw) if ents_raw is not None else json.loads(os.environ.get("GUL_DSUR_ENTITIES", "[{}]"))
            if raw is not None:
                blob = raw
            elif im is not None:
                # A v3 type-info stream: header, purpose, then the type info.
                entries = "".join("i" + str(k) + haxe_ser.serialize(v) for k, v in json.loads(im).items())
                blob = "ZVER3" + "q" + entries + "h"
            else:
                blob = haxe_ser.serialize(json.loads(os.environ.get("GUL_DSUR_BLOB_JSON", "[]")))
        if ent_strs is not None:
            ents = json.loads(ent_strs)          # Array<String>, each an object stream
        if os.environ.get("GUL_DSUR_ENTITY"):
            # Legacy carrier experiment (superseded): declare a class and put the stream in a slot.
            ent_cls = haxe_ser.HxClass("model.entity.ModelEntity",
                                       ["m_class", "m_name", "f2", "f3", "f4", "f5", "f6", "f7",
                                        "m_components"])
            ents = haxe_ser.HxInstance(ent_cls, [None, blob, 0, 0, 0, 0, 0, 0, []])
            extra = (ent_cls,)
        return haxe_ser.dsur_branch_b(payload, ents, blob, extra)
    return haxe_ser.handshake_result_dsur(payload)


def process_url_join_reply():
    """Reply for processUrl: Result.Success(UrlAction.UJoinGame({host,port,...})).

    The client travels to host:port on tag 0. The URL string itself is opaque; the
    server decides the destination. Options here are lab-controlled.
    """
    host = os.environ.get("GUL_GAME_HOST", "127.0.0.1")
    port = int(os.environ.get("GUL_GAME_PORT", "7777"))
    player_session = os.environ.get("GUL_JOIN_SESSION", "client-1")
    party = os.environ.get("GUL_JOIN_PARTY", "")
    game_session = os.environ.get("GUL_JOIN_GAMESESSION", "")
    s = haxe_ser.Serializer()
    kind = os.environ.get("GUL_URL_ACTION", "join")
    if kind == "nogame":
        return haxe_ser.handshake_result_dsur(
            haxe_ser.HxEnum("appserver.api.UrlAction", 1, []))
    if kind == "error":
        return ("n" + "w" + s.value("model.Result") + s.value("Error") + ":1"
                + s.value("join-failed"))
    if kind == "denied":
        return haxe_ser.handshake_result_dsur(
            haxe_ser.HxEnum("appserver.api.UrlAction", 3, []))
    # processUrl is a public-plane op: its Success payload must be a branch-A
    # DataStoreUpdateResponse (the consumer dyncasts to it before reading returnVal).
    action = haxe_ser.HxEnum("appserver.api.UrlAction", 0, [{
        "host": host, "port": port, "party": party,
        "playerSession": player_session, "gameSession": game_session}])
    return haxe_ser.handshake_result_dsur(action)


def server_ip_reply():
    """Reply for getServerIp: Result.Success(appserver.api.ServerIpResponse.…).

    The party/host branch (startEnterGame -> getServerIp -> FUN_1406730d0) dyn-casts the
    Result payload straight to ServerIpResponse and switches on its constructor index; a
    DataStoreUpdateResponse (the old reply) cannot be cast to it, so the flow ended in
    `LoginGameMode error`. Constructor table 0x143b0b680 / factory 0x140e71e90:
    SIServer = 0 (arity 1, payload object), SIHostConnected = 1, SIHostNotConnected = 2,
    SINoFreeServers = 3 (arity 0).

    Default is SIHostNotConnected (index 2, no payload): it satisfies the cast and never
    travels. GUL_SERVER_IP switches to SIServer with the configured endpoint, using the same
    field names the client's reader uses (host, port, party, playerSession, gameSession).

    Envelope (corrected): the enum goes in the DataStoreUpdateResponse's returnVal, not straight
    into Result.Success. getServerIp is a public-plane op, so its reply passes the
    DataStoreClient gate FUN_1411f7750 first (dyn-cast to DataStoreUpdateResponse at
    0x1411f77c9, returnVal re-wrapped as Result.Success at 0x1411f7a91..0x1411f7aa1). A bare
    Result.Success(<ServerIpResponse>) fails that cast and AVs at 0x1411f781e — the same fault
    class that made a bare Success(UrlAction) unreachable for processUrl.
    """
    host = os.environ.get("GUL_SERVER_IP", "")
    if not host:
        return haxe_ser.handshake_result_dsur(
            HxEnum("appserver.api.ServerIpResponse", 2, args=[]))
    return haxe_ser.handshake_result_dsur(
        HxEnum("appserver.api.ServerIpResponse", 0, args=[{
            "host": host,
            "port": int(os.environ.get("GUL_GAME_PORT", "7777")),
            "party": os.environ.get("GUL_JOIN_PARTY", ""),
            "playerSession": os.environ.get("GUL_JOIN_SESSION", ""),
            "gameSession": os.environ.get("GUL_JOIN_GAMESESSION", ""),
        }]))


def open_server_reply():
    """Reply for getOpenServer: Result.Success(OpenServerResponse.…).

    The quickmatch callback FUN_14066cd70 switches on the OpenServerResponse index at +0x1c:
    OSServer = 0 (arity 1, the record whose five names the callback reads by reflection),
    OSDisabled = 1, OSNoFreeServers = 2 (both arity 0). Index 1 also latches
    quickmatchDisabled (FUN_1407a9d20 writes byte +0xc8 = 1); both 1 and 2 end in
    setError("Result:ServerError", locale+0x12c / +0x114) and never travel, so they need no
    game server — GUL_OPEN_SERVER=disabled|nofree selects them for offline branch tests.
    """
    variant = {"disabled": 1, "nofree": 2}.get(os.environ.get("GUL_OPEN_SERVER", "").strip(), 0)
    if variant:
        return haxe_ser.handshake_result_dsur(
            HxEnum("appserver.api.OpenServerResponse", variant, args=[]))
    return haxe_ser.handshake_result_dsur(
        HxEnum("appserver.api.OpenServerResponse", 0, args=[{
            "host": os.environ.get("GUL_GAME_HOST", "127.0.0.1"),
            "port": int(os.environ.get("GUL_GAME_PORT", "7777")),
            "party": "",
            "playerSession": "",
            "gameSession": "",
        }]))


OP_REPLIES = {
    # Round 5: every XIAppServerPublic RPC result is wrapped in DataStoreUpdateResponse
    # (branch A: empty updatedEntities → returnVal passthrough).
    "doHandshake": lambda: _dsur(handshake_context()),
    # The private appserver API (remoting.proxy.appserver.api.XIAppServerPrivate) declares a
    # fake-player path: startSessionForFakePlayerID, loadPlayerFromSession,
    # loadPlayerFromFakePlayerID and getAccountInfo. If the client selects that path (config
    # clientConfigManager.fakePlayerID), these are where the player and its account state belong, so
    # they share the same branch-B reply machinery as startSession.
    "startSessionForFakePlayerID": lambda: _dsur(handshake_context()),
    "loadPlayerFromFakePlayerID": lambda: _dsur(handshake_context()),
    "loadPlayerFromSession": lambda: _dsur(player_session_record()),
    # UI-free autojoin: -RunURL=<value> reaches processUrl; tag 0 (UJoinGame) makes the
    # client ClientTravel to the host below. See runtime/PROCESSURL_JOIN.md.
    "processUrl": process_url_join_reply,
    "getAccountInfo": lambda: _dsur(handshake_context()),
    # GUL_TRACKING=null → reply "nn" (void-style) for fan-out variants.
    # R785: the client's UE4Client_obj::handleResponse reads TWO values from every
    # remoting body (mirror of the request's own [null echo][payload] shape).
    # Live proof from cf9.dmp: this op's reply carried ONE value ('oY6:statusY2:okg',
    # 16 chars); the second read stepped past the buffer end → nextChar()==0 →
    # "Invalid char \0 at position 16" thrown from FUN_141039c50 → Fatal error.
    # Two values are required, and value 2 must be NON-NULL (Round 655: every silent
    # run had value2='n'), so send [null echo][the value].
    "postTrackingInfo": _track_reply,
    # Round 14 latch theory: the tracking response (arriving first) sets the done-latch on the
    # SHARED handleResponse context (param_1+0x18), silently swallowing the handshake response.
    # Delay it past the handshake's processing window.
    "checkVersion": lambda: _dsur(session_context() if "checkVersion" in OP_CTX_OPS() else None),
    "startSession": lambda: _dsur(session_context()),
    "clientHeartbeat": lambda: _dsur({"interval_sec": 60}),
    # getConfig's Success consumer FUN_140b631a0 -> FUN_1407adbd0 does NOT tolerate a null
    # returnVal: it dereferences the value with the hxcpp field accessor (vtable +0x70) and would
    # read [0+0x70] on Success(null). The seven names below are the ones it looks up; publicConfig
    # is handed straight to FUN_1407ad1f0, the same processor doHandshake's reply goes through, so
    # it must be that object. The timers land in the manager at +0xe0/+0xe8/+0xf0/+0xf8 and the
    # two booleans at +0x112/+0x113 (runtime/CONSUMER_GAPS.md).
    "getConfig": lambda: _dsur(session_context() if "getConfig" in OP_CTX_OPS() else {
        "publicConfig": handshake_context(),
        "hostedDataTtlSecs": 60,
        "shutdownDelaySecs": 30,
        "hostWaitTimeoutSecs": 120,
        "nohostWaitTimeoutSecs": 120,
        "lowCcu": False,
        "sendMatchData": True,
    }),
    # Public-plane op: the reply MUST be a branch-A DataStoreUpdateResponse whose returnVal is
    # the OpenServerResponse enum. The public client is a CookieClient (base ctor 0x1411f6a70
    # writes the DataStoreClient vtable), so every Result.Success on /remoting passes the
    # DataStoreClient gate FUN_1411f7750: it dyn-casts the payload to DataStoreUpdateResponse
    # (0x1411f77c9) and re-wraps returnVal as Result.Success for the op callback. A bare enum
    # payload fails that cast and AVs at 0x1411f781e before FUN_14066cd70 runs.
    "getOpenServer": open_server_reply,
    # Dedicated-server registration / activation (private plane). The private and config clients are
    # PrivateClient objects (ctor FUN_1408f9570: base FUN_1408f7330 writes the CookieClient vtable,
    # then 0x142ee0830 overwrites it). PrivateClient.__Field (0x1408f9130) adds only m_sharedSecret
    # and prepareRequest and delegates the rest to CookieClient.__Field (0x1408f76b0), so
    # handleResponse is still CookieClient's FUN_1408f8050 -> FUN_1411f7b30 (DataStoreClient) ->
    # gate FUN_1411f7750. Same gate, same envelope: private replies carry the DSUR too.
    "getCurrentIP": lambda: _dsur(
        os.environ.get("GUL_PUBLIC_IP", "127.0.0.1")),
    "getServerOptions": lambda: _dsur({
        "gameKind": HxEnum("appserver.api.GameKind", 2, []),  # KNoHost
        "partyID": "",
        "hostToken": "",
        "gsess": "",
        "urlVisibility": "public",
    }),
    "hostedServerHeartbeat": lambda: _dsur({}),
    "onEndMatch": lambda: _dsur({}),
    # FUN_140cbf340 (the MatchOverPhase completion the call site passes as this op's callback)
    # reads returnVal as an ARRAY: Array<Dynamic> cast, else a cpp.VirtualArray, then it walks
    # local_288[i].{provider, accountID, rewards: model._hx_system.RewardsReturn}. It reads the
    # array's length at [local_288+8] with no null guard, so a non-array payload ({}, the old
    # reply, or null) AVs at 0x8 once the match has any player state. An empty array is the safe
    # minimal shape: no rewards to grant, no dereference.
    "giveEndOfMatchRewards": lambda: haxe_ser.handshake_result_dsur([]),
    "hostHasJoined": lambda: _dsur({}),
    "getServerIp": server_ip_reply,
}


# The client generates its own session id and sends it on startSession (`trackingSessionID`, a 32-hex
# string); the session context it then reads carries sessionID/trackingID, and the mock has been sending
# placeholders ("s1"/"t1") that the client rejects as enum names. GUL_CTX_ECHO_SESSION reflects the client's
# own id back in those fields, which is what a server would do.
_RAW_REQ = _ThreadRequestState({"body": "", "cookie": "", "send_cookie": False,
                                   "identity_explicit": False, "authorization": "",
                                   "authorization_present": False, "auth_claims": None,
                                   "auth_error": None, "auth_token": None})
_TRACK_PLAYER_PUSHED = False


def client_session_id():
    """The login's tracking id, from either body field the client uses for it."""
    return _session_token()


def slog(line):
    """One line, one lock.

    Requests run in parallel now, and the log is the lab's evidence: the coverage and watcher judges read
    these markers. Two threads interleaving a buffered write can split a marker across two lines, which
    would quietly make a judge miss a leg, so the write is serialised.
    """
    path = os.environ.get("GUL_LOG", LOG_PATH)
    parent = os.path.dirname(path)
    if parent and not os.path.isdir(parent):
        os.makedirs(parent, exist_ok=True)
    with _log_lock, open(path, "a") as f:
        f.write(line + "\n")


class Server(ThreadingHTTPServer):
    # Requests run in parallel and a client (or the lab) can open several legs at once. The stdlib default of 5
    # pending connections resets the overflow (measured 2026-11-09: 3 of 16 and 18 of 64 simultaneous connects got
    # `ConnectionResetError`, with no server-side error at all). The accept loop is fast; this is only the ceiling
    # for a burst, and nothing about it is per-request state.
    request_queue_size = 128


def _parse_limit_query(query, default, maximum):
    params = urllib.parse.parse_qs(query, keep_blank_values=True)
    if not params:
        return default, None
    if set(params) != {"limit"} or len(params["limit"]) != 1:
        return None, "invalid limit"
    raw_value = params["limit"][0]
    if (not re.fullmatch(r"[0-9]+", raw_value)
            or len(raw_value) > len(str(maximum))):
        return None, "invalid limit"
    value = int(raw_value)
    if not 1 <= value <= maximum:
        return None, "invalid limit"
    return value, None


class Handler(BaseHTTPRequestHandler):
    # HTTP/1.0: one request per connection — the client pipelines tracking+handshake
    # on keep-alive sockets and concurrent writes INTERLEAVE responses (the "Invalid char
    # \0 at position 615" bug — 615 bytes of mixed streams before a NUL).
    protocol_version = "HTTP/1.0"  # the era when extraction demonstrably worked
    _lock = threading.Lock()
    # A client that opens a connection and stops talking would otherwise hold its thread for ever: requests
    # run in parallel now, so one stuck socket is one leaked thread. Must exceed the longest deliberate hold
    # (GUL_USER_WATCH_HOLD, 10 s by default) with headroom.
    timeout = int(os.environ.get("GUL_REQUEST_TIMEOUT", "120"))
    # The client's bodies are a few hundred bytes; anything enormous is a mistake or a probe, and reading it
    # into memory is the server's problem unless it is bounded.
    MAX_BODY = int(os.environ.get("GUL_MAX_BODY", str(8 * 1024 * 1024)))

    def _reply(self, body: bytes, status=200, ctype="text/plain"):
        # A client that gives up (a poll cancelled, a probe killed) closes its socket while the reply is being
        # written. That is normal here — the watcher long-poll is cancelled constantly — and it used to leave a
        # full traceback in the service log for every occurrence (189 in one day), burying the evidence.
        try:
            self._reply_inner(body, status, ctype)
        except (BrokenPipeError, ConnectionResetError) as exc:
            slog(f"    client disconnected before the reply ({exc.__class__.__name__})")

    def _reply_inner(self, body: bytes, status=200, ctype="text/plain"):
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        if os.environ.get("GUL_NOCL", "0") == "0":
            self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")  # Round 19: force close-delimited body reads (GPTK truncation fix)
        # Round 17: the branch predicate = (DIL!=0 && kind==Int && 200<=code<=206).
        # The responseCode can arrive as a null Dynamic under wine (→ coerced 0 → error branch).
        # The redundant CGI-style Status header is the discriminator.
        if os.environ.get("GUL_STATUS", "0") != "0":
            self.send_header("Status", str(status))
        # Round 18: TWO Set-Cookie headers were the seam. The client's CookieClient
        # (sl.remoting.CookieClient, FUN_1408f8050) parses EVERY Set-Cookie via an attribute-
        # dispatch chain (expires/max-age/secure/httponly) BEFORE handleResponse runs. Our mock
        # sent `Path=/`+`HttpOnly` (no Expires/Max-Age) on two headers; the second header's
        # attribute parse throws a Haxe Dynamic that the frame above swallows → silent return,
        # so the debugger sees death between handleResponse entry and the body branch.
        # The remoting flow needs NO cookie — the earlier era (no Set-Cookie) proved the
        # extraction worked. Default to NO cookie; opt back in with GUL_COOKIES=1.
        #
        # When enabled, the cookie carries this request's identity. It is only issued on a
        # request that actually resolved an identity (a login, a tracking id, or a cookie), so
        # a pre-login handshake cannot hand one client another client's session.
        if os.environ.get("GUL_COOKIES", "0") != "0" and _RAW_REQ.get("send_cookie"):
            ident = current_identity()
            self.send_header("Set-Cookie",
                             "hns_session=%s; Path=/; HttpOnly" % ident["cookie"])
        self.end_headers()
        self.wfile.write(body)

    def _handle(self):
        import mod_packs
        try:
            if _SERIALIZE_REQUESTS:
                with Handler._lock:
                    self._handle_inner()
            else:
                self._handle_inner()
        except mod_packs.PackError as exc:
            reason = str(exc)
            slog("    (mod pack refused: %s)" % reason)
            path = self.path.split("?")[0].rstrip("/")
            if path.endswith("/vote"):
                body = {"accepted": False, "error": reason}
            else:
                body = {"error": reason}
            self._reply(json.dumps(body).encode(), status=400, ctype="application/json")
        except AuthRequired:
            slog("    (session rejected: authentication required)")
            self._reply(json.dumps({"error": "unauthorized"}).encode(), status=401,
                        ctype="application/json")
        except accounts.ValidationError as exc:
            reason = str(exc)
            slog("    (accounts refused: %s)" % reason)
            self._reply(json.dumps({"error": "accounts: %s" % reason}).encode(),
                        status=500, ctype="application/json")

    def _handle_inner(self):
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            self._reply(b"bad Content-Length\n", status=400)
            return
        if length < 0:
            # `int("-5")` parses; `read(-5)` then raises "read length must be non-negative or -1", which is an
            # unhandled exception (a traceback and a dropped connection, observed 2026-11-09). A negative
            # declaration is a malformed request, like a non-numeric one.
            self._reply(b"bad Content-Length\n", status=400)
            return
        if length > Handler.MAX_BODY:
            # Refuse before allocating: a "Content-Length: 999999999" from a broken or hostile client must not
            # decide how much memory this process uses.
            slog(f"    REFUSED body of {length} bytes (limit {Handler.MAX_BODY})")
            self._reply(b"body too large\n", status=413)
            return
        try:
            raw = self.rfile.read(length) if length else b""
        except (ConnectionResetError, TimeoutError) as exc:
            slog(f"    client vanished mid-request ({exc.__class__.__name__})")
            return
        # Log the *request* body as well as the reply: the client serialises its own objects on the way out
        # (its session context among them, on the tracking calls), so its encoding of a field is ground truth
        # for the types it expects - the mock's replies only show what it is willing to send.
        try:
            _RAW_REQ["body"] = raw.decode("latin1")
        except Exception:
            pass
        _RAW_REQ["cookie"] = self.headers.get("Cookie", "") or ""
        _RAW_REQ["authorization"] = self.headers.get("Authorization", "") or ""
        _RAW_REQ["authorization_present"] = "Authorization" in self.headers
        if raw and os.environ.get("GUL_LOG_REQ", "1") == "1":
            try:
                slog("    REQ  %s -> %s" % (self.path, raw.decode("latin1")[:800]))
            except Exception:
                pass
        ts = time.strftime("%H:%M:%S")
        slog(f"=== {ts} {self.command} {self.path}")
        for k, v in self.headers.items():
            if k.strip().lower() == "authorization":
                slog("    H Authorization: <redacted>")
            else:
                slog(f"    H {k}: {v}")
        slog(f"    BODY({len(raw)}): {raw[:2000]!r}")

        parsed = urllib.parse.parse_qs(raw.decode("latin-1"), keep_blank_values=True)
        if "__x" in parsed:
            payload = parsed["__x"][0]
            try:
                path, params = haxe_ser.unserialize_two(payload)
                slog(f"    DECODE path={path!r}")
                slog(f"    DECODE params={json.dumps(params, default=str)[:1500]}")
            except Exception as e:  # keep serving even if decode fails
                slog(f"    DECODE FAILED: {e}")

        # route
        p = self.path.split("?")[0].rstrip("/")
        op = p.rsplit("/", 1)[-1] if p else ""
        _set_current_op(op)
        if p in ("/audience/override", "/audience/override/clear"):
            if self.command != "POST":
                self._reply(json.dumps({"error": "method not allowed"}).encode(),
                            status=405, ctype="application/json")
                return
            try:
                payload = json.loads(raw.decode("utf-8") or "{}")
            except Exception:
                self._reply(json.dumps({"error": "invalid JSON body"}).encode(),
                            status=400, ctype="application/json")
                return
            if p == "/audience/override":
                entry, error = _validate_audience_override(payload)
                if error is not None:
                    self._reply(json.dumps({"error": error}).encode(),
                                status=400, ctype="application/json")
                    return
                channel = entry.pop("channel")
                with _streams_lock:
                    _AUDIENCE[channel] = dict(entry)
                slog("    (audience override set channel=%s mod=%s ends_at=%s)"
                     % (channel, entry["mod"], entry["ends_at"]))
                self._reply(json.dumps({
                    "ok": True, "channel": channel, "mod": entry["mod"],
                    "started_at": entry["started_at"],
                    "ends_at": entry["ends_at"]}).encode(),
                    ctype="application/json")
                return
            if not isinstance(payload, dict):
                self._reply(json.dumps({"error": "request body must be a JSON object"}).encode(),
                            status=400, ctype="application/json")
                return
            channel = _audience_channel(payload.get("channel"))
            if channel is None:
                self._reply(json.dumps({"error": "channel must be a non-empty string (max 128 chars)"}).encode(),
                            status=400, ctype="application/json")
                return
            with _streams_lock:
                cleared = _AUDIENCE.pop(channel, None) is not None
            slog("    (audience override clear channel=%s cleared=%s)"
                 % (channel, cleared))
            self._reply(json.dumps({"ok": True, "channel": channel,
                                    "cleared": cleared}).encode(),
                        ctype="application/json")
            return
        reserved = _reserved_prefix(p)
        if not _SESSION_AUTH and reserved:
            self._reply(json.dumps({"error": "session auth disabled"}).encode(),
                        status=404, ctype="application/json")
            return
        ident = _select_identity(p, op)
        if _SESSION_AUTH:
            is_remoting = _is_remoting_path(p) and "__x" in parsed
            injecting = (op in OP_CTX_OPS()
                         or (op == "doHandshake" and bool(os.environ.get("GUL_CTX_INTO_CONFIG"))))
            if ident is None and (reserved or injecting
                                  or _requires_auth_identity(p, op, is_remoting)):
                reason = _RAW_REQ.get("auth_error") or "session token required"
                slog("    (session rejected: %s)" % reason)
                self._reply(json.dumps({"error": "unauthorized"}).encode(), status=401,
                            ctype="application/json")
                return
        if op == "startSession" and ident is not None:
            slog("    IDENTITY %s (playerIID=%s accountID=%s cookie=%s)"
                 % (ident["name"], ident["iid"], ident["accountID"], ident["cookie"]))
        if op == "startSession":
            # A new login re-arms the one-shot post-login entity push.
            with _push_lock:
                globals()["_TRACK_PLAYER_PUSHED"] = False
        if _SESSION_AUTH and reserved:
            self._handle_reserved(raw, p, reserved, ident)
            return
        if self.command in ("DELETE", "PATCH"):
            self._method_not_allowed()
            return
        if "/remoting" in p and "__x" in parsed:
            if op == "postTrackingInfo":
                style = os.environ.get("GUL_TRACK_STYLE", "ok")
                if style == "empty":
                    slog("    (tracking → empty body, error path)")
                    self._reply(b"")
                    return
                if style == "garbage":
                    slog("    (tracking → garbage body, error path)")
                    self._reply(b"NOTHXRATALL")
                    return
                if style == "404":
                    slog("    (tracking → 404, error path)")
                    self._reply(b"nope", status=404)
                    return
                d = float(os.environ.get("GUL_TRACK_DELAY", "10"))
                slog(f"    (tracking reply delayed {d}s — latch theory)")
                time.sleep(d)
            reply = OP_REPLIES.get(op, "UNKNOWN_OP")
            # GUL_HS_MODE=error — Round-20 discriminator: serve model.Result.Error so the
            # dispatcher's tag==0 branch logs "doClientHandshake error: <msg>" + setError.
            # Marker seen  => HTTP+parse+cast+invoke+dispatcher all work (stall is Success-path).
            # Marker absent => break is upstream of the dispatcher (body/parse/cast/invoke).
            if op == "doHandshake" and os.environ.get("GUL_HS_MODE") == "error":
                # Two-value envelope: [path-echo null, result] — a lone result makes the
                # client read value 2 past the buffer end ("Invalid char \0" throw).
                frag = "n" + haxe_ser.result_error("MARKER123")
            elif op == "doHandshake" and os.environ.get("GUL_HS_MODE") == "error3":
                # Round 639 model (fits all 5 runs): TWO values read; value1 = delivered result;
                # value2 must parse (pad with 'n'); the digit after ctor name = CTOR INDEX
                # (Error=0, Success=1) — ':1' made the client read Error as Success -> consumer
                # cast AV (silent Fatal in the error2 run).
                # Prediction: :493 logs "doClientHandshake error: MARKER123" VERBATIM.
                s = haxe_ser.Serializer()
                frag = ("w" + s.value("model.Result") + s.value("Error") + ":0"
                        + s.value("MARKER123") + "n")
            elif op == "doHandshake" and os.environ.get("GUL_HS_MODE") == "error4":
                # Round 655 discriminator: value1 = valid Error(1 arg), value2 = i5 (NOT 'n').
                # Every SILENT run had value2='n'; every logged run had value2 != 'n' or a
                # thrown value1. Isolates whether the mystery second-pass reader AVs on null.
                #   "MARKER123" logged  => value1 delivered fine; use a non-null trailing value.
                #   silent again        => value1 delivery itself AVs; value2-delivery rises.
                frag = haxe_ser.result_error("MARKER123") + "i5"
            elif op == "doHandshake" and os.environ.get("GUL_HS_MODE") == "success1":
                # Round 701 isolation probe: value1 = null echo, value2 = w Success + string
                # payload (no V-decl). error5 proved w-Error parses; if this AVs at the payload
                # cast (0x1411F781E) w-Success parses too -> the enum-format throw seen with the
                # i-1 decl body belongs to the decl/version boundary, not the enum.
                frag = haxe_ser.result_success("PROBE123")
            elif op == "doHandshake" and os.environ.get("GUL_HS_MODE") == "resultdsur":
                # Round 726: [n][Result.Success(<self-contained V-form DSUR instance>)] — the
                # V token is now a COMPLETE value ([decl][3 field values][g]) so nothing is eaten.
                # Honor per-op branch selection here too: the explicit doHandshake format used to
                # bypass _dsur(), so GUL_DSUR_B_OPS=doHandshake silently remained branch A. Route
                # through _dsur only when the caller selected this op; with no branch selection the
                # proven handshake envelope remains byte-for-byte unchanged.
                branch_ops = os.environ.get("GUL_DSUR_B_OPS", "")
                if "doHandshake" in [x.strip() for x in branch_ops.split(",") if x.strip()]:
                    frag = _dsur(handshake_context())
                else:
                    frag = haxe_ser.handshake_result_dsur(handshake_context())
            elif op == "doHandshake" and os.environ.get("GUL_HS_MODE") == "declpair":
                # Round 726b: [<V-form DSUR>][Result.Success(<T0 DSUR>)] (echo = the instance).
                frag = haxe_ser.handshake_decl_plus_t0(handshake_context())
            elif op == "doHandshake" and os.environ.get("GUL_HS_MODE") == "declinst":
                # Round 723: decl + null + Success(string) + tokenless DSUR instance (fields+g).
                frag = haxe_ser.handshake_decl_enum_inst(handshake_context())
            elif op == "doHandshake" and os.environ.get("GUL_HS_MODE") == "decltrail":
                # Round 716: decl + null slot + Success(string) + trailing n + @ position marker.
                frag = haxe_ser.handshake_decln_trail("PROBE123")
            elif op == "doHandshake" and os.environ.get("GUL_HS_MODE") == "declnstr":
                # Round 714: decl + explicit null echo slot + Success(string).
                frag = haxe_ser.handshake_decln_str("PROBE123")
            elif op == "doHandshake" and os.environ.get("GUL_HS_MODE") == "declstr":
                # Round 708 boundary discriminator: identical i-1 decl + Success(string).
                frag = haxe_ser.handshake_decl_str("PROBE123")
            elif op == "doHandshake" and os.environ.get("GUL_HS_MODE") == "error5":
                # Round 669 adjudicator: value1 = Error(MARKER_A), value2 = Error(MARKER_B).
                # Both slots non-null + castable to model.Result. Outcomes:
                #   "MARKER_A" -> value1 is delivered (error2/4's AV = value2's nullness handled
                #                 before delivery); "MARKER_B" -> value2 is delivered;
                #   silent     -> wire Results cast to NULL (consumer entry AVs on any wire value).
                frag = haxe_ser.result_error("MARKER_A") + haxe_ser.result_error("MARKER_B")
            elif op == "doHandshake" and os.environ.get("GUL_HS_MODE") == "error2":
                # Round 635 model: value1 = DELIVERED result, value2 = parsed padding.
                # Prediction: dispatcher logs "doClientHandshake error: MARKER123" verbatim.
                frag = haxe_ser.result_error("MARKER123") + "n"
            elif op == "doHandshake" and os.environ.get("GUL_HS_MODE") == "bareerror":
                # Round 24: bare Error (NO V-decl, NO n-echo) under the FIXED latch.
                # If this LOGS at :493 but verror (V-decl-wrapped Error) is silent, the V-decl
                # envelope is confirmed as the sole thing that makes the client drop the result.
                frag = haxe_ser.result_error("BAREMARKER")
            elif op == "doHandshake" and os.environ.get("GUL_HS_MODE") == "verror":
                # Round 610 discriminator: SAME V-decl envelope as handshake_response, but the
                # enum is Result.Error. Round-20 proved a *bare* Error reaches :493 + logs.
                #   Marker logged  => the V-decl envelope delivers a Result to :493 fine, so the
                #                     Success-path silence is DOWNSTREAM (processHandshakeResult).
                #   Marker absent  => the V-decl envelope itself drops the result before :493.
                s = haxe_ser.Serializer()
                decl = ("V" + s.value("appserver.remoting.DataStoreUpdateResponse")
                        + ":i0:i0:i0:3:"
                        + s.value("updatedEntities") + s.value("entityTypeInfo") + s.value("returnVal")
                        + ":")
                frag = decl + "w" + s.value("model.Result") + s.value("Error") + ":0" + s.value("VDECLMARKER")
            elif callable(reply):
                frag = reply()
            elif isinstance(reply, str) and reply.startswith("EXC:"):
                frag = haxe_ser.serialize_exception(reply[4:])
            elif reply == "UNKNOWN_OP":
                # R791: was serialize_exception("unknown op X"). An exception makes the client
                # error out and stop; a Success with an empty DSUR (the same envelope
                # postTrackingInfo/doHandshake demonstrably deliver) lets it continue, and its own
                # log then names whatever data it actually needed. The op is still logged loudly.
                slog(f"    (UNKNOWN OP {op!r} -> Success/empty DSUR so the client can proceed)")
                frag = haxe_ser.handshake_result_dsur(None)
            else:
                frag = haxe_ser.serialize(reply)
            diag = os.environ.get("GUL_DIAG", "")
            if diag and op == "doHandshake":
                frag = diag  # raw fragment override for runtime probes (e.g. "i5", "n")
            # GUL_COMPRESS: none (correct per DECOMPILE_NOTES R2 — body is PASS-THROUGH),
            # zlib/raw kept only as historical probes (both misread as exception/invalid char).
            mode = os.environ.get("GUL_COMPRESS", "none")
            fb = frag.encode()
            if mode == "zlib":
                body = b"hxr" + zlib.compress(fb)
            elif mode == "raw":
                c = zlib.compressobj(wbits=-15)
                body = b"hxr" + c.compress(fb) + c.flush()
            elif mode == "raw4":
                # skipHeader consumes a fixed 4-byte prefix, then inflates the rest raw
                c = zlib.compressobj(wbits=-15)
                body = b"hxr" + b"\x00\x00\x00\x00" + c.compress(fb) + c.flush()
            else:
                body = b"hxr" + fb
            pad = int(os.environ.get("GUL_PAD", "0"))
            if pad and op == "doHandshake":
                body = body + b"x" * pad  # truncation probe: never read if the value parses first
            slog(f"    REPLY {op} -> {body[:300]!r}")
            self._reply(body, ctype="application/vnd.haxe.remoting")
            return

        # non-remoting web legs
        if p.endswith("/auth/check"):
            # R789: the client JSON-parses this body and reads .body as the JWT. A bare JWT gave
            # 'Error while parsing json response: x.eyJ1c2VyIjoiZGV2dXNlciJ9.z for "auth/check?state=..."'
            # (LoginGameMode.hx:604) and then Result:AuthError. Wrap it.
            ident = current_identity()
            payload = {"body": ident["jwt"]}
            if os.environ.get("GUL_AUTH_ACCOUNTS", "1") == "1":
                # The auth check is where a client learns *which accounts* it can log in as (the client
                # has checkForExistingTwitchAccount, onLinkAccountAuth and "requires account" paths), and
                # the session context's accounts are exactly that list. Without them the session context
                # has no accounts at all, and every read of the context's account field misses.
                accts = [_account_record(ident)]
                payload.update({
                    "accounts": accts, "m_accounts": list(accts),
                    "provider": "twitch", "providerString": "twitch", "id": ident["iid"],
                    "accountID": ident["accountID"], "displayName": ident["name"],
                    "playerIID": ident["iid"],
                    "pgsToken": ident["jwt"],
                })
            slog("    (auth/check -> JSON with the account records)")
            self._reply(json.dumps(payload).encode(), ctype="application/json")
            return
        if "/games/streamline/active_user" in p or p.rstrip("/").endswith("/games/streamline/active_user"):
            # PGSManager.sendClientHeartbeat (FUN_140c1e140/FUN_140c19d10) requires HTTP success
            # and a numeric interval_sec > 0; PGS_PARTY here produced the R937 malformed response.
            slog("    (active_user -> heartbeat interval JSON)")
            self._reply(json.dumps({"interval_sec": int(os.environ.get("GUL_HEARTBEAT_SEC", "30"))}).encode(),
                        ctype="application/json")
            return
        if "/updates/" in p:
            # SLGameInstance.startWatchingUser -> ModelWatcher: a non-empty users array with a
            # non-null first user is required; an empty/missing array is an error and causes the
            # observed 10 s restart loop. update_stamp advances the cursor, and the endpoint is a
            # long-poll: without a server-side hold the client immediately re-polls the same stamp
            # in a busy loop.
            #
            # R1020: an *advancing* stamp is also the clock for the client's per-update work. Each
            # delivered user update runs LoginGameMode.onUserUpdate, which cancels the previous
            # Twitch broadcast check and starts a new one; if updates arrive faster than the HTTPS
            # round trip, every check is cancelled and logs "HttpClient.hx:144: Ignoring successful
            # request because it was cancelled. url=https://api.twitch.tv/kraken/streams/<user>"
            # (the R1018 storm). GUL_USER_WATCH_STAMP=echo returns the requested stamp so no update
            # is delivered, and GUL_USER_WATCH_HOLD bounds the re-poll rate at the same time.
            hold = float(os.environ.get("GUL_USER_WATCH_HOLD", os.environ.get("GUL_USER_POLL_DELAY", "0")))
            if hold > 0:
                time.sleep(hold)
            try:
                requested = int(p.rsplit("/", 1)[-1])
            except ValueError:
                requested = -1
            if os.environ.get("GUL_USER_WATCH_STAMP", "advance").lower() == "echo":
                next_stamp = max(1, requested)
            else:
                next_stamp = max(1, requested + 1)
            resource = watch_resource(p)
            if resource != "users":
                # Every resource has its own watcher and its own plural reply key; see
                # WATCH_RESOURCE_KEYS. The hold/stamp logic above is shared, so a non-user watcher
                # cannot busy-loop either.
                model = watcher_model(resource, next_stamp)
                slog(f"    ({resource} watcher {p} -> {resource}[{model.get('id')}] "
                     f"stamp={next_stamp})")
                self._reply(json.dumps({WATCH_RESOURCE_KEYS[resource]: [model]}).encode(),
                            ctype="application/json")
                return
            user = user_record(next_stamp)
            slog(f"    (user watcher {p} -> users[{user['id']}] stamp={next_stamp})")
            self._reply(json.dumps({"users": [user]}).encode(), ctype="application/json")
            return
        if _USER_RESOURCE.search(p):
            # `LoggedInPlayer.verifyWithPGS` issues a PGS `get("user", "GET")`; its continuation is
            # the handler that starts the user watcher and, when users[0].roles contains
            # `broadcaster`, the channel watcher. So the role has to ride this reply, not only the
            # watcher's. Unknown legs used to fall through to `{}`, which reads as a malformed
            # response at the continuation (`0x140d45b94`).
            user = user_record()
            roles = ",".join(user.get("roles", []))
            slog(f"    (user resource {p!r} -> users[{user['id']}]"
                 + (f" roles={roles}" if roles else "") + ")")
            self._reply(json.dumps({"users": [user]}).encode(), ctype="application/json")
            return
        if "/polls/create" in p:
            channel = _stream_channel_key()
            stream = _stream_for(channel)
            poll = stream.start_poll(time.time())
            slog(f"    (polls/create -> {poll.id} on {channel}: {', '.join(poll.options)})")
            self._reply(json.dumps({"poll_id": poll.id, "channel": channel, "options": poll.options}).encode(),
                        ctype="application/json")
            return
        if p.rstrip("/").endswith("/stream/profile"):
            try:
                body = _stream_profile()
            except KeyError as exc:
                # `GUL_STREAM_MODE` can name a mode the engine has no decoded allow-list for (only `tag` is
                # decoded). That used to raise inside the handler: the connection dropped and the service log got
                # a traceback, with nothing telling the caller which knob was wrong.
                reason = exc.args[0] if exc.args else str(exc)
                slog("    (stream profile refused: %s)" % reason)
                self._reply(json.dumps({"error": reason}).encode(), status=400, ctype="application/json")
                return
            slog("    (stream profile -> mode=%s pool=%d window=%ds)"
                 % (body["mode"], body["pool_size"], body["window"]))
            self._reply(json.dumps(body).encode(), ctype="application/json")
            return
        if re.search(r"/channels/[^/]+/mods/current", p):
            channel = p.split("/channels/")[1].split("/")[0]
            now = time.time()
            slot = _audience_slot(channel, now)
            source = "audience" if slot is not None else "rotation"
            if slot is None:
                slot = _rotation_for(channel).active_slot(now)
            slog("    (channel current mod -> %s source=%s)"
                 % (slot["mod"] if slot else None, source))
            self._reply(json.dumps({"mod": slot}).encode(), ctype="application/json")
            return
        if re.search(r"/channels/[^/]+/mods", p):
            channel = p.split("/channels/")[1].split("/")[0]
            now = time.time()
            state = _rotation_for(channel).state(now)
            override = _audience_slot(channel, now)
            if override is not None:
                slots = []
                replaced = False
                for slot in state["slots"]:
                    if slot["slot"] == override["slot"]:
                        slots.append(override)
                        replaced = True
                    else:
                        slots.append(slot)
                if not replaced:
                    slots.append(override)
                slots.sort(key=lambda item: item["slot"])
                state = {"source": "audience", "slots": slots}
            slog("    (channel mods -> %s source=%s)"
                 % (", ".join(s["mod"] for s in state["slots"]),
                    state["source"]))
            self._reply(json.dumps(state).encode(), ctype="application/json")
            return
        if re.search(r"/channels/[^/]+/poll", p):
            channel = p.split("/channels/")[1].split("/")[0]
            stream = _stream_for(channel)
            state = stream.state(time.time())
            slog("    (channel poll -> %s votes=%s)" % (state.get("poll_id"), state.get("votes")))
            self._reply(json.dumps(state).encode(), ctype="application/json")
            return
        if p.rstrip("/").endswith("/vote"):
            # The gateway's own leg, not a captured contract: the executable contains no `/vote` literal at all
            # (runtime/MODS_PATH.md), so the client has never been observed posting a vote. The three body names
            # below are a guess kept for tools; treat a real vote as a started poll (which is unreachable from a
            # client build anyway — see runtime/SESSION_ID_AND_OP_CALLER.md).
            channel = _stream_channel_key()
            stream = _stream_for(channel)
            option = ""
            try:
                body = json.loads(raw.decode("utf-8") or "{}")
                option = body.get("option") or body.get("choice") or body.get("vote") or ""
            except Exception:
                pass
            ok = stream.submit(option, time.time()) if option else False
            slog(f"    (vote {option!r} -> {ok})")
            self._reply(json.dumps({"accepted": ok}).encode(), ctype="application/json")
            return
        if p.rstrip("/").endswith("/channels"):
            if os.environ.get("GUL_STREAM") == "1":
                channel = _stream_channel_key()
                _stream_for(channel)
                slog(f"    (channels -> live channel {channel})")
                self._reply(json.dumps({"live_channels": [live_channel_record(channel)],
                                        "channels": [{"id": channel, "name": channel,
                                                      "live": True}]}).encode(),
                            ctype="application/json")
                return
            # TopLiveGamesWidget.updateFromPGS: empty live_channels is safe.
            slog("    (channels -> empty live_channels)")
            self._reply(json.dumps({"live_channels": []}).encode(), ctype="application/json")
            return
        if "/parties" in p or "active_party" in p or "/games/" in p or "/wagers" in p or "/polls" in p:
            slog(f"    (PGS leg {p} -> party JSON)")
            self._reply(json.dumps(pgs_party()).encode(), ctype="application/json")
            return
        if "/remoting-config" in p and os.environ.get("GUL_RCONF") == "1":
            # The client's own field cluster puts /remoting-config beside playerIID, pgsToken,
            # accounts, displayName, accountID, provider - i.e. this leg is where the session context
            # (and its accounts) is fetched. Answer it with a JSON session context rather than {}.
            slog("    (remoting-config -> JSON session context with accounts)")
            ident = current_identity()
            ctx = {
                "playerIID": ident["iid"],
                "accounts": [_account_record(ident)],
                "pgsToken": ident["jwt"],
                "displayName": ident["name"],
                "accountID": ident["accountID"],
                "provider": "twitch",
            }
            self._reply(json.dumps(ctx).encode(), ctype="application/json")
            return
        # Round 20: answer unknown legs with empty JSON — region pings / config fetches
        # may be parsed downstream (an empty body would throw in a JSON parser).
        slog(f"    (non-remoting leg {p!r} — answering {{}} JSON)")
        self._reply(json.dumps({}).encode(), ctype="application/json")


    def _json_reply(self, status, payload):
        self._reply(json.dumps(payload).encode("utf-8"), status=status,
                    ctype="application/json")

    def _method_not_allowed(self):
        self._json_reply(405, {"error": "method not allowed"})

    def _parse_body_object(self, raw):
        if len(raw) > 8192:
            return None, (413, "body too large")
        if not raw:
            return {}, None
        try:
            payload = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError, RecursionError):
            return None, (400, "invalid JSON body")
        if not isinstance(payload, dict):
            return None, (400, "request body must be a JSON object")
        return payload, None

    def _require_store(self, state):
        if state["store"] is None:
            raise accounts.StoreError(state["store_error"] or "account store unavailable")
        return state["store"]

    def _handle_accounts_route(self, raw, p, method, query, ident, store):
        iid = ident["iid"]
        if p == "/accounts/profile":
            if method == "GET":
                profile = store.get_profile(iid, default_display_name=ident["name"])
                slog("    (account profile read %s)" % iid)
                self._json_reply(200, {"profile": profile})
                return
            if method == "POST":
                payload, error = self._parse_body_object(raw)
                if error is not None:
                    self._json_reply(error[0], {"error": error[1]})
                    return
                if set(payload) != {"displayName"}:
                    raise accounts.ValidationError(
                        "request body must contain exactly displayName")
                profile = store.update_profile(iid, payload["displayName"])
                slog("    (account profile update %s)" % iid)
                self._json_reply(200, {"ok": True, "profile": profile})
                return
            self._method_not_allowed()
            return
        if p == "/accounts/matches":
            if method == "POST":
                payload, error = self._parse_body_object(raw)
                if error is not None:
                    self._json_reply(error[0], {"error": error[1]})
                    return
                if set(payload) != {"mode", "result", "score"}:
                    raise accounts.ValidationError(
                        "request body must contain exactly mode, result, score")
                profile, match = store.record_match(
                    iid, payload["mode"], payload["result"], payload["score"])
                slog("    (account match record %s %s)" % (iid, match["id"]))
                self._json_reply(200, {"ok": True, "match": match, "profile": profile})
                return
            if method == "GET":
                limit, error = _parse_limit_query(
                    query, accounts.DEFAULT_HISTORY_LIMIT, store.max_history)
                if error is not None:
                    self._json_reply(400, {"error": error})
                    return
                matches, history_limit = store.list_matches(iid, limit)
                slog("    (account matches list %s count=%d)" % (iid, len(matches)))
                self._json_reply(200, {"matches": matches, "count": len(matches),
                                       "limit": limit, "history_limit": history_limit})
                return
            self._method_not_allowed()
            return
        self._json_reply(404, {"error": "not found"})

    def _handle_moderation_route(self, raw, p, method, query, ident, state):
        iid = ident["iid"]
        moderation = state["moderation"]
        if p == "/moderation/matches":
            if method != "POST":
                self._method_not_allowed()
                return
            payload, error = self._parse_body_object(raw)
            if error is not None:
                self._json_reply(error[0], {"error": error[1]})
                return
            if set(payload) - {"capacity"}:
                raise accounts.ValidationError("request body may contain only capacity")
            if "capacity" in payload and payload["capacity"] is None:
                raise accounts.ValidationError(
                    "capacity must be an integer between 1 and %d" % accounts.MAX_MATCH_CAPACITY)
            match = moderation.create_match(iid, payload.get("capacity"))
            slog("    (moderation match create %s host=%s)" % (match["id"], iid))
            self._json_reply(201, {"match": match})
            return
        if p == "/moderation/bans":
            if method != "GET":
                self._method_not_allowed()
                return
            bans = moderation.list_bans(iid)
            slog("    (moderation bans list %s count=%d)" % (iid, len(bans)))
            self._json_reply(200, {"bans": bans, "limit": accounts.MAX_BANS})
            return
        if p == "/moderation/reports":
            if method != "GET":
                self._method_not_allowed()
                return
            limit, error = _parse_limit_query(query, accounts.MAX_REPORTS, accounts.MAX_REPORTS)
            if error is not None:
                self._json_reply(400, {"error": error})
                return
            reports = moderation.list_reports(iid, limit)
            slog("    (moderation reports list %s count=%d)" % (iid, len(reports)))
            self._json_reply(200, {"reports": reports, "count": len(reports),
                                   "limit": limit})
            return
        if p.startswith("/moderation/matches/"):
            rest = p[len("/moderation/matches/"):]
            bits = rest.split("/")
            if len(bits) == 1 and bits[0]:
                match_id = bits[0]
                if method == "GET":
                    match = moderation.get_match(iid, match_id)
                    slog("    (moderation match get %s caller=%s)" % (match_id, iid))
                    self._json_reply(200, {"match": match})
                    return
                if method == "DELETE":
                    moderation.close_match(iid, match_id)
                    slog("    (moderation match close %s)" % match_id)
                    self._json_reply(200, {"ok": True, "closed": match_id})
                    return
                self._method_not_allowed()
                return
            if len(bits) == 2 and bits[1] in ("join", "kick", "ban", "close", "report"):
                action, match_id = bits[1], bits[0]
                if method != "POST":
                    self._method_not_allowed()
                    return
                payload, error = self._parse_body_object(raw)
                if error is not None:
                    self._json_reply(error[0], {"error": error[1]})
                    return
                if action == "join":
                    if payload:
                        raise accounts.ValidationError("request body must be empty")
                    match = moderation.join_match(iid, match_id)
                    slog("    (moderation match join %s %s)" % (match_id, iid))
                    self._json_reply(200, {"match": match})
                    return
                if action == "kick":
                    if set(payload) != {"player"}:
                        raise accounts.ValidationError(
                            "request body must contain exactly player")
                    match = moderation.kick(iid, match_id, payload["player"])
                    slog("    (moderation match kick %s %s)" % (match_id, payload["player"]))
                    self._json_reply(200, {"ok": True, "kicked": payload["player"],
                                           "match": match})
                    return
                if action == "ban":
                    if "player" not in payload or not set(payload) <= {"player", "reason"}:
                        raise accounts.ValidationError(
                            "request body must contain player and optional reason")
                    player = payload["player"]
                    match, ban = moderation.ban(iid, match_id, player,
                                                payload.get("reason", ""))
                    slog("    (moderation match ban %s %s)" % (match_id, player))
                    self._json_reply(200, {"ok": True, "banned": player, "ban": ban,
                                           "match": match})
                    return
                if action == "close":
                    if payload:
                        raise accounts.ValidationError("request body must be empty")
                    moderation.close_match(iid, match_id)
                    slog("    (moderation match close %s)" % match_id)
                    self._json_reply(200, {"ok": True, "closed": match_id})
                    return
                if set(payload) != {"target", "reason"}:
                    raise accounts.ValidationError(
                        "request body must contain exactly target and reason")
                report = moderation.report(iid, match_id, payload["target"],
                                           payload["reason"])
                slog("    (moderation match report %s %s)" % (match_id, report["id"]))
                self._json_reply(200, {"ok": True, "report": report})
                return
        self._json_reply(404, {"error": "not found"})

    def _handle_reserved(self, raw, p, prefix, ident):
        method = self.command
        query = self.path.split("?", 1)[1] if "?" in self.path else ""
        if ident is None:
            slog("    (session rejected: authentication required)")
            self._json_reply(401, {"error": "unauthorized"})
            return
        state = _accounts_runtime()
        try:
            if prefix == "/sessions":
                if p == "/sessions/revoke":
                    if method != "POST":
                        self._method_not_allowed()
                        return
                    payload, error = self._parse_body_object(raw)
                    if error is not None:
                        self._json_reply(error[0], {"error": error[1]})
                        return
                    if payload:
                        raise accounts.ValidationError("request body must be empty")
                    claims = _RAW_REQ.get("auth_claims")
                    if not claims:
                        raise accounts.TokenError("session token required")
                    try:
                        state["authority"].revoke_claims(claims)
                    except accounts.TokenError:
                        raise
                    except accounts.SessionError as exc:
                        self._json_reply(409, {"error": str(exc)})
                        return
                    slog("    (session revoked user=%s)" % claims["user"])
                    self._json_reply(200, {"ok": True, "revoked": True,
                                           "user": claims["user"]})
                    return
                self._json_reply(404, {"error": "not found"})
                return
            store = self._require_store(state)
            if prefix == "/accounts":
                self._handle_accounts_route(raw, p, method, query, ident, store)
                return
            self._handle_moderation_route(raw, p, method, query, ident, state)
        except accounts.LimitError as exc:
            slog("    (account store limit: %s)" % exc)
            self._json_reply(409, {"error": str(exc)})
        except accounts.StoreError as exc:
            slog("    (account store error: %s)" % exc)
            self._json_reply(503, {"error": str(exc)})
        except accounts.TokenError as exc:
            self._json_reply(401, {"error": str(exc)})
        except accounts.SessionError as exc:
            self._json_reply(409, {"error": str(exc)})
        except accounts.ForbiddenError as exc:
            slog("    (account request refused: %s)" % exc)
            self._json_reply(403, {"error": str(exc)})
        except accounts.NotFoundError as exc:
            slog("    (account request refused: %s)" % exc)
            self._json_reply(404, {"error": str(exc)})
        except accounts.ConflictError as exc:
            slog("    (account request refused: %s)" % exc)
            self._json_reply(409, {"error": str(exc)})
        except accounts.ValidationError as exc:
            slog("    (account request refused: %s)" % exc)
            self._json_reply(400, {"error": str(exc)})

    do_GET = do_POST = do_PUT = _handle
    do_DELETE = do_PATCH = _handle

    def log_message(self, *a):
        pass


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8099
    slog(f"--- mock_appserver (haxe.remoting speaky) on :{port} ({time.ctime()})")
    Server((os.environ.get("GUL_BIND", "127.0.0.1"), port), Handler).serve_forever()
