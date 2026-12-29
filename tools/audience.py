#!/usr/bin/env python3
"""Local audience page and JSON API for voting on the next stream mod.

The tool serves a small HTML page and JSON API on loopback by default. It uses the stream engine's
catalogue and poll session to offer options, counts simulated and real votes, and pushes the winning
mod as an override to the mock's stream routes. The mock remains passive: without an active override
its deterministic rotation is unchanged. State is in memory only and nobody needs an account.

Run:

    python3 tools/audience.py
    python3 tools/audience.py --bind 0.0.0.0 --advertise 192.168.1.20

Stdlib only, Python 3.9 or newer. Importing the module does no work.
"""
import argparse
import html
import json
import math
import os
import re
import secrets
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

_TOOLS_DIR = os.path.dirname(os.path.abspath(__file__))
if _TOOLS_DIR not in sys.path:
    sys.path.insert(0, _TOOLS_DIR)

import mod_packs  # noqa: E402
import stream_engine  # noqa: E402

DEFAULT_BIND = "127.0.0.1"
DEFAULT_PORT = 8100
DEFAULT_MOCK_URL = "http://127.0.0.1:8096"
DEFAULT_CHANNEL = "local"
DEFAULT_WINDOW = 25.0
DEFAULT_AUDIENCE = 14
DEFAULT_SEED = 1
DEFAULT_OPTIONS = 3
BODY_LIMIT = 4096
MOCK_TIMEOUT = 1.0
COOKIE_NAME = "audience_voter"
WILDCARD_HOSTS = frozenset(("0.0.0.0", "::", "::0", "[::]", "*"))
COOKIE_VALUE = re.compile(r"^[0-9a-f]{32}$")


class AudienceError(Exception):
    """A user-facing audience failure."""


class MockError(AudienceError):
    """A mock request or reply failed validation."""


class BadRequest(AudienceError):
    """A malformed HTTP request."""

    def __init__(self, message, status=400):
        super(BadRequest, self).__init__(message)
        self.status = status


class BodyTooLarge(BadRequest):
    def __init__(self):
        super(BodyTooLarge, self).__init__("body too large", status=413)


def _env_source(env):
    return os.environ if env is None else env


def env_channel(env=None):
    value = _env_source(env).get("GUL_STREAM_CHANNEL")
    if value is None or not value.strip():
        return DEFAULT_CHANNEL
    return value.strip()


def env_window(env=None, default=DEFAULT_WINDOW):
    raw = _env_source(env).get("GUL_STREAM_WINDOW")
    if raw is None or not str(raw).strip():
        return default
    try:
        value = float(raw)
    except (TypeError, ValueError):
        raise ValueError("GUL_STREAM_WINDOW must be a number")
    if not math.isfinite(value) or value <= 0:
        raise ValueError("GUL_STREAM_WINDOW must be finite and greater than 0")
    return value


def env_audience(env=None):
    raw = _env_source(env).get("GUL_STREAM_AUDIENCE")
    if raw is None or not str(raw).strip():
        return DEFAULT_AUDIENCE
    try:
        value = int(raw)
    except (TypeError, ValueError):
        raise ValueError("GUL_STREAM_AUDIENCE must be an integer")
    if value < 0:
        raise ValueError("GUL_STREAM_AUDIENCE must be 0 or greater")
    return value


def env_seed(env=None):
    raw = _env_source(env).get("GUL_STREAM_SEED")
    if raw is None or not str(raw).strip():
        return DEFAULT_SEED
    try:
        return int(raw)
    except (TypeError, ValueError):
        raise ValueError("GUL_STREAM_SEED must be an integer")


def audience_url(host, port, advertise=None):
    """Build the printed URL, rejecting a wildcard bind without an advertised host."""
    if not isinstance(host, str) or not host.strip():
        raise ValueError("bind host is required")
    host = host.strip()
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise ValueError("invalid audience port: %r (expected 1-65535)" % (port,))
    if advertise is not None:
        if not isinstance(advertise, str) or not advertise.strip():
            raise ValueError("advertise host must be a non-empty string")
        advertise = advertise.strip()
        if advertise in WILDCARD_HOSTS:
            raise ValueError("advertise host must be dialable")
    if host in WILDCARD_HOSTS and not advertise:
        raise ValueError("--advertise is required when --bind is a wildcard address")
    shown = advertise or host
    return "http://%s:%d/" % (shown, port)


def _short_error(exc):
    message = str(exc) or exc.__class__.__name__
    if len(message) > 200:
        message = message[:197] + "..."
    return message


class UrllibMockClient:
    """Small loopback client for the mock's stream and audience-override routes."""

    def __init__(self, base_url=DEFAULT_MOCK_URL, timeout=MOCK_TIMEOUT):
        self.base_url = str(base_url).rstrip("/")
        self.timeout = float(timeout)

    def _request(self, method, path, payload=None):
        data = None
        headers = {}
        if payload is not None:
            data = json.dumps(payload).encode("utf-8")
            headers["Content-Type"] = "application/json"
        request = urllib.request.Request(
            self.base_url + path, data=data, method=method, headers=headers)
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                raw = response.read()
        except urllib.error.HTTPError as exc:
            detail = None
            try:
                raw_error = exc.read(8192)
                if raw_error:
                    try:
                        parsed = json.loads(raw_error.decode("utf-8"))
                    except Exception:
                        parsed = None
                    if (isinstance(parsed, dict)
                            and isinstance(parsed.get("error"), str)):
                        detail = parsed["error"]
            except Exception:
                detail = None
            finally:
                exc.close()
            message = "mock %s %s returned HTTP %d" % (method, path, exc.code)
            if detail:
                message = "%s: %s" % (message, detail)
            raise MockError(message)
        except Exception as exc:
            raise MockError("mock %s %s failed: %s"
                            % (method, path, _short_error(exc)))
        try:
            value = json.loads(raw.decode("utf-8") or "{}")
        except Exception:
            raise MockError("mock %s %s returned invalid JSON" % (method, path))
        if not isinstance(value, dict):
            raise MockError("mock %s %s returned a non-object JSON value"
                            % (method, path))
        return value

    def get(self, path):
        return self._request("GET", path)

    def post(self, path, payload):
        return self._request("POST", path, payload)


def _slot_identity(slot):
    if not isinstance(slot, dict):
        return None
    return tuple(slot.get(key) for key in
                 ("mod", "slot", "started_at", "ends_at", "duration"))


def _override_slot(active, now, pack=None):
    mod = active["mod"]
    if pack is not None and pack.explicit:
        slot = pack.group(mod)
        duration = pack.duration(mod)
    else:
        slot = stream_engine.BINGO_GROUP[mod]
        duration = stream_engine.CATALOGUE[mod][0]
    return {
        "mod": mod,
        "slot": slot,
        "started_at": active["started_at"],
        "ends_at": active["ends_at"],
        "remaining": max(0, int(active["ends_at"] - now)),
        "duration": duration,
    }


class AudienceService:
    """Builds audience state, owns votes and synchronises overrides with the mock."""

    def __init__(self, channel=None, mock_url=DEFAULT_MOCK_URL, seed=None,
                 window=None, audience=None, options=DEFAULT_OPTIONS,
                 session=None, clock=time.time, mock_client=None,
                 mod_pack=None):
        requested = mod_pack
        if requested is None:
            requested = mod_packs.env_mod_pack(os.environ)
        pack = mod_packs.load_pack(requested) if requested is not None else None
        if session is not None:
            if channel is None:
                channel = session.channel
            if not isinstance(channel, str) or not channel.strip():
                raise ValueError("channel is required")
            if session.channel != channel:
                raise ValueError("channel must match the prepared session channel")
            session_pack = getattr(session, "pack", None)
            if requested is not None:
                if (session_pack is None
                        or session_pack.pack_hash != pack.pack_hash
                        or bool(session_pack.explicit) != bool(pack.explicit)):
                    raise ValueError(
                        "prepared session pack does not match the active mod pack")
                self.pack = pack
            elif session_pack is not None:
                self.pack = session_pack
            else:
                self.pack = mod_packs.STOCK_PACK
            self.session = session
        else:
            if channel is None:
                channel = env_channel()
            if not isinstance(channel, str) or not channel.strip():
                raise ValueError("channel is required")
            self.pack = pack if requested is not None else mod_packs.STOCK_PACK
            if seed is None:
                seed = env_seed()
            if window is None:
                window = env_window(os.environ, default=None)
            if window is None:
                window = self.pack.poll_window_seconds
            if audience is None:
                audience = env_audience()
            self.session = stream_engine.AudienceSession(
                channel, seed=seed, window=window, audience=audience,
                options=options, pack=self.pack)
        self.channel = channel
        self.mock_url = mock_url
        self.clock = clock
        self.mock_client = mock_client or UrllibMockClient(mock_url,
                                                           timeout=MOCK_TIMEOUT)
        self._lock = threading.RLock()
        self._maybe_active = False

    def _clear_mock_locked(self):
        try:
            reply = self.mock_client.post("/audience/override/clear",
                                          {"channel": self.channel})
            if not isinstance(reply, dict) or reply.get("ok") is not True:
                raise MockError("mock clear reply was not ok")
            if "cleared" in reply and not isinstance(reply["cleared"], bool):
                raise MockError("mock clear reply had invalid cleared flag")
            self._maybe_active = False
            return None
        except Exception as exc:
            return _short_error(exc)

    def clear_mock(self):
        with self._lock:
            return self._clear_mock_locked()

    def _sync_mock_locked(self, active):
        if active is not None:
            payload = {
                "channel": self.channel,
                "mod": active["mod"],
                "poll_id": active.get("poll_id", ""),
                "started_at": active["started_at"],
                "ends_at": active["ends_at"],
                "pack_hash": self.pack.pack_hash,
            }
            try:
                reply = self.mock_client.post("/audience/override", payload)
                if not isinstance(reply, dict) or reply.get("ok") is not True:
                    raise MockError("mock override reply was not ok")
                self._maybe_active = True
                return None
            except Exception as exc:
                return _short_error(exc)
        return self._clear_mock_locked()

    def _snapshot_locked(self, now, voter):
        session_state = self.session.state(now, voter)
        active = session_state["override"]
        sync_error = self._sync_mock_locked(active)

        current = None
        mods = None
        read_error = None
        safe_channel = urllib.parse.quote(self.channel, safe="")
        try:
            current_reply = self.mock_client.get(
                "/channels/%s/mods/current" % safe_channel)
            if not isinstance(current_reply, dict) or "mod" not in current_reply:
                raise MockError("mock mods/current reply was malformed")
            mods_reply = self.mock_client.get(
                "/channels/%s/mods" % safe_channel)
            if (not isinstance(mods_reply, dict)
                    or not isinstance(mods_reply.get("slots"), list)
                    or "source" not in mods_reply):
                raise MockError("mock mods reply was malformed")
        except Exception as exc:
            current_reply = None
            mods_reply = None
            read_error = _short_error(exc)
        reachable = read_error is None
        error = sync_error or read_error

        if reachable:
            current = current_reply["mod"]
            slots = mods_reply["slots"]
            source = mods_reply.get("source")
            if current is not None:
                key = _slot_identity(current)
                remaining = [slot for slot in slots
                             if key is None or _slot_identity(slot) != key]
                remaining.sort(key=lambda slot: (slot.get("ends_at", 0),
                                                 slot.get("slot", 0)))
                queue = [current] + remaining
                upcoming = list(remaining)
            else:
                queue = sorted(slots, key=lambda slot: (slot.get("ends_at", 0),
                                                        slot.get("slot", 0)))
                upcoming = list(queue)
        else:
            source = None
            if active is not None:
                current = _override_slot(active, now, self.pack)
                queue = [current]
                upcoming = []
            else:
                queue = []
                upcoming = []

        override = None
        if active is not None:
            override = dict(active)
            override["remaining"] = round(
                max(0.0, active["ends_at"] - now), 3)

        base_url = getattr(self.mock_client, "base_url", None) or self.mock_url
        return {
            "channel": self.channel,
            "now": now,
            "mock": {
                "base_url": base_url,
                "reachable": reachable,
                "error": error,
            },
            "source": source,
            "current": current,
            "queue": queue,
            "next": upcoming,
            "poll": session_state["poll"],
            "override": override,
            "viewer": {
                "voted_for": session_state["voted_for"],
                "can_vote": bool(session_state["poll"]["poll_id"]
                                 and now < session_state["poll"]["closes_at"]),
            },
            "pack": self.pack.describe(),
        }

    def state(self, voter=None):
        with self._lock:
            now = self.clock()
            return self._snapshot_locked(now, voter)

    def vote(self, option, voter, poll_id=None):
        with self._lock:
            now = self.clock()
            result = self.session.submit(option, now, voter, poll_id)
            state = self._snapshot_locked(now, voter)
            return result, state


def _esc(value):
    return html.escape(str(value), quote=True)


def _seconds(value):
    if isinstance(value, float):
        return ("%.3f" % value).rstrip("0").rstrip(".")
    return str(value)


def render_page(state):
    """Render the audience page from the same state dict `/api/state` serves."""
    current = state.get("current")
    if current is not None:
        current_block = (
            '<p class="current"><strong>%s</strong> (slot %s)</p>'
            '<p>Source: %s &middot; Remaining: %s s of %s s</p>'
            % (_esc(current.get("mod")), _esc(current.get("slot")),
               _esc(state.get("source")), _esc(current.get("remaining")),
               _esc(current.get("duration"))))
    else:
        current_block = "<p>No current mod</p>"

    upcoming = state.get("next") or []
    if upcoming:
        items = "".join(
            '<li><strong>%s</strong> (slot %s) &middot; Remaining: %s s of %s s</li>'
            % (_esc(entry.get("mod")), _esc(entry.get("slot")),
               _esc(entry.get("remaining")), _esc(entry.get("duration")))
            for entry in upcoming)
        next_block = "<ul>%s</ul>" % items
    else:
        next_block = "<p>No upcoming mods</p>"

    poll = state.get("poll") or {}
    votes = poll.get("votes") or {}
    options = poll.get("options") or []
    rows = []
    for option in options:
        rows.append(
            '<li><span class="mod">%s</span> '
            '<span class="tally">%s vote(s)</span> '
            '<button type="submit" name="option" value="%s">Vote</button></li>'
            % (_esc(option), _esc(votes.get(option, 0)), _esc(option)))
    voted_for = state.get("viewer", {}).get("voted_for")
    your_vote = _esc(voted_for) if voted_for is not None else "Not voted yet"
    poll_remaining = poll.get("remaining", 0)
    error = state.get("mock", {}).get("error")
    if not state.get("mock", {}).get("reachable", False) or error:
        note = ('<p class="error">Mock error: %s</p>'
                % _esc(error or "mock service unavailable"))
    else:
        note = ""
    pack_info = state.get("pack") or {}
    if pack_info.get("id"):
        pack_line = ('<p>Rules pack: %s (%s...)</p>'
                     % (_esc(pack_info.get("id")),
                        _esc(str(pack_info.get("hash", ""))[:12])))
    else:
        pack_line = ""
    page = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="refresh" content="1">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Restreamed audience</title>
<style>
body {{ font-family: system-ui, sans-serif; max-width: 42rem; margin: 2rem auto;
       padding: 0 1rem; line-height: 1.45; color: #222; }}
h1 {{ font-size: 1.5rem; }}
h2 {{ font-size: 1.15rem; margin-top: 1.5rem; }}
ul {{ padding-left: 1.25rem; }}
li {{ margin: .35rem 0; }}
button {{ margin-left: .5rem; }}
.current {{ font-size: 1.2rem; }}
.tally {{ color: #555; }}
.error {{ border: 1px solid #b00020; background: #fff3f3; padding: .5rem; }}
</style>
</head>
<body>
<h1>Restreamed audience &mdash; channel {channel}</h1>
{pack_line}
{note}
<h2>Current mod</h2>
{current_block}
<h2>Next</h2>
{next_block}
<h2>Vote for the next mod</h2>
<p>Remaining: {poll_remaining} s</p>
<p>Poll: {poll_id}</p>
<form method="post" action="/vote">
<input type="hidden" name="poll_id" value="{poll_id}">
<ul>
{rows}
</ul>
</form>
<p>Your vote: {your_vote}</p>
<p>Rules: one vote per viewer per poll; you can change your vote while the poll is open.</p>
</body>
</html>
""".format(
        channel=_esc(state.get("channel", "")), pack_line=pack_line, note=note,
        current_block=current_block, next_block=next_block,
        poll_remaining=_esc(_seconds(poll_remaining)),
        poll_id=_esc(poll.get("poll_id", "")), rows="\n".join(rows),
        your_vote=your_vote)
    return page


def _render_error(message):
    return ("<!doctype html><html><head><meta charset=\"utf-8\">"
            "<title>Vote error</title></head><body><p class=\"error\">%s</p>"
            "<p><a href=\"/\">Back to the audience page</a></p></body></html>"
            % _esc(message))


def make_handler(service):
    class Handler(BaseHTTPRequestHandler):
        server_version = "audience/1"
        protocol_version = "HTTP/1.0"
        timeout = 10

        def log_message(self, *args):
            pass

        def _cookie_voter(self):
            for part in (self.headers.get("Cookie") or "").split(";"):
                key, sep, value = part.strip().partition("=")
                if sep and key == COOKIE_NAME and COOKIE_VALUE.match(value):
                    return value
            return None

        def _reply(self, status, body, ctype, headers=None):
            if isinstance(body, str):
                body = body.encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            if getattr(self, "_new_voter", None):
                self.send_header(
                    "Set-Cookie",
                    "%s=%s; Path=/; HttpOnly; SameSite=Lax"
                    % (COOKIE_NAME, self._new_voter))
            for key, value in (headers or {}).items():
                self.send_header(key, value)
            self.end_headers()
            if body:
                try:
                    self.wfile.write(body)
                except (BrokenPipeError, ConnectionResetError):
                    pass

        def _json(self, status, payload, headers=None):
            body = json.dumps(payload).encode("utf-8")
            self._reply(status, body, "application/json; charset=utf-8",
                        headers=headers)

        def _method_not_allowed(self, allow, path):
            if path.startswith("/api/"):
                self._json(405, {"error": "method not allowed"},
                           headers={"Allow": allow})
            else:
                self._reply(405, "Method not allowed\n",
                            "text/html; charset=utf-8",
                            headers={"Allow": allow})

        def _read_body(self):
            raw_length = self.headers.get("Content-Length")
            if raw_length is None:
                length = 0
            else:
                try:
                    length = int(raw_length)
                except (TypeError, ValueError):
                    raise BadRequest("invalid Content-Length")
                if length < 0:
                    raise BadRequest("invalid Content-Length")
            if length > BODY_LIMIT:
                raise BodyTooLarge()
            try:
                data = self.rfile.read(length) if length else b""
            except Exception:
                raise BadRequest("incomplete request body")
            if len(data) != length:
                raise BadRequest("incomplete request body")
            return data

        def _dispatch(self, method):
            self._new_voter = None
            voter = self._cookie_voter()
            if voter is None:
                voter = secrets.token_hex(16)
                self._new_voter = voter
            path = urllib.parse.urlsplit(self.path).path
            try:
                if path == "/":
                    if method != "GET":
                        return self._method_not_allowed("GET", path)
                    page = render_page(service.state(voter)).encode("utf-8")
                    self._reply(200, page, "text/html; charset=utf-8")
                    return
                if path == "/api/state":
                    if method != "GET":
                        return self._method_not_allowed("GET", path)
                    self._json(200, service.state(voter))
                    return
                if path == "/api/vote":
                    if method != "POST":
                        return self._method_not_allowed("POST", path)
                    self._api_vote(voter)
                    return
                if path == "/vote":
                    if method != "POST":
                        return self._method_not_allowed("POST", path)
                    self._form_vote(voter)
                    return
                if path.startswith("/api/"):
                    self._json(404, {"error": "not found"})
                else:
                    self._reply(404, "Not found\n", "text/html; charset=utf-8")
            except Exception:
                if path.startswith("/api/"):
                    self._json(500, {"error": "internal error"})
                else:
                    self._reply(500, "Internal error\n",
                                "text/html; charset=utf-8")

        def _api_vote(self, voter):
            try:
                raw = self._read_body()
            except BodyTooLarge:
                self._json(413, {"error": "body too large"})
                return
            except BadRequest as exc:
                self._json(400, {"ok": False, "error": str(exc)})
                return
            try:
                payload = json.loads(raw.decode("utf-8") or "")
            except Exception:
                self._json(400, {"ok": False, "error": "invalid JSON body"})
                return
            if not isinstance(payload, dict):
                self._json(400, {"ok": False, "error": "request body must be a JSON object"})
                return
            option = payload.get("option")
            if not isinstance(option, str):
                self._json(400, {"ok": False, "error": "option is required"})
                return
            poll_id = payload.get("poll_id")
            if poll_id is not None and not isinstance(poll_id, str):
                self._json(400, {"ok": False, "error": "poll_id must be a string"})
                return
            result, state = service.vote(option, voter, poll_id)
            if not result.get("accepted"):
                error = result.get("error", "vote rejected")
                status = 409 if error == "poll changed" else 400
                self._json(status, {"ok": False, "error": error})
                return
            self._json(200, {
                "ok": True,
                "changed": bool(result.get("changed")),
                "poll_id": result["poll_id"],
                "voted_for": state["viewer"]["voted_for"],
                "state": state,
            })

        def _form_vote(self, voter):
            try:
                raw = self._read_body()
            except BodyTooLarge:
                self._json(413, {"error": "body too large"})
                return
            except BadRequest as exc:
                self._reply(400, _render_error(str(exc)),
                            "text/html; charset=utf-8")
                return
            content_type = (self.headers.get("Content-Type") or "").split(";")[0]
            content_type = content_type.strip().lower()
            option = None
            poll_id = None
            if content_type == "application/json":
                try:
                    payload = json.loads(raw.decode("utf-8") or "")
                except Exception:
                    self._reply(400, _render_error("invalid JSON body"),
                                "text/html; charset=utf-8")
                    return
                if not isinstance(payload, dict):
                    self._reply(400, _render_error("request body must be a JSON object"),
                                "text/html; charset=utf-8")
                    return
                option = payload.get("option")
                poll_id = payload.get("poll_id")
                if not isinstance(option, str):
                    self._reply(400, _render_error("option is required"),
                                "text/html; charset=utf-8")
                    return
                if poll_id is not None and not isinstance(poll_id, str):
                    self._reply(400, _render_error("poll_id must be a string"),
                                "text/html; charset=utf-8")
                    return
            else:
                try:
                    form = urllib.parse.parse_qs(raw.decode("utf-8"),
                                                 keep_blank_values=True)
                except Exception:
                    self._reply(400, _render_error("invalid form body"),
                                "text/html; charset=utf-8")
                    return
                option = form.get("option", [None])[0]
                poll_raw = form.get("poll_id", [None])[0]
                poll_id = poll_raw if poll_raw not in (None, "") else None
                if option is None:
                    self._reply(400, _render_error("option is required"),
                                "text/html; charset=utf-8")
                    return
            result, _state = service.vote(option, voter, poll_id)
            if not result.get("accepted"):
                self._reply(400, _render_error(result.get("error", "vote rejected")),
                            "text/html; charset=utf-8")
                return
            self._reply(303, b"", "text/html; charset=utf-8",
                        headers={"Location": "/"})

        def do_GET(self):
            self._dispatch("GET")

        def do_POST(self):
            self._dispatch("POST")

        def do_PUT(self):
            self._dispatch("PUT")

        def do_DELETE(self):
            self._dispatch("DELETE")

        def do_PATCH(self):
            self._dispatch("PATCH")

        def do_HEAD(self):
            self._dispatch("HEAD")

    return Handler


class AudienceHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = False
    request_queue_size = 64


def make_server(host, port, service):
    return AudienceHTTPServer((host, port), make_handler(service))


class AudienceServer:
    """The HTTP server wrapper used by the CLI and the launcher."""

    def __init__(self, host=DEFAULT_BIND, port=DEFAULT_PORT, advertise=None,
                 mock_url=DEFAULT_MOCK_URL, channel=None, window=None,
                 audience=None, seed=None, options=DEFAULT_OPTIONS,
                 session=None, clock=time.time, mock_client=None, service=None,
                 mod_pack=None):
        if not isinstance(host, str) or not host.strip():
            raise ValueError("bind host is required")
        host = host.strip()
        if isinstance(port, bool) or not isinstance(port, int) or not 0 <= port <= 65535:
            raise ValueError("invalid audience port: %r (expected 0-65535)" % (port,))
        # Validate the advertised/wildcard invariant even before an ephemeral port is bound.
        audience_url(host, port if port else 1, advertise)
        if service is not None:
            self.service = service
        else:
            self.service = AudienceService(
                channel, mock_url=mock_url, seed=seed, window=window,
                audience=audience, options=options, session=session,
                clock=clock, mock_client=mock_client, mod_pack=mod_pack)
        self.host = host
        self._requested_port = port
        self.advertise = advertise
        self._url = None
        self._httpd = None
        self._http_thread = None
        self._running = False

    @property
    def port(self):
        if self._httpd is None:
            return self._requested_port
        return self._httpd.server_address[1]

    @property
    def url(self):
        if self._url is None:
            raise AudienceError("audience server is not running")
        return self._url

    def start(self):
        if self._httpd is not None or self._running:
            raise AudienceError("audience server is already running")
        try:
            httpd = make_server(self.host, self._requested_port, self.service)
        except OSError as exc:
            raise AudienceError("cannot bind audience server on %s:%d: %s"
                                % (self.host, self._requested_port, exc)) from exc
        actual_port = httpd.server_address[1]
        try:
            self._url = audience_url(self.host, actual_port, self.advertise)
        except Exception:
            httpd.server_close()
            raise
        self.service.clear_mock()  # best-effort stale override clear after bind
        thread = threading.Thread(
            target=httpd.serve_forever, kwargs={"poll_interval": 0.05},
            daemon=True, name="audience-http")
        self._httpd = httpd
        self._http_thread = thread
        try:
            thread.start()
        except Exception:
            self._httpd = None
            self._http_thread = None
            httpd.server_close()
            raise
        self._running = True
        return self

    def stop(self):
        was_running = self._running
        self._running = False
        httpd, self._httpd = self._httpd, None
        thread, self._http_thread = self._http_thread, None
        if httpd is not None:
            try:
                httpd.shutdown()
            finally:
                httpd.server_close()
        if thread is not None and thread is not threading.current_thread():
            thread.join(2.0)
        if was_running:
            self.service.clear_mock()  # final bounded clear after handlers join


def build_parser(env=None):
    parser = argparse.ArgumentParser(
        prog="audience.py",
        description="Serve the local audience vote page and JSON API.",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter)
    parser.add_argument("--bind", default=DEFAULT_BIND,
                        help="interface to listen on (use 0.0.0.0 for LAN)")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT,
                        help="TCP port to listen on (0 picks an ephemeral port)")
    parser.add_argument("--advertise", default=None,
                        help="host name to print in the URL (required with a wildcard bind)")
    parser.add_argument("--mock", default=DEFAULT_MOCK_URL,
                        help="mock service base URL")
    parser.add_argument("--channel", default=env_channel(env),
                        help="stream channel id to drive")
    parser.add_argument("--window", type=float,
                        default=env_window(env, default=None),
                        help="poll window in seconds (default: GUL_STREAM_WINDOW, "
                             "else the active pack's window)")
    parser.add_argument("--audience", type=int, default=env_audience(env),
                        help="number of simulated audience voters")
    parser.add_argument("--seed", type=int, default=env_seed(env),
                        help="seed for the poll options and simulated audience")
    parser.add_argument("--options", type=int, default=DEFAULT_OPTIONS,
                        help="number of poll options")
    parser.add_argument("--mod-pack", default=mod_packs.env_mod_pack(env),
                        help="JSON mod rules pack for poll options, window and "
                             "overrides (default: GUL_MOD_PACK or the stock rules)")
    return parser


def main(argv=None, env=None):
    try:
        parser = build_parser(env=env)
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return int(exc.code or 0)
    except ValueError as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 1
    try:
        if not 0 <= args.port <= 65535:
            raise ValueError("invalid audience port: %r (expected 0-65535)"
                             % (args.port,))
        audience_url(args.bind, args.port if args.port else 1,
                     args.advertise)
        server = AudienceServer(
            host=args.bind, port=args.port, advertise=args.advertise,
            mock_url=args.mock, channel=args.channel, window=args.window,
            audience=args.audience, seed=args.seed, options=args.options,
            mod_pack=args.mod_pack)
        server.start()
    except mod_packs.PackError as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 1
    except (AudienceError, ValueError, OSError) as exc:
        print("error: cannot start audience server: %s" % exc,
              file=sys.stderr)
        return 1
    print("audience: %s" % server.url, flush=True)
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        pass
    finally:
        try:
            server.stop()
        except Exception as exc:
            print("warning: audience cleanup failed: %s" % exc,
                  file=sys.stderr, flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
