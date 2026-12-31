#!/usr/bin/env python3
"""Room coordination service and UDP relay for internet matches.

One standard-library process serves an HTTP room API and a per-room UDP relay
so a host launcher registers a match and a joiner reaches it without port
forwarding. The host side runs a bridge (``RoomBridge``/``HostRoom``) between
its local game at UDP 7777 and the relay; the joiner's launcher points the
existing join plan at the relay endpoint.

HTTP API:

    GET    /                         service health and room count
    GET    /rooms                    server browser listing (bounded, token-free)
    POST   /rooms                    create a room (game endpoint, ttl)
    GET    /rooms/<CODE>             lookup (never returns the host token)
    POST   /rooms/<CODE>/heartbeat   refresh the TTL (X-Room-Token)
    DELETE /rooms/<CODE>             close the room (X-Room-Token)
    POST   /rooms/<CODE>/queue       admit or queue a joiner (optional player)
    GET    /rooms/<CODE>/queue/<T>   ticket state (admitted or queued)
    DELETE /rooms/<CODE>/queue/<T>   leave the queue or release a reservation
    POST   /rooms/<CODE>/kick        kick a joined UDP peer (X-Room-Token)
    POST   /rooms/<CODE>/ban         ban a UDP peer or IPv4 address/CIDR (X-Room-Token)
    DELETE /rooms/<CODE>/ban/<PEER>  lift a ban target (X-Room-Token)
    GET    /rooms/<CODE>/moderation  token-free moderation state (X-Room-Token)

Ban targets are canonical IPv4 ``ip:port``, IPv4 address, or IPv4 CIDR
``a.b.c.d/8..32`` (network address required, host bits rejected); the
canonical target string is stored and returned in the ``peer`` field.

The relay forwards datagrams between a room's registered host endpoint and its
joiners. In bridge mode (after the host's ``RRS1 H`` control packet) the relay
buffers joiner datagrams until the host bridge registers a per-joiner flow with
``RRS1 F``; host replies on that flow are unicast back to exactly one joiner.
Payload bytes and datagram boundaries are preserved, except that a datagram
whose first five bytes are the ASCII prefix ``RRS1 `` is treated as control and
never forwarded.

Rate limiting:

    The HTTP API and each room's UDP relay socket use bounded per-source
    token-bucket limiters, on by default and configurable with ``--http-rate``,
    ``--http-burst``, ``--udp-rate``, ``--udp-burst`` and ``--rate-table-cap``.
    Over-limit HTTP requests receive HTTP 429 with
    ``{"error": "rate limit exceeded"}`` and an integer ``Retry-After`` header
    before route, body or token handling; excess UDP datagrams are dropped
    before join and forwarding. HTTP buckets key on the socket peer IP unless
    trusted reverse proxies are configured with ``RoomService(trusted_proxies)``
    or ``--trusted-proxy IP_OR_CIDR``; only requests whose socket peer is
    trusted read ``X-Forwarded-For`` (right-to-left chain, skipping trusted
    proxies), while ``Forwarded`` and ``X-Real-IP`` are always ignored and
    malformed forwarding headers fall back to the peer. IPv6 HTTP client keys
    normalize to their canonical ``/64`` network prefix (IPv4-mapped addresses
    are not unwrapped and map to ``::/64``); IPv4 keys stay exact. An optional
    service-wide HTTP token bucket (``RoomService(http_global_rate=...,
    http_global_burst=...)`` or ``--http-global-rate``/``--http-global-burst``)
    is disabled by default and checked atomically with the per-client bucket
    (``Retry-After`` is the maximum of denying buckets' ceilings). UDP keying
    is unchanged.

TLS:

    The HTTP API can be served over HTTPS only with
    ``RoomService(tls_cert=..., tls_key=...)`` or
    ``serve --tls-cert CERT.pem --tls-key KEY.pem`` (TLS 1.2 or newer, plain
    HTTP rejected on that port); the UDP relay stays plaintext. Clients verify
    certificates and hostnames against system trust by default and accept an
    optional ``ca_file`` (bridge ``--service-ca``) for a private/self-signed CA.

Stdlib only, Python 3.9 or newer. Importing the module does no work. Run:

    python3 tools/rooms_relay.py serve
    python3 tools/rooms_relay.py bridge --service http://HOST:8098
"""
import argparse
import collections
import hmac
import http.client
import ipaddress
import json
import math
import secrets
import select
import socket
import ssl
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PREFIX = b"RRS1 "
CODE_ALPHABET = "23456789ABCDEFGHJKMNPQRSTUVWXYZ"
CODE_LEN = 6
TOKEN_BYTES = 16
DEFAULT_HTTP_BIND = "0.0.0.0"
DEFAULT_HTTP_PORT = 8098
DEFAULT_UDP_BIND = "0.0.0.0"
DEFAULT_UDP_PORT = 7788
DEFAULT_UDP_SPAN = 32
DEFAULT_TTL = 60.0
MIN_TTL = 0.5
MAX_TTL = 3600.0
MAX_PLAYERS = 16
DEFAULT_MAX_JOINERS = 16
DEFAULT_MAX_ROOMS = 64
DEFAULT_MATCH_PORT_MIN = 7900
DEFAULT_MATCH_PORT_MAX = 7999
MAX_MATCH_PORT_SPAN = 1024
DEFAULT_CONTROL = 5.0
DEFAULT_GAME_PORT = 7777
DEFAULT_LOCAL = "127.0.0.1:7777"
PENDING_LIMIT = 8
FLOW_IDLE = 120.0
LOOP_INTERVAL = 0.25
BODY_LIMIT = 4096
ERROR_BODY_LIMIT = 4096
ERROR_TEXT_LIMIT = 300
TLS_HANDSHAKE_TIMEOUT = 5.0
DEFAULT_MAX_QUEUE = 16
QUEUE_TICKET_TTL = 60.0
TICKET_BYTES = 16
MAX_GAME_HOST = 255
RETIRED_LIMIT = 128
MAX_BANS_PER_ROOM = 64
DEFAULT_BAN_TTL = 300.0
MIN_BAN_TTL = 1.0
MAX_BAN_TTL = 3600.0
MAX_MOD_REASON = 200
MAX_BAN_TARGET_LEN = 21
MIN_CIDR_PREFIX = 8
MAX_CIDR_PREFIX = 32
BAN_TARGET_ERROR = "peer must be an IPv4 address, address:port or IPv4 CIDR"
CIDR_PREFIX_ERROR = "CIDR prefix must be between 8 and 32"
CIDR_HOST_BITS_ERROR = "CIDR address has host bits set"
DEFAULT_HTTP_RATE = 100.0
DEFAULT_HTTP_BURST = 256.0
DEFAULT_UDP_RATE = 500.0
DEFAULT_UDP_BURST = 500.0
DEFAULT_RATE_TABLE_CAP = 1024
MIN_RATE = 0.01
MAX_RATE = 100000.0
MIN_BURST = 1.0
MAX_BURST = 1000000.0
MAX_RATE_TABLE_CAP = 65536
MAX_TRUSTED_PROXIES = 64
MAX_TRUSTED_PROXY_LEN = 64
MAX_FORWARDED_HEADER_LEN = 1024
MAX_FORWARDED_ENTRIES = 64
MAX_CLIENT_IP_LEN = 45
TRUSTED_PROXY_ERROR = "trusted proxy must be an IPv4 or IPv6 address or CIDR network"
TRUSTED_PROXY_HOST_BITS_ERROR = "trusted proxy CIDR has host bits set"
TRUSTED_PROXIES_TYPE_ERROR = ("trusted_proxies must be an iterable of IP "
                              "addresses or CIDR networks")
TRUSTED_PROXIES_LIMIT_ERROR = ("trusted_proxies must contain at most %d entries"
                               % MAX_TRUSTED_PROXIES)
GLOBAL_BUDGET_PARTIAL_ERROR = (
    "http_global_rate and http_global_burst must both be set or both be omitted")
HTTP_GLOBAL_KEY = "global"


class RelayError(Exception):
    """A room service failure with a user-facing message."""

    status = 400


class UnknownRoom(RelayError):
    status = 404


class BadToken(RelayError):
    status = 403


class ServiceFull(RelayError):
    status = 503


class BodyTooLarge(RelayError):
    status = 413


class PortInUse(RelayError):
    status = 409


class QueueFull(RelayError):
    status = 503

    def __init__(self, message="room queue is full"):
        RelayError.__init__(self, message)


class UnknownTicket(RelayError):
    status = 404

    def __init__(self, message="unknown ticket"):
        RelayError.__init__(self, message)


class UnknownPeer(RelayError):
    status = 404


class BanTableFull(RelayError):
    status = 503

    def __init__(self, message="ban list is full"):
        RelayError.__init__(self, message)


def normalize_code(value):
    if not isinstance(value, str):
        raise RelayError("room code is required")
    text = value.strip().upper().replace(" ", "").replace("-", "")
    if len(text) != CODE_LEN or any(ch not in CODE_ALPHABET for ch in text):
        raise RelayError("room code must be %d characters from %s"
                         % (CODE_LEN, CODE_ALPHABET))
    return text


def validate_queue_player(player):
    if player is None:
        return None
    allowed = ("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
               "0123456789_.-")
    if (not isinstance(player, str) or not 1 <= len(player) <= 64
            or any(ch not in allowed for ch in player)):
        raise RelayError("player must match ^[A-Za-z0-9_.-]{1,64}$")
    return player


def validate_queue_ticket(ticket):
    if (not isinstance(ticket, str)
            or len(ticket) != TICKET_BYTES * 2
            or any(ch not in "0123456789abcdef" for ch in ticket)):
        raise RelayError("ticket must be %d lowercase hex characters"
                         % (TICKET_BYTES * 2))
    return ticket


def _validate_room_token(token):
    if (not isinstance(token, str) or len(token) != TOKEN_BYTES * 2
            or any(ch not in "0123456789abcdef" for ch in token)):
        raise RelayError("room token must be 32 lowercase hex characters")
    return token


def _clean_field(value):
    return (isinstance(value, str) and value != "" and value.isascii()
            and not any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127
                        for ch in value))


def _default_code_factory():
    return "".join(secrets.choice(CODE_ALPHABET) for _ in range(CODE_LEN))


def validate_game_host(value):
    if not isinstance(value, str):
        raise RelayError("game host must be a string")
    host = value.strip()
    if not host or len(host) > MAX_GAME_HOST:
        raise RelayError("game host must be 1-%d characters" % MAX_GAME_HOST)
    if any(ch.isspace() for ch in host):
        raise RelayError("game host must not contain whitespace")
    return host


def validate_game_port(value, label="game port"):
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 65535:
        raise RelayError("invalid %s: %r (expected 1-65535)" % (label, value))
    return value


def validate_ttl(value):
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise RelayError("ttl must be a number of seconds")
    ttl = float(value)
    if not MIN_TTL <= ttl <= MAX_TTL:
        raise RelayError("ttl must be between %.1f and %.0f seconds"
                         % (MIN_TTL, MAX_TTL))
    return ttl


def validate_max_joiners(value, label="max_joiners", ceiling=MAX_PLAYERS):
    if (isinstance(value, bool) or not isinstance(value, int)
            or not 1 <= value <= ceiling):
        raise RelayError("%s must be an integer between 1 and %d"
                         % (label, ceiling))
    return value


def validate_match_port_range(min_port, max_port):
    for label, value in (("match port min", min_port),
                         ("match port max", max_port)):
        if (isinstance(value, bool) or not isinstance(value, int)
                or not 1 <= value <= 65535):
            raise RelayError("invalid %s: %r (expected 1-65535)"
                             % (label, value))
    if min_port > max_port:
        raise RelayError("match port range is empty: %d-%d"
                         % (min_port, max_port))
    if max_port - min_port + 1 > MAX_MATCH_PORT_SPAN:
        raise RelayError("match port range must span at most %d ports"
                         % MAX_MATCH_PORT_SPAN)
    return min_port, max_port


def validate_peer_address(value, label="peer"):
    error = "peer must be an IPv4 address and port like 127.0.0.1:7777"
    if not isinstance(value, str):
        raise RelayError(error)
    if not value or len(value) > 21 or not value.isascii():
        raise RelayError(error)
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127
           for ch in value):
        raise RelayError(error)
    if value.count(":") != 1:
        raise RelayError(error)
    host, _, port_text = value.partition(":")
    if not host or not port_text:
        raise RelayError(error)
    try:
        address = ipaddress.IPv4Address(host)
    except (ValueError, ipaddress.AddressValueError):
        raise RelayError(error)
    if not port_text.isascii() or not port_text.isdigit():
        raise RelayError(error)
    port = int(port_text)
    if not 1 <= port <= 65535:
        raise RelayError(error)
    return "%s:%d" % (str(address), port)


def _parse_ban_target(value):
    if not isinstance(value, str):
        raise RelayError(BAN_TARGET_ERROR)
    if not value or len(value) > MAX_BAN_TARGET_LEN or not value.isascii():
        raise RelayError(BAN_TARGET_ERROR)
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127
           for ch in value):
        raise RelayError(BAN_TARGET_ERROR)
    if "/" in value:
        if ":" in value or value.count("/") != 1:
            raise RelayError(BAN_TARGET_ERROR)
        host, _, prefix_text = value.partition("/")
        if not host or not prefix_text:
            raise RelayError(BAN_TARGET_ERROR)
        if not prefix_text.isdigit() or str(int(prefix_text)) != prefix_text:
            raise RelayError(BAN_TARGET_ERROR)
        prefix = int(prefix_text)
        if not MIN_CIDR_PREFIX <= prefix <= MAX_CIDR_PREFIX:
            raise RelayError(CIDR_PREFIX_ERROR)
        try:
            address = ipaddress.IPv4Address(host)
        except (ValueError, ipaddress.AddressValueError):
            raise RelayError(BAN_TARGET_ERROR)
        try:
            network = ipaddress.IPv4Network(
                "%s/%d" % (str(address), prefix), strict=True)
        except (ValueError, ipaddress.AddressValueError):
            raise RelayError(CIDR_HOST_BITS_ERROR)
        return str(network), "cidr", {"network": network}
    if ":" in value:
        canonical = validate_peer_address(value)
        host, _, port_text = canonical.partition(":")
        return canonical, "peer", {
            "address": ipaddress.IPv4Address(host),
            "port": int(port_text),
        }
    try:
        address = ipaddress.IPv4Address(value)
    except (ValueError, ipaddress.AddressValueError):
        raise RelayError(BAN_TARGET_ERROR)
    return str(address), "address", {"address": address}


def validate_ban_target(value):
    return _parse_ban_target(value)[0]


def validate_ban_reason(value):
    if not isinstance(value, str):
        raise RelayError("reason must be a string")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
        raise RelayError("reason must not contain control characters")
    text = value.strip()
    if len(text) > MAX_MOD_REASON:
        raise RelayError("reason must be at most %d characters"
                         % MAX_MOD_REASON)
    return text


def validate_ban_ttl(value):
    error = ("ban ttl must be between %.1f and %.0f seconds"
             % (MIN_BAN_TTL, MAX_BAN_TTL))
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise RelayError(error)
    try:
        ttl = float(value)
    except (OverflowError, ValueError, TypeError):
        raise RelayError(error)
    if not MIN_BAN_TTL <= ttl <= MAX_BAN_TTL:
        raise RelayError(error)
    return ttl


def _validate_finite_number(value, error):
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise RelayError(error)
    try:
        number = float(value)
    except (OverflowError, ValueError, TypeError):
        raise RelayError(error)
    if not math.isfinite(number):
        raise RelayError(error)
    return number


def validate_rate(value, label="rate"):
    error = ("%s must be between %.2f and %.0f per second"
             % (label, MIN_RATE, MAX_RATE))
    number = _validate_finite_number(value, error)
    if not MIN_RATE <= number <= MAX_RATE:
        raise RelayError(error)
    return number


def validate_burst(value, label="burst"):
    error = "%s must be between %.0f and %.0f" % (label, MIN_BURST, MAX_BURST)
    number = _validate_finite_number(value, error)
    if not MIN_BURST <= number <= MAX_BURST:
        raise RelayError(error)
    return number


def validate_rate_table_cap(value):
    if (isinstance(value, bool) or not isinstance(value, int)
            or not 1 <= value <= MAX_RATE_TABLE_CAP):
        raise RelayError("rate table cap must be an integer between 1 and %d"
                         % MAX_RATE_TABLE_CAP)
    return value


def validate_http_global_budget(rate, burst):
    if rate is None and burst is None:
        return None, None
    if (rate is None) != (burst is None):
        raise RelayError(GLOBAL_BUDGET_PARTIAL_ERROR)
    return (validate_rate(rate, "http global rate"),
            validate_burst(burst, "http global burst"))


def _parse_ip_text(value):
    if not isinstance(value, str):
        return None
    if not value or len(value) > MAX_CLIENT_IP_LEN or not value.isascii():
        return None
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127
           for ch in value):
        return None
    if any(ch in value for ch in "%/[]"):
        return None
    try:
        return ipaddress.ip_address(value)
    except ValueError:
        return None


def _parse_trusted_proxy(value):
    if not isinstance(value, str):
        raise RelayError(TRUSTED_PROXY_ERROR)
    if (not value or len(value) > MAX_TRUSTED_PROXY_LEN
            or not value.isascii()):
        raise RelayError(TRUSTED_PROXY_ERROR)
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127
           for ch in value):
        raise RelayError(TRUSTED_PROXY_ERROR)
    if any(ch in value for ch in "%[]"):
        raise RelayError(TRUSTED_PROXY_ERROR)
    if "/" in value:
        if value.count("/") != 1:
            raise RelayError(TRUSTED_PROXY_ERROR)
        host, _, prefix_text = value.partition("/")
        if not host or not prefix_text:
            raise RelayError(TRUSTED_PROXY_ERROR)
        if not prefix_text.isdigit() or str(int(prefix_text)) != prefix_text:
            raise RelayError(TRUSTED_PROXY_ERROR)
        try:
            address = ipaddress.ip_address(host)
        except ValueError:
            raise RelayError(TRUSTED_PROXY_ERROR)
        max_prefix = 32 if address.version == 4 else 128
        prefix = int(prefix_text)
        if not 0 <= prefix <= max_prefix:
            raise RelayError(TRUSTED_PROXY_ERROR)
        network_type = (ipaddress.IPv4Network if address.version == 4
                        else ipaddress.IPv6Network)
        try:
            return network_type((address, prefix), strict=True)
        except ValueError:
            raise RelayError(TRUSTED_PROXY_HOST_BITS_ERROR)
    address = _parse_ip_text(value)
    if address is None:
        raise RelayError(TRUSTED_PROXY_ERROR)
    if address.version == 4:
        return ipaddress.IPv4Network((address, 32))
    return ipaddress.IPv6Network((address, 128))


def validate_trusted_proxy(value):
    return str(_parse_trusted_proxy(value))


def validate_trusted_proxies(values):
    if values is None:
        return ()
    if isinstance(values, (str, bytes, bytearray, dict)):
        raise RelayError(TRUSTED_PROXIES_TYPE_ERROR)
    try:
        iterator = iter(values)
    except TypeError:
        raise RelayError(TRUSTED_PROXIES_TYPE_ERROR)
    networks = []
    seen = set()
    count = 0
    for value in iterator:
        count += 1
        if count > MAX_TRUSTED_PROXIES:
            raise RelayError(TRUSTED_PROXIES_LIMIT_ERROR)
        network = _parse_trusted_proxy(value)
        if network not in seen:
            seen.add(network)
            networks.append(network)
    return tuple(networks)


def _ip_is_trusted(address, trusted_proxies):
    return any(address.version == network.version and address in network
               for network in trusted_proxies)


def _parse_forwarded_chain(values):
    if not isinstance(values, (list, tuple)):
        return None
    total = 0
    for value in values:
        if not isinstance(value, str):
            return None
        total += len(value)
    if total + max(0, len(values) - 1) > MAX_FORWARDED_HEADER_LEN:
        return None
    joined = ",".join(values)
    if len(joined) > MAX_FORWARDED_HEADER_LEN or not joined.isascii():
        return None
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in joined):
        return None
    if not joined.strip(" "):
        return None
    pieces = joined.split(",")
    if len(pieces) > MAX_FORWARDED_ENTRIES:
        return None
    chain = []
    for piece in pieces:
        token = piece.strip(" ")
        if not token or len(token) > MAX_CLIENT_IP_LEN:
            return None
        address = _parse_ip_text(token)
        if address is None:
            return None
        chain.append(address)
    return chain


def resolve_client_ip(peer_ip, headers, trusted_proxies):
    if not trusted_proxies:
        return peer_ip
    peer = _parse_ip_text(peer_ip)
    if peer is None:
        return peer_ip
    if not _ip_is_trusted(peer, trusted_proxies):
        return str(peer)
    if headers is None:
        return str(peer)
    values = headers.get_all("X-Forwarded-For")
    if not values:
        return str(peer)
    chain = _parse_forwarded_chain(values)
    if chain is None:
        return str(peer)
    for address in reversed(chain):
        if not _ip_is_trusted(address, trusted_proxies):
            return str(address)
    return str(peer)


def rate_limit_key(client_ip):
    if not isinstance(client_ip, str):
        return client_ip
    address = _parse_ip_text(client_ip)
    if address is None:
        return client_ip
    if address.version == 4:
        return client_ip
    return str(ipaddress.IPv6Network((address, 64), strict=False))


class TokenBucketLimiter:
    """Bounded per-key token bucket with lazy expiry and LRU eviction."""

    def __init__(self, rate, burst, capacity=DEFAULT_RATE_TABLE_CAP,
                 clock=time.monotonic):
        self.rate = validate_rate(rate)
        self.burst = validate_burst(burst)
        self.capacity = validate_rate_table_cap(capacity)
        if not callable(clock):
            raise RelayError("clock must be callable")
        self.clock = clock
        self.idle_ttl = self.burst / self.rate
        self._buckets = collections.OrderedDict()
        self._lock = threading.Lock()

    def _prune_locked(self, now):
        while self._buckets:
            first_key = next(iter(self._buckets))
            _tokens, last = self._buckets[first_key]
            if now - last >= self.idle_ttl:
                del self._buckets[first_key]
            else:
                break

    def _prepare_locked(self, key, now):
        self._prune_locked(now)
        entry = self._buckets.get(key)
        if entry is None:
            return self.burst, now, False
        tokens, last = entry
        elapsed = max(0.0, now - last)
        tokens = min(self.burst, tokens + elapsed * self.rate)
        if now > last:
            last = now
        return tokens, last, True

    def _commit_locked(self, key, tokens, last, existed):
        if tokens >= 1.0:
            if not existed and len(self._buckets) >= self.capacity:
                self._buckets.popitem(last=False)
            self._buckets[key] = (tokens - 1.0, last)
            self._buckets.move_to_end(key)
            return True, 0
        if existed:
            self._buckets[key] = (tokens, last)
            self._buckets.move_to_end(key)
        retry_after = max(1, int(math.ceil((1.0 - tokens) / self.rate)))
        return False, retry_after

    def allow(self, key):
        now = self.clock()
        with self._lock:
            tokens, last, existed = self._prepare_locked(key, now)
            return self._commit_locked(key, tokens, last, existed)

    def allow_pair(self, key, other, other_key):
        if other is self:
            raise ValueError("allow_pair requires distinct limiters")
        now = self.clock()
        other_now = other.clock()
        if id(self) <= id(other):
            first, second = self, other
        else:
            first, second = other, self
        with first._lock:
            with second._lock:
                tokens, last, existed = self._prepare_locked(key, now)
                other_tokens, other_last, other_existed = (
                    other._prepare_locked(other_key, other_now))
                if tokens >= 1.0 and other_tokens >= 1.0:
                    self._commit_locked(key, tokens, last, existed)
                    other._commit_locked(
                        other_key, other_tokens, other_last, other_existed)
                    return True, 0
                retries = []
                if tokens < 1.0:
                    retries.append(max(
                        1, int(math.ceil((1.0 - tokens) / self.rate))))
                if other_tokens < 1.0:
                    retries.append(max(
                        1,
                        int(math.ceil(
                            (1.0 - other_tokens) / other.rate))))
                return False, max(retries)

    def __len__(self):
        with self._lock:
            return len(self._buckets)

    def clear(self):
        with self._lock:
            self._buckets.clear()


def _token_matches(supplied, expected):
    if not isinstance(supplied, str) or not isinstance(expected, str):
        return False
    try:
        supplied_bytes = supplied.encode("ascii")
        expected_bytes = expected.encode("ascii")
    except UnicodeEncodeError:
        return False
    return hmac.compare_digest(supplied_bytes, expected_bytes)


def parse_peer(text):
    """`host:port` to a tuple, or None. IPv4 and bare host names only."""
    if not isinstance(text, str) or ":" not in text:
        return None
    host, _, port = text.strip().rpartition(":")
    if not host or not port.isdigit():
        return None
    try:
        port_number = int(port)
    except ValueError:
        return None
    if not 1 <= port_number <= 65535:
        return None
    return (host, port_number)


def format_peer(addr):
    return "%s:%d" % (addr[0], addr[1])


def _ban_entry_matches(entry, peer_key, source_ip, port):
    kind = entry.get("kind", "peer")
    if kind == "peer":
        return entry["peer"] == peer_key and entry.get("port") == port
    if source_ip is None:
        return False
    if kind == "address":
        return entry.get("address") == source_ip
    if kind == "cidr":
        network = entry.get("network")
        return network is not None and source_ip in network
    return False


class Room:
    def __init__(self, code, token, game_host, game_port, ttl, max_joiners,
                 clock=time.monotonic, now=None, max_queue=DEFAULT_MAX_QUEUE,
                 ticket_ttl=QUEUE_TICKET_TTL):
        self.code = code
        self.token = token
        self.game_host = game_host
        self.game_port = game_port
        self.ttl = float(ttl)
        self.max_joiners = validate_max_joiners(max_joiners)
        self.match_id = None
        self.clock = clock
        self.created_at = clock() if now is None else now
        self.expires_at = self.created_at + self.ttl
        self.joiners = collections.OrderedDict()
        self.expired = False
        self.udp_port = None
        self.relay_host = None
        self.control_peer = None
        self.max_queue = int(max_queue)
        self.ticket_ttl = float(ticket_ttl)
        self.admitted = collections.OrderedDict()
        self.queue = collections.OrderedDict()
        self.bans = {}
        self._session_seq = 0
        self._lock = threading.RLock()

    def touch(self):
        self.expires_at = self.clock() + self.ttl

    def expires_in(self):
        return max(0.0, self.expires_at - self.clock())

    def prune_tickets(self):
        with self._lock:
            cutoff = self.clock() - self.ticket_ttl
            for table in (self.admitted, self.queue):
                expired = [ticket for ticket, entry in table.items()
                           if entry["at"] <= cutoff]
                for ticket in expired:
                    del table[ticket]

    def drain_tickets(self):
        with self._lock:
            while (self.queue
                   and len(self.joiners) + len(self.admitted) < self.max_joiners):
                ticket, entry = self.queue.popitem(last=False)
                entry["at"] = self.clock()
                self.admitted[ticket] = entry

    def occupancy(self):
        with self._lock:
            return len(self.joiners) + len(self.admitted)

    def has_capacity(self):
        with self._lock:
            return len(self.joiners) + len(self.admitted) < self.max_joiners

    def join_cap(self):
        with self._lock:
            self.prune_tickets()
            self.drain_tickets()
            return max(0, self.max_joiners - len(self.admitted))

    def prune_bans(self):
        with self._lock:
            now = self.clock()
            expired = [peer for peer, entry in self.bans.items()
                       if now >= entry["expires_at"]]
            for peer in expired:
                del self.bans[peer]
            return expired

    def _banned_locked(self, addr):
        self.prune_bans()
        try:
            peer_key = format_peer(addr)
            port = addr[1]
        except (TypeError, IndexError, KeyError):
            return False
        source_ip = None
        ip_parsed = False
        for entry in self.bans.values():
            if entry.get("kind", "peer") != "peer" and not ip_parsed:
                ip_parsed = True
                try:
                    source_ip = ipaddress.IPv4Address(addr[0])
                except (ValueError, TypeError, IndexError,
                        ipaddress.AddressValueError):
                    source_ip = None
            if _ban_entry_matches(entry, peer_key, source_ip, port):
                return True
        return False

    def banned_peer(self, addr):
        with self._lock:
            self.prune_bans()
            if isinstance(addr, tuple):
                return self._banned_locked(addr)
            if isinstance(addr, str) and addr in self.bans:
                return True
            parsed = parse_peer(addr)
            if parsed is not None:
                return self._banned_locked(parsed)
            return False

    def joiner_gen(self, addr):
        with self._lock:
            entry = self.joiners.get(addr)
            return entry["gen"] if entry is not None else None

    def active_generation(self, addr):
        with self._lock:
            self.prune_bans()
            if self._banned_locked(addr):
                return None
            entry = self.joiners.get(addr)
            return entry["gen"] if entry is not None else None

    def note_joiner(self, addr):
        with self._lock:
            self.prune_tickets()
            self.prune_bans()
            self.drain_tickets()
            if self._banned_locked(addr):
                return []
            now = self.clock()
            existing = self.joiners.pop(addr, None)
            if existing is None:
                self._session_seq += 1
                gen = self._session_seq
            else:
                gen = existing["gen"]
            self.joiners[addr] = {"at": now, "gen": gen}
            evicted = []
            cap = max(0, self.max_joiners - len(self.admitted))
            while len(self.joiners) > cap:
                oldest = next(iter(self.joiners))
                del self.joiners[oldest]
                evicted.append(oldest)
            return evicted

    def kick_peer(self, peer):
        addr = parse_peer(peer)
        with self._lock:
            self.prune_tickets()
            self.prune_bans()
            if addr is None or addr not in self.joiners:
                raise UnknownPeer("unknown peer")
            del self.joiners[addr]
            self.prune_tickets()
            self.drain_tickets()
            return {
                "ok": True,
                "peer": peer,
                "joiners": len(self.joiners),
                "occupancy": len(self.joiners) + len(self.admitted),
            }

    def add_ban(self, peer, reason, ttl):
        canonical, kind, fields = _parse_ban_target(peer)
        with self._lock:
            self.prune_bans()
            if (canonical not in self.bans
                    and len(self.bans) >= MAX_BANS_PER_ROOM):
                raise BanTableFull()
            now = self.clock()
            entry = {
                "peer": canonical,
                "reason": reason,
                "ttl": float(ttl),
                "created_at": now,
                "expires_at": now + float(ttl),
                "kind": kind,
                "address": fields.get("address"),
                "port": fields.get("port"),
                "network": fields.get("network"),
            }
            self.bans[canonical] = entry
            removed = False
            for addr in list(self.joiners):
                if self._banned_locked(addr):
                    del self.joiners[addr]
                    removed = True
            if removed:
                self.prune_tickets()
                self.drain_tickets()
            return {
                "ok": True,
                "ban": ban_public(dict(entry), now),
                "ban_count": len(self.bans),
                "max_bans": MAX_BANS_PER_ROOM,
            }

    def remove_ban(self, peer):
        canonical = validate_ban_target(peer)
        with self._lock:
            self.prune_bans()
            if canonical not in self.bans:
                raise UnknownPeer("unknown ban")
            del self.bans[canonical]
            return {
                "ok": True,
                "peer": canonical,
                "ban_count": len(self.bans),
                "max_bans": MAX_BANS_PER_ROOM,
            }

    def moderation_view(self):
        with self._lock:
            self.prune_bans()
            now = self.clock()
            joiners = sorted(format_peer(addr) for addr in self.joiners)
            bans = [ban_public(self.bans[key], now)
                    for key in sorted(self.bans)]
            return {
                "code": self.code,
                "scope": "udp-relay",
                "joiners": joiners,
                "joiner_count": len(joiners),
                "bans": bans,
                "ban_count": len(bans),
                "max_bans": MAX_BANS_PER_ROOM,
            }


class Rooms:
    def __init__(self, ttl=DEFAULT_TTL, max_rooms=DEFAULT_MAX_ROOMS,
                 max_joiners=DEFAULT_MAX_JOINERS, clock=time.monotonic,
                 code_factory=None, max_queue=DEFAULT_MAX_QUEUE,
                 ticket_ttl=QUEUE_TICKET_TTL,
                 match_port_min=DEFAULT_MATCH_PORT_MIN,
                 match_port_max=DEFAULT_MATCH_PORT_MAX):
        self.ttl = validate_ttl(ttl)
        self.max_rooms = int(max_rooms)
        self.max_joiners = validate_max_joiners(max_joiners)
        self.clock = clock
        self.code_factory = code_factory or _default_code_factory
        self.max_queue = int(max_queue)
        self.ticket_ttl = float(ticket_ttl)
        self.match_port_min, self.match_port_max = validate_match_port_range(
            match_port_min, match_port_max)
        self._match_seq = 0
        self._rooms = {}
        self._lock = threading.Lock()

    def __len__(self):
        self.sweep()
        with self._lock:
            return len(self._rooms)

    def create(self, game_host="127.0.0.1", game_port=DEFAULT_GAME_PORT, ttl=None,
               max_joiners=None):
        host = validate_game_host(game_host)
        port = validate_game_port(game_port)
        ttl_value = validate_ttl(self.ttl if ttl is None else ttl)
        if max_joiners is None:
            cap = self.max_joiners
        else:
            cap = validate_max_joiners(max_joiners, ceiling=self.max_joiners)
        with self._lock:
            self._sweep_locked()
            if len(self._rooms) >= self.max_rooms:
                raise ServiceFull("service full")
            code = self._new_code_locked()
            room = Room(code, secrets.token_hex(TOKEN_BYTES), host, port,
                        ttl_value, cap, self.clock,
                        max_queue=self.max_queue, ticket_ttl=self.ticket_ttl)
            self._rooms[code] = room
        return room

    def create_match(self, game_host="127.0.0.1", game_port=None, ttl=None,
                     max_joiners=None):
        host = validate_game_host(game_host)
        supplied = None if game_port is None else validate_game_port(game_port)
        ttl_value = validate_ttl(self.ttl if ttl is None else ttl)
        if max_joiners is None:
            cap = self.max_joiners
        else:
            cap = validate_max_joiners(max_joiners, ceiling=self.max_joiners)
        with self._lock:
            self._sweep_locked()
            if len(self._rooms) >= self.max_rooms:
                raise ServiceFull("service full")
            used = {room.game_port for room in self._rooms.values()
                    if room.match_id}
            if supplied is None:
                port = None
                for candidate in range(self.match_port_min,
                                       self.match_port_max + 1):
                    if candidate not in used:
                        port = candidate
                        break
                if port is None:
                    raise ServiceFull("no match ports available")
            else:
                if supplied in used:
                    raise PortInUse("match port already in use")
                port = supplied
            code = self._new_code_locked()
            self._match_seq += 1
            room = Room(code, secrets.token_hex(TOKEN_BYTES), host, port,
                        ttl_value, cap, self.clock,
                        max_queue=self.max_queue, ticket_ttl=self.ticket_ttl)
            room.match_id = "mt%d" % self._match_seq
            self._rooms[code] = room
        return room

    def _new_code_locked(self):
        for _ in range(100):
            code = normalize_code(self.code_factory())
            if code not in self._rooms:
                return code
        raise RelayError("cannot allocate a room code")

    def get(self, code):
        norm = normalize_code(code)
        with self._lock:
            room = self._live_locked(norm)
            if room is None:
                raise UnknownRoom("unknown room")
            return room

    def get_match(self, code):
        norm = normalize_code(code)
        with self._lock:
            room = self._live_locked(norm)
            if room is None or not room.match_id:
                raise UnknownRoom("unknown match")
            return room

    def heartbeat(self, code, token):
        room = self.get(code)
        if not _token_matches(token, room.token):
            raise BadToken("bad room token")
        room.touch()
        return room

    def delete(self, code, token):
        norm = normalize_code(code)
        with self._lock:
            room = self._live_locked(norm)
            if room is None:
                raise UnknownRoom("unknown room")
            if not _token_matches(token, room.token):
                raise BadToken("bad room token")
            del self._rooms[norm]
            room.expired = True
        return room

    def kick_peer(self, code, token, peer):
        peer = validate_peer_address(peer)
        norm = normalize_code(code)
        with self._lock:
            room = self._live_locked(norm)
            if room is None:
                raise UnknownRoom("unknown room")
            if not _token_matches(token, room.token):
                raise BadToken("bad room token")
            return room.kick_peer(peer)

    def ban_peer(self, code, token, peer, reason="", ttl=DEFAULT_BAN_TTL):
        peer = validate_ban_target(peer)
        reason = validate_ban_reason(reason)
        ttl = validate_ban_ttl(ttl)
        norm = normalize_code(code)
        with self._lock:
            room = self._live_locked(norm)
            if room is None:
                raise UnknownRoom("unknown room")
            if not _token_matches(token, room.token):
                raise BadToken("bad room token")
            return room.add_ban(peer, reason, ttl)

    def unban_peer(self, code, token, peer):
        peer = validate_ban_target(peer)
        norm = normalize_code(code)
        with self._lock:
            room = self._live_locked(norm)
            if room is None:
                raise UnknownRoom("unknown room")
            if not _token_matches(token, room.token):
                raise BadToken("bad room token")
            return room.remove_ban(peer)

    def get_moderation(self, code, token):
        norm = normalize_code(code)
        with self._lock:
            room = self._live_locked(norm)
            if room is None:
                raise UnknownRoom("unknown room")
            if not _token_matches(token, room.token):
                raise BadToken("bad room token")
            return room.moderation_view()

    def _live_locked(self, norm):
        room = self._rooms.get(norm)
        if room is None:
            return None
        if self.clock() >= room.expires_at:
            del self._rooms[norm]
            room.expired = True
            return None
        return room

    def sweep(self):
        with self._lock:
            return self._sweep_locked()

    def _sweep_locked(self):
        now = self.clock()
        gone = []
        for code, room in list(self._rooms.items()):
            if now >= room.expires_at:
                del self._rooms[code]
                room.expired = True
                gone.append(room)
        return gone

    def count(self):
        self.sweep()
        with self._lock:
            return len(self._rooms)

    def _drain_locked(self, room):
        room.drain_tickets()

    @staticmethod
    def _valid_player(player):
        validate_queue_player(player)
        return None

    def _ticket_payload(self, room, ticket):
        if ticket in room.admitted:
            state = "admitted"
            position = None
        elif ticket in room.queue:
            state = "queued"
            position = list(room.queue).index(ticket)
        else:
            raise UnknownTicket()
        return {
            "ticket": ticket,
            "code": room.code,
            "state": state,
            "position": position,
            "queue": len(room.queue),
            "occupancy": room.occupancy(),
            "max_joiners": room.max_joiners,
        }

    def join_queue(self, code, player=None):
        norm = normalize_code(code)
        with self._lock:
            room = self._live_locked(norm)
            if room is None:
                raise UnknownRoom("unknown room")
            self._valid_player(player)
            with room._lock:
                room.prune_tickets()
                self._drain_locked(room)
                ticket = secrets.token_hex(TICKET_BYTES)
                entry = {"ticket": ticket, "at": room.clock(), "player": player}
                if room.occupancy() < room.max_joiners:
                    room.admitted[ticket] = entry
                    state, position = "admitted", None
                else:
                    if len(room.queue) >= self.max_queue:
                        raise QueueFull()
                    room.queue[ticket] = entry
                    state, position = "queued", len(room.queue) - 1
                return {
                    "ticket": ticket,
                    "code": room.code,
                    "state": state,
                    "position": position,
                    "queue": len(room.queue),
                    "occupancy": room.occupancy(),
                    "max_joiners": room.max_joiners,
                }

    def queue_status(self, code, ticket):
        norm = normalize_code(code)
        with self._lock:
            room = self._live_locked(norm)
            if room is None:
                raise UnknownRoom("unknown room")
            with room._lock:
                room.prune_tickets()
                self._drain_locked(room)
                return self._ticket_payload(room, ticket)

    def leave_queue(self, code, ticket):
        norm = normalize_code(code)
        with self._lock:
            room = self._live_locked(norm)
            if room is None:
                raise UnknownRoom("unknown room")
            with room._lock:
                room.prune_tickets()
                if ticket in room.admitted:
                    del room.admitted[ticket]
                    left = "admitted"
                elif ticket in room.queue:
                    del room.queue[ticket]
                    left = "queue"
                else:
                    raise UnknownTicket()
                self._drain_locked(room)
                return {
                    "ok": True,
                    "code": room.code,
                    "ticket": ticket,
                    "left": left,
                    "queue": len(room.queue),
                    "occupancy": room.occupancy(),
                    "max_joiners": room.max_joiners,
                }

    def browser(self, limit=None):
        with self._lock:
            self._sweep_locked()
            if limit is None:
                limit = self.max_rooms
            elif (isinstance(limit, bool) or not isinstance(limit, int)
                  or not 1 <= limit <= self.max_rooms):
                raise RelayError("limit must be between 1 and %d" % self.max_rooms)
            entries = []
            for code in sorted(self._rooms):
                room = self._rooms[code]
                with room._lock:
                    room.prune_tickets()
                    self._drain_locked(room)
                    entries.append(room_browser_entry(room))
            return entries[:limit]


class _RoomRelay(threading.Thread):
    """Owns one room's UDP socket and forwards datagrams for its room."""

    def __init__(self, service, room, sock):
        threading.Thread.__init__(self, daemon=True,
                                  name="rooms-relay-%s" % room.code)
        self.service = service
        self.room = room
        self.sock = sock
        self._stop_event = threading.Event()
        self._flows = {}
        self._flow_by_addr = {}
        self._retired = set()
        self._pending = {}
        self._v_by_joiner = {}
        self._v_owner = {}
        self._udp_limiter = TokenBucketLimiter(
            service.udp_rate, service.udp_burst, service.rate_table_cap,
            clock=service.clock)

    def stop(self):
        self._stop_event.set()

    def _sockets(self):
        return [self.sock] + list(self._v_owner)

    def run(self):
        try:
            while not self._stop_event.is_set():
                room = self.room
                if room.expired or self.service.clock() >= room.expires_at:
                    break
                self._reconcile()
                try:
                    ready = select.select(self._sockets(), [], [],
                                          LOOP_INTERVAL)[0]
                except (OSError, ValueError):
                    break
                for current in ready:
                    try:
                        data, addr = current.recvfrom(65535)
                    except OSError:
                        break
                    if current is self.sock:
                        self._on_room(data, addr)
                    else:
                        self._on_direct_reply(current, data)
        finally:
            self._close()
            self.service._thread_done(self.room.code)

    def _close(self):
        for sock in [self.sock] + list(self._v_owner):
            try:
                sock.close()
            except OSError:
                pass
        self._v_owner.clear()
        self._v_by_joiner.clear()
        self._flows.clear()
        self._flow_by_addr.clear()
        self._pending.clear()
        self._retired.clear()
        self._udp_limiter.clear()

    def _send(self, payload, addr):
        try:
            self.sock.sendto(payload, addr)
        except OSError:
            pass

    def _retire_flow_addr(self, flow_addr):
        self._retired.add(flow_addr)
        while len(self._retired) > RETIRED_LIMIT:
            self._retired.pop()

    def _reconcile(self):
        room = self.room
        with room._lock:
            room.prune_bans()
            active = {addr: entry["gen"]
                      for addr, entry in room.joiners.items()
                      if not room._banned_locked(addr)}
        for addr in list(self._v_by_joiner):
            if self._v_by_joiner[addr][1] != active.get(addr):
                self._drop_direct(addr)
        for addr in list(self._flows):
            if self._flows[addr]["gen"] != active.get(addr):
                self._forget_flow(addr)
        for addr in list(self._pending):
            if self._pending[addr]["gen"] != active.get(addr):
                self._pending.pop(addr, None)

    def _on_room(self, data, addr):
        room = self.room
        if room.expired or self.service.clock() >= room.expires_at:
            return
        allowed, _retry_after = self._udp_limiter.allow(format_peer(addr))
        if not allowed:
            return
        if data.startswith(PREFIX):
            self._on_control(data, addr)
            return
        if room.control_peer is not None:
            if addr == room.control_peer:
                return
            if addr in self._flow_by_addr:
                joiner, entry_gen = self._flow_by_addr[addr]
                flow_entry = self._flows.get(joiner)
                if (room.active_generation(joiner) != entry_gen
                        or flow_entry is None
                        or flow_entry["addr"] != addr
                        or flow_entry["gen"] != entry_gen):
                    if flow_entry is not None and flow_entry["addr"] == addr:
                        self._forget_flow(joiner)
                    else:
                        self._flow_by_addr.pop(addr, None)
                        self._retire_flow_addr(addr)
                    return
                self._send(data, joiner)
                return
            if addr in self._retired:
                return
            self._on_bridge_joiner(data, addr)
            return
        self._on_direct_request(data, addr)

    def _on_control(self, data, addr):
        room = self.room
        text = data[len(PREFIX):].decode("ascii", "replace")
        parts = text.split()
        if not parts:
            return
        if parts[0] == "H" and len(parts) == 2:
            if not _token_matches(parts[1], room.token):
                return
            first = room.control_peer is None
            room.control_peer = addr
            if first:
                self._switch_to_bridge()
            self._send(PREFIX + b"OK " + room.code.encode("ascii"), addr)
        elif parts[0] == "F" and len(parts) == 3:
            if room.control_peer is None:
                return
            if not _token_matches(parts[1], room.token):
                return
            joiner = parse_peer(parts[2])
            if joiner is None:
                return
            with room._lock:
                room.prune_bans()
                entry = room.joiners.get(joiner)
                if (entry is None
                        or room._banned_locked(joiner)):
                    self._forget_flow(joiner)
                    return
                gen = entry["gen"]
                self._send(PREFIX + b"OK", addr)
                self._register_flow(joiner, addr, gen)

    def _switch_to_bridge(self):
        for sock in list(self._v_owner):
            try:
                sock.close()
            except OSError:
                pass
        self._v_owner.clear()
        self._v_by_joiner.clear()

    def _on_bridge_joiner(self, data, addr):
        room = self.room
        with room._lock:
            evicted = room.note_joiner(addr)
            seated = addr in room.joiners
            gen = room.joiner_gen(addr) if seated else None
        for evicted_addr in evicted:
            self._forget_flow(evicted_addr)
        if not seated:
            return
        flow = self._flows.get(addr)
        if flow is not None and flow["gen"] != gen:
            self._forget_flow(addr)
            flow = None
        if flow is not None:
            self._send(data, flow["addr"])
            return
        pending = self._pending.get(addr)
        if pending is None or pending["gen"] != gen:
            pending = {"gen": gen,
                       "items": collections.deque(maxlen=PENDING_LIMIT)}
            self._pending[addr] = pending
        pending["items"].append(data)
        if room.control_peer is not None:
            self._send(PREFIX + ("N %s" % format_peer(addr)).encode("ascii"),
                       room.control_peer)

    def _forget_flow(self, addr):
        flow = self._flows.pop(addr, None)
        if flow is not None:
            self._flow_by_addr.pop(flow["addr"], None)
            self._retire_flow_addr(flow["addr"])
        self._pending.pop(addr, None)

    def _register_flow(self, joiner, flow_addr, gen):
        old = self._flows.get(joiner)
        if old is not None and (old["addr"] != flow_addr
                                or old["gen"] != gen):
            self._flow_by_addr.pop(old["addr"], None)
            self._retire_flow_addr(old["addr"])
        existing = self._flow_by_addr.get(flow_addr)
        if existing is not None and existing != (joiner, gen):
            other_joiner, _other_gen = existing
            other_flow = self._flows.get(other_joiner)
            if other_flow is not None and other_flow["addr"] == flow_addr:
                self._flows.pop(other_joiner, None)
            self._flow_by_addr.pop(flow_addr, None)
            self._retire_flow_addr(flow_addr)
        self._flows[joiner] = {"addr": flow_addr, "gen": gen}
        self._flow_by_addr[flow_addr] = (joiner, gen)
        self._retired.discard(flow_addr)
        pending = self._pending.pop(joiner, None)
        if pending is not None and pending["gen"] == gen:
            for payload in pending["items"]:
                self._send(payload, flow_addr)

    def _on_direct_request(self, data, addr):
        room = self.room
        with room._lock:
            evicted = room.note_joiner(addr)
            seated = addr in room.joiners
            gen = room.joiner_gen(addr) if seated else None
        for evicted_addr in evicted:
            self._drop_direct(evicted_addr)
        if not seated:
            return
        entry = self._v_by_joiner.get(addr)
        if entry is not None and entry[1] == gen:
            sock = entry[0]
        else:
            if entry is not None:
                self._drop_direct(addr)
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                sock.bind((self.service.udp_bind or "0.0.0.0", 0))
            except OSError:
                sock.close()
                return
            sock.setblocking(False)
            self._v_by_joiner[addr] = (sock, gen)
            self._v_owner[sock] = (addr, gen)
        try:
            sock.sendto(data, (room.game_host, room.game_port))
        except OSError:
            pass

    def _on_direct_reply(self, sock, data):
        owner = self._v_owner.get(sock)
        if owner is None:
            return
        joiner, entry_gen = owner
        if self.room.active_generation(joiner) != entry_gen:
            self._drop_direct(joiner)
            return
        self._send(data, joiner)

    def _drop_direct(self, addr):
        entry = self._v_by_joiner.pop(addr, None)
        if entry is None:
            return
        sock = entry[0]
        self._v_owner.pop(sock, None)
        try:
            sock.close()
        except OSError:
            pass


def _build_tls_context(tls_cert, tls_key):
    if tls_cert is None and tls_key is None:
        return None
    if tls_cert is None or tls_key is None:
        raise RelayError("TLS requires both tls_cert and tls_key")
    if (not isinstance(tls_cert, str) or not isinstance(tls_key, str)
            or not tls_cert.strip() or not tls_key.strip()):
        raise RelayError("tls_cert and tls_key must be file paths")
    cert = tls_cert.strip()
    key = tls_key.strip()
    for label, path in (("certificate", cert), ("key", key)):
        try:
            with open(path, "rb") as handle:
                handle.read(1)
        except (OSError, ValueError) as exc:
            raise RelayError("TLS %s file is not readable" % label) from exc
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    try:
        context.load_cert_chain(certfile=cert, keyfile=key)
    except (ssl.SSLError, OSError, ValueError) as exc:
        raise RelayError("invalid TLS certificate or key") from exc
    return context


class RoomHTTPServer(ThreadingHTTPServer):
    # The stdlib default listen backlog of 5 resets clients when several queue
    # workers open connections at once (8 concurrent workers produced
    # ConnectionResetError/BrokenPipeError in stress runs, with no server-side
    # error). The mock server uses 128 for the same reason; the accept loop is
    # otherwise fast, so this only raises the burst ceiling.
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 128
    tls_context = None
    tls_handshake_timeout = TLS_HANDSHAKE_TIMEOUT

    def __init__(self, server_address, RequestHandlerClass,
                 bind_and_activate=True, tls_context=None,
                 tls_handshake_timeout=TLS_HANDSHAKE_TIMEOUT):
        self.tls_context = tls_context
        self.tls_handshake_timeout = float(tls_handshake_timeout)
        super().__init__(server_address, RequestHandlerClass,
                         bind_and_activate)

    @staticmethod
    def _wait_tls_ready(conn, readable, deadline):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return False
        try:
            if readable:
                ready = select.select([conn], [], [], remaining)[0]
            else:
                ready = select.select([], [conn], [], remaining)[1]
        except (OSError, ValueError):
            return False
        return bool(ready)

    def _tls_handshake(self, request):
        deadline = time.monotonic() + self.tls_handshake_timeout
        request.setblocking(False)
        conn = self.tls_context.wrap_socket(
            request, server_side=True, do_handshake_on_connect=False)
        try:
            while True:
                try:
                    conn.do_handshake()
                    break
                except ssl.SSLWantReadError:
                    if not self._wait_tls_ready(conn, True, deadline):
                        raise OSError("TLS handshake deadline exceeded")
                except ssl.SSLWantWriteError:
                    if not self._wait_tls_ready(conn, False, deadline):
                        raise OSError("TLS handshake deadline exceeded")
            conn.setblocking(True)
        except BaseException:
            self._close_tls_sockets(conn, request)
            raise
        return conn

    @staticmethod
    def _close_tls_sockets(tls_conn, raw_conn):
        for sock in (tls_conn, raw_conn):
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass

    def process_request_thread(self, request, client_address):
        if self.tls_context is None:
            return super().process_request_thread(request, client_address)
        conn = None
        try:
            conn = self._tls_handshake(request)
        except (ssl.SSLError, OSError, ValueError):
            self._close_tls_sockets(conn, request)
            return
        try:
            self.finish_request(conn, client_address)
        except Exception:
            self.handle_error(conn, client_address)
        finally:
            try:
                self.shutdown_request(conn)
            except OSError:
                pass


class RoomService:
    def __init__(self, http_bind=DEFAULT_HTTP_BIND, http_port=DEFAULT_HTTP_PORT,
                 udp_bind=DEFAULT_UDP_BIND, udp_port=DEFAULT_UDP_PORT,
                 udp_span=DEFAULT_UDP_SPAN, ttl=DEFAULT_TTL,
                 max_joiners=DEFAULT_MAX_JOINERS, max_rooms=DEFAULT_MAX_ROOMS,
                 advertise=None, clock=time.monotonic, code_factory=None,
                 max_queue=DEFAULT_MAX_QUEUE, ticket_ttl=QUEUE_TICKET_TTL,
                 match_port_min=DEFAULT_MATCH_PORT_MIN,
                 match_port_max=DEFAULT_MATCH_PORT_MAX,
                 http_rate=DEFAULT_HTTP_RATE,
                 http_burst=DEFAULT_HTTP_BURST,
                 udp_rate=DEFAULT_UDP_RATE,
                 udp_burst=DEFAULT_UDP_BURST,
                 rate_table_cap=DEFAULT_RATE_TABLE_CAP,
                 trusted_proxies=None, tls_cert=None, tls_key=None,
                 http_global_rate=None, http_global_burst=None):
        self.http_bind = http_bind
        self.http_port = int(http_port)
        self.udp_bind = udp_bind
        self.udp_port = int(udp_port)
        self.udp_span = int(udp_span)
        self.advertise = advertise
        self.clock = clock
        self.http_rate = validate_rate(http_rate, "http rate")
        self.http_burst = validate_burst(http_burst, "http burst")
        self.udp_rate = validate_rate(udp_rate, "udp rate")
        self.udp_burst = validate_burst(udp_burst, "udp burst")
        self.rate_table_cap = validate_rate_table_cap(rate_table_cap)
        self.trusted_proxies = validate_trusted_proxies(trusted_proxies)
        self.http_limiter = TokenBucketLimiter(
            self.http_rate, self.http_burst, self.rate_table_cap, clock=clock)
        self.http_global_rate, self.http_global_burst = (
            validate_http_global_budget(http_global_rate, http_global_burst))
        self.http_global_limiter = None
        if self.http_global_rate is not None:
            self.http_global_limiter = TokenBucketLimiter(
                self.http_global_rate, self.http_global_burst, 1, clock=clock)
        validate_max_joiners(max_joiners)
        low, high = validate_match_port_range(match_port_min, match_port_max)
        if self.udp_port:
            udp_last = self.udp_port + max(1, self.udp_span) - 1
            if low <= udp_last and high >= self.udp_port:
                raise RelayError("match port range overlaps relay UDP range")
        self.rooms = Rooms(ttl=ttl, max_rooms=max_rooms,
                           max_joiners=max_joiners, clock=clock,
                           code_factory=code_factory, max_queue=max_queue,
                           ticket_ttl=ticket_ttl,
                           match_port_min=match_port_min,
                           match_port_max=match_port_max)
        self._lock = threading.Lock()
        self._threads = {}
        self._room_objs = {}
        self._used_ports = set()
        self._httpd = None
        self._http_thread = None
        self._janitor_thread = None
        self._janitor_stop = threading.Event()
        self.http_port_actual = None
        self.base_url = None
        self._tls_context = _build_tls_context(tls_cert, tls_key)
        self.tls_cert = tls_cert.strip() if isinstance(tls_cert, str) else None
        self.tls_key = tls_key.strip() if isinstance(tls_key, str) else None

    def start(self):
        if self._httpd is not None:
            return self
        httpd = RoomHTTPServer((self.http_bind, self.http_port),
                               make_handler(self),
                               tls_context=self._tls_context)
        self._httpd = httpd
        self.http_port_actual = httpd.server_address[1]
        self.http_port = self.http_port_actual
        host = self.http_bind
        if host in ("", "0.0.0.0", "::"):
            host = "127.0.0.1"
        scheme = "https" if self._tls_context is not None else "http"
        self.base_url = "%s://%s:%d" % (scheme, host, self.http_port_actual)
        self._http_thread = threading.Thread(
            target=httpd.serve_forever, kwargs={"poll_interval": 0.05},
            daemon=True, name="rooms-http")
        self._http_thread.start()
        self._janitor_thread = threading.Thread(
            target=self._janitor_loop, daemon=True, name="rooms-janitor")
        self._janitor_thread.start()
        return self

    def stop(self):
        httpd, self._httpd = self._httpd, None
        if httpd is not None:
            httpd.shutdown()
            httpd.server_close()
        if self._http_thread is not None:
            self._http_thread.join(2.0)
            self._http_thread = None
        self._janitor_stop.set()
        if self._janitor_thread is not None:
            self._janitor_thread.join(2.0)
            self._janitor_thread = None
        with self._lock:
            rooms = list(self._room_objs.values())
            threads = list(self._threads.items())
        for room in rooms:
            room.expired = True
        for _code, thread in threads:
            thread.stop()
        for _code, thread in threads:
            thread.join(2.0)
        with self._lock:
            self._threads.clear()
            self._room_objs.clear()
            self._used_ports.clear()

    def _janitor_loop(self):
        interval = max(0.05, min(1.0, self.rooms.ttl / 4.0))
        while not self._janitor_stop.wait(interval):
            self.rooms.sweep()

    def _thread_done(self, code):
        with self._lock:
            room = self._room_objs.pop(code, None)
            self._threads.pop(code, None)
            if room is not None and room.udp_port is not None:
                self._used_ports.discard(room.udp_port)

    def _bind_room_socket(self):
        if self.udp_port:
            ports = [self.udp_port + offset for offset in range(max(1, self.udp_span))]
        else:
            ports = [0]
        bind_host = self.udp_bind or "0.0.0.0"
        with self._lock:
            for port in ports:
                if port and port in self._used_ports:
                    continue
                sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                try:
                    sock.bind((bind_host, port))
                except OSError:
                    sock.close()
                    continue
                actual = sock.getsockname()[1]
                if actual in self._used_ports:
                    sock.close()
                    continue
                self._used_ports.add(actual)
                return sock, actual
        raise RelayError("cannot bind a relay UDP port")

    def create_room(self, game_host="127.0.0.1", game_port=DEFAULT_GAME_PORT,
                    ttl=None, relay_host=None, max_joiners=None):
        sock, port = self._bind_room_socket()
        try:
            room = self.rooms.create(game_host=game_host, game_port=game_port,
                                     ttl=ttl, max_joiners=max_joiners)
        except Exception:
            sock.close()
            with self._lock:
                self._used_ports.discard(port)
            raise
        room.udp_port = port
        room.relay_host = relay_host or self.advertise_host(None)
        thread = _RoomRelay(self, room, sock)
        with self._lock:
            self._room_objs[room.code] = room
            self._threads[room.code] = thread
        thread.start()
        return room

    def create_match(self, game_host="127.0.0.1", game_port=None, ttl=None,
                     relay_host=None, max_joiners=None):
        sock, port = self._bind_room_socket()
        try:
            room = self.rooms.create_match(game_host=game_host,
                                           game_port=game_port, ttl=ttl,
                                           max_joiners=max_joiners)
        except Exception:
            sock.close()
            with self._lock:
                self._used_ports.discard(port)
            raise
        room.udp_port = port
        room.relay_host = relay_host or self.advertise_host(None)
        thread = _RoomRelay(self, room, sock)
        with self._lock:
            self._room_objs[room.code] = room
            self._threads[room.code] = thread
        thread.start()
        return room

    def advertise_host(self, header_host):
        if self.advertise:
            return self.advertise
        if header_host:
            host = header_host.strip()
            if host.startswith("["):
                end = host.find("]")
                if end > 0:
                    host = host[1:end]
            elif ":" in host:
                host = host.split(":", 1)[0]
            if host and host not in ("0.0.0.0", "::"):
                return host
        if self.udp_bind and self.udp_bind not in ("", "0.0.0.0", "::"):
            return self.udp_bind
        return "127.0.0.1"


def make_handler(service):
    class Handler(BaseHTTPRequestHandler):
        server_version = "rooms-relay/1"
        protocol_version = "HTTP/1.0"

        def log_message(self, *args):
            pass

        def _json(self, code, payload, allow=None, retry_after=None):
            body = json.dumps(payload).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            if allow:
                self.send_header("Allow", allow)
            if retry_after is not None:
                self.send_header("Retry-After", str(int(retry_after)))
            self.end_headers()
            self.wfile.write(body)

        def _method_not_allowed(self, allow):
            self._json(405, {"error": "method not allowed"}, allow=allow)

        def _read_json(self):
            raw = self.headers.get("Content-Length")
            if raw is None:
                raise RelayError("Content-Length is required")
            try:
                length = int(raw)
            except (TypeError, ValueError):
                raise RelayError("invalid Content-Length")
            if length < 0:
                raise RelayError("invalid Content-Length")
            if length > BODY_LIMIT:
                raise BodyTooLarge("body too large")
            data = self.rfile.read(length) if length else b""
            if len(data) != length:
                raise RelayError("incomplete request body")
            if not data:
                return {}
            try:
                value = json.loads(data.decode("utf-8"))
            except (UnicodeDecodeError, ValueError, RecursionError):
                raise RelayError("invalid JSON body")
            if not isinstance(value, dict):
                raise RelayError("request body must be a JSON object")
            return value

        def _handle(self, method):
            try:
                client_key = rate_limit_key(resolve_client_ip(
                    self.client_address[0], self.headers,
                    service.trusted_proxies))
                if service.http_global_limiter is None:
                    allowed, retry_after = service.http_limiter.allow(
                        client_key)
                else:
                    allowed, retry_after = (
                        service.http_global_limiter.allow_pair(
                            HTTP_GLOBAL_KEY, service.http_limiter,
                            client_key))
                if not allowed:
                    self._json(429, {"error": "rate limit exceeded"},
                               retry_after=retry_after)
                    return
                split = urllib.parse.urlsplit(self.path)
                path = split.path
                query = split.query
                parts = [part for part in path.split("/") if part]
                if not parts:
                    if method != "GET":
                        return self._method_not_allowed("GET")
                    self._json(200, {"ok": True, "rooms": service.rooms.count()})
                    return
                if parts[0] == "matches":
                    if len(parts) == 1:
                        if method != "POST":
                            return self._method_not_allowed("POST")
                        self._create_match()
                        return
                    self._json(404, {"error": "not found"})
                    return
                if parts[0] != "rooms" or len(parts) > 4:
                    self._json(404, {"error": "not found"})
                    return
                if len(parts) == 1:
                    if method == "GET":
                        self._list(query)
                        return
                    if method == "POST":
                        self._create()
                        return
                    return self._method_not_allowed("GET, POST")
                code = parts[1]
                if len(parts) == 2:
                    if method == "GET":
                        self._lookup(code)
                        return
                    if method == "DELETE":
                        self._delete(code)
                        return
                    return self._method_not_allowed("GET, DELETE")
                if len(parts) == 3:
                    if parts[2] == "match":
                        if method != "GET":
                            return self._method_not_allowed("GET")
                        self._lookup_match(code)
                        return
                    if parts[2] == "heartbeat":
                        if method != "POST":
                            return self._method_not_allowed("POST")
                        self._heartbeat(code)
                        return
                    if parts[2] == "queue":
                        if method != "POST":
                            return self._method_not_allowed("POST")
                        self._join_queue(code)
                        return
                    if parts[2] == "kick":
                        if method != "POST":
                            return self._method_not_allowed("POST")
                        self._kick(code)
                        return
                    if parts[2] == "ban":
                        if method != "POST":
                            return self._method_not_allowed("POST")
                        self._ban(code)
                        return
                    if parts[2] == "moderation":
                        if method != "GET":
                            return self._method_not_allowed("GET")
                        self._moderation(code)
                        return
                    self._json(404, {"error": "not found"})
                    return
                if parts[2] == "queue":
                    ticket = urllib.parse.unquote(parts[3])
                    if method == "GET":
                        self._queue_status(code, ticket)
                        return
                    if method == "DELETE":
                        self._leave_queue(code, ticket)
                        return
                    return self._method_not_allowed("GET, DELETE")
                if parts[2] == "ban":
                    peer = urllib.parse.unquote(parts[3])
                    if method != "DELETE":
                        return self._method_not_allowed("DELETE")
                    self._unban(code, peer)
                    return
                self._json(404, {"error": "not found"})
            except RelayError as exc:
                self._json(exc.status, {"error": str(exc)})
            except Exception:
                self._json(500, {"error": "internal error"})

        def _list(self, query):
            params = urllib.parse.parse_qs(query, keep_blank_values=True)
            limit = None
            if params:
                if set(params) != {"limit"} or len(params["limit"]) != 1:
                    raise RelayError("invalid limit")
                raw_limit = params["limit"][0]
                if (not (raw_limit.isascii() and raw_limit.isdigit())
                        or len(raw_limit) > len(str(service.rooms.max_rooms))):
                    raise RelayError("limit must be between 1 and %d"
                                     % service.rooms.max_rooms)
                limit = int(raw_limit)
            rooms = service.rooms.browser(limit)
            self._json(200, {"rooms": rooms, "count": len(rooms),
                             "max_rooms": service.rooms.max_rooms})

        def _join_queue(self, code):
            if self.headers.get("Content-Length") is None:
                payload = {}
            else:
                payload = self._read_json()
            self._json(201, service.rooms.join_queue(code, payload.get("player")))

        def _queue_status(self, code, ticket):
            self._json(200, service.rooms.queue_status(code, ticket))

        def _leave_queue(self, code, ticket):
            self._json(200, service.rooms.leave_queue(code, ticket))

        def _create(self):
            payload = self._read_json()
            max_joiners = None
            if "max_joiners" in payload:
                max_joiners = validate_max_joiners(
                    payload["max_joiners"], ceiling=service.rooms.max_joiners)
            room = service.create_room(
                game_host=payload.get("game_host", "127.0.0.1"),
                game_port=payload.get("game_port", DEFAULT_GAME_PORT),
                ttl=payload.get("ttl"),
                relay_host=service.advertise_host(self.headers.get("Host")),
                max_joiners=max_joiners)
            self._json(201, room_created(room))

        def _lookup(self, code):
            room = service.rooms.get(code)
            self._json(200, room_public(room))

        def _create_match(self):
            if self.headers.get("Content-Length") is None:
                payload = {}
            else:
                payload = self._read_json()
            allowed = {"game_host", "game_port", "ttl", "max_joiners"}
            unknown = sorted(set(payload) - allowed)
            if unknown:
                raise RelayError("unknown field: %s" % unknown[0])
            kwargs = {}
            if "game_host" in payload:
                kwargs["game_host"] = validate_game_host(
                    payload["game_host"])
            if "game_port" in payload:
                kwargs["game_port"] = validate_game_port(
                    payload["game_port"])
            if "ttl" in payload:
                kwargs["ttl"] = validate_ttl(payload["ttl"])
            if "max_joiners" in payload:
                kwargs["max_joiners"] = validate_max_joiners(
                    payload["max_joiners"], ceiling=service.rooms.max_joiners)
            room = service.create_match(
                relay_host=service.advertise_host(self.headers.get("Host")),
                **kwargs)
            self._json(201, {"room": room_created(room),
                             "match": room_match_public(room)})

        def _lookup_match(self, code):
            room = service.rooms.get_match(code)
            self._json(200, room_match_public(room))

        def _heartbeat(self, code):
            token = self.headers.get("X-Room-Token")
            room = service.rooms.heartbeat(code, token)
            self._json(200, {"code": room.code, "ttl": room.ttl,
                             "expires_in": round(room.expires_in(), 3)})

        def _delete(self, code):
            service.rooms.delete(code, self.headers.get("X-Room-Token"))
            self.send_response(204)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def _kick(self, code):
            if self.headers.get("Content-Length") is None:
                payload = {}
            else:
                payload = self._read_json()
            allowed = {"peer"}
            unknown = sorted(set(payload) - allowed)
            if unknown:
                raise RelayError("unknown field: %s" % unknown[0])
            peer = validate_peer_address(payload.get("peer"))
            result = service.rooms.kick_peer(
                code, self.headers.get("X-Room-Token"), peer)
            self._json(200, result)

        def _ban(self, code):
            if self.headers.get("Content-Length") is None:
                payload = {}
            else:
                payload = self._read_json()
            allowed = {"peer", "reason", "ttl"}
            unknown = sorted(set(payload) - allowed)
            if unknown:
                raise RelayError("unknown field: %s" % unknown[0])
            peer = validate_ban_target(payload.get("peer"))
            reason = ""
            if "reason" in payload:
                reason = validate_ban_reason(payload["reason"])
            ttl = DEFAULT_BAN_TTL
            if "ttl" in payload:
                ttl = validate_ban_ttl(payload["ttl"])
            result = service.rooms.ban_peer(
                code, self.headers.get("X-Room-Token"), peer, reason, ttl)
            self._json(201, result)

        def _unban(self, code, peer):
            peer = validate_ban_target(peer)
            result = service.rooms.unban_peer(
                code, self.headers.get("X-Room-Token"), peer)
            self._json(200, result)

        def _moderation(self, code):
            result = service.rooms.get_moderation(
                code, self.headers.get("X-Room-Token"))
            self._json(200, result)

        def do_GET(self):
            self._handle("GET")

        def do_POST(self):
            self._handle("POST")

        def do_DELETE(self):
            self._handle("DELETE")

        def do_PUT(self):
            self._handle("PUT")

        def do_PATCH(self):
            self._handle("PATCH")

        def do_HEAD(self):
            self._handle("HEAD")

    return Handler


def ban_public(entry, now):
    return {
        "peer": entry["peer"],
        "reason": entry["reason"],
        "ttl": entry["ttl"],
        "expires_in": round(max(0.0, entry["expires_at"] - now), 3),
    }


def moderation_public(room):
    return room.moderation_view()


def room_created(room):
    return {
        "code": room.code,
        "token": room.token,
        "ttl": room.ttl,
        "heartbeat": round(room.ttl / 3.0, 3),
        "relay": {"host": room.relay_host, "port": room.udp_port},
        "game": {"host": room.game_host, "port": room.game_port},
        "max_joiners": room.max_joiners,
    }


def room_public(room):
    return {
        "code": room.code,
        "ttl": room.ttl,
        "expires_in": round(room.expires_in(), 3),
        "players": len(room.joiners),
        "max_joiners": room.max_joiners,
        "relay": {"host": room.relay_host, "port": room.udp_port},
        "game": {"host": room.game_host, "port": room.game_port},
    }


def room_match_public(room):
    return {
        "id": room.match_id,
        "room_code": room.code,
        "state": "allocated",
        "max_joiners": room.max_joiners,
        "instance": {"host": room.game_host, "port": room.game_port},
        "relay": {"host": room.relay_host, "port": room.udp_port},
        "ttl": room.ttl,
        "expires_in": round(room.expires_in(), 3),
    }


def room_browser_entry(room):
    with room._lock:
        players = len(room.joiners)
        reserved = len(room.admitted)
        occupancy = players + reserved
        return {
            "code": room.code,
            "ttl": room.ttl,
            "expires_in": round(room.expires_in(), 3),
            "players": players,
            "reserved": reserved,
            "occupancy": occupancy,
            "max_joiners": room.max_joiners,
            "queue": len(room.queue),
            "state": "full" if occupancy >= room.max_joiners else "open",
            "relay": {"host": room.relay_host, "port": room.udp_port},
            "game": {"host": room.game_host, "port": room.game_port},
        }


class RoomBridge:
    """The host side of a room: control socket plus one flow pair per joiner."""

    def __init__(self, service_url, room, local=("127.0.0.1", DEFAULT_GAME_PORT),
                 control=DEFAULT_CONTROL, bind="127.0.0.1",
                 idle=FLOW_IDLE, ca_file=None):
        self.service_url = service_url
        self.ca_file = ca_file
        self.code = room["code"]
        self.token = room["token"]
        relay = room["relay"]
        self.relay_addr = (relay["host"], int(relay["port"]))
        self.local_addr = (local[0], int(local[1]))
        self.control = float(control)
        self.bind = bind
        self.idle = float(idle)
        self._stop_event = threading.Event()
        self._thread = None
        self._u0 = None
        self._flows = {}
        self._by_sock = {}

    def start(self):
        if self._thread is not None and self._thread.is_alive():
            return self
        self._stop_event.clear()
        self._thread = threading.Thread(
            target=self._run, daemon=True, name="room-bridge-%s" % self.code)
        self._thread.start()
        return self

    def is_alive(self):
        return self._thread is not None and self._thread.is_alive()

    def stop(self):
        self._stop_event.set()
        thread = self._thread
        if thread is not None:
            thread.join(2.0)
            self._thread = None

    def _sockets(self):
        sockets = [self._u0]
        for flow in self._flows.values():
            sockets.append(flow["up"])
            if flow["down"] is not None:
                sockets.append(flow["down"])
        return sockets

    def _send(self, sock, payload):
        try:
            sock.sendto(payload, self.relay_addr)
        except OSError:
            pass

    def _send_control(self, sock, text):
        self._send(sock, PREFIX + text.encode("ascii"))

    def _run(self):
        u0 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            u0.bind((self.bind, 0))
            u0.setblocking(False)
            self._u0 = u0
            self._send_control(u0, "H %s" % self.token)
            next_control = time.monotonic() + self.control
            while not self._stop_event.is_set():
                now = time.monotonic()
                timeout = max(0.0, min(0.1, next_control - now))
                try:
                    ready = select.select(self._sockets(), [], [], timeout)[0]
                except (OSError, ValueError):
                    break
                for sock in ready:
                    try:
                        data, addr = sock.recvfrom(65535)
                    except OSError:
                        break
                    self._handle(sock, data, addr)
                now = time.monotonic()
                if now >= next_control:
                    self._send_control(u0, "H %s" % self.token)
                    for joiner, flow in list(self._flows.items()):
                        self._send_control(
                            flow["up"], "F %s %s:%d" % (self.token, joiner[0], joiner[1]))
                    next_control = now + self.control
                self._expire_flows(now)
        finally:
            self._close()

    def _handle(self, sock, data, addr):
        if sock is self._u0:
            if not data.startswith(PREFIX):
                return
            parts = data[len(PREFIX):].decode("ascii", "replace").split()
            if len(parts) == 2 and parts[0] == "N":
                joiner = parse_peer(parts[1])
                if joiner is not None:
                    self._ensure_flow(joiner)
            return
        entry = self._by_sock.get(sock)
        if entry is None:
            return
        kind, joiner = entry
        flow = self._flows.get(joiner)
        if flow is None:
            return
        if kind == "up":
            if data.startswith(PREFIX):
                return
            if flow["down"] is None:
                down = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                try:
                    down.bind((self.bind, 0))
                except OSError:
                    down.close()
                    return
                down.setblocking(False)
                flow["down"] = down
                self._by_sock[down] = ("down", joiner)
            flow["seen"] = time.monotonic()
            try:
                flow["down"].sendto(data, self.local_addr)
            except OSError:
                pass
        else:
            if data.startswith(PREFIX):
                return
            flow["seen"] = time.monotonic()
            self._send(flow["up"], data)

    def _ensure_flow(self, joiner):
        now = time.monotonic()
        flow = self._flows.get(joiner)
        if flow is not None:
            flow["seen"] = now
            self._send_control(
                flow["up"], "F %s %s:%d" % (self.token, joiner[0], joiner[1]))
            return flow
        up = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            up.bind((self.bind, 0))
        except OSError:
            up.close()
            return None
        up.setblocking(False)
        flow = {"up": up, "down": None, "seen": now}
        self._flows[joiner] = flow
        self._by_sock[up] = ("up", joiner)
        self._send_control(up, "F %s %s:%d" % (self.token, joiner[0], joiner[1]))
        return flow

    def _expire_flows(self, now):
        for joiner, flow in list(self._flows.items()):
            if now - flow["seen"] <= self.idle:
                continue
            self._flows.pop(joiner, None)
            self._by_sock.pop(flow["up"], None)
            for sock in (flow["up"], flow["down"]):
                if sock is not None:
                    self._by_sock.pop(sock, None)
                    try:
                        sock.close()
                    except OSError:
                        pass

    def _close(self):
        for flow in list(self._flows.values()):
            for sock in (flow["up"], flow["down"]):
                if sock is not None:
                    try:
                        sock.close()
                    except OSError:
                        pass
        self._flows.clear()
        self._by_sock.clear()
        if self._u0 is not None:
            try:
                self._u0.close()
            except OSError:
                pass
            self._u0 = None


class HostRoom:
    """Create (or adopt) a room, keep it alive and run the bridge."""

    def __init__(self, service_url, game_host="127.0.0.1", game_port=DEFAULT_GAME_PORT,
                 ttl=None, local=None, control=DEFAULT_CONTROL,
                 max_joiners=None, ca_file=None):
        self.service_url = service_url
        self.ca_file = ca_file
        self.game_host = game_host
        self.game_port = game_port
        self.ttl = ttl
        self.max_joiners = max_joiners
        self.local = local or (game_host, game_port)
        self.control = control
        self.room = None
        self.bridge = None
        self._heartbeat_stop = threading.Event()
        self._heartbeat_thread = None
        self._stopped = False
        self._lock = threading.Lock()

    @property
    def code(self):
        return self.room["code"] if self.room else None

    @property
    def relay_host(self):
        return self.room["relay"]["host"] if self.room else None

    @property
    def relay_port(self):
        return self.room["relay"]["port"] if self.room else None

    def start(self):
        with self._lock:
            if self.room is not None:
                return self
            kwargs = {"game_host": self.game_host,
                      "game_port": self.game_port, "ttl": self.ttl}
            if self.max_joiners is not None:
                kwargs["max_joiners"] = self.max_joiners
            if self.ca_file is not None:
                kwargs["ca_file"] = self.ca_file
            self.room = create_room(self.service_url, **kwargs)
        interval = float(self.room.get("heartbeat") or DEFAULT_TTL / 3.0)
        self._heartbeat_thread = threading.Thread(
            target=self._heartbeat_loop, args=(interval,), daemon=True,
            name="room-heartbeat-%s" % self.room["code"])
        self._heartbeat_thread.start()
        return self

    def start_bridge(self):
        if self.room is None:
            raise RelayError("the room has not been created")
        if self.bridge is not None:
            return self.bridge
        self.bridge = RoomBridge(self.service_url, self.room,
                                 local=self.local, control=self.control,
                                 ca_file=self.ca_file)
        self.bridge.start()
        return self.bridge

    def _room_credentials(self):
        room = self.room
        if not isinstance(room, dict):
            raise RelayError("the room has not been created")
        return room.get("code"), room.get("token")

    def kick(self, peer, timeout=10.0):
        code, token = self._room_credentials()
        return kick_peer(self.service_url, code, token, peer,
                         timeout=timeout, ca_file=self.ca_file)

    def ban(self, peer, reason="", ttl=DEFAULT_BAN_TTL, timeout=10.0):
        code, token = self._room_credentials()
        return ban_peer(self.service_url, code, token, peer, reason=reason,
                        ttl=ttl, timeout=timeout, ca_file=self.ca_file)

    def unban(self, peer, timeout=10.0):
        code, token = self._room_credentials()
        return unban_peer(self.service_url, code, token, peer,
                          timeout=timeout, ca_file=self.ca_file)

    def moderation(self, timeout=10.0):
        code, token = self._room_credentials()
        return get_moderation(self.service_url, code, token,
                              timeout=timeout, ca_file=self.ca_file)

    def _heartbeat_loop(self, interval):
        ca_kwargs = {} if self.ca_file is None else {"ca_file": self.ca_file}
        while not self._heartbeat_stop.wait(interval):
            try:
                heartbeat_room(self.service_url, self.room["code"],
                               self.room["token"], **ca_kwargs)
            except RelayError as exc:
                if getattr(exc, "status", None) == 404:
                    return

    def stop(self):
        with self._lock:
            if self._stopped:
                return
            self._stopped = True
        self._heartbeat_stop.set()
        if self.bridge is not None:
            self.bridge.stop()
        if self._heartbeat_thread is not None:
            self._heartbeat_thread.join(2.0)
            self._heartbeat_thread = None
        if self.room is not None:
            ca_kwargs = ({} if self.ca_file is None
                         else {"ca_file": self.ca_file})
            try:
                delete_room(self.service_url, self.room["code"],
                            self.room["token"], **ca_kwargs)
            except RelayError:
                pass


class HostMatch:
    """Create a room and its match record, keep it alive; no bridge."""

    def __init__(self, service_url, game_host="127.0.0.1", game_port=None,
                 ttl=None, max_joiners=None, ca_file=None):
        self.service_url = service_url
        self.ca_file = ca_file
        self.game_host = game_host
        self.game_port = game_port
        self.ttl = ttl
        self.max_joiners = max_joiners
        self.room = None
        self.match = None
        self._heartbeat_stop = threading.Event()
        self._heartbeat_thread = None
        self._stopped = False
        self._lock = threading.Lock()

    @property
    def code(self):
        return self.room["code"] if self.room else None

    @property
    def relay_host(self):
        return self.room["relay"]["host"] if self.room else None

    @property
    def relay_port(self):
        return self.room["relay"]["port"] if self.room else None

    @property
    def match_id(self):
        return self.match["id"] if self.match else None

    @property
    def match_port(self):
        return self.match["instance"]["port"] if self.match else None

    def start(self):
        with self._lock:
            if self.room is not None:
                return self
            kwargs = {"game_host": self.game_host,
                      "game_port": self.game_port, "ttl": self.ttl}
            if self.max_joiners is not None:
                kwargs["max_joiners"] = self.max_joiners
            if self.ca_file is not None:
                kwargs["ca_file"] = self.ca_file
            data = create_match(self.service_url, **kwargs)
            self.room = data["room"]
            self.match = data["match"]
        interval = float(self.room.get("heartbeat") or DEFAULT_TTL / 3.0)
        self._heartbeat_thread = threading.Thread(
            target=self._heartbeat_loop, args=(interval,), daemon=True,
            name="match-heartbeat-%s" % self.room["code"])
        self._heartbeat_thread.start()
        return self

    def _heartbeat_loop(self, interval):
        ca_kwargs = {} if self.ca_file is None else {"ca_file": self.ca_file}
        while not self._heartbeat_stop.wait(interval):
            try:
                heartbeat_room(self.service_url, self.room["code"],
                               self.room["token"], **ca_kwargs)
            except RelayError as exc:
                if getattr(exc, "status", None) == 404:
                    return

    def stop(self):
        with self._lock:
            if self._stopped:
                return
            self._stopped = True
        self._heartbeat_stop.set()
        if self._heartbeat_thread is not None:
            self._heartbeat_thread.join(2.0)
            self._heartbeat_thread = None
        if self.room is not None:
            ca_kwargs = ({} if self.ca_file is None
                         else {"ca_file": self.ca_file})
            try:
                delete_room(self.service_url, self.room["code"],
                            self.room["token"], **ca_kwargs)
            except RelayError:
                pass


def _service_base(service_url):
    if not isinstance(service_url, str) or not service_url.strip():
        raise RelayError("room service URL is required")
    return service_url.strip().rstrip("/")


def _bounded_tls_detail(text):
    text = str(text)
    if len(text) > ERROR_TEXT_LIMIT:
        text = text[:ERROR_TEXT_LIMIT - 3] + "..."
    return text


def _ssl_context_for(ca_file):
    if ca_file is None:
        context = ssl.create_default_context()
    else:
        if (not isinstance(ca_file, str) or not ca_file.strip()
                or any(ord(ch) < 32 or ord(ch) == 127 for ch in ca_file)):
            raise RelayError("CA file must be a non-empty path")
        path = ca_file.strip()
        try:
            context = ssl.create_default_context(cafile=path)
        except ssl.SSLError as exc:
            raise RelayError(
                "CA file is not a valid certificate bundle") from exc
        except (OSError, ValueError) as exc:
            raise RelayError("CA file is not readable") from exc
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.check_hostname = True
    context.verify_mode = ssl.CERT_REQUIRED
    return context


def _request(service_url, method, path, payload=None, headers=None,
             timeout=10.0, ca_file=None):
    base = _service_base(service_url)
    try:
        scheme = urllib.parse.urlsplit(base).scheme.lower()
    except ValueError:
        scheme = ""
    context = _ssl_context_for(ca_file) if scheme == "https" else None
    data = None
    request_headers = dict(headers or {})
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        request_headers.setdefault("Content-Type", "application/json")
    try:
        request = urllib.request.Request(base + path, data=data,
                                         headers=request_headers,
                                         method=method)
        if context is not None:
            response_cm = urllib.request.urlopen(
                request, timeout=timeout, context=context)
        else:
            response_cm = urllib.request.urlopen(request, timeout=timeout)
        with response_cm as response:
            status = response.status
            raw = response.read()
    except urllib.error.HTTPError as exc:
        try:
            raw = exc.read(ERROR_BODY_LIMIT + 1)
        except OSError:
            raw = b""
        finally:
            exc.close()          # an unclosed HTTPError leaks its response and warns on 3.12+
        if len(raw) > ERROR_BODY_LIMIT:
            body = {}
        else:
            try:
                body = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, ValueError):
                body = {}
        message = body.get("error") if isinstance(body, dict) else None
        if not isinstance(message, str):
            message = None
        if message is not None and len(message) > ERROR_TEXT_LIMIT:
            message = message[:ERROR_TEXT_LIMIT - 3] + "..."
        error_class = {403: BadToken, 404: UnknownRoom, 409: PortInUse,
                       503: ServiceFull,
                       413: BodyTooLarge}.get(exc.code, RelayError)
        raise error_class(message or ("room service returned HTTP %d" % exc.code)) from exc
    except urllib.error.URLError as exc:
        reason = exc.reason
        if isinstance(reason, ssl.SSLCertVerificationError):
            detail = getattr(reason, "verify_message", None) or str(reason)
            raise RelayError(
                "room service TLS certificate verification failed at %s: %s"
                % (base, _bounded_tls_detail(detail))) from exc
        if isinstance(reason, ssl.SSLError):
            raise RelayError(
                "room service TLS handshake failed at %s: %s"
                % (base, _bounded_tls_detail(str(reason)))) from exc
        raise RelayError("room service unreachable at %s: %s"
                         % (base, exc)) from exc
    except ssl.SSLCertVerificationError as exc:
        detail = getattr(exc, "verify_message", None) or str(exc)
        raise RelayError(
            "room service TLS certificate verification failed at %s: %s"
            % (base, _bounded_tls_detail(detail))) from exc
    except ssl.SSLError as exc:
        raise RelayError("room service TLS handshake failed at %s: %s"
                         % (base, _bounded_tls_detail(str(exc)))) from exc
    except (OSError, ValueError, UnicodeError,
            http.client.HTTPException) as exc:
        raise RelayError("room service unreachable at %s: %s" % (base, exc)) from exc
    if status == 204 or not raw:
        return None
    try:
        return json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise RelayError("room service returned an invalid reply")


def _moderation_request(service_url, method, path, token, payload=None,
                        timeout=10.0, ca_file=None):
    token = _validate_room_token(token)
    headers = {"X-Room-Token": token}
    ca_kwargs = {} if ca_file is None else {"ca_file": ca_file}
    try:
        if payload is None:
            data = _request(service_url, method, path, headers=headers,
                            timeout=timeout, **ca_kwargs)
        else:
            data = _request(service_url, method, path, payload, headers=headers,
                            timeout=timeout, **ca_kwargs)
    except RelayError as exc:
        message = str(exc)
        if token in message:
            raise type(exc)(message.replace(token, "[redacted]")) from None
        raise
    return data


def _is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def _is_count(value):
    return _is_int(value) and value >= 0


def _valid_browser_entry(entry):
    if not isinstance(entry, dict):
        return False
    if not _clean_field(entry.get("code")):
        return False
    if entry.get("state") not in ("open", "full"):
        return False
    for key in ("players", "reserved", "occupancy", "queue"):
        if not _is_count(entry.get(key)):
            return False
    if not _is_int(entry.get("max_joiners")) or entry["max_joiners"] < 1:
        return False
    for key in ("ttl", "expires_in"):
        value = entry.get(key)
        if (isinstance(value, bool)
                or not isinstance(value, (int, float))
                or not math.isfinite(value) or value < 0):
            return False
    for key in ("relay", "game"):
        endpoint = entry.get(key)
        if not isinstance(endpoint, dict):
            return False
        if not _clean_field(endpoint.get("host")):
            return False
        port = endpoint.get("port")
        if not _is_int(port) or not 1 <= port <= 65535:
            return False
    return True


def _queue_ticket_reply(data):
    invalid = "room service returned an invalid queue reply"
    if not isinstance(data, dict):
        raise RelayError(invalid)
    try:
        validate_queue_ticket(data.get("ticket"))
    except RelayError:
        raise RelayError(invalid)
    if not _clean_field(data.get("code")):
        raise RelayError(invalid)
    state = data.get("state")
    if state not in ("admitted", "queued"):
        raise RelayError(invalid)
    position = data.get("position")
    if state == "admitted":
        if position is not None:
            raise RelayError(invalid)
    elif not _is_count(position):
        raise RelayError(invalid)
    if not _is_count(data.get("queue")) or not _is_count(data.get("occupancy")):
        raise RelayError(invalid)
    if not _is_int(data.get("max_joiners")) or data["max_joiners"] < 1:
        raise RelayError(invalid)
    return data


def _leave_reply(data):
    invalid = "room service returned an invalid leave reply"
    if not isinstance(data, dict):
        raise RelayError(invalid)
    if data.get("ok") is not True:
        raise RelayError(invalid)
    try:
        validate_queue_ticket(data.get("ticket"))
    except RelayError:
        raise RelayError(invalid)
    if not _clean_field(data.get("code")):
        raise RelayError(invalid)
    if data.get("left") not in ("admitted", "queue"):
        raise RelayError(invalid)
    if not _is_count(data.get("queue")) or not _is_count(data.get("occupancy")):
        raise RelayError(invalid)
    if not _is_int(data.get("max_joiners")) or data["max_joiners"] < 1:
        raise RelayError(invalid)
    return data


_KICK_KEYS = {"ok", "peer", "joiners", "occupancy"}
_BAN_KEYS = {"ok", "ban", "ban_count", "max_bans"}
_BAN_ENTRY_KEYS = {"peer", "reason", "ttl", "expires_in"}
_UNBAN_KEYS = {"ok", "peer", "ban_count", "max_bans"}
_MODERATION_KEYS = {"code", "scope", "joiners", "joiner_count", "bans",
                    "ban_count", "max_bans"}


def _contains_token(value, token):
    if isinstance(value, str):
        return token in value
    if isinstance(value, dict):
        return any(_contains_token(key, token)
                   or _contains_token(item, token)
                   for key, item in value.items())
    if isinstance(value, list):
        return any(_contains_token(item, token) for item in value)
    return False


def _check_token_free(value, token, invalid):
    if _contains_token(value, token):
        raise RelayError(invalid)


def _valid_peer_target(value):
    if not isinstance(value, str):
        return False
    try:
        return validate_peer_address(value) == value
    except RelayError:
        return False


def _valid_ban_target(value):
    if not isinstance(value, str):
        return False
    try:
        return validate_ban_target(value) == value
    except RelayError:
        return False


def _valid_code(value):
    if not isinstance(value, str):
        return False
    try:
        return normalize_code(value) == value
    except RelayError:
        return False


def _valid_ban_entry(entry):
    if not isinstance(entry, dict) or set(entry) != _BAN_ENTRY_KEYS:
        return False
    if not _valid_ban_target(entry["peer"]):
        return False
    reason = entry["reason"]
    if not isinstance(reason, str):
        return False
    try:
        if validate_ban_reason(reason) != reason:
            return False
    except RelayError:
        return False
    try:
        validate_ban_ttl(entry["ttl"])
    except RelayError:
        return False
    expires_in = entry["expires_in"]
    if (isinstance(expires_in, bool)
            or not isinstance(expires_in, (int, float))):
        return False
    try:
        if not math.isfinite(float(expires_in)) or expires_in < 0:
            return False
    except (OverflowError, ValueError, TypeError):
        return False
    return True


def _kick_reply(data, token):
    invalid = "room service returned an invalid kick reply"
    if (not isinstance(data, dict) or set(data) != _KICK_KEYS
            or data["ok"] is not True
            or not _valid_peer_target(data["peer"])
            or not _is_count(data["joiners"])
            or not _is_count(data["occupancy"])
            or data["occupancy"] < data["joiners"]):
        raise RelayError(invalid)
    _check_token_free(data, token, invalid)
    return data


def _ban_reply(data, token):
    invalid = "room service returned an invalid ban reply"
    if (not isinstance(data, dict) or set(data) != _BAN_KEYS
            or data["ok"] is not True
            or not _valid_ban_entry(data["ban"])):
        raise RelayError(invalid)
    ban_count = data["ban_count"]
    max_bans = data["max_bans"]
    if (not _is_count(ban_count) or ban_count < 1
            or not _is_int(max_bans) or max_bans < 1
            or ban_count > max_bans):
        raise RelayError(invalid)
    _check_token_free(data, token, invalid)
    return data


def _unban_reply(data, token):
    invalid = "room service returned an invalid unban reply"
    if (not isinstance(data, dict) or set(data) != _UNBAN_KEYS
            or data["ok"] is not True
            or not _valid_ban_target(data["peer"])):
        raise RelayError(invalid)
    ban_count = data["ban_count"]
    max_bans = data["max_bans"]
    if (not _is_count(ban_count) or not _is_int(max_bans)
            or max_bans < 1 or ban_count > max_bans):
        raise RelayError(invalid)
    _check_token_free(data, token, invalid)
    return data


def _moderation_reply(data, token):
    invalid = "room service returned an invalid moderation reply"
    if (not isinstance(data, dict) or set(data) != _MODERATION_KEYS
            or not _valid_code(data["code"])
            or data["scope"] != "udp-relay"):
        raise RelayError(invalid)
    joiners = data["joiners"]
    if (not isinstance(joiners, list)
            or any(not _valid_peer_target(peer) for peer in joiners)):
        raise RelayError(invalid)
    joiner_count = data["joiner_count"]
    if (not _is_count(joiner_count)
            or joiner_count != len(joiners)):
        raise RelayError(invalid)
    bans = data["bans"]
    if (not isinstance(bans, list)
            or any(not _valid_ban_entry(entry) for entry in bans)):
        raise RelayError(invalid)
    ban_count = data["ban_count"]
    max_bans = data["max_bans"]
    if (not _is_count(ban_count) or ban_count != len(bans)
            or not _is_int(max_bans) or max_bans < 1
            or ban_count > max_bans):
        raise RelayError(invalid)
    _check_token_free(data, token, invalid)
    return data


def list_rooms(service_url, limit=None, timeout=10.0, ca_file=None):
    if limit is not None and (isinstance(limit, bool)
                              or not isinstance(limit, int) or limit < 1):
        raise RelayError("limit must be a positive integer")
    path = "/rooms" if limit is None else "/rooms?limit=%d" % limit
    ca_kwargs = {} if ca_file is None else {"ca_file": ca_file}
    data = _request(service_url, "GET", path, timeout=timeout, **ca_kwargs)
    invalid = "room service returned an invalid room list reply"
    if (not isinstance(data, dict) or not isinstance(data.get("rooms"), list)
            or not _is_count(data.get("count"))
            or not _is_count(data.get("max_rooms"))):
        raise RelayError(invalid)
    for entry in data["rooms"]:
        if not _valid_browser_entry(entry):
            raise RelayError(invalid)
    return data


def join_queue(service_url, code, player=None, timeout=10.0, ca_file=None):
    norm = normalize_code(code)
    payload = {}
    if player is not None:
        payload["player"] = validate_queue_player(player)
    ca_kwargs = {} if ca_file is None else {"ca_file": ca_file}
    data = _request(service_url, "POST", "/rooms/%s/queue" % norm, payload,
                    timeout=timeout, **ca_kwargs)
    return _queue_ticket_reply(data)


def queue_status(service_url, code, ticket, timeout=10.0, ca_file=None):
    norm = normalize_code(code)
    ticket = validate_queue_ticket(ticket)
    ca_kwargs = {} if ca_file is None else {"ca_file": ca_file}
    data = _request(service_url, "GET",
                    "/rooms/%s/queue/%s" % (norm, ticket), timeout=timeout,
                    **ca_kwargs)
    return _queue_ticket_reply(data)


def leave_queue(service_url, code, ticket, timeout=10.0, ca_file=None):
    norm = normalize_code(code)
    ticket = validate_queue_ticket(ticket)
    ca_kwargs = {} if ca_file is None else {"ca_file": ca_file}
    data = _request(service_url, "DELETE",
                    "/rooms/%s/queue/%s" % (norm, ticket), timeout=timeout,
                    **ca_kwargs)
    return _leave_reply(data)


def create_room(service_url, game_host="127.0.0.1", game_port=DEFAULT_GAME_PORT,
                ttl=None, timeout=10.0, max_joiners=None, ca_file=None):
    payload = {"game_host": game_host, "game_port": game_port}
    if ttl is not None:
        payload["ttl"] = ttl
    if max_joiners is not None:
        payload["max_joiners"] = max_joiners
    ca_kwargs = {} if ca_file is None else {"ca_file": ca_file}
    data = _request(service_url, "POST", "/rooms", payload, timeout=timeout,
                    **ca_kwargs)
    if not isinstance(data, dict) or "code" not in data:
        raise RelayError("room service returned an invalid create reply")
    return data


def lookup_room(service_url, code, timeout=10.0, ca_file=None):
    ca_kwargs = {} if ca_file is None else {"ca_file": ca_file}
    data = _request(service_url, "GET", "/rooms/" + str(code),
                    timeout=timeout, **ca_kwargs)
    if not isinstance(data, dict) or "relay" not in data:
        raise RelayError("room service returned an invalid lookup reply")
    return data


def heartbeat_room(service_url, code, token, timeout=10.0, ca_file=None):
    ca_kwargs = {} if ca_file is None else {"ca_file": ca_file}
    data = _request(service_url, "POST", "/rooms/%s/heartbeat" % code,
                    headers={"X-Room-Token": token}, timeout=timeout,
                    **ca_kwargs)
    if not isinstance(data, dict):
        raise RelayError("room service returned an invalid heartbeat reply")
    return data


def delete_room(service_url, code, token, timeout=10.0, ca_file=None):
    ca_kwargs = {} if ca_file is None else {"ca_file": ca_file}
    _request(service_url, "DELETE", "/rooms/" + str(code),
             headers={"X-Room-Token": token}, timeout=timeout, **ca_kwargs)


def create_match(service_url, game_host="127.0.0.1", game_port=None,
                 ttl=None, max_joiners=None, timeout=10.0, ca_file=None):
    payload = {"game_host": game_host}
    if game_port is not None:
        payload["game_port"] = game_port
    if ttl is not None:
        payload["ttl"] = ttl
    if max_joiners is not None:
        payload["max_joiners"] = max_joiners
    ca_kwargs = {} if ca_file is None else {"ca_file": ca_file}
    data = _request(service_url, "POST", "/matches", payload,
                    timeout=timeout, **ca_kwargs)
    if (not isinstance(data, dict) or "room" not in data
            or "match" not in data):
        raise RelayError("room service returned an invalid match reply")
    return data


def lookup_match(service_url, code, timeout=10.0, ca_file=None):
    ca_kwargs = {} if ca_file is None else {"ca_file": ca_file}
    data = _request(service_url, "GET", "/rooms/%s/match" % str(code),
                    timeout=timeout, **ca_kwargs)
    if not isinstance(data, dict):
        raise RelayError("room service returned an invalid match reply")
    return data


def kick_peer(service_url, code, token, peer, timeout=10.0, ca_file=None):
    norm = normalize_code(code)
    peer = validate_peer_address(peer)
    data = _moderation_request(service_url, "POST", "/rooms/%s/kick" % norm,
                               token, payload={"peer": peer},
                               timeout=timeout, ca_file=ca_file)
    return _kick_reply(data, token)


def ban_peer(service_url, code, token, peer, reason="", ttl=DEFAULT_BAN_TTL,
             timeout=10.0, ca_file=None):
    norm = normalize_code(code)
    peer = validate_ban_target(peer)
    reason = validate_ban_reason(reason)
    ttl = validate_ban_ttl(ttl)
    payload = {"peer": peer, "reason": reason, "ttl": ttl}
    data = _moderation_request(service_url, "POST", "/rooms/%s/ban" % norm,
                               token, payload=payload, timeout=timeout,
                               ca_file=ca_file)
    return _ban_reply(data, token)


def unban_peer(service_url, code, token, peer, timeout=10.0, ca_file=None):
    norm = normalize_code(code)
    peer = validate_ban_target(peer)
    encoded = urllib.parse.quote(peer, safe="")
    data = _moderation_request(service_url, "DELETE",
                               "/rooms/%s/ban/%s" % (norm, encoded), token,
                               timeout=timeout, ca_file=ca_file)
    return _unban_reply(data, token)


def get_moderation(service_url, code, token, timeout=10.0, ca_file=None):
    norm = normalize_code(code)
    data = _moderation_request(service_url, "GET",
                               "/rooms/%s/moderation" % norm, token,
                               timeout=timeout, ca_file=ca_file)
    return _moderation_reply(data, token)


class _TrustedProxyAction(argparse.Action):
    def __call__(self, parser, namespace, values, option_string=None):
        current = list(getattr(namespace, self.dest) or [])
        if len(current) >= MAX_TRUSTED_PROXIES:
            raise argparse.ArgumentError(self, TRUSTED_PROXIES_LIMIT_ERROR)
        try:
            canonical = validate_trusted_proxy(values)
        except RelayError as exc:
            raise argparse.ArgumentError(self, str(exc))
        current.append(canonical)
        setattr(namespace, self.dest, current)


def build_parser():
    parser = argparse.ArgumentParser(
        prog="rooms_relay.py",
        description="Room coordination service and UDP relay for hosted matches.")
    sub = parser.add_subparsers(dest="command")
    serve = sub.add_parser("serve", help="run the HTTP room API and the UDP relay")
    serve.add_argument("--http-bind", default=DEFAULT_HTTP_BIND)
    serve.add_argument("--http-port", type=int, default=DEFAULT_HTTP_PORT)
    serve.add_argument("--udp-bind", default=DEFAULT_UDP_BIND)
    serve.add_argument("--udp-port", type=int, default=DEFAULT_UDP_PORT)
    serve.add_argument("--udp-span", type=int, default=DEFAULT_UDP_SPAN)
    serve.add_argument("--ttl", type=float, default=DEFAULT_TTL)
    serve.add_argument("--max-joiners", type=int, default=DEFAULT_MAX_JOINERS)
    serve.add_argument("--max-rooms", type=int, default=DEFAULT_MAX_ROOMS)
    serve.add_argument("--match-port-min", type=int,
                       default=DEFAULT_MATCH_PORT_MIN,
                       help="lowest match port to allocate (default: %(default)s)")
    serve.add_argument("--match-port-max", type=int,
                       default=DEFAULT_MATCH_PORT_MAX,
                       help="highest match port to allocate (default: %(default)s)")
    serve.add_argument("--advertise", default=None,
                       help="host name joiners use for the relay (required behind NAT)")
    serve.add_argument("--http-rate", type=float, default=DEFAULT_HTTP_RATE,
                       help="HTTP requests per second per client IP "
                            "(default: %(default)s)")
    serve.add_argument("--http-burst", type=float, default=DEFAULT_HTTP_BURST,
                       help="HTTP burst tokens per client IP "
                            "(default: %(default)s)")
    serve.add_argument("--http-global-rate", type=float, default=None,
                       help="global HTTP requests per second across all "
                            "clients (requires --http-global-burst; "
                            "default: disabled)")
    serve.add_argument("--http-global-burst", type=float, default=None,
                       help="global HTTP burst tokens across all clients "
                            "(requires --http-global-rate; default: disabled)")
    serve.add_argument("--udp-rate", type=float, default=DEFAULT_UDP_RATE,
                       help="relay UDP datagrams per second per source address "
                            "(default: %(default)s)")
    serve.add_argument("--udp-burst", type=float, default=DEFAULT_UDP_BURST,
                       help="relay UDP burst tokens per source address "
                            "(default: %(default)s)")
    serve.add_argument("--rate-table-cap", type=int,
                       default=DEFAULT_RATE_TABLE_CAP,
                       help="maximum tracked addresses per rate-limit table "
                            "(default: %(default)s)")
    serve.add_argument("--trusted-proxy", dest="trusted_proxies",
                       metavar="IP_OR_CIDR", action=_TrustedProxyAction,
                       default=[],
                       help="trusted reverse-proxy IP/CIDR allowed to set "
                            "X-Forwarded-For (repeatable, max %d; "
                            "default: none)" % MAX_TRUSTED_PROXIES)
    serve.add_argument("--tls-cert", metavar="PATH", default=None,
                       help="TLS certificate PEM file for HTTPS "
                            "(requires --tls-key)")
    serve.add_argument("--tls-key", metavar="PATH", default=None,
                       help="TLS private key PEM file for HTTPS "
                            "(requires --tls-cert)")
    bridge = sub.add_parser("bridge", help="run a host bridge to a room")
    bridge.add_argument("--service", required=True, help="room service base URL")
    bridge.add_argument("--room", default=None, help="existing room code to host")
    bridge.add_argument("--token", default=None, help="host token for --room")
    bridge.add_argument("--local", default=DEFAULT_LOCAL,
                        help="local game address (default 127.0.0.1:7777)")
    bridge.add_argument("--ttl", type=float, default=DEFAULT_TTL)
    bridge.add_argument("--control", type=float, default=DEFAULT_CONTROL)
    bridge.add_argument("--service-ca", metavar="PATH", default=None,
                        help="CA certificate PEM file for an https room "
                             "service (default: system trust)")
    return parser


def _run_serve(args):
    service = RoomService(
        http_bind=args.http_bind, http_port=args.http_port,
        udp_bind=args.udp_bind, udp_port=args.udp_port,
        udp_span=args.udp_span, ttl=args.ttl,
        max_joiners=args.max_joiners, max_rooms=args.max_rooms,
        advertise=args.advertise,
        match_port_min=args.match_port_min,
        match_port_max=args.match_port_max,
        http_rate=args.http_rate, http_burst=args.http_burst,
        udp_rate=args.udp_rate, udp_burst=args.udp_burst,
        rate_table_cap=args.rate_table_cap,
        trusted_proxies=args.trusted_proxies,
        tls_cert=args.tls_cert, tls_key=args.tls_key,
        http_global_rate=args.http_global_rate,
        http_global_burst=args.http_global_burst)
    service.start()
    if args.udp_port:
        last = args.udp_port + max(1, args.udp_span) - 1
        udp_range = "%s:%d-%d" % (args.udp_bind, args.udp_port, last)
    else:
        udp_range = "%s:ephemeral" % args.udp_bind
    print("rooms and relay on %s, UDP %s, ttl %.0fs"
          % (service.base_url, udp_range, args.ttl), flush=True)
    try:
        while True:
            time.sleep(0.5)
    finally:
        service.stop()


def _run_bridge(args):
    local = parse_peer(args.local)
    if local is None:
        raise RelayError("invalid --local address: %r" % args.local)
    created = args.room is None
    extra = {} if args.service_ca is None else {"ca_file": args.service_ca}
    if created:
        room = create_room(args.service, game_host=local[0],
                           game_port=local[1], ttl=args.ttl, **extra)
    else:
        if not args.token:
            raise RelayError("--room requires --token")
        room = lookup_room(args.service, args.room, **extra)
        room["token"] = args.token
    stop = threading.Event()

    def heartbeat():
        interval = float(room.get("heartbeat") or DEFAULT_TTL / 3.0)
        while not stop.wait(interval):
            try:
                heartbeat_room(args.service, room["code"], room["token"],
                               **extra)
            except RelayError as exc:
                if getattr(exc, "status", None) == 404:
                    return

    threading.Thread(target=heartbeat, daemon=True,
                     name="rooms-heartbeat").start()
    bridge = RoomBridge(args.service, room, local=local, control=args.control,
                        ca_file=args.service_ca)
    bridge.start()
    print("room code: %s" % room["code"], flush=True)
    if created:
        print("token: %s" % room["token"], flush=True)
    print("relay: %s:%d" % (room["relay"]["host"], room["relay"]["port"]),
          flush=True)
    print("forwarding %s <-> %s" % (format_peer(local),
                                    format_peer((room["relay"]["host"],
                                                 room["relay"]["port"]))),
          flush=True)
    try:
        while True:
            time.sleep(0.5)
    finally:
        stop.set()
        bridge.stop()
        if created:
            try:
                delete_room(args.service, room["code"], room["token"], **extra)
            except RelayError:
                pass


def main(argv=None):
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
        if (args.command == "serve"
                and (args.tls_cert is None) != (args.tls_key is None)):
            parser.error("serve requires both --tls-cert and --tls-key")
        if args.command == "serve":
            if ((args.http_global_rate is None)
                    != (args.http_global_burst is None)):
                parser.error(GLOBAL_BUDGET_PARTIAL_ERROR)
            if args.http_global_rate is not None:
                try:
                    validate_http_global_budget(
                        args.http_global_rate, args.http_global_burst)
                except RelayError as exc:
                    parser.error(str(exc))
    except SystemExit as exc:
        return int(exc.code or 0)
    if not args.command:
        parser.print_usage(sys.stderr)
        print("rooms_relay.py: error: a command is required "
              "(serve or bridge)", file=sys.stderr)
        return 2
    try:
        if args.command == "serve":
            _run_serve(args)
            return 0
        if args.command == "bridge":
            _run_bridge(args)
            return 0
        print("error: unknown command %r" % args.command, file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("error: interrupted", file=sys.stderr)
        return 130
    except RelayError as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
