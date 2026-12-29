#!/usr/bin/env python3
"""Mod rules packs: the stream layer's server-authoritative rules as validated JSON.

A rules pack selects which of the game's catalogue mods appear in the stream layer and gives each
one a duration, weight and bingo group, plus the poll window. Packs are pinned to the pack schema
version and the supported game build, and carry a deterministic content hash. The stock pack is
built in code from the stream engine's transcribed template constants, so no pack behaves exactly
like today's rules.

Run:

    python3 tools/mod_packs.py validate PATH
    python3 tools/mod_packs.py stock

Stdlib only, Python 3.9 or newer. Importing the module does no work.
"""
import argparse
import hashlib
import json
import math
import os
import re
import stat
import sys

_TOOLS_DIR = os.path.dirname(os.path.abspath(__file__))
if _TOOLS_DIR not in sys.path:
    sys.path.insert(0, _TOOLS_DIR)

import stream_engine  # noqa: E402

PACK_SCHEMA_VERSION = 1
# sha256 of the supported Streamline.exe; matches launcher.SHIPPED_EXE_SHA256.
GAME_BUILD = "5b548cd1b6b0c803b043db467df8c8a4c03b302a2edece97c07f782396c9a422"
PACK_MAX_BYTES = 65536
PACK_MAX_MODS = len(stream_engine.CATALOGUE)
POLL_WINDOW_MIN = 1
POLL_WINDOW_MAX = 3600
DURATION_MIN = 1
DURATION_MAX = 3600
WEIGHT_MAX = 1000
PACK_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
TOP_KEYS = frozenset(("schema_version", "game_build", "id", "timing", "mods"))
TIMING_KEYS = frozenset(("poll_window_seconds",))
MOD_KEYS = frozenset(("id", "duration", "weight", "group"))


class PackError(ValueError):
    """A mod rules pack failed validation or could not be loaded."""


def _fail(detail, source=None):
    if source:
        return PackError("invalid mod pack: %s: %s" % (source, detail))
    return PackError("invalid mod pack: %s" % detail)


def _no_duplicates(pairs):
    value = {}
    for key, item in pairs:
        if key in value:
            raise _fail("duplicate JSON key %r" % key)
        value[key] = item
    return value


def _reject_constant(token):
    raise _fail("non-finite number %s is not allowed" % token)


def _number(value, field, low, high, source=None):
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise _fail("%s must be a finite number" % field, source)
    try:
        numeric = float(value)
    except (OverflowError, ValueError):
        raise _fail("%s must be a finite number" % field, source)
    if not math.isfinite(numeric):
        raise _fail("%s must be a finite number" % field, source)
    if numeric < low or numeric > high:
        raise _fail("%s must be in %s..%s (got %r)" % (field, low, high, value),
                    source)
    if isinstance(value, float) and value.is_integer():
        return int(value)
    return value


def _exact_keys(value, expected, field, source=None):
    if not isinstance(value, dict):
        raise _fail("%s must be an object" % field, source)
    keys = set(value)
    extra = sorted(keys - expected)
    if extra:
        raise _fail("%s: unknown field %r" % (field, extra[0]), source)
    missing = sorted(expected - keys)
    if missing:
        raise _fail("%s: missing field %r" % (field, missing[0]), source)


def _validate_document(document, source=None):
    _exact_keys(document, TOP_KEYS, "pack", source)

    schema_version = document["schema_version"]
    if (isinstance(schema_version, bool)
            or not isinstance(schema_version, int)
            or schema_version != PACK_SCHEMA_VERSION):
        raise _fail("schema_version must be %d (got %r)"
                    % (PACK_SCHEMA_VERSION, schema_version), source)

    game_build = document["game_build"]
    if not isinstance(game_build, str) or game_build != GAME_BUILD:
        raise _fail("game_build does not match supported build", source)

    pack_id = document["id"]
    if not isinstance(pack_id, str) or not PACK_ID_RE.fullmatch(pack_id):
        raise _fail("id must match ^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$", source)

    timing = document["timing"]
    _exact_keys(timing, TIMING_KEYS, "timing", source)
    poll_window = _number(timing["poll_window_seconds"],
                          "timing.poll_window_seconds",
                          POLL_WINDOW_MIN, POLL_WINDOW_MAX, source)

    raw_mods = document["mods"]
    if not isinstance(raw_mods, list):
        raise _fail("mods must be an array", source)
    if not 1 <= len(raw_mods) <= PACK_MAX_MODS:
        raise _fail("mods must contain 1..%d entries (got %d)"
                    % (PACK_MAX_MODS, len(raw_mods)), source)

    mods = []
    seen = set()
    for index, raw in enumerate(raw_mods):
        field = "mods[%d]" % index
        _exact_keys(raw, MOD_KEYS, field, source)
        mod_id = raw["id"]
        if not isinstance(mod_id, str) or mod_id not in stream_engine.CATALOGUE:
            raise _fail("%s.id: unknown mod id %r" % (field, mod_id), source)
        if mod_id in seen:
            raise _fail("%s.id: duplicate mod id %r" % (field, mod_id), source)
        seen.add(mod_id)
        duration = _number(raw["duration"], "%s.duration" % field,
                           DURATION_MIN, DURATION_MAX, source)
        weight = _number(raw["weight"], "%s.weight" % field,
                         0, WEIGHT_MAX, source)
        if weight <= 0:
            raise _fail("%s.weight must be > 0 and <= %d" % (field, WEIGHT_MAX),
                        source)
        group = raw["group"]
        if group is None:
            raise _fail("%s.group must be an integer in 1..4 (missing group)"
                        % field, source)
        if (isinstance(group, bool) or not isinstance(group, int)
                or group not in stream_engine.BINGO_SLOTS):
            raise _fail("%s.group must be an integer in 1..4 (missing group)"
                        % field, source)
        mods.append({"id": mod_id, "duration": duration,
                     "weight": weight, "group": group})

    return {
        "schema_version": PACK_SCHEMA_VERSION,
        "game_build": GAME_BUILD,
        "id": pack_id,
        "timing": {"poll_window_seconds": poll_window},
        "mods": mods,
    }


def _canonical_text(document):
    return json.dumps(document, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True)


def _hash_document(document):
    return hashlib.sha256(_canonical_text(document).encode("utf-8")).hexdigest()


class RulesPack:
    """A validated rules pack: membership, per-mod rules, window and hash."""

    def __init__(self, document, explicit=False):
        self.document = document
        self.id = document["id"]
        self.schema_version = document["schema_version"]
        self.game_build = document["game_build"]
        self.poll_window_seconds = document["timing"]["poll_window_seconds"]
        self.mods = {entry["id"]: dict(entry) for entry in document["mods"]}
        self.order = tuple(entry["id"] for entry in document["mods"])
        self.pack_hash = _hash_document(document)
        self.explicit = bool(explicit)

    def has_mod(self, mod):
        return mod in self.mods

    def duration(self, mod):
        return self.mods[mod]["duration"]

    def weight(self, mod):
        return self.mods[mod]["weight"]

    def group(self, mod):
        return self.mods[mod]["group"]

    def describe(self):
        return {
            "id": self.id,
            "schema_version": self.schema_version,
            "game_build": self.game_build,
            "hash": self.pack_hash,
        }

    def to_json(self):
        return json.dumps(self.document, indent=2, sort_keys=True) + "\n"


def _stock_document():
    mods = []
    for mod in stream_engine.GROUP_TAG:
        duration, weight = stream_engine.CATALOGUE[mod]
        mods.append({"id": mod, "duration": duration, "weight": weight,
                     "group": stream_engine.BINGO_GROUP[mod]})
    return {
        "schema_version": PACK_SCHEMA_VERSION,
        "game_build": GAME_BUILD,
        "id": "stock",
        "timing": {"poll_window_seconds": 25},
        "mods": mods,
    }


def _build_pack(document, explicit, source=None):
    return RulesPack(_validate_document(document, source), explicit=explicit)


STOCK_PACK = _build_pack(_stock_document(), explicit=False)


def env_mod_pack(env=None):
    """The configured pack path from GUL_MOD_PACK, or None when unset/blank."""
    source = os.environ if env is None else env
    raw = source.get("GUL_MOD_PACK")
    if not isinstance(raw, str):
        return None
    raw = raw.strip()
    return raw or None


def load_pack(path=None):
    """Load and validate a rules pack; None selects the built-in stock pack."""
    if path is None:
        return STOCK_PACK
    if not isinstance(path, str):
        raise _fail("path must be a string", repr(path))
    if not path.strip():
        raise _fail("path is required")
    try:
        info = os.stat(path)
    except OSError as exc:
        raise _fail("cannot read file: %s" % exc.strerror, path)
    if not stat.S_ISREG(info.st_mode):
        raise _fail("not a regular file", path)
    try:
        with open(path, "rb") as handle:
            raw = handle.read(PACK_MAX_BYTES + 1)
    except OSError as exc:
        raise _fail("cannot read file: %s" % exc.strerror, path)
    if len(raw) > PACK_MAX_BYTES:
        raise _fail("file is larger than %d bytes" % PACK_MAX_BYTES, path)
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise _fail("file is not valid UTF-8", path)
    try:
        document = json.loads(text, object_pairs_hook=_no_duplicates,
                              parse_constant=_reject_constant)
    except PackError as exc:
        raise _fail(str(exc)[len("invalid mod pack: "):], path)
    except RecursionError:
        raise _fail("JSON is nested too deeply", path)
    except ValueError as exc:
        raise _fail("malformed JSON: %s" % exc, path)
    return _build_pack(document, explicit=True, source=path)


def _validate_command(path):
    try:
        pack = load_pack(path)
    except PackError as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 1
    print("valid: %s %s" % (pack.id, pack.pack_hash))
    return 0


def _stock_command():
    sys.stdout.write(STOCK_PACK.to_json())
    return 0


def build_parser():
    parser = argparse.ArgumentParser(
        prog="mod_packs.py",
        description="Validate mod rules packs or print the stock pack.")
    sub = parser.add_subparsers(dest="command")
    validate_p = sub.add_parser("validate", help="validate a pack file")
    validate_p.add_argument("path", help="path to a JSON rules pack")
    sub.add_parser("stock", help="print the stock rules pack as JSON")
    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "validate":
        return _validate_command(args.path)
    if args.command == "stock":
        return _stock_command()
    parser.print_help(sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
