#!/usr/bin/env python3
"""One-command launcher for a local Restreamed match.

Detects and validates a Streamline install, prepares role-named patched copies
of the executable plus the listen ini and launcher settings, redirects the
pak's backend URL to a local mock service, and runs host or join sessions.

Standard library only, Python 3.9 or newer. Importing the module does no work
and never imports tkinter; the optional Tk GUI loads it inside run_gui().
"""
import argparse
import hashlib
import http.client
import ipaddress
import json
import math
import ntpath
import os
import posixpath
import queue
import re
import runpy
import signal
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid

SHIPPED_EXE_SIZE = 65996288
SHIPPED_EXE_SHA256 = "5b548cd1b6b0c803b043db467df8c8a4c03b302a2edece97c07f782396c9a422"
ORIGINAL_PAK_URL = "https://api.playstreamline.com"
PAK_URL_LEN = 30
LAST_ERROR_FILENAME = "last_error.txt"
DEFAULT_SERVICE_HOST = "127.0.0.1"
DEFAULT_SERVICE_PORT = 8096
DEFAULT_REGISTRY_URL = "http://127.0.0.1:8099/servers.txt"
DEFAULT_GAME_PORT = 7777
DEFAULT_AUDIENCE_BIND = "127.0.0.1"
DEFAULT_AUDIENCE_HOST = DEFAULT_AUDIENCE_BIND
DEFAULT_AUDIENCE_PORT = 8100
WILDCARD_HOSTS = frozenset(("0.0.0.0", "::", "::0", "[::]", "*"))
ENV_GAME_DIR = "RESTREAMED_GAME_DIR"
MIN_WATCH_INTERVAL = 0.1
MAX_WATCH_INTERVAL = 3600.0
WATCH_INTERVAL_ERROR = "watch interval must be between 0.1 and 3600 seconds"

DEFAULT_CONFIG = {
    "game_dir": None,
    "service_host": DEFAULT_SERVICE_HOST,
    "service_port": DEFAULT_SERVICE_PORT,
    "registry_url": DEFAULT_REGISTRY_URL,
    "original_pak_url": ORIGINAL_PAK_URL,
    "pak_url": None,
    "game_host": None,
    "game_port": DEFAULT_GAME_PORT,
    "room_service_url": None,
}

LISTEN_INI_BYTES = (
    b"[/Script/EngineSettings.GameMapsSettings]\n"
    b"GameDefaultMap=/Game/Maps/GameCon/GameCon_PersistentLevel\n"
    b"LocalMapOptions=?game=Tag?listen?IsHost=true?"
    b"PlayerSessionID=host-1\n")
SETTINGS_INI_BYTES = (
    b"[/Script/hns.SLUserSettings]\n"
    b"Version=5\n"
    b"FirstMatchData=(PlayedFirstQuickMatch=True,SeenGhost=False,"
    b"PlayedTutorial=True)\n")


class LauncherError(Exception):
    """A launcher failure with a user-facing message."""


def default_config_dir(env=None, platform_name=None):
    env = os.environ if env is None else env
    platform_name = sys.platform if platform_name is None else platform_name
    if os.name == "nt" or platform_name.startswith("win"):
        appdata = env.get("APPDATA")
        if appdata:
            return ntpath.join(appdata, "Restreamed")
        home = env.get("USERPROFILE") or env.get("HOME")
        if home:
            return ntpath.join(home, ".config", "restreamed")
        return ntpath.expanduser("~/.config/restreamed")
    xdg = env.get("XDG_CONFIG_HOME")
    if xdg:
        return posixpath.join(xdg, "restreamed")
    home = env.get("HOME")
    if home:
        return posixpath.join(home, ".config", "restreamed")
    return posixpath.expanduser("~/.config/restreamed")


def default_config_path(env=None, platform_name=None):
    return os.path.join(default_config_dir(env=env, platform_name=platform_name),
                        "launcher.json")


def config_dir_for(config_path):
    if not config_path:
        return default_config_dir()
    return os.path.dirname(os.path.abspath(os.path.expanduser(config_path)))


def last_error_path(config_path):
    return os.path.join(config_dir_for(config_path), LAST_ERROR_FILENAME)


def _record_last_error(config_path, message, clock=None):
    """Persist the latest launcher failure without masking the real error."""
    try:
        text = str(message)
        if not text.startswith("error: "):
            text = "error: " + text
        when = time.time() if clock is None else clock
        stamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(when))
        data = ("%s %s" % (stamp, text)).encode("utf-8", errors="replace")
        limit = 4096
        if len(data) > limit:
            marker = b"... [truncated]"
            data = data[:max(0, limit - len(marker))] + marker
        path = last_error_path(config_path)
        parent = os.path.dirname(path)
        if parent:
            os.makedirs(parent, exist_ok=True)
        tmp = path + ".tmp"
        with open(tmp, "wb") as handle:
            handle.write(data)
        os.replace(tmp, path)
    except (OSError, ValueError, TypeError):
        pass


def validate_service_host(host):
    if not isinstance(host, str) or not host.strip():
        raise LauncherError("service host is required")
    value = host.strip()
    if value in ("0.0.0.0", "::", "::0", "[::]", "*"):
        raise LauncherError(
            "service host must be a dialable address; use 127.0.0.1 or a LAN IP; "
            "the mock still binds 0.0.0.0 via GUL_BIND")
    return value


def validate_port(port, label="port"):
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise LauncherError("invalid %s: %r (expected 1-65535)" % (label, port))
    return port


def service_base_url(host, port):
    host = validate_service_host(host)
    validate_port(port, "service port")
    return "http://%s:%d" % (host, port)


def validate_audience_bind(host):
    if not isinstance(host, str) or not host.strip():
        raise LauncherError("audience bind host is required")
    return host.strip()


def audience_url(host, port, advertise=None):
    host = validate_audience_bind(host)
    validate_port(port, "audience port")
    if advertise is not None:
        if not isinstance(advertise, str) or not advertise.strip():
            raise LauncherError("audience advertise host must be a non-empty string")
        advertise = advertise.strip()
        if advertise in WILDCARD_HOSTS:
            raise LauncherError("audience advertise host must be dialable")
    if host in WILDCARD_HOSTS and not advertise:
        raise LauncherError(
            "--audience-advertise is required when --audience-bind is a "
            "wildcard address")
    return "http://%s:%d/" % (advertise or host, port)


def pad_pak_url(base):
    if not isinstance(base, str) or not base:
        raise LauncherError("pak URL target must be a non-empty string")
    encoded = base.encode("utf-8")
    if len(encoded) > PAK_URL_LEN:
        raise LauncherError(
            "backend URL target is %d bytes, longer than the %d-byte pak URL "
            "limit; use a shorter service host or port" % (len(encoded), PAK_URL_LEN))
    return base + "/" * (PAK_URL_LEN - len(encoded))


def listen_ini_bytes():
    return LISTEN_INI_BYTES


def settings_ini_bytes():
    return SETTINGS_INI_BYTES


def write_bytes_if_changed(path, data):
    parent = os.path.dirname(os.path.abspath(path))
    if parent:
        os.makedirs(parent, exist_ok=True)
    if os.path.exists(path):
        try:
            with open(path, "rb") as handle:
                if handle.read() == data:
                    return False
        except OSError:
            pass
    tmp = path + ".tmp"
    with open(tmp, "wb") as handle:
        handle.write(data)
    os.replace(tmp, path)
    return True


def load_config(path):
    config = dict(DEFAULT_CONFIG)
    if os.path.exists(path):
        try:
            with open(path, "r", encoding="utf-8") as handle:
                data = json.load(handle)
        except (OSError, ValueError) as exc:
            raise LauncherError("cannot read config %s: %s" % (path, exc)) from exc
        if not isinstance(data, dict):
            raise LauncherError("config %s must be a JSON object" % path)
        for key, value in data.items():
            config[key] = value
    if config.get("service_host") is not None:
        config["service_host"] = validate_service_host(config["service_host"])
    if config.get("service_port") is not None:
        validate_port(config["service_port"], "service port")
    if config.get("game_port") is not None:
        validate_port(config["game_port"], "game port")
    if config.get("room_service_url") is not None:
        value = config["room_service_url"]
        if not isinstance(value, str) or not value.strip():
            raise LauncherError("room service URL must be a non-empty string")
    if config.get("room_service_ca") is not None:
        value = config["room_service_ca"]
        if not isinstance(value, str) or not value.strip():
            raise LauncherError(
                "room service CA file must be a non-empty string")
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
            raise LauncherError(
                "room service CA file must not contain control characters")
    return config


def save_config(path, config):
    parent = os.path.dirname(os.path.abspath(path))
    if parent:
        os.makedirs(parent, exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as handle:
        json.dump(config, handle, indent=2)
        handle.write("\n")
    os.replace(tmp, path)


def build_parser():
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--config", default=argparse.SUPPRESS,
                        help="path to the launcher config file")
    common.add_argument("--game-dir", default=argparse.SUPPRESS,
                        help="Streamline install directory")
    parser = argparse.ArgumentParser(
        prog="launcher.py",
        description="Prepare and run a local Restreamed host or join session.",
        parents=[common])
    parser.add_argument("--gui", action="store_true",
                        help="open the optional Tk GUI (use alone)")
    sub = parser.add_subparsers(dest="command")

    sub.add_parser("detect", parents=[common],
                   help="find and validate the Streamline install")

    prepare_p = sub.add_parser("prepare", parents=[common],
                               help="prepare role executables, listen ini and patched pak")
    prepare_p.add_argument("--service-host", default=None)
    prepare_p.add_argument("--service-port", type=int, default=None)
    prepare_p.add_argument("--restore-pak", action="store_true")

    host_p = sub.add_parser("host", parents=[common],
                            help="start a local mock and host a match")
    host_p.add_argument("--service-host", default=None)
    host_p.add_argument("--service-port", type=int, default=None)
    host_p.add_argument("--game-host", default=None)
    host_p.add_argument("--game-port", type=int, default=None)
    host_p.add_argument("--room-service", default=None,
                        help="create a room on this room service URL for internet play")
    host_p.add_argument("--room-service-ca", metavar="PATH", default=None,
                        help="CA certificate PEM file for an https room "
                             "service (default: config room_service_ca or "
                             "system trust)")
    host_p.add_argument("--audience", action="store_true",
                        help="start the local audience vote page and print its URL")
    host_p.add_argument("--audience-bind", default=DEFAULT_AUDIENCE_BIND,
                        help="interface for the audience vote page (default: %(default)s)")
    host_p.add_argument("--audience-port", type=int,
                        default=DEFAULT_AUDIENCE_PORT,
                        help="port for the audience vote page (default: %(default)s)")
    host_p.add_argument("--audience-advertise", default=None,
                        help="host name printed in the audience URL (required with a wildcard bind)")
    host_p.add_argument("--audience-channel", default=None,
                        help="stream channel for the audience page (default: GUL_STREAM_CHANNEL or local)")
    host_p.add_argument("--mod-pack", default=None,
                        help="JSON mod rules pack for stream rotation and audience "
                             "(default: GUL_MOD_PACK or the stock rules)")
    host_p.add_argument("--no-game", action="store_true",
                        help="start the mock service and optional audience/room "
                             "match record without a game process or game install")
    host_p.add_argument("--max-joiners", type=int, default=None,
                        help="per-room capacity 1-16 for --room-service "
                             "(default: room service default)")

    join_p = sub.add_parser("join", parents=[common],
                            help="start a local mock and join a match")
    join_p.add_argument("--host", default=None)
    join_p.add_argument("--port", type=int, default=None)
    join_p.add_argument("--server", default=None)
    join_p.add_argument("--registry-url", default=None)
    join_p.add_argument("--service-host", default=None)
    join_p.add_argument("--service-port", type=int, default=None)
    join_p.add_argument("--room", default=None,
                        help="join by room code through a room service")
    join_p.add_argument("--room-service", default=None,
                        help="room service URL for --room")
    join_p.add_argument("--room-service-ca", metavar="PATH", default=None,
                        help="CA certificate PEM file for an https room "
                             "service (default: config room_service_ca or "
                             "system trust)")

    servers_p = sub.add_parser("servers", parents=[common],
                               help="list community servers from the registry")
    servers_p.add_argument("--registry-url", default=None)

    rooms_p = sub.add_parser("rooms", parents=[common],
                             help="list live rooms on a room service")
    rooms_p.add_argument("--room-service", default=None,
                         help="room service URL (default: config room_service_url)")
    rooms_p.add_argument("--room-service-ca", metavar="PATH", default=None,
                         help="CA certificate PEM file for an https room "
                              "service (default: config room_service_ca or "
                              "system trust)")
    rooms_p.add_argument("--limit", type=int, default=None,
                         help="maximum rooms to list (1 to the service "
                              "max_rooms, default: all)")
    rooms_p.add_argument("--json", action="store_true",
                         help="print one JSON object instead of "
                              "human-readable lines")
    rooms_p.add_argument("--watch", metavar="SECONDS",
                         type=_watch_interval_argument, default=None,
                         help="auto-refresh every SECONDS (0.1-3600) "
                              "until interrupted")

    queue_p = sub.add_parser("queue", parents=[common],
                             help="join, check or leave a room queue")
    queue_p.add_argument("--room", required=True, help="room code")
    queue_p.add_argument("--room-service", default=None,
                         help="room service URL (default: config room_service_url)")
    queue_p.add_argument("--room-service-ca", metavar="PATH", default=None,
                         help="CA certificate PEM file for an https room "
                              "service (default: config room_service_ca or "
                              "system trust)")
    action = queue_p.add_mutually_exclusive_group(required=True)
    action.add_argument("--join", action="store_true",
                        help="join the room queue (admit or wait)")
    action.add_argument("--status", metavar="TICKET", default=None,
                        help="show queue status for TICKET")
    action.add_argument("--leave", metavar="TICKET", default=None,
                        help="leave the queue or release an admitted "
                             "reservation for TICKET")
    queue_p.add_argument("--player", default=None,
                         help="player id for --join "
                              "(^[A-Za-z0-9_.-]{1,64}$)")
    queue_p.add_argument("--json", action="store_true",
                         help="print one JSON object instead of "
                              "human-readable lines")

    sub.add_parser("stop", parents=[common],
                   help="stop a launcher-owned session from its state file")
    return parser


_VDF_PAIR = re.compile(
    r'^\s*"((?:\\.|[^"\\])*)"\s+"((?:\\.|[^"\\])*)"', re.M)


def _unescape_vdf(value):
    return re.sub(r"\\(.)", r"\1", value)


def parse_library_folders(vdf_text):
    folders = []
    seen = set()
    for match in _VDF_PAIR.finditer(vdf_text or ""):
        key, value = match.group(1), match.group(2)
        if key.lower() != "path" and not key.isdigit():
            continue
        folder = _unescape_vdf(value)
        if not folder or folder in seen:
            continue
        seen.add(folder)
        folders.append(folder)
    return folders


def steam_game_candidates(steam_root, folders):
    roots = []
    for folder in [steam_root] + list(folders or []):
        if folder and folder not in roots:
            roots.append(folder)
    return [os.path.join(folder, "steamapps", "common", "Streamline")
            for folder in roots]


def windows_steam_root(env=None):
    if os.name != "nt":
        return None
    try:
        import winreg
    except ImportError:
        return None
    probes = (
        (winreg.HKEY_LOCAL_MACHINE,
         r"SOFTWARE\WOW6432Node\Valve\Steam", "InstallPath"),
        (winreg.HKEY_LOCAL_MACHINE,
         r"SOFTWARE\Valve\Steam", "InstallPath"),
        (winreg.HKEY_CURRENT_USER,
         r"Software\Valve\Steam", "SteamPath"),
    )
    for hive, key_name, value_name in probes:
        try:
            with winreg.OpenKey(hive, key_name) as key:
                value, _kind = winreg.QueryValueEx(key, value_name)
                if value:
                    return value
        except OSError:
            continue
    return None


def find_game_dir(explicit=None, env=None, config=None, platform_name=None,
                  steam_roots=None):
    if explicit:
        return explicit
    env = os.environ if env is None else env
    override = env.get(ENV_GAME_DIR)
    if override:
        return override
    if config:
        if isinstance(config, dict):
            configured = config.get("game_dir")
        elif isinstance(config, str):
            configured = config
        else:
            configured = None
        if configured:
            return configured
    platform_name = sys.platform if platform_name is None else platform_name
    roots = steam_roots
    if roots is None:
        if os.name == "nt" or platform_name.startswith("win"):
            root = windows_steam_root(env)
            roots = [root] if root else []
        else:
            roots = []
    roots = [root for root in roots if root]
    folders = []
    for root in roots:
        for vdf in (os.path.join(root, "steamapps", "libraryfolders.vdf"),
                    os.path.join(root, "config", "libraryfolders.vdf"),
                    os.path.join(root, "libraryfolders.vdf")):
            if not os.path.isfile(vdf):
                continue
            try:
                with open(vdf, "r", encoding="utf-8", errors="replace") as handle:
                    folders.extend(parse_library_folders(handle.read()))
            except OSError:
                continue
            break
    all_folders = []
    for folder in roots + folders:
        if folder and folder not in all_folders:
            all_folders.append(folder)
    for candidate in steam_game_candidates([], all_folders):
        if os.path.isdir(candidate):
            return candidate
    return None


def install_paths(game_dir):
    win64 = os.path.join(game_dir, "hns", "Binaries", "Win64")
    return {
        "game_dir": game_dir,
        "win64_dir": win64,
        "exe": os.path.join(win64, "Streamline.exe"),
        "host_exe": os.path.join(win64, "Streamline.host.exe"),
        "play_exe": os.path.join(win64, "Streamline.play.exe"),
        "listen_ini": os.path.join(win64, "listen.ini"),
        "pak": os.path.join(game_dir, "hns", "Content", "Paks",
                            "hns-WindowsNoEditor.pak"),
    }


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        while True:
            chunk = handle.read(1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def validate_install(game_dir, *, expected_size=SHIPPED_EXE_SIZE,
                     expected_sha256=SHIPPED_EXE_SHA256, digest_fn=sha256_file):
    paths = install_paths(game_dir)
    exe = paths["exe"]
    if not os.path.isfile(exe):
        raise LauncherError("Streamline.exe not found: %s" % exe)
    size = os.path.getsize(exe)
    if size != expected_size:
        raise LauncherError(
            "unsupported Streamline.exe: size %d, expected %d (%s)"
            % (size, expected_size, exe))
    actual_sha = digest_fn(exe)
    if actual_sha != expected_sha256:
        raise LauncherError(
            "unsupported Streamline.exe: sha256 %s does not match expected %s (%s)"
            % (actual_sha, expected_sha256, exe))
    pak = paths["pak"]
    if not os.path.isfile(pak):
        raise LauncherError("pak file not found: %s" % pak)
    return {
        "game_dir": game_dir,
        "exe": exe,
        "pak": pak,
        "size": size,
        "sha256": actual_sha,
    }


def _config_path_from_args(args):
    raw = getattr(args, "config", None)
    if raw:
        return os.path.abspath(os.path.expanduser(raw))
    return default_config_path()


def resource_root():
    if getattr(sys, "frozen", False):
        meipass = getattr(sys, "_MEIPASS", None)
        if meipass:
            return os.path.abspath(meipass)
        return os.path.dirname(os.path.abspath(sys.executable))
    return os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def mock_script_path():
    return os.path.join(resource_root(), "mock_appserver.py")


def tools_dir():
    if getattr(sys, "frozen", False):
        return os.path.join(resource_root(), "tools")
    return os.path.dirname(os.path.abspath(__file__))


def _sibling(name):
    directory = tools_dir()
    if directory not in sys.path:
        sys.path.insert(0, directory)
    return __import__(name)


def _error_types(module_name, class_name):
    try:
        module = _sibling(module_name)
    except Exception:
        return ()
    value = getattr(module, class_name, None)
    if isinstance(value, type) and issubclass(value, Exception):
        return (value,)
    return ()


def _default_patch_exe(src, dst, profile):
    patch_client = _sibling("patch_client")
    return patch_client.apply_file(src, dst, patch_client.PROFILES[profile])


def _default_verify_exe(path, profile):
    patch_client = _sibling("patch_client")
    try:
        ok, _rows = patch_client.verify_file(path, patch_client.PROFILES[profile])
        return bool(ok)
    except (patch_client.PatchError, OSError):
        return False


def _default_patch_pak(path, old, new):
    module = _sibling("pak_patch_url")
    return module.patch_pak(path, old, new)


def _pak_bytes(value, label):
    if isinstance(value, bytes):
        data = value
    elif isinstance(value, str):
        data = value.encode("utf-8")
    else:
        raise LauncherError("%s must be a string" % label)
    return data


def prepare(game_dir, cfg, *, service_host=None, service_port=None,
            restore_pak=False, validate=None, patch_exe=None, verify_exe=None,
            patch_pak=None, config_path=None):
    cfg_in = dict(DEFAULT_CONFIG)
    if cfg:
        cfg_in.update(cfg)
    host = service_host if service_host is not None else cfg_in.get("service_host")
    port = service_port if service_port is not None else cfg_in.get("service_port")
    host = validate_service_host(host)
    port = validate_port(port, "service port")
    base_url = service_base_url(host, port)
    padded_target = pad_pak_url(base_url)
    original_value = cfg_in.get("original_pak_url") or ORIGINAL_PAK_URL
    original_bytes = _pak_bytes(original_value, "original_pak_url")
    if len(original_bytes) != PAK_URL_LEN:
        raise LauncherError(
            "original_pak_url must be %d bytes, got %d"
            % (PAK_URL_LEN, len(original_bytes)))
    original_str = (original_value.decode("utf-8")
                    if isinstance(original_value, bytes) else original_value)

    validate_fn = validate or validate_install
    patch_exe_fn = patch_exe or _default_patch_exe
    verify_exe_fn = verify_exe or _default_verify_exe
    patch_pak_fn = patch_pak or _default_patch_pak
    pak_module = _sibling("pak_patch_url")
    pak_error = _error_types("pak_patch_url", "PakError")
    patch_error = _error_types("patch_client", "PatchError")
    config_dir = (config_dir_for(config_path) if config_path
                  else default_config_dir())
    paths = install_paths(game_dir)

    try:
        validate_fn(game_dir)
    except LauncherError:
        raise
    except (OSError,) + patch_error + pak_error as exc:
        raise LauncherError("cannot validate install %s: %s"
                            % (game_dir, exc)) from exc

    actions = []
    role_exes = {}
    for profile, key in (("host-play", "host_exe"), ("play", "play_exe")):
        src = paths["exe"]
        dst = paths[key]
        verified = False
        if os.path.exists(dst):
            try:
                verified = bool(verify_exe_fn(dst, profile))
            except (OSError,) + patch_error:
                verified = False
            except LauncherError:
                raise
            except Exception as exc:
                raise LauncherError("cannot verify %s (%s): %s"
                                    % (dst, profile, exc)) from exc
        if verified:
            role_exes[profile] = "skipped"
            actions.append("skipped %s (verified)" % dst)
        else:
            try:
                patch_exe_fn(src, dst, profile)
            except (OSError,) + patch_error as exc:
                raise LauncherError(
                    "cannot patch %s -> %s (%s): %s"
                    % (src, dst, profile, exc)) from exc
            role_exes[profile] = "created"
            actions.append("created %s (%s)" % (dst, profile))

    try:
        listen_changed = write_bytes_if_changed(paths["listen_ini"],
                                                LISTEN_INI_BYTES)
    except OSError as exc:
        raise LauncherError("cannot write %s: %s"
                            % (paths["listen_ini"], exc)) from exc
    actions.append(("wrote " if listen_changed else "kept ")
                   + paths["listen_ini"])

    settings_path = os.path.join(config_dir, "gameusersettings.ini")
    try:
        if os.path.exists(settings_path):
            settings_changed = False
        else:
            settings_changed = write_bytes_if_changed(settings_path,
                                                      SETTINGS_INI_BYTES)
    except OSError as exc:
        raise LauncherError("cannot write %s: %s"
                            % (settings_path, exc)) from exc
    actions.append(("wrote " if settings_changed else "kept ")
                   + settings_path)

    pak_path = paths["pak"]
    prior = cfg_in.get("pak_url")
    prior_str = None
    prior_bytes = None
    if prior:
        prior_bytes = _pak_bytes(prior, "pak_url")
        prior_str = prior.decode("utf-8") if isinstance(prior, bytes) else prior
    try:
        original_count = pak_module.count_occurrences(pak_path, original_bytes)
        target_count = pak_module.count_occurrences(pak_path,
                                                    padded_target.encode("utf-8"))
        prior_count = 0
        if (prior_bytes and prior_bytes != original_bytes
                and prior_bytes != padded_target.encode("utf-8")):
            prior_count = pak_module.count_occurrences(pak_path, prior_bytes)
    except pak_error as exc:
        raise LauncherError("cannot inspect pak %s: %s"
                            % (pak_path, exc)) from exc
    except OSError as exc:
        raise LauncherError("cannot inspect pak %s: %s"
                            % (pak_path, exc)) from exc

    try:
        if restore_pak:
            current_urls = []
            if prior_count:
                current_urls.append(prior_str)
            if (target_count and padded_target != original_str
                    and padded_target not in current_urls):
                current_urls.append(padded_target)
            if current_urls:
                pak_info = None
                for current_url in current_urls:
                    pak_info = patch_pak_fn(pak_path, current_url, original_str)
                new_pak_url = None
                actions.append("restored pak URL to the original URL")
            elif original_count:
                pak_info = patch_pak_fn(pak_path, None, None)
                new_pak_url = None
                actions.append("kept original pak URL; hashes verified")
            else:
                raise LauncherError(
                    "pak contains neither the original URL nor a known "
                    "launcher target; cannot restore: %s" % pak_path)
        else:
            if original_count:
                pak_info = patch_pak_fn(pak_path, original_str, padded_target)
                new_pak_url = padded_target
                actions.append("patched pak URL -> %s" % padded_target)
            elif target_count:
                pak_info = patch_pak_fn(pak_path, None, None)
                new_pak_url = padded_target
                actions.append("kept patched pak URL (%s); hashes verified"
                               % padded_target)
            elif prior_count:
                pak_info = patch_pak_fn(pak_path, prior_str, padded_target)
                new_pak_url = padded_target
                actions.append("patched pak URL %s -> %s"
                               % (prior_str, padded_target))
            else:
                raise LauncherError(
                    "pak contains neither the original URL nor the target "
                    "URL %s; refusing to patch: %s" % (padded_target, pak_path))
    except LauncherError:
        raise
    except (OSError,) + pak_error as exc:
        raise LauncherError("cannot patch pak %s: %s"
                            % (pak_path, exc)) from exc

    new_cfg = dict(cfg_in)
    new_cfg["game_dir"] = game_dir
    new_cfg["service_host"] = host
    new_cfg["service_port"] = port
    new_cfg["original_pak_url"] = original_str
    new_cfg["pak_url"] = new_pak_url
    if config_path:
        try:
            save_config(config_path, new_cfg)
        except OSError as exc:
            raise LauncherError("cannot save config %s: %s"
                                % (config_path, exc)) from exc
        actions.append("saved config %s" % config_path)

    return {
        "game_dir": game_dir,
        "paths": paths,
        "config": new_cfg,
        "actions": actions,
        "role_exes": role_exes,
        "pak": pak_info,
        "service_base_url": base_url,
        "pak_url": padded_target,
        "settings_ini": settings_path,
        "restored": bool(restore_pak),
    }


def cmd_prepare(config_path, args):
    config = load_config(config_path)
    game_dir = find_game_dir(explicit=getattr(args, "game_dir", None),
                             env=os.environ, config=config)
    if not game_dir:
        raise LauncherError(
            "Streamline install not found: pass --game-dir, set %s, "
            "or configure game_dir" % ENV_GAME_DIR)
    result = prepare(
        game_dir, config, service_host=getattr(args, "service_host", None),
        service_port=getattr(args, "service_port", None),
        restore_pak=bool(getattr(args, "restore_pak", False)),
        config_path=config_path)
    for action in result["actions"]:
        print(action)
    if result["restored"]:
        print("pak restored to the original URL")
    else:
        print("restore the original pak with: "
              "python3 tools/launcher.py prepare --restore-pak")
    return 0


def build_mock_env(base_env, base_url, game_host, game_port, log_path,
                   bind="0.0.0.0", mod_pack=None):
    env = dict(base_env or {})
    env.update({
        "GUL_BASE": str(base_url),
        "GUL_BIND": str(bind),
        "GUL_GAME_HOST": str(game_host),
        "GUL_GAME_PORT": str(game_port),
        "GUL_LOG": os.fspath(log_path),
    })
    if mod_pack is not None:
        env["GUL_MOD_PACK"] = os.fspath(mod_pack)
    return env


def service_health(base_url, timeout=1.0):
    url = base_url.rstrip("/") + "/"
    try:
        with urllib.request.urlopen(url, timeout=timeout) as response:
            status = getattr(response, "status", None)
            if status is None and hasattr(response, "getcode"):
                status = response.getcode()
            response.read(64)
            return status == 200
    except (urllib.error.URLError, OSError, ValueError,
            http.client.HTTPException):
        return False


def wait_for_service(base_url, timeout=10.0, interval=0.05, health_fn=None,
                     clock=None, sleep=None):
    health = health_fn or service_health
    now = clock or time.monotonic
    sleeper = sleep or time.sleep
    deadline = now() + max(0.0, timeout)
    while True:
        if health(base_url):
            return True
        remaining = deadline - now()
        if remaining <= 0:
            return False
        sleeper(min(interval, remaining))


def _read_log_tail(path, limit=800):
    try:
        with open(path, "rb") as handle:
            handle.seek(0, os.SEEK_END)
            size = handle.tell()
            handle.seek(max(0, size - limit))
            return handle.read().decode("utf-8", "replace").strip()
    except OSError:
        return ""


def process_identity(pid):
    if not isinstance(pid, int) or pid <= 0:
        return None
    if os.name == "nt":
        script = (
            "$p = Get-CimInstance Win32_Process -Filter 'ProcessId=%d'; "
            "if ($p) { [pscustomobject]@{ started = $p.CreationDate.ToString('o'); "
            "command = $p.CommandLine; image = $p.ExecutablePath } | "
            "ConvertTo-Json -Compress }" % pid)
        try:
            result = subprocess.run(
                ["powershell", "-NoProfile", "-Command", script],
                capture_output=True, text=True, timeout=8)
        except (OSError, subprocess.SubprocessError):
            return None
        if result.returncode != 0 or not result.stdout.strip():
            return None
        try:
            data = json.loads(result.stdout.strip())
        except ValueError:
            return None
        if not isinstance(data, dict):
            return None
        return {
            "platform": "windows",
            "started": data.get("started") or data.get("Started") or "",
            "command": data.get("command") or data.get("Command") or "",
            "image": data.get("image") or data.get("Image") or "",
        }
    try:
        result = subprocess.run(
            ["ps", "-p", str(pid), "-o", "lstart=", "-o", "command="],
            capture_output=True, text=True, timeout=5)
    except (OSError, subprocess.SubprocessError):
        return None
    if result.returncode != 0:
        return None
    output = result.stdout.strip()
    if not output:
        return None
    parts = output.split(None, 5)
    if len(parts) < 5:
        return None
    return {
        "platform": "posix",
        "started": " ".join(parts[:5]),
        "command": parts[5] if len(parts) > 5 else "",
    }


def _identity_matches(recorded, current):
    if not isinstance(recorded, dict) or not isinstance(current, dict):
        return False
    if not any(recorded.get(key) for key in ("started", "command", "image")):
        return False
    for key in ("started", "command", "image"):
        if key in recorded and recorded.get(key) is not None:
            if current.get(key) != recorded.get(key):
                return False
    return True


def _pid_alive(pid):
    if not isinstance(pid, int) or pid <= 0:
        return False
    if os.name == "nt":
        try:
            import ctypes
            kernel32 = ctypes.windll.kernel32
            handle = kernel32.OpenProcess(0x1000, False, pid)
            if not handle:
                return False
            try:
                code = ctypes.c_ulong()
                if not kernel32.GetExitCodeProcess(handle, ctypes.byref(code)):
                    return False
                return code.value == 259
            finally:
                kernel32.CloseHandle(handle)
        except (AttributeError, OSError):
            return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False
    try:
        result = subprocess.run(
            ["ps", "-p", str(pid), "-o", "stat="],
            capture_output=True, text=True, timeout=5)
    except (OSError, subprocess.SubprocessError):
        return True
    if result.returncode != 0:
        return False
    state = result.stdout.strip()
    if not state or state.startswith("Z"):
        return False
    return True


class MockService:
    def __init__(self, process, host, port, base_url, env, log_path,
                 command=None, identity=None):
        self.process = process
        self.pid = getattr(process, "pid", None)
        self.host = host
        self.port = port
        self.base_url = base_url
        self.env = env
        self.log_path = log_path
        self.command = command
        self.identity = identity

    def wait_ready(self, timeout=10.0, health_fn=None):
        deadline = time.monotonic() + max(0.0, timeout)
        while True:
            returncode = self.process.poll()
            if returncode is not None:
                self.stop()
                tail = _read_log_tail(self.log_path)
                message = (
                    "mock service exited with code %s before becoming ready; "
                    "port %s may be in use; see %s"
                    % (returncode, self.port, self.log_path))
                if tail:
                    message += "\nlog tail: " + tail
                raise LauncherError(message)
            try:
                if health_fn is None:
                    remaining = max(0.05, deadline - time.monotonic())
                    healthy = service_health(self.base_url,
                                             timeout=min(1.0, remaining))
                else:
                    healthy = bool(health_fn(self.base_url))
            except Exception as exc:
                self.stop()
                raise LauncherError(
                    "mock health check failed for %s: %s; see %s"
                    % (self.base_url, exc, self.log_path)) from exc
            if healthy:
                if self.process.poll() is None:
                    return True
                continue
            if time.monotonic() >= deadline:
                self.stop()
                raise LauncherError(
                    "mock service did not answer at %s within %.1fs; see %s"
                    % (self.base_url, timeout, self.log_path))
            time.sleep(0.05)

    def stop(self, timeout=5.0):
        process = self.process
        if process is None:
            return
        if process.poll() is None:
            try:
                process.terminate()
            except OSError:
                pass
            try:
                process.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                try:
                    process.kill()
                except OSError:
                    pass
                try:
                    process.wait(timeout=timeout)
                except subprocess.TimeoutExpired:
                    pass
        else:
            try:
                process.wait(timeout=0)
            except (subprocess.SubprocessError, OSError):
                pass
        for name in ("stdin", "stdout", "stderr"):
            stream = getattr(process, name, None)
            if stream is not None and hasattr(stream, "close"):
                try:
                    stream.close()
                except OSError:
                    pass


def start_mock_service(*, host, port, base_url, game_host, game_port,
                       log_path, bind="0.0.0.0", ready_timeout=10.0,
                       health_fn=None, popen=subprocess.Popen, mod_pack=None):
    validate_service_host(host)
    validate_port(port, "service port")
    mock_script = mock_script_path()
    if not os.path.isfile(mock_script):
        raise LauncherError("mock_appserver.py not found: %s" % mock_script)
    log_path = os.fspath(log_path)
    try:
        parent = os.path.dirname(os.path.abspath(log_path))
        if parent:
            os.makedirs(parent, exist_ok=True)
    except OSError as exc:
        raise LauncherError("cannot create log directory for %s: %s"
                            % (log_path, exc)) from exc
    if str(bind) in ("0.0.0.0", "127.0.0.1", "localhost"):
        busy = False
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                busy = True
        except OSError:
            busy = False
        if busy:
            raise LauncherError(
                "mock service port %s is already in use on 127.0.0.1; stop "
                "the other service or choose another --service-port; see %s"
                % (port, log_path))
    family = socket.AF_INET6 if ":" in str(bind) else socket.AF_INET
    probe = socket.socket(family, socket.SOCK_STREAM)
    try:
        probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        probe.bind((bind, port))
    except OSError as exc:
        raise LauncherError(
            "mock service port %s is already in use on %s; stop the other "
            "service or choose another --service-port; see %s"
            % (port, bind, log_path)) from exc
    finally:
        probe.close()
    env = build_mock_env(os.environ, base_url, game_host, game_port,
                         log_path, bind=bind, mod_pack=mod_pack)
    if getattr(sys, "frozen", False):
        command = [sys.executable, "--serve-mock", str(port)]
    else:
        command = [sys.executable, mock_script, str(port)]
    try:
        process = popen(command, env=env, stdin=subprocess.DEVNULL,
                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except OSError as exc:
        raise LauncherError("cannot start mock service: %s" % exc) from exc
    service = MockService(process, host=host, port=port, base_url=base_url,
                          env=env, log_path=log_path, command=command,
                          identity=None)
    try:
        service.wait_ready(ready_timeout, health_fn=health_fn)
    except Exception:
        service.stop()
        raise
    # Read the identity only once the process answers: immediately after Popen
    # the child may be seen before exec, when ps reports the parent's image
    # (e.g. "(python3.14)"), which would not match at stop time.
    service.identity = (process_identity(process.pid)
                        if getattr(process, "pid", None) else None)
    return service


def _session_path(config_path):
    return os.path.join(config_dir_for(config_path), "session.json")


def read_session_state(config_path):
    path = _session_path(config_path)
    if not os.path.exists(path):
        return None
    try:
        with open(path, "r", encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, ValueError) as exc:
        raise LauncherError("cannot read session state %s: %s"
                            % (path, exc)) from exc
    if not isinstance(data, dict):
        raise LauncherError("session state %s must be a JSON object" % path)
    return data


def write_session_state(config_path, state):
    path = _session_path(config_path)
    try:
        parent = os.path.dirname(path)
        if parent:
            os.makedirs(parent, exist_ok=True)
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as handle:
            json.dump(state, handle, indent=2)
            handle.write("\n")
        os.replace(tmp, path)
    except OSError as exc:
        raise LauncherError("cannot write session state %s: %s"
                            % (path, exc)) from exc


def _recorded_identity(entry):
    identity = entry.get("identity")
    if isinstance(identity, dict) and identity:
        return identity
    return {
        "started": entry.get("started"),
        "command": entry.get("command_or_image"),
    }


def _signal_recorded_process(pid, timeout, entry):
    if os.name == "nt":
        try:
            subprocess.run(["taskkill", "/PID", str(pid), "/T", "/F"],
                           capture_output=True, timeout=timeout + 5)
        except (OSError, subprocess.SubprocessError):
            return False
        deadline = time.monotonic() + max(1.0, timeout)
        while time.monotonic() < deadline:
            if not _pid_alive(pid):
                return True
            time.sleep(0.05)
        return not _pid_alive(pid)
    try:
        os.kill(pid, signal.SIGTERM)
    except ProcessLookupError:
        return True
    except OSError:
        return False
    deadline = time.monotonic() + max(0.0, timeout)
    while time.monotonic() < deadline:
        if not _pid_alive(pid):
            return True
        time.sleep(0.05)
    current = process_identity(pid)
    if current and _identity_matches(_recorded_identity(entry), current):
        try:
            os.kill(pid, signal.SIGKILL)
        except ProcessLookupError:
            return True
        except OSError:
            return False
        end = time.monotonic() + 2.0
        while time.monotonic() < end:
            if not _pid_alive(pid):
                return True
            time.sleep(0.05)
    return not _pid_alive(pid)


def stop_session(config_path, timeout=5.0):
    state = read_session_state(config_path)
    result = {"ok": True, "stopped": [], "stale": [], "refused": [],
              "state": None, "message": ""}
    if state is None:
        result["message"] = "nothing to stop"
        return result
    remaining = dict(state)
    changed = False
    for role in ("game", "service"):
        entry = remaining.get(role)
        if not isinstance(entry, dict):
            continue
        pid = entry.get("pid")
        if not isinstance(pid, int) or pid <= 0:
            remaining.pop(role, None)
            changed = True
            result["stale"].append(
                {"role": role, "pid": pid, "reason": "invalid pid"})
            continue
        if not _pid_alive(pid):
            remaining.pop(role, None)
            changed = True
            result["stale"].append(
                {"role": role, "pid": pid, "reason": "not running"})
            continue
        recorded = _recorded_identity(entry)
        current = process_identity(pid)
        if not current or not _identity_matches(recorded, current):
            result["refused"].append(
                {"role": role, "pid": pid, "reason": "identity mismatch"})
            result["ok"] = False
            continue
        if _signal_recorded_process(pid, timeout, entry):
            remaining.pop(role, None)
            changed = True
            result["stopped"].append({"role": role, "pid": pid})
        else:
            current = process_identity(pid)
            if current and _identity_matches(recorded, current):
                result["refused"].append(
                    {"role": role, "pid": pid, "reason": "still running"})
                result["ok"] = False
            else:
                remaining.pop(role, None)
                changed = True
                result["stale"].append(
                    {"role": role, "pid": pid, "reason": "gone"})
    has_live = any(isinstance(remaining.get(key), dict)
                   for key in ("game", "service"))
    session_path = _session_path(config_path)
    if changed:
        if has_live:
            write_session_state(config_path, remaining)
            result["state"] = remaining
        else:
            try:
                os.remove(session_path)
            except FileNotFoundError:
                pass
            except OSError as exc:
                raise LauncherError("cannot clear session state %s: %s"
                                    % (session_path, exc)) from exc
            result["state"] = None
    elif has_live:
        result["state"] = state
    return result


def cmd_stop(config_path):
    result = stop_session(config_path)
    if result["message"] == "nothing to stop":
        print("nothing to stop")
        return 0
    for item in result["stopped"]:
        print("stopped %s pid %s" % (item["role"], item["pid"]))
    for item in result["stale"]:
        print("stale state: %s pid %s (%s); cleared"
              % (item["role"], item["pid"], item["reason"]))
    for item in result["refused"]:
        print("error: refused to stop %s pid %s: %s; process left untouched"
              % (item["role"], item["pid"], item["reason"]), file=sys.stderr)
    if not result["ok"]:
        print("error: stale or foreign session state; process left untouched",
              file=sys.stderr)
        return 1
    return 0


def parse_registry_text(text):
    registry_server = _sibling("registry_server")
    entries = []
    skipped = 0
    for raw in (text or "").splitlines():
        if not raw.strip():
            continue
        entry = registry_server.parse_line(raw)
        if entry is None:
            skipped += 1
            continue
        entries.append(entry)
    return entries, skipped


def fetch_registry(url, timeout=5.0):
    try:
        with urllib.request.urlopen(url, timeout=timeout) as response:
            raw = response.read()
    except (urllib.error.URLError, OSError, ValueError,
            http.client.HTTPException) as exc:
        raise LauncherError("registry unreachable at %s: %s"
                            % (url, exc)) from exc
    return parse_registry_text(raw.decode("utf-8", "replace"))


def resolve_join_target(entries, selector):
    if selector is None:
        raise LauncherError("a server index or name is required")
    text = str(selector).strip()
    if not text:
        raise LauncherError("server selector is empty")
    if text.isdigit():
        index = int(text)
        if not entries:
            raise LauncherError(
                "server index %d out of range: the registry is empty" % index)
        if index < 1 or index > len(entries):
            raise LauncherError(
                "server index %d out of range (1-%d)" % (index, len(entries)))
        return entries[index - 1]
    matches = [entry for entry in entries
               if str(entry.get("name", "")).lower() == text.lower()]
    if not matches:
        raise LauncherError("no server named %r in the registry" % text)
    if len(matches) > 1:
        raise LauncherError(
            "ambiguous server name %r matches %d entries; use the index"
            % (text, len(matches)))
    return matches[0]


def resolve_room_target(service_url, code, ca_file=None):
    if not isinstance(service_url, str) or not service_url.strip():
        raise LauncherError("a room service URL is required")
    room_module = _sibling("rooms_relay")
    extra = {} if ca_file is None else {"ca_file": ca_file}
    try:
        room = room_module.lookup_room(
            service_url.strip().rstrip("/"), code, **extra)
    except room_module.RelayError as exc:
        raise LauncherError("cannot resolve room %s: %s" % (code, exc)) from exc
    relay = room.get("relay") if isinstance(room, dict) else None
    if not isinstance(relay, dict):
        raise LauncherError("room %s has no relay endpoint" % code)
    relay_host = relay.get("host")
    relay_port = relay.get("port")
    if not isinstance(relay_host, str) or not relay_host.strip():
        raise LauncherError("room %s has an invalid relay host" % code)
    validate_port(relay_port, "relay port")
    return {
        "name": "room %s" % room.get("code", code),
        "host": relay_host.strip(),
        "port": relay_port,
        "players": room.get("players", 0),
        "max": room.get("max_joiners", 0),
    }


def cmd_servers(config_path, registry_url=None):
    config = load_config(config_path)
    url = registry_url or config.get("registry_url") or DEFAULT_REGISTRY_URL
    entries, _skipped = fetch_registry(url)
    if not entries:
        print("no servers listed")
        return 0
    for index, entry in enumerate(entries, 1):
        print("%d. %s  %s:%d  %d/%d"
              % (index, entry["name"], entry["host"], entry["port"],
                 entry.get("players", 0), entry.get("max", 0)))
    return 0


def _bounded_error(exc):
    text = str(exc)
    if len(text) > 300:
        text = text[:297] + "..."
    return text


def _valid_service_hostname(host):
    if not host or len(host) > 253 or not host.isascii():
        return False
    if host.startswith(".") or host.endswith(".") or ".." in host:
        return False
    labels = host.split(".")
    for label in labels:
        if (not 1 <= len(label) <= 63
                or label.startswith("-") or label.endswith("-")
                or any(not (ch.isascii() and (ch.isalnum() or ch == "-"))
                       for ch in label)):
            return False
    if labels[-1].isdigit():
        return False
    if (labels[0].lower().startswith("0x")
            and all(ch in "0123456789abcdefABCDEF"
                    for ch in labels[0][2:])):
        return False
    return True


def _valid_service_host(host):
    if not host:
        return False
    if all(ch in "0123456789." for ch in host):
        try:
            ipaddress.IPv4Address(host)
        except ValueError:
            return False
        return True
    return _valid_service_hostname(host)


def resolve_room_service_ca(config, flag_value=None):
    if flag_value is not None:
        raw = flag_value
    else:
        raw = (config or {}).get("room_service_ca")
    if raw is None:
        return None
    if not isinstance(raw, str) or not raw.strip():
        raise LauncherError("room service CA file must be a non-empty string")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw):
        raise LauncherError(
            "room service CA file must not contain control characters")
    return raw.strip()


def resolve_room_service_url(config, flag_value=None):
    if flag_value is not None:
        raw = flag_value
    else:
        raw = (config or {}).get("room_service_url")
    if raw is None:
        raise LauncherError(
            "a room service URL is required: pass --room-service URL or set "
            "room_service_url in the config")
    if not isinstance(raw, str) or not raw.strip():
        raise LauncherError("room service URL must be a non-empty string")
    url = raw.strip()
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in url):
        raise LauncherError(
            "room service URL must not contain whitespace or control characters")
    url = url.rstrip("/")
    try:
        parts = urllib.parse.urlsplit(url)
    except ValueError:
        raise LauncherError("room service URL is not a valid URL")
    if parts.scheme not in ("http", "https") or not parts.netloc:
        raise LauncherError(
            "room service URL must start with http:// or https://")
    if parts.username is not None or parts.password is not None:
        raise LauncherError("room service URL must not include credentials")
    if parts.query or parts.fragment or "?" in url or "#" in url:
        raise LauncherError(
            "room service URL must not include a query or fragment")
    netloc = parts.netloc
    port_text = None
    if "[" in netloc or "]" in netloc:
        if not netloc.startswith("["):
            raise LauncherError("room service URL has an invalid host")
        close = netloc.find("]")
        host = netloc[1:close] if close >= 0 else ""
        rest = netloc[close + 1:] if close >= 0 else ""
        if (close < 0 or "[" in host or "]" in host or "%" in host):
            raise LauncherError("room service URL has an invalid host")
        try:
            ipaddress.IPv6Address(host)
        except ValueError:
            raise LauncherError("room service URL has an invalid host")
        if rest == "":
            pass
        elif rest.startswith(":") and "[" not in rest and "]" not in rest:
            port_text = rest[1:]
        else:
            raise LauncherError("room service URL has an invalid host")
    else:
        if netloc.count(":") > 1:
            raise LauncherError("room service URL has an invalid host")
        if ":" in netloc:
            host, port_text = netloc.rsplit(":", 1)
        else:
            host = netloc
        if not host:
            raise LauncherError("room service URL must include a host")
        if not _valid_service_host(host):
            raise LauncherError("room service URL has an invalid host")
    if port_text is not None:
        if (not port_text or not port_text.isascii()
                or not port_text.isdigit()):
            raise LauncherError("room service URL has an invalid port")
        port = int(port_text)
        if not 1 <= port <= 65535:
            raise LauncherError("room service URL has an invalid port")
    return url


def _json_text(payload):
    return json.dumps(payload, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True)


_ROOM_ENTRY_KEYS = ("code", "ttl", "expires_in", "players", "reserved",
                    "occupancy", "max_joiners", "queue", "state")


def _room_json_entry(entry):
    projected = {key: entry[key] for key in _ROOM_ENTRY_KEYS}
    projected["relay"] = {"host": entry["relay"]["host"],
                          "port": entry["relay"]["port"]}
    projected["game"] = {"host": entry["game"]["host"],
                         "port": entry["game"]["port"]}
    return projected


def _rooms_json_reply(data):
    rooms = [_room_json_entry(entry) for entry in data["rooms"]]
    return {"rooms": rooms, "count": len(rooms),
            "max_rooms": data["max_rooms"]}


_TICKET_REPLY_KEYS = ("ticket", "code", "state", "position", "queue",
                      "occupancy", "max_joiners")
_LEAVE_REPLY_KEYS = ("ok", "code", "ticket", "left", "queue", "occupancy",
                     "max_joiners")


def _queue_json_reply(data, leave):
    keys = _LEAVE_REPLY_KEYS if leave else _TICKET_REPLY_KEYS
    return {key: data[key] for key in keys}


def _format_room_lines(entries):
    lines = []
    for index, entry in enumerate(entries, 1):
        lines.append(
            "%d. %s  %d/%d  %s  players %d  reserved %d  queue %d  "
            "expires %.1fs  relay %s:%d  game %s:%d"
            % (index, entry["code"], entry["occupancy"],
               entry["max_joiners"], entry["state"], entry["players"],
               entry["reserved"], entry["queue"], entry["expires_in"],
               entry["relay"]["host"], entry["relay"]["port"],
               entry["game"]["host"], entry["game"]["port"]))
    return lines


def _fetch_rooms(room_module, service_url, limit, extra):
    try:
        return room_module.list_rooms(service_url, limit=limit, **extra)
    except room_module.RelayError as exc:
        raise LauncherError("cannot list rooms: %s" % _bounded_error(exc)) from exc


def validate_watch_interval(value):
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise LauncherError(WATCH_INTERVAL_ERROR)
    try:
        number = float(value)
    except (OverflowError, ValueError, TypeError):
        raise LauncherError(WATCH_INTERVAL_ERROR)
    if (not math.isfinite(number)
            or not MIN_WATCH_INTERVAL <= number <= MAX_WATCH_INTERVAL):
        raise LauncherError(WATCH_INTERVAL_ERROR)
    return number


def _watch_interval_argument(text):
    if not isinstance(text, str):
        raise argparse.ArgumentTypeError(WATCH_INTERVAL_ERROR)
    value = text.strip()
    if not value or not value.isascii():
        raise argparse.ArgumentTypeError(WATCH_INTERVAL_ERROR)
    try:
        number = float(value)
    except (ValueError, OverflowError):
        raise argparse.ArgumentTypeError(WATCH_INTERVAL_ERROR)
    try:
        return validate_watch_interval(number)
    except LauncherError:
        raise argparse.ArgumentTypeError(WATCH_INTERVAL_ERROR)


def _watch_sleep(seconds):
    time.sleep(seconds)


def _watch_now():
    return time.time()


def cmd_rooms(config_path, args):
    config = load_config(config_path)
    service_url = resolve_room_service_url(
        config, getattr(args, "room_service", None))
    ca_file = resolve_room_service_ca(
        config, getattr(args, "room_service_ca", None))
    extra = {} if ca_file is None else {"ca_file": ca_file}
    limit = getattr(args, "limit", None)
    as_json = getattr(args, "json", False)
    watch = getattr(args, "watch", None)
    room_module = _sibling("rooms_relay")
    if watch is not None:
        interval = validate_watch_interval(watch)
        while True:
            data = _fetch_rooms(room_module, service_url, limit, extra)
            if as_json:
                print(_json_text(_rooms_json_reply(data)), flush=True)
            else:
                when = _watch_now()
                stamp = time.strftime("%Y-%m-%dT%H:%M:%SZ",
                                      time.gmtime(when))
                entries = data["rooms"]
                lines = ["--- %s ---" % stamp]
                if entries:
                    lines.extend(_format_room_lines(entries))
                else:
                    lines.append("no rooms listed")
                sys.stdout.write("\n".join(lines) + "\n")
                sys.stdout.flush()
            _watch_sleep(interval)
    data = _fetch_rooms(room_module, service_url, limit, extra)
    if as_json:
        print(_json_text(_rooms_json_reply(data)))
        return 0
    entries = data["rooms"]
    if not entries:
        print("no rooms listed")
        return 0
    for line in _format_room_lines(entries):
        print(line)
    return 0


def cmd_queue(config_path, args):
    config = load_config(config_path)
    service_url = resolve_room_service_url(
        config, getattr(args, "room_service", None))
    ca_file = resolve_room_service_ca(
        config, getattr(args, "room_service_ca", None))
    extra = {} if ca_file is None else {"ca_file": ca_file}
    room = getattr(args, "room", None)
    join = getattr(args, "join", False)
    status = getattr(args, "status", None)
    leave = getattr(args, "leave", None)
    player = getattr(args, "player", None)
    if bool(join) + (status is not None) + (leave is not None) != 1:
        raise LauncherError(
            "queue requires exactly one of --join, --status or --leave")
    if player is not None and not join:
        raise LauncherError("--player requires --join")
    room_module = _sibling("rooms_relay")
    if join:
        prefix = "cannot join queue"
    elif status is not None:
        prefix = "cannot check queue"
    else:
        prefix = "cannot leave queue"
    try:
        if join:
            data = room_module.join_queue(
                service_url, room, player=player, **extra)
        elif status is not None:
            data = room_module.queue_status(
                service_url, room, status, **extra)
        else:
            data = room_module.leave_queue(
                service_url, room, leave, **extra)
    except room_module.RelayError as exc:
        raise LauncherError("%s: %s" % (prefix, _bounded_error(exc))) from exc
    if getattr(args, "json", False):
        print(_json_text(_queue_json_reply(data, leave is not None)))
        return 0
    if join or status is not None:
        print("ticket: %s" % data["ticket"])
        print("room: %s" % data["code"])
        print("state: %s" % data["state"])
        position = data["position"]
        print("position: %s" % ("-" if position is None else position))
        print("queue: %d" % data["queue"])
        print("occupancy: %d/%d" % (data["occupancy"], data["max_joiners"]))
    else:
        print("left: %s" % data["left"])
        print("ticket: %s" % data["ticket"])
        print("room: %s" % data["code"])
        print("queue: %d" % data["queue"])
        print("occupancy: %d/%d" % (data["occupancy"], data["max_joiners"]))
    return 0


def host_command(paths, listen_ini, log_path, settings_ini):
    return [
        os.fspath(paths["host_exe"]),
        "-NOSTEAM", "-NOFUEL", "-windowed",
        "-resx=1024", "-resy=768", "-nosound", "-nosplash",
        "-FORCELOGFLUSH",
        "-EngineIni=" + os.fspath(listen_ini),
        "-abslog=" + os.fspath(log_path),
        "-GameUserSettingsINI=" + os.fspath(settings_ini),
    ]


def join_command(paths, log_path, settings_ini):
    return [
        os.fspath(paths["play_exe"]),
        "-NOSTEAM", "-NOFUEL", "-windowed",
        "-resx=1280", "-resy=720", "-nosound", "-nosplash",
        "-FORCELOGFLUSH",
        "-RunURL=streamline:/join/game/1",
        "-abslog=" + os.fspath(log_path),
        "-GameUserSettingsINI=" + os.fspath(settings_ini),
    ]


def join_plan(cfg, target, paths, logs_dir, settings_ini, base_env=None):
    cfg_in = dict(DEFAULT_CONFIG)
    cfg_in.update(cfg or {})
    host = validate_service_host(cfg_in.get("service_host"))
    port = validate_port(cfg_in.get("service_port"), "service port")
    base_url = service_base_url(host, port)
    target_host = target.get("host") if isinstance(target, dict) else None
    if not isinstance(target_host, str) or not target_host.strip():
        raise LauncherError("join target host is required")
    target_host = target_host.strip()
    target_port = target.get("port", DEFAULT_GAME_PORT)
    validate_port(target_port, "game port")
    logs_dir = os.fspath(logs_dir)
    mock_log = os.path.join(logs_dir, "mock_appserver.log")
    env = build_mock_env(
        base_env if base_env is not None else os.environ,
        base_url, target_host, target_port, mock_log, bind="0.0.0.0")
    command = join_command(paths, os.path.join(logs_dir, "join.log"),
                           settings_ini)
    return {
        "host": target_host,
        "port": target_port,
        "mock_env": env,
        "command": command,
    }


def _ensure_no_live_session(config_path):
    state = read_session_state(config_path)
    if not state:
        return
    live = []
    for role in ("service", "game"):
        entry = state.get(role)
        if not isinstance(entry, dict):
            continue
        pid = entry.get("pid")
        if not isinstance(pid, int) or pid <= 0:
            continue
        if not _pid_alive(pid):
            continue
        current = process_identity(pid)
        if current and _identity_matches(_recorded_identity(entry), current):
            live.append(role)
    if live:
        raise LauncherError(
            "a launcher session is already running (%s); stop it with: "
            "python3 tools/launcher.py stop, or use a separate --config"
            % ", ".join(live))


def _terminate_game_process(proc, timeout=5.0):
    if proc is None:
        return
    try:
        if proc.poll() is None:
            try:
                proc.terminate()
            except OSError:
                pass
            try:
                proc.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                try:
                    proc.kill()
                except OSError:
                    pass
                try:
                    proc.wait(timeout=timeout)
                except subprocess.TimeoutExpired:
                    pass
        else:
            try:
                proc.wait(timeout=0)
            except (subprocess.SubprocessError, OSError):
                pass
    except OSError:
        pass


def _clear_own_session(config_path, owner):
    try:
        current = read_session_state(config_path)
    except LauncherError:
        return
    if isinstance(current, dict) and current.get("owner") == owner:
        try:
            os.remove(_session_path(config_path))
        except FileNotFoundError:
            pass
        except OSError:
            pass


def _prepare_for_session(config_path, game_dir, cfg, host, port, prepare_fn):
    prep_fn = prepare_fn or prepare
    prep = prep_fn(game_dir, cfg, service_host=host, service_port=port,
                   config_path=config_path)
    prepared_cfg = dict(DEFAULT_CONFIG)
    prepared_cfg.update(cfg or {})
    paths = None
    settings = None
    if isinstance(prep, dict):
        if isinstance(prep.get("config"), dict):
            prepared_cfg = dict(prep["config"])
        paths = prep.get("paths")
        settings = prep.get("settings_ini")
    if not paths:
        paths = install_paths(game_dir)
    if not settings:
        settings = os.path.join(config_dir_for(config_path),
                                "gameusersettings.ini")
    return prepared_cfg, paths, settings


def _audience_server_url_string(audience):
    value = getattr(audience, "url", None)
    if callable(value):
        value = value()
    return str(value) if value is not None else None


def _supervise_session(config_path, role, host, port, base_url, game_host,
                       game_port, paths, command, mock_log, game_log, game_exe,
                       service_factory, popen, room=None,
                       audience_config=None, audience_factory=None,
                       mod_pack=None, no_game=False, wait_fn=None):
    logs_dir = os.path.join(config_dir_for(config_path), "logs")
    try:
        os.makedirs(logs_dir, exist_ok=True)
    except OSError as exc:
        raise LauncherError("cannot create log directory %s: %s"
                            % (logs_dir, exc)) from exc
    svc_factory = service_factory or start_mock_service
    spawn = popen or subprocess.Popen
    owner = uuid.uuid4().hex
    service = None
    audience = None
    game_proc = None
    state_written = False
    try:
        service_kwargs = {
            "host": host, "port": port, "base_url": base_url,
            "game_host": game_host, "game_port": game_port,
            "log_path": mock_log, "bind": "0.0.0.0", "ready_timeout": 10.0,
        }
        if mod_pack is not None:
            service_kwargs["mod_pack"] = mod_pack
        try:
            service = svc_factory(**service_kwargs)
        except LauncherError:
            raise
        except OSError as exc:
            raise LauncherError("cannot start mock service: %s" % exc) from exc
        if audience_config is not None:
            factory = audience_factory or _sibling("audience").AudienceServer
            start_error = None
            try:
                audience = factory(**audience_config)
                audience.start()
            except Exception as exc:
                start_error = exc
            if start_error is not None:
                if audience is not None:
                    try:
                        audience.stop()
                    except Exception:
                        pass
                    audience = None
                if service is not None:
                    try:
                        service.stop()
                    finally:
                        service = None
                raise LauncherError("cannot start audience server: %s"
                                    % start_error) from start_error
        if not no_game:
            try:
                game_proc = spawn(command)
            except OSError as exc:
                raise LauncherError("cannot launch %s: %s"
                                    % (game_exe, exc)) from exc
            if room is not None:
                try:
                    room.start_bridge()
                except Exception as exc:
                    raise LauncherError(
                        "cannot start the room bridge: %s" % exc) from exc
        service_pid = getattr(service, "pid", None)
        if service_pid is None and getattr(service, "process", None) is not None:
            service_pid = getattr(service.process, "pid", None)
        service_identity = getattr(service, "identity", None)
        service_entry = {
            "pid": service_pid,
            "started": (service_identity or {}).get("started"),
            "command_or_image": (service_identity or {}).get("command"),
            "identity": service_identity,
            "log": mock_log,
            "port": port,
        }
        if no_game:
            state = {
                "owner": owner,
                "role": role,
                "base_url": base_url,
                "game_host": game_host,
                "game_port": game_port,
                "service": service_entry,
            }
        else:
            game_pid = getattr(game_proc, "pid", None)
            game_identity = (process_identity(game_pid)
                             if isinstance(game_pid, int) and game_pid > 0
                             else None)
            state = {
                "owner": owner,
                "role": role,
                "base_url": base_url,
                "game_host": game_host,
                "game_port": game_port,
                "service": service_entry,
                "game": {
                    "pid": game_pid,
                    "started": (game_identity or {}).get("started"),
                    "command_or_image": ((game_identity or {}).get("command")
                                         or os.fspath(command[0])),
                    "identity": game_identity,
                    "log": game_log,
                    "exe": os.fspath(game_exe),
                },
            }
        write_session_state(config_path, state)
        state_written = True
        if no_game:
            if room is not None:
                print("room code: %s" % room.code, flush=True)
                print("relay: %s:%d" % (room.relay_host, room.relay_port),
                      flush=True)
                print("join from another client: python3 tools/launcher.py "
                      "join --room %s --room-service %s"
                      % (room.code, room.service_url), flush=True)
                match_id = getattr(room, "match_id", None)
                match_port = getattr(room, "match_port", None)
                if match_id is not None and match_port is not None:
                    print("match: %s port %s" % (match_id, match_port),
                          flush=True)
            print("services host: no game process", flush=True)
        elif role == "host":
            if room is not None:
                print("room code: %s" % room.code, flush=True)
                print("relay: %s:%d" % (room.relay_host, room.relay_port),
                      flush=True)
                print("join from another client: python3 tools/launcher.py "
                      "join --room %s --room-service %s"
                      % (room.code, room.service_url), flush=True)
            else:
                print("hosting at %s:%d" % (game_host, game_port), flush=True)
                print("join address: %s:%d" % (game_host, game_port), flush=True)
                print("join from another client: python3 tools/launcher.py join "
                      "--host %s --port %d" % (game_host, game_port), flush=True)
        else:
            print("joining %s:%d" % (game_host, game_port), flush=True)
        print("mock service: %s" % base_url, flush=True)
        if audience is not None:
            print("audience: %s" % _audience_server_url_string(audience),
                  flush=True)
        if no_game:
            if wait_fn is not None:
                wait_fn()
            else:
                process = getattr(service, "process", None)
                if process is not None:
                    while process.poll() is None:
                        time.sleep(0.1)
                else:
                    threading.Event().wait()
        else:
            game_proc.wait()
        return 0
    finally:
        if game_proc is not None:
            _terminate_game_process(game_proc)
        try:
            if audience is not None:
                try:
                    audience.stop()
                except Exception as exc:
                    print("warning: audience cleanup failed: %s" % exc,
                          file=sys.stderr, flush=True)
            if service is not None:
                service.stop()
        finally:
            if room is not None:
                try:
                    room.stop()
                except Exception as exc:
                    print("warning: room cleanup failed: %s" % exc,
                          file=sys.stderr, flush=True)
            if state_written:
                _clear_own_session(config_path, owner)


def run_host(config_path, game_dir, cfg, *, service_host=None,
             service_port=None, game_host=None, game_port=None,
             prepare_fn=None, service_factory=None, popen=None,
             room_service=None, room_factory=None, audience=False,
             audience_bind=None, audience_port=None,
             audience_advertise=None, audience_channel=None,
             audience_factory=None, mod_pack=None, no_game=False,
             max_joiners=None, wait_fn=None, room_service_ca=None):
    cfg_in = dict(DEFAULT_CONFIG)
    cfg_in.update(cfg or {})
    host = validate_service_host(
        service_host if service_host is not None else cfg_in.get("service_host"))
    port = validate_port(
        service_port if service_port is not None else cfg_in.get("service_port"),
        "service port")
    base_url = service_base_url(host, port)
    chosen_host = game_host if game_host is not None else (
        cfg_in.get("game_host") or host)
    if not isinstance(chosen_host, str) or not chosen_host.strip():
        raise LauncherError("game host is required")
    chosen_host = chosen_host.strip()
    room_url = room_service if room_service is not None else (
        cfg_in.get("room_service_url"))
    room_ca = (resolve_room_service_ca(cfg_in, room_service_ca)
               if room_url else None)
    if no_game:
        if game_port is not None:
            chosen_port = validate_port(game_port, "game port")
        elif not room_url:
            chosen_port = validate_port(
                cfg_in.get("game_port") or DEFAULT_GAME_PORT, "game port")
        else:
            chosen_port = None
    else:
        chosen_port = game_port if game_port is not None else (
            cfg_in.get("game_port") or DEFAULT_GAME_PORT)
        validate_port(chosen_port, "game port")
    pack_module = _sibling("mod_packs")
    if mod_pack is not None:
        effective_pack = mod_pack
    else:
        effective_pack = pack_module.env_mod_pack(os.environ)
    if effective_pack is not None:
        if not isinstance(effective_pack, str) or not effective_pack.strip():
            raise LauncherError("mod pack path is required")
        try:
            pack_module.load_pack(effective_pack)
        except pack_module.PackError as exc:
            raise LauncherError(str(exc)) from exc
    room_module = _sibling("rooms_relay")
    if max_joiners is not None:
        try:
            max_joiners = room_module.validate_max_joiners(max_joiners)
        except room_module.RelayError as exc:
            raise LauncherError(
                "--max-joiners must be an integer between 1 and %d"
                % room_module.MAX_PLAYERS) from exc
        if not room_url:
            raise LauncherError("--max-joiners requires a room service")
    _ensure_no_live_session(config_path)
    audience_config = None
    if audience:
        bind = validate_audience_bind(
            audience_bind if audience_bind is not None else DEFAULT_AUDIENCE_BIND)
        aud_port = validate_port(
            audience_port if audience_port is not None else DEFAULT_AUDIENCE_PORT,
            "audience port")
        if audience_channel is not None:
            channel = audience_channel
        else:
            channel = _sibling("audience").env_channel()
        if not isinstance(channel, str) or not channel.strip():
            raise LauncherError("audience channel is required")
        channel = channel.strip()
        audience_url(bind, aud_port, audience_advertise)
        audience_config = {
            "host": bind, "port": aud_port,
            "advertise": audience_advertise, "mock_url": base_url,
            "channel": channel,
        }
        if effective_pack is not None:
            audience_config["mod_pack"] = effective_pack
    room = None
    if room_url:
        if no_game:
            factory = room_factory or room_module.HostMatch
            room_kwargs = {"service_url": room_url,
                           "game_host": chosen_host,
                           "game_port": chosen_port}
            if max_joiners is not None:
                room_kwargs["max_joiners"] = max_joiners
            if room_ca is not None:
                room_kwargs["ca_file"] = room_ca
            try:
                room = factory(**room_kwargs)
                room.start()
            except room_module.RelayError as exc:
                raise LauncherError("cannot create match: %s" % exc) from exc
            except (OSError, ValueError) as exc:
                raise LauncherError("cannot create match: %s" % exc) from exc
            match_port = getattr(room, "match_port", None)
            if chosen_port is None:
                if (isinstance(match_port, bool)
                        or not isinstance(match_port, int)
                        or not 1 <= match_port <= 65535):
                    try:
                        room.stop()
                    except Exception:
                        pass
                    raise LauncherError(
                        "match service returned an invalid match port: %r"
                        % (match_port,))
                chosen_port = match_port
            elif match_port != chosen_port:
                try:
                    room.stop()
                except Exception:
                    pass
                raise LauncherError(
                    "match service reported port %r, expected %d"
                    % (match_port, chosen_port))
        else:
            factory = room_factory or room_module.HostRoom
            room_kwargs = {
                "service_url": room_url, "game_host": DEFAULT_SERVICE_HOST,
                "game_port": chosen_port,
                "local": (DEFAULT_SERVICE_HOST, chosen_port),
            }
            if max_joiners is not None:
                room_kwargs["max_joiners"] = max_joiners
            if room_ca is not None:
                room_kwargs["ca_file"] = room_ca
            try:
                room = factory(**room_kwargs)
                room.start()
            except room_module.RelayError as exc:
                raise LauncherError("cannot create room: %s" % exc) from exc
            except (OSError, ValueError) as exc:
                raise LauncherError("cannot create room: %s" % exc) from exc
    try:
        logs_dir = os.path.join(config_dir_for(config_path), "logs")
        mock_log = os.path.join(logs_dir, "mock_appserver.log")
        if no_game:
            return _supervise_session(
                config_path, "host-services", host, port, base_url,
                chosen_host, chosen_port, None, None, mock_log, None, None,
                service_factory, popen, room=room,
                audience_config=audience_config,
                audience_factory=audience_factory, mod_pack=effective_pack,
                no_game=True, wait_fn=wait_fn)
        _prepared_cfg, paths, settings = _prepare_for_session(
            config_path, game_dir, cfg_in, host, port, prepare_fn)
        game_log = os.path.join(logs_dir, "host.log")
        command = host_command(paths, paths["listen_ini"], game_log, settings)
        return _supervise_session(
            config_path, "host", host, port, base_url, chosen_host, chosen_port,
            paths, command, mock_log, game_log, paths["host_exe"],
            service_factory, popen, room=room,
            audience_config=audience_config,
            audience_factory=audience_factory, mod_pack=effective_pack)
    except BaseException:
        if room is not None:
            room.stop()
        raise


def run_join(config_path, game_dir, cfg, target, *, service_host=None,
             service_port=None, prepare_fn=None, service_factory=None,
             popen=None):
    cfg_in = dict(DEFAULT_CONFIG)
    cfg_in.update(cfg or {})
    host = validate_service_host(
        service_host if service_host is not None else cfg_in.get("service_host"))
    port = validate_port(
        service_port if service_port is not None else cfg_in.get("service_port"),
        "service port")
    base_url = service_base_url(host, port)
    target_host = target.get("host") if isinstance(target, dict) else None
    if not isinstance(target_host, str) or not target_host.strip():
        raise LauncherError("join target host is required")
    target_host = target_host.strip()
    target_port = target.get("port", DEFAULT_GAME_PORT)
    validate_port(target_port, "game port")
    _ensure_no_live_session(config_path)
    _prepared_cfg, paths, settings = _prepare_for_session(
        config_path, game_dir, cfg_in, host, port, prepare_fn)
    logs_dir = os.path.join(config_dir_for(config_path), "logs")
    mock_log = os.path.join(logs_dir, "mock_appserver.log")
    game_log = os.path.join(logs_dir, "join.log")
    plan = join_plan({"service_host": host, "service_port": port},
                     {"host": target_host, "port": target_port},
                     paths, logs_dir, settings)
    return _supervise_session(
        config_path, "join", host, port, base_url, target_host, target_port,
        paths, plan["command"], mock_log, game_log, paths["play_exe"],
        service_factory, popen)


def _resolve_game_dir_for_command(config_path, cfg, args):
    game_dir = find_game_dir(explicit=getattr(args, "game_dir", None),
                             env=os.environ, config=cfg)
    if not game_dir:
        raise LauncherError(
            "Streamline install not found: pass --game-dir, set %s, "
            "or configure game_dir" % ENV_GAME_DIR)
    return game_dir


def cmd_host(config_path, args):
    config = load_config(config_path)
    no_game = bool(getattr(args, "no_game", False))
    if no_game:
        game_dir = None
    else:
        game_dir = _resolve_game_dir_for_command(config_path, config, args)
    return run_host(
        config_path, game_dir, config,
        service_host=getattr(args, "service_host", None),
        service_port=getattr(args, "service_port", None),
        game_host=getattr(args, "game_host", None),
        game_port=getattr(args, "game_port", None),
        room_service=getattr(args, "room_service", None),
        audience=bool(getattr(args, "audience", False)),
        audience_bind=getattr(args, "audience_bind", None),
        audience_port=getattr(args, "audience_port", None),
        audience_advertise=getattr(args, "audience_advertise", None),
        audience_channel=getattr(args, "audience_channel", None),
        mod_pack=getattr(args, "mod_pack", None),
        no_game=no_game,
        max_joiners=getattr(args, "max_joiners", None),
        room_service_ca=getattr(args, "room_service_ca", None))


def cmd_join(config_path, args):
    config = load_config(config_path)
    host_arg = getattr(args, "host", None)
    server_arg = getattr(args, "server", None)
    port_arg = getattr(args, "port", None)
    room_arg = getattr(args, "room", None)
    if room_arg and (host_arg or server_arg or port_arg is not None):
        raise LauncherError("use either --room or --host/--server, not both")
    if host_arg and server_arg:
        raise LauncherError("use either --host or --server, not both")
    if room_arg:
        service_url = (getattr(args, "room_service", None)
                       or config.get("room_service_url"))
        if not service_url:
            raise LauncherError(
                "--room requires a room service URL: pass --room-service URL "
                "or set room_service_url in the config")
        ca_file = resolve_room_service_ca(
            config, getattr(args, "room_service_ca", None))
        target = resolve_room_target(service_url, room_arg, ca_file=ca_file)
    elif not host_arg and not server_arg:
        raise LauncherError("join requires --host HOST or --server SELECTOR")
    elif server_arg is not None and port_arg is not None:
        raise LauncherError("--port can only be used with --host")
    elif host_arg:
        port = port_arg if port_arg is not None else DEFAULT_GAME_PORT
        validate_port(port, "game port")
        target = {"name": host_arg, "host": host_arg, "port": port,
                  "players": 0, "max": 0}
    else:
        url = (getattr(args, "registry_url", None)
               or config.get("registry_url") or DEFAULT_REGISTRY_URL)
        entries, _skipped = fetch_registry(url)
        target = resolve_join_target(entries, server_arg)
    game_dir = _resolve_game_dir_for_command(config_path, config, args)
    return run_join(
        config_path, game_dir, config, target,
        service_host=getattr(args, "service_host", None),
        service_port=getattr(args, "service_port", None))


def cmd_detect(config_path, game_dir=None):
    config = load_config(config_path)
    resolved = find_game_dir(explicit=game_dir, env=os.environ, config=config)
    if not resolved:
        raise LauncherError(
            "Streamline install not found: pass --game-dir, set %s, "
            "or configure game_dir" % ENV_GAME_DIR)
    info = validate_install(resolved)
    print("install: %s" % info["game_dir"])
    print("exe: %s (%d bytes, sha256 %s)"
          % (info["exe"], info["size"], info["sha256"]))
    print("pak: %s" % info["pak"])
    print("status: verified shipped build")
    return 0


def _gui_int(value, label):
    try:
        return validate_port(int(str(value).strip()), label)
    except (TypeError, ValueError) as exc:
        raise LauncherError("invalid %s: %r" % (label, value)) from exc


def run_gui(config_path=None, game_dir=None):
    try:
        import tkinter as tk
        from tkinter import scrolledtext
    except ImportError as exc:
        print("error: Tk GUI unavailable (%s); use the CLI instead: "
              "python3 tools/launcher.py --help" % exc, file=sys.stderr)
        return 1
    try:
        root = tk.Tk()
    except tk.TclError as exc:
        print("error: Tk GUI unavailable (%s); use the CLI instead: "
              "python3 tools/launcher.py --help" % exc, file=sys.stderr)
        return 1
    try:
        return _build_gui_window(root, tk, scrolledtext, config_path, game_dir)
    except tk.TclError as exc:
        try:
            root.destroy()
        except Exception:
            pass
        print("error: Tk GUI unavailable (%s); use the CLI instead: "
              "python3 tools/launcher.py --help" % exc, file=sys.stderr)
        return 1


def _build_gui_window(root, tk, scrolledtext, config_path, game_dir):
    cfg_path = config_path or default_config_path()
    try:
        config = load_config(cfg_path)
        config_error = None
    except LauncherError as exc:
        config = dict(DEFAULT_CONFIG)
        config_error = str(exc)
        _record_last_error(cfg_path, config_error)
    root.title("Restreamed Launcher")
    root.geometry("840x680")
    root.minsize(700, 540)

    default_game_dir = (game_dir or config.get("game_dir")
                        or find_game_dir(env=os.environ, config=config) or "")
    game_dir_var = tk.StringVar(value=default_game_dir)
    service_host_var = tk.StringVar(
        value=config.get("service_host") or DEFAULT_SERVICE_HOST)
    service_port_var = tk.StringVar(
        value=str(config.get("service_port") or DEFAULT_SERVICE_PORT))
    registry_url_var = tk.StringVar(
        value=config.get("registry_url") or DEFAULT_REGISTRY_URL)
    host_game_host_var = tk.StringVar(
        value=config.get("game_host") or service_host_var.get())
    host_game_port_var = tk.StringVar(
        value=str(config.get("game_port") or DEFAULT_GAME_PORT))
    join_host_var = tk.StringVar(value="")
    join_port_var = tk.StringVar(value=str(DEFAULT_GAME_PORT))
    status_var = tk.StringVar(value="Ready")
    event_queue = queue.Queue()
    servers = []

    frame = tk.Frame(root, padx=8, pady=8)
    frame.pack(fill="both", expand=True)

    def add_entry(parent, row, label, variable, width=30):
        tk.Label(parent, text=label).grid(row=row, column=0, sticky="w",
                                          padx=(0, 6), pady=2)
        entry = tk.Entry(parent, textvariable=variable, width=width)
        entry.grid(row=row, column=1, sticky="we", pady=2)
        return entry

    install = tk.LabelFrame(frame, text="Install", padx=6, pady=6)
    install.pack(fill="x")
    install.columnconfigure(1, weight=1)
    add_entry(install, 0, "Game dir", game_dir_var, width=60)
    install_buttons = tk.Frame(install)
    install_buttons.grid(row=1, column=1, sticky="w", pady=(4, 0))

    service = tk.LabelFrame(frame, text="Service and registry", padx=6, pady=6)
    service.pack(fill="x", pady=(8, 0))
    service.columnconfigure(1, weight=1)
    add_entry(service, 0, "Service host", service_host_var)
    add_entry(service, 1, "Service port", service_port_var)
    add_entry(service, 2, "Registry URL", registry_url_var, width=60)

    host_frame = tk.LabelFrame(frame, text="Host a match", padx=6, pady=6)
    host_frame.pack(fill="x", pady=(8, 0))
    host_frame.columnconfigure(1, weight=1)
    add_entry(host_frame, 0, "Game host", host_game_host_var)
    add_entry(host_frame, 1, "Game port", host_game_port_var)

    join_frame = tk.LabelFrame(frame, text="Join a match", padx=6, pady=6)
    join_frame.pack(fill="both", pady=(8, 0))
    join_frame.columnconfigure(1, weight=1)
    add_entry(join_frame, 0, "Target host", join_host_var)
    add_entry(join_frame, 1, "Target port", join_port_var)
    tk.Label(join_frame, text="Servers").grid(row=2, column=0, sticky="nw",
                                              padx=(0, 6), pady=2)
    server_list = tk.Listbox(join_frame, height=5, exportselection=False)
    server_list.grid(row=2, column=1, sticky="we", pady=2)

    session = tk.LabelFrame(frame, text="Session", padx=6, pady=6)
    session.pack(fill="x", pady=(8, 0))

    log_box = scrolledtext.ScrolledText(frame, height=16, width=100,
                                        state="disabled")
    log_box.pack(fill="both", expand=True, pady=(8, 4))
    tk.Label(frame, textvariable=status_var, anchor="w").pack(fill="x")

    def append_log(message):
        log_box.configure(state="normal")
        log_box.insert("end", str(message) + "\n")
        log_box.see("end")
        log_box.configure(state="disabled")

    def poll_queue():
        try:
            while True:
                kind, payload = event_queue.get_nowait()
                if kind == "log":
                    append_log(payload)
                elif kind == "status":
                    status_var.set(payload)
                elif kind == "error":
                    append_log("error: %s" % payload)
                    status_var.set("error")
                    _record_last_error(cfg_path, payload)
                elif kind == "servers":
                    servers[:] = list(payload)
                    server_list.delete(0, "end")
                    for index, entry in enumerate(servers, 1):
                        server_list.insert(
                            "end", "%d. %s  %s:%d  %d/%d"
                            % (index, entry["name"], entry["host"],
                               entry["port"], entry.get("players", 0),
                               entry.get("max", 0)))
        except queue.Empty:
            pass
        root.after(100, poll_queue)

    def run_worker(label, func):
        status_var.set(label)

        def target():
            try:
                result = func()
                if result:
                    event_queue.put(("log", result))
                event_queue.put(("status", "Done"))
            except LauncherError as exc:
                event_queue.put(("error", str(exc)))
            except Exception as exc:
                event_queue.put(("error", "%s: %s"
                                 % (type(exc).__name__, exc)))

        threading.Thread(target=target, daemon=True).start()

    def resolve_game_dir_worker(configured, config_now):
        resolved = configured or find_game_dir(env=os.environ,
                                               config=config_now)
        if not resolved:
            raise LauncherError(
                "Streamline install not found: pass --game-dir, set %s, "
                "or configure game_dir" % ENV_GAME_DIR)
        return resolved

    def on_detect():
        configured = game_dir_var.get().strip()

        def work():
            config_now = load_config(cfg_path)
            resolved = resolve_game_dir_worker(configured, config_now)
            info = validate_install(resolved)
            return "verified install: %s (%d bytes)" % (info["exe"],
                                                        info["size"])

        run_worker("Detecting...", work)

    def on_prepare(restore=False):
        configured = game_dir_var.get().strip()
        host = service_host_var.get().strip()
        port_text = service_port_var.get().strip()

        def work():
            port = _gui_int(port_text, "service port")
            config_now = load_config(cfg_path)
            resolved = resolve_game_dir_worker(configured, config_now)
            result = prepare(
                resolved, config_now, service_host=host, service_port=port,
                restore_pak=restore, config_path=cfg_path)
            return "\n".join(result["actions"])

        run_worker("Restoring pak..." if restore else "Preparing...", work)

    def on_refresh_servers():
        url = registry_url_var.get().strip()

        def work():
            entries, skipped = fetch_registry(url or DEFAULT_REGISTRY_URL)
            event_queue.put(("servers", entries))
            return "%d server(s) listed, %d malformed line(s) skipped" % (
                len(entries), skipped)

        run_worker("Fetching servers...", work)

    def on_server_select(_event=None):
        selection = server_list.curselection()
        if not selection:
            return
        index = selection[0]
        if 0 <= index < len(servers):
            entry = servers[index]
            join_host_var.set(entry["host"])
            join_port_var.set(str(entry["port"]))

    def on_host():
        configured = game_dir_var.get().strip()
        host = service_host_var.get().strip()
        service_port_text = service_port_var.get().strip()
        game_host_text = host_game_host_var.get().strip()
        game_port_text = host_game_port_var.get().strip()

        def work():
            port = _gui_int(service_port_text, "service port")
            game_port = _gui_int(game_port_text, "game port")
            config_now = load_config(cfg_path)
            resolved = resolve_game_dir_worker(configured, config_now)
            return run_host(
                cfg_path, resolved, config_now, service_host=host,
                service_port=port, game_host=game_host_text or host,
                game_port=game_port)

        run_worker("Hosting...", work)

    def on_join():
        configured = game_dir_var.get().strip()
        host = service_host_var.get().strip()
        service_port_text = service_port_var.get().strip()
        join_host_text = join_host_var.get().strip()
        join_port_text = join_port_var.get().strip()
        selection = server_list.curselection()
        selected = None
        if selection and 0 <= selection[0] < len(servers):
            selected = dict(servers[selection[0]])

        def work():
            port = _gui_int(service_port_text, "service port")
            if selected is not None:
                target = dict(selected)
            else:
                if not join_host_text:
                    raise LauncherError(
                        "select a server or enter a join target host")
                target_port = _gui_int(
                    join_port_text or str(DEFAULT_GAME_PORT), "game port")
                target = {"name": join_host_text, "host": join_host_text,
                          "port": target_port, "players": 0, "max": 0}
            config_now = load_config(cfg_path)
            resolved = resolve_game_dir_worker(configured, config_now)
            return run_join(
                cfg_path, resolved, config_now, target, service_host=host,
                service_port=port)

        run_worker("Joining...", work)

    def on_stop():
        def work():
            result = stop_session(cfg_path)
            lines = []
            if result.get("message"):
                lines.append(result["message"])
            for item in result["stopped"]:
                lines.append("stopped %s pid %s"
                             % (item["role"], item["pid"]))
            for item in result["stale"]:
                lines.append("stale state: %s pid %s (%s); cleared"
                             % (item["role"], item["pid"], item["reason"]))
            for item in result["refused"]:
                lines.append("refused: %s pid %s (%s)"
                             % (item["role"], item["pid"], item["reason"]))
            if not result["ok"]:
                raise LauncherError(
                    "stale or foreign session state; process left untouched")
            return "\n".join(lines) or "stopped"

        run_worker("Stopping...", work)

    tk.Button(install_buttons, text="Detect",
              command=on_detect).pack(side="left", padx=(0, 4))
    tk.Button(install_buttons, text="Prepare",
              command=lambda: on_prepare(False)).pack(side="left", padx=4)
    tk.Button(install_buttons, text="Restore pak",
              command=lambda: on_prepare(True)).pack(side="left", padx=4)
    tk.Button(service, text="Refresh servers",
              command=on_refresh_servers).grid(row=3, column=1, sticky="w",
                                               pady=(4, 0))
    tk.Button(host_frame, text="Host",
              command=on_host).grid(row=2, column=1, sticky="w", pady=(4, 0))
    tk.Button(join_frame, text="Join",
              command=on_join).grid(row=3, column=1, sticky="w", pady=(4, 0))
    tk.Button(session, text="Stop",
              command=on_stop).pack(side="left")
    server_list.bind("<<ListboxSelect>>", on_server_select)

    if config_error:
        append_log("error: %s" % config_error)
        status_var.set("error")
    root.after(100, poll_queue)
    root.mainloop()
    return 0


def _serve_mock(argv):
    if len(argv) != 2:
        print("error: --serve-mock requires exactly one port", file=sys.stderr)
        return 2
    raw_port = argv[1]
    try:
        port = int(raw_port, 10)
    except (TypeError, ValueError):
        print("error: invalid --serve-mock port: %s" % raw_port,
              file=sys.stderr)
        return 2
    if port < 1 or port > 65535:
        print("error: --serve-mock port out of range 1-65535: %s" % raw_port,
              file=sys.stderr)
        return 2
    script = mock_script_path()
    if not os.path.isfile(script):
        print("error: mock_appserver.py not found: %s" % script,
              file=sys.stderr)
        return 1
    previous_argv = sys.argv
    sys.argv = [script, str(port)]
    try:
        runpy.run_path(script, run_name="__main__")
    except KeyboardInterrupt:
        return 0
    finally:
        sys.argv = previous_argv
    return 0


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] == "--serve-mock":
        return _serve_mock(argv)
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return int(exc.code or 0)
    if args.gui and args.command:
        print("launcher.py: error: --gui cannot be combined with a subcommand; "
              "use --gui alone", file=sys.stderr)
        return 2
    try:
        if args.gui:
            return run_gui(_config_path_from_args(args),
                           getattr(args, "game_dir", None))
        if not args.command:
            parser.print_usage(sys.stderr)
            print("launcher.py: error: a subcommand is required "
                  "(detect, prepare, host, join, servers, rooms, queue, "
                  "stop) or use --gui",
                  file=sys.stderr)
            return 2
        if args.command == "detect":
            return cmd_detect(_config_path_from_args(args),
                              getattr(args, "game_dir", None))
        if args.command == "prepare":
            return cmd_prepare(_config_path_from_args(args), args)
        if args.command == "stop":
            return cmd_stop(_config_path_from_args(args))
        if args.command == "host":
            return cmd_host(_config_path_from_args(args), args)
        if args.command == "join":
            return cmd_join(_config_path_from_args(args), args)
        if args.command == "servers":
            return cmd_servers(_config_path_from_args(args),
                               getattr(args, "registry_url", None))
        if args.command == "rooms":
            return cmd_rooms(_config_path_from_args(args), args)
        if args.command == "queue":
            return cmd_queue(_config_path_from_args(args), args)
        print("error: unknown command %r" % args.command, file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        try:
            _record_last_error(_config_path_from_args(args), "interrupted")
        except Exception:
            pass
        print("error: interrupted", file=sys.stderr)
        return 130
    except LauncherError as exc:
        try:
            _record_last_error(_config_path_from_args(args), str(exc))
        except Exception:
            pass
        print("error: %s" % exc, file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
