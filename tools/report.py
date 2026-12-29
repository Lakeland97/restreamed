#!/usr/bin/env python3
"""Build a bounded, redacted, offline diagnostics report for an issue.

The helper reads the launcher config and session state, an optional mock log
tail and the last launcher error. It never imports the launcher or any network
module, never opens a socket and never sends anything anywhere. Standard
library only, Python 3.9 or newer; importing the module does no work.
"""
import argparse
import datetime
import json
import ntpath
import os
import platform
import posixpath
import re
import sys

MAX_REPORT_BYTES = 32768
MAX_LOG_BYTES = 16384
MAX_LOG_LINES = 80
MAX_LINE_CHARS = 400
MAX_CONFIG_BYTES = 65536
MAX_ERROR_BYTES = 4096
REDACTED = "<redacted>"
LAST_ERROR_FILENAME = "last_error.txt"
ALLOWED_IMPORTS = (
    "argparse", "datetime", "json", "ntpath", "os", "platform",
    "posixpath", "re", "sys",
)

DEFAULT_SERVICE_HOST = "127.0.0.1"
DEFAULT_SERVICE_PORT = 8096
DEFAULT_GAME_PORT = 7777
WILDCARD_HOSTS = frozenset(("0.0.0.0", "::", "::0", "[::]", "*"))


def _default_config_dir(env=None, platform_name=None):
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


def _default_config_path(env=None, platform_name=None):
    return os.path.join(_default_config_dir(env=env, platform_name=platform_name),
                        "launcher.json")


def _config_dir_for(config_path):
    if not config_path:
        return _default_config_dir()
    return os.path.dirname(os.path.abspath(os.path.expanduser(config_path)))


def _last_error_path(config_path):
    return os.path.join(_config_dir_for(config_path), LAST_ERROR_FILENAME)


def _normalize_roots(roots):
    pairs = []
    for item in roots or ():
        if isinstance(item, (tuple, list)) and len(item) == 2:
            root, marker = item
        else:
            root, marker = item, "<path>"
        if not isinstance(root, str) or not isinstance(marker, str):
            continue
        clean = root.rstrip("/\\")
        if clean and clean not in ("/", "\\", "."):
            pairs.append((clean, marker))
    pairs.sort(key=lambda pair: len(pair[0]), reverse=True)
    return pairs


_POSIX_HOME = re.compile(
    r"(?:/home/|" + re.escape("/" + "Users" + "/") + r")[^/\s\"'<>?#]+")
_WINDOWS_HOME = re.compile(r"[A-Za-z]:\\Users\\[^\\\s\"'<>]+")
_USERS_PATH = re.compile(r"(/users/)([^/\s\"'<>?#]+)")
_IDENTITY_LINE = re.compile(r"^(\s*IDENTITY\s+).*?(?= \(playerIID=)",
                            re.MULTILINE)
_HEADER_LINE = re.compile(
    r"(?im)(?P<prefix>(?<![A-Za-z0-9_-])[\"']?"
    r"(?:authorization|proxy-authorization|cookie|set-cookie)"
    r"[\"']?\s*[:=]\s*)(?P<value>[^\r\n]+)")
_BEARER = re.compile(r"(?i)\b(Bearer\s+)[A-Za-z0-9._~+/=-]+")
_JWT = re.compile(
    r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+={0,2}")

_CREDENTIAL_KEY = (
    r"(?:proxy-authorization|authorization|set-cookie|cookie|"
    r"hns_session|player[_-]?iid|account[_-]?id|"
    r"room[ _-]?token|room[ _-]?code|"
    r"secret|password|passwd|jwt|token|"
    r"[A-Za-z0-9_-]*(?:token|playerid|accountid))"
)
_DISPLAY_KEY = r"(?:display_name|display[ _]?name|username)"
_DQUOTED = r'"(?:\\.|[^"\\\r\n])*"'
_SQUOTED = r"'(?:\\.|[^'\\\r\n])*'"
_DQUOTED_OPEN = r'"[^"\r\n]*'
_SQUOTED_OPEN = r"'[^'\r\n]*"
_CREDENTIAL_KV = re.compile(
    r"(?<![A-Za-z0-9_-])(?P<quote>[\"']?)(?P<key>" + _CREDENTIAL_KEY + r")"
    r"(?P=quote)(?P<sep>\s*[:=]\s*)"
    r"(?P<value>" + "|".join((
        _DQUOTED, _SQUOTED, _DQUOTED_OPEN, _SQUOTED_OPEN,
        r"[^\s,;}\]\"']+")) + r")",
    re.IGNORECASE)
_DISPLAY_KV = re.compile(
    r"(?<![A-Za-z0-9_-])(?P<quote>[\"']?)(?P<key>" + _DISPLAY_KEY + r")"
    r"(?P=quote)(?P<sep>\s*[:=]\s*)"
    r"(?P<value>" + "|".join((
        _DQUOTED, _SQUOTED, _DQUOTED_OPEN, _SQUOTED_OPEN,
        r"[^\r\n,;}\]\"']+")) + r")",
    re.IGNORECASE)


def _redact_value_match(match):
    value = match.group("value")
    if len(value) >= 2 and value[0] == '"' and value[-1] == '"':
        value = '"' + REDACTED + '"'
    elif len(value) >= 2 and value[0] == "'" and value[-1] == "'":
        value = "'" + REDACTED + "'"
    else:
        value = REDACTED
    return (match.group("quote") + match.group("key")
            + match.group("quote") + match.group("sep") + value)


def redact_text(text, roots=()):
    """Redact credentials, identity values and user paths from free-form text."""
    if not isinstance(text, str):
        text = str(text)
    for root, marker in _normalize_roots(roots):
        text = text.replace(root, marker)
        alternate = root.replace("\\", "/")
        if alternate != root and len(alternate) > 1:
            text = text.replace(alternate, marker)
        alternate = root.replace("/", "\\")
        if alternate != root and len(alternate) > 1:
            text = text.replace(alternate, marker)
    text = _POSIX_HOME.sub("<user>", text)
    text = _WINDOWS_HOME.sub("<user>", text)
    text = _USERS_PATH.sub(r"\1" + REDACTED, text)
    text = _IDENTITY_LINE.sub(r"\1" + REDACTED, text)
    text = _HEADER_LINE.sub(lambda match: match.group("prefix") + REDACTED, text)
    text = _BEARER.sub(r"\1" + REDACTED, text)
    text = _JWT.sub(REDACTED, text)
    text = _CREDENTIAL_KV.sub(_redact_value_match, text)
    text = _DISPLAY_KV.sub(_redact_value_match, text)
    return text


def _truncate_line(line, max_chars):
    if max_chars is None or int(max_chars) <= 0:
        return ""
    limit = int(max_chars)
    if len(line) <= limit:
        return line
    if limit <= 3:
        return line[:limit]
    return line[:limit - 3] + "..."


def _read_tail_lines(path, max_bytes=MAX_LOG_BYTES, max_lines=MAX_LOG_LINES):
    try:
        byte_limit = max(0, int(max_bytes))
        with open(path, "rb") as handle:
            handle.seek(0, os.SEEK_END)
            size = handle.tell()
            start = max(0, size - byte_limit)
            handle.seek(start)
            data = handle.read(byte_limit)
    except (OSError, ValueError, TypeError):
        return []
    if not data:
        return []
    text = data.decode("utf-8", errors="replace")
    try:
        line_limit = int(max_lines)
    except (TypeError, ValueError):
        line_limit = MAX_LOG_LINES
    lines = text.splitlines()
    if line_limit > 0:
        return lines[-line_limit:]
    return []


def read_tail(path, max_bytes=MAX_LOG_BYTES, max_lines=MAX_LOG_LINES,
              max_line_chars=MAX_LINE_CHARS):
    """Read a bounded tail of a text file; missing or unreadable returns ''."""
    lines = _read_tail_lines(path, max_bytes=max_bytes, max_lines=max_lines)
    return "\n".join(_truncate_line(line, max_line_chars) for line in lines)


def _load_json_object(path, max_bytes):
    try:
        with open(path, "rb") as handle:
            data = handle.read(max_bytes + 1)
    except FileNotFoundError:
        return "missing", None, "file not found"
    except (OSError, ValueError) as exc:
        return "invalid", None, "cannot read file: %s" % type(exc).__name__
    if len(data) > max_bytes:
        return "invalid", None, "file exceeds %d bytes" % max_bytes
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return "invalid", None, "invalid UTF-8"
    try:
        value = json.loads(text)
    except ValueError:
        return "invalid", None, "malformed JSON"
    if not isinstance(value, dict):
        return "invalid", None, "expected JSON object"
    return "valid", value, ""


def _valid_port(value):
    return isinstance(value, int) and not isinstance(value, bool) and 1 <= value <= 65535


def inspect_launcher_config(config_path):
    status, data, reason = _load_json_object(config_path, MAX_CONFIG_BYTES)
    if status != "valid":
        return {"status": status, "reason": reason}
    host = data.get("service_host")
    if host is not None:
        if not isinstance(host, str) or not host.strip():
            return {"status": "invalid", "reason": "service_host must be a non-empty string"}
        if host.strip() in WILDCARD_HOSTS:
            return {"status": "invalid", "reason": "service_host must be a dialable address"}
    service_port = data.get("service_port")
    if service_port is not None and not _valid_port(service_port):
        return {"status": "invalid", "reason": "service_port must be an integer 1-65535"}
    game_port = data.get("game_port")
    if game_port is not None and not _valid_port(game_port):
        return {"status": "invalid", "reason": "game_port must be an integer 1-65535"}
    room_url = data.get("room_service_url")
    if room_url is not None:
        if not isinstance(room_url, str) or not room_url.strip():
            return {"status": "invalid", "reason": "room_service_url must be a non-empty string"}
    game_dir = data.get("game_dir")
    if game_dir is not None and not isinstance(game_dir, str):
        return {"status": "invalid", "reason": "game_dir must be a string"}
    game_host = data.get("game_host")
    return {
        "status": "valid",
        "service_host": host if host is not None else DEFAULT_SERVICE_HOST,
        "service_port": service_port if service_port is not None else DEFAULT_SERVICE_PORT,
        "game_host": game_host if isinstance(game_host, str) and game_host else "unset",
        "game_port": game_port if game_port is not None else DEFAULT_GAME_PORT,
        "room_service_url": ("configured" if isinstance(room_url, str) and room_url.strip()
                             else "unset"),
        "game_dir": ("configured" if isinstance(game_dir, str) and game_dir.strip()
                     else "not set"),
    }


def _session_log_marker(log_value):
    if not isinstance(log_value, str) or not log_value.strip():
        return "<log>"
    clean = log_value.replace("\\", "/")
    name = clean.rsplit("/", 1)[-1]
    if name:
        return "<config>/logs/" + name
    return "<log>"


def _session_pid(entry):
    if isinstance(entry, dict):
        pid = entry.get("pid")
        if isinstance(pid, int) and not isinstance(pid, bool) and pid > 0:
            return pid
    return "none"


def inspect_session(config_path):
    path = os.path.join(_config_dir_for(config_path), "session.json")
    status, data, reason = _load_json_object(path, MAX_CONFIG_BYTES)
    if status != "valid":
        return {"status": status, "reason": reason}
    service = data.get("service")
    game = data.get("game")
    log_value = None
    if isinstance(service, dict):
        log_value = service.get("log")
    if not isinstance(log_value, str) and isinstance(game, dict):
        log_value = game.get("log")
    role = data.get("role")
    base_url = data.get("base_url")
    game_host = data.get("game_host")
    game_port = data.get("game_port")
    return {
        "status": "valid",
        "role": role if isinstance(role, str) and role else "unknown",
        "base_url": base_url if isinstance(base_url, str) and base_url else "unset",
        "game_host": game_host if isinstance(game_host, str) and game_host else "unset",
        "game_port": game_port if isinstance(game_port, int) and not isinstance(game_port, bool)
                      else (str(game_port) if isinstance(game_port, str) and game_port else "unset"),
        "service_pid": _session_pid(service),
        "game_pid": _session_pid(game),
        "log": _session_log_marker(log_value),
    }


def _cap_report(text, limit=MAX_REPORT_BYTES):
    data = text.encode("utf-8")
    if len(data) <= limit:
        return text
    marker = "\n... [report truncated]"
    marker_bytes = marker.encode("utf-8")
    keep = max(0, limit - len(marker_bytes))
    return data[:keep].decode("utf-8", errors="ignore") + marker


def build_report(config_path=None, log_path=None, log_lines=MAX_LOG_LINES,
                 roots=None, now=None):
    """Build the redacted diagnostics report as a string."""
    if config_path:
        cfg_path = os.path.abspath(os.path.expanduser(config_path))
    else:
        cfg_path = _default_config_path()
    config_dir = _config_dir_for(cfg_path)
    if log_path is None:
        log_path = os.path.join(config_dir, "logs", "mock_appserver.log")
    else:
        log_path = os.path.expanduser(log_path)
    try:
        lines_limit = int(log_lines)
    except (TypeError, ValueError):
        lines_limit = MAX_LOG_LINES
    lines_limit = max(0, min(200, lines_limit))

    root_specs = [(config_dir, "<config>")]
    home = os.path.expanduser("~")
    if home:
        root_specs.append((home, "<home>"))
    try:
        cwd = os.getcwd()
    except OSError:
        cwd = None
    if cwd:
        root_specs.append((cwd, "<path>"))
    if roots:
        for item in roots:
            if isinstance(item, (tuple, list)) and len(item) == 2:
                root_specs.append((item[0], item[1]))
            else:
                root_specs.append((item, "<path>"))

    if now is None:
        stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    elif hasattr(now, "strftime"):
        stamp = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    else:
        stamp = str(now)

    config_info = inspect_launcher_config(cfg_path)
    session_info = inspect_session(cfg_path)

    config_lines = ["status: %s" % config_info.get("status", "invalid")]
    if config_info.get("status") == "invalid":
        config_lines.append("reason: %s" % config_info.get("reason", "invalid"))
    config_lines.append("config_path: %s" % cfg_path)
    if config_info.get("status") == "valid":
        config_lines.extend([
            "service_host: %s" % config_info["service_host"],
            "service_port: %s" % config_info["service_port"],
            "game_host: %s" % config_info["game_host"],
            "game_port: %s" % config_info["game_port"],
            "room_service_url: %s" % config_info["room_service_url"],
            "game_dir: %s" % config_info["game_dir"],
        ])

    session_lines = ["status: %s" % session_info.get("status", "invalid")]
    if session_info.get("status") == "invalid":
        session_lines.append("reason: %s" % session_info.get("reason", "invalid"))
    if session_info.get("status") == "valid":
        session_lines.extend([
            "role: %s" % session_info["role"],
            "base_url: %s" % session_info["base_url"],
            "game_host: %s" % session_info["game_host"],
            "game_port: %s" % session_info["game_port"],
            "service_pid: %s" % session_info["service_pid"],
            "game_pid: %s" % session_info["game_pid"],
            "log: %s" % session_info["log"],
        ])

    try:
        log_size = os.path.getsize(log_path)
    except OSError:
        log_size = None
    if log_size is None:
        log_lines_out = ["missing"]
    else:
        log_lines_out = ["found %d bytes" % log_size]
        raw_lines = _read_tail_lines(log_path, max_lines=lines_limit)
        tail = "\n".join(
            _truncate_line(redact_text(line, roots=root_specs), MAX_LINE_CHARS)
            for line in raw_lines)
        if tail:
            log_lines_out.append(tail)
        elif log_size == 0:
            log_lines_out.append("(empty)")
        else:
            log_lines_out.append("(no lines)")

    error_path = _last_error_path(cfg_path)
    try:
        with open(error_path, "rb") as handle:
            error_data = handle.read(MAX_ERROR_BYTES)
        error_text = error_data.decode("utf-8", errors="replace").strip()
    except OSError:
        error_text = ""
    if error_text:
        error_lines = [
            _truncate_line(redact_text(line, roots=root_specs), MAX_LINE_CHARS)
            for line in error_text.splitlines()
        ]
        error_block = "\n".join(error_lines)
    else:
        error_block = "none recorded"

    parts = [
        "Restreamed diagnostics report",
        "generated: %s" % stamp,
        "",
        "== Environment ==",
        "system: %s" % platform.system(),
        "release: %s" % platform.release(),
        "machine: %s" % platform.machine(),
        "python: %s (%s)" % (platform.python_version(),
                             platform.python_implementation()),
        "sys.platform: %s" % sys.platform,
        "os.name: %s" % os.name,
        "",
        "== Launcher config ==",
    ]
    parts.extend(config_lines)
    parts.extend(["", "== Session =="])
    parts.extend(session_lines)
    parts.extend(["", "== Mock log =="])
    parts.extend(log_lines_out)
    parts.extend([
        "",
        "== Last launcher error ==",
        error_block,
        "",
        "== Limits ==",
        "Redacted and bounded local report; review before posting.",
    ])
    report_text = "\n".join(parts).rstrip("\n")
    redacted = redact_text(report_text, roots=root_specs)
    return _cap_report(redacted)


def _log_lines_value(value):
    try:
        number = int(value)
    except (TypeError, ValueError):
        raise argparse.ArgumentTypeError("must be an integer from 0 to 200")
    if number < 0 or number > 200:
        raise argparse.ArgumentTypeError("must be an integer from 0 to 200")
    return number


def build_parser():
    parser = argparse.ArgumentParser(
        prog="report.py",
        description="Write a redacted, bounded, offline diagnostics report to paste in an issue.")
    parser.add_argument("--config", default=None,
                        help="path to the launcher config file")
    parser.add_argument("--log", default=None,
                        help="path to the mock log file (default: launcher logs/mock_appserver.log)")
    parser.add_argument("--log-lines", type=_log_lines_value, default=MAX_LOG_LINES,
                        metavar="N",
                        help="number of mock log tail lines, 0 to 200 (default: 80)")
    parser.add_argument("--out", default=None,
                        help="write the report to this file instead of stdout")
    return parser


def main(argv=None):
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return int(exc.code or 0)
    report_text = build_report(
        config_path=args.config, log_path=args.log, log_lines=args.log_lines)
    output = report_text + "\n"
    if args.out:
        try:
            with open(args.out, "w", encoding="utf-8") as handle:
                handle.write(output)
        except OSError as exc:
            print("error: cannot write report: %s" % exc, file=sys.stderr)
            return 1
        print("report written: %s" % args.out)
        return 0
    sys.stdout.write(output)
    return 0


if __name__ == "__main__":
    sys.exit(main())
