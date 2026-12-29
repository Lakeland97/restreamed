#!/usr/bin/env python3
"""Offline tests for tools/report.py and launcher error persistence.

Every case uses explicit temporary config/log/root paths; no case reads or writes
the real user config directory, and no case opens a socket.
"""
import ast
import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

TESTS_DIR = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(TESTS_DIR)
TOOLS = os.path.join(ROOT, "tools")
REPORT_SCRIPT = os.path.join(TOOLS, "report.py")
if TOOLS not in sys.path:
    sys.path.insert(0, TOOLS)

import launcher  # noqa: E402
import report  # noqa: E402


def temp_env(tmp):
    env = dict(os.environ)
    env.update({
        "HOME": tmp,
        "XDG_CONFIG_HOME": tmp,
        "APPDATA": tmp,
        "USERPROFILE": tmp,
    })
    return env


def write_text(path, text):
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(text)


def write_json(path, value):
    write_text(path, json.dumps(value))


class ReportRedactionTest(unittest.TestCase):
    def test_redacts_authorization_bearer_jwt_cookie_secret_and_room_tokens(self):
        jwt = "eyJhbGciOiJIUzI1NiJ9.eyJ1c2VyIjoiYWxpY2UifQ.c2lnbmF0dXJl"
        text = "\n".join([
            "Authorization: Bearer header-token-value",
            "proxy-authorization: Basic cHJveHk6c2VjcmV0",
            "Cookie: hns_session=cookie-session-value; theme=dark",
            '"Set-Cookie": "hns_session=set-cookie-value; Path=/"',
            "secret=top-secret-value",
            "password=hunter2",
            "token=standalone-token",
            "jwt=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.signature-value",
            "pgsToken=pgs-token-value",
            "pgsPlayerToken=pgs-player-token-value",
            "X-Room-Token: room-host-token-value",
            "room_code=ROOMCODE",
            "room-token=room-dash-token",
            '{"displayName": "Alice Wonder", "display_name": "Alice Underscore", '
            '"display name": "Alice Bare", "username": "alice-login"}',
            "standalone Bearer bearer-only-token",
            "server=Registry-EU name=BenignName",
            "unquoted " + jwt,
        ])
        redacted = report.redact_text(text)
        for secret in (
            "header-token-value", "cHJveHk6c2VjcmV0", "cookie-session-value",
            "set-cookie-value", "top-secret-value", "hunter2",
            "standalone-token", "signature-value", "pgs-token-value",
            "pgs-player-token-value", "room-host-token-value", "ROOMCODE",
            "room-dash-token", "Alice Wonder", "Alice Underscore",
            "Alice Bare", "alice-login", "bearer-only-token", jwt,
        ):
            self.assertNotIn(secret, redacted, secret)
        self.assertIn("<redacted>", redacted)
        self.assertIn("server=Registry-EU name=BenignName", redacted)
        self.assertIn("Authorization: ", redacted)
        self.assertIn("displayName", redacted)

    def test_redacts_prefixed_headers_and_full_cookie_header(self):
        text = "\n".join([
            "    H Proxy-Authorization: Basic dXNlcjpwYXNz",
            "    H Cookie: theme=dark; sid=SECRET",
            "    H Authorization: Bearer prefixed-token",
            "    H Set-Cookie: hns_session=set-cookie-multi; Path=/; HttpOnly",
            "prefix Proxy-Authorization: Bearer another-token",
            "prefix Cookie: a=1; b=2; hns_session=cookie-three",
            "server=Registry-EU",
        ])
        redacted = report.redact_text(text)
        for secret in (
            "dXNlcjpwYXNz", "theme=dark", "sid=SECRET", "prefixed-token",
            "set-cookie-multi", "another-token", "cookie-three", "a=1", "b=2",
        ):
            self.assertNotIn(secret, redacted, secret)
        self.assertIn("server=Registry-EU", redacted)
        self.assertIn("<redacted>", redacted)

    def test_redacts_player_ids_and_absolute_paths(self):
        capital_home = "/" + "Users" + "/alice"
        windows_home = "C:\\Users\\alice\\AppData\\Roaming\\Restreamed"
        with tempfile.TemporaryDirectory() as tmp:
            config_file = os.path.join(tmp, "launcher.json")
            text = "\n".join([
                "playerIID=11111111-2222-3333-4444-555555555555",
                "accountID=acct-98765",
                "pgsPlayerID=pid-42 appAccountID=acct-77",
                "GET /users/Player1/updates/7 HTTP/1.1",
                "linux_path=/home/alice/game/file",
                "capital_path=" + capital_home + "/game/file",
                "windows_path=" + windows_home,
                "config_path=" + config_file,
            ])
            redacted = report.redact_text(text, roots=[(tmp, "<config>")])
        for secret in (
            "11111111-2222-3333-4444-555555555555", "acct-98765", "pid-42",
            "acct-77", "Player1", "alice", tmp,
        ):
            self.assertNotIn(secret, redacted, secret)
        self.assertIn("/users/<redacted>/updates/7", redacted)
        self.assertIn("<user>/game/file", redacted)
        self.assertIn("<user>\\AppData\\Roaming\\Restreamed", redacted)
        self.assertIn("<config>/launcher.json", redacted)


class ReportContentTest(unittest.TestCase):
    def test_missing_files_report_health_sections_and_exits_zero(self):
        with tempfile.TemporaryDirectory() as tmp:
            config_path = os.path.join(tmp, "launcher.json")
            log_path = os.path.join(tmp, "logs", "missing.log")
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                code = report.main([
                    "--config", config_path,
                    "--log", log_path,
                ])
            text = output.getvalue()
            self.assertEqual(code, 0)
            self.assertIn("Restreamed diagnostics report", text)
            self.assertIn("== Environment ==", text)
            self.assertIn("== Launcher config ==", text)
            self.assertIn("status: missing", text)
            self.assertIn("== Session ==", text)
            self.assertIn("== Mock log ==", text)
            self.assertIn("missing", text)
            self.assertIn("== Last launcher error ==", text)
            self.assertIn("none recorded", text)
            self.assertNotIn(tmp, text)

    def test_valid_config_session_and_room_config_health(self):
        with tempfile.TemporaryDirectory() as tmp:
            config_path = os.path.join(tmp, "launcher.json")
            session_path = os.path.join(tmp, "session.json")
            log_path = os.path.join(tmp, "logs", "mock_appserver.log")
            write_json(config_path, {
                "game_dir": os.path.join(tmp, "Streamline"),
                "service_host": "192.168.1.20",
                "service_port": 9000,
                "game_host": "192.168.1.21",
                "game_port": 7778,
                "room_service_url": "http://room.example:8098/private",
            })
            write_json(session_path, {
                "role": "host",
                "base_url": "http://127.0.0.1:9000",
                "game_host": "192.168.1.21",
                "game_port": 7778,
                "service": {"pid": 123, "log": log_path},
                "game": {"pid": 456, "log": os.path.join(tmp, "logs", "host.log")},
            })
            text = report.build_report(
                config_path=config_path, log_path=log_path, roots=[tmp],
                now="2026-01-02T03:04:05Z")
            self.assertIn("generated: 2026-01-02T03:04:05Z", text)
            self.assertIn("== Launcher config ==", text)
            self.assertIn("status: valid", text)
            self.assertIn("service_host: 192.168.1.20", text)
            self.assertIn("service_port: 9000", text)
            self.assertIn("game_host: 192.168.1.21", text)
            self.assertIn("game_port: 7778", text)
            self.assertIn("room_service_url: configured", text)
            self.assertIn("game_dir: configured", text)
            self.assertNotIn("room.example", text)
            self.assertNotIn("Streamline", text)
            self.assertIn("== Session ==", text)
            self.assertIn("role: host", text)
            self.assertIn("base_url: http://127.0.0.1:9000", text)
            self.assertIn("service_pid: 123", text)
            self.assertIn("game_pid: 456", text)
            self.assertIn("log: <config>/logs/mock_appserver.log", text)
            self.assertNotIn(tmp, text)

            cases = [
                ({"APPDATA": r"C:\Users\me\AppData\Roaming"}, "win32"),
                ({"USERPROFILE": r"C:\Profiles\me"}, "win32"),
                ({"XDG_CONFIG_HOME": "/tmp/xdg-test"}, "linux"),
                ({"HOME": "/tmp/home-test"}, "linux"),
            ]
            for env, platform_name in cases:
                self.assertEqual(
                    report._default_config_dir(env, platform_name),
                    launcher.default_config_dir(env=env, platform_name=platform_name))
                self.assertEqual(
                    report._default_config_path(env, platform_name),
                    launcher.default_config_path(env=env, platform_name=platform_name))
            for path in (config_path, os.path.join(tmp, "nested", "launcher.json")):
                self.assertEqual(report._config_dir_for(path),
                                 launcher.config_dir_for(path))
                self.assertEqual(report._last_error_path(path),
                                 launcher.last_error_path(path))

    def test_invalid_config_and_session_reported_without_traceback(self):
        cases = [
            ("{not json", "[1, 2]"),
            ('{"service_port": 0}', "not json"),
            ('{"x": "' + ("a" * 70000) + '"}', '{"x": "' + ("b" * 70000) + '"}'),
        ]
        for config_text, session_text in cases:
            with tempfile.TemporaryDirectory() as tmp:
                config_path = os.path.join(tmp, "launcher.json")
                write_text(config_path, config_text)
                write_text(os.path.join(tmp, "session.json"), session_text)
                text = report.build_report(
                    config_path=config_path,
                    log_path=os.path.join(tmp, "missing.log"),
                    roots=[tmp], now="2026-01-02T03:04:05Z")
                self.assertEqual(text.count("status: invalid"), 2, text)
                self.assertNotIn("Traceback", text)
                self.assertNotIn(tmp, text)

    def test_mock_log_tail_is_bounded_and_redacted(self):
        with tempfile.TemporaryDirectory() as tmp:
            log_path = os.path.join(tmp, "mock_appserver.log")
            lines = ["padding line %d" % number for number in range(1, 121)]
            lines.extend([
                "    IDENTITY Alice Smith (playerIID=11111111-2222-3333-4444-555555555555 "
                "accountID=acct-secret cookie=hns_session=cookie-value)",
                "    === request GET /users/Player1/updates/7",
                "    pgsPlayerToken=pgs-secret-token",
                "    pgsToken=pgs-token-two",
                '    displayName="Bob Jones"',
                "    registry server=Registry-EU node=EUCentral",
                "    " + ("Z" * 1000),
                "padding line 200",
            ])
            write_text(log_path, "\n".join(lines) + "\n")
            text = report.build_report(
                config_path=os.path.join(tmp, "launcher.json"),
                log_path=log_path, log_lines=20, roots=[tmp],
                now="2026-01-02T03:04:05Z")
            for secret in (
                "Alice Smith", "Bob Jones", "11111111-2222-3333-4444-555555555555",
                "acct-secret", "cookie-value", "Player1", "pgs-secret-token",
                "pgs-token-two", "Z" * 401, tmp,
            ):
                self.assertNotIn(secret, text, secret)
            self.assertIn("/users/<redacted>/updates/7", text)
            self.assertIn("Registry-EU", text)
            self.assertIn("EUCentral", text)
            self.assertIn("IDENTITY <redacted> (playerIID=<redacted>", text)
            self.assertNotIn("padding line 1\n", text)
            self.assertIn("padding line 200", text)
            self.assertLessEqual(text.count("padding line"), 21)
            self.assertIn("Z" * 393 + "...", text)
            self.assertNotIn("Z" * 394, text)
            tail = report.read_tail(
                log_path, max_bytes=300, max_lines=5, max_line_chars=40)
            tail_lines = tail.splitlines()
            self.assertLessEqual(len(tail_lines), 5)
            self.assertTrue(all(len(line) <= 40 for line in tail_lines))
            self.assertLessEqual(len(tail.encode("utf-8")), 300)
            self.assertEqual(report.read_tail(os.path.join(tmp, "missing.log")), "")

    def test_long_log_and_error_lines_are_redacted_before_truncation(self):
        jwt = "eyJ" + ("A" * 80) + "." + ("B" * 80) + "." + ("C" * 40)
        token_secret = "Zz9" * 20
        error_secret = "ErrSecret" * 10
        with tempfile.TemporaryDirectory() as tmp:
            config_path = os.path.join(tmp, "launcher.json")
            log_path = os.path.join(tmp, "mock_appserver.log")
            lines = [
                ("a" * 280) + " " + jwt + " tail",
                ("b" * 330) + ' displayName="' + ("Alice Secret" * 6) + '" end',
                ("c" * 330) + ' pgsToken="' + token_secret + '" end',
                'displayName="Closed Secret',
                "server=Registry-EU",
            ]
            write_text(log_path, "\n".join(lines) + "\n")
            write_text(os.path.join(tmp, "last_error.txt"),
                       ("e" * 330) + ' pgsToken="' + error_secret + '" end')
            text = report.build_report(
                config_path=config_path, log_path=log_path, log_lines=20,
                roots=[tmp], now="2026-01-02T03:04:05Z")
            for secret in ("eyJ", "Alice Secret", "Closed Secret",
                           token_secret, error_secret, tmp):
                self.assertNotIn(secret, text, secret)
            self.assertIn("server=Registry-EU", text)
            self.assertIn("displayName", text)
            self.assertIn("pgsToken", text)
            self.assertTrue(all(len(line) <= report.MAX_LINE_CHARS
                                for line in text.splitlines()))


class LauncherErrorReportTest(unittest.TestCase):
    def test_launcher_records_last_error_and_report_reads_redacted_tail(self):
        with tempfile.TemporaryDirectory() as tmp:
            config_path = os.path.join(tmp, "launcher.json")
            install = os.path.join(tmp, "Streamline")
            win64 = os.path.join(install, "hns", "Binaries", "Win64")
            paks = os.path.join(install, "hns", "Content", "Paks")
            write_text(os.path.join(win64, "Streamline.exe"), "tiny")
            write_text(os.path.join(paks, "hns-WindowsNoEditor.pak"), "PAK")
            err = io.StringIO()
            out = io.StringIO()
            with mock.patch.dict(os.environ, temp_env(tmp), clear=True):
                with contextlib.redirect_stderr(err), contextlib.redirect_stdout(out):
                    code = launcher.main([
                        "detect", "--config", config_path, "--game-dir", install,
                    ])
            self.assertEqual(code, 1)
            self.assertIn("error:", err.getvalue())
            self.assertNotIn("Traceback", err.getvalue())
            error_path = launcher.last_error_path(config_path)
            self.assertTrue(os.path.isfile(error_path))
            with open(error_path, "r", encoding="utf-8") as handle:
                recorded = handle.read()
            self.assertIn("error: ", recorded)
            self.assertIn(tmp, recorded)

            text = report.build_report(
                config_path=config_path, roots=[tmp],
                now="2026-01-02T03:04:05Z")
            self.assertIn("== Last launcher error ==", text)
            self.assertNotIn("none recorded", text)
            self.assertNotIn(tmp, text)

            launcher._record_last_error(
                config_path,
                "error: Authorization: Bearer secret-token pgsToken=pgs-secret "
                "displayName=Hidden User path=" + os.path.join(tmp, "private"))
            text = report.build_report(
                config_path=config_path, roots=[tmp],
                now="2026-01-02T03:04:05Z")
            for secret in ("secret-token", "pgs-secret", "Hidden User", tmp):
                self.assertNotIn(secret, text, secret)
            self.assertIn("<redacted>", text)


class ReportCliTest(unittest.TestCase):
    def test_cli_help_stdout_and_out_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            env = temp_env(tmp)
            config_path = os.path.join(tmp, "launcher.json")
            log_path = os.path.join(tmp, "logs", "mock_appserver.log")
            write_json(config_path, {})
            write_text(log_path, "benign server=LocalRegistry\n")

            result = subprocess.run(
                [sys.executable, REPORT_SCRIPT, "--help", "--config", config_path],
                capture_output=True, text=True, timeout=30, env=env)
            self.assertEqual(result.returncode, 0, result.stderr)
            for flag in ("--config", "--log", "--log-lines", "--out"):
                self.assertIn(flag, result.stdout)

            result = subprocess.run(
                [sys.executable, REPORT_SCRIPT, "--config", config_path,
                 "--log", log_path, "--log-lines", "5"],
                capture_output=True, text=True, timeout=30, env=env)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("Restreamed diagnostics report", result.stdout)
            self.assertIn("== Mock log ==", result.stdout)
            self.assertIn("LocalRegistry", result.stdout)
            self.assertNotIn("Traceback", result.stderr)
            self.assertNotIn(tmp, result.stdout)

            out_path = os.path.join(tmp, "report.txt")
            result = subprocess.run(
                [sys.executable, REPORT_SCRIPT, "--config", config_path,
                 "--log", log_path, "--out", out_path],
                capture_output=True, text=True, timeout=30, env=env)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout.splitlines(),
                             ["report written: " + out_path])
            with open(out_path, "r", encoding="utf-8") as handle:
                written = handle.read()
            self.assertIn("Restreamed diagnostics report", written)
            self.assertIn("== Environment ==", written)
            self.assertNotIn(tmp, written)

    def test_cli_write_error_and_bad_args_are_clean(self):
        with tempfile.TemporaryDirectory() as tmp:
            env = temp_env(tmp)
            config_path = os.path.join(tmp, "launcher.json")
            write_json(config_path, {})
            missing_parent = os.path.join(tmp, "no-such-dir", "report.txt")
            result = subprocess.run(
                [sys.executable, REPORT_SCRIPT, "--config", config_path,
                 "--out", missing_parent],
                capture_output=True, text=True, timeout=30, env=env)
            self.assertEqual(result.returncode, 1)
            self.assertIn("error: cannot write report", result.stderr)
            self.assertNotIn("Traceback", result.stderr)

            for bad in ("-1", "201", "not-a-number"):
                result = subprocess.run(
                    [sys.executable, REPORT_SCRIPT, "--config", config_path,
                     "--log-lines", bad],
                    capture_output=True, text=True, timeout=30, env=env)
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertIn("error:", result.stderr.lower())
                self.assertNotIn("Traceback", result.stderr)

    def test_report_is_bounded_offline_and_imports_no_network_modules(self):
        with open(REPORT_SCRIPT, "r", encoding="utf-8") as handle:
            source = handle.read()
        tree = ast.parse(source)
        imports = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imports.add(alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom):
                imports.add((node.module or "").split(".")[0])
        self.assertEqual(imports, set(report.ALLOWED_IMPORTS))
        for forbidden in ("launcher", "http", "socket", "urllib", "subprocess"):
            self.assertNotIn(forbidden, imports)

        with tempfile.TemporaryDirectory() as tmp:
            config_path = os.path.join(tmp, "launcher.json")
            log_path = os.path.join(tmp, "mock_appserver.log")
            write_json(config_path, {"service_host": "127.0.0.1", "service_port": 8096})
            write_text(log_path, ("jwt=x," * 20 + "\n") * 140)
            with mock.patch("socket.socket",
                            side_effect=AssertionError("network call")), \
                    mock.patch("urllib.request.urlopen",
                               side_effect=AssertionError("network call")):
                text = report.build_report(
                    config_path=config_path, log_path=log_path,
                    log_lines=200, roots=[tmp],
                    now="2026-01-02T03:04:05Z")
            self.assertIsInstance(text, str)
            self.assertLessEqual(len(text.encode("utf-8")), report.MAX_REPORT_BYTES)
            self.assertIn("... [report truncated]", text)
            self.assertNotIn("jwt=x", text)
            self.assertNotIn(tmp, text)


if __name__ == "__main__":
    unittest.main(verbosity=2)
