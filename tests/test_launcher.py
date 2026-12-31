#!/usr/bin/env python3
"""Offline tests for tools/launcher.py and its pak helper.

No game files and no game launch: installs are synthetic directories, the pak
is a miniature v3 file built in the test, and the mock service runs on an
ephemeral loopback port.
"""
import argparse
import collections
import contextlib
import hashlib
import io
import json
import os
import re
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock

TESTS_DIR = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(TESTS_DIR)
TOOLS = os.path.join(ROOT, "tools")
if TOOLS not in sys.path:
    sys.path.insert(0, TOOLS)

import launcher  # noqa: E402
import mod_packs  # noqa: E402
import pak_patch_url  # noqa: E402
import patch_client  # noqa: E402
import registry_server  # noqa: E402
import rooms_relay  # noqa: E402


def _generate_self_signed_cert(directory, san="IP:127.0.0.1,DNS:localhost"):
    if shutil.which("openssl") is None:
        raise AssertionError(
            "openssl CLI is required to generate TLS test certificates")
    cert = os.path.join(directory, "cert.pem")
    key = os.path.join(directory, "key.pem")
    result = subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
         "-keyout", key, "-out", cert, "-days", "2",
         "-subj", "/CN=localhost",
         "-addext", "subjectAltName=" + san],
        capture_output=True, text=True, timeout=30)
    if result.returncode != 0:
        raise AssertionError(
            "openssl failed to generate a TLS test certificate: %s"
            % (result.stderr or result.stdout))
    return cert, key


class LauncherCliConfigTest(unittest.TestCase):
    def test_help_lists_subcommands_and_gui(self):
        result = subprocess.run(
            [sys.executable, os.path.join(TOOLS, "launcher.py"), "--help"],
            capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)
        text = result.stdout + result.stderr
        for name in ("detect", "prepare", "host", "join", "servers", "stop"):
            self.assertIn(name, text)
        self.assertIn("--gui", text)
        for subcommand in ("host", "join"):
            sub = subprocess.run(
                [sys.executable, os.path.join(TOOLS, "launcher.py"),
                 subcommand, "--help"],
                capture_output=True, text=True, timeout=30)
            self.assertEqual(sub.returncode, 0, sub.stderr)
            self.assertIn("--room-service", sub.stdout)
            if subcommand == "host":
                self.assertIn("--audience", sub.stdout)
        join_help = subprocess.run(
            [sys.executable, os.path.join(TOOLS, "launcher.py"), "join", "--help"],
            capture_output=True, text=True, timeout=30)
        self.assertIn("--room", join_help.stdout)

    def test_constants_and_config_dirs_are_literal(self):
        self.assertEqual(launcher.SHIPPED_EXE_SIZE, 65996288)
        self.assertEqual(
            launcher.SHIPPED_EXE_SHA256,
            "5b548cd1b6b0c803b043db467df8c8a4c03b302a2edece97c07f782396c9a422")
        self.assertEqual(launcher.ORIGINAL_PAK_URL, "https://api.playstreamline.com")
        self.assertEqual(len(launcher.ORIGINAL_PAK_URL.encode("utf-8")), 30)
        self.assertEqual(launcher.PAK_URL_LEN, 30)

        self.assertEqual(
            launcher.default_config_dir(
                env={"APPDATA": r"C:\Users\me\AppData\Roaming"},
                platform_name="win32"),
            r"C:\Users\me\AppData\Roaming\Restreamed")
        self.assertEqual(
            launcher.default_config_dir(
                env={"USERPROFILE": r"C:\Users\me"},
                platform_name="win32"),
            r"C:\Users\me\.config\restreamed")
        self.assertEqual(
            launcher.default_config_dir(
                env={"XDG_CONFIG_HOME": "/tmp/xdg"},
                platform_name="linux"),
            "/tmp/xdg/restreamed")
        self.assertEqual(
            launcher.default_config_dir(
                env={"HOME": "/home/me"},
                platform_name="linux"),
            "/home/me/.config/restreamed")

    def test_config_roundtrip_and_missing_defaults(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "launcher.json")
            defaults = launcher.load_config(path)
            self.assertEqual(defaults, {
                "game_dir": None,
                "service_host": "127.0.0.1",
                "service_port": 8096,
                "registry_url": "http://127.0.0.1:8099/servers.txt",
                "original_pak_url": "https://api.playstreamline.com",
                "pak_url": None,
                "game_host": None,
                "game_port": 7777,
                "room_service_url": None,
            })
            config = dict(defaults)
            config.update({
                "game_dir": os.path.join(tmp, "Streamline"),
                "service_host": "192.168.1.20",
                "service_port": 9000,
                "registry_url": "http://192.168.1.20:8099/servers.txt",
                "pak_url": "http://192.168.1.20:9000////////",
                "game_host": "192.168.1.21",
                "game_port": 7778,
            })
            launcher.save_config(path, config)
            with open(path, "r", encoding="utf-8") as handle:
                text = handle.read()
            self.assertIn('\n  "service_host": "192.168.1.20"', text)
            self.assertEqual(launcher.load_config(path), config)
            self.assertFalse(os.path.exists(path + ".tmp"))

            partial = os.path.join(tmp, "partial.json")
            with open(partial, "w", encoding="utf-8") as handle:
                json.dump({"service_port": 9001}, handle)
            loaded = launcher.load_config(partial)
            self.assertEqual(loaded["service_port"], 9001)
            self.assertEqual(loaded["service_host"], "127.0.0.1")
            self.assertEqual(loaded["game_port"], 7777)

    def test_corrupt_config_reports_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            for name, content in (("bad.json", "{not json"),
                                  ("array.json", "[1, 2]"),
                                  ("wild.json", '{"service_host": "0.0.0.0"}')):
                path = os.path.join(tmp, name)
                with open(path, "w", encoding="utf-8") as handle:
                    handle.write(content)
                with self.assertRaises(launcher.LauncherError) as caught:
                    launcher.load_config(path)
                if name != "wild.json":
                    self.assertIn(path, str(caught.exception))

    def test_gui_with_subcommand_errors(self):
        result = subprocess.run(
            [sys.executable, os.path.join(TOOLS, "launcher.py"), "--gui", "detect"],
            capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertIn("--gui cannot be combined with a subcommand; use --gui alone",
                      result.stderr)


def read_file(path):
    with open(path, "rb") as handle:
        return handle.read()


def make_fake_install(root, exe_bytes=b"MZ fake exe", pak_bytes=b"PAK"):
    win64 = os.path.join(root, "hns", "Binaries", "Win64")
    paks = os.path.join(root, "hns", "Content", "Paks")
    os.makedirs(win64, exist_ok=True)
    os.makedirs(paks, exist_ok=True)
    exe = os.path.join(win64, "Streamline.exe")
    with open(exe, "wb") as handle:
        handle.write(exe_bytes)
    pak = os.path.join(paks, "hns-WindowsNoEditor.pak")
    if pak_bytes is not None:
        with open(pak, "wb") as handle:
            handle.write(pak_bytes)
    return exe, pak


class LauncherDiscoveryTest(unittest.TestCase):
    def test_vdf_parsing_handles_new_and_legacy_forms_and_escapes(self):
        new_text = r'''
"libraryfolders"
{
    "0"
    {
        "path"      "C:\\Program Files\\Steam"
        "label"     ""
    }
    "1"
    {
        "path"      "D:\\Steam Library"
    }
    "2"
    {
        "path"      "D:\\Steam Library"
    }
}
'''
        self.assertEqual(
            launcher.parse_library_folders(new_text),
            ["C:\\Program Files\\Steam", "D:\\Steam Library"])

        legacy = r'''
"LibraryFolders"
{
    "TimeNextStatsReport" "12345"
    "ContentStatsID" "-999"
    "1" "E:\\Games\\SteamLibrary"
    "2" "E:\\Games\\SteamLibrary"
    "3" "F:\\Other"
}
'''
        self.assertEqual(
            launcher.parse_library_folders(legacy),
            ["E:\\Games\\SteamLibrary", "F:\\Other"])

        escaped = r'"path" "C:\\Steam \"Quoted\"\\dir"'
        self.assertEqual(
            launcher.parse_library_folders(escaped),
            ['C:\\Steam "Quoted"\\dir'])
        self.assertEqual(launcher.parse_library_folders("not a vdf at all"), [])

        candidates = launcher.steam_game_candidates(
            "/steam/root", ["/steam/root", "/other/lib"])
        self.assertEqual(candidates, [
            os.path.join("/steam/root", "steamapps", "common", "Streamline"),
            os.path.join("/other/lib", "steamapps", "common", "Streamline"),
        ])

    def test_env_override_and_precedence(self):
        explicit_holder = tempfile.TemporaryDirectory()
        self.addCleanup(explicit_holder.cleanup)
        env_holder = tempfile.TemporaryDirectory()
        self.addCleanup(env_holder.cleanup)
        config_holder = tempfile.TemporaryDirectory()
        self.addCleanup(config_holder.cleanup)
        steam_holder = tempfile.TemporaryDirectory()
        self.addCleanup(steam_holder.cleanup)

        explicit = os.path.join(explicit_holder.name, "Explicit")
        env_dir = os.path.join(env_holder.name, "EnvGame")
        cfg_dir = os.path.join(config_holder.name, "ConfigGame")
        steam_root = os.path.join(steam_holder.name, "Steam")
        lib = os.path.join(steam_holder.name, "Library")
        steam_game = os.path.join(lib, "steamapps", "common", "Streamline")
        os.makedirs(steam_game, exist_ok=True)
        os.makedirs(os.path.join(steam_root, "steamapps"), exist_ok=True)
        with open(os.path.join(steam_root, "steamapps", "libraryfolders.vdf"),
                  "w", encoding="utf-8") as handle:
            handle.write('"libraryfolders"\n{\n"1"\n{\n"path" "%s"\n}\n}\n'
                         % lib.replace("\\", "\\\\"))

        self.assertEqual(launcher.find_game_dir(
            explicit=explicit, env={launcher.ENV_GAME_DIR: env_dir},
            config={"game_dir": cfg_dir}, platform_name="win32",
            steam_roots=[steam_root]), explicit)
        self.assertEqual(launcher.find_game_dir(
            explicit=None, env={launcher.ENV_GAME_DIR: env_dir},
            config={"game_dir": cfg_dir}, platform_name="win32",
            steam_roots=[steam_root]), env_dir)
        self.assertEqual(launcher.find_game_dir(
            explicit=None, env={}, config={"game_dir": cfg_dir},
            platform_name="win32", steam_roots=[steam_root]), cfg_dir)
        self.assertEqual(launcher.find_game_dir(
            explicit=None, env={}, config={},
            platform_name="win32", steam_roots=[steam_root]), steam_game)
        self.assertIsNone(launcher.find_game_dir(
            explicit=None, env={}, config={}, platform_name="linux",
            steam_roots=[]))

    def test_install_paths_and_validation_literals(self):
        with tempfile.TemporaryDirectory() as tmp:
            exe_bytes = b"MZ synthetic executable"
            exe, pak = make_fake_install(tmp, exe_bytes=exe_bytes)
            paths = launcher.install_paths(tmp)
            self.assertEqual(paths["game_dir"], tmp)
            win64 = os.path.join(tmp, "hns", "Binaries", "Win64")
            self.assertEqual(paths["win64_dir"], win64)
            self.assertEqual(paths["exe"], os.path.join(win64, "Streamline.exe"))
            self.assertEqual(paths["host_exe"],
                             os.path.join(win64, "Streamline.host.exe"))
            self.assertEqual(paths["play_exe"],
                             os.path.join(win64, "Streamline.play.exe"))
            self.assertEqual(paths["listen_ini"],
                             os.path.join(win64, "listen.ini"))
            self.assertEqual(
                paths["pak"],
                os.path.join(tmp, "hns", "Content", "Paks",
                             "hns-WindowsNoEditor.pak"))

            digest = hashlib.sha256(exe_bytes).hexdigest()
            info = launcher.validate_install(
                tmp, expected_size=len(exe_bytes), expected_sha256=digest)
            self.assertEqual(info["game_dir"], tmp)
            self.assertEqual(info["exe"], exe)
            self.assertEqual(info["pak"], pak)
            self.assertEqual(info["size"], len(exe_bytes))
            self.assertEqual(info["sha256"], digest)

            with self.assertRaises(launcher.LauncherError) as caught:
                launcher.validate_install(
                    tmp, expected_size=len(exe_bytes) + 1,
                    expected_sha256=digest)
            self.assertIn(str(len(exe_bytes) + 1), str(caught.exception))
            self.assertIn(str(len(exe_bytes)), str(caught.exception))

            with self.assertRaises(launcher.LauncherError) as caught:
                launcher.validate_install(
                    tmp, expected_size=len(exe_bytes),
                    expected_sha256="0" * 64)
            self.assertIn("0" * 64, str(caught.exception))
            self.assertIn(digest, str(caught.exception))

            os.unlink(pak)
            with self.assertRaises(launcher.LauncherError) as caught:
                launcher.validate_install(
                    tmp, expected_size=len(exe_bytes),
                    expected_sha256=digest)
            self.assertIn("pak", str(caught.exception).lower())
            self.assertIn(pak, str(caught.exception))

            os.unlink(exe)
            with self.assertRaises(launcher.LauncherError) as caught:
                launcher.validate_install(
                    tmp, expected_size=len(exe_bytes),
                    expected_sha256=digest)
            self.assertIn(exe, str(caught.exception))

    def test_detect_rejects_unknown_build_and_handles_discovery_precedence(self):
        with tempfile.TemporaryDirectory() as tmp:
            make_fake_install(tmp, exe_bytes=b"tiny", pak_bytes=b"PAK")
            empty_config = os.path.join(tmp, "launcher.json")
            isolated_env = {**os.environ, "HOME": tmp, "XDG_CONFIG_HOME": tmp,
                            "APPDATA": tmp, "USERPROFILE": tmp}
            result = subprocess.run(
                [sys.executable, os.path.join(TOOLS, "launcher.py"),
                 "detect", "--config", empty_config, "--game-dir", tmp],
                capture_output=True, text=True, timeout=30, env=isolated_env)
            self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
            self.assertIn("error:", result.stderr)
            self.assertIn(str(launcher.SHIPPED_EXE_SIZE), result.stderr)
            self.assertNotIn("Traceback", result.stderr)

            missing = os.path.join(tmp, "no-such-game")
            result = subprocess.run(
                [sys.executable, os.path.join(TOOLS, "launcher.py"),
                 "detect", "--config", empty_config, "--game-dir", missing],
                capture_output=True, text=True, timeout=30, env=isolated_env)
            self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
            self.assertIn("error:", result.stderr)
            self.assertNotIn("Traceback", result.stderr)

            result = subprocess.run(
                [sys.executable, os.path.join(TOOLS, "launcher.py"),
                 "detect", "--config", empty_config],
                capture_output=True, text=True, timeout=30,
                env={**os.environ, "HOME": tmp, "XDG_CONFIG_HOME": tmp})
            self.assertEqual(result.returncode, 1)
            self.assertIn("error:", result.stderr)


PAK_MAGIC = 0x5A6F12E1
PAK_ENTRY_TAIL = 53
PAK_HASH_AT = 28
PAK_TOOL = os.path.join(TOOLS, "pak_patch_url.py")


def pak_fstring(text):
    raw = text.encode("latin-1")
    return struct.pack("<i", len(raw)) + raw


def build_test_pak(path, payload, entry_path="hns/Content/Dummy.uasset",
                   mount="../../../"):
    digest = hashlib.sha1(payload).digest()
    header = (struct.pack("<QQQHH", 0, len(payload), len(payload), 0, 0)
              + digest + b"\x00" * 5)
    assert len(header) == PAK_ENTRY_TAIL
    body = header + payload
    prefix = pak_fstring(mount) + struct.pack("<I", 1) + pak_fstring(entry_path)
    index = prefix + header
    index_offset = len(body)
    footer = (struct.pack("<IIQQ", PAK_MAGIC, 3, index_offset, len(index))
              + hashlib.sha1(index).digest())
    with open(path, "wb") as handle:
        handle.write(body + index + footer)
    return {
        "payload_at": PAK_ENTRY_TAIL,
        "index_at": index_offset,
        "index_len": len(index),
        "tail_at": len(prefix),
    }


def read_pak_hashes(path, layout, payload):
    with open(path, "rb") as handle:
        data = handle.read()
    digest = hashlib.sha1(payload).digest()
    index = data[layout["index_at"]:layout["index_at"] + layout["index_len"]]
    hash_at = layout["tail_at"] + PAK_HASH_AT
    return {
        "payload": data[layout["payload_at"]:
                         layout["payload_at"] + len(payload)],
        "disk_hash": data[PAK_HASH_AT:PAK_HASH_AT + 20],
        "index_hash": index[hash_at:hash_at + 20],
        "footer_hash": data[-20:],
        "digest": digest,
        "index_sha": hashlib.sha1(index).digest(),
    }


class LauncherPakHelperTest(unittest.TestCase):
    ORIGINAL = b"https://api.playstreamline.com"
    TARGET = launcher.pad_pak_url("http://127.0.0.1:8096").encode("ascii")
    PRIOR = launcher.pad_pak_url("http://10.0.0.2:8096").encode("ascii")

    def _pak(self, payload):
        handle, path = tempfile.mkstemp(suffix=".pak")
        os.close(handle)
        self.addCleanup(os.unlink, path)
        layout = build_test_pak(path, payload)
        return path, layout

    def _read(self, path):
        with open(path, "rb") as handle:
            return handle.read()

    def _assert_hashes_valid(self, path, layout, payload):
        hashes = read_pak_hashes(path, layout, payload)
        self.assertEqual(hashes["payload"], payload)
        self.assertEqual(hashes["disk_hash"], hashes["digest"])
        self.assertEqual(hashes["index_hash"], hashes["digest"])
        self.assertEqual(hashes["footer_hash"], hashes["index_sha"])
        return hashes

    def test_patch_pak_helper_patches_reports_and_restores(self):
        self.assertEqual(len(self.ORIGINAL), 30)
        self.assertEqual(len(self.TARGET), 30)
        payload = b"...." + self.ORIGINAL + b"...." + self.ORIGINAL + b"...."
        path, layout = self._pak(payload)
        with open(path, "rb") as handle:
            original_bytes = handle.read()

        info = pak_patch_url.patch_pak(path, self.ORIGINAL, self.TARGET)
        self.assertEqual(info["occurrences"], 2)
        self.assertEqual(len(info["hits"]), 2)
        self.assertEqual(info["touched"], ["hns/Content/Dummy.uasset"])
        self.assertFalse(info["already_present"])
        self.assertFalse(info["missing"])
        self.assertTrue(info["changed"])
        patched_payload = b"...." + self.TARGET + b"...." + self.TARGET + b"...."
        self._assert_hashes_valid(path, layout, patched_payload)

        back = pak_patch_url.patch_pak(path, self.TARGET, self.ORIGINAL)
        self.assertEqual(back["occurrences"], 2)
        self.assertTrue(back["changed"])
        self.assertEqual(self._read(path), original_bytes)
        self._assert_hashes_valid(path, layout, payload)

        again = pak_patch_url.patch_pak(path, self.ORIGINAL, self.TARGET)
        self.assertTrue(again["changed"])
        present = pak_patch_url.patch_pak(path, self.ORIGINAL, self.TARGET)
        self.assertEqual(present["occurrences"], 0)
        self.assertTrue(present["already_present"])
        self.assertFalse(present["missing"])
        self.assertFalse(present["changed"])
        self.assertEqual(present["touched"], [])
        before = self._read(path)
        self.assertFalse(pak_patch_url.patch_pak(path, self.ORIGINAL, self.TARGET)["changed"])
        self.assertEqual(self._read(path), before)

        before = self._read(path)
        for args in ((b"abc", b"abcd"), (b"", b""), (b"abc", b""),
                     (b"abc", None), (None, b"abc")):
            with self.assertRaises(pak_patch_url.PakError):
                pak_patch_url.patch_pak(path, *args)
            self.assertEqual(self._read(path), before)

        bad = os.path.join(tempfile.mkdtemp(), "bad.pak")
        self.addCleanup(os.unlink, bad)
        with open(bad, "wb") as handle:
            handle.write(b"not a pak at all")
        with self.assertRaises(pak_patch_url.PakError):
            pak_patch_url.patch_pak(bad, self.ORIGINAL, self.TARGET)
        self.assertEqual(self._read(bad), b"not a pak at all")

        truncated = os.path.join(tempfile.mkdtemp(), "short.pak")
        self.addCleanup(os.unlink, truncated)
        with open(truncated, "wb") as handle:
            handle.write(b"short")
        with self.assertRaises(pak_patch_url.PakError):
            pak_patch_url.patch_pak(truncated)
        self.assertEqual(self._read(truncated), b"short")

        drift = os.path.join(tempfile.mkdtemp(), "drift.pak")
        self.addCleanup(os.unlink, drift)
        drift_layout = build_test_pak(drift, self.ORIGINAL)
        data = bytearray(self._read(drift))
        footer_at = len(data) - 44
        struct.pack_into("<Q", data, footer_at + 12,
                         drift_layout["index_len"] - 1)
        with open(drift, "wb") as handle:
            handle.write(data)
        before_drift = self._read(drift)
        with self.assertRaises(pak_patch_url.PakError):
            pak_patch_url.patch_pak(drift)
        self.assertEqual(self._read(drift), before_drift)

    def test_patch_pak_self_heal_and_no_url_mode(self):
        payload = b"payload-without-a-url"
        path, layout = self._pak(payload)
        with open(path, "r+b") as handle:
            handle.seek(PAK_HASH_AT)
            handle.write(b"\x00" * 20)
        info = pak_patch_url.patch_pak(path, None, None)
        self.assertEqual(info["occurrences"], 0)
        self.assertEqual(info["hits"], [])
        self.assertFalse(info["already_present"])
        self.assertFalse(info["missing"])
        self.assertTrue(info["changed"])
        self.assertEqual(info["touched"], ["hns/Content/Dummy.uasset"])
        self._assert_hashes_valid(path, layout, payload)

        before = self._read(path)
        clean = pak_patch_url.patch_pak(path, None, None)
        self.assertFalse(clean["changed"])
        self.assertEqual(clean["touched"], [])
        self.assertEqual(self._read(path), before)

        with open(path, "r+b") as handle:
            handle.seek(PAK_HASH_AT)
            handle.write(b"\x00" * 20)
        result = subprocess.run(
            [sys.executable, PAK_TOOL, path],
            capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("no URL args — hash self-heal mode", result.stdout)
        self.assertIn("done:", result.stdout)
        self._assert_hashes_valid(path, layout, payload)

    def test_already_present_target_repairs_stale_hashes_but_clean_is_byte_idempotent(self):
        payload = b"xx" + self.TARGET + b"yy"
        path, layout = self._pak(payload)
        with open(path, "r+b") as handle:
            handle.seek(PAK_HASH_AT)
            handle.write(b"\x00" * 20)
        info = pak_patch_url.patch_pak(path, self.ORIGINAL, self.TARGET)
        self.assertTrue(info["already_present"])
        self.assertFalse(info["missing"])
        self.assertEqual(info["occurrences"], 0)
        self.assertTrue(info["changed"])
        self.assertEqual(info["touched"], ["hns/Content/Dummy.uasset"])
        self._assert_hashes_valid(path, layout, payload)

        before = self._read(path)
        clean = pak_patch_url.patch_pak(path, self.ORIGINAL, self.TARGET)
        self.assertTrue(clean["already_present"])
        self.assertFalse(clean["changed"])
        self.assertEqual(clean["touched"], [])
        self.assertEqual(self._read(path), before)

        with open(path, "r+b") as handle:
            handle.seek(-20, os.SEEK_END)
            handle.write(b"\x00" * 20)
        footer = pak_patch_url.patch_pak(path, self.ORIGINAL, self.TARGET)
        self.assertTrue(footer["changed"])
        self.assertTrue(footer["footer_repaired"])
        self._assert_hashes_valid(path, layout, payload)

    def test_prior_target_direct_swap(self):
        payload = b"prefix" + self.ORIGINAL + b"suffix"
        path, layout = self._pak(payload)
        with open(path, "rb") as handle:
            original_bytes = handle.read()
        first = pak_patch_url.patch_pak(path, self.ORIGINAL, self.PRIOR)
        self.assertEqual(first["occurrences"], 1)
        swapped = pak_patch_url.patch_pak(path, self.PRIOR, self.TARGET)
        self.assertEqual(swapped["occurrences"], 1)
        self.assertEqual(swapped["touched"], ["hns/Content/Dummy.uasset"])
        self.assertTrue(swapped["changed"])
        self._assert_hashes_valid(
            path, layout, b"prefix" + self.TARGET + b"suffix")
        restored = pak_patch_url.patch_pak(path, self.TARGET, self.ORIGINAL)
        self.assertEqual(restored["occurrences"], 1)
        self.assertEqual(self._read(path), original_bytes)


class LauncherPrepareTest(unittest.TestCase):
    def test_url_padding_boundary_and_too_long_refusal(self):
        base = launcher.service_base_url("127.0.0.1", 8096)
        self.assertEqual(base, "http://127.0.0.1:8096")
        padded = launcher.pad_pak_url(base)
        self.assertEqual(padded, "http://127.0.0.1:8096/////////")
        self.assertEqual(len(padded.encode("utf-8")), 30)

        exact = "http://" + "a" * 18 + ":8096"
        self.assertEqual(len(exact), 30)
        self.assertEqual(launcher.pad_pak_url(exact), exact)

        too_long = "http://" + "a" * 19 + ":8096"
        self.assertEqual(len(too_long), 31)
        with self.assertRaises(launcher.LauncherError) as caught:
            launcher.pad_pak_url(too_long)
        self.assertIn("31", str(caught.exception))
        self.assertIn("30", str(caught.exception))
        with self.assertRaises(launcher.LauncherError):
            launcher.pad_pak_url("")

    def test_listen_ini_exact_bytes(self):
        expected_listen = (
            b"[/Script/EngineSettings.GameMapsSettings]\n"
            b"GameDefaultMap=/Game/Maps/GameCon/GameCon_PersistentLevel\n"
            b"LocalMapOptions=?game=Tag?listen?IsHost=true?"
            b"PlayerSessionID=host-1\n")
        expected_settings = (
            b"[/Script/hns.SLUserSettings]\n"
            b"Version=5\n"
            b"FirstMatchData=(PlayedFirstQuickMatch=True,SeenGhost=False,"
            b"PlayedTutorial=True)\n")
        self.assertEqual(launcher.listen_ini_bytes(), expected_listen)
        self.assertEqual(launcher.LISTEN_INI_BYTES, expected_listen)
        self.assertEqual(launcher.settings_ini_bytes(), expected_settings)
        self.assertEqual(launcher.SETTINGS_INI_BYTES, expected_settings)

        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "sub", "file.bin")
            self.assertTrue(launcher.write_bytes_if_changed(path, b"one\n"))
            self.assertEqual(launcher.write_bytes_if_changed(path, b"one\n"), False)
            with open(path, "rb") as handle:
                self.assertEqual(handle.read(), b"one\n")
            self.assertTrue(launcher.write_bytes_if_changed(path, b"two\n"))
            with open(path, "rb") as handle:
                self.assertEqual(handle.read(), b"two\n")
            self.assertFalse(os.path.exists(path + ".tmp"))

    def test_wildcard_service_host_rejected_for_base_url(self):
        for bad in ("0.0.0.0", "::", "*", "", "   "):
            with self.assertRaises(launcher.LauncherError) as caught:
                launcher.validate_service_host(bad)
            if bad.strip() in ("0.0.0.0", "::", "*"):
                self.assertIn("dialable", str(caught.exception))
                self.assertIn("GUL_BIND", str(caught.exception))
        for bad in ("0.0.0.0", "::"):
            with self.assertRaises(launcher.LauncherError):
                launcher.service_base_url(bad, 8096)
        self.assertEqual(launcher.service_base_url("192.168.1.20", 9000),
                         "http://192.168.1.20:9000")
        self.assertEqual(launcher.service_base_url("127.0.0.1", 65535),
                         "http://127.0.0.1:65535")
        for bad_port in (0, 65536, -1, "8096"):
            with self.assertRaises(launcher.LauncherError):
                launcher.service_base_url("127.0.0.1", bad_port)

    def _fake_seams(self, calls, verify_calls=None):
        verify_calls = verify_calls if verify_calls is not None else []

        def validate(game_dir):
            calls.append(("validate", game_dir))
            return {"game_dir": game_dir}

        def patch_exe(src, dst, profile):
            calls.append(("patch_exe", src, dst, profile))
            with open(src, "rb") as handle:
                data = handle.read()
            with open(dst, "wb") as handle:
                handle.write(data + b"|" + profile.encode("ascii"))

        def verify_exe(path, profile):
            verify_calls.append((path, profile))
            try:
                with open(path, "rb") as handle:
                    data = handle.read()
            except OSError:
                return False
            return data.endswith(b"|" + profile.encode("ascii"))

        return validate, patch_exe, verify_exe

    def _install_with_pak(self, tmp, payload):
        original_exe, _ = make_fake_install(tmp, exe_bytes=b"ORIGINAL-EXE")
        pak = os.path.join(tmp, "hns", "Content", "Paks",
                           "hns-WindowsNoEditor.pak")
        layout = build_test_pak(pak, payload)
        return original_exe, pak, layout

    def test_prepare_uses_injected_seams_and_never_touches_original(self):
        with tempfile.TemporaryDirectory() as tmp:
            exe, pak, layout = self._install_with_pak(
                tmp, b"head" + launcher.ORIGINAL_PAK_URL.encode() + b"tail")
            with open(exe, "rb") as handle:
                original_bytes = handle.read()
            config_path = os.path.join(tmp, "config", "launcher.json")
            calls, verify_calls = [], []
            validate, patch_exe, verify_exe = self._fake_seams(calls, verify_calls)

            result = launcher.prepare(
                tmp, {"service_host": "127.0.0.1", "service_port": 8096},
                validate=validate, patch_exe=patch_exe, verify_exe=verify_exe,
                config_path=config_path)

            with open(exe, "rb") as handle:
                self.assertEqual(handle.read(), original_bytes)
            win64 = os.path.join(tmp, "hns", "Binaries", "Win64")
            with open(os.path.join(win64, "Streamline.host.exe"), "rb") as handle:
                self.assertEqual(handle.read(), original_bytes + b"|host-play")
            with open(os.path.join(win64, "Streamline.play.exe"), "rb") as handle:
                self.assertEqual(handle.read(), original_bytes + b"|play")
            patched_profiles = [entry[3] for entry in calls if entry[0] == "patch_exe"]
            self.assertEqual(patched_profiles, ["host-play", "play"])
            self.assertEqual(calls[0], ("validate", tmp))

            with open(os.path.join(win64, "listen.ini"), "rb") as handle:
                self.assertEqual(handle.read(), launcher.LISTEN_INI_BYTES)
            settings_path = os.path.join(tmp, "config", "gameusersettings.ini")
            with open(settings_path, "rb") as handle:
                self.assertEqual(handle.read(), launcher.SETTINGS_INI_BYTES)
            saved = launcher.load_config(config_path)
            self.assertEqual(saved["game_dir"], tmp)
            self.assertEqual(saved["service_host"], "127.0.0.1")
            self.assertEqual(saved["service_port"], 8096)
            self.assertEqual(saved["pak_url"],
                             launcher.pad_pak_url("http://127.0.0.1:8096"))
            self.assertEqual(result["pak_url"], saved["pak_url"])
            with open(pak, "rb") as handle:
                payload = handle.read()[layout["payload_at"]:
                                        layout["payload_at"] + 4 + 30 + 4]
            self.assertEqual(
                payload,
                b"head" + launcher.pad_pak_url("http://127.0.0.1:8096").encode()
                + b"tail")

            with open(settings_path, "wb") as handle:
                handle.write(b"custom=1\n")
            calls2, verify2 = [], []
            validate2, patch2, verify_fn2 = self._fake_seams(calls2, verify2)
            result2 = launcher.prepare(
                tmp, saved, validate=validate2, patch_exe=patch2,
                verify_exe=verify_fn2, config_path=config_path)
            self.assertEqual([c for c in calls2 if c[0] == "patch_exe"], [])
            self.assertEqual(result2["role_exes"],
                             {"host-play": "skipped", "play": "skipped"})
            with open(settings_path, "rb") as handle:
                self.assertEqual(handle.read(), b"custom=1\n")

            # A wildcard service host is refused before any seam or write.
            before_pak = read_file(pak)
            before_settings = read_file(settings_path)
            for bad_host in ("0.0.0.0", "::", "*"):
                calls3, verify3 = [], []
                validate3, patch3, verify_fn3 = self._fake_seams(calls3, verify3)
                with self.assertRaises(launcher.LauncherError):
                    launcher.prepare(
                        tmp, saved, service_host=bad_host,
                        validate=validate3, patch_exe=patch3,
                        verify_exe=verify_fn3, config_path=config_path)
                self.assertEqual(calls3, [])
                self.assertEqual(verify3, [])
            self.assertEqual(read_file(pak), before_pak)
            self.assertEqual(read_file(settings_path), before_settings)

    def test_prepare_pak_boundary_idempotent_and_restore(self):
        with tempfile.TemporaryDirectory() as tmp:
            original = launcher.ORIGINAL_PAK_URL.encode()
            exe, pak, layout = self._install_with_pak(
                tmp, b"AA" + original + b"BB")
            with open(pak, "rb") as handle:
                original_pak_bytes = handle.read()
            with open(exe, "rb") as handle:
                original_exe_bytes = handle.read()
            config_path = os.path.join(tmp, "launcher.json")
            calls = []
            validate, patch_exe, verify_exe = self._fake_seams(calls)

            first = launcher.prepare(
                tmp, {"service_host": "127.0.0.1", "service_port": 8096},
                validate=validate, patch_exe=patch_exe, verify_exe=verify_exe,
                config_path=config_path)
            target_a = launcher.pad_pak_url("http://127.0.0.1:8096")
            self.assertEqual(first["pak_url"], target_a)
            with open(pak, "rb") as handle:
                after_first = handle.read()
            self.assertIn(target_a.encode(), after_first)
            self.assertNotIn(original, after_first)
            hashes = read_pak_hashes(
                pak, layout, b"AA" + target_a.encode() + b"BB")
            self.assertEqual(hashes["disk_hash"], hashes["digest"])
            self.assertEqual(hashes["index_hash"], hashes["digest"])
            self.assertEqual(hashes["footer_hash"], hashes["index_sha"])

            second = launcher.prepare(
                tmp, launcher.load_config(config_path),
                validate=validate, patch_exe=patch_exe, verify_exe=verify_exe,
                config_path=config_path)
            self.assertEqual(second["role_exes"],
                             {"host-play": "skipped", "play": "skipped"})
            with open(pak, "rb") as handle:
                self.assertEqual(handle.read(), after_first)
            self.assertEqual(second["config"]["pak_url"], target_a)

            # Direct move to a different service port/target.
            third = launcher.prepare(
                tmp, launcher.load_config(config_path), service_port=9000,
                validate=validate, patch_exe=patch_exe, verify_exe=verify_exe,
                config_path=config_path)
            target_b = launcher.pad_pak_url("http://127.0.0.1:9000")
            self.assertEqual(third["config"]["pak_url"], target_b)
            with open(pak, "rb") as handle:
                moved = handle.read()
            self.assertIn(target_b.encode(), moved)
            self.assertNotIn(target_a.encode(), moved)
            self.assertNotIn(original, moved)

            # Restore returns the original pak bytes exactly.
            restored = launcher.prepare(
                tmp, launcher.load_config(config_path), restore_pak=True,
                validate=validate, patch_exe=patch_exe, verify_exe=verify_exe,
                config_path=config_path)
            self.assertTrue(restored["restored"])
            self.assertIsNone(restored["config"]["pak_url"])
            self.assertIsNone(launcher.load_config(config_path)["pak_url"])
            with open(pak, "rb") as handle:
                self.assertEqual(handle.read(), original_pak_bytes)
            with open(exe, "rb") as handle:
                self.assertEqual(handle.read(), original_exe_bytes)

            # A successful restore is idempotent (self-heal, no rewrite).
            restored_again = launcher.prepare(
                tmp, launcher.load_config(config_path), restore_pak=True,
                validate=validate, patch_exe=patch_exe, verify_exe=verify_exe,
                config_path=config_path)
            self.assertEqual(restored_again["pak"]["changed"], False)

            # A 30-byte target with zero padding works.
            exact_host = "a" * 18
            exact_base = launcher.service_base_url(exact_host, 8096)
            self.assertEqual(len(exact_base), 30)
            exact = launcher.prepare(
                tmp, launcher.load_config(config_path), service_host=exact_host,
                service_port=8096, validate=validate, patch_exe=patch_exe,
                verify_exe=verify_exe, config_path=config_path)
            self.assertEqual(exact["pak_url"], exact_base)
            with open(pak, "rb") as handle:
                self.assertIn(exact_base.encode(), handle.read())
            launcher.prepare(
                tmp, launcher.load_config(config_path), restore_pak=True,
                validate=validate, patch_exe=patch_exe, verify_exe=verify_exe,
                config_path=config_path)

            # A 31-byte target is refused before validating or writing anything.
            os.unlink(os.path.join(tmp, "hns", "Binaries", "Win64",
                                   "Streamline.host.exe"))
            os.unlink(os.path.join(tmp, "hns", "Binaries", "Win64",
                                   "Streamline.play.exe"))
            before_pak = read_file(pak)
            before_config = launcher.load_config(config_path)
            calls_too_long = []
            v_long, p_long, ve_long = self._fake_seams(calls_too_long)
            with self.assertRaises(launcher.LauncherError) as caught:
                launcher.prepare(
                    tmp, before_config, service_host="a" * 19,
                    validate=v_long, patch_exe=p_long, verify_exe=ve_long,
                    config_path=config_path)
            self.assertIn("31", str(caught.exception))
            self.assertEqual(calls_too_long, [])
            self.assertEqual(read_file(pak), before_pak)
            self.assertEqual(launcher.load_config(config_path), before_config)
            self.assertFalse(os.path.exists(
                os.path.join(tmp, "hns", "Binaries", "Win64",
                             "Streamline.host.exe")))

            # A pak with neither the original nor the target is reported clearly.
            with open(pak, "wb") as handle:
                handle.write(b"XX" + b"http://unknown.example/123456789" + b"YY")
            with self.assertRaises(launcher.LauncherError) as caught:
                launcher.prepare(
                    tmp, before_config, validate=v_long, patch_exe=p_long,
                    verify_exe=ve_long, config_path=config_path)
            self.assertIn("pak", str(caught.exception).lower())

    def test_prepare_repairs_corrupt_and_wrong_profile_role_copy(self):
        with tempfile.TemporaryDirectory() as tmp:
            exe, pak, _layout = self._install_with_pak(
                tmp, b"head" + launcher.ORIGINAL_PAK_URL.encode() + b"tail")
            with open(exe, "rb") as handle:
                original_bytes = handle.read()
            config_path = os.path.join(tmp, "launcher.json")
            calls, verify_calls = [], []
            validate, patch_exe, verify_exe = self._fake_seams(calls, verify_calls)
            launcher.prepare(
                tmp, {"service_host": "127.0.0.1", "service_port": 8096},
                validate=validate, patch_exe=patch_exe, verify_exe=verify_exe,
                config_path=config_path)
            win64 = os.path.join(tmp, "hns", "Binaries", "Win64")
            host_exe = os.path.join(win64, "Streamline.host.exe")
            play_exe = os.path.join(win64, "Streamline.play.exe")

            # Corrupt the host copy: it must be re-patched from the original.
            with open(host_exe, "wb") as handle:
                handle.write(b"corrupt")
            calls.clear()
            result = launcher.prepare(
                tmp, launcher.load_config(config_path),
                validate=validate, patch_exe=patch_exe, verify_exe=verify_exe,
                config_path=config_path)
            patched = [entry[3] for entry in calls if entry[0] == "patch_exe"]
            self.assertEqual(patched, ["host-play"])
            self.assertEqual(result["role_exes"],
                             {"host-play": "created", "play": "skipped"})
            self.assertEqual(read_file(host_exe),
                             original_bytes + b"|host-play")

            # A play-profile copy sitting at the host path is wrong-profile.
            with open(host_exe, "wb") as handle:
                handle.write(read_file(play_exe))
            calls.clear()
            launcher.prepare(
                tmp, launcher.load_config(config_path),
                validate=validate, patch_exe=patch_exe, verify_exe=verify_exe,
                config_path=config_path)
            self.assertEqual([entry[3] for entry in calls
                              if entry[0] == "patch_exe"], ["host-play"])
            self.assertEqual(read_file(host_exe),
                             original_bytes + b"|host-play")

            # Default verify_exe handles the real patch_client tuple contract
            # and treats PatchError on a corrupt copy as not verified.
            with open(host_exe, "wb") as handle:
                handle.write(b"corrupt tiny file")
            calls.clear()
            launcher.prepare(
                tmp, launcher.load_config(config_path),
                validate=validate, patch_exe=patch_exe, config_path=config_path)
            default_patched = [entry[3] for entry in calls
                               if entry[0] == "patch_exe"]
            self.assertIn("host-play", default_patched)
            self.assertEqual(read_file(host_exe),
                             original_bytes + b"|host-play")
            self.assertEqual(read_file(exe), original_bytes)

    def test_prepare_wraps_patch_and_pak_errors(self):
        with tempfile.TemporaryDirectory() as tmp:
            exe, pak, _layout = self._install_with_pak(
                tmp, b"head" + launcher.ORIGINAL_PAK_URL.encode() + b"tail")
            config_path = os.path.join(tmp, "launcher.json")
            calls = []
            validate, _patch_exe, _verify_exe = self._fake_seams(calls)

            def failing_patch(src, dst, profile):
                raise patch_client.PatchError("boom at %s" % dst)

            with self.assertRaises(launcher.LauncherError) as caught:
                launcher.prepare(
                    tmp, {"service_host": "127.0.0.1", "service_port": 8096},
                    validate=validate, patch_exe=failing_patch,
                    config_path=config_path)
            self.assertIn("boom", str(caught.exception))

            with self.assertRaises(launcher.LauncherError) as caught:
                launcher.prepare(
                    tmp, {"service_host": "127.0.0.1", "service_port": 8096},
                    validate=validate,
                    patch_exe=lambda src, dst, profile: (_ for _ in ()).throw(
                        OSError("disk full at %s" % dst)),
                    config_path=config_path)
            self.assertIn("disk full", str(caught.exception))

            before_exe = read_file(exe)

            def failing_pak(path, old, new):
                raise pak_patch_url.PakError("synthetic pak failure")

            with self.assertRaises(launcher.LauncherError) as caught:
                launcher.prepare(
                    tmp, {"service_host": "127.0.0.1", "service_port": 8096},
                    validate=validate, patch_exe=_fake_ok_patch,
                    verify_exe=lambda path, profile: False,
                    patch_pak=failing_pak, config_path=config_path)
            self.assertIn("synthetic pak failure", str(caught.exception))

            # A real invalid pak (bad magic) is wrapped, not a traceback.
            with open(pak, "wb") as handle:
                handle.write(b"garbage" + launcher.ORIGINAL_PAK_URL.encode())
            with self.assertRaises(launcher.LauncherError) as caught:
                launcher.prepare(
                    tmp, {"service_host": "127.0.0.1", "service_port": 8096},
                    validate=validate, patch_exe=_fake_ok_patch,
                    verify_exe=lambda path, profile: False,
                    config_path=config_path)
            self.assertIn("pak", str(caught.exception).lower())
            self.assertNotIn("Traceback", str(caught.exception))
            self.assertEqual(read_file(exe), before_exe)

    def test_prepare_prior_target_direct_swap(self):
        with tempfile.TemporaryDirectory() as tmp:
            _exe, pak, _layout = self._install_with_pak(
                tmp, b"head" + launcher.ORIGINAL_PAK_URL.encode() + b"tail")
            with open(pak, "rb") as handle:
                original_pak = handle.read()
            config_path = os.path.join(tmp, "launcher.json")
            calls, spy_calls = [], []
            validate, patch_exe, verify_exe = self._fake_seams(calls)

            def spy_patch_pak(path, old, new):
                spy_calls.append((path, old, new))
                return pak_patch_url.patch_pak(path, old, new)

            launcher.prepare(
                tmp, {"service_host": "127.0.0.1", "service_port": 8096},
                validate=validate, patch_exe=patch_exe, verify_exe=verify_exe,
                patch_pak=spy_patch_pak, config_path=config_path)
            target_a = launcher.pad_pak_url("http://127.0.0.1:8096")
            self.assertEqual(spy_calls, [(pak, launcher.ORIGINAL_PAK_URL, target_a)])

            spy_calls.clear()
            launcher.prepare(
                tmp, launcher.load_config(config_path), service_port=9000,
                validate=validate, patch_exe=patch_exe, verify_exe=verify_exe,
                patch_pak=spy_patch_pak, config_path=config_path)
            target_b = launcher.pad_pak_url("http://127.0.0.1:9000")
            self.assertEqual(spy_calls, [(pak, target_a, target_b)])
            with open(pak, "rb") as handle:
                self.assertIn(target_b.encode(), handle.read())

            spy_calls.clear()
            launcher.prepare(
                tmp, launcher.load_config(config_path), restore_pak=True,
                validate=validate, patch_exe=patch_exe, verify_exe=verify_exe,
                patch_pak=spy_patch_pak, config_path=config_path)
            self.assertEqual(spy_calls, [(pak, target_b, launcher.ORIGINAL_PAK_URL)])
            self.assertEqual(read_file(pak), original_pak)


def _fake_ok_patch(src, dst, profile):
    with open(src, "rb") as handle:
        data = handle.read()
    with open(dst, "wb") as handle:
        handle.write(data + b"|" + profile.encode("ascii"))


def free_loopback_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def port_closed(host, port):
    try:
        with socket.create_connection((host, port), timeout=0.2):
            return False
    except OSError:
        return True


def spawn_sleeper(seconds=30):
    proc = subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(%d)" % seconds],
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL)
    deadline = time.monotonic() + 2.0
    while time.monotonic() < deadline:
        identity = launcher.process_identity(proc.pid)
        if identity and "time.sleep(" in identity.get("command", ""):
            break
        time.sleep(0.02)
    return proc


def terminate_child(proc):
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)


class LauncherServiceTest(unittest.TestCase):
    def test_service_start_health_stop_real_mock_and_failures(self):
        with tempfile.TemporaryDirectory() as tmp:
            port = free_loopback_port()
            base_url = "http://127.0.0.1:%d" % port
            log_path = os.path.join(tmp, "logs", "mock_appserver.log")
            service = launcher.start_mock_service(
                host="127.0.0.1", port=port, base_url=base_url,
                game_host="127.0.0.1", game_port=7777, log_path=log_path,
                bind="127.0.0.1", ready_timeout=10.0)
            try:
                self.assertIsInstance(service.pid, int)
                self.assertIsNone(service.process.poll())
                self.assertEqual(service.base_url, base_url)
                self.assertEqual(service.host, "127.0.0.1")
                self.assertEqual(service.port, port)
                self.assertEqual(service.log_path, log_path)
                self.assertEqual(service.env["GUL_BASE"], base_url)
                self.assertEqual(service.env["GUL_BIND"], "127.0.0.1")
                self.assertEqual(service.env["GUL_GAME_HOST"], "127.0.0.1")
                self.assertEqual(service.env["GUL_GAME_PORT"], "7777")
                self.assertEqual(service.env["GUL_LOG"], log_path)
                self.assertIn("mock_appserver.py",
                              service.identity["command"])
                self.assertTrue(launcher.service_health(base_url))
                self.assertTrue(launcher.wait_for_service(base_url,
                                                          timeout=2.0))
            finally:
                service.stop(timeout=5.0)
            self.assertIsNotNone(service.process.poll())
            self.assertTrue(port_closed("127.0.0.1", port))
            self.assertFalse(launcher.service_health(base_url))
            service.stop(timeout=5.0)
            self.assertIsNotNone(service.process.poll())

            env = launcher.build_mock_env(
                {"KEEP": "yes"}, "http://127.0.0.1:9000", "10.0.0.2", 8888,
                "/tmp/x.log")
            self.assertEqual(env["KEEP"], "yes")
            self.assertEqual(env["GUL_BASE"], "http://127.0.0.1:9000")
            self.assertEqual(env["GUL_BIND"], "0.0.0.0")
            self.assertEqual(env["GUL_GAME_HOST"], "10.0.0.2")
            self.assertEqual(env["GUL_GAME_PORT"], "8888")
            self.assertEqual(env["GUL_LOG"], "/tmp/x.log")

            # Port conflict: the mock exits early, is reaped, and reports clearly.
            conflict_port = free_loopback_port()
            listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.addCleanup(listener.close)
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            listener.bind(("127.0.0.1", conflict_port))
            listener.listen(1)
            with self.assertRaises(launcher.LauncherError) as caught:
                launcher.start_mock_service(
                    host="127.0.0.1", port=conflict_port,
                    base_url="http://127.0.0.1:%d" % conflict_port,
                    game_host="127.0.0.1", game_port=7777,
                    log_path=os.path.join(tmp, "conflict.log"),
                    bind="127.0.0.1", ready_timeout=5.0)
            self.assertIn("in use", str(caught.exception).lower())
            self.assertIn("port", str(caught.exception).lower())
            self.assertIn("conflict.log", str(caught.exception))

            # A listener on loopback still conflicts when the mock binds all interfaces.
            wildcard_port = free_loopback_port()
            loop_listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.addCleanup(loop_listener.close)
            loop_listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            loop_listener.bind(("127.0.0.1", wildcard_port))
            loop_listener.listen(1)
            with self.assertRaises(launcher.LauncherError) as caught:
                launcher.start_mock_service(
                    host="127.0.0.1", port=wildcard_port,
                    base_url="http://127.0.0.1:%d" % wildcard_port,
                    game_host="127.0.0.1", game_port=7777,
                    log_path=os.path.join(tmp, "wildcard.log"),
                    bind="0.0.0.0", ready_timeout=5.0)
            self.assertIn("in use", str(caught.exception).lower())

            # An early child exit is reaped and reports the exit plus log hint.
            exited = []

            def early_exit_popen(cmd, **kwargs):
                proc = subprocess.Popen([sys.executable, "-c", "pass"],
                                        **kwargs)
                exited.append(proc)
                return proc

            early_port = free_loopback_port()
            with self.assertRaises(launcher.LauncherError) as caught:
                launcher.start_mock_service(
                    host="127.0.0.1", port=early_port,
                    base_url="http://127.0.0.1:%d" % early_port,
                    game_host="127.0.0.1", game_port=7777,
                    log_path=os.path.join(tmp, "early.log"),
                    bind="127.0.0.1", ready_timeout=5.0,
                    popen=early_exit_popen)
            self.assertIn("exited", str(caught.exception))
            self.assertIn("early.log", str(caught.exception))
            self.assertEqual(len(exited), 1)
            self.assertIsNotNone(exited[0].poll())

    def test_start_failure_cleans_child_after_health_timeout_and_health_exception(self):
        with tempfile.TemporaryDirectory() as tmp:
            spawned = []

            def recording_popen(cmd, **kwargs):
                proc = subprocess.Popen(cmd, **kwargs)
                spawned.append(proc)
                return proc

            port = free_loopback_port()
            base_url = "http://127.0.0.1:%d" % port
            start = time.monotonic()
            with self.assertRaises(launcher.LauncherError) as caught:
                launcher.start_mock_service(
                    host="127.0.0.1", port=port, base_url=base_url,
                    game_host="127.0.0.1", game_port=7777,
                    log_path=os.path.join(tmp, "timeout.log"),
                    bind="127.0.0.1", ready_timeout=0.3,
                    health_fn=lambda _url: False, popen=recording_popen)
            self.assertLess(time.monotonic() - start, 5.0)
            self.assertIn("did not answer", str(caught.exception))
            self.assertIn("timeout.log", str(caught.exception))
            self.assertEqual(len(spawned), 1)
            self.assertIsNotNone(spawned[0].poll())
            self.assertTrue(port_closed("127.0.0.1", port))

            port = free_loopback_port()
            base_url = "http://127.0.0.1:%d" % port
            spawned.clear()

            def exploding_health(_url):
                raise RuntimeError("probe exploded")

            with self.assertRaises(launcher.LauncherError) as caught:
                launcher.start_mock_service(
                    host="127.0.0.1", port=port, base_url=base_url,
                    game_host="127.0.0.1", game_port=7777,
                    log_path=os.path.join(tmp, "exception.log"),
                    bind="127.0.0.1", ready_timeout=5.0,
                    health_fn=exploding_health, popen=recording_popen)
            self.assertIn("probe exploded", str(caught.exception))
            self.assertEqual(len(spawned), 1)
            self.assertIsNotNone(spawned[0].poll())
            self.assertTrue(port_closed("127.0.0.1", port))

            # Direct wait_ready failure also cleans up the child.
            port = free_loopback_port()
            base_url = "http://127.0.0.1:%d" % port
            service = launcher.start_mock_service(
                host="127.0.0.1", port=port, base_url=base_url,
                game_host="127.0.0.1", game_port=7777,
                log_path=os.path.join(tmp, "direct.log"),
                bind="127.0.0.1", ready_timeout=10.0)
            with self.assertRaises(launcher.LauncherError):
                service.wait_ready(timeout=0.2,
                                   health_fn=lambda _url: False)
            self.assertIsNotNone(service.process.poll())
            self.assertTrue(port_closed("127.0.0.1", port))

    def test_identity_is_read_after_mock_is_ready(self):
        port = free_loopback_port()
        base_url = "http://127.0.0.1:%d" % port
        with tempfile.TemporaryDirectory() as tmp:
            def popen(cmd, **kwargs):
                return subprocess.Popen(
                    [sys.executable, "-c", "import time; time.sleep(30)"],
                    **kwargs)

            settled = {"platform": "posix", "started": "x",
                       "command": "python3 mock_appserver.py %d" % port}
            seen_at_health = []
            with mock.patch.object(launcher, "process_identity",
                                   return_value=settled) as probe:
                def health(_url):
                    seen_at_health.append(probe.call_count)
                    return True

                service = launcher.start_mock_service(
                    host="127.0.0.1", port=port, base_url=base_url,
                    game_host="127.0.0.1", game_port=7777,
                    log_path=os.path.join(tmp, "ready.log"),
                    bind="127.0.0.1", ready_timeout=5.0,
                    health_fn=health, popen=popen)
            try:
                self.assertEqual(seen_at_health, [0])
                self.assertEqual(service.identity, settled)
                self.assertEqual(probe.call_count, 1)
            finally:
                service.stop(timeout=5.0)

    def test_session_state_and_stop_only_recorded_pid(self):
        with tempfile.TemporaryDirectory() as tmp:
            config_path = os.path.join(tmp, "launcher.json")
            self.assertIsNone(launcher.read_session_state(config_path))
            result = launcher.stop_session(config_path)
            self.assertTrue(result["ok"])
            self.assertEqual(result["message"], "nothing to stop")

            proc = spawn_sleeper()
            other = spawn_sleeper()
            self.addCleanup(terminate_child, proc)
            self.addCleanup(terminate_child, other)
            identity = launcher.process_identity(proc.pid)
            self.assertIsNotNone(identity)
            self.assertIn("python", identity["command"].lower())
            state = {
                "owner": "owner-1",
                "role": "host",
                "base_url": "http://127.0.0.1:8096",
                "game_host": "127.0.0.1",
                "game_port": 7777,
                "service": {
                    "pid": proc.pid,
                    "started": identity["started"],
                    "command_or_image": identity["command"],
                    "identity": identity,
                    "log": os.path.join(tmp, "logs", "mock_appserver.log"),
                    "port": 8096,
                },
            }
            launcher.write_session_state(config_path, state)
            self.assertEqual(launcher.read_session_state(config_path), state)
            session_path = os.path.join(tmp, "session.json")
            self.assertTrue(os.path.isfile(session_path))

            stop_result = launcher.stop_session(config_path, timeout=5.0)
            self.assertTrue(stop_result["ok"])
            self.assertEqual([item["role"] for item in stop_result["stopped"]],
                             ["service"])
            proc.wait(timeout=5)
            self.assertIsNotNone(proc.poll())
            self.assertIsNone(other.poll())
            self.assertFalse(os.path.exists(session_path))
            again = launcher.stop_session(config_path)
            self.assertTrue(again["ok"])
            self.assertEqual(again["message"], "nothing to stop")

    def test_stop_refuses_stale_or_foreign_pid(self):
        with tempfile.TemporaryDirectory() as tmp:
            config_path = os.path.join(tmp, "launcher.json")

            dead = subprocess.Popen(
                [sys.executable, "-c", "pass"],
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL)
            dead.wait(timeout=10)
            dead_pid = dead.pid
            state = {
                "owner": "dead-owner",
                "role": "host",
                "base_url": "http://127.0.0.1:8096",
                "game_host": "127.0.0.1",
                "game_port": 7777,
                "service": {
                    "pid": dead_pid,
                    "identity": {"platform": "posix",
                                 "started": "Mon Jan 1 00:00:00 2001",
                                 "command": "gone"},
                },
            }
            launcher.write_session_state(config_path, state)
            stale_result = launcher.stop_session(config_path)
            self.assertTrue(stale_result["ok"])
            self.assertEqual(len(stale_result["stale"]), 1)
            self.assertEqual(stale_result["refused"], [])
            self.assertFalse(os.path.exists(
                os.path.join(tmp, "session.json")))

            decoy = spawn_sleeper()
            self.addCleanup(terminate_child, decoy)
            foreign_state = {
                "owner": "foreign-owner",
                "role": "join",
                "base_url": "http://127.0.0.1:8096",
                "game_host": "127.0.0.1",
                "game_port": 7777,
                "service": {
                    "pid": decoy.pid,
                    "started": "Mon Jan 1 00:00:00 2001",
                    "command_or_image": "not the decoy command",
                    "identity": {
                        "platform": "posix",
                        "started": "Mon Jan 1 00:00:00 2001",
                        "command": "not the decoy command",
                    },
                },
            }
            launcher.write_session_state(config_path, foreign_state)
            foreign_result = launcher.stop_session(config_path)
            self.assertFalse(foreign_result["ok"])
            self.assertEqual(foreign_result["stopped"], [])
            self.assertEqual(len(foreign_result["refused"]), 1)
            self.assertIsNone(decoy.poll())
            self.assertTrue(os.path.isfile(
                os.path.join(tmp, "session.json")))
            self.assertEqual(launcher.read_session_state(config_path),
                             foreign_state)

            cli = subprocess.run(
                [sys.executable, os.path.join(TOOLS, "launcher.py"),
                 "stop", "--config", config_path],
                capture_output=True, text=True, timeout=30)
            self.assertNotEqual(cli.returncode, 0, cli.stdout + cli.stderr)
            self.assertIn("error:", cli.stderr)
            self.assertIsNone(decoy.poll())
            self.assertEqual(launcher.read_session_state(config_path),
                             foreign_state)


class LauncherRegistryTest(unittest.TestCase):
    def _serve_registry(self, entries):
        registry = registry_server.Registry()
        for entry in entries:
            registry.upsert(entry)
        httpd = registry_server.serve(registry, "127.0.0.1", 0, False)
        port = httpd.server_address[1]
        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()

        def cleanup():
            httpd.shutdown()
            httpd.server_close()
            thread.join(timeout=5)

        self.addCleanup(cleanup)
        return "http://127.0.0.1:%d/servers.txt" % port

    def test_registry_parsing_and_join_selection_errors(self):
        text = (
            "Alpha|10.0.0.1:7777|2|16\n"
            "this line is malformed\n"
            "\n"
            "Beta|10.0.0.2:8888\n"
            "|10.0.0.3:7777|1|4\n"
            "Gamma|nocolon|1|4\n"
            "Delta|10.0.0.4:notaport|1|4\n"
            "Dup|10.0.0.5:7777|0|8\n"
            "Dup|10.0.0.6:7778|1|8\n"
            "Epsilon|10.0.0.7:7779|5|16\n")
        entries, skipped = launcher.parse_registry_text(text)
        self.assertEqual(skipped, 4)
        self.assertEqual([entry["name"] for entry in entries],
                         ["Alpha", "Beta", "Dup", "Dup", "Epsilon"])
        self.assertEqual(entries[0], {
            "name": "Alpha", "host": "10.0.0.1", "port": 7777,
            "players": 2, "max": 16})
        self.assertEqual(entries[1], {
            "name": "Beta", "host": "10.0.0.2", "port": 8888,
            "players": 0, "max": 0})

        self.assertEqual(launcher.resolve_join_target(entries, "1"),
                         entries[0])
        self.assertEqual(launcher.resolve_join_target(entries, "2"),
                         entries[1])
        self.assertEqual(launcher.resolve_join_target(entries, "beta"),
                         entries[1])
        self.assertEqual(launcher.resolve_join_target(entries, "EPSILON"),
                         entries[4])
        for bad in ("0", "99"):
            with self.assertRaises(launcher.LauncherError) as caught:
                launcher.resolve_join_target(entries, bad)
            self.assertIn("out of range", str(caught.exception))
        with self.assertRaises(launcher.LauncherError) as caught:
            launcher.resolve_join_target(entries, "Missing")
        self.assertIn("Missing", str(caught.exception))
        with self.assertRaises(launcher.LauncherError) as caught:
            launcher.resolve_join_target(entries, "dup")
        self.assertIn("ambiguous", str(caught.exception).lower())
        with self.assertRaises(launcher.LauncherError):
            launcher.resolve_join_target(entries, "")

        url = self._serve_registry([
            {"name": "Alpha", "host": "10.0.0.1", "port": 7777,
             "players": 2, "max": 16},
            {"name": "Beta", "host": "10.0.0.2", "port": 8888,
             "players": 0, "max": 0},
        ])
        fetched, fetch_skipped = launcher.fetch_registry(url, timeout=5.0)
        self.assertEqual(fetch_skipped, 0)
        self.assertEqual([entry["name"] for entry in fetched],
                         ["Alpha", "Beta"])

        with tempfile.TemporaryDirectory() as tmp:
            config_path = os.path.join(tmp, "launcher.json")
            listed = subprocess.run(
                [sys.executable, os.path.join(TOOLS, "launcher.py"),
                 "servers", "--config", config_path, "--registry-url", url],
                capture_output=True, text=True, timeout=30)
            self.assertEqual(listed.returncode, 0,
                             listed.stdout + listed.stderr)
            self.assertIn("1. Alpha  10.0.0.1:7777  2/16", listed.stdout)
            self.assertIn("2. Beta  10.0.0.2:8888  0/0", listed.stdout)

            closed_port = free_loopback_port()
            dead_url = "http://127.0.0.1:%d/servers.txt" % closed_port
            with self.assertRaises(launcher.LauncherError) as caught:
                launcher.fetch_registry(dead_url, timeout=1.0)
            self.assertIn("registry unreachable at %s" % dead_url,
                          str(caught.exception))
            failed = subprocess.run(
                [sys.executable, os.path.join(TOOLS, "launcher.py"),
                 "servers", "--config", config_path, "--registry-url", dead_url],
                capture_output=True, text=True, timeout=30)
            self.assertEqual(failed.returncode, 1)
            self.assertIn("error: registry unreachable at %s" % dead_url,
                          failed.stderr)
            self.assertNotIn("Traceback", failed.stderr)


class LauncherHostJoinTest(unittest.TestCase):
    def test_host_join_command_env_and_join_plan(self):
        with tempfile.TemporaryDirectory() as tmp:
            game_dir = os.path.join(tmp, "My Game", "Streamline")
            config_dir = os.path.join(tmp, "My Config")
            paths = launcher.install_paths(game_dir)
            settings = os.path.join(config_dir, "gameusersettings.ini")
            logs_dir = os.path.join(config_dir, "logs")
            host_log = os.path.join(logs_dir, "host.log")
            join_log = os.path.join(logs_dir, "join.log")

            host_cmd = launcher.host_command(paths, paths["listen_ini"],
                                             host_log, settings)
            self.assertEqual(host_cmd, [
                paths["host_exe"],
                "-NOSTEAM", "-NOFUEL", "-windowed",
                "-resx=1024", "-resy=768", "-nosound", "-nosplash",
                "-FORCELOGFLUSH",
                "-EngineIni=" + paths["listen_ini"],
                "-abslog=" + host_log,
                "-GameUserSettingsINI=" + settings,
            ])
            self.assertIn(" ", host_cmd[0])
            self.assertIn(" ", host_cmd[-3])
            self.assertIn(" ", host_cmd[-2])
            self.assertIn(" ", host_cmd[-1])

            join_cmd = launcher.join_command(paths, join_log, settings)
            self.assertEqual(join_cmd, [
                paths["play_exe"],
                "-NOSTEAM", "-NOFUEL", "-windowed",
                "-resx=1280", "-resy=720", "-nosound", "-nosplash",
                "-FORCELOGFLUSH",
                "-RunURL=streamline:/join/game/1",
                "-abslog=" + join_log,
                "-GameUserSettingsINI=" + settings,
            ])

            cfg = {
                "service_host": "192.168.1.20",
                "service_port": 8096,
            }
            target = {"name": "Remote", "host": "10.0.0.9", "port": 8888,
                      "players": 1, "max": 16}
            plan = launcher.join_plan(cfg, target, paths, logs_dir, settings)
            self.assertEqual(set(plan), {"host", "port", "mock_env", "command"})
            self.assertEqual(plan["host"], "10.0.0.9")
            self.assertEqual(plan["port"], 8888)
            env = plan["mock_env"]
            self.assertEqual(env["GUL_BASE"], "http://192.168.1.20:8096")
            self.assertEqual(env["GUL_BIND"], "0.0.0.0")
            self.assertEqual(env["GUL_GAME_HOST"], "10.0.0.9")
            self.assertEqual(env["GUL_GAME_PORT"], "8888")
            self.assertEqual(env["GUL_LOG"],
                             os.path.join(logs_dir, "mock_appserver.log"))
            self.assertEqual(plan["command"],
                             launcher.join_command(paths, join_log, settings))
            padded = launcher.pad_pak_url(env["GUL_BASE"])
            self.assertEqual(len(padded), 30)
            self.assertNotEqual(padded, env["GUL_BASE"])
            self.assertTrue(padded.startswith(env["GUL_BASE"]))
            with self.assertRaises(launcher.LauncherError):
                launcher.join_plan({"service_host": "0.0.0.0",
                                    "service_port": 8096},
                                   target, paths, logs_dir, settings)

    def _fake_prepare_env(self, config_path):
        calls = []

        def fake_prepare(game_dir, cfg, **kwargs):
            calls.append((game_dir, dict(cfg), kwargs))
            merged = dict(launcher.DEFAULT_CONFIG)
            merged.update(cfg or {})
            merged["game_dir"] = game_dir
            if kwargs.get("service_host") is not None:
                merged["service_host"] = kwargs["service_host"]
            if kwargs.get("service_port") is not None:
                merged["service_port"] = kwargs["service_port"]
            return {
                "config": merged,
                "paths": launcher.install_paths(game_dir),
                "settings_ini": os.path.join(
                    os.path.dirname(config_path), "gameusersettings.ini"),
            }

        return calls, fake_prepare

    def test_host_orchestration_with_fake_service_and_game(self):
        with tempfile.TemporaryDirectory() as tmp:
            game_dir = os.path.join(tmp, "My Game")
            config_path = os.path.join(tmp, "config", "launcher.json")
            prepare_calls, fake_prepare = self._fake_prepare_env(config_path)
            service_calls = []
            spawn_calls = []
            captured = {}

            class FakeService:
                def __init__(self, kwargs):
                    self.pid = 424242
                    self.port = kwargs["port"]
                    self.host = kwargs["host"]
                    self.base_url = kwargs["base_url"]
                    self.identity = {"platform": "posix",
                                     "started": "started",
                                     "command": "mock"}
                    self.stopped = 0

                def stop(self, timeout=5.0):
                    self.stopped += 1

            def service_factory(**kwargs):
                service_calls.append(kwargs)
                return FakeService(kwargs)

            class FakeGame:
                def __init__(self, cmd, raise_on_wait=None):
                    self.cmd = cmd
                    self.pid = 434343
                    self.returncode = None
                    self.terminated = False
                    self.killed = False
                    self.raise_on_wait = raise_on_wait

                def poll(self):
                    return self.returncode

                def wait(self, timeout=None):
                    if self.raise_on_wait is not None:
                        exc = self.raise_on_wait
                        self.raise_on_wait = None
                        raise exc
                    captured["state"] = launcher.read_session_state(config_path)
                    self.returncode = 0
                    return 0

                def terminate(self):
                    self.terminated = True
                    self.returncode = -15

                def kill(self):
                    self.killed = True
                    self.returncode = -9

            wait_raises = {"exc": None}

            def fake_popen(cmd, **kwargs):
                proc = FakeGame(cmd, wait_raises["exc"])
                spawn_calls.append((cmd, kwargs, proc))
                return proc

            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                result = launcher.run_host(
                    config_path, game_dir, {"registry_url": "http://x/"},
                    service_host="127.0.0.1", service_port=8096,
                    game_host="192.168.1.20", game_port=7777,
                    prepare_fn=fake_prepare, service_factory=service_factory,
                    popen=fake_popen)
            self.assertEqual(result, 0)
            self.assertEqual(len(prepare_calls), 1)
            self.assertEqual(prepare_calls[0][2]["service_host"], "127.0.0.1")
            self.assertEqual(prepare_calls[0][2]["service_port"], 8096)
            self.assertEqual(len(service_calls), 1)
            svc_call = service_calls[0]
            self.assertEqual(svc_call["host"], "127.0.0.1")
            self.assertEqual(svc_call["port"], 8096)
            self.assertEqual(svc_call["base_url"], "http://127.0.0.1:8096")
            self.assertEqual(svc_call["game_host"], "192.168.1.20")
            self.assertEqual(svc_call["game_port"], 7777)
            self.assertEqual(svc_call["bind"], "0.0.0.0")
            logs_dir = os.path.join(os.path.dirname(config_path), "logs")
            self.assertEqual(svc_call["log_path"],
                             os.path.join(logs_dir, "mock_appserver.log"))
            paths = launcher.install_paths(game_dir)
            settings = os.path.join(os.path.dirname(config_path),
                                    "gameusersettings.ini")
            expected_cmd = launcher.host_command(
                paths, paths["listen_ini"],
                os.path.join(logs_dir, "host.log"), settings)
            self.assertEqual(len(spawn_calls), 1)
            self.assertEqual(spawn_calls[0][0], expected_cmd)
            self.assertEqual(spawn_calls[0][1], {})
            state = captured["state"]
            self.assertEqual(state["role"], "host")
            self.assertTrue(state["owner"])
            self.assertEqual(state["base_url"], "http://127.0.0.1:8096")
            self.assertEqual(state["game_host"], "192.168.1.20")
            self.assertEqual(state["game_port"], 7777)
            self.assertEqual(state["service"]["pid"], 424242)
            self.assertEqual(state["service"]["port"], 8096)
            self.assertEqual(state["game"]["pid"], 434343)
            self.assertEqual(state["game"]["exe"], paths["host_exe"])
            self.assertEqual(len(service_calls), 1)
            self.assertIn("192.168.1.20:7777", out.getvalue())
            self.assertIn("join --host 192.168.1.20 --port 7777",
                          out.getvalue())
            self.assertFalse(os.path.exists(
                os.path.join(os.path.dirname(config_path), "session.json")))

            # Join orchestration with fake seams and a non-default target port.
            service_calls.clear()
            spawn_calls.clear()
            captured.clear()
            out = io.StringIO()
            target = {"name": "Remote", "host": "10.0.0.9", "port": 8888,
                      "players": 1, "max": 16}
            with contextlib.redirect_stdout(out):
                result = launcher.run_join(
                    config_path, game_dir, {},
                    target, service_host="127.0.0.1", service_port=8096,
                    prepare_fn=fake_prepare, service_factory=service_factory,
                    popen=fake_popen)
            self.assertEqual(result, 0)
            self.assertEqual(len(service_calls), 1)
            self.assertEqual(service_calls[0]["game_host"], "10.0.0.9")
            self.assertEqual(service_calls[0]["game_port"], 8888)
            self.assertEqual(service_calls[0]["base_url"],
                             "http://127.0.0.1:8096")
            expected_join = launcher.join_command(
                launcher.install_paths(game_dir),
                os.path.join(logs_dir, "join.log"), settings)
            self.assertEqual(spawn_calls[0][0], expected_join)
            state = captured["state"]
            self.assertEqual(state["role"], "join")
            self.assertEqual(state["base_url"], "http://127.0.0.1:8096")
            self.assertEqual(state["game_host"], "10.0.0.9")
            self.assertEqual(state["game_port"], 8888)
            self.assertEqual(state["game"]["exe"],
                             launcher.install_paths(game_dir)["play_exe"])
            self.assertIn("10.0.0.9:8888", out.getvalue())
            self.assertFalse(os.path.exists(
                os.path.join(os.path.dirname(config_path), "session.json")))

            # Ctrl+C during supervision still stops the game and own service.
            service_calls.clear()
            spawn_calls.clear()
            wait_raises["exc"] = KeyboardInterrupt()
            with self.assertRaises(KeyboardInterrupt):
                launcher.run_host(
                    config_path, game_dir, {},
                    service_host="127.0.0.1", service_port=8096,
                    prepare_fn=fake_prepare, service_factory=service_factory,
                    popen=fake_popen)
            proc = spawn_calls[0][2]
            self.assertTrue(proc.terminated)
            self.assertFalse(os.path.exists(
                os.path.join(os.path.dirname(config_path), "session.json")))

    def test_host_mock_not_reused_and_borrowed_state_preserved(self):
        with tempfile.TemporaryDirectory() as tmp:
            game_dir = os.path.join(tmp, "game")
            config_a = os.path.join(tmp, "config-a", "launcher.json")
            config_b = os.path.join(tmp, "config-b", "launcher.json")
            target = {"name": "Remote", "host": "10.0.0.9", "port": 8888,
                      "players": 0, "max": 16}
            decoy = spawn_sleeper()
            self.addCleanup(terminate_child, decoy)
            identity = launcher.process_identity(decoy.pid)
            state_a = {
                "owner": "host-a-owner",
                "role": "host",
                "base_url": "http://127.0.0.1:8096",
                "game_host": "127.0.0.1",
                "game_port": 7777,
                "service": {
                    "pid": decoy.pid,
                    "started": identity["started"],
                    "command_or_image": identity["command"],
                    "identity": identity,
                    "log": os.path.join(tmp, "config-a", "logs",
                                        "mock_appserver.log"),
                    "port": 8096,
                },
            }
            launcher.write_session_state(config_a, state_a)
            session_a = os.path.join(tmp, "config-a", "session.json")
            before_state_bytes = read_file(session_a)

            called = []
            _, fake_prepare = self._fake_prepare_env(config_a)

            def spy_prepare(*args, **kwargs):
                called.append(("prepare", args, kwargs))
                return fake_prepare(*args, **kwargs)

            def spy_service(**kwargs):
                called.append(("service", kwargs))
                raise AssertionError("join-B must not start a service here")

            def spy_popen(cmd, **kwargs):
                called.append(("popen", cmd))
                raise AssertionError("join-B must not launch a game here")

            with contextlib.redirect_stdout(io.StringIO()):
                with self.assertRaises(launcher.LauncherError) as caught:
                    launcher.run_join(
                        config_a, game_dir, {},
                        target, service_host="127.0.0.1", service_port=8096,
                        prepare_fn=spy_prepare, service_factory=spy_service,
                        popen=spy_popen)
            self.assertIn("stop", str(caught.exception).lower())
            self.assertEqual(called, [])
            self.assertEqual(read_file(session_a), before_state_bytes)
            self.assertIsNone(decoy.poll())

            # A separate config does not adopt or stop host-A's live mock;
            # the port conflict is reported clearly and host-A keeps running.
            port = free_loopback_port()
            base_url = "http://127.0.0.1:%d" % port
            mock_log = os.path.join(tmp, "config-a", "logs",
                                    "shared_mock.log")
            host_service = launcher.start_mock_service(
                host="127.0.0.1", port=port, base_url=base_url,
                game_host="127.0.0.1", game_port=7777, log_path=mock_log,
                bind="0.0.0.0", ready_timeout=10.0)
            self.addCleanup(host_service.stop)
            calls_b, prepare_b = self._fake_prepare_env(config_b)
            called_b = []

            def prepare_b_spy(*args, **kwargs):
                called_b.append("prepare")
                return prepare_b(*args, **kwargs)

            def popen_b(*args, **kwargs):
                called_b.append("popen")
                raise AssertionError("port conflict must stop before launch")

            cfg_b = {"service_host": "127.0.0.1", "service_port": port,
                     "game_dir": game_dir}
            with contextlib.redirect_stdout(io.StringIO()):
                with self.assertRaises(launcher.LauncherError) as caught:
                    launcher.run_join(
                        config_b, game_dir, cfg_b, target,
                        service_host="127.0.0.1", service_port=port,
                        prepare_fn=prepare_b_spy, popen=popen_b)
            self.assertIn("port", str(caught.exception).lower())
            self.assertEqual(called_b, ["prepare"])
            self.assertIsNone(host_service.process.poll())
            self.assertTrue(launcher.service_health(base_url))
            self.assertEqual(read_file(session_a), before_state_bytes)
            self.assertFalse(os.path.exists(
                os.path.join(tmp, "config-b", "session.json")))
            host_service.stop(timeout=5.0)


class LauncherRoomTest(unittest.TestCase):
    ROOM = {
        "code": "ABC234",
        "token": "0" * 32,
        "ttl": 60.0,
        "heartbeat": 20.0,
        "relay": {"host": "10.0.0.9", "port": 7788},
        "game": {"host": "127.0.0.1", "port": 7777},
        "max_joiners": 16,
    }

    def _fake_prepare(self, config_path):
        def fake_prepare(game_dir, cfg, **kwargs):
            merged = dict(launcher.DEFAULT_CONFIG)
            merged.update(cfg or {})
            merged["game_dir"] = game_dir
            return {
                "config": merged,
                "paths": launcher.install_paths(game_dir),
                "settings_ini": os.path.join(
                    os.path.dirname(config_path), "gameusersettings.ini"),
            }

        return fake_prepare

    def test_join_room_resolves_relay_not_game_endpoint(self):
        with tempfile.TemporaryDirectory() as tmp:
            paths = launcher.install_paths(os.path.join(tmp, "Streamline"))
            settings = os.path.join(tmp, "gameusersettings.ini")
            logs_dir = os.path.join(tmp, "logs")
            with mock.patch.object(rooms_relay, "lookup_room",
                                   return_value=dict(self.ROOM)) as lookup:
                target = launcher.resolve_room_target(
                    "http://127.0.0.1:8098/", "abc-234")
            self.assertEqual(lookup.call_args[0][0], "http://127.0.0.1:8098")
            self.assertEqual(lookup.call_args[0][1], "abc-234")
            self.assertEqual(target["host"], "10.0.0.9")
            self.assertEqual(target["port"], 7788)
            plan = launcher.join_plan(
                {"service_host": "127.0.0.1", "service_port": 8096},
                target, paths, logs_dir, settings)
            env = plan["mock_env"]
            self.assertEqual(env["GUL_GAME_HOST"], "10.0.0.9")
            self.assertEqual(env["GUL_GAME_PORT"], "7788")
            self.assertNotEqual(env["GUL_GAME_HOST"], self.ROOM["game"]["host"])
            self.assertNotEqual(env["GUL_GAME_PORT"],
                                str(self.ROOM["game"]["port"]))

    def test_join_room_cli_conflicts_and_missing_service(self):
        with tempfile.TemporaryDirectory() as tmp:
            config_path = os.path.join(tmp, "launcher.json")
            cases = (
                (["join", "--room", "ABC234", "--host", "192.168.1.20"],
                 "not both"),
                (["join", "--room", "ABC234", "--server", "1"], "not both"),
                (["join", "--room", "ABC234", "--port", "7778"], "not both"),
                (["join", "--room", "ABC234"], "--room-service"),
            )
            for argv, needle in cases:
                err = io.StringIO()
                with contextlib.redirect_stderr(err):
                    result = launcher.main(argv + ["--config", config_path])
                self.assertEqual(result, 1, (argv, err.getvalue()))
                self.assertIn(needle, err.getvalue().lower(), (argv, err.getvalue()))
                self.assertIn("error:", err.getvalue())

    def test_join_room_uses_rooms_relay_lookup_helper(self):
        with mock.patch.object(rooms_relay, "lookup_room",
                               return_value=dict(self.ROOM)) as lookup:
            with mock.patch("urllib.request.urlopen",
                            side_effect=AssertionError("a second HTTP client was used")):
                target = launcher.resolve_room_target(
                    "http://127.0.0.1:8098", "ABC234")
        lookup.assert_called_once()
        self.assertEqual(target["name"], "room ABC234")
        with mock.patch.object(rooms_relay, "lookup_room",
                               side_effect=rooms_relay.UnknownRoom("unknown room")) as lookup:
            with self.assertRaises(launcher.LauncherError) as caught:
                launcher.resolve_room_target(
                    "http://127.0.0.1:8098", "ABC234")
        lookup.assert_called_once()
        self.assertIn("unknown room", str(caught.exception))

    def test_host_room_registration_print_and_cleanup(self):
        with tempfile.TemporaryDirectory() as tmp:
            game_dir = os.path.join(tmp, "My Game")
            config_path = os.path.join(tmp, "config", "launcher.json")
            calls = []
            captured = {}
            out = io.StringIO()

            class FakeRoom:
                def __init__(self, **kwargs):
                    calls.append(("create", kwargs))
                    self.service_url = kwargs["service_url"]
                    self.code = "ABC234"
                    self.relay_host = "10.0.0.9"
                    self.relay_port = 7788
                    self.started = 0
                    self.bridged = 0
                    self.stopped = 0

                def start(self):
                    calls.append(("start",))
                    self.started += 1

                def start_bridge(self):
                    calls.append(("bridge",))
                    self.bridged += 1

                def stop(self):
                    calls.append(("stop",))
                    self.stopped += 1

            def room_factory(**kwargs):
                room = FakeRoom(**kwargs)
                captured["room"] = room
                return room

            class FakeService:
                def __init__(self, **kwargs):
                    self.pid = 424242
                    self.identity = {"platform": "posix", "started": "x",
                                     "command": "mock"}

                def stop(self, timeout=5.0):
                    calls.append(("service-stop",))

            class FakeGame:
                def __init__(self, cmd):
                    self.cmd = cmd
                    self.pid = 434343
                    self.returncode = None

                def poll(self):
                    return self.returncode

                def wait(self, timeout=None):
                    captured["bridged"] = captured["room"].bridged
                    self.returncode = 0

                def terminate(self):
                    self.returncode = -15

                def kill(self):
                    self.returncode = -9

            with contextlib.redirect_stdout(out):
                result = launcher.run_host(
                    config_path, game_dir, {},
                    room_service="http://127.0.0.1:8098",
                    prepare_fn=self._fake_prepare(config_path),
                    service_factory=lambda **kwargs: FakeService(**kwargs),
                    popen=lambda cmd: FakeGame(cmd),
                    room_factory=room_factory)
            self.assertEqual(result, 0)
            self.assertEqual(calls[0][0], "create")
            kwargs = calls[0][1]
            self.assertEqual(kwargs["service_url"],
                             "http://127.0.0.1:8098")
            self.assertEqual(kwargs["game_host"], "127.0.0.1")
            self.assertEqual(kwargs["game_port"], 7777)
            self.assertEqual(kwargs["local"],
                             ("127.0.0.1", 7777))
            self.assertEqual([call[0] for call in calls],
                             ["create", "start", "bridge", "service-stop", "stop"])
            self.assertEqual(captured["bridged"], 1)
            output = out.getvalue()
            self.assertIn("room code: ABC234", output)
            self.assertIn("relay: 10.0.0.9:7788", output)
            self.assertIn("join --room ABC234 --room-service "
                          "http://127.0.0.1:8098", output)
            self.assertIn("mock service:", output)
            self.assertNotIn("hosting at", output)
            self.assertNotIn("join address:", output)
            self.assertNotIn("join --host", output)

    def test_room_factory_is_injectable_and_starts_no_threads(self):
        with tempfile.TemporaryDirectory() as tmp:
            game_dir = os.path.join(tmp, "game")
            config_path = os.path.join(tmp, "config", "launcher.json")
            created = []

            class FakeRoom:
                code = "ABC234"
                relay_host = "10.0.0.9"
                relay_port = 7788
                service_url = "http://127.0.0.1:8098"

                def __init__(self, **kwargs):
                    created.append(kwargs)

                def start(self):
                    pass

                def start_bridge(self):
                    pass

                def stop(self):
                    pass

            class FakeService:
                pid = 424242
                identity = {"platform": "posix", "started": "x", "command": "mock"}

                def stop(self, timeout=5.0):
                    pass

            class FakeGame:
                pid = 434343

                def poll(self):
                    return 0

                def wait(self, timeout=None):
                    return 0

                def terminate(self):
                    pass

                def kill(self):
                    pass

            before = threading.active_count()
            with contextlib.redirect_stdout(io.StringIO()):
                launcher.run_host(
                    config_path, game_dir, {},
                    room_service="http://127.0.0.1:8098",
                    prepare_fn=self._fake_prepare(config_path),
                    service_factory=lambda **kwargs: FakeService(),
                    popen=lambda cmd: FakeGame(),
                    room_factory=lambda **kwargs: FakeRoom(**kwargs))
            self.assertEqual(threading.active_count(), before)
            self.assertEqual(len(created), 1)

    def test_room_service_config_roundtrip(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "launcher.json")
            config = dict(launcher.DEFAULT_CONFIG)
            config["room_service_url"] = "http://127.0.0.1:8098"
            launcher.save_config(path, config)
            self.assertEqual(launcher.load_config(path), config)
            with open(path, "r", encoding="utf-8") as handle:
                text = handle.read()
            self.assertIn('"room_service_url": "http://127.0.0.1:8098"', text)
            for bad in ("", "  ", 7):
                partial = os.path.join(tmp, "bad.json")
                with open(partial, "w", encoding="utf-8") as handle:
                    json.dump({"room_service_url": bad}, handle)
                with self.assertRaises(launcher.LauncherError):
                    launcher.load_config(partial)


class LauncherAudienceTest(unittest.TestCase):
    def _fake_prepare(self, config_path):
        def fake_prepare(game_dir, cfg, **kwargs):
            merged = dict(launcher.DEFAULT_CONFIG)
            merged.update(cfg or {})
            merged["game_dir"] = game_dir
            if kwargs.get("service_host") is not None:
                merged["service_host"] = kwargs["service_host"]
            if kwargs.get("service_port") is not None:
                merged["service_port"] = kwargs["service_port"]
            return {
                "config": merged,
                "paths": launcher.install_paths(game_dir),
                "settings_ini": os.path.join(
                    os.path.dirname(config_path), "gameusersettings.ini"),
            }

        return fake_prepare

    def test_host_audience_starts_prints_and_stops_with_fake_factory(self):
        with tempfile.TemporaryDirectory() as tmp:
            game_dir = os.path.join(tmp, "game")
            config_path = os.path.join(tmp, "config", "launcher.json")
            calls = []
            created = []
            captured = {}
            out = io.StringIO()

            class FakeService:
                def __init__(self, **kwargs):
                    self.pid = 424242
                    self.identity = {"platform": "posix", "started": "x",
                                     "command": "mock"}
                    calls.append(("service-create",))

                def stop(self, timeout=5.0):
                    calls.append(("service-stop",))

            class FakeAudience:
                def __init__(self, **kwargs):
                    calls.append(("audience-create",))
                    created.append(dict(kwargs))
                    self.started = 0
                    self.stopped = 0
                    self._url = "http://%s:%d/" % (
                        kwargs.get("advertise") or kwargs["host"],
                        kwargs["port"])

                @property
                def url(self):
                    return self._url

                def start(self):
                    calls.append(("audience-start",))
                    self.started += 1

                def stop(self):
                    calls.append(("audience-stop",))
                    self.stopped += 1

            def audience_factory(**kwargs):
                audience = FakeAudience(**kwargs)
                captured["audience"] = audience
                return audience

            class FakeGame:
                def __init__(self, cmd):
                    self.cmd = cmd
                    self.pid = 434343
                    self.returncode = None
                    calls.append(("game-spawn",))

                def poll(self):
                    return self.returncode

                def wait(self, timeout=None):
                    if timeout is None:
                        calls.append(("game-wait",))
                        captured["state"] = launcher.read_session_state(config_path)
                        return 0
                    self.returncode = -15
                    return -15

                def terminate(self):
                    calls.append(("game-terminate",))
                    self.returncode = -15

                def kill(self):
                    self.returncode = -9

            before = threading.active_count()
            with mock.patch.dict(os.environ, {}, clear=False):
                os.environ.pop("GUL_STREAM_CHANNEL", None)
                with contextlib.redirect_stdout(out):
                    result = launcher.run_host(
                        config_path, game_dir, {},
                        prepare_fn=self._fake_prepare(config_path),
                        service_factory=lambda **kwargs: FakeService(**kwargs),
                        popen=lambda cmd: FakeGame(cmd),
                        audience=True, audience_factory=audience_factory)
            self.assertEqual(result, 0)
            self.assertEqual(threading.active_count(), before)
            names = [call[0] for call in calls]
            self.assertLess(names.index("service-create"),
                            names.index("audience-start"))
            self.assertLess(names.index("audience-start"),
                            names.index("game-spawn"))
            self.assertLess(names.index("game-terminate"),
                            names.index("audience-stop"))
            self.assertLess(names.index("audience-stop"),
                            names.index("service-stop"))
            self.assertEqual(created, [{
                "host": "127.0.0.1", "port": 8100, "advertise": None,
                "mock_url": "http://127.0.0.1:8096", "channel": "local",
            }])
            self.assertEqual(captured["audience"].started, 1)
            self.assertEqual(captured["audience"].stopped, 1)
            output = out.getvalue()
            self.assertIn("audience: http://127.0.0.1:8100/", output)
            self.assertIn("hosting at", output)
            self.assertIn("mock service:", output)
            self.assertEqual(captured["state"]["role"], "host")
            self.assertFalse(os.path.exists(
                os.path.join(os.path.dirname(config_path), "session.json")))

    def test_host_without_audience_starts_nothing_and_keeps_prints(self):
        with tempfile.TemporaryDirectory() as tmp:
            game_dir = os.path.join(tmp, "game")
            config_path = os.path.join(tmp, "config", "launcher.json")
            calls = []

            class FakeService:
                def __init__(self, **kwargs):
                    self.pid = 424242
                    self.identity = {"platform": "posix", "started": "x",
                                     "command": "mock"}
                    calls.append("service-create")

                def stop(self, timeout=5.0):
                    calls.append("service-stop")

            class FakeGame:
                def __init__(self, cmd):
                    self.pid = 434343
                    self.returncode = None
                    calls.append("game-spawn")

                def poll(self):
                    return 0

                def wait(self, timeout=None):
                    return 0

                def terminate(self):
                    pass

                def kill(self):
                    pass

            def audience_factory(**kwargs):
                raise AssertionError("audience factory must not be called")

            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                result = launcher.run_host(
                    config_path, game_dir, {},
                    prepare_fn=self._fake_prepare(config_path),
                    service_factory=lambda **kwargs: FakeService(**kwargs),
                    popen=lambda cmd: FakeGame(cmd),
                    audience_factory=audience_factory)
            self.assertEqual(result, 0)
            self.assertEqual(calls, ["service-create", "game-spawn",
                                     "service-stop"])
            output = out.getvalue()
            self.assertNotIn("audience:", output)
            self.assertIn("hosting at", output)
            self.assertIn("join address:", output)
            self.assertIn("mock service:", output)

    def test_audience_cli_validation_wildcard_bind_and_port(self):
        self.assertEqual(launcher.audience_url("127.0.0.1", 8100),
                         "http://127.0.0.1:8100/")
        self.assertEqual(launcher.audience_url("0.0.0.0", 8100,
                                               "192.168.1.20"),
                         "http://192.168.1.20:8100/")
        with self.assertRaises(launcher.LauncherError):
            launcher.audience_url("0.0.0.0", 8100)
        with self.assertRaises(launcher.LauncherError):
            launcher.audience_url("127.0.0.1", 0)
        with tempfile.TemporaryDirectory() as tmp:
            config_path = os.path.join(tmp, "launcher.json")
            game_dir = os.path.join(tmp, "game")
            wildcard = subprocess.run(
                [sys.executable, os.path.join(TOOLS, "launcher.py"),
                 "host", "--config", config_path, "--game-dir", game_dir,
                 "--audience", "--audience-bind", "0.0.0.0"],
                capture_output=True, text=True, timeout=30)
            self.assertEqual(wildcard.returncode, 1,
                             wildcard.stdout + wildcard.stderr)
            self.assertIn("error:", wildcard.stderr)
            self.assertIn("advertise", wildcard.stderr.lower())
            self.assertNotIn("Traceback", wildcard.stderr)
            bad_port = subprocess.run(
                [sys.executable, os.path.join(TOOLS, "launcher.py"),
                 "host", "--config", config_path, "--game-dir", game_dir,
                 "--audience", "--audience-port", "0"],
                capture_output=True, text=True, timeout=30)
            self.assertEqual(bad_port.returncode, 1,
                             bad_port.stdout + bad_port.stderr)
            self.assertIn("audience port", bad_port.stderr)
            self.assertNotIn("Traceback", bad_port.stderr)
            with mock.patch.dict(os.environ, {}, clear=False):
                os.environ.pop("GUL_STREAM_CHANNEL", None)
                with self.assertRaises(launcher.LauncherError) as caught:
                    launcher.run_host(
                        config_path, game_dir, {}, audience=True,
                        audience_bind="0.0.0.0",
                        prepare_fn=self._fake_prepare(config_path),
                        service_factory=lambda **kwargs: object(),
                        popen=lambda cmd: None,
                        audience_factory=lambda **kwargs: object())
            self.assertIn("advertise", str(caught.exception).lower())

    def test_audience_channel_defaults_from_stream_env(self):
        with tempfile.TemporaryDirectory() as tmp:
            game_dir = os.path.join(tmp, "game")
            config_path = os.path.join(tmp, "config", "launcher.json")
            created = []

            class FakeService:
                pid = 424242
                identity = {"platform": "posix", "started": "x", "command": "mock"}

                def stop(self, timeout=5.0):
                    pass

            class FakeAudience:
                def __init__(self, **kwargs):
                    created.append(dict(kwargs))
                    self._url = "http://127.0.0.1:8100/"

                @property
                def url(self):
                    return self._url

                def start(self):
                    pass

                def stop(self):
                    pass

            class FakeGame:
                pid = 434343

                def poll(self):
                    return 0

                def wait(self, timeout=None):
                    return 0

                def terminate(self):
                    pass

                def kill(self):
                    pass

            with mock.patch.dict(os.environ, {
                    "GUL_STREAM_CHANNEL": "stream-chan",
                    "GUL_STREAM_WINDOW": "40",
                    "GUL_STREAM_AUDIENCE": "3",
                    "GUL_STREAM_SEED": "7"}):
                with contextlib.redirect_stdout(io.StringIO()):
                    launcher.run_host(
                        config_path, game_dir, {}, audience=True,
                        prepare_fn=self._fake_prepare(config_path),
                        service_factory=lambda **kwargs: FakeService(),
                        popen=lambda cmd: FakeGame(),
                        audience_factory=lambda **kwargs: FakeAudience(**kwargs))
                self.assertEqual(created[-1]["channel"], "stream-chan")
                import audience as audience_module
                server = audience_module.AudienceServer(
                    host="127.0.0.1", port=8100,
                    mock_url="http://127.0.0.1:8096", channel="stream-chan")
                self.assertEqual(server.service.session.window, 40.0)
                self.assertEqual(server.service.session.audience, 3)
                self.assertEqual(server.service.session.seed, 7)
                self.assertEqual(server.service.channel, "stream-chan")
                with contextlib.redirect_stdout(io.StringIO()):
                    launcher.run_host(
                        config_path, game_dir, {}, audience=True,
                        audience_channel="explicit-chan",
                        prepare_fn=self._fake_prepare(config_path),
                        service_factory=lambda **kwargs: FakeService(),
                        popen=lambda cmd: FakeGame(),
                        audience_factory=lambda **kwargs: FakeAudience(**kwargs))
            self.assertEqual(created[-1]["channel"], "explicit-chan")

    def test_audience_start_failure_stops_mock_and_skips_game(self):
        with tempfile.TemporaryDirectory() as tmp:
            game_dir = os.path.join(tmp, "game")
            config_path = os.path.join(tmp, "config", "launcher.json")
            calls = []

            class FakeService:
                pid = 424242
                identity = {"platform": "posix", "started": "x", "command": "mock"}

                def __init__(self, **kwargs):
                    calls.append(("service-create",))

                def stop(self, timeout=5.0):
                    calls.append(("service-stop",))

            class FakeAudience:
                def __init__(self, **kwargs):
                    calls.append(("audience-create",))

                @property
                def url(self):
                    return "http://127.0.0.1:8100/"

                def start(self):
                    calls.append(("audience-start",))
                    raise RuntimeError("boom")

                def stop(self):
                    calls.append(("audience-stop",))

            def fake_popen(cmd):
                calls.append(("game-spawn",))
                raise AssertionError("the game must not be spawned")

            before = threading.active_count()
            with mock.patch.dict(os.environ, {}, clear=False):
                os.environ.pop("GUL_STREAM_CHANNEL", None)
                with self.assertRaises(launcher.LauncherError) as caught:
                    launcher.run_host(
                        config_path, game_dir, {}, audience=True,
                        prepare_fn=self._fake_prepare(config_path),
                        service_factory=lambda **kwargs: FakeService(**kwargs),
                        popen=fake_popen,
                        audience_factory=lambda **kwargs: FakeAudience(**kwargs))
            self.assertIn("audience", str(caught.exception).lower())
            self.assertIn("boom", str(caught.exception))
            self.assertNotIn(("game-spawn",), calls)
            self.assertEqual(calls, [("service-create",), ("audience-create",),
                                     ("audience-start",), ("audience-stop",),
                                     ("service-stop",)])
            self.assertEqual(threading.active_count(), before)
            self.assertFalse(os.path.exists(
                os.path.join(os.path.dirname(config_path), "session.json")))


class LauncherModPackTest(unittest.TestCase):
    @contextlib.contextmanager
    def _clean_gul_env(self, **extra):
        env = {k: v for k, v in os.environ.items()
               if not k.startswith("GUL_")}
        env.update(extra)
        with mock.patch.dict(os.environ, env, clear=True):
            yield

    def _fake_prepare(self, config_path):
        def fake_prepare(game_dir, cfg, **kwargs):
            merged = dict(launcher.DEFAULT_CONFIG)
            merged.update(cfg or {})
            merged["game_dir"] = game_dir
            if kwargs.get("service_host") is not None:
                merged["service_host"] = kwargs["service_host"]
            if kwargs.get("service_port") is not None:
                merged["service_port"] = kwargs["service_port"]
            return {
                "config": merged,
                "paths": launcher.install_paths(game_dir),
                "settings_ini": os.path.join(
                    os.path.dirname(config_path), "gameusersettings.ini"),
            }

        return fake_prepare

    def _write_pack(self, tmp, pack_id="launcher-pack", window=12.5):
        path = os.path.join(tmp, pack_id + ".json")
        document = {
            "schema_version": 1,
            "game_build": mod_packs.GAME_BUILD,
            "id": pack_id,
            "timing": {"poll_window_seconds": window},
            "mods": [
                {"id": "game_mod_pleb", "duration": 4, "weight": 2,
                 "group": 1},
                {"id": "game_mod_make_it_rain", "duration": 3, "weight": 2,
                 "group": 3},
            ],
        }
        with open(path, "w", encoding="utf-8") as handle:
            json.dump(document, handle)
        return path

    def test_host_mod_pack_validates_and_passes_to_mock_and_audience(self):
        with tempfile.TemporaryDirectory() as tmp:
            game_dir = os.path.join(tmp, "game")
            config_path = os.path.join(tmp, "config", "launcher.json")
            path = self._write_pack(tmp, "host-pack")
            other = self._write_pack(tmp, "env-pack")

            state = {"service": [], "audience": [], "output": []}

            class FakeService:
                pid = 424242
                identity = {"platform": "posix", "started": "x",
                            "command": "mock"}

                def __init__(self, **kwargs):
                    state["service"].append(dict(kwargs))

                def stop(self, timeout=5.0):
                    pass

            class FakeAudience:
                def __init__(self, **kwargs):
                    state["audience"].append(dict(kwargs))
                    self._url = "http://%s:%d/" % (
                        kwargs.get("advertise") or kwargs["host"],
                        kwargs["port"])

                @property
                def url(self):
                    return self._url

                def start(self):
                    pass

                def stop(self):
                    pass

            class FakeGame:
                pid = 434343
                returncode = None

                def __init__(self, cmd):
                    self.cmd = cmd

                def poll(self):
                    return self.returncode

                def wait(self, timeout=None):
                    self.returncode = 0
                    return 0

                def terminate(self):
                    self.returncode = -15

                def kill(self):
                    self.returncode = -9

            def run_case(mod_pack=None, env=None):
                state["service"].clear()
                state["audience"].clear()
                out = io.StringIO()
                patch_env = {"GUL_STREAM_CHANNEL": ""}
                patch_env.update(env or {})
                before_threads = threading.active_count()
                with mock.patch.dict(os.environ, {}, clear=False):
                    for key in list(os.environ):
                        if key.startswith("GUL_"):
                            os.environ.pop(key, None)
                    os.environ.update(patch_env)
                    with contextlib.redirect_stdout(out):
                        result = launcher.run_host(
                            config_path, game_dir, {},
                            prepare_fn=self._fake_prepare(config_path),
                            service_factory=lambda **kwargs: FakeService(**kwargs),
                            popen=lambda cmd: FakeGame(cmd),
                            audience=True,
                            audience_factory=lambda **kwargs: FakeAudience(**kwargs),
                            mod_pack=mod_pack)
                self.assertEqual(result, 0)
                self.assertEqual(threading.active_count(), before_threads)
                self.assertFalse(launcher._session_path(config_path) and
                                 os.path.exists(launcher._session_path(config_path)))
                return out.getvalue()

            output = run_case(mod_pack=path)
            self.assertEqual(state["service"][-1]["mod_pack"], path)
            self.assertEqual(state["audience"][-1]["mod_pack"], path)
            for needle in ("hosting at", "join address:", "mock service:",
                           "audience: http://127.0.0.1:8100/"):
                self.assertIn(needle, output)
            self.assertNotIn("mod pack", output.lower())
            self.assertNotIn("mod_pack", output)

            output = run_case()
            self.assertEqual(set(state["service"][-1]), {
                "host", "port", "base_url", "game_host", "game_port",
                "log_path", "bind", "ready_timeout"})
            self.assertNotIn("mod_pack", state["service"][-1])
            self.assertEqual(state["audience"][-1], {
                "host": "127.0.0.1", "port": 8100, "advertise": None,
                "mock_url": "http://127.0.0.1:8096", "channel": "local"})
            self.assertNotIn("mod_pack", state["audience"][-1])
            for needle in ("hosting at", "join address:", "mock service:",
                           "audience: http://127.0.0.1:8100/"):
                self.assertIn(needle, output)

            run_case(env={"GUL_MOD_PACK": other})
            self.assertEqual(state["service"][-1]["mod_pack"], other)
            self.assertEqual(state["audience"][-1]["mod_pack"], other)

            run_case(mod_pack=path, env={"GUL_MOD_PACK": other})
            self.assertEqual(state["service"][-1]["mod_pack"], path)
            self.assertEqual(state["audience"][-1]["mod_pack"], path)

            env = launcher.build_mock_env(
                {}, "http://127.0.0.1:9000", "10.0.0.2", 8888,
                "/tmp/x.log", mod_pack=path)
            self.assertEqual(env["GUL_MOD_PACK"], path)
            plain = launcher.build_mock_env(
                {}, "http://127.0.0.1:9000", "10.0.0.2", 8888,
                "/tmp/x.log")
            self.assertNotIn("GUL_MOD_PACK", plain)

            port = free_loopback_port()
            service = launcher.start_mock_service(
                host="127.0.0.1", port=port,
                base_url="http://127.0.0.1:%d" % port,
                game_host="127.0.0.1", game_port=7777,
                log_path=os.path.join(tmp, "mock.log"),
                bind="127.0.0.1", ready_timeout=10.0, mod_pack=path)
            try:
                self.assertEqual(service.env["GUL_MOD_PACK"], path)
            finally:
                service.stop(timeout=5.0)

            help_result = subprocess.run(
                [sys.executable, os.path.join(TOOLS, "launcher.py"),
                 "host", "--help"],
                capture_output=True, text=True, timeout=30)
            self.assertEqual(help_result.returncode, 0)
            self.assertIn("--mod-pack",
                          help_result.stdout + help_result.stderr)
            self.assertNotIn("mod_pack", launcher.DEFAULT_CONFIG)
            self.assertEqual(mod_packs.GAME_BUILD,
                             launcher.SHIPPED_EXE_SHA256)

    def test_host_mod_pack_flag_overrides_invalid_env_pack(self):
        with tempfile.TemporaryDirectory() as tmp:
            game_dir = os.path.join(tmp, "game")
            config_path = os.path.join(tmp, "config", "launcher.json")
            path = self._write_pack(tmp, "flag-pack")
            malformed = os.path.join(tmp, "bad-env.json")
            with open(malformed, "w", encoding="utf-8") as handle:
                handle.write("{not json")
            service_kwargs = []
            audience_kwargs = []

            class FakeService:
                pid = 424242
                identity = {"platform": "posix", "started": "x",
                            "command": "mock"}

                def __init__(self, **kwargs):
                    service_kwargs.append(dict(kwargs))

                def stop(self, timeout=5.0):
                    pass

            class FakeAudience:
                def __init__(self, **kwargs):
                    audience_kwargs.append(dict(kwargs))
                    self._url = "http://127.0.0.1:8100/"

                @property
                def url(self):
                    return self._url

                def start(self):
                    pass

                def stop(self):
                    pass

            class FakeGame:
                pid = 434343
                returncode = None

                def __init__(self, cmd):
                    self.cmd = cmd

                def poll(self):
                    return self.returncode

                def wait(self, timeout=None):
                    self.returncode = 0
                    return 0

                def terminate(self):
                    self.returncode = -15

                def kill(self):
                    self.returncode = -9

            with self._clean_gul_env(GUL_MOD_PACK=malformed):
                with contextlib.redirect_stdout(io.StringIO()):
                    result = launcher.run_host(
                        config_path, game_dir, {},
                        prepare_fn=self._fake_prepare(config_path),
                        service_factory=lambda **kwargs: FakeService(**kwargs),
                        popen=lambda cmd: FakeGame(cmd),
                        audience=True,
                        audience_factory=lambda **kwargs: FakeAudience(**kwargs),
                        mod_pack=path)
            self.assertEqual(result, 0)
            self.assertEqual(service_kwargs[-1]["mod_pack"], path)
            self.assertEqual(audience_kwargs[-1]["mod_pack"], path)
            self.assertFalse(os.path.exists(launcher._session_path(config_path)))

    def test_invalid_mod_pack_refuses_before_mock_prepare_or_game(self):
        with tempfile.TemporaryDirectory() as tmp:
            game_dir = os.path.join(tmp, "game")
            os.makedirs(game_dir, exist_ok=True)
            config_path = os.path.join(tmp, "config", "launcher.json")
            malformed = os.path.join(tmp, "malformed.json")
            with open(malformed, "w", encoding="utf-8") as handle:
                handle.write("{not json")
            wrong = os.path.join(tmp, "wrong-schema.json")
            with open(wrong, "w", encoding="utf-8") as handle:
                json.dump({
                    "schema_version": 2,
                    "game_build": mod_packs.GAME_BUILD,
                    "id": "bad",
                    "timing": {"poll_window_seconds": 25},
                    "mods": [{"id": "game_mod_pleb", "duration": 4,
                              "weight": 2, "group": 1}],
                }, handle)
            missing = os.path.join(tmp, "missing.json")
            bad_paths = (malformed, wrong, missing)

            for bad in bad_paths:
                calls = []

                def spy_prepare(*args, **kwargs):
                    calls.append("prepare")
                    raise AssertionError("prepare must not run")

                def spy_service(**kwargs):
                    calls.append("service")
                    raise AssertionError("service must not start")

                def spy_popen(*args, **kwargs):
                    calls.append("popen")
                    raise AssertionError("game must not launch")

                def spy_audience(**kwargs):
                    calls.append("audience")
                    raise AssertionError("audience must not start")

                with self._clean_gul_env():
                    with self.assertRaises(launcher.LauncherError) as caught:
                        launcher.run_host(
                            config_path, game_dir, {},
                            service_host="127.0.0.1", service_port=8096,
                            mod_pack=bad, audience=True,
                            prepare_fn=spy_prepare,
                            service_factory=spy_service,
                            popen=spy_popen,
                            audience_factory=spy_audience)
                self.assertIn("mod pack", str(caught.exception).lower(), bad)
                self.assertEqual(calls, [], bad)
                self.assertFalse(os.path.exists(launcher._session_path(config_path)))

                calls = []
                with self._clean_gul_env(GUL_MOD_PACK=bad):
                    with self.assertRaises(launcher.LauncherError) as caught:
                        launcher.run_host(
                            config_path, game_dir, {},
                            service_host="127.0.0.1", service_port=8096,
                            audience=True,
                            prepare_fn=spy_prepare,
                            service_factory=spy_service,
                            popen=spy_popen,
                            audience_factory=spy_audience)
                self.assertIn("mod pack", str(caught.exception).lower(), bad)
                self.assertEqual(calls, [], bad)
                self.assertFalse(os.path.exists(launcher._session_path(config_path)))

            script = os.path.join(TOOLS, "launcher.py")
            clean = {k: v for k, v in os.environ.items()
                     if not k.startswith("GUL_")}
            for bad in bad_paths:
                flag_result = subprocess.run(
                    [sys.executable, script, "host", "--config", config_path,
                     "--game-dir", game_dir, "--mod-pack", bad],
                    capture_output=True, text=True, timeout=30, env=clean)
                self.assertEqual(flag_result.returncode, 1,
                                 flag_result.stdout + flag_result.stderr)
                self.assertIn("error:", flag_result.stderr)
                self.assertIn("mod pack", flag_result.stderr)
                self.assertNotIn("Traceback", flag_result.stderr)
                env = dict(clean)
                env["GUL_MOD_PACK"] = bad
                env_result = subprocess.run(
                    [sys.executable, script, "host", "--config", config_path,
                     "--game-dir", game_dir],
                    capture_output=True, text=True, timeout=30, env=env)
                self.assertEqual(env_result.returncode, 1,
                                 env_result.stdout + env_result.stderr)
                self.assertIn("error:", env_result.stderr)
                self.assertIn("mod pack", env_result.stderr)
                self.assertNotIn("Traceback", env_result.stderr)
            self.assertFalse(os.path.exists(launcher._session_path(config_path)))


class _FakeProcess:
    def __init__(self, pid=4242):
        self.pid = pid
        self.returncode = None
        self.terminated = 0
        self.killed = 0
        self.waits = 0

    def poll(self):
        return self.returncode

    def terminate(self):
        self.terminated += 1
        self.returncode = 0

    def kill(self):
        self.killed += 1
        self.returncode = -9

    def wait(self, timeout=None):
        self.waits += 1
        if self.returncode is None:
            raise subprocess.TimeoutExpired("fake", timeout)
        return self.returncode


class LauncherFrozenTest(unittest.TestCase):
    BUNDLED_TOOLS = (
        "accounts", "haxe_ser", "hxinflate", "mod_packs", "stream_engine",
        "audience", "rooms_relay", "registry_server", "patch_client",
        "fix_pe_checksum", "pak_patch_url",
    )

    def _copy_mock(self, root):
        source = os.path.join(ROOT, "mock_appserver.py")
        target = os.path.join(root, "mock_appserver.py")
        if not os.path.exists(target):
            shutil.copy2(source, target)

    def _make_bundle(self, root, tools=()):
        os.makedirs(os.path.join(root, "tools"), exist_ok=True)
        self._copy_mock(root)
        for name in tools:
            shutil.copy2(os.path.join(TOOLS, name + ".py"),
                         os.path.join(root, "tools", name + ".py"))
        return (os.path.join(root, "mock_appserver.py"),
                os.path.join(root, "tools"))

    @contextlib.contextmanager
    def _frozen_sys(self, meipass, executable=None):
        sentinel = object()
        old_frozen = getattr(sys, "frozen", sentinel)
        old_meipass = getattr(sys, "_MEIPASS", sentinel)
        old_executable = sys.executable
        try:
            sys.frozen = True
            if meipass is None:
                if hasattr(sys, "_MEIPASS"):
                    delattr(sys, "_MEIPASS")
            else:
                sys._MEIPASS = meipass
            if executable is not None:
                sys.executable = executable
            yield
        finally:
            if old_frozen is sentinel:
                if hasattr(sys, "frozen"):
                    delattr(sys, "frozen")
            else:
                sys.frozen = old_frozen
            if old_meipass is sentinel:
                if hasattr(sys, "_MEIPASS"):
                    delattr(sys, "_MEIPASS")
            else:
                sys._MEIPASS = old_meipass
            sys.executable = old_executable

    def test_resource_root_source_and_frozen_layouts(self):
        self.assertEqual(launcher.resource_root(), ROOT)
        self.assertEqual(launcher.mock_script_path(),
                         os.path.join(ROOT, "mock_appserver.py"))
        self.assertEqual(launcher.tools_dir(), TOOLS)
        with tempfile.TemporaryDirectory() as tmp:
            bundle = os.path.join(tmp, "bundle")
            mock_path, tools_root = self._make_bundle(bundle)
            exe = os.path.join(tmp, "RestreamedLauncher.exe")
            with self._frozen_sys(bundle, executable=exe):
                self.assertEqual(launcher.resource_root(),
                                 os.path.abspath(bundle))
                self.assertEqual(launcher.mock_script_path(),
                                 os.path.abspath(mock_path))
                self.assertEqual(launcher.tools_dir(),
                                 os.path.abspath(tools_root))

            # _MEIPASS absent: fall back to the executable directory.
            install = os.path.join(tmp, "install")
            mock_path, tools_root = self._make_bundle(install)
            exe = os.path.join(install, "RestreamedLauncher.exe")
            with self._frozen_sys(None, executable=exe):
                self.assertEqual(launcher.resource_root(),
                                 os.path.abspath(install))
                self.assertEqual(launcher.mock_script_path(),
                                 os.path.abspath(mock_path))
                self.assertEqual(launcher.tools_dir(),
                                 os.path.abspath(tools_root))

            # A missing mock_appserver.py fails clearly before any spawn.
            empty = os.path.join(tmp, "empty")
            os.makedirs(empty)
            calls = []
            port = free_loopback_port()
            with self._frozen_sys(
                    empty, executable=os.path.join(tmp, "RestreamedLauncher.exe")):
                with self.assertRaises(launcher.LauncherError) as caught:
                    launcher.start_mock_service(
                        host="127.0.0.1", port=port,
                        base_url="http://127.0.0.1:%d" % port,
                        game_host="127.0.0.1", game_port=7777,
                        log_path=os.path.join(tmp, "logs", "mock.log"),
                        bind="127.0.0.1", ready_timeout=1.0,
                        popen=lambda *args, **kwargs: calls.append(
                            (args, kwargs)))
                expected = ("mock_appserver.py not found: %s"
                            % os.path.abspath(os.path.join(
                                empty, "mock_appserver.py")))
                self.assertEqual(str(caught.exception), expected)
                self.assertEqual(calls, [])
        self.assertEqual(launcher.resource_root(), ROOT)
        self.assertEqual(launcher.tools_dir(), TOOLS)

    def test_bundled_tools_and_mock_resolve_from_frozen_resource_root(self):
        with tempfile.TemporaryDirectory() as tmp:
            bundle = os.path.join(tmp, "bundle")
            mock_path, tools_root = self._make_bundle(
                bundle, self.BUNDLED_TOOLS)
            saved_path = list(sys.path)
            saved_modules = {}
            for name in self.BUNDLED_TOOLS:
                if name in sys.modules:
                    saved_modules[name] = sys.modules[name]
            try:
                for name in self.BUNDLED_TOOLS:
                    sys.modules.pop(name, None)
                with self._frozen_sys(
                        bundle,
                        executable=os.path.join(tmp, "RestreamedLauncher.exe")):
                    self.assertEqual(launcher.resource_root(),
                                     os.path.abspath(bundle))
                    self.assertEqual(launcher.mock_script_path(),
                                     os.path.abspath(mock_path))
                    self.assertTrue(os.path.isfile(launcher.mock_script_path()))
                    self.assertEqual(launcher.tools_dir(),
                                     os.path.abspath(tools_root))
                    for name in self.BUNDLED_TOOLS:
                        module = launcher._sibling(name)
                        self.assertEqual(
                            os.path.dirname(os.path.abspath(module.__file__)),
                            os.path.abspath(tools_root),
                            "module %s did not load from the frozen bundle"
                            % name)
                    self.assertIn(os.path.abspath(tools_root),
                                  [os.path.abspath(entry)
                                   for entry in sys.path])
            finally:
                sys.path[:] = saved_path
                for name in self.BUNDLED_TOOLS:
                    sys.modules.pop(name, None)
                sys.modules.update(saved_modules)
        self.assertEqual(launcher.tools_dir(), TOOLS)

    def test_start_mock_service_frozen_command_is_hidden_self_spawn(self):
        with tempfile.TemporaryDirectory() as tmp:
            bundle = os.path.join(tmp, "bundle")
            os.makedirs(os.path.join(bundle, "tools"))
            self._copy_mock(bundle)
            exe = os.path.join(tmp, "RestreamedLauncher.exe")
            port = free_loopback_port()
            base_url = "http://127.0.0.1:%d" % port
            log_path = os.path.join(tmp, "logs", "mock.log")
            spawned = []
            events = []
            proc = _FakeProcess()
            identity = {"platform": "windows", "started": "started-1",
                        "command": "%s --serve-mock %d" % (exe, port),
                        "image": exe}

            def spy_popen(command, **kwargs):
                spawned.append((command, kwargs))
                return proc

            clean_env = {key: value for key, value in os.environ.items()
                         if not key.startswith("GUL_")}
            with self._frozen_sys(bundle, executable=exe):
                with mock.patch.dict(os.environ, clean_env, clear=True):
                    with mock.patch.object(
                            launcher, "process_identity",
                            side_effect=lambda pid: (
                                events.append("identity"), identity)[1]) as probe:
                        service = launcher.start_mock_service(
                            host="127.0.0.1", port=port,
                            base_url=base_url, game_host="127.0.0.1",
                            game_port=7777, log_path=log_path,
                            bind="127.0.0.1", ready_timeout=1.0,
                            health_fn=lambda _url: (
                                events.append("health"), True)[1],
                            popen=spy_popen)
            self.assertEqual(len(spawned), 1)
            command, kwargs = spawned[0]
            self.assertEqual(command, [exe, "--serve-mock", str(port)])
            self.assertEqual(service.command, command)
            self.assertEqual(service.pid, proc.pid)
            env = kwargs["env"]
            self.assertEqual(env["GUL_BASE"], base_url)
            self.assertEqual(env["GUL_BIND"], "127.0.0.1")
            self.assertEqual(env["GUL_GAME_HOST"], "127.0.0.1")
            self.assertEqual(env["GUL_GAME_PORT"], "7777")
            self.assertEqual(env["GUL_LOG"], log_path)
            self.assertNotIn("GUL_MOD_PACK", env)
            self.assertIs(kwargs["stdin"], subprocess.DEVNULL)
            self.assertIs(kwargs["stdout"], subprocess.DEVNULL)
            self.assertIs(kwargs["stderr"], subprocess.DEVNULL)
            self.assertEqual(events, ["health", "identity"])
            self.assertEqual(probe.call_count, 1)
            self.assertEqual(service.identity, identity)
            service.stop(timeout=5.0)
            self.assertEqual(proc.terminated, 1)
            self.assertEqual(proc.killed, 0)
            self.assertIsNotNone(proc.poll())

            source_port = free_loopback_port()
            source_url = "http://127.0.0.1:%d" % source_port
            source_proc = _FakeProcess(pid=5252)
            source_spawned = []
            mod_pack = os.path.join(tmp, "pack.json")
            source_identity = {
                "platform": "posix", "started": "started-2",
                "command": "python3 mock_appserver.py %d" % source_port}

            def source_popen(command, **kwargs):
                source_spawned.append((command, kwargs))
                return source_proc

            with mock.patch.dict(os.environ, clean_env, clear=True):
                with mock.patch.object(launcher, "process_identity",
                                       return_value=source_identity):
                    source = launcher.start_mock_service(
                        host="127.0.0.1", port=source_port,
                        base_url=source_url, game_host="127.0.0.1",
                        game_port=7777,
                        log_path=os.path.join(tmp, "logs", "source.log"),
                        bind="127.0.0.1", ready_timeout=1.0,
                        health_fn=lambda _url: True,
                        popen=source_popen, mod_pack=mod_pack)
            self.assertEqual(len(source_spawned), 1)
            source_command, source_kwargs = source_spawned[0]
            self.assertEqual(
                source_command,
                [sys.executable, os.path.join(ROOT, "mock_appserver.py"),
                 str(source_port)])
            self.assertEqual(source.command, source_command)
            self.assertEqual(source_kwargs["env"]["GUL_MOD_PACK"], mod_pack)
            self.assertIs(source_kwargs["stdin"], subprocess.DEVNULL)
            self.assertIs(source_kwargs["stdout"], subprocess.DEVNULL)
            self.assertIs(source_kwargs["stderr"], subprocess.DEVNULL)
            self.assertEqual(source.identity, source_identity)
            source.stop(timeout=5.0)
            self.assertEqual(source_proc.terminated, 1)
            self.assertIsNotNone(source_proc.poll())

    def test_hidden_serve_mock_dispatcher_usage_missing_and_help_hidden(self):
        for argv in (["--serve-mock"],
                     ["--serve-mock", "abc"],
                     ["--serve-mock", "70000"],
                     ["--serve-mock", "8096", "extra"]):
            stdout, stderr = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(stdout), \
                    contextlib.redirect_stderr(stderr):
                code = launcher.main(argv)
            self.assertEqual(code, 2, argv)
            self.assertTrue(stderr.getvalue().strip().startswith("error:"),
                            (argv, stderr.getvalue()))
            self.assertNotIn("Traceback",
                             stdout.getvalue() + stderr.getvalue())

        with tempfile.TemporaryDirectory() as tmp:
            empty = os.path.join(tmp, "empty")
            os.makedirs(empty)
            stdout, stderr = io.StringIO(), io.StringIO()
            with self._frozen_sys(
                    empty,
                    executable=os.path.join(tmp, "RestreamedLauncher.exe")):
                with contextlib.redirect_stdout(stdout), \
                        contextlib.redirect_stderr(stderr):
                    code = launcher.main(["--serve-mock", "8096"])
            self.assertEqual(code, 1)
            self.assertTrue(stderr.getvalue().strip().startswith("error:"))
            self.assertIn("mock_appserver.py not found", stderr.getvalue())
            self.assertNotIn("Traceback",
                             stdout.getvalue() + stderr.getvalue())

        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), \
                contextlib.redirect_stderr(stderr):
            code = launcher.main(["--help"])
        self.assertEqual(code, 0)
        text = stdout.getvalue() + stderr.getvalue()
        for word in ("detect", "prepare", "host", "join", "servers", "stop",
                     "--gui"):
            self.assertIn(word, text)
        self.assertNotIn("--serve-mock", text)

    def test_hidden_serve_mock_runs_mock_loopback_and_health(self):
        with tempfile.TemporaryDirectory() as tmp:
            port = free_loopback_port()
            base_url = "http://127.0.0.1:%d" % port
            log_path = os.path.join(tmp, "mock.log")
            env = {key: value for key, value in os.environ.items()
                   if not key.startswith("GUL_")}
            env.update({
                "GUL_BIND": "127.0.0.1",
                "GUL_BASE": base_url,
                "GUL_GAME_HOST": "127.0.0.1",
                "GUL_GAME_PORT": "7777",
                "GUL_LOG": log_path,
                "HOME": tmp,
                "XDG_CONFIG_HOME": tmp,
            })
            proc = subprocess.Popen(
                [sys.executable, os.path.join(TOOLS, "launcher.py"),
                 "--serve-mock", str(port)],
                env=env, stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            try:
                deadline = time.monotonic() + 10.0
                healthy = False
                while time.monotonic() < deadline:
                    if proc.poll() is not None:
                        self.fail("hidden --serve-mock exited early with %s"
                                  % proc.returncode)
                    if launcher.service_health(base_url, timeout=0.3):
                        healthy = True
                        break
                    time.sleep(0.05)
                self.assertTrue(healthy,
                                "mock did not answer at %s" % base_url)
                self.assertTrue(os.path.isfile(log_path))
                with open(log_path, "r", encoding="utf-8",
                          errors="replace") as handle:
                    content = handle.read()
                self.assertIn("mock_appserver", content)
                self.assertIn("on :%d" % port, content)
            finally:
                terminate_child(proc)
            deadline = time.monotonic() + 2.0
            while (time.monotonic() < deadline
                   and not port_closed("127.0.0.1", port)):
                time.sleep(0.05)
            self.assertTrue(port_closed("127.0.0.1", port))
            self.assertIsNotNone(proc.poll())

    def test_frozen_mock_identity_matches_only_same_exe_command_and_keeps_stop_safe(self):
        exe = "C:\\Tools\\RestreamedLauncher.exe"
        command = '"%s" --serve-mock 8096' % exe
        recorded = {
            "platform": "windows",
            "started": "2026-12-30T10:00:00.0000000",
            "command": command,
            "image": exe,
        }
        self.assertIn(exe, recorded["command"])
        self.assertIn("--serve-mock 8096", recorded["command"])
        self.assertTrue(launcher._identity_matches(recorded, dict(recorded)))
        self.assertFalse(launcher._identity_matches(
            recorded, dict(recorded,
                           command="%s --serve-mock 8097" % exe)))
        self.assertFalse(launcher._identity_matches(
            recorded, dict(recorded,
                           image="C:\\Other\\RestreamedLauncher.exe",
                           command="C:\\Other\\RestreamedLauncher.exe "
                                   "--serve-mock 8096")))
        self.assertFalse(launcher._identity_matches(
            recorded, dict(recorded,
                           started="2026-12-30T10:00:01.0000000")))
        self.assertFalse(launcher._identity_matches(
            {"platform": "windows", "started": "", "command": "",
             "image": ""}, dict(recorded)))
        self.assertFalse(launcher._identity_matches(recorded, None))

        # A frozen start records the exe + hidden flag, and only an identical
        # process identity matches that record.
        with tempfile.TemporaryDirectory() as tmp:
            bundle = os.path.join(tmp, "bundle")
            os.makedirs(os.path.join(bundle, "tools"))
            self._copy_mock(bundle)
            port = free_loopback_port()
            proc = _FakeProcess(pid=6363)
            spy_command = []

            def spy_popen(command, **kwargs):
                spy_command.append(command)
                return proc

            started = "2026-12-30T11:00:00.0000000"
            current = {
                "platform": "windows",
                "started": started,
                "command": '"%s" --serve-mock %d' % (exe, port),
                "image": exe,
            }
            with self._frozen_sys(bundle, executable=exe):
                with mock.patch.object(launcher, "process_identity",
                                       return_value=current):
                    service = launcher.start_mock_service(
                        host="127.0.0.1", port=port,
                        base_url="http://127.0.0.1:%d" % port,
                        game_host="127.0.0.1", game_port=7777,
                        log_path=os.path.join(tmp, "logs", "frozen.log"),
                        bind="127.0.0.1", ready_timeout=1.0,
                        health_fn=lambda _url: True, popen=spy_popen)
            self.assertEqual(spy_command,
                             [[exe, "--serve-mock", str(port)]])
            self.assertEqual(service.command,
                             [exe, "--serve-mock", str(port)])
            self.assertIn(exe, service.identity["command"])
            self.assertIn("--serve-mock %d" % port,
                          service.identity["command"])
            self.assertTrue(launcher._identity_matches(
                service.identity, dict(current)))
            self.assertFalse(launcher._identity_matches(
                service.identity,
                dict(current, command='"%s" --serve-mock %d'
                     % (exe, port + 1))))
            service.stop(timeout=5.0)
            self.assertIsNotNone(proc.poll())


class _LauncherStubHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def _respond(self):
        length = int(self.headers.get("Content-Length") or 0)
        if length:
            self.rfile.read(length)
        status, body = self.server.responses.popleft()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_GET = _respond
    do_POST = _respond
    do_DELETE = _respond


def start_launcher_stub(testcase, responses=()):
    server = ThreadingHTTPServer(("127.0.0.1", 0), _LauncherStubHandler)
    server.daemon_threads = True
    server.responses = collections.deque(responses)
    thread = threading.Thread(target=server.serve_forever, daemon=True)

    def cleanup():
        server.shutdown()
        server.server_close()
        thread.join(5)

    thread.start()
    testcase.addCleanup(cleanup)
    return server, "http://127.0.0.1:%d" % server.server_address[1]


class LauncherGuiTest(unittest.TestCase):
    def test_module_import_and_missing_tkinter_fallback(self):
        probe = subprocess.run(
            [sys.executable, "-c",
             "import sys; sys.path.insert(0, %r); import launcher; "
             "print('tkinter' in sys.modules)" % TOOLS],
            capture_output=True, text=True, timeout=30)
        self.assertEqual(probe.returncode, 0, probe.stderr)
        self.assertEqual(probe.stdout.strip(), "False")

        with tempfile.TemporaryDirectory() as tmp:
            shadow = os.path.join(tmp, "shadow")
            os.makedirs(shadow)
            with open(os.path.join(shadow, "tkinter.py"), "w",
                      encoding="utf-8") as handle:
                handle.write('raise ImportError("tkinter unavailable")\n')
            env = dict(os.environ)
            env["PYTHONPATH"] = shadow + os.pathsep + env.get("PYTHONPATH", "")
            env["HOME"] = tmp
            env["XDG_CONFIG_HOME"] = tmp
            result = subprocess.run(
                [sys.executable, os.path.join(TOOLS, "launcher.py"),
                 "--gui", "--config", os.path.join(tmp, "launcher.json")],
                capture_output=True, text=True, timeout=30, env=env)
            self.assertNotEqual(result.returncode, 0)
            output = result.stdout + result.stderr
            self.assertIn("error:", output)
            self.assertIn("CLI", output)
            self.assertIn("launcher.py --help", output)
            self.assertNotIn("Traceback", output)

    def test_gui_with_subcommand_is_rejected(self):
        for subcommand in ("detect", "servers"):
            result = subprocess.run(
                [sys.executable, os.path.join(TOOLS, "launcher.py"),
                 "--gui", subcommand],
                capture_output=True, text=True, timeout=30)
            self.assertEqual(result.returncode, 2,
                             result.stdout + result.stderr)
            self.assertEqual(
                result.stderr.count("use --gui alone"), 1, result.stderr)
            self.assertIn("--gui cannot be combined with a subcommand; "
                          "use --gui alone", result.stderr)


class _RecordingStream(io.StringIO):
    def __init__(self):
        super().__init__()
        self.flush_count = 0

    def flush(self):
        self.flush_count += 1
        super().flush()


class LauncherRoomBrowserQueueTest(unittest.TestCase):
    def _start_service(self, **kwargs):
        kwargs.setdefault("http_bind", "127.0.0.1")
        kwargs.setdefault("http_port", 0)
        kwargs.setdefault("udp_bind", "127.0.0.1")
        kwargs.setdefault("udp_port", 0)
        service = rooms_relay.RoomService(**kwargs)
        service.start()
        self.addCleanup(service.stop)
        return service

    def _run(self, argv):
        out = io.StringIO()
        err = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            result = launcher.main(argv)
        return result, out.getvalue(), err.getvalue()

    def _isolated_env(self, tmp):
        home = os.path.join(tmp, "home")
        xdg = os.path.join(tmp, "xdg")
        os.makedirs(home, exist_ok=True)
        os.makedirs(xdg, exist_ok=True)
        return mock.patch.dict(os.environ, {
            "HOME": home, "XDG_CONFIG_HOME": xdg}), home, xdg

    def test_rooms_cli_lists_live_rooms_and_empty_with_limit(self):
        codes = iter(["ZZZZZZ", "AAAAAA", "MMMMMM"])
        service = self._start_service(
            max_rooms=3, max_joiners=2, code_factory=lambda: next(codes))
        base = service.base_url
        created = [rooms_relay.create_room(base, game_port=7801, ttl=30.0)
                   for _ in range(3)]
        tokens = {room["code"]: room["token"] for room in created}
        self.assertEqual([room["code"] for room in created],
                         ["ZZZZZZ", "AAAAAA", "MMMMMM"])
        rooms_relay.join_queue(base, "AAAAAA", player="a")
        rooms_relay.join_queue(base, "AAAAAA", player="b")
        rooms_relay.join_queue(base, "AAAAAA", player="c")
        rooms_relay.delete_room(base, "MMMMMM", tokens["MMMMMM"])
        first_re = re.compile(
            r"^1\. AAAAAA  2/2  full  players 0  reserved 2  queue 1  "
            r"expires \d+\.\ds  relay 127\.0\.0\.1:\d+  game 127\.0\.0\.1:7801$")
        second_re = re.compile(
            r"^2\. ZZZZZZ  0/2  open  players 0  reserved 0  queue 0  "
            r"expires \d+\.\ds  relay 127\.0\.0\.1:\d+  game 127\.0\.0\.1:7801$")
        with tempfile.TemporaryDirectory() as tmp:
            cfg = os.path.join(tmp, "launcher.json")
            env_patch, _home, _xdg = self._isolated_env(tmp)
            with env_patch:
                code, out, err = self._run(
                    ["rooms", "--config", cfg, "--room-service", base])
                self.assertEqual(code, 0, err)
                lines = out.splitlines()
                self.assertEqual(len(lines), 2, out)
                self.assertRegex(lines[0], first_re)
                self.assertRegex(lines[1], second_re)
                for token in tokens.values():
                    self.assertNotIn(token, out)
                    self.assertNotIn(token, err)
                self.assertNotIn("token", out)
                code, out, err = self._run(
                    ["rooms", "--config", cfg, "--room-service", base,
                     "--limit", "1"])
                self.assertEqual(code, 0, err)
                lines = out.splitlines()
                self.assertEqual(len(lines), 1, out)
                self.assertRegex(lines[0], first_re)
                empty = self._start_service(max_rooms=3)
                code, out, err = self._run(
                    ["rooms", "--config", cfg,
                     "--room-service", empty.base_url])
                self.assertEqual(code, 0, err)
                self.assertEqual(out, "no rooms listed\n")
                code, out, err = self._run(
                    ["rooms", "--config", cfg, "--room-service", base,
                     "--limit", "0"])
                self.assertEqual(code, 1)
                self.assertEqual(out, "")
                self.assertEqual(
                    err,
                    "error: cannot list rooms: limit must be a positive "
                    "integer\n")
                with open(cfg, "w", encoding="utf-8") as handle:
                    json.dump({"room_service_url": base + "/"}, handle)
                code, out, err = self._run(["rooms", "--config", cfg])
                self.assertEqual(code, 0, err)
                lines = out.splitlines()
                self.assertEqual(len(lines), 2, out)
                self.assertRegex(lines[0], first_re)
                self.assertRegex(lines[1], second_re)
                code, out, err = self._run(
                    ["rooms", "--config", cfg, "--room-service",
                     "  " + base + "/  "])
                self.assertEqual(code, 0, err)
                lines = out.splitlines()
                self.assertEqual(len(lines), 2, out)
                self.assertRegex(lines[0], first_re)
                self.assertRegex(lines[1], second_re)
                for text in (out, err):
                    self.assertNotIn("Traceback", text)

    def test_queue_cli_join_status_leave_roundtrip_and_errors(self):
        service = self._start_service(
            max_joiners=1, max_queue=2, max_rooms=3,
            code_factory=lambda: "ABC234")
        base = service.base_url
        created = rooms_relay.create_room(base, game_port=7801, ttl=30.0)
        token = created["token"]
        outputs = []
        with tempfile.TemporaryDirectory() as tmp:
            cfg = os.path.join(tmp, "launcher.json")
            env_patch, _home, _xdg = self._isolated_env(tmp)
            with env_patch:
                def run(*extra):
                    return self._run(
                        ["queue", "--config", cfg, "--room-service", base]
                        + list(extra))

                code, out, err = run("--room", " abc-234 ", "--join",
                                     "--player", "alice")
                self.assertEqual(code, 0, err)
                first = out.splitlines()[0][len("ticket: "):]
                self.assertRegex(first, r"^[0-9a-f]{32}$")
                self.assertEqual(
                    out,
                    "ticket: %s\nroom: ABC234\nstate: admitted\n"
                    "position: -\nqueue: 0\noccupancy: 1/1\n" % first)
                outputs.append(out + err)
                code, out, err = run("--room", "ABC234", "--join",
                                     "--player", "bob")
                self.assertEqual(code, 0, err)
                second = out.splitlines()[0][len("ticket: "):]
                self.assertRegex(second, r"^[0-9a-f]{32}$")
                self.assertNotEqual(second, first)
                self.assertEqual(
                    out,
                    "ticket: %s\nroom: ABC234\nstate: queued\n"
                    "position: 0\nqueue: 1\noccupancy: 1/1\n" % second)
                outputs.append(out + err)
                code, out, err = run("--room", "ABC234", "--join",
                                     "--player", "carol")
                self.assertEqual(code, 0, err)
                third = out.splitlines()[0][len("ticket: "):]
                self.assertRegex(third, r"^[0-9a-f]{32}$")
                self.assertEqual(
                    out,
                    "ticket: %s\nroom: ABC234\nstate: queued\n"
                    "position: 1\nqueue: 2\noccupancy: 1/1\n" % third)
                outputs.append(out + err)
                code, out, err = run("--room", "ABC234", "--join",
                                     "--player", "dave")
                self.assertEqual(code, 1)
                self.assertEqual(out, "")
                self.assertEqual(
                    err, "error: cannot join queue: room queue is full\n")
                outputs.append(out + err)
                for ticket, expected in (
                        (first,
                         "ticket: %s\nroom: ABC234\nstate: admitted\n"
                         "position: -\nqueue: 2\noccupancy: 1/1\n" % first),
                        (second,
                         "ticket: %s\nroom: ABC234\nstate: queued\n"
                         "position: 0\nqueue: 2\noccupancy: 1/1\n" % second),
                        (third,
                         "ticket: %s\nroom: ABC234\nstate: queued\n"
                         "position: 1\nqueue: 2\noccupancy: 1/1\n" % third)):
                    code, out, err = run("--room", "ABC234",
                                         "--status", ticket)
                    self.assertEqual(code, 0, err)
                    self.assertEqual(out, expected)
                    outputs.append(out + err)
                code, out, err = run("--room", "ABC234", "--leave", first)
                self.assertEqual(code, 0, err)
                self.assertEqual(
                    out,
                    "left: admitted\nticket: %s\nroom: ABC234\nqueue: 1\n"
                    "occupancy: 1/1\n" % first)
                outputs.append(out + err)
                code, out, err = run("--room", "ABC234", "--status", second)
                self.assertEqual(code, 0, err)
                self.assertEqual(
                    out,
                    "ticket: %s\nroom: ABC234\nstate: admitted\n"
                    "position: -\nqueue: 1\noccupancy: 1/1\n" % second)
                outputs.append(out + err)
                code, out, err = run("--room", "ABC234", "--status", third)
                self.assertEqual(code, 0, err)
                self.assertEqual(
                    out,
                    "ticket: %s\nroom: ABC234\nstate: queued\n"
                    "position: 0\nqueue: 1\noccupancy: 1/1\n" % third)
                outputs.append(out + err)
                code, out, err = run("--room", "ABC234", "--leave", second)
                self.assertEqual(code, 0, err)
                self.assertEqual(
                    out,
                    "left: admitted\nticket: %s\nroom: ABC234\nqueue: 0\n"
                    "occupancy: 1/1\n" % second)
                outputs.append(out + err)
                code, out, err = run("--room", "ABC234", "--status", third)
                self.assertEqual(code, 0, err)
                self.assertEqual(
                    out,
                    "ticket: %s\nroom: ABC234\nstate: admitted\n"
                    "position: -\nqueue: 0\noccupancy: 1/1\n" % third)
                outputs.append(out + err)
                code, out, err = run("--room", "ABC234", "--leave", third)
                self.assertEqual(code, 0, err)
                self.assertEqual(
                    out,
                    "left: admitted\nticket: %s\nroom: ABC234\nqueue: 0\n"
                    "occupancy: 0/1\n" % third)
                outputs.append(out + err)
                error_cases = (
                    (("--room", "ABC234", "--status", "0" * 32),
                     "error: cannot check queue: unknown ticket\n"),
                    (("--room", "ABC234", "--leave", "0" * 32),
                     "error: cannot leave queue: unknown ticket\n"),
                    (("--room", "ZZZZZZ", "--status", first),
                     "error: cannot check queue: unknown room\n"),
                    (("--room", "ABC234", "--join", "--player", "a b"),
                     "error: cannot join queue: player must match "
                     "^[A-Za-z0-9_.-]{1,64}$\n"),
                    (("--room", "zzzz", "--join"),
                     "error: cannot join queue: room code must be 6 "
                     "characters from 23456789ABCDEFGHJKMNPQRSTUVWXYZ\n"),
                    (("--room", "ABC234", "--status", "abc"),
                     "error: cannot check queue: ticket must be 32 "
                     "lowercase hex characters\n"),
                    (("--room", "ABC234", "--player", "alice",
                      "--status", first),
                     "error: --player requires --join\n"),
                )
                for extra, expected in error_cases:
                    code, out, err = run(*extra)
                    self.assertEqual(code, 1, extra)
                    self.assertEqual(out, "", extra)
                    self.assertNotIn("Traceback", out + err, extra)
                    self.assertEqual(err, expected, extra)
                    outputs.append(out + err)
        for text in outputs:
            self.assertNotIn(token, text)

    def test_rooms_queue_cli_missing_service_and_precedence(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = os.path.join(tmp, "launcher.json")
            env_patch, _home, _xdg = self._isolated_env(tmp)
            with env_patch:
                with mock.patch.object(
                        rooms_relay, "list_rooms",
                        side_effect=AssertionError("no HTTP")) as list_rooms, \
                        mock.patch.object(
                            rooms_relay, "join_queue",
                            side_effect=AssertionError("no HTTP")) as join_queue:
                    code, out, err = self._run(["rooms", "--config", cfg])
                    self.assertEqual(code, 1)
                    self.assertEqual(out, "")
                    self.assertEqual(
                        err,
                        "error: a room service URL is required: pass "
                        "--room-service URL or set room_service_url in the "
                        "config\n")
                    code, out, err = self._run(
                        ["queue", "--room", "ABC234", "--join",
                         "--config", cfg])
                    self.assertEqual(code, 1)
                    self.assertEqual(out, "")
                    self.assertEqual(
                        err,
                        "error: a room service URL is required: pass "
                        "--room-service URL or set room_service_url in the "
                        "config\n")
                    list_rooms.assert_not_called()
                    join_queue.assert_not_called()
                config_text = json.dumps(
                    {"room_service_url": "http://127.0.0.1:1111/"})
                with open(cfg, "w", encoding="utf-8") as handle:
                    handle.write(config_text)
                with open(cfg, "r", encoding="utf-8") as handle:
                    before = handle.read()
                with mock.patch.object(
                        rooms_relay, "list_rooms",
                        return_value={"rooms": [], "count": 0,
                                      "max_rooms": 1}) as list_rooms:
                    code, out, err = self._run(
                        ["rooms", "--config", cfg, "--room-service",
                         " http://127.0.0.1:2222/ "])
                    self.assertEqual((code, out), (0, "no rooms listed\n"), err)
                    list_rooms.assert_called_once_with(
                        "http://127.0.0.1:2222", limit=None)
                    list_rooms.reset_mock()
                    code, out, err = self._run(["rooms", "--config", cfg])
                    self.assertEqual((code, out), (0, "no rooms listed\n"), err)
                    list_rooms.assert_called_once_with(
                        "http://127.0.0.1:1111", limit=None)
                    list_rooms.reset_mock()
                    code, out, err = self._run(
                        ["rooms", "--config", cfg, "--room-service",
                         "https://127.0.0.1:8443/"])
                    self.assertEqual((code, out), (0, "no rooms listed\n"), err)
                    list_rooms.assert_called_once_with(
                        "https://127.0.0.1:8443", limit=None)
                    for valid_value, expected_url in (
                            ("http://[::1]:8098/", "http://[::1]:8098"),
                            ("http://localhost:8098", "http://localhost:8098"),
                            ("http://my-host.example.com:8098",
                             "http://my-host.example.com:8098"),
                            ("http://192.168.1.20:8098",
                             "http://192.168.1.20:8098"),
                            ("HTTP://LOCALHOST:8098", "HTTP://LOCALHOST:8098")):
                        list_rooms.reset_mock()
                        code, out, err = self._run(
                            ["rooms", "--config", cfg, "--room-service",
                             valid_value])
                        self.assertEqual(
                            (code, out), (0, "no rooms listed\n"),
                            (valid_value, err))
                        list_rooms.assert_called_once_with(
                            expected_url, limit=None)
                with open(cfg, "r", encoding="utf-8") as handle:
                    self.assertEqual(handle.read(), before)
                self.assertIsNone(launcher.DEFAULT_CONFIG["room_service_url"])
                url_cases = (
                    ("", "error: room service URL must be a non-empty string"),
                    ("   ",
                     "error: room service URL must be a non-empty string"),
                    ("http://127.0.0.1:1 2",
                     "error: room service URL must not contain whitespace or "
                     "control characters"),
                    ("http://127.0.0.1:1\t2",
                     "error: room service URL must not contain whitespace or "
                     "control characters"),
                    ("http://[bad",
                     "error: room service URL is not a valid URL"),
                    ("http://[::1",
                     "error: room service URL is not a valid URL"),
                    ("http://[::1]x",
                     ("error: room service URL has an invalid host",
                      "error: room service URL is not a valid URL")),
                    ("http://[::1]]",
                     ("error: room service URL has an invalid host",
                      "error: room service URL is not a valid URL")),
                    ("http://[[::1]]",
                     ("error: room service URL has an invalid host",
                      "error: room service URL is not a valid URL")),
                    ("http://[]",
                     ("error: room service URL has an invalid host",
                      "error: room service URL is not a valid URL")),
                    ("http://[127.0.0.1]",
                     ("error: room service URL has an invalid host",
                      "error: room service URL is not a valid URL")),
                    ("http://[fe80::1%eth0]",
                     "error: room service URL has an invalid host"),
                    ("localhost:1111",
                     "error: room service URL must start with http:// or "
                     "https://"),
                    ("http://",
                     "error: room service URL must start with http:// or "
                     "https://"),
                    ("ftp://127.0.0.1:1111",
                     "error: room service URL must start with http:// or "
                     "https://"),
                    ("http://user:secret@127.0.0.1:8098",
                     "error: room service URL must not include credentials"),
                    ("http://127.0.0.1:8098/?x=1",
                     "error: room service URL must not include a query or "
                     "fragment"),
                    ("http://127.0.0.1:8098/#frag",
                     "error: room service URL must not include a query or "
                     "fragment"),
                    ("http://127.0.0.1:8098/?",
                     "error: room service URL must not include a query or "
                     "fragment"),
                    ("http://127.0.0.1:8098/#",
                     "error: room service URL must not include a query or "
                     "fragment"),
                    ("http://:8098",
                     "error: room service URL must include a host"),
                    ("http://127.0.0.1:99999",
                     "error: room service URL has an invalid port"),
                    ("http://127.0.0.1:abc",
                     "error: room service URL has an invalid port"),
                    ("http://127.0.0.1:",
                     "error: room service URL has an invalid port"),
                    ("http://127.0.0.1:+80",
                     "error: room service URL has an invalid port"),
                    ("http://127.0.0.1:8_0",
                     "error: room service URL has an invalid port"),
                    ("http://127.0.0.1:８０",
                     "error: room service URL has an invalid port"),
                    ("http://127.0.0.1:-80",
                     "error: room service URL has an invalid port"),
                    ("http://127.0.0.1:0",
                     "error: room service URL has an invalid port"),
                    ("http://127.0.0.1:65536",
                     "error: room service URL has an invalid port"),
                    ("http://[::1]:+80",
                     "error: room service URL has an invalid port"),
                    ("http://[::1]:",
                     "error: room service URL has an invalid port"),
                    ("http://127.0.0.1:80:90",
                     "error: room service URL has an invalid host"),
                    ("http://127.0.0.1.",
                     "error: room service URL has an invalid host"),
                    ("http://0177.0.0.1",
                     "error: room service URL has an invalid host"),
                    ("http://0x7f.0.0.1",
                     "error: room service URL has an invalid host"),
                    ("http://0x7f000001",
                     "error: room service URL has an invalid host"),
                    ("http://127.0.0.1..",
                     "error: room service URL has an invalid host"),
                    ("http://-bad.example:8098",
                     "error: room service URL has an invalid host"),
                    ("http://bad-.example:8098",
                     "error: room service URL has an invalid host"),
                    ("http://bad_host:8098",
                     "error: room service URL has an invalid host"),
                )
                for flag_value, expected in url_cases:
                    expected_options = (expected if isinstance(expected, tuple)
                                        else (expected,))
                    with mock.patch.object(
                            rooms_relay, "list_rooms",
                            side_effect=AssertionError("no HTTP")) as list_rooms:
                        code, out, err = self._run(
                            ["rooms", "--config", cfg, "--room-service",
                             flag_value])
                        self.assertEqual(code, 1, flag_value)
                        self.assertEqual(out, "", flag_value)
                        self.assertNotIn("Traceback", out + err, flag_value)
                        self.assertIn(err, tuple(item + "\n" for item in
                                                 expected_options), flag_value)
                        list_rooms.assert_not_called()
                    if "secret" in flag_value:
                        self.assertNotIn("secret", out)
                        self.assertNotIn("secret", err)
                        with open(launcher.last_error_path(cfg), "r",
                                  encoding="utf-8") as handle:
                            last_error = handle.read()
                        self.assertNotIn("secret", last_error)
                        self.assertNotIn("user:secret", last_error)
                with mock.patch.object(
                        rooms_relay, "join_queue",
                        side_effect=AssertionError("no HTTP")) as join_q, \
                        mock.patch.object(
                            rooms_relay, "queue_status",
                            side_effect=AssertionError("no HTTP")) as status_q, \
                        mock.patch.object(
                            rooms_relay, "leave_queue",
                            side_effect=AssertionError("no HTTP")) as leave_q:
                    with self.assertRaises(launcher.LauncherError) as caught:
                        launcher.cmd_queue(
                            cfg,
                            argparse.Namespace(
                                room="ABC234",
                                room_service="http://127.0.0.1:1",
                                join=False, status=None, leave=None,
                                player=None))
                    self.assertEqual(
                        str(caught.exception),
                        "queue requires exactly one of --join, --status or "
                        "--leave")
                    join_q.assert_not_called()
                    status_q.assert_not_called()
                    leave_q.assert_not_called()

    def test_rooms_queue_cli_help_and_argparse_usage(self):
        result = subprocess.run(
            [sys.executable, os.path.join(TOOLS, "launcher.py"), "--help"],
            capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)
        for name in ("detect", "prepare", "host", "join", "servers", "rooms",
                     "queue", "stop"):
            self.assertIn(name, result.stdout)
        rooms_help = subprocess.run(
            [sys.executable, os.path.join(TOOLS, "launcher.py"),
             "rooms", "--help"],
            capture_output=True, text=True, timeout=30)
        self.assertEqual(rooms_help.returncode, 0, rooms_help.stderr)
        for word in ("--room-service", "--limit"):
            self.assertIn(word, rooms_help.stdout)
        queue_help = subprocess.run(
            [sys.executable, os.path.join(TOOLS, "launcher.py"),
             "queue", "--help"],
            capture_output=True, text=True, timeout=30)
        self.assertEqual(queue_help.returncode, 0, queue_help.stderr)
        for word in ("--room", "--room-service", "--join", "--status",
                     "--leave", "--player"):
            self.assertIn(word, queue_help.stdout)
        with tempfile.TemporaryDirectory() as tmp:
            cfg = os.path.join(tmp, "launcher.json")
            env_patch, _home, _xdg = self._isolated_env(tmp)
            with env_patch:
                with mock.patch.object(
                        rooms_relay, "list_rooms",
                        side_effect=AssertionError("no HTTP")) as list_rooms, \
                        mock.patch.object(
                            rooms_relay, "join_queue",
                            side_effect=AssertionError("no HTTP")) as join_q, \
                        mock.patch.object(
                            rooms_relay, "queue_status",
                            side_effect=AssertionError("no HTTP")) as status_q, \
                        mock.patch.object(
                            rooms_relay, "leave_queue",
                            side_effect=AssertionError("no HTTP")) as leave_q:
                    parse_errors = (
                        ["queue", "--config", cfg],
                        ["queue", "--room", "ABC234", "--config", cfg],
                        ["queue", "--room", "ABC234", "--join", "--status",
                         "0" * 32, "--config", cfg],
                        ["rooms", "--limit", "abc", "--config", cfg],
                        ["rooms", "--bogus"],
                    )
                    for argv in parse_errors:
                        code, out, err = self._run(argv)
                        self.assertEqual(code, 2, argv)
                        self.assertEqual(out, "", argv)
                        self.assertNotIn("Traceback", out + err, argv)
                        self.assertIn("error:", err, argv)
                    for argv in (
                            ["--gui", "rooms", "--config", cfg],
                            ["--gui", "queue", "--room", "ABC234", "--join",
                             "--config", cfg]):
                        code, out, err = self._run(argv)
                        self.assertEqual(code, 2, argv)
                        self.assertEqual(out, "", argv)
                        self.assertIn(
                            "--gui cannot be combined with a subcommand; "
                            "use --gui alone", err)
                    code, out, err = self._run(["--gui", "queue"])
                    self.assertEqual(code, 2)
                    self.assertEqual(out, "")
                    self.assertNotIn("Traceback", out + err)
                    self.assertIn("error:", err)
                    self.assertNotIn("--gui cannot be combined", err)
                    for patched in (list_rooms, join_q, status_q, leave_q):
                        patched.assert_not_called()

    def test_rooms_queue_cli_service_errors_unreachable_and_no_home_state(self):
        server, base = start_launcher_stub(self)
        ticket_reply = {
            "ticket": "a" * 32, "code": "ABC234", "state": "admitted",
            "position": None, "queue": 0, "occupancy": 1,
            "max_joiners": 1}
        with tempfile.TemporaryDirectory() as tmp:
            env_patch, home, xdg = self._isolated_env(tmp)
            cfg = os.path.join(tmp, "freshdir", "launcher.json")
            cfg_dir = os.path.dirname(cfg)
            with env_patch:
                server.responses.append(
                    (200, b'{"rooms": [], "count": 0, "max_rooms": 1}'))
                self.assertFalse(os.path.exists(cfg_dir))
                code, out, err = self._run(
                    ["rooms", "--config", cfg, "--room-service", base])
                self.assertEqual((code, out), (0, "no rooms listed\n"), err)
                self.assertFalse(os.path.exists(cfg_dir))
                self.assertEqual(os.listdir(home), [])
                self.assertEqual(os.listdir(xdg), [])
                server.responses.append(
                    (201, json.dumps(ticket_reply).encode()))
                code, out, err = self._run(
                    ["queue", "--room", "ABC234", "--join", "--config", cfg,
                     "--room-service", base])
                self.assertEqual(code, 0, err)
                self.assertEqual(
                    out,
                    "ticket: " + "a" * 32 + "\nroom: ABC234\n"
                    "state: admitted\nposition: -\nqueue: 0\n"
                    "occupancy: 1/1\n")
                self.assertFalse(os.path.exists(cfg_dir))
                self.assertEqual(os.listdir(home), [])
                self.assertEqual(os.listdir(xdg), [])
                error_cases = (
                    (400, b'{"error": "boom"}', ["rooms"],
                     "error: cannot list rooms: boom"),
                    (403, b'{"error": "bad room token"}',
                     ["queue", "--room", "ABC234", "--join"],
                     "error: cannot join queue: bad room token"),
                    (404, b'{"error": "unknown ticket"}',
                     ["queue", "--room", "ABC234", "--status", "0" * 32],
                     "error: cannot check queue: unknown ticket"),
                    (409, b'{"error": "match port already in use"}',
                     ["queue", "--room", "ABC234", "--join"],
                     "error: cannot join queue: match port already in use"),
                    (413, b'{"error": "body too large"}',
                     ["queue", "--room", "ABC234", "--join"],
                     "error: cannot join queue: body too large"),
                    (429, b'{"error": "rate limit exceeded"}', ["rooms"],
                     "error: cannot list rooms: rate limit exceeded"),
                    (503, b'{"error": "room queue is full"}',
                     ["queue", "--room", "ABC234", "--join"],
                     "error: cannot join queue: room queue is full"),
                    (200, b"not json", ["rooms"],
                     "error: cannot list rooms: room service returned an "
                     "invalid reply"),
                    (200, b'{"rooms": [], "count": "many", "max_rooms": 1}',
                     ["rooms"],
                     "error: cannot list rooms: room service returned an "
                     "invalid room list reply"),
                    (400, json.dumps({"error": "x" * 1000}).encode(),
                     ["rooms"],
                     "error: cannot list rooms: " + "x" * 297 + "..."),
                    (400, json.dumps({"error": "x" * 5000}).encode(),
                     ["rooms"],
                     "error: cannot list rooms: room service returned "
                     "HTTP 400"),
                )
                last_error = launcher.last_error_path(cfg)
                for status, body, argv, expected in error_cases:
                    server.responses.append((status, body))
                    code, out, err = self._run(
                        argv + ["--config", cfg, "--room-service", base])
                    self.assertEqual(code, 1, argv)
                    self.assertEqual(out, "", argv)
                    self.assertNotIn("Traceback", out + err, argv)
                    self.assertEqual(err, expected + "\n", argv)
                    self.assertTrue(os.path.exists(last_error), argv)
                    with open(last_error, "r", encoding="utf-8") as handle:
                        recorded = handle.read()
                    self.assertIn("error:", recorded)
                    self.assertLessEqual(os.path.getsize(last_error), 4096)
                    self.assertEqual(os.listdir(home), [])
                    self.assertEqual(os.listdir(xdg), [])
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
                    probe.bind(("127.0.0.1", 0))
                    closed_port = probe.getsockname()[1]
                closed_url = "http://127.0.0.1:%d" % closed_port
                for argv, prefix in (
                        (["rooms"],
                         "error: cannot list rooms: room service unreachable "
                         "at %s" % closed_url),
                        (["queue", "--room", "ABC234", "--join"],
                         "error: cannot join queue: room service unreachable "
                         "at %s" % closed_url)):
                    code, out, err = self._run(
                        argv + ["--config", cfg, "--room-service",
                                closed_url])
                    self.assertEqual(code, 1, argv)
                    self.assertEqual(out, "", argv)
                    self.assertNotIn("Traceback", out + err, argv)
                    self.assertTrue(err.startswith(prefix), err)
                    self.assertTrue(err.endswith("\n"), err)
                    self.assertTrue(os.path.exists(last_error))
                    self.assertLessEqual(os.path.getsize(last_error), 4096)
                    self.assertEqual(os.listdir(home), [])
                    self.assertEqual(os.listdir(xdg), [])
                with mock.patch.object(rooms_relay.urllib.request, "urlopen",
                                       side_effect=socket.timeout("timed out")):
                    code, out, err = self._run(
                        ["rooms", "--config", cfg, "--room-service",
                         "http://127.0.0.1:8098"])
                expected = ("error: cannot list rooms: room service "
                            "unreachable at http://127.0.0.1:8098: timed out")
                self.assertEqual(code, 1)
                self.assertEqual(out, "")
                self.assertEqual(err, expected + "\n")
                self.assertNotIn("Traceback", out + err)
                self.assertTrue(os.path.exists(last_error))
                with open(last_error, "r", encoding="utf-8") as handle:
                    recorded = handle.read()
                self.assertIn(expected, recorded)
                self.assertLessEqual(os.path.getsize(last_error), 4096)
                self.assertEqual(os.listdir(home), [])
                self.assertEqual(os.listdir(xdg), [])
                self.assertEqual(os.listdir(cfg_dir), ["last_error.txt"])

    def test_rooms_json_output_matches_browser_api_and_empty_limit(self):
        entry_keys = {"code", "ttl", "expires_in", "players", "reserved",
                      "occupancy", "max_joiners", "queue", "state", "relay",
                      "game"}
        endpoint_keys = {"host", "port"}
        with tempfile.TemporaryDirectory() as tmp:
            cfg = os.path.join(tmp, "fresh", "launcher.json")
            cfg_dir = os.path.dirname(cfg)
            env_patch, home, xdg = self._isolated_env(tmp)
            with env_patch:
                fixture_entry = {
                    "code": "ABC234", "ttl": 30.0, "expires_in": 12.5,
                    "players": 1, "reserved": 0, "occupancy": 1,
                    "max_joiners": 4, "queue": 0, "state": "open",
                    "relay": {"host": "127.0.0.1", "port": 9000},
                    "game": {"host": "127.0.0.1", "port": 7801},
                    "unknown": "drop", "token": "SECRET",
                }
                reply = {"rooms": [fixture_entry], "count": 99,
                         "max_rooms": 3, "unknown": "drop"}
                expected_entry = dict(fixture_entry)
                expected_entry.pop("unknown")
                expected_entry.pop("token")
                expected = {"rooms": [expected_entry], "count": 1,
                            "max_rooms": 3}
                with mock.patch.object(
                        rooms_relay, "list_rooms",
                        return_value=reply) as list_rooms:
                    code, out, err = self._run(
                        ["rooms", "--json", "--config", cfg,
                         "--room-service", "  http://127.0.0.1:8098/  "])
                self.assertEqual(code, 0, err)
                self.assertEqual(err, "")
                self.assertEqual(
                    out,
                    json.dumps(expected, sort_keys=True,
                               separators=(",", ":")) + "\n")
                parsed = json.loads(out)
                self.assertEqual(parsed, expected)
                self.assertEqual(parsed["count"], 1)
                self.assertEqual(parsed["count"], len(parsed["rooms"]))
                self.assertEqual(set(parsed), {"rooms", "count", "max_rooms"})
                self.assertNotIn("SECRET", out)
                self.assertNotIn("token", out)
                self.assertNotIn("no rooms listed", out)
                self.assertNotIn("1. ", out)
                list_rooms.assert_called_once_with(
                    "http://127.0.0.1:8098", limit=None)

                codes = iter(["ZZZZZZ", "AAAAAA", "MMMMMM"])
                service = self._start_service(
                    max_rooms=3, max_joiners=2,
                    code_factory=lambda: next(codes))
                base = service.base_url
                created = [rooms_relay.create_room(
                    base, game_port=7801, ttl=30.0) for _ in range(3)]
                tokens = {room["code"]: room["token"] for room in created}
                rooms_relay.join_queue(base, "AAAAAA", player="a")
                rooms_relay.join_queue(base, "AAAAAA", player="b")
                rooms_relay.join_queue(base, "AAAAAA", player="c")
                rooms_relay.delete_room(base, "MMMMMM", tokens["MMMMMM"])

                code, out, err = self._run(
                    ["rooms", "--json", "--config", cfg,
                     "--room-service", base])
                self.assertEqual(code, 0, err)
                self.assertEqual(err, "")
                self.assertEqual(out.count("\n"), 1, out)
                parsed = json.loads(out)
                self.assertEqual(
                    out,
                    json.dumps(parsed, sort_keys=True,
                               separators=(",", ":")) + "\n")
                self.assertEqual(set(parsed),
                                 {"rooms", "count", "max_rooms"})
                self.assertEqual(parsed["count"], len(parsed["rooms"]))
                self.assertEqual(parsed["count"], 2)
                self.assertEqual(parsed["max_rooms"], 3)
                self.assertEqual([room["code"] for room in parsed["rooms"]],
                                 ["AAAAAA", "ZZZZZZ"])
                fresh = rooms_relay.list_rooms(base)
                fresh_by_code = {room["code"]: room
                                 for room in fresh["rooms"]}
                for room in parsed["rooms"]:
                    self.assertEqual(set(room), entry_keys)
                    self.assertEqual(set(room["relay"]), endpoint_keys)
                    self.assertEqual(set(room["game"]), endpoint_keys)
                    api_room = fresh_by_code[room["code"]]
                    for key in ("code", "ttl", "players", "reserved",
                                "occupancy", "max_joiners", "queue",
                                "state", "relay", "game"):
                        self.assertEqual(room[key], api_room[key],
                                         (room["code"], key))
                    self.assertIsInstance(room["expires_in"], (int, float))
                    self.assertNotIsInstance(room["expires_in"], bool)
                    self.assertGreaterEqual(room["expires_in"], 0)
                    self.assertLessEqual(room["expires_in"], 30.0)
                    self.assertEqual(
                        room["state"],
                        "full" if room["occupancy"] >= room["max_joiners"]
                        else "open")
                by_code = {room["code"]: room for room in parsed["rooms"]}
                self.assertEqual(by_code["AAAAAA"]["state"], "full")
                self.assertEqual(by_code["AAAAAA"]["occupancy"], 2)
                self.assertEqual(by_code["AAAAAA"]["queue"], 1)
                self.assertEqual(by_code["ZZZZZZ"]["state"], "open")
                self.assertEqual(by_code["ZZZZZZ"]["occupancy"], 0)
                for token in tokens.values():
                    self.assertNotIn(token, out)
                    self.assertNotIn(token, err)
                self.assertNotIn("token", out)

                code, out, err = self._run(
                    ["rooms", "--json", "--config", cfg,
                     "--room-service", base, "--limit", "1"])
                self.assertEqual(code, 0, err)
                self.assertEqual(err, "")
                parsed = json.loads(out)
                self.assertEqual(parsed["count"], 1)
                self.assertEqual(len(parsed["rooms"]), 1)
                self.assertEqual([room["code"] for room in parsed["rooms"]],
                                 ["AAAAAA"])
                self.assertEqual(parsed["max_rooms"], 3)

                empty = self._start_service(max_rooms=3)
                code, out, err = self._run(
                    ["rooms", "--json", "--config", cfg,
                     "--room-service", empty.base_url])
                self.assertEqual(code, 0, err)
                self.assertEqual(err, "")
                self.assertEqual(
                    out, '{"count":0,"max_rooms":3,"rooms":[]}\n')

                self.assertFalse(os.path.exists(cfg_dir))
                self.assertEqual(os.listdir(home), [])
                self.assertEqual(os.listdir(xdg), [])

                os.makedirs(cfg_dir)
                config_text = json.dumps(
                    {"room_service_url": base + "/"})
                with open(cfg, "w", encoding="utf-8") as handle:
                    handle.write(config_text)
                code, out, err = self._run(
                    ["rooms", "--json", "--config", cfg])
                self.assertEqual(code, 0, err)
                self.assertEqual(err, "")
                parsed = json.loads(out)
                self.assertEqual(
                    out,
                    json.dumps(parsed, sort_keys=True,
                               separators=(",", ":")) + "\n")
                self.assertEqual(set(parsed),
                                 {"rooms", "count", "max_rooms"})
                self.assertEqual(parsed["count"], 2)
                self.assertEqual(parsed["max_rooms"], 3)
                self.assertEqual([room["code"] for room in parsed["rooms"]],
                                 ["AAAAAA", "ZZZZZZ"])
                with open(cfg, "r", encoding="utf-8") as handle:
                    self.assertEqual(handle.read(), config_text)
                self.assertEqual(os.listdir(cfg_dir), ["launcher.json"])
                self.assertEqual(os.listdir(home), [])
                self.assertEqual(os.listdir(xdg), [])

    def test_queue_json_output_join_status_leave_roundtrip_and_errors(self):
        service = self._start_service(
            max_joiners=1, max_queue=2, max_rooms=3,
            code_factory=lambda: "ABC234")
        base = service.base_url
        room = rooms_relay.create_room(base, game_port=7801, ttl=30.0)
        self.assertEqual(room["code"], "ABC234")
        token = room["token"]
        ticket_keys = {"ticket", "code", "state", "position", "queue",
                       "occupancy", "max_joiners"}
        leave_keys = {"ok", "code", "ticket", "left", "queue", "occupancy",
                      "max_joiners"}
        outputs = []
        with tempfile.TemporaryDirectory() as tmp:
            cfg = os.path.join(tmp, "fresh", "launcher.json")
            cfg_dir = os.path.dirname(cfg)
            cfg_err = os.path.join(tmp, "errors", "launcher.json")
            env_patch, home, xdg = self._isolated_env(tmp)
            with env_patch:
                def run_ok(*extra):
                    return self._run(
                        ["queue", "--config", cfg, "--room-service", base]
                        + list(extra))

                def run_err(*extra):
                    return self._run(
                        ["queue", "--config", cfg_err,
                         "--room-service", base] + list(extra))

                def compact(out):
                    data = json.loads(out)
                    self.assertEqual(
                        out,
                        json.dumps(data, sort_keys=True,
                                   separators=(",", ":")) + "\n")
                    self.assertEqual(out.count("\n"), 1, out)
                    return data

                code, out, err = run_ok(
                    "--json", "--room", " abc-234 ", "--join",
                    "--player", "alice")
                self.assertEqual(code, 0, err)
                self.assertEqual(err, "")
                first_data = compact(out)
                self.assertEqual(set(first_data), ticket_keys)
                first = first_data["ticket"]
                self.assertRegex(first, r"^[0-9a-f]{32}$")
                self.assertEqual(first_data["code"], "ABC234")
                self.assertEqual(first_data["state"], "admitted")
                self.assertIsNone(first_data["position"])
                self.assertEqual(first_data["queue"], 0)
                self.assertEqual(first_data["occupancy"], 1)
                self.assertEqual(first_data["max_joiners"], 1)
                self.assertNotIn("ticket:", out)
                outputs.append(out + err)

                code, out, err = run_ok(
                    "--json", "--room", "ABC234", "--join",
                    "--player", "bob")
                self.assertEqual(code, 0, err)
                self.assertEqual(err, "")
                second_data = compact(out)
                self.assertEqual(set(second_data), ticket_keys)
                second = second_data["ticket"]
                self.assertRegex(second, r"^[0-9a-f]{32}$")
                self.assertNotEqual(second, first)
                self.assertEqual(second_data["code"], "ABC234")
                self.assertEqual(second_data["state"], "queued")
                self.assertEqual(second_data["position"], 0)
                self.assertEqual(second_data["queue"], 1)
                self.assertEqual(second_data["occupancy"], 1)
                self.assertEqual(second_data["max_joiners"], 1)
                outputs.append(out + err)

                code, out, err = run_ok(
                    "--json", "--room", "ABC234", "--join",
                    "--player", "carol")
                self.assertEqual(code, 0, err)
                self.assertEqual(err, "")
                third_data = compact(out)
                self.assertEqual(set(third_data), ticket_keys)
                third = third_data["ticket"]
                self.assertRegex(third, r"^[0-9a-f]{32}$")
                self.assertEqual(third_data["state"], "queued")
                self.assertEqual(third_data["position"], 1)
                self.assertEqual(third_data["queue"], 2)
                self.assertEqual(third_data["occupancy"], 1)
                self.assertEqual(third_data["max_joiners"], 1)
                outputs.append(out + err)

                code, out, err = run_err(
                    "--json", "--room", "ABC234", "--join",
                    "--player", "dave")
                self.assertEqual(code, 1)
                self.assertEqual(out, "")
                self.assertEqual(
                    err, "error: cannot join queue: room queue is full\n")
                outputs.append(out + err)

                code, out, err = run_ok(
                    "--json", "--room", "ABC234", "--status", first)
                self.assertEqual(code, 0, err)
                self.assertEqual(err, "")
                data = compact(out)
                self.assertEqual(set(data), ticket_keys)
                self.assertEqual(data, {
                    "ticket": first, "code": "ABC234",
                    "state": "admitted", "position": None,
                    "queue": 2, "occupancy": 1, "max_joiners": 1})
                outputs.append(out + err)

                code, out, err = run_ok(
                    "--json", "--room", "ABC234", "--status", second)
                self.assertEqual(code, 0, err)
                self.assertEqual(err, "")
                data = compact(out)
                self.assertEqual(set(data), ticket_keys)
                self.assertEqual(data, {
                    "ticket": second, "code": "ABC234",
                    "state": "queued", "position": 0,
                    "queue": 2, "occupancy": 1, "max_joiners": 1})
                outputs.append(out + err)

                code, out, err = run_ok(
                    "--json", "--room", "ABC234", "--leave", first)
                self.assertEqual(code, 0, err)
                self.assertEqual(err, "")
                data = compact(out)
                self.assertEqual(set(data), leave_keys)
                self.assertEqual(data, {
                    "ok": True, "code": "ABC234", "ticket": first,
                    "left": "admitted", "queue": 1, "occupancy": 1,
                    "max_joiners": 1})
                outputs.append(out + err)

                code, out, err = run_ok(
                    "--json", "--room", "ABC234", "--status", second)
                self.assertEqual(code, 0, err)
                self.assertEqual(err, "")
                data = compact(out)
                self.assertEqual(set(data), ticket_keys)
                self.assertEqual(data, {
                    "ticket": second, "code": "ABC234",
                    "state": "admitted", "position": None,
                    "queue": 1, "occupancy": 1, "max_joiners": 1})
                outputs.append(out + err)

                code, out, err = run_ok(
                    "--json", "--room", "ABC234", "--leave", second)
                self.assertEqual(code, 0, err)
                self.assertEqual(err, "")
                data = compact(out)
                self.assertEqual(set(data), leave_keys)
                self.assertEqual(data, {
                    "ok": True, "code": "ABC234", "ticket": second,
                    "left": "admitted", "queue": 0, "occupancy": 1,
                    "max_joiners": 1})
                outputs.append(out + err)

                code, out, err = run_ok(
                    "--json", "--room", "ABC234", "--status", third)
                self.assertEqual(code, 0, err)
                self.assertEqual(err, "")
                data = compact(out)
                self.assertEqual(set(data), ticket_keys)
                self.assertEqual(data, {
                    "ticket": third, "code": "ABC234",
                    "state": "admitted", "position": None,
                    "queue": 0, "occupancy": 1, "max_joiners": 1})
                outputs.append(out + err)

                code, out, err = run_ok(
                    "--json", "--room", "ABC234", "--leave", third)
                self.assertEqual(code, 0, err)
                self.assertEqual(err, "")
                data = compact(out)
                self.assertEqual(set(data), leave_keys)
                self.assertEqual(data, {
                    "ok": True, "code": "ABC234", "ticket": third,
                    "left": "admitted", "queue": 0, "occupancy": 0,
                    "max_joiners": 1})
                outputs.append(out + err)

                self.assertFalse(os.path.exists(cfg_dir))
                self.assertEqual(os.listdir(home), [])
                self.assertEqual(os.listdir(xdg), [])

                error_cases = (
                    (("--room", "ABC234", "--status", "0" * 32),
                     "error: cannot check queue: unknown ticket\n"),
                    (("--room", "ABC234", "--leave", "0" * 32),
                     "error: cannot leave queue: unknown ticket\n"),
                    (("--room", "ZZZZZZ", "--status", first),
                     "error: cannot check queue: unknown room\n"),
                    (("--room", "ABC234", "--join", "--player", "a b"),
                     "error: cannot join queue: player must match "
                     "^[A-Za-z0-9_.-]{1,64}$\n"),
                    (("--room", "zzzz", "--join"),
                     "error: cannot join queue: room code must be 6 "
                     "characters from 23456789ABCDEFGHJKMNPQRSTUVWXYZ\n"),
                    (("--room", "ABC234", "--player", "alice",
                      "--status", first),
                     "error: --player requires --join\n"),
                )
                for extra, expected in error_cases:
                    code, out, err = run_err("--json", *extra)
                    self.assertEqual(code, 1, extra)
                    self.assertEqual(out, "", extra)
                    self.assertNotIn("Traceback", out + err, extra)
                    self.assertEqual(err, expected, extra)
                    outputs.append(out + err)
                code, out, err = self._run(
                    ["queue", "--json", "--room", "ABC234", "--join",
                     "--config", cfg_err])
                self.assertEqual(code, 1)
                self.assertEqual(out, "")
                self.assertNotIn("Traceback", out + err)
                self.assertEqual(
                    err,
                    "error: a room service URL is required: pass "
                    "--room-service URL or set room_service_url in the "
                    "config\n")
                outputs.append(out + err)
                self.assertEqual(os.listdir(home), [])
                self.assertEqual(os.listdir(xdg), [])
        for text in outputs:
            self.assertNotIn(token, text)

    def test_json_error_paths_ca_plumbing_and_no_config_writes(self):
        server, base = start_launcher_stub(self)
        ticket_reply = {
            "ticket": "a" * 32, "code": "ABC234", "state": "admitted",
            "position": None, "queue": 0, "occupancy": 1,
            "max_joiners": 1}
        with tempfile.TemporaryDirectory() as tmp:
            cfg = os.path.join(tmp, "fresh", "launcher.json")
            cfg_dir = os.path.dirname(cfg)
            env_patch, home, xdg = self._isolated_env(tmp)
            with env_patch:
                server.responses.append(
                    (200, b'{"rooms": [], "count": 0, "max_rooms": 1}'))
                self.assertFalse(os.path.exists(cfg_dir))
                code, out, err = self._run(
                    ["rooms", "--json", "--config", cfg,
                     "--room-service", base])
                self.assertEqual(code, 0, err)
                self.assertEqual(err, "")
                self.assertEqual(
                    out, '{"count":0,"max_rooms":1,"rooms":[]}\n')
                self.assertFalse(os.path.exists(cfg_dir))
                self.assertEqual(os.listdir(home), [])
                self.assertEqual(os.listdir(xdg), [])
                server.responses.append(
                    (201, json.dumps(ticket_reply).encode()))
                code, out, err = self._run(
                    ["queue", "--json", "--room", "ABC234", "--join",
                     "--config", cfg, "--room-service", base])
                self.assertEqual(code, 0, err)
                self.assertEqual(err, "")
                self.assertEqual(
                    out,
                    json.dumps(ticket_reply, sort_keys=True,
                               separators=(",", ":")) + "\n")
                self.assertFalse(os.path.exists(cfg_dir))
                self.assertEqual(os.listdir(home), [])
                self.assertEqual(os.listdir(xdg), [])

                cfg_err = os.path.join(tmp, "errors", "launcher.json")
                cfg_err_dir = os.path.dirname(cfg_err)
                error_cases = (
                    (400, b'{"error": "boom"}', ["rooms", "--json"],
                     "error: cannot list rooms: boom"),
                    (503, b'{"error": "room queue is full"}',
                     ["queue", "--json", "--room", "ABC234", "--join"],
                     "error: cannot join queue: room queue is full"),
                    (200, b"not json", ["rooms", "--json"],
                     "error: cannot list rooms: room service returned an "
                     "invalid reply"),
                    (200, b'{"rooms": [], "count": "many", "max_rooms": 1}',
                     ["rooms", "--json"],
                     "error: cannot list rooms: room service returned an "
                     "invalid room list reply"),
                    (400, json.dumps({"error": "x" * 1000}).encode(),
                     ["rooms", "--json"],
                     "error: cannot list rooms: " + "x" * 297 + "..."),
                    (400, json.dumps({"error": "x" * 5000}).encode(),
                     ["rooms", "--json"],
                     "error: cannot list rooms: room service returned "
                     "HTTP 400"),
                )
                last_error = launcher.last_error_path(cfg_err)
                for status, body, argv, expected in error_cases:
                    server.responses.append((status, body))
                    code, out, err = self._run(
                        argv + ["--config", cfg_err, "--room-service", base])
                    self.assertEqual(code, 1, argv)
                    self.assertEqual(out, "", argv)
                    self.assertNotIn("Traceback", out + err, argv)
                    self.assertEqual(err, expected + "\n", argv)
                    self.assertTrue(os.path.exists(last_error), argv)
                    with open(last_error, "r", encoding="utf-8") as handle:
                        recorded = handle.read()
                    self.assertIn("error:", recorded)
                    self.assertLessEqual(os.path.getsize(last_error), 4096)
                    self.assertEqual(os.listdir(home), [])
                    self.assertEqual(os.listdir(xdg), [])
                self.assertEqual(os.listdir(cfg_err_dir),
                                 ["last_error.txt"])

                code, out, err = self._run(
                    ["rooms", "--json", "--config", cfg_err])
                self.assertEqual(code, 1)
                self.assertEqual(out, "")
                self.assertNotIn("Traceback", out + err)
                self.assertEqual(
                    err,
                    "error: a room service URL is required: pass "
                    "--room-service URL or set room_service_url in the "
                    "config\n")
                self.assertTrue(os.path.exists(last_error))
                code, out, err = self._run(
                    ["rooms", "--json", "--config", cfg_err,
                     "--room-service", "http://user:secret@127.0.0.1:8098"])
                self.assertEqual(code, 1)
                self.assertEqual(out, "")
                self.assertNotIn("Traceback", out + err)
                self.assertEqual(
                    err, "error: room service URL must not include "
                    "credentials\n")
                with open(last_error, "r", encoding="utf-8") as handle:
                    recorded = handle.read()
                for text in (out, err, recorded):
                    self.assertNotIn("secret", text)
                    self.assertNotIn("user:secret", text)
                code, out, err = self._run(
                    ["rooms", "--json", "--config", cfg_err, "--limit", "0",
                     "--room-service", "http://127.0.0.1:1"])
                self.assertEqual(code, 1)
                self.assertEqual(out, "")
                self.assertNotIn("Traceback", out + err)
                self.assertEqual(
                    err,
                    "error: cannot list rooms: limit must be a positive "
                    "integer\n")

                cfg_dir2 = os.path.join(tmp, "configdir")
                os.makedirs(cfg_dir2)
                cfg2 = os.path.join(cfg_dir2, "launcher.json")
                config_text = json.dumps({
                    "room_service_url": "http://127.0.0.1:1111/",
                    "room_service_ca": "/tmp/cfg-ca.pem"})
                with open(cfg2, "w", encoding="utf-8") as handle:
                    handle.write(config_text)
                empty_reply = {"rooms": [], "count": 0, "max_rooms": 1}
                empty_out = '{"count":0,"max_rooms":1,"rooms":[]}\n'
                with mock.patch.object(
                        rooms_relay, "list_rooms",
                        return_value=empty_reply) as list_rooms:
                    code, out, err = self._run(
                        ["rooms", "--json", "--config", cfg2,
                         "--room-service", "https://127.0.0.1:8443",
                         "--room-service-ca", "/tmp/ca.pem"])
                    self.assertEqual(code, 0, err)
                    self.assertEqual(err, "")
                    self.assertEqual(out, empty_out)
                    list_rooms.assert_called_once_with(
                        "https://127.0.0.1:8443", limit=None,
                        ca_file="/tmp/ca.pem")
                    list_rooms.reset_mock()
                    code, out, err = self._run(
                        ["rooms", "--json", "--config", cfg2])
                    self.assertEqual(code, 0, err)
                    self.assertEqual(err, "")
                    self.assertEqual(out, empty_out)
                    list_rooms.assert_called_once_with(
                        "http://127.0.0.1:1111", limit=None,
                        ca_file="/tmp/cfg-ca.pem")
                    list_rooms.reset_mock()
                    code, out, err = self._run(
                        ["rooms", "--json", "--config", cfg2,
                         "--room-service", "http://127.0.0.1:2222/"])
                    self.assertEqual(code, 0, err)
                    self.assertEqual(err, "")
                    self.assertEqual(out, empty_out)
                    list_rooms.assert_called_once_with(
                        "http://127.0.0.1:2222", limit=None,
                        ca_file="/tmp/cfg-ca.pem")
                with open(cfg2, "r", encoding="utf-8") as handle:
                    self.assertEqual(handle.read(), config_text)
                self.assertEqual(os.listdir(cfg_dir2), ["launcher.json"])
                self.assertEqual(os.listdir(home), [])
                self.assertEqual(os.listdir(xdg), [])

    def test_rooms_watch_human_refresh_fake_clock_and_interrupt(self):
        codes = iter(["AAAAAA", "BBBBBB"])
        service = self._start_service(
            max_rooms=2, code_factory=lambda: next(codes))
        base = service.base_url
        tokens = []
        first_room = rooms_relay.create_room(base, game_port=7801, ttl=30.0)
        self.assertEqual(first_room["code"], "AAAAAA")
        tokens.append(first_room["token"])
        sleeps = []

        def fake_sleep(seconds):
            sleeps.append(seconds)
            if len(sleeps) == 1:
                room = rooms_relay.create_room(
                    base, game_port=7801, ttl=30.0)
                self.assertEqual(room["code"], "BBBBBB")
                tokens.append(room["token"])
            elif len(sleeps) == 2:
                rooms_relay.delete_room(base, "AAAAAA", tokens[0])
                rooms_relay.delete_room(base, "BBBBBB", tokens[1])
            elif len(sleeps) == 3:
                raise KeyboardInterrupt
            else:
                raise AssertionError("watch loop did not stop")

        with tempfile.TemporaryDirectory() as tmp:
            cfg = os.path.join(tmp, "fresh", "launcher.json")
            cfg_dir = os.path.dirname(cfg)
            env_patch, home, xdg = self._isolated_env(tmp)
            out = _RecordingStream()
            err = io.StringIO()
            with env_patch:
                with mock.patch.object(
                        launcher, "_watch_now",
                        side_effect=[1700000000.0, 1700000060.0,
                                     1700000120.0]) as watch_now, \
                        mock.patch.object(
                            launcher, "_watch_sleep",
                            side_effect=fake_sleep):
                    with contextlib.redirect_stdout(out), \
                            contextlib.redirect_stderr(err):
                        code = launcher.main(
                            ["rooms", "--config", cfg, "--room-service",
                             base, "--watch", "2.5"])
                self.assertEqual(code, 130)
                self.assertEqual(err.getvalue(), "error: interrupted\n")
                self.assertNotIn("Traceback", out.getvalue() + err.getvalue())
                self.assertEqual(sleeps, [2.5, 2.5, 2.5])
                self.assertEqual(watch_now.call_count, 3)
                self.assertEqual(out.flush_count, 3)
                lines = out.getvalue().splitlines()
                self.assertTrue(out.getvalue().endswith("\n"))
                self.assertNotIn("\n\n", out.getvalue())
                self.assertEqual(len(lines), 7, out.getvalue())
                self.assertEqual(lines[0], "--- 2023-11-14T22:13:20Z ---")
                first_re = (
                    r"^1\. AAAAAA  0/16  open  players 0  reserved 0  "
                    r"queue 0  expires \d+\.\ds  relay 127\.0\.0\.1:\d+  "
                    r"game 127\.0\.0\.1:7801$")
                second_re = (
                    r"^2\. BBBBBB  0/16  open  players 0  reserved 0  "
                    r"queue 0  expires \d+\.\ds  relay 127\.0\.0\.1:\d+  "
                    r"game 127\.0\.0\.1:7801$")
                self.assertRegex(lines[1], first_re)
                self.assertEqual(lines[2], "--- 2023-11-14T22:14:20Z ---")
                self.assertRegex(lines[3], first_re)
                self.assertRegex(lines[4], second_re)
                self.assertEqual(lines[5], "--- 2023-11-14T22:15:20Z ---")
                self.assertEqual(lines[6], "no rooms listed")
                for line in lines:
                    self.assertNotEqual(line, "")
                for token in tokens:
                    self.assertNotIn(token, out.getvalue())
                    self.assertNotIn(token, err.getvalue())
                self.assertEqual(os.listdir(cfg_dir), ["last_error.txt"])
                last_error = os.path.join(cfg_dir, "last_error.txt")
                self.assertLessEqual(os.path.getsize(last_error), 4096)
                with open(last_error, "r", encoding="utf-8") as handle:
                    recorded = handle.read()
                self.assertIn("interrupted", recorded)
                self.assertEqual(os.listdir(home), [])
                self.assertEqual(os.listdir(xdg), [])

    def test_rooms_watch_json_ndjson_flushed_and_error_stops(self):
        fixture_room = {
            "code": "ABC234", "ttl": 30.0, "expires_in": 12.5,
            "players": 1, "reserved": 0, "occupancy": 1,
            "max_joiners": 4, "queue": 0, "state": "open",
            "relay": {"host": "127.0.0.1", "port": 9000},
            "game": {"host": "127.0.0.1", "port": 7801},
            "unknown": "drop", "token": "SECRET",
        }
        expected_room = dict(fixture_room)
        expected_room.pop("unknown")
        expected_room.pop("token")
        fixture1 = {"rooms": [fixture_room], "count": 1, "max_rooms": 2}
        empty_fixture = {"rooms": [], "count": 0, "max_rooms": 2}
        expected1 = {"rooms": [expected_room], "count": 1, "max_rooms": 2}
        sleeps = []

        def fake_sleep(seconds):
            sleeps.append(seconds)
            if len(sleeps) > 10:
                raise AssertionError("watch loop did not stop")

        with tempfile.TemporaryDirectory() as tmp:
            cfg = os.path.join(tmp, "fresh", "launcher.json")
            cfg_dir = os.path.dirname(cfg)
            env_patch, home, xdg = self._isolated_env(tmp)
            with env_patch:
                with mock.patch.object(
                        rooms_relay, "list_rooms",
                        side_effect=[fixture1, empty_fixture,
                                     rooms_relay.RelayError("boom")]
                        ) as list_rooms, \
                        mock.patch.object(
                            launcher, "_watch_sleep",
                            side_effect=fake_sleep):
                    code, out, err = self._run(
                        ["rooms", "--json", "--watch", "1.5",
                         "--limit", "1", "--room-service",
                         "https://127.0.0.1:8443", "--room-service-ca",
                         "/tmp/ca.pem", "--config", cfg])
                self.assertEqual(code, 1, err)
                expected_out = (
                    json.dumps(expected1, sort_keys=True,
                               separators=(",", ":")) + "\n"
                    + '{"count":0,"max_rooms":2,"rooms":[]}\n')
                self.assertEqual(out, expected_out)
                self.assertEqual(out.count("\n"), 2)
                self.assertNotIn("---", out)
                self.assertNotIn("no rooms", out)
                self.assertNotIn("SECRET", out)
                self.assertNotIn("token", out)
                lines = out.splitlines()
                self.assertEqual(json.loads(lines[0]), expected1)
                self.assertEqual(json.loads(lines[1]), {
                    "rooms": [], "count": 0, "max_rooms": 2})
                self.assertEqual(
                    err, "error: cannot list rooms: boom\n")
                self.assertNotIn("Traceback", out + err)
                self.assertEqual(sleeps, [1.5, 1.5])
                expected_call = mock.call(
                    "https://127.0.0.1:8443", limit=1,
                    ca_file="/tmp/ca.pem")
                self.assertEqual(list_rooms.call_args_list,
                                 [expected_call, expected_call,
                                  expected_call])
                self.assertEqual(os.listdir(cfg_dir),
                                 ["last_error.txt"])
                last_error = os.path.join(cfg_dir, "last_error.txt")
                self.assertLessEqual(os.path.getsize(last_error), 4096)
                with open(last_error, "r", encoding="utf-8") as handle:
                    recorded = handle.read()
                self.assertIn("boom", recorded)
                self.assertEqual(os.listdir(home), [])
                self.assertEqual(os.listdir(xdg), [])

                service = self._start_service(
                    max_rooms=1, code_factory=lambda: "AAAAAA")
                base = service.base_url
                room = rooms_relay.create_room(
                    base, game_port=7801, ttl=30.0)
                self.assertEqual(room["code"], "AAAAAA")
                token = room["token"]
                cfg2 = os.path.join(tmp, "loop", "launcher.json")
                cfg2_dir = os.path.dirname(cfg2)
                out2 = _RecordingStream()
                err2 = io.StringIO()
                interrupt_calls = []

                def interrupt_sleep(seconds):
                    interrupt_calls.append(seconds)
                    if len(interrupt_calls) > 1:
                        raise AssertionError("watch loop did not stop")
                    raise KeyboardInterrupt

                real_list_rooms = rooms_relay.list_rooms
                fetch_calls = []

                def bounded_list_rooms(*args, **kwargs):
                    fetch_calls.append((args, kwargs))
                    if len(fetch_calls) > 5:
                        raise AssertionError("watch loop did not stop")
                    return real_list_rooms(*args, **kwargs)

                with mock.patch.object(
                        launcher, "_watch_sleep",
                        side_effect=interrupt_sleep), \
                        mock.patch.object(
                            rooms_relay, "list_rooms",
                            side_effect=bounded_list_rooms):
                    with contextlib.redirect_stdout(out2), \
                            contextlib.redirect_stderr(err2):
                        code2 = launcher.main(
                            ["rooms", "--json", "--watch", "2",
                             "--config", cfg2, "--room-service", base])
                self.assertEqual(code2, 130)
                self.assertEqual(err2.getvalue(), "error: interrupted\n")
                self.assertNotIn(
                    "Traceback", out2.getvalue() + err2.getvalue())
                self.assertEqual(interrupt_calls, [2.0])
                self.assertEqual(len(fetch_calls), 1)
                self.assertEqual(out2.flush_count, 1)
                self.assertEqual(out2.getvalue().count("\n"), 1)
                self.assertNotIn("---", out2.getvalue())
                self.assertNotIn("no rooms", out2.getvalue())
                watch_data = json.loads(out2.getvalue())
                self.assertEqual(set(watch_data),
                                 {"rooms", "count", "max_rooms"})
                self.assertEqual(watch_data["count"], 1)
                self.assertEqual(watch_data["max_rooms"], 1)
                self.assertEqual(len(watch_data["rooms"]), 1)
                watch_room = watch_data["rooms"][0]
                self.assertEqual(set(watch_room), {
                    "code", "ttl", "expires_in", "players", "reserved",
                    "occupancy", "max_joiners", "queue", "state", "relay",
                    "game"})
                self.assertEqual(watch_room["code"], "AAAAAA")
                self.assertEqual(watch_room["state"], "open")
                self.assertEqual(watch_room["occupancy"], 0)
                self.assertEqual(watch_room["max_joiners"], 16)
                self.assertEqual(watch_room["ttl"], 30.0)
                self.assertEqual(watch_room["players"], 0)
                self.assertEqual(watch_room["reserved"], 0)
                self.assertEqual(watch_room["queue"], 0)
                self.assertGreaterEqual(watch_room["expires_in"], 0)
                self.assertLessEqual(watch_room["expires_in"], 30.0)
                self.assertEqual(set(watch_room["relay"]),
                                 {"host", "port"})
                self.assertEqual(set(watch_room["game"]),
                                 {"host", "port"})
                self.assertEqual(watch_room["relay"]["host"], "127.0.0.1")
                self.assertEqual(watch_room["game"]["host"], "127.0.0.1")
                self.assertEqual(watch_room["game"]["port"], 7801)
                cfg_oneshot = os.path.join(
                    tmp, "oneshot", "launcher.json")
                one_code, one_out, one_err = self._run(
                    ["rooms", "--json", "--config", cfg_oneshot,
                     "--room-service", base])
                self.assertEqual(one_code, 0, one_err)
                self.assertEqual(one_err, "")
                self.assertEqual(one_out.count("\n"), 1)
                one_data = json.loads(one_out)
                self.assertEqual(set(one_data), set(watch_data))
                self.assertEqual(one_data["count"], watch_data["count"])
                self.assertEqual(one_data["max_rooms"],
                                 watch_data["max_rooms"])
                self.assertEqual(len(one_data["rooms"]),
                                 len(watch_data["rooms"]))
                one_room = one_data["rooms"][0]
                self.assertEqual(set(one_room), set(watch_room))
                for key in ("code", "ttl", "players", "reserved",
                            "occupancy", "max_joiners", "queue", "state",
                            "relay", "game"):
                    self.assertEqual(watch_room[key], one_room[key], key)
                self.assertNotIn(token, out2.getvalue())
                self.assertNotIn(token, err2.getvalue())
                self.assertEqual(os.listdir(cfg2_dir),
                                 ["last_error.txt"])
                last_error2 = os.path.join(cfg2_dir, "last_error.txt")
                self.assertLessEqual(os.path.getsize(last_error2), 4096)
                with open(last_error2, "r", encoding="utf-8") as handle:
                    recorded2 = handle.read()
                self.assertIn("interrupted", recorded2)
                self.assertEqual(os.listdir(home), [])
                self.assertEqual(os.listdir(xdg), [])

    def test_rooms_watch_interval_validation_help_and_no_http(self):
        error_text = "watch interval must be between 0.1 and 3600 seconds"
        self.assertEqual(launcher.WATCH_INTERVAL_ERROR, error_text)
        for value, expected in ((0.1, 0.1), (0.5, 0.5), (2, 2.0),
                                (3600, 3600.0), (3600.0, 3600.0)):
            result = launcher.validate_watch_interval(value)
            self.assertIsInstance(result, float)
            self.assertEqual(result, expected)
        for value in (True, False, None, "2", b"2", object(),
                      float("nan"), float("inf"), float("-inf"),
                      0, -1, 0.09, 3600.0001, 10 ** 400):
            with self.assertRaises(launcher.LauncherError) as caught:
                launcher.validate_watch_interval(value)
            self.assertEqual(str(caught.exception), error_text)

        parser = launcher.build_parser()
        rooms_args = parser.parse_args(
            ["rooms", "--json", "--watch", "0.1"])
        self.assertIs(rooms_args.json, True)
        self.assertEqual(rooms_args.watch, 0.1)
        queue_args = parser.parse_args(
            ["queue", "--room", "ABC234", "--join", "--json"])
        self.assertIs(queue_args.json, True)
        self.assertFalse(hasattr(queue_args, "watch"))
        with contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as caught:
                parser.parse_args(
                    ["queue", "--room", "ABC234", "--join",
                     "--watch", "2"])
        self.assertEqual(caught.exception.code, 2)

        with tempfile.TemporaryDirectory() as tmp:
            cfg = os.path.join(tmp, "fresh", "launcher.json")
            cfg_dir = os.path.dirname(cfg)
            env_patch, home, xdg = self._isolated_env(tmp)
            with env_patch:
                with mock.patch.object(
                        rooms_relay, "list_rooms",
                        side_effect=AssertionError("no HTTP")
                        ) as list_rooms, \
                        mock.patch.object(
                            rooms_relay, "join_queue",
                            side_effect=AssertionError("no HTTP")
                            ) as join_queue:
                    for value in ("0", "-1", "0.05", "3600.1", "nan",
                                  "inf", "-inf", "1e999", "abc", "",
                                  "  ", "true", "0x10", "２"):
                        code, out, err = self._run(
                            ["rooms", "--watch", value, "--config", cfg])
                        self.assertEqual(code, 2, value)
                        self.assertEqual(out, "", value)
                        self.assertIn("error:", err, value)
                        self.assertNotIn("Traceback", out + err, value)
                        if value != "-inf":
                            self.assertIn(error_text, err, value)
                    code, out, err = self._run(
                        ["rooms", "--watch", "--config", cfg])
                    self.assertEqual(code, 2)
                    self.assertEqual(out, "")
                    self.assertIn("error:", err)
                    self.assertNotIn("Traceback", out + err)
                    for argv in (
                            ["queue", "--room", "ABC234", "--join",
                             "--watch", "2", "--config", cfg],
                            ["host", "--json"]):
                        code, out, err = self._run(argv)
                        self.assertEqual(code, 2, argv)
                        self.assertEqual(out, "", argv)
                        self.assertIn("error:", err, argv)
                        self.assertNotIn("Traceback", out + err, argv)
                    list_rooms.assert_not_called()
                    join_queue.assert_not_called()
                    self.assertFalse(os.path.exists(cfg_dir))
                    self.assertEqual(os.listdir(home), [])
                    self.assertEqual(os.listdir(xdg), [])

        rooms_help = subprocess.run(
            [sys.executable, os.path.join(TOOLS, "launcher.py"),
             "rooms", "--help"],
            capture_output=True, text=True, timeout=30)
        self.assertEqual(rooms_help.returncode, 0, rooms_help.stderr)
        for word in ("--json", "--watch", "0.1", "3600"):
            self.assertIn(word, rooms_help.stdout)
        queue_help = subprocess.run(
            [sys.executable, os.path.join(TOOLS, "launcher.py"),
             "queue", "--help"],
            capture_output=True, text=True, timeout=30)
        self.assertEqual(queue_help.returncode, 0, queue_help.stderr)
        self.assertIn("--json", queue_help.stdout)
        self.assertNotIn("--watch", queue_help.stdout)
        launcher_help = subprocess.run(
            [sys.executable, os.path.join(TOOLS, "launcher.py"), "--help"],
            capture_output=True, text=True, timeout=30)
        self.assertEqual(launcher_help.returncode, 0, launcher_help.stderr)
        for name in ("rooms", "queue"):
            self.assertIn(name, launcher_help.stdout)


class LauncherRoomTlsTest(unittest.TestCase):
    def _start_service(self, **kwargs):
        kwargs.setdefault("http_bind", "127.0.0.1")
        kwargs.setdefault("http_port", 0)
        kwargs.setdefault("udp_bind", "127.0.0.1")
        kwargs.setdefault("udp_port", 0)
        service = rooms_relay.RoomService(**kwargs)
        service.start()
        self.addCleanup(service.stop)
        return service

    def _run(self, argv):
        out = io.StringIO()
        err = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            result = launcher.main(argv)
        return result, out.getvalue(), err.getvalue()

    def _isolated_env(self, tmp):
        home = os.path.join(tmp, "home")
        xdg = os.path.join(tmp, "xdg")
        os.makedirs(home, exist_ok=True)
        os.makedirs(xdg, exist_ok=True)
        return mock.patch.dict(os.environ, {
            "HOME": home, "XDG_CONFIG_HOME": xdg}), home, xdg

    def _fake_prepare(self, config_path):
        def fake_prepare(game_dir, cfg, **kwargs):
            merged = dict(launcher.DEFAULT_CONFIG)
            merged.update(cfg or {})
            merged["game_dir"] = game_dir
            return {
                "config": merged,
                "paths": launcher.install_paths(game_dir),
                "settings_ini": os.path.join(
                    os.path.dirname(config_path), "gameusersettings.ini"),
            }

        return fake_prepare

    def _fake_service_factory(self):
        class FakeService:
            def __init__(self, **kwargs):
                self.pid = 424242
                self.identity = {"platform": "posix", "started": "x",
                                 "command": "mock"}
                self.process = None

            def stop(self, timeout=5.0):
                pass

        return lambda **kwargs: FakeService(**kwargs)

    def _fake_game(self):
        class FakeGame:
            def __init__(self, cmd):
                self.cmd = cmd
                self.pid = 434343
                self.returncode = None

            def poll(self):
                return self.returncode

            def wait(self, timeout=None):
                self.returncode = 0
                return 0

            def terminate(self):
                self.returncode = -15

            def kill(self):
                self.returncode = -9

        return lambda cmd: FakeGame(cmd)

    def test_launcher_https_rooms_queue_cli_ca_config_and_precedence(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = tmp.name
        cert_dir = os.path.join(root, "cert")
        os.makedirs(cert_dir)
        cert, key = _generate_self_signed_cert(cert_dir)
        with open(key, "r", encoding="utf-8") as handle:
            key_text = handle.read()
        key_body = [line for line in key_text.splitlines()
                    if line and not line.startswith("-----")][0]
        service = self._start_service(
            tls_cert=cert, tls_key=key,
            max_rooms=3, max_joiners=2, max_queue=2,
            code_factory=lambda: "ABC234")
        base = service.base_url
        created = rooms_relay.create_room(
            base, game_port=7801, ttl=30.0, ca_file=cert)
        self.assertEqual(created["code"], "ABC234")
        token = created["token"]
        missing = os.path.join(root, "missing-ca.pem")
        room_re = re.compile(
            r"^1\. ABC234  0/2  open  players 0  reserved 0  queue 0  "
            r"expires \d+\.\ds  relay 127\.0\.0\.1:\d+  game "
            r"127\.0\.0\.1:7801$")
        env_patch, home, xdg = self._isolated_env(root)
        with env_patch:
            cfg_dir = os.path.join(root, "cfg1")
            os.makedirs(cfg_dir)
            cfg = os.path.join(cfg_dir, "launcher.json")
            code, out, err = self._run(
                ["rooms", "--config", cfg, "--room-service", base,
                 "--room-service-ca", cert])
            self.assertEqual(code, 0, err)
            lines = out.splitlines()
            self.assertEqual(len(lines), 1, out)
            self.assertRegex(lines[0], room_re)
            self.assertNotIn(token, out)
            self.assertNotIn(token, err)
            self.assertNotIn(key_body, out + err)
            self.assertFalse(os.path.exists(cfg))
            self.assertEqual(os.listdir(cfg_dir), [])
            self.assertEqual(os.listdir(home), [])
            self.assertEqual(os.listdir(xdg), [])

            with open(cfg, "w", encoding="utf-8") as handle:
                json.dump({"room_service_url": base + "/",
                           "room_service_ca": cert}, handle)
            code, out, err = self._run(["rooms", "--config", cfg])
            self.assertEqual(code, 0, err)
            self.assertEqual(len(out.splitlines()), 1, out)
            self.assertRegex(out.splitlines()[0], room_re)
            self.assertNotIn(token, out + err)

            with open(cfg, "w", encoding="utf-8") as handle:
                json.dump({"room_service_url": "http://127.0.0.1:1",
                           "room_service_ca": missing}, handle)
            code, out, err = self._run(
                ["rooms", "--config", cfg, "--room-service", base,
                 "--room-service-ca", cert])
            self.assertEqual(code, 0, err)
            self.assertRegex(out.splitlines()[0], room_re)

            with open(cfg, "w", encoding="utf-8") as handle:
                json.dump({"room_service_url": base,
                           "room_service_ca": missing}, handle)
            code, out, err = self._run(
                ["rooms", "--config", cfg, "--room-service-ca", cert])
            self.assertEqual(code, 0, err)
            self.assertRegex(out.splitlines()[0], room_re)

            with open(cfg, "w", encoding="utf-8") as handle:
                json.dump({"room_service_url": base,
                           "room_service_ca": cert}, handle)
            code, out, err = self._run(
                ["rooms", "--config", cfg, "--room-service-ca", cert])
            self.assertEqual(code, 0, err)
            self.assertRegex(out.splitlines()[0], room_re)

            with open(cfg, "w", encoding="utf-8") as handle:
                json.dump({"room_service_url": base,
                           "room_service_ca": missing}, handle)
            code, out, err = self._run(["rooms", "--config", cfg])
            self.assertEqual(code, 1, (out, err))
            self.assertEqual(out, "")
            self.assertEqual(
                err, "error: cannot list rooms: CA file is not readable\n")

            cfg_q_dir = os.path.join(root, "cfgq")
            os.makedirs(cfg_q_dir)
            cfg_q = os.path.join(cfg_q_dir, "launcher.json")
            code, out, err = self._run(
                ["queue", "--room", "ABC234", "--join", "--player", "alice",
                 "--room-service", base, "--room-service-ca", cert,
                 "--config", cfg_q])
            self.assertEqual(code, 0, err)
            lines = out.splitlines()
            self.assertEqual(len(lines), 6, out)
            self.assertRegex(lines[0], r"^ticket: [0-9a-f]{32}$")
            self.assertEqual(lines[1], "room: ABC234")
            self.assertEqual(lines[2], "state: admitted")
            self.assertEqual(lines[3], "position: -")
            self.assertEqual(lines[4], "queue: 0")
            self.assertEqual(lines[5], "occupancy: 1/2")
            self.assertNotIn(token, out + err)
            ticket = lines[0].split(": ", 1)[1]
            code, out, err = self._run(
                ["queue", "--room", "ABC234", "--status", ticket,
                 "--room-service", base, "--room-service-ca", cert,
                 "--config", cfg_q])
            self.assertEqual(code, 0, err)
            self.assertEqual(out.splitlines()[2], "state: admitted")
            self.assertEqual(out.splitlines()[5], "occupancy: 1/2")
            code, out, err = self._run(
                ["queue", "--room", "ABC234", "--leave", ticket,
                 "--room-service", base, "--room-service-ca", cert,
                 "--config", cfg_q])
            self.assertEqual(code, 0, err)
            lines = out.splitlines()
            self.assertEqual(len(lines), 5, out)
            self.assertEqual(lines[0], "left: admitted")
            self.assertEqual(lines[1], "ticket: " + ticket)
            self.assertEqual(lines[2], "room: ABC234")
            self.assertEqual(lines[3], "queue: 0")
            self.assertEqual(lines[4], "occupancy: 0/2")
            self.assertFalse(os.path.exists(cfg_q))
            self.assertEqual(os.listdir(cfg_q_dir), [])

            cfg_cq_dir = os.path.join(root, "cfg-cq")
            os.makedirs(cfg_cq_dir)
            cfg_cq = os.path.join(cfg_cq_dir, "launcher.json")
            with open(cfg_cq, "w", encoding="utf-8") as handle:
                json.dump({"room_service_url": base,
                           "room_service_ca": cert}, handle)
            code, out, err = self._run(
                ["queue", "--room", "ABC234", "--join", "--player", "bob",
                 "--config", cfg_cq])
            self.assertEqual(code, 0, err)
            ticket2 = out.splitlines()[0].split(": ", 1)[1]
            code, out, err = self._run(
                ["queue", "--room", "ABC234", "--leave", ticket2,
                 "--config", cfg_cq])
            self.assertEqual(code, 0, err)
            self.assertEqual(out.splitlines()[0], "left: admitted")

            plain = self._start_service()
            http_base = plain.base_url
            cfg_http_dir = os.path.join(root, "cfg-http")
            os.makedirs(cfg_http_dir)
            cfg_http = os.path.join(cfg_http_dir, "launcher.json")
            code, out, err = self._run(
                ["rooms", "--config", cfg_http, "--room-service", http_base,
                 "--room-service-ca", missing])
            self.assertEqual(code, 0, err)
            self.assertEqual(out, "no rooms listed\n")
            self.assertEqual(os.listdir(cfg_http_dir), [])
            code, out, err = self._run(
                ["rooms", "--config", cfg_http, "--room-service", http_base,
                 "--room-service-ca", ""])
            self.assertEqual(code, 1, (out, err))
            self.assertEqual(out, "")
            self.assertEqual(
                err, "error: room service CA file must be a non-empty "
                     "string\n")
            self.assertNotIn("Traceback", out + err)

            fresh_dir = os.path.join(root, "fresh")
            os.makedirs(fresh_dir)
            fresh_cfg = os.path.join(fresh_dir, "launcher.json")
            code, out, err = self._run(
                ["rooms", "--config", fresh_cfg, "--room-service", base,
                 "--room-service-ca", cert])
            self.assertEqual(code, 0, err)
            self.assertRegex(out.splitlines()[0], room_re)
            self.assertEqual(os.listdir(fresh_dir), [])
            self.assertNotIn("room_service_ca", launcher.DEFAULT_CONFIG)
            self.assertEqual(os.listdir(home), [])
            self.assertEqual(os.listdir(xdg), [])

    def test_launcher_https_host_join_ca_plumbing_and_missing_ca_errors(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = tmp.name
        cert_dir = os.path.join(root, "cert")
        os.makedirs(cert_dir)
        cert, key = _generate_self_signed_cert(cert_dir)
        service = self._start_service(
            tls_cert=cert, tls_key=key, max_joiners=4)
        base = service.base_url
        created = rooms_relay.create_room(base, ca_file=cert)
        code = created["code"]
        plain = self._start_service()
        http_base = plain.base_url
        missing = os.path.join(root, "missing-ca.pem")
        env_patch, home, xdg = self._isolated_env(root)
        game_dir = os.path.join(root, "game")
        config_path = os.path.join(root, "cfg", "launcher.json")

        def bad_prepare(*args, **kwargs):
            raise AssertionError("prepare must not be called")

        def bad_popen(*args, **kwargs):
            raise AssertionError("game must not be spawned")

        def bad_service(*args, **kwargs):
            raise AssertionError("service must not be started")

        def bad_wait():
            raise AssertionError("wait must not be called")

        def bad_room_factory(*args, **kwargs):
            raise AssertionError("room factory must not be called")

        calls = []

        class FakeRoom:
            def __init__(self, **kwargs):
                calls.append(kwargs)
                self.service_url = kwargs["service_url"]
                self.code = "ABC234"
                self.relay_host = "10.0.0.9"
                self.relay_port = 7788
                self.match_id = "mt1"
                self.match_port = 7900

            def start(self):
                pass

            def start_bridge(self):
                pass

            def stop(self):
                pass

        join_calls = []

        def fake_run_join(config_path_arg, game_dir_arg, cfg_arg, target,
                          **kwargs):
            join_calls.append(target)
            return 0

        with env_patch:
            with contextlib.redirect_stdout(io.StringIO()):
                result = launcher.run_host(
                    config_path, game_dir, {},
                    room_service=base, room_service_ca=cert,
                    prepare_fn=self._fake_prepare(config_path),
                    service_factory=self._fake_service_factory(),
                    popen=self._fake_game(),
                    room_factory=lambda **kw: FakeRoom(**kw))
            self.assertEqual(result, 0)
            self.assertEqual(calls[-1]["service_url"], base)
            self.assertEqual(calls[-1]["ca_file"], cert)

            calls.clear()
            with contextlib.redirect_stdout(io.StringIO()):
                result = launcher.run_host(
                    config_path, None, {}, no_game=True,
                    room_service=base, room_service_ca=cert,
                    prepare_fn=bad_prepare,
                    service_factory=self._fake_service_factory(),
                    popen=bad_popen, wait_fn=lambda: None,
                    room_factory=lambda **kw: FakeRoom(**kw))
            self.assertEqual(result, 0)
            self.assertEqual(calls[-1]["service_url"], base)
            self.assertEqual(calls[-1]["ca_file"], cert)

            calls.clear()
            with contextlib.redirect_stdout(io.StringIO()):
                result = launcher.run_host(
                    config_path, None, {}, no_game=True,
                    room_service="http://127.0.0.1:8098",
                    room_service_ca=None, prepare_fn=bad_prepare,
                    service_factory=self._fake_service_factory(),
                    popen=bad_popen, wait_fn=lambda: None,
                    room_factory=lambda **kw: FakeRoom(**kw))
            self.assertEqual(result, 0)
            self.assertEqual(calls[-1]["service_url"],
                             "http://127.0.0.1:8098")
            self.assertNotIn("ca_file", calls[-1])

            calls.clear()
            with contextlib.redirect_stdout(io.StringIO()):
                result = launcher.run_host(
                    config_path, game_dir, {},
                    room_service="http://127.0.0.1:8098",
                    room_service_ca=None,
                    prepare_fn=self._fake_prepare(config_path),
                    service_factory=self._fake_service_factory(),
                    popen=self._fake_game(),
                    room_factory=lambda **kw: FakeRoom(**kw))
            self.assertEqual(result, 0)
            self.assertNotIn("ca_file", calls[-1])

            room_baseline = len(service.rooms)
            seen_rooms = []

            def wait_fn():
                seen_rooms.append(len(service.rooms))

            with contextlib.redirect_stdout(io.StringIO()):
                result = launcher.run_host(
                    config_path, None, {}, no_game=True,
                    room_service=base, room_service_ca=cert,
                    room_factory=rooms_relay.HostMatch,
                    prepare_fn=bad_prepare,
                    service_factory=self._fake_service_factory(),
                    popen=bad_popen, wait_fn=wait_fn)
            self.assertEqual(result, 0)
            self.assertEqual(seen_rooms, [room_baseline + 1])
            self.assertEqual(len(service.rooms), room_baseline)

            with self.assertRaises(launcher.LauncherError) as caught:
                launcher.resolve_room_target(base, code)
            self.assertIn("cannot resolve room", str(caught.exception))
            self.assertIn("TLS certificate verification failed",
                          str(caught.exception))

            with self.assertRaises(launcher.LauncherError) as caught:
                launcher.run_host(
                    config_path, None, {}, no_game=True,
                    room_service=base, room_service_ca=None,
                    room_factory=rooms_relay.HostMatch,
                    prepare_fn=bad_prepare, service_factory=bad_service,
                    popen=bad_popen, wait_fn=bad_wait)
            self.assertIn("cannot create match", str(caught.exception))
            self.assertIn("TLS certificate verification failed",
                          str(caught.exception))

            with self.assertRaises(launcher.LauncherError) as caught:
                launcher.resolve_room_target(base, code, ca_file=missing)
            self.assertIn("CA file is not readable", str(caught.exception))
            with self.assertRaises(launcher.LauncherError) as caught:
                launcher.run_host(
                    config_path, None, {}, no_game=True,
                    room_service=base, room_service_ca=missing,
                    room_factory=rooms_relay.HostMatch,
                    prepare_fn=bad_prepare, service_factory=bad_service,
                    popen=bad_popen, wait_fn=bad_wait)
            self.assertIn("cannot create match", str(caught.exception))
            self.assertIn("CA file is not readable", str(caught.exception))

            calls.clear()
            with contextlib.redirect_stdout(io.StringIO()):
                result = launcher.run_host(
                    config_path, None, {}, no_game=True,
                    room_service=http_base, room_service_ca=missing,
                    prepare_fn=bad_prepare,
                    service_factory=self._fake_service_factory(),
                    popen=bad_popen, wait_fn=lambda: None,
                    room_factory=lambda **kw: FakeRoom(**kw))
            self.assertEqual(result, 0)
            self.assertEqual(calls[-1]["ca_file"], missing)

            for ca_value in ("", missing):
                calls.clear()
                with contextlib.redirect_stdout(io.StringIO()):
                    result = launcher.run_host(
                        config_path, None, {}, no_game=True,
                        room_service=None, room_service_ca=ca_value,
                        prepare_fn=bad_prepare,
                        service_factory=self._fake_service_factory(),
                        popen=bad_popen, wait_fn=lambda: None,
                        room_factory=bad_room_factory)
                self.assertEqual(result, 0)
                self.assertEqual(calls, [])

            for ca_value in ("", missing):
                join_calls.clear()
                with mock.patch.object(launcher, "run_join",
                                       fake_run_join), \
                        mock.patch.object(
                            launcher, "_resolve_game_dir_for_command",
                            return_value=game_dir), \
                        mock.patch.object(
                            launcher, "resolve_room_target",
                            side_effect=AssertionError(
                                "resolve_room_target must not be called")):
                    code_out, out, err = self._run(
                        ["join", "--host", "127.0.0.1",
                         "--room-service-ca", ca_value,
                         "--config", config_path])
                self.assertEqual(code_out, 0, err)
                self.assertEqual(len(join_calls), 1)
                self.assertEqual(join_calls[0]["host"], "127.0.0.1")
                self.assertEqual(join_calls[0]["port"], 7777)

            cfg_http = os.path.join(root, "cfg-room-http", "launcher.json")
            os.makedirs(os.path.dirname(cfg_http), exist_ok=True)
            with open(cfg_http, "w", encoding="utf-8") as handle:
                json.dump({"room_service_url": http_base}, handle)
            code_out, out, err = self._run(
                ["host", "--no-game", "--config", cfg_http,
                 "--room-service-ca", ""])
            self.assertEqual(code_out, 1, (out, err))
            self.assertEqual(
                err, "error: room service CA file must be a non-empty "
                     "string\n")
            self.assertNotIn("Traceback", out + err)

            calls.clear()
            with contextlib.redirect_stdout(io.StringIO()):
                result = launcher.run_host(
                    config_path, None,
                    {"room_service_url": http_base},
                    no_game=True, room_service=None,
                    room_service_ca=missing, prepare_fn=bad_prepare,
                    service_factory=self._fake_service_factory(),
                    popen=bad_popen, wait_fn=lambda: None,
                    room_factory=lambda **kw: FakeRoom(**kw))
            self.assertEqual(result, 0)
            self.assertEqual(calls[-1]["ca_file"], missing)

            with self.assertRaises(launcher.LauncherError) as caught:
                launcher.run_host(
                    config_path, None, {"room_service_url": base},
                    no_game=True, room_service=None,
                    room_service_ca=missing,
                    room_factory=rooms_relay.HostMatch,
                    prepare_fn=bad_prepare, service_factory=bad_service,
                    popen=bad_popen, wait_fn=bad_wait)
            self.assertEqual(str(caught.exception),
                             "cannot create match: CA file is not readable")

            target = launcher.resolve_room_target(base, code, ca_file=cert)
            relay = created["relay"]
            self.assertEqual(target["host"], relay["host"])
            self.assertEqual(target["port"], relay["port"])
            join_calls.clear()
            with mock.patch.object(launcher, "run_join", fake_run_join), \
                    mock.patch.object(
                        launcher, "_resolve_game_dir_for_command",
                        return_value=game_dir):
                code_out, out, err = self._run(
                    ["join", "--room", code, "--room-service", base,
                     "--room-service-ca", cert, "--config", config_path])
            self.assertEqual(code_out, 0, err)
            self.assertEqual(join_calls[-1]["host"], relay["host"])
            self.assertEqual(join_calls[-1]["port"], relay["port"])

            cfg_join = os.path.join(root, "cfg-join", "launcher.json")
            os.makedirs(os.path.dirname(cfg_join), exist_ok=True)
            with open(cfg_join, "w", encoding="utf-8") as handle:
                json.dump({"room_service_url": base,
                           "room_service_ca": cert}, handle)
            join_calls.clear()
            with mock.patch.object(launcher, "run_join", fake_run_join), \
                    mock.patch.object(
                        launcher, "_resolve_game_dir_for_command",
                        return_value=game_dir):
                code_out, out, err = self._run(
                    ["join", "--room", code, "--config", cfg_join])
            self.assertEqual(code_out, 0, err)
            self.assertEqual(join_calls[-1]["host"], relay["host"])
            self.assertEqual(join_calls[-1]["port"], relay["port"])
            self.assertEqual(os.listdir(home), [])
            self.assertEqual(os.listdir(xdg), [])

    def test_launcher_https_errors_help_ca_validation_and_no_key_logs(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = tmp.name
        cert_dir = os.path.join(root, "cert")
        os.makedirs(cert_dir)
        cert, key = _generate_self_signed_cert(cert_dir)
        with open(key, "r", encoding="utf-8") as handle:
            key_text = handle.read()
        key_body = [line for line in key_text.splitlines()
                    if line and not line.startswith("-----")][0]
        other_dir = os.path.join(root, "other")
        os.makedirs(other_dir)
        cert2, key2 = _generate_self_signed_cert(other_dir)
        malformed = os.path.join(root, "malformed.pem")
        with open(malformed, "wb") as handle:
            handle.write(b"not a cert\n")
        missing = os.path.join(root, "missing.pem")
        tls_service = self._start_service(tls_cert=cert, tls_key=key)
        base_https = tls_service.base_url
        plain = self._start_service()
        base_http = plain.base_url
        env_patch, home, xdg = self._isolated_env(root)
        for subcommand in ("host", "join", "rooms", "queue"):
            result = subprocess.run(
                [sys.executable, os.path.join(TOOLS, "launcher.py"),
                 subcommand, "--help"],
                capture_output=True, text=True, timeout=30)
            self.assertEqual(result.returncode, 0,
                             (subcommand, result.stderr))
            self.assertIn("--room-service-ca", result.stdout)
        top = subprocess.run(
            [sys.executable, os.path.join(TOOLS, "launcher.py"),
             "--help"],
            capture_output=True, text=True, timeout=30)
        self.assertEqual(top.returncode, 0, top.stderr)
        for word in ("detect", "prepare", "host", "join", "servers",
                     "stop", "--gui"):
            self.assertIn(word, top.stdout)
        with env_patch:
            with mock.patch.object(
                    rooms_relay, "list_rooms",
                    side_effect=AssertionError("unexpected HTTP")):
                for index, (bad, expected) in enumerate((
                        ("", "error: room service CA file must be a "
                             "non-empty string\n"),
                        ("   ", "error: room service CA file must be a "
                                "non-empty string\n"),
                        ("ca\npath", "error: room service CA file must "
                                     "not contain control characters\n"))):
                    cfg_dir = os.path.join(root, "cfg-bad-%d" % index)
                    os.makedirs(cfg_dir, exist_ok=True)
                    cfg = os.path.join(cfg_dir, "launcher.json")
                    code, out, err = self._run(
                        ["rooms", "--config", cfg, "--room-service",
                         "http://127.0.0.1:1", "--room-service-ca", bad])
                    self.assertEqual(code, 1, (bad, err))
                    self.assertEqual(out, "")
                    self.assertEqual(err, expected)
                    self.assertNotIn("Traceback", out + err)

            for index, (bad, expected) in enumerate((
                    (7, "room service CA file must be a non-empty string"),
                    ("", "room service CA file must be a non-empty string"),
                    ("   ", "room service CA file must be a non-empty string"),
                    ("ca\npath",
                     "room service CA file must not contain control "
                     "characters"))):
                cfg_dir = os.path.join(root, "cfg-schema-%d" % index)
                os.makedirs(cfg_dir, exist_ok=True)
                cfg = os.path.join(cfg_dir, "launcher.json")
                with open(cfg, "w", encoding="utf-8") as handle:
                    json.dump({"room_service_url": "http://127.0.0.1:1",
                               "room_service_ca": bad}, handle)
                code, out, err = self._run(["rooms", "--config", cfg])
                self.assertEqual(code, 1, (bad, out, err))
                self.assertEqual(out, "")
                self.assertIn("error:", err)
                self.assertIn(expected, err)
                self.assertNotIn("Traceback", out + err)
                self.assertEqual(sorted(os.listdir(cfg_dir)),
                                 ["last_error.txt", "launcher.json"])

            bad_only_dir = os.path.join(root, "cfg-bad-only")
            os.makedirs(bad_only_dir, exist_ok=True)
            cfg_bad_only = os.path.join(bad_only_dir, "launcher.json")
            with open(cfg_bad_only, "w", encoding="utf-8") as handle:
                json.dump({"room_service_ca": 7}, handle)
            for index, argv in enumerate((
                    ["join", "--host", "127.0.0.1", "--config",
                     cfg_bad_only],
                    ["host", "--no-game", "--config", cfg_bad_only])):
                code, out, err = self._run(argv)
                self.assertEqual(code, 1, (argv, out, err))
                self.assertEqual(out, "")
                self.assertIn("error:", err)
                self.assertIn("room service CA file must be a non-empty "
                              "string", err)
                self.assertNotIn("Traceback", out + err)
            self.assertEqual(sorted(os.listdir(bad_only_dir)),
                             ["last_error.txt", "launcher.json"])

            valid_dir = os.path.join(root, "cfg-valid")
            os.makedirs(valid_dir, exist_ok=True)
            cfg_valid = os.path.join(valid_dir, "launcher.json")
            with open(cfg_valid, "w", encoding="utf-8") as handle:
                json.dump({"room_service_url": "http://127.0.0.1:1",
                           "room_service_ca": cert}, handle)
            loaded = launcher.load_config(cfg_valid)
            self.assertEqual(loaded["room_service_ca"], cert)
            self.assertEqual(loaded["room_service_url"],
                             "http://127.0.0.1:1")
            self.assertNotIn("room_service_ca", launcher.DEFAULT_CONFIG)
            self.assertNotIn(
                "room_service_ca",
                launcher.load_config(os.path.join(root, "absent",
                                                   "launcher.json")))

            def fresh_cfg(label):
                cfg_dir = os.path.join(root, "fail-" + label)
                os.makedirs(cfg_dir, exist_ok=True)
                return os.path.join(cfg_dir, "launcher.json"), cfg_dir

            def assert_failed(label, argv, cfg_dir, expected,
                              allow_config=False, any_of=None):
                code, out, err = self._run(argv)
                self.assertEqual(code, 1, (label, argv, out, err))
                self.assertEqual(out, "", (label, out))
                for needle in expected:
                    self.assertIn(needle, err, (label, err))
                if any_of is not None:
                    self.assertTrue(
                        any(needle in err for needle in any_of),
                        (label, err))
                self.assertNotIn("Traceback", out + err, label)
                self.assertNotIn("PRIVATE KEY", out + err, label)
                self.assertNotIn(key_body, out + err, label)
                expected_names = ["last_error.txt"]
                if allow_config:
                    expected_names.append("launcher.json")
                self.assertEqual(sorted(os.listdir(cfg_dir)),
                                 expected_names, label)
                last_error = os.path.join(cfg_dir, "last_error.txt")
                self.assertLessEqual(os.path.getsize(last_error), 4096,
                                     label)
                with open(last_error, "r", encoding="utf-8",
                          errors="replace") as handle:
                    recorded = handle.read()
                self.assertNotIn("PRIVATE KEY", recorded, label)
                self.assertNotIn(key_body, recorded, label)
                self.assertEqual(os.listdir(home), [], label)
                self.assertEqual(os.listdir(xdg), [], label)

            cfg, cfg_dir = fresh_cfg("rooms-noca")
            assert_failed(
                "rooms-noca",
                ["rooms", "--config", cfg, "--room-service", base_https],
                cfg_dir,
                ["error: cannot list rooms: ",
                 "TLS certificate verification failed"])
            cfg, cfg_dir = fresh_cfg("rooms-missing")
            assert_failed(
                "rooms-missing",
                ["rooms", "--config", cfg, "--room-service", base_https,
                 "--room-service-ca", missing],
                cfg_dir,
                ["error: cannot list rooms: ", "CA file is not readable"])
            cfg, cfg_dir = fresh_cfg("rooms-malformed")
            assert_failed(
                "rooms-malformed",
                ["rooms", "--config", cfg, "--room-service", base_https,
                 "--room-service-ca", malformed],
                cfg_dir,
                ["error: cannot list rooms: ",
                 "CA file is not a valid certificate bundle"])
            cfg, cfg_dir = fresh_cfg("rooms-wrongca")
            assert_failed(
                "rooms-wrongca",
                ["rooms", "--config", cfg, "--room-service", base_https,
                 "--room-service-ca", cert2],
                cfg_dir,
                ["error: cannot list rooms: ",
                 "TLS certificate verification failed"])
            cfg, cfg_dir = fresh_cfg("queue-noca")
            assert_failed(
                "queue-noca",
                ["queue", "--room", "ABC234", "--join", "--config", cfg,
                 "--room-service", base_https],
                cfg_dir,
                ["error: cannot join queue: ",
                 "TLS certificate verification failed"])
            cfg, cfg_dir = fresh_cfg("queue-missing")
            assert_failed(
                "queue-missing",
                ["queue", "--room", "ABC234", "--join", "--config", cfg,
                 "--room-service", base_https, "--room-service-ca",
                 missing],
                cfg_dir,
                ["error: cannot join queue: ", "CA file is not readable"])
            https_plain = "https://127.0.0.1:%d" % plain.http_port
            cfg, cfg_dir = fresh_cfg("https-plain")
            assert_failed(
                "https-plain",
                ["rooms", "--config", cfg, "--room-service", https_plain,
                 "--room-service-ca", cert],
                cfg_dir,
                ["error: cannot list rooms: "],
                any_of=["TLS handshake failed",
                        "room service unreachable at"])

            host_cfg_dir = os.path.join(root, "fail-host-cfg")
            os.makedirs(host_cfg_dir, exist_ok=True)
            host_cfg = os.path.join(host_cfg_dir, "launcher.json")
            with open(host_cfg, "w", encoding="utf-8") as handle:
                json.dump({"room_service_url": base_https}, handle)
            assert_failed(
                "host-noca",
                ["host", "--no-game", "--config", host_cfg],
                host_cfg_dir,
                ["error: cannot create match: ",
                 "TLS certificate verification failed"],
                allow_config=True)
            cfg, cfg_dir = fresh_cfg("join-noca")
            assert_failed(
                "join-noca",
                ["join", "--room", "ABC234", "--room-service", base_https,
                 "--config", cfg],
                cfg_dir,
                ["error: cannot resolve room ABC234: ",
                 "TLS certificate verification failed"])
            cfg, cfg_dir = fresh_cfg("join-missing")
            assert_failed(
                "join-missing",
                ["join", "--room", "ABC234", "--room-service", base_https,
                 "--room-service-ca", missing, "--config", cfg],
                cfg_dir,
                ["error: cannot resolve room ABC234: ",
                 "CA file is not readable"])

            ok_dir = os.path.join(root, "ok")
            os.makedirs(ok_dir, exist_ok=True)
            ok_cfg = os.path.join(ok_dir, "launcher.json")
            code, out, err = self._run(
                ["rooms", "--config", ok_cfg, "--room-service", base_https,
                 "--room-service-ca", cert])
            self.assertEqual(code, 0, err)
            self.assertEqual(out, "no rooms listed\n")
            self.assertEqual(os.listdir(ok_dir), [])
            self.assertEqual(os.listdir(home), [])
            self.assertEqual(os.listdir(xdg), [])


if __name__ == "__main__":
    unittest.main()
