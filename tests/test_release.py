#!/usr/bin/env python3
"""Offline checks for the Windows release workflow and frozen bundle layout.

The workflow is not parsed with a YAML library: these checks read the file as
text to pin triggers, permissions, job gating, pinned toolchain, bundle
closure, smoke-test steps and packaging commands without third-party modules.
"""

import ast
import importlib.util
import os
import re
import shutil
import sys
import sysconfig
import tempfile
import unittest

TESTS_DIR = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(TESTS_DIR)
TOOLS = os.path.join(ROOT, "tools")
WORKFLOW = os.path.join(ROOT, ".github", "workflows", "release.yml")
IS_DEV_TREE = os.path.isdir(os.path.join(ROOT, "scripts"))
if TOOLS not in sys.path:
    sys.path.insert(0, TOOLS)

import launcher  # noqa: E402

EXPECTED_HIDDEN_IMPORTS = (
    "mock_appserver", "accounts", "haxe_ser", "hxinflate", "mod_packs",
    "stream_engine", "audience", "rooms_relay", "registry_server",
    "patch_client", "fix_pe_checksum", "pak_patch_url",
)
TOOL_MODULES = (
    "accounts", "haxe_ser", "hxinflate", "mod_packs", "stream_engine",
    "audience", "rooms_relay", "registry_server", "patch_client",
    "fix_pe_checksum", "pak_patch_url",
)
EXPECTED_ADD_DATA = (
    "mock_appserver.py;.",
    "tools/accounts.py;tools",
    "tools/haxe_ser.py;tools",
    "tools/hxinflate.py;tools",
    "tools/mod_packs.py;tools",
    "tools/stream_engine.py;tools",
    "tools/audience.py;tools",
    "tools/rooms_relay.py;tools",
    "tools/registry_server.py;tools",
    "tools/patch_client.py;tools",
    "tools/fix_pe_checksum.py;tools",
    "tools/pak_patch_url.py;tools",
)
CRITICAL_STDLIB = {
    "html", "http.server", "http.client", "secrets", "copy", "hmac",
    "zlib", "urllib.parse", "urllib.request", "urllib.error",
}
PLATFORM_OPTIONAL_STDLIB = {"winreg", "tkinter", "tkinter.scrolledtext"}


def read_workflow():
    if not os.path.isfile(WORKFLOW):
        raise AssertionError("release workflow file missing: %s" % WORKFLOW)
    with open(WORKFLOW, "r", encoding="utf-8", errors="replace") as handle:
        return handle.read()


def section(text, key):
    lines = text.splitlines()
    collected = None
    for line in lines:
        if collected is None:
            if line == key + ":":
                collected = []
            continue
        if line and not line.startswith((" ", "\t", "#")):
            break
        collected.append(line)
    return None if collected is None else "\n".join(collected)


def job_blocks(text):
    jobs = section(text, "jobs")
    if jobs is None:
        return {}
    blocks = {}
    current = None
    for line in jobs.splitlines():
        match = re.match(r"^  ([A-Za-z0-9_-]+):\s*$", line)
        if match:
            current = match.group(1)
            blocks[current] = []
            continue
        if current is not None:
            blocks[current].append(line)
    return {name: "\n".join(lines) for name, lines in blocks.items()}


def step_block(text, title):
    lines = text.splitlines()
    target = "- name: %s" % title
    for index, line in enumerate(lines):
        if line.strip() == target:
            indent = len(line) - len(line.lstrip())
            collected = []
            for following in lines[index + 1:]:
                if following.strip():
                    current_indent = len(following) - len(following.lstrip())
                    if current_indent <= indent:
                        break
                collected.append(following)
            return "\n".join(collected)
    return None


@unittest.skipIf(IS_DEV_TREE, "release workflow is published in the public tree")
class ReleaseWorkflowTest(unittest.TestCase):
    def test_workflow_triggers_and_minimal_permissions(self):
        text = read_workflow()
        self.assertRegex(text, r"(?m)^name:\s*release\s*$")
        on_block = section(text, "on")
        self.assertIsNotNone(on_block)
        self.assertRegex(on_block, r"(?m)^  push:\s*$")
        self.assertRegex(
            on_block, r"(?m)^    tags:\s*\[\s*[\"']v\*[\"']\s*\]\s*$")
        self.assertRegex(on_block, r"(?m)^  workflow_dispatch:\s*$")
        self.assertNotIn("pull_request", text)
        self.assertNotIn("\t", text)
        permissions = section(text, "permissions")
        self.assertIsNotNone(permissions)
        entries = [line.strip() for line in permissions.splitlines()
                   if line.strip()]
        self.assertEqual(entries, ["contents: read"])
        self.assertEqual(text.count("contents: write"), 1)
        self.assertIn("contents: write", job_blocks(text).get("release", ""))

    def test_workflow_jobs_gate_tests_build_windows_and_release_only_on_tags(self):
        text = read_workflow()
        jobs = job_blocks(text)
        self.assertEqual(set(jobs),
                         {"offline-checks", "build-windows", "release"})
        offline = jobs["offline-checks"]
        self.assertIn("runs-on: ubuntu-24.04", offline)
        self.assertIn("timeout-minutes: 10", offline)
        self.assertRegex(
            offline, r'python-version:\s*\[\s*"3\.9"\s*,\s*"3\.12"\s*\]')
        self.assertIn("actions/checkout@v4", offline)
        self.assertIn("actions/setup-python@v5", offline)
        self.assertIn("python3 -m compileall -q mock_appserver.py tools",
                      offline)
        self.assertIn("python3 tests/run_all.py", offline)

        build = jobs["build-windows"]
        self.assertIn("needs: offline-checks", build)
        self.assertIn("runs-on: windows-latest", build)
        self.assertIn("timeout-minutes: 30", build)
        self.assertRegex(build, r'python-version:\s*"3\.12"')
        self.assertIn("actions/checkout@v4", build)
        self.assertIn("actions/setup-python@v5", build)

        release = jobs["release"]
        self.assertIn("needs: build-windows", release)
        self.assertIn("timeout-minutes: 10", release)
        self.assertIn("runs-on: ubuntu-24.04", release)
        self.assertIn("actions/download-artifact@v4", release)
        self.assertRegex(
            release,
            r"(?m)^\s{4}if:\s*github\.event_name == 'push' && "
            r"startsWith\(github\.ref, 'refs/tags/v'\)\s*$")
        self.assertRegex(
            release,
            r"(?m)^\s{4}permissions:\s*\n\s{6}contents: write\s*$")
        if_match = re.search(r"(?m)^\s*if:\s*(.+)$", release)
        self.assertIsNotNone(if_match)
        self.assertIn("github.event_name == 'push'", if_match.group(1))
        self.assertNotIn("workflow_dispatch", if_match.group(1))

    def test_build_uses_pinned_pyinstaller_onedir_console_and_exact_add_data(self):
        text = read_workflow()
        build = job_blocks(text).get("build-windows", "")
        pins = re.findall(r"pyinstaller==(\d+\.\d+\.\d+)", build)
        self.assertEqual(pins, ["6.11.1"])
        self.assertIn("--onedir", build)
        self.assertIn("--console", build)
        self.assertRegex(build, r'"--name",\s*"RestreamedLauncher"')
        self.assertIn('"tools/launcher.py"', build)
        for forbidden in ("--onefile", "--windowed", "--noconsole"):
            self.assertNotIn(forbidden, build)
        self.assertIn("$buildArgs = @(", build)
        self.assertNotRegex(build, r"\$args\s*=")
        self.assertNotRegex(build, r"(?i)pyinstaller\s+@args\b")
        self.assertIn("python -m PyInstaller @buildArgs", build)
        self.assertIn('"--specpath", "."', build)
        self.assertNotIn("--specpath build", build)
        self.assertIn('"--paths", "."', build)
        self.assertIn('"--paths", "tools"', build)
        hidden = re.findall(r'"--hidden-import",\s*"([^"]+)"', build)
        self.assertEqual(len(hidden), 12, hidden)
        self.assertEqual(set(hidden), set(EXPECTED_HIDDEN_IMPORTS))
        add_data = re.findall(r'"--add-data",\s*"([^"]+)"', build)
        self.assertEqual(len(add_data), 12, add_data)
        self.assertEqual(set(add_data), set(EXPECTED_ADD_DATA))
        for entry in add_data:
            source, dest = entry.split(";")
            self.assertIn(dest, (".", "tools"))
            self.assertTrue(os.path.isfile(os.path.join(ROOT, source)),
                            source)

    def test_required_resources_match_launcher_sibling_and_mock_imports(self):
        text = read_workflow()
        build = job_blocks(text).get("build-windows", "")
        hidden = set(re.findall(r'"--hidden-import",\s*"([^"]+)"', build))
        add_data = re.findall(r'"--add-data",\s*"([^"]+)"', build)
        launcher_path = os.path.join(TOOLS, "launcher.py")
        with open(launcher_path, "r", encoding="utf-8") as handle:
            launcher_source = handle.read()
        tree = ast.parse(launcher_source, launcher_path)
        siblings = set()
        for node in ast.walk(tree):
            if (isinstance(node, ast.Call)
                    and isinstance(node.func, ast.Name)
                    and node.func.id == "_sibling"
                    and node.args
                    and isinstance(node.args[0], ast.Constant)
                    and isinstance(node.args[0].value, str)):
                siblings.add(node.args[0].value)

        bundled = [os.path.join(ROOT, "mock_appserver.py"), launcher_path]
        bundled.extend(os.path.join(TOOLS, name + ".py")
                       for name in TOOL_MODULES)
        local_names = set(TOOL_MODULES) | {"mock_appserver", "launcher"}
        imports = set()
        local_imports = set()
        for path in bundled:
            with open(path, "r", encoding="utf-8") as handle:
                module_tree = ast.parse(handle.read(), path)
            for node in ast.walk(module_tree):
                names = []
                if isinstance(node, ast.Import):
                    names = [alias.name for alias in node.names]
                elif isinstance(node, ast.ImportFrom):
                    if node.level == 0 and node.module:
                        names = [node.module]
                for name in names:
                    imports.add(name)
                    top = name.split(".")[0]
                    if top in local_names:
                        local_imports.add(top)

        required_local = (siblings | local_imports) - {
            "mock_appserver", "launcher"}
        self.assertEqual(required_local, set(TOOL_MODULES))
        for name in sorted(required_local | {"mock_appserver"}):
            self.assertIn(name, hidden,
                          "missing --hidden-import %s" % name)
        self.assertIn('"--paths", "."', build)
        self.assertIn('"--paths", "tools"', build)

        stdlib_roots = []
        for key in ("stdlib", "platstdlib"):
            value = sysconfig.get_path(key)
            if value:
                stdlib_roots.append(os.path.realpath(value))
        accepted = set()
        unresolved = []
        third_party = []
        for name in sorted(imports):
            top = name.split(".")[0]
            if top in local_names:
                continue
            if (name in PLATFORM_OPTIONAL_STDLIB
                    or top in PLATFORM_OPTIONAL_STDLIB):
                accepted.add(name)
                continue
            try:
                spec = importlib.util.find_spec(name)
            except (ImportError, AttributeError, ValueError):
                spec = None
            if spec is None:
                if top in sys.builtin_module_names:
                    accepted.add(name)
                else:
                    unresolved.append(name)
                continue
            if spec.origin in ("built-in", "frozen"):
                accepted.add(name)
                continue
            if not spec.origin or spec.origin == "namespace":
                unresolved.append(name)
                continue
            origin = os.path.realpath(spec.origin)
            lowered = origin.replace("\\", "/").lower()
            if "site-packages" in lowered or "dist-packages" in lowered:
                third_party.append((name, origin))
                continue
            if any(origin == root or origin.startswith(root + os.sep)
                   for root in stdlib_roots):
                accepted.add(name)
                continue
            third_party.append((name, origin))
        self.assertEqual(third_party, [],
                         "third-party imports in bundled scripts")
        self.assertEqual(unresolved, [],
                         "unresolved imports in bundled scripts")
        for name in sorted(CRITICAL_STDLIB):
            self.assertIn(name, imports,
                          "critical stdlib import %s not in closure" % name)

        destinations = {}
        for entry in add_data:
            source, dest = entry.split(";")
            destinations[source] = dest
        self.assertEqual(destinations.get("mock_appserver.py"), ".")
        for name in TOOL_MODULES:
            self.assertEqual(destinations.get("tools/%s.py" % name), "tools")
        self.assertNotIn("overlay", " ".join(add_data))
        self.assertNotIn("tools/overlay", build)

    def test_workflow_smoke_tests_frozen_exe_without_game(self):
        text = read_workflow()
        smoke = step_block(text, "Smoke test frozen launcher")
        self.assertIsNotNone(smoke, "smoke test step missing")
        self.assertIn(r"dist\RestreamedLauncher\RestreamedLauncher.exe", smoke)
        self.assertIn("--help", smoke)
        for word in ("detect", "prepare", "host", "join", "servers", "stop",
                     "--gui"):
            self.assertIn(word, smoke)
        self.assertIn('"host", "--no-game"', smoke)
        self.assertIn("--config", smoke)
        self.assertIn("--service-port", smoke)
        self.assertIn("http://127.0.0.1:$port/", smoke)
        self.assertIn("StatusCode -eq 200", smoke)
        self.assertRegex(smoke, r"for\s*\(\$i\s*=\s*0;.*\b60\b")
        self.assertIn("session.json", smoke)
        self.assertIn("stop --config", smoke)
        self.assertIn("services host: no game process", smoke)
        self.assertIn("mock service: http://127.0.0.1:$port", smoke)
        self.assertIn(r"logs\mock_appserver.log", smoke)
        self.assertIn("TcpClient", smoke)
        self.assertIn("mock port still open after stop", smoke)
        self.assertNotIn("--game-dir", smoke)
        self.assertNotIn("Streamline.exe", smoke)

    def test_workflow_packages_checksum_uploads_artifact_and_releases_on_tags(self):
        text = read_workflow()
        jobs = job_blocks(text)
        build = jobs.get("build-windows", "")
        package = step_block(text, "Package and checksum")
        self.assertIsNotNone(package, "package step missing")
        self.assertIn(
            r'Compress-Archive -Path "dist\RestreamedLauncher\*"', package)
        self.assertIn("RestreamedLauncher-windows-x64.zip", package)
        self.assertIn("Get-FileHash -Algorithm SHA256", package)
        self.assertIn(".Hash.ToLower()", package)
        self.assertIn('"$hash  RestreamedLauncher-windows-x64.zip"', package)
        self.assertIn(".sha256", package)
        self.assertIn("Set-Content", package)

        upload = step_block(text, "Upload artifact")
        self.assertIsNotNone(upload, "artifact upload step missing")
        self.assertIn("actions/upload-artifact@v4", upload)
        self.assertIn("name: windows-launcher", upload)
        self.assertIn("RestreamedLauncher-windows-x64.zip", upload)
        self.assertIn("RestreamedLauncher-windows-x64.zip.sha256", upload)
        self.assertNotRegex(upload, r"(?m)^\s+if:")
        self.assertNotRegex(build, r"(?m)^    if:")

        release = jobs.get("release", "")
        if_match = re.search(r"(?m)^\s*if:\s*(.+)$", release)
        self.assertIsNotNone(if_match)
        self.assertEqual(
            if_match.group(1).strip(),
            "github.event_name == 'push' && "
            "startsWith(github.ref, 'refs/tags/v')")
        self.assertIn("GH_TOKEN: ${{ secrets.GITHUB_TOKEN }}", release)
        self.assertIn("GH_REPO: ${{ github.repository }}", release)
        self.assertIn("TAG: ${{ github.ref_name }}", release)
        self.assertIn("gh release view", release)
        self.assertIn("gh release create", release)
        self.assertIn(
            'gh release upload "$TAG" --clobber '
            "RestreamedLauncher-windows-x64.zip "
            "RestreamedLauncher-windows-x64.zip.sha256", release)
        self.assertIn("--clobber", release)
        self.assertNotIn("actions/checkout", release)
        self.assertNotIn("workflow_dispatch", if_match.group(1))

    def test_add_data_destinations_match_launcher_resource_layout(self):
        text = read_workflow()
        build = job_blocks(text).get("build-windows", "")
        add_data = re.findall(r'"--add-data",\s*"([^"]+)"', build)
        self.assertEqual(len(add_data), 12, add_data)
        sentinel = object()
        old_frozen = getattr(sys, "frozen", sentinel)
        old_meipass = getattr(sys, "_MEIPASS", sentinel)
        try:
            with tempfile.TemporaryDirectory() as tmp:
                bundle = os.path.join(tmp, "bundle")
                os.makedirs(bundle)
                for entry in add_data:
                    source, dest = entry.split(";")
                    target_dir = (bundle if dest == "."
                                  else os.path.join(bundle, dest))
                    os.makedirs(target_dir, exist_ok=True)
                    shutil.copy2(
                        os.path.join(ROOT, source),
                        os.path.join(target_dir, os.path.basename(source)))
                sys.frozen = True
                sys._MEIPASS = bundle
                self.assertEqual(launcher.resource_root(),
                                 os.path.abspath(bundle))
                self.assertEqual(
                    launcher.mock_script_path(),
                    os.path.abspath(
                        os.path.join(bundle, "mock_appserver.py")))
                self.assertTrue(
                    os.path.isfile(launcher.mock_script_path()))
                self.assertEqual(
                    launcher.tools_dir(),
                    os.path.abspath(os.path.join(bundle, "tools")))
                for name in TOOL_MODULES:
                    path = os.path.join(launcher.tools_dir(), name + ".py")
                    self.assertTrue(os.path.isfile(path), name)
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


if __name__ == "__main__":
    unittest.main(verbosity=2)
