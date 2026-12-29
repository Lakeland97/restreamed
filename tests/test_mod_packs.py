#!/usr/bin/env python3
"""Offline tests for tools/mod_packs.py: schema, strict validation, hash, stock, CLI."""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

TESTS_DIR = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(TESTS_DIR)
TOOLS = os.path.join(ROOT, "tools")
if TOOLS not in sys.path:
    sys.path.insert(0, TOOLS)

import mod_packs  # noqa: E402
import stream_engine as se  # noqa: E402

GAME_BUILD = "5b548cd1b6b0c803b043db467df8c8a4c03b302a2edece97c07f782396c9a422"
MOD_A = "game_mod_floor_is_lava"
MOD_B = "game_mod_crabcore"
MOD_C = "game_mod_energy_drink"
MOD_D = "game_mod_make_it_rain"


def custom_document():
    return {
        "schema_version": 1,
        "game_build": GAME_BUILD,
        "id": "test-pack",
        "timing": {"poll_window_seconds": 12.5},
        "mods": [
            {"id": MOD_A, "duration": 30.0, "weight": 1.5, "group": 2},
            {"id": MOD_B, "duration": 7, "weight": 3, "group": 1},
            {"id": MOD_C, "duration": 12, "weight": 0.25, "group": 4},
        ],
    }


class ModPacksSchemaTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="mod_packs_test_")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self._count = 0

    def _write(self, value, name=None):
        self._count += 1
        path = os.path.join(self.tmp, name or ("pack%d.json" % self._count))
        if isinstance(value, bytes):
            with open(path, "wb") as handle:
                handle.write(value)
        elif isinstance(value, str):
            with open(path, "w", encoding="utf-8") as handle:
                handle.write(value)
        else:
            with open(path, "w", encoding="utf-8") as handle:
                json.dump(value, handle)
        return path

    def _assert_rejected(self, path_or_value, needle=None):
        if isinstance(path_or_value, str) and os.path.exists(path_or_value):
            target = path_or_value
        else:
            target = self._write(path_or_value)
        with self.assertRaises(mod_packs.PackError) as caught:
            mod_packs.load_pack(target)
        message = str(caught.exception)
        self.assertIn("invalid mod pack", message)
        if needle is not None:
            self.assertIn(needle, message)
        return message

    def test_stock_pack_matches_engine_constants_and_metadata(self):
        stock = mod_packs.load_pack(None)
        self.assertIs(stock, mod_packs.STOCK_PACK)
        self.assertFalse(stock.explicit)
        self.assertEqual(stock.id, "stock")
        self.assertEqual(stock.schema_version, 1)
        self.assertEqual(stock.game_build, GAME_BUILD)
        self.assertEqual(stock.order, tuple(se.GROUP_TAG))
        self.assertEqual(len(stock.order), 22)
        self.assertEqual(stock.poll_window_seconds, 25)
        for mod in stock.order:
            self.assertEqual(stock.duration(mod), se.CATALOGUE[mod][0])
            self.assertEqual(stock.weight(mod), se.CATALOGUE[mod][1])
            self.assertEqual(stock.group(mod), se.BINGO_GROUP[mod])
            self.assertEqual(stock.mods[mod], {
                "id": mod, "duration": se.CATALOGUE[mod][0],
                "weight": se.CATALOGUE[mod][1],
                "group": se.BINGO_GROUP[mod]})
        described = stock.describe()
        self.assertEqual(set(described),
                         {"id", "schema_version", "game_build", "hash"})
        self.assertRegex(described["hash"], r"^[0-9a-f]{64}$")
        self.assertEqual(described["hash"], stock.pack_hash)
        with open(os.path.join(TOOLS, "launcher.py"), encoding="utf-8") as handle:
            source = handle.read()
        match = re.search(r'^SHIPPED_EXE_SHA256 = "([0-9a-f]{64})"', source, re.M)
        self.assertIsNotNone(match)
        self.assertEqual(mod_packs.GAME_BUILD, match.group(1))

    def test_custom_pack_loads_and_normalizes_numbers(self):
        path = self._write(custom_document())
        pack = mod_packs.load_pack(path)
        self.assertTrue(pack.explicit)
        self.assertEqual(pack.id, "test-pack")
        self.assertEqual(pack.poll_window_seconds, 12.5)
        self.assertEqual(pack.order, (MOD_A, MOD_B, MOD_C))
        self.assertEqual(pack.mods[MOD_A]["duration"], 30)
        self.assertIsInstance(pack.mods[MOD_A]["duration"], int)
        self.assertEqual(pack.mods[MOD_A]["weight"], 1.5)
        self.assertEqual(pack.mods[MOD_A]["group"], 2)
        self.assertEqual(pack.duration(MOD_B), 7)
        self.assertEqual(pack.weight(MOD_C), 0.25)
        self.assertEqual(pack.group(MOD_C), 4)
        self.assertTrue(pack.has_mod(MOD_A))
        self.assertFalse(pack.has_mod("game_mod_shady_business"))
        self.assertRegex(pack.pack_hash, r"^[0-9a-f]{64}$")

        doc = custom_document()
        doc["timing"]["poll_window_seconds"] = 12.0
        doc["mods"][1]["group"] = 3
        pack2 = mod_packs.load_pack(self._write(doc))
        self.assertEqual(pack2.poll_window_seconds, 12)
        self.assertIsInstance(pack2.poll_window_seconds, int)
        self.assertEqual(pack2.mods[MOD_B]["group"], 3)

    def test_hash_is_canonical_and_sensitive_to_rules(self):
        doc = custom_document()
        compact = self._write(json.dumps(doc, separators=(",", ":")))
        pretty = self._write(json.dumps(doc, indent=4))
        reordered = self._write(json.dumps(
            {"mods": doc["mods"], "timing": doc["timing"], "id": doc["id"],
             "game_build": doc["game_build"], "schema_version": 1}))
        h = mod_packs.load_pack(compact).pack_hash
        self.assertEqual(mod_packs.load_pack(pretty).pack_hash, h)
        self.assertEqual(mod_packs.load_pack(reordered).pack_hash, h)

        variants = []
        changed_id = custom_document()
        changed_id["id"] = "other-pack"
        variants.append(changed_id)
        changed_window = custom_document()
        changed_window["timing"]["poll_window_seconds"] = 13
        variants.append(changed_window)
        changed_weight = custom_document()
        changed_weight["mods"][0]["weight"] = 1.75
        variants.append(changed_weight)
        changed_group = custom_document()
        changed_group["mods"][0]["group"] = 3
        variants.append(changed_group)
        reordered_mods = custom_document()
        reordered_mods["mods"] = list(reversed(reordered_mods["mods"]))
        variants.append(reordered_mods)
        fewer_mods = custom_document()
        fewer_mods["mods"] = fewer_mods["mods"][:2]
        variants.append(fewer_mods)
        hashes = {mod_packs.load_pack(self._write(v)).pack_hash for v in variants}
        self.assertEqual(len(hashes), len(variants))
        self.assertNotIn(h, hashes)

        stock = mod_packs.load_pack(None)
        exported = self._write(stock.to_json(), "stock.json")
        reparsed = mod_packs.load_pack(exported)
        self.assertTrue(reparsed.explicit)
        self.assertEqual(reparsed.pack_hash, stock.pack_hash)
        self.assertEqual(reparsed.document, stock.document)

    def test_rejects_malformed_json_duplicate_keys_and_non_finite_numbers(self):
        bad_texts = [
            "{",
            '{"schema_version": 1,}',
            "[]",
            '"text"',
            "null",
            '{"schema_version": 1, "schema_version": 1}',
        ]
        for text in bad_texts:
            self._assert_rejected(text)
        base = custom_document()
        nan_text = json.dumps(base).replace("12.5", "NaN")
        self._assert_rejected(nan_text)
        inf_text = json.dumps(base).replace("12.5", "Infinity")
        self._assert_rejected(inf_text)
        overflow_text = json.dumps(base).replace("12.5", "1e400")
        self._assert_rejected(overflow_text)
        for field in ("weight", "duration"):
            huge = custom_document()
            huge["mods"][0][field] = 10 ** 400
            self._assert_rejected(json.dumps(huge), field)
        huge_window = custom_document()
        huge_window["timing"]["poll_window_seconds"] = 10 ** 400
        self._assert_rejected(json.dumps(huge_window), "poll_window_seconds")
        self._assert_rejected(b'{"id": "\xff\xfe"}')
        self._assert_rejected(self._write("not json"), "malformed JSON")
        deep = "[" * 2000 + "]" * 2000
        self._assert_rejected(deep)
        nested_object = '{"a":' * 2000 + "1" + "}" * 2000
        self._assert_rejected(nested_object)

        missing = os.path.join(self.tmp, "does-not-exist.json")
        self._assert_rejected(missing)
        directory = os.path.join(self.tmp, "adir")
        os.mkdir(directory)
        self._assert_rejected(directory, "regular file")
        fifo = os.path.join(self.tmp, "afifo")
        os.mkfifo(fifo)
        self._assert_rejected(fifo, "regular file")
        try:
            mod_packs.load_pack("")
        except mod_packs.PackError as exc:
            self.assertIn("invalid mod pack", str(exc))
        else:
            self.fail("empty path accepted")

    def test_rejects_id_with_trailing_newline(self):
        for bad_id in ("valid-id\n", "stock\n", "a\nb"):
            doc = custom_document()
            doc["id"] = bad_id
            self._assert_rejected(doc, "id")
        valid = custom_document()
        valid["id"] = "valid-id"
        self.assertEqual(mod_packs.load_pack(self._write(valid)).id, "valid-id")

    def test_rejects_schema_version_build_id_and_shape_errors(self):
        def mutated(field, value, remove=False):
            doc = custom_document()
            if remove:
                del doc[field]
            else:
                doc[field] = value
            return doc

        self._assert_rejected(mutated("schema_version", 2), "schema_version")
        self._assert_rejected(mutated("schema_version", True), "schema_version")
        self._assert_rejected(mutated("schema_version", "1"), "schema_version")
        self._assert_rejected(mutated("schema_version", None, remove=True),
                              "schema_version")
        self._assert_rejected(
            mutated("game_build", GAME_BUILD.upper()), "game_build")
        self._assert_rejected(mutated("game_build", "x"), "game_build")
        self._assert_rejected(mutated("game_build", None, remove=True),
                              "game_build")
        for bad_id in ("", "has space", "-leading", "a" * 65, 5, None):
            self._assert_rejected(mutated("id", bad_id), "id")
        self._assert_rejected(mutated("id", None, remove=True), "id")
        extra = custom_document()
        extra["groups"] = {}
        self._assert_rejected(extra, "unknown field")
        self._assert_rejected(mutated("timing", None, remove=True), "timing")
        self._assert_rejected(mutated("timing", []), "timing")
        for value, label in ((0, "poll_window_seconds"),
                             (-1, "poll_window_seconds"),
                             (3601, "poll_window_seconds"),
                             (True, "poll_window_seconds"),
                             ("25", "poll_window_seconds"),
                             (float("nan"), "poll_window_seconds")):
            doc = custom_document()
            doc["timing"]["poll_window_seconds"] = value
            if isinstance(value, float) and value != value:
                # Raw NaN is rejected by the JSON parser before field context.
                self._assert_rejected(json.dumps(doc))
            else:
                self._assert_rejected(doc, label)
        doc = custom_document()
        doc["timing"]["extra"] = 1
        self._assert_rejected(doc, "unknown field")
        doc = custom_document()
        doc["timing"] = {}
        self._assert_rejected(doc, "poll_window_seconds")

    def test_rejects_unknown_duplicate_and_out_of_range_mod_fields(self):
        def with_mods(mods):
            doc = custom_document()
            doc["mods"] = mods
            return doc

        self._assert_rejected(with_mods([]), "mods")
        self._assert_rejected(with_mods("nope"), "mods")
        self._assert_rejected(with_mods([
            {"id": "game_mod_nope", "duration": 5, "weight": 1, "group": 1}
        ]), "unknown mod id")
        dup = custom_document()
        dup["mods"].append(dict(dup["mods"][0]))
        self._assert_rejected(dup, "duplicate mod id")
        thirty = [{"id": m, "duration": se.CATALOGUE[m][0],
                   "weight": se.CATALOGUE[m][1],
                   "group": se.BINGO_GROUP[m]} for m in se.CATALOGUE]
        thirty.append(dict(thirty[0]))
        self._assert_rejected(with_mods(thirty), "1..29")
        extra = custom_document()
        extra["mods"][0]["extra"] = 1
        self._assert_rejected(extra, "unknown field")
        missing = custom_document()
        del missing["mods"][0]["weight"]
        self._assert_rejected(missing, "weight")
        for field, bad_values in (
                ("weight", (0, -1, 1001, True, "2")),
                ("duration", (0, -5, 3601, True, "30"))):
            for value in bad_values:
                doc = custom_document()
                doc["mods"][1][field] = value
                self._assert_rejected(doc, field)
        all_mods = [{"id": m, "duration": se.CATALOGUE[m][0],
                     "weight": se.CATALOGUE[m][1],
                     "group": se.BINGO_GROUP[m]} for m in se.CATALOGUE]
        full = custom_document()
        full["mods"] = all_mods
        pack = mod_packs.load_pack(self._write(full))
        self.assertEqual(len(pack.order), 29)

    def test_rejects_missing_or_bad_groups_and_size_limits(self):
        for bad_group in (0, 5, True, "1", None):
            doc = custom_document()
            if bad_group is None:
                doc["mods"][0]["group"] = None
            else:
                doc["mods"][0]["group"] = bad_group
            self._assert_rejected(doc, "group")
        missing = custom_document()
        del missing["mods"][0]["group"]
        self._assert_rejected(missing, "group")
        doc = custom_document()
        del doc["mods"][0]["id"]
        self._assert_rejected(doc, "id")

        big_path = os.path.join(self.tmp, "big.json")
        doc = custom_document()
        text = json.dumps(doc)
        padding = " " * (mod_packs.PACK_MAX_BYTES + 1 - len(text))
        with open(big_path, "w", encoding="utf-8") as handle:
            handle.write(text + padding)
        self.assertEqual(os.path.getsize(big_path),
                         mod_packs.PACK_MAX_BYTES + 1)
        self._assert_rejected(big_path, "65536")
        exact = os.path.join(self.tmp, "exact.json")
        padding = " " * (mod_packs.PACK_MAX_BYTES - len(text))
        with open(exact, "w", encoding="utf-8") as handle:
            handle.write(text + padding)
        self.assertEqual(os.path.getsize(exact), mod_packs.PACK_MAX_BYTES)
        pack = mod_packs.load_pack(exact)
        self.assertEqual(pack.id, "test-pack")

    def test_cli_validate_and_stock_roundtrip(self):
        good = self._write(custom_document(), "good.json")
        script = os.path.join(TOOLS, "mod_packs.py")
        result = subprocess.run(
            [sys.executable, script, "validate", good],
            capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)
        pack = mod_packs.load_pack(good)
        self.assertIn("valid: %s %s" % (pack.id, pack.pack_hash), result.stdout)

        bad = self._write("{not json", "bad.json")
        result = subprocess.run(
            [sys.executable, script, "validate", bad],
            capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 1)
        self.assertIn("error:", result.stderr)
        self.assertIn("invalid mod pack", result.stderr)
        self.assertNotIn("Traceback", result.stderr)

        result = subprocess.run(
            [sys.executable, script, "stock"],
            capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)
        document = json.loads(result.stdout)
        self.assertEqual(document["id"], "stock")
        stock_path = self._write(result.stdout, "exported-stock.json")
        exported = mod_packs.load_pack(stock_path)
        self.assertEqual(exported.pack_hash, mod_packs.STOCK_PACK.pack_hash)


if __name__ == "__main__":
    unittest.main()
