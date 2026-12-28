#!/usr/bin/env python3
"""In-place, same-length URL patcher for UE4 v3 (uncompressed) pak files.

Layout (verified against hns-WindowsNoEditor.pak by pakdump.py):
  footer 44B at EOF-44: [magic u32 0x5A6F12E1][version u32][index_offset u64][index_size u64][sha1 20B]
  index: [FString mount][u32 count] then per entry:
    [FString path][u64 offset][u64 size][u64 csize][u16 method][u16 flags][sha1 20B][5 zero bytes]
  on-disk per-file header (53B at entry.offset): [u64 offset][u64 size][u64 csize][u16 method][u16 flags][sha1 20B][5 zeros]
  data at offset+53. Compression none (v3), no encryption.

Patches every occurrence of OLD with NEW (MUST be equal byte length), then refreshes:
  - affected entries' sha1 in BOTH the index and the on-disk header,
  - the footer index sha1.
Fully reversible: run again with the arguments swapped.
"""
import hashlib
import struct
import os
import sys

MAGIC = 0x5A6F12E1
FOOTER_LEN = 44
ENTRY_TAIL = 53  # bytes after the path string in the index; also the on-disk header size
HASH_AT = 28  # offset of sha1 within the 53-byte on-disk header / entry tail


class PakError(Exception):
    """An invalid pak or invalid patch arguments."""


def read_fstring(buf, pos):
    (n,) = struct.unpack_from("<i", buf, pos)
    pos += 4
    if n == 0:
        return "", pos
    if n < 0:
        raw = buf[pos:pos - 2 * n]
        pos += -2 * n
        return raw.decode("utf-16le").rstrip("\x00"), pos
    raw = buf[pos:pos + n]
    pos += n
    return raw.decode("latin-1").rstrip("\x00"), pos


def write_fstring_len_only(path):
    b = path.encode("latin-1")
    return struct.pack("<i", len(b)) + b


def _coerce_url(value, name):
    if isinstance(value, bytes):
        return value
    if isinstance(value, str):
        return value.encode("utf-8")
    raise PakError("%s must be str or bytes" % name)


def _validate_url_args(old, new):
    if old is None and new is None:
        return None, None
    if (old is None) != (new is None):
        raise PakError("old and new must both be provided or both be None")
    old_b = _coerce_url(old, "old")
    new_b = _coerce_url(new, "new")
    if not old_b or not new_b:
        raise PakError("old and new URLs must be non-empty")
    if len(old_b) != len(new_b):
        raise PakError("length mismatch: old=%d new=%d — same-length only"
                       % (len(old_b), len(new_b)))
    return old_b, new_b


def count_occurrences(path, needle):
    """Count non-overlapping occurrences of needle in path without loading it whole."""
    if isinstance(needle, str):
        needle = needle.encode("utf-8")
    if not isinstance(needle, bytes) or not needle:
        raise PakError("needle must be non-empty bytes or str")
    if not os.path.isfile(path):
        raise PakError("pak not found: %s" % path)
    width = len(needle)
    count = 0
    total_read = 0
    overlap = b""
    consumed = 0
    with open(path, "rb") as handle:
        while True:
            chunk = handle.read(1024 * 1024)
            if not chunk:
                break
            buf = overlap + chunk
            buf_start = total_read - len(overlap)
            total_read += len(chunk)
            pos = max(0, consumed - buf_start)
            while True:
                index = buf.find(needle, pos)
                if index < 0:
                    break
                count += 1
                consumed = buf_start + index + width
                pos = index + width
            overlap = buf[-(width - 1):] if width > 1 else b""
    return count


def patch_pak(path, old=None, new=None, *, repair_hashes=True):
    """Patch URLs and refresh hashes in a UE4 v3 pak.

    old=None and new=None is the explicit no-URL self-heal mode: it only
    verifies and repairs entry/footer hashes and never searches for a URL.
    Supplying only one of old/new, an empty URL, or unequal URL lengths raises
    PakError before the file is opened. The file is written only when
    something actually changes.
    """
    old_b, new_b = _validate_url_args(old, new)
    if not os.path.isfile(path):
        raise PakError("pak not found: %s" % path)
    with open(path, "rb") as handle:
        data = bytearray(handle.read())
    eof = len(data)
    if eof < FOOTER_LEN:
        raise PakError("truncated pak: %d bytes is shorter than the %d-byte footer"
                       % (eof, FOOTER_LEN))
    footer = data[eof - FOOTER_LEN:eof]
    try:
        magic, ver, idx_off, idx_size = struct.unpack_from("<IIQQ", footer, 0)
    except struct.error as exc:
        raise PakError("truncated pak footer: %s" % exc) from exc
    if magic != MAGIC:
        raise PakError("bad magic 0x%08x" % magic)
    index_end = eof - FOOTER_LEN
    if idx_off > index_end or idx_size > index_end - idx_off:
        raise PakError("truncated pak: index at %d size %d exceeds data %d"
                       % (idx_off, idx_size, index_end))
    index = data[idx_off:idx_off + idx_size]
    try:
        pos = 0
        mount, pos = read_fstring(index, pos)
        (count,) = struct.unpack_from("<I", index, pos)
        pos += 4
        entries = []
        for _ in range(count):
            entry_path, p2 = read_fstring(index, pos)
            tail_at = p2
            off, size, csize, method, flags = struct.unpack_from("<QQQHH", index, tail_at)
            hash_at = tail_at + HASH_AT
            entries.append({"path": entry_path, "off": off, "size": size,
                            "hash_at": hash_at, "tail_at": tail_at})
            pos = tail_at + ENTRY_TAIL
    except (struct.error, IndexError, UnicodeDecodeError) as exc:
        raise PakError("truncated or malformed pak index: %s" % exc) from exc
    if pos != len(index):
        raise PakError("index parse drift: pos=%d len=%d" % (pos, len(index)))
    for entry in entries:
        if (entry["off"] + ENTRY_TAIL + entry["size"] > index_end
                or entry["off"] + HASH_AT + 20 > index_end):
            raise PakError("truncated pak: entry %s exceeds data section"
                           % entry["path"])

    hits = []
    if old_b is not None:
        start = 0
        while True:
            index_hit = data.find(old_b, start)
            if index_hit < 0:
                break
            hits.append(index_hit)
            start = index_hit + len(old_b)
        for index_hit in hits:
            data[index_hit:index_hit + len(old_b)] = new_b
        if hits:
            already_present = False
            missing = False
        else:
            already_present = data.find(new_b) >= 0
            missing = not already_present
    else:
        already_present = False
        missing = False

    touched = []
    if repair_hashes:
        for entry in entries:
            payload_lo = entry["off"] + ENTRY_TAIL
            payload_hi = payload_lo + entry["size"]
            digest = hashlib.sha1(bytes(data[payload_lo:payload_hi])).digest()
            idx_hash = bytes(index[entry["hash_at"]:entry["hash_at"] + 20])
            disk_hash = bytes(data[entry["off"] + HASH_AT:entry["off"] + HASH_AT + 20])
            if idx_hash != digest or disk_hash != digest:
                struct.pack_into("<20s", index, entry["hash_at"], digest)
                struct.pack_into("<20s", data, entry["off"] + HASH_AT, digest)
                touched.append(entry["path"])

    footer_repaired = False
    if repair_hashes:
        footer_digest = hashlib.sha1(bytes(index)).digest()
        if bytes(footer[FOOTER_LEN - 20:]) != footer_digest:
            struct.pack_into("<20s", footer, FOOTER_LEN - 20, footer_digest)
            footer_repaired = True

    url_changed = old_b is not None and bool(hits) and old_b != new_b
    changed = bool(url_changed or touched or footer_repaired)
    if changed:
        data[idx_off:idx_off + idx_size] = index
        data[eof - FOOTER_LEN:] = footer
        with open(path, "r+b") as handle:
            handle.seek(0)
            handle.write(data)
            handle.flush()
    return {
        "occurrences": len(hits),
        "hits": hits,
        "touched": touched,
        "already_present": already_present,
        "missing": missing,
        "changed": changed,
        "footer_repaired": footer_repaired,
        "version": ver,
        "index_offset": idx_off,
        "index_size": idx_size,
        "entries": len(entries),
        "mount": mount,
    }


def main(argv=None):
    argv = sys.argv[1:] if argv is None else list(argv)
    if len(argv) == 1 and argv[0] in ("-h", "--help"):
        print(__doc__)
        return 0
    if len(argv) == 3:
        pak = argv[0]
        old_text, new_text = argv[1], argv[2]
        old_b, new_b = old_text.encode(), new_text.encode()
        if len(old_b) != len(new_b):
            print("LENGTH MISMATCH old=%d new=%d — same-length only"
                  % (len(old_b), len(new_b)))
            return 1
        url_mode = True
        old_arg, new_arg = old_b, new_b
    elif len(argv) == 1:
        pak = argv[0]
        url_mode = False
        old_arg = new_arg = None
    else:
        print(__doc__)
        return 2

    if not os.path.isfile(pak):
        print("error: pak not found: %s" % pak, file=sys.stderr)
        return 1
    try:
        info = patch_pak(pak, old_arg, new_arg)
    except PakError as exc:
        print(str(exc))
        return 1

    print("version=%s index@%s size=%s"
          % (info["version"], info["index_offset"], info["index_size"]))
    print("entries=%s mount=%r" % (info["entries"], info["mount"]))
    if url_mode:
        if info["occurrences"] == 0:
            print("OLD string not found in content (already patched?) "
                  "— running hash self-heal only")
    else:
        print("no URL args — hash self-heal mode")
    print("occurrences=%s at %s" % (info["occurrences"], info["hits"]))
    for entry_path in info["touched"]:
        print("  refreshed hash: %s" % entry_path)
    print("hash mismatches fixed: %d" % len(info["touched"]))
    print("done: %d replacement(s), %d entry hash(es) refreshed, footer re-signed"
          % (info["occurrences"], len(info["touched"])))
    return 0


if __name__ == "__main__":
    sys.exit(main())
