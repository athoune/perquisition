#!/usr/bin/env python3
"""Generate testdata/rpmdb.sqlite, the rpm fixture of the provenance collector.

Why this fixture exists at all, when `packages` already ships one: an ownership
lookup needs the packages' *file lists*, and the `packages` fixture carries only
the identity tags (name, version, release, epoch, arch, source rpm). A database
without file lists answers `InstalledFileNames()` with an empty slice and no
error, which is exactly the shape that would let a broken lookup pass for a
clean one.

The fixture is synthetic: two packages ("nginx" and "openssl") stored as two
header blobs in the `Packages` table, which is the only thing go-rpmdb reads
(`SELECT blob FROM Packages`). Nothing here is copied from a distribution, so
there is no third-party content to attribute.

    nginx    1.22.1-9.el9   /usr/sbin/nginx, /usr/share/nginx/html/index.html
    openssl  3.0.11-1.el9   /usr/bin/openssl

Two packages rather than one on purpose: the collector walks the packages and
the file lists in index order, so a fixture with a single package cannot catch
an off-by-one between a package and its own file list.

Run it once, from this directory:

    python3 gen_rpmdb.py

The header layout follows rpm's on-disk format, in the form go-rpmdb's
headerImport() accepts (see its entry_test.go: il, dl, then the index entries,
then the data store, with the region trailer at the end):

    il, dl            uint32 big-endian
    index entries     il * (tag, type, offset, count) big-endian
    data store        dl bytes, NUL-terminated strings, int32 big-endian,
                      the 16-byte region trailer last

Two properties of that parser constrain the order of the entries, and both fail
with "the calculated length is different from the data length" when violated:

  - a string entry's length is measured as the distance to the *next* entry's
    offset, so every string entry must be contiguous with the next one — no
    padding between them;
  - an int32 entry's offset must sit on a 4-byte boundary, so the padding goes
    immediately before it, and it is the string entry before it that absorbs
    the difference.

The entries are therefore written strings first (contiguous), then the padded
int32 pair, then the trailer. The epoch is the only int32 that `packages`'
fixture needed; the directory cross-reference (`dirindexes`) is what a file
list adds.
"""
import sqlite3
import struct
from pathlib import Path

STRING, INT32, BIN = 6, 4, 7
STRING_ARRAY = 8

HEADERIMMUTABLE = 63
NAME, VERSION, RELEASE, EPOCH, ARCH, SOURCERPM = 1000, 1001, 1002, 1003, 1022, 1044
DIRINDEXES, BASENAMES, DIRNAMES = 1116, 1117, 1118


def build_header(pkg: dict) -> bytes:
    data = bytearray()
    entries = []

    def put(blob: bytes) -> int:
        offset = len(data)
        data.extend(blob)
        return offset

    def add(tag: int, kind: int, offset: int, count: int) -> None:
        entries.append((tag, kind, offset, count))

    def add_string(tag: int, value: str) -> None:
        add(tag, STRING, put(value.encode() + b"\x00"), 1)

    def add_string_array(tag: int, values: list) -> None:
        # NUL-terminated, contiguous, no padding: see the module docstring.
        add(tag, STRING_ARRAY, put("".join(v + "\x00" for v in values).encode()), len(values))

    def add_int32(tag: int, values: list) -> None:
        while len(data) % 4:  # int32 alignment
            data.append(0)
        add(tag, INT32, put(struct.pack(">%di" % len(values), *values)), len(values))

    # The region entry points at the trailer, which is written last.
    add(HEADERIMMUTABLE, BIN, 0, 16)

    # Strings, contiguous and in index order.
    add_string(NAME, pkg["name"])
    add_string(VERSION, pkg["version"])
    add_string(RELEASE, pkg["release"])
    add_string(ARCH, pkg["arch"])
    add_string(SOURCERPM, pkg["source_rpm"])
    add_string_array(BASENAMES, pkg["basenames"])
    add_string_array(DIRNAMES, pkg["dirnames"])

    # Int32 entries last: they are the only ones that need alignment padding,
    # and a string entry before them absorbs it as part of its own length.
    add_int32(EPOCH, [pkg["epoch"]])
    add_int32(DIRINDEXES, pkg["dirindexes"])

    trailer_at = len(data)
    entries[0] = (HEADERIMMUTABLE, BIN, trailer_at, 16)

    # The trailer repeats the region entry and encodes the region index
    # length as a negated byte offset: -ril * 16.
    ril = len(entries)
    data.extend(struct.pack(">iiii", HEADERIMMUTABLE, BIN, -ril * 16, 16))

    il, dl = len(entries), len(data)
    out = bytearray(struct.pack(">II", il, dl))
    for entry in entries:
        out.extend(struct.pack(">iiii", *entry))
    out.extend(data)
    return bytes(out)


PACKAGES = [
    {
        "name": "nginx",
        "version": "1.22.1",
        "release": "9.el9",
        "epoch": 1,
        "arch": "x86_64",
        "source_rpm": "nginx-1.22.1-9.el9.src.rpm",
        "basenames": ["nginx", "index.html"],
        "dirnames": ["/usr/sbin/", "/usr/share/nginx/html/"],
        "dirindexes": [0, 1],
    },
    {
        "name": "openssl",
        "version": "3.0.11",
        "release": "1.el9",
        "epoch": 1,
        "arch": "x86_64",
        "source_rpm": "openssl-3.0.11-1.el9.src.rpm",
        "basenames": ["openssl"],
        "dirnames": ["/usr/bin/"],
        "dirindexes": [0],
    },
]


def main() -> None:
    target = Path(__file__).with_name("rpmdb.sqlite")
    if target.exists():
        target.unlink()
    con = sqlite3.connect(target)
    try:
        con.execute("CREATE TABLE Packages (id INTEGER PRIMARY KEY, blob BLOB)")
        for pkg in PACKAGES:
            con.execute("INSERT INTO Packages (blob) VALUES (?)", (build_header(pkg),))
        con.commit()
    finally:
        con.close()
    print(f"wrote {target} ({target.stat().st_size} bytes)")


if __name__ == "__main__":
    main()
