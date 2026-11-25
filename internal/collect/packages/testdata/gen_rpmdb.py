#!/usr/bin/env python3
"""Generate testdata/rpmdb.sqlite, the rpm fixture of the packages collector.

The fixture is synthetic: a single package ("libuuid") stored as one RPM
header blob in the `Packages` table, which is the only thing go-rpmdb reads
(`SELECT blob FROM Packages`). Nothing here is copied from a distribution, so
there is no third-party content to attribute.

Run it once, from this directory:

    python3 gen_rpmdb.py

The header layout follows rpm's on-disk format, in the form go-rpmdb's
headerImport() accepts (see its entry_test.go: il, dl, then the index entries,
then the data store, with the region trailer at the end):

    il, dl            uint32 big-endian
    index entries     il * (tag, type, offset, count) big-endian
    data store        dl bytes, NUL-terminated strings, int32 big-endian,
                      the 16-byte region trailer last

Alignment matters: a string entry's length is measured as the distance to the
next entry's offset, and an int32 must sit on a 4-byte boundary, so the epoch
is padded. Get that wrong and headerImport reports "calculated length is
different from the data length".
"""
import sqlite3
import struct
from pathlib import Path

STRING, INT32, BIN = 6, 4, 7
HEADERIMMUTABLE = 63

NAME, VERSION, RELEASE, EPOCH, ARCH, SOURCERPM = 1000, 1001, 1002, 1003, 1022, 1044


def build_header() -> bytes:
    data = bytearray()

    def put(blob: bytes) -> int:
        offset = len(data)
        data.extend(blob)
        return offset

    entries = []

    def add(tag: int, kind: int, offset: int, count: int) -> None:
        entries.append((tag, kind, offset, count))

    # The region entry points at the trailer, which is written last.
    add(HEADERIMMUTABLE, BIN, 0, 16)

    add(NAME, STRING, put(b"libuuid\x00"), 1)
    add(VERSION, STRING, put(b"2.37.6\x00"), 1)
    add(RELEASE, STRING, put(b"1.el9\x00"), 1)

    while len(data) % 4:  # int32 alignment
        data.append(0)
    add(EPOCH, INT32, put(struct.pack(">i", 1)), 1)

    add(ARCH, STRING, put(b"x86_64\x00"), 1)
    add(SOURCERPM, STRING, put(b"libuuid-2.37.6-1.el9.src.rpm\x00"), 1)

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


def main() -> None:
    target = Path(__file__).with_name("rpmdb.sqlite")
    if target.exists():
        target.unlink()
    con = sqlite3.connect(target)
    try:
        con.execute("CREATE TABLE Packages (id INTEGER PRIMARY KEY, blob BLOB)")
        con.execute("INSERT INTO Packages (blob) VALUES (?)", (build_header(),))
        con.commit()
    finally:
        con.close()
    print(f"wrote {target} ({target.stat().st_size} bytes)")


if __name__ == "__main__":
    main()
