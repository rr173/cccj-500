#!/usr/bin/env python3
"""Generate ZIP fixtures for the release receiver test suite.

All outputs are written into a fresh directory given as argv[1].
The companion plaintext tree under content/ is the ground truth the
C harness builds its expected manifests from.
"""
import os
import struct
import sys
import zipfile

ROOT = sys.argv[1]
os.makedirs(ROOT, exist_ok=True)

CONTENT = {
    "a.txt": b"hello, release world\n" * 128,
    "dir/b.txt": b"nested file contents: 0123456789\n",
    "empty.dat": b"",
    "bin/blob.bin": bytes(range(256)) * 32,
}

CONTENT2 = {
    "a.txt": b"second release payload\n" * 64,
    "dir/b.txt": b"nested v2\n",
    "empty.dat": b"",
    "bin/blob.bin": b"v2-blob",
    "new.txt": b"brand new member\n",
}


def write_tree(prefix, files):
    base = os.path.join(ROOT, prefix)
    for name, data in files.items():
        p = os.path.join(base, name)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "wb") as f:
            f.write(data)


def make_zip(path, members, compress=zipfile.ZIP_DEFLATED):
    with zipfile.ZipFile(path, "w", compress) as z:
        for name, data in members:
            z.writestr(name, data)


write_tree("content", CONTENT)
write_tree("content2", CONTENT2)

# 1. fully valid archive (deflate, nested dirs, empty file)
make_zip(os.path.join(ROOT, "good.zip"),
         [(n, d) for n, d in CONTENT.items()])

# 2. second valid release with a different file set
make_zip(os.path.join(ROOT, "good2.zip"),
         [(n, d) for n, d in CONTENT2.items()])

# 3. same path stored twice
dup = os.path.join(ROOT, "dup.zip")
with zipfile.ZipFile(dup, "w", zipfile.ZIP_DEFLATED) as z:
    z.writestr("a.txt", CONTENT["a.txt"])
    z.writestr("dir/b.txt", CONTENT["dir/b.txt"])
    z.writestr("a.txt", b"duplicate second copy")
    z.writestr("empty.dat", b"")
    z.writestr("bin/blob.bin", CONTENT["bin/blob.bin"])

# 4. corrupted archive header: smash the first local file header
#    signature, and separately corrupt the central directory.
src = open(os.path.join(ROOT, "good.zip"), "rb").read()
bad_sig = bytearray(src)
bad_sig[0:4] = b"XX\x03\x04"
open(os.path.join(ROOT, "corrupt.zip"), "wb").write(bad_sig)
bad_cd = bytearray(src)
for i in range(-20, -8):
    bad_cd[i] ^= 0xFF
open(os.path.join(ROOT, "corrupt_cd.zip"), "wb").write(bad_cd)

# 5. truncated archive: cut inside the middle member's compressed
#    data, so no end record exists and the stream cannot complete.
with open(os.path.join(ROOT, "good.zip"), "rb") as f:
    data = f.read()
open(os.path.join(ROOT, "truncated.zip"), "wb").write(
    data[:len(data) // 2])

# 6. path traversal member
make_zip(os.path.join(ROOT, "escape.zip"),
         [("../evil.txt", b"pwned"), ("a.txt", CONTENT["a.txt"])])

# 7. symlink-style member (Unix mode bits)
link = os.path.join(ROOT, "symlink.zip")
with zipfile.ZipFile(link, "w", zipfile.ZIP_DEFLATED) as z:
    zi = zipfile.ZipInfo("a.link")
    zi.create_system = 3
    zi.external_attr = (0o120777 << 16)
    z.writestr(zi, "a.txt")
    z.writestr("a.txt", CONTENT["a.txt"])

# 8. extra member not listed in the manifest
extra = dict(CONTENT)
extra["rogue.txt"] = b"not in the manifest"
make_zip(os.path.join(ROOT, "extra.zip"),
         [(n, d) for n, d in extra.items()])

# 9. missing member (subset of the manifest)
subset = dict(CONTENT)
del subset["bin/blob.bin"]
make_zip(os.path.join(ROOT, "missing.zip"),
         [(n, d) for n, d in subset.items()])

# 10. flipped byte inside a compressed stream (decompression failure)
tamp = bytearray(src)
# flip roughly in the middle, which lies inside deflated member data
tamp[len(tamp) // 2] ^= 0x01
open(os.path.join(ROOT, "tampered.zip"), "wb").write(tamp)

# 11. stored (uncompressed) variant of the good archive
make_zip(os.path.join(ROOT, "stored.zip"),
         [(n, d) for n, d in CONTENT.items()],
         compress=zipfile.ZIP_STORED)

# 12. explicit directory entries mixed with regular files
dentry = os.path.join(ROOT, "direntry.zip")
with zipfile.ZipFile(dentry, "w", zipfile.ZIP_DEFLATED) as z:
    for name, data in CONTENT.items():
        d = os.path.dirname(name)
        if d:
            z.writestr(d + "/", b"")
        z.writestr(name, data)

# 13. completely empty archive (no members)
with zipfile.ZipFile(os.path.join(ROOT, "empty.zip"), "w") as z:
    pass

print("fixtures written to", ROOT)
