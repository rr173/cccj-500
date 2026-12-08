# release_receiver

Whole-package verification and atomic activation for segmented ZIP
distribution packages, built on
[libarchive](https://www.libarchive.org/).

A receiver accepts one ZIP archive per *session*, fed in arbitrarily
sized chunks.  Nothing extracted from an archive becomes readable
until the **whole** package has been verified.  On success the
verified content is published as a new immutable *release* and
atomically becomes the active release; on failure the staging area is
discarded, a precise error is reported, and the previously active
release keeps serving readers.

## Guarantees

* **Whole-package verification before activation.**  An archive is
  only unpacked once all chunks have arrived.  Every member must be a
  regular file and must match the expected manifest (relative path,
  byte length and SHA-256 digest); every manifest entry must be
  present exactly once.
* **No partial visibility.**  Extraction happens in a private staging
  directory.  Readers can only reach content under a published
  `rel-<id>/` directory, via one atomic `rename(2)` of the `active`
  symlink.  Even if many members of a bad package were extracted
  successfully, they are never reachable through the reader API and
  are deleted when the package is rejected.
* **Precise error locations.**  Errors carry a status code, the
  offending member path (when applicable) and the member header byte
  offset inside the archive (or `-1` when the failure precedes any
  member).
* **Detected failure modes**
  * duplicate member paths (`RR_E_DUPLICATE`),
  * malformed archive headers / damaged ZIP structure
    (`RR_E_BAD_HEADER`) — the seekable ZIP reader requires an intact
    central directory and end record,
  * truncated inner compressed data (`RR_E_TRUNCATED`),
  * digest or length mismatch, missing or extra members
    (`RR_E_MANIFEST`),
  * absolute paths, `..` traversal and backslashes
    (`RR_E_UNSAFE_PATH`),
  * non-regular entries such as symlinks (`RR_E_BAD_ENTRY`),
  * malformed manifest text (`RR_E_BAD_MANIFEST`).
* **Readers are snapshots.**  A reader pins one release; later
  activations and garbage collection never change the files it sees.
  Every read therefore observes one complete, valid package, never a
  mix of releases.
* **Concurrent receptions.**  Any number of sessions may be in
  progress at once in isolated staging directories; two archives can
  be received simultaneously while readers keep reading the active
  release.
* **Recovery.**  A failed reception only consumes its own staging
  directory; the next valid package is accepted normally.  Receiver
  restart adopts the existing `active` release and continues release
  numbering.

## On-disk layout

```
<root>/
  staging/sess-<pid>-<seq>-XXXXXX/   # in-progress, never readable
  rel-1/                             # immutable published releases
  rel-2/
  active -> rel-2                    # atomically swapped symlink
```

Each release directory contains the verified regular files plus a
`manifest.tsv` copy of the manifest that was checked.

## Manifest format

One entry per line, tab separated; blank lines and `#` comments are
ignored:

```
<sha256-hex>\t<length-in-bytes>\t<relative-path>
```

## API sketch

```c
struct rr_receiver *rcv = rr_receiver_open("/var/lib/releases", &err);

struct rr_session *s = rr_session_begin(rcv, manifest, &err);
while ((n = read(fd, buf, sizeof buf)) > 0)
    rr_session_append(s, buf, n, &err);   /* any chunk size */
rr_session_finish(s, &err);
uint64_t id;
if (rr_session_finalize(s, &id, &err) != RR_OK) {
    /* err.code / err.path / err.archive_offset explain the failure;
       the previous active release is untouched. */
}

struct rr_reader *r = rr_reader_open_active(rcv, &err);
FILE *f = rr_reader_open_file(r, "dir/b.txt", &err);
```

See `release_receiver.h` for the full interface.

## Building

The Makefile expects a libarchive tree.  By default it uses the
in-tree build in `../.la-build` and headers in `../libarchive`;
override with `LA_PREFIX`/`LA_INC` or adapt to an installed
libarchive:

```sh
make CC=gcc            # librr.a, rrtool, rr_tests
make CC=gcc check      # integration tests (needs fixtures, see below)
```

## Command line tool

```sh
rrtool manifest <dir>                 # print manifest for a file tree
rrtool receive <root> <manifest> <zip>  # chunked, verified reception
RR_CHUNK=1 rrtool receive ...         # force one-byte segments
rrtool list <root>                    # show active release and files
rrtool cat  <root> <path>             # stream one verified file
rrtool gc   <root>                    # remove unreferenced old releases
```

## Tests

```sh
python3 -I tests/make_fixtures.py /tmp/rr-fixtures
RR_FIXTURES=/tmp/rr-fixtures \
LD_LIBRARY_PATH=/workspace/.la-build/.libs \
    ./rr_tests
```

The suite (21 tests) covers the SHA-256 known-answer vectors, manifest
parsing, chunked feeds (whole file down to 1-byte segments), every
rejection class above, atomicity/visibility across a failed then
successful reception, restart adoption, reader-pinned garbage
collection, recovery after bad packages, and a multi-threaded
feeder/reader stress test.
