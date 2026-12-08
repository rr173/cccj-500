# release_receiver

Whole-package verification and atomic activation for segmented ZIP
distribution packages, built on
[libarchive](https://www.libarchive.org/).

A receiver accepts one ZIP archive per *session*, fed in arbitrarily
sized chunks.  Nothing extracted from an archive becomes readable until
the **whole** package has been verified.  On success the verified
content is published as a new immutable *release*; the legacy `active`
pointer atomically moves to it, exactly as before.

On top of that single-active model the receiver now maintains **named
release channels** (`test`, `staging`, `production`, …).  The same
accepted release can be referenced by any number of channels, a
channel can roll back to any release that is still retained (no
re-upload), and groups of channel changes commit as **atomic batch
transactions** with compare-and-swap expectations.  Multi-channel
**read snapshots** pin a consistent mapping and content view until
closed, and all channel/transaction state is persisted in a framed,
checksummed **commit log** with atomic state snapshots and log
compaction, so crashes (including a partially written final record)
leave only fully committed results.

## Guarantees

* **Whole-package verification before activation.**  An archive is
  only unpacked once all chunks have arrived.  Every member must be a
  regular file and must match the expected manifest (relative path,
  byte length and SHA-256 digest); every manifest entry must be
  present exactly once.
* **No partial visibility.**  Extraction happens in a private staging
  directory.  Readers only reach content under a published
  `rel-<id>/` directory, via atomic `rename(2)` of symlinks.  Even if
  many members of a bad package were extracted successfully they are
  never reachable and are deleted when the package is rejected.
* **Named channels with atomic batch CAS transactions.**  A batch
  names, for each channel, the expected current release id (`0` means
  the channel must be absent — creating it) and the target id (`0`
  clears it).  The whole batch commits only when *every* expectation
  matches the latest committed state and *every* non-zero target is a
  live, present, accepted release; otherwise the entire batch is
  rejected (`RR_E_CONFLICT` / `RR_E_NOT_ACCEPTED`) and nothing
  changes.  Commits are serialized across threads, handles and
  processes by an `flock(2)` on `<root>/lock`, and the check runs
  against freshly replayed durable state, so competing batches obey
  the same rule: exactly one of two conflicting batches wins.
* **Consistent multi-channel read snapshots.**
  `rr_snapshot_open()` captures a channel→release mapping and creates
  durable pin markers in one locked critical section.  Until
  `rr_snapshot_close()` the mapping and every file read through the
  snapshot are frozen, even when channels switch/clear, the log is
  compacted or releases are garbage-collected meanwhile.
* **Reference-counted, durable garbage collection.**  A release is
  reclaimable only when it is referenced by no channel, the legacy
  `active` pointer, and no open reader/snapshot (in-memory refcounts
  plus on-disk `pins/` markers visible to other handles/processes).
  Reclamation is first committed as a tombstone record in the log
  before the directory is removed; a reclaimed id can therefore never
  be targeted again, even after restart or compaction.
* **Persistent commit log with compaction and crash recovery.**  Every
  release publication and every channel batch / GC is one framed
  record (`magic + length + seq + type + CRC-32 + payload`) appended
  and `fsync`ed.  On open a compacted `log/state` snapshot (when
  present) is loaded and the active `log/commit.log` replayed; a
  partial or CRC-invalid tail (a transaction whose log write was cut
  short by `kill -9`/power loss) stops replay and has no effect; the
  next writer truncates that tail before appending.
  `rr_receiver_compact()` atomically installs a state snapshot covering
  all records and resets the log to zero bytes, so pre-compaction
  history is actually reclaimed.  Compaction and GC are safe to run
  from background threads/processes concurrently with writers and
  long-lived snapshots.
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
  * malformed manifest text (`RR_E_BAD_MANIFEST`),
  * batch expectation mismatch (`RR_E_CONFLICT`),
  * target that is not a retained accepted release
    (`RR_E_NOT_ACCEPTED`).
* **Concurrent receptions.**  Any number of sessions may be in
  progress at once in isolated staging directories; two archives can
  be received simultaneously while readers keep reading.
* **Recovery and backward compatibility.**  A failed reception only
  consumes its own staging directory.  Restart replays the log (or
  adopts a pre-channel store built from `rel-*` and the `active`
  symlink), reconciles materialized symlinks, sweeps uncommitted
  orphan release directories, and continues release numbering.

## On-disk layout

```
<root>/
  lock                          # flock serialization for all mutations
  staging/sess-<pid>-<seq>-XXXXXX/   # in-progress, never readable
  rel-1/                        # immutable verified releases
    manifest.tsv
    ...verified files...
  rel-2/
  active -> rel-2               # legacy single-active symlink
  channels/                     # materialized channel view (rebuilt on open)
    test      -> ../rel-2
    staging   -> ../rel-1
    prod      -> ../rel-1
  log/
    state                       # compacted state snapshot (atomic rename)
    commit.log                  # append-only framed WAL (reset by compact)
  pins/                         # durable read pins
    reader-XXXXXX/<id>          # one token dir per legacy reader
    snap-XXXXXX/<id>            # one token dir per multi-channel snapshot
```

The log and `log/state` are the source of truth for the channel map,
the release registry (including tombstones), the legacy active pointer
and the monotonic sequence/ids.  The `channels/` and `active`
symlinks are a materialized view reconciled at every open and commit.

## Manifest format

One entry per line, tab separated; blank lines and `#` comments are
ignored:

```
<sha256-hex>\t<length-in-bytes>\t<relative-path>
```

## API sketch

The original reception/reader API is unchanged:

```c
struct rr_receiver *rcv = rr_receiver_open("/var/lib/releases", &err);

struct rr_session *s = rr_session_begin(rcv, manifest, &err);
/* ... rr_session_append() any chunk sizes ... */
rr_session_finish(s, &err);
uint64_t id;
rr_session_finalize(s, &id, &err);   /* verifies, publishes, commits log */

struct rr_reader *r = rr_reader_open_active(rcv, &err);
FILE *f = rr_reader_open_file(r, "dir/b.txt", &err);
```

Channels and batch transactions:

```c
struct rr_channel_op ops[] = {
    { "test",    /* expect_id */ 1, /* target_id */ 2 }, /* switch */
    { "staging", 0, 2 },   /* create staging -> release 2 */
    { "prod",    1, 0 },    /* clear prod (expected it at 1) */
};
uint64_t seq;
int rc = rr_channel_commit(rcv, ops, 3, &seq, &err);
if (rc != RR_OK) {
    /* RR_E_CONFLICT / RR_E_NOT_ACCEPTED: the whole batch was rejected
     * and the channel map is unchanged. */
}
uint64_t cur = rr_channel_get(rcv, "test");
rr_channel_list(rcv, &names, &ids, &n, &err);   /* sorted by name */
```

A builder style is also available (`rr_txn_begin` / `rr_txn_add` /
`rr_txn_commit` / `rr_txn_abort`), plus `rr_channel_set()` for a
single CAS and `rr_reader_open_channel()` for a pinned reader on a
channel.

Multi-channel snapshots:

```c
const char *chs[] = { "test", "staging", "prod" };
struct rr_snapshot *snap = rr_snapshot_open(rcv, chs, 3, &err);
uint64_t test_id = rr_snapshot_channel_id(snap, "test");
FILE *f = rr_snapshot_open_file(snap, "test", "a.txt", &err);
void *buf; size_t len;
rr_snapshot_read_all(snap, "staging", "dir/b.txt", &buf, &len, &err);
/* ... mapping and contents stay frozen until ... */
rr_snapshot_close(snap);
```

`rr_snapshot_open_all(rcv, &err)` snapshots every current channel;
`rr_snapshot_reader(snap, channel)` borrows the underlying
`rr_reader *` for the ordinary `rr_reader_*` calls.

Maintenance:

```c
rr_receiver_gc(rcv, &err);        /* reclaim unreferenced releases */
rr_receiver_compact(rcv, &err);   /* compact log, reclaim log bytes */
```

Both are safe to call from background threads or separate processes
on the same root while writers and snapshots are active.

## Building

The Makefile expects a libarchive tree.  By default it uses the
in-tree build in `../.la-build` and headers in `../libarchive`;
override with `LA_PREFIX`/`LA_INC` or adapt to an installed
libarchive:

```sh
make CC=gcc            # librr.a, rrtool, rr_tests, rr_channels_tests
make CC=gcc check      # all C suites + Python resilience harness
./run_tests.sh         # fixtures, build, every test
```

## Command line tool

```sh
rrtool manifest  <dir>                 # print manifest for a file tree
rrtool receive   <root> <manifest> <zip>   # chunked, verified reception
RR_CHUNK=1 rrtool receive ...          # force one-byte segments
rrtool list      <root>                # show active release and files
rrtool cat       <root> <path>         # stream one verified active file
rrtool gc        <root>                # remove unreferenced old releases
rrtool channels  <root>                # list name<TAB>release-id
rrtool channel   <root> <name> <expect> <target>   # one CAS op (0=absent/clear)
rrtool batch     <root> <ops-file>     # batch; lines: name<TAB>expect<TAB>target
rrtool compact   <root>                # compact the commit log
rrtool snaplist  <root> [channel ...]  # snapshot channels (all if omitted)
rrtool snapcat   <root> <channel> <path> # read one file via a snapshot
```

`rrtool batch` ops files accept blank lines and `#` comments.  Every
mutation command is a separate process, so the CLI also exercises the
cross-process locking and recovery paths.

## Tests

```sh
python3 -I tests/make_fixtures.py /tmp/rr-fixtures
RR_FIXTURES=/tmp/rr-fixtures \
LD_LIBRARY_PATH=/workspace/.la-build/.libs ./rr_tests
RR_FIXTURES=/tmp/rr-fixtures \
LD_LIBRARY_PATH=/workspace/.la-build/.libs ./rr_channels_tests
python3 -I tests/test_resilience.py
```

* `tests/rr_tests.c` — the original 21 tests (SHA-256 vectors,
  manifest parsing, chunked feeds down to 1-byte segments, every
  rejection class, atomicity/visibility, restart adoption,
  reader-pinned GC, bad-package recovery and a multi-threaded feeder
  storm).
* `tests/rr_channels_tests.c` — 10 channel/transaction/snapshot tests:
  create/switch/clear and content routing; all-or-nothing CAS
  rejection and name/target validation; the txn builder; snapshot
  freeze across switches/clears/GC; restart + 60-flip history +
  compaction reclaim and post-compaction commits; deterministic
  partial-frame torn-log recovery; tombstoned releases never
  republishable across reopen/compact; an 8-handle competing-batch
  wave with exactly one winner per wave; a 2-writer / 3-snapshot /
  GC / compaction interleaving stress (240 commits); and a
  long-held snapshot against concurrent GC+compaction plus a channel
  switch.  `RR_CHAN_FILTER=<substring>` runs only matching tests.
* `tests/test_resilience.py` — end-to-end CLI resilience: a
  four-process CAS storm with 160+ conflicts retried under concurrent
  `compact`/`gc` processes; torn-frame and garbage-tail recovery; and
  ten `kill -9` mid-reception runs of an 8 MiB package followed by a
  successful later reception.
