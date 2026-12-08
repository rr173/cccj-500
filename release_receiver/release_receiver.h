/*
 * release_receiver.h
 *
 * Whole-package verification and atomic activation for segmented
 * ZIP distribution packages, built on libarchive.
 *
 * A receiver accepts ZIP archives in arbitrarily sized chunks.  The
 * archive is only unpacked after the last chunk, and nothing extracted
 * from it becomes readable until the whole package has been verified:
 *
 *   1. the archive itself is well-formed (valid headers, complete
 *      compressed data streams);
 *   2. every archive member is a regular file;
 *   3. no relative path appears more than once inside the archive;
 *   4. every member path is a safe relative path;
 *   5. every member matches an entry of the expected manifest
 *      (path, length and SHA-256 digest), and every manifest entry is
 *      present exactly once.
 *
 * On success the verified content is published as a new immutable
 * release and atomically becomes the active release.  On failure the
 * staging area is discarded, a precise error is reported, and the
 * previously active release keeps serving readers.  A failed
 * reception never blocks later receptions.
 *
 * Any number of receptions may be in progress concurrently.  Readers
 * always observe either the previous complete release or the next
 * complete release, never partial staging content and never a mix of
 * files taken from different releases.
 */
#ifndef RELEASE_RECEIVER_H_INCLUDED
#define RELEASE_RECEIVER_H_INCLUDED

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#ifdef __cplusplus
extern "C" {
#endif

/* SHA-256 digest in raw bytes / lowercase hex. */
#define RR_DIGEST_SIZE 32
#define RR_DIGEST_HEX_SIZE (RR_DIGEST_SIZE * 2 + 1)

/* Status codes.  0 and positive values are success. */
enum rr_status {
	RR_OK = 0,
	RR_E_MEMORY = -1,       /* allocation failure                 */
	RR_E_IO = -2,           /* local disk / I/O failure           */
	RR_E_BAD_USAGE = -3,    /* invalid API arguments / state      */
	RR_E_BAD_MANIFEST = -4, /* manifest file is malformed         */
	RR_E_BAD_HEADER = -5,   /* malformed archive header           */
	RR_E_TRUNCATED = -6,    /* compressed member data truncated   */
	RR_E_DUPLICATE = -7,    /* same path occurs twice in archive  */
	RR_E_UNSAFE_PATH = -8,  /* absolute path or ".." traversal    */
	RR_E_BAD_ENTRY = -9,    /* unsupported entry (dir/symlink...) */
	RR_E_MANIFEST = -10,    /* path/length/digest mismatch        */
	RR_E_INCOMPLETE = -11,  /* finalize() called before finish()  */
	RR_E_LIBARCHIVE = -12,  /* unexpected libarchive failure      */
	RR_E_CONFLICT = -13,    /* batch CAS: expected state mismatch */
	RR_E_NOT_ACCEPTED = -14,/* target is not a usable accepted release */
	RR_E_CHANNEL = -15,     /* invalid / unknown channel          */
	RR_E_LOG = -16          /* commit log / recovery failure      */
};

/* Human-readable name of a status code (never NULL). */
const char *rr_status_name(int status);

struct rr_manifest;
struct rr_receiver;
struct rr_session;
struct rr_reader;

/*
 * One expected regular file: relative path, byte length and SHA-256
 * digest (RR_DIGEST_SIZE raw bytes).
 */
struct rr_manifest_entry {
	const char *path;
	uint64_t size;
	const uint8_t digest[RR_DIGEST_SIZE];
};

/*
 * Error location details.  All strings are owned by the object that
 * produced them and stay valid until that object is freed or the
 * failing call is followed by another call on the same object.
 */
struct rr_error {
	int code;               /* rr_status value, RR_OK if clear    */
	char message[512];      /* human-readable explanation         */
	char path[256];         /* offending relative path, or ""     */
	int64_t archive_offset; /* byte offset in the archive, or -1  */
};

const char *rr_error_message(const struct rr_error *err);

/* ------------------------------------------------------------------ */
/* Incremental SHA-256 (also used internally).                        */
/* ------------------------------------------------------------------ */
struct rr_sha256 {
	uint32_t state[8];
	uint64_t bitlen;
	uint8_t buffer[64];
	size_t buflen;
};

void rr_sha256_init(struct rr_sha256 *ctx);
void rr_sha256_update(struct rr_sha256 *ctx, const void *data, size_t len);
void rr_sha256_final(struct rr_sha256 *ctx, uint8_t out[RR_DIGEST_SIZE]);

/* Convenience: lowercase hex of a raw digest ("" if data is NULL). */
void rr_digest_to_hex(const uint8_t digest[RR_DIGEST_SIZE],
    char hex[RR_DIGEST_HEX_SIZE]);

/* Parses 64 lowercase/uppercase hex characters; 0 on success. */
int rr_digest_from_hex(const char *hex,
    uint8_t digest[RR_DIGEST_SIZE]);

/* ------------------------------------------------------------------ */
/* Manifests.                                                         */
/* ------------------------------------------------------------------ */

/*
 * Manifest text format, one entry per line, tab separated:
 *
 *     <sha256-hex><TAB><length-in-bytes><TAB><relative-path>
 *
 * Blank lines and lines starting with '#' are ignored.  Duplicate
 * paths inside a manifest are rejected.
 */
struct rr_manifest *rr_manifest_create(void);
void rr_manifest_destroy(struct rr_manifest *m);

/* Append one expected entry (copies path and digest). */
int rr_manifest_add(struct rr_manifest *m, const char *path,
    uint64_t size, const uint8_t digest[RR_DIGEST_SIZE],
    struct rr_error *err);

/* Parse manifest text from a NUL-terminated string. */
int rr_manifest_parse(struct rr_manifest *m, const char *text,
    struct rr_error *err);

/* Parse a manifest file. */
int rr_manifest_load(struct rr_manifest *m, const char *path,
    struct rr_error *err);

size_t rr_manifest_count(const struct rr_manifest *m);
const struct rr_manifest_entry *
rr_manifest_get(const struct rr_manifest *m, size_t index);

/* Look up an entry by path; NULL when absent. */
const struct rr_manifest_entry *
rr_manifest_find(const struct rr_manifest *m, const char *path);

/* ------------------------------------------------------------------ */
/* Receiver: owns the store of verified releases.                    */
/* ------------------------------------------------------------------ */

/*
 * Create a receiver rooted at root_dir.  The directory is created if
 * missing.  Inside it:
 *   - staging/ holds in-progress (invisible) receptions;
 *   - rel-<id>/ hold complete, immutable releases;
 *   - "active" is a symlink (or marker file) to the active release.
 *
 * On start-up any existing active release is adopted, so readers can
 * re-open after a process restart.
 */
struct rr_receiver *rr_receiver_open(const char *root_dir,
    struct rr_error *err);
void rr_receiver_close(struct rr_receiver *rcv);

/* Number of complete releases currently retained. */
size_t rr_receiver_release_count(const struct rr_receiver *rcv);

/* Monotonic id of the active release; 0 means none published yet. */
uint64_t rr_receiver_active_id(const struct rr_receiver *rcv);

/*
 * Delete all complete, unreferenced releases except the active one
 * (older releases kept only while a reader still holds them).
 */
int rr_receiver_gc(struct rr_receiver *rcv, struct rr_error *err);

/* ------------------------------------------------------------------ */
/* Reception sessions: segmented feed of one archive.                */
/* ------------------------------------------------------------------ */

/*
 * Begin receiving one archive against the given manifest.  Multiple
 * sessions (against the same or different manifests) may exist at the
 * same time; their staging areas are fully isolated.
 */
struct rr_session *rr_session_begin(struct rr_receiver *rcv,
    const struct rr_manifest *manifest, struct rr_error *err);

/*
 * Append one archive segment.  Segments must be appended in order;
 * any chunk size is accepted (including the whole archive at once).
 */
int rr_session_append(struct rr_session *sess, const void *data,
    size_t len, struct rr_error *err);

/*
 * Mark the stream complete; mandatory before rr_session_finalize().
 */
int rr_session_finish(struct rr_session *sess, struct rr_error *err);

/*
 * Verify the complete archive and, on success, atomically activate it
 * as a new release.  On any error the staging content is removed and
 * the previously active release remains readable.  The session is
 * consumed by this call (freed regardless of outcome).
 *
 * On success the id of the new release is written to *release_id.
 */
int rr_session_finalize(struct rr_session *sess, uint64_t *release_id,
    struct rr_error *err);

/* Abort and discard a session without activating anything. */
void rr_session_abort(struct rr_session *sess);

/* ------------------------------------------------------------------ */
/* Readers: consistent view of one complete release.                 */
/* ------------------------------------------------------------------ */

/*
 * Open a reader on the currently active release.  The reader keeps
 * its own snapshot: subsequent activations (or garbage collection of
 * other releases) never change the files it sees.  Returns
 * RR_E_BAD_USAGE when no release has been published yet.
 */
struct rr_reader *rr_reader_open_active(struct rr_receiver *rcv,
    struct rr_error *err);

/* Open a reader on a specific release id (RR_E_BAD_USAGE if gone). */
struct rr_reader *rr_reader_open_id(struct rr_receiver *rcv,
    uint64_t release_id, struct rr_error *err);

void rr_reader_close(struct rr_reader *reader);

uint64_t rr_reader_release_id(const struct rr_reader *reader);
size_t rr_reader_file_count(const struct rr_reader *reader);

/* Verified manifest snapshot backing this reader's release. */
const struct rr_manifest *
rr_reader_manifest(const struct rr_reader *reader);

/* Files in manifest order. */
const char *rr_reader_file_path(const struct rr_reader *reader,
    size_t index);
uint64_t rr_reader_file_size(const struct rr_reader *reader,
    size_t index);

/*
 * Open one verified file of the release for reading.  The returned
 * FILE* is owned by the caller and must be fclose()d.  NULL on error.
 */
FILE *rr_reader_open_file(struct rr_reader *reader, const char *path,
    struct rr_error *err);

/*
 * Read an entire verified file into a freshly malloc'd buffer
 * (NUL-terminated for convenience).  *out_data / *out_size are set on
 * success; the caller frees *out_data.
 */
int rr_reader_read_all(struct rr_reader *reader, const char *path,
    void **out_data, size_t *out_size, struct rr_error *err);

/* ------------------------------------------------------------------ */
/* Named release channels and atomic batch transactions.              */
/* ------------------------------------------------------------------ */

/*
 * A named channel (for example "test", "staging" or "production") is a
 * durable pointer to one accepted release id, or absent when cleared.
 *
 * A batch transaction is a group of compare-and-swap operations, one
 * per channel:
 *
 *   expect_id : the release the channel must currently point at; 0 means
 *               the channel must currently be absent (creating it);
 *   target_id : the release the channel should point at after commit;
 *               0 clears the channel.
 *
 * The whole batch commits only if every expectation matches the latest
 * committed state AND every non-zero target names a release that is
 * still present and accepted.  Any failure rejects the entire batch and
 * leaves the channel map untouched.  Concurrent batches (including from
 * separate processes opening the same root) are serialized by an
 * on-disk lock and the check runs against the freshest committed state,
 * so competing transactions obey the same rule: exactly one of two
 * conflicting batches wins.
 *
 * Every committed batch is appended as one framed, checksummed record to
 * the persistent commit log; the log is the source of truth recovered
 * after a crash.  A torn tail from a partial write is ignored, so an
 * incompletely written final transaction never takes effect.
 */
struct rr_channel_op {
	const char *channel;	/* channel name (NUL-terminated)        */
	uint64_t expect_id;	/* expected current id; 0 = absent     */
	uint64_t target_id;	/* desired id; 0 = clear channel         */
};

/*
 * Commit one batch of channel CAS operations atomically.  On success
 * *txn_seq (when non-NULL) receives the commit-log sequence number of
 * the batch.  Returns RR_OK or a negative rr_status code; on rejection
 * err->code is RR_E_CONFLICT (expectation mismatch),
 * RR_E_NOT_ACCEPTED (bad/gone target) or RR_E_BAD_USAGE (bad arguments).
 */
int rr_channel_commit(struct rr_receiver *rcv,
    const struct rr_channel_op *ops, size_t nops,
    uint64_t *txn_seq, struct rr_error *err);

/* Convenience wrapper for a single channel CAS. */
int rr_channel_set(struct rr_receiver *rcv, const char *channel,
    uint64_t expect_id, uint64_t target_id, struct rr_error *err);

/*
 * Transaction builder for callers that prefer to accumulate operations
 * before committing.  The handle is consumed by rr_txn_commit() or
 * rr_txn_abort(); it must not be used afterwards.
 */
struct rr_txn *rr_txn_begin(struct rr_receiver *rcv, struct rr_error *err);
int rr_txn_add(struct rr_txn *txn, const char *channel,
    uint64_t expect_id, uint64_t target_id, struct rr_error *err);
int rr_txn_commit(struct rr_txn *txn, uint64_t *txn_seq,
    struct rr_error *err);
void rr_txn_abort(struct rr_txn *txn);

/*
 * Current durable target of one channel; 0 when the channel is absent or
 * the receiver cannot read the log.  A channel name is limited to 128
 * bytes and must not contain '/', NUL or control characters.
 */
uint64_t rr_channel_get(struct rr_receiver *rcv, const char *channel);

/*
 * Snapshot of the whole channel map.  On success *out_names and
 * *out_ids are freshly malloc'd arrays (names are individually
 * strdup'd) with *out_count entries, sorted by channel name.  The
 * caller frees every name, both arrays with rr_channel_list_free().
 */
int rr_channel_list(struct rr_receiver *rcv,
    char ***out_names, uint64_t **out_ids, size_t *out_count,
    struct rr_error *err);
void rr_channel_list_free(char **names, uint64_t *ids, size_t count);

/*
 * Open an ordinary pinned reader on the release currently targeted by
 * one channel (RR_E_CHANNEL / RR_E_BAD_USAGE when absent).  The reader
 * pins the release against garbage collection exactly like
 * rr_reader_open_active() / rr_reader_open_id().
 */
struct rr_reader *rr_reader_open_channel(struct rr_receiver *rcv,
    const char *channel, struct rr_error *err);

/* ------------------------------------------------------------------ */
/* Multi-channel read snapshots.                                      */
/* ------------------------------------------------------------------ */

/*
 * A read snapshot captures a consistent mapping of several named
 * channels at open time and pins every release they reference.  Until
 * rr_snapshot_close() the channel ids reported and every file read
 * through the snapshot stay identical, even if other callers switch or
 * clear channels, compact the log or reclaim the releases in between.
 *
 * Channels in the list that are absent at open are captured with id 0;
 * reading them fails with RR_E_BAD_USAGE.  Duplicate names are
 * deduplicated.  The snapshot keeps durable on-disk pin markers so
 * garbage collection running in another thread, handle or process on
 * the same root cannot remove a pinned release.
 */
struct rr_snapshot *rr_snapshot_open(struct rr_receiver *rcv,
    const char *const *channels, size_t nchannels,
    struct rr_error *err);

/* Open a snapshot over every channel currently present. */
struct rr_snapshot *rr_snapshot_open_all(struct rr_receiver *rcv,
    struct rr_error *err);

void rr_snapshot_close(struct rr_snapshot *snap);

/* Number of channels captured (the requested list, deduplicated). */
size_t rr_snapshot_channel_count(const struct rr_snapshot *snap);

/* Name of captured channel at index i (open/list order). */
const char *rr_snapshot_channel_name(const struct rr_snapshot *snap,
    size_t index);

/* Captured release id for a channel; 0 if absent at snapshot open. */
uint64_t rr_snapshot_channel_id(const struct rr_snapshot *snap,
    const char *channel);

/*
 * Borrow the underlying pinned reader for one captured channel (NULL if
 * the channel was absent or the name is unknown).  The returned pointer
 * is owned by the snapshot and remains valid until rr_snapshot_close();
 * use the normal rr_reader_* file/manifest calls on it.
 */
struct rr_reader *rr_snapshot_reader(struct rr_snapshot *snap,
    const char *channel);

/* Per-channel manifest enumeration (same semantics as rr_reader_*). */
size_t rr_snapshot_file_count(const struct rr_snapshot *snap,
    const char *channel);
const char *rr_snapshot_file_path(const struct rr_snapshot *snap,
    const char *channel, size_t index);
uint64_t rr_snapshot_file_size(const struct rr_snapshot *snap,
    const char *channel, size_t index);
const struct rr_manifest *rr_snapshot_manifest(const struct rr_snapshot *snap,
    const char *channel);

/* Open/read one complete file of one channel's captured release. */
FILE *rr_snapshot_open_file(struct rr_snapshot *snap, const char *channel,
    const char *path, struct rr_error *err);
int rr_snapshot_read_all(struct rr_snapshot *snap, const char *channel,
    const char *path, void **out_data, size_t *out_size,
    struct rr_error *err);

/* ------------------------------------------------------------------ */
/* Log compaction and maintenance.                                    */
/* ------------------------------------------------------------------ */

/*
 * Compact the persistent commit log: atomically write a state snapshot
 * containing the current channel map, release registry (including
 * reclamation tombstones) and legacy active pointer, then reset the
 * active log so the already-committed historical records and their
 * bytes are actually reclaimed.  Concurrent commits, snapshots and GC
 * may run meanwhile; the operation takes the same cross-process lock
 * and is safe to call from a background maintenance thread.  It never
 * removes release content (use rr_receiver_gc() for that).
 */
int rr_receiver_compact(struct rr_receiver *rcv, struct rr_error *err);

/*
 * Last committed log sequence number known to this receiver handle
 * (refreshed by commits on this handle and by explicit reads).
 */
uint64_t rr_receiver_txn_seq(const struct rr_receiver *rcv);

/* ------------------------------------------------------------------ */
/* Alternative naming aliases (same semantics as the primary API).    */
/* ------------------------------------------------------------------ */

int rr_channel_batch_commit(struct rr_receiver *rcv,
    const struct rr_channel_op *ops, size_t nops,
    uint64_t *txn_seq, struct rr_error *err);

struct rr_snapshot *rr_snapshot_open_channels(struct rr_receiver *rcv,
    const char *const *channels, size_t nchannels, struct rr_error *err);
struct rr_snapshot *rr_snapshot_open_all_channels(struct rr_receiver *rcv,
    struct rr_error *err);
struct rr_reader *rr_snapshot_get_reader(struct rr_snapshot *snap,
    const char *channel);
int rr_receiver_compact_log(struct rr_receiver *rcv, struct rr_error *err);

#ifdef __cplusplus
}
#endif

#endif /* RELEASE_RECEIVER_H_INCLUDED */
