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
	RR_E_LIBARCHIVE = -12   /* unexpected libarchive failure      */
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

#ifdef __cplusplus
}
#endif

#endif /* RELEASE_RECEIVER_H_INCLUDED */
