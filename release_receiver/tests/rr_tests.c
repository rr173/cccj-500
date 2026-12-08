/*
 * rr_tests.c - integration tests for the verified release receiver.
 *
 * Fixtures are produced by tests/make_fixtures.py into a directory
 * passed through RR_FIXTURES; a per-run receiver root is created under
 * TMPDIR.  Every test gets fresh, empty directories.
 */
#define _GNU_SOURCE

#include "release_receiver.h"

#include <dirent.h>
#include <errno.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int tests_run;
static int tests_failed;
static char fixture_dir[4096];
static char work_root[4096];

#define CHECK(cond, ...) do {						\
	if (!(cond)) {							\
		fprintf(stderr, "FAIL %s:%d: ", __FILE__, __LINE__);	\
		fprintf(stderr, __VA_ARGS__);				\
		fprintf(stderr, "\n");					\
		return -1;						\
	}								\
} while (0)

#define RUN(t) do {							\
	tests_run++;							\
	if (t() != 0) {							\
		tests_failed++;						\
		fprintf(stderr, "  -> %s FAILED\n", #t);		\
	} else {							\
		fprintf(stderr, "  ok %s\n", #t);			\
	}								\
} while (0)

static char *
path_join(const char *a, const char *b)
{
	size_t la = strlen(a);
	char *out = malloc(la + strlen(b) + 2);
	sprintf(out, "%s%s%s", a, la && a[la - 1] == '/' ? "" : "/", b);
	return out;
}

static int
read_whole(const char *path, unsigned char **out, size_t *out_len)
{
	FILE *f = fopen(path, "rb");
	long sz;
	unsigned char *buf;

	if (f == NULL)
		return -1;
	fseek(f, 0, SEEK_END);
	sz = ftell(f);
	rewind(f);
	buf = malloc((size_t)sz + 1);
	if (buf == NULL) {
		fclose(f);
		return -1;
	}
	if (fread(buf, 1, (size_t)sz, f) != (size_t)sz) {
		free(buf);
		fclose(f);
		return -1;
	}
	fclose(f);
	*out = buf;
	*out_len = (size_t)sz;
	return 0;
}

static void
sha256_bytes(const void *data, size_t len, uint8_t out[RR_DIGEST_SIZE])
{
	struct rr_sha256 sha;
	rr_sha256_init(&sha);
	rr_sha256_update(&sha, data, len);
	rr_sha256_final(&sha, out);
}

static int
sha256_file(const char *path, uint8_t out[RR_DIGEST_SIZE])
{
	struct rr_sha256 sha;
	FILE *f;
	char tmp[65536];
	size_t r;

	f = fopen(path, "rb");
	if (f == NULL)
		return -1;
	rr_sha256_init(&sha);
	while ((r = fread(tmp, 1, sizeof(tmp), f)) > 0)
		rr_sha256_update(&sha, tmp, r);
	if (ferror(f)) {
		fclose(f);
		return -1;
	}
	fclose(f);
	rr_sha256_final(&sha, out);
	return 0;
}

/*
 * Build a manifest describing every regular file below content_dir,
 * mapping paths relative to that directory.
 */
static int
collect_manifest(const char *content_dir, const char *rel,
    struct rr_manifest *m)
{
	char *dir = path_join(content_dir, rel);
	DIR *d;
	struct dirent *de;
	int rc = 0;

	d = opendir(dir);
	free(dir);
	if (d == NULL)
		return -1;
	while ((de = readdir(d)) != NULL) {
		char *child_rel, *full;
		struct stat st;
		uint8_t digest[RR_DIGEST_SIZE];

		if (de->d_name[0] == '.')
			continue;
		child_rel = rel[0] ? path_join(rel, de->d_name) :
		    strdup(de->d_name);
		full = path_join(content_dir, child_rel);
		if (lstat(full, &st) != 0) {
			free(child_rel);
			free(full);
			closedir(d);
			return -1;
		}
		if (S_ISDIR(st.st_mode)) {
			rc = collect_manifest(content_dir, child_rel, m);
		} else if (S_ISREG(st.st_mode)) {
			if (sha256_file(full, digest) != 0)
				rc = -1;
			else
				rc = rr_manifest_add(m, child_rel,
				    (uint64_t)st.st_size, digest, NULL);
		}
		free(child_rel);
		free(full);
		if (rc != 0) {
			closedir(d);
			return -1;
		}
	}
	closedir(d);
	return 0;
}

static struct rr_manifest *
manifest_from_content(const char *content_dir)
{
	struct rr_manifest *m = rr_manifest_create();
	if (collect_manifest(content_dir, "", m) != 0) {
		rr_manifest_destroy(m);
		return NULL;
	}
	return m;
}

/* Feed a zip file to a session using a fixed chunk size (0 = whole). */
static int
feed_zip(struct rr_session *sess, const char *zip_path, size_t chunk)
{
	unsigned char *buf;
	size_t len;
	struct rr_error err;

	if (read_whole(zip_path, &buf, &len) != 0)
		return -1;
	if (chunk == 0 || chunk >= len) {
		if (len && rr_session_append(sess, buf, len, &err) != RR_OK) {
			free(buf);
			return -1;
		}
	} else {
		size_t off = 0;
		while (off < len) {
			size_t n = len - off < chunk ? len - off : chunk;
			if (rr_session_append(sess, buf + off, n, &err)
			    != RR_OK) {
				free(buf);
				return -1;
			}
			off += n;
		}
	}
	free(buf);
	return 0;
}

static int
run_reception(const char *root, const struct rr_manifest *m,
    const char *zip_path, size_t chunk, uint64_t *id, struct rr_error *err)
{
	struct rr_receiver *rcv;
	struct rr_session *sess;
	int rc;

	rcv = rr_receiver_open(root, err);
	if (rcv == NULL)
		return -100;
	sess = rr_session_begin(rcv, m, err);
	if (sess == NULL) {
		rr_receiver_close(rcv);
		return -101;
	}
	if (feed_zip(sess, zip_path, chunk) != 0) {
		rr_session_abort(sess);
		rr_receiver_close(rcv);
		return -102;
	}
	if (rr_session_finish(sess, err) != RR_OK) {
		rr_session_abort(sess);
		rr_receiver_close(rcv);
		return -103;
	}
	rc = rr_session_finalize(sess, id, err);
	rr_receiver_close(rcv);
	return rc;
}

/* Verify that everything a reader sees is internally consistent. */
static int
check_reader_consistency(struct rr_reader *r, const char *content_dir)
{
	size_t i, n = rr_reader_file_count(r);
	const struct rr_manifest *rm = rr_reader_manifest(r);

	for (i = 0; i < n; i++) {
		const char *p = rr_reader_file_path(r, i);
		const struct rr_manifest_entry *me;
		struct rr_error err;
		void *data;
		size_t size;
		uint8_t digest[RR_DIGEST_SIZE];
		char *expect_path, *expect_buf = NULL;
		size_t expect_len;

		me = rr_manifest_find(rm, p);
		if (me == NULL)
			return -1;
		if (rr_reader_read_all(r, p, &data, &size, &err) != RR_OK)
			return -1;
		sha256_bytes(data, size, digest);
		if (size != me->size ||
		    memcmp(digest, me->digest, RR_DIGEST_SIZE) != 0) {
			free(data);
			return -1;
		}
		/* Content must equal the ground-truth fixture tree. */
		if (content_dir != NULL) {
			expect_path = path_join(content_dir, p);
			if (read_whole(expect_path, (unsigned char **)
			    &expect_buf, &expect_len) != 0 ||
			    expect_len != size ||
			    memcmp(expect_buf, data, size) != 0) {
				free(expect_path);
				free(expect_buf);
				free(data);
				return -1;
			}
			free(expect_path);
			free(expect_buf);
		}
		free(data);
	}
	return 0;
}

/* ------------------------------------------------------------------ */
/* Tests.                                                             */
/* ------------------------------------------------------------------ */

static int
test_sha256_vectors(void)
{
	uint8_t d[RR_DIGEST_SIZE];
	char hex[RR_DIGEST_HEX_SIZE];

	sha256_bytes("", 0, d);
	rr_digest_to_hex(d, hex);
	CHECK(strcmp(hex,
	    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
	    == 0, "empty string digest wrong: %s", hex);

	sha256_bytes("abc", 3, d);
	rr_digest_to_hex(d, hex);
	CHECK(strcmp(hex,
	    "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
	    == 0, "abc digest wrong: %s", hex);

	/* chunked update must match one-shot */
	{
		struct rr_sha256 s;
		uint8_t d2[RR_DIGEST_SIZE];
		const char *msg = "the quick brown fox jumps over the lazy dog";
		size_t L = strlen(msg);
		size_t k;
		rr_sha256_init(&s);
		for (k = 0; k < L; k++)
			rr_sha256_update(&s, msg + k, 1);
		rr_sha256_final(&s, d2);
		sha256_bytes(msg, L, d);
		CHECK(memcmp(d, d2, RR_DIGEST_SIZE) == 0,
		    "byte-wise SHA-256 mismatch");
	}
	return 0;
}

static int
test_manifest_parse(void)
{
	struct rr_manifest *m = rr_manifest_create();
	struct rr_error err;
	uint8_t d[RR_DIGEST_SIZE];
	char hex[RR_DIGEST_HEX_SIZE];
	const char *text =
	    "# comment line\n"
	    "\n"
	    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	    "\t0\tempty\n"
	    "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
	    "\t3\tabc\n";
	const struct rr_manifest_entry *e;

	CHECK(rr_manifest_parse(m, text, &err) == RR_OK,
	    "valid manifest rejected: %s", rr_error_message(&err));
	CHECK(rr_manifest_count(m) == 2, "count wrong");
	e = rr_manifest_find(m, "abc");
	CHECK(e != NULL && e->size == 3, "abc entry missing");
	rr_digest_from_hex(
	    "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
	    d);
	CHECK(memcmp(e->digest, d, RR_DIGEST_SIZE) == 0, "digest parse");
	rr_digest_to_hex(e->digest, hex);
	CHECK(hex[0] == 'b', "hex conversion");

	/* Malformed lines. */
	CHECK(rr_manifest_parse(m, "nope\tx\ty\n", &err)
	    == RR_E_BAD_MANIFEST, "bad digest accepted");
	CHECK(rr_manifest_parse(m,
	    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	    "\tnotanumber\tx\n", &err) == RR_E_BAD_MANIFEST,
	    "bad length accepted");
	CHECK(rr_manifest_parse(m,
	    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	    "\t0\t../escape\n", &err) == RR_E_BAD_MANIFEST,
	    "unsafe manifest path accepted");
	CHECK(rr_manifest_parse(m,
	    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	    "\t0\tempty\n", &err) == RR_E_BAD_MANIFEST,
	    "duplicate manifest path accepted");
	rr_manifest_destroy(m);
	return 0;
}

static int
test_good_package_chunked(void)
{
	struct rr_manifest *m;
	char *zip = path_join(fixture_dir, "good.zip");
	char *content = path_join(fixture_dir, "content");
	size_t chunks[] = {0, 1, 3, 7, 64, 4096};
	size_t k;

	m = manifest_from_content(content);
	CHECK(m != NULL, "manifest build");
	for (k = 0; k < sizeof(chunks) / sizeof(chunks[0]); k++) {
		char root[4096];
		struct rr_error err;
		struct rr_receiver *rcv;
		struct rr_reader *r;
		uint64_t id = 0;
		int rc;

		snprintf(root, sizeof(root), "%s/good-%zu", work_root, k);
		rc = run_reception(root, m, zip, chunks[k], &id, &err);
		CHECK(rc == RR_OK, "chunk %zu rejected: %s (%s)",
		    chunks[k], rr_status_name(rc), rr_error_message(&err));
		CHECK(id == 1, "first release id should be 1");

		rcv = rr_receiver_open(root, &err);
		CHECK(rcv != NULL, "reopen receiver");
		CHECK(rr_receiver_active_id(rcv) == 1, "active id persisted");
		r = rr_reader_open_active(rcv, &err);
		CHECK(r != NULL, "reader open: %s", rr_error_message(&err));
		CHECK(rr_reader_file_count(r) == rr_manifest_count(m),
		    "file count mismatch");
		CHECK(check_reader_consistency(r, content) == 0,
		    "reader content inconsistent");
		rr_reader_close(r);
		rr_receiver_close(rcv);
	}
	rr_manifest_destroy(m);
	free(zip);
	free(content);
	return 0;
}

static int
test_stored_package(void)
{
	struct rr_manifest *m;
	char *zip = path_join(fixture_dir, "stored.zip");
	char *content = path_join(fixture_dir, "content");
	char root[4096];
	struct rr_error err;
	uint64_t id;
	int rc;

	m = manifest_from_content(content);
	snprintf(root, sizeof(root), "%s/stored", work_root);
	rc = run_reception(root, m, zip, 17, &id, &err);
	CHECK(rc == RR_OK, "stored zip rejected: %s",
	    rr_error_message(&err));
	rr_manifest_destroy(m);
	free(zip);
	free(content);
	return 0;
}

static int
test_directory_entries_allowed(void)
{
	struct rr_manifest *m;
	char *zip = path_join(fixture_dir, "direntry.zip");
	char *content = path_join(fixture_dir, "content");
	char root[4096];
	struct rr_error err;
	uint64_t id;
	int rc;

	m = manifest_from_content(content);
	snprintf(root, sizeof(root), "%s/direntry", work_root);
	rc = run_reception(root, m, zip, 0, &id, &err);
	CHECK(rc == RR_OK, "explicit dir entries rejected: %s",
	    rr_error_message(&err));
	rr_manifest_destroy(m);
	free(zip);
	free(content);
	return 0;
}

static int
test_empty_archive_rejected(void)
{
	struct rr_manifest *m;
	char *zip = path_join(fixture_dir, "empty.zip");
	char *content = path_join(fixture_dir, "content");
	char root[4096];
	struct rr_error err;
	uint64_t id;
	int rc;

	m = manifest_from_content(content);
	snprintf(root, sizeof(root), "%s/empty", work_root);
	rc = run_reception(root, m, zip, 0, &id, &err);
	CHECK(rc == RR_E_MANIFEST, "empty archive accepted, rc=%d %s",
	    rc, rr_error_message(&err));
	{
		struct rr_receiver *rcv = rr_receiver_open(root, &err);
		CHECK(rcv != NULL && rr_receiver_active_id(rcv) == 0,
		    "failed release activated");
		rr_receiver_close(rcv);
	}
	rr_manifest_destroy(m);
	free(zip);
	free(content);
	return 0;
}

static int
test_duplicate_path(void)
{
	struct rr_manifest *m;
	char *zip = path_join(fixture_dir, "dup.zip");
	char *content = path_join(fixture_dir, "content");
	char root[4096];
	struct rr_error err;
	uint64_t id;
	int rc;

	m = manifest_from_content(content);
	snprintf(root, sizeof(root), "%s/dup", work_root);
	rc = run_reception(root, m, zip, 13, &id, &err);
	CHECK(rc == RR_E_DUPLICATE, "expected RR_E_DUPLICATE, got %s: %s",
	    rr_status_name(rc), rr_error_message(&err));
	CHECK(strcmp(err.path, "a.txt") == 0, "error path: '%s'", err.path);
	CHECK(err.archive_offset >= 0, "error offset missing");
	rr_manifest_destroy(m);
	free(zip);
	free(content);
	return 0;
}

static int
test_corrupt_header(void)
{
	struct rr_manifest *m;
	char *zip = path_join(fixture_dir, "corrupt.zip");
	char *content = path_join(fixture_dir, "content");
	char root[4096];
	struct rr_error err;
	uint64_t id;
	int rc;

	m = manifest_from_content(content);
	snprintf(root, sizeof(root), "%s/corrupt", work_root);
	rc = run_reception(root, m, zip, 0, &id, &err);
	CHECK(rc == RR_E_BAD_HEADER || rc == RR_E_TRUNCATED,
	    "expected structural error, got %s: %s",
	    rr_status_name(rc), rr_error_message(&err));
	/* Open-time failure has no member offset; that is legal (-1). */
	CHECK(err.archive_offset == -1 || err.archive_offset >= 0,
	    "offset field invalid: %lld",
	    (long long)err.archive_offset);
	rr_manifest_destroy(m);
	free(zip);
	free(content);

	/* Central-directory corruption surfaces at a member offset. */
	zip = path_join(fixture_dir, "corrupt_cd.zip");
	content = path_join(fixture_dir, "content");
	m = manifest_from_content(content);
	snprintf(root, sizeof(root), "%s/corruptcd", work_root);
	rc = run_reception(root, m, zip, 0, &id, &err);
	CHECK(rc == RR_E_BAD_HEADER || rc == RR_E_TRUNCATED,
	    "corrupt central dir accepted: %s", rr_error_message(&err));
	rr_manifest_destroy(m);
	free(zip);
	free(content);
	return 0;
}

static int
test_truncated_archive(void)
{
	struct rr_manifest *m;
	char *zip = path_join(fixture_dir, "truncated.zip");
	char *content = path_join(fixture_dir, "content");
	char root[4096];
	struct rr_error err;
	uint64_t id;
	int rc;

	m = manifest_from_content(content);
	snprintf(root, sizeof(root), "%s/truncated", work_root);
	rc = run_reception(root, m, zip, 5, &id, &err);
	CHECK(rc != RR_OK, "truncated archive accepted");
	CHECK(rc == RR_E_TRUNCATED || rc == RR_E_BAD_HEADER,
	    "expected truncation/header error, got %s: %s",
	    rr_status_name(rc), rr_error_message(&err));
	{
		struct rr_receiver *rcv = rr_receiver_open(root, &err);
		CHECK(rcv != NULL && rr_receiver_active_id(rcv) == 0,
		    "truncated package activated");
		rr_receiver_close(rcv);
	}
	rr_manifest_destroy(m);
	free(zip);
	free(content);
	return 0;
}

static int
test_tampered_data(void)
{
	struct rr_manifest *m;
	char *zip = path_join(fixture_dir, "tampered.zip");
	char *content = path_join(fixture_dir, "content");
	char root[4096];
	struct rr_error err;
	uint64_t id;
	int rc;

	m = manifest_from_content(content);
	snprintf(root, sizeof(root), "%s/tampered", work_root);
	rc = run_reception(root, m, zip, 0, &id, &err);
	CHECK(rc != RR_OK, "tampered archive accepted");
	CHECK(rc == RR_E_TRUNCATED || rc == RR_E_BAD_HEADER ||
	    rc == RR_E_MANIFEST,
	    "unexpected code %s: %s", rr_status_name(rc),
	    rr_error_message(&err));
	rr_manifest_destroy(m);
	free(zip);
	free(content);
	return 0;
}

static int
test_path_escape(void)
{
	struct rr_manifest *m;
	char *zip = path_join(fixture_dir, "escape.zip");
	char *content = path_join(fixture_dir, "content");
	char root[4096];
	struct rr_error err;
	uint64_t id;
	int rc;

	m = manifest_from_content(content);
	snprintf(root, sizeof(root), "%s/escape", work_root);
	rc = run_reception(root, m, zip, 0, &id, &err);
	CHECK(rc == RR_E_UNSAFE_PATH, "expected unsafe path, got %s: %s",
	    rr_status_name(rc), rr_error_message(&err));
	CHECK(strstr(err.path, "evil") != NULL, "path: %s", err.path);
	rr_manifest_destroy(m);
	free(zip);
	free(content);
	return 0;
}

static int
test_symlink_rejected(void)
{
	struct rr_manifest *m;
	char *zip = path_join(fixture_dir, "symlink.zip");
	char *content = path_join(fixture_dir, "content");
	char root[4096];
	struct rr_error err;
	uint64_t id;
	int rc;

	m = manifest_from_content(content);
	snprintf(root, sizeof(root), "%s/symlink", work_root);
	rc = run_reception(root, m, zip, 0, &id, &err);
	CHECK(rc == RR_E_BAD_ENTRY, "expected bad entry, got %s: %s",
	    rr_status_name(rc), rr_error_message(&err));
	CHECK(strcmp(err.path, "a.link") == 0, "path: %s", err.path);
	rr_manifest_destroy(m);
	free(zip);
	free(content);
	return 0;
}

static int
test_extra_member(void)
{
	struct rr_manifest *m;
	char *zip = path_join(fixture_dir, "extra.zip");
	char *content = path_join(fixture_dir, "content");
	char root[4096];
	struct rr_error err;
	uint64_t id;
	int rc;

	m = manifest_from_content(content);
	snprintf(root, sizeof(root), "%s/extra", work_root);
	rc = run_reception(root, m, zip, 0, &id, &err);
	CHECK(rc == RR_E_MANIFEST, "expected manifest error, got %s: %s",
	    rr_status_name(rc), rr_error_message(&err));
	CHECK(strcmp(err.path, "rogue.txt") == 0, "path: %s", err.path);
	rr_manifest_destroy(m);
	free(zip);
	free(content);
	return 0;
}

static int
test_missing_member(void)
{
	struct rr_manifest *m;
	char *zip = path_join(fixture_dir, "missing.zip");
	char *content = path_join(fixture_dir, "content");
	char root[4096];
	struct rr_error err;
	uint64_t id;
	int rc;

	m = manifest_from_content(content);
	snprintf(root, sizeof(root), "%s/missing", work_root);
	rc = run_reception(root, m, zip, 0, &id, &err);
	CHECK(rc == RR_E_MANIFEST, "expected manifest error, got %s: %s",
	    rr_status_name(rc), rr_error_message(&err));
	CHECK(strcmp(err.path, "bin/blob.bin") == 0, "path: %s", err.path);
	rr_manifest_destroy(m);
	free(zip);
	free(content);
	return 0;
}

static int
test_manifest_mismatches(void)
{
	char *zip = path_join(fixture_dir, "good.zip");
	char *content = path_join(fixture_dir, "content");
	struct rr_manifest *base = manifest_from_content(content);
	struct rr_manifest *m;
	const struct rr_manifest_entry *src;
	size_t i;
	char root[4096];
	struct rr_error err;
	uint64_t id;
	int rc;

	/* Flip one digest byte. */
	m = rr_manifest_create();
	for (i = 0; i < rr_manifest_count(base); i++) {
		uint8_t d[RR_DIGEST_SIZE];
		src = rr_manifest_get(base, i);
		memcpy(d, src->digest, RR_DIGEST_SIZE);
		if (i == 0)
			d[0] ^= 0x01;
		CHECK(rr_manifest_add(m, src->path, src->size, d, NULL)
		    == RR_OK, "manifest add");
	}
	snprintf(root, sizeof(root), "%s/digestmm", work_root);
	rc = run_reception(root, m, zip, 0, &id, &err);
	CHECK(rc == RR_E_MANIFEST, "digest mismatch accepted: %s",
	    rr_error_message(&err));
	CHECK(strstr(err.message, "digest mismatch") != NULL,
	    "message: %s", err.message);
	rr_manifest_destroy(m);

	/* Tamper with the declared length. */
	m = rr_manifest_create();
	for (i = 0; i < rr_manifest_count(base); i++) {
		src = rr_manifest_get(base, i);
		CHECK(rr_manifest_add(m, src->path, src->size + 1,
		    src->digest, NULL) == RR_OK, "manifest add");
	}
	snprintf(root, sizeof(root), "%s/sizemm", work_root);
	rc = run_reception(root, m, zip, 0, &id, &err);
	CHECK(rc == RR_E_MANIFEST, "length mismatch accepted");
	CHECK(strstr(err.message, "length mismatch") != NULL,
	    "message: %s", err.message);
	rr_manifest_destroy(m);

	rr_manifest_destroy(base);
	free(zip);
	free(content);
	return 0;
}

static int
test_finalize_before_finish(void)
{
	char *content = path_join(fixture_dir, "content");
	char root[4096];
	struct rr_manifest *m = manifest_from_content(content);
	struct rr_receiver *rcv;
	struct rr_session *sess;
	struct rr_error err;
	int rc;

	snprintf(root, sizeof(root), "%s/nofinish", work_root);
	rcv = rr_receiver_open(root, &err);
	CHECK(rcv != NULL, "open");
	sess = rr_session_begin(rcv, m, &err);
	CHECK(sess != NULL, "begin");
	rc = rr_session_finalize(sess, NULL, &err);
	CHECK(rc == RR_E_INCOMPLETE, "expected incomplete, got %d", rc);
	/* Session was consumed; receiver still healthy. */
	rr_receiver_close(rcv);
	rr_manifest_destroy(m);
	free(content);
	return 0;
}

static int
test_atomicity_and_visibility(void)
{
	char *good = path_join(fixture_dir, "good.zip");
	char *good2 = path_join(fixture_dir, "good2.zip");
	char *bad = path_join(fixture_dir, "dup.zip");
	char *c1 = path_join(fixture_dir, "content");
	char *c2 = path_join(fixture_dir, "content2");
	char root[4096];
	struct rr_manifest *m1 = manifest_from_content(c1);
	struct rr_manifest *m2 = manifest_from_content(c2);
	struct rr_receiver *rcv;
	struct rr_reader *r1, *r2;
	struct rr_session *sess;
	struct rr_error err;
	uint64_t id;
	int rc;

	snprintf(root, sizeof(root), "%s/atomic", work_root);
	rcv = rr_receiver_open(root, &err);
	CHECK(rcv != NULL, "open");

	/* No release yet. */
	CHECK(rr_reader_open_active(rcv, &err) == NULL,
	    "reader before first release");

	sess = rr_session_begin(rcv, m1, &err);
	CHECK(sess != NULL && feed_zip(sess, good, 37) == 0, "feed good");
	CHECK(rr_session_finish(sess, &err) == RR_OK, "finish");
	CHECK(rr_session_finalize(sess, &id, &err) == RR_OK,
	    "activate: %s", rr_error_message(&err));
	CHECK(id == 1, "id");

	/* Reader pins release 1. */
	r1 = rr_reader_open_active(rcv, &err);
	CHECK(r1 != NULL && rr_reader_release_id(r1) == 1, "reader v1");

	/* Bad package: staging must stay invisible, active stays v1. */
	sess = rr_session_begin(rcv, m1, &err);
	CHECK(sess != NULL && feed_zip(sess, bad, 11) == 0, "feed bad");
	CHECK(rr_session_finish(sess, &err) == RR_OK, "finish bad");
	rc = rr_session_finalize(sess, NULL, &err);
	CHECK(rc == RR_E_DUPLICATE, "bad package code %s",
	    rr_status_name(rc));
	CHECK(rr_receiver_active_id(rcv) == 1, "active changed on failure");
	CHECK(check_reader_consistency(r1, c1) == 0,
	    "old reader saw corrupted view");

	/* Staging directory must be empty afterwards. */
	{
		char *staging = path_join(root, "staging");
		DIR *d = opendir(staging);
		struct dirent *de;
		int leftovers = 0;
		CHECK(d != NULL, "staging dir missing");
		while ((de = readdir(d)) != NULL)
			if (de->d_name[0] != '.')
				leftovers++;
		closedir(d);
		CHECK(leftovers == 0, "%d staging leftovers", leftovers);
		free(staging);
	}

	/* Second valid package activates as release 2. */
	sess = rr_session_begin(rcv, m2, &err);
	CHECK(sess != NULL && feed_zip(sess, good2, 0) == 0, "feed good2");
	CHECK(rr_session_finish(sess, &err) == RR_OK, "finish good2");
	CHECK(rr_session_finalize(sess, &id, &err) == RR_OK, "activate v2");
	CHECK(id == 2, "second id");

	/* Old reader still sees release 1; new reader sees release 2. */
	CHECK(rr_reader_release_id(r1) == 1, "old reader switched release");
	CHECK(check_reader_consistency(r1, c1) == 0, "old content changed");
	r2 = rr_reader_open_active(rcv, &err);
	CHECK(r2 != NULL && rr_reader_release_id(r2) == 2, "reader v2");
	CHECK(rr_reader_file_count(r2) == rr_manifest_count(m2),
	    "v2 file count");
	CHECK(check_reader_consistency(r2, c2) == 0, "v2 content");

	/* A reader cannot open paths outside its release. */
	CHECK(rr_reader_open_file(r2, "../active/manifest.tsv", &err) == NULL,
	    "path traversal through reader accepted");
	CHECK(rr_reader_open_file(r2, "nonexistent", &err) == NULL,
	    "unknown path accepted");

	rr_reader_close(r1);
	rr_reader_close(r2);
	rr_receiver_close(rcv);
	rr_manifest_destroy(m1);
	rr_manifest_destroy(m2);
	free(good); free(good2); free(bad); free(c1); free(c2);
	return 0;
}

static int
test_restart_adoption(void)
{
	char *good = path_join(fixture_dir, "good.zip");
	char *c1 = path_join(fixture_dir, "content");
	char root[4096];
	struct rr_manifest *m1 = manifest_from_content(c1);
	struct rr_error err;
	uint64_t id;
	int rc;

	snprintf(root, sizeof(root), "%s/restart", work_root);
	rc = run_reception(root, m1, good, 29, &id, &err);
	CHECK(rc == RR_OK, "first reception");

	/* Simulate process restart. */
	{
		struct rr_receiver *rcv = rr_receiver_open(root, &err);
		struct rr_reader *r;
		CHECK(rcv != NULL, "reopen");
		CHECK(rr_receiver_active_id(rcv) == 1, "adopted active id");
		r = rr_reader_open_active(rcv, &err);
		CHECK(r != NULL, "adopted reader");
		CHECK(check_reader_consistency(r, c1) == 0,
		    "adopted content wrong");
		rr_reader_close(r);
		rr_receiver_close(rcv);
	}

	/* A later release continues numbering after the adopted id. */
	rc = run_reception(root, m1, good, 0, &id, &err);
	CHECK(rc == RR_OK && id == 2, "id after restart: %llu",
	    (unsigned long long)id);

	rr_manifest_destroy(m1);
	free(good);
	free(c1);
	return 0;
}

static int
test_gc_and_reader_pin(void)
{
	char *good = path_join(fixture_dir, "good.zip");
	char *good2 = path_join(fixture_dir, "good2.zip");
	char *c1 = path_join(fixture_dir, "content");
	char *c2 = path_join(fixture_dir, "content2");
	char root[4096];
	struct rr_manifest *m1 = manifest_from_content(c1);
	struct rr_manifest *m2 = manifest_from_content(c2);
	struct rr_receiver *rcv;
	struct rr_reader *old;
	struct rr_error err;
	uint64_t id;
	char *rel1;
	struct stat st;

	snprintf(root, sizeof(root), "%s/gc", work_root);
	rcv = rr_receiver_open(root, &err);
	CHECK(rcv != NULL, "open");

	CHECK(rr_session_finalize(NULL, NULL, &err) == RR_E_BAD_USAGE,
	    "null session accepted");

	{
		struct rr_session *s = rr_session_begin(rcv, m1, &err);
		CHECK(s != NULL && feed_zip(s, good, 0) == 0, "feed1");
		rr_session_finish(s, &err);
		CHECK(rr_session_finalize(s, &id, &err) == RR_OK, "rel1");
	}
	old = rr_reader_open_active(rcv, &err);
	CHECK(old != NULL, "reader1");
	rel1 = path_join(root, "rel-1");

	{
		struct rr_session *s = rr_session_begin(rcv, m2, &err);
		CHECK(s != NULL && feed_zip(s, good2, 0) == 0, "feed2");
		rr_session_finish(s, &err);
		CHECK(rr_session_finalize(s, &id, &err) == RR_OK, "rel2");
	}
	CHECK(rr_receiver_active_id(rcv) == 2, "active v2");
	CHECK(stat(rel1, &st) == 0, "rel-1 still on disk");

	/* GC while old reader pins release 1: it must survive. */
	CHECK(rr_receiver_gc(rcv, &err) == RR_OK, "gc");
	CHECK(stat(rel1, &st) == 0, "pinned release was removed");
	CHECK(check_reader_consistency(old, c1) == 0, "pinned read broken");

	rr_reader_close(old);
	CHECK(rr_receiver_gc(rcv, &err) == RR_OK, "gc 2");
	CHECK(stat(rel1, &st) != 0 && errno == ENOENT,
	    "unpinned release kept");

	/* Active release is never collected. */
	CHECK(rr_receiver_gc(rcv, &err) == RR_OK, "gc 3");
	{
		char *rel2 = path_join(root, "rel-2");
		CHECK(stat(rel2, &st) == 0, "active release collected");
		free(rel2);
	}
	free(rel1);
	rr_reader_close(rr_reader_open_active(rcv, &err)); /* sanity */
	rr_receiver_close(rcv);
	rr_manifest_destroy(m1);
	rr_manifest_destroy(m2);
	free(good); free(good2); free(c1); free(c2);
	return 0;
}

/* ------------------------------------------------------------------ */
/* Concurrency storm.                                                 */
/* ------------------------------------------------------------------ */

struct storm_ctx {
	struct rr_receiver *rcv;
	const char *good_zip;
	const char *good2_zip;
	const char *bad_zip;
	struct rr_manifest *m1, *m2;
	int iterations;
	int stop;
};

static void *
feeder_thread(void *arg)
{
	struct storm_ctx *cx = arg;
	int i;

	for (i = 0; i < cx->iterations; i++) {
		struct rr_session *s;
		struct rr_error err;
		int use2 = (i & 1);
		s = rr_session_begin(cx->rcv, use2 ? cx->m2 : cx->m1, &err);
		if (s == NULL)
			return (void *)1;
		if (feed_zip(s, use2 ? cx->good2_zip : cx->good_zip,
		    (size_t)(1 + (i % 97))) != 0) {
			rr_session_abort(s);
			return (void *)1;
		}
		rr_session_finish(s, &err);
		rr_session_finalize(s, NULL, &err);
	}
	return NULL;
}

static void *
bad_feeder_thread(void *arg)
{
	struct storm_ctx *cx = arg;
	int i;

	for (i = 0; i < cx->iterations; i++) {
		struct rr_session *s;
		struct rr_error err;
		s = rr_session_begin(cx->rcv, cx->m1, &err);
		if (s == NULL)
			return (void *)1;
		if (feed_zip(s, cx->bad_zip, (size_t)(1 + (i % 53))) != 0) {
			rr_session_abort(s);
			return (void *)1;
		}
		rr_session_finish(s, &err);
		/* Must never succeed. */
		if (rr_session_finalize(s, NULL, &err) == RR_OK)
			return (void *)1;
	}
	return NULL;
}

static void *
reader_thread(void *arg)
{
	struct storm_ctx *cx = arg;
	int i;

	for (i = 0; i < cx->iterations * 4; i++) {
		struct rr_reader *r;
		struct rr_error err;
		r = rr_reader_open_active(cx->rcv, &err);
		if (r == NULL)
			continue; /* no release yet: fine */
		if (check_reader_consistency(r, NULL) != 0) {
			rr_reader_close(r);
			return (void *)1;
		}
		rr_reader_close(r);
	}
	return NULL;
}

static int
test_concurrent_sessions(void)
{
	char root[4096];
	struct storm_ctx cx;
	struct rr_error err;
	pthread_t feeders[2], bads[2], readers[3];
	void *res;
	int i;
	char *good = path_join(fixture_dir, "good.zip");
	char *good2 = path_join(fixture_dir, "good2.zip");
	char *bad = path_join(fixture_dir, "dup.zip");
	char *c1 = path_join(fixture_dir, "content");
	char *c2 = path_join(fixture_dir, "content2");

	snprintf(root, sizeof(root), "%s/storm", work_root);
	memset(&cx, 0, sizeof(cx));
	cx.rcv = rr_receiver_open(root, &err);
	CHECK(cx.rcv != NULL, "open");
	cx.good_zip = good;
	cx.good2_zip = good2;
	cx.bad_zip = bad;
	cx.m1 = manifest_from_content(c1);
	cx.m2 = manifest_from_content(c2);
	cx.iterations = 25;

	for (i = 0; i < 2; i++) {
		pthread_create(&feeders[i], NULL, feeder_thread, &cx);
		pthread_create(&bads[i], NULL, bad_feeder_thread, &cx);
	}
	for (i = 0; i < 3; i++)
		pthread_create(&readers[i], NULL, reader_thread, &cx);

	for (i = 0; i < 2; i++) {
		pthread_join(feeders[i], &res);
		CHECK(res == NULL, "feeder %d failed", i);
		pthread_join(bads[i], &res);
		CHECK(res == NULL, "bad feeder %d saw success", i);
	}
	for (i = 0; i < 3; i++) {
		pthread_join(readers[i], &res);
		CHECK(res == NULL, "reader %d saw inconsistent release", i);
	}

	CHECK(rr_receiver_active_id(cx.rcv) != 0, "nothing activated");
	{
		struct rr_reader *r = rr_reader_open_active(cx.rcv, &err);
		CHECK(r != NULL, "final reader");
		rr_reader_close(r);
	}
	rr_receiver_close(cx.rcv);
	rr_manifest_destroy(cx.m1);
	rr_manifest_destroy(cx.m2);
	free(good); free(good2); free(bad); free(c1); free(c2);
	return 0;
}

static int
test_recovery_after_bad(void)
{
	char *good = path_join(fixture_dir, "good.zip");
	char *bad = path_join(fixture_dir, "truncated.zip");
	char *c1 = path_join(fixture_dir, "content");
	char root[4096];
	struct rr_manifest *m = manifest_from_content(c1);
	struct rr_error err;
	uint64_t id;
	int rc;

	snprintf(root, sizeof(root), "%s/recovery", work_root);
	rc = run_reception(root, m, bad, 3, &id, &err);
	CHECK(rc != RR_OK, "bad accepted");
	rc = run_reception(root, m, bad, 3, &id, &err);
	CHECK(rc != RR_OK, "second bad accepted");
	rc = run_reception(root, m, good, 0, &id, &err);
	CHECK(rc == RR_OK, "good after bad rejected: %s",
	    rr_error_message(&err));
	CHECK(id == 1, "id after recovery");
	rr_manifest_destroy(m);
	free(good); free(bad); free(c1);
	return 0;
}

int
main(void)
{
	const char *fx = getenv("RR_FIXTURES");
	char *tmp;

	if (fx == NULL) {
		fprintf(stderr, "RR_FIXTURES not set\n");
		return 2;
	}
	snprintf(fixture_dir, sizeof(fixture_dir), "%s", fx);
	tmp = getenv("TMPDIR");
	snprintf(work_root, sizeof(work_root), "%s/rr-work-%ld",
	    tmp ? tmp : "/tmp", (long)getpid());
	rmdir(work_root);
	if (mkdir(work_root, 0700) != 0 && errno != EEXIST) {
		perror("mkdir work root");
		return 2;
	}

	RUN(test_sha256_vectors);
	RUN(test_manifest_parse);
	RUN(test_good_package_chunked);
	RUN(test_stored_package);
	RUN(test_directory_entries_allowed);
	RUN(test_empty_archive_rejected);
	RUN(test_duplicate_path);
	RUN(test_corrupt_header);
	RUN(test_truncated_archive);
	RUN(test_tampered_data);
	RUN(test_path_escape);
	RUN(test_symlink_rejected);
	RUN(test_extra_member);
	RUN(test_missing_member);
	RUN(test_manifest_mismatches);
	RUN(test_finalize_before_finish);
	RUN(test_atomicity_and_visibility);
	RUN(test_restart_adoption);
	RUN(test_gc_and_reader_pin);
	RUN(test_concurrent_sessions);
	RUN(test_recovery_after_bad);

	fprintf(stderr, "\n%d tests, %d failures\n",
	    tests_run, tests_failed);
	return tests_failed ? 1 : 0;
}
