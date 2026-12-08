/*
 * rr_channels_tests.c - tests for named channels, atomic batch
 * transactions, multi-channel read snapshots, persistent commit-log
 * compaction, crash/torn-tail recovery and cross-handle concurrency.
 *
 * Fixtures are produced by tests/make_fixtures.py into RR_FIXTURES;
 * per-run receiver roots are created under TMPDIR.
 */
#define _GNU_SOURCE

#include "release_receiver.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

static int tests_run;
static int tests_failed;
static char fixture_dir[4096];
static char work_root[4096];
static const char *name_filter;

#define CHECK(cond, ...) do {						\
	if (!(cond)) {							\
		fprintf(stderr, "FAIL %s:%d: ", __FILE__, __LINE__);	\
		fprintf(stderr, __VA_ARGS__);				\
		fprintf(stderr, "\n");					\
		return -1;						\
	}								\
} while (0)

#define RUN(t) do {							\
	if (name_filter != NULL && strstr(#t, name_filter) == NULL)	\
		break;							\
	tests_run++;							\
	if (t() != 0) {						\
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
	if (fseek(f, 0, SEEK_END) != 0) {
		fclose(f);
		return -1;
	}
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

/* Receive a fixture package through an already-open receiver. */
static int
receive_on(struct rr_receiver *rcv, const struct rr_manifest *m,
    const char *zip_path, size_t chunk, uint64_t *id)
{
	struct rr_session *sess;
	struct rr_error err;
	int rc;

	sess = rr_session_begin(rcv, m, &err);
	if (sess == NULL)
		return -100;
	if (feed_zip(sess, zip_path, chunk) != 0) {
		rr_session_abort(sess);
		return -101;
	}
	if (rr_session_finish(sess, &err) != RR_OK) {
		rr_session_abort(sess);
		return -102;
	}
	rc = rr_session_finalize(sess, id, &err);
	return rc;
}

static long
file_size(const char *path)
{
	struct stat st;

	if (stat(path, &st) != 0)
		return -1;
	return (long)st.st_size;
}

/* Verify every file of a snapshot channel against its manifest and,
 * when content_dir is non-NULL, against the ground-truth tree. */
static int
check_snapshot_channel(struct rr_snapshot *snap, const char *ch,
    const char *content_dir)
{
	size_t n = rr_snapshot_file_count(snap, ch);
	size_t i;

	for (i = 0; i < n; i++) {
		const char *p = rr_snapshot_file_path(snap, ch, i);
		const struct rr_manifest *rm = rr_snapshot_manifest(snap, ch);
		const struct rr_manifest_entry *me = rr_manifest_find(rm, p);
		struct rr_error err;
		void *data;
		size_t size;
		uint8_t digest[RR_DIGEST_SIZE];

		if (p == NULL || me == NULL)
			return -1;
		if (rr_snapshot_read_all(snap, ch, p, &data, &size, &err)
		    != RR_OK)
			return -1;
		sha256_bytes(data, size, digest);
		if (size != me->size ||
		    memcmp(digest, me->digest, RR_DIGEST_SIZE) != 0) {
			free(data);
			return -1;
		}
		if (content_dir != NULL) {
			char *expect_path = path_join(content_dir, p);
			unsigned char *expect_buf = NULL;
			size_t expect_len = 0;
			int ok = read_whole(expect_path, &expect_buf,
			    &expect_len) == 0 && expect_len == size &&
			    memcmp(expect_buf, data, size) == 0;
			free(expect_path);
			free(expect_buf);
			if (!ok) {
				free(data);
				return -1;
			}
		}
		free(data);
	}
	return 0;
}

/* ------------------------------------------------------------------ */
/* Tests.                                                             */
/* ------------------------------------------------------------------ */

static int
test_channel_create_switch_clear(void)
{
	char root[4096];
	char *good = path_join(fixture_dir, "good.zip");
	char *good2 = path_join(fixture_dir, "good2.zip");
	char *c1 = path_join(fixture_dir, "content");
	char *c2 = path_join(fixture_dir, "content2");
	struct rr_manifest *m1 = manifest_from_content(c1);
	struct rr_manifest *m2 = manifest_from_content(c2);
	struct rr_receiver *rcv;
	struct rr_error err;
	uint64_t id = 0, seq = 0;
	struct rr_channel_op batch[3];
	struct rr_reader *r;

	snprintf(root, sizeof(root), "%s/ch-basic", work_root);
	rcv = rr_receiver_open(root, &err);
	CHECK(rcv != NULL, "open: %s", rr_error_message(&err));
	CHECK(receive_on(rcv, m1, good, 0, &id) == RR_OK && id == 1,
	    "receive v1");
	CHECK(receive_on(rcv, m2, good2, 0, &id) == RR_OK && id == 2,
	    "receive v2");

	/* Create three channels in one batch. */
	memset(batch, 0, sizeof(batch));
	batch[0].channel = "test"; batch[0].expect_id = 0; batch[0].target_id = 1;
	batch[1].channel = "staging"; batch[1].expect_id = 0; batch[1].target_id = 2;
	batch[2].channel = "prod"; batch[2].expect_id = 0; batch[2].target_id = 1;
	CHECK(rr_channel_commit(rcv, batch, 3, &seq, &err) == RR_OK,
	    "create batch: %s", rr_error_message(&err));
	CHECK(seq == 3, "create seq %llu", (unsigned long long)seq);
	CHECK(rr_channel_get(rcv, "test") == 1, "test->1");
	CHECK(rr_channel_get(rcv, "staging") == 2, "staging->2");
	CHECK(rr_channel_get(rcv, "prod") == 1, "prod->1");

	/* Swap test/staging in one atomic batch. */
	CHECK(rr_channel_set(rcv, "test", 1, 2, &err) == RR_OK, "test->2");
	CHECK(rr_channel_set(rcv, "staging", 2, 1, &err) == RR_OK,
	    "staging->1");
	CHECK(rr_channel_get(rcv, "test") == 2, "test now 2");
	CHECK(rr_channel_get(rcv, "staging") == 1, "staging now 1");

	/* Readers opened through channels see the right content. */
	r = rr_reader_open_channel(rcv, "test", &err);
	CHECK(r != NULL && rr_reader_release_id(r) == 2, "reader test");
	{
		void *data; size_t size;
		CHECK(rr_reader_read_all(r, "new.txt", &data, &size, &err)
		    == RR_OK, "v2 new.txt");
		CHECK(size == strlen("brand new member\n"), "v2 size");
		free(data);
	}
	rr_reader_close(r);
	r = rr_reader_open_channel(rcv, "staging", &err);
	CHECK(r != NULL && rr_reader_release_id(r) == 1, "reader staging");
	CHECK(rr_reader_file_count(r) == rr_manifest_count(m1), "v1 count");
	rr_reader_close(r);

	/* Clear test. */
	CHECK(rr_channel_set(rcv, "test", 2, 0, &err) == RR_OK, "clear test");
	CHECK(rr_channel_get(rcv, "test") == 0, "test cleared");
	CHECK(rr_reader_open_channel(rcv, "test", &err) == NULL,
	    "reader on cleared channel");

	/* Listing is sorted and complete. */
	{
		char **names; uint64_t *ids; size_t n;
		CHECK(rr_channel_list(rcv, &names, &ids, &n, &err) == RR_OK,
		    "list");
		CHECK(n == 2, "listed %zu channels", n);
		CHECK(strcmp(names[0], "prod") == 0 && ids[0] == 1,
		    "sorted prod first");
		CHECK(strcmp(names[1], "staging") == 0 && ids[1] == 1,
		    "sorted staging");
		rr_channel_list_free(names, ids, n);
	}

	rr_receiver_close(rcv);
	rr_manifest_destroy(m1);
	rr_manifest_destroy(m2);
	free(good); free(good2); free(c1); free(c2);
	return 0;
}

static int
test_batch_atomic_rejection(void)
{
	char root[4096];
	char *good = path_join(fixture_dir, "good.zip");
	char *c1 = path_join(fixture_dir, "content");
	struct rr_manifest *m1 = manifest_from_content(c1);
	struct rr_receiver *rcv;
	struct rr_error err;
	uint64_t id;
	struct rr_channel_op ops[2];

	snprintf(root, sizeof(root), "%s/ch-reject", work_root);
	rcv = rr_receiver_open(root, &err);
	CHECK(rcv != NULL, "open");
	CHECK(receive_on(rcv, m1, good, 0, &id) == RR_OK, "receive");
	CHECK(rr_channel_set(rcv, "test", 0, 1, &err) == RR_OK, "create");

	/* One wrong expectation in a multi-op batch rejects all. */
	memset(ops, 0, sizeof(ops));
	ops[0].channel = "test"; ops[0].expect_id = 1; ops[0].target_id = 1;
	ops[1].channel = "prod"; ops[1].expect_id = 99; ops[1].target_id = 1;
	CHECK(rr_channel_commit(rcv, ops, 2, NULL, &err) == RR_E_CONFLICT,
	    "expected conflict, got %s", rr_status_name(err.code));
	CHECK(strstr(err.message, "expected original release 99") != NULL,
	    "conflict message: %s", err.message);
	CHECK(rr_channel_get(rcv, "test") == 1, "test changed by rejected batch");
	CHECK(rr_channel_get(rcv, "prod") == 0, "prod created by rejected batch");

	/* Non-empty target that does not exist / is not accepted. */
	CHECK(rr_channel_set(rcv, "ghost", 0, 9999, &err)
	    == RR_E_NOT_ACCEPTED, "bad target code %s", rr_status_name(err.code));
	CHECK(rr_channel_get(rcv, "ghost") == 0, "ghost created");

	/* Duplicate channel inside one batch is a usage error. */
	memset(ops, 0, sizeof(ops));
	ops[0].channel = "test"; ops[0].expect_id = 1; ops[0].target_id = 1;
	ops[1].channel = "test"; ops[1].expect_id = 1; ops[1].target_id = 0;
	CHECK(rr_channel_commit(rcv, ops, 2, NULL, &err) == RR_E_BAD_USAGE,
	    "duplicate batch op accepted");
	CHECK(rr_channel_get(rcv, "test") == 1, "test changed");

	/* Invalid channel names. */
	CHECK(rr_channel_set(rcv, "../x", 0, 1, &err) == RR_E_CHANNEL,
	    "dotdot name");
	CHECK(rr_channel_set(rcv, "a/b", 0, 1, &err) == RR_E_CHANNEL,
	    "slash name");
	CHECK(rr_channel_set(rcv, "", 0, 1, &err) == RR_E_CHANNEL,
	    "empty name");
	{
		char longname[140];
		memset(longname, 'a', sizeof(longname) - 1);
		longname[sizeof(longname) - 1] = '\0';
		CHECK(rr_channel_set(rcv, longname, 0, 1, &err)
		    == RR_E_CHANNEL, "overlong name");
	}

	/* NULL/empty arguments. */
	CHECK(rr_channel_commit(rcv, NULL, 0, NULL, &err)
	    == RR_E_BAD_USAGE, "null ops");

	rr_receiver_close(rcv);
	rr_manifest_destroy(m1);
	free(good); free(c1);
	return 0;
}

static int
test_txn_builder(void)
{
	char root[4096];
	char *good = path_join(fixture_dir, "good.zip");
	char *good2 = path_join(fixture_dir, "good2.zip");
	char *c1 = path_join(fixture_dir, "content");
	char *c2 = path_join(fixture_dir, "content2");
	struct rr_manifest *m1 = manifest_from_content(c1);
	struct rr_manifest *m2 = manifest_from_content(c2);
	struct rr_receiver *rcv;
	struct rr_txn *txn;
	struct rr_error err;
	uint64_t id, seq;

	snprintf(root, sizeof(root), "%s/ch-txn", work_root);
	rcv = rr_receiver_open(root, &err);
	CHECK(rcv != NULL, "open");
	CHECK(receive_on(rcv, m1, good, 0, &id) == RR_OK && id == 1, "r1");
	CHECK(receive_on(rcv, m2, good2, 0, &id) == RR_OK && id == 2, "r2");

	/* Aborted builder changes nothing. */
	txn = rr_txn_begin(rcv, &err);
	CHECK(txn != NULL, "txn begin");
	CHECK(rr_txn_add(txn, "test", 0, 1, &err) == RR_OK, "add");
	CHECK(rr_txn_add(txn, "staging", 0, 2, &err) == RR_OK, "add2");
	rr_txn_abort(txn);
	CHECK(rr_channel_get(rcv, "test") == 0, "abort leaked test");
	CHECK(rr_channel_get(rcv, "staging") == 0, "abort leaked staging");

	/* Committed builder applies the whole group. */
	txn = rr_txn_begin(rcv, &err);
	CHECK(rr_txn_add(txn, "test", 0, 1, &err) == RR_OK, "add t");
	CHECK(rr_txn_add(txn, "staging", 0, 2, &err) == RR_OK, "add s");
	CHECK(rr_txn_commit(txn, &seq, &err) == RR_OK,
	    "txn commit: %s", rr_error_message(&err));
	CHECK(seq == 3, "txn seq %llu", (unsigned long long)seq);
	CHECK(rr_channel_get(rcv, "test") == 1, "test");
	CHECK(rr_channel_get(rcv, "staging") == 2, "staging");

	/* A failing add leaves the builder usable? It is consumed by
	 * commit; here commit a conflicting built batch is rejected. */
	txn = rr_txn_begin(rcv, &err);
	CHECK(rr_txn_add(txn, "test", 99, 2, &err) == RR_OK, "add conflict");
	CHECK(rr_txn_commit(txn, NULL, &err) == RR_E_CONFLICT,
	    "built batch conflict");
	CHECK(rr_channel_get(rcv, "test") == 1, "conflict changed state");

	rr_receiver_close(rcv);
	rr_manifest_destroy(m1);
	rr_manifest_destroy(m2);
	free(good); free(good2); free(c1); free(c2);
	return 0;
}

static int
test_snapshot_consistency(void)
{
	char root[4096];
	char *good = path_join(fixture_dir, "good.zip");
	char *good2 = path_join(fixture_dir, "good2.zip");
	char *c1 = path_join(fixture_dir, "content");
	char *c2 = path_join(fixture_dir, "content2");
	struct rr_manifest *m1 = manifest_from_content(c1);
	struct rr_manifest *m2 = manifest_from_content(c2);
	struct rr_receiver *rcv;
	struct rr_snapshot *snap, *snap2;
	struct rr_error err;
	uint64_t id;
	const char *names[4];

	snprintf(root, sizeof(root), "%s/ch-snap", work_root);
	rcv = rr_receiver_open(root, &err);
	CHECK(rcv != NULL, "open");
	CHECK(receive_on(rcv, m1, good, 0, &id) == RR_OK && id == 1, "r1");
	CHECK(receive_on(rcv, m2, good2, 0, &id) == RR_OK && id == 2, "r2");
	CHECK(rr_channel_set(rcv, "test", 0, 1, &err) == RR_OK, "test=1");
	CHECK(rr_channel_set(rcv, "staging", 0, 2, &err) == RR_OK, "stage=2");
	CHECK(rr_channel_set(rcv, "prod", 0, 1, &err) == RR_OK, "prod=1");

	names[0] = "test"; names[1] = "staging"; names[2] = "prod";
	names[3] = "ghost";
	snap = rr_snapshot_open(rcv, names, 4, &err);
	CHECK(snap != NULL, "snapshot open: %s", rr_error_message(&err));
	CHECK(rr_snapshot_channel_count(snap) == 4, "snap count");
	CHECK(rr_snapshot_channel_id(snap, "test") == 1, "snap test id");
	CHECK(rr_snapshot_channel_id(snap, "staging") == 2, "snap stage id");
	CHECK(rr_snapshot_channel_id(snap, "prod") == 1, "snap prod id");
	CHECK(rr_snapshot_channel_id(snap, "ghost") == 0, "absent channel id 0");
	CHECK(rr_snapshot_channel_name(snap, 0) != NULL, "name0");
	CHECK(check_snapshot_channel(snap, "test", c1) == 0, "snap test content");
	CHECK(check_snapshot_channel(snap, "staging", c2) == 0,
	    "snap stage content");
	CHECK(check_snapshot_channel(snap, "prod", c1) == 0, "snap prod content");
	CHECK(rr_snapshot_open_file(snap, "ghost", "a.txt", &err) == NULL,
	    "read absent channel");
	CHECK(rr_snapshot_reader(snap, "test") != NULL, "borrowed reader");
	CHECK(rr_snapshot_reader(snap, "ghost") == NULL, "no reader ghost");

	/* Mutate the world underneath the open snapshot. */
	CHECK(rr_channel_set(rcv, "test", 1, 2, &err) == RR_OK, "switch test");
	CHECK(rr_channel_set(rcv, "staging", 2, 1, &err) == RR_OK,
	    "switch staging");
	CHECK(rr_channel_set(rcv, "prod", 1, 0, &err) == RR_OK, "clear prod");
	CHECK(rr_receiver_gc(rcv, &err) == RR_OK, "gc while snapshot open");

	/* Old snapshot is frozen at the original mapping and content. */
	CHECK(rr_snapshot_channel_id(snap, "test") == 1, "snap test frozen");
	CHECK(rr_snapshot_channel_id(snap, "staging") == 2,
	    "snap stage frozen");
	CHECK(rr_snapshot_channel_id(snap, "prod") == 1, "snap prod frozen");
	CHECK(check_snapshot_channel(snap, "test", c1) == 0,
	    "frozen test content changed");
	CHECK(check_snapshot_channel(snap, "staging", c2) == 0,
	    "frozen stage content changed");
	CHECK(check_snapshot_channel(snap, "prod", c1) == 0,
	    "frozen prod content changed");
	{
		char *rel1 = path_join(root, "rel-1");
		struct stat st;
		CHECK(stat(rel1, &st) == 0, "pinned rel-1 reclaimed");
		free(rel1);
	}
	rr_snapshot_close(snap);

	/* A fresh snapshot sees the new mapping. */
	snap2 = rr_snapshot_open_all(rcv, &err);
	CHECK(snap2 != NULL, "snapshot all");
	CHECK(rr_snapshot_channel_count(snap2) == 2, "new map has 2 channels");
	CHECK(rr_snapshot_channel_id(snap2, "test") == 2, "new test=2");
	CHECK(rr_snapshot_channel_id(snap2, "staging") == 1, "new stage=1");
	CHECK(rr_snapshot_channel_id(snap2, "prod") == 0, "prod gone");
	CHECK(check_snapshot_channel(snap2, "test", c2) == 0, "new test c2");
	CHECK(check_snapshot_channel(snap2, "staging", c1) == 0,
	    "new stage c1");
	rr_snapshot_close(snap2);

	rr_receiver_close(rcv);
	rr_manifest_destroy(m1);
	rr_manifest_destroy(m2);
	free(good); free(good2); free(c1); free(c2);
	return 0;
}

static int
test_restart_and_compaction(void)
{
	char root[4096];
	char *good = path_join(fixture_dir, "good.zip");
	char *good2 = path_join(fixture_dir, "good2.zip");
	char *c1 = path_join(fixture_dir, "content");
	char *c2 = path_join(fixture_dir, "content2");
	struct rr_manifest *m1 = manifest_from_content(c1);
	struct rr_manifest *m2 = manifest_from_content(c2);
	struct rr_receiver *rcv;
	struct rr_snapshot *snap;
	struct rr_error err;
	uint64_t id;
	char *logp, *statep;
	long before, after;
	size_t i;

	snprintf(root, sizeof(root), "%s/ch-restart", work_root);
	rcv = rr_receiver_open(root, &err);
	CHECK(rcv != NULL, "open");
	CHECK(receive_on(rcv, m1, good, 0, &id) == RR_OK && id == 1, "r1");
	CHECK(receive_on(rcv, m2, good2, 0, &id) == RR_OK && id == 2, "r2");
	CHECK(rr_channel_set(rcv, "test", 0, 1, &err) == RR_OK, "t=1");
	CHECK(rr_channel_set(rcv, "staging", 0, 2, &err) == RR_OK, "s=2");

	/* Many alternating CAS flips so the log has real history. */
	for (i = 0; i < 60; i++) {
		uint64_t cur = rr_channel_get(rcv, "test");
		uint64_t want = cur == 1 ? 2 : 1;
		CHECK(rr_channel_set(rcv, "test", cur, want, &err) == RR_OK,
		    "flip %zu: %s", i, rr_error_message(&err));
	}
	CHECK(rr_channel_get(rcv, "test") == 1, "60 flips end at 1");
	rr_receiver_close(rcv);

	/* Reopen: all confirmed state survives. */
	rcv = rr_receiver_open(root, &err);
	CHECK(rcv != NULL, "reopen: %s", rr_error_message(&err));
	CHECK(rr_receiver_active_id(rcv) == 2, "active persisted");
	CHECK(rr_channel_get(rcv, "test") == 1, "test persisted");
	CHECK(rr_channel_get(rcv, "staging") == 2, "staging persisted");
	snap = rr_snapshot_open(rcv, (const char *const[]){"test", "staging"},
	    2, &err);
	CHECK(snap != NULL, "snap after restart");
	CHECK(check_snapshot_channel(snap, "test", c1) == 0, "test content");
	CHECK(check_snapshot_channel(snap, "staging", c2) == 0,
	    "staging content");
	rr_snapshot_close(snap);

	logp = path_join(root, "log/commit.log");
	statep = path_join(root, "log/state");
	before = file_size(logp);
	CHECK(before > 0, "log has history (%ld bytes)", before);

	CHECK(rr_receiver_compact(rcv, &err) == RR_OK,
	    "compact: %s", rr_error_message(&err));
	after = file_size(logp);
	CHECK(after == 0, "historical log not reclaimed: size %ld", after);
	CHECK(file_size(statep) > 0, "state snapshot written");

	/* New legal transaction after compaction works and persists. */
	CHECK(rr_channel_set(rcv, "test", 1, 2, &err) == RR_OK,
	    "commit after compact");
	CHECK(rr_channel_get(rcv, "test") == 2, "test=2 after compact txn");
	rr_receiver_close(rcv);

	rcv = rr_receiver_open(root, &err);
	CHECK(rcv != NULL, "reopen after compact+txn");
	CHECK(rr_channel_get(rcv, "test") == 2,
	    "post-compact txn persisted across reopen");
	CHECK(rr_channel_get(rcv, "staging") == 2, "staging still 2");
	CHECK(rr_receiver_compact(rcv, &err) == RR_OK, "compact 2");
	CHECK(file_size(logp) == 0, "log empty after compact 2");
	CHECK(rr_channel_get(rcv, "test") == 2, "state after compact 2");
	rr_receiver_close(rcv);

	free(logp); free(statep);
	rr_manifest_destroy(m1);
	rr_manifest_destroy(m2);
	free(good); free(good2); free(c1); free(c2);
	return 0;
}

/* Minimal CRC-32 matching the library framing, for crafting a torn
 * record in the recovery test. */
static uint32_t test_crc32(const uint8_t *d, size_t n)
{
	static uint32_t tab[256];
	static int init;
	uint32_t crc = 0xffffffffu;
	size_t i;
	int k;

	if (!init) {
		for (i = 0; i < 256; i++) {
			uint32_t c = (uint32_t)i;
			for (k = 0; k < 8; k++)
				c = (c & 1) ? 0xedb88320u ^ (c >> 1) : c >> 1;
			tab[i] = c;
		}
		init = 1;
	}
	for (i = 0; i < n; i++)
		crc = tab[(crc ^ d[i]) & 0xff] ^ (crc >> 8);
	return crc ^ 0xffffffffu;
}

static void
put_le32(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8);
	p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}
static void
put_le64(uint8_t *p, uint64_t v)
{
	put_le32(p, (uint32_t)v);
	put_le32(p + 4, (uint32_t)(v >> 32));
}

static int
test_torn_log_recovery(void)
{
	char root[4096];
	char *good = path_join(fixture_dir, "good.zip");
	char *good2 = path_join(fixture_dir, "good2.zip");
	char *c1 = path_join(fixture_dir, "content");
	struct rr_manifest *m1 = manifest_from_content(c1);
	struct rr_manifest *m2 = manifest_from_content(
	    path_join(fixture_dir, "content2"));
	struct rr_receiver *rcv;
	struct rr_error err;
	uint64_t id;
	char *logp;
	int lfd;
	uint8_t payload[256];
	uint8_t frame[512];
	size_t plen, partial;
	ssize_t w;

	snprintf(root, sizeof(root), "%s/ch-torn", work_root);
	rcv = rr_receiver_open(root, &err);
	CHECK(rcv != NULL, "open");
	CHECK(receive_on(rcv, m1, good, 0, &id) == RR_OK && id == 1, "r1");
	CHECK(receive_on(rcv, m2, good2, 0, &id) == RR_OK && id == 2, "r2");
	CHECK(rr_channel_set(rcv, "test", 0, 1, &err) == RR_OK, "t=1");
	CHECK(rr_channel_set(rcv, "staging", 0, 2, &err) == RR_OK, "s=2");
	rr_receiver_close(rcv);

	/* Craft a complete COMMIT frame that would switch test 1->2,
	 * then append only its first half to the log: a partial write. */
	logp = path_join(root, "log/commit.log");
	plen = 0;
	/* flags=0 (no active) */
	put_le32(payload + plen, 0); plen += 4;
	/* nadd=0 */
	put_le32(payload + plen, 0); plen += 4;
	/* nops=1 */
	put_le32(payload + plen, 1); plen += 4;
	/* op: namelen=4 "test", expect=1, target=2 */
	payload[plen++] = 4; payload[plen++] = 0; /* u16 low/high */
	memcpy(payload + plen, "test", 4); plen += 4;
	put_le64(payload + plen, 1); plen += 8;
	put_le64(payload + plen, 2); plen += 8;
	CHECK(plen < sizeof(payload), "payload fits");

	memcpy(frame, "RR1L", 4);
	put_le32(frame + 4, (uint32_t)plen);
	put_le64(frame + 8, 1000);	/* seq irrelevant: frame incomplete */
	put_le32(frame + 16, 1);	/* RR_LOG_COMMIT */
	put_le32(frame + 20, test_crc32(payload, plen));
	memcpy(frame + 24, payload, plen);
	partial = 24 + plen / 2;	/* only part of the record hits disk */

	lfd = open(logp, O_WRONLY | O_APPEND, 0600);
	CHECK(lfd >= 0, "open log for torn append");
	w = write(lfd, frame, partial);
	CHECK(w == (ssize_t)partial, "partial write");
	close(lfd);

	/* Reopen: committed state is preserved; the torn txn has no effect. */
	rcv = rr_receiver_open(root, &err);
	CHECK(rcv != NULL, "reopen after torn tail: %s",
	    rr_error_message(&err));
	CHECK(rr_channel_get(rcv, "test") == 1,
	    "torn transaction took effect (test=%llu)",
	    (unsigned long long)rr_channel_get(rcv, "test"));
	CHECK(rr_channel_get(rcv, "staging") == 2, "staging intact");
	CHECK(rr_receiver_active_id(rcv) == 2, "active intact");

	/* A new legal transaction must truncate the torn tail and commit. */
	CHECK(rr_channel_set(rcv, "test", 1, 2, &err) == RR_OK,
	    "new commit after torn tail: %s", rr_error_message(&err));
	CHECK(rr_channel_get(rcv, "test") == 2, "test switched");
	rr_receiver_close(rcv);

	rcv = rr_receiver_open(root, &err);
	CHECK(rcv != NULL, "reopen after repair");
	CHECK(rr_channel_get(rcv, "test") == 2,
	    "repaired commit persisted");
	CHECK(rr_channel_get(rcv, "staging") == 2, "staging still intact");
	{
		struct rr_snapshot *snap = rr_snapshot_open(rcv,
		    (const char *const[]){"test"}, 1, &err);
		CHECK(snap != NULL, "snap after repair");
		CHECK(check_snapshot_channel(snap, "test",
		    path_join(fixture_dir, "content2")) == 0,
		    "repaired test content is v2");
		rr_snapshot_close(snap);
	}
	rr_receiver_close(rcv);

	free(logp);
	rr_manifest_destroy(m1);
	rr_manifest_destroy(m2);
	free(good); free(good2); free(c1);
	return 0;
}

static int
test_reclaimed_not_publishable(void)
{
	char root[4096];
	char *good = path_join(fixture_dir, "good.zip");
	char *good2 = path_join(fixture_dir, "good2.zip");
	struct rr_manifest *m1 = manifest_from_content(
	    path_join(fixture_dir, "content"));
	struct rr_manifest *m2 = manifest_from_content(
	    path_join(fixture_dir, "content2"));
	struct rr_receiver *rcv;
	struct rr_error err;
	uint64_t id;
	char *rel1;
	struct stat st;

	snprintf(root, sizeof(root), "%s/ch-reclaim", work_root);
	rcv = rr_receiver_open(root, &err);
	CHECK(rcv != NULL, "open");
	CHECK(receive_on(rcv, m1, good, 0, &id) == RR_OK && id == 1, "r1");
	CHECK(receive_on(rcv, m2, good2, 0, &id) == RR_OK && id == 2, "r2");
	CHECK(rr_channel_set(rcv, "test", 0, 1, &err) == RR_OK, "t=1");
	/* Move test to 2; rel-1 is now unreferenced (active is rel-2). */
	CHECK(rr_channel_set(rcv, "test", 1, 2, &err) == RR_OK, "t=2");
	rel1 = path_join(root, "rel-1");
	CHECK(stat(rel1, &st) == 0, "rel-1 present before gc");
	CHECK(rr_receiver_gc(rcv, &err) == RR_OK, "gc");
	CHECK(stat(rel1, &st) != 0 && errno == ENOENT, "rel-1 reclaimed");

	/* Rollback to the reclaimed version must be rejected. */
	CHECK(rr_channel_set(rcv, "test", 2, 1, &err)
	    == RR_E_NOT_ACCEPTED, "rollback to reclaimed accepted");
	CHECK(rr_channel_set(rcv, "newch", 0, 1, &err)
	    == RR_E_NOT_ACCEPTED, "create on reclaimed accepted");
	CHECK(rr_reader_open_id(rcv, 1, &err) == NULL,
	    "reader on reclaimed id");
	CHECK(rr_channel_get(rcv, "test") == 2, "test stayed at 2");
	rr_receiver_close(rcv);

	/* Tombstone survives reopen and compaction. */
	rcv = rr_receiver_open(root, &err);
	CHECK(rcv != NULL, "reopen");
	CHECK(rr_channel_set(rcv, "test", 2, 1, &err)
	    == RR_E_NOT_ACCEPTED, "rollback after reopen");
	CHECK(rr_receiver_compact(rcv, &err) == RR_OK, "compact");
	rr_receiver_close(rcv);
	rcv = rr_receiver_open(root, &err);
	CHECK(rcv != NULL, "reopen after compact");
	CHECK(rr_channel_set(rcv, "test", 2, 1, &err)
	    == RR_E_NOT_ACCEPTED, "rollback after compact");
	CHECK(rr_channel_get(rcv, "test") == 2, "test still 2");
	rr_receiver_close(rcv);

	free(rel1);
	rr_manifest_destroy(m1);
	rr_manifest_destroy(m2);
	free(good); free(good2);
	return 0;
}

/* ------------------------------------------------------------------ */
/* Concurrency.                                                       */
/* ------------------------------------------------------------------ */

struct cas_wave_ctx {
	char root[4096];
	char channel[64];
	uint64_t expect;
	uint64_t target;
	pthread_mutex_t lock;
	int ok;
	int conflict;
	int other;
};

static void *
cas_wave_thread(void *arg)
{
	struct cas_wave_ctx *cx = arg;
	struct rr_receiver *rcv;
	struct rr_error err;
	struct rr_channel_op op;
	int rc;

	rcv = rr_receiver_open(cx->root, &err);
	if (rcv == NULL) {
		pthread_mutex_lock(&cx->lock);
		cx->other++;
		pthread_mutex_unlock(&cx->lock);
		return (void *)1;
	}
	memset(&op, 0, sizeof(op));
	op.channel = cx->channel;
	op.expect_id = cx->expect;
	op.target_id = cx->target;
	rc = rr_channel_commit(rcv, &op, 1, NULL, &err);
	pthread_mutex_lock(&cx->lock);
	if (rc == RR_OK)
		cx->ok++;
	else if (rc == RR_E_CONFLICT)
		cx->conflict++;
	else
		cx->other++;
	pthread_mutex_unlock(&cx->lock);
	rr_receiver_close(rcv);
	return NULL;
}

static int
run_cas_wave(const char *root, const char *channel, uint64_t expect,
    uint64_t target, int nthreads, int *ok, int *conflict, int *other)
{
	struct cas_wave_ctx cx;
	pthread_t th[16];
	int i;
	void *res;

	memset(&cx, 0, sizeof(cx));
	snprintf(cx.root, sizeof(cx.root), "%s", root);
	snprintf(cx.channel, sizeof(cx.channel), "%s", channel);
	cx.expect = expect;
	cx.target = target;
	pthread_mutex_init(&cx.lock, NULL);
	CHECK(nthreads <= 16, "wave too large");
	for (i = 0; i < nthreads; i++)
		pthread_create(&th[i], NULL, cas_wave_thread, &cx);
	for (i = 0; i < nthreads; i++) {
		pthread_join(th[i], &res);
		CHECK(res == NULL, "cas wave worker failed to open");
	}
	pthread_mutex_destroy(&cx.lock);
	*ok = cx.ok;
	*conflict = cx.conflict;
	*other = cx.other;
	return 0;
}

static int
test_competing_batches(void)
{
	char root[4096];
	char *good = path_join(fixture_dir, "good.zip");
	char *c1 = path_join(fixture_dir, "content");
	struct rr_manifest *m1 = manifest_from_content(c1);
	struct rr_receiver *rcv;
	struct rr_error err;
	uint64_t id;
	int ok, conflict, other;

	snprintf(root, sizeof(root), "%s/ch-race", work_root);
	rcv = rr_receiver_open(root, &err);
	CHECK(rcv != NULL, "open");
	CHECK(receive_on(rcv, m1, good, 0, &id) == RR_OK, "receive");
	rr_receiver_close(rcv);

	/* Eight independent handles all create the same absent channel:
	 * exactly one batch wins; the rest fail the expectation CAS. */
	CHECK(run_cas_wave(root, "race2", 0, 1, 8,
	    &ok, &conflict, &other) == 0, "create wave");
	CHECK(ok == 1, "create wave: %d ok", ok);
	CHECK(conflict == 7 && other == 0,
	    "create wave outcomes ok=%d conflict=%d other=%d",
	    ok, conflict, other);

	rcv = rr_receiver_open(root, &err);
	CHECK(rcv != NULL, "reopen after create wave");
	CHECK(rr_channel_get(rcv, "race2") == 1, "race2 created once");
	rr_receiver_close(rcv);

	/* Eight handles all clear the existing channel: exactly one wins. */
	CHECK(run_cas_wave(root, "race2", 1, 0, 8,
	    &ok, &conflict, &other) == 0, "clear wave");
	CHECK(ok == 1, "clear wave: %d ok", ok);
	CHECK(conflict == 7 && other == 0,
	    "clear wave outcomes ok=%d conflict=%d other=%d",
	    ok, conflict, other);

	rcv = rr_receiver_open(root, &err);
	CHECK(rcv != NULL, "final reopen");
	CHECK(rr_channel_get(rcv, "race2") == 0, "race2 cleared once");
	rr_receiver_close(rcv);

	rr_manifest_destroy(m1);
	free(good); free(c1);
	return 0;
}

/* ------------------------------------------------------------------ */
/* Big interleaving stress.                                           */
/* ------------------------------------------------------------------ */

struct stress_ctx {
	char root[4096];
	const char *zip1, *zip2;
	struct rr_manifest *m1, *m2;
	int writer_errors;
	int snapshot_errors;
	int gc_errors;
	int compact_errors;
	_Atomic int commits;
};

static void *
stress_writer(void *arg)
{
	struct stress_ctx *cx = arg;
	struct rr_receiver *rcv;
	struct rr_error err;
	int i;

	rcv = rr_receiver_open(cx->root, &err);
	if (rcv == NULL) {
		__atomic_add_fetch(&cx->writer_errors, 1, __ATOMIC_SEQ_CST);
		return (void *)1;
	}
	for (i = 0; i < 120; i++) {
		int attempts;
		for (attempts = 0; attempts < 200; attempts++) {
			uint64_t cur = rr_channel_get(rcv, "race");
			uint64_t want = cur == 1 ? 2 : 1;
			int rc = rr_channel_set(rcv, "race", cur, want, &err);
			if (rc == RR_OK) {
				__atomic_add_fetch(&cx->commits, 1,
				    __ATOMIC_SEQ_CST);
				break;
			}
			if (rc != RR_E_CONFLICT) {
				__atomic_add_fetch(&cx->writer_errors, 1,
				    __ATOMIC_SEQ_CST);
				rr_receiver_close(rcv);
				return (void *)1;
			}
		}
		if (attempts == 200) {
			__atomic_add_fetch(&cx->writer_errors, 1,
			    __ATOMIC_SEQ_CST);
			rr_receiver_close(rcv);
			return (void *)1;
		}
	}
	rr_receiver_close(rcv);
	return NULL;
}

static void *
stress_snapshot_reader(void *arg)
{
	struct stress_ctx *cx = arg;
	struct rr_receiver *rcv;
	struct rr_error err;
	static const char *chans[] = {"race", "a", "b"};
	int i;

	rcv = rr_receiver_open(cx->root, &err);
	if (rcv == NULL) {
		__atomic_add_fetch(&cx->snapshot_errors, 1,
		    __ATOMIC_SEQ_CST);
		return (void *)1;
	}
	for (i = 0; i < 60; i++) {
		struct rr_snapshot *snap = rr_snapshot_open(rcv, chans, 3,
		    &err);
		if (snap == NULL) {
			/* A channel may transiently... all three always
			 * exist in this setup; open failure is an error. */
			__atomic_add_fetch(&cx->snapshot_errors, 1,
			    __ATOMIC_SEQ_CST);
			rr_receiver_close(rcv);
			return (void *)1;
		}
		/* race is 1 or 2; a=1; b=2. Verify digest integrity of
		 * every captured file. */
		if (rr_snapshot_channel_id(snap, "a") != 1 ||
		    rr_snapshot_channel_id(snap, "b") != 2) {
			__atomic_add_fetch(&cx->snapshot_errors, 1,
			    __ATOMIC_SEQ_CST);
			rr_snapshot_close(snap);
			rr_receiver_close(rcv);
			return (void *)1;
		}
		if (check_snapshot_channel(snap, "a", NULL) != 0 ||
		    check_snapshot_channel(snap, "b", NULL) != 0 ||
		    check_snapshot_channel(snap, "race", NULL) != 0) {
			__atomic_add_fetch(&cx->snapshot_errors, 1,
			    __ATOMIC_SEQ_CST);
			rr_snapshot_close(snap);
			rr_receiver_close(rcv);
			return (void *)1;
		}
		rr_snapshot_close(snap);
	}
	rr_receiver_close(rcv);
	return NULL;
}

static void *
stress_gc(void *arg)
{
	struct stress_ctx *cx = arg;
	struct rr_receiver *rcv;
	struct rr_error err;
	int i;

	rcv = rr_receiver_open(cx->root, &err);
	if (rcv == NULL) {
		__atomic_add_fetch(&cx->gc_errors, 1, __ATOMIC_SEQ_CST);
		return (void *)1;
	}
	for (i = 0; i < 40; i++) {
		if (rr_receiver_gc(rcv, &err) != RR_OK) {
			__atomic_add_fetch(&cx->gc_errors, 1,
			    __ATOMIC_SEQ_CST);
			rr_receiver_close(rcv);
			return (void *)1;
		}
		usleep(1000);
	}
	rr_receiver_close(rcv);
	return NULL;
}

static void *
stress_compact(void *arg)
{
	struct stress_ctx *cx = arg;
	struct rr_receiver *rcv;
	struct rr_error err;
	int i;

	rcv = rr_receiver_open(cx->root, &err);
	if (rcv == NULL) {
		__atomic_add_fetch(&cx->compact_errors, 1, __ATOMIC_SEQ_CST);
		return (void *)1;
	}
	for (i = 0; i < 25; i++) {
		if (rr_receiver_compact(rcv, &err) != RR_OK) {
			__atomic_add_fetch(&cx->compact_errors, 1,
			    __ATOMIC_SEQ_CST);
			rr_receiver_close(rcv);
			return (void *)1;
		}
		usleep(2000);
	}
	rr_receiver_close(rcv);
	return NULL;
}

static int
test_interleaved_stress(void)
{
	char root[4096];
	char *good = path_join(fixture_dir, "good.zip");
	char *good2 = path_join(fixture_dir, "good2.zip");
	char *c1 = path_join(fixture_dir, "content");
	char *c2 = path_join(fixture_dir, "content2");
	struct stress_ctx cx;
	struct rr_receiver *rcv;
	struct rr_error err;
	uint64_t id;
	pthread_t w[2], sr[3], gc, cp;
	void *res;
	int i;

	snprintf(root, sizeof(root), "%s/ch-stress", work_root);
	memset(&cx, 0, sizeof(cx));
	snprintf(cx.root, sizeof(cx.root), "%s", root);
	cx.zip1 = good; cx.zip2 = good2;
	cx.m1 = manifest_from_content(c1);
	cx.m2 = manifest_from_content(c2);
	CHECK(cx.m1 != NULL && cx.m2 != NULL, "manifests");

	rcv = rr_receiver_open(root, &err);
	CHECK(rcv != NULL, "open");
	CHECK(receive_on(rcv, cx.m1, good, 0, &id) == RR_OK && id == 1, "r1");
	CHECK(receive_on(rcv, cx.m2, good2, 0, &id) == RR_OK && id == 2, "r2");
	CHECK(rr_channel_set(rcv, "race", 0, 1, &err) == RR_OK, "race=1");
	CHECK(rr_channel_set(rcv, "a", 0, 1, &err) == RR_OK, "a=1");
	CHECK(rr_channel_set(rcv, "b", 0, 2, &err) == RR_OK, "b=2");
	rr_receiver_close(rcv);

	pthread_create(&w[0], NULL, stress_writer, &cx);
	pthread_create(&w[1], NULL, stress_writer, &cx);
	for (i = 0; i < 3; i++)
		pthread_create(&sr[i], NULL, stress_snapshot_reader, &cx);
	pthread_create(&gc, NULL, stress_gc, &cx);
	pthread_create(&cp, NULL, stress_compact, &cx);

	pthread_join(w[0], &res); CHECK(res == NULL, "writer0");
	pthread_join(w[1], &res); CHECK(res == NULL, "writer1");
	for (i = 0; i < 3; i++) {
		pthread_join(sr[i], &res);
		CHECK(res == NULL, "snapshot reader %d", i);
	}
	pthread_join(gc, &res); CHECK(res == NULL, "gc");
	pthread_join(cp, &res); CHECK(res == NULL, "compact");

	CHECK(cx.writer_errors == 0, "writer errors %d", cx.writer_errors);
	CHECK(cx.snapshot_errors == 0, "snapshot errors %d",
	    cx.snapshot_errors);
	CHECK(cx.gc_errors == 0, "gc errors %d", cx.gc_errors);
	CHECK(cx.compact_errors == 0, "compact errors %d",
	    cx.compact_errors);
	CHECK(cx.commits == 240, "commits %d", __atomic_load_n(&cx.commits,
	    __ATOMIC_SEQ_CST));

	/* Final state must reopen cleanly and be fully readable. */
	rcv = rr_receiver_open(root, &err);
	CHECK(rcv != NULL, "final reopen: %s", rr_error_message(&err));
	{
		uint64_t race = rr_channel_get(rcv, "race");
		CHECK(race == 1 || race == 2, "final race=%llu",
		    (unsigned long long)race);
		CHECK(rr_channel_get(rcv, "a") == 1, "a still 1");
		CHECK(rr_channel_get(rcv, "b") == 2, "b still 2");
		{
			struct rr_snapshot *snap = rr_snapshot_open_all(rcv,
			    &err);
			CHECK(snap != NULL, "final snapshot all");
			CHECK(check_snapshot_channel(snap, "race", NULL) == 0,
			    "final race content");
			CHECK(check_snapshot_channel(snap, "a", c1) == 0,
			    "final a content");
			CHECK(check_snapshot_channel(snap, "b", c2) == 0,
			    "final b content");
			rr_snapshot_close(snap);
		}
		/* Log must replay cleanly after all the compactions. */
		CHECK(rr_receiver_compact(rcv, &err) == RR_OK, "final compact");
		CHECK(rr_channel_get(rcv, "race") == race,
		    "race stable after final compact");
	}
	rr_receiver_close(rcv);

	rr_manifest_destroy(cx.m1);
	rr_manifest_destroy(cx.m2);
	free(good); free(good2); free(c1); free(c2);
	return 0;
}

struct hold_ctx {
	char root[4096];
	volatile int stop;
	int gc_errors;
	int compact_errors;
};

static void *
hold_gc_thread(void *arg)
{
	struct hold_ctx *cx = arg;
	struct rr_receiver *rcv;
	struct rr_error err;

	rcv = rr_receiver_open(cx->root, &err);
	if (rcv == NULL) {
		cx->gc_errors++;
		return (void *)1;
	}
	while (!cx->stop) {
		if (rr_receiver_gc(rcv, &err) != RR_OK) {
			cx->gc_errors++;
			break;
		}
		usleep(2000);
	}
	rr_receiver_close(rcv);
	return NULL;
}

static void *
hold_compact_thread(void *arg)
{
	struct hold_ctx *cx = arg;
	struct rr_receiver *rcv;
	struct rr_error err;

	rcv = rr_receiver_open(cx->root, &err);
	if (rcv == NULL) {
		cx->compact_errors++;
		return (void *)1;
	}
	while (!cx->stop) {
		if (rr_receiver_compact(rcv, &err) != RR_OK) {
			cx->compact_errors++;
			break;
		}
		usleep(3000);
	}
	rr_receiver_close(rcv);
	return NULL;
}

static int
test_long_snapshot_vs_maintenance(void)
{
	char root[4096];
	char *good = path_join(fixture_dir, "good.zip");
	char *good2 = path_join(fixture_dir, "good2.zip");
	char *c1 = path_join(fixture_dir, "content");
	struct rr_manifest *m1 = manifest_from_content(c1);
	struct rr_manifest *m2 = manifest_from_content(
	    path_join(fixture_dir, "content2"));
	struct rr_receiver *rcv;
	struct rr_snapshot *snap;
	struct rr_error err;
	uint64_t id;
	pthread_t tgc, tcp;
	struct hold_ctx cx;
	char *rel1;
	struct stat st;
	int k;

	snprintf(root, sizeof(root), "%s/ch-hold", work_root);
	memset(&cx, 0, sizeof(cx));
	snprintf(cx.root, sizeof(cx.root), "%s", root);

	rcv = rr_receiver_open(root, &err);
	CHECK(rcv != NULL, "open");
	CHECK(receive_on(rcv, m1, good, 0, &id) == RR_OK && id == 1, "r1");
	CHECK(receive_on(rcv, m2, good2, 0, &id) == RR_OK && id == 2, "r2");
	CHECK(rr_channel_set(rcv, "ch", 0, 1, &err) == RR_OK, "ch=1");

	/* Long-lived snapshot pins rel-1; the channel then moves to 2. */
	snap = rr_snapshot_open(rcv, (const char *const[]){"ch"}, 1, &err);
	CHECK(snap != NULL, "long snapshot: %s", rr_error_message(&err));
	CHECK(rr_snapshot_channel_id(snap, "ch") == 1, "snap ch=1");

	pthread_create(&tgc, NULL, hold_gc_thread, &cx);
	pthread_create(&tcp, NULL, hold_compact_thread, &cx);

	CHECK(rr_channel_set(rcv, "ch", 1, 2, &err) == RR_OK,
	    "switch under maintenance");

	/* Keep reading the frozen snapshot while maintenance runs. */
	for (k = 0; k < 20; k++) {
		CHECK(check_snapshot_channel(snap, "ch", c1) == 0,
		    "frozen read %d", k);
		usleep(5000);
	}

	cx.stop = 1;
	pthread_join(tgc, NULL);
	pthread_join(tcp, NULL);
	CHECK(cx.gc_errors == 0, "gc thread errors");
	CHECK(cx.compact_errors == 0, "compact thread errors");

	rel1 = path_join(root, "rel-1");
	CHECK(stat(rel1, &st) == 0, "snapshot-pinned rel-1 was collected");
	CHECK(check_snapshot_channel(snap, "ch", c1) == 0,
	    "snapshot content broken after maintenance");
	rr_snapshot_close(snap);

	/* Once the snapshot is gone, GC reclaims rel-1; new state works. */
	CHECK(rr_receiver_gc(rcv, &err) == RR_OK, "final gc");
	CHECK(stat(rel1, &st) != 0 && errno == ENOENT,
	    "rel-1 kept after snapshot close");
	CHECK(rr_channel_get(rcv, "ch") == 2, "ch now 2");
	{
		struct rr_snapshot *s2 = rr_snapshot_open(rcv,
		    (const char *const[]){"ch"}, 1, &err);
		CHECK(s2 != NULL, "new snapshot");
		CHECK(check_snapshot_channel(s2, "ch",
		    path_join(fixture_dir, "content2")) == 0,
		    "ch now serves v2");
		rr_snapshot_close(s2);
	}

	free(rel1);
	rr_receiver_close(rcv);
	rr_manifest_destroy(m1);
	rr_manifest_destroy(m2);
	free(good); free(good2); free(c1);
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
	name_filter = getenv("RR_CHAN_FILTER");
	snprintf(fixture_dir, sizeof(fixture_dir), "%s", fx);
	tmp = getenv("TMPDIR");
	snprintf(work_root, sizeof(work_root), "%s/rr-chan-work-%ld",
	    tmp ? tmp : "/tmp", (long)getpid());
	rmdir(work_root);
	if (mkdir(work_root, 0700) != 0 && errno != EEXIST) {
		perror("mkdir work root");
		return 2;
	}

	RUN(test_channel_create_switch_clear);
	RUN(test_batch_atomic_rejection);
	RUN(test_txn_builder);
	RUN(test_snapshot_consistency);
	RUN(test_restart_and_compaction);
	RUN(test_torn_log_recovery);
	RUN(test_reclaimed_not_publishable);
	RUN(test_competing_batches);
	RUN(test_interleaved_stress);
	RUN(test_long_snapshot_vs_maintenance);

	fprintf(stderr, "\n%d channel tests, %d failures\n",
	    tests_run, tests_failed);
	return tests_failed ? 1 : 0;
}
