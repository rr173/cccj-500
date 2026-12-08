/*
 * rr_sub_tests.c - tests for the durable publish/subscribe delivery
 * layer: named distributor registration, in-order batch delivery with
 * stable publish sequence numbers, acknowledgement rules, cross-
 * restart resume, delivery-record reclamation, GC/compaction
 * interaction and torn-record recovery.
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

static int
dir_exists(const char *path)
{
	struct stat st;
	return stat(path, &st) == 0 && S_ISDIR(st.st_mode);
}

/*
 * Read the number of retained delivery batches inside the compacted
 * state snapshot (format v2).  Returns -1 on a malformed file.
 */
static long
state_file_batch_count(const char *path)
{
	unsigned char *buf;
	size_t len, pos, i;
	uint32_t nrel, nch, nsub, nbat;

	if (read_whole(path, &buf, &len) != 0)
		return -1;
	if (len < 4 + 4 + 8 * 3 + 4 || memcmp(buf, "RRST", 4) != 0) {
		free(buf);
		return -1;
	}
	pos = 4;
	pos += 4;	/* version */
	pos += 8 * 3;	/* seq, next_id, active_id */
	memcpy(&nrel, buf + pos, 4);
	pos += 4 + (size_t)nrel * 9;
	if (pos + 4 > len)
		goto bad;
	memcpy(&nch, buf + pos, 4);
	pos += 4;
	for (i = 0; i < nch; i++) {
		unsigned nl;
		if (pos + 2 > len)
			goto bad;
		nl = buf[pos] | ((unsigned)buf[pos + 1] << 8);
		pos += 2 + nl + 8;
	}
	if (pos + 4 > len)
		goto bad;
	memcpy(&nsub, buf + pos, 4);
	pos += 4;
	for (i = 0; i < nsub; i++) {
		unsigned nl;
		if (pos + 2 > len)
			goto bad;
		nl = buf[pos] | ((unsigned)buf[pos + 1] << 8);
		pos += 2 + nl + 8;
	}
	if (pos + 4 > len)
		goto bad;
	memcpy(&nbat, buf + pos, 4);
	free(buf);
	return (long)nbat;
bad:
	free(buf);
	return -1;
}

/* Verify every file of one view channel against its manifest and,
 * when content_dir is non-NULL, against the ground-truth tree. */
static int
check_view_channel(struct rr_subview *view, const char *ch,
    const char *content_dir)
{
	struct rr_reader *r = rr_subview_reader(view, ch);
	size_t n, i;

	if (r == NULL)
		return -1;
	n = rr_reader_file_count(r);
	for (i = 0; i < n; i++) {
		const char *p = rr_reader_file_path(r, i);
		const struct rr_manifest *rm = rr_reader_manifest(r);
		const struct rr_manifest_entry *me = rr_manifest_find(rm, p);
		struct rr_error err;
		void *data;
		size_t size;
		uint8_t digest[RR_DIGEST_SIZE];

		if (p == NULL || me == NULL)
			return -1;
		if (rr_subview_read_all(view, ch, p, &data, &size, &err)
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

/* Read the pending batch, require exactly one op channel->target, verify
 * its content (when target != 0), then ack it. */
static int
read_and_ack_one(struct rr_receiver *rcv, const char *sub,
    const char *channel, uint64_t expect, uint64_t target,
    const char *content_dir, uint64_t *out_seq)
{
	struct rr_subview *view;
	struct rr_error err;
	uint64_t seq;

	if (rr_sub_read(rcv, sub, &view, &err) != RR_OK || view == NULL)
		return -1;
	seq = rr_subview_seq(view);
	if (rr_subview_op_count(view) != 1)
		goto bad;
	if (strcmp(rr_subview_op_channel(view, 0), channel) != 0)
		goto bad;
	if (rr_subview_op_expect(view, 0) != expect)
		goto bad;
	if (rr_subview_op_target(view, 0) != target)
		goto bad;
	if (target != 0 && check_view_channel(view, channel, content_dir)
	    != 0)
		goto bad;
	if (rr_sub_ack(rcv, sub, seq, &err) != RR_OK)
		goto bad;
	rr_subview_close(view);
	if (out_seq != NULL)
		 *out_seq = seq;
	return 0;
bad:
	rr_subview_close(view);
	return -1;
}

/* ------------------------------------------------------------------ */
/* Tests.                                                             */
/* ------------------------------------------------------------------ */

static int
test_sub_basic_flow(void)
{
	char root[4096];
	char *good = path_join(fixture_dir, "good.zip");
	char *good2 = path_join(fixture_dir, "good2.zip");
	char *c1 = path_join(fixture_dir, "content");
	char *c2 = path_join(fixture_dir, "content2");
	struct rr_manifest *m1 = manifest_from_content(c1);
	struct rr_manifest *m2 = manifest_from_content(c2);
	struct rr_receiver *rcv;
	struct rr_subview *view;
	struct rr_error err;
	uint64_t id, seq, cur;
	struct rr_channel_op batch[2];

	snprintf(root, sizeof(root), "%s/sub-basic", work_root);
	rcv = rr_receiver_open(root, &err);
	CHECK(rcv != NULL, "open: %s", rr_error_message(&err));
	CHECK(receive_on(rcv, m1, good, 0, &id) == RR_OK && id == 1, "r1");
	CHECK(receive_on(rcv, m2, good2, 0, &id) == RR_OK && id == 2, "r2");

	/* Nothing pending before registration commits anything. */
	CHECK(rr_sub_register(rcv, "dist-a", &err) == RR_OK, "register");
	CHECK(rr_sub_cursor(rcv, "dist-a", &cur, &err) == RR_OK && cur == 3,
	    "cursor starts at registration seq, got %llu",
	    (unsigned long long)cur);
	CHECK(rr_sub_read(rcv, "dist-a", &view, &err) == RR_OK &&
	    view == NULL, "empty right after registration");

	/* First publish after registration becomes deliverable. */
	CHECK(rr_channel_set(rcv, "test", 0, 1, &err) == RR_OK, "test=1");
	CHECK(rr_sub_read(rcv, "dist-a", &view, &err) == RR_OK &&
	    view != NULL, "first batch delivered");
	CHECK(rr_subview_seq(view) == 4, "publish seq 4, got %llu",
	    (unsigned long long)rr_subview_seq(view));
	CHECK(rr_subview_op_count(view) == 1, "one op");
	CHECK(strcmp(rr_subview_op_channel(view, 0), "test") == 0, "op ch");
	CHECK(rr_subview_op_expect(view, 0) == 0, "op expect 0 (create)");
	CHECK(rr_subview_op_target(view, 0) == 1, "op target 1");
	CHECK(check_view_channel(view, "test", c1) == 0, "v1 content");

	/* A second read without an ack redelivers the same batch. */
	{
		struct rr_subview *again;
		CHECK(rr_sub_read(rcv, "dist-a", &again, &err) == RR_OK &&
		    again != NULL, "redelivery before ack");
		CHECK(rr_subview_seq(again) == 4, "same batch redelivered");
		rr_subview_close(again);
	}

	/* Acking a different (skipping) seq is rejected. */
	CHECK(rr_sub_ack(rcv, "dist-a", 5, &err) == RR_E_CONFLICT,
	    "skip ack rejected, got %s", rr_status_name(err.code));
	CHECK(rr_sub_ack(rcv, "dist-a", 999, &err) == RR_E_CONFLICT,
	    "unknown ack rejected");
	rr_subview_close(view);

	/* The correct ack unblocks the next batch. */
	CHECK(rr_sub_ack(rcv, "dist-a", 4, &err) == RR_OK, "ack 4");
	CHECK(rr_sub_cursor(rcv, "dist-a", &cur, &err) == RR_OK && cur == 4,
	    "cursor advanced to 4");
	/* Re-sending the most recent ack is a successful no-op. */
	CHECK(rr_sub_ack(rcv, "dist-a", 4, &err) == RR_OK,
	    "idempotent re-ack");
	CHECK(rr_sub_cursor(rcv, "dist-a", &cur, &err) == RR_OK && cur == 4,
	    "cursor unchanged by re-ack");

	/* A two-channel batch publishes both ops as one delivery. */
	memset(batch, 0, sizeof(batch));
	batch[0].channel = "test"; batch[0].expect_id = 1;
	batch[0].target_id = 2;
	batch[1].channel = "staging"; batch[1].expect_id = 0;
	batch[1].target_id = 1;
	CHECK(rr_channel_commit(rcv, batch, 2, &seq, &err) == RR_OK,
	    "two-op batch");
	CHECK(rr_sub_read(rcv, "dist-a", &view, &err) == RR_OK &&
	    view != NULL, "second batch delivered");
	CHECK(rr_subview_seq(view) == seq, "batch seq matches commit seq");
	CHECK(rr_subview_op_count(view) == 2, "two ops");
	CHECK(check_view_channel(view, "test", c2) == 0, "v2 content");
	CHECK(check_view_channel(view, "staging", c1) == 0, "staging v1");
	CHECK(rr_sub_ack(rcv, "dist-a", seq, &err) == RR_OK, "ack batch");
	rr_subview_close(view);

	/* Caught up: explicit empty result. */
	CHECK(rr_sub_read(rcv, "dist-a", &view, &err) == RR_OK &&
	    view == NULL, "empty after all acked");

	rr_receiver_close(rcv);
	rr_manifest_destroy(m1);
	rr_manifest_destroy(m2);
	free(good); free(good2); free(c1); free(c2);
	return 0;
}

static int
test_sub_registration_boundary(void)
{
	char root[4096];
	char *good = path_join(fixture_dir, "good.zip");
	char *good2 = path_join(fixture_dir, "good2.zip");
	char *c1 = path_join(fixture_dir, "content");
	struct rr_manifest *m1 = manifest_from_content(c1);
	char *c2 = path_join(fixture_dir, "content2");
	struct rr_manifest *m2 = manifest_from_content(c2);
	struct rr_receiver *rcv;
	struct rr_subview *view;
	struct rr_error err;
	uint64_t id, cur;

	snprintf(root, sizeof(root), "%s/sub-boundary", work_root);
	rcv = rr_receiver_open(root, &err);
	CHECK(rcv != NULL, "open");
	CHECK(receive_on(rcv, m1, good, 0, &id) == RR_OK && id == 1, "r1");
	CHECK(receive_on(rcv, m2, good2, 0, &id) == RR_OK && id == 2, "r2");

	/* Batches committed before registration are never delivered. */
	CHECK(rr_channel_set(rcv, "test", 0, 1, &err) == RR_OK, "pre-reg");
	CHECK(rr_sub_register(rcv, "late", &err) == RR_OK, "register late");
	CHECK(rr_sub_read(rcv, "late", &view, &err) == RR_OK && view == NULL,
	    "pre-registration batch not delivered");

	/* The first publish after registration is where delivery starts. */
	CHECK(rr_channel_set(rcv, "test", 1, 2, &err) == RR_OK, "post-reg");
	CHECK(rr_sub_read(rcv, "late", &view, &err) == RR_OK && view != NULL,
	    "post-registration batch delivered");
	CHECK(rr_subview_op_expect(view, 0) == 1 &&
	    rr_subview_op_target(view, 0) == 2, "op is 1->2");
	rr_subview_close(view);

	/* Re-registering the same name is a no-op, not a rewind. */
	CHECK(rr_sub_register(rcv, "late", &err) == RR_OK, "re-register");
	CHECK(rr_sub_cursor(rcv, "late", &cur, &err) == RR_OK,
	    "cursor query");
	CHECK(cur == 4, "cursor not rewound by re-register (got %llu)",
	    (unsigned long long)cur);
	CHECK(rr_sub_read(rcv, "late", &view, &err) == RR_OK && view != NULL,
	    "pending batch still there after re-register");
	CHECK(rr_subview_seq(view) == 5, "still the same pending batch");
	rr_subview_close(view);

	rr_receiver_close(rcv);
	rr_manifest_destroy(m1);
	rr_manifest_destroy(m2);
	free(good); free(good2); free(c1); free(c2);
	return 0;
}

static int
test_sub_offline_redelivery(void)
{
	char root[4096];
	char *good = path_join(fixture_dir, "good.zip");
	char *good2 = path_join(fixture_dir, "good2.zip");
	char *c1 = path_join(fixture_dir, "content");
	char *c2 = path_join(fixture_dir, "content2");
	struct rr_manifest *m1 = manifest_from_content(c1);
	struct rr_manifest *m2 = manifest_from_content(c2);
	struct rr_receiver *rcv;
	struct rr_subview *view;
	struct rr_error err;
	uint64_t id;
	char *rel1;

	snprintf(root, sizeof(root), "%s/sub-offline", work_root);
	rel1 = path_join(root, "rel-1");
	rcv = rr_receiver_open(root, &err);
	CHECK(rcv != NULL, "open");
	CHECK(receive_on(rcv, m1, good, 0, &id) == RR_OK && id == 1, "r1");
	CHECK(receive_on(rcv, m2, good2, 0, &id) == RR_OK && id == 2, "r2");
	CHECK(rr_sub_register(rcv, "dist", &err) == RR_OK, "register");

	/* The distributor is offline while the same channel is published
	 * twice; a plain snapshot would only ever show the last state. */
	CHECK(rr_channel_set(rcv, "ch", 0, 1, &err) == RR_OK, "ch=1");
	CHECK(rr_channel_set(rcv, "ch", 1, 2, &err) == RR_OK, "ch=2");

	/* GC must not reclaim rel-1: the pending first batch needs it. */
	CHECK(rr_receiver_gc(rcv, &err) == RR_OK, "gc with pending batch");
	CHECK(dir_exists(rel1), "rel-1 kept for pending delivery");
	rr_receiver_close(rcv);

	/* The distributor comes back (fresh process handle) and reads
	 * both intermediate batches in order, with content. */
	rcv = rr_receiver_open(root, &err);
	CHECK(rcv != NULL, "reopen");
	CHECK(rr_sub_read(rcv, "dist", &view, &err) == RR_OK && view != NULL,
	    "first offline batch delivered");
	CHECK(rr_subview_op_target(view, 0) == 1, "first batch targets 1");
	CHECK(check_view_channel(view, "ch", c1) == 0,
	    "intermediate release content readable");
	CHECK(rr_sub_ack(rcv, "dist", rr_subview_seq(view), &err) == RR_OK,
	    "ack first");
	rr_subview_close(view);

	CHECK(rr_sub_read(rcv, "dist", &view, &err) == RR_OK && view != NULL,
	    "second offline batch delivered");
	CHECK(rr_subview_op_expect(view, 0) == 1 &&
	    rr_subview_op_target(view, 0) == 2, "second batch is 1->2");
	CHECK(check_view_channel(view, "ch", c2) == 0, "v2 content");
	CHECK(rr_sub_ack(rcv, "dist", rr_subview_seq(view), &err) == RR_OK,
	    "ack second");
	rr_subview_close(view);
	CHECK(rr_sub_read(rcv, "dist", &view, &err) == RR_OK && view == NULL,
	    "caught up");

	/* With every reference gone, rel-1 is reclaimable. */
	CHECK(rr_receiver_gc(rcv, &err) == RR_OK, "gc after acks");
	CHECK(!dir_exists(rel1), "rel-1 reclaimed once unreferenced");
	{
		char *rel2 = path_join(root, "rel-2");
		CHECK(dir_exists(rel2), "rel-2 kept (channel)");
		free(rel2);
	}

	rr_receiver_close(rcv);
	rr_manifest_destroy(m1);
	rr_manifest_destroy(m2);
	free(good); free(good2); free(c1); free(c2); free(rel1);
	return 0;
}

static int
test_sub_clear_visible(void)
{
	char root[4096];
	char *good = path_join(fixture_dir, "good.zip");
	char *c1 = path_join(fixture_dir, "content");
	struct rr_manifest *m1 = manifest_from_content(c1);
	struct rr_receiver *rcv;
	struct rr_subview *view;
	struct rr_error err;
	uint64_t id;
	void *data;
	size_t size;

	snprintf(root, sizeof(root), "%s/sub-clear", work_root);
	rcv = rr_receiver_open(root, &err);
	CHECK(rcv != NULL, "open");
	CHECK(receive_on(rcv, m1, good, 0, &id) == RR_OK && id == 1, "r1");
	CHECK(rr_sub_register(rcv, "dist", &err) == RR_OK, "register");
	CHECK(rr_channel_set(rcv, "ch", 0, 1, &err) == RR_OK, "ch=1");
	CHECK(rr_channel_set(rcv, "ch", 1, 0, &err) == RR_OK, "ch cleared");

	/* First delivery: the create. */
	CHECK(read_and_ack_one(rcv, "dist", "ch", 0, 1, c1, NULL) == 0,
	    "create delivered");

	/* Second delivery: the clear is identifiable by target 0. */
	CHECK(rr_sub_read(rcv, "dist", &view, &err) == RR_OK && view != NULL,
	    "clear batch delivered");
	CHECK(rr_subview_op_count(view) == 1, "one op");
	CHECK(rr_subview_op_expect(view, 0) == 1, "clear expects 1");
	CHECK(rr_subview_op_target(view, 0) == 0, "clear has target 0");
	CHECK(rr_subview_reader(view, "ch") == NULL, "no reader for clear");
	CHECK(rr_subview_read_all(view, "ch", "a.txt", &data, &size, &err)
	    == RR_E_BAD_USAGE, "read on cleared channel fails");
	CHECK(rr_subview_open_file(view, "ch", "a.txt", &err) == NULL,
	    "open on cleared channel fails");
	CHECK(rr_sub_ack(rcv, "dist", rr_subview_seq(view), &err) == RR_OK,
	    "ack clear");
	rr_subview_close(view);
	CHECK(rr_sub_read(rcv, "dist", &view, &err) == RR_OK && view == NULL,
	    "caught up");

	rr_receiver_close(rcv);
	rr_manifest_destroy(m1);
	free(good); free(c1);
	return 0;
}

static int
test_sub_multi_independent(void)
{
	char root[4096];
	char *good = path_join(fixture_dir, "good.zip");
	char *good2 = path_join(fixture_dir, "good2.zip");
	char *c1 = path_join(fixture_dir, "content");
	char *c2 = path_join(fixture_dir, "content2");
	struct rr_manifest *m1 = manifest_from_content(c1);
	struct rr_manifest *m2 = manifest_from_content(c2);
	struct rr_receiver *rcv;
	struct rr_subview *view;
	struct rr_error err;
	uint64_t id, curA, curB;
	char **names;
	uint64_t *cursors;
	size_t n, i;

	snprintf(root, sizeof(root), "%s/sub-multi", work_root);
	rcv = rr_receiver_open(root, &err);
	CHECK(rcv != NULL, "open");
	CHECK(receive_on(rcv, m1, good, 0, &id) == RR_OK && id == 1, "r1");
	CHECK(receive_on(rcv, m2, good2, 0, &id) == RR_OK && id == 2, "r2");
	CHECK(rr_sub_register(rcv, "dist-a", &err) == RR_OK, "reg a");
	CHECK(rr_sub_register(rcv, "dist-b", &err) == RR_OK, "reg b");
	CHECK(rr_channel_set(rcv, "ch", 0, 1, &err) == RR_OK, "ch=1");
	CHECK(rr_channel_set(rcv, "ch", 1, 2, &err) == RR_OK, "ch=2");

	/* A consumes both batches; B has not started. */
	CHECK(read_and_ack_one(rcv, "dist-a", "ch", 0, 1, c1, NULL) == 0,
	    "a reads b1");
	CHECK(read_and_ack_one(rcv, "dist-a", "ch", 1, 2, c2, NULL) == 0,
	    "a reads b2");
	CHECK(rr_sub_read(rcv, "dist-a", &view, &err) == RR_OK &&
	    view == NULL, "a caught up");

	/* A's acknowledgements must not advance B. */
	CHECK(rr_sub_cursor(rcv, "dist-a", &curA, &err) == RR_OK, "cursor a");
	CHECK(rr_sub_cursor(rcv, "dist-b", &curB, &err) == RR_OK, "cursor b");
	CHECK(curA > curB, "a ahead of b");
	CHECK(rr_sub_read(rcv, "dist-b", &view, &err) == RR_OK &&
	    view != NULL, "b still gets first batch");
	CHECK(rr_subview_op_target(view, 0) == 1, "b sees batch 1 target");
	CHECK(check_view_channel(view, "ch", c1) == 0, "b reads v1 content");
	CHECK(rr_sub_ack(rcv, "dist-b", rr_subview_seq(view), &err) == RR_OK,
	    "b acks first");
	rr_subview_close(view);
	CHECK(rr_sub_read(rcv, "dist-b", &view, &err) == RR_OK &&
	    view != NULL, "b gets second batch");
	CHECK(rr_subview_op_target(view, 0) == 2, "b sees batch 2 target");
	rr_subview_close(view);

	/* Subscriber listing is sorted and complete. */
	CHECK(rr_sub_list(rcv, &names, &cursors, &n, &err) == RR_OK, "list");
	CHECK(n == 2, "two subscribers");
	CHECK(strcmp(names[0], "dist-a") == 0 && cursors[0] == curA,
	    "a first with its cursor");
	CHECK(strcmp(names[1], "dist-b") == 0 && cursors[1] > curB,
	    "b second; its own ack advanced only its own cursor");
	for (i = 0; i < n; i++)
		free(names[i]);
	free(names);
	free(cursors);

	rr_receiver_close(rcv);
	rr_manifest_destroy(m1);
	rr_manifest_destroy(m2);
	free(good); free(good2); free(c1); free(c2);
	return 0;
}

static int
test_sub_pending_pins_gc(void)
{
	char root[4096];
	char *good = path_join(fixture_dir, "good.zip");
	char *good2 = path_join(fixture_dir, "good2.zip");
	char *c1 = path_join(fixture_dir, "content");
	struct rr_manifest *m1 = manifest_from_content(c1);
	char *c2 = path_join(fixture_dir, "content2");
	struct rr_manifest *m2 = manifest_from_content(c2);
	struct rr_receiver *rcv;
	struct rr_subview *view;
	struct rr_error err;
	uint64_t id;
	char *rel1;

	snprintf(root, sizeof(root), "%s/sub-gc", work_root);
	rel1 = path_join(root, "rel-1");
	rcv = rr_receiver_open(root, &err);
	CHECK(rcv != NULL, "open");
	CHECK(receive_on(rcv, m1, good, 0, &id) == RR_OK && id == 1, "r1");
	CHECK(receive_on(rcv, m2, good2, 0, &id) == RR_OK && id == 2, "r2");
	CHECK(rr_sub_register(rcv, "dist", &err) == RR_OK, "register");
	CHECK(rr_channel_set(rcv, "ch", 0, 1, &err) == RR_OK, "ch=1");
	/* Channel moves on and active points at rel-2: without the
	 * subscription, rel-1 would be unreferenced. */
	CHECK(rr_channel_set(rcv, "ch", 1, 2, &err) == RR_OK, "ch=2");
	CHECK(rr_receiver_active_id(rcv) == 2, "active is 2");

	CHECK(rr_receiver_gc(rcv, &err) == RR_OK, "gc 1");
	CHECK(dir_exists(rel1), "unacknowledged batch keeps rel-1");

	/* Read the first batch; its target stays readable. */
	CHECK(rr_sub_read(rcv, "dist", &view, &err) == RR_OK && view != NULL,
	    "pending batch 1");
	CHECK(check_view_channel(view, "ch", c1) == 0, "v1 still readable");
	CHECK(rr_sub_ack(rcv, "dist", rr_subview_seq(view), &err) == RR_OK,
	    "ack 1");
	rr_subview_close(view);

	/* Still one unacknowledged batch targeting rel-2 only, so after
	 * the next GC rel-1 (no longer referenced by anything) goes. */
	CHECK(rr_receiver_gc(rcv, &err) == RR_OK, "gc 2");
	CHECK(!dir_exists(rel1), "rel-1 reclaimed after its batch was acked");
	CHECK(rr_sub_read(rcv, "dist", &view, &err) == RR_OK && view != NULL,
	    "second batch still deliverable");
	CHECK(rr_subview_op_target(view, 0) == 2, "second batch targets 2");
	CHECK(rr_sub_ack(rcv, "dist", rr_subview_seq(view), &err) == RR_OK,
	    "ack 2");
	rr_subview_close(view);

	rr_receiver_close(rcv);
	rr_manifest_destroy(m1);
	rr_manifest_destroy(m2);
	free(good); free(good2); free(c1); free(c2); free(rel1);
	return 0;
}

static int
test_sub_open_view_pins(void)
{
	char root[4096];
	char *good = path_join(fixture_dir, "good.zip");
	char *good2 = path_join(fixture_dir, "good2.zip");
	char *c1 = path_join(fixture_dir, "content");
	struct rr_manifest *m1 = manifest_from_content(c1);
	char *c2 = path_join(fixture_dir, "content2");
	struct rr_manifest *m2 = manifest_from_content(c2);
	struct rr_receiver *rcv;
	struct rr_subview *view;
	struct rr_error err;
	uint64_t id;
	char *rel1;

	snprintf(root, sizeof(root), "%s/sub-viewpin", work_root);
	rel1 = path_join(root, "rel-1");
	rcv = rr_receiver_open(root, &err);
	CHECK(rcv != NULL, "open");
	CHECK(receive_on(rcv, m1, good, 0, &id) == RR_OK && id == 1, "r1");
	CHECK(receive_on(rcv, m2, good2, 0, &id) == RR_OK && id == 2, "r2");
	CHECK(rr_sub_register(rcv, "dist", &err) == RR_OK, "register");
	CHECK(rr_channel_set(rcv, "ch", 0, 1, &err) == RR_OK, "ch=1");
	CHECK(rr_channel_set(rcv, "ch", 1, 2, &err) == RR_OK, "ch=2");

	/* Open a view on the first batch, then ack it: the open view must
	 * keep its target readable even past the ack and GC. */
	CHECK(rr_sub_read(rcv, "dist", &view, &err) == RR_OK && view != NULL,
	    "view on batch 1");
	CHECK(rr_sub_ack(rcv, "dist", rr_subview_seq(view), &err) == RR_OK,
	    "ack while view open");
	CHECK(rr_receiver_gc(rcv, &err) == RR_OK, "gc with open view");
	CHECK(dir_exists(rel1), "open view pins rel-1");
	CHECK(check_view_channel(view, "ch", c1) == 0,
	    "open view content intact");
	rr_subview_close(view);

	CHECK(rr_receiver_gc(rcv, &err) == RR_OK, "gc after view close");
	CHECK(!dir_exists(rel1), "rel-1 reclaimed once the view closed");

	rr_receiver_close(rcv);
	rr_manifest_destroy(m1);
	rr_manifest_destroy(m2);
	free(good); free(good2); free(c1); free(c2); free(rel1);
	return 0;
}

static int
test_sub_compaction(void)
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
	uint64_t id;
	char *logp, *statep;

	snprintf(root, sizeof(root), "%s/sub-compact", work_root);
	logp = path_join(root, "log/commit.log");
	statep = path_join(root, "log/state");
	rcv = rr_receiver_open(root, &err);
	CHECK(rcv != NULL, "open");
	CHECK(receive_on(rcv, m1, good, 0, &id) == RR_OK && id == 1, "r1");
	CHECK(receive_on(rcv, m2, good2, 0, &id) == RR_OK && id == 2, "r2");
	CHECK(rr_sub_register(rcv, "fast", &err) == RR_OK, "reg fast");
	CHECK(rr_sub_register(rcv, "slow", &err) == RR_OK, "reg slow");
	CHECK(rr_channel_set(rcv, "ch", 0, 1, &err) == RR_OK, "b1");
	CHECK(rr_channel_set(rcv, "ch", 1, 2, &err) == RR_OK, "b2");
	CHECK(rr_channel_set(rcv, "ch", 2, 1, &err) == RR_OK, "b3");

	/* fast consumes everything; slow is stuck before batch 2. */
	CHECK(read_and_ack_one(rcv, "fast", "ch", 0, 1, c1, NULL) == 0,
	    "fast b1");
	CHECK(read_and_ack_one(rcv, "fast", "ch", 1, 2, c2, NULL) == 0,
	    "fast b2");
	CHECK(read_and_ack_one(rcv, "fast", "ch", 2, 1, c1, NULL) == 0,
	    "fast b3");
	CHECK(read_and_ack_one(rcv, "slow", "ch", 0, 1, c1, NULL) == 0,
	    "slow b1");

	/* Compaction frees the fully-acknowledged batch 1 even though
	 * slow still sits before the later batches. */
	CHECK(rr_receiver_compact(rcv, &err) == RR_OK, "compact 1");
	CHECK(file_size(logp) == 0, "log reclaimed");
	CHECK(state_file_batch_count(statep) == 2,
	    "only the two unacked batches retained, got %ld",
	    state_file_batch_count(statep));
	rr_receiver_close(rcv);

	/* After a restart slow keeps its place and finishes the log. */
	rcv = rr_receiver_open(root, &err);
	CHECK(rcv != NULL, "reopen");
	CHECK(read_and_ack_one(rcv, "slow", "ch", 1, 2, c2, NULL) == 0,
	    "slow b2 after compact");
	CHECK(read_and_ack_one(rcv, "slow", "ch", 2, 1, c1, NULL) == 0,
	    "slow b3 after compact");

	/* Everything acknowledged: the next compaction frees all
	 * remaining delivery records. */
	CHECK(rr_receiver_compact(rcv, &err) == RR_OK, "compact 2");
	CHECK(state_file_batch_count(statep) == 0,
	    "all delivery records freed, got %ld",
	    state_file_batch_count(statep));
	CHECK(file_size(logp) == 0, "log empty");

	/* Positions survive compaction; new publishes still deliver. */
	{
		struct rr_subview *view;
		CHECK(rr_sub_read(rcv, "fast", &view, &err) == RR_OK &&
		    view == NULL, "fast stays caught up");
		CHECK(rr_channel_set(rcv, "ch", 1, 2, &err) == RR_OK, "b4");
		CHECK(read_and_ack_one(rcv, "fast", "ch", 1, 2, c2, NULL)
		    == 0, "fast b4");
		CHECK(read_and_ack_one(rcv, "slow", "ch", 1, 2, c2, NULL)
		    == 0, "slow b4");
	}
	rr_receiver_close(rcv);

	rr_manifest_destroy(m1);
	rr_manifest_destroy(m2);
	free(good); free(good2); free(c1); free(c2);
	free(logp); free(statep);
	return 0;
}

/* Minimal CRC-32 matching the library framing, for crafting torn
 * records in the recovery test. */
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
put_le16(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8);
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
test_sub_torn_records(void)
{
	char root[4096];
	char *good = path_join(fixture_dir, "good.zip");
	char *good2 = path_join(fixture_dir, "good2.zip");
	char *c1 = path_join(fixture_dir, "content");
	struct rr_manifest *m1 = manifest_from_content(c1);
	char *c2 = path_join(fixture_dir, "content2");
	struct rr_manifest *m2 = manifest_from_content(c2);
	struct rr_receiver *rcv;
	struct rr_subview *view;
	struct rr_error err;
	uint64_t id, cur;
	char *logp;
	int lfd;
	uint8_t payload[256];
	uint8_t frame[512];
	size_t plen, partial;
	ssize_t w;

	snprintf(root, sizeof(root), "%s/sub-torn", work_root);
	logp = path_join(root, "log/commit.log");
	rcv = rr_receiver_open(root, &err);
	CHECK(rcv != NULL, "open");
	CHECK(receive_on(rcv, m1, good, 0, &id) == RR_OK && id == 1, "r1");
	CHECK(receive_on(rcv, m2, good2, 0, &id) == RR_OK && id == 2, "r2");
	CHECK(rr_sub_register(rcv, "dist", &err) == RR_OK, "register");
	CHECK(rr_channel_set(rcv, "ch", 0, 1, &err) == RR_OK, "ch=1");
	CHECK(read_and_ack_one(rcv, "dist", "ch", 0, 1, c1, NULL) == 0,
	    "deliver+ack first batch");
	rr_receiver_close(rcv);

	/* Craft a complete SUB_ACK frame acknowledging a publish that was
	 * never made (seq 77), then append only part of it: a torn ack
	 * must not skip the pending batch. */
	plen = 0;
	put_le16(payload + plen, 4); plen += 2;
	memcpy(payload + plen, "dist", 4); plen += 4;
	put_le64(payload + plen, 77); plen += 8;
	memcpy(frame, "RR1L", 4);
	put_le32(frame + 4, (uint32_t)plen);
	put_le64(frame + 8, 1000);
	put_le32(frame + 16, 4);	/* RR_LOG_SUB_ACK */
	put_le32(frame + 20, test_crc32(payload, plen));
	memcpy(frame + 24, payload, plen);
	partial = 24 + plen / 2;
	lfd = open(logp, O_WRONLY | O_APPEND, 0600);
	CHECK(lfd >= 0, "open log");
	w = write(lfd, frame, partial);
	CHECK(w == (ssize_t)partial, "torn ack written");
	close(lfd);

	/* Also append half of a COMMIT frame that would publish ch -> 2:
	 * a torn publish must not enter delivery. */
	plen = 0;
	put_le32(payload + plen, 0); plen += 4;		/* flags */
	put_le32(payload + plen, 0); plen += 4;		/* nadd */
	put_le32(payload + plen, 1); plen += 4;		/* nops */
	put_le16(payload + plen, 2); plen += 2;
	memcpy(payload + plen, "ch", 2); plen += 2;
	put_le64(payload + plen, 1); plen += 8;		/* expect */
	put_le64(payload + plen, 2); plen += 8;		/* target */
	memcpy(frame, "RR1L", 4);
	put_le32(frame + 4, (uint32_t)plen);
	put_le64(frame + 8, 1001);
	put_le32(frame + 16, 1);	/* RR_LOG_COMMIT */
	put_le32(frame + 20, test_crc32(payload, plen));
	memcpy(frame + 24, payload, plen);
	partial = 24 + plen / 2;
	lfd = open(logp, O_WRONLY | O_APPEND, 0600);
	CHECK(lfd >= 0, "open log 2");
	w = write(lfd, frame, partial);
	CHECK(w == (ssize_t)partial, "torn publish written");
	close(lfd);

	/* Reopen: the confirmed ack is intact, the torn records had no
	 * effect, and the subscriber is caught up (nothing pending). */
	rcv = rr_receiver_open(root, &err);
	CHECK(rcv != NULL, "reopen: %s", rr_error_message(&err));
	CHECK(rr_sub_cursor(rcv, "dist", &cur, &err) == RR_OK && cur == 4,
	    "torn ack did not move the cursor (got %llu)",
	    (unsigned long long)cur);
	CHECK(rr_sub_read(rcv, "dist", &view, &err) == RR_OK && view == NULL,
	    "torn publish not delivered");
	CHECK(rr_channel_get(rcv, "ch") == 1, "torn publish had no effect");

	/* Normal operation resumes: a real publish is delivered and a
	 * real ack truncates the torn tails. */
	CHECK(rr_channel_set(rcv, "ch", 1, 2, &err) == RR_OK,
	    "publish after torn tails");
	CHECK(rr_sub_read(rcv, "dist", &view, &err) == RR_OK && view != NULL,
	    "real publish delivered");
	CHECK(rr_subview_op_target(view, 0) == 2, "targets 2");
	CHECK(rr_sub_ack(rcv, "dist", rr_subview_seq(view), &err) == RR_OK,
	    "ack after torn tails");
	rr_subview_close(view);
	rr_receiver_close(rcv);

	rcv = rr_receiver_open(root, &err);
	CHECK(rcv != NULL, "reopen 2");
	CHECK(rr_sub_read(rcv, "dist", &view, &err) == RR_OK && view == NULL,
	    "caught up after repair");
	CHECK(rr_channel_get(rcv, "ch") == 2, "ch=2 durable");
	rr_receiver_close(rcv);

	rr_manifest_destroy(m1);
	rr_manifest_destroy(m2);
	free(good); free(good2); free(c1); free(c2); free(logp);
	return 0;
}

static int
test_sub_unknown_and_usage(void)
{
	char root[4096];
	char *good = path_join(fixture_dir, "good.zip");
	char *c1 = path_join(fixture_dir, "content");
	struct rr_manifest *m1 = manifest_from_content(c1);
	struct rr_receiver *rcv;
	struct rr_subview *view;
	struct rr_error err;
	uint64_t id, cur;

	snprintf(root, sizeof(root), "%s/sub-usage", work_root);
	rcv = rr_receiver_open(root, &err);
	CHECK(rcv != NULL, "open");
	CHECK(receive_on(rcv, m1, good, 0, &id) == RR_OK && id == 1, "r1");

	/* Unknown subscriber names. */
	CHECK(rr_sub_read(rcv, "ghost", &view, &err) == RR_E_SUB,
	    "read unknown: %s", rr_status_name(err.code));
	CHECK(rr_sub_ack(rcv, "ghost", 1, &err) == RR_E_SUB, "ack unknown");
	CHECK(rr_sub_cursor(rcv, "ghost", &cur, &err) == RR_E_SUB,
	    "cursor unknown");

	/* Invalid names. */
	CHECK(rr_sub_register(rcv, "../x", &err) == RR_E_CHANNEL, "dotdot");
	CHECK(rr_sub_register(rcv, "a/b", &err) == RR_E_CHANNEL, "slash");
	CHECK(rr_sub_register(rcv, "", &err) == RR_E_CHANNEL, "empty");
	CHECK(rr_sub_register(rcv, NULL, &err) == RR_E_CHANNEL, "null name");

	/* Bad output pointers. */
	CHECK(rr_sub_read(rcv, "ghost", NULL, &err) == RR_E_BAD_USAGE,
	    "null out view");
	CHECK(rr_sub_cursor(rcv, "ghost", NULL, &err) == RR_E_BAD_USAGE,
	    "null out seq");

	/* Register, then acking with no batch pending is a conflict. */
	CHECK(rr_sub_register(rcv, "dist", &err) == RR_OK, "register");
	CHECK(rr_sub_ack(rcv, "dist", 42, &err) == RR_E_CONFLICT,
	    "ack with nothing pending");
	/* Acking the registration point itself is an idempotent no-op. */
	CHECK(rr_sub_cursor(rcv, "dist", &cur, &err) == RR_OK && cur > 0,
	    "cursor");
	CHECK(rr_sub_ack(rcv, "dist", cur, &err) == RR_OK,
	    "ack at cursor is a no-op");

	rr_receiver_close(rcv);
	rr_manifest_destroy(m1);
	free(good); free(c1);
	return 0;
}

static int
test_sub_state_v1_compat(void)
{
	char root[4096];
	char *good = path_join(fixture_dir, "good.zip");
	char *good2 = path_join(fixture_dir, "good2.zip");
	char *c1 = path_join(fixture_dir, "content");
	struct rr_manifest *m1 = manifest_from_content(c1);
	char *c2 = path_join(fixture_dir, "content2");
	struct rr_manifest *m2 = manifest_from_content(c2);
	struct rr_receiver *rcv;
	struct rr_error err;
	uint64_t id;
	char *statep, *logp;
	uint8_t buf[1024];
	size_t n = 0;
	int fd;

	snprintf(root, sizeof(root), "%s/sub-v1state", work_root);
	statep = path_join(root, "log/state");
	logp = path_join(root, "log/commit.log");
	rcv = rr_receiver_open(root, &err);
	CHECK(rcv != NULL, "open");
	CHECK(receive_on(rcv, m1, good, 0, &id) == RR_OK && id == 1, "r1");
	CHECK(receive_on(rcv, m2, good2, 0, &id) == RR_OK && id == 2, "r2");
	CHECK(rr_channel_set(rcv, "test", 0, 1, &err) == RR_OK, "test=1");
	CHECK(rr_channel_set(rcv, "staging", 0, 2, &err) == RR_OK, "st=2");
	rr_receiver_close(rcv);

	/* Replace the state snapshot with an equivalent pre-subscription
	 * format (version 1: no subscriber/batch sections) and reset the
	 * log, as a compacted store written by an older binary would
	 * look. */
	memcpy(buf + n, "RRST", 4); n += 4;
	put_le32(buf + n, 1); n += 4;		/* state version 1 */
	put_le64(buf + n, 4); n += 8;		/* seq */
	put_le64(buf + n, 3); n += 8;		/* next_id */
	put_le64(buf + n, 2); n += 8;		/* active_id */
	put_le32(buf + n, 2); n += 4;		/* two releases */
	put_le64(buf + n, 1); n += 8; buf[n++] = 0;
	put_le64(buf + n, 2); n += 8; buf[n++] = 0;
	put_le32(buf + n, 2); n += 4;		/* two channels */
	put_le16(buf + n, 4); n += 2;
	memcpy(buf + n, "test", 4); n += 4;
	put_le64(buf + n, 1); n += 8;
	put_le16(buf + n, 7); n += 2;
	memcpy(buf + n, "staging", 7); n += 7;
	put_le64(buf + n, 2); n += 8;
	put_le32(buf + n, test_crc32(buf, n)); n += 4;
	fd = open(statep, O_WRONLY | O_CREAT | O_TRUNC, 0600);
	CHECK(fd >= 0, "open state for rewrite");
	CHECK(write(fd, buf, n) == (ssize_t)n, "write v1 state");
	close(fd);
	fd = open(logp, O_WRONLY | O_CREAT | O_TRUNC, 0600);
	CHECK(fd >= 0, "open log for truncate");
	close(fd);

	/* The v1 snapshot is adopted: channels and active survive, the
	 * subscriber registry simply starts empty. */
	rcv = rr_receiver_open(root, &err);
	CHECK(rcv != NULL, "reopen v1 state: %s", rr_error_message(&err));
	CHECK(rr_channel_get(rcv, "test") == 1, "test survived v1 upgrade");
	CHECK(rr_channel_get(rcv, "staging") == 2, "staging survived");
	CHECK(rr_receiver_active_id(rcv) == 2, "active survived");
	{
		struct rr_subview *view;
		CHECK(rr_sub_read(rcv, "dist", &view, &err) == RR_E_SUB,
		    "no subscribers in a v1 store");
	}
	CHECK(rr_sub_register(rcv, "dist", &err) == RR_OK, "register");
	CHECK(rr_channel_set(rcv, "test", 1, 2, &err) == RR_OK, "flip");
	CHECK(read_and_ack_one(rcv, "dist", "test", 1, 2, c2, NULL) == 0,
	    "delivery works after v1 upgrade");
	CHECK(rr_receiver_compact(rcv, &err) == RR_OK, "compact to v2");
	rr_receiver_close(rcv);

	rcv = rr_receiver_open(root, &err);
	CHECK(rcv != NULL, "reopen after v2 compact");
	CHECK(rr_channel_get(rcv, "test") == 2, "flip durable");
	{
		struct rr_subview *view;
		uint64_t cur;
		CHECK(rr_sub_cursor(rcv, "dist", &cur, &err) == RR_OK &&
		    cur == 6, "cursor durable (got %llu)",
		    (unsigned long long)cur);
		CHECK(rr_sub_read(rcv, "dist", &view, &err) == RR_OK &&
		    view == NULL, "caught up");
	}
	rr_receiver_close(rcv);

	rr_manifest_destroy(m1);
	rr_manifest_destroy(m2);
	free(good); free(good2); free(c1); free(c2);
	free(statep); free(logp);
	return 0;
}

/* ------------------------------------------------------------------ */
/* Interleaved stress: 2 publishers, 2 subscribers, GC + compaction.   */
/* ------------------------------------------------------------------ */

struct sub_stress_ctx {
	char root[4096];
	const char *c1, *c2;		/* ground-truth content dirs */
	int publisher_errors;
	int subscriber_errors;
	int gc_errors;
	int compact_errors;
	_Atomic int commits;
	_Atomic int delivered;
};

#define SUB_STRESS_ROUNDS 60

static void *
sub_stress_publisher(void *arg)
{
	struct sub_stress_ctx *cx = arg;
	struct rr_receiver *rcv;
	struct rr_error err;
	int i;

	rcv = rr_receiver_open(cx->root, &err);
	if (rcv == NULL) {
		__atomic_add_fetch(&cx->publisher_errors, 1, __ATOMIC_SEQ_CST);
		return (void *)1;
	}
	for (i = 0; i < SUB_STRESS_ROUNDS; i++) {
		int attempts;
		for (attempts = 0; attempts < 300; attempts++) {
			uint64_t cur = rr_channel_get(rcv, "race");
			uint64_t want = cur == 1 ? 2 : 1;
			int rc = rr_channel_set(rcv, "race", cur, want, &err);
			if (rc == RR_OK) {
				__atomic_add_fetch(&cx->commits, 1,
				    __ATOMIC_SEQ_CST);
				break;
			}
			if (rc != RR_E_CONFLICT) {
				__atomic_add_fetch(&cx->publisher_errors, 1,
				    __ATOMIC_SEQ_CST);
				rr_receiver_close(rcv);
				return (void *)1;
			}
		}
		if (attempts == 300) {
			__atomic_add_fetch(&cx->publisher_errors, 1,
			    __ATOMIC_SEQ_CST);
			rr_receiver_close(rcv);
			return (void *)1;
		}
	}
	rr_receiver_close(rcv);
	return NULL;
}

struct sub_consumer_arg {
	struct sub_stress_ctx *cx;
	const char *name;
};

static void *
sub_stress_consumer(void *arg)
{
	struct sub_consumer_arg *ca = arg;
	struct sub_stress_ctx *cx = ca->cx;
	struct rr_receiver *rcv;
	struct rr_error err;
	uint64_t last_seq = 0;
	int got = 0;

	rcv = rr_receiver_open(cx->root, &err);
	if (rcv == NULL) {
		__atomic_add_fetch(&cx->subscriber_errors, 1,
		    __ATOMIC_SEQ_CST);
		return (void *)1;
	}
	while (got < SUB_STRESS_ROUNDS * 2) {
		struct rr_subview *view;
		uint64_t seq, target;

		if (rr_sub_read(rcv, ca->name, &view, &err) != RR_OK) {
			__atomic_add_fetch(&cx->subscriber_errors, 1,
			    __ATOMIC_SEQ_CST);
			rr_receiver_close(rcv);
			return (void *)1;
		}
		if (view == NULL) {
			/* Caught up for now; wait for more publishes. */
			if (__atomic_load_n(&cx->commits, __ATOMIC_SEQ_CST)
			    >= SUB_STRESS_ROUNDS * 2)
				break;
			usleep(1000);
			continue;
		}
		seq = rr_subview_seq(view);
		if (seq <= last_seq || rr_subview_op_count(view) != 1) {
			__atomic_add_fetch(&cx->subscriber_errors, 1,
			    __ATOMIC_SEQ_CST);
			rr_subview_close(view);
			rr_receiver_close(rcv);
			return (void *)1;
		}
		target = rr_subview_op_target(view, 0);
		if (check_view_channel(view, "race",
		    target == 1 ? cx->c1 : cx->c2) != 0) {
			__atomic_add_fetch(&cx->subscriber_errors, 1,
			    __ATOMIC_SEQ_CST);
			rr_subview_close(view);
			rr_receiver_close(rcv);
			return (void *)1;
		}
		if (rr_sub_ack(rcv, ca->name, seq, &err) != RR_OK) {
			__atomic_add_fetch(&cx->subscriber_errors, 1,
			    __ATOMIC_SEQ_CST);
			rr_subview_close(view);
			rr_receiver_close(rcv);
			return (void *)1;
		}
		rr_subview_close(view);
		last_seq = seq;
		got++;
		__atomic_add_fetch(&cx->delivered, 1, __ATOMIC_SEQ_CST);
	}
	rr_receiver_close(rcv);
	return NULL;
}

static void *
sub_stress_gc(void *arg)
{
	struct sub_stress_ctx *cx = arg;
	struct rr_receiver *rcv;
	struct rr_error err;
	int i;

	rcv = rr_receiver_open(cx->root, &err);
	if (rcv == NULL) {
		__atomic_add_fetch(&cx->gc_errors, 1, __ATOMIC_SEQ_CST);
		return (void *)1;
	}
	for (i = 0; i < 30; i++) {
		if (rr_receiver_gc(rcv, &err) != RR_OK) {
			__atomic_add_fetch(&cx->gc_errors, 1,
			    __ATOMIC_SEQ_CST);
			rr_receiver_close(rcv);
			return (void *)1;
		}
		usleep(2000);
	}
	rr_receiver_close(rcv);
	return NULL;
}

static void *
sub_stress_compact(void *arg)
{
	struct sub_stress_ctx *cx = arg;
	struct rr_receiver *rcv;
	struct rr_error err;
	int i;

	rcv = rr_receiver_open(cx->root, &err);
	if (rcv == NULL) {
		__atomic_add_fetch(&cx->compact_errors, 1, __ATOMIC_SEQ_CST);
		return (void *)1;
	}
	for (i = 0; i < 20; i++) {
		if (rr_receiver_compact(rcv, &err) != RR_OK) {
			__atomic_add_fetch(&cx->compact_errors, 1,
			    __ATOMIC_SEQ_CST);
			rr_receiver_close(rcv);
			return (void *)1;
		}
		usleep(3000);
	}
	rr_receiver_close(rcv);
	return NULL;
}

static int
test_sub_interleaved_stress(void)
{
	char root[4096];
	char *good = path_join(fixture_dir, "good.zip");
	char *good2 = path_join(fixture_dir, "good2.zip");
	char *c1 = path_join(fixture_dir, "content");
	char *c2 = path_join(fixture_dir, "content2");
	struct sub_stress_ctx cx;
	struct sub_consumer_arg ca[2];
	struct rr_manifest *m1 = manifest_from_content(c1);
	struct rr_manifest *m2 = manifest_from_content(c2);
	struct rr_receiver *rcv;
	struct rr_error err;
	uint64_t id;
	pthread_t pub[2], cons[2], tgc, tcp;
	void *res;
	int i;

	snprintf(root, sizeof(root), "%s/sub-stress", work_root);
	memset(&cx, 0, sizeof(cx));
	snprintf(cx.root, sizeof(cx.root), "%s", root);
	cx.c1 = c1;
	cx.c2 = c2;

	rcv = rr_receiver_open(root, &err);
	CHECK(rcv != NULL, "open");
	CHECK(receive_on(rcv, m1, good, 0, &id) == RR_OK && id == 1, "r1");
	CHECK(receive_on(rcv, m2, good2, 0, &id) == RR_OK && id == 2, "r2");
	/* Permanent channels keep both flip targets referenced so GC
	 * never pulls a release the publishers still flip between.  These
	 * commits and the initial race binding predate registration, so
	 * exactly the publishers' 2*SUB_STRESS_ROUNDS flips are
	 * delivered. */
	CHECK(rr_channel_set(rcv, "keep-a", 0, 1, &err) == RR_OK, "keep-a");
	CHECK(rr_channel_set(rcv, "keep-b", 0, 2, &err) == RR_OK, "keep-b");
	CHECK(rr_channel_set(rcv, "race", 0, 1, &err) == RR_OK, "race=1");
	CHECK(rr_sub_register(rcv, "dist-1", &err) == RR_OK, "reg 1");
	CHECK(rr_sub_register(rcv, "dist-2", &err) == RR_OK, "reg 2");
	rr_receiver_close(rcv);

	ca[0].cx = &cx; ca[0].name = "dist-1";
	ca[1].cx = &cx; ca[1].name = "dist-2";

	for (i = 0; i < 2; i++)
		pthread_create(&pub[i], NULL, sub_stress_publisher, &cx);
	for (i = 0; i < 2; i++)
		pthread_create(&cons[i], NULL, sub_stress_consumer, &ca[i]);
	pthread_create(&tgc, NULL, sub_stress_gc, &cx);
	pthread_create(&tcp, NULL, sub_stress_compact, &cx);

	for (i = 0; i < 2; i++) {
		pthread_join(pub[i], &res);
		CHECK(res == NULL, "publisher %d", i);
	}
	for (i = 0; i < 2; i++) {
		pthread_join(cons[i], &res);
		CHECK(res == NULL, "consumer %d", i);
	}
	pthread_join(tgc, &res); CHECK(res == NULL, "gc");
	pthread_join(tcp, &res); CHECK(res == NULL, "compact");

	CHECK(cx.publisher_errors == 0, "publisher errors %d",
	    cx.publisher_errors);
	CHECK(cx.subscriber_errors == 0, "subscriber errors %d",
	    cx.subscriber_errors);
	CHECK(cx.gc_errors == 0, "gc errors %d", cx.gc_errors);
	CHECK(cx.compact_errors == 0, "compact errors %d", cx.compact_errors);
	/* Every commit was delivered to both subscribers, in order. */
	CHECK(__atomic_load_n(&cx.commits, __ATOMIC_SEQ_CST) ==
	    SUB_STRESS_ROUNDS * 2, "commits %d",
	    __atomic_load_n(&cx.commits, __ATOMIC_SEQ_CST));
	CHECK(__atomic_load_n(&cx.delivered, __ATOMIC_SEQ_CST) ==
	    SUB_STRESS_ROUNDS * 4, "deliveries %d",
	    __atomic_load_n(&cx.delivered, __ATOMIC_SEQ_CST));

	/* Final state: both subscribers caught up, everything consistent
	 * after the interleaved maintenance. */
	rcv = rr_receiver_open(root, &err);
	CHECK(rcv != NULL, "final reopen: %s", rr_error_message(&err));
	{
		struct rr_subview *view;
		uint64_t race = rr_channel_get(rcv, "race");
		CHECK(race == 1 || race == 2, "final race=%llu",
		    (unsigned long long)race);
		CHECK(rr_sub_read(rcv, "dist-1", &view, &err) == RR_OK &&
		    view == NULL, "dist-1 caught up");
		CHECK(rr_sub_read(rcv, "dist-2", &view, &err) == RR_OK &&
		    view == NULL, "dist-2 caught up");
		CHECK(rr_receiver_compact(rcv, &err) == RR_OK, "final compact");
		{
			char *statep = path_join(root, "log/state");
			CHECK(state_file_batch_count(statep) == 0,
			    "all delivery records freed");
			free(statep);
		}
		CHECK(rr_receiver_gc(rcv, &err) == RR_OK, "final gc");
		/* Both releases stay referenced by the permanent channels;
		 * every subscription reference is gone. */
		CHECK(rr_receiver_release_count(rcv) == 2,
		    "only channel-referenced releases retained, got %zu",
		    rr_receiver_release_count(rcv));
	}
	rr_receiver_close(rcv);

	rr_manifest_destroy(m1);
	rr_manifest_destroy(m2);
	free(good); free(good2); free(c1); free(c2);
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
	name_filter = getenv("RR_SUB_FILTER");
	snprintf(fixture_dir, sizeof(fixture_dir), "%s", fx);
	tmp = getenv("TMPDIR");
	snprintf(work_root, sizeof(work_root), "%s/rr-sub-work-%ld",
	    tmp ? tmp : "/tmp", (long)getpid());
	rmdir(work_root);
	if (mkdir(work_root, 0700) != 0 && errno != EEXIST) {
		perror("mkdir work root");
		return 2;
	}

	RUN(test_sub_basic_flow);
	RUN(test_sub_registration_boundary);
	RUN(test_sub_offline_redelivery);
	RUN(test_sub_clear_visible);
	RUN(test_sub_multi_independent);
	RUN(test_sub_pending_pins_gc);
	RUN(test_sub_open_view_pins);
	RUN(test_sub_compaction);
	RUN(test_sub_torn_records);
	RUN(test_sub_unknown_and_usage);
	RUN(test_sub_state_v1_compat);
	RUN(test_sub_interleaved_stress);

	fprintf(stderr, "\n%d subscription tests, %d failures\n",
	    tests_run, tests_failed);
	return tests_failed ? 1 : 0;
}
