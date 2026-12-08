/*
 * rrtool - command line front end for the verified release receiver.
 *
 *   rrtool manifest  <dir>
 *       Emit a manifest (sha256  size  path) for the regular files
 *       under <dir>, sorted by path.
 *
 *   rrtool receive   <root> <manifest> <zip>
 *       Feed <zip> to a new session in chunks (RR_CHUNK bytes,
 *       default 4096) and activate it when it verifies.
 *
 *   rrtool list      <root>
 *       Show the active release id and its files.
 *
 *   rrtool cat       <root> <relative-path>
 *       Stream one verified file of the active release to stdout.
 *
 *   rrtool gc        <root>
 *       Remove unreferenced old releases.
 *
 *   rrtool channels  <root>
 *       List named channels and the release each points at.
 *
 *   rrtool channel   <root> <name> <expect-id> <target-id>
 *       Commit one compare-and-swap channel operation; use 0 for
 *       expect (channel absent) or target (clear the channel).
 *
 *   rrtool batch     <root> <ops-file>
 *       Commit a batch of channel CAS operations.  Each non-comment
 *       line is "<name>\t<expect>\t<target>" (tabs or spaces).
 *
 *   rrtool compact   <root>
 *       Compact the commit log into a state snapshot.
 *
 *   rrtool snaplist  <root> [channel ...]
 *       Open a read snapshot over the given channels (all channels if
 *       none are named) and print each captured release id.
 *
 *   rrtool snapcat   <root> <channel> <relative-path>
 *       Open a snapshot over <channel> and stream one of its files.
 *
 *   rrtool subreg    <root> <name>
 *       Register a distributor subscription (idempotent).
 *
 *   rrtool subread   <root> <name>
 *       Print the subscriber's earliest unacknowledged batch: a first
 *       line "seq<TAB>n" followed by "channel<TAB>expect<TAB>target"
 *       lines, or "empty" when nothing is pending.
 *
 *   rrtool suback    <root> <name> <publish-seq>
 *       Acknowledge the pending batch by its publish sequence number.
 *
 *   rrtool subcat    <root> <name> <channel> <relative-path>
 *       Stream one file of a channel's target release from the
 *       subscriber's pending batch view.
 *
 *   rrtool subs      <root>
 *       List registered subscribers and their positions.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "release_receiver.h"

#include <dirent.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

static char *path_join2(const char *a, const char *b);

/* Recursively add every regular file below dir, relative to root. */
static int
manifest_walk(struct rr_manifest *m, const char *root, const char *rel)
{
	char *dir = path_join2(root, rel);
	DIR *d;
	struct dirent *de;

	d = opendir(dir);
	free(dir);
	if (d == NULL) {
		fprintf(stderr, "opendir %s/%s: %s\n", root, rel,
		    strerror(errno));
		return 1;
	}
	while ((de = readdir(d)) != NULL) {
		char *child_rel, *full;
		struct stat st;
		struct rr_sha256 sha;
		uint8_t digest[RR_DIGEST_SIZE];
		char buf[65536];
		FILE *f;
		size_t total = 0, r;
		struct rr_error err;

		if (de->d_name[0] == '.')
			continue;
		child_rel = rel[0] ? path_join2(rel, de->d_name) :
		    strdup(de->d_name);
		full = path_join2(root, child_rel);
		if (lstat(full, &st) != 0) {
			fprintf(stderr, "stat %s: %s\n", full,
			    strerror(errno));
			free(child_rel);
			free(full);
			closedir(d);
			return 1;
		}
		if (S_ISDIR(st.st_mode)) {
			int rc = manifest_walk(m, root, child_rel);
			free(child_rel);
			free(full);
			if (rc != 0) {
				closedir(d);
				return 1;
			}
			continue;
		}
		if (!S_ISREG(st.st_mode)) {
			free(child_rel);
			free(full);
			continue;
		}
		f = fopen(full, "rb");
		if (f == NULL) {
			fprintf(stderr, "open %s: %s\n", full,
			    strerror(errno));
			free(child_rel);
			free(full);
			closedir(d);
			return 1;
		}
		rr_sha256_init(&sha);
		while ((r = fread(buf, 1, sizeof(buf), f)) > 0) {
			rr_sha256_update(&sha, buf, r);
			total += r;
		}
		fclose(f);
		rr_sha256_final(&sha, digest);
		if (rr_manifest_add(m, child_rel, total, digest, &err)
		    != RR_OK) {
			fprintf(stderr, "manifest add %s: %s\n",
			    child_rel, rr_error_message(&err));
			free(child_rel);
			free(full);
			closedir(d);
			return 1;
		}
		free(child_rel);
		free(full);
	}
	closedir(d);
	return 0;
}

static char *
path_join2(const char *a, const char *b)
{
	size_t la = strlen(a);
	char *out = malloc(la + strlen(b) + 2);

	if (out == NULL)
		return NULL;
	sprintf(out, "%s%s%s", a, la && a[la - 1] == '/' ? "" : "/", b);
	return out;
}

static int
tool_manifest(int argc, char **argv)
{
	struct rr_manifest *m = rr_manifest_create();
	size_t i;

	if (argc != 1) {
		fprintf(stderr, "usage: rrtool manifest <dir>\n");
		return 2;
	}
	if (manifest_walk(m, argv[0], "") != 0) {
		rr_manifest_destroy(m);
		return 1;
	}
	{
		char hex[RR_DIGEST_HEX_SIZE];
		for (i = 0; i < rr_manifest_count(m); i++) {
			const struct rr_manifest_entry *e =
			    rr_manifest_get(m, i);
			rr_digest_to_hex(e->digest, hex);
			printf("%s\t%llu\t%s\n", hex,
			    (unsigned long long)e->size, e->path);
		}
	}
	rr_manifest_destroy(m);
	return 0;
}

static int
feed_file_chunked(struct rr_session *sess, const char *zip_path,
    size_t chunk)
{
	FILE *f;
	char *buf;
	size_t r;
	struct rr_error err;
	int rc = 0;

	f = fopen(zip_path, "rb");
	if (f == NULL) {
		fprintf(stderr, "open %s: %s\n", zip_path, strerror(errno));
		return 1;
	}
	buf = malloc(chunk);
	if (buf == NULL) {
		fclose(f);
		return 1;
	}
	while ((r = fread(buf, 1, chunk, f)) > 0) {
		if (rr_session_append(sess, buf, r, &err) != RR_OK) {
			fprintf(stderr, "append failed: %s\n",
			    rr_error_message(&err));
			rc = 1;
			goto out;
		}
	}
	if (ferror(f)) {
		fprintf(stderr, "read error on %s\n", zip_path);
		rc = 1;
	}
out:
	free(buf);
	fclose(f);
	return rc;
}

static int
tool_receive(int argc, char **argv)
{
	struct rr_receiver *rcv;
	struct rr_manifest *m;
	struct rr_session *sess;
	struct rr_error err;
	uint64_t id;
	size_t chunk = 4096;
	const char *env;
	int rc;

	if (argc != 3) {
		fprintf(stderr, "usage: rrtool receive <root> "
		    "<manifest> <zip>\n");
		return 2;
	}
	env = getenv("RR_CHUNK");
	if (env != NULL && *env != '\0') {
		long v = strtol(env, NULL, 10);
		if (v > 0)
			chunk = (size_t)v;
	}
	rcv = rr_receiver_open(argv[0], &err);
	if (rcv == NULL) {
		fprintf(stderr, "receiver open: %s\n",
		    rr_error_message(&err));
		return 1;
	}
	m = rr_manifest_create();
	if (rr_manifest_load(m, argv[1], &err) != RR_OK) {
		fprintf(stderr, "manifest load: %s\n",
		    rr_error_message(&err));
		rr_manifest_destroy(m);
		rr_receiver_close(rcv);
		return 1;
	}
	sess = rr_session_begin(rcv, m, &err);
	rr_manifest_destroy(m);
	if (sess == NULL) {
		fprintf(stderr, "session begin: %s\n",
		    rr_error_message(&err));
		rr_receiver_close(rcv);
		return 1;
	}
	if (feed_file_chunked(sess, argv[2], chunk) != 0) {
		rr_session_abort(sess);
		rr_receiver_close(rcv);
		return 1;
	}
	if (rr_session_finish(sess, &err) != RR_OK) {
		fprintf(stderr, "finish: %s\n", rr_error_message(&err));
		rr_session_abort(sess);
		rr_receiver_close(rcv);
		return 1;
	}
	rc = rr_session_finalize(sess, &id, &err);
	if (rc != RR_OK) {
		fprintf(stderr, "REJECTED %s", rr_status_name(rc));
		if (err.path[0])
			fprintf(stderr, " path=%s", err.path);
		if (err.archive_offset >= 0)
			fprintf(stderr, " offset=%lld",
			    (long long)err.archive_offset);
		fprintf(stderr, ": %s\n", rr_error_message(&err));
		rr_receiver_close(rcv);
		return 1;
	}
	printf("activated release %llu\n", (unsigned long long)id);
	rr_receiver_close(rcv);
	return 0;
}

static int
tool_list(int argc, char **argv)
{
	struct rr_receiver *rcv;
	struct rr_reader *r;
	struct rr_error err;
	size_t i;

	if (argc != 1) {
		fprintf(stderr, "usage: rrtool list <root>\n");
		return 2;
	}
	rcv = rr_receiver_open(argv[0], &err);
	if (rcv == NULL) {
		fprintf(stderr, "receiver open: %s\n",
		    rr_error_message(&err));
		return 1;
	}
	r = rr_reader_open_active(rcv, &err);
	if (r == NULL) {
		printf("no active release\n");
		rr_receiver_close(rcv);
		return 0;
	}
	printf("release %llu, %zu files:\n",
	    (unsigned long long)rr_reader_release_id(r),
	    rr_reader_file_count(r));
	for (i = 0; i < rr_reader_file_count(r); i++)
		printf("  %10llu  %s\n",
		    (unsigned long long)rr_reader_file_size(r, i),
		    rr_reader_file_path(r, i));
	rr_reader_close(r);
	rr_receiver_close(rcv);
	return 0;
}

static int
tool_cat(int argc, char **argv)
{
	struct rr_receiver *rcv;
	struct rr_reader *r;
	struct rr_error err;
	FILE *f;
	char buf[65536];
	size_t n;

	if (argc != 2) {
		fprintf(stderr, "usage: rrtool cat <root> <path>\n");
		return 2;
	}
	rcv = rr_receiver_open(argv[0], &err);
	if (rcv == NULL) {
		fprintf(stderr, "receiver open: %s\n",
		    rr_error_message(&err));
		return 1;
	}
	r = rr_reader_open_active(rcv, &err);
	if (r == NULL) {
		fprintf(stderr, "no active release: %s\n",
		    rr_error_message(&err));
		rr_receiver_close(rcv);
		return 1;
	}
	f = rr_reader_open_file(r, argv[1], &err);
	if (f == NULL) {
		fprintf(stderr, "cat: %s\n", rr_error_message(&err));
		rr_reader_close(r);
		rr_receiver_close(rcv);
		return 1;
	}
	while ((n = fread(buf, 1, sizeof(buf), f)) > 0)
		fwrite(buf, 1, n, stdout);
	fclose(f);
	rr_reader_close(r);
	rr_receiver_close(rcv);
	return 0;
}

static int
tool_gc(int argc, char **argv)
{
	struct rr_receiver *rcv;
	struct rr_error err;

	if (argc != 1) {
		fprintf(stderr, "usage: rrtool gc <root>\n");
		return 2;
	}
	rcv = rr_receiver_open(argv[0], &err);
	if (rcv == NULL) {
		fprintf(stderr, "receiver open: %s\n",
		    rr_error_message(&err));
		return 1;
	}
	if (rr_receiver_gc(rcv, &err) != RR_OK) {
		fprintf(stderr, "gc: %s\n", rr_error_message(&err));
		rr_receiver_close(rcv);
		return 1;
	}
	printf("%zu releases retained (active %llu)\n",
	    rr_receiver_release_count(rcv),
	    (unsigned long long)rr_receiver_active_id(rcv));
	rr_receiver_close(rcv);
	return 0;
}

static uint64_t
parse_id_arg(const char *s, int *ok)
{
	char *endp;
	unsigned long long v;

	errno = 0;
	v = strtoull(s, &endp, 10);
	if (errno != 0 || endp == s || *endp != '\0') {
		*ok = 0;
		return 0;
	}
	*ok = 1;
	return (uint64_t)v;
}

static int
tool_channels(int argc, char **argv)
{
	struct rr_receiver *rcv;
	char **names = NULL;
	uint64_t *ids = NULL;
	size_t count = 0, i;
	struct rr_error err;

	if (argc != 1) {
		fprintf(stderr, "usage: rrtool channels <root>\n");
		return 2;
	}
	rcv = rr_receiver_open(argv[0], &err);
	if (rcv == NULL) {
		fprintf(stderr, "receiver open: %s\n", rr_error_message(&err));
		return 1;
	}
	if (rr_channel_list(rcv, &names, &ids, &count, &err) != RR_OK) {
		fprintf(stderr, "channels: %s\n", rr_error_message(&err));
		rr_receiver_close(rcv);
		return 1;
	}
	for (i = 0; i < count; i++)
		printf("%s\t%llu\n", names[i],
		    (unsigned long long)ids[i]);
	rr_channel_list_free(names, ids, count);
	rr_receiver_close(rcv);
	return 0;
}

static int
tool_channel(int argc, char **argv)
{
	struct rr_receiver *rcv;
	struct rr_error err;
	uint64_t expect, target;
	int eok, tok;
	int rc;

	if (argc != 4) {
		fprintf(stderr,
		    "usage: rrtool channel <root> <name> <expect-id> "
		    "<target-id>\n");
		return 2;
	}
	expect = parse_id_arg(argv[2], &eok);
	target = parse_id_arg(argv[3], &tok);
	if (!eok || !tok) {
		fprintf(stderr, "expect/target must be non-negative ids "
		    "(0 means absent/clear)\n");
		return 2;
	}
	rcv = rr_receiver_open(argv[0], &err);
	if (rcv == NULL) {
		fprintf(stderr, "receiver open: %s\n", rr_error_message(&err));
		return 1;
	}
	rc = rr_channel_set(rcv, argv[1], expect, target, &err);
	if (rc != RR_OK) {
		fprintf(stderr, "REJECTED %s", rr_status_name(rc));
		if (err.path[0])
			fprintf(stderr, " channel=%s", err.path);
		fprintf(stderr, ": %s\n", rr_error_message(&err));
		rr_receiver_close(rcv);
		return 1;
	}
	printf("committed channel %s -> %llu (seq %llu)\n", argv[1],
	    (unsigned long long)target,
	    (unsigned long long)rr_receiver_txn_seq(rcv));
	rr_receiver_close(rcv);
	return 0;
}

static int
tool_batch(int argc, char **argv)
{
	struct rr_receiver *rcv;
	struct rr_error err;
	FILE *f;
	char line[4096];
	struct rr_channel_op *ops = NULL;
	char **names = NULL;
	size_t n = 0, cap = 0;
	uint64_t seq = 0;
	int rc;

	if (argc != 2) {
		fprintf(stderr, "usage: rrtool batch <root> <ops-file>\n");
		return 2;
	}
	f = fopen(argv[1], "rb");
	if (f == NULL) {
		fprintf(stderr, "open ops file %s: %s\n", argv[1],
		    strerror(errno));
		return 1;
	}
	while (fgets(line, sizeof(line), f) != NULL) {
		char *save = NULL, *name, *es, *ts;
		uint64_t expect, target;
		int eok, tok;
		size_t len;

		len = strlen(line);
		while (len > 0 && (line[len - 1] == '\n' ||
		    line[len - 1] == '\r'))
			line[--len] = '\0';
		name = strtok_r(line, " \t", &save);
		if (name == NULL || name[0] == '#')
			continue;
		es = strtok_r(NULL, " \t", &save);
		ts = strtok_r(NULL, " \t", &save);
		if (es == NULL || ts == NULL ||
		    strtok_r(NULL, " \t", &save) != NULL) {
			fprintf(stderr, "malformed ops line: %s\n", line);
			fclose(f);
			return 2;
		}
		expect = parse_id_arg(es, &eok);
		target = parse_id_arg(ts, &tok);
		if (!eok || !tok) {
			fprintf(stderr, "invalid id in ops line: %s\n", line);
			fclose(f);
			return 2;
		}
		if (n == cap) {
			size_t ncap = cap ? cap * 2 : 8;
			struct rr_channel_op *no = realloc(ops,
			    ncap * sizeof(*no));
			char **nn;

			if (no == NULL) {
				fprintf(stderr, "out of memory\n");
				fclose(f);
				return 1;
			}
			ops = no;
			nn = realloc(names, ncap * sizeof(*nn));
			if (nn == NULL) {
				fprintf(stderr, "out of memory\n");
				fclose(f);
				return 1;
			}
			names = nn;
			cap = ncap;
		}
		names[n] = strdup(name);
		if (names[n] == NULL) {
			fprintf(stderr, "out of memory\n");
			fclose(f);
			return 1;
		}
		ops[n].channel = names[n];
		ops[n].expect_id = expect;
		ops[n].target_id = target;
		n++;
	}
	fclose(f);
	if (n == 0) {
		fprintf(stderr, "ops file %s contains no operations\n",
		    argv[1]);
		free(ops);
		free(names);
		return 2;
	}
	rcv = rr_receiver_open(argv[0], &err);
	if (rcv == NULL) {
		fprintf(stderr, "receiver open: %s\n", rr_error_message(&err));
		for (size_t i = 0; i < n; i++)
			free(names[i]);
		free(names);
		free(ops);
		return 1;
	}
	rc = rr_channel_commit(rcv, ops, n, &seq, &err);
	if (rc != RR_OK) {
		fprintf(stderr, "BATCH REJECTED %s", rr_status_name(rc));
		if (err.path[0])
			fprintf(stderr, " channel=%s", err.path);
		fprintf(stderr, ": %s\n", rr_error_message(&err));
		rr_receiver_close(rcv);
		for (size_t i = 0; i < n; i++)
			free(names[i]);
		free(names);
		free(ops);
		return 1;
	}
	printf("committed batch of %zu channels (seq %llu)\n", n,
	    (unsigned long long)seq);
	rr_receiver_close(rcv);
	for (size_t i = 0; i < n; i++)
		free(names[i]);
	free(names);
	free(ops);
	return 0;
}

static int
tool_compact(int argc, char **argv)
{
	struct rr_receiver *rcv;
	struct rr_error err;
	int rc;

	if (argc != 1) {
		fprintf(stderr, "usage: rrtool compact <root>\n");
		return 2;
	}
	rcv = rr_receiver_open(argv[0], &err);
	if (rcv == NULL) {
		fprintf(stderr, "receiver open: %s\n", rr_error_message(&err));
		return 1;
	}
	rc = rr_receiver_compact(rcv, &err);
	if (rc != RR_OK) {
		fprintf(stderr, "compact: %s\n", rr_error_message(&err));
		rr_receiver_close(rcv);
		return 1;
	}
	printf("commit log compacted (seq %llu)\n",
	    (unsigned long long)rr_receiver_txn_seq(rcv));
	rr_receiver_close(rcv);
	return 0;
}

static int
tool_snaplist(int argc, char **argv)
{
	struct rr_receiver *rcv;
	struct rr_snapshot *snap;
	struct rr_error err;
	size_t i;

	if (argc < 1) {
		fprintf(stderr, "usage: rrtool snaplist <root> [channel ...]\n");
		return 2;
	}
	rcv = rr_receiver_open(argv[0], &err);
	if (rcv == NULL) {
		fprintf(stderr, "receiver open: %s\n", rr_error_message(&err));
		return 1;
	}
	if (argc == 1) {
		snap = rr_snapshot_open_all(rcv, &err);
	} else {
		snap = rr_snapshot_open(rcv,
		    (const char *const *)(argv + 1), (size_t)(argc - 1),
		    &err);
	}
	if (snap == NULL) {
		fprintf(stderr, "snapshot open: %s\n", rr_error_message(&err));
		rr_receiver_close(rcv);
		return 1;
	}
	for (i = 0; i < rr_snapshot_channel_count(snap); i++) {
		const char *name = rr_snapshot_channel_name(snap, i);
		uint64_t id = rr_snapshot_channel_id(snap, name);
		printf("%s\t%llu\t%zu files\n", name,
		    (unsigned long long)id,
		    id ? rr_snapshot_file_count(snap, name) : 0);
	}
	rr_snapshot_close(snap);
	rr_receiver_close(rcv);
	return 0;
}

static int
tool_snapcat(int argc, char **argv)
{
	struct rr_receiver *rcv;
	struct rr_snapshot *snap;
	struct rr_error err;
	FILE *f;
	char buf[65536];
	size_t n;

	if (argc != 3) {
		fprintf(stderr,
		    "usage: rrtool snapcat <root> <channel> <path>\n");
		return 2;
	}
	rcv = rr_receiver_open(argv[0], &err);
	if (rcv == NULL) {
		fprintf(stderr, "receiver open: %s\n", rr_error_message(&err));
		return 1;
	}
	snap = rr_snapshot_open(rcv, (const char *const *)(&argv[1]), 1,
	    &err);
	if (snap == NULL) {
		fprintf(stderr, "snapshot open: %s\n", rr_error_message(&err));
		rr_receiver_close(rcv);
		return 1;
	}
	f = rr_snapshot_open_file(snap, argv[1], argv[2], &err);
	if (f == NULL) {
		fprintf(stderr, "snapcat: %s\n", rr_error_message(&err));
		rr_snapshot_close(snap);
		rr_receiver_close(rcv);
		return 1;
	}
	while ((n = fread(buf, 1, sizeof(buf), f)) > 0)
		fwrite(buf, 1, n, stdout);
	fclose(f);
	rr_snapshot_close(snap);
	rr_receiver_close(rcv);
	return 0;
}

static int
tool_subreg(int argc, char **argv)
{
	struct rr_receiver *rcv;
	struct rr_error err;

	if (argc != 2) {
		fprintf(stderr, "usage: rrtool subreg <root> <name>\n");
		return 2;
	}
	rcv = rr_receiver_open(argv[0], &err);
	if (rcv == NULL) {
		fprintf(stderr, "receiver open: %s\n", rr_error_message(&err));
		return 1;
	}
	if (rr_sub_register(rcv, argv[1], &err) != RR_OK) {
		fprintf(stderr, "subreg: %s\n", rr_error_message(&err));
		rr_receiver_close(rcv);
		return 1;
	}
	printf("registered subscriber %s\n", argv[1]);
	rr_receiver_close(rcv);
	return 0;
}

static int
tool_subread(int argc, char **argv)
{
	struct rr_receiver *rcv;
	struct rr_subview *view;
	struct rr_error err;
	size_t i, n;

	if (argc != 2) {
		fprintf(stderr, "usage: rrtool subread <root> <name>\n");
		return 2;
	}
	rcv = rr_receiver_open(argv[0], &err);
	if (rcv == NULL) {
		fprintf(stderr, "receiver open: %s\n", rr_error_message(&err));
		return 1;
	}
	if (rr_sub_read(rcv, argv[1], &view, &err) != RR_OK) {
		fprintf(stderr, "subread: %s\n", rr_error_message(&err));
		rr_receiver_close(rcv);
		return 1;
	}
	if (view == NULL) {
		printf("empty\n");
		rr_receiver_close(rcv);
		return 0;
	}
	printf("seq\t%llu\n", (unsigned long long)rr_subview_seq(view));
	n = rr_subview_op_count(view);
	for (i = 0; i < n; i++)
		printf("%s\t%llu\t%llu\n", rr_subview_op_channel(view, i),
		    (unsigned long long)rr_subview_op_expect(view, i),
		    (unsigned long long)rr_subview_op_target(view, i));
	rr_subview_close(view);
	rr_receiver_close(rcv);
	return 0;
}

static int
tool_suback(int argc, char **argv)
{
	struct rr_receiver *rcv;
	struct rr_error err;
	uint64_t seq;
	int ok;

	if (argc != 3) {
		fprintf(stderr,
		    "usage: rrtool suback <root> <name> <publish-seq>\n");
		return 2;
	}
	seq = parse_id_arg(argv[2], &ok);
	if (!ok) {
		fprintf(stderr, "publish-seq must be a non-negative id\n");
		return 2;
	}
	rcv = rr_receiver_open(argv[0], &err);
	if (rcv == NULL) {
		fprintf(stderr, "receiver open: %s\n", rr_error_message(&err));
		return 1;
	}
	if (rr_sub_ack(rcv, argv[1], seq, &err) != RR_OK) {
		fprintf(stderr, "suback: %s\n", rr_error_message(&err));
		rr_receiver_close(rcv);
		return 1;
	}
	printf("acknowledged publish %llu for %s\n",
	    (unsigned long long)seq, argv[1]);
	rr_receiver_close(rcv);
	return 0;
}

static int
tool_subcat(int argc, char **argv)
{
	struct rr_receiver *rcv;
	struct rr_subview *view;
	struct rr_error err;
	FILE *f;
	char buf[65536];
	size_t n;

	if (argc != 4) {
		fprintf(stderr,
		    "usage: rrtool subcat <root> <name> <channel> <path>\n");
		return 2;
	}
	rcv = rr_receiver_open(argv[0], &err);
	if (rcv == NULL) {
		fprintf(stderr, "receiver open: %s\n", rr_error_message(&err));
		return 1;
	}
	if (rr_sub_read(rcv, argv[1], &view, &err) != RR_OK) {
		fprintf(stderr, "subread: %s\n", rr_error_message(&err));
		rr_receiver_close(rcv);
		return 1;
	}
	if (view == NULL) {
		fprintf(stderr, "subcat: no pending batch for %s\n", argv[1]);
		rr_receiver_close(rcv);
		return 1;
	}
	f = rr_subview_open_file(view, argv[2], argv[3], &err);
	if (f == NULL) {
		fprintf(stderr, "subcat: %s\n", rr_error_message(&err));
		rr_subview_close(view);
		rr_receiver_close(rcv);
		return 1;
	}
	while ((n = fread(buf, 1, sizeof(buf), f)) > 0)
		fwrite(buf, 1, n, stdout);
	fclose(f);
	rr_subview_close(view);
	rr_receiver_close(rcv);
	return 0;
}

static int
tool_subs(int argc, char **argv)
{
	struct rr_receiver *rcv;
	char **names = NULL;
	uint64_t *cursors = NULL;
	size_t count = 0, i;
	struct rr_error err;

	if (argc != 1) {
		fprintf(stderr, "usage: rrtool subs <root>\n");
		return 2;
	}
	rcv = rr_receiver_open(argv[0], &err);
	if (rcv == NULL) {
		fprintf(stderr, "receiver open: %s\n", rr_error_message(&err));
		return 1;
	}
	if (rr_sub_list(rcv, &names, &cursors, &count, &err) != RR_OK) {
		fprintf(stderr, "subs: %s\n", rr_error_message(&err));
		rr_receiver_close(rcv);
		return 1;
	}
	for (i = 0; i < count; i++)
		printf("%s\t%llu\n", names[i],
		    (unsigned long long)cursors[i]);
	rr_sub_list_free(names, cursors, count);
	rr_receiver_close(rcv);
	return 0;
}

int
main(int argc, char **argv)
{
	if (argc < 2) {
		fprintf(stderr,
		    "usage: rrtool <manifest|receive|list|cat|gc|"
		    "channels|channel|batch|compact|snaplist|snapcat|"
		    "subreg|subread|suback|subcat|subs> ...\n");
		return 2;
	}
	if (strcmp(argv[1], "manifest") == 0)
		return tool_manifest(argc - 2, argv + 2);
	if (strcmp(argv[1], "receive") == 0)
		return tool_receive(argc - 2, argv + 2);
	if (strcmp(argv[1], "list") == 0)
		return tool_list(argc - 2, argv + 2);
	if (strcmp(argv[1], "cat") == 0)
		return tool_cat(argc - 2, argv + 2);
	if (strcmp(argv[1], "gc") == 0)
		return tool_gc(argc - 2, argv + 2);
	if (strcmp(argv[1], "channels") == 0)
		return tool_channels(argc - 2, argv + 2);
	if (strcmp(argv[1], "channel") == 0 ||
	    strcmp(argv[1], "channel-set") == 0 ||
	    strcmp(argv[1], "set-channel") == 0)
		return tool_channel(argc - 2, argv + 2);
	if (strcmp(argv[1], "batch") == 0 ||
	    strcmp(argv[1], "txn") == 0 ||
	    strcmp(argv[1], "transaction") == 0)
		return tool_batch(argc - 2, argv + 2);
	if (strcmp(argv[1], "compact") == 0 ||
	    strcmp(argv[1], "compact-log") == 0 ||
	    strcmp(argv[1], "log-compact") == 0)
		return tool_compact(argc - 2, argv + 2);
	if (strcmp(argv[1], "snaplist") == 0 ||
	    strcmp(argv[1], "snapshot") == 0 ||
	    strcmp(argv[1], "snap") == 0)
		return tool_snaplist(argc - 2, argv + 2);
	if (strcmp(argv[1], "snapcat") == 0 ||
	    strcmp(argv[1], "snapshot-cat") == 0)
		return tool_snapcat(argc - 2, argv + 2);
	if (strcmp(argv[1], "subreg") == 0 ||
	    strcmp(argv[1], "subscribe") == 0 ||
	    strcmp(argv[1], "sub-register") == 0)
		return tool_subreg(argc - 2, argv + 2);
	if (strcmp(argv[1], "subread") == 0 ||
	    strcmp(argv[1], "sub-read") == 0)
		return tool_subread(argc - 2, argv + 2);
	if (strcmp(argv[1], "suback") == 0 ||
	    strcmp(argv[1], "sub-ack") == 0)
		return tool_suback(argc - 2, argv + 2);
	if (strcmp(argv[1], "subcat") == 0 ||
	    strcmp(argv[1], "sub-cat") == 0)
		return tool_subcat(argc - 2, argv + 2);
	if (strcmp(argv[1], "subs") == 0 ||
	    strcmp(argv[1], "subscribers") == 0)
		return tool_subs(argc - 2, argv + 2);
	fprintf(stderr, "unknown subcommand %s\n", argv[1]);
	return 2;
}
