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
 *       Remove unreferenced releases other than the active one.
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

int
main(int argc, char **argv)
{
	if (argc < 2) {
		fprintf(stderr,
		    "usage: rrtool <manifest|receive|list|cat|gc> ...\n");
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
	fprintf(stderr, "unknown subcommand %s\n", argv[1]);
	return 2;
}
