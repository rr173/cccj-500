/*
 * release_receiver.c - implementation of the verified release receiver.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "release_receiver.h"

#include <archive.h>
#include <archive_entry.h>

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <ftw.h>
#include <limits.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

/* ------------------------------------------------------------------ */
/* Small helpers.                                                     */
/* ------------------------------------------------------------------ */

const char *
rr_status_name(int status)
{
	switch (status) {
	case RR_OK: return "RR_OK";
	case RR_E_MEMORY: return "RR_E_MEMORY";
	case RR_E_IO: return "RR_E_IO";
	case RR_E_BAD_USAGE: return "RR_E_BAD_USAGE";
	case RR_E_BAD_MANIFEST: return "RR_E_BAD_MANIFEST";
	case RR_E_BAD_HEADER: return "RR_E_BAD_HEADER";
	case RR_E_TRUNCATED: return "RR_E_TRUNCATED";
	case RR_E_DUPLICATE: return "RR_E_DUPLICATE";
	case RR_E_UNSAFE_PATH: return "RR_E_UNSAFE_PATH";
	case RR_E_BAD_ENTRY: return "RR_E_BAD_ENTRY";
	case RR_E_MANIFEST: return "RR_E_MANIFEST";
	case RR_E_INCOMPLETE: return "RR_E_INCOMPLETE";
	case RR_E_LIBARCHIVE: return "RR_E_LIBARCHIVE";
	}
	return "RR_E_UNKNOWN";
}

static void
err_set(struct rr_error *err, int code, const char *path,
    int64_t offset, const char *fmt, ...)
{
	va_list ap;

	if (err == NULL)
		return;
	err->code = code;
	err->archive_offset = offset;
	if (path != NULL) {
		strncpy(err->path, path, sizeof(err->path) - 1);
		err->path[sizeof(err->path) - 1] = '\0';
	} else
		err->path[0] = '\0';
	va_start(ap, fmt);
	vsnprintf(err->message, sizeof(err->message), fmt, ap);
	va_end(ap);
}

static void
err_clear(struct rr_error *err)
{
	if (err != NULL)
		memset(err, 0, sizeof(*err));
}

const char *
rr_error_message(const struct rr_error *err)
{
	if (err == NULL || err->message[0] == '\0')
		return "no error";
	return err->message;
}

static char *
xstrdup(const char *s)
{
	char *p;

	if (s == NULL)
		return NULL;
	p = strdup(s);
	return p;
}

static int
path_is_safe(const char *path)
{
	const char *p;
	char comp[256];
	size_t n;

	if (path == NULL || path[0] == '\0' || strlen(path) >= 256)
		return 0;
	if (path[0] == '/' || path[0] == '\\')
		return 0;
	if (strchr(path, '\t') != NULL)
		return 0;
	/* Reject backslashes outright: ZIP names use '/'. */
	if (strchr(path, '\\') != NULL)
		return 0;

	p = path;
	while (*p) {
		n = 0;
		while (*p && *p != '/') {
			if (n >= sizeof(comp) - 1)
				return 0;
			comp[n++] = *p++;
		}
		comp[n] = '\0';
		if (n == 0)			/* "//", leading/trailing '/' */
			return 0;
		if (strcmp(comp, ".") == 0 || strcmp(comp, "..") == 0)
			return 0;
		if (*p == '/')
			p++;
	}
	return 1;
}

/* nftw callback: unlink files, rmdir directories, depth-first. */
static int
nftw_remove_cb(const char *fpath, const struct stat *sb, int typeflag,
    struct FTW *ftwbuf)
{
	(void)sb;
	(void)ftwbuf;
	if (typeflag == FTW_D || typeflag == FTW_DP ||
	    typeflag == FTW_DNR) {
		if (rmdir(fpath) == 0 || errno == ENOENT)
			return 0;
		return -1;
	}
	if (unlink(fpath) == 0 || errno == ENOENT)
		return 0;
	return -1;
}

static int
remove_tree(const char *path)
{
	if (nftw(path, nftw_remove_cb, 32,
	    FTW_DEPTH | FTW_MOUNT | FTW_PHYS) != 0 && errno != ENOENT)
		return RR_E_IO;
	return RR_OK;
}

static int
mkdir_p(const char *path, mode_t mode)
{
	char buf[4096];
	char *p;
	size_t len;

	if (mkdir(path, mode) == 0 || errno == EEXIST)
		return RR_OK;
	if (errno != ENOENT)
		return RR_E_IO;
	len = strlen(path);
	if (len == 0 || len >= sizeof(buf))
		return RR_E_IO;
	memcpy(buf, path, len + 1);
	p = buf;
	while ((p = strchr(p + 1, '/')) != NULL) {
		*p = '\0';
		if (mkdir(buf, mode) != 0 && errno != EEXIST)
			return RR_E_IO;
		*p = '/';
	}
	if (mkdir(buf, mode) != 0 && errno != EEXIST)
		return RR_E_IO;
	return RR_OK;
}

/* ------------------------------------------------------------------ */
/* Manifest.                                                          */
/* ------------------------------------------------------------------ */

struct rr_manifest {
	char **paths;
	uint64_t *sizes;
	uint8_t *digests;	/* count * RR_DIGEST_SIZE, owned copies */
	size_t count;
	size_t cap;
	/* Public view handed out by rr_manifest_get / rr_manifest_find. */
	struct rr_manifest_entry *view;
};

struct rr_manifest *
rr_manifest_create(void)
{
	return calloc(1, sizeof(struct rr_manifest));
}

void
rr_manifest_destroy(struct rr_manifest *m)
{
	size_t i;

	if (m == NULL)
		return;
	for (i = 0; i < m->count; i++)
		free(m->paths[i]);
	free(m->paths);
	free(m->sizes);
	free(m->digests);
	free(m->view);
	free(m);
}

static int
manifest_grow(struct rr_manifest *m)
{
	size_t ncap = m->cap ? m->cap * 2 : 8;
	char **np;
	uint64_t *ns;
	uint8_t *nd;
	struct rr_manifest_entry *nv;

	np = realloc(m->paths, ncap * sizeof(*np));
	ns = realloc(m->sizes, ncap * sizeof(*ns));
	nd = realloc(m->digests, ncap * RR_DIGEST_SIZE);
	nv = realloc(m->view, ncap * sizeof(*nv));
	if (np == NULL || ns == NULL || nd == NULL || nv == NULL) {
		free(np);
		free(ns);
		free(nd);
		free(nv);
		return RR_E_MEMORY;
	}
	m->paths = np;
	m->sizes = ns;
	m->digests = nd;
	m->view = nv;
	m->cap = ncap;
	return RR_OK;
}

static const struct rr_manifest_entry *
manifest_find(const struct rr_manifest *m, const char *path)
{
	size_t i;

	for (i = 0; i < m->count; i++)
		if (strcmp(m->paths[i], path) == 0)
			return &m->view[i];
	return NULL;
}

const struct rr_manifest_entry *
rr_manifest_find(const struct rr_manifest *m, const char *path)
{
	if (m == NULL || path == NULL)
		return NULL;
	return manifest_find(m, path);
}

/* Refresh the public view after mutation; path/digest point into store. */
static void
manifest_refresh_view(struct rr_manifest *m)
{
	size_t i;

	for (i = 0; i < m->count; i++) {
		m->view[i].path = m->paths[i];
		m->view[i].size = m->sizes[i];
		memcpy((void *)(uintptr_t)m->view[i].digest,
		    m->digests + i * RR_DIGEST_SIZE, RR_DIGEST_SIZE);
	}
}

int
rr_manifest_add(struct rr_manifest *m, const char *path, uint64_t size,
    const uint8_t digest[RR_DIGEST_SIZE], struct rr_error *err)
{
	char *path_copy;

	if (m == NULL || path == NULL || digest == NULL) {
		err_set(err, RR_E_BAD_USAGE, NULL, -1,
		    "rr_manifest_add: invalid argument");
		return RR_E_BAD_USAGE;
	}
	if (!path_is_safe(path)) {
		err_set(err, RR_E_BAD_MANIFEST, path, -1,
		    "manifest path is not a safe relative path");
		return RR_E_BAD_MANIFEST;
	}
	if (manifest_find(m, path) != NULL) {
		err_set(err, RR_E_BAD_MANIFEST, path, -1,
		    "duplicate path in manifest");
		return RR_E_BAD_MANIFEST;
	}
	if (manifest_grow(m) != RR_OK) {
		err_set(err, RR_E_MEMORY, NULL, -1, "out of memory");
		return RR_E_MEMORY;
	}
	path_copy = xstrdup(path);
	if (path_copy == NULL) {
		err_set(err, RR_E_MEMORY, NULL, -1, "out of memory");
		return RR_E_MEMORY;
	}
	m->paths[m->count] = path_copy;
	m->sizes[m->count] = size;
	memcpy(m->digests + m->count * RR_DIGEST_SIZE, digest,
	    RR_DIGEST_SIZE);
	m->count++;
	manifest_refresh_view(m);
	return RR_OK;
}

int
rr_manifest_parse(struct rr_manifest *m, const char *text,
    struct rr_error *err)
{
	char *copy, *line, *save1 = NULL;
	int rc = RR_OK;
	long lineno = 0;

	if (m == NULL || text == NULL) {
		err_set(err, RR_E_BAD_USAGE, NULL, -1,
		    "rr_manifest_parse: invalid argument");
		return RR_E_BAD_USAGE;
	}
	copy = xstrdup(text);
	if (copy == NULL) {
		err_set(err, RR_E_MEMORY, NULL, -1, "out of memory");
		return RR_E_MEMORY;
	}
	line = strtok_r(copy, "\n", &save1);
	while (line != NULL) {
		char *fields[3], *fs = NULL, *tok;
		int nf = 0;
		uint8_t digest[RR_DIGEST_SIZE];
		char *endp;
		unsigned long long size;

		lineno++;
		while (*line == ' ' || *line == '\t' || *line == '\r')
			line++;
		if (*line == '\0' || *line == '#')
			goto next;

		tok = strtok_r(line, "\t", &fs);
		while (tok != NULL && nf < 3) {
			fields[nf++] = tok;
			tok = strtok_r(NULL, "\t", &fs);
		}
		if (nf != 3 || tok != NULL) {
			err_set(err, RR_E_BAD_MANIFEST, NULL, -1,
			    "manifest line %ld: expected "
			    "<sha256>\\t<size>\\t<path>", lineno);
			rc = RR_E_BAD_MANIFEST;
			break;
		}
		if (strlen(fields[0]) != RR_DIGEST_SIZE * 2 ||
		    rr_digest_from_hex(fields[0], digest) != RR_OK) {
			err_set(err, RR_E_BAD_MANIFEST, NULL, -1,
			    "manifest line %ld: invalid SHA-256 digest",
			    lineno);
			rc = RR_E_BAD_MANIFEST;
			break;
		}
		errno = 0;
		size = strtoull(fields[1], &endp, 10);
		if (endp == fields[1] || *endp != '\0' || errno == ERANGE) {
			err_set(err, RR_E_BAD_MANIFEST, NULL, -1,
			    "manifest line %ld: invalid length", lineno);
			rc = RR_E_BAD_MANIFEST;
			break;
		}
		rc = rr_manifest_add(m, fields[2], (uint64_t)size,
		    digest, err);
		if (rc != RR_OK)
			break;
next:
		line = strtok_r(NULL, "\n", &save1);
	}
	free(copy);
	return rc;
}

int
rr_manifest_load(struct rr_manifest *m, const char *path,
    struct rr_error *err)
{
	FILE *f;
	char *buf;
	long sz;
	int rc;

	f = fopen(path, "rb");
	if (f == NULL) {
		err_set(err, RR_E_IO, path, -1,
		    "cannot open manifest: %s", strerror(errno));
		return RR_E_IO;
	}
	if (fseek(f, 0, SEEK_END) != 0 || (sz = ftell(f)) < 0) {
		fclose(f);
		err_set(err, RR_E_IO, path, -1, "cannot size manifest");
		return RR_E_IO;
	}
	rewind(f);
	buf = malloc((size_t)sz + 1);
	if (buf == NULL) {
		fclose(f);
		err_set(err, RR_E_MEMORY, NULL, -1, "out of memory");
		return RR_E_MEMORY;
	}
	if (fread(buf, 1, (size_t)sz, f) != (size_t)sz) {
		free(buf);
		fclose(f);
		err_set(err, RR_E_IO, path, -1, "cannot read manifest");
		return RR_E_IO;
	}
	buf[sz] = '\0';
	fclose(f);
	rc = rr_manifest_parse(m, buf, err);
	free(buf);
	return rc;
}

size_t
rr_manifest_count(const struct rr_manifest *m)
{
	return m == NULL ? 0 : m->count;
}

const struct rr_manifest_entry *
rr_manifest_get(const struct rr_manifest *m, size_t index)
{
	if (m == NULL || index >= m->count)
		return NULL;
	return &m->view[index];
}

/* ------------------------------------------------------------------ */
/* Receiver internals.                                                */
/* ------------------------------------------------------------------ */

struct rr_release {
	uint64_t id;
	int refs;
};

struct rr_receiver {
	char *root;
	char *staging_dir;
	char *active_link;
	pthread_mutex_t lock;
	uint64_t next_id;
	uint64_t active_id;
	struct rr_release *releases;
	size_t release_count;
	size_t release_cap;
	uint64_t sess_seq;
};

struct rr_session {
	struct rr_receiver *rcv;
	struct rr_manifest *manifest;
	char *dir;		/* staging session directory       */
	char *data_path;	/* accumulated archive bytes       */
	char *extract_dir;	/* extraction root (under dir)     */
	FILE *data;
	uint64_t bytes;
	int finished;
	int failed;
};

struct rr_reader {
	struct rr_receiver *rcv;
	uint64_t release_id;
	char *dir;
	struct rr_manifest *manifest;
};

/* Must hold rcv->lock. */
static struct rr_release *
release_find_locked(struct rr_receiver *rcv, uint64_t id)
{
	size_t i;

	for (i = 0; i < rcv->release_count; i++)
		if (rcv->releases[i].id == id)
			return &rcv->releases[i];
	return NULL;
}

static int
release_register_locked(struct rr_receiver *rcv, uint64_t id)
{
	struct rr_release *nr;

	if (release_find_locked(rcv, id) != NULL)
		return RR_OK;
	if (rcv->release_count == rcv->release_cap) {
		size_t ncap = rcv->release_cap ? rcv->release_cap * 2 : 4;
		nr = realloc(rcv->releases, ncap * sizeof(*nr));
		if (nr == NULL)
			return RR_E_MEMORY;
		rcv->releases = nr;
		rcv->release_cap = ncap;
	}
	rcv->releases[rcv->release_count].id = id;
	rcv->releases[rcv->release_count].refs = 0;
	rcv->release_count++;
	return RR_OK;
}

static char *
join_path(const char *a, const char *b)
{
	size_t la = strlen(a);
	int slash = (la > 0 && a[la - 1] == '/') ? 0 : 1;
	char *out = malloc(la + slash + strlen(b) + 1);

	if (out == NULL)
		return NULL;
	memcpy(out, a, la);
	if (slash)
		out[la++] = '/';
	strcpy(out + la, b);
	return out;
}

/* Read a "rel-N" style name; returns id or 0 on failure. */
static uint64_t
parse_rel_name(const char *name)
{
	char *endp;
	unsigned long long v;

	if (strncmp(name, "rel-", 4) != 0)
		return 0;
	errno = 0;
	v = strtoull(name + 4, &endp, 10);
	if (errno != 0 || *endp != '\0')
		return 0;
	return (uint64_t)v;
}

/*
 * Adopt whatever is already on disk: list rel-* directories, find the
 * "active" symlink, and continue numbering after the highest id.
 */
static int
adopt_existing(struct rr_receiver *rcv, struct rr_error *err)
{
	DIR *d;
	struct dirent *de;
	char linkbuf[4096];
	ssize_t n;
	uint64_t max_id = 0;

	d = opendir(rcv->root);
	if (d == NULL) {
		err_set(err, RR_E_IO, rcv->root, -1,
		    "cannot open receiver root: %s", strerror(errno));
		return RR_E_IO;
	}
	while ((de = readdir(d)) != NULL) {
		uint64_t id;

		if (strncmp(de->d_name, "rel-", 4) != 0)
			continue;
		id = parse_rel_name(de->d_name);
		if (id == 0)
			continue;
		if (release_register_locked(rcv, id) != RR_OK) {
			closedir(d);
			err_set(err, RR_E_MEMORY, NULL, -1, "out of memory");
			return RR_E_MEMORY;
		}
		if (id > max_id)
			max_id = id;
	}
	closedir(d);
	rcv->next_id = max_id + 1;

	n = readlink(rcv->active_link, linkbuf, sizeof(linkbuf) - 1);
	if (n > 0) {
		const char *base;

		linkbuf[n] = '\0';
		base = strrchr(linkbuf, '/');
		base = base ? base + 1 : linkbuf;
		rcv->active_id = parse_rel_name(base);
		if (release_find_locked(rcv, rcv->active_id) == NULL)
			rcv->active_id = 0; /* dangling link: ignore */
	}
	return RR_OK;
}

struct rr_receiver *
rr_receiver_open(const char *root_dir, struct rr_error *err)
{
	struct rr_receiver *rcv;
	struct stat st;

	err_clear(err);
	if (root_dir == NULL || root_dir[0] == '\0') {
		err_set(err, RR_E_BAD_USAGE, NULL, -1,
		    "rr_receiver_open: root_dir required");
		return NULL;
	}
	rcv = calloc(1, sizeof(*rcv));
	if (rcv == NULL) {
		err_set(err, RR_E_MEMORY, NULL, -1, "out of memory");
		return NULL;
	}
	pthread_mutex_init(&rcv->lock, NULL);
	rcv->active_id = 0;

	rcv->root = xstrdup(root_dir);
	if (rcv->root == NULL)
		goto memfail;
	if (mkdir_p(root_dir, 0700) != RR_OK) {
		err_set(err, RR_E_IO, root_dir, -1,
		    "cannot create root dir: %s", strerror(errno));
		goto fail;
	}
	rcv->staging_dir = join_path(root_dir, "staging");
	rcv->active_link = join_path(root_dir, "active");
	if (rcv->staging_dir == NULL || rcv->active_link == NULL)
		goto memfail;
	if (mkdir(rcv->staging_dir, 0700) != 0 && errno != EEXIST) {
		err_set(err, RR_E_IO, rcv->staging_dir, -1,
		    "cannot create staging dir: %s", strerror(errno));
		goto fail;
	}
	if (lstat(rcv->active_link, &st) != 0 && errno != ENOENT) {
		err_set(err, RR_E_IO, rcv->active_link, -1,
		    "cannot stat active link: %s", strerror(errno));
		goto fail;
	}
	if (adopt_existing(rcv, err) != RR_OK)
		goto fail;
	return rcv;

memfail:
	err_set(err, RR_E_MEMORY, NULL, -1, "out of memory");
fail:
	free(rcv->root);
	free(rcv->staging_dir);
	free(rcv->active_link);
	pthread_mutex_destroy(&rcv->lock);
	free(rcv);
	return NULL;
}

void
rr_receiver_close(struct rr_receiver *rcv)
{
	if (rcv == NULL)
		return;
	pthread_mutex_destroy(&rcv->lock);
	free(rcv->root);
	free(rcv->staging_dir);
	free(rcv->active_link);
	free(rcv->releases);
	free(rcv);
}

size_t
rr_receiver_release_count(const struct rr_receiver *rcv)
{
	size_t n;

	if (rcv == NULL)
		return 0;
	pthread_mutex_lock(&((struct rr_receiver *)rcv)->lock);
	n = rcv->release_count;
	pthread_mutex_unlock(&((struct rr_receiver *)rcv)->lock);
	return n;
}

uint64_t
rr_receiver_active_id(const struct rr_receiver *rcv)
{
	uint64_t id;

	if (rcv == NULL)
		return 0;
	pthread_mutex_lock(&((struct rr_receiver *)rcv)->lock);
	id = rcv->active_id;
	pthread_mutex_unlock(&((struct rr_receiver *)rcv)->lock);
	return id;
}

/* ------------------------------------------------------------------ */
/* Sessions: segmented accumulation.                                  */
/* ------------------------------------------------------------------ */

struct rr_session *
rr_session_begin(struct rr_receiver *rcv, const struct rr_manifest *manifest,
    struct rr_error *err)
{
	struct rr_session *sess;
	char tmpl[4096];
	int n;

	err_clear(err);
	if (rcv == NULL || manifest == NULL) {
		err_set(err, RR_E_BAD_USAGE, NULL, -1,
		    "rr_session_begin: invalid argument");
		return NULL;
	}
	sess = calloc(1, sizeof(*sess));
	if (sess == NULL) {
		err_set(err, RR_E_MEMORY, NULL, -1, "out of memory");
		return NULL;
	}
	sess->rcv = rcv;

	/* Copy the manifest so caller lifetime cannot break the session. */
	sess->manifest = rr_manifest_create();
	if (sess->manifest == NULL)
		goto memfail;
	for (n = 0; n < (int)manifest->count; n++) {
		const struct rr_manifest_entry *e =
		    rr_manifest_get(manifest, (size_t)n);
		if (rr_manifest_add(sess->manifest, e->path, e->size,
		    e->digest, err) != RR_OK)
			goto fail_manifest;
	}

	pthread_mutex_lock(&rcv->lock);
	n = snprintf(tmpl, sizeof(tmpl), "%s/sess-%ld-%llu-XXXXXX",
	    rcv->staging_dir, (long)getpid(),
	    (unsigned long long)++rcv->sess_seq);
	pthread_mutex_unlock(&rcv->lock);
	if (n <= 0 || (size_t)n >= sizeof(tmpl)) {
		err_set(err, RR_E_IO, NULL, -1, "staging path too long");
		goto fail_manifest;
	}
	if (mkdtemp(tmpl) == NULL) {
		err_set(err, RR_E_IO, tmpl, -1,
		    "cannot create staging dir: %s", strerror(errno));
		goto fail_manifest;
	}
	sess->dir = xstrdup(tmpl);
	sess->data_path = join_path(tmpl, "data.zip");
	sess->extract_dir = join_path(tmpl, "extract");
	if (sess->dir == NULL || sess->data_path == NULL ||
	    sess->extract_dir == NULL) {
		err_set(err, RR_E_MEMORY, NULL, -1, "out of memory");
		goto fail_dirs;
	}
	if (mkdir(sess->extract_dir, 0700) != 0) {
		err_set(err, RR_E_IO, sess->extract_dir, -1,
		    "cannot create extract dir: %s", strerror(errno));
		goto fail_dirs;
	}
	sess->data = fopen(sess->data_path, "wb+");
	if (sess->data == NULL) {
		err_set(err, RR_E_IO, sess->data_path, -1,
		    "cannot create staging file: %s", strerror(errno));
		goto fail_dirs;
	}
	return sess;

memfail:
	err_set(err, RR_E_MEMORY, NULL, -1, "out of memory");
fail_dirs:
	if (sess->dir != NULL)
		remove_tree(sess->dir);
	free(sess->dir);
	free(sess->data_path);
	free(sess->extract_dir);
fail_manifest:
	if (sess->manifest != NULL)
		rr_manifest_destroy(sess->manifest);
	free(sess);
	return NULL;
}

int
rr_session_append(struct rr_session *sess, const void *data, size_t len,
    struct rr_error *err)
{
	err_clear(err);
	if (sess == NULL) {
		err_set(err, RR_E_BAD_USAGE, NULL, -1, "null session");
		return RR_E_BAD_USAGE;
	}
	if (sess->finished || sess->failed) {
		err_set(err, RR_E_BAD_USAGE, NULL, -1,
		    "session already finished or failed");
		return RR_E_BAD_USAGE;
	}
	if (len == 0)
		return RR_OK;
	if (data == NULL) {
		err_set(err, RR_E_BAD_USAGE, NULL, -1,
		    "rr_session_append: data is NULL");
		return RR_E_BAD_USAGE;
	}
	if (fwrite(data, 1, len, sess->data) != len) {
		sess->failed = 1;
		err_set(err, RR_E_IO, sess->data_path, (int64_t)sess->bytes,
		    "short write to staging file: %s", strerror(errno));
		return RR_E_IO;
	}
	sess->bytes += len;
	return RR_OK;
}

int
rr_session_finish(struct rr_session *sess, struct rr_error *err)
{
	err_clear(err);
	if (sess == NULL) {
		err_set(err, RR_E_BAD_USAGE, NULL, -1, "null session");
		return RR_E_BAD_USAGE;
	}
	if (sess->failed) {
		err_set(err, RR_E_BAD_USAGE, NULL, -1, "session has failed");
		return RR_E_BAD_USAGE;
	}
	if (fclose(sess->data) != 0) {
		sess->data = NULL;
		sess->failed = 1;
		err_set(err, RR_E_IO, sess->data_path, -1,
		    "flush of staging file failed: %s", strerror(errno));
		return RR_E_IO;
	}
	sess->data = NULL;
	sess->finished = 1;
	return RR_OK;
}

void
rr_session_abort(struct rr_session *sess)
{
	if (sess == NULL)
		return;
	if (sess->data != NULL)
		fclose(sess->data);
	if (sess->dir != NULL)
		remove_tree(sess->dir);
	free(sess->dir);
	free(sess->data_path);
	free(sess->extract_dir);
	if (sess->manifest != NULL)
		rr_manifest_destroy(sess->manifest);
	free(sess);
}

/* ------------------------------------------------------------------ */
/* Verification and activation.                                       */
/* ------------------------------------------------------------------ */

struct seen_entry {
	char *path;
};

/* Classify a libarchive fatal error during header/data processing. */
static int
classify_archive_fatal(struct archive *a)
{
	const char *msg = archive_error_string(a);

	if (msg != NULL &&
	    (strstr(msg, "trunc") != NULL ||
	     strstr(msg, "Trunc") != NULL ||
	     strstr(msg, "unexpected end") != NULL ||
	     strstr(msg, " Premature") != NULL ||
	     strstr(msg, "premature") != NULL))
		return RR_E_TRUNCATED;
	return RR_E_BAD_HEADER;
}

/*
 * Current member header offset, or -1 when unavailable.  libarchive
 * returns a negative status code from archive_read_header_position()
 * when the archive is in a fatal state, which must not be confused
 * with a real (non-negative) byte offset.
 */
static int64_t
header_offset(struct archive *a)
{
	int64_t pos = archive_read_header_position(a);

	return pos >= 0 ? pos : -1;
}

static int
write_manifest_file(const char *path, const struct rr_manifest *m,
    struct rr_error *err)
{
	FILE *f;
	size_t i;

	f = fopen(path, "wb");
	if (f == NULL) {
		err_set(err, RR_E_IO, path, -1,
		    "cannot write manifest: %s", strerror(errno));
		return RR_E_IO;
	}
	for (i = 0; i < m->count; i++) {
		char hex[RR_DIGEST_HEX_SIZE];
		const struct rr_manifest_entry *e = rr_manifest_get(m, i);

		rr_digest_to_hex(e->digest, hex);
		if (fprintf(f, "%s\t%llu\t%s\n", hex,
		    (unsigned long long)e->size, e->path) < 0) {
			fclose(f);
			err_set(err, RR_E_IO, path, -1,
			    "error writing manifest: %s", strerror(errno));
			return RR_E_IO;
		}
	}
	if (fclose(f) != 0) {
		err_set(err, RR_E_IO, path, -1,
		    "error closing manifest: %s", strerror(errno));
		return RR_E_IO;
	}
	return RR_OK;
}

/*
 * Verify the staged archive against the manifest, extracting every
 * member into extract_dir.  On success *out_seen lists exactly the
 * member paths in archive order (caller frees); on failure an error
 * with location is returned and staging content stays disposable.
 */
static int
verify_and_extract(struct rr_session *sess, struct rr_error *err)
{
	struct archive *a;
	struct archive_entry *entry;
	struct rr_manifest *m = sess->manifest;
	struct seen_entry *seen = NULL;
	size_t seen_count = 0, seen_cap = 0;
	char *full_path = NULL;
	char *parent = NULL;
	int fd = -1;
	int rc = RR_OK;
	int ar;

	a = archive_read_new();
	if (a == NULL) {
		err_set(err, RR_E_MEMORY, NULL, -1,
		    "archive_read_new failed");
		return RR_E_MEMORY;
	}
	archive_read_support_filter_all(a);
	/*
	 * We always verify a fully received, seekable file.  The
	 * seekable ZIP reader requires the central directory and end
	 * record to be intact, so archives with corrupted or truncated
	 * trailing structure are rejected instead of being tolerated as
	 * a streaming parse would.
	 */
	archive_read_support_format_zip_seekable(a);
	ar = archive_read_open_filename(a, sess->data_path, 65536);
	if (ar != ARCHIVE_OK) {
		err_set(err, classify_archive_fatal(a), NULL, -1,
		    "cannot open archive: %s",
		    archive_error_string(a) ? archive_error_string(a) :
		    "unknown error");
		archive_read_free(a);
		return err->code;
	}

	while ((ar = archive_read_next_header(a, &entry)) == ARCHIVE_OK ||
	    ar == ARCHIVE_WARN) {
		const char *path = archive_entry_pathname_utf8(entry);
		int64_t hoff;
		mode_t ftype;
		const struct rr_manifest_entry *expected;
		struct rr_sha256 sha;
		uint8_t got_digest[RR_DIGEST_SIZE];
		char hex[RR_DIGEST_HEX_SIZE];
		uint64_t total = 0;
		size_t si;

		if (path == NULL)
			path = archive_entry_pathname(entry);
		hoff = header_offset(a);

		if (path == NULL || !path_is_safe(path)) {
			err_set(err, RR_E_UNSAFE_PATH, path, hoff,
			    "archive member path is not a safe "
			    "relative path");
			rc = RR_E_UNSAFE_PATH;
			goto out;
		}
		ftype = archive_entry_filetype(entry);
		if (ftype == AE_IFDIR) {
			/* Directories are structural, not manifest files. */
			continue;
		}
		if (ftype != AE_IFREG) {
			err_set(err, RR_E_BAD_ENTRY, path, hoff,
			    "unsupported entry type 0%o (only regular "
			    "files are accepted)", (unsigned)ftype);
			rc = RR_E_BAD_ENTRY;
			goto out;
		}
		for (si = 0; si < seen_count; si++) {
			if (strcmp(seen[si].path, path) == 0) {
				err_set(err, RR_E_DUPLICATE, path, hoff,
				    "path appears more than once in the "
				    "archive");
				rc = RR_E_DUPLICATE;
				goto out;
			}
		}
		expected = manifest_find(m, path);
		if (expected == NULL) {
			err_set(err, RR_E_MANIFEST, path, hoff,
			    "archive member is not listed in the manifest");
			rc = RR_E_MANIFEST;
			goto out;
		}

		full_path = join_path(sess->extract_dir, path);
		if (full_path == NULL) {
			err_set(err, RR_E_MEMORY, path, hoff,
			    "out of memory");
			rc = RR_E_MEMORY;
			goto out;
		}
		parent = xstrdup(full_path);
		if (parent == NULL) {
			err_set(err, RR_E_MEMORY, path, hoff,
			    "out of memory");
			rc = RR_E_MEMORY;
			goto out;
		}
		{
			char *slash = strrchr(parent, '/');
			if (slash != NULL) {
				*slash = '\0';
				if (mkdir_p(parent, 0700) != RR_OK) {
					err_set(err, RR_E_IO, path, hoff,
					    "cannot create parent dir: %s",
					    strerror(errno));
					rc = RR_E_IO;
					goto out;
				}
			}
		}
		/* O_EXCL: second line of defence against duplicate paths. */
		fd = open(full_path, O_WRONLY | O_CREAT | O_EXCL, 0600);
		if (fd < 0) {
			err_set(err, RR_E_IO, path, hoff,
			    "cannot create member file: %s",
			    strerror(errno));
			rc = RR_E_IO;
			goto out;
		}

		rr_sha256_init(&sha);
		for (;;) {
			char buf[65536];
			la_ssize_t r;

			r = archive_read_data(a, buf, sizeof(buf));
			if (r < 0) {
				int code = classify_archive_fatal(a);
				err_set(err, code, path, hoff,
				    "compressed data error at %llu data "
				    "bytes: %s",
				    (unsigned long long)total,
				    archive_error_string(a) ?
				    archive_error_string(a) : "read error");
				rc = code;
				goto out;
			}
			if (r == 0)
				break;
			if (write(fd, buf, (size_t)r) != (ssize_t)r) {
				err_set(err, RR_E_IO, path, hoff,
				    "write to staging failed: %s",
				    strerror(errno));
				rc = RR_E_IO;
				goto out;
			}
			rr_sha256_update(&sha, buf, (size_t)r);
			total += (uint64_t)r;
		}
		if (close(fd) != 0) {
			fd = -1;
			err_set(err, RR_E_IO, path, hoff,
			    "close of member file failed: %s",
			    strerror(errno));
			rc = RR_E_IO;
			goto out;
		}
		fd = -1;
		rr_sha256_final(&sha, got_digest);

		if (total != expected->size) {
			err_set(err, RR_E_MANIFEST, path, hoff,
			    "length mismatch: got %llu bytes, manifest "
			    "expects %llu",
			    (unsigned long long)total,
			    (unsigned long long)expected->size);
			rc = RR_E_MANIFEST;
			goto out;
		}
		if (memcmp(got_digest, expected->digest,
		    RR_DIGEST_SIZE) != 0) {
			rr_digest_to_hex(got_digest, hex);
			err_set(err, RR_E_MANIFEST, path, hoff,
			    "digest mismatch: got %s", hex);
			rc = RR_E_MANIFEST;
			goto out;
		}

		if (seen_count == seen_cap) {
			struct seen_entry *ns;
			size_t ncap = seen_cap ? seen_cap * 2 : 8;
			ns = realloc(seen, ncap * sizeof(*ns));
			if (ns == NULL) {
				err_set(err, RR_E_MEMORY, path, hoff,
				    "out of memory");
				rc = RR_E_MEMORY;
				goto out;
			}
			seen = ns;
			seen_cap = ncap;
		}
		seen[seen_count].path = xstrdup(path);
		if (seen[seen_count].path == NULL) {
			err_set(err, RR_E_MEMORY, path, hoff,
			    "out of memory");
			rc = RR_E_MEMORY;
			goto out;
		}
		seen_count++;
		free(full_path);
		free(parent);
		full_path = parent = NULL;
	}

	if (ar != ARCHIVE_EOF) {
		int64_t hoff = header_offset(a);
		rc = classify_archive_fatal(a);
		err_set(err, rc, NULL, hoff,
		    "malformed archive structure: %s",
		    archive_error_string(a) ? archive_error_string(a) :
		    "header error");
		goto out;
	}

	/* Every manifest entry must have been present exactly once. */
	if (seen_count != m->count) {
		size_t i;
		for (i = 0; i < m->count; i++) {
			const char *p = rr_manifest_get(m, i)->path;
			size_t k;
			int found = 0;
			for (k = 0; k < seen_count; k++)
				if (strcmp(seen[k].path, p) == 0) {
					found = 1;
					break;
				}
			if (!found) {
				err_set(err, RR_E_MANIFEST, p, -1,
				    "manifest entry missing from archive");
				rc = RR_E_MANIFEST;
				goto out;
			}
		}
		err_set(err, RR_E_MANIFEST, NULL, -1,
		    "archive contains %zu files but manifest lists %zu",
		    seen_count, m->count);
		rc = RR_E_MANIFEST;
		goto out;
	}

	/* Persist the verified manifest next to the content. */
	{
		char *mpath = join_path(sess->extract_dir, "manifest.tsv");
		if (mpath == NULL) {
			err_set(err, RR_E_MEMORY, NULL, -1, "out of memory");
			rc = RR_E_MEMORY;
		} else {
			rc = write_manifest_file(mpath, m, err);
			free(mpath);
		}
	}

out:
	if (fd >= 0)
		close(fd);
	free(full_path);
	free(parent);
	{
		size_t i;
		for (i = 0; i < seen_count; i++)
			free(seen[i].path);
		free(seen);
	}
	archive_read_free(a);
	return rc;
}

int
rr_session_finalize(struct rr_session *sess, uint64_t *release_id,
    struct rr_error *err)
{
	struct rr_receiver *rcv;
	uint64_t id;
	char *rel_name = NULL, *rel_path = NULL, *tmp_link = NULL;
	int rc;

	err_clear(err);
	if (sess == NULL) {
		err_set(err, RR_E_BAD_USAGE, NULL, -1, "null session");
		return RR_E_BAD_USAGE;
	}
	rcv = sess->rcv;
	if (!sess->finished) {
		err_set(err, RR_E_INCOMPLETE, NULL, -1,
		    "rr_session_finish() must be called before finalize()");
		rc = RR_E_INCOMPLETE;
		goto fail;
	}

	rc = verify_and_extract(sess, err);
	if (rc != RR_OK)
		goto fail;

	/*
	 * Serialize the whole publication phase: id assignment, the
	 * directory rename, the atomic active-link swap and the state
	 * update must appear as one indivisible transition so the
	 * active_id in memory always names the target of the link.
	 * The expensive verification above runs without the lock.
	 */
	pthread_mutex_lock(&rcv->lock);
	id = rcv->next_id++;
	rc = release_register_locked(rcv, id);
	if (rc != RR_OK) {
		pthread_mutex_unlock(&rcv->lock);
		err_set(err, RR_E_MEMORY, NULL, -1, "out of memory");
		goto fail;
	}

	rel_name = NULL;
	if (asprintf(&rel_name, "rel-%llu", (unsigned long long)id) < 0)
		rel_name = NULL;
	if (rel_name != NULL)
		rel_path = join_path(rcv->root, rel_name);
	if (rel_name != NULL) {
		if (asprintf(&tmp_link, "%s/active.tmp-%llu", rcv->root,
		    (unsigned long long)id) < 0)
			tmp_link = NULL;
	}
	if (rel_name == NULL || rel_path == NULL || tmp_link == NULL) {
		pthread_mutex_unlock(&rcv->lock);
		err_set(err, RR_E_MEMORY, NULL, -1, "out of memory");
		rc = RR_E_MEMORY;
		goto fail_unregister;
	}

	/*
	 * Atomic publication: the fully verified tree moves into its
	 * release directory, then one rename(2) swaps the active link.
	 */
	if (rename(sess->extract_dir, rel_path) != 0) {
		pthread_mutex_unlock(&rcv->lock);
		err_set(err, RR_E_IO, rel_path, -1,
		    "cannot publish release dir: %s", strerror(errno));
		rc = RR_E_IO;
		goto fail_unregister;
	}
	unlink(tmp_link);
	if (symlink(rel_name, tmp_link) != 0) {
		pthread_mutex_unlock(&rcv->lock);
		err_set(err, RR_E_IO, tmp_link, -1,
		    "cannot create active link: %s", strerror(errno));
		rc = RR_E_IO;
		goto fail_remove_rel;
	}
	if (rename(tmp_link, rcv->active_link) != 0) {
		pthread_mutex_unlock(&rcv->lock);
		err_set(err, RR_E_IO, rcv->active_link, -1,
		    "cannot swap active link: %s", strerror(errno));
		rc = RR_E_IO;
		unlink(tmp_link);
		goto fail_remove_rel;
	}
	rcv->active_id = id;
	pthread_mutex_unlock(&rcv->lock);

	if (release_id != NULL)
		*release_id = id;

	/* Remove only staging leftovers; the published tree now lives
	 * under rel_path. */
	remove_tree(sess->dir);
	free(sess->dir);
	free(sess->data_path);
	free(sess->extract_dir);
	free(rel_name);
	free(rel_path);
	free(tmp_link);
	rr_manifest_destroy(sess->manifest);
	free(sess);
	return RR_OK;

fail_remove_rel:
	/* Publication never happened: delete the moved tree explicitly. */
	remove_tree(rel_path);
fail_unregister:
	pthread_mutex_lock(&rcv->lock);
	{
		size_t i;
		for (i = 0; i < rcv->release_count; i++) {
			if (rcv->releases[i].id == id) {
				rcv->releases[i] =
				    rcv->releases[rcv->release_count - 1];
				rcv->release_count--;
				break;
			}
		}
	}
	pthread_mutex_unlock(&rcv->lock);
fail:
	/* Staging content must never become visible; discard it all. */
	remove_tree(sess->dir);
	free(rel_name);
	free(rel_path);
	free(tmp_link);
	rr_session_abort(sess);
	return rc;
}

/* ------------------------------------------------------------------ */
/* Garbage collection.                                                */
/* ------------------------------------------------------------------ */

int
rr_receiver_gc(struct rr_receiver *rcv, struct rr_error *err)
{
	size_t i;

	err_clear(err);
	if (rcv == NULL) {
		err_set(err, RR_E_BAD_USAGE, NULL, -1, "null receiver");
		return RR_E_BAD_USAGE;
	}
	pthread_mutex_lock(&rcv->lock);
	for (i = 0; i < rcv->release_count; i++) {
		char *path, *name;

		if (rcv->releases[i].id == rcv->active_id ||
		    rcv->releases[i].refs != 0)
			continue;
		if (asprintf(&name, "rel-%llu",
		    (unsigned long long)rcv->releases[i].id) < 0) {
			pthread_mutex_unlock(&rcv->lock);
			err_set(err, RR_E_MEMORY, NULL, -1, "out of memory");
			return RR_E_MEMORY;
		}
		path = join_path(rcv->root, name);
		free(name);
		if (path == NULL) {
			pthread_mutex_unlock(&rcv->lock);
			err_set(err, RR_E_MEMORY, NULL, -1, "out of memory");
			return RR_E_MEMORY;
		}
		if (remove_tree(path) != RR_OK) {
			err_set(err, RR_E_IO, path, -1,
			    "gc: cannot remove release: %s",
			    strerror(errno));
			free(path);
			pthread_mutex_unlock(&rcv->lock);
			return RR_E_IO;
		}
		free(path);
		rcv->releases[i] = rcv->releases[rcv->release_count - 1];
		rcv->release_count--;
		i--;
	}
	pthread_mutex_unlock(&rcv->lock);
	return RR_OK;
}

/* ------------------------------------------------------------------ */
/* Readers.                                                           */
/* ------------------------------------------------------------------ */

static struct rr_reader *
reader_open(struct rr_receiver *rcv, uint64_t id, struct rr_error *err)
{
	struct rr_reader *r;
	char *dir, *name, *mpath;

	pthread_mutex_lock(&rcv->lock);
	if (id == 0)
		id = rcv->active_id;
	if (id == 0 || release_find_locked(rcv, id) == NULL) {
		pthread_mutex_unlock(&rcv->lock);
		err_set(err, RR_E_BAD_USAGE, NULL, -1,
		    id == 0 ? "no active release yet" :
		    "release id %llu does not exist",
		    (unsigned long long)id);
		return NULL;
	}
	release_find_locked(rcv, id)->refs++;
	pthread_mutex_unlock(&rcv->lock);

	if (asprintf(&name, "rel-%llu", (unsigned long long)id) < 0)
		name = NULL;
	dir = name == NULL ? NULL : join_path(rcv->root, name);
	free(name);
	if (dir == NULL)
		goto memfail;
	mpath = join_path(dir, "manifest.tsv");
	if (mpath == NULL) {
		free(dir);
		goto memfail;
	}
	r = calloc(1, sizeof(*r));
	if (r == NULL) {
		free(mpath);
		free(dir);
		goto memfail;
	}
	r->rcv = rcv;
	r->release_id = id;
	r->dir = dir;
	r->manifest = rr_manifest_create();
	if (r->manifest == NULL) {
		free(mpath);
		free(r->dir);
		free(r);
		goto memfail;
	}
	if (rr_manifest_load(r->manifest, mpath, err) != RR_OK) {
		free(mpath);
		rr_manifest_destroy(r->manifest);
		free(r->dir);
		free(r);
		goto decref;
	}
	free(mpath);
	return r;

memfail:
	err_set(err, RR_E_MEMORY, NULL, -1, "out of memory");
decref:
	pthread_mutex_lock(&rcv->lock);
	{
		struct rr_release *rel = release_find_locked(rcv, id);
		if (rel != NULL && rel->refs > 0)
			rel->refs--;
	}
	pthread_mutex_unlock(&rcv->lock);
	return NULL;
}

struct rr_reader *
rr_reader_open_active(struct rr_receiver *rcv, struct rr_error *err)
{
	err_clear(err);
	if (rcv == NULL) {
		err_set(err, RR_E_BAD_USAGE, NULL, -1, "null receiver");
		return NULL;
	}
	return reader_open(rcv, 0, err);
}

struct rr_reader *
rr_reader_open_id(struct rr_receiver *rcv, uint64_t release_id,
    struct rr_error *err)
{
	err_clear(err);
	if (rcv == NULL) {
		err_set(err, RR_E_BAD_USAGE, NULL, -1, "null receiver");
		return NULL;
	}
	return reader_open(rcv, release_id, err);
}

void
rr_reader_close(struct rr_reader *reader)
{
	if (reader == NULL)
		return;
	pthread_mutex_lock(&reader->rcv->lock);
	{
		struct rr_release *rel =
		    release_find_locked(reader->rcv, reader->release_id);
		if (rel != NULL && rel->refs > 0)
			rel->refs--;
	}
	pthread_mutex_unlock(&reader->rcv->lock);
	free(reader->dir);
	rr_manifest_destroy(reader->manifest);
	free(reader);
}

uint64_t
rr_reader_release_id(const struct rr_reader *reader)
{
	return reader == NULL ? 0 : reader->release_id;
}

size_t
rr_reader_file_count(const struct rr_reader *reader)
{
	return reader == NULL ? 0 : rr_manifest_count(reader->manifest);
}

const struct rr_manifest *
rr_reader_manifest(const struct rr_reader *reader)
{
	return reader == NULL ? NULL : reader->manifest;
}

const char *
rr_reader_file_path(const struct rr_reader *reader, size_t index)
{
	const struct rr_manifest_entry *e;

	if (reader == NULL ||
	    (e = rr_manifest_get(reader->manifest, index)) == NULL)
		return NULL;
	return e->path;
}

uint64_t
rr_reader_file_size(const struct rr_reader *reader, size_t index)
{
	const struct rr_manifest_entry *e;

	if (reader == NULL ||
	    (e = rr_manifest_get(reader->manifest, index)) == NULL)
		return 0;
	return e->size;
}

FILE *
rr_reader_open_file(struct rr_reader *reader, const char *path,
    struct rr_error *err)
{
	char *full;
	FILE *f;

	err_clear(err);
	if (reader == NULL || path == NULL) {
		err_set(err, RR_E_BAD_USAGE, NULL, -1, "invalid argument");
		return NULL;
	}
	if (!path_is_safe(path) ||
	    rr_manifest_find(reader->manifest, path) == NULL) {
		err_set(err, RR_E_BAD_USAGE, path, -1,
		    "path is not part of release %llu",
		    (unsigned long long)reader->release_id);
		return NULL;
	}
	full = join_path(reader->dir, path);
	if (full == NULL) {
		err_set(err, RR_E_MEMORY, NULL, -1, "out of memory");
		return NULL;
	}
	f = fopen(full, "rb");
	if (f == NULL) {
		err_set(err, RR_E_IO, path, -1,
		    "cannot open release file: %s", strerror(errno));
		free(full);
		return NULL;
	}
	free(full);
	return f;
}

int
rr_reader_read_all(struct rr_reader *reader, const char *path,
    void **out_data, size_t *out_size, struct rr_error *err)
{
	FILE *f;
	const struct rr_manifest_entry *e;
	size_t size, got;
	void *buf;

	err_clear(err);
	if (out_data == NULL || out_size == NULL) {
		err_set(err, RR_E_BAD_USAGE, path, -1, "null output");
		return RR_E_BAD_USAGE;
	}
	*out_data = NULL;
	*out_size = 0;
	if (reader == NULL ||
	    (e = rr_manifest_find(reader->manifest, path)) == NULL) {
		err_set(err, RR_E_BAD_USAGE, path, -1,
		    "path is not part of this release");
		return RR_E_BAD_USAGE;
	}
	f = rr_reader_open_file(reader, path, err);
	if (f == NULL)
		return err->code;
	size = (size_t)e->size;
	buf = malloc(size + 1);
	if (buf == NULL) {
		fclose(f);
		err_set(err, RR_E_MEMORY, path, -1, "out of memory");
		return RR_E_MEMORY;
	}
	got = fread(buf, 1, size, f);
	if (got != size || ferror(f)) {
		fclose(f);
		free(buf);
		err_set(err, RR_E_IO, path, -1, "short read of release file");
		return RR_E_IO;
	}
	((char *)buf)[size] = '\0';
	fclose(f);
	*out_data = buf;
	*out_size = size;
	return RR_OK;
}
