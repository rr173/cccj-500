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
#include <sys/file.h>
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
	case RR_E_CONFLICT: return "RR_E_CONFLICT";
	case RR_E_NOT_ACCEPTED: return "RR_E_NOT_ACCEPTED";
	case RR_E_CHANNEL: return "RR_E_CHANNEL";
	case RR_E_LOG: return "RR_E_LOG";
	case RR_E_SUB: return "RR_E_SUB";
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

struct rr_channel_cache {
	char *name;
	uint64_t id;
};

struct rr_receiver {
	char *root;
	char *staging_dir;
	char *active_link;
	char *lock_path;		/* cross-process write lock file      */
	char *log_dir;			/* <root>/log                         */
	char *log_path;			/* <root>/log/commit.log (WAL)        */
	char *state_path;		/* <root>/log/state (compacted snap)  */
	char *channels_dir;		/* <root>/channels (materialized view)*/
	char *pins_dir;			/* <root>/pins (durable read pins)    */
	pthread_mutex_t lock;
	uint64_t next_id;
	uint64_t active_id;
	uint64_t log_seq;		/* last committed log seq in cache   */
	struct rr_release *releases;
	size_t release_count;
	size_t release_cap;
	struct rr_channel_cache *channels;
	size_t channel_count;
	size_t channel_cap;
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
	char *pin_dir;		/* durable pin token directory, or NULL */
	struct rr_manifest *manifest;
};

struct rr_snap_chan {
	char *name;
	uint64_t id;
	struct rr_reader *reader; /* NULL when the channel was absent */
};

struct rr_snapshot {
	struct rr_receiver *rcv;
	char *pin_dir;
	struct rr_snap_chan *chans;
	size_t count;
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

/* ------------------------------------------------------------------ */
/* Named channels, persistent commit log, snapshots and maintenance.   */
/* ------------------------------------------------------------------ */

#define RR_LOG_MAGIC "RR1L"
#define RR_LOG_HDR_SIZE 24
#define RR_STATE_MAGIC "RRST"
#define RR_STATE_VERSION 2u
#define RR_STATE_VERSION_MIN 1u
#define RR_CHANNEL_NAME_MAX 128
#define RR_LOG_PAYLOAD_MAX (256u * 1024u * 1024u)

enum rr_log_type {
	RR_LOG_COMMIT = 1,	/* release add / active / channel batch */
	RR_LOG_GC = 2,		/* reclamation tombstones                */
	RR_LOG_SUB_ADD = 3,	/* subscriber registration               */
	RR_LOG_SUB_ACK = 4	/* subscriber batch acknowledgement      */
};

/* CRC-32 (IEEE 802.3) used to frame every log/state record. */
static pthread_once_t rr_crc_once = PTHREAD_ONCE_INIT;
static uint32_t rr_crc_table[256];

static void
rr_crc_init(void)
{
	uint32_t i, k;

	for (i = 0; i < 256; i++) {
		uint32_t c = i;
		for (k = 0; k < 8; k++)
			c = (c & 1) ? (0xedb88320u ^ (c >> 1)) : (c >> 1);
		rr_crc_table[i] = c;
	}
}

static uint32_t
rr_crc32(const uint8_t *data, size_t len)
{
	uint32_t crc = 0xffffffffu;
	size_t i;

	pthread_once(&rr_crc_once, rr_crc_init);
	for (i = 0; i < len; i++)
		crc = rr_crc_table[(crc ^ data[i]) & 0xff] ^ (crc >> 8);
	return crc ^ 0xffffffffu;
}

static void
le_put16(uint8_t *p, uint16_t v)
{
	p[0] = (uint8_t)v;
	p[1] = (uint8_t)(v >> 8);
}

static void
le_put32(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)v;
	p[1] = (uint8_t)(v >> 8);
	p[2] = (uint8_t)(v >> 16);
	p[3] = (uint8_t)(v >> 24);
}

static void
le_put64(uint8_t *p, uint64_t v)
{
	le_put32(p, (uint32_t)v);
	le_put32(p + 4, (uint32_t)(v >> 32));
}

static uint16_t
le_get16(const uint8_t *p)
{
	return (uint16_t)(p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t
le_get32(const uint8_t *p)
{
	return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
	    ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint64_t
le_get64(const uint8_t *p)
{
	return (uint64_t)le_get32(p) | ((uint64_t)le_get32(p + 4) << 32);
}

/* Growable byte buffer used to encode records. */
struct rr_buf {
	uint8_t *p;
	size_t len;
	size_t cap;
};

static int
buf_reserve(struct rr_buf *b, size_t need)
{
	size_t ncap;
	uint8_t *np;

	if (need <= b->cap)
		return RR_OK;
	ncap = b->cap ? b->cap * 2 : 256;
	while (ncap < need)
		ncap *= 2;
	np = realloc(b->p, ncap);
	if (np == NULL)
		return RR_E_MEMORY;
	b->p = np;
	b->cap = ncap;
	return RR_OK;
}

static int
buf_append(struct rr_buf *b, const void *data, size_t n)
{
	if (n > 0 && buf_reserve(b, b->len + n) != RR_OK)
		return RR_E_MEMORY;
	if (n > 0)
		memcpy(b->p + b->len, data, n);
	b->len += n;
	return RR_OK;
}

static int buf_u8(struct rr_buf *b, uint8_t v)
{ return buf_append(b, &v, 1); }
static int buf_u16(struct rr_buf *b, uint16_t v)
{ uint8_t t[2]; le_put16(t, v); return buf_append(b, t, 2); }
static int buf_u32(struct rr_buf *b, uint32_t v)
{ uint8_t t[4]; le_put32(t, v); return buf_append(b, t, 4); }
static int buf_u64(struct rr_buf *b, uint64_t v)
{ uint8_t t[8]; le_put64(t, v); return buf_append(b, t, 8); }

/* Channel names are single path components used as symlink names. */
static int
channel_name_valid(const char *name)
{
	size_t n, i;
	unsigned char c;

	if (name == NULL)
		return 0;
	n = strlen(name);
	if (n == 0 || n > RR_CHANNEL_NAME_MAX)
		return 0;
	if (strcmp(name, ".") == 0 || strcmp(name, "..") == 0)
		return 0;
	for (i = 0; i < n; i++) {
		c = (unsigned char)name[i];
		if (c == '/' || c < 0x20 || c == 0x7f)
			return 0;
	}
	return 1;
}

/* Durable logical state reconstructed from the state snapshot + log. */
struct rr_rel {
	uint64_t id;
	int tomb;			/* reclaimed (tombstone) */
};

struct rr_chan {
	char *name;
	uint64_t id;
};

/* One registered distributor and its durable delivery position. */
struct rr_sub {
	char *name;
	uint64_t acked;		/* last acknowledged publish seq */
};

/* One retained delivery batch: a committed channel batch not yet
 * acknowledged by every subscriber. */
struct rr_batch_op {
	char *channel;			/* owned */
	uint64_t expect_id;
	uint64_t target_id;
};

struct rr_batch {
	uint64_t seq;			/* publish seq (commit-log seq) */
	struct rr_batch_op *ops;	/* owned array */
	size_t nops;
};

struct rr_state {
	uint64_t seq;			/* last applied log sequence */
	uint64_t next_id;		/* next release id to allocate */
	uint64_t active_id;		/* legacy "active" pointer */
	struct rr_rel *rels;
	size_t nrel, caprel;
	struct rr_chan *chans;
	size_t nch, capch;
	struct rr_sub *subs;
	size_t nsub, capsub;
	struct rr_batch *batches;
	size_t nbat, capbat;
};

static void
state_init(struct rr_state *st)
{
	memset(st, 0, sizeof(*st));
}

static struct rr_rel *
state_find_rel(const struct rr_state *st, uint64_t id)
{
	size_t i;

	for (i = 0; i < st->nrel; i++)
		if (st->rels[i].id == id)
			return &st->rels[i];
	return NULL;
}

static struct rr_chan *
state_find_chan(const struct rr_state *st, const char *name)
{
	size_t i;

	for (i = 0; i < st->nch; i++)
		if (strcmp(st->chans[i].name, name) == 0)
			return &st->chans[i];
	return NULL;
}

static int
state_upsert_rel(struct rr_state *st, uint64_t id, int tomb)
{
	struct rr_rel *r = state_find_rel(st, id);
	size_t ncap;
	struct rr_rel *nr;

	if (r != NULL) {
		r->tomb = tomb;
		return RR_OK;
	}
	if (st->nrel == st->caprel) {
		ncap = st->caprel ? st->caprel * 2 : 8;
		nr = realloc(st->rels, ncap * sizeof(*nr));
		if (nr == NULL)
			return RR_E_MEMORY;
		st->rels = nr;
		st->caprel = ncap;
	}
	st->rels[st->nrel].id = id;
	st->rels[st->nrel].tomb = tomb;
	st->nrel++;
	return RR_OK;
}

/* Set a channel target; id == 0 removes the channel (clear). */
static int
state_set_chan(struct rr_state *st, const char *name, uint64_t id)
{
	struct rr_chan *c = state_find_chan(st, name);
	char *copy;
	size_t ncap;
	struct rr_chan *nc;

	if (id == 0) {
		if (c == NULL)
			return RR_OK;
		free(c->name);
		*c = st->chans[st->nch - 1];
		st->nch--;
		return RR_OK;
	}
	if (c != NULL) {
		c->id = id;
		return RR_OK;
	}
	copy = xstrdup(name);
	if (copy == NULL)
		return RR_E_MEMORY;
	if (st->nch == st->capch) {
		ncap = st->capch ? st->capch * 2 : 8;
		nc = realloc(st->chans, ncap * sizeof(*nc));
		if (nc == NULL) {
			free(copy);
			return RR_E_MEMORY;
		}
		st->chans = nc;
		st->capch = ncap;
	}
	st->chans[st->nch].name = copy;
	st->chans[st->nch].id = id;
	st->nch++;
	return RR_OK;
}

static void
state_free(struct rr_state *st)
{
	size_t i, j;

	for (i = 0; i < st->nch; i++)
		free(st->chans[i].name);
	free(st->chans);
	free(st->rels);
	for (i = 0; i < st->nsub; i++)
		free(st->subs[i].name);
	free(st->subs);
	for (i = 0; i < st->nbat; i++) {
		for (j = 0; j < st->batches[i].nops; j++)
			free(st->batches[i].ops[j].channel);
		free(st->batches[i].ops);
	}
	free(st->batches);
	memset(st, 0, sizeof(*st));
}

static struct rr_sub *
state_find_sub(const struct rr_state *st, const char *name)
{
	size_t i;

	for (i = 0; i < st->nsub; i++)
		if (strcmp(st->subs[i].name, name) == 0)
			return &st->subs[i];
	return NULL;
}

/* Register a subscriber at position `acked`; a known name is kept as
 * is so re-registration never rewinds a live position. */
static int
state_add_sub(struct rr_state *st, const char *name, uint64_t acked)
{
	struct rr_sub *ns;
	char *copy;
	size_t ncap;

	if (state_find_sub(st, name) != NULL)
		return RR_OK;
	copy = xstrdup(name);
	if (copy == NULL)
		return RR_E_MEMORY;
	if (st->nsub == st->capsub) {
		ncap = st->capsub ? st->capsub * 2 : 8;
		ns = realloc(st->subs, ncap * sizeof(*ns));
		if (ns == NULL) {
			free(copy);
			return RR_E_MEMORY;
		}
		st->subs = ns;
		st->capsub = ncap;
	}
	st->subs[st->nsub].name = copy;
	st->subs[st->nsub].acked = acked;
	st->nsub++;
	return RR_OK;
}

/* Append one retained delivery batch, taking ownership of `ops`. */
static int
state_append_batch(struct rr_state *st, uint64_t seq,
    struct rr_batch_op *ops, size_t nops)
{
	struct rr_batch *nb;
	size_t ncap;

	if (st->nbat == st->capbat) {
		ncap = st->capbat ? st->capbat * 2 : 8;
		nb = realloc(st->batches, ncap * sizeof(*nb));
		if (nb == NULL)
			return RR_E_MEMORY;
		st->batches = nb;
		st->capbat = ncap;
	}
	st->batches[st->nbat].seq = seq;
	st->batches[st->nbat].ops = ops;
	st->batches[st->nbat].nops = nops;
	st->nbat++;
	return RR_OK;
}

/* The earliest delivery batch still unacknowledged by `acked`, or
 * NULL when the subscriber is caught up. */
static const struct rr_batch *
state_pending_batch(const struct rr_state *st, uint64_t acked)
{
	size_t i;

	for (i = 0; i < st->nbat; i++)
		if (st->batches[i].seq > acked)
			return &st->batches[i];
	return NULL;
}

/* Drop delivery batches no subscriber still needs. */
static void
state_prune_batches(struct rr_state *st)
{
	uint64_t min_ack = UINT64_MAX;
	size_t i, j, keep = 0;

	for (i = 0; i < st->nsub; i++)
		if (st->subs[i].acked < min_ack)
			min_ack = st->subs[i].acked;
	for (i = 0; i < st->nbat; i++) {
		if (st->batches[i].seq > min_ack) {
			if (keep != i)
				st->batches[keep] = st->batches[i];
			keep++;
			continue;
		}
		for (j = 0; j < st->batches[i].nops; j++)
			free(st->batches[i].ops[j].channel);
		free(st->batches[i].ops);
	}
	st->nbat = keep;
}

/* Simple set of release ids (pin / live sets). */
struct rr_idset {
	uint64_t *v;
	size_t n, cap;
};

static int
idset_add(struct rr_idset *s, uint64_t id)
{
	size_t i, ncap;
	uint64_t *nv;

	for (i = 0; i < s->n; i++)
		if (s->v[i] == id)
			return RR_OK;
	if (s->n == s->cap) {
		ncap = s->cap ? s->cap * 2 : 16;
		nv = realloc(s->v, ncap * sizeof(*nv));
		if (nv == NULL)
			return RR_E_MEMORY;
		s->v = nv;
		s->cap = ncap;
	}
	s->v[s->n++] = id;
	return RR_OK;
}

static int
idset_has(const struct rr_idset *s, uint64_t id)
{
	size_t i;

	for (i = 0; i < s->n; i++)
		if (s->v[i] == id)
			return 1;
	return 0;
}

static void
idset_free(struct rr_idset *s)
{
	free(s->v);
	memset(s, 0, sizeof(*s));
}

/* Cross-process serialization on <root>/lock. */
static int
rr_lock_acquire(const char *lock_path, int how)
{
	int fd = open(lock_path, O_RDWR | O_CREAT, 0600);

	if (fd < 0)
		return -1;
	if (flock(fd, how) != 0) {
		int e = errno;
		close(fd);
		errno = e;
		return -1;
	}
	return fd;
}

static void
rr_lock_release(int fd)
{
	if (fd >= 0) {
		flock(fd, LOCK_UN);
		close(fd);
	}
}

static void
fsync_path_dir(const char *path)
{
	int d = open(path, O_RDONLY | O_DIRECTORY);

	if (d >= 0) {
		(void)fsync(d);
		close(d);
	}
}

static ssize_t
read_full_fd(int fd, void *buf, size_t n)
{
	uint8_t *p = buf;
	size_t got = 0;

	while (got < n) {
		ssize_t r = read(fd, p + got, n - got);
		if (r == 0)
			break;
		if (r < 0) {
			if (errno == EINTR)
				continue;
			return -1;
		}
		got += (size_t)r;
	}
	return (ssize_t)got;
}

static int
write_all_fd(int fd, const uint8_t *p, size_t n)
{
	size_t off = 0;

	while (off < n) {
		ssize_t w = write(fd, p + off, n - off);
		if (w < 0) {
			if (errno == EINTR)
				continue;
			return RR_E_IO;
		}
		off += (size_t)w;
	}
	return RR_OK;
}

static unsigned long g_tmp_counter;

static void
make_tmp_name(char *buf, size_t sz, const char *dir, const char *prefix)
{
	unsigned long c = (unsigned long)__atomic_add_fetch(
	    &g_tmp_counter, 1, __ATOMIC_SEQ_CST);

	snprintf(buf, sz, "%s/%s-%ld-%lu", dir, prefix, (long)getpid(), c);
}

/* Atomically replace link_path with a symlink to target (same dir). */
static int
symlink_replace(const char *link_path, const char *target,
    const char *tmp_dir)
{
	char tmp[4096];

	make_tmp_name(tmp, sizeof(tmp), tmp_dir, "link.tmp");
	unlink(tmp);
	if (symlink(target, tmp) != 0)
		return RR_E_IO;
	if (rename(tmp, link_path) != 0) {
		unlink(tmp);
		return RR_E_IO;
	}
	return RR_OK;
}

/* ------------------------------------------------------------------ */
/* Commit records.                                                    */
/* ------------------------------------------------------------------ */

/* The logical content of one COMMIT record (reception or channel batch). */
struct rr_commit_req {
	int has_active;
	uint64_t active_id;
	const uint64_t *add_ids;
	size_t nadd;
	const struct rr_channel_op *ops;
	size_t nops;
};

static int
encode_commit_payload(const struct rr_commit_req *r, struct rr_buf *b)
{
	size_t i;

	if (r->nadd > UINT32_MAX || r->nops > UINT32_MAX)
		return RR_E_BAD_USAGE;
	if (buf_u32(b, r->has_active ? 1u : 0u) != RR_OK)
		return RR_E_MEMORY;
	if (r->has_active && buf_u64(b, r->active_id) != RR_OK)
		return RR_E_MEMORY;
	if (buf_u32(b, (uint32_t)r->nadd) != RR_OK)
		return RR_E_MEMORY;
	for (i = 0; i < r->nadd; i++)
		if (buf_u64(b, r->add_ids[i]) != RR_OK)
			return RR_E_MEMORY;
	if (buf_u32(b, (uint32_t)r->nops) != RR_OK)
		return RR_E_MEMORY;
	for (i = 0; i < r->nops; i++) {
		uint16_t nl = (uint16_t)strlen(r->ops[i].channel);
		if (buf_u16(b, nl) != RR_OK ||
		    buf_append(b, r->ops[i].channel, nl) != RR_OK ||
		    buf_u64(b, r->ops[i].expect_id) != RR_OK ||
		    buf_u64(b, r->ops[i].target_id) != RR_OK)
			return RR_E_MEMORY;
	}
	return RR_OK;
}

static int
log_frame_encode(struct rr_buf *out, uint32_t type, uint64_t seq,
    const uint8_t *payload, size_t plen)
{
	uint8_t hdr[RR_LOG_HDR_SIZE];
	uint32_t crc;

	if (plen > RR_LOG_PAYLOAD_MAX)
		return RR_E_BAD_USAGE;
	memcpy(hdr, RR_LOG_MAGIC, 4);
	le_put32(hdr + 4, (uint32_t)plen);
	le_put64(hdr + 8, seq);
	le_put32(hdr + 16, type);
	crc = rr_crc32(payload, plen);
	le_put32(hdr + 20, crc);
	if (buf_append(out, hdr, sizeof(hdr)) != RR_OK ||
	    buf_append(out, payload, plen) != RR_OK)
		return RR_E_MEMORY;
	return RR_OK;
}

/* Apply a decoded COMMIT payload to the in-memory state.  Channel
 * batches (nops > 0) are additionally retained as delivery batches
 * keyed by the record's publish sequence number. */
static int
apply_commit_payload(struct rr_state *st, const uint8_t *p, size_t len,
    uint64_t seq)
{
	size_t pos = 0;
	uint32_t flags, nadd, nops;
	uint32_t i;
	struct rr_batch_op *ops = NULL;
	int rc = RR_OK;

#define RR_NEED(n) do { if (pos + (size_t)(n) > len) return RR_E_LOG; } while (0)

	RR_NEED(4);
	flags = le_get32(p + pos);
	pos += 4;
	if (flags & 1u) {
		RR_NEED(8);
		st->active_id = le_get64(p + pos);
		pos += 8;
	}
	RR_NEED(4);
	nadd = le_get32(p + pos);
	pos += 4;
	if (nadd > 1000000u)
		return RR_E_LOG;
	for (i = 0; i < nadd; i++) {
		uint64_t id;
		RR_NEED(8);
		id = le_get64(p + pos);
		pos += 8;
		if (state_upsert_rel(st, id, 0) != RR_OK)
			return RR_E_MEMORY;
		if (id >= st->next_id)
			st->next_id = id + 1;
	}
	RR_NEED(4);
	nops = le_get32(p + pos);
	pos += 4;
	if (nops > 100000u)
		return RR_E_LOG;
	if (nops > 0) {
		ops = calloc(nops, sizeof(*ops));
		if (ops == NULL)
			return RR_E_MEMORY;
	}
	for (i = 0; i < nops; i++) {
		uint16_t nl;
		char *name;

		RR_NEED(2);
		nl = le_get16(p + pos);
		pos += 2;
		RR_NEED((size_t)nl + 16);
		name = malloc((size_t)nl + 1);
		if (name == NULL) {
			rc = RR_E_MEMORY;
			goto fail;
		}
		memcpy(name, p + pos, nl);
		name[nl] = '\0';
		pos += nl;
		ops[i].channel = name;
		ops[i].expect_id = le_get64(p + pos);
		pos += 8;
		ops[i].target_id = le_get64(p + pos);
		pos += 8;
	}
	for (i = 0; i < nops; i++) {
		if (state_set_chan(st, ops[i].channel, ops[i].target_id)
		    != RR_OK) {
			rc = RR_E_MEMORY;
			goto fail;
		}
	}
	if (nops > 0) {
		if (state_append_batch(st, seq, ops, nops) != RR_OK) {
			rc = RR_E_MEMORY;
			goto fail;
		}
		ops = NULL;	/* ownership moved to the batch list */
	}
#undef RR_NEED
	return RR_OK;

fail:
	if (ops != NULL) {
		uint32_t k;
		for (k = 0; k < nops; k++)
			free(ops[k].channel);
		free(ops);
	}
	return rc;
}

static int
apply_gc_payload(struct rr_state *st, const uint8_t *p, size_t len)
{
	size_t pos = 0;
	uint32_t n, i;

	if (len < 4)
		return RR_E_LOG;
	n = le_get32(p);
	pos = 4;
	if (n > 1000000u || len < pos + (size_t)n * 8)
		return RR_E_LOG;
	for (i = 0; i < n; i++) {
		uint64_t id = le_get64(p + pos);
		pos += 8;
		if (state_upsert_rel(st, id, 1) != RR_OK)
			return RR_E_MEMORY;
	}
	return RR_OK;
}

/* ------------------------------------------------------------------ */
/* Subscriber records: registration and batch acknowledgement.         */
/* ------------------------------------------------------------------ */

/* SUB_ADD payload: u16 name length + name bytes.  The subscriber's
 * initial position is the sequence number of the record itself, so
 * delivery starts at the first batch committed after registration. */
static int
encode_sub_add_payload(const char *name, struct rr_buf *b)
{
	uint16_t nl = (uint16_t)strlen(name);

	if (buf_u16(b, nl) != RR_OK || buf_append(b, name, nl) != RR_OK)
		return RR_E_MEMORY;
	return RR_OK;
}

/* SUB_ACK payload: u16 name length + name bytes + u64 acked seq. */
static int
encode_sub_ack_payload(const char *name, uint64_t acked, struct rr_buf *b)
{
	if (encode_sub_add_payload(name, b) != RR_OK ||
	    buf_u64(b, acked) != RR_OK)
		return RR_E_MEMORY;
	return RR_OK;
}

static int
apply_sub_add_payload(struct rr_state *st, const uint8_t *p, size_t len,
    uint64_t seq)
{
	uint16_t nl;
	char *name;
	int rc;

	if (len < 2)
		return RR_E_LOG;
	nl = le_get16(p);
	if (len != 2 + (size_t)nl)
		return RR_E_LOG;
	name = malloc((size_t)nl + 1);
	if (name == NULL)
		return RR_E_MEMORY;
	memcpy(name, p + 2, nl);
	name[nl] = '\0';
	rc = state_add_sub(st, name, seq);
	free(name);
	return rc;
}

static int
apply_sub_ack_payload(struct rr_state *st, const uint8_t *p, size_t len)
{
	uint16_t nl;
	char *name;
	uint64_t acked;
	struct rr_sub *sub;
	int rc = RR_OK;

	if (len < 2)
		return RR_E_LOG;
	nl = le_get16(p);
	if (len != 2 + (size_t)nl + 8)
		return RR_E_LOG;
	name = malloc((size_t)nl + 1);
	if (name == NULL)
		return RR_E_MEMORY;
	memcpy(name, p + 2, nl);
	name[nl] = '\0';
	acked = le_get64(p + 2 + nl);
	sub = state_find_sub(st, name);
	/* Acks only ever move a position forward.  An ack for an unknown
	 * subscriber cannot come from a well-formed log (the writer
	 * checks registration first), so treat it as corruption and stop
	 * replay like any other invalid record. */
	if (sub != NULL) {
		if (acked > sub->acked)
			sub->acked = acked;
	} else {
		rc = RR_E_LOG;
	}
	free(name);
	return rc;
}

/*
 * Replay the active log.  Frames with seq <= base_seq are already
 * represented by the compacted state snapshot and are skipped (their
 * bytes still count toward good_end).  A partial/corrupt tail stops
 * replay; *good_end is the offset after the last valid frame and is
 * where the next writer truncates before appending.
 */
static int
log_replay(const char *path, struct rr_state *st, uint64_t base_seq,
    off_t *good_end)
{
	int fd = open(path, O_RDONLY);
	off_t end = 0;

	if (fd < 0) {
		if (errno == ENOENT) {
			if (good_end != NULL)
				*good_end = 0;
			return RR_OK;
		}
		return RR_E_IO;
	}
	for (;;) {
		uint8_t hdr[RR_LOG_HDR_SIZE];
		ssize_t r = read_full_fd(fd, hdr, sizeof(hdr));
		uint32_t plen, type, crc;
		uint64_t seq;
		uint8_t *pay;
		ssize_t pr;
		int rc;

		if (r == 0)
			break;			/* clean EOF */
		if (r < 0 || r < (ssize_t)sizeof(hdr))
			break;			/* torn header / I/O error */
		if (memcmp(hdr, RR_LOG_MAGIC, 4) != 0)
			break;
		plen = le_get32(hdr + 4);
		seq = le_get64(hdr + 8);
		type = le_get32(hdr + 16);
		crc = le_get32(hdr + 20);
		if (plen > RR_LOG_PAYLOAD_MAX)
			break;
		pay = malloc(plen ? plen : 1);
		if (pay == NULL) {
			close(fd);
			return RR_E_MEMORY;
		}
		pr = read_full_fd(fd, pay, plen);
		if (pr < (ssize_t)plen || rr_crc32(pay, plen) != crc) {
			free(pay);
			break;			/* torn or corrupt record */
		}
		if (seq > base_seq) {
			if (type == RR_LOG_COMMIT)
				rc = apply_commit_payload(st, pay, plen, seq);
			else if (type == RR_LOG_GC)
				rc = apply_gc_payload(st, pay, plen);
			else if (type == RR_LOG_SUB_ADD)
				rc = apply_sub_add_payload(st, pay, plen, seq);
			else if (type == RR_LOG_SUB_ACK)
				rc = apply_sub_ack_payload(st, pay, plen);
			else
				rc = RR_E_LOG;
			free(pay);
			if (rc != RR_OK)
				break;
			st->seq = seq;
		} else {
			free(pay);
		}
		end += (off_t)RR_LOG_HDR_SIZE + (off_t)plen;
	}
	close(fd);
	if (good_end != NULL)
		*good_end = end;
	return RR_OK;
}

/* ------------------------------------------------------------------ */
/* Compacted state snapshot.                                          */
/* ------------------------------------------------------------------ */

static uint8_t *
read_file_all(const char *path, size_t *len_out)
{
	int fd = open(path, O_RDONLY);
	struct stat sb;
	size_t cap = 4096, len = 0;
	uint8_t *buf;

	if (fd < 0)
		return NULL;
	if (fstat(fd, &sb) == 0 && S_ISREG(sb.st_mode) && sb.st_size >= 0)
		cap = (size_t)sb.st_size + 1;
	buf = malloc(cap);
	if (buf == NULL) {
		close(fd);
		return NULL;
	}
	for (;;) {
		ssize_t r;
		if (len == cap) {
			uint8_t *nb = realloc(buf, cap * 2);
			if (nb == NULL) {
				free(buf);
				close(fd);
				return NULL;
			}
			buf = nb;
			cap *= 2;
		}
		r = read(fd, buf + len, cap - len);
		if (r == 0)
			break;
		if (r < 0) {
			if (errno == EINTR)
				continue;
			free(buf);
			close(fd);
			return NULL;
		}
		len += (size_t)r;
	}
	close(fd);
	buf[len] = '\0';
	*len_out = len;
	return buf;
}

static int
state_encode(const struct rr_state *st, struct rr_buf *b)
{
	size_t i, j;

	if (buf_append(b, RR_STATE_MAGIC, 4) != RR_OK ||
	    buf_u32(b, RR_STATE_VERSION) != RR_OK ||
	    buf_u64(b, st->seq) != RR_OK ||
	    buf_u64(b, st->next_id) != RR_OK ||
	    buf_u64(b, st->active_id) != RR_OK ||
	    buf_u32(b, (uint32_t)st->nrel) != RR_OK)
		return RR_E_MEMORY;
	for (i = 0; i < st->nrel; i++) {
		if (buf_u64(b, st->rels[i].id) != RR_OK ||
		    buf_u8(b, st->rels[i].tomb ? 1 : 0) != RR_OK)
			return RR_E_MEMORY;
	}
	if (buf_u32(b, (uint32_t)st->nch) != RR_OK)
		return RR_E_MEMORY;
	for (i = 0; i < st->nch; i++) {
		uint16_t nl = (uint16_t)strlen(st->chans[i].name);
		if (buf_u16(b, nl) != RR_OK ||
		    buf_append(b, st->chans[i].name, nl) != RR_OK ||
		    buf_u64(b, st->chans[i].id) != RR_OK)
			return RR_E_MEMORY;
	}
	/* Subscriber registry. */
	if (buf_u32(b, (uint32_t)st->nsub) != RR_OK)
		return RR_E_MEMORY;
	for (i = 0; i < st->nsub; i++) {
		uint16_t nl = (uint16_t)strlen(st->subs[i].name);
		if (buf_u16(b, nl) != RR_OK ||
		    buf_append(b, st->subs[i].name, nl) != RR_OK ||
		    buf_u64(b, st->subs[i].acked) != RR_OK)
			return RR_E_MEMORY;
	}
	/* Retained (not fully acknowledged) delivery batches. */
	if (buf_u32(b, (uint32_t)st->nbat) != RR_OK)
		return RR_E_MEMORY;
	for (i = 0; i < st->nbat; i++) {
		if (buf_u64(b, st->batches[i].seq) != RR_OK ||
		    buf_u32(b, (uint32_t)st->batches[i].nops) != RR_OK)
			return RR_E_MEMORY;
		for (j = 0; j < st->batches[i].nops; j++) {
			uint16_t nl =
			    (uint16_t)strlen(st->batches[i].ops[j].channel);
			if (buf_u16(b, nl) != RR_OK ||
			    buf_append(b, st->batches[i].ops[j].channel, nl)
			    != RR_OK ||
			    buf_u64(b, st->batches[i].ops[j].expect_id)
			    != RR_OK ||
			    buf_u64(b, st->batches[i].ops[j].target_id)
			    != RR_OK)
				return RR_E_MEMORY;
		}
	}
	return RR_OK;
}

static int
state_write_atomic(struct rr_receiver *rcv, const struct rr_state *st,
    struct rr_error *err)
{
	struct rr_buf b = {0};
	char tmp[4096];
	FILE *f;
	uint32_t crc;
	int rc = RR_OK;

	if (state_encode(st, &b) != RR_OK) {
		free(b.p);
		err_set(err, RR_E_MEMORY, NULL, -1, "out of memory");
		return RR_E_MEMORY;
	}
	crc = rr_crc32(b.p, b.len);
	if (buf_u32(&b, crc) != RR_OK) {
		free(b.p);
		err_set(err, RR_E_MEMORY, NULL, -1, "out of memory");
		return RR_E_MEMORY;
	}
	make_tmp_name(tmp, sizeof(tmp), rcv->log_dir, "state.tmp");
	f = fopen(tmp, "wb");
	if (f == NULL) {
		free(b.p);
		err_set(err, RR_E_IO, tmp, -1, "cannot write state snapshot: %s",
		    strerror(errno));
		return RR_E_IO;
	}
	if (fwrite(b.p, 1, b.len, f) != b.len || fflush(f) != 0 ||
	    fsync(fileno(f)) != 0) {
		err_set(err, RR_E_IO, tmp, -1,
		    "error writing state snapshot: %s", strerror(errno));
		fclose(f);
		unlink(tmp);
		free(b.p);
		return RR_E_IO;
	}
	if (fclose(f) != 0) {
		err_set(err, RR_E_IO, tmp, -1,
		    "error closing state snapshot: %s", strerror(errno));
		unlink(tmp);
		free(b.p);
		return RR_E_IO;
	}
	free(b.p);
	if (rename(tmp, rcv->state_path) != 0) {
		err_set(err, RR_E_IO, rcv->state_path, -1,
		    "cannot install state snapshot: %s", strerror(errno));
		unlink(tmp);
		return RR_E_IO;
	}
	fsync_path_dir(rcv->log_dir);
	return rc;
}

/* Returns RR_OK and fills st when a valid snapshot exists. */
static int
state_read_file(const char *path, struct rr_state *st)
{
	size_t len, pos = 0;
	uint8_t *buf = read_file_all(path, &len);
	uint32_t version, nrel, nch, crc_stored, crc_calc;
	uint64_t i;

	if (buf == NULL)
		return RR_E_IO;
	if (len < 44 || memcmp(buf, RR_STATE_MAGIC, 4) != 0)
		goto bad;
	pos = 4;
	version = le_get32(buf + pos);
	pos += 4;
	if (version < RR_STATE_VERSION_MIN || version > RR_STATE_VERSION)
		goto bad;
	st->seq = le_get64(buf + pos);
	pos += 8;
	st->next_id = le_get64(buf + pos);
	pos += 8;
	st->active_id = le_get64(buf + pos);
	pos += 8;
	nrel = le_get32(buf + pos);
	pos += 4;
	if (nrel > 1000000u || pos + (size_t)nrel * 9 > len)
		goto bad;
	for (i = 0; i < nrel; i++) {
		uint64_t id = le_get64(buf + pos);
		int tomb = buf[pos + 8] != 0;
		pos += 9;
		if (state_upsert_rel(st, id, tomb) != RR_OK)
			goto mem;
	}
	nch = le_get32(buf + pos);
	pos += 4;
	if (nch > 100000u)
		goto bad;
	for (i = 0; i < nch; i++) {
		uint16_t nl;
		char *name;
		uint64_t id;
		if (pos + 2 > len)
			goto bad;
		nl = le_get16(buf + pos);
		pos += 2;
		if (pos + (size_t)nl + 8 > len)
			goto bad;
		name = malloc((size_t)nl + 1);
		if (name == NULL)
			goto mem;
		memcpy(name, buf + pos, nl);
		name[nl] = '\0';
		pos += nl;
		id = le_get64(buf + pos);
		pos += 8;
		if (state_set_chan(st, name, id) != RR_OK) {
			free(name);
			goto mem;
		}
		free(name);
	}
	if (version >= 2) {
		uint32_t nsub, nbat;

		/* Subscriber registry. */
		if (pos + 4 > len)
			goto bad;
		nsub = le_get32(buf + pos);
		pos += 4;
		if (nsub > 100000u)
			goto bad;
		for (i = 0; i < nsub; i++) {
			uint16_t nl;
			char *name;
			uint64_t acked;
			if (pos + 2 > len)
				goto bad;
			nl = le_get16(buf + pos);
			pos += 2;
			if (pos + (size_t)nl + 8 > len)
				goto bad;
			name = malloc((size_t)nl + 1);
			if (name == NULL)
				goto mem;
			memcpy(name, buf + pos, nl);
			name[nl] = '\0';
			pos += nl;
			acked = le_get64(buf + pos);
			pos += 8;
			if (state_add_sub(st, name, acked) != RR_OK) {
				free(name);
				goto mem;
			}
			free(name);
		}
		/* Retained delivery batches. */
		if (pos + 4 > len)
			goto bad;
		nbat = le_get32(buf + pos);
		pos += 4;
		if (nbat > 1000000u)
			goto bad;
		for (i = 0; i < nbat; i++) {
			uint64_t seq;
			uint32_t nops, k;
			struct rr_batch_op *ops;

			if (pos + 12 > len)
				goto bad;
			seq = le_get64(buf + pos);
			pos += 8;
			nops = le_get32(buf + pos);
			pos += 4;
			if (nops > 100000u)
				goto bad;
			ops = calloc(nops ? nops : 1, sizeof(*ops));
			if (ops == NULL)
				goto mem;
			for (k = 0; k < nops; k++) {
				uint16_t nl;
				char *name;
				if (pos + 2 > len)
					goto bad_ops;
				nl = le_get16(buf + pos);
				pos += 2;
				if (pos + (size_t)nl + 16 > len)
					goto bad_ops;
				name = malloc((size_t)nl + 1);
				if (name == NULL) {
					free(ops);
					goto mem;
				}
				memcpy(name, buf + pos, nl);
				name[nl] = '\0';
				pos += nl;
				ops[k].channel = name;
				ops[k].expect_id = le_get64(buf + pos);
				pos += 8;
				ops[k].target_id = le_get64(buf + pos);
				pos += 8;
			}
			if (state_append_batch(st, seq, ops, nops) != RR_OK) {
				for (k = 0; k < nops; k++)
					free(ops[k].channel);
				free(ops);
				goto mem;
			}
			continue;
		bad_ops:
			for (k = 0; k < nops; k++)
				free(ops[k].channel);
			free(ops);
			goto bad;
		}
	}
	if (pos + 4 != len)
		goto bad;
	crc_stored = le_get32(buf + pos);
	crc_calc = rr_crc32(buf, pos);
	free(buf);
	if (crc_stored != crc_calc)
		return RR_E_LOG;
	return RR_OK;

mem:
	free(buf);
	state_free(st);
	return RR_E_MEMORY;
bad:
	free(buf);
	state_free(st);
	return RR_E_LOG;
}

/* Load snapshot (if any) plus replay the active log. */
static int
store_load(struct rr_receiver *rcv, struct rr_state *st, off_t *good_end,
    int *state_present, struct rr_error *err)
{
	int present = state_read_file(rcv->state_path, st) == RR_OK;

	if (state_present != NULL)
		*state_present = present;
	(void)err;
	log_replay(rcv->log_path, st, present ? st->seq : 0, good_end);
	return RR_OK;
}

/* Replace the in-memory receiver cache from a freshly loaded state.
 * Caller must hold rcv->lock. */
static void
rcv_cache_sync_locked(struct rr_receiver *rcv, const struct rr_state *st)
{
	size_t i;

	rcv->active_id = st->active_id;
	rcv->next_id = st->next_id;
	rcv->log_seq = st->seq;

	for (i = 0; i < rcv->channel_count; i++)
		free(rcv->channels[i].name);
	free(rcv->channels);
	rcv->channels = NULL;
	rcv->channel_count = rcv->channel_cap = 0;
	for (i = 0; i < st->nch; i++) {
		struct rr_channel_cache *nc;
		size_t ncap;

		if (rcv->channel_count == rcv->channel_cap) {
			ncap = rcv->channel_cap ? rcv->channel_cap * 2 : 8;
			nc = realloc(rcv->channels,
			    ncap * sizeof(*nc));
			if (nc == NULL)
				break;
			rcv->channels = nc;
			rcv->channel_cap = ncap;
		}
		rcv->channels[rcv->channel_count].name =
		    xstrdup(st->chans[i].name);
		rcv->channels[rcv->channel_count].id = st->chans[i].id;
		if (rcv->channels[rcv->channel_count].name == NULL)
			break;
		rcv->channel_count++;
	}

	for (i = 0; i < st->nrel; i++) {
		uint64_t id = st->rels[i].id;
		struct rr_release *e = release_find_locked(rcv, id);

		if (e == NULL) {
			if (!st->rels[i].tomb)
				(void)release_register_locked(rcv, id);
		} else if (st->rels[i].tomb && e->refs == 0) {
			size_t k;
			for (k = 0; k < rcv->release_count; k++)
				if (rcv->releases[k].id == id)
					break;
			if (k < rcv->release_count) {
				rcv->releases[k] =
				    rcv->releases[rcv->release_count - 1];
				rcv->release_count--;
			}
		}
	}
}

/* Make the materialized channels/ and active symlinks match st. */
static int
reconcile_links(struct rr_receiver *rcv, const struct rr_state *st,
    struct rr_error *err)
{
	DIR *d;
	struct dirent *de;
	size_t i;

	if (mkdir_p(rcv->channels_dir, 0700) != RR_OK) {
		err_set(err, RR_E_IO, rcv->channels_dir, -1,
		    "cannot create channels dir: %s", strerror(errno));
		return RR_E_IO;
	}
	for (i = 0; i < st->nch; i++) {
		char *rel_name = NULL, *target = NULL, *link = NULL;
		int rc;

		if (asprintf(&rel_name, "rel-%llu",
		    (unsigned long long)st->chans[i].id) < 0)
			rel_name = NULL;
		if (rel_name != NULL &&
		    asprintf(&target, "../%s", rel_name) < 0)
			target = NULL;
		link = (rel_name != NULL && target != NULL) ?
		    join_path(rcv->channels_dir, st->chans[i].name) : NULL;
		if (link == NULL) {
			free(rel_name);
			free(target);
			err_set(err, RR_E_MEMORY, NULL, -1, "out of memory");
			return RR_E_MEMORY;
		}
		rc = symlink_replace(link, target, rcv->channels_dir);
		free(link);
		free(target);
		free(rel_name);
		if (rc != RR_OK) {
			err_set(err, RR_E_IO, st->chans[i].name, -1,
			    "cannot update channel symlink: %s",
			    strerror(errno));
			return RR_E_IO;
		}
	}
	fsync_path_dir(rcv->channels_dir);

	/* Remove symlinks for cleared channels. */
	d = opendir(rcv->channels_dir);
	if (d != NULL) {
		while ((de = readdir(d)) != NULL) {
			char *link;

			if (de->d_name[0] == '.')
				continue;	/* temps and . / .. */
			if (state_find_chan(st, de->d_name) != NULL)
				continue;
			link = join_path(rcv->channels_dir, de->d_name);
			if (link != NULL) {
				if (unlink(link) != 0 && errno != ENOENT) {
					err_set(err, RR_E_IO, de->d_name, -1,
					    "cannot remove channel link: %s",
					    strerror(errno));
					free(link);
					closedir(d);
					return RR_E_IO;
				}
				free(link);
			}
		}
		closedir(d);
		fsync_path_dir(rcv->channels_dir);
	}

	if (st->active_id != 0) {
		char *rel_name = NULL, *rel_path = NULL;
		struct stat sb;
		int rc;

		if (asprintf(&rel_name, "rel-%llu",
		    (unsigned long long)st->active_id) < 0)
			rel_name = NULL;
		rel_path = rel_name ? join_path(rcv->root, rel_name) : NULL;
		if (rel_name == NULL || rel_path == NULL) {
			free(rel_name);
			free(rel_path);
			err_set(err, RR_E_MEMORY, NULL, -1, "out of memory");
			return RR_E_MEMORY;
		}
		if (stat(rel_path, &sb) == 0 && S_ISDIR(sb.st_mode)) {
			rc = symlink_replace(rcv->active_link, rel_name,
			    rcv->root);
			if (rc == RR_OK)
				fsync_path_dir(rcv->root);
			else {
				free(rel_name);
				free(rel_path);
				err_set(err, RR_E_IO, rcv->active_link, -1,
				    "cannot swap active link: %s",
				    strerror(errno));
				return RR_E_IO;
			}
		}
		free(rel_name);
		free(rel_path);
	}
	return RR_OK;
}

static void
cleanup_tmp_prefix(const char *dir, const char *prefix)
{
	DIR *d = opendir(dir);
	struct dirent *de;
	size_t pl = strlen(prefix);

	if (d == NULL)
		return;
	while ((de = readdir(d)) != NULL) {
		char *p;

		if (strncmp(de->d_name, prefix, pl) != 0)
			continue;
		p = join_path(dir, de->d_name);
		if (p != NULL) {
			unlink(p);
			free(p);
		}
	}
	closedir(d);
}

/*
 * Open-time recovery: adopt a legacy (log-less) store from its rel-*
 * directories and active symlink, reconcile materialized links, and
 * sweep release directories that are not committed or are tombstoned.
 * Runs under the cross-process lock so it cannot race a publisher.
 */
static int
store_recover(struct rr_receiver *rcv, struct rr_error *err)
{
	int lk = rr_lock_acquire(rcv->lock_path, LOCK_EX);
	struct rr_state st;
	off_t ge = 0;
	int present;
	DIR *d;
	struct dirent *de;
	int rc = RR_OK;

	if (lk < 0) {
		err_set(err, RR_E_IO, rcv->lock_path, -1,
		    "cannot acquire store lock: %s", strerror(errno));
		return RR_E_IO;
	}
	state_init(&st);
	present = state_read_file(rcv->state_path, &st) == RR_OK;
	log_replay(rcv->log_path, &st, present ? st.seq : 0, &ge);

	if (!present) {
		/*
		 * Legacy store (or brand-new root): the rel-* directories
		 * are the only release registry.  Adopt them and persist
		 * a baseline state snapshot.
		 */
		uint64_t max_id = 0;
		char linkbuf[4096];
		ssize_t n;

		d = opendir(rcv->root);
		if (d == NULL) {
			rr_lock_release(lk);
			state_free(&st);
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
			(void)state_upsert_rel(&st, id, 0);
			if (id > max_id)
				max_id = id;
		}
		closedir(d);
		st.next_id = max_id + 1;

		n = readlink(rcv->active_link, linkbuf, sizeof(linkbuf) - 1);
		if (n > 0) {
			const char *base;

			linkbuf[n] = '\0';
			base = strrchr(linkbuf, '/');
			base = base ? base + 1 : linkbuf;
			st.active_id = parse_rel_name(base);
			if (state_find_rel(&st, st.active_id) == NULL)
				st.active_id = 0;
		}
		st.seq = 0;
		if (state_write_atomic(rcv, &st, err) != RR_OK) {
			rr_lock_release(lk);
			state_free(&st);
			return RR_E_IO;
		}
	}

	(void)reconcile_links(rcv, &st, err);

	/* Sweep uncommitted orphan directories and reclaimed leftovers. */
	d = opendir(rcv->root);
	if (d != NULL) {
		while ((de = readdir(d)) != NULL) {
			uint64_t id;
			struct rr_rel *ri;
			char *path;

			if (strncmp(de->d_name, "rel-", 4) != 0)
				continue;
			id = parse_rel_name(de->d_name);
			if (id == 0)
				continue;
			ri = state_find_rel(&st, id);
			if (ri != NULL && !ri->tomb)
				continue;	/* committed live release */
			path = join_path(rcv->root, de->d_name);
			if (path != NULL) {
				(void)remove_tree(path);
				free(path);
			}
		}
		closedir(d);
	}

	/* Remove atomic-rename leftovers from a crashed writer. */
	cleanup_tmp_prefix(rcv->root, "active.tmp-");
	cleanup_tmp_prefix(rcv->root, "link.tmp-");
	cleanup_tmp_prefix(rcv->channels_dir, "link.tmp-");
	cleanup_tmp_prefix(rcv->log_dir, "state.tmp-");

	rr_lock_release(lk);

	pthread_mutex_lock(&rcv->lock);
	rcv_cache_sync_locked(rcv, &st);
	pthread_mutex_unlock(&rcv->lock);
	state_free(&st);
	return rc;
}

/* ------------------------------------------------------------------ */
/* Durable pins held by readers and snapshots.                        */
/* ------------------------------------------------------------------ */

static int
pins_scan_dir(const char *pins_dir, struct rr_idset *out)
{
	DIR *d = opendir(pins_dir);
	struct dirent *de;

	if (d == NULL)
		return RR_OK;	/* no pins yet */
	while ((de = readdir(d)) != NULL) {
		char *token;
		DIR *td;
		struct dirent *te;

		if (de->d_name[0] == '.')
			continue;
		token = join_path(pins_dir, de->d_name);
		if (token == NULL)
			continue;
		td = opendir(token);
		if (td != NULL) {
			while ((te = readdir(td)) != NULL) {
				char *endp;
				unsigned long long id;

				if (te->d_name[0] == '.')
					continue;
				errno = 0;
				id = strtoull(te->d_name, &endp, 10);
				if (errno == 0 && *endp == '\0' && id != 0)
					(void)idset_add(out, (uint64_t)id);
			}
			closedir(td);
		}
		free(token);
	}
	closedir(d);
	return RR_OK;
}

/*
 * Create a durable pin token containing a file named after the pinned
 * release.  Takes the same lock as GC so the pin is visible before any
 * reclamation decision.  *out_dir receives the token directory path.
 */
static int
pin_acquire(struct rr_receiver *rcv, uint64_t id, char **out_dir,
    struct rr_error *err)
{
	char tmpl[4096];
	char idname[32];
	char *fpath;
	int lk, fd;

	lk = rr_lock_acquire(rcv->lock_path, LOCK_EX);
	if (lk < 0) {
		err_set(err, RR_E_IO, rcv->lock_path, -1,
		    "cannot acquire store lock: %s", strerror(errno));
		return RR_E_IO;
	}
	snprintf(tmpl, sizeof(tmpl), "%s/reader-XXXXXX", rcv->pins_dir);
	if (mkdtemp(tmpl) == NULL) {
		rr_lock_release(lk);
		err_set(err, RR_E_IO, rcv->pins_dir, -1,
		    "cannot create pin dir: %s", strerror(errno));
		return RR_E_IO;
	}
	snprintf(idname, sizeof(idname), "%llu",
	    (unsigned long long)id);
	fpath = join_path(tmpl, idname);
	if (fpath != NULL) {
		fd = open(fpath, O_WRONLY | O_CREAT | O_EXCL, 0600);
		if (fd >= 0) {
			(void)write(fd, idname, strlen(idname));
			close(fd);
		}
		free(fpath);
	}
	fsync_path_dir(rcv->pins_dir);
	rr_lock_release(lk);

	*out_dir = xstrdup(tmpl);
	if (*out_dir == NULL) {
		remove_tree(tmpl);
		err_set(err, RR_E_MEMORY, NULL, -1, "out of memory");
		return RR_E_MEMORY;
	}
	return RR_OK;
}

/* Forward declaration: readers are implemented later in this file. */
static struct rr_reader *reader_open(struct rr_receiver *rcv, uint64_t id,
    struct rr_error *err);

/* ------------------------------------------------------------------ */
/* Batch channel transactions.                                        */
/* ------------------------------------------------------------------ */

int
rr_channel_commit(struct rr_receiver *rcv, const struct rr_channel_op *ops,
    size_t nops, uint64_t *txn_seq, struct rr_error *err)
{
	struct rr_state st;
	struct rr_buf payload = {0}, frame = {0};
	off_t good_end = 0;
	int lk = -1;
	int rc = RR_OK;
	size_t i, j;
	uint64_t seq;
	int lfd;

	err_clear(err);
	if (txn_seq != NULL)
		*txn_seq = 0;
	if (rcv == NULL || ops == NULL || nops == 0) {
		err_set(err, RR_E_BAD_USAGE, NULL, -1,
		    "rr_channel_commit: rcv, ops and a non-empty ops list "
		    "are required");
		return RR_E_BAD_USAGE;
	}
	for (i = 0; i < nops; i++) {
		if (ops[i].channel == NULL ||
		    !channel_name_valid(ops[i].channel)) {
			err_set(err, RR_E_CHANNEL,
			    ops[i].channel ? ops[i].channel : NULL, -1,
			    "invalid channel name");
			return RR_E_CHANNEL;
		}
		for (j = 0; j < i; j++) {
			if (strcmp(ops[i].channel, ops[j].channel) == 0) {
				err_set(err, RR_E_BAD_USAGE,
				    ops[i].channel, -1,
				    "channel '%s' appears more than once in "
				    "one batch", ops[i].channel);
				return RR_E_BAD_USAGE;
			}
		}
	}

	pthread_mutex_lock(&rcv->lock);
	lk = rr_lock_acquire(rcv->lock_path, LOCK_EX);
	if (lk < 0) {
		pthread_mutex_unlock(&rcv->lock);
		err_set(err, RR_E_IO, rcv->lock_path, -1,
		    "cannot acquire store lock: %s", strerror(errno));
		return RR_E_IO;
	}

	state_init(&st);
	store_load(rcv, &st, &good_end, NULL, err);

	/* Validate the entire batch against the freshest committed state
	 * before writing anything: all expectations must match and all
	 * non-empty targets must be live, present accepted releases. */
	for (i = 0; i < nops; i++) {
		uint64_t cur = 0;
		struct rr_chan *c = state_find_chan(&st, ops[i].channel);

		if (c != NULL)
			cur = c->id;
		if (ops[i].expect_id != cur) {
			err_set(err, RR_E_CONFLICT, ops[i].channel, -1,
			    "channel '%s': expected original release %llu "
			    "but current is %llu; whole batch rejected",
			    ops[i].channel,
			    (unsigned long long)ops[i].expect_id,
			    (unsigned long long)cur);
			rc = RR_E_CONFLICT;
			goto out;
		}
		if (ops[i].target_id != 0) {
			struct rr_rel *rel =
			    state_find_rel(&st, ops[i].target_id);
			char *rel_name = NULL, *rel_path = NULL;
			char *mpath = NULL;
			struct stat sb;
			int usable = 0;

			if (rel == NULL || rel->tomb) {
				err_set(err, RR_E_NOT_ACCEPTED,
				    ops[i].channel, -1,
				    "target release %llu is not an accepted "
				    "retained version",
				    (unsigned long long)ops[i].target_id);
				rc = RR_E_NOT_ACCEPTED;
				goto out;
			}
			if (asprintf(&rel_name, "rel-%llu",
			    (unsigned long long)ops[i].target_id) < 0)
				rel_name = NULL;
			rel_path = rel_name ? join_path(rcv->root, rel_name)
			    : NULL;
			mpath = rel_path ? join_path(rel_path,
			    "manifest.tsv") : NULL;
			if (rel_path != NULL && mpath != NULL &&
			    stat(rel_path, &sb) == 0 && S_ISDIR(sb.st_mode) &&
			    stat(mpath, &sb) == 0 && S_ISREG(sb.st_mode))
				usable = 1;
			free(mpath);
			free(rel_path);
			free(rel_name);
			if (!usable) {
				err_set(err, RR_E_NOT_ACCEPTED,
				    ops[i].channel, -1,
				    "target release %llu content is no "
				    "longer available",
				    (unsigned long long)ops[i].target_id);
				rc = RR_E_NOT_ACCEPTED;
				goto out;
			}
		}
	}

	{
		struct rr_commit_req req;
		memset(&req, 0, sizeof(req));
		req.ops = ops;
		req.nops = nops;
		if (encode_commit_payload(&req, &payload) != RR_OK ||
		    payload.len == 0) {
			rc = RR_E_MEMORY;
			err_set(err, RR_E_MEMORY, NULL, -1, "out of memory");
			goto out;
		}
	}
	seq = st.seq + 1;
	if (log_frame_encode(&frame, RR_LOG_COMMIT, seq,
	    payload.p, payload.len) != RR_OK) {
		rc = RR_E_MEMORY;
		err_set(err, RR_E_MEMORY, NULL, -1, "out of memory");
		goto out;
	}

	lfd = open(rcv->log_path, O_RDWR | O_CREAT, 0600);
	if (lfd < 0) {
		rc = RR_E_IO;
		err_set(err, RR_E_IO, rcv->log_path, -1,
		    "cannot open commit log: %s", strerror(errno));
		goto out;
	}
	/* Drop any torn tail left by a crashed writer, then append. */
	if (ftruncate(lfd, (off_t)good_end) != 0 ||
	    lseek(lfd, (off_t)good_end, SEEK_SET) == (off_t)-1 ||
	    write_all_fd(lfd, frame.p, frame.len) != RR_OK ||
	    fsync(lfd) != 0) {
		int e = errno;
		close(lfd);
		rc = RR_E_IO;
		err_set(err, RR_E_IO, rcv->log_path, -1,
		    "cannot commit batch to log: %s", strerror(e));
		goto out;
	}
	close(lfd);

	/* The record is durable: apply to state and refresh caches. */
	{
		struct rr_commit_req req;
		memset(&req, 0, sizeof(req));
		req.ops = ops;
		req.nops = nops;
		for (i = 0; i < nops; i++)
			if (state_set_chan(&st, ops[i].channel,
			    ops[i].target_id) != RR_OK) {
				rc = RR_E_MEMORY;
				goto out;
			}
		st.seq = seq;
	}
	(void)reconcile_links(rcv, &st, err);
	rcv_cache_sync_locked(rcv, &st);
	if (txn_seq != NULL)
		*txn_seq = seq;
	rc = RR_OK;

out:
	free(payload.p);
	free(frame.p);
	state_free(&st);
	rr_lock_release(lk);
	pthread_mutex_unlock(&rcv->lock);
	return rc;
}

int
rr_channel_set(struct rr_receiver *rcv, const char *channel,
    uint64_t expect_id, uint64_t target_id, struct rr_error *err)
{
	struct rr_channel_op op;

	memset(&op, 0, sizeof(op));
	op.channel = channel;
	op.expect_id = expect_id;
	op.target_id = target_id;
	return rr_channel_commit(rcv, &op, 1, NULL, err);
}

struct rr_txn {
	struct rr_receiver *rcv;
	char **names;
	struct rr_channel_op *ops;
	size_t count;
	size_t cap;
};

struct rr_txn *
rr_txn_begin(struct rr_receiver *rcv, struct rr_error *err)
{
	struct rr_txn *txn;

	err_clear(err);
	if (rcv == NULL) {
		err_set(err, RR_E_BAD_USAGE, NULL, -1, "null receiver");
		return NULL;
	}
	txn = calloc(1, sizeof(*txn));
	if (txn == NULL) {
		err_set(err, RR_E_MEMORY, NULL, -1, "out of memory");
		return NULL;
	}
	txn->rcv = rcv;
	return txn;
}

int
rr_txn_add(struct rr_txn *txn, const char *channel, uint64_t expect_id,
    uint64_t target_id, struct rr_error *err)
{
	char *name_copy;
	size_t ncap;
	char **nn;
	struct rr_channel_op *no;

	err_clear(err);
	if (txn == NULL || !channel_name_valid(channel)) {
		err_set(err, RR_E_CHANNEL, channel, -1, "invalid channel");
		return RR_E_CHANNEL;
	}
	if (txn->count == txn->cap) {
		ncap = txn->cap ? txn->cap * 2 : 8;
		nn = realloc(txn->names, ncap * sizeof(*nn));
		no = realloc(txn->ops, ncap * sizeof(*no));
		if (nn == NULL || no == NULL) {
			free(nn);
			free(no);
			err_set(err, RR_E_MEMORY, NULL, -1, "out of memory");
			return RR_E_MEMORY;
		}
		txn->names = nn;
		txn->ops = no;
		txn->cap = ncap;
	}
	name_copy = xstrdup(channel);
	if (name_copy == NULL) {
		err_set(err, RR_E_MEMORY, NULL, -1, "out of memory");
		return RR_E_MEMORY;
	}
	txn->names[txn->count] = name_copy;
	txn->ops[txn->count].channel = name_copy;
	txn->ops[txn->count].expect_id = expect_id;
	txn->ops[txn->count].target_id = target_id;
	txn->count++;
	return RR_OK;
}

int
rr_txn_commit(struct rr_txn *txn, uint64_t *txn_seq, struct rr_error *err)
{
	int rc;

	if (txn == NULL) {
		err_set(err, RR_E_BAD_USAGE, NULL, -1, "null transaction");
		return RR_E_BAD_USAGE;
	}
	rc = rr_channel_commit(txn->rcv, txn->ops, txn->count, txn_seq, err);
	rr_txn_abort(txn);
	return rc;
}

void
rr_txn_abort(struct rr_txn *txn)
{
	size_t i;

	if (txn == NULL)
		return;
	for (i = 0; i < txn->count; i++)
		free(txn->names[i]);
	free(txn->names);
	free(txn->ops);
	free(txn);
}

uint64_t
rr_channel_get(struct rr_receiver *rcv, const char *channel)
{
	struct rr_state st;
	uint64_t id = 0;
	struct rr_chan *c;

	if (rcv == NULL || !channel_name_valid(channel))
		return 0;
	state_init(&st);
	store_load(rcv, &st, NULL, NULL, NULL);
	c = state_find_chan(&st, channel);
	if (c != NULL)
		id = c->id;
	state_free(&st);
	return id;
}

static int
chan_name_cmp(const void *a, const void *b)
{
	const struct rr_chan *ca = *(const struct rr_chan *const *)a;
	const struct rr_chan *cb = *(const struct rr_chan *const *)b;

	return strcmp(ca->name, cb->name);
}

int
rr_channel_list(struct rr_receiver *rcv, char ***out_names,
    uint64_t **out_ids, size_t *out_count, struct rr_error *err)
{
	struct rr_state st;
	struct rr_chan **sorted = NULL;
	char **names = NULL;
	uint64_t *ids = NULL;
	size_t i, nch;

	err_clear(err);
	if (out_names == NULL || out_ids == NULL || out_count == NULL) {
		err_set(err, RR_E_BAD_USAGE, NULL, -1, "null output pointer");
		return RR_E_BAD_USAGE;
	}
	*out_names = NULL;
	*out_ids = NULL;
	*out_count = 0;
	if (rcv == NULL) {
		err_set(err, RR_E_BAD_USAGE, NULL, -1, "null receiver");
		return RR_E_BAD_USAGE;
	}
	state_init(&st);
	store_load(rcv, &st, NULL, NULL, err);
	nch = st.nch;
	if (nch > 0) {
		sorted = malloc(nch * sizeof(*sorted));
		names = calloc(nch, sizeof(*names));
		ids = malloc(nch * sizeof(*ids));
		if (sorted == NULL || names == NULL || ids == NULL) {
			free(sorted);
			free(names);
			free(ids);
			state_free(&st);
			err_set(err, RR_E_MEMORY, NULL, -1, "out of memory");
			return RR_E_MEMORY;
		}
		for (i = 0; i < nch; i++)
			sorted[i] = &st.chans[i];
		qsort(sorted, nch, sizeof(*sorted), chan_name_cmp);
		for (i = 0; i < nch; i++) {
			names[i] = xstrdup(sorted[i]->name);
			if (names[i] == NULL) {
				size_t k;
				for (k = 0; k < i; k++)
					free(names[k]);
				free(names);
				free(ids);
				free(sorted);
				state_free(&st);
				err_set(err, RR_E_MEMORY, NULL, -1,
				    "out of memory");
				return RR_E_MEMORY;
			}
			ids[i] = sorted[i]->id;
		}
	}
	free(sorted);
	state_free(&st);
	*out_names = names;
	*out_ids = ids;
	*out_count = nch;
	return RR_OK;
}

void
rr_channel_list_free(char **names, uint64_t *ids, size_t count)
{
	size_t i;

	if (names != NULL) {
		for (i = 0; i < count; i++)
			free(names[i]);
		free(names);
	}
	free(ids);
}

struct rr_reader *
rr_reader_open_channel(struct rr_receiver *rcv, const char *channel,
    struct rr_error *err)
{
	uint64_t id;

	err_clear(err);
	if (rcv == NULL || !channel_name_valid(channel)) {
		err_set(err, RR_E_CHANNEL, channel, -1, "invalid channel");
		return NULL;
	}
	id = rr_channel_get(rcv, channel);
	if (id == 0) {
		err_set(err, RR_E_CHANNEL, channel, -1,
		    "channel '%s' is absent (cleared or never created)",
		    channel);
		return NULL;
	}
	return reader_open(rcv, id, err);
}

uint64_t
rr_receiver_txn_seq(const struct rr_receiver *rcv)
{
	uint64_t seq;

	if (rcv == NULL)
		return 0;
	pthread_mutex_lock(&((struct rr_receiver *)rcv)->lock);
	seq = rcv->log_seq;
	pthread_mutex_unlock(&((struct rr_receiver *)rcv)->lock);
	return seq;
}

int
rr_receiver_compact(struct rr_receiver *rcv, struct rr_error *err)
{
	struct rr_state st;
	off_t good_end = 0;
	int lk, rc = RR_OK;
	int lfd;

	err_clear(err);
	if (rcv == NULL) {
		err_set(err, RR_E_BAD_USAGE, NULL, -1, "null receiver");
		return RR_E_BAD_USAGE;
	}
	pthread_mutex_lock(&rcv->lock);
	lk = rr_lock_acquire(rcv->lock_path, LOCK_EX);
	if (lk < 0) {
		pthread_mutex_unlock(&rcv->lock);
		err_set(err, RR_E_IO, rcv->lock_path, -1,
		    "cannot acquire store lock: %s", strerror(errno));
		return RR_E_IO;
	}
	state_init(&st);
	store_load(rcv, &st, &good_end, NULL, err);

	/* Delivery batches every registered subscriber has acknowledged
	 * are dropped from the snapshot, so their records are actually
	 * freed even when other subscribers lag at later batches. */
	state_prune_batches(&st);

	/* Install the compacted snapshot first; the log reset below is
	 * safe because every record it contains is represented in st. */
	rc = state_write_atomic(rcv, &st, err);
	if (rc == RR_OK) {
		lfd = open(rcv->log_path, O_RDWR | O_CREAT, 0600);
		if (lfd < 0) {
			rc = RR_E_IO;
			err_set(err, RR_E_IO, rcv->log_path, -1,
			    "cannot open commit log for compaction: %s",
			    strerror(errno));
		} else {
			if (ftruncate(lfd, 0) != 0 || fsync(lfd) != 0) {
				rc = RR_E_IO;
				err_set(err, RR_E_IO, rcv->log_path, -1,
				    "cannot reclaim commit log: %s",
				    strerror(errno));
			}
			close(lfd);
			fsync_path_dir(rcv->log_dir);
		}
	}
	if (rc == RR_OK)
		rcv_cache_sync_locked(rcv, &st);

	state_free(&st);
	rr_lock_release(lk);
	pthread_mutex_unlock(&rcv->lock);
	return rc;
}

/* ------------------------------------------------------------------ */
/* Multi-channel read snapshots.                                      */
/* ------------------------------------------------------------------ */

static const struct rr_snap_chan *
snap_find_chan(const struct rr_snapshot *snap, const char *channel)
{
	size_t i;

	if (snap == NULL || channel == NULL)
		return NULL;
	for (i = 0; i < snap->count; i++)
		if (strcmp(snap->chans[i].name, channel) == 0)
			return &snap->chans[i];
	return NULL;
}

struct rr_snapshot *
rr_snapshot_open(struct rr_receiver *rcv, const char *const *channels,
    size_t nchannels, struct rr_error *err)
{
	struct rr_snapshot *snap;
	struct rr_state st;
	off_t good_end = 0;
	int lk = -1;
	char *pin_template = NULL;
	char *pin_dir;
	size_t i, j, n = 0;

	err_clear(err);
	if (rcv == NULL || channels == NULL || nchannels == 0) {
		err_set(err, RR_E_BAD_USAGE, NULL, -1,
		    "rr_snapshot_open: rcv, channels and nchannels required");
		return NULL;
	}
	for (i = 0; i < nchannels; i++) {
		if (channels[i] == NULL ||
		    !channel_name_valid(channels[i])) {
			err_set(err, RR_E_CHANNEL,
			    channels[i] ? channels[i] : NULL, -1,
			    "invalid snapshot channel name");
			return NULL;
		}
	}

	snap = calloc(1, sizeof(*snap));
	if (snap == NULL) {
		err_set(err, RR_E_MEMORY, NULL, -1, "out of memory");
		return NULL;
	}
	snap->rcv = rcv;
	snap->chans = calloc(nchannels, sizeof(*snap->chans));
	if (snap->chans == NULL) {
		free(snap);
		err_set(err, RR_E_MEMORY, NULL, -1, "out of memory");
		return NULL;
	}

	/*
	 * Phase 1: resolve the mapping and create durable pins in one
	 * critical section with GC/commit/compact, so a release captured
	 * here cannot be reclaimed before the snapshot owns its pin.
	 */
	lk = rr_lock_acquire(rcv->lock_path, LOCK_EX);
	if (lk < 0) {
		free(snap->chans);
		free(snap);
		err_set(err, RR_E_IO, rcv->lock_path, -1,
		    "cannot acquire store lock: %s", strerror(errno));
		return NULL;
	}
	state_init(&st);
	store_load(rcv, &st, &good_end, NULL, err);

	pin_template = malloc(strlen(rcv->pins_dir) + 16);
	if (pin_template == NULL) {
		rr_lock_release(lk);
		state_free(&st);
		free(snap->chans);
		free(snap);
		err_set(err, RR_E_MEMORY, NULL, -1, "out of memory");
		return NULL;
	}
	snprintf(pin_template, strlen(rcv->pins_dir) + 16,
	    "%s/snap-XXXXXX", rcv->pins_dir);
	pin_dir = mkdtemp(pin_template);
	if (pin_dir == NULL) {
		rr_lock_release(lk);
		state_free(&st);
		free(pin_template);
		free(snap->chans);
		free(snap);
		err_set(err, RR_E_IO, rcv->pins_dir, -1,
		    "cannot create snapshot pin dir: %s", strerror(errno));
		return NULL;
	}
	snap->pin_dir = xstrdup(pin_dir);
	if (snap->pin_dir == NULL) {
		remove_tree(pin_dir);
		rr_lock_release(lk);
		state_free(&st);
		free(pin_template);
		free(snap->chans);
		free(snap);
		err_set(err, RR_E_MEMORY, NULL, -1, "out of memory");
		return NULL;
	}

	for (i = 0; i < nchannels; i++) {
		const char *nm = channels[i];
		struct rr_chan *c;
		int dup = 0;
		uint64_t id;

		for (j = 0; j < n; j++)
			if (strcmp(snap->chans[j].name, nm) == 0) {
				dup = 1;
				break;
			}
		if (dup)
			continue;
		c = state_find_chan(&st, nm);
		id = c != NULL ? c->id : 0;
		snap->chans[n].name = xstrdup(nm);
		snap->chans[n].id = id;
		if (snap->chans[n].name == NULL) {
			/* Memory failure: unwind. */
			size_t k;
			for (k = 0; k < n; k++)
				free(snap->chans[k].name);
			remove_tree(snap->pin_dir);
			free(snap->pin_dir);
			free(snap->chans);
			free(snap);
			free(pin_template);
			rr_lock_release(lk);
			state_free(&st);
			err_set(err, RR_E_MEMORY, NULL, -1, "out of memory");
			return NULL;
		}
		if (id != 0) {
			char idname[32];
			char *fpath;
			int fd;

			snprintf(idname, sizeof(idname), "%llu",
			    (unsigned long long)id);
			fpath = join_path(pin_dir, idname);
			if (fpath != NULL) {
				fd = open(fpath, O_WRONLY | O_CREAT | O_EXCL,
				    0600);
				if (fd >= 0)
					close(fd); /* EEXIST: shared id */
				free(fpath);
			}
		}
		n++;
	}
	snap->count = n;
	fsync_path_dir(rcv->pins_dir);
	rr_lock_release(lk);
	free(pin_template);
	pthread_mutex_lock(&rcv->lock);
	rcv_cache_sync_locked(rcv, &st);
	pthread_mutex_unlock(&rcv->lock);
	state_free(&st);

	/* Phase 2: open the immutable manifest-backed readers. */
	for (i = 0; i < snap->count; i++) {
		struct rr_error le;

		if (snap->chans[i].id == 0) {
			snap->chans[i].reader = NULL;
			continue;
		}
		memset(&le, 0, sizeof(le));
		snap->chans[i].reader =
		    reader_open(rcv, snap->chans[i].id, &le);
		if (snap->chans[i].reader == NULL) {
			const char *fail_name = snap->chans[i].name;
			int fail_code = le.code ? le.code : RR_E_IO;
			char fail_msg[sizeof(le.message)];

			memcpy(fail_msg, le.message, sizeof(fail_msg));
			fail_msg[sizeof(fail_msg) - 1] = '\0';
			for (j = 0; j < i; j++)
				if (snap->chans[j].reader != NULL)
					rr_reader_close(
					    snap->chans[j].reader);
			remove_tree(snap->pin_dir);
			for (j = 0; j < snap->count; j++)
				free(snap->chans[j].name);
			free(snap->pin_dir);
			free(snap->chans);
			free(snap);
			if (err != NULL)
				err_set(err, fail_code, fail_name, -1,
				    "snapshot channel '%s': %s",
				    fail_name ? fail_name : "", fail_msg);
			return NULL;
		}
	}
	return snap;
}

struct rr_snapshot *
rr_snapshot_open_all(struct rr_receiver *rcv, struct rr_error *err)
{
	char **names = NULL;
	uint64_t *ids = NULL;
	size_t count = 0;
	struct rr_snapshot *snap;

	if (rr_channel_list(rcv, &names, &ids, &count, err) != RR_OK)
		return NULL;
	if (count == 0) {
		rr_channel_list_free(names, ids, count);
		snap = calloc(1, sizeof(*snap));
		if (snap == NULL) {
			err_set(err, RR_E_MEMORY, NULL, -1, "out of memory");
			return NULL;
		}
		snap->rcv = rcv;
		return snap;
	}
	snap = rr_snapshot_open(rcv, (const char *const *)names, count, err);
	rr_channel_list_free(names, ids, count);
	return snap;
}

void
rr_snapshot_close(struct rr_snapshot *snap)
{
	size_t i;

	if (snap == NULL)
		return;
	for (i = 0; i < snap->count; i++)
		if (snap->chans[i].reader != NULL)
			rr_reader_close(snap->chans[i].reader);
	if (snap->pin_dir != NULL) {
		remove_tree(snap->pin_dir);
		free(snap->pin_dir);
	}
	for (i = 0; i < snap->count; i++)
		free(snap->chans[i].name);
	free(snap->chans);
	free(snap);
}

size_t
rr_snapshot_channel_count(const struct rr_snapshot *snap)
{
	return snap == NULL ? 0 : snap->count;
}

const char *
rr_snapshot_channel_name(const struct rr_snapshot *snap, size_t index)
{
	if (snap == NULL || index >= snap->count)
		return NULL;
	return snap->chans[index].name;
}

uint64_t
rr_snapshot_channel_id(const struct rr_snapshot *snap, const char *channel)
{
	const struct rr_snap_chan *c = snap_find_chan(snap, channel);

	return c == NULL ? 0 : c->id;
}

struct rr_reader *
rr_snapshot_reader(struct rr_snapshot *snap, const char *channel)
{
	const struct rr_snap_chan *c = snap_find_chan(snap, channel);

	return c != NULL ? c->reader : NULL;
}

size_t
rr_snapshot_file_count(const struct rr_snapshot *snap, const char *channel)
{
	const struct rr_snap_chan *c = snap_find_chan(snap, channel);

	return c != NULL && c->reader != NULL ?
	    rr_reader_file_count(c->reader) : 0;
}

const char *
rr_snapshot_file_path(const struct rr_snapshot *snap, const char *channel,
    size_t index)
{
	const struct rr_snap_chan *c = snap_find_chan(snap, channel);

	return c != NULL && c->reader != NULL ?
	    rr_reader_file_path(c->reader, index) : NULL;
}

uint64_t
rr_snapshot_file_size(const struct rr_snapshot *snap, const char *channel,
    size_t index)
{
	const struct rr_snap_chan *c = snap_find_chan(snap, channel);

	return c != NULL && c->reader != NULL ?
	    rr_reader_file_size(c->reader, index) : 0;
}

const struct rr_manifest *
rr_snapshot_manifest(const struct rr_snapshot *snap, const char *channel)
{
	const struct rr_snap_chan *c = snap_find_chan(snap, channel);

	return c != NULL && c->reader != NULL ?
	    rr_reader_manifest(c->reader) : NULL;
}

FILE *
rr_snapshot_open_file(struct rr_snapshot *snap, const char *channel,
    const char *path, struct rr_error *err)
{
	const struct rr_snap_chan *c;

	err_clear(err);
	c = snap_find_chan(snap, channel);
	if (c == NULL) {
		err_set(err, RR_E_CHANNEL, channel, -1,
		    "channel '%s' is not part of this snapshot", channel);
		return NULL;
	}
	if (c->reader == NULL) {
		err_set(err, RR_E_BAD_USAGE, channel, -1,
		    "channel '%s' was absent when the snapshot opened",
		    channel);
		return NULL;
	}
	return rr_reader_open_file(c->reader, path, err);
}

int
rr_snapshot_read_all(struct rr_snapshot *snap, const char *channel,
    const char *path, void **out_data, size_t *out_size,
    struct rr_error *err)
{
	const struct rr_snap_chan *c;

	err_clear(err);
	if (out_data == NULL || out_size == NULL) {
		err_set(err, RR_E_BAD_USAGE, path, -1, "null output");
		return RR_E_BAD_USAGE;
	}
	*out_data = NULL;
	*out_size = 0;
	c = snap_find_chan(snap, channel);
	if (c == NULL) {
		err_set(err, RR_E_CHANNEL, channel, -1,
		    "channel '%s' is not part of this snapshot", channel);
		return RR_E_CHANNEL;
	}
	if (c->reader == NULL) {
		err_set(err, RR_E_BAD_USAGE, channel, -1,
		    "channel '%s' was absent when the snapshot opened",
		    channel);
		return RR_E_BAD_USAGE;
	}
	return rr_reader_read_all(c->reader, path, out_data, out_size, err);
}

/* ------------------------------------------------------------------ */
/* Durable publish/subscribe delivery for downstream distributors.     */
/* ------------------------------------------------------------------ */

/*
 * Append one framed record of `type` to the commit log and fsync it,
 * first dropping any torn tail left by a crashed writer.  On success
 * st->seq advances to the new record's sequence number.
 */
static int
store_append_record(struct rr_receiver *rcv, struct rr_state *st,
    off_t good_end, uint32_t type, const uint8_t *payload, size_t plen,
    struct rr_error *err)
{
	struct rr_buf frame = {0};
	uint64_t seq = st->seq + 1;
	int lfd, rc = RR_OK;

	if (log_frame_encode(&frame, type, seq, payload, plen) != RR_OK) {
		err_set(err, RR_E_MEMORY, NULL, -1, "out of memory");
		return RR_E_MEMORY;
	}
	lfd = open(rcv->log_path, O_RDWR | O_CREAT, 0600);
	if (lfd < 0) {
		free(frame.p);
		err_set(err, RR_E_IO, rcv->log_path, -1,
		    "cannot open commit log: %s", strerror(errno));
		return RR_E_IO;
	}
	if (ftruncate(lfd, (off_t)good_end) != 0 ||
	    lseek(lfd, (off_t)good_end, SEEK_SET) == (off_t)-1 ||
	    write_all_fd(lfd, frame.p, frame.len) != RR_OK ||
	    fsync(lfd) != 0) {
		int e = errno;
		close(lfd);
		free(frame.p);
		err_set(err, RR_E_IO, rcv->log_path, -1,
		    "cannot append record to commit log: %s", strerror(e));
		return RR_E_IO;
	}
	close(lfd);
	free(frame.p);
	st->seq = seq;
	return rc;
}

int
rr_sub_register(struct rr_receiver *rcv, const char *name,
    struct rr_error *err)
{
	struct rr_state st;
	struct rr_buf payload = {0};
	off_t good_end = 0;
	int lk = -1;
	int rc = RR_OK;

	err_clear(err);
	if (rcv == NULL || !channel_name_valid(name)) {
		err_set(err, RR_E_CHANNEL, name, -1,
		    "invalid subscriber name");
		return RR_E_CHANNEL;
	}
	pthread_mutex_lock(&rcv->lock);
	lk = rr_lock_acquire(rcv->lock_path, LOCK_EX);
	if (lk < 0) {
		pthread_mutex_unlock(&rcv->lock);
		err_set(err, RR_E_IO, rcv->lock_path, -1,
		    "cannot acquire store lock: %s", strerror(errno));
		return RR_E_IO;
	}
	state_init(&st);
	store_load(rcv, &st, &good_end, NULL, err);

	/* Reconnecting with a known name must not rewind its position. */
	if (state_find_sub(&st, name) != NULL)
		goto out;

	if (encode_sub_add_payload(name, &payload) != RR_OK) {
		err_set(err, RR_E_MEMORY, NULL, -1, "out of memory");
		rc = RR_E_MEMORY;
		goto out;
	}
	rc = store_append_record(rcv, &st, good_end, RR_LOG_SUB_ADD,
	    payload.p, payload.len, err);
	if (rc != RR_OK)
		goto out;
	/* The record is durable: the subscription starts at its seq. */
	if (state_add_sub(&st, name, st.seq) != RR_OK) {
		err_set(err, RR_E_MEMORY, NULL, -1, "out of memory");
		rc = RR_E_MEMORY;
		goto out;
	}
	rcv_cache_sync_locked(rcv, &st);

out:
	free(payload.p);
	state_free(&st);
	rr_lock_release(lk);
	pthread_mutex_unlock(&rcv->lock);
	return rc;
}

int
rr_sub_ack(struct rr_receiver *rcv, const char *name, uint64_t publish_seq,
    struct rr_error *err)
{
	struct rr_state st;
	struct rr_buf payload = {0};
	struct rr_sub *sub;
	const struct rr_batch *pending;
	off_t good_end = 0;
	int lk = -1;
	int rc = RR_OK;

	err_clear(err);
	if (rcv == NULL || !channel_name_valid(name)) {
		err_set(err, RR_E_CHANNEL, name, -1,
		    "invalid subscriber name");
		return RR_E_CHANNEL;
	}
	pthread_mutex_lock(&rcv->lock);
	lk = rr_lock_acquire(rcv->lock_path, LOCK_EX);
	if (lk < 0) {
		pthread_mutex_unlock(&rcv->lock);
		err_set(err, RR_E_IO, rcv->lock_path, -1,
		    "cannot acquire store lock: %s", strerror(errno));
		return RR_E_IO;
	}
	state_init(&st);
	store_load(rcv, &st, &good_end, NULL, err);

	sub = state_find_sub(&st, name);
	if (sub == NULL) {
		err_set(err, RR_E_SUB, name, -1,
		    "subscriber '%s' is not registered", name);
		rc = RR_E_SUB;
		goto out;
	}
	if (publish_seq <= sub->acked) {
		/* Retransmission of an already successful acknowledgement:
		 * report success without moving anything. */
		rc = RR_OK;
		goto out;
	}
	pending = state_pending_batch(&st, sub->acked);
	if (pending == NULL || pending->seq != publish_seq) {
		if (pending != NULL)
			err_set(err, RR_E_CONFLICT, name, -1,
			    "ack for publish %llu skips pending batch %llu; "
			    "confirm the pending batch first",
			    (unsigned long long)publish_seq,
			    (unsigned long long)pending->seq);
		else
			err_set(err, RR_E_CONFLICT, name, -1,
			    "ack for publish %llu but no batch is pending",
			    (unsigned long long)publish_seq);
		rc = RR_E_CONFLICT;
		goto out;
	}

	if (encode_sub_ack_payload(name, publish_seq, &payload) != RR_OK) {
		err_set(err, RR_E_MEMORY, NULL, -1, "out of memory");
		rc = RR_E_MEMORY;
		goto out;
	}
	rc = store_append_record(rcv, &st, good_end, RR_LOG_SUB_ACK,
	    payload.p, payload.len, err);
	if (rc != RR_OK)
		goto out;
	/* Durable: advance only this subscriber's position. */
	sub->acked = publish_seq;
	rcv_cache_sync_locked(rcv, &st);

out:
	free(payload.p);
	state_free(&st);
	rr_lock_release(lk);
	pthread_mutex_unlock(&rcv->lock);
	return rc;
}

int
rr_sub_cursor(struct rr_receiver *rcv, const char *name, uint64_t *out_seq,
    struct rr_error *err)
{
	struct rr_state st;
	struct rr_sub *sub;
	int rc = RR_OK;

	err_clear(err);
	if (out_seq == NULL) {
		err_set(err, RR_E_BAD_USAGE, NULL, -1, "null output pointer");
		return RR_E_BAD_USAGE;
	}
	*out_seq = 0;
	if (rcv == NULL || !channel_name_valid(name)) {
		err_set(err, RR_E_CHANNEL, name, -1,
		    "invalid subscriber name");
		return RR_E_CHANNEL;
	}
	state_init(&st);
	store_load(rcv, &st, NULL, NULL, err);
	sub = state_find_sub(&st, name);
	if (sub == NULL) {
		err_set(err, RR_E_SUB, name, -1,
		    "subscriber '%s' is not registered", name);
		rc = RR_E_SUB;
	} else {
		*out_seq = sub->acked;
	}
	state_free(&st);
	return rc;
}

static int
sub_name_cmp(const void *a, const void *b)
{
	const struct rr_sub *const *sa = a;
	const struct rr_sub *const *sb = b;

	return strcmp((*sa)->name, (*sb)->name);
}

int
rr_sub_list(struct rr_receiver *rcv, char ***out_names,
    uint64_t **out_cursors, size_t *out_count, struct rr_error *err)
{
	struct rr_state st;
	struct rr_sub **sorted = NULL;
	char **names = NULL;
	uint64_t *cursors = NULL;
	size_t i, n;

	err_clear(err);
	if (out_names == NULL || out_cursors == NULL || out_count == NULL) {
		err_set(err, RR_E_BAD_USAGE, NULL, -1, "null output pointer");
		return RR_E_BAD_USAGE;
	}
	*out_names = NULL;
	*out_cursors = NULL;
	*out_count = 0;
	if (rcv == NULL) {
		err_set(err, RR_E_BAD_USAGE, NULL, -1, "null receiver");
		return RR_E_BAD_USAGE;
	}
	state_init(&st);
	store_load(rcv, &st, NULL, NULL, err);
	n = st.nsub;
	if (n > 0) {
		sorted = malloc(n * sizeof(*sorted));
		names = calloc(n, sizeof(*names));
		cursors = malloc(n * sizeof(*cursors));
		if (sorted == NULL || names == NULL || cursors == NULL) {
			free(sorted);
			free(names);
			free(cursors);
			state_free(&st);
			err_set(err, RR_E_MEMORY, NULL, -1, "out of memory");
			return RR_E_MEMORY;
		}
		for (i = 0; i < n; i++)
			sorted[i] = &st.subs[i];
		qsort(sorted, n, sizeof(*sorted), sub_name_cmp);
		for (i = 0; i < n; i++) {
			names[i] = xstrdup(sorted[i]->name);
			if (names[i] == NULL) {
				size_t k;
				for (k = 0; k < i; k++)
					free(names[k]);
				free(names);
				free(cursors);
				free(sorted);
				state_free(&st);
				err_set(err, RR_E_MEMORY, NULL, -1,
				    "out of memory");
				return RR_E_MEMORY;
			}
			cursors[i] = sorted[i]->acked;
		}
	}
	free(sorted);
	state_free(&st);
	*out_names = names;
	*out_cursors = cursors;
	*out_count = n;
	return RR_OK;
}

void
rr_sub_list_free(char **names, uint64_t *cursors, size_t count)
{
	size_t i;

	if (names != NULL) {
		for (i = 0; i < count; i++)
			free(names[i]);
		free(names);
	}
	free(cursors);
}

/* ------------------------------------------------------------------ */
/* Batch views.                                                        */
/* ------------------------------------------------------------------ */

struct rr_subview_op {
	char *channel;
	uint64_t expect_id;
	uint64_t target_id;
	struct rr_reader *reader;	/* NULL when the op clears the channel */
};

struct rr_subview {
	struct rr_receiver *rcv;
	uint64_t seq;
	char *pin_dir;
	struct rr_subview_op *ops;
	size_t nops;
};

static void
subview_free(struct rr_subview *view)
{
	size_t i;

	if (view == NULL)
		return;
	if (view->ops != NULL) {
		for (i = 0; i < view->nops; i++) {
			if (view->ops[i].reader != NULL)
				rr_reader_close(view->ops[i].reader);
			free(view->ops[i].channel);
		}
		free(view->ops);
	}
	if (view->pin_dir != NULL) {
		remove_tree(view->pin_dir);
		free(view->pin_dir);
	}
	free(view);
}

void
rr_subview_close(struct rr_subview *view)
{
	subview_free(view);
}

int
rr_sub_read(struct rr_receiver *rcv, const char *name,
    struct rr_subview **out_view, struct rr_error *err)
{
	struct rr_state st;
	struct rr_subview *view = NULL;
	const struct rr_batch *pending;
	struct rr_sub *sub;
	off_t good_end = 0;
	int lk = -1;
	char *pin_template = NULL;
	char *pin_dir;
	size_t i;
	int rc = RR_OK;

	err_clear(err);
	if (out_view == NULL) {
		err_set(err, RR_E_BAD_USAGE, NULL, -1, "null output pointer");
		return RR_E_BAD_USAGE;
	}
	*out_view = NULL;
	if (rcv == NULL || !channel_name_valid(name)) {
		err_set(err, RR_E_CHANNEL, name, -1,
		    "invalid subscriber name");
		return RR_E_CHANNEL;
	}

	/*
	 * Phase 1: resolve the pending batch and create durable pins for
	 * its target releases in one critical section with commit/GC, so
	 * the releases cannot be reclaimed between the delivery decision
	 * and the pins becoming visible to other handles and processes.
	 */
	lk = rr_lock_acquire(rcv->lock_path, LOCK_EX);
	if (lk < 0) {
		err_set(err, RR_E_IO, rcv->lock_path, -1,
		    "cannot acquire store lock: %s", strerror(errno));
		return RR_E_IO;
	}
	state_init(&st);
	store_load(rcv, &st, &good_end, NULL, err);
	sub = state_find_sub(&st, name);
	if (sub == NULL) {
		err_set(err, RR_E_SUB, name, -1,
		    "subscriber '%s' is not registered", name);
		rc = RR_E_SUB;
		goto out_locked;
	}
	pending = state_pending_batch(&st, sub->acked);
	if (pending == NULL) {
		/* Explicit empty result: nothing to deliver. */
		goto out_locked;
	}

	view = calloc(1, sizeof(*view));
	if (view == NULL) {
		err_set(err, RR_E_MEMORY, NULL, -1, "out of memory");
		rc = RR_E_MEMORY;
		goto out_locked;
	}
	view->rcv = rcv;
	view->seq = pending->seq;
	view->nops = pending->nops;
	view->ops = calloc(pending->nops, sizeof(*view->ops));
	if (view->ops == NULL) {
		err_set(err, RR_E_MEMORY, NULL, -1, "out of memory");
		rc = RR_E_MEMORY;
		goto out_locked;
	}
	pin_template = malloc(strlen(rcv->pins_dir) + 16);
	if (pin_template == NULL) {
		err_set(err, RR_E_MEMORY, NULL, -1, "out of memory");
		rc = RR_E_MEMORY;
		goto out_locked;
	}
	snprintf(pin_template, strlen(rcv->pins_dir) + 16,
	    "%s/subv-XXXXXX", rcv->pins_dir);
	pin_dir = mkdtemp(pin_template);
	if (pin_dir == NULL) {
		err_set(err, RR_E_IO, rcv->pins_dir, -1,
		    "cannot create batch view pin dir: %s", strerror(errno));
		rc = RR_E_IO;
		goto out_locked;
	}
	view->pin_dir = xstrdup(pin_dir);
	if (view->pin_dir == NULL) {
		remove_tree(pin_dir);
		err_set(err, RR_E_MEMORY, NULL, -1, "out of memory");
		rc = RR_E_MEMORY;
		goto out_locked;
	}
	for (i = 0; i < pending->nops; i++) {
		view->ops[i].channel = xstrdup(pending->ops[i].channel);
		if (view->ops[i].channel == NULL) {
			err_set(err, RR_E_MEMORY, NULL, -1, "out of memory");
			rc = RR_E_MEMORY;
			goto out_locked;
		}
		view->ops[i].expect_id = pending->ops[i].expect_id;
		view->ops[i].target_id = pending->ops[i].target_id;
		if (pending->ops[i].target_id != 0) {
			char idname[32];
			char *fpath;
			int fd;

			snprintf(idname, sizeof(idname), "%llu",
			    (unsigned long long)pending->ops[i].target_id);
			fpath = join_path(view->pin_dir, idname);
			if (fpath == NULL) {
				err_set(err, RR_E_MEMORY, NULL, -1,
				    "out of memory");
				rc = RR_E_MEMORY;
				goto out_locked;
			}
			fd = open(fpath, O_WRONLY | O_CREAT | O_EXCL, 0600);
			if (fd >= 0)
				close(fd);
			else if (errno != EEXIST) {	/* shared target */
				int e = errno;
				free(fpath);
				err_set(err, RR_E_IO, view->pin_dir, -1,
				    "cannot create batch view pin: %s",
				    strerror(e));
				rc = RR_E_IO;
				goto out_locked;
			}
			free(fpath);
		}
	}
	fsync_path_dir(rcv->pins_dir);

out_locked:
	rr_lock_release(lk);
	free(pin_template);
	if (rc == RR_OK) {
		pthread_mutex_lock(&rcv->lock);
		rcv_cache_sync_locked(rcv, &st);
		pthread_mutex_unlock(&rcv->lock);
	}
	state_free(&st);
	if (rc != RR_OK) {
		subview_free(view);
		return rc;
	}
	if (view == NULL)
		return RR_OK;		/* empty result */

	/* Phase 2: open the manifest-backed readers for the targets. */
	for (i = 0; i < view->nops; i++) {
		struct rr_error le;

		if (view->ops[i].target_id == 0)
			continue;
		memset(&le, 0, sizeof(le));
		view->ops[i].reader =
		    reader_open(rcv, view->ops[i].target_id, &le);
		if (view->ops[i].reader == NULL) {
			int code = le.code ? le.code : RR_E_IO;
			err_set(err, code, view->ops[i].channel, -1,
			    "batch view channel '%s': %s",
			    view->ops[i].channel,
			    le.message[0] ? le.message : "cannot open release");
			subview_free(view);
			return code;
		}
	}
	*out_view = view;
	return RR_OK;
}

uint64_t
rr_subview_seq(const struct rr_subview *view)
{
	return view == NULL ? 0 : view->seq;
}

size_t
rr_subview_op_count(const struct rr_subview *view)
{
	return view == NULL ? 0 : view->nops;
}

const char *
rr_subview_op_channel(const struct rr_subview *view, size_t index)
{
	if (view == NULL || index >= view->nops)
		return NULL;
	return view->ops[index].channel;
}

uint64_t
rr_subview_op_expect(const struct rr_subview *view, size_t index)
{
	if (view == NULL || index >= view->nops)
		return 0;
	return view->ops[index].expect_id;
}

uint64_t
rr_subview_op_target(const struct rr_subview *view, size_t index)
{
	if (view == NULL || index >= view->nops)
		return 0;
	return view->ops[index].target_id;
}

static const struct rr_subview_op *
subview_find_op(const struct rr_subview *view, const char *channel)
{
	size_t i;

	if (view == NULL || channel == NULL)
		return NULL;
	for (i = 0; i < view->nops; i++)
		if (strcmp(view->ops[i].channel, channel) == 0)
			return &view->ops[i];
	return NULL;
}

struct rr_reader *
rr_subview_reader(struct rr_subview *view, const char *channel)
{
	const struct rr_subview_op *op = subview_find_op(view, channel);

	return op != NULL ? op->reader : NULL;
}

FILE *
rr_subview_open_file(struct rr_subview *view, const char *channel,
    const char *path, struct rr_error *err)
{
	const struct rr_subview_op *op;

	err_clear(err);
	op = subview_find_op(view, channel);
	if (op == NULL) {
		err_set(err, RR_E_CHANNEL, channel, -1,
		    "channel '%s' is not part of this batch view", channel);
		return NULL;
	}
	if (op->reader == NULL) {
		err_set(err, RR_E_BAD_USAGE, channel, -1,
		    "channel '%s' was cleared by this batch", channel);
		return NULL;
	}
	return rr_reader_open_file(op->reader, path, err);
}

int
rr_subview_read_all(struct rr_subview *view, const char *channel,
    const char *path, void **out_data, size_t *out_size,
    struct rr_error *err)
{
	const struct rr_subview_op *op;

	err_clear(err);
	if (out_data == NULL || out_size == NULL) {
		err_set(err, RR_E_BAD_USAGE, path, -1, "null output");
		return RR_E_BAD_USAGE;
	}
	*out_data = NULL;
	*out_size = 0;
	op = subview_find_op(view, channel);
	if (op == NULL) {
		err_set(err, RR_E_CHANNEL, channel, -1,
		    "channel '%s' is not part of this batch view", channel);
		return RR_E_CHANNEL;
	}
	if (op->reader == NULL) {
		err_set(err, RR_E_BAD_USAGE, channel, -1,
		    "channel '%s' was cleared by this batch", channel);
		return RR_E_BAD_USAGE;
	}
	return rr_reader_read_all(op->reader, path, out_data, out_size, err);
}

/*
 * Durable publication of a freshly verified release tree: move it into
 * rel-<id>, append one COMMIT record (release add + legacy active
 * pointer) and swap the active symlink, all under the store lock.
 * The log record is the commit point; a partial/failed commit leaves
 * no visible release and the moved tree is removed.
 */
int
rr_publish_release(struct rr_receiver *rcv, const char *extract_dir,
    uint64_t *out_id, struct rr_error *err)
{
	struct rr_state st;
	struct rr_buf payload = {0}, frame = {0};
	off_t good_end = 0;
	int lk = -1, lfd;
	int rc = RR_OK;
	int moved = 0;
	char *rel_name = NULL, *rel_path = NULL;
	uint64_t id, seq;

	if (out_id != NULL)
		*out_id = 0;
	pthread_mutex_lock(&rcv->lock);
	lk = rr_lock_acquire(rcv->lock_path, LOCK_EX);
	if (lk < 0) {
		pthread_mutex_unlock(&rcv->lock);
		err_set(err, RR_E_IO, rcv->lock_path, -1,
		    "cannot acquire store lock: %s", strerror(errno));
		return RR_E_IO;
	}
	state_init(&st);
	store_load(rcv, &st, &good_end, NULL, err);

	id = st.next_id;
	{
		DIR *d = opendir(rcv->root);
		uint64_t max_disk = 0;

		if (d != NULL) {
			struct dirent *de;
			while ((de = readdir(d)) != NULL) {
				uint64_t did;
				if (strncmp(de->d_name, "rel-", 4) != 0)
					continue;
				did = parse_rel_name(de->d_name);
				if (did > max_disk)
					max_disk = did;
			}
			closedir(d);
		}
		if (max_disk >= id)
			id = max_disk + 1;
	}

	if (asprintf(&rel_name, "rel-%llu", (unsigned long long)id) < 0)
		rel_name = NULL;
	rel_path = rel_name ? join_path(rcv->root, rel_name) : NULL;
	if (rel_name == NULL || rel_path == NULL) {
		rc = RR_E_MEMORY;
		err_set(err, RR_E_MEMORY, NULL, -1, "out of memory");
		goto out;
	}
	{
		struct stat sb;
		if (lstat(rel_path, &sb) == 0) {
			rc = RR_E_IO;
			err_set(err, RR_E_IO, rel_path, -1,
			    "release directory already exists");
			goto out;
		}
	}

	if (rename(extract_dir, rel_path) != 0) {
		rc = RR_E_IO;
		err_set(err, RR_E_IO, rel_path, -1,
		    "cannot publish release dir: %s", strerror(errno));
		goto out;
	}
	moved = 1;
	fsync_path_dir(rcv->root);

	{
		struct rr_commit_req req;
		memset(&req, 0, sizeof(req));
		req.has_active = 1;
		req.active_id = id;
		req.add_ids = &id;
		req.nadd = 1;
		if (encode_commit_payload(&req, &payload) != RR_OK ||
		    log_frame_encode(&frame, RR_LOG_COMMIT, st.seq + 1,
		    payload.p, payload.len) != RR_OK) {
			rc = RR_E_MEMORY;
			err_set(err, RR_E_MEMORY, NULL, -1, "out of memory");
			goto out;
		}
	}
	seq = st.seq + 1;
	lfd = open(rcv->log_path, O_RDWR | O_CREAT, 0600);
	if (lfd < 0) {
		rc = RR_E_IO;
		err_set(err, RR_E_IO, rcv->log_path, -1,
		    "cannot open commit log: %s", strerror(errno));
		goto out;
	}
	if (ftruncate(lfd, (off_t)good_end) != 0 ||
	    lseek(lfd, (off_t)good_end, SEEK_SET) == (off_t)-1 ||
	    write_all_fd(lfd, frame.p, frame.len) != RR_OK ||
	    fsync(lfd) != 0) {
		int e = errno;
		close(lfd);
		rc = RR_E_IO;
		err_set(err, RR_E_IO, rcv->log_path, -1,
		    "cannot commit release to log: %s", strerror(e));
		goto out;
	}
	close(lfd);

	/* Committed.  Update state and the legacy active symlink. */
	state_upsert_rel(&st, id, 0);
	if (id >= st.next_id)
		st.next_id = id + 1;
	st.active_id = id;
	st.seq = seq;
	{
		char tmp[4096];
		make_tmp_name(tmp, sizeof(tmp), rcv->root, "active.tmp");
		unlink(tmp);
		if (symlink(rel_name, tmp) == 0 &&
		    rename(tmp, rcv->active_link) == 0)
			fsync_path_dir(rcv->root);
		else
			unlink(tmp);
	}
	rcv_cache_sync_locked(rcv, &st);
	if (out_id != NULL)
		*out_id = id;
	rc = RR_OK;

out:
	if (rc != RR_OK && moved)
		(void)remove_tree(rel_path);
	free(payload.p);
	free(frame.p);
	free(rel_name);
	free(rel_path);
	state_free(&st);
	rr_lock_release(lk);
	pthread_mutex_unlock(&rcv->lock);
	return rc;
}

struct rr_receiver *
rr_receiver_open(const char *root_dir, struct rr_error *err)
{
	struct rr_receiver *rcv;
	int lfd;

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
	rcv->lock_path = join_path(root_dir, "lock");
	rcv->log_dir = join_path(root_dir, "log");
	rcv->log_path = join_path(rcv->log_dir, "commit.log");
	rcv->state_path = join_path(rcv->log_dir, "state");
	rcv->channels_dir = join_path(root_dir, "channels");
	rcv->pins_dir = join_path(root_dir, "pins");
	if (rcv->staging_dir == NULL || rcv->active_link == NULL ||
	    rcv->lock_path == NULL || rcv->log_dir == NULL ||
	    rcv->log_path == NULL || rcv->state_path == NULL ||
	    rcv->channels_dir == NULL || rcv->pins_dir == NULL)
		goto memfail;
	if (mkdir(rcv->staging_dir, 0700) != 0 && errno != EEXIST) {
		err_set(err, RR_E_IO, rcv->staging_dir, -1,
		    "cannot create staging dir: %s", strerror(errno));
		goto fail;
	}
	if (mkdir_p(rcv->log_dir, 0700) != RR_OK) {
		err_set(err, RR_E_IO, rcv->log_dir, -1,
		    "cannot create log dir: %s", strerror(errno));
		goto fail;
	}
	if (mkdir(rcv->channels_dir, 0700) != 0 && errno != EEXIST) {
		err_set(err, RR_E_IO, rcv->channels_dir, -1,
		    "cannot create channels dir: %s", strerror(errno));
		goto fail;
	}
	if (mkdir(rcv->pins_dir, 0700) != 0 && errno != EEXIST) {
		err_set(err, RR_E_IO, rcv->pins_dir, -1,
		    "cannot create pins dir: %s", strerror(errno));
		goto fail;
	}
	lfd = open(rcv->lock_path, O_RDWR | O_CREAT, 0600);
	if (lfd < 0) {
		err_set(err, RR_E_IO, rcv->lock_path, -1,
		    "cannot create lock file: %s", strerror(errno));
		goto fail;
	}
	close(lfd);

	/* Replay the commit log / compacted state, adopt legacy stores,
	 * reconcile links and sweep uncommitted release directories. */
	if (store_recover(rcv, err) != RR_OK)
		goto fail;
	return rcv;

memfail:
	err_set(err, RR_E_MEMORY, NULL, -1, "out of memory");
fail:
	free(rcv->root);
	free(rcv->staging_dir);
	free(rcv->active_link);
	free(rcv->lock_path);
	free(rcv->log_dir);
	free(rcv->log_path);
	free(rcv->state_path);
	free(rcv->channels_dir);
	free(rcv->pins_dir);
	pthread_mutex_destroy(&rcv->lock);
	free(rcv);
	return NULL;
}

void
rr_receiver_close(struct rr_receiver *rcv)
{
	size_t i;

	if (rcv == NULL)
		return;
	pthread_mutex_destroy(&rcv->lock);
	free(rcv->root);
	free(rcv->staging_dir);
	free(rcv->active_link);
	free(rcv->lock_path);
	free(rcv->log_dir);
	free(rcv->log_path);
	free(rcv->state_path);
	free(rcv->channels_dir);
	free(rcv->pins_dir);
	for (i = 0; i < rcv->channel_count; i++)
		free(rcv->channels[i].name);
	free(rcv->channels);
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
	uint64_t id = 0;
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
		rr_session_abort(sess);
		return RR_E_INCOMPLETE;
	}

	/* Expensive whole-package verification runs without any global
	 * lock; the staging tree stays private until publication. */
	rc = verify_and_extract(sess, err);
	if (rc != RR_OK) {
		remove_tree(sess->dir);
		rr_session_abort(sess);
		return rc;
	}

	/*
	 * Durable atomic publication: the verified tree moves into
	 * rel-<id>, one COMMIT record (release add + legacy active
	 * pointer) is fsynced to the persistent log and the active
	 * symlink is swapped, all under the cross-process store lock.
	 */
	rc = rr_publish_release(rcv, sess->extract_dir, &id, err);
	if (rc != RR_OK) {
		/* rr_publish_release removes a tree it moved but did not
		 * commit; discard the remaining staging directory. */
		remove_tree(sess->dir);
		rr_session_abort(sess);
		return rc;
	}

	if (release_id != NULL)
		*release_id = id;

	/* Remove only staging leftovers; the published tree now lives
	 * under rel-<id>. */
	remove_tree(sess->dir);
	free(sess->dir);
	free(sess->data_path);
	free(sess->extract_dir);
	rr_manifest_destroy(sess->manifest);
	free(sess);
	return RR_OK;
}

/* ------------------------------------------------------------------ */
/* Garbage collection.                                                */
/* ------------------------------------------------------------------ */

int
rr_receiver_gc(struct rr_receiver *rcv, struct rr_error *err)
{
	struct rr_state st;
	struct rr_idset pins, live, victims;
	off_t good_end = 0;
	int lk = -1;
	int rc = RR_OK;
	DIR *d;
	struct dirent *de;
	size_t i;

	err_clear(err);
	if (rcv == NULL) {
		err_set(err, RR_E_BAD_USAGE, NULL, -1, "null receiver");
		return RR_E_BAD_USAGE;
	}
	memset(&pins, 0, sizeof(pins));
	memset(&live, 0, sizeof(live));
	memset(&victims, 0, sizeof(victims));

	pthread_mutex_lock(&rcv->lock);
	lk = rr_lock_acquire(rcv->lock_path, LOCK_EX);
	if (lk < 0) {
		pthread_mutex_unlock(&rcv->lock);
		idset_free(&victims);
		idset_free(&live);
		idset_free(&pins);
		err_set(err, RR_E_IO, rcv->lock_path, -1,
		    "cannot acquire store lock: %s", strerror(errno));
		return RR_E_IO;
	}

	state_init(&st);
	store_load(rcv, &st, &good_end, NULL, err);
	if (pins_scan_dir(rcv->pins_dir, &pins) != RR_OK) {
		rc = RR_E_IO;
		err_set(err, RR_E_IO, rcv->pins_dir, -1,
		    "cannot scan pin directory");
		goto out;
	}

	/* A release is live when referenced by the legacy active pointer,
	 * any channel, an open reader/snapshot durable pin, or this
	 * handle's in-memory reader refcount. */
	if (st.active_id != 0)
		(void)idset_add(&live, st.active_id);
	for (i = 0; i < st.nch; i++)
		if (st.chans[i].id != 0)
			(void)idset_add(&live, st.chans[i].id);
	for (i = 0; i < pins.n; i++)
		(void)idset_add(&live, pins.v[i]);
	for (i = 0; i < rcv->release_count; i++)
		if (rcv->releases[i].refs != 0)
			(void)idset_add(&live, rcv->releases[i].id);

	/* ... or when a delivery batch some subscriber has not yet
	 * acknowledged targets it: unacknowledged batches must keep
	 * their target packages readable. */
	{
		size_t bi, oi, si;
		for (bi = 0; bi < st.nbat; bi++) {
			int needed = 0;
			for (si = 0; si < st.nsub; si++)
				if (st.batches[bi].seq > st.subs[si].acked) {
					needed = 1;
					break;
				}
			if (!needed)
				continue;
			for (oi = 0; oi < st.batches[bi].nops; oi++)
				if (st.batches[bi].ops[oi].target_id != 0)
					(void)idset_add(&live,
					    st.batches[bi].ops[oi].target_id);
		}
	}

	for (i = 0; i < st.nrel; i++) {
		if (!st.rels[i].tomb && !idset_has(&live, st.rels[i].id))
			(void)idset_add(&victims, st.rels[i].id);
	}

	/*
	 * Commit reclamation tombstones BEFORE removing directories.  The
	 * GC record is one durable log append; if removal is interrupted
	 * by a crash the ids stay tombstoned (never publishable) and a
	 * later GC/open sweep removes the leftover trees.
	 */
	if (victims.n != 0) {
		struct rr_buf pay = {0}, frame = {0};
		uint64_t seq = st.seq + 1;
		int lfd;

		if (buf_u32(&pay, (uint32_t)victims.n) != RR_OK) {
			free(pay.p);
			free(frame.p);
			rc = RR_E_MEMORY;
			err_set(err, RR_E_MEMORY, NULL, -1, "out of memory");
			goto out;
		}
		for (i = 0; i < victims.n; i++)
			if (buf_u64(&pay, victims.v[i]) != RR_OK) {
				free(pay.p);
				free(frame.p);
				rc = RR_E_MEMORY;
				err_set(err, RR_E_MEMORY, NULL, -1,
				    "out of memory");
				goto out;
			}
		if (log_frame_encode(&frame, RR_LOG_GC, seq,
		    pay.p, pay.len) != RR_OK) {
			free(pay.p);
			free(frame.p);
			rc = RR_E_MEMORY;
			err_set(err, RR_E_MEMORY, NULL, -1, "out of memory");
			goto out;
		}
		free(pay.p);
		lfd = open(rcv->log_path, O_RDWR | O_CREAT, 0600);
		if (lfd < 0) {
			free(frame.p);
			rc = RR_E_IO;
			err_set(err, RR_E_IO, rcv->log_path, -1,
			    "cannot open commit log: %s", strerror(errno));
			goto out;
		}
		if (ftruncate(lfd, (off_t)good_end) != 0 ||
		    lseek(lfd, (off_t)good_end, SEEK_SET) == (off_t)-1 ||
		    write_all_fd(lfd, frame.p, frame.len) != RR_OK ||
		    fsync(lfd) != 0) {
			int e = errno;
			close(lfd);
			free(frame.p);
			rc = RR_E_IO;
			err_set(err, RR_E_IO, rcv->log_path, -1,
			    "cannot commit GC record: %s", strerror(e));
			goto out;
		}
		close(lfd);
		free(frame.p);
		for (i = 0; i < victims.n; i++)
			(void)state_upsert_rel(&st, victims.v[i], 1);
		st.seq = seq;
	}

	/* Remove victim trees plus any trees left for tombstoned ids. */
	for (i = 0; i < st.nrel; i++) {
		uint64_t id = st.rels[i].id;
		char *name = NULL, *path;

		if (!st.rels[i].tomb && !idset_has(&victims, id))
			continue;
		if (asprintf(&name, "rel-%llu",
		    (unsigned long long)id) < 0)
			name = NULL;
		path = name ? join_path(rcv->root, name) : NULL;
		free(name);
		if (path == NULL) {
			rc = RR_E_MEMORY;
			err_set(err, RR_E_MEMORY, NULL, -1, "out of memory");
			continue;
		}
		if (remove_tree(path) != RR_OK) {
			err_set(err, RR_E_IO, path, -1,
			    "gc: cannot remove release: %s", strerror(errno));
			rc = RR_E_IO;
		}
		free(path);
	}

	/* Sweep rel-* directories unknown to the log (uncommitted
	 * publications from a crashed writer). */
	d = opendir(rcv->root);
	if (d != NULL) {
		while ((de = readdir(d)) != NULL) {
			uint64_t id;
			char *path;

			if (strncmp(de->d_name, "rel-", 4) != 0)
				continue;
			id = parse_rel_name(de->d_name);
			if (id == 0 || state_find_rel(&st, id) != NULL)
				continue;
			path = join_path(rcv->root, de->d_name);
			if (path != NULL) {
				if (remove_tree(path) != RR_OK &&
				    rc == RR_OK) {
					err_set(err, RR_E_IO, path, -1,
					    "gc: cannot remove orphan "
					    "release: %s", strerror(errno));
					rc = RR_E_IO;
				}
				free(path);
			}
		}
		closedir(d);
	}

	rcv_cache_sync_locked(rcv, &st);

out:
	idset_free(&victims);
	idset_free(&live);
	idset_free(&pins);
	state_free(&st);
	rr_lock_release(lk);
	pthread_mutex_unlock(&rcv->lock);
	return rc;
}

/* ------------------------------------------------------------------ */
/* Readers.                                                           */
/* ------------------------------------------------------------------ */

static struct rr_reader *
reader_open(struct rr_receiver *rcv, uint64_t id, struct rr_error *err)
{
	struct rr_reader *r = NULL;
	char *name = NULL, *dir = NULL, *mpath = NULL, *pin_dir = NULL;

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

	/* Durable pin so GC running on another handle/process keeps this
	 * release for the lifetime of the reader. */
	if (pin_acquire(rcv, id, &pin_dir, err) != RR_OK)
		goto decref;

	if (asprintf(&name, "rel-%llu", (unsigned long long)id) < 0)
		name = NULL;
	dir = name == NULL ? NULL : join_path(rcv->root, name);
	free(name);
	if (dir == NULL) {
		err_set(err, RR_E_MEMORY, NULL, -1, "out of memory");
		goto unpin;
	}
	mpath = join_path(dir, "manifest.tsv");
	if (mpath == NULL) {
		err_set(err, RR_E_MEMORY, NULL, -1, "out of memory");
		goto unpin;
	}
	r = calloc(1, sizeof(*r));
	if (r == NULL) {
		err_set(err, RR_E_MEMORY, NULL, -1, "out of memory");
		goto unpin;
	}
	r->rcv = rcv;
	r->release_id = id;
	r->dir = dir;
	r->pin_dir = pin_dir;
	r->manifest = rr_manifest_create();
	if (r->manifest == NULL) {
		err_set(err, RR_E_MEMORY, NULL, -1, "out of memory");
		free(r);
		r = NULL;
		goto unpin;
	}
	if (rr_manifest_load(r->manifest, mpath, err) != RR_OK) {
		rr_manifest_destroy(r->manifest);
		free(r);
		r = NULL;
		goto unpin;
	}
	free(mpath);
	return r;

unpin:
	if (pin_dir != NULL) {
		remove_tree(pin_dir);
		free(pin_dir);
	}
	free(mpath);
	free(dir);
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
	if (reader->pin_dir != NULL) {
		remove_tree(reader->pin_dir);
		free(reader->pin_dir);
		reader->pin_dir = NULL;
	}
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

/* ------------------------------------------------------------------ */
/* Naming aliases for the channel/snapshot/maintenance API.            */
/* ------------------------------------------------------------------ */

int
rr_channel_batch_commit(struct rr_receiver *rcv,
    const struct rr_channel_op *ops, size_t nops,
    uint64_t *txn_seq, struct rr_error *err)
{
	return rr_channel_commit(rcv, ops, nops, txn_seq, err);
}

struct rr_snapshot *
rr_snapshot_open_channels(struct rr_receiver *rcv,
    const char *const *channels, size_t nchannels, struct rr_error *err)
{
	return rr_snapshot_open(rcv, channels, nchannels, err);
}

struct rr_snapshot *
rr_snapshot_open_all_channels(struct rr_receiver *rcv, struct rr_error *err)
{
	return rr_snapshot_open_all(rcv, err);
}

struct rr_reader *
rr_snapshot_get_reader(struct rr_snapshot *snap, const char *channel)
{
	return rr_snapshot_reader(snap, channel);
}

int
rr_receiver_compact_log(struct rr_receiver *rcv, struct rr_error *err)
{
	return rr_receiver_compact(rcv, err);
}
