/*
 * release_gateway.c
 *
 * Cross-instance identity, verified import and online cutover,
 * implemented entirely on top of the public release_receiver.h API.
 * The core single-store library is not modified: an import is a normal
 * ZIP reception on the target, so it passes the identical whole-package
 * verification as any client upload.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "release_gateway.h"

#include <archive.h>
#include <archive_entry.h>

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

/* Local mirrors of the core library's internal error helpers (the core
 * err_set/err_clear are file-local to release_receiver.c). */
static void
gw_err_clear(struct rr_error *err)
{
	if (err != NULL)
		memset(err, 0, sizeof(*err));
}

static void
gw_err_set(struct rr_error *err, int code, const char *path,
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
	} else {
		err->path[0] = '\0';
	}
	va_start(ap, fmt);
	vsnprintf(err->message, sizeof(err->message), fmt, ap);
	va_end(ap);
}

/* ------------------------------------------------------------------ */
/* Small helpers.                                                      */
/* ------------------------------------------------------------------ */

const char *
rgw_status_name(int status)
{
	switch (status) {
	case RGW_E_BAD_ID:
		return "RGW_E_BAD_ID";
	case RGW_E_INSTANCE:
		return "RGW_E_INSTANCE";
	case RGW_E_NO_SUCH_RELEASE:
		return "RGW_E_NO_SUCH_RELEASE";
	case RGW_E_ROUTE:
		return "RGW_E_ROUTE";
	case RGW_E_BAD_PHASE:
		return "RGW_E_BAD_PHASE";
	default:
		return rr_status_name(status);
	}
}

static char *
g_join(const char *a, const char *b)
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

static int
g_mkdir_p(const char *path, mode_t mode)
{
	char *tmp, *p;
	int rc = RR_OK;

	tmp = strdup(path);
	if (tmp == NULL)
		return RR_E_MEMORY;
	for (p = tmp + (tmp[0] == '/' ? 1 : 0); *p; p++) {
		if (*p != '/')
			continue;
		*p = '\0';
		if (mkdir(tmp, mode) != 0 && errno != EEXIST) {
			rc = RR_E_IO;
			goto out;
		}
		*p = '/';
	}
	if (mkdir(tmp, mode) != 0 && errno != EEXIST)
		rc = RR_E_IO;
out:
	free(tmp);
	return rc;
}

static int
g_lock(const char *path, int *out_fd)
{
	int fd = open(path, O_RDWR | O_CREAT, 0600);

	if (fd < 0)
		return RR_E_IO;
	if (flock(fd, LOCK_EX) != 0) {
		close(fd);
		return RR_E_IO;
	}
	*out_fd = fd;
	return RR_OK;
}

static void
g_unlock(int fd)
{
	if (fd >= 0) {
		flock(fd, LOCK_UN);
		close(fd);
	}
}

static int
write_atomic(const char *path, const char *tmp_dir, const void *data,
    size_t len)
{
	char tmp[4096];
	int fd;
	ssize_t off = 0;
	const uint8_t *p = data;

	snprintf(tmp, sizeof(tmp), "%s/gw.tmp-%ld-%d", tmp_dir,
	    (long)getpid(), rand());
	fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL, 0600);
	if (fd < 0)
		return RR_E_IO;
	while ((size_t)off < len) {
		ssize_t w = write(fd, p + off, len - (size_t)off);
		if (w <= 0) {
			close(fd);
			unlink(tmp);
			return RR_E_IO;
		}
		off += w;
	}
	if (fsync(fd) != 0) {
		close(fd);
		unlink(tmp);
		return RR_E_IO;
	}
	close(fd);
	if (rename(tmp, path) != 0) {
		unlink(tmp);
		return RR_E_IO;
	}
	{
		int dfd = open(tmp_dir, O_RDONLY);
		if (dfd >= 0) {
			fsync(dfd);
			close(dfd);
		}
	}
	return RR_OK;
}

int
rgw_instance_id_valid(const char *s)
{
	size_t i, n;

	if (s == NULL)
		return 0;
	n = strlen(s);
	if (n == 0 || n >= RR_INSTANCE_MAX)
		return 0;
	for (i = 0; i < n; i++) {
		char c = s[i];
		if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')))
			return 0;
	}
	return 1;
}

int
rgw_id_make(const char *instance, uint64_t local, char *out, size_t outsz)
{
	int n;

	if (out == NULL || outsz == 0)
		return RR_E_BAD_USAGE;
	out[0] = '\0';
	if (!rgw_instance_id_valid(instance) || local == 0)
		return RGW_E_BAD_ID;
	n = snprintf(out, outsz, "%s.%llu", instance,
	    (unsigned long long)local);
	if (n < 0 || (size_t)n >= outsz)
		return RGW_E_BAD_ID;
	return RR_OK;
}

int
rgw_id_parse(const char *id, char *out_inst, size_t inst_sz,
    uint64_t *out_local)
{
	const char *dot;
	size_t nl;
	char *endp;
	unsigned long long v;

	if (id == NULL || out_inst == NULL || inst_sz == 0 ||
	    out_local == NULL)
		return RR_E_BAD_USAGE;
	dot = strchr(id, '.');
	if (dot == NULL || dot == id)
		return RGW_E_BAD_ID;
	nl = (size_t)(dot - id);
	if (nl == 0 || nl >= inst_sz)
		return RGW_E_BAD_ID;
	memcpy(out_inst, id, nl);
	out_inst[nl] = '\0';
	if (!rgw_instance_id_valid(out_inst))
		return RGW_E_BAD_ID;
	errno = 0;
	v = strtoull(dot + 1, &endp, 10);
	if (errno != 0 || *endp != '\0' || v == 0)
		return RGW_E_BAD_ID;
	*out_local = (uint64_t)v;
	return RR_OK;
}

/* ------------------------------------------------------------------ */
/* Instance: gateway state attached to one receiver store.             */
/* ------------------------------------------------------------------ */

struct rgw_alias {
	char *global;		/* owned, e.g. "a7f.3"                  */
	uint64_t local;		/* local release id in this store       */
};

struct rgw_instance {
	char *root;
	char *gw_dir;		/* <root>/gateway                       */
	char *id_path;		/* <root>/gateway/instance              */
	char *alias_path;	/* <root>/gateway/aliases.tsv           */
	char *gw_lock;		/* <root>/gateway/lock                  */
	char *import_pin_dir;	/* <root>/pins/gateway                  */
	char *instance_id;	/* owned                                */
	struct rr_receiver *rcv;
	struct rgw_alias *aliases;
	size_t nalias, capalias;
	int sorted;
};

static int
alias_cmp(const void *pa, const void *pb)
{
	const struct rgw_alias *a = pa, *b = pb;

	return strcmp(a->global, b->global);
}

static struct rgw_alias *
alias_find(struct rgw_instance *inst, const char *global)
{
	size_t i;

	for (i = 0; i < inst->nalias; i++)
		if (strcmp(inst->aliases[i].global, global) == 0)
			return &inst->aliases[i];
	return NULL;
}

static int
alias_load(struct rgw_instance *inst, struct rr_error *err)
{
	FILE *f = fopen(inst->alias_path, "rb");
	char line[1024];

	if (f == NULL) {
		if (errno == ENOENT)
			return RR_OK;
		gw_err_set(err, RR_E_IO, inst->alias_path, -1,
		    "cannot open alias table: %s", strerror(errno));
		return RR_E_IO;
	}
	while (fgets(line, sizeof(line), f) != NULL) {
		char *tab = strchr(line, '\t');
		char *endp;
		unsigned long long v;
		struct rgw_alias *a;

		if (line[0] == '#' || line[0] == '\n')
			continue;
		if (tab == NULL)
			continue;
		*tab = '\0';
		errno = 0;
		v = strtoull(tab + 1, &endp, 10);
		if (errno != 0 || (*endp != '\n' && *endp != '\0') ||
		    v == 0)
			continue;
		if (alias_find(inst, line) != NULL)
			continue;
		if (inst->nalias == inst->capalias) {
			size_t nc = inst->capalias ? inst->capalias * 2 : 8;
			struct rgw_alias *na = realloc(inst->aliases,
			    nc * sizeof(*na));
			if (na == NULL) {
				fclose(f);
				gw_err_set(err, RR_E_MEMORY, NULL, -1,
				    "out of memory");
				return RR_E_MEMORY;
			}
			inst->aliases = na;
			inst->capalias = nc;
		}
		a = &inst->aliases[inst->nalias++];
		a->global = strdup(line);
		a->local = (uint64_t)v;
		if (a->global == NULL) {
			fclose(f);
			gw_err_set(err, RR_E_MEMORY, NULL, -1, "out of memory");
			return RR_E_MEMORY;
		}
	}
	fclose(f);
	inst->sorted = 0;
	return RR_OK;
}

static int
alias_persist_locked(struct rgw_instance *inst, struct rr_error *err)
{
	FILE *f;
	char *tmp_path;
	size_t i;
	int rc = RR_OK;

	tmp_path = g_join(inst->gw_dir, "aliases.tsv.tmp");
	if (tmp_path == NULL) {
		gw_err_set(err, RR_E_MEMORY, NULL, -1, "out of memory");
		return RR_E_MEMORY;
	}
	f = fopen(tmp_path, "wb");
	if (f == NULL) {
		gw_err_set(err, RR_E_IO, tmp_path, -1,
		    "cannot write alias table: %s", strerror(errno));
		free(tmp_path);
		return RR_E_IO;
	}
	for (i = 0; i < inst->nalias; i++)
		fprintf(f, "%s\t%llu\n", inst->aliases[i].global,
		    (unsigned long long)inst->aliases[i].local);
	if (fflush(f) != 0 || fsync(fileno(f)) != 0) {
		fclose(f);
		unlink(tmp_path);
		free(tmp_path);
		gw_err_set(err, RR_E_IO, inst->alias_path, -1,
		    "cannot fsync alias table: %s", strerror(errno));
		return RR_E_IO;
	}
	fclose(f);
	if (rename(tmp_path, inst->alias_path) != 0) {
		unlink(tmp_path);
		free(tmp_path);
		gw_err_set(err, RR_E_IO, inst->alias_path, -1,
		    "cannot install alias table: %s", strerror(errno));
		return RR_E_IO;
	}
	free(tmp_path);
	{
		int dfd = open(inst->gw_dir, O_RDONLY);
		if (dfd >= 0) {
			fsync(dfd);
			close(dfd);
		}
	}
	return rc;
}

/* Create the durable GC pin that keeps local id readable forever once
 * its global identifier has been registered.  The core GC scans every
 * token directory under <root>/pins, so no core change is needed. */
static int
pin_release(struct rgw_instance *inst, uint64_t local, struct rr_error *err)
{
	char *fp, idbuf[32];
	int fd;

	if (g_mkdir_p(inst->import_pin_dir, 0700) != RR_OK) {
		gw_err_set(err, RR_E_IO, inst->import_pin_dir, -1,
		    "cannot create gateway pin dir: %s", strerror(errno));
		return RR_E_IO;
	}
	snprintf(idbuf, sizeof(idbuf), "%llu", (unsigned long long)local);
	fp = g_join(inst->import_pin_dir, idbuf);
	if (fp == NULL) {
		gw_err_set(err, RR_E_MEMORY, NULL, -1, "out of memory");
		return RR_E_MEMORY;
	}
	fd = open(fp, O_WRONLY | O_CREAT, 0600);
	if (fd < 0) {
		gw_err_set(err, RR_E_IO, fp, -1,
		    "cannot create gateway pin: %s", strerror(errno));
		free(fp);
		return RR_E_IO;
	}
	close(fd);
	free(fp);
	{
		int dfd = open(inst->import_pin_dir, O_RDONLY);
		if (dfd >= 0) {
			fsync(dfd);
			close(dfd);
		}
	}
	return RR_OK;
}

static int
new_instance_id(char *out, size_t sz)
{
	int fd = open("/dev/urandom", O_RDONLY);
	uint8_t rnd[6];
	size_t i;
	static const char hex[] = "0123456789abcdef";

	if (fd < 0)
		return RR_E_IO;
	if (read(fd, rnd, sizeof(rnd)) != (ssize_t)sizeof(rnd)) {
		close(fd);
		return RR_E_IO;
	}
	close(fd);
	if (sz < 13)
		return RR_E_MEMORY;
	out[0] = 'i';
	for (i = 0; i < sizeof(rnd); i++) {
		out[1 + i * 2] = hex[(rnd[i] >> 4) & 0xf];
		out[2 + i * 2] = hex[rnd[i] & 0xf];
	}
	out[13] = '\0';
	return RR_OK;
}

struct rgw_instance *
rgw_instance_open(const char *root_dir, const char *want_id,
    char *out_instance_id, size_t id_sz, struct rr_error *err)
{
	struct rgw_instance *inst;
	char existing[RR_INSTANCE_MAX];
	int fd, n;
	int lk = -1;

	gw_err_clear(err);
	if (root_dir == NULL || root_dir[0] == '\0') {
		gw_err_set(err, RR_E_BAD_USAGE, NULL, -1,
		    "rgw_instance_open: root_dir required");
		return NULL;
	}
	if (want_id != NULL && !rgw_instance_id_valid(want_id)) {
		gw_err_set(err, RGW_E_BAD_ID, want_id, -1,
		    "invalid instance id");
		return NULL;
	}
	inst = calloc(1, sizeof(*inst));
	if (inst == NULL) {
		gw_err_set(err, RR_E_MEMORY, NULL, -1, "out of memory");
		return NULL;
	}
	inst->root = strdup(root_dir);
	inst->rcv = rr_receiver_open(root_dir, err);
	if (inst->rcv == NULL || inst->root == NULL)
		goto fail;
	inst->gw_dir = g_join(inst->root, "gateway");
	inst->id_path = g_join(inst->gw_dir, "instance");
	inst->alias_path = g_join(inst->gw_dir, "aliases.tsv");
	inst->gw_lock = g_join(inst->gw_dir, "lock");
	inst->import_pin_dir = g_join(inst->root, "pins/gateway");
	if (inst->gw_dir == NULL || inst->id_path == NULL ||
	    inst->alias_path == NULL || inst->gw_lock == NULL ||
	    inst->import_pin_dir == NULL) {
		gw_err_set(err, RR_E_MEMORY, NULL, -1, "out of memory");
		goto fail;
	}
	if (g_mkdir_p(inst->gw_dir, 0700) != RR_OK) {
		gw_err_set(err, RR_E_IO, inst->gw_dir, -1,
		    "cannot create gateway dir: %s", strerror(errno));
		goto fail;
	}
	if (g_lock(inst->gw_lock, &lk) != RR_OK) {
		gw_err_set(err, RR_E_IO, inst->gw_lock, -1,
		    "cannot lock gateway dir: %s", strerror(errno));
		goto fail;
	}
	fd = open(inst->id_path, O_RDONLY);
	if (fd >= 0) {
		n = read(fd, existing, sizeof(existing) - 1);
		close(fd);
		if (n <= 0) {
			gw_err_set(err, RR_E_IO, inst->id_path, -1,
			    "cannot read instance id");
			g_unlock(lk);
			goto fail;
		}
		existing[n] = '\0';
		while (n > 0 && (existing[n - 1] == '\n' ||
		    existing[n - 1] == ' '))
			existing[--n] = '\0';
		if (!rgw_instance_id_valid(existing)) {
			gw_err_set(err, RGW_E_BAD_ID, inst->id_path, -1,
			    "persisted instance id is malformed");
			g_unlock(lk);
			goto fail;
		}
		if (want_id != NULL && strcmp(want_id, existing) != 0) {
			gw_err_set(err, RGW_E_INSTANCE, want_id, -1,
			    "store %s already has instance id %s",
			    root_dir, existing);
			g_unlock(lk);
			goto fail;
		}
		inst->instance_id = strdup(existing);
	} else {
		char generated[RR_INSTANCE_MAX];

		if (want_id != NULL) {
			if (snprintf(generated, sizeof(generated), "%s",
			    want_id) >= (int)sizeof(generated)) {
				gw_err_set(err, RGW_E_BAD_ID, want_id, -1,
				    "instance id too long");
				g_unlock(lk);
				goto fail;
			}
		} else if (new_instance_id(generated,
		    sizeof(generated)) != RR_OK) {
			gw_err_set(err, RR_E_IO, NULL, -1,
			    "cannot generate instance id");
			g_unlock(lk);
			goto fail;
		}
		if (write_atomic(inst->id_path, inst->gw_dir, generated,
		    strlen(generated)) != RR_OK) {
			gw_err_set(err, RR_E_IO, inst->id_path, -1,
			    "cannot persist instance id: %s",
			    strerror(errno));
			g_unlock(lk);
			goto fail;
		}
		inst->instance_id = strdup(generated);
	}
	if (inst->instance_id == NULL) {
		gw_err_set(err, RR_E_MEMORY, NULL, -1, "out of memory");
		g_unlock(lk);
		goto fail;
	}
	if (alias_load(inst, err) != RR_OK) {
		g_unlock(lk);
		goto fail;
	}
	g_unlock(lk);
	if (out_instance_id != NULL && id_sz > 0)
		snprintf(out_instance_id, id_sz, "%s", inst->instance_id);
	return inst;

fail:
	if (lk >= 0)
		g_unlock(lk);
	rgw_instance_close(inst);
	return NULL;
}

void
rgw_instance_close(struct rgw_instance *inst)
{
	size_t i;

	if (inst == NULL)
		return;
	if (inst->rcv != NULL)
		rr_receiver_close(inst->rcv);
	for (i = 0; i < inst->nalias; i++)
		free(inst->aliases[i].global);
	free(inst->aliases);
	free(inst->root);
	free(inst->gw_dir);
	free(inst->id_path);
	free(inst->alias_path);
	free(inst->gw_lock);
	free(inst->import_pin_dir);
	free(inst->instance_id);
	free(inst);
}

const char *
rgw_instance_id(const struct rgw_instance *inst)
{
	return inst != NULL ? inst->instance_id : NULL;
}

const char *
rgw_instance_root(const struct rgw_instance *inst)
{
	return inst != NULL ? inst->root : NULL;
}

struct rr_receiver *
rgw_instance_receiver(struct rgw_instance *inst)
{
	return inst != NULL ? inst->rcv : NULL;
}

int
rgw_instance_register_local(struct rgw_instance *inst, uint64_t local,
    char *out_id, size_t outsz, struct rr_error *err)
{
	int lk = -1;
	int rc = RR_OK;
	char global[RR_ID_MAX];
	struct rgw_alias *existing;

	gw_err_clear(err);
	if (inst == NULL || local == 0) {
		gw_err_set(err, RR_E_BAD_USAGE, NULL, -1, "bad register args");
		return RR_E_BAD_USAGE;
	}
	if (rgw_id_make(inst->instance_id, local, global,
	    sizeof(global)) != RR_OK) {
		gw_err_set(err, RGW_E_BAD_ID, NULL, -1,
		    "cannot compose global id");
		return RGW_E_BAD_ID;
	}
	if (g_lock(inst->gw_lock, &lk) != RR_OK) {
		gw_err_set(err, RR_E_IO, inst->gw_lock, -1,
		    "cannot lock gateway: %s", strerror(errno));
		return RR_E_IO;
	}
	existing = alias_find(inst, global);
	if (existing != NULL) {
		if (existing->local != local) {
			gw_err_set(err, RGW_E_BAD_ID, global, -1,
			    "alias collision for %s", global);
			rc = RGW_E_BAD_ID;
			goto out;
		}
	} else {
		struct rgw_alias *na;

		if (inst->nalias == inst->capalias) {
			size_t nc = inst->capalias ? inst->capalias * 2 : 8;
			struct rgw_alias *p = realloc(inst->aliases,
			    nc * sizeof(*p));
			if (p == NULL) {
				gw_err_set(err, RR_E_MEMORY, NULL, -1,
				    "out of memory");
				rc = RR_E_MEMORY;
				goto out;
			}
			inst->aliases = p;
			inst->capalias = nc;
		}
		na = &inst->aliases[inst->nalias++];
		na->global = strdup(global);
		na->local = local;
		if (na->global == NULL) {
			inst->nalias--;
			gw_err_set(err, RR_E_MEMORY, NULL, -1, "out of memory");
			rc = RR_E_MEMORY;
			goto out;
		}
		inst->sorted = 0;
		if (alias_persist_locked(inst, err) != RR_OK) {
			free(na->global);
			inst->nalias--;
			rc = err->code ? err->code : RR_E_IO;
			goto out;
		}
	}
	if (pin_release(inst, local, err) != RR_OK) {
		rc = err->code ? err->code : RR_E_IO;
		goto out;
	}
	if (out_id != NULL && outsz > 0)
		snprintf(out_id, outsz, "%s", global);
out:
	g_unlock(lk);
	return rc;
}

size_t
rgw_instance_alias_count(const struct rgw_instance *inst)
{
	return inst != NULL ? inst->nalias : 0;
}

int
rgw_instance_alias_list(struct rgw_instance *inst, const char ***out_ids,
    size_t *out_count, struct rr_error *err)
{
	const char **snapshot;
	size_t i;

	gw_err_clear(err);
	if (inst == NULL || out_ids == NULL || out_count == NULL) {
		gw_err_set(err, RR_E_BAD_USAGE, NULL, -1, "bad args");
		return RR_E_BAD_USAGE;
	}
	if (!inst->sorted) {
		qsort(inst->aliases, inst->nalias,
		    sizeof(inst->aliases[0]), alias_cmp);
		inst->sorted = 1;
	}
	snapshot = malloc((inst->nalias ? inst->nalias : 1) *
	    sizeof(char *));
	if (snapshot == NULL) {
		gw_err_set(err, RR_E_MEMORY, NULL, -1, "out of memory");
		return RR_E_MEMORY;
	}
	for (i = 0; i < inst->nalias; i++)
		snapshot[i] = inst->aliases[i].global;
	*out_ids = snapshot;
	*out_count = inst->nalias;
	return RR_OK;
}

void
rgw_instance_alias_list_free(const char **ids)
{
	free((void *)ids);
}

int
rgw_instance_resolve(struct rgw_instance *inst, const char *global_id,
    uint64_t *out_local, struct rr_error *err)
{
	struct rgw_alias *a;
	char inst_part[RR_INSTANCE_MAX];
	uint64_t local;

	gw_err_clear(err);
	if (inst == NULL || global_id == NULL || out_local == NULL) {
		gw_err_set(err, RR_E_BAD_USAGE, NULL, -1, "bad args");
		return RR_E_BAD_USAGE;
	}
	if (rgw_id_parse(global_id, inst_part, sizeof(inst_part),
	    &local) != RR_OK) {
		gw_err_set(err, RGW_E_BAD_ID, global_id, -1,
		    "malformed global release identifier");
		return RGW_E_BAD_ID;
	}
	a = alias_find(inst, global_id);
	if (a != NULL) {
		*out_local = a->local;
		return RR_OK;
	}
	/* A native identifier may predate the alias table: accept
	 * <own-instance>.<id> when the local release exists. */
	if (strcmp(inst_part, inst->instance_id) == 0) {
		struct rr_reader *probe =
		    rr_reader_open_id(inst->rcv, local, err);
		if (probe != NULL) {
			rr_reader_close(probe);
			*out_local = local;
			return RR_OK;
		}
		gw_err_clear(err);
	}
	gw_err_set(err, RGW_E_NO_SUCH_RELEASE, global_id, -1,
	    "release %s is not present in instance %s", global_id,
	    inst->instance_id);
	return RGW_E_NO_SUCH_RELEASE;
}

struct rr_reader *
rgw_instance_open_reader(struct rgw_instance *inst, const char *global_id,
    struct rr_error *err)
{
	uint64_t local;
	int rc;

	gw_err_clear(err);
	if (inst == NULL) {
		gw_err_set(err, RR_E_BAD_USAGE, NULL, -1, "null instance");
		return NULL;
	}
	rc = rgw_instance_resolve(inst, global_id, &local, err);
	if (rc != RR_OK)
		return NULL;
	return rr_reader_open_id(inst->rcv, local, err);
}

/* ------------------------------------------------------------------ */
/* Verified import: re-pack one accepted release and re-receive it.    */
/* ------------------------------------------------------------------ */

static int
feed_reader_data_to_archive(struct archive *a, struct rr_reader *r,
    const char *path, struct rr_error *err)
{
	FILE *in;
	char buf[65536];
	size_t n;

	in = rr_reader_open_file(r, path, err);
	if (in == NULL)
		return err->code ? err->code : RR_E_IO;
	while ((n = fread(buf, 1, sizeof(buf), in)) > 0) {
		const void *vb = buf;
		size_t off = 0;

		while (off < n) {
			la_ssize_t w = archive_write_data(a,
			    (const char *)vb + off, n - off);
			if (w < 0) {
				fclose(in);
				gw_err_set(err, RR_E_LIBARCHIVE, path, -1,
				    "zip data: %s",
				    archive_error_string(a) ?
				    archive_error_string(a) : "error");
				return RR_E_LIBARCHIVE;
			}
			off += (size_t)w;
		}
	}
	if (ferror(in)) {
		fclose(in);
		gw_err_set(err, RR_E_IO, path, -1, "read failed");
		return RR_E_IO;
	}
	fclose(in);
	return RR_OK;
}

int
rgw_instance_import(struct rgw_instance *dst, struct rgw_instance *src,
    const char *global_id, uint64_t *out_local, struct rr_error *err)
{
	struct rr_reader *src_reader = NULL, *probe = NULL;
	struct rr_session *sess = NULL;
	char inst_part[RR_INSTANCE_MAX];
	uint64_t src_local, new_local = 0;
	char *tmp_dir = NULL, *zip_path = NULL;
	int lk = -1, rc;
	size_t i;

	gw_err_clear(err);
	if (dst == NULL || src == NULL || global_id == NULL) {
		gw_err_set(err, RR_E_BAD_USAGE, NULL, -1, "bad import args");
		return RR_E_BAD_USAGE;
	}
	if (rgw_id_parse(global_id, inst_part, sizeof(inst_part),
	    &src_local) != RR_OK) {
		gw_err_set(err, RGW_E_BAD_ID, global_id, -1,
		    "malformed global release identifier");
		return RGW_E_BAD_ID;
	}
	if (out_local != NULL)
		*out_local = 0;

	/* Already present on the destination: idempotent no-op. */
	{
		uint64_t have;
		int rrc = rgw_instance_resolve(dst, global_id, &have, err);
		if (rrc == RR_OK) {
			if (out_local != NULL)
				*out_local = have;
			gw_err_clear(err);
			return RR_OK;
		}
		gw_err_clear(err);
	}

	/* Serialize imports/alias updates on the destination store. */
	if (g_lock(dst->gw_lock, &lk) != RR_OK) {
		gw_err_set(err, RR_E_IO, dst->gw_lock, -1,
		    "cannot lock destination gateway: %s", strerror(errno));
		return RR_E_IO;
	}
	/* Re-check under the lock (concurrent importer may have won). */
	{
		uint64_t have;
		if (rgw_instance_resolve(dst, global_id, &have, NULL) ==
		    RR_OK) {
			if (out_local != NULL)
				*out_local = have;
			g_unlock(lk);
			return RR_OK;
		}
	}

	src_reader = rgw_instance_open_reader(src, global_id, err);
	if (src_reader == NULL) {
		rc = err->code ? err->code : RGW_E_NO_SUCH_RELEASE;
		goto out;
	}

	tmp_dir = g_join(dst->gw_dir, "import-tmp");
	if (tmp_dir == NULL || g_mkdir_p(tmp_dir, 0700) != RR_OK) {
		gw_err_set(err, RR_E_IO, tmp_dir ? tmp_dir : NULL, -1,
		    "cannot create import temp dir");
		rc = RR_E_IO;
		goto out;
	}
	{
		char zt[4096];
		snprintf(zt, sizeof(zt), "%s/imp-%ld-%d.zip", tmp_dir,
		    (long)getpid(), rand());
		zip_path = strdup(zt);
		if (zip_path == NULL) {
			gw_err_set(err, RR_E_MEMORY, NULL, -1, "out of memory");
			rc = RR_E_MEMORY;
			goto out;
		}
	}

	/* Re-pack the verified source tree as a fresh ZIP. */
	{
		struct archive *a;
		struct archive_entry *entry;
		size_t nfiles = rr_reader_file_count(src_reader);

		a = archive_write_new();
		if (a == NULL) {
			gw_err_set(err, RR_E_MEMORY, NULL, -1,
			    "archive_write_new");
			rc = RR_E_MEMORY;
			goto out;
		}
		if (archive_write_set_format_zip(a) != ARCHIVE_OK) {
			gw_err_set(err, RR_E_LIBARCHIVE, NULL, -1,
			    "zip format: %s", archive_error_string(a));
			archive_write_free(a);
			rc = RR_E_LIBARCHIVE;
			goto out;
		}
		{
			int zfd = open(zip_path, O_WRONLY | O_CREAT |
			    O_EXCL, 0600);
			if (zfd < 0) {
				gw_err_set(err, RR_E_IO, zip_path, -1,
				    "cannot create import zip: %s",
				    strerror(errno));
				archive_write_free(a);
				rc = RR_E_IO;
				goto out;
			}
			if (archive_write_open_fd(a, zfd) != ARCHIVE_OK) {
				gw_err_set(err, RR_E_LIBARCHIVE, NULL, -1,
				    "zip open: %s", archive_error_string(a));
				close(zfd);
				archive_write_free(a);
				rc = RR_E_LIBARCHIVE;
				goto out;
			}
			for (i = 0; i < nfiles; i++) {
				const char *path =
				    rr_reader_file_path(src_reader, i);
				uint64_t size =
				    rr_reader_file_size(src_reader, i);

				entry = archive_entry_new();
				if (entry == NULL) {
					archive_write_free(a);
					close(zfd);
					gw_err_set(err, RR_E_MEMORY, NULL, -1,
					    "entry alloc");
					rc = RR_E_MEMORY;
					goto out;
				}
				archive_entry_set_pathname(entry, path);
				archive_entry_set_size(entry,
				    (la_int64_t)size);
				archive_entry_set_filetype(entry, AE_IFREG);
				archive_entry_set_perm(entry, 0600);
				if (archive_write_header(a, entry) !=
				    ARCHIVE_OK) {
					archive_entry_free(entry);
					archive_write_free(a);
					close(zfd);
					gw_err_set(err, RR_E_LIBARCHIVE, path,
					    -1, "zip header: %s",
					    archive_error_string(a));
					rc = RR_E_LIBARCHIVE;
					goto out;
				}
				archive_entry_free(entry);
				rc = feed_reader_data_to_archive(a,
				    src_reader, path, err);
				if (rc != RR_OK) {
					archive_write_free(a);
					close(zfd);
					goto out;
				}
			}
			if (archive_write_close(a) != ARCHIVE_OK) {
				archive_write_free(a);
				close(zfd);
				gw_err_set(err, RR_E_LIBARCHIVE, NULL, -1,
				    "zip close: %s", archive_error_string(a));
				rc = RR_E_LIBARCHIVE;
				goto out;
			}
			archive_write_free(a);
			close(zfd);
		}
	}

	/* Re-receive through the ordinary, fully verifying pipeline. */
	sess = rr_session_begin(dst->rcv,
	    rr_reader_manifest(src_reader), err);
	if (sess == NULL) {
		rc = err->code ? err->code : RR_E_IO;
		goto out;
	}
	{
		FILE *zf = fopen(zip_path, "rb");
		char buf[65536];
		size_t n;

		if (zf == NULL) {
			gw_err_set(err, RR_E_IO, zip_path, -1,
			    "reopen import zip: %s", strerror(errno));
			rc = RR_E_IO;
			goto out;
		}
		while ((n = fread(buf, 1, sizeof(buf), zf)) > 0) {
			if (rr_session_append(sess, buf, n, err) != RR_OK) {
				fclose(zf);
				rc = err->code ? err->code : RR_E_IO;
				goto out;
			}
		}
		fclose(zf);
	}
	if (rr_session_finish(sess, err) != RR_OK ||
	    rr_session_finalize(sess, &new_local, err) != RR_OK) {
		rc = err->code ? err->code : RR_E_IO;
		sess = NULL;	/* finalize/abort consumed it */
		goto out;
	}
	sess = NULL;

	/* The target now holds a verified copy: register the original
	 * global identifier as an alias and pin it against GC. */
	{
		struct rgw_alias *na;

		if (dst->nalias == dst->capalias) {
			size_t nc = dst->capalias ? dst->capalias * 2 : 8;
			struct rgw_alias *p = realloc(dst->aliases,
			    nc * sizeof(*p));
			if (p == NULL) {
				gw_err_set(err, RR_E_MEMORY, NULL, -1,
				    "out of memory");
				rc = RR_E_MEMORY;
				goto out;
			}
			dst->aliases = p;
			dst->capalias = nc;
		}
		na = &dst->aliases[dst->nalias++];
		na->global = strdup(global_id);
		na->local = new_local;
		if (na->global == NULL) {
			dst->nalias--;
			gw_err_set(err, RR_E_MEMORY, NULL, -1, "out of memory");
			rc = RR_E_MEMORY;
			goto out;
		}
		dst->sorted = 0;
		if (alias_persist_locked(dst, err) != RR_OK) {
			free(na->global);
			dst->nalias--;
			rc = err->code ? err->code : RR_E_IO;
			goto out;
		}
		if (pin_release(dst, new_local, err) != RR_OK) {
			rc = err->code ? err->code : RR_E_IO;
			goto out;
		}
	}

	/* Confirm the imported content matches the source manifest. */
	probe = rr_reader_open_id(dst->rcv, new_local, err);
	if (probe == NULL) {
		rc = err->code ? err->code : RR_E_IO;
		goto out;
	}
	if (rr_reader_file_count(probe) !=
	    rr_reader_file_count(src_reader)) {
		gw_err_set(err, RR_E_MANIFEST, global_id, -1,
		    "imported release file count mismatch");
		rc = RR_E_MANIFEST;
		goto out;
	}
	for (i = 0; i < rr_reader_file_count(probe); i++) {
		const struct rr_manifest *m1 = rr_reader_manifest(probe);
		const struct rr_manifest *m2 =
		    rr_reader_manifest(src_reader);
		const char *path = rr_reader_file_path(probe, i);
		const struct rr_manifest_entry *e1 =
		    rr_manifest_find(m1, path);
		const struct rr_manifest_entry *e2 =
		    rr_manifest_find(m2, path);

		if (e1 == NULL || e2 == NULL || e1->size != e2->size ||
		    memcmp(e1->digest, e2->digest, RR_DIGEST_SIZE) != 0) {
			gw_err_set(err, RR_E_MANIFEST, path, -1,
			    "imported content diverges from source "
			    "manifest for %s", global_id);
			rc = RR_E_MANIFEST;
			goto out;
		}
	}
	if (out_local != NULL)
		*out_local = new_local;
	rc = RR_OK;

out:
	if (probe != NULL)
		rr_reader_close(probe);
	if (src_reader != NULL)
		rr_reader_close(src_reader);
	if (sess != NULL)
		rr_session_abort(sess);
	if (zip_path != NULL) {
		unlink(zip_path);
		free(zip_path);
	}
	if (tmp_dir != NULL) {
		rmdir(tmp_dir);	/* succeeds once empty */
		free(tmp_dir);
	}
	if (lk >= 0)
		g_unlock(lk);
	return rc;
}

/* ------------------------------------------------------------------ */
/* Fleet routing and online cutover.                                   */
/* ------------------------------------------------------------------ */

struct rgw_route {
	char *address;		/* client entry address, owned          */
	char *instance_id;	/* target instance id, owned            */
};

/* ------------------------------------------------------------------ */
/* Fleet routing and online cutover.                                   */
/*                                                                     */
/* Coordination is file-based so it works across separate processes    */
/* (the real deployment runs one process per entry address) as well as  */
/* threads in one process:                                             */
/*                                                                     */
/*   <fleet>/lock          flock guarding routes.tsv and state.tsv     */
/*   <fleet>/routes.tsv    address<TAB>instance-id (atomic replace)    */
/*   <fleet>/state.tsv     cutover phase (idle/cutting) plus src/dst   */
/*   <fleet>/uploads/      one token per in-flight reception           */
/*                                                                     */
/* A reception creates its token while the fleet lock is held and only */
/* when no cutover is active; cutover flips the phase first, waits for */
/* the source's tokens to drain, imports everything, then atomically   */
/* flips the routes back to idle.  New receptions started while a      */
/* cutover runs block briefly and afterwards land on the target, so a  */
/* client never receives a routing failure.                            */
/* ------------------------------------------------------------------ */

#include <time.h>

#define RGW_PHASE_IDLE "idle"
#define RGW_PHASE_CUTTING "cutting"

struct rgw_fleet {
	char *dir;
	char *lock_path;
	char *routes_path;
	char *instances_path;
	char *state_path;
	char *uploads_dir;
	pthread_mutex_t mu;	/* guards the in-memory arrays only */
	struct rgw_instance **insts;
	int *inst_owned;	/* 1 for registry-opened (fleet frees) */
	size_t ninst, capinst;
	struct rgw_route *routes;
	size_t nroute, caproute;
};

/* One persisted instance-id -> store-root binding, so a fresh process
 * (for example the read CLI) can reopen the stores itself. */
struct rgw_root_binding {
	char *instance_id;
	char *root;
};

struct rgw_upload {
	struct rgw_fleet *fleet;
	struct rgw_instance *inst;
	struct rr_session *sess;
	char *token;		/* upload token path, owned */
	char global_id[RR_ID_MAX];
};

static struct rgw_instance *
fleet_find_locked(struct rgw_fleet *fleet, const char *instance_id)
{
	size_t i;

	for (i = 0; i < fleet->ninst; i++)
		if (strcmp(rgw_instance_id(fleet->insts[i]),
		    instance_id) == 0)
			return fleet->insts[i];
	return NULL;
}

struct rgw_instance *
rgw_fleet_find(struct rgw_fleet *fleet, const char *instance_id)
{
	struct rgw_instance *found;

	if (fleet == NULL || instance_id == NULL)
		return NULL;
	pthread_mutex_lock(&fleet->mu);
	found = fleet_find_locked(fleet, instance_id);
	pthread_mutex_unlock(&fleet->mu);
	return found;
}

/*
 * Reopen every store referenced by the durable instances.tsv registry
 * that this process does not already have attached.  Called under the
 * fleet lock so independent CLI processes resolve the same instance ids
 * to their data directories.
 */
static int
instances_reopen_locked(struct rgw_fleet *fleet, struct rr_error *err)
{
	FILE *f = fopen(fleet->instances_path, "rb");
	char line[4096];

	if (f == NULL) {
		if (errno == ENOENT)
			return RR_OK;
		gw_err_set(err, RR_E_IO, fleet->instances_path, -1,
		    "cannot open instance registry: %s", strerror(errno));
		return RR_E_IO;
	}
	while (fgets(line, sizeof(line), f) != NULL) {
		char *tab, *nl;
		char iid[RR_INSTANCE_MAX];
		char root[3900];

		if (line[0] == '#' || line[0] == '\n')
			continue;
		tab = strchr(line, '\t');
		if (tab == NULL)
			continue;
		*tab = '\0';
		nl = strchr(tab + 1, '\n');
		if (nl != NULL)
			*nl = '\0';
		strncpy(iid, line, sizeof(iid) - 1);
		iid[sizeof(iid) - 1] = '\0';
		strncpy(root, tab + 1, sizeof(root) - 1);
		root[sizeof(root) - 1] = '\0';
		pthread_mutex_lock(&fleet->mu);
		if (fleet_find_locked(fleet, iid) != NULL) {
			/* Already attached in this process (e.g. the
			 * cutover CLI attached it explicitly): reuse it
			 * instead of opening a second handle. */
			pthread_mutex_unlock(&fleet->mu);
			continue;
		}
		pthread_mutex_unlock(&fleet->mu);
		{
			struct rgw_instance *inst = rgw_instance_open(root,
			    iid, NULL, 0, err);
			if (inst == NULL) {
				fclose(f);
				return err->code ? err->code : RR_E_IO;
			}
			pthread_mutex_lock(&fleet->mu);
			/* Another thread may have attached meanwhile. */
			if (fleet_find_locked(fleet, iid) == NULL) {
				int *po;

				if (fleet->ninst == fleet->capinst) {
					size_t nc = fleet->capinst ?
					    fleet->capinst * 2 : 8;
					struct rgw_instance **p =
					    realloc(fleet->insts,
					    nc * sizeof(*p));
					po = realloc(fleet->inst_owned,
					    nc * sizeof(int));
					if (p == NULL || po == NULL) {
						pthread_mutex_unlock(
						    &fleet->mu);
						free(po);
						rgw_instance_close(inst);
						fclose(f);
						gw_err_set(err, RR_E_MEMORY,
						    NULL, -1,
						    "out of memory");
						return RR_E_MEMORY;
					}
					fleet->insts = p;
					fleet->inst_owned = po;
					fleet->capinst = nc;
				}
				fleet->insts[fleet->ninst] = inst;
				fleet->inst_owned[fleet->ninst] = 1;
				fleet->ninst++;
			} else {
				rgw_instance_close(inst);
			}
			pthread_mutex_unlock(&fleet->mu);
		}
	}
	fclose(f);
	return RR_OK;
}

/* Upsert one instance-id -> root binding (caller holds the fleet lock). */
static int
instances_register_locked(struct rgw_fleet *fleet, const char *instance_id,
    const char *root, struct rr_error *err)
{
	FILE *f;
	char *tmp;
	int found = 0;
	char line[4096];

	tmp = g_join(fleet->dir, "instances.tsv.tmp");
	if (tmp == NULL) {
		gw_err_set(err, RR_E_MEMORY, NULL, -1, "out of memory");
		return RR_E_MEMORY;
	}
	f = fopen(tmp, "wb");
	if (f == NULL) {
		int eno = errno;
		free(tmp);
		gw_err_set(err, RR_E_IO, NULL, -1,
		    "cannot write instance registry: %s", strerror(eno));
		return RR_E_IO;
	}
	{
		FILE *old = fopen(fleet->instances_path, "rb");
		if (old != NULL) {
			while (fgets(line, sizeof(line), old) != NULL) {
				char *t = strchr(line, '\t');
				if (t != NULL &&
				    strncmp(line, instance_id,
				    (size_t)(t - line)) == 0 &&
				    (size_t)(t - line) ==
				    strlen(instance_id)) {
					fprintf(f, "%s\t%s\n", instance_id,
					    root);
					found = 1;
				} else {
					fputs(line, f);
				}
			}
			fclose(old);
		}
	}
	if (!found)
		fprintf(f, "%s\t%s\n", instance_id, root);
	if (fflush(f) != 0 || fsync(fileno(f)) != 0) {
		fclose(f);
		unlink(tmp);
		free(tmp);
		gw_err_set(err, RR_E_IO, fleet->instances_path, -1,
		    "fsync instance registry failed: %s", strerror(errno));
		return RR_E_IO;
	}
	fclose(f);
	if (rename(tmp, fleet->instances_path) != 0) {
		unlink(tmp);
		free(tmp);
		gw_err_set(err, RR_E_IO, fleet->instances_path, -1,
		    "install instance registry failed: %s", strerror(errno));
		return RR_E_IO;
	}
	free(tmp);
	{
		int dfd = open(fleet->dir, O_RDONLY);
		if (dfd >= 0) {
			fsync(dfd);
			close(dfd);
		}
	}
	return RR_OK;
}

static int
fleet_lock(struct rgw_fleet *fleet, int *out_fd)
{
	int fd = open(fleet->lock_path, O_RDWR | O_CREAT, 0600);

	if (fd < 0)
		return RR_E_IO;
	if (flock(fd, LOCK_EX) != 0) {
		close(fd);
		return RR_E_IO;
	}
	*out_fd = fd;
	return RR_OK;
}

static void
fleet_unlock(int fd)
{
	if (fd >= 0) {
		flock(fd, LOCK_UN);
		close(fd);
	}
}

static int
routes_persist(struct rgw_fleet *fleet, struct rr_error *err)
{
	FILE *f;
	char *tmp;
	size_t i;

	tmp = g_join(fleet->dir, "routes.tsv.tmp");
	if (tmp == NULL) {
		gw_err_set(err, RR_E_MEMORY, NULL, -1, "out of memory");
		return RR_E_MEMORY;
	}
	f = fopen(tmp, "wb");
	if (f == NULL) {
		gw_err_set(err, RR_E_IO, tmp, -1,
		    "cannot write routes: %s", strerror(errno));
		free(tmp);
		return RR_E_IO;
	}
	for (i = 0; i < fleet->nroute; i++)
		fprintf(f, "%s\t%s\n", fleet->routes[i].address,
		    fleet->routes[i].instance_id);
	if (fflush(f) != 0 || fsync(fileno(f)) != 0) {
		fclose(f);
		unlink(tmp);
		free(tmp);
		gw_err_set(err, RR_E_IO, fleet->routes_path, -1,
		    "fsync routes failed: %s", strerror(errno));
		return RR_E_IO;
	}
	fclose(f);
	if (rename(tmp, fleet->routes_path) != 0) {
		unlink(tmp);
		free(tmp);
		gw_err_set(err, RR_E_IO, fleet->routes_path, -1,
		    "install routes failed: %s", strerror(errno));
		return RR_E_IO;
	}
	free(tmp);
	{
		int dfd = open(fleet->dir, O_RDONLY);
		if (dfd >= 0) {
			fsync(dfd);
			close(dfd);
		}
	}
	return RR_OK;
}

/* Read the routing table from disk into fresh in-memory state (the
 * caller holds the fleet lock or is serializing some other way). */
static int
routes_load(struct rgw_fleet *fleet, struct rr_error *err)
{
	FILE *f = fopen(fleet->routes_path, "rb");
	char line[1024];

	if (f == NULL) {
		if (errno == ENOENT)
			return RR_OK;
		gw_err_set(err, RR_E_IO, fleet->routes_path, -1,
		    "cannot open routes: %s", strerror(errno));
		return RR_E_IO;
	}
	while (fgets(line, sizeof(line), f) != NULL) {
		char *tab, *nl;
		size_t i;
		struct rgw_route *r;

		if (line[0] == '#' || line[0] == '\n')
			continue;
		tab = strchr(line, '\t');
		if (tab == NULL)
			continue;
		*tab = '\0';
		nl = strchr(tab + 1, '\n');
		if (nl != NULL)
			*nl = '\0';
		for (i = 0; i < fleet->nroute; i++)
			if (strcmp(fleet->routes[i].address, line) == 0) {
				char *copy = strdup(tab + 1);
				if (copy == NULL) {
					fclose(f);
					gw_err_set(err, RR_E_MEMORY, NULL,
					    -1, "out of memory");
					return RR_E_MEMORY;
				}
				free(fleet->routes[i].instance_id);
				fleet->routes[i].instance_id = copy;
				break;
			}
		if (i != fleet->nroute)
			continue;
		if (fleet->nroute == fleet->caproute) {
			size_t nc = fleet->caproute ? fleet->caproute * 2 : 8;
			struct rgw_route *p = realloc(fleet->routes,
			    nc * sizeof(*p));
			if (p == NULL) {
				fclose(f);
				gw_err_set(err, RR_E_MEMORY, NULL, -1,
				    "out of memory");
				return RR_E_MEMORY;
			}
			fleet->routes = p;
			fleet->caproute = nc;
		}
		r = &fleet->routes[fleet->nroute++];
		r->address = strdup(line);
		r->instance_id = strdup(tab + 1);
		if (r->address == NULL || r->instance_id == NULL) {
			fclose(f);
			gw_err_set(err, RR_E_MEMORY, NULL, -1,
			    "out of memory");
			return RR_E_MEMORY;
		}
	}
	fclose(f);
	return RR_OK;
}

/* Read cutover phase; src/dst are NUL-filled empty strings when idle.
 * Caller holds the fleet lock. */
static int
state_read(struct rgw_fleet *fleet, char *phase, size_t phasesz,
    char *src, size_t srcsz, char *dst, size_t dstsz)
{
	FILE *f;
	char line[256];

	phase[0] = '\0';
	src[0] = '\0';
	dst[0] = '\0';
	f = fopen(fleet->state_path, "rb");
	if (f == NULL) {
		if (errno == ENOENT) {
			snprintf(phase, phasesz, "%s", RGW_PHASE_IDLE);
			return RR_OK;
		}
		return RR_E_IO;
	}
	if (fgets(line, sizeof(line), f) != NULL) {
		line[strcspn(line, "\r\n")] = '\0';
		strncpy(phase, line, phasesz - 1);
		phase[phasesz - 1] = '\0';
	}
	if (fgets(line, sizeof(line), f) != NULL) {
		line[strcspn(line, "\r\n")] = '\0';
		strncpy(src, line, srcsz - 1);
		src[srcsz - 1] = '\0';
	}
	if (fgets(line, sizeof(line), f) != NULL) {
		line[strcspn(line, "\r\n")] = '\0';
		strncpy(dst, line, dstsz - 1);
		dst[dstsz - 1] = '\0';
	}
	fclose(f);
	if (phase[0] == '\0')
		snprintf(phase, phasesz, "%s", RGW_PHASE_IDLE);
	return RR_OK;
}

static int
state_write(struct rgw_fleet *fleet, const char *phase, const char *src,
    const char *dst, struct rr_error *err)
{
	char *buf = NULL;
	int n;

	n = asprintf(&buf, "%s\n%s\n%s\n", phase, src ? src : "",
	    dst ? dst : "");
	if (n < 0) {
		gw_err_set(err, RR_E_MEMORY, NULL, -1, "out of memory");
		return RR_E_MEMORY;
	}
	if (write_atomic(fleet->state_path, fleet->dir, buf,
	    (size_t)n) != RR_OK) {
		gw_err_set(err, RR_E_IO, fleet->state_path, -1,
		    "cannot write cutover state: %s", strerror(errno));
		free(buf);
		return RR_E_IO;
	}
	free(buf);
	return RR_OK;
}

/* Count upload tokens naming instance_id; tokens whose owning process is
 * gone are reaped.  Caller holds the fleet lock. */
static size_t
uploads_count_locked(struct rgw_fleet *fleet, const char *instance_id)
{
	DIR *d = opendir(fleet->uploads_dir);
	struct dirent *de;
	size_t count = 0;

	if (d == NULL)
		return 0;
	while ((de = readdir(d)) != NULL) {
		char *path, *pidpart, *endp;
		pid_t pid;
		FILE *tf;
		char content[RR_INSTANCE_MAX];

		if (strncmp(de->d_name, "up-", 3) != 0)
			continue;
		pidpart = de->d_name + 3;
		pid = (pid_t)strtol(pidpart, &endp, 10);
		path = g_join(fleet->uploads_dir, de->d_name);
		if (path == NULL)
			continue;
		/* Reap tokens of crashed upload processes. */
		if (pid > 0 && *endp == '-' && kill(pid, 0) != 0 &&
		    errno == ESRCH) {
			unlink(path);
			free(path);
			continue;
		}
		tf = fopen(path, "rb");
		if (tf == NULL) {
			free(path);
			continue;
		}
		content[0] = '\0';
		if (fgets(content, sizeof(content), tf) != NULL)
			content[strcspn(content, "\r\n")] = '\0';
		fclose(tf);
		if (strcmp(content, instance_id) == 0)
			count++;
		free(path);
	}
	closedir(d);
	return count;
}

struct rgw_fleet *
rgw_fleet_open(const char *fleet_dir, struct rr_error *err)
{
	struct rgw_fleet *fleet;
	int lfd;

	gw_err_clear(err);
	if (fleet_dir == NULL || fleet_dir[0] == '\0') {
		gw_err_set(err, RR_E_BAD_USAGE, NULL, -1,
		    "rgw_fleet_open: fleet_dir required");
		return NULL;
	}
	fleet = calloc(1, sizeof(*fleet));
	if (fleet == NULL) {
		gw_err_set(err, RR_E_MEMORY, NULL, -1, "out of memory");
		return NULL;
	}
	pthread_mutex_init(&fleet->mu, NULL);
	fleet->dir = strdup(fleet_dir);
	if (fleet->dir == NULL ||
	    g_mkdir_p(fleet_dir, 0700) != RR_OK) {
		gw_err_set(err, RR_E_IO, fleet_dir, -1,
		    "cannot create fleet dir: %s", strerror(errno));
		rgw_fleet_close(fleet);
		return NULL;
	}
	fleet->lock_path = g_join(fleet->dir, "lock");
	fleet->routes_path = g_join(fleet->dir, "routes.tsv");
	fleet->instances_path = g_join(fleet->dir, "instances.tsv");
	fleet->state_path = g_join(fleet->dir, "state.tsv");
	fleet->uploads_dir = g_join(fleet->dir, "uploads");
	if (fleet->lock_path == NULL || fleet->routes_path == NULL ||
	    fleet->instances_path == NULL || fleet->state_path == NULL ||
	    fleet->uploads_dir == NULL) {
		gw_err_set(err, RR_E_MEMORY, NULL, -1, "out of memory");
		rgw_fleet_close(fleet);
		return NULL;
	}
	if (mkdir(fleet->uploads_dir, 0700) != 0 && errno != EEXIST) {
		gw_err_set(err, RR_E_IO, fleet->uploads_dir, -1,
		    "cannot create uploads dir: %s", strerror(errno));
		rgw_fleet_close(fleet);
		return NULL;
	}
	if (fleet_lock(fleet, &lfd) != RR_OK) {
		gw_err_set(err, RR_E_IO, fleet->lock_path, -1,
		    "cannot lock fleet: %s", strerror(errno));
		rgw_fleet_close(fleet);
		return NULL;
	}
	if (routes_load(fleet, err) != RR_OK ||
	    instances_reopen_locked(fleet, err) != RR_OK) {
		fleet_unlock(lfd);
		rgw_fleet_close(fleet);
		return NULL;
	}
	fleet_unlock(lfd);
	return fleet;
}

void
rgw_fleet_close(struct rgw_fleet *fleet)
{
	size_t i;

	if (fleet == NULL)
		return;
	for (i = 0; i < fleet->nroute; i++) {
		free(fleet->routes[i].address);
		free(fleet->routes[i].instance_id);
	}
	free(fleet->routes);
	/* Only registry-opened instances are owned by the fleet;
	 * caller-attached handles stay the caller's responsibility. */
	for (i = 0; i < fleet->ninst; i++)
		if (fleet->inst_owned[i])
			rgw_instance_close(fleet->insts[i]);
	free(fleet->insts);
	free(fleet->inst_owned);
	free(fleet->dir);
	free(fleet->lock_path);
	free(fleet->routes_path);
	free(fleet->instances_path);
	free(fleet->state_path);
	free(fleet->uploads_dir);
	pthread_mutex_destroy(&fleet->mu);
	free(fleet);
}

int
rgw_fleet_attach(struct rgw_fleet *fleet, const char *address,
    struct rgw_instance *inst, struct rr_error *err)
{
	size_t i, slot;
	int lfd;

	gw_err_clear(err);
	if (fleet == NULL || address == NULL || *address == '\0' ||
	    inst == NULL) {
		gw_err_set(err, RR_E_BAD_USAGE, NULL, -1, "bad attach args");
		return RR_E_BAD_USAGE;
	}
	if (fleet_lock(fleet, &lfd) != RR_OK) {
		gw_err_set(err, RR_E_IO, fleet->lock_path, -1,
		    "cannot lock fleet: %s", strerror(errno));
		return RR_E_IO;
	}
	if (routes_load(fleet, err) != RR_OK) {
		fleet_unlock(lfd);
		return err->code ? err->code : RR_E_IO;
	}

	pthread_mutex_lock(&fleet->mu);
	slot = fleet->ninst;
	for (i = 0; i < fleet->ninst; i++)
		if (fleet->insts[i] == inst) {
			slot = i;
			break;
		}
	if (slot == fleet->ninst) {
		int *po;

		if (fleet->ninst == fleet->capinst) {
			size_t nc = fleet->capinst ? fleet->capinst * 2 : 8;
			struct rgw_instance **p = realloc(fleet->insts,
			    nc * sizeof(*p));
			po = realloc(fleet->inst_owned, nc * sizeof(int));
			if (p == NULL || po == NULL) {
				free(po);
				pthread_mutex_unlock(&fleet->mu);
				fleet_unlock(lfd);
				gw_err_set(err, RR_E_MEMORY, NULL, -1,
				    "out of memory");
				return RR_E_MEMORY;
			}
			fleet->insts = p;
			fleet->inst_owned = po;
			fleet->capinst = nc;
		}
		fleet->insts[fleet->ninst] = inst;
		fleet->inst_owned[fleet->ninst] = 0;
		fleet->ninst++;
	}

	/* Upsert the route in memory. */
	for (i = 0; i < fleet->nroute; i++)
		if (strcmp(fleet->routes[i].address, address) == 0) {
			char *copy = strdup(rgw_instance_id(inst));
			if (copy == NULL) {
				pthread_mutex_unlock(&fleet->mu);
				fleet_unlock(lfd);
				gw_err_set(err, RR_E_MEMORY, NULL, -1,
				    "out of memory");
				return RR_E_MEMORY;
			}
			free(fleet->routes[i].instance_id);
			fleet->routes[i].instance_id = copy;
			break;
		}
	if (i == fleet->nroute) {
		struct rgw_route *r;

		if (fleet->nroute == fleet->caproute) {
			size_t nc = fleet->caproute ? fleet->caproute * 2 : 8;
			struct rgw_route *p = realloc(fleet->routes,
			    nc * sizeof(*p));
			if (p == NULL) {
				pthread_mutex_unlock(&fleet->mu);
				fleet_unlock(lfd);
				gw_err_set(err, RR_E_MEMORY, NULL, -1,
				    "out of memory");
				return RR_E_MEMORY;
			}
			fleet->routes = p;
			fleet->caproute = nc;
		}
		r = &fleet->routes[fleet->nroute++];
		r->address = strdup(address);
		r->instance_id = strdup(rgw_instance_id(inst));
		if (r->address == NULL || r->instance_id == NULL) {
			pthread_mutex_unlock(&fleet->mu);
			fleet_unlock(lfd);
			gw_err_set(err, RR_E_MEMORY, NULL, -1,
			    "out of memory");
			return RR_E_MEMORY;
		}
	}
	pthread_mutex_unlock(&fleet->mu);

	{
		int rc = routes_persist(fleet, err);
		if (rc == RR_OK)
			rc = instances_register_locked(fleet,
			    rgw_instance_id(inst), rgw_instance_root(inst),
			    err);
		fleet_unlock(lfd);
		if (rc != RR_OK)
			return rc;
	}
	return RR_OK;
}

/* Insert an instance into the in-memory array if absent; records whether
 * the fleet owns (and must close) the handle.  Caller holds mu. */
static int
fleet_track_instance_locked(struct rgw_fleet *fleet,
    struct rgw_instance *inst, int owned)
{
	size_t slot = fleet->ninst, i;
	int *po;

	for (i = 0; i < fleet->ninst; i++)
		if (fleet->insts[i] == inst ||
		    strcmp(rgw_instance_id(fleet->insts[i]),
		    rgw_instance_id(inst)) == 0)
			return RR_OK;
	if (fleet->ninst == fleet->capinst) {
		size_t nc = fleet->capinst ? fleet->capinst * 2 : 8;
		struct rgw_instance **p = realloc(fleet->insts,
		    nc * sizeof(*p));
		po = realloc(fleet->inst_owned, nc * sizeof(int));
		if (p == NULL || po == NULL) {
			free(po);
			return RR_E_MEMORY;
		}
		fleet->insts = p;
		fleet->inst_owned = po;
		fleet->capinst = nc;
	}
	(void)slot;
	fleet->insts[fleet->ninst] = inst;
	fleet->inst_owned[fleet->ninst] = owned;
	fleet->ninst++;
	return RR_OK;
}

int
rgw_fleet_register_instance(struct rgw_fleet *fleet,
    struct rgw_instance *inst, struct rr_error *err)
{
	int lfd, rc;

	gw_err_clear(err);
	if (fleet == NULL || inst == NULL) {
		gw_err_set(err, RR_E_BAD_USAGE, NULL, -1,
		    "bad register args");
		return RR_E_BAD_USAGE;
	}
	if (fleet_lock(fleet, &lfd) != RR_OK) {
		gw_err_set(err, RR_E_IO, fleet->lock_path, -1,
		    "cannot lock fleet: %s", strerror(errno));
		return RR_E_IO;
	}
	rc = instances_register_locked(fleet, rgw_instance_id(inst),
	    rgw_instance_root(inst), err);
	if (rc == RR_OK) {
		pthread_mutex_lock(&fleet->mu);
		rc = fleet_track_instance_locked(fleet, inst, 0);
		pthread_mutex_unlock(&fleet->mu);
	}
	fleet_unlock(lfd);
	if (rc != RR_OK && err->code == RR_OK)
		gw_err_set(err, rc, NULL, -1, "cannot register instance");
	return rc;
}

int
rgw_fleet_reload(struct rgw_fleet *fleet, struct rr_error *err)
{
	int lfd, rc;

	gw_err_clear(err);
	if (fleet == NULL) {
		gw_err_set(err, RR_E_BAD_USAGE, NULL, -1, "null fleet");
		return RR_E_BAD_USAGE;
	}
	if (fleet_lock(fleet, &lfd) != RR_OK) {
		gw_err_set(err, RR_E_IO, fleet->lock_path, -1,
		    "cannot lock fleet: %s", strerror(errno));
		return RR_E_IO;
	}
	pthread_mutex_lock(&fleet->mu);
	rc = routes_load(fleet, err);
	pthread_mutex_unlock(&fleet->mu);
	fleet_unlock(lfd);
	return rc;
}

static struct rgw_instance *
fleet_route_locked(struct rgw_fleet *fleet, const char *address)
{
	size_t i;

	for (i = 0; i < fleet->nroute; i++)
		if (strcmp(fleet->routes[i].address, address) == 0)
			return fleet_find_locked(fleet,
			    fleet->routes[i].instance_id);
	return NULL;
}

struct rgw_instance *
rgw_fleet_route(struct rgw_fleet *fleet, const char *address)
{
	struct rgw_instance *inst;

	if (fleet == NULL || address == NULL)
		return NULL;
	pthread_mutex_lock(&fleet->mu);
	inst = fleet_route_locked(fleet, address);
	pthread_mutex_unlock(&fleet->mu);
	return inst;
}

int
rgw_fleet_routes(struct rgw_fleet *fleet, char ***out_addresses,
    char ***out_instance_ids, size_t *out_count, struct rr_error *err)
{
	char **addrs, **ids;
	size_t i;

	gw_err_clear(err);
	if (fleet == NULL || out_addresses == NULL ||
	    out_instance_ids == NULL || out_count == NULL) {
		gw_err_set(err, RR_E_BAD_USAGE, NULL, -1, "bad args");
		return RR_E_BAD_USAGE;
	}
	pthread_mutex_lock(&fleet->mu);
	addrs = calloc(fleet->nroute ? fleet->nroute : 1, sizeof(char *));
	ids = calloc(fleet->nroute ? fleet->nroute : 1, sizeof(char *));
	if (addrs == NULL || ids == NULL) {
		free(addrs);
		free(ids);
		pthread_mutex_unlock(&fleet->mu);
		gw_err_set(err, RR_E_MEMORY, NULL, -1, "out of memory");
		return RR_E_MEMORY;
	}
	for (i = 0; i < fleet->nroute; i++) {
		addrs[i] = strdup(fleet->routes[i].address);
		ids[i] = strdup(fleet->routes[i].instance_id);
		if (addrs[i] == NULL || ids[i] == NULL) {
			size_t j;
			for (j = 0; j <= i; j++) {
				free(addrs[j]);
				free(ids[j]);
			}
			free(addrs);
			free(ids);
			pthread_mutex_unlock(&fleet->mu);
			gw_err_set(err, RR_E_MEMORY, NULL, -1,
			    "out of memory");
			return RR_E_MEMORY;
		}
	}
	*out_addresses = addrs;
	*out_instance_ids = ids;
	*out_count = fleet->nroute;
	pthread_mutex_unlock(&fleet->mu);
	return RR_OK;
}

void
rgw_fleet_routes_free(char **addresses, char **ids, size_t count)
{
	size_t i;

	for (i = 0; i < count; i++) {
		free(addresses[i]);
		free(ids[i]);
	}
	free(addresses);
	free(ids);
}

int
rgw_fleet_instance_shut(struct rgw_fleet *fleet,
    const struct rgw_instance *inst)
{
	size_t i;
	int shut = 1;

	if (fleet == NULL || inst == NULL)
		return 0;
	pthread_mutex_lock(&fleet->mu);
	for (i = 0; i < fleet->nroute; i++)
		if (strcmp(fleet->routes[i].instance_id,
		    rgw_instance_id(inst)) == 0) {
			shut = 0;
			break;
		}
	pthread_mutex_unlock(&fleet->mu);
	return shut;
}

/* Wait until no in-flight upload token names the source instance. */
static int
wait_source_drained(struct rgw_fleet *fleet, const char *src_id)
{
	struct timespec ts;

	ts.tv_sec = 0;
	ts.tv_nsec = 20 * 1000 * 1000;	/* 20 ms */
	for (;;) {
		int lfd;
		size_t n;

		if (fleet_lock(fleet, &lfd) != RR_OK)
			return RR_E_IO;
		n = uploads_count_locked(fleet, src_id);
		fleet_unlock(lfd);
		if (n == 0)
			return RR_OK;
		nanosleep(&ts, NULL);
	}
}

/* Import every release the source can currently resolve. */
static int
import_all(struct rgw_instance *dst, struct rgw_instance *src,
    struct rr_error *err)
{
	const char **ids = NULL;
	size_t n = 0, k;
	int rc;

	rc = rgw_instance_alias_list(src, &ids, &n, err);
	if (rc != RR_OK)
		return rc;
	for (k = 0; k < n; k++) {
		rc = rgw_instance_import(dst, src, ids[k], NULL, err);
		if (rc != RR_OK)
			break;
	}
	rgw_instance_alias_list_free(ids);
	return rc;
}

int
rgw_fleet_cutover(struct rgw_fleet *fleet, struct rgw_instance *src,
    struct rgw_instance *dst, struct rr_error *err)
{
	char phase[32], st_src[RR_INSTANCE_MAX], st_dst[RR_INSTANCE_MAX];
	const char *src_id, *dst_id;
	size_t i;
	int lfd, rc;
	int resume = 0;

	gw_err_clear(err);
	if (fleet == NULL || src == NULL || dst == NULL) {
		gw_err_set(err, RR_E_BAD_USAGE, NULL, -1, "bad cutover args");
		return RR_E_BAD_USAGE;
	}
	if (src == dst) {
		gw_err_set(err, RR_E_BAD_USAGE, NULL, -1,
		    "source and target must differ");
		return RR_E_BAD_USAGE;
	}
	src_id = rgw_instance_id(src);
	dst_id = rgw_instance_id(dst);
	if (fleet_lock(fleet, &lfd) != RR_OK) {
		gw_err_set(err, RR_E_IO, fleet->lock_path, -1,
		    "cannot lock fleet for cutover: %s", strerror(errno));
		return RR_E_IO;
	}
	/* Make both stores resolvable by id in this process and in any
	 * later process, without touching the address routes. */
	if (instances_register_locked(fleet, src_id,
	    rgw_instance_root(src), err) != RR_OK ||
	    instances_register_locked(fleet, dst_id,
	    rgw_instance_root(dst), err) != RR_OK) {
		fleet_unlock(lfd);
		return err->code ? err->code : RR_E_IO;
	}
	pthread_mutex_lock(&fleet->mu);
	if (fleet_track_instance_locked(fleet, src, 0) != RR_OK ||
	    fleet_track_instance_locked(fleet, dst, 0) != RR_OK) {
		pthread_mutex_unlock(&fleet->mu);
		fleet_unlock(lfd);
		gw_err_set(err, RR_E_MEMORY, NULL, -1, "out of memory");
		return RR_E_MEMORY;
	}
	pthread_mutex_unlock(&fleet->mu);
	if (state_read(fleet, phase, sizeof(phase), st_src, sizeof(st_src),
	    st_dst, sizeof(st_dst)) != RR_OK) {
		fleet_unlock(lfd);
		gw_err_set(err, RR_E_IO, fleet->state_path, -1,
		    "cannot read cutover state");
		return RR_E_IO;
	}
	if (strcmp(phase, RGW_PHASE_CUTTING) == 0) {
		/* Only a resumption of the same cutover is acceptable. */
		if (strcmp(st_src, src_id) != 0 ||
		    strcmp(st_dst, dst_id) != 0) {
			fleet_unlock(lfd);
			gw_err_set(err, RGW_E_BAD_PHASE, src_id, -1,
			    "another cutover (%s -> %s) is already running",
			    st_src, st_dst);
			return RGW_E_BAD_PHASE;
		}
		resume = 1;
	} else {
		int routed = 0;
		if (routes_load(fleet, err) != RR_OK) {
			fleet_unlock(lfd);
			return err->code ? err->code : RR_E_IO;
		}
		pthread_mutex_lock(&fleet->mu);
		for (i = 0; i < fleet->nroute; i++)
			if (strcmp(fleet->routes[i].instance_id,
			    src_id) == 0) {
				routed = 1;
				break;
			}
		pthread_mutex_unlock(&fleet->mu);
		if (!routed) {
			fleet_unlock(lfd);
			gw_err_set(err, RGW_E_BAD_PHASE, src_id, -1,
			    "instance %s is already shut", src_id);
			return RGW_E_BAD_PHASE;
		}
		/* Publish the cutting phase: uploads in other processes
		 * stop entering the source from this point on. */
		rc = state_write(fleet, RGW_PHASE_CUTTING, src_id, dst_id,
		    err);
		if (rc != RR_OK) {
			fleet_unlock(lfd);
			return rc;
		}
	}
	fleet_unlock(lfd);
	(void)resume;

	/* Drain receptions already in flight on the source, then import
	 * everything confirmed.  Two waves close the window in which a
	 * finalize commits between listing and draining. */
	rc = wait_source_drained(fleet, src_id);
	if (rc != RR_OK)
		goto fail;
	rc = import_all(dst, src, err);
	if (rc != RR_OK)
		goto fail;
	rc = wait_source_drained(fleet, src_id);
	if (rc != RR_OK)
		goto fail;
	rc = import_all(dst, src, err);
	if (rc != RR_OK)
		goto fail;

	/* Atomic route flip plus phase release, all under one lock. */
	if (fleet_lock(fleet, &lfd) != RR_OK) {
		rc = RR_E_IO;
		goto fail;
	}
	if (routes_load(fleet, err) != RR_OK) {
		fleet_unlock(lfd);
		rc = err->code ? err->code : RR_E_IO;
		goto fail;
	}
	pthread_mutex_lock(&fleet->mu);
	for (i = 0; i < fleet->nroute; i++) {
		if (strcmp(fleet->routes[i].instance_id, src_id) != 0)
			continue;
		{
			char *copy = strdup(dst_id);
			if (copy == NULL) {
				pthread_mutex_unlock(&fleet->mu);
				fleet_unlock(lfd);
				gw_err_set(err, RR_E_MEMORY, NULL, -1,
				    "out of memory");
				return RR_E_MEMORY;
			}
			free(fleet->routes[i].instance_id);
			fleet->routes[i].instance_id = copy;
		}
	}
	pthread_mutex_unlock(&fleet->mu);
	rc = routes_persist(fleet, err);
	if (rc == RR_OK)
		rc = state_write(fleet, RGW_PHASE_IDLE, "", "", err);
	fleet_unlock(lfd);
	if (rc != RR_OK)
		goto fail;
	return RR_OK;

fail:
	if (err->code == RR_OK)
		gw_err_set(err, rc, NULL, -1,
		    "cutover failed; rerun the same cutover to resume");
	return rc;
}

/* ------------------------------------------------------------------ */
/* Fleet-wide reception and reads.                                     */
/* ------------------------------------------------------------------ */

/* Choose the serving instance for an address under the file protocol,
 * creating an in-flight token.  Blocks while a cutover is active and
 * resolves to the target once the route flip is installed. */
static struct rgw_instance *
upload_select(struct rgw_fleet *fleet, const char *address,
    char **out_token, struct rr_error *err)
{
	struct timespec ts;

	ts.tv_sec = 0;
	ts.tv_nsec = 20 * 1000 * 1000;
	for (;;) {
		int lfd;
		char phase[32], src[RR_INSTANCE_MAX], dst[RR_INSTANCE_MAX];
		char line[1024];
		char *tab;
		char chosen[RR_INSTANCE_MAX];
		int found = 0;
		FILE *rf;

		if (fleet_lock(fleet, &lfd) != RR_OK) {
			gw_err_set(err, RR_E_IO, fleet->lock_path, -1,
			    "cannot lock fleet: %s", strerror(errno));
			return NULL;
		}
		if (state_read(fleet, phase, sizeof(phase), src,
		    sizeof(src), dst, sizeof(dst)) != RR_OK) {
			fleet_unlock(lfd);
			gw_err_set(err, RR_E_IO, fleet->state_path, -1,
			    "cannot read cutover state");
			return NULL;
		}
		/* Resolve the address straight from the durable table. */
		rf = fopen(fleet->routes_path, "rb");
		if (rf == NULL) {
			fleet_unlock(lfd);
			gw_err_set(err, RGW_E_ROUTE, address, -1,
			    "cannot open routing table: %s",
			    strerror(errno));
			return NULL;
		}
		chosen[0] = '\0';
		while (fgets(line, sizeof(line), rf) != NULL) {
			line[strcspn(line, "\r\n")] = '\0';
			tab = strchr(line, '\t');
			if (tab == NULL)
				continue;
			*tab = '\0';
			if (strcmp(line, address) == 0) {
				snprintf(chosen, sizeof(chosen), "%s",
				    tab + 1);
				found = 1;
				break;
			}
		}
		fclose(rf);
		if (!found) {
			fleet_unlock(lfd);
			gw_err_set(err, RGW_E_ROUTE, address, -1,
			    "no instance serves entry address %s", address);
			return NULL;
		}
		if (strcmp(phase, RGW_PHASE_CUTTING) == 0) {
			/* Flip not installed yet: wait, then re-resolve. */
			fleet_unlock(lfd);
			nanosleep(&ts, NULL);
			continue;
		}
		/* Idle: create the in-flight token and commit the choice. */
		{
			char name[128];
			char *tpath;
			FILE *tf;
			int fd;

			snprintf(name, sizeof(name), "up-%ld-%d",
			    (long)getpid(), rand());
			tpath = g_join(fleet->uploads_dir, name);
			if (tpath == NULL) {
				fleet_unlock(lfd);
				gw_err_set(err, RR_E_MEMORY, NULL, -1,
				    "out of memory");
				return NULL;
			}
			fd = open(tpath, O_WRONLY | O_CREAT | O_EXCL, 0600);
			if (fd < 0) {
				int eno = errno;
				free(tpath);
				fleet_unlock(lfd);
				gw_err_set(err, RR_E_IO, NULL, -1,
				    "cannot create upload token: %s",
				    strerror(eno));
				return NULL;
			}
			tf = fdopen(fd, "wb");
			if (tf == NULL) {
				close(fd);
				unlink(tpath);
				free(tpath);
				fleet_unlock(lfd);
				gw_err_set(err, RR_E_IO, NULL, -1,
				    "fdopen failed");
				return NULL;
			}
			fprintf(tf, "%s\n", chosen);
			fclose(tf);	/* flushes and closes fd */
			{
				int dfd = open(fleet->uploads_dir, O_RDONLY);
				if (dfd >= 0) {
					fsync(dfd);
					close(dfd);
				}
			}
			*out_token = tpath;
			fleet_unlock(lfd);
			{
				struct rgw_instance *inst;
				pthread_mutex_lock(&fleet->mu);
				inst = fleet_find_locked(fleet, chosen);
				pthread_mutex_unlock(&fleet->mu);
				if (inst == NULL) {
					unlink(tpath);
					free(tpath);
					*out_token = NULL;
					gw_err_set(err, RGW_E_INSTANCE,
					    chosen, -1,
					    "routed instance %s is not "
					    "attached in this process",
					    chosen);
					return NULL;
				}
				return inst;
			}
		}
	}
}

struct rgw_upload *
rgw_fleet_begin_upload(struct rgw_fleet *fleet, const char *address,
    const struct rr_manifest *manifest, struct rr_error *err)
{
	struct rgw_instance *inst;
	struct rgw_upload *up;
	char *token = NULL;

	gw_err_clear(err);
	if (fleet == NULL || address == NULL || manifest == NULL) {
		gw_err_set(err, RR_E_BAD_USAGE, NULL, -1, "bad upload args");
		return NULL;
	}
	inst = upload_select(fleet, address, &token, err);
	if (inst == NULL)
		return NULL;
	up = calloc(1, sizeof(*up));
	if (up == NULL) {
		unlink(token);
		free(token);
		gw_err_set(err, RR_E_MEMORY, NULL, -1, "out of memory");
		return NULL;
	}
	up->fleet = fleet;
	up->inst = inst;
	up->token = token;
	up->sess = rr_session_begin(inst->rcv, manifest, err);
	if (up->sess == NULL) {
		unlink(token);
		free(token);
		free(up);
		return NULL;
	}
	return up;
}

int
rgw_fleet_upload_append(struct rgw_upload *up, const void *data, size_t len,
    struct rr_error *err)
{
	gw_err_clear(err);
	if (up == NULL) {
		gw_err_set(err, RR_E_BAD_USAGE, NULL, -1, "null upload");
		return RR_E_BAD_USAGE;
	}
	return rr_session_append(up->sess, data, len, err);
}

int
rgw_fleet_upload_finish(struct rgw_upload *up, struct rr_error *err)
{
	gw_err_clear(err);
	if (up == NULL) {
		gw_err_set(err, RR_E_BAD_USAGE, NULL, -1, "null upload");
		return RR_E_BAD_USAGE;
	}
	return rr_session_finish(up->sess, err);
}

static void
upload_release_token(struct rgw_upload *up)
{
	if (up->token != NULL) {
		unlink(up->token);
		free(up->token);
		up->token = NULL;
	}
}

int
rgw_fleet_upload_complete(struct rgw_upload *up, char *out_global_id,
    size_t id_sz, struct rr_error *err)
{
	struct rgw_instance *inst;
	uint64_t local = 0;
	int rc;

	gw_err_clear(err);
	if (up == NULL) {
		gw_err_set(err, RR_E_BAD_USAGE, NULL, -1, "null upload");
		return RR_E_BAD_USAGE;
	}
	inst = up->inst;
	rc = rr_session_finalize(up->sess, &local, err);
	up->sess = NULL;	/* consumed regardless of outcome */
	upload_release_token(up);
	if (rc != RR_OK)
		return rc;
	rc = rgw_instance_register_local(inst, local, up->global_id,
	    sizeof(up->global_id), err);
	if (rc != RR_OK)
		return rc;
	if (out_global_id != NULL && id_sz > 0)
		snprintf(out_global_id, id_sz, "%s", up->global_id);
	return RR_OK;
}

void
rgw_fleet_upload_abort(struct rgw_upload *up)
{
	if (up == NULL)
		return;
	if (up->sess != NULL)
		rr_session_abort(up->sess);
	upload_release_token(up);
	free(up);
}

struct rr_reader *
rgw_fleet_open_reader(struct rgw_fleet *fleet, const char *global_id,
    struct rr_error *err)
{
	char inst_part[RR_INSTANCE_MAX];
	uint64_t local;
	struct rgw_instance *origin;
	struct rr_reader *reader;
	size_t i;

	gw_err_clear(err);
	if (fleet == NULL || global_id == NULL) {
		gw_err_set(err, RR_E_BAD_USAGE, NULL, -1, "bad read args");
		return NULL;
	}
	if (rgw_id_parse(global_id, inst_part, sizeof(inst_part),
	    &local) != RR_OK) {
		gw_err_set(err, RGW_E_BAD_ID, global_id, -1,
		    "malformed global release identifier");
		return NULL;
	}
	pthread_mutex_lock(&fleet->mu);
	origin = fleet_find_locked(fleet, inst_part);
	pthread_mutex_unlock(&fleet->mu);
	if (origin == NULL) {
		gw_err_set(err, RGW_E_INSTANCE, inst_part, -1,
		    "identifier names unknown instance %s", inst_part);
		return NULL;
	}
	/* Prefer the origin instance while this process still has it
	 * attached and it retains the release; after cutover the same
	 * identifier resolves through the target's import alias. */
	reader = rgw_instance_open_reader(origin, global_id, err);
	if (reader != NULL)
		return reader;
	gw_err_clear(err);
	pthread_mutex_lock(&fleet->mu);
	for (i = 0; i < fleet->ninst; i++) {
		struct rgw_instance *candidate = fleet->insts[i];

		if (candidate == origin)
			continue;
		pthread_mutex_unlock(&fleet->mu);
		reader = rgw_instance_open_reader(candidate, global_id, err);
		pthread_mutex_lock(&fleet->mu);
		if (reader != NULL) {
			pthread_mutex_unlock(&fleet->mu);
			return reader;
		}
		gw_err_clear(err);
	}
	pthread_mutex_unlock(&fleet->mu);
	gw_err_set(err, RGW_E_NO_SUCH_RELEASE, global_id, -1,
	    "no attached instance holds release %s", global_id);
	return NULL;
}
