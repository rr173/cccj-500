/*
 * rr_gateway_tests.c
 *
 * Cross-instance identity, verified import and online cutover tests for
 * release_gateway.h, built on the same minimal assertion harness style
 * as the other rr_*_tests suites.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "release_gateway.h"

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
static int current_failed;

#define TEST(name) static void name(void)
#define RUN(name) do {						\
	current_failed = 0;					\
	tests_run++;						\
	name();							\
	if (current_failed) {					\
		tests_failed++;				\
		printf("FAIL %s\n", #name);			\
	} else {						\
		printf("ok   %s\n", #name);			\
	}							\
} while (0)

#define CHECK(cond) do {					\
	if (!(cond)) {					\
		current_failed = 1;				\
		printf("  %s:%d: CHECK(%s) failed\n",		\
		    __FILE__, __LINE__, #cond);		\
		return;					\
	}							\
} while (0)

#define CHECK_EQ_INT(a, b) do {				\
	long long _va = (long long)(a);			\
	long long _vb = (long long)(b);			\
	if (_va != _vb) {					\
		current_failed = 1;				\
		printf("  %s:%d: %s=%lld != %s=%lld\n",	\
		    __FILE__, __LINE__, #a, _va, #b, _vb);	\
		return;					\
	}							\
} while (0)

static void
check_clear(const char *path)
{
	char cmd[4096];

	snprintf(cmd, sizeof(cmd), "rm -rf '%s'", path);
	if (system(cmd) != 0) { /* best effort */ }
}

/* Concatenate a base path with a suffix into a stack buffer. */
#define PATH_JOIN(out, base, suffix) \
	snprintf((out), sizeof(out), "%s%s", (base), (suffix))

/* Absolute path to the rrtool binary (env RRTOOL overrides). */
static const char *
rrtool_path(void)
{
	static char path[4096];
	const char *env = getenv("RRTOOL");

	if (env != NULL && *env != '\0')
		return env;
	if (path[0] != '\0')
		return path;
	if (getcwd(path, sizeof(path) - 16) != NULL)
		strcat(path, "/rrtool");
	return path;
}

/* Build a manifest + zip of one small text file with given content. */
static void
make_package(const char *dir, const char *relpath, const char *content,
    char *manifest_path, size_t msz, char *zip_path, size_t zsz)
{
	char srcdir[4096], full[4096], mpath[4096], zpath[4096];
	char cmd[4096];
	FILE *f;
	size_t n = strlen(content);

	snprintf(srcdir, sizeof(srcdir), "%s/src", dir);
	mkdir(srcdir, 0700);
	snprintf(full, sizeof(full), "%s/%s", srcdir, relpath);
	/* Ensure the parent directory exists for nested paths. */
	{
		char tmp[4096];
		char *slash;
		snprintf(tmp, sizeof(tmp), "%s", full);
		slash = strrchr(tmp, '/');
		if (slash != NULL) {
			*slash = '\0';
			snprintf(cmd, sizeof(cmd), "mkdir -p '%s'", tmp);
			if (system(cmd) != 0) { }
		}
	}
	f = fopen(full, "wb");
	if (f == NULL) { perror("make_package file"); exit(2); }
	fwrite(content, 1, n, f);
	fclose(f);

	snprintf(mpath, sizeof(mpath), "%s/manifest.tsv", dir);
	snprintf(cmd, sizeof(cmd),
	    "'%s' manifest '%s' > '%s' 2>/dev/null",
	    rrtool_path(), srcdir, mpath);
	if (system(cmd) != 0) { perror("manifest"); exit(2); }
	snprintf(zpath, sizeof(zpath), "%s/pkg.zip", dir);
	snprintf(cmd, sizeof(cmd),
	    "python3 -c \"import zipfile,os; "
	    "z=zipfile.ZipFile('%s','w',zipfile.ZIP_DEFLATED); "
	    "[z.write(os.path.join(r,fn), os.path.relpath(os.path.join(r,fn),'%s')) "
	    "for r,_,fs in os.walk('%s') for fn in fs]; z.close()\"",
	    zpath, srcdir, srcdir);
	if (system(cmd) != 0) { perror("zip"); exit(2); }
	if (manifest_path != NULL)
		snprintf(manifest_path, msz, "%s", mpath);
	if (zip_path != NULL)
		snprintf(zip_path, zsz, "%s", zpath);
}

static struct rr_manifest *
load_manifest(const char *path, struct rr_error *err)
{
	struct rr_manifest *m = rr_manifest_create();

	if (rr_manifest_load(m, path, err) != RR_OK) {
		rr_manifest_destroy(m);
		return NULL;
	}
	return m;
}

static char *
slurp_file(FILE *f, size_t *out_len)
{
	char *buf = NULL;
	size_t cap = 0, len = 0;

	for (;;) {
		size_t r;
		if (len + 4096 >= cap) {
			cap = cap ? cap * 2 : 4096;
			buf = realloc(buf, cap);
			if (buf == NULL)
				return NULL;
		}
		r = fread(buf + len, 1, 4096, f);
		len += r;
		if (r < 4096)
			break;
	}
	if (out_len != NULL)
		*out_len = len;
	return buf;
}

/* Receive one package on an instance directly (not via the fleet). */
static uint64_t
receive_direct(struct rgw_instance *inst, const char *manifest,
    const char *zip, char *global, size_t gsz, struct rr_error *err)
{
	struct rr_manifest *m = load_manifest(manifest, err);
	struct rr_session *s;
	uint64_t id = 0;

	if (m == NULL)
		return 0;
	s = rr_session_begin(rgw_instance_receiver(inst), m, err);
	rr_manifest_destroy(m);
	if (s == NULL)
		return 0;
	{
		FILE *f = fopen(zip, "rb");
		char buf[256];
		size_t n;
		if (f == NULL) { rr_session_abort(s); return 0; }
		while ((n = fread(buf, 1, sizeof(buf), f)) > 0)
			if (rr_session_append(s, buf, n, err) != RR_OK) {
				fclose(f);
				rr_session_abort(s);
				return 0;
			}
		fclose(f);
	}
	if (rr_session_finish(s, err) != RR_OK ||
	    rr_session_finalize(s, &id, err) != RR_OK)
		return 0;
	if (rgw_instance_register_local(inst, id, global, gsz, err) != RR_OK)
		return 0;
	return id;
}

TEST(test_id_make_parse)
{
	char id[RR_ID_MAX], inst[RR_INSTANCE_MAX];
	uint64_t local = 0;

	CHECK_EQ_INT(rgw_id_make("a7f", 3, id, sizeof(id)), RR_OK);
	CHECK(strcmp(id, "a7f.3") == 0);
	CHECK_EQ_INT(rgw_id_parse(id, inst, sizeof(inst), &local), RR_OK);
	CHECK(strcmp(inst, "a7f") == 0);
	CHECK_EQ_INT(local, 3);

	CHECK_EQ_INT(rgw_id_make("A", 1, id, sizeof(id)), RGW_E_BAD_ID);
	CHECK_EQ_INT(rgw_id_make("ok", 0, id, sizeof(id)), RGW_E_BAD_ID);
	CHECK_EQ_INT(rgw_id_parse("a", inst, sizeof(inst), &local),
	    RGW_E_BAD_ID);
	CHECK_EQ_INT(rgw_id_parse("a.0", inst, sizeof(inst), &local),
	    RGW_E_BAD_ID);
	CHECK_EQ_INT(rgw_id_parse(".5", inst, sizeof(inst), &local),
	    RGW_E_BAD_ID);
	CHECK_EQ_INT(rgw_instance_id_valid("node1"), 1);
	CHECK_EQ_INT(rgw_instance_id_valid("NODE1"), 0);
	CHECK_EQ_INT(rgw_instance_id_valid(""), 0);
}

TEST(test_instance_persisted_id)
{
	char base[256], id1[RR_INSTANCE_MAX], id2[RR_INSTANCE_MAX];
	struct rr_error err;
	struct rgw_instance *a, *b;

	snprintf(base, sizeof(base), "/tmp/rr-gw-%ld-inst", (long)getpid());
	check_clear(base);
	mkdir(base, 0700);
	a = rgw_instance_open(base, "alpha", id1, sizeof(id1), &err);
	CHECK(a != NULL);
	CHECK(strcmp(id1, "alpha") == 0);
	rgw_instance_close(a);

	b = rgw_instance_open(base, "alpha", id2, sizeof(id2), &err);
	CHECK(b != NULL);
	CHECK(strcmp(id2, "alpha") == 0);
	rgw_instance_close(b);

	/* A mismatched want_id must be rejected. */
	{
		struct rr_error e2;
		struct rgw_instance *c =
		    rgw_instance_open(base, "beta", NULL, 0, &e2);
		CHECK(c == NULL);
		CHECK_EQ_INT(e2.code, RGW_E_INSTANCE);
	}
	/* A fresh store auto-generates an id when none requested. */
	{
		char gen[RR_INSTANCE_MAX], base2[256];
		struct rgw_instance *d;
		snprintf(base2, sizeof(base2), "%s/auto", base);
		d = rgw_instance_open(base2, NULL, gen, sizeof(gen), &err);
		CHECK(d != NULL);
		CHECK(rgw_instance_id_valid(gen));
		rgw_instance_close(d);
	}
	check_clear(base);
}

TEST(test_distinct_local_same_number)
{
	char base[256], d[256];
	char ma[256], za[256], mb[256], zb[256];
	char ga[RR_ID_MAX], gb[RR_ID_MAX];
	struct rr_error err;
	struct rgw_instance *a, *b;
	uint64_t la, lb;

	snprintf(base, sizeof(base), "/tmp/rr-gw-%ld-same", (long)getpid());
	check_clear(base);
	mkdir(base, 0700);

	snprintf(d, sizeof(d), "%s/pkga", base); mkdir(d, 0700);
	make_package(d, "file.txt", "alpha content", ma, sizeof(ma),
	    za, sizeof(za));
	snprintf(d, sizeof(d), "%s/pkgb", base); mkdir(d, 0700);
	make_package(d, "file.txt", "beta content different",
	    mb, sizeof(mb), zb, sizeof(zb));

	char pa[512], pb[512];
	PATH_JOIN(pa, base, "/store-a");
	PATH_JOIN(pb, base, "/store-b");
	a = rgw_instance_open(pa, "aaa", NULL, 0, &err);
	b = rgw_instance_open(pb, "bbb", NULL, 0, &err);
	CHECK(a != NULL && b != NULL);

	la = receive_direct(a, ma, za, ga, sizeof(ga), &err);
	lb = receive_direct(b, mb, zb, gb, sizeof(gb), &err);
	CHECK_EQ_INT(la, 1);
	CHECK_EQ_INT(lb, 1);	/* same local number ... */
	CHECK(strcmp(ga, "aaa.1") == 0);
	CHECK(strcmp(gb, "bbb.1") == 0);
	CHECK(strcmp(ga, gb) != 0); /* ... but distinct global ids */

	/* Each global id reads its own content from its own store. */
	{
		struct rr_reader *ra = rgw_instance_open_reader(a, ga, &err);
		struct rr_reader *rb = rgw_instance_open_reader(b, gb, &err);
		FILE *fa, *fb;
		size_t na, nb;
		char *ca, *cb;
		CHECK(ra != NULL && rb != NULL);
		fa = rr_reader_open_file(ra, "file.txt", &err);
		fb = rr_reader_open_file(rb, "file.txt", &err);
		CHECK(fa != NULL && fb != NULL);
		ca = slurp_file(fa, &na); cb = slurp_file(fb, &nb);
		CHECK(ca != NULL && cb != NULL);
		CHECK(na == strlen("alpha content"));
		CHECK(nb == strlen("beta content different"));
		CHECK(memcmp(ca, "alpha content", na) == 0);
		CHECK(memcmp(cb, "beta content different", nb) == 0);
		free(ca); free(cb);
		fclose(fa); fclose(fb);
		rr_reader_close(ra); rr_reader_close(rb);
	}
	/* The other store must not resolve a foreign native id. */
	{
		uint64_t junk = 99;
		CHECK_EQ_INT(rgw_instance_resolve(b, ga, &junk, &err),
		    RGW_E_NO_SUCH_RELEASE);
	}
	rgw_instance_close(a);
	rgw_instance_close(b);
	check_clear(base);
}

TEST(test_import_verified_and_aliased)
{
	char base[256], d[256], m[256], z[256], ga[RR_ID_MAX];
	struct rr_error err;
	struct rgw_instance *a, *b;
	uint64_t imported_local = 0;

	snprintf(base, sizeof(base), "/tmp/rr-gw-%ld-imp", (long)getpid());
	check_clear(base);
	mkdir(base, 0700);
	snprintf(d, sizeof(d), "%s/pkg", base); mkdir(d, 0700);
	make_package(d, "data/nested.txt", "verify me 12345",
	    m, sizeof(m), z, sizeof(z));

	{
		char pa[512], pb[512];
		PATH_JOIN(pa, base, "/src");
		PATH_JOIN(pb, base, "/dst");
		a = rgw_instance_open(pa, "srcx", NULL, 0, &err);
		b = rgw_instance_open(pb, "dstx", NULL, 0, &err);
	}
	CHECK(a != NULL && b != NULL);
	CHECK(receive_direct(a, m, z, ga, sizeof(ga), &err) != 0);

	/* Import runs the full verification pipeline on the target. */
	CHECK_EQ_INT(rgw_instance_import(b, a, ga, &imported_local, &err),
	    RR_OK);
	CHECK(imported_local >= 1);

	/* The original global id resolves on the target to a local copy. */
	{
		uint64_t local = 0;
		struct rr_reader *r;
		FILE *f;
		size_t n;
		char *content;
		CHECK_EQ_INT(rgw_instance_resolve(b, ga, &local, &err),
		    RR_OK);
		r = rgw_instance_open_reader(b, ga, &err);
		CHECK(r != NULL);
		f = rr_reader_open_file(r, "data/nested.txt", &err);
		CHECK(f != NULL);
		content = slurp_file(f, &n);
		CHECK(content != NULL);
		CHECK(n == strlen("verify me 12345"));
		CHECK(memcmp(content, "verify me 12345", n) == 0);
		free(content);
		fclose(f);
		rr_reader_close(r);
	}

	/* Re-import is an idempotent no-op returning the same local. */
	{
		uint64_t again = 0;
		CHECK_EQ_INT(rgw_instance_import(b, a, ga, &again, &err),
		    RR_OK);
		CHECK_EQ_INT(again, imported_local);
	}

	/* A GC on the target must not reclaim the imported release: the
	 * gateway pin keeps the original identifier permanently readable. */
	CHECK_EQ_INT(rr_receiver_gc(rgw_instance_receiver(b), &err), RR_OK);
	{
		struct rr_reader *r = rgw_instance_open_reader(b, ga, &err);
		CHECK(r != NULL);
		rr_reader_close(r);
	}
	rgw_instance_close(a);
	rgw_instance_close(b);
	check_clear(base);
}

TEST(test_import_rejects_corrupted_source_view)
{
	/* The import path always re-verifies; a digest mismatch in a
	 * package fed to the source itself never becomes a release, so
	 * there is nothing to import.  Here we confirm a bad package is
	 * rejected on reception, guarding the premise of verified import. */
	char base[256], d[256], m[256], z[256];
	struct rr_error err;
	struct rgw_instance *a;
	struct rr_manifest *man;
	struct rr_session *s;
	FILE *f;
	char buf[256];
	size_t n;
	uint64_t id = 0;

	snprintf(base, sizeof(base), "/tmp/rr-gw-%ld-bad", (long)getpid());
	check_clear(base);
	mkdir(base, 0700);
	snprintf(d, sizeof(d), "%s/pkg", base); mkdir(d, 0700);
	make_package(d, "f.txt", "hello world", m, sizeof(m),
	    z, sizeof(z));
	/* Truncate the zip after building the correct manifest so its
	 * central directory / end record is damaged and verification must
	 * fail (a single flipped byte can leave a valid archive). */
	{
		FILE *zf = fopen(z, "r+b");
		long sz;
		CHECK(zf != NULL);
		fseek(zf, 0, SEEK_END);
		sz = ftell(zf);
		CHECK(sz > 2);
		fclose(zf);
		CHECK(truncate(z, (off_t)(sz / 2)) == 0);
	}
	{
		char pa[512];
		PATH_JOIN(pa, base, "/s");
		a = rgw_instance_open(pa, "sbad", NULL, 0, &err);
	}
	CHECK(a != NULL);
	man = load_manifest(m, &err);
	CHECK(man != NULL);
	s = rr_session_begin(rgw_instance_receiver(a), man, &err);
	rr_manifest_destroy(man);
	CHECK(s != NULL);
	f = fopen(z, "rb");
	CHECK(f != NULL);
	while ((n = fread(buf, 1, sizeof(buf), f)) > 0)
		(void)rr_session_append(s, buf, n, &err);
	fclose(f);
	(void)rr_session_finish(s, &err);
	CHECK(rr_session_finalize(s, &id, &err) != RR_OK);
	CHECK_EQ_INT(id, 0);
	rgw_instance_close(a);
	check_clear(base);
}

TEST(test_cutover_reroutes_and_preserves_reads)
{
	char base[256], d[256];
	char m1[256], z1[256], m2[256], z2[256];
	char g1[RR_ID_MAX], g2[RR_ID_MAX];
	struct rr_error err;
	struct rgw_instance *src, *dst;
	struct rgw_fleet *fleet;

	snprintf(base, sizeof(base), "/tmp/rr-gw-%ld-cut", (long)getpid());
	check_clear(base);
	mkdir(base, 0700);
	snprintf(d, sizeof(d), "%s/p1", base); mkdir(d, 0700);
	make_package(d, "a.txt", "first release", m1, sizeof(m1),
	    z1, sizeof(z1));
	snprintf(d, sizeof(d), "%s/p2", base); mkdir(d, 0700);
	make_package(d, "b.txt", "second release body", m2, sizeof(m2),
	    z2, sizeof(z2));

	{
		char ps[512], pt[512], pf[512];
		PATH_JOIN(ps, base, "/source");
		PATH_JOIN(pt, base, "/target");
		PATH_JOIN(pf, base, "/fleet");
		src = rgw_instance_open(ps, "s1", NULL, 0, &err);
		dst = rgw_instance_open(pt, "t1", NULL, 0, &err);
		CHECK(src != NULL && dst != NULL);
		fleet = rgw_fleet_open(pf, &err);
		CHECK(fleet != NULL);
	}
	CHECK_EQ_INT(rgw_fleet_attach(fleet, "edge", src, &err), RR_OK);

	/* Two confirmed releases on the source before cutover. */
	CHECK(receive_direct(src, m1, z1, g1, sizeof(g1), &err) != 0);
	CHECK(receive_direct(src, m2, z2, g2, sizeof(g2), &err) != 0);

	/* Before cutover the edge routes to the source. */
	CHECK(rgw_fleet_route(fleet, "edge") == src);
	CHECK_EQ_INT(rgw_fleet_instance_shut(fleet, src), 0);

	CHECK_EQ_INT(rgw_fleet_cutover(fleet, src, dst, &err), RR_OK);

	/* After cutover the same address routes to the target. */
	CHECK(rgw_fleet_route(fleet, "edge") == dst);
	CHECK_EQ_INT(rgw_fleet_instance_shut(fleet, src), 1);

	/* Both pre-cutover identifiers read from the target, content
	 * identical to the original receptions. */
	{
		struct rr_reader *r1, *r2;
		FILE *f1, *f2;
		size_t n1, n2;
		char *c1, *c2;
		r1 = rgw_fleet_open_reader(fleet, g1, &err);
		r2 = rgw_fleet_open_reader(fleet, g2, &err);
		CHECK(r1 != NULL && r2 != NULL);
		f1 = rr_reader_open_file(r1, "a.txt", &err);
		f2 = rr_reader_open_file(r2, "b.txt", &err);
		CHECK(f1 != NULL && f2 != NULL);
		c1 = slurp_file(f1, &n1); c2 = slurp_file(f2, &n2);
		CHECK(c1 != NULL && c2 != NULL);
		CHECK(n1 == strlen("first release"));
		CHECK(n2 == strlen("second release body"));
		CHECK(memcmp(c1, "first release", n1) == 0);
		CHECK(memcmp(c2, "second release body", n2) == 0);
		free(c1); free(c2);
		fclose(f1); fclose(f2);
		rr_reader_close(r1); rr_reader_close(r2);
	}

	/* A second cutover of the already-shut source is a phase error. */
	CHECK_EQ_INT(rgw_fleet_cutover(fleet, src, dst, &err),
	    RGW_E_BAD_PHASE);

	rgw_fleet_close(fleet);
	rgw_instance_close(src);
	rgw_instance_close(dst);
	check_clear(base);
}

TEST(test_post_cutover_uploads_land_on_target)
{
	char base[256], d[256], m[256], z[256], gnew[RR_ID_MAX];
	struct rr_error err;
	struct rgw_instance *src, *dst;
	struct rgw_fleet *fleet;
	struct rgw_upload *up;
	struct rr_manifest *man;
	FILE *f;
	char buf[256];
	size_t n;

	snprintf(base, sizeof(base), "/tmp/rr-gw-%ld-post", (long)getpid());
	check_clear(base);
	mkdir(base, 0700);
	snprintf(d, sizeof(d), "%s/p", base); mkdir(d, 0700);
	make_package(d, "new.txt", "after cutover", m, sizeof(m),
	    z, sizeof(z));

	{
		char ps[512], pt[512], pf[512];
		PATH_JOIN(ps, base, "/source");
		PATH_JOIN(pt, base, "/target");
		PATH_JOIN(pf, base, "/fleet");
		src = rgw_instance_open(ps, "ps", NULL, 0, &err);
		dst = rgw_instance_open(pt, "pt", NULL, 0, &err);
		fleet = rgw_fleet_open(pf, &err);
	}
	CHECK(src != NULL && dst != NULL && fleet != NULL);
	CHECK_EQ_INT(rgw_fleet_attach(fleet, "edge", src, &err), RR_OK);
	CHECK_EQ_INT(rgw_fleet_cutover(fleet, src, dst, &err), RR_OK);

	/* A new reception through the same original address must now be
	 * served by the target and carry the target's instance prefix. */
	man = load_manifest(m, &err);
	CHECK(man != NULL);
	up = rgw_fleet_begin_upload(fleet, "edge", man, &err);
	rr_manifest_destroy(man);
	CHECK(up != NULL);
	f = fopen(z, "rb");
	CHECK(f != NULL);
	while ((n = fread(buf, 1, sizeof(buf), f)) > 0)
		CHECK_EQ_INT(rgw_fleet_upload_append(up, buf, n, &err),
		    RR_OK);
	fclose(f);
	CHECK_EQ_INT(rgw_fleet_upload_finish(up, &err), RR_OK);
	CHECK_EQ_INT(rgw_fleet_upload_complete(up, gnew, sizeof(gnew),
	    &err), RR_OK);
	{
		char inst[RR_INSTANCE_MAX];
		uint64_t local;
		CHECK_EQ_INT(rgw_id_parse(gnew, inst, sizeof(inst),
		    &local), RR_OK);
		CHECK(strcmp(inst, "pt") == 0);
	}
	/* And it is immediately readable through the fleet. */
	{
		struct rr_reader *r = rgw_fleet_open_reader(fleet, gnew,
		    &err);
		FILE *ff;
		size_t len;
		char *c;
		CHECK(r != NULL);
		ff = rr_reader_open_file(r, "new.txt", &err);
		CHECK(ff != NULL);
		c = slurp_file(ff, &len);
		CHECK(c != NULL);
		CHECK(len == strlen("after cutover"));
		CHECK(memcmp(c, "after cutover", len) == 0);
		free(c);
		fclose(ff);
		rr_reader_close(r);
	}
	rgw_fleet_close(fleet);
	rgw_instance_close(src);
	rgw_instance_close(dst);
	check_clear(base);
}

/* Producer thread hammering one entry address with receptions. */
struct hammer_arg {
	struct rgw_fleet *fleet;
	const char *address;
	const char *manifest;
	const char *zip;
	int count;
	int failures;
};

static void *
hammer_thread(void *vp)
{
	struct hammer_arg *ha = vp;
	int i;

	for (i = 0; i < ha->count; i++) {
		struct rr_error err = {0};
		struct rr_manifest *m = load_manifest(ha->manifest, &err);
		struct rgw_upload *up;
		FILE *f;
		char buf[128];
		size_t n;
		char gid[RR_ID_MAX];

		if (m == NULL) { ha->failures++; continue; }
		up = rgw_fleet_begin_upload(ha->fleet, ha->address, m, &err);
		rr_manifest_destroy(m);
		if (up == NULL) { ha->failures++; continue; }
		f = fopen(ha->zip, "rb");
		if (f == NULL) {
			rgw_fleet_upload_abort(up);
			ha->failures++;
			continue;
		}
		while ((n = fread(buf, 1, sizeof(buf), f)) > 0) {
			if (rgw_fleet_upload_append(up, buf, n, &err) !=
			    RR_OK) {
				fclose(f);
				rgw_fleet_upload_abort(up);
				ha->failures++;
				break;
			}
		}
		if (n == 0 && ferror(f)) {
			fclose(f);
			rgw_fleet_upload_abort(up);
			ha->failures++;
			continue;
		}
		fclose(f);
		if (rgw_fleet_upload_finish(up, &err) != RR_OK ||
		    rgw_fleet_upload_complete(up, gid, sizeof(gid),
		    &err) != RR_OK) {
			rgw_fleet_upload_abort(up);
			ha->failures++;
			continue;
		}
	}
	return NULL;
}

TEST(test_concurrent_cutover_no_failures)
{
	char base[256], d[256], m[256], z[256];
	struct rr_error err;
	struct rgw_instance *src, *dst;
	struct rgw_fleet *fleet;
	struct hammer_arg ha[2];
	pthread_t th[2];
	int i;

	snprintf(base, sizeof(base), "/tmp/rr-gw-%ld-conc", (long)getpid());
	check_clear(base);
	mkdir(base, 0700);
	snprintf(d, sizeof(d), "%s/p", base); mkdir(d, 0700);
	make_package(d, "c.txt", "concurrent package body",
	    m, sizeof(m), z, sizeof(z));

	{
		char ps[512], pt[512], pf[512];
		PATH_JOIN(ps, base, "/source");
		PATH_JOIN(pt, base, "/target");
		PATH_JOIN(pf, base, "/fleet");
		src = rgw_instance_open(ps, "cs", NULL, 0, &err);
		dst = rgw_instance_open(pt, "ct", NULL, 0, &err);
		fleet = rgw_fleet_open(pf, &err);
	}
	CHECK(src != NULL && dst != NULL && fleet != NULL);
	/* Two entry addresses, both initially on the source. */
	CHECK_EQ_INT(rgw_fleet_attach(fleet, "edge-a", src, &err), RR_OK);
	CHECK_EQ_INT(rgw_fleet_attach(fleet, "edge-b", src, &err), RR_OK);

	for (i = 0; i < 2; i++) {
		ha[i].fleet = fleet;
		ha[i].address = i == 0 ? "edge-a" : "edge-b";
		ha[i].manifest = m;
		ha[i].zip = z;
		ha[i].count = 12;
		ha[i].failures = 0;
		CHECK_EQ_INT(pthread_create(&th[i], NULL, hammer_thread,
		    &ha[i]), 0);
	}
	/* Let some uploads start, then cut over while they keep flowing. */
	usleep(50 * 1000);
	CHECK_EQ_INT(rgw_fleet_cutover(fleet, src, dst, &err), RR_OK);
	for (i = 0; i < 2; i++)
		pthread_join(th[i], NULL);

	CHECK_EQ_INT(ha[0].failures, 0);
	CHECK_EQ_INT(ha[1].failures, 0);

	/* Both addresses now point at the target. */
	CHECK(rgw_fleet_route(fleet, "edge-a") == dst);
	CHECK(rgw_fleet_route(fleet, "edge-b") == dst);

	/* Every confirmed identifier is readable and content-checked.
	 * Pre-cutover uploads are native on the source and imported (as
	 * aliases) on the target; post-cutover uploads are native on the
	 * target.  Union the two stores' global ids and de-duplicate. */
	{
		const char **src_ids = NULL, **dst_ids = NULL;
		char **all_ids = NULL;
		size_t nsrc = 0, ndst = 0, nall = 0, cap = 0, k, j;
		int total = ha[0].count + ha[1].count;

		CHECK_EQ_INT(rgw_instance_alias_list(src, &src_ids, &nsrc,
		    &err), RR_OK);
		CHECK_EQ_INT(rgw_instance_alias_list(dst, &dst_ids, &ndst,
		    &err), RR_OK);
		for (k = 0; k < nsrc; k++) {
			for (j = 0; j < nall; j++)
				if (strcmp(all_ids[j], src_ids[k]) == 0)
					break;
			if (j != nall)
				continue;
			if (nall == cap) {
				cap = cap ? cap * 2 : 16;
				all_ids = realloc(all_ids, cap * sizeof(char *));
				CHECK(all_ids != NULL);
			}
			all_ids[nall++] = (char *)src_ids[k];
		}
		for (k = 0; k < ndst; k++) {
			for (j = 0; j < nall; j++)
				if (strcmp(all_ids[j], dst_ids[k]) == 0)
					break;
			if (j != nall)
				continue;
			if (nall == cap) {
				cap = cap ? cap * 2 : 16;
				all_ids = realloc(all_ids, cap * sizeof(char *));
				CHECK(all_ids != NULL);
			}
			all_ids[nall++] = (char *)dst_ids[k];
		}
		CHECK_EQ_INT((int)nall, total);
		for (k = 0; k < nall; k++) {
			struct rr_reader *r = rgw_fleet_open_reader(fleet,
			    all_ids[k], &err);
			FILE *ff;
			size_t len;
			char *c;
			CHECK(r != NULL);
			ff = rr_reader_open_file(r, "c.txt", &err);
			CHECK(ff != NULL);
			c = slurp_file(ff, &len);
			CHECK(c != NULL);
			CHECK(len == strlen("concurrent package body"));
			CHECK(memcmp(c, "concurrent package body", len) == 0);
			free(c);
			fclose(ff);
			rr_reader_close(r);
		}
		free(all_ids);
		rgw_instance_alias_list_free(src_ids);
		rgw_instance_alias_list_free(dst_ids);
	}
	rgw_fleet_close(fleet);
	rgw_instance_close(src);
	rgw_instance_close(dst);
	check_clear(base);
}

struct midflight_arg {
	struct rgw_fleet *fleet;
	const char *address;
	const char *manifest;
	const char *zip;
	char global[RR_ID_MAX];
	int rc;
};

/* Slow upload: begin, send the first half, sleep so cutover runs, then
 * finish.  The reception must complete on its origin instance and end up
 * imported to the target under the same identifier. */
static void *
midflight_thread(void *vp)
{
	struct midflight_arg *ma = vp;
	struct rr_error err = {0};
	struct rr_manifest *m = load_manifest(ma->manifest, &err);
	struct rgw_upload *up;
	FILE *f;
	char *buf;
	long sz, half;
	size_t n;

	if (m == NULL) { ma->rc = -1; return NULL; }
	up = rgw_fleet_begin_upload(ma->fleet, ma->address, m, &err);
	rr_manifest_destroy(m);
	if (up == NULL) { ma->rc = -2; return NULL; }
	f = fopen(ma->zip, "rb");
	if (f == NULL) {
		rgw_fleet_upload_abort(up);
		ma->rc = -3;
		return NULL;
	}
	fseek(f, 0, SEEK_END);
	sz = ftell(f);
	half = sz / 2;
	rewind(f);
	buf = malloc((size_t)half ? (size_t)half : 1);
	if (buf == NULL) {
		fclose(f);
		rgw_fleet_upload_abort(up);
		ma->rc = -4;
		return NULL;
	}
	n = fread(buf, 1, (size_t)half, f);
	if (rgw_fleet_upload_append(up, buf, n, &err) != RR_OK) {
		free(buf);
		fclose(f);
		rgw_fleet_upload_abort(up);
		ma->rc = -5;
		return NULL;
	}
	/* Hold the upload open across the cutover. */
	usleep(300 * 1000);
	for (;;) {
		n = fread(buf, 1, (size_t)half, f);
		if (n == 0)
			break;
		if (rgw_fleet_upload_append(up, buf, n, &err) != RR_OK) {
			free(buf);
			fclose(f);
			rgw_fleet_upload_abort(up);
			ma->rc = -6;
			return NULL;
		}
	}
	free(buf);
	fclose(f);
	if (rgw_fleet_upload_finish(up, &err) != RR_OK ||
	    rgw_fleet_upload_complete(up, ma->global, sizeof(ma->global),
	    &err) != RR_OK) {
		rgw_fleet_upload_abort(up);
		ma->rc = -7;
		return NULL;
	}
	ma->rc = 0;
	return NULL;
}

TEST(test_upload_spanning_cutover_is_imported)
{
	char base[256], d[256], m[256], z[256];
	struct rr_error err;
	struct rgw_instance *src, *dst;
	struct rgw_fleet *fleet;
	struct midflight_arg ma;
	pthread_t th;

	snprintf(base, sizeof(base), "/tmp/rr-gw-%ld-mid", (long)getpid());
	check_clear(base);
	mkdir(base, 0700);
	snprintf(d, sizeof(d), "%s/p", base); mkdir(d, 0700);
	make_package(d, "span.txt", "this upload straddles the cutover",
	    m, sizeof(m), z, sizeof(z));

	{
		char ps[512], pt[512], pf[512];
		PATH_JOIN(ps, base, "/source");
		PATH_JOIN(pt, base, "/target");
		PATH_JOIN(pf, base, "/fleet");
		src = rgw_instance_open(ps, "ms", NULL, 0, &err);
		dst = rgw_instance_open(pt, "mt", NULL, 0, &err);
		fleet = rgw_fleet_open(pf, &err);
	}
	CHECK(src != NULL && dst != NULL && fleet != NULL);
	CHECK_EQ_INT(rgw_fleet_attach(fleet, "edge", src, &err), RR_OK);

	ma.fleet = fleet;
	ma.address = "edge";
	ma.manifest = m;
	ma.zip = z;
	ma.rc = -99;
	ma.global[0] = '\0';
	CHECK_EQ_INT(pthread_create(&th, NULL, midflight_thread, &ma), 0);
	/* Let the upload begin and send its first half. */
	usleep(100 * 1000);
	/* Cut over while the reception is still in flight. */
	CHECK_EQ_INT(rgw_fleet_cutover(fleet, src, dst, &err), RR_OK);
	pthread_join(th, NULL);
	CHECK_EQ_INT(ma.rc, 0);

	/* It committed on the source, whose prefix it carries. */
	{
		char inst[RR_INSTANCE_MAX];
		uint64_t local;
		CHECK_EQ_INT(rgw_id_parse(ma.global, inst, sizeof(inst),
		    &local), RR_OK);
		CHECK(strcmp(inst, "ms") == 0);
	}
	/* And the target imported it: the original id reads there. */
	{
		struct rr_reader *r = rgw_fleet_open_reader(fleet, ma.global,
		    &err);
		FILE *ff;
		size_t len;
		char *c;
		CHECK(r != NULL);
		ff = rr_reader_open_file(r, "span.txt", &err);
		CHECK(ff != NULL);
		c = slurp_file(ff, &len);
		CHECK(c != NULL);
		CHECK(len == strlen("this upload straddles the cutover"));
		CHECK(memcmp(c, "this upload straddles the cutover", len) == 0);
		free(c);
		fclose(ff);
		rr_reader_close(r);
	}
	rgw_fleet_close(fleet);
	rgw_instance_close(src);
	rgw_instance_close(dst);
	check_clear(base);
}

TEST(test_restart_preserves_aliases_and_routes)
{
	char base[256], d[256], m[256], z[256], g[RR_ID_MAX];
	struct rr_error err;
	struct rgw_instance *src, *dst;
	struct rgw_fleet *fleet;

	snprintf(base, sizeof(base), "/tmp/rr-gw-%ld-restart",
	    (long)getpid());
	check_clear(base);
	mkdir(base, 0700);
	snprintf(d, sizeof(d), "%s/p", base); mkdir(d, 0700);
	make_package(d, "r.txt", "persist me", m, sizeof(m), z, sizeof(z));

	{
		char ps[512], pt[512], pf[512];
		PATH_JOIN(ps, base, "/source");
		PATH_JOIN(pt, base, "/target");
		PATH_JOIN(pf, base, "/fleet");
		src = rgw_instance_open(ps, "rs", NULL, 0, &err);
		dst = rgw_instance_open(pt, "rt", NULL, 0, &err);
		fleet = rgw_fleet_open(pf, &err);
	}
	CHECK(src != NULL && dst != NULL && fleet != NULL);
	CHECK_EQ_INT(rgw_fleet_attach(fleet, "edge", src, &err), RR_OK);
	CHECK(receive_direct(src, m, z, g, sizeof(g), &err) != 0);
	CHECK_EQ_INT(rgw_fleet_cutover(fleet, src, dst, &err), RR_OK);
	rgw_fleet_close(fleet);
	rgw_instance_close(src);
	rgw_instance_close(dst);

	/* Reopen everything like processes after a restart: the fleet
	 * registry reattaches both stores by itself. */
	{
		char pf[512];
		PATH_JOIN(pf, base, "/fleet");
		fleet = rgw_fleet_open(pf, &err);
	}
	CHECK(fleet != NULL);
	CHECK(rgw_fleet_route(fleet, "edge") != NULL);
	{
		struct rr_reader *r = rgw_fleet_open_reader(fleet, g, &err);
		FILE *ff;
		size_t len;
		char *c;
		CHECK(r != NULL);
		ff = rr_reader_open_file(r, "r.txt", &err);
		CHECK(ff != NULL);
		c = slurp_file(ff, &len);
		CHECK(c != NULL);
		CHECK(len == strlen("persist me"));
		CHECK(memcmp(c, "persist me", len) == 0);
		free(c);
		fclose(ff);
		rr_reader_close(r);
	}
	rgw_fleet_close(fleet);
	check_clear(base);
}

int
main(void)
{
	/* Tests shell out to the built rrtool; require it alongside. */
	if (access("rrtool", X_OK) != 0) {
		fprintf(stderr, "rrtool must be built next to the test\n");
		return 2;
	}
	RUN(test_id_make_parse);
	RUN(test_instance_persisted_id);
	RUN(test_distinct_local_same_number);
	RUN(test_import_verified_and_aliased);
	RUN(test_import_rejects_corrupted_source_view);
	RUN(test_cutover_reroutes_and_preserves_reads);
	RUN(test_post_cutover_uploads_land_on_target);
	RUN(test_concurrent_cutover_no_failures);
	RUN(test_upload_spanning_cutover_is_imported);
	RUN(test_restart_preserves_aliases_and_routes);
	printf("\n%d tests, %d failures\n", tests_run, tests_failed);
	return tests_failed ? 1 : 0;
}
