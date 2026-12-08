/*
 * rrgateway - command line front end for the cross-instance release
 * gateway (release_gateway.h).
 *
 * Every subcommand is a separate process and coordinates through the
 * fleet directory's lock/state/token files, so running several of these
 * concurrently models the real two-container deployment where uploaders
 * and the cutover administrator are different processes.
 *
 *   rrgateway instance <store-root> [instance-id]
 *       Open (or create) a gateway store; prints the instance id.
 *
 *   rrgateway attach <fleet-dir> <address> <store-root>
 *       Attach a store under a client entry address and persist route.
 *
 *   rrgateway receive <fleet-dir> <address> <manifest> <zip>
 *       Feed a ZIP through the fleet entry; prints the global id that
 *       later reads must use (RR_CHUNK selects the feed chunk size).
 *
 *   rrgateway read <fleet-dir> <global-id> <relative-path>
 *       Stream one file of the named release through the fleet.
 *
 *   rrgateway list <fleet-dir>
 *       Print address<TAB>instance-id routing rows.
 *
 *   rrgateway aliases <store-root>
 *       Print global-id<TAB>local-id rows known to one store.
 *
 *   rrgateway cutover <fleet-dir> <src-root> <dst-root>
 *       Move all traffic from the source store to the target store,
 *       importing and verifying every confirmed release first.
 *
 *   rrgateway shut <fleet-dir> <store-root>
 *       Print "shut" or "routed" for one instance.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "release_gateway.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int
tool_instance(int argc, char **argv)
{
	struct rgw_instance *inst;
	struct rr_error err;
	char id[RR_INSTANCE_MAX];
	const char *want = argc >= 2 ? argv[1] : NULL;

	if (argc < 1 || argc > 2) {
		fprintf(stderr, "usage: rrgateway instance <store-root> "
		    "[instance-id]\n");
		return 2;
	}
	inst = rgw_instance_open(argv[0], want, id, sizeof(id), &err);
	if (inst == NULL) {
		fprintf(stderr, "instance open: %s\n",
		    rr_error_message(&err));
		return 1;
	}
	printf("%s\n", rgw_instance_id(inst));
	rgw_instance_close(inst);
	return 0;
}

static int
tool_attach(int argc, char **argv)
{
	struct rgw_fleet *fleet;
	struct rgw_instance *inst;
	struct rr_error err;

	if (argc != 3) {
		fprintf(stderr, "usage: rrgateway attach <fleet-dir> "
		    "<address> <store-root>\n");
		return 2;
	}
	fleet = rgw_fleet_open(argv[0], &err);
	if (fleet == NULL) {
		fprintf(stderr, "fleet open: %s\n", rr_error_message(&err));
		return 1;
	}
	inst = rgw_instance_open(argv[2], NULL, NULL, 0, &err);
	if (inst == NULL) {
		fprintf(stderr, "instance open: %s\n",
		    rr_error_message(&err));
		rgw_fleet_close(fleet);
		return 1;
	}
	if (rgw_fleet_attach(fleet, argv[1], inst, &err) != RR_OK) {
		fprintf(stderr, "attach: %s\n", rr_error_message(&err));
		rgw_instance_close(inst);
		rgw_fleet_close(fleet);
		return 1;
	}
	printf("attached address %s -> %s\n", argv[1],
	    rgw_instance_id(inst));
	rgw_instance_close(inst);
	rgw_fleet_close(fleet);
	return 0;
}

static int
tool_receive(int argc, char **argv)
{
	struct rgw_fleet *fleet;
	struct rgw_upload *up;
	struct rr_manifest *m;
	struct rr_error err;
	FILE *zf;
	char *buf;
	char global[RR_ID_MAX];
	size_t chunk = 4096;
	const char *env;
	int rc;

	if (argc != 4) {
		fprintf(stderr, "usage: rrgateway receive <fleet-dir> "
		    "<address> <manifest> <zip>\n");
		return 2;
	}
	env = getenv("RR_CHUNK");
	if (env != NULL && *env != '\0') {
		long v = strtol(env, NULL, 10);
		if (v > 0)
			chunk = (size_t)v;
	}
	fleet = rgw_fleet_open(argv[0], &err);
	if (fleet == NULL) {
		fprintf(stderr, "fleet open: %s\n", rr_error_message(&err));
		return 1;
	}
	m = rr_manifest_create();
	if (rr_manifest_load(m, argv[2], &err) != RR_OK) {
		fprintf(stderr, "manifest load: %s\n",
		    rr_error_message(&err));
		rr_manifest_destroy(m);
		rgw_fleet_close(fleet);
		return 1;
	}
	up = rgw_fleet_begin_upload(fleet, argv[1], m, &err);
	rr_manifest_destroy(m);
	if (up == NULL) {
		fprintf(stderr, "begin upload: %s\n",
		    rr_error_message(&err));
		rgw_fleet_close(fleet);
		return 1;
	}
	zf = fopen(argv[3], "rb");
	if (zf == NULL) {
		fprintf(stderr, "open zip %s: %s\n", argv[3],
		    strerror(errno));
		rgw_fleet_upload_abort(up);
		rgw_fleet_close(fleet);
		return 1;
	}
	buf = malloc(chunk);
	if (buf == NULL) {
		fclose(zf);
		rgw_fleet_upload_abort(up);
		rgw_fleet_close(fleet);
		return 1;
	}
	rc = 0;
	for (;;) {
		size_t n = fread(buf, 1, chunk, zf);
		if (n > 0 &&
		    rgw_fleet_upload_append(up, buf, n, &err) != RR_OK) {
			fprintf(stderr, "append: %s\n",
			    rr_error_message(&err));
			rc = 1;
			break;
		}
		if (n < chunk) {
			if (ferror(zf)) {
				fprintf(stderr, "read error on %s\n",
				    argv[3]);
				rc = 1;
			}
			break;
		}
	}
	free(buf);
	fclose(zf);
	if (rc != 0) {
		rgw_fleet_upload_abort(up);
		rgw_fleet_close(fleet);
		return 1;
	}
	if (rgw_fleet_upload_finish(up, &err) != RR_OK) {
		fprintf(stderr, "finish: %s\n", rr_error_message(&err));
		rgw_fleet_upload_abort(up);
		rgw_fleet_close(fleet);
		return 1;
	}
	if (rgw_fleet_upload_complete(up, global, sizeof(global),
	    &err) != RR_OK) {
		fprintf(stderr, "REJECTED %s: %s\n",
		    rgw_status_name(err.code), rr_error_message(&err));
		rgw_fleet_upload_abort(up);
		rgw_fleet_close(fleet);
		return 1;
	}
	printf("%s\n", global);
	rgw_fleet_close(fleet);
	return 0;
}

static int
tool_read(int argc, char **argv)
{
	struct rgw_fleet *fleet;
	struct rr_reader *r;
	struct rr_error err;
	FILE *f;
	char buf[65536];
	size_t n;

	if (argc != 3) {
		fprintf(stderr, "usage: rrgateway read <fleet-dir> "
		    "<global-id> <relative-path>\n");
		return 2;
	}
	fleet = rgw_fleet_open(argv[0], &err);
	if (fleet == NULL) {
		fprintf(stderr, "fleet open: %s\n", rr_error_message(&err));
		return 1;
	}
	/* rgw_fleet_open reopens every store named in the durable
	 * instances.tsv registry, so the global identifier resolves even
	 * though this is a fresh process that never called attach. */
	r = rgw_fleet_open_reader(fleet, argv[1], &err);
	if (r == NULL) {
		fprintf(stderr, "read: %s\n", rr_error_message(&err));
		rgw_fleet_close(fleet);
		return 1;
	}
	f = rr_reader_open_file(r, argv[2], &err);
	if (f == NULL) {
		fprintf(stderr, "open file: %s\n", rr_error_message(&err));
		rr_reader_close(r);
		rgw_fleet_close(fleet);
		return 1;
	}
	while ((n = fread(buf, 1, sizeof(buf), f)) > 0)
		fwrite(buf, 1, n, stdout);
	fclose(f);
	rr_reader_close(r);
	rgw_fleet_close(fleet);
	return 0;
}

static int
tool_list(int argc, char **argv)
{
	struct rgw_fleet *fleet;
	struct rr_error err;
	char **addrs = NULL, **ids = NULL;
	size_t count = 0, i;

	if (argc != 1) {
		fprintf(stderr, "usage: rrgateway list <fleet-dir>\n");
		return 2;
	}
	fleet = rgw_fleet_open(argv[0], &err);
	if (fleet == NULL) {
		fprintf(stderr, "fleet open: %s\n", rr_error_message(&err));
		return 1;
	}
	if (rgw_fleet_routes(fleet, &addrs, &ids, &count, &err) != RR_OK) {
		fprintf(stderr, "list: %s\n", rr_error_message(&err));
		rgw_fleet_close(fleet);
		return 1;
	}
	for (i = 0; i < count; i++)
		printf("%s\t%s\n", addrs[i], ids[i]);
	rgw_fleet_routes_free(addrs, ids, count);
	rgw_fleet_close(fleet);
	return 0;
}

static int
tool_aliases(int argc, char **argv)
{
	struct rgw_instance *inst;
	struct rr_error err;
	const char **ids = NULL;
	size_t count = 0, i;

	if (argc != 1) {
		fprintf(stderr, "usage: rrgateway aliases <store-root>\n");
		return 2;
	}
	inst = rgw_instance_open(argv[0], NULL, NULL, 0, &err);
	if (inst == NULL) {
		fprintf(stderr, "instance open: %s\n",
		    rr_error_message(&err));
		return 1;
	}
	if (rgw_instance_alias_list(inst, &ids, &count, &err) != RR_OK) {
		fprintf(stderr, "aliases: %s\n", rr_error_message(&err));
		rgw_instance_close(inst);
		return 1;
	}
	for (i = 0; i < count; i++) {
		uint64_t local = 0;
		if (rgw_instance_resolve(inst, ids[i], &local, &err) == RR_OK)
			printf("%s\t%llu\n", ids[i],
			    (unsigned long long)local);
	}
	rgw_instance_alias_list_free(ids);
	rgw_instance_close(inst);
	return 0;
}

static int
tool_cutover(int argc, char **argv)
{
	struct rgw_fleet *fleet;
	struct rgw_instance *src, *dst;
	struct rr_error err;

	if (argc != 3) {
		fprintf(stderr, "usage: rrgateway cutover <fleet-dir> "
		    "<src-root> <dst-root>\n");
		return 2;
	}
	fleet = rgw_fleet_open(argv[0], &err);
	if (fleet == NULL) {
		fprintf(stderr, "fleet open: %s\n", rr_error_message(&err));
		return 1;
	}
	src = rgw_instance_open(argv[1], NULL, NULL, 0, &err);
	if (src == NULL) {
		fprintf(stderr, "source open: %s\n",
		    rr_error_message(&err));
		rgw_fleet_close(fleet);
		return 1;
	}
	dst = rgw_instance_open(argv[2], NULL, NULL, 0, &err);
	if (dst == NULL) {
		fprintf(stderr, "target open: %s\n",
		    rr_error_message(&err));
		rgw_instance_close(src);
		rgw_fleet_close(fleet);
		return 1;
	}
	/* Register both stores so the fleet can resolve and import them;
	 * this does not create any address routes. */
	if (rgw_fleet_register_instance(fleet, src, &err) != RR_OK) {
		fprintf(stderr, "register source: %s\n",
		    rr_error_message(&err));
		rgw_instance_close(dst);
		rgw_instance_close(src);
		rgw_fleet_close(fleet);
		return 1;
	}
	if (rgw_fleet_register_instance(fleet, dst, &err) != RR_OK) {
		fprintf(stderr, "register target: %s\n",
		    rr_error_message(&err));
		rgw_instance_close(dst);
		rgw_instance_close(src);
		rgw_fleet_close(fleet);
		return 1;
	}
	if (rgw_fleet_cutover(fleet, src, dst, &err) != RR_OK) {
		fprintf(stderr, "cutover: %s\n", rr_error_message(&err));
		rgw_fleet_close(fleet);
		return 1;
	}
	printf("cutover %s -> %s complete\n", rgw_instance_id(src),
	    rgw_instance_id(dst));
	/* src/dst were attached (not registry-owned) by this process; the
	 * fleet does not free them, so close explicitly. */
	rgw_instance_close(dst);
	rgw_instance_close(src);
	rgw_fleet_close(fleet);
	return 0;
}

static int
tool_shut(int argc, char **argv)
{
	struct rgw_fleet *fleet;
	struct rgw_instance *inst;
	struct rr_error err;

	if (argc != 2) {
		fprintf(stderr, "usage: rrgateway shut <fleet-dir> "
		    "<store-root>\n");
		return 2;
	}
	fleet = rgw_fleet_open(argv[0], &err);
	if (fleet == NULL) {
		fprintf(stderr, "fleet open: %s\n", rr_error_message(&err));
		return 1;
	}
	inst = rgw_instance_open(argv[1], NULL, NULL, 0, &err);
	if (inst == NULL) {
		fprintf(stderr, "instance open: %s\n",
		    rr_error_message(&err));
		rgw_fleet_close(fleet);
		return 1;
	}
	printf("%s\n", rgw_fleet_instance_shut(fleet, inst) ?
	    "shut" : "routed");
	rgw_instance_close(inst);
	rgw_fleet_close(fleet);
	return 0;
}

int
main(int argc, char **argv)
{
	if (argc < 2) {
		fprintf(stderr,
		    "usage: rrgateway <instance|attach|receive|read|list|"
		    "aliases|cutover|shut> ...\n");
		return 2;
	}
	if (strcmp(argv[1], "instance") == 0)
		return tool_instance(argc - 2, argv + 2);
	if (strcmp(argv[1], "attach") == 0)
		return tool_attach(argc - 2, argv + 2);
	if (strcmp(argv[1], "receive") == 0)
		return tool_receive(argc - 2, argv + 2);
	if (strcmp(argv[1], "read") == 0)
		return tool_read(argc - 2, argv + 2);
	if (strcmp(argv[1], "list") == 0)
		return tool_list(argc - 2, argv + 2);
	if (strcmp(argv[1], "aliases") == 0)
		return tool_aliases(argc - 2, argv + 2);
	if (strcmp(argv[1], "cutover") == 0)
		return tool_cutover(argc - 2, argv + 2);
	if (strcmp(argv[1], "shut") == 0)
		return tool_shut(argc - 2, argv + 2);
	fprintf(stderr, "unknown subcommand %s\n", argv[1]);
	return 2;
}
