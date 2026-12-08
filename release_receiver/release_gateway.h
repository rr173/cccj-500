/*
 * release_gateway.h
 *
 * Cross-instance release identity, import and online traffic cutover on
 * top of the single-store release receiver (release_receiver.h).
 *
 * Two receiver stores keep independent data directories (in production
 * they run in separate containers).  Each store allocates its own local
 * release numbers from 1, so the same local id (say "1") names different
 * packages on the two stores.  The gateway therefore gives every
 * accepted release a globally unique, location-independent *release
 * identifier*:
 *
 *     <instance-id>.<local-release-id>
 *
 * An instance id is 1..16 lowercase alphanumeric characters; it is
 * assigned when the store is first attached and persisted inside that
 * store's own data directory.  "a.1" and "b.1" therefore always name the
 * two different releases each instance published locally as number 1.
 *
 * Cutover moves traffic from a source instance to a target instance
 * without ever taking the fleet offline:
 *
 *   1. every confirmed source release (including releases still being
 *      accepted while cutover is starting) is imported into the target
 *      by re-feeding its verified content as a normal ZIP reception, so
 *      the target runs the same whole-package manifest/SHA-256 checks as
 *      any other package;
 *   2. an alias table on the target maps each original global identifier
 *      to the local release the target allocated for the import, so the
 *      identifier handed out at original reception time keeps reading
 *      exactly the same content;
 *   3. routing is then reloaded so both original entry addresses point
 *      at the target, after which the source instance is shut down and
 *      all new packages are received by the target.
 *
 * Every successful reception remains readable forever under the
 * identifier returned in its success response, and the content read back
 * is byte-identical to the manifest and files of that reception.
 */
#ifndef RELEASE_GATEWAY_H_INCLUDED
#define RELEASE_GATEWAY_H_INCLUDED

#include "release_receiver.h"

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Maximum size of a global release identifier including the NUL. */
#define RR_ID_MAX 64

/* Maximum size of an instance id including the NUL. */
#define RR_INSTANCE_MAX 17

/*
 * Gateway-specific status values extend the rr_status enum; they stay
 * negative and below the core library's own codes.
 */
enum rgw_status {
	RGW_E_BAD_ID = -30,	/* malformed global/instance identifier   */
	RGW_E_INSTANCE = -31,	/* unknown / mismatched instance          */
	RGW_E_NO_SUCH_RELEASE = -32, /* identifier resolves to no release */
	RGW_E_ROUTE = -33,	/* invalid fleet routing table entry      */
	RGW_E_BAD_PHASE = -34	/* cutover request in an invalid state    */
};

const char *rgw_status_name(int status);

/* True when `s` is a valid instance id (1..16 [a-z0-9], first alnum). */
int rgw_instance_id_valid(const char *s);

/*
 * Compose a global release identifier "<instance>.<local>" in out[]
 * (size RR_ID_MAX).  Returns RR_OK, RGW_E_BAD_ID or RR_E_BAD_USAGE.
 */
int rgw_id_make(const char *instance, uint64_t local, char *out, size_t outsz);

/*
 * Parse a global identifier.  On success *out_inst points into a
 * caller-provided buffer of size RR_INSTANCE_MAX and *out_local receives
 * the local id.  Returns RGW_E_BAD_ID on any malformed input.
 */
int rgw_id_parse(const char *id, char *out_inst, size_t inst_sz,
    uint64_t *out_local);

/* ------------------------------------------------------------------ */
/* One gateway-attached receiver store (one instance / container).     */
/* ------------------------------------------------------------------ */

struct rgw_instance;

/*
 * Open a receiver store as a gateway instance rooted at root_dir.
 *
 * On first open a new instance id is generated and persisted inside the
 * store (root/gateway/instance); when want_id is non-NULL it must match
 * the persisted id (or, on a brand-new store, becomes the assigned id,
 * in which case it must pass rgw_instance_id_valid()).  On later opens
 * the persisted id is always used.  The instance id is written to
 * *out_instance_id (buffer of RR_INSTANCE_MAX) when non-NULL.
 */
struct rgw_instance *rgw_instance_open(const char *root_dir,
    const char *want_id, char *out_instance_id, size_t id_sz,
    struct rr_error *err);
void rgw_instance_close(struct rgw_instance *inst);

const char *rgw_instance_id(const struct rgw_instance *inst);
const char *rgw_instance_root(const struct rgw_instance *inst);
struct rr_receiver *rgw_instance_receiver(struct rgw_instance *inst);

/*
 * Persist a newly accepted local release's global identifier mapping
 * (instance.local) inside the store.  Called by the gateway after every
 * successful reception; idempotent.  Returns the composed identifier in
 * out_id when non-NULL.
 */
int rgw_instance_register_local(struct rgw_instance *inst, uint64_t local,
    char *out_id, size_t outsz, struct rr_error *err);

/* Number of global identifiers this store can resolve (native + import
 * aliases). */
size_t rgw_instance_alias_count(const struct rgw_instance *inst);

/*
 * Enumerate every global identifier resolvable by this store, sorted
 * lexicographically.  The array is freshly allocated and the strings it
 * points at are owned by the instance (valid until the next mutating
 * call); free the array with rgw_instance_alias_list_free().
 */
int rgw_instance_alias_list(struct rgw_instance *inst,
    const char ***out_ids, size_t *out_count, struct rr_error *err);
void rgw_instance_alias_list_free(const char **ids);

/*
 * Resolve a global identifier to a local release id in this store.
 * Returns RR_OK with *out_local set, or RGW_E_NO_SUCH_RELEASE when the
 * identifier is unknown here.
 */
int rgw_instance_resolve(struct rgw_instance *inst, const char *global_id,
    uint64_t *out_local, struct rr_error *err);

/*
 * Open a pinned reader for a global identifier in this store; mirrors
 * rr_reader_open_id() but takes the location-independent identifier.
 */
struct rr_reader *rgw_instance_open_reader(struct rgw_instance *inst,
    const char *global_id, struct rr_error *err);

/*
 * Import one release already accepted by another instance into this one.
 *
 * `src` is the source instance (may be the same store only when the
 * identifier is native there); `global_id` names one release currently
 * resolvable by the source.  The source release's verified tree is
 * re-packed as a ZIP and fed through an ordinary receiver session on
 * this store, so the import only succeeds after the same whole-package
 * manifest/length/SHA-256 verification a fresh upload receives.
 *
 * On success this store gains an alias global_id -> new local id and a
 * permanent GC pin, so the original identifier reads the imported
 * content forever.  Re-importing an identifier already known here is a
 * successful no-op and reports the existing local id.  *out_local is set
 * to the local id backing the identifier here.
 */
int rgw_instance_import(struct rgw_instance *dst, struct rgw_instance *src,
    const char *global_id, uint64_t *out_local, struct rr_error *err);

/* ------------------------------------------------------------------ */
/* Fleet: named entry addresses routed onto instances, with cutover.   */
/* ------------------------------------------------------------------ */

struct rgw_fleet;

/*
 * Open a fleet whose routing table lives under fleet_dir (created if
 * missing).  Instances are attached with rgw_fleet_attach(); the fleet
 * directory is independent of the per-store data directories.
 */
struct rgw_fleet *rgw_fleet_open(const char *fleet_dir, struct rr_error *err);
void rgw_fleet_close(struct rgw_fleet *fleet);

/*
 * Attach an opened instance under an entry address name (the address a
 * client already uses, e.g. "edge-a").  Several addresses may initially
 * route to the same or different instances.  Persisted in the fleet
 * routing table.
 */
int rgw_fleet_attach(struct rgw_fleet *fleet, const char *address,
    struct rgw_instance *inst, struct rr_error *err);

/*
 * Make an instance known to the fleet (durable instance-id -> store-root
 * registry) without creating or changing any entry-address route.  Used
 * by cutover so the target is resolvable even if no address routed to it
 * beforehand, and by fresh processes that reopen stores for reading.
 * Idempotent.
 */
int rgw_fleet_register_instance(struct rgw_fleet *fleet,
    struct rgw_instance *inst, struct rr_error *err);

/*
 * Reload the routing table from disk (atomic file replacement semantics)
 * and apply it to in-memory routing without dropping in-flight calls.
 * Used after an out-of-band routing change or SIGHUP.
 */
int rgw_fleet_reload(struct rgw_fleet *fleet, struct rr_error *err);

/* Instance currently serving an entry address; NULL if the address is
 * unknown or its instance was detached. */
struct rgw_instance *rgw_fleet_route(struct rgw_fleet *fleet,
    const char *address);

/*
 * Snapshot the address -> instance-id routing table.  Output arrays are
 * freshly allocated (names/ids individually strdup'd); free with
 * rgw_fleet_routes_free().
 */
int rgw_fleet_routes(struct rgw_fleet *fleet, char ***out_addresses,
    char ***out_instance_ids, size_t *out_count, struct rr_error *err);
void rgw_fleet_routes_free(char **addresses, char **ids, size_t count);

struct rgw_instance *rgw_fleet_find(struct rgw_fleet *fleet,
    const char *instance_id);

/*
 * Begin an online cutover of all traffic served by `src` to `dst`.
 *
 * The call is synchronous and returns only once:
 *   - every release confirmed on the source (including releases
 *     accepted concurrently while the cutover runs) has been imported
 *     and verified on the target under its original global identifier;
 *   - the routing table atomically points every entry address that used
 *     to resolve to the source at the target instead and the new table
 *     has been fsynced and applied in-memory;
 *   - the source instance is marked shut: subsequent receptions on any
 *     entry address are served by the target, while every pre-cutover
 *     and in-cutover identifier remains readable there.
 *
 * Read requests are never blocked.  A reception that arrives while the
 * final route flip is in progress is retried internally and either
 * completes on the source (and is then imported) or on the target; it
 * never fails with a routing error.  Returns RGW_E_BAD_PHASE if a
 * cutover is already running or the source has already been shut.
 */
int rgw_fleet_cutover(struct rgw_fleet *fleet, struct rgw_instance *src,
    struct rgw_instance *dst, struct rr_error *err);

/* True once cutover has shut this instance's traffic down. */
int rgw_fleet_instance_shut(struct rgw_fleet *fleet,
    const struct rgw_instance *inst);

/*
 * Reception through the fleet on one client entry address.  The manifest
 * and archive bytes follow the ordinary rr_session_* protocol.  On
 * success *out_global_id (RR_ID_MAX bytes recommended) receives the
 * identifier clients use to read the release afterwards, regardless of
 * which physical instance ends up owning it.
 */
struct rgw_upload;
struct rgw_upload *rgw_fleet_begin_upload(struct rgw_fleet *fleet,
    const char *address, const struct rr_manifest *manifest,
    struct rr_error *err);
int rgw_fleet_upload_append(struct rgw_upload *up, const void *data,
    size_t len, struct rr_error *err);
int rgw_fleet_upload_finish(struct rgw_upload *up, struct rr_error *err);
int rgw_fleet_upload_complete(struct rgw_upload *up, char *out_global_id,
    size_t id_sz, struct rr_error *err);
void rgw_fleet_upload_abort(struct rgw_upload *up);

/*
 * Read through the fleet by the identifier handed out at reception.
 * The fleet resolves the identifier across all attached instances
 * (native on its origin instance, alias on the cutover target), opens a
 * pinned reader and returns it; the caller closes it with
 * rr_reader_close().  Works before, during and after cutover.
 */
struct rr_reader *rgw_fleet_open_reader(struct rgw_fleet *fleet,
    const char *global_id, struct rr_error *err);

#ifdef __cplusplus
}
#endif

#endif /* RELEASE_GATEWAY_H_INCLUDED */
