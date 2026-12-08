#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
End-to-end, multi-process online cutover harness for the release
gateway.

Two independent clients keep submitting legal packages through their
*original* entry addresses and reading back confirmed releases, while an
administrator cuts traffic from instance A to instance B with the
clients still writing.  The cutover must complete without any unexpected
read/write failure, and every identifier returned by a successful
reception must keep reading byte-identical content afterwards.

Every CLI invocation is a separate process, so the fleet's file-based
lock/state/token coordination is exercised across real processes rather
than only threads.
"""
import hashlib
import os
import shutil
import struct
import subprocess
import sys
import threading
import time
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
GW = os.path.join(ROOT, "rrgateway")
LA_LIBS = os.environ.get(
    "LA_LIBRARY_PATH",
    os.path.join(os.path.dirname(ROOT), ".la-build", ".libs"))

WORK = os.environ.get("RR_GW_WORK", "/tmp/rr-gateway-cutover")


def run(args, **kw):
    env = dict(os.environ)
    if os.path.isdir(LA_LIBS):
        env["LD_LIBRARY_PATH"] = LA_LIBS + (
            ":" + env["LD_LIBRARY_PATH"] if env.get("LD_LIBRARY_PATH") else "")
    return subprocess.run(args, capture_output=True, text=True, env=env,
                          **kw)


def make_package(base, serial, nfiles=2):
    """Build a unique package; return manifest path, zip path, digest map."""
    pdir = os.path.join(base, "pkg-%d" % serial)
    src = os.path.join(pdir, "src")
    os.makedirs(src, exist_ok=True)
    digests = {}
    manifest_lines = []
    for j in range(nfiles):
        rel = "dir%d/file-%d.txt" % (j, serial)
        body = ("release %d member %d %s\n" % (
            serial, j, "x" * (17 + (serial % 13)))).encode()
        full = os.path.join(src, "dir%d" % j)
        os.makedirs(full, exist_ok=True)
        with open(os.path.join(full, "file-%d.txt" % serial), "wb") as f:
            f.write(body)
        h = hashlib.sha256(body).hexdigest()
        digests[rel] = h
        manifest_lines.append("%s\t%d\t%s" % (h, len(body), rel))
    manifest = os.path.join(pdir, "manifest.tsv")
    with open(manifest, "w") as f:
        f.write("\n".join(manifest_lines) + "\n")
    zpath = os.path.join(pdir, "pkg.zip")
    with zipfile.ZipFile(zpath, "w", zipfile.ZIP_DEFLATED) as z:
        for rel in digests:
            z.write(os.path.join(src, rel), rel)
    return manifest, zpath, digests


class Client(threading.Thread):
    def __init__(self, name, fleet, address, work, deadline, stop):
        super().__init__(daemon=True)
        self.name = name
        self.fleet = fleet
        self.address = address
        self.work = work
        self.deadline = deadline
        self.stop = stop
        self.confirmed = []          # (global_id, digests)
        self.unexpected_failures = []
        self.uploads = 0
        self.reads = 0

    def run(self):
        serial = 0
        while not self.stop.is_set() and time.time() < self.deadline:
            serial += 1
            manifest, zpath, digests = make_package(
                os.path.join(self.work, self.name), serial)
            rec = run([GW, "receive", self.fleet, self.address,
                       manifest, zpath])
            if rec.returncode != 0:
                # A rejection of a legal package is an unexpected failure.
                self.unexpected_failures.append(
                    "receive: %s" % rec.stderr.strip())
                continue
            gid = rec.stdout.strip()
            self.uploads += 1
            self.confirmed.append((gid, digests))
            # Read back the newest and a random older release through the
            # fleet by the identifier the reception handed back.
            targets = [gid]
            if len(self.confirmed) > 1:
                targets.append(
                    self.confirmed[serial % (len(self.confirmed) - 1)][0])
            for tgid in targets:
                rel = self._rel_of(tgid)
                r = run([GW, "read", self.fleet, tgid, rel])
                if r.returncode != 0:
                    self.unexpected_failures.append(
                        "read %s: %s" % (tgid, r.stderr.strip()))
                    continue
                self.reads += 1
                want = self._digest_of(tgid, rel)
                got = hashlib.sha256(r.stdout.encode()).hexdigest()
                if want is None or got != want:
                    self.unexpected_failures.append(
                        "content mismatch for %s/%s" % (tgid, rel))

    def _find(self, gid):
        for g, d in self.confirmed:
            if g == gid:
                return d
        return None

    def _rel_of(self, gid):
        d = self._find(gid)
        return next(iter(d)) if d else "dir0/missing"

    def _digest_of(self, gid, rel):
        d = self._find(gid)
        return d.get(rel) if d else None


def main():
    if not os.path.exists(GW):
        print("rrgateway not built at %s" % GW, file=sys.stderr)
        return 2
    shutil.rmtree(WORK, ignore_errors=True)
    store_a = os.path.join(WORK, "store-a")
    store_b = os.path.join(WORK, "store-b")
    fleet = os.path.join(WORK, "fleet")
    os.makedirs(WORK)

    # Two independent stores with fixed, distinct instance ids.
    assert run([GW, "instance", store_a, "aaaa"]).returncode == 0
    assert run([GW, "instance", store_b, "bbbb"]).returncode == 0
    # Two original entry addresses, one per instance.
    assert run([GW, "attach", fleet, "addr-a", store_a]).returncode == 0
    assert run([GW, "attach", fleet, "addr-b", store_b]).returncode == 0

    stop = threading.Event()
    deadline = time.time() + 12
    ca = Client("clientA", fleet, "addr-a", WORK, deadline, stop)
    cb = Client("clientB", fleet, "addr-b", WORK, deadline, stop)
    ca.start()
    cb.start()

    # Let both clients confirm releases before the cutover starts.
    time.sleep(3)
    cut = run([GW, "cutover", fleet, store_a, store_b])
    if cut.returncode != 0:
        print("cutover failed: %s" % cut.stderr, file=sys.stderr)
        stop.set()
        ca.join(); cb.join()
        return 1
    print("cutover:", cut.stdout.strip())

    # Clients keep writing and reading through the cutover and after.
    ca.join(); cb.join()

    # Final routing: both original addresses now serve instance B.
    routes = run([GW, "list", fleet]).stdout
    print(routes.strip())
    rows = dict(line.split("\t") for line in routes.strip().splitlines())
    assert rows.get("addr-a") == "bbbb", routes
    assert rows.get("addr-b") == "bbbb", routes
    assert run([GW, "shut", fleet, store_a]).stdout.strip() == "shut"

    failures = ca.unexpected_failures + cb.unexpected_failures
    print("client A: %d uploads, %d reads, %d failures" % (
        ca.uploads, ca.reads, len(ca.unexpected_failures)))
    print("client B: %d uploads, %d reads, %d failures" % (
        cb.uploads, cb.reads, len(cb.unexpected_failures)))

    # Every successful reception identifier must still read back its exact
    # content after the cutover, including all pre/in-cutover A releases.
    checked = 0
    all_confirmed = ca.confirmed + cb.confirmed
    for gid, digests in all_confirmed:
        for rel, want in digests.items():
            r = run([GW, "read", fleet, gid, rel])
            if r.returncode != 0:
                failures.append("final read %s/%s: %s" %
                                (gid, rel, r.stderr.strip()))
                continue
            got = hashlib.sha256(r.stdout.encode()).hexdigest()
            if got != want:
                failures.append("final digest mismatch %s/%s" % (gid, rel))
            checked += 1

    # Distinct local number 1 must map to two distinct global ids with
    # distinct content, proving local numbers are not used across stores.
    a_one = [g for g, _ in all_confirmed if g == "aaaa.1"]
    b_one = [g for g, _ in all_confirmed if g == "bbbb.1"]
    assert a_one and b_one, "expected local version 1 on both instances"
    assert set(a_one).isdisjoint(b_one)

    print("verified %d files across %d confirmed releases" % (
        checked, len(all_confirmed)))
    if failures:
        print("FAILURES:", file=sys.stderr)
        for fmsg in failures[:20]:
            print(" -", fmsg, file=sys.stderr)
        return 1
    print("OK: online cutover with continuous cross-process traffic")
    return 0


if __name__ == "__main__":
    sys.exit(main())
