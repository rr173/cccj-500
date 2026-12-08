#!/usr/bin/env python3
"""
Cross-process resilience checks for the release_receiver channel layer.

Exercises the CLI end-to-end on a real storage directory:

  1. Four independent writer processes doing CAS retries on one channel
     while background `rrtool compact` and `rrtool gc` processes run.
  2. A partially written (torn) commit-log tail and a garbage tail:
     recovery keeps all confirmed state and the next legal transaction
     repairs/truncates the tail.
  3. `kill -9` of rrtool mid-reception of a large package, repeated:
     reopening stays healthy and a later valid reception succeeds.

Run with:  python3 -I tests/test_resilience.py
(The C integration suites live next to this file and are built by make.)
"""
import hashlib
import os
import random
import shutil
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
RR_DIR = os.path.dirname(HERE)
RRTOOL = os.path.join(RR_DIR, "rrtool")
FIXTURES = os.environ.get("RR_FIXTURES", "/tmp/rr-fixtures")
LA_LIBS = os.environ.get(
    "LA_LIBRARY_PATH", "/workspace/.la-build/.libs")

failures = []


def check(cond, msg):
    if cond:
        print("  ok " + msg)
    else:
        print("  FAIL " + msg)
        failures.append(msg)


def ensure_fixtures():
    if not os.path.exists(os.path.join(FIXTURES, "good.zip")):
        subprocess.run([sys.executable, "-I",
                       os.path.join(HERE, "make_fixtures.py"), FIXTURES],
                      check=True, stdout=subprocess.DEVNULL)


def env():
    e = dict(os.environ)
    if os.path.isdir(LA_LIBS):
        e["LD_LIBRARY_PATH"] = LA_LIBS + (
            ":" + e["LD_LIBRARY_PATH"] if e.get("LD_LIBRARY_PATH") else "")
    return e


def rr(*args, check_rc=True, timeout=120, input_text=None):
    p = subprocess.run([RRTOOL] + list(args), capture_output=True,
                       text=True, env=env(), timeout=timeout,
                       input=input_text)
    if check_rc and p.returncode != 0:
        raise AssertionError(
            "rrtool %s failed rc=%d\nstdout=%s\nstderr=%s"
            % (" ".join(args), p.returncode, p.stdout, p.stderr))
    return p


def channels(root):
    p = rr("channels", root)
    out = {}
    for line in p.stdout.splitlines():
        if not line.strip():
            continue
        name, rid = line.split("\t")[:2]
        out[name] = int(rid)
    return out


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


# ----------------------------------------------------------------------
# Test 1: multi-process CAS storm with background maintenance.
# ----------------------------------------------------------------------

def writer_worker(root, worker_id, rounds, counters):
    """Each worker flips `race` between 1 and 2 with CAS retries."""
    rng = random.Random(1000 + worker_id)
    commits = 0
    conflicts = 0
    for _ in range(rounds):
        for _attempt in range(200):
            cur = channels(root).get("race", 0)
            want = 2 if cur == 1 else 1
            p = rr("channel", root, "race", str(cur), str(want),
                   check_rc=False)
            if p.returncode == 0:
                commits += 1
                break
            if "RR_E_CONFLICT" in p.stderr:
                conflicts += 1
                time.sleep(rng.random() * 0.002)
                continue
            counters["errors"] += 1
            counters["last_error"] = p.stderr
            return
        else:
            counters["errors"] += 1
            counters["last_error"] = "CAS retries exhausted"
            return
    counters["commits"] += commits
    counters["conflicts"] += conflicts


def maintenance_loop(root, cmd, rounds, counters):
    for _ in range(rounds):
        p = rr(cmd, root, check_rc=False, timeout=60)
        if p.returncode != 0:
            counters["errors"] += 1
            counters["last_error"] = "%s: %s" % (cmd, p.stderr)
            return
        time.sleep(0.005)


def test_cross_process_storm(tmp):
    print("test_cross_process_storm")
    root = os.path.join(tmp, "storm")
    os.makedirs(root)
    m1 = os.path.join(root, "m1.tsv")
    m2 = os.path.join(root, "m2.tsv")
    with open(m1, "w") as f:
        f.write(rr("manifest", os.path.join(FIXTURES, "content")).stdout)
    with open(m2, "w") as f:
        f.write(rr("manifest", os.path.join(FIXTURES, "content2")).stdout)
    rr("receive", root, m1, os.path.join(FIXTURES, "good.zip"))
    rr("receive", root, m2, os.path.join(FIXTURES, "good2.zip"))
    rr("channel", root, "race", "0", "1")
    rr("channel", root, "a", "0", "1")
    rr("channel", root, "b", "0", "2")

    counters = {"commits": 0, "conflicts": 0, "errors": 0, "last_error": ""}
    procs = []
    # Background maintenance driven by this process via threads.
    import threading
    threads = [
        threading.Thread(target=maintenance_loop,
                         args=(root, "compact", 25, counters)),
        threading.Thread(target=maintenance_loop,
                         args=(root, "gc", 25, counters)),
    ]
    for t in threads:
        t.start()
    workers = []
    for wid in range(4):
        t = threading.Thread(target=writer_worker,
                              args=(root, wid, 25, counters))
        t.start()
        workers.append(t)
    for t in workers:
        t.join()
    for t in threads:
        t.join()

    check(counters["errors"] == 0,
          "all workers/maintenance succeeded (last=%s)"
          % counters["last_error"][:200])
    check(counters["commits"] == 100,
          "100 successful flips across 4 processes (got %d, %d conflicts)"
          % (counters["commits"], counters["conflicts"]))

    state = channels(root)
    check(state.get("a") == 1 and state.get("b") == 2,
          "stable channels a=1 b=2 (got %s)" % state)
    race = state.get("race")
    check(race in (1, 2), "race ends at 1 or 2 (got %s)" % race)

    # Content served through a fresh snapshot must match the release id.
    binp = subprocess.run([RRTOOL, "snapcat", root, "race", "a.txt"],
                          capture_output=True, env=env(), timeout=60)
    got = hashlib.sha256(binp.stdout).hexdigest()
    expect_dir = "content" if race == 1 else "content2"
    want = sha256_file(os.path.join(FIXTURES, expect_dir, "a.txt"))
    check(binp.returncode == 0 and got == want,
          "race channel content matches release %s (%s)" % (race, expect_dir))

    # A final compaction must leave the store readable and the log reclaimed.
    rr("compact", root)
    logp = os.path.join(root, "log", "commit.log")
    check(os.path.getsize(logp) == 0,
          "compaction reclaims commit log (%d bytes)"
          % os.path.getsize(logp))
    check(channels(root).get("race") == race,
          "race state survives final compaction")


# ----------------------------------------------------------------------
# Test 2: torn / garbage log tails.
# ----------------------------------------------------------------------

def crc32_ieee(data):
    import zlib
    return zlib.crc32(data) & 0xffffffff


def frame_commit_switch(seq, name, expect, target):
    payload = b""
    payload += (0).to_bytes(4, "little")          # flags
    payload += (0).to_bytes(4, "little")          # nadd
    payload += (1).to_bytes(4, "little")          # nops
    nb = name.encode()
    payload += len(nb).to_bytes(2, "little")
    payload += nb
    payload += expect.to_bytes(8, "little")
    payload += target.to_bytes(8, "little")
    hdr = b"RR1L"
    hdr += len(payload).to_bytes(4, "little")
    hdr += seq.to_bytes(8, "little")
    hdr += (1).to_bytes(4, "little")             # RR_LOG_COMMIT
    hdr += crc32_ieee(payload).to_bytes(4, "little")
    return hdr + payload


def test_torn_and_garbage_tails(tmp):
    print("test_torn_and_garbage_tails")
    root = os.path.join(tmp, "torn")
    os.makedirs(root)
    m1 = os.path.join(root, "m1.tsv")
    m2 = os.path.join(root, "m2.tsv")
    with open(m1, "w") as f:
        f.write(rr("manifest", os.path.join(FIXTURES, "content")).stdout)
    with open(m2, "w") as f:
        f.write(rr("manifest", os.path.join(FIXTURES, "content2")).stdout)
    rr("receive", root, m1, os.path.join(FIXTURES, "good.zip"))
    rr("receive", root, m2, os.path.join(FIXTURES, "good2.zip"))
    rr("channel", root, "test", "0", "1")
    rr("channel", root, "staging", "0", "2")

    logp = os.path.join(root, "log", "commit.log")
    good_size = os.path.getsize(logp)

    # 2a. Append only the first half of a valid switch record.
    frame = frame_commit_switch(999, "test", 1, 2)
    with open(logp, "ab") as f:
        f.write(frame[:24 + len(frame) // 4])
    st = channels(root)
    check(st.get("test") == 1 and st.get("staging") == 2,
          "partial frame ignored, confirmed state preserved (%s)" % st)

    # A new commit repairs the tail and succeeds.
    p = rr("channel", root, "test", "1", "2", check_rc=False)
    check(p.returncode == 0, "legal commit after torn tail: %s" % p.stderr)
    check(channels(root).get("test") == 2, "switch committed after repair")

    # Reopen in a fresh process and confirm durability.
    check(channels(root).get("test") == 2, "repaired state durable")

    # 2b. Append random garbage after the now-valid log; recovery stops
    #     at the garbage and the next commit truncates it.
    with open(logp, "ab") as f:
        f.write(os.urandom(37))
    st = channels(root)
    check(st.get("test") == 2, "garbage tail ignored")
    p = rr("channel", root, "staging", "2", "1", check_rc=False)
    check(p.returncode == 0, "commit after garbage tail: %s" % p.stderr)
    check(channels(root).get("staging") == 1, "staging switched")
    # The garbage bytes must have been truncated away.
    size_after = os.path.getsize(logp)
    check(size_after <= good_size + 400,
          "torn/garbage tail reclaimed on append (log %d bytes)"
          % size_after)


# ----------------------------------------------------------------------
# Test 3: kill -9 during a large reception.
# ----------------------------------------------------------------------

def make_big_package(dirpath):
    """Build a large-ish package + manifest in a fresh private dir."""
    os.makedirs(dirpath, exist_ok=True)
    content = os.path.join(dirpath, "content")
    os.makedirs(content, exist_ok=True)
    # 8 MiB of deterministic pseudo-random bytes plus a small file.
    big = bytearray()
    rng = random.Random(42)
    chunk = bytes(rng.getrandbits(8) for _ in range(1 << 16))
    with open(os.path.join(content, "big.bin"), "wb") as f:
        for _ in range(128):  # 8 MiB
            f.write(chunk)
    with open(os.path.join(content, "note.txt"), "wb") as f:
        f.write(b"large package note\n")
    m = rr("manifest", content)
    mpath = os.path.join(dirpath, "big.tsv")
    with open(mpath, "w") as f:
        f.write(m.stdout)
    import zipfile
    zpath = os.path.join(dirpath, "big.zip")
    with zipfile.ZipFile(zpath, "w", zipfile.ZIP_DEFLATED) as z:
        for name in ("big.bin", "note.txt"):
            z.write(os.path.join(content, name), name)
    return mpath, zpath


def test_kill_during_receive(tmp):
    print("test_kill_during_receive")
    pkgdir = os.path.join(tmp, "bigpkg")
    mpath, zpath = make_big_package(pkgdir)
    small_m = os.path.join(tmp, "small.tsv")
    with open(small_m, "w") as f:
        f.write(rr("manifest", os.path.join(FIXTURES, "content")).stdout)

    healthy_after = 0
    for i in range(10):
        root = os.path.join(tmp, "kill%d" % i)
        os.makedirs(root)
        e = env()
        e["RR_CHUNK"] = "4096"
        proc = subprocess.Popen([RRTOOL, "receive", root, mpath, zpath],
                                 stdout=subprocess.PIPE,
                                 stderr=subprocess.PIPE, env=e)
        time.sleep(random.Random(i).uniform(0.004, 0.09))
        proc.kill()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()

        # Reopening must always succeed and the store must be coherent.
        p = rr("channels", root, check_rc=False)
        if p.returncode != 0:
            check(False, "iteration %d: reopen after kill failed: %s"
                  % (i, p.stderr))
            continue
        p = rr("list", root, check_rc=False)
        if p.returncode != 0:
            check(False, "iteration %d: list after kill failed: %s"
                  % (i, p.stderr))
            continue
        # A later valid reception into the same store must succeed.
        p = rr("receive", root, small_m,
               os.path.join(FIXTURES, "good.zip"), check_rc=False)
        if p.returncode != 0:
            check(False, "iteration %d: good receive after kill failed: %s"
                  % (i, p.stderr))
            continue
        p = rr("list", root, check_rc=False)
        if p.returncode != 0 or "a.txt" not in p.stdout:
            check(False, "iteration %d: final list incoherent: %s"
                  % (i, p.stderr))
            continue
        healthy_after += 1

    check(healthy_after == 10,
          "all 10 kill iterations recovered and accepted a later package "
          "(%d/10)" % healthy_after)


# ----------------------------------------------------------------------
# Test 4: durable publish/subscribe across processes and crashes.
# ----------------------------------------------------------------------

def subread(root, name):
    """Return (seq, [(channel, expect, target), ...]) or (None, [])."""
    p = rr("subread", root, name)
    lines = [ln for ln in p.stdout.splitlines() if ln.strip()]
    if lines == ["empty"]:
        return None, []
    seq = None
    ops = []
    for ln in lines:
        parts = ln.split("\t")
        if parts[0] == "seq":
            seq = int(parts[1])
        else:
            ops.append((parts[0], int(parts[1]), int(parts[2])))
    return seq, ops


def subs(root):
    p = rr("subs", root)
    out = {}
    for line in p.stdout.splitlines():
        if not line.strip():
            continue
        name, cur = line.split("\t")[:2]
        out[name] = int(cur)
    return out


def frame_sub_ack(seq, name, acked):
    nb = name.encode()
    payload = len(nb).to_bytes(2, "little") + nb
    payload += acked.to_bytes(8, "little")
    hdr = b"RR1L"
    hdr += len(payload).to_bytes(4, "little")
    hdr += seq.to_bytes(8, "little")
    hdr += (4).to_bytes(4, "little")             # RR_LOG_SUB_ACK
    hdr += crc32_ieee(payload).to_bytes(4, "little")
    return hdr + payload


def test_pubsub_cross_process(tmp):
    print("test_pubsub_cross_process")
    root = os.path.join(tmp, "pubsub")
    os.makedirs(root)
    m1 = os.path.join(root, "m1.tsv")
    m2 = os.path.join(root, "m2.tsv")
    with open(m1, "w") as f:
        f.write(rr("manifest", os.path.join(FIXTURES, "content")).stdout)
    with open(m2, "w") as f:
        f.write(rr("manifest", os.path.join(FIXTURES, "content2")).stdout)
    rr("receive", root, m1, os.path.join(FIXTURES, "good.zip"))
    rr("receive", root, m2, os.path.join(FIXTURES, "good2.zip"))
    rr("subreg", root, "dist")

    # The distributor is offline while the channel is published twice.
    rr("channel", root, "ch", "0", "1")
    rr("channel", root, "ch", "1", "2")

    # GC in between must not reclaim the intermediate release.
    rr("gc", root)
    check(os.path.isdir(os.path.join(root, "rel-1")),
          "rel-1 kept for the pending first delivery")

    # It comes back and receives both batches in commit order.
    seq1, ops1 = subread(root, "dist")
    check(ops1 == [("ch", 0, 1)], "first offline batch is ch 0->1 (%s)"
          % (ops1,))

    # A distributor process killed between the read and the ack gets
    # the same batch redelivered on its next run.
    p = subprocess.Popen([RRTOOL, "subread", root, "dist"],
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                         env=env())
    time.sleep(0.01)
    p.kill()
    p.wait()
    seq1b, ops1b = subread(root, "dist")
    check(seq1b == seq1 and ops1b == ops1,
          "kill -9 before ack redelivers the same batch")

    # The pending view serves the intermediate release's content.
    binp = subprocess.run([RRTOOL, "subcat", root, "dist", "ch", "a.txt"],
                          capture_output=True, env=env(), timeout=60)
    want = sha256_file(os.path.join(FIXTURES, "content", "a.txt"))
    check(binp.returncode == 0 and
          hashlib.sha256(binp.stdout).hexdigest() == want,
          "pending view reads rel-1 content")

    # Acks that skip the pending batch are rejected; the right one works.
    p = rr("suback", root, "dist", str(seq1 + 1), check_rc=False)
    check(p.returncode != 0, "skipping ack rejected")
    rr("suback", root, "dist", str(seq1))
    rr("suback", root, "dist", str(seq1))  # idempotent retransmission
    seq2, ops2 = subread(root, "dist")
    check(ops2 == [("ch", 1, 2)], "second offline batch is ch 1->2 (%s)"
          % (ops2,))
    rr("suback", root, "dist", str(seq2))
    seq3, ops3 = subread(root, "dist")
    check(seq3 is None, "caught up after both acks")

    # A torn ack record appended to the log changes nothing, and the
    # next legal publish/ack truncates it.
    logp = os.path.join(root, "log", "commit.log")
    with open(logp, "ab") as f:
        f.write(frame_sub_ack(999, "dist", 12345)[:20])
    check(subs(root).get("dist") == seq2,
          "torn ack did not move the cursor (%s)" % subs(root))
    rr("channel", root, "ch", "2", "1")
    seq4, ops4 = subread(root, "dist")
    check(ops4 == [("ch", 2, 1)], "publish after torn ack delivered")
    rr("suback", root, "dist", str(seq4))

    # One more package: the previously delivered releases leave every
    # reference (channel, active, subscription) and must be reclaimed.
    m3 = os.path.join(root, "m3.tsv")
    with open(m3, "w") as f:
        f.write(rr("manifest", os.path.join(FIXTURES, "content2")).stdout)
    rr("receive", root, m3, os.path.join(FIXTURES, "good2.zip"))
    rr("channel", root, "ch", "1", "3")
    seq5, ops5 = subread(root, "dist")
    check(ops5 == [("ch", 1, 3)], "third publish delivered")
    rr("suback", root, "dist", str(seq5))

    # Maintenance frees everything once all subscribers caught up.
    rr("compact", root)
    check(os.path.getsize(logp) == 0, "commit log reclaimed")
    # The subread process killed above may have leaked its durable view
    # and reader pins; like a crashed reader's pin in the base receiver
    # they keep their target alive until the stale tokens are swept.
    pins = os.path.join(root, "pins")
    for tok in os.listdir(pins):
        if tok.startswith(("subv-", "reader-")):
            shutil.rmtree(os.path.join(pins, tok))
    rr("gc", root)
    check(not os.path.isdir(os.path.join(root, "rel-1")),
          "rel-1 reclaimed once unreferenced")
    check(not os.path.isdir(os.path.join(root, "rel-2")),
          "rel-2 reclaimed once unreferenced")
    check(os.path.isdir(os.path.join(root, "rel-3")),
          "rel-3 kept (channel + active)")
    rr("compact", root)  # reclaim the GC tombstone record as well
    check(os.path.getsize(logp) == 0, "commit log reclaimed after gc")
    check(subs(root).get("dist") == seq5,
          "subscriber position survives compaction")
    seq6, _ = subread(root, "dist")
    check(seq6 is None, "subscriber caught up at the end")


def main():
    ensure_fixtures()
    if not os.path.exists(RRTOOL):
        print("rrtool not built at %s" % RRTOOL, file=sys.stderr)
        return 2
    tmp = tempfile.mkdtemp(prefix="rr-resilience-")
    try:
        test_cross_process_storm(tmp)
        test_torn_and_garbage_tails(tmp)
        test_kill_during_receive(tmp)
        test_pubsub_cross_process(tmp)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    print("\n%d resilience failure(s)" % len(failures))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
