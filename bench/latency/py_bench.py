"""Latency micro-bench for the Python guard: the per-request cost of guard.decide(info), the one call every adapter
(WSGI, ASGI, Django, Flask, FastAPI) makes per request. Not part of the Python package (it lives outside python/xdefend).

    python3 bench/latency/py_bench.py [--passes 50] [--warmup 10] [--out bench/latency/results-python.json]

Method: the same as bench/latency/js.mjs (read its header) and docs/LATENCY.md: the conformance corpus, one
long-lived guard (block, contain on, hints off, no reporter, other options default), the conformance decoys, an
injected clock (+60,000 ms per call), validation before and after timing, warm-up, then N passes timing each request
with the guard and then with a no-op of the same shape (the "guard off" baseline). Microseconds, rounded UP.
"""
import argparse
import hashlib
import json
import math
import os
import platform
import sys
import time
from datetime import datetime, timezone

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "python"))
import xdefend  # noqa: E402
from xdefend import create_decoy_guard, create_guard  # noqa: E402

ap = argparse.ArgumentParser()
ap.add_argument("--passes", type=int, default=50)
ap.add_argument("--warmup", type=int, default=10)
ap.add_argument("--out", default=os.path.join(ROOT, "bench", "latency", "results-python.json"))
a = ap.parse_args()

with open(os.path.join(ROOT, "conformance", "cases.json"), "rb") as f:
    raw = f.read()
cases = json.loads(raw)
D = cases["decoys"]
decoys = create_decoy_guard(routes=D["routes"], canaries=[{"decoyId": c["decoyId"], "sha256": c["sha256"]} for c in D["canaries"]], records=D["records"], block_seconds=0)
clock = [1_700_000_000_000.0]


def now():
    clock[0] += 60_000.0
    return clock[0]


guard = create_guard(mode="block", contain=True, hints=False, decoys=decoys, now=now)


def class_of(c):
    return "attack" if c["block"]["rule"] else ("decoy" if c["block"]["respond"] else "benign")


reqs = [(c["request"], c["block"], class_of(c), c["id"]) for c in cases["requests"]]


def same(d, w):
    if d.get("rule") != w["rule"]:
        return False
    dr, wr = d.get("respond"), w["respond"]
    if dr is None or wr is None:
        return dr is None and wr is None
    return dr.get("status") == wr.get("status") and dr.get("text") == wr.get("text")


def validate():
    bad = []
    for info, want, _cls, cid in reqs:
        d = guard.decide(dict(info))
        if not same(d, want):
            bad.append("%s: got %r want %r" % (cid, d, want))
    return bad


PASS = {"respond": None, "rule": None}


def off(_info):
    return PASS


def loadavg():
    try:
        return [round(x, 2) for x in os.getloadavg()]
    except OSError:
        return None


load0 = loadavg()
bad = validate()
if bad:
    sys.exit("validation failed before timing (%d):\n%s" % (len(bad), "\n".join(bad[:20])))

n = len(reqs)
G, B = [0.0] * (n * a.passes), [0.0] * (n * a.passes)
pc = time.perf_counter_ns
decide = guard.decide
for p in range(a.warmup + a.passes):
    k0, timed = (p - a.warmup) * n, p >= a.warmup
    for i in range(n):
        info = reqs[i][0]
        t0 = pc()
        decide(dict(info))
        t1 = pc()
        if timed:
            G[k0 + i] = (t1 - t0) / 1000.0
    for i in range(n):
        info = reqs[i][0]
        t0 = pc()
        off(dict(info))
        t1 = pc()
        if timed:
            B[k0 + i] = (t1 - t0) / 1000.0
bad = validate()
if bad:
    sys.exit("validation failed after timing (%d):\n%s" % (len(bad), "\n".join(bad[:20])))
load1 = loadavg()


def up(x):
    return math.ceil(x * 10) / 10


def stats(arr):
    s = sorted(arr)
    pct = lambda q: s[max(0, math.ceil(q * len(s)) - 1)]  # noqa: E731  nearest rank
    return {"n": len(s), "p50": pct(0.5), "p95": pct(0.95), "p99": pct(0.99), "max": s[-1], "mean": sum(s) / len(s)}


def rounded(st):
    return {k: (v if k == "n" else up(v)) for k, v in st.items()}


results = {}
for cls in ("all", "benign", "attack", "decoy"):
    idx = [i for i in range(n) if cls == "all" or reqs[i][2] == cls]
    gs = [G[p * n + i] for p in range(a.passes) for i in idx]
    bs = [B[p * n + i] for p in range(a.passes) for i in idx]
    g, b = stats(gs), stats(bs)
    results[cls] = {"guard": rounded(g), "baseline": rounded(b), "added": {k: up(g[k] - b[k]) for k in ("p50", "p95", "p99", "max", "mean")}}


def cpu_model():
    try:
        if sys.platform == "darwin":
            return os.popen("sysctl -n machdep.cpu.brand_string").read().strip() or platform.processor()
        with open("/proc/cpuinfo") as f:
            for line in f:
                if line.startswith("model name"):
                    return line.split(":", 1)[1].strip()
    except OSError:
        pass
    return platform.processor() or "unknown"


out = {
    "format": "xdefend-latency", "formatVersion": 1, "runtime": "python",
    "runtimeVersion": "%s %s" % (platform.python_implementation(), platform.python_version()), "guardVersion": xdefend.__version__,
    "call": "guard.decide(info)", "generatedAt": datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
    "machine": {"os": "%s %s" % (platform.system(), platform.release()), "arch": platform.machine(), "cpu": cpu_model(), "cores": os.cpu_count()},
    "loadAverage": {"before": load0, "after": load1},
    "corpus": {"file": "conformance/cases.json", "sha256": hashlib.sha256(raw).hexdigest(), "requests": n,
               "classes": {c: sum(1 for r in reqs if r[2] == c) for c in ("benign", "attack", "decoy")}},
    "options": {"mode": "block", "contain": True, "hints": False, "reporter": "none (console off)", "decoys": "conformance decoys, block_seconds 0",
                "clock": "injected, +60000 ms per decide call", "other": "defaults"},
    "method": {"warmupPasses": a.warmup, "timedPasses": a.passes, "timedCallsPerSide": n * a.passes, "timer": "time.perf_counter_ns()",
               "percentile": "nearest rank", "rounding": "up to 0.1 us", "added": "guard minus baseline at each percentile"},
    "validation": {"checked": n * 2, "mismatches": 0},
    "unit": "microseconds",
    "results": results,
    "requestsPerSecondOneCore": math.floor(1e6 / stats(G)["mean"]),
}
with open(a.out, "w") as f:
    f.write(json.dumps(out, indent=1) + "\n")
r = results
print("python: all p50 +%s us, p99 +%s us | benign p50 +%s us, p99 +%s us | %d req/s one core | load %s -> %s | %s" % (
    r["all"]["added"]["p50"], r["all"]["added"]["p99"], r["benign"]["added"]["p50"], r["benign"]["added"]["p99"],
    out["requestsPerSecondOneCore"], load0 and load0[0], load1 and load1[0], a.out))
