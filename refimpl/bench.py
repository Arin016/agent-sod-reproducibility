"""Benchmark harness for the reference evaluator (Section 7 of the report).

Protocol
  * every configuration runs in a fresh Python process (clean heap, honest peak RSS)
  * the input snapshot is generated from (params, seed), serialized to JSON on disk, and
    the measured "load" phase deserializes it; generation is not timed
  * 1 warm-up run is discarded, then R repeats are timed; we report median, min and max
  * engine phases (compile, closure, contexts, match, scope, subsume) are timed inside
    the engine; persistence is a lifecycle apply_run into a file-backed SQLite database
Usage
  python3 bench.py            # all experiments, writes results/bench.json and results/*.tex
  python3 bench.py --quick    # small sizes, for a smoke test
"""
from __future__ import annotations

import json
import os
import platform
import resource
import statistics
import subprocess
import sys
import tempfile
import time
from dataclasses import asdict, replace
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

from agentsod import gen  # noqa: E402
from agentsod.model import V1_TYPES, ALL_TYPES  # noqa: E402

REPEATS = int(os.environ.get("AGENTSOD_REPEATS", "9"))
SEED = 1


def base_params(n: int, **kw) -> gen.GenParams:
    p = gen.GenParams(agents=n, principals=max(50, n // 10), rules=100, vocab=2000,
                      records_per_agent=(2, 8), ents_per_principal=(2, 10),
                      connections=max(10, n // 20), credentials=max(5, n // 40), groups=20,
                      out_degree=0.6, functions_per_rule=(2, 3))
    return replace(p, **kw)


# --------------------------------------------------------------------------- worker
def worker(cfg: dict) -> dict:
    from agentsod.engine import Engine
    from agentsod.lifecycle import Store

    p = gen.GenParams(**{k: tuple(v) if isinstance(v, list) else v for k, v in cfg["params"].items()})
    snap = gen.snapshot(p, cfg.get("seed", SEED))
    rules = gen.rules(p, cfg.get("seed", SEED))
    tmp = Path(tempfile.mkdtemp())
    src = tmp / "snapshot.json"
    src.write_text(gen.to_json(snap))
    size = src.stat().st_size
    del snap
    rows = []
    for rep in range(REPEATS + 1):
        t0 = time.perf_counter()
        s = gen.from_json(src.read_text())
        t_load = time.perf_counter() - t0
        eng = Engine(s, rules)
        res = eng.run()
        t_persist = None
        if cfg.get("persist"):
            db = tmp / f"lc{rep}.db"
            st = Store(str(db))
            t1 = time.perf_counter()
            n = st.begin_run("t", "w")
            st.apply_run("t", n, "w", res)
            t_persist = time.perf_counter() - t1
            st.close()
        if rep == 0:
            continue  # warm-up
        row = {"load": t_load, **res.timings}
        if t_persist is not None:
            row["persist"] = t_persist
        rows.append(row)
    phases = rows[0].keys()
    summary = {k: {"median": statistics.median(r[k] for r in rows), "min": min(r[k] for r in rows),
                   "max": max(r[k] for r in rows)} for k in phases}
    return {"name": cfg["name"], "x": cfg["x"], "stats": res.stats, "timings": summary,
            "snapshot_bytes": size, "peak_rss_mb": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 2**20,
            "repeats": REPEATS}


def run_isolated(cfg: dict) -> dict:
    out = subprocess.run([sys.executable, "-I", "-W", "ignore", str(HERE / "bench.py"), "--worker",
                          json.dumps(cfg)], capture_output=True, text=True, check=True)
    return json.loads(out.stdout.strip().splitlines()[-1])


# --------------------------------------------------------------------------- experiments
def experiments(quick: bool):
    sizes = [1000, 2000] if quick else [1000, 2000, 5000, 10000, 20000, 50000, 100000]
    mid = 2000 if quick else 10000
    E = []
    for n in sizes:
        E.append(("E1_agents", n, base_params(n), {}))
    for r in ([10, 50] if quick else [10, 25, 50, 100, 200, 400]):
        E.append(("E2_rules", r, base_params(mid, rules=r), {}))
    for k in ([2, 3] if quick else [2, 3, 4, 5]):
        E.append(("E3_functions", k, base_params(mid, functions_per_rule=(k, k)), {}))
    dense_n = 2000 if quick else 5000      # dense graphs: finding volume grows with roots
    for d in ([0.5, 2.0] if quick else [0.5, 1.0, 2.0, 4.0, 8.0]):
        E.append(("E4_density", d, base_params(dense_n, out_degree=d), {}))
    for g in ([2, 20] if quick else [2, 20, 200, 2000]):
        E.append(("E5_groupsize", g, base_params(mid, connections=max(1, mid // g), credentials=max(1, mid // g)), {}))
    for n in ([2000] if quick else [10000, 50000]):
        E.append(("E6_v1_types", n, base_params(n, rule_types=V1_TYPES), {}))
        E.append(("E6_all_types", n, base_params(n, rule_types=ALL_TYPES), {}))
    for v in ([300] if quick else [2000, 600, 300, 150]):
        E.append(("E7_persist", v, base_params(mid, vocab=v), {"persist": True}))
    return E


def differential(n_instances: int) -> dict:
    from test_differential import PROFILES, summary  # type: ignore
    from agentsod import oracle
    from agentsod.engine import evaluate
    t0 = time.perf_counter()
    tot = dis = fnd = 0
    per = max(1, n_instances // len(PROFILES))
    for name, p in PROFILES.items():
        for seed in range(10_000, 10_000 + per):
            s, rs = gen.snapshot(p, seed), gen.rules(p, seed)
            e, o = summary(evaluate(s, rs)), oracle.evaluate(s, rs)
            tot += 1
            fnd += len(e)
            dis += e != o
    return {"instances": tot, "disagreements": dis, "findings": fnd, "seconds": time.perf_counter() - t0}


def environment() -> dict:
    hw = ""
    try:
        hw = subprocess.run(["system_profiler", "SPHardwareDataType"], capture_output=True, text=True).stdout
    except Exception:
        pass
    pick = lambda key: next((l.split(":", 1)[1].strip() for l in hw.splitlines() if key in l), "unknown")
    return {"machine": pick("Model Name"), "chip": pick("Chip"), "cores": pick("Total Number of Cores"),
            "memory": pick("Memory"), "os": platform.platform(), "python": platform.python_version(),
            "implementation": platform.python_implementation(), "repeats": REPEATS, "warmup": 1,
            "date": time.strftime("%Y-%m-%d")}


def main():
    if len(sys.argv) > 2 and sys.argv[1] == "--worker":
        print(json.dumps(worker(json.loads(sys.argv[2]))))
        return
    quick = "--quick" in sys.argv
    res_dir = HERE / "results"
    res_dir.mkdir(exist_ok=True)
    path = res_dir / ("bench_quick.json" if quick else "bench.json")
    partial = res_dir / (path.stem + ".partial.json")
    out = {"environment": environment(), "results": []}
    if partial.exists():                       # resume an interrupted run
        out["results"] = json.loads(partial.read_text())["results"]
    done = {(r["name"], r["x"]) for r in out["results"]}
    for name, x, p, extra in experiments(quick):
        if (name, x) in done:
            continue
        cfg = {"name": name, "x": x, "params": asdict(p), **extra}
        t0 = time.perf_counter()
        r = run_isolated(cfg)
        out["results"].append(r)
        partial.write_text(json.dumps(out, indent=1))   # save after every configuration
        print(f"{name:14s} x={x:<8} total={r['timings']['total']['median']*1000:9.1f} ms  "
              f"load={r['timings']['load']['median']*1000:8.1f} ms  findings={r['stats']['findings']:6d}  "
              f"rss={r['peak_rss_mb']:6.0f} MB  ({time.perf_counter()-t0:.0f}s)", flush=True)
    sys.path.insert(0, str(HERE / "tests"))
    out["differential"] = differential(200 if quick else 5000)
    print("differential", out["differential"], flush=True)
    path.write_text(json.dumps(out, indent=1))
    partial.unlink(missing_ok=True)


if __name__ == "__main__":
    main()
