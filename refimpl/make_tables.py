"""Generate paper/results.tex (macros) and paper/tables.tex from results/bench.json.

Every measured number cited by the paper comes from here; nothing is typed by hand.
"""
from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
PAPER = HERE.parent / "paper"


def fmt_t(sec: float) -> str:
    if sec < 1.0:
        return f"{sec * 1000:.1f}\\,ms"
    return f"{sec:.2f}\\,s"


def fmt_n(n) -> str:
    return f"{int(n):,}".replace(",", "{,}")


def tex_escape(s: str) -> str:
    return (s.replace("\\", "\\textbackslash{}").replace("&", "\\&").replace("%", "\\%")
             .replace("_", "\\_").replace("#", "\\#"))


def pretty_os(s: str) -> str:
    # "macOS-26.7.3-arm64-arm-64bit-Mach-O" -> "macOS 26.7.3 (arm64)"
    parts = s.split("-")
    if len(parts) >= 3 and parts[0] == "macOS":
        return f"macOS {parts[1]} ({parts[2]})"
    return s


def med(r, k):
    t = r["timings"].get(k)
    return t["median"] if t else 0.0


def count_tests() -> int:
    sys.path.insert(0, str(HERE / "tests"))
    suite = unittest.defaultTestLoader.discover(str(HERE / "tests"), pattern="test_*.py")
    return suite.countTestCases()


def main():
    src = Path(sys.argv[1]) if len(sys.argv) > 1 else HERE / "results" / "bench.json"
    data = json.loads(src.read_text())
    env, res, diff = data["environment"], data["results"], data["differential"]
    by = {}
    for r in res:
        by.setdefault(r["name"], []).append(r)
    for v in by.values():
        v.sort(key=lambda r: r["x"])

    macros = {
        "DiffInstances": fmt_n(diff["instances"]),
        "DiffFindings": fmt_n(diff["findings"]),
        "DiffDisagreementsWord": "no" if diff["disagreements"] == 0 else fmt_n(diff["disagreements"]),
        "DiffDisagreementsCount": fmt_n(diff["disagreements"]),
        "EnvPython": tex_escape(f"{env['implementation']} {env['python']}"),
        "EnvMachine": tex_escape(env["machine"]),
        "EnvChip": tex_escape(env["chip"]),
        "EnvCores": tex_escape(env["cores"]),
        "EnvMemory": tex_escape(env["memory"]),
        "EnvOS": tex_escape(pretty_os(env["os"])),
        "EnvRepeats": str(env["repeats"]),
        "TestCount": str(count_tests()),
    }
    e1 = by["E1_agents"]
    big = e1[-1]
    macros["EOneMaxAgents"] = fmt_n(big["x"])
    macros["EOneMaxTotal"] = fmt_t(med(big, "total"))

    # ---- tables
    T = []
    T.append(r"""\begin{table}[t]
\centering\footnotesize\setlength{\tabcolsep}{4pt}
\begin{tabular}{@{}rrrrrrrrrr@{}}
\toprule
Agents & Load & Compile & Closure & Contexts & Match & Subsume & Engine & Findings & Peak RSS \\
 & & & & & + scope & + paths & total & (primary) & (MB) \\
\midrule""")
    for r in e1:
        T.append(" & ".join([
            fmt_n(r["x"]), fmt_t(med(r, "load")), fmt_t(med(r, "compile")), fmt_t(med(r, "closure")),
            fmt_t(med(r, "contexts")), fmt_t(med(r, "match") + med(r, "scope")),
            fmt_t(med(r, "subsume") + med(r, "paths")), fmt_t(med(r, "total")),
            f"{fmt_n(r['stats']['findings'])} ({fmt_n(r['stats']['primary'])})",
            f"{r['peak_rss_mb']:.0f}"]) + r" \\")
    T.append(r"""\bottomrule
\end{tabular}
\caption{E1: scaling with the number of agents (100 rules, all nine context types; medians of """ + str(env["repeats"]) + r""" runs). \emph{Engine total} excludes load. Principals, connections and credentials scale with the agent count as in the baseline.}
\label{tab:e1}
\end{table}""")

    T.append(r"""\begin{table}[t]
\centering\small
\begin{tabular}{@{}llrrrr@{}}
\toprule
Experiment & Setting & Engine total & Contexts & Findings & Primary \\
\midrule""")
    labels = {"E2_rules": ("E2 rules", "{} rules"), "E3_functions": ("E3 functions", "{} per rule"),
              "E4_density": ("E4 out-degree", "{} (5{{,}}000 agents)"), "E5_groupsize": ("E5 group size", "{} agents/group")}
    for key in ("E2_rules", "E3_functions", "E4_density", "E5_groupsize"):
        first = True
        for r in by.get(key, []):
            name, setting = labels[key]
            T.append(" & ".join([name if first else "", setting.format(r["x"]), fmt_t(med(r, "total")),
                                 fmt_n(r["stats"]["contexts"]), fmt_n(r["stats"]["findings"]),
                                 fmt_n(r["stats"]["primary"])]) + r" \\")
            first = False
        T.append(r"\addlinespace")
    T[-1] = r"\bottomrule"
    T.append(r"""\end{tabular}
\caption{E2--E5: sensitivity to one parameter at a time (baseline 10{,}000 agents unless noted; medians).}
\label{tab:e25}
\end{table}""")

    T.append(r"""\begin{table}[t]
\centering\small
\begin{tabular}{@{}lrrrrr@{}}
\toprule
Setting & Engine total & Contexts & Candidates & Findings & Primary \\
\midrule""")
    for n in sorted({r["x"] for r in by.get("E6_v1_types", [])}):
        for key, lab in (("E6_v1_types", "five types"), ("E6_all_types", "nine types")):
            r = next(x for x in by[key] if x["x"] == n)
            T.append(" & ".join([f"{fmt_n(n)} agents, {lab}", fmt_t(med(r, "total")),
                                 fmt_n(r["stats"]["contexts"]), fmt_n(r["stats"]["candidates"]),
                                 fmt_n(r["stats"]["findings"]), fmt_n(r["stats"]["primary"])]) + r" \\")
    T.append(r"""\midrule
Vocabulary (10{,}000 agents) & Engine total & & & Findings & Persist \\
\midrule""")
    for r in by.get("E7_persist", []):
        T.append(" & ".join([f"{fmt_n(r['x'])} operations", fmt_t(med(r, "total")), "", "",
                             fmt_n(r["stats"]["findings"]), fmt_t(med(r, "persist"))]) + r" \\")
    T.append(r"""\bottomrule
\end{tabular}
\caption{E6: cost of the completeness extension: the same rules evaluated in the five earlier context types (with the transitive chain and defined invoker inputs of this specification) and in all nine. E7: lifecycle persistence of a first run (all findings opened, one SQLite transaction); a smaller vocabulary yields more findings.}
\label{tab:e67}
\end{table}""")
    (PAPER / "tables.tex").write_text("\n".join(T) + "\n")

    # ---- narrative, computed from the same data
    small = e1[0]
    ratio_n = big["x"] / small["x"]
    ratio_t = med(big, "total") / med(small, "total")
    load_share = med(big, "load") / (med(big, "load") + med(big, "total"))
    s = []
    s.append(f"Engine time grows from {fmt_t(med(small, 'total'))} at {fmt_n(small['x'])} agents to "
             f"{fmt_t(med(big, 'total'))} at {fmt_n(big['x'])} agents ({ratio_t:.0f}$\\times$ for "
             f"{ratio_n:.0f}$\\times$ the agents), with peak memory {big['peak_rss_mb']:.0f}\\,MB "
             f"(Table~\\ref{{tab:e1}}).")
    load_more = [r for r in e1 if med(r, "load") > med(r, "total")]
    if len(load_more) == len(e1):
        s.append(f"Deserializing the snapshot costs more than evaluating it at every size "
                 f"({100 * load_share:.0f}\\% of load plus evaluation at {fmt_n(big['x'])} agents), so input "
                 f"acquisition rather than evaluation bounds an end-to-end run.")
    else:
        s.append(f"Loading the snapshot accounts for {100 * load_share:.0f}\\% of load plus evaluation at "
                 f"{fmt_n(big['x'])} agents.")
    if "E6_v1_types" in by:
        n = max(r["x"] for r in by["E6_v1_types"])
        a = next(x for x in by["E6_v1_types"] if x["x"] == n)
        b = next(x for x in by["E6_all_types"] if x["x"] == n)
        s.append(f"At {fmt_n(n)} agents, evaluating all nine context types instead of the earlier five raises engine "
                 f"time from {fmt_t(med(a, 'total'))} to {fmt_t(med(b, 'total'))} and primary findings from "
                 f"{fmt_n(a['stats']['primary'])} to {fmt_n(b['stats']['primary'])}. Every additional primary finding is a "
                 f"violation that no earlier context explains (Table~\\ref{{tab:e67}}); the size of the gap reflects this "
                 f"synthetic workload, in which owners and invokers are assigned at random, and is not an estimate for real "
                 f"inventories.")
    if "E4_density" in by:
        d = by["E4_density"]
        s.append(f"Graph density is the stress case. As the mean out-degree rises from {d[0]['x']} to {d[-1]['x']}, "
                 f"invocation cycles merge into a giant component whose every root reaches nearly every capability, "
                 f"so total findings grow from {fmt_n(d[0]['stats']['findings'])} to {fmt_n(d[-1]['stats']['findings'])} "
                 f"while primary findings stay between {fmt_n(min(x['stats']['primary'] for x in d))} and "
                 f"{fmt_n(max(x['stats']['primary'] for x in d))}, and engine time reaches {fmt_t(med(d[-1], 'total'))} "
                 f"(Table~\\ref{{tab:e25}}). Subsumption is what keeps such inventories reviewable; persisting only "
                 f"primary findings bounds lifecycle volume by the number of distinct explanations rather than by the "
                 f"number of roots.")
    if "E2_rules" in by:
        r2 = by["E2_rules"]
        s.append(f"Engine time grows from {fmt_t(med(r2[0], 'total'))} to {fmt_t(med(r2[-1], 'total'))} as rules "
                 f"increase from {r2[0]['x']} to {r2[-1]['x']}; context construction does not depend on rules, and "
                 f"the bitmask test keeps per-rule matching proportional to the number of distinct context masks.")
    if "E3_functions" in by:
        f3 = by["E3_functions"]
        s.append(f"More functions per rule make rules stricter: findings fall from {fmt_n(f3[0]['stats']['findings'])} "
                 f"with {f3[0]['x']} functions to {fmt_n(f3[-1]['stats']['findings'])} with {f3[-1]['x']}, while engine time "
                 f"rises from {fmt_t(med(f3[0], 'total'))} to {fmt_t(med(f3[-1], 'total'))} because every function adds "
                 f"a bit to compile and test.")
    if "E5_groupsize" in by:
        g5 = by["E5_groupsize"]
        lo = min(med(r, "total") for r in g5)
        hi = max(med(r, "total") for r in g5)
        s.append(f"Group size has little effect ({fmt_t(lo)} to {fmt_t(hi)} from {g5[0]['x']} to {fmt_n(g5[-1]['x'])} "
                 f"agents per group): each group is one context with a precomputed mask, and its member set is built "
                 f"only if the mask contains a rule's mask.")
    if "E7_persist" in by:
        p = max(by["E7_persist"], key=lambda r: r["stats"]["findings"])
        s.append(f"Persisting a first run of {fmt_n(p['stats']['findings'])} findings, with one history row each, "
                 f"takes {fmt_t(med(p, 'persist'))} in one SQLite transaction.")
    macros["EvalNarrative"] = " ".join(s)

    out = ["% generated by refimpl/make_tables.py from refimpl/results/bench.json -- do not edit"]
    for k, v in macros.items():
        out.append(f"\\newcommand{{\\{k}}}{{{v}}}")
    (PAPER / "results.tex").write_text("\n".join(out) + "\n")
    print("wrote", PAPER / "results.tex", PAPER / "tables.tex")


if __name__ == "__main__":
    main()
