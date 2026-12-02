# Agent SoD reference implementation

Executable specification accompanying *Deterministic Segregation-of-Duties Evaluation for
Microsoft Copilot Studio Agents: A Complete Effective-Access Model*. Python 3.11 or later,
standard library only.

| Module | Report section | What it is |
|---|---|---|
| `agentsod/model.py` | 3.1, 3.6 | records, scopes (meet-semilattice), agents, principals, rules, the nine context types |
| `agentsod/conditions.py` | 3.2 | operator semantics, record-level binding, left-to-right fold |
| `agentsod/engine.py` | 3.3–3.6, 4, 6 | compile, SCC closure, contexts with completeness, match, scope search, subsumption, path evidence |
| `agentsod/lifecycle.py` | 5 | state machine, invariants I1–I5, per-tenant lease, SQLite store with append-only history |
| `agentsod/oracle.py` | 7.2 | brute-force evaluator of the definitions, for differential testing |
| `agentsod/gen.py` | 7.1 | deterministic generator (adversarial and realistic workloads), JSON round trip |
| `tests/` | 7.2 | fixtures for every case, differential tests, monotonicity property |
| `bench.py` | 7.3 | benchmark protocol (isolated processes, warm-up, repeats, phase timings) |
| `make_tables.py` | 7.3 | writes `../paper/results.tex` and `../paper/tables.tex` from `results/bench.json` |
| `lint_tex.py` | – | static checks of the LaTeX source (environments, braces, refs, cites, macros) |

## Reproduce

```bash
cd tests && python3 -m unittest            # fixtures + differential (AGENTSOD_DIFF_N=400 by default)
cd .. && python3 bench.py                   # full benchmark, writes results/bench.json (~15-25 min)
python3 make_tables.py && python3 lint_tex.py
```

Every measured number in the paper is generated from `results/bench.json` by `make_tables.py`.

## Scope

This Python research implementation uses synthetic data and verifies the lifecycle invariants with SQLite. Results in the report characterize this artifact.
