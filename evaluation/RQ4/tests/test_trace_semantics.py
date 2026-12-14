"""
Independent check of GRAIL's direct trace semantics (runtime/direct_trace_ltl_status).

A finite trace w = s0..sn is read as the infinite word s0..sn sn sn ... (final-state stuttering).
For each formula shape of the supported fragment, this test evaluates the formula with a textbook
recursive LTL evaluator over that lasso word (written independently of the runtime) and compares the
set of satisfying positions with the runtime on random traces.

Usage: python evaluation/RQ4/tests/test_trace_semantics.py [n_traces]
"""
import importlib.util
import random
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
spec = importlib.util.spec_from_file_location("grail", ROOT / "runtime" / "security_reasoning_grail_pymodelchecking.py")
G = importlib.util.module_from_spec(spec); spec.loader.exec_module(G)

# --- independent LTL over the lasso s0..sn (sn)^omega -------------------------------------
def holds(f, w, i):
    n = len(w) - 1
    i = min(i, n)                                  # positions beyond n are copies of sn
    op = f[0]
    if op == "ap":  return f[1] in w[i]
    if op == "not": return not holds(f[1], w, i)
    if op == "or":  return holds(f[1], w, i) or holds(f[2], w, i)
    if op == "and": return holds(f[1], w, i) and holds(f[2], w, i)
    if op == "imp": return (not holds(f[1], w, i)) or holds(f[2], w, i)
    if op == "G":   return all(holds(f[1], w, j) for j in range(i, n + 1))
    if op == "F":   return any(holds(f[1], w, j) for j in range(i, n + 1))
    if op == "U":                                   # strong until; suffix beyond n repeats sn
        for j in range(i, n + 1):
            if holds(f[2], w, j): return True
            if not holds(f[1], w, j): return False
        return False
    raise ValueError(op)

CASES = [  # (runtime formula, independent AST)
    ("G(p -> !q)",            ("G", ("imp", ("ap", "p"), ("not", ("ap", "q"))))),
    ("G(p -> q)",             ("G", ("imp", ("ap", "p"), ("ap", "q")))),
    ("G(p -> F(q))",          ("G", ("imp", ("ap", "p"), ("F", ("ap", "q"))))),
    ("G(p -> (!q U r))",      ("G", ("imp", ("ap", "p"), ("U", ("not", ("ap", "q")), ("ap", "r"))))),
]

def main(n_traces=5000, seed=7):
    rng = random.Random(seed)
    disagreements = 0
    for _ in range(n_traces):
        length = rng.randint(1, 12)
        w = [{a for a in "pqr" if rng.random() < 0.35} for _ in range(length)]
        steps = [{"step": k, "facts": {a: (a in s) for a in "pqr"}} for k, s in enumerate(w)]
        for text, ast in CASES:
            status, satisfying, _ = G.direct_trace_ltl_status(steps, text)
            expected = [k for k in range(length) if holds(ast, w, k)]
            exp_status = "SATISFIED" if 0 in expected else "VIOLATED"
            if sorted(satisfying) != expected or status != exp_status:
                disagreements += 1
                if disagreements <= 5:
                    print("DISAGREE", text, w, satisfying, expected)
    total = n_traces * len(CASES)
    print(f"{total - disagreements}/{total} verdict sets agree ({n_traces} random traces x {len(CASES)} formula shapes)")
    return disagreements == 0

if __name__ == "__main__":
    sys.exit(0 if main(int(sys.argv[1]) if len(sys.argv) > 1 else 5000) else 1)
