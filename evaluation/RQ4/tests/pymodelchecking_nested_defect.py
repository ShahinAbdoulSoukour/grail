"""
Minimal reproduction: pyModelChecking 1.3.4 mis-evaluates universally quantified LTL formulas whose
G operator contains a nested temporal operator. On a single state labelled {q} with a self-loop,
A(G(F q)) is trivially true, yet modelcheck returns no state; propositional bodies are correct.
Usage: python evaluation/RQ4/tests/pymodelchecking_nested_defect.py
"""
from pyModelChecking import Kripke, __version__
from pyModelChecking.CTLS import modelcheck

def lasso(labels):
    n = len(labels)
    return Kripke(S=list(range(n)), S0=[0], R=[(i, i + 1) for i in range(n - 1)] + [(n - 1, n - 1)],
                  L={i: set(l) for i, l in enumerate(labels)})

print("pyModelChecking", __version__)
for labels, formula, expected in [
    ([["q"]], "A(G(q))", [0]),
    ([["q"]], "A(G(F(q)))", [0]),
    ([[], ["x"], []], "A(G(t --> F(m)))", [0, 1, 2]),          # t never holds: vacuously true
    ([[], ["t"], ["m"]], "A(G(t --> F(m)))", [0, 1, 2]),
    ([["t"], [], []], "E(G(t --> F(m)))", [1, 2]),             # t at 0 never followed by m
    ([[], ["x"], []], "A(G(x --> not t))", [0, 1, 2]),
]:
    got = sorted(modelcheck(lasso(labels), formula))
    print(f"{'OK ' if got == expected else 'BAD'} {formula:24s} on {labels}: got {got}, expected {expected}")
