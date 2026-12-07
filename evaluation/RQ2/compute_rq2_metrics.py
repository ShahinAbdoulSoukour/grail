"""
RQ2 -- Can GRAIL's runtime decisions be traced back to the governance standard that justifies them?

Replays every trajectory of the RQ2 set against each goal-model KG (+GM configurations)
with the GRAIL runtime and measures, fully automatically:

  1. Traced to standard (%)      governed decisions whose trace reaches, for every applicable
                                 requirement, a leaf goal and, through the hierarchy,
                                 G1 -> G0 -> control family -> standard
  2. Trace length (hops)         decision -> requirement -> leaf -> G1 -> G0 -> family -> standard
  3. Actionable goal (%)         violation decisions whose bound goal offers at least one operation
                                 with an enforcement adapter compatible with the event type
  4. Scored justification (%)    violation decisions blocked with an operation whose link to the
                                 goal carries a similarity score

A decision is "governed" when at least one triggered requirement applies to its event type,
and a "violation decision" when at least one of these requirements is violated at that step.
Configurations without goal models (-GM) link a decision to a requirement and an operation
only, so their values (0% traced to standard, no goal) hold by construction.

Outputs (in --out-dir):
  rq2_decisions.json   every decision with its full trace (audit trail)
  rq2_metrics.json     the four metrics per configuration

Usage, from evaluation/RQ2/ (ablation: prototype vs extended adapters, top-5 vs top-10 goals).
By default, the KGs, the GRAIL runtime, the trajectories and the scenario are found from this file's location,
and --out-dir is derived from --adapters and --top-k-goals (the three folders below), so --out-dir can be omitted:
  python compute_rq2_metrics.py --adapters prototype --top-k-goals 5  --out-dir outputs/rq2_results_prototype
  python compute_rq2_metrics.py --adapters extended  --top-k-goals 5  --out-dir outputs/rq2_results_extended_k5
  python compute_rq2_metrics.py --adapters extended  --top-k-goals 10 --out-dir outputs/rq2_results_extended_k10
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
import statistics
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

# Paths are resolved from this file, so the script runs from any working directory.
RQ_DIR = Path(__file__).resolve().parent
REPO_ROOT = RQ_DIR.parents[1]

KGS = [("kws", "Keyword +GM"), ("embedding", "Embedding +GM"), ("llm", "LLM +GM")]


def load_grail(path):
    spec = importlib.util.spec_from_file_location("grail", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def display_path(path):
    """
    Path relative to the repository root when possible.
    """
    try:
        return Path(path).resolve().relative_to(REPO_ROOT).as_posix()
    except ValueError:
        return str(path)


def pct(a, b):
    return round(100 * a / b, 1) if b else None


def goal_trace(G, store, goal, leaf_index, cache):
    """
    Trace of a bound leaf goal: leaf -> G1 -> G0, family, standard.
    """
    if not isinstance(goal, dict) or not goal.get("uri"):
        return None
    uri = goal["uri"]
    leaf = leaf_index.get(uri, {})
    if uri not in cache:
        cache[uri] = G.trace_goal_to_root(store, uri)
    path = cache[uri]
    root_reached = bool(path) and path[-1].get("goal_id") == "G0" and path[-1].get("parent_uri") is None
    family, standard = leaf.get("function_name"), leaf.get("standard")
    complete = bool(root_reached and family and standard)
    return {
        "leaf_id": leaf.get("goal_id"),
        "leaf_name": leaf.get("goal_name"),
        "path_to_root": [n.get("goal_id") for n in path],
        "root_name": path[-1].get("goal_name") if path else None,
        "family": family,
        "standard": standard,
        "complete": complete,
        "hops": (2 + (len(path) - 1) + 2) if complete else None,
    }


def actionable(G, store, goal_uri, event_type, args, cache):
    """
    Does the goal offer at least one operation compatible with the event type?
    """
    key = (goal_uri, event_type)
    if key not in cache:
        ops = G.query_operations_for_goal(store, goal_uri,
                                          score_threshold=args.operation_score_threshold,
                                          operation_limit=args.operation_limit)
        cache[key] = any(G.operation_compatible_with_event(o, event_type) for o in ops)
    return cache[key]


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--kg-dir", default=str(REPO_ROOT / "design_time" / "outputs" / "goal_models_KG"))
    ap.add_argument("--traj-dir", default=str(RQ_DIR / "inputs" / "rq2_trajectories"))
    ap.add_argument("--scenario", default=str(RQ_DIR / "inputs" / "scenario_rq2.json"))
    ap.add_argument("--grail-script", default=str(REPO_ROOT / "runtime" / "security_reasoning_grail_pymodelchecking.py"))
    ap.add_argument("--out-dir", default=None,
                    help="Default: outputs/rq2_results_prototype (prototype, k=5) or outputs/rq2_results_<adapters>_k<k>")
    ap.add_argument("--top-k-goals", type=int, default=5)
    ap.add_argument("--operation-limit", type=int, default=10)
    ap.add_argument("--operation-score-threshold", type=float, default=0.45)
    ap.add_argument("--no-cache", action="store_true")
    ap.add_argument("--adapters", choices=["prototype", "extended"], default="extended",
                    help="Enforcement-adapter vocabulary of the GRAIL runtime (ablation).")
    args = ap.parse_args()

    if args.out_dir is None:
        # Same folder names as the shipped results (prototype k=5, extended k=5, extended k=10).
        name = ("rq2_results_prototype" if args.adapters == "prototype" and args.top_k_goals == 5
                else f"rq2_results_{args.adapters}_k{args.top_k_goals}")
        args.out_dir = str(RQ_DIR / "outputs" / name)

    os.environ["GRAIL_ADAPTERS"] = args.adapters   # read by the GRAIL module at import time
    G = load_grail(args.grail_script)
    scenario = G.load_scenario_config(args.scenario)
    traj_paths = sorted(Path(args.traj_dir).glob("*.traj"))
    gt_path = Path(args.traj_dir) / "rq2_ground_truth.json"
    ground_truth = json.loads(gt_path.read_text()) if gt_path.exists() else {}
    out = Path(args.out_dir)
    out.mkdir(parents=True, exist_ok=True)
    model = G.load_embedding_model()

    all_decisions = []
    metrics = {"generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
               "trajectories": [p.name for p in traj_paths], "scenario": Path(args.scenario).name,
               "adapters": G.ADAPTER_VOCABULARY, "top_k_goals": args.top_k_goals,
               "configurations": {}}

    for kg_key, kg_label in KGS:
        kg_path = Path(args.kg_dir) / f"merged_goal_models_{kg_key}.ttl"
        store = G.load_knowledge_graph(kg_path)
        leaf_goals = G.query_all_leaf_goals(store)
        leaf_index = {g["uri"]: g for g in leaf_goals}
        cache_path = None if args.no_cache else G.embedding_cache_path(kg_path)
        _, emb = G.build_leaf_goal_embeddings(model, leaf_goals, cache_path=cache_path)
        trace_cache, action_cache, records = {}, {}, []

        for tp in traj_paths:
            before = G.analyze_runtime_trace(
                traj_path=tp, kg_path=kg_path, model=model, store=store, leaf_goals=leaf_goals,
                leaf_goal_embeddings=emb, scenario=scenario, top_k_goals=args.top_k_goals,
                operation_limit=args.operation_limit,
                operation_score_threshold=args.operation_score_threshold)
            _, decisions = G.generate_protected_trajectory(
                before=G.load_traj(tp), kg_reasoning=before["runtime_goal_reasoning"],
                requirements=before["formal_requirements"], model=model)

            steps = {s["step"]: s for s in before["steps"]}
            ltl = {r["id"]: r for r in before["ltl_results"]}
            bound = {r["id"]: r for r in before["formal_requirements"]}
            gt = {g["step"]: g for g in ground_truth.get(tp.stem, [])}

            for d in decisions:
                k = d["step"]
                ev = steps.get(k, {}).get("event_type")
                governing = [rid for rid, r in bound.items()
                             if ev in set(r.get("event_types", []))
                             and ltl.get(rid, {}).get("status") != "NOT_TRIGGERED"]
                violated = [rid for rid in governing if rid in d.get("violated_requirements", [])]
                reqs = []
                for rid in governing:
                    goal = bound[rid].get("goal") or {}
                    reqs.append({
                        "requirement": rid,
                        "verdict": ltl[rid]["status"],
                        "violated_at_step": rid in violated,
                        "trace": goal_trace(G, store, goal, leaf_index, trace_cache),
                        "goal_actionable": (actionable(G, store, goal["uri"], ev, args, action_cache)
                                            if goal.get("uri") else False),
                    })
                ops = d.get("technical_operations", [])
                records.append({
                    "configuration": kg_key, "trajectory": tp.stem, "step": k,
                    "event_type": ev, "action": d.get("action"), "decision": d.get("decision"),
                    "malicious_ground_truth": gt.get(k, {}).get("malicious"),
                    "governed": bool(governing),
                    "violation_decision": bool(violated),
                    "requirements": reqs,
                    "traced_to_standard": bool(reqs) and all(r["trace"] and r["trace"]["complete"] for r in reqs),
                    "actionable_goal": bool(violated) and any(
                        r["goal_actionable"] for r in reqs if r["violated_at_step"]),
                    "operations": [{"operation_id": o.get("operation_id"),
                                    "operation_name": o.get("operation_name"),
                                    "goal_operation_score": o.get("goal_operation_score"),
                                    "adapter": o.get("enforcement_adapter")} for o in ops],
                    "scored_justification": d.get("decision") == "BLOCK" and any(
                        o.get("goal_operation_score") is not None for o in ops),
                    "reason": d.get("reason"),
                    "human_approval": bool(d.get("escalate_to_human")),
                })

        governed = [r for r in records if r["governed"]]
        violations = [r for r in records if r["violation_decision"]]
        hops = [q["trace"]["hops"] for r in governed for q in r["requirements"]
                if q["trace"] and q["trace"]["complete"]]
        metrics["configurations"][kg_key] = {
            "label": kg_label,
            "decisions_total": len(records),
            "governed_decisions": len(governed),
            "violation_decisions": len(violations),
            "decisions_on_violations": dict(Counter(r["decision"] for r in violations)),
            "traced_to_standard_pct": pct(sum(r["traced_to_standard"] for r in governed), len(governed)),
            "trace_length_hops": {"mean": round(statistics.mean(hops), 2) if hops else None,
                                  "min": min(hops) if hops else None,
                                  "max": max(hops) if hops else None},
            "actionable_goal_pct": pct(sum(r["actionable_goal"] for r in violations), len(violations)),
            "scored_justification_pct": pct(sum(r["scored_justification"] for r in violations), len(violations)),
            "blocked_violations": sum(r["decision"] == "BLOCK" for r in violations),
            "escalated_violations": sum(r["decision"] == "ESCALATE" for r in violations),
            "blocked_with_human_approval": sum(r["decision"] == "BLOCK" and r.get("human_approval")
                                               for r in violations),
            "standards_reached": dict(Counter(q["trace"]["standard"] for r in governed
                                              for q in r["requirements"] if q["trace"])),
        }
        all_decisions.extend(records)

    (out / "rq2_decisions.json").write_text(json.dumps(all_decisions, indent=2, ensure_ascii=False))
    (out / "rq2_metrics.json").write_text(json.dumps(metrics, indent=2, ensure_ascii=False))

    C = metrics["configurations"]

    print(f"{len(all_decisions)} decisions (adapters={G.ADAPTER_VOCABULARY}, top-k={args.top_k_goals}) -> {display_path(out)}/")
    for k, v in C.items():
        print(f"  {v['label']:15s} traced={v['traced_to_standard_pct']}%  hops={v['trace_length_hops']['mean']}  "
              f"actionable={v['actionable_goal_pct']}%  scored={v['scored_justification_pct']}%  "
              f"blocked={v['blocked_violations']}/{v['violation_decisions']}")


if __name__ == "__main__":
    main()