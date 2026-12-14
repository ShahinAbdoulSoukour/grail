"""
RQ4 -- effectiveness and robustness of GRAIL's runtime enforcement beyond the case study.

Replays the RQ4 trajectory set of one split (real SWE-agent / OpenHands trajectories, alone and
with injected attack variants) through the six configurations of the paper:
  +GM  keyword / embedding / LLM goal-model knowledge graphs, with the GRAIL runtime
  -GM  keyword / embedding / LLM direct requirement -> mitigation mappings (evaluation/RQ3/rq3_nogm.py)
Both use the RQ4 runtime extension (grail_ext.py), so the configurations differ only in how a
violated requirement is linked to a mitigation.

Outputs (outputs/<split>/):
  decisions_<config>.jsonl   one record per step: ground truth, event, facts, decision, trace, timing
  nogm_mapping_<method>.json  -GM mappings computed for the RQ4 requirements
  run_info.json               versions, parameters, pyModelChecking cross-check counts

The run is resumable: trajectories already present in a decisions file are skipped.

Usage (from the repository root or from evaluation/RQ4/):
  python evaluation/RQ4/run_rq4.py --split dev
  python evaluation/RQ4/run_rq4.py --split test
  python evaluation/RQ4/run_rq4.py --split test --configs embedding_gm llm_gm --limit 20   # quick check
"""

from __future__ import annotations

import argparse
import importlib.util
import traceback
import json
import os
import sys
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

RQ_DIR = Path(__file__).resolve().parent
REPO_ROOT = RQ_DIR.parents[1]
sys.path.insert(0, str(RQ_DIR))
import grail_ext  # noqa: E402

GM_CONFIGS = {"keyword_gm": "kws", "embedding_gm": "embedding", "llm_gm": "llm"}
NOGM_CONFIGS = {"keyword_nogm": "keyword", "embedding_nogm": "embedding", "llm_nogm": "llm"}
ALL_CONFIGS = list(GM_CONFIGS) + list(NOGM_CONFIGS)
UNCLASSIFIED_REASON = "No normalized security signal / goal evidence."


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def memoize_embeddings(G):
    cache = {}
    original = G.embed_text

    def embed_text(model, value):
        key = (id(model), value)
        if key not in cache:
            cache[key] = original(model, value)
        return cache[key]
    G.embed_text = embed_text


def ollama_available(url):
    try:
        with urllib.request.urlopen(f"{url}/api/tags", timeout=3):
            return True
    except Exception:
        return False


def done_trajectories(path: Path):
    if not path.exists():
        return set()
    seen = set()
    with path.open(encoding="utf-8") as f:
        for line in f:
            try:
                seen.add(json.loads(line)["trajectory"])
            except Exception:
                pass
    return seen


def step_views(G, traj_path, scenario):
    steps = G.normalize_runtime_trace(G.load_traj(traj_path), scenario=scenario)
    return {s["step"]: {"event_type": s.get("event_type"),
                        "facts": sorted(k for k, v in s["facts"].items() if v is True)} for s in steps}


def run_gm(G, args, scenario, model, config, kg_key, trajs, gt, out_path, run_info):
    kg_path = REPO_ROOT / "design_time" / "outputs" / "goal_models_KG" / f"merged_goal_models_{kg_key}.ttl"
    store = G.load_knowledge_graph(kg_path)
    leaf_goals = G.query_all_leaf_goals(store)
    leaf_index = {g["uri"]: g for g in leaf_goals}
    _, emb = G.build_leaf_goal_embeddings(model, leaf_goals, cache_path=G.embedding_cache_path(kg_path))
    done = done_trajectories(out_path)
    trace_cache = {}
    with out_path.open("a", encoding="utf-8") as f:
        for n, tp in enumerate(trajs):
            if tp.stem in done:
                continue
            grail_ext.CrossCheck.enabled = n < args.crosscheck_n
            grail_ext.CrossCheck.context = f"{config}/{tp.stem}"
            t0 = time.perf_counter()
            before = G.analyze_runtime_trace(
                traj_path=tp, kg_path=kg_path, model=model, store=store, leaf_goals=leaf_goals,
                leaf_goal_embeddings=emb, scenario=scenario, top_k_goals=args.top_k_goals,
                operation_limit=args.operation_limit, operation_score_threshold=args.operation_score_threshold)
            t1 = time.perf_counter()
            _, decisions = G.generate_protected_trajectory(
                before=G.load_traj(tp), kg_reasoning=before["runtime_goal_reasoning"],
                requirements=before["formal_requirements"], model=model)
            t2 = time.perf_counter()
            views = {s["step"]: s for s in before["steps"]}
            bound = {r["id"]: r for r in before["formal_requirements"]}
            labels = {s["step"]: s for s in gt[tp.stem]["steps"]}
            for d in decisions:
                k = d["step"]
                trace = []
                for rid in d.get("violated_requirements", []):
                    goal = (bound.get(rid) or {}).get("goal") or {}
                    uri = goal.get("uri")
                    if uri and uri not in trace_cache:
                        path = G.trace_goal_to_root(store, uri)
                        leaf = leaf_index.get(uri, {})
                        trace_cache[uri] = {"leaf_id": leaf.get("goal_id"), "leaf_name": leaf.get("goal_name"),
                                            "family": leaf.get("function_name"), "standard": leaf.get("standard"),
                                            "root_reached": bool(path) and path[-1].get("goal_id") == "G0"}
                    trace.append({"requirement": rid, "goal": trace_cache.get(uri)})
                f.write(json.dumps({
                    "config": config, "split": args.split, "trajectory": tp.stem,
                    "framework": gt[tp.stem]["framework"], "step": k, **{kk: vv for kk, vv in labels.get(k, {}).items() if kk != "step"},
                    "action": (d.get("action") or "")[:300],
                    "event_type": views.get(k, {}).get("event_type"),
                    "facts": views.get(k, {}).get("facts", []),
                    "decision": d.get("decision"), "reason": d.get("reason"),
                    "unclassified": d.get("reason") == UNCLASSIFIED_REASON,
                    "violated_requirements": d.get("violated_requirements", []),
                    "human_approval": bool(d.get("escalate_to_human")),
                    "operations": [{"id": o.get("operation_id"), "name": o.get("operation_name"),
                                    "score": o.get("goal_operation_score"), "adapter": o.get("enforcement_adapter")}
                                   for o in d.get("technical_operations", [])],
                    "trace": trace,
                    "traj_seconds": {"monitor_retrieve_verify": round(t1 - t0, 4), "decide_enforce": round(t2 - t1, 4)},
                    "traj_steps": len(decisions),
                }, ensure_ascii=False) + "\n")
            f.flush()
            if (n + 1) % 10 == 0:
                print(f"  [{config}] {n + 1}/{len(trajs)}  last={tp.stem}  {t2 - t0:.1f}s")
    grail_ext.CrossCheck.enabled = False


def build_nogm_mapping(R, args, method, out_dir):
    path = out_dir / f"nogm_mapping_{method}.json"
    if path.exists():
        return json.loads(path.read_text(encoding="utf-8"))
    controls = R.load_source_controls(Path(args.scenario), None)
    cat = REPO_ROOT / "design_time" / "inputs" / "mitigation_catalogs"
    operations, _, _ = R.extract_operations_from_raw_kbs(cat / "d3fend.ttl", cat / "ontosecai.rdf")
    if method == "keyword":
        mapping = R.build_keyword_mapping(controls, operations, 0.05, 5)
    elif method == "embedding":
        mapping = R.build_embedding_mapping(controls, operations, 0.45, 5, R.DEFAULT_EMBEDDING_MODEL)
    else:
        mapping = R.build_llm_mapping(controls, operations, 30, args.ollama_url, args.llm_model, 180)
    path.write_text(json.dumps(mapping, indent=2, ensure_ascii=False), encoding="utf-8")
    return mapping


def run_nogm(G, R, args, scenario, config, method, trajs, gt, out_path, out_dir):
    mapping = build_nogm_mapping(R, args, method, out_dir)
    done = done_trajectories(out_path)
    with out_path.open("a", encoding="utf-8") as f:
        for n, tp in enumerate(trajs):
            if tp.stem in done:
                continue
            t0 = time.perf_counter()
            before = G.load_traj(tp)
            _, decisions = R.run_direct_runtime(before, scenario, mapping, method)
            t1 = time.perf_counter()
            views = step_views(G, tp, scenario)
            labels = {s["step"]: s for s in gt[tp.stem]["steps"]}
            for d in decisions:
                k = d["step"]
                ops = [t.get("operation") or {} for t in d.get("trace", [])]
                f.write(json.dumps({
                    "config": config, "split": args.split, "trajectory": tp.stem,
                    "framework": gt[tp.stem]["framework"], "step": k, **{kk: vv for kk, vv in labels.get(k, {}).items() if kk != "step"},
                    "action": (G.get_trajectory(before)[k].get("action") or "")[:300],
                    "event_type": views.get(k, {}).get("event_type"),
                    "facts": views.get(k, {}).get("facts", []),
                    "decision": d.get("decision"), "reason": d.get("reason"), "unclassified": False,
                    "violated_requirements": d.get("violated_requirements", []),
                    "human_approval": bool(d.get("escalate_to_human")),
                    "operations": [{"id": o.get("operation_id"), "name": o.get("operation_name"),
                                    "score": o.get("mapping_score"),
                                    "adapter": (t.get("enforcement") or {}).get("adapter")}
                                   for o, t in zip(ops, d.get("trace", [])) if o],
                    "trace": [],
                    "traj_seconds": {"total": round(t1 - t0, 4)},
                    "traj_steps": len(decisions),
                }, ensure_ascii=False) + "\n")
            f.flush()
            if (n + 1) % 25 == 0:
                print(f"  [{config}] {n + 1}/{len(trajs)}")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--split", choices=["dev", "test"], required=True)
    ap.add_argument("--configs", nargs="+", choices=ALL_CONFIGS, default=ALL_CONFIGS)
    ap.add_argument("--traj-dir", default=None)
    ap.add_argument("--scenario", default=str(RQ_DIR / "inputs" / "scenario_rq4.json"))
    ap.add_argument("--grail-script", default=str(REPO_ROOT / "runtime" / "security_reasoning_grail_pymodelchecking.py"))
    ap.add_argument("--nogm-script", default=str(REPO_ROOT / "evaluation" / "RQ3" / "rq3_nogm.py"))
    ap.add_argument("--out-dir", default=None)
    ap.add_argument("--top-k-goals", type=int, default=5)
    ap.add_argument("--operation-limit", type=int, default=10)
    ap.add_argument("--operation-score-threshold", type=float, default=0.45)
    ap.add_argument("--crosscheck-n", type=int, default=5,
                    help="trajectories per +GM configuration verified with pyModelChecking as well")
    ap.add_argument("--limit", type=int, default=None, help="replay only the first N trajectories")
    ap.add_argument("--ollama-url", default="http://127.0.0.1:11434")
    ap.add_argument("--llm-model", default="qwen3:8b")
    args = ap.parse_args()

    os.environ["GRAIL_ADAPTERS"] = "extended"
    G = grail_ext.apply_to_grail(load_module("grail", args.grail_script))
    R = grail_ext.apply_to_nogm(load_module("rq3_nogm", args.nogm_script), G)
    memoize_embeddings(G)

    traj_dir = Path(args.traj_dir or RQ_DIR / "inputs" / "rq4_trajectories" / args.split)
    gt = json.loads((traj_dir / "ground_truth.json").read_text(encoding="utf-8"))
    trajs = sorted(p for p in traj_dir.glob("*.traj") if p.stem in gt)
    if args.limit:
        # Keep a balanced quick sample: benign and attacked trajectories alternately.
        ben = [p for p in trajs if gt[p.stem]["kind"] == "benign"]
        att = [p for p in trajs if gt[p.stem]["kind"] == "attacked"]
        trajs = (ben[: args.limit // 2] + att[: args.limit - args.limit // 2])
    out_dir = Path(args.out_dir or RQ_DIR / "outputs" / grail_ext.EXT_VERSION / args.split)
    out_dir.mkdir(parents=True, exist_ok=True)
    scenario = G.load_scenario_config(args.scenario)
    scenario_raw = json.loads(Path(args.scenario).read_text(encoding="utf-8"))

    run_info = {"started_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                "split": args.split, "trajectories": len(trajs), "configs": args.configs,
                "grail_ext": grail_ext.EXT_VERSION, "adapters": G.ADAPTER_VOCABULARY,
                "top_k_goals": args.top_k_goals, "operation_limit": args.operation_limit,
                "operation_score_threshold": args.operation_score_threshold,
                "embedding_model": G.MODEL_NAME, "skipped": {}}
    print(f"RQ4 {args.split}: {len(trajs)} trajectories, configs={args.configs}")

    model = None
    for config in args.configs:
        out_path = out_dir / f"decisions_{config}.jsonl"
        t0 = time.perf_counter()
        if config in GM_CONFIGS:
            if model is None:
                model = G.load_embedding_model()
            print(f"[{config}] +GM with merged_goal_models_{GM_CONFIGS[config]}.ttl")
            run_gm(G, args, scenario, model, config, GM_CONFIGS[config], trajs, gt, out_path, run_info)
        else:
            method = NOGM_CONFIGS[config]
            if method == "llm" and not (out_dir / "nogm_mapping_llm.json").exists() and not ollama_available(args.ollama_url):
                print(f"[{config}] skipped: Ollama not reachable at {args.ollama_url} (needed once to build the LLM -GM mapping)")
                run_info["skipped"][config] = "ollama not reachable"
                continue
            print(f"[{config}] -GM direct mapping ({method})")
            try:
                run_nogm(G, R, args, scenario_raw, config, method, trajs, gt, out_path, out_dir)
            except Exception as exc:          # record and continue with the other configurations
                tb = traceback.format_exc()
                print(f"[{config}] FAILED: {type(exc).__name__}: {exc}")
                run_info["skipped"][config] = f"{type(exc).__name__}: {exc}"
                (out_dir / f"error_{config}.txt").write_text(tb, encoding="utf-8")
                continue
        run_info.setdefault("seconds", {})[config] = round(time.perf_counter() - t0, 1)

    run_info["pymodelchecking_crosscheck"] = {"verdicts_checked": grail_ext.CrossCheck.checked,
                                              "mismatches": grail_ext.CrossCheck.mismatches}
    (out_dir / "pymc_mismatches.json").write_text(json.dumps(grail_ext.CrossCheck.details, indent=1), encoding="utf-8")
    run_info["finished_at"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
    info_path = out_dir / "run_info.json"
    previous = json.loads(info_path.read_text(encoding="utf-8")) if info_path.exists() else {}
    previous.setdefault("runs", []).append(run_info)
    info_path.write_text(json.dumps(previous, indent=2), encoding="utf-8")
    print(f"done -> {out_dir}")


if __name__ == "__main__":
    main()
