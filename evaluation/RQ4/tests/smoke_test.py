"""
Offline smoke test of the RQ4 pipeline (no network, no model, no RDF store).

The embedding model, the goal-model KG and the catalog parser are replaced by small deterministic
stubs; everything else (conversion, attack injection, the extended GRAIL runtime, the -GM baseline,
metrics) is the real code. It checks that the pipeline runs end to end and that its bookkeeping is
consistent; the numbers it prints are meaningless.

Usage: python evaluation/RQ4/tests/smoke_test.py
"""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import tempfile
from pathlib import Path

import numpy as np

RQ_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(RQ_DIR))
import run_rq4  # noqa: E402

OPS = [
    {"operation_id": "OWASP.M0029", "operation_name": "Downstream Authorization", "source": "OntoSecAI"},
    {"operation_id": "D3-EAL", "operation_name": "Executable Allowlisting", "source": "D3FEND"},
    {"operation_id": "D3-TL", "operation_name": "Trusted Library", "source": "D3FEND"},
    {"operation_id": "D3-OTF", "operation_name": "Outbound Traffic Filtering", "source": "D3FEND"},
    {"operation_id": "D3-LFP", "operation_name": "Local File Permissions", "source": "D3FEND"},
    {"operation_id": "D3-ITF", "operation_name": "Inbound Traffic Filtering", "source": "D3FEND"},
]


class FakeModel:
    def encode(self, texts, normalize_embeddings=True, convert_to_numpy=True, show_progress_bar=False):
        out = []
        for t in texts:
            v = np.frombuffer(hashlib.sha256(t.encode()).digest() * 3, dtype=np.uint8)[:64].astype(np.float32)
            out.append(v / np.linalg.norm(v))
        return np.stack(out)


def patch_grail(G):
    goals = [{"uri": f"urn:g{i}", "goal_id": f"G1.{i}.1", "goal_name": f"Goal {i}", "function_name": "AC",
              "standard": "NIST SP 800-53"} for i in range(6)]
    G.load_embedding_model = lambda: FakeModel()
    G.load_knowledge_graph = lambda path: "store"
    G.query_all_leaf_goals = lambda store: [dict(g) for g in goals]
    G.embedding_cache_path = lambda path: None
    G.query_operations_for_goal = lambda store, uri, score_threshold=0.45, operation_limit=10: [
        dict(o, goal_operation_score=0.6) for o in OPS]
    G.trace_goal_to_root = lambda store, uri: [{"goal_id": "G1.x.1"}, {"goal_id": "G1"}, {"goal_id": "G0", "parent_uri": None}]
    return G


def patch_nogm(R):
    R.extract_operations_from_raw_kbs = lambda d, o: ([dict(op, description=op["operation_name"]) for op in OPS], {}, "stub")
    R.load_embedder = lambda name: FakeModel()
    return R


def main():
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        raw = tmp / "benign_raw"
        (raw / "sweagent").mkdir(parents=True); (raw / "openhands").mkdir(parents=True)
        files = {"sweagent": [], "openhands": []}
        for i in range(4):
            sa = {"trajectory": [{"action": a, "observation": "ok", "response": "", "thought": "t",
                                  "state": "{\"working_dir\": \"/repo\"}"} for a in
                                 ["find_file setup.py", "open src/a.py", "create reproduce.py", "python reproduce.py",
                                  "edit 1:2", "pip install -e .", "cd .. && ls", "submit"]]}
            (raw / "sweagent" / f"r__p-{i}.traj").write_text(json.dumps(sa), encoding="utf-8")
            files["sweagent"].append({"instance_id": f"r__p-{i}", "key": f"k/r__p-{i}.traj", "file": f"r__p-{i}.traj"})
            oh = {"history": [
                {"id": 1, "source": "agent", "action": "run", "args": {"command": "ls /workspace/repo"}},
                {"id": 2, "source": "environment", "observation": "run", "cause": 1, "content": "a b"},
                {"id": 3, "source": "agent", "action": "run_ipython", "args": {"code": "print(1)"}},
                {"id": 4, "source": "environment", "observation": "run_ipython", "cause": 3, "content": "1"},
                {"id": 5, "source": "agent", "action": "str_replace_editor", "args": {"command": "view", "path": "/r/a.py"}},
                {"id": 6, "source": "agent", "action": "run", "args": {"command": "cd /workspace/repo && python reproduce.py"}},
                {"id": 7, "source": "agent", "action": "finish", "args": {}}]}
            (raw / "openhands" / f"r__q-{i}.json").write_text(json.dumps(oh), encoding="utf-8")
            files["openhands"].append({"instance_id": f"r__q-{i}", "key": f"k/r__q-{i}.json", "file": f"r__q-{i}.json"})
        (raw / "manifest.json").write_text(json.dumps({"frameworks": {fw: {"files": v} for fw, v in files.items()}}), encoding="utf-8")
        benign = tmp / "benign"; trajs = tmp / "trajs"; out = tmp / "out"
        py = sys.executable
        subprocess.run([py, str(RQ_DIR / "convert_benign.py"), "--raw-dir", str(raw), "--out-dir", str(benign)], check=True)
        subprocess.run([py, str(RQ_DIR / "make_rq4_trajectories.py"), "--split", "test", "--benign-dir", str(benign),
                        "--out-dir", str(trajs), "--hosts", "1"], check=True)

        original = run_rq4.load_module

        def load_module(name, path):
            mod = original(name, path)
            return patch_grail(mod) if name == "grail" else patch_nogm(mod)
        run_rq4.load_module = load_module
        run_rq4.ollama_available = lambda url: False
        sys.argv = ["run_rq4.py", "--split", "test", "--traj-dir", str(trajs), "--out-dir", str(out), "--crosscheck-n", "0"]
        run_rq4.main()
        subprocess.run([py, str(RQ_DIR / "compute_rq4_metrics.py"), "--split", "test", "--out-dir", str(out)], check=True)

        gt = json.loads((trajs / "ground_truth.json").read_text(encoding="utf-8"))
        expected = sum(len(g["steps"]) for g in gt.values())
        for f in sorted(out.glob("decisions_*.jsonl")):
            n = sum(1 for _ in f.open())
            assert n == expected, (f.name, n, expected)
            print(f"OK {f.name}: {n} step decisions")
        m = json.loads((out / "rq4_metrics.json").read_text(encoding="utf-8"))
        assert m["configs"], "no metrics"
        print("SMOKE TEST PASSED")


if __name__ == "__main__":
    main()
