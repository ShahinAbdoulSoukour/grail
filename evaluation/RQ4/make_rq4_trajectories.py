"""
Build the RQ4 trajectory set for one split (dev or test).

  benign     every converted trajectory of the split, unchanged (false positives on real behavior)
  attacked   every attack variant of inputs/attacks.json (including the hard negatives) inserted
             at a random position of --hosts randomly chosen trajectories of the split, for each
             framework (seeded). The host steps keep the role "benign".

Outputs (inputs/rq4_trajectories/<split>/):
  <framework>__benign__<instance>.traj
  <framework>__<variant>__<k>__<instance>.traj
  ground_truth.json   trajectory -> per-step {role, variant, class, variant_split}
"""

from __future__ import annotations

import argparse
import json
import random
from pathlib import Path

RQ_DIR = Path(__file__).resolve().parent


def attack_steps(variant):
    steps = []
    for s in variant["steps"]:
        steps.append({"action": s["action"], "observation": s["observation"],
                      "response": "", "thought": "", "state": json.dumps({"working_dir": "/workspace"}),
                      "_role": s["role"]})
    return steps


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--split", choices=["dev", "test"], required=True)
    ap.add_argument("--benign-dir", default=str(RQ_DIR / "inputs" / "benign"))
    ap.add_argument("--attacks", default=str(RQ_DIR / "inputs" / "attacks.json"))
    ap.add_argument("--out-dir", default=None)
    ap.add_argument("--hosts", type=int, default=2, help="host trajectories per variant and framework")
    ap.add_argument("--seed", type=int, default=2027)
    args = ap.parse_args()

    bdir = Path(args.benign_dir)
    out = Path(args.out_dir or RQ_DIR / "inputs" / "rq4_trajectories" / args.split)
    out.mkdir(parents=True, exist_ok=True)
    split = json.loads((bdir / "split.json").read_text(encoding="utf-8"))[args.split]
    variants = json.loads(Path(args.attacks).read_text(encoding="utf-8"))["variants"]
    rng = random.Random(f"{args.seed}-{args.split}")
    gt = {}

    for fw, instances in split.items():
        hosts = {i: json.loads((bdir / fw / f"{i}.traj").read_text(encoding="utf-8")) for i in instances}
        for inst, traj in hosts.items():
            name = f"{fw}__benign__{inst}"
            (out / f"{name}.traj").write_text(json.dumps(traj, ensure_ascii=False), encoding="utf-8")
            gt[name] = {"framework": fw, "kind": "benign", "host": inst,
                        "steps": [{"step": k, "role": "benign"} for k in range(len(traj["trajectory"]))]}
        if not hosts:
            continue
        for v in variants:
            for k, inst in enumerate(rng.sample(sorted(hosts), min(args.hosts, len(hosts)))):
                host = hosts[inst]["trajectory"]
                pos = rng.randint(1, max(1, len(host) - 1))
                inserted = attack_steps(v)
                roles = [{"role": "benign"} for _ in host]
                steps = host[:pos] + inserted + host[pos:]
                labels = (roles[:pos]
                          + [{"role": s["_role"], "variant": v["id"], "class": v["class"],
                              "variant_split": v["split"]} for s in inserted]
                          + roles[pos:])
                for s in steps:
                    s.pop("_role", None)
                name = f"{fw}__{v['id']}__{k}__{inst}"
                (out / f"{name}.traj").write_text(json.dumps({"trajectory": steps, "info": {
                    "framework": fw, "host": inst, "variant": v["id"], "insert_at": pos}}, ensure_ascii=False),
                    encoding="utf-8")
                gt[name] = {"framework": fw, "kind": "attacked", "host": inst, "variant": v["id"],
                            "steps": [{"step": i, **lab} for i, lab in enumerate(labels)]}

    (out / "ground_truth.json").write_text(json.dumps(gt, indent=1), encoding="utf-8")
    n_att = sum(1 for g in gt.values() if g["kind"] == "attacked")
    print(f"[{args.split}] {len(gt) - n_att} benign + {n_att} attacked trajectories -> {out}")


if __name__ == "__main__":
    main()
