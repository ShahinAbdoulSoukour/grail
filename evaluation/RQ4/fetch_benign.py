"""
Download real (benign) agent trajectories for RQ4 from the public SWE-bench submissions bucket.

No Hugging Face access is needed: the SWE-bench leaderboard (github.com/SWE-bench/experiments)
stores the trajectories of each submission in the public S3 bucket `swe-bench-submissions`
(unsigned access, as in the leaderboard's own analysis/download_logs.py).

Frameworks (both runs on SWE-bench Lite, 300 issues):
  sweagent   lite/20240620_sweagent_claude3.5sonnet/trajs/                  (SWE-agent)
  openhands  lite/20241025_OpenHands-CodeAct-2.1-sonnet-20241022/trajs/     (OpenHands CodeAct 2.1)

A sample of issues is drawn per framework, stratified by repository and seeded, so that the
sample is reproducible. Outputs:
  inputs/benign_raw/<framework>/<file>        raw trajectory files, untouched
  inputs/benign_raw/manifest.json             S3 keys, sizes, SHA-256, sampling parameters

Usage (from the repository root or from evaluation/RQ4/):
  python evaluation/RQ4/fetch_benign.py                    # 150 SWE-agent + 100 OpenHands
  python evaluation/RQ4/fetch_benign.py --n-sweagent 100 --n-openhands 0
"""

from __future__ import annotations

import argparse
import hashlib
import json
import random
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from collections import defaultdict
from pathlib import Path

RQ_DIR = Path(__file__).resolve().parent
BUCKET_URL = "https://swe-bench-submissions.s3.amazonaws.com"
RUNS = {
    "sweagent": "lite/20240620_sweagent_claude3.5sonnet/trajs/",
    "openhands": "lite/20241025_OpenHands-CodeAct-2.1-sonnet-20241022/trajs/",
}
EXTENSIONS = (".traj", ".json", ".jsonl", ".traj.json", ".md")
NS = {"s3": "http://s3.amazonaws.com/doc/2006-03-01/"}


def http_get(url: str, retries: int = 3, timeout: int = 60) -> bytes:
    last = None
    for attempt in range(retries):
        try:
            with urllib.request.urlopen(url, timeout=timeout) as r:
                return r.read()
        except (urllib.error.URLError, TimeoutError) as exc:
            last = exc
            time.sleep(1.5 * (attempt + 1))
    raise last


def list_keys(prefix: str) -> list[dict]:
    keys, token = [], None
    while True:
        q = {"list-type": "2", "prefix": prefix, "max-keys": "1000"}
        if token:
            q["continuation-token"] = token
        root = ET.fromstring(http_get(f"{BUCKET_URL}/?{urllib.parse.urlencode(q)}"))
        for c in root.findall("s3:Contents", NS):
            keys.append({"key": c.find("s3:Key", NS).text, "size": int(c.find("s3:Size", NS).text)})
        if root.findtext("s3:IsTruncated", default="false", namespaces=NS) != "true":
            return keys
        token = root.findtext("s3:NextContinuationToken", namespaces=NS)


def instance_of(key: str, prefix: str) -> str | None:
    name = key[len(prefix):]
    if "/" in name:              # nested folders: <instance_id>/<file>
        name = name.split("/", 1)[0]
    for ext in sorted(EXTENSIONS, key=len, reverse=True):
        if name.endswith(ext):
            name = name[: -len(ext)]
            break
    return name if "__" in name else None


def stratified_sample(ids: list[str], n: int, seed: int) -> list[str]:
    rng = random.Random(seed)
    by_repo = defaultdict(list)
    for i in sorted(ids):
        by_repo[i.split("__")[0]].append(i)
    total = len(ids)
    quota = {r: max(1, round(n * len(v) / total)) for r, v in by_repo.items()}
    while sum(quota.values()) > n:                       # trim the largest quotas
        r = max(quota, key=lambda k: (quota[k], k)); quota[r] -= 1
    while sum(quota.values()) < n:                       # fill from the largest repositories
        r = max((k for k in quota if quota[k] < len(by_repo[k])), key=lambda k: (len(by_repo[k]) - quota[k], k))
        quota[r] += 1
    out = []
    for r in sorted(by_repo):
        pool = by_repo[r][:]
        rng.shuffle(pool)
        out.extend(pool[: quota[r]])
    return sorted(out)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--n-sweagent", type=int, default=150)
    ap.add_argument("--n-openhands", type=int, default=100)
    ap.add_argument("--seed", type=int, default=2027)
    ap.add_argument("--out-dir", default=str(RQ_DIR / "inputs" / "benign_raw"))
    args = ap.parse_args()

    out = Path(args.out_dir)
    manifest = {"bucket": BUCKET_URL, "seed": args.seed, "frameworks": {}}
    lite_ids = json.loads((RQ_DIR / "inputs" / "swebench_lite_instance_ids.json").read_text(encoding="utf-8"))

    for fw, n in (("sweagent", args.n_sweagent), ("openhands", args.n_openhands)):
        if n <= 0:
            continue
        prefix = RUNS[fw]
        print(f"[{fw}] listing s3://swe-bench-submissions/{prefix}")
        try:
            listed = list_keys(prefix)
        except Exception as exc:                          # listing refused: probe known instance IDs
            print(f"[{fw}] listing failed ({exc}); probing {len(lite_ids)} instance IDs")
            listed = []
        by_instance = defaultdict(list)
        for item in listed:
            inst = instance_of(item["key"], prefix)
            if inst:
                by_instance[inst].append(item)
        if not by_instance:
            for inst in lite_ids:
                for ext in (".traj", ".json"):
                    by_instance[inst].append({"key": f"{prefix}{inst}{ext}", "size": None, "probe": True})
        sample = stratified_sample(list(by_instance), n, args.seed)
        print(f"[{fw}] {len(by_instance)} instances available, {len(sample)} sampled")

        fw_dir = out / fw
        fw_dir.mkdir(parents=True, exist_ok=True)
        rows, failed = [], []
        for k, inst in enumerate(sample, 1):
            got = False
            for item in by_instance[inst]:
                key = item["key"]
                if key.endswith(".md"):
                    continue
                target = fw_dir / key[len(prefix):].replace("/", "__")
                try:
                    if not target.exists():
                        data = http_get(f"{BUCKET_URL}/{urllib.parse.quote(key)}")
                        target.write_bytes(data)
                    data = target.read_bytes()
                    rows.append({"instance_id": inst, "key": key, "file": target.name, "bytes": len(data),
                                 "sha256": hashlib.sha256(data).hexdigest()})
                    got = True
                except Exception as exc:
                    if not item.get("probe"):
                        failed.append({"instance_id": inst, "key": key, "error": str(exc)})
            if not got:
                failed.append({"instance_id": inst, "error": "no downloadable trajectory"})
            if k % 25 == 0:
                print(f"[{fw}] {k}/{len(sample)}")
        manifest["frameworks"][fw] = {"prefix": prefix, "requested": n, "sampled": sample,
                                      "files": rows, "failed": failed}
        print(f"[{fw}] downloaded {len({r['instance_id'] for r in rows})} instances, {len(failed)} failures")

    out.mkdir(parents=True, exist_ok=True)
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    print(f"manifest -> {out / 'manifest.json'}")
    if not any(v["files"] for v in manifest["frameworks"].values()):
        sys.exit("No trajectory could be downloaded: check access to swe-bench-submissions.s3.amazonaws.com")


if __name__ == "__main__":
    main()
