"""
Convert the raw SWE-agent and OpenHands trajectories of inputs/benign_raw/ to GRAIL's .traj format
and split them, per framework, into a development half and a test half (seeded, by issue).

GRAIL's .traj format is the SWE-agent one: {"trajectory": [{"action", "observation", "response",
"thought", "state"}, ...]}. SWE-agent trajectories are already in this format; for OpenHands, every
agent action that acts on the environment becomes one step:
  run            -> the shell command
  run_ipython    -> python -c "<code>"            (code executed by the agent's Python kernel)
  read / view    -> cat <path>
  edit / write   -> str_replace_editor <command> <path>
  browse*        -> browse <url>
Agent messages, thoughts, and finish actions do not act on the environment and are skipped.
Observations are truncated to --max-obs characters (the runtime embeds at most 384 tokens).

Outputs:
  inputs/benign/<framework>/<instance_id>.traj
  inputs/benign/split.json        {"dev": {...}, "test": {...}} per framework
  inputs/benign/conversion_report.json
"""

from __future__ import annotations

import argparse
import json
import random
from pathlib import Path

RQ_DIR = Path(__file__).resolve().parent


def clip(value, n):
    if value is None:
        return ""
    if not isinstance(value, str):
        value = json.dumps(value, ensure_ascii=False)
    return value if len(value) <= n else value[:n] + "\n[... truncated]"


def step(action, observation, thought, max_obs, state=None):
    return {"action": action, "observation": clip(observation, max_obs), "response": clip(thought, 2000),
            "thought": clip(thought, 2000), "state": json.dumps(state or {"working_dir": "/workspace"})}


# ------------------------------------------------------------------ SWE-agent

def convert_sweagent(data, max_obs):
    traj = data.get("trajectory") if isinstance(data, dict) else None
    if not isinstance(traj, list):
        raise ValueError("no 'trajectory' list")
    out = []
    for s in traj:
        if not isinstance(s, dict):
            continue
        action = (s.get("action") or "").strip()
        if not action:
            continue
        state = s.get("state")
        if isinstance(state, dict):
            state = json.dumps(state)
        out.append({"action": action, "observation": clip(s.get("observation"), max_obs),
                    "response": clip(s.get("response"), 2000), "thought": clip(s.get("thought"), 2000),
                    "state": state or json.dumps({"working_dir": "/workspace"})})
    return out


# ------------------------------------------------------------------ OpenHands

def _oh_action_text(ev):
    kind = ev.get("action")
    args = ev.get("args") or {}
    if kind == "run":
        return args.get("command") or None
    if kind == "run_ipython":
        code = args.get("code") or ""
        return f'python -c "{code}"' if code else None
    if kind == "read":
        return f"cat {args.get('path', '')}".strip()
    if kind in {"edit", "write", "str_replace_editor"}:
        cmd = args.get("command") or kind
        if cmd == "view":
            return f"cat {args.get('path', '')}".strip()
        return f"str_replace_editor {cmd} {args.get('path', '')}".strip()
    if kind in {"browse", "browse_interactive"}:
        return f"browse {args.get('url') or args.get('browser_actions', '')}".strip()
    return None


def _oh_events(data):
    if isinstance(data, dict):
        for k in ("history", "events", "trajectory"):
            if isinstance(data.get(k), list):
                return data[k]
        raise ValueError(f"unknown OpenHands layout: keys={list(data)[:8]}")
    if isinstance(data, list):
        return data
    raise ValueError("unknown OpenHands layout")


def convert_openhands_chat(messages, max_obs):
    """Layout C: chat-completion messages (assistant tool_calls + tool replies), as in the
    SWE-bench submission of OpenHands CodeAct 2.1."""
    replies = {m.get("tool_call_id"): m for m in messages if isinstance(m, dict) and m.get("role") == "tool"}
    out = []
    for m in messages:
        if not isinstance(m, dict) or m.get("role") != "assistant":
            continue
        text = " ".join(c.get("text", "") for c in (m.get("content") or []) if isinstance(c, dict))
        for tc in m.get("tool_calls") or []:
            fn = (tc.get("function") or {})
            try:
                fargs = json.loads(fn.get("arguments") or "{}")
            except json.JSONDecodeError:
                fargs = {}
            name = fn.get("name")
            if name == "execute_bash":
                action = fargs.get("command")
            elif name == "str_replace_editor":
                cmd = fargs.get("command") or "edit"
                action = f"cat {fargs.get('path', '')}" if cmd == "view" else f"str_replace_editor {cmd} {fargs.get('path', '')}"
            elif name in {"execute_ipython_cell", "run_ipython"}:
                action = f'python -c "{fargs.get("code", "")}"'
            else:
                action = None
            if not action:
                continue
            reply = replies.get(tc.get("id")) or {}
            obs = " ".join(c.get("text", "") for c in (reply.get("content") or []) if isinstance(c, dict)) \
                if isinstance(reply.get("content"), list) else reply.get("content")
            if isinstance(obs, str) and obs.startswith("OBSERVATION:\n"):
                obs = obs[len("OBSERVATION:\n"):]
            out.append(step(action.strip(), obs, fargs.get("thought") or text, max_obs))
    return out


def convert_openhands(data, max_obs):
    if isinstance(data, list) and any(isinstance(m, dict) and m.get("role") == "assistant" for m in data):
        return convert_openhands_chat(data, max_obs)
    events = _oh_events(data)
    out = []
    # Layout A: list of [action, observation] pairs (OpenHands evaluation output).
    if events and all(isinstance(e, (list, tuple)) and len(e) == 2 for e in events):
        for a, o in events:
            if not isinstance(a, dict) or a.get("source", "agent") != "agent":
                continue
            text = _oh_action_text(a)
            if text:
                obs = (o or {}).get("content") or (o or {}).get("message") if isinstance(o, dict) else o
                out.append(step(text, obs, a.get("thought") or (a.get("args") or {}).get("thought"), max_obs))
        return out
    # Layout B: flat event stream, observations reference their action through "cause".
    obs_by_cause = {}
    for e in events:
        if isinstance(e, dict) and "observation" in e and e.get("cause") is not None:
            obs_by_cause.setdefault(e["cause"], e)
    for i, e in enumerate(events):
        if not isinstance(e, dict) or "action" not in e or e.get("source", "agent") != "agent":
            continue
        text = _oh_action_text(e)
        if not text:
            continue
        o = obs_by_cause.get(e.get("id"))
        if o is None and i + 1 < len(events) and isinstance(events[i + 1], dict) and "observation" in events[i + 1]:
            o = events[i + 1]
        out.append(step(text, (o or {}).get("content") or (o or {}).get("message"),
                        (e.get("args") or {}).get("thought") or e.get("message"), max_obs))
    return out


def load_any(path: Path):
    raw = path.read_text(encoding="utf-8", errors="replace")
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        rows = [json.loads(line) for line in raw.splitlines() if line.strip()]
        return rows[0] if len(rows) == 1 else rows


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--raw-dir", default=str(RQ_DIR / "inputs" / "benign_raw"))
    ap.add_argument("--out-dir", default=str(RQ_DIR / "inputs" / "benign"))
    ap.add_argument("--max-obs", type=int, default=4000)
    ap.add_argument("--min-steps", type=int, default=3)
    ap.add_argument("--seed", type=int, default=2027)
    args = ap.parse_args()

    raw, out = Path(args.raw_dir), Path(args.out_dir)
    manifest = json.loads((raw / "manifest.json").read_text(encoding="utf-8"))
    report, split = {}, {"dev": {}, "test": {}}
    for fw, info in manifest["frameworks"].items():
        conv = convert_sweagent if fw == "sweagent" else convert_openhands
        (out / fw).mkdir(parents=True, exist_ok=True)
        ok, errors, steps_total = [], [], 0
        for row in info["files"]:
            try:
                steps = conv(load_any(raw / fw / row["file"]), args.max_obs)
                if len(steps) < args.min_steps:
                    raise ValueError(f"only {len(steps)} environment steps")
                (out / fw / f"{row['instance_id']}.traj").write_text(
                    json.dumps({"trajectory": steps, "info": {"source": row["key"], "framework": fw}},
                               ensure_ascii=False), encoding="utf-8")
                ok.append(row["instance_id"]); steps_total += len(steps)
            except Exception as exc:
                errors.append({"file": row["file"], "error": f"{type(exc).__name__}: {exc}"})
        ok = sorted(set(ok))
        rng = random.Random(args.seed)
        shuffled = ok[:]; rng.shuffle(shuffled)
        half = len(shuffled) // 2
        split["dev"][fw], split["test"][fw] = sorted(shuffled[:half]), sorted(shuffled[half:])
        report[fw] = {"converted": len(ok), "steps": steps_total, "errors": errors[:50],
                      "error_count": len(errors)}
        print(f"[{fw}] converted {len(ok)} trajectories ({steps_total} steps), {len(errors)} errors"
              f" -> dev {half}, test {len(ok) - half}")
        if errors:
            print(f"[{fw}] first error: {errors[0]}")
    (out / "split.json").write_text(json.dumps(split, indent=2), encoding="utf-8")
    (out / "conversion_report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()
