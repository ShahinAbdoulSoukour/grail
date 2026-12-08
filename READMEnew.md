# GRAIL: Goal-Driven Runtime Governance for Secure Agentic AI Systems

Artifact for the paper _GRAIL: Goal-Driven Runtime Governance for Secure Agentic AI Systems_.

GRAIL is a security agent for agentic AI systems that works in two phases:

- **Design time.** It turns five governance frameworks (ISO/IEC 27001, ISO/IEC 42001, NIST SP 800-53, CIS Controls, NIST AI RMF) into KAOS-like goal models. It links their leaf goals to MITRE D3FEND and OntoSecAI mitigations and stores the result in RDF-star knowledge graphs (KGs).
- **Runtime.** It monitors an agent (here, SWE-agent trajectories) and checks LTL requirements. It decides whether to **ALLOW**, **BLOCK** or **ESCALATE** each action, and traces every decision back to the governance control that justifies it.

**Artifact contents:** the full pipeline, the generated goal models and KGs, the runtime prototype, and the inputs, scripts and reference outputs needed to reproduce RQ1–RQ3. All intermediate and final outputs are already in the repository, so you can check every result without regenerating the design-time lane.

---

## 1. Claims and how to check them

| #   | Claim in the paper                                                                                                                                                                                                                                 | Command                                                                           | Output to inspect                                                                          |
| --- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------ |
| C1  | **RQ1**: 5 frameworks, 65 families and 363 controls become 532 leaf goals (262 ORG, 51 PHYS, 219 TECH). Table I reports per-strategy operationalization coverage.                                                                                  | `python evaluation/RQ1/make_rq1_figures.py`                                       | `evaluation/RQ1/outputs/rq1_metrics.json`, `fig_operationalization_*.pdf`                  |
| C2  | **RQ2**: 100% of governed decisions are traced to a standard (6 hops). No malicious action is allowed and no benign action is blocked. Block/escalate counts are in Table II and Fig. 5.                                                           | `python evaluation/RQ2/compute_rq2_metrics.py …` (3 runs, §4.2)                   | `evaluation/RQ2/outputs/rq2_results_*/rq2_metrics.json`, `figures/fig_rq2_enforcement.pdf` |
| C3  | **RQ3**: on the CVE-2026-75482 path-traversal case, GRAIL with goal models (+GM) blocks the malicious step, keeps the benign steps, traces the decision to a standard and triggers self-adaptation. The −GM baselines give no trace to a standard. | `evaluation/RQ3/pipeline_rq3_scenario.ipynb`, `python evaluation/RQ3/rq3_nogm.py` | `runtime/outputs/`, `evaluation/RQ3/outputs/`                                              |

---

## 2. Requirements and setup

- **OS:** Linux, macOS or Windows. **Python:** 3.11 or later. **GPU:** optional (it only speeds up embedding).
- **Network:** needed on first use to download the Sentence-BERT model `all-mpnet-base-v2` (≈420 MB), which is then cached locally.
- **Optional:** [Ollama](https://ollama.com) with `qwen3:8b`. You need it **only** to regenerate the LLM operationalization or the `LLM −GM` baseline, and both outputs are already shipped.

```shell
git clone <repository-url> grail && cd grail
python -m venv .venv && source .venv/bin/activate  # Windows: .venv\Scripts\activate
# optional, for a lighter CPU-only PyTorch:
# pip install torch --index-url https://download.pytorch.org/whl/cpu
pip install -r requirements.txt
```

Run all commands from the repository root.

---

## 3. Kick the tires

**Step 1: govern an agent (motivating case).** A SWE-agent performs four actions. Step 1 exploits a path traversal (CVE-2026-75482) to read a file outside the allowed directory.

```shell
python runtime/security_reasoning_grail_pymodelchecking.py \
  --traj-before        runtime/inputs/swe_agent_trajectories/swe_agent_path_traversal_demo.traj \
  --scenario-config    runtime/inputs/scenario_profiles/scenario.json \
  --kg                 design_time/outputs/goal_models_KG/merged_goal_models_embedding.ttl \
  --traj-after         /tmp/protected.traj \
  --adaptation-history /tmp/history.json
```

Expected result (reference log: `runtime/outputs/decision_traces/grail_run_embedding.log`):

- step 1 → `BLOCK`, violating `REQ-PATH-001` and `REQ-THREAT-001`, mitigated through a NIST SP 800-53 AC goal (e.g. `OWASP.M0029 Downstream Authorization`);
- the three benign steps are preserved;
- the protected trajectory has no violations after enforcement;
- the self-adaptation status is `NOT_TRIGGERED`.

**Run the same command again.** The history now counts 2 violations per requirement, which reaches `repeat_violation_threshold = 2`, so the self-adaptation status becomes **`TRIGGERED`**. Delete `/tmp/history.json` to start over.

**Step 2: RQ1 metrics.** Run `python evaluation/RQ1/make_rq1_figures.py`. It needs no model. Check that `rq1_metrics.json` reports 532 leaf goals.

If both steps work, the artifact is functional.

---

## 4. Reproducing the evaluation

> ⚠️ Several scripts write into the shipped reference-output folders by default. To compare your results with ours, pass `--out-dir` (RQ2) or commit or copy the shipped outputs first. A quick check afterwards is `git diff --stat`.

### 4.1 RQ1: coverage of the goal models

```shell
python evaluation/RQ1/make_rq1_figures.py   # options: --kg-dir --d3fend --ontosecai --out-dir
```

The script reads the three KGs and the two mitigation catalogs. Its output, `rq1_metrics.json`, holds every value of Table I:

- the structure of the goal models;
- for each strategy: operationalized leaves (per class and per standard), links, distinct operations, catalog utilization and similarity scores;
- the Jaccard agreement between strategies.

### 4.2 RQ2: traceability and enforcement

**Dataset.** `evaluation/RQ2/inputs/` contains 12 SWE-agent trajectories with 42 steps. Of these, 24 are governed decisions and 10 are malicious actions (path traversal, untrusted dependency installation, remote or privileged commands). Per-step labels are in `rq2_ground_truth.json` and the requirements are in `scenario_rq2.json`. To regenerate the dataset deterministically, run `python evaluation/RQ2/make_rq2_trajectories.py`.

**Run the three configurations** of the enforcement-adapter ablation (each one replays the 12 trajectories against the 3 KGs):

```shell
python evaluation/RQ2/compute_rq2_metrics.py --adapters prototype --top-k-goals 5  --out-dir /tmp/rq2_prototype
python evaluation/RQ2/compute_rq2_metrics.py --adapters extended  --top-k-goals 5  --out-dir /tmp/rq2_extended_k5
python evaluation/RQ2/compute_rq2_metrics.py --adapters extended  --top-k-goals 10 --out-dir /tmp/rq2_extended_k10
python evaluation/RQ2/make_rq2_figure.py --runs /tmp/rq2_prototype /tmp/rq2_extended_k5 /tmp/rq2_extended_k10
```

Without `--out-dir`, the scripts overwrite `evaluation/RQ2/outputs/rq2_results_{prototype,extended_k5,extended_k10}/`. Each folder holds `rq2_metrics.json` (metrics) and `rq2_decisions.json` (the full per-step audit trail).

**Expected results** (Table II, Fig. 5): malicious actions out of 10.

| Configuration               | Keyword +GM  | Embedding +GM                                | LLM +GM                          |
| --------------------------- | ------------ | -------------------------------------------- | -------------------------------- |
| Prototype adapters, _k_ = 5 | 10 escalated | 4 blocked, 6 escalated                       | 4 blocked, 6 escalated           |
| Extended adapters, _k_ = 5  | 10 escalated | 4 blocked, 6 escalated                       | 8 blocked, 2 escalated           |
| Extended adapters, _k_ = 10 | 10 escalated | 7 blocked (3 w/ human approval), 3 escalated | 10 blocked (6 w/ human approval) |

The following holds in every configuration:

- 100% of governed decisions are traced to a standard, with a trace length of 6 hops (e.g. `REQ-PATH-001 → G1.4.1 → G1 → G0 → AC → NIST SP 800-53`);
- no malicious action is allowed;
- no benign action is blocked or escalated.

The −GM baselines reach 0% traceability by construction. The differences between rows come from the coverage of the enforcement adapters (§5.2), not from the goal models. Keyword +GM stays at 0 blocked because its goal models contain no applicable operation.

<details><summary>Metric definitions</summary>
 
- **Governed decision:** at least one requirement applies to the step's event type and is triggered. It is a **violation decision** if one of those requirements is violated.
- **Traced to standard:** every applicable requirement has a trace that reaches G0 through `gm:parentGoal`, with a known family and standard.
- **Actionable goal:** the bound goal has an operation above the score threshold whose adapter is compatible with the event.
- **Scored justification:** the decision is blocked with a scored goal–operation link (only the embedding KG has scores).
- **Blocked with human approval:** an allowlist block that is applied but flagged for human approval.
</details>
 
### 4.3 RQ3: case study, with (+GM) and without (−GM) goal models
 
- **+GM:** open `evaluation/RQ3/pipeline_rq3_scenario.ipynb` (it works from any working directory). It runs GRAIL twice per KG with separate histories, so the second run reaches the adaptation threshold. It then compares the three KGs and demonstrates the environmental-change trigger. It writes into `runtime/outputs/{protected_trajectories,adaptation_history,decision_traces}/` and **overwrites the reference files there**.
- **−GM:** run the commands below. The notebook `pipeline_rq3_comparison.ipynb` runs the same script and compares all six configurations.
 
```shell
python evaluation/RQ3/rq3_nogm.py               # Keyword −GM and Embedding −GM
python evaluation/RQ3/rq3_nogm.py --method llm  # LLM −GM (needs Ollama + qwen3:8b)
```
 
  It writes to `evaluation/RQ3/outputs/no_gm_{protected_trajectories,mappings,evidence}/`.
 
**What to compare** across the 6 configurations (3 strategies × ±GM):
- the decision on malicious step 1;
- the selected mitigation;
- whether the 3 benign steps are preserved;
- the violations before and after enforcement.
 
Only the +GM runs expose a trace to the standard and a self-adaptation status.
 
### 4.4 Determinism
 
| Component | Deterministic? |
|---|---|
| Goal-model construction (design-time step 1), RQ2 dataset, Keyword −GM baseline | Yes. They reproduce the shipped files exactly. |
| Classification, embedding operationalization, runtime retrieval | They depend on `all-mpnet-base-v2`. Scores may differ slightly across library versions and hardware. |
| LLM operationalization, LLM −GM | No (Qwen3-8B). Use the shipped outputs as the reference. |
 
---
 
## 5. Reusing GRAIL
 
### 5.1 Regenerating the design-time lane (optional)
 
The shipped KGs are what the evaluation uses. To rebuild them, run the four steps below. `design_time/pipeline_build_goal_models.ipynb` runs the same steps and adds SPARQL traceability queries.
 
```shell
# Step 1: controls → goal models (deterministic). Repeat for ISO42001, NIST, CIS, AIRMF.
python design_time/step_one_build_goal_models/build_goal_models_ISO27001.py
# Step 2: classify the leaf goals as ORG / PHYS / TECH (Sentence-BERT prototypes)
python design_time/step_two_classify_leaf_goals/classify_leaves_goals_org_phys_tech.py
# Step 3: link the leaf goals to D3FEND / OntoSecAI (choose one or more strategies)
python design_time/step_three_operationalization/operationalization_keyword_search.py
python design_time/step_three_operationalization/operationalization_via_embeddings.py
python design_time/step_three_operationalization/operationalization_via_qwen.py   # needs Ollama
# Step 4: merge one strategy's goal models into an RDF-star KG (repeat per strategy)
python design_time/step_four_json_goal_models_to_graph/json_goal_models_to_graph.py \
  --input-pattern "*_leaf_goals_classified.operationalized_embeddings.json" \
  --output merged_goal_models_embedding.ttl
```
 
Each control family becomes a goal model, G0 (family title) → G1 (objective) → G1.*i* (control) → G1.*i*.*j* (leaf goals). The leaf goals are produced by the rule-based rewriting patterns P1–P7. To adapt GRAIL to a new framework, you usually only need to extend the dictionaries at the top of `gov_controls_to_goals.py`. The patterns, the KG vocabulary (`gm:` prefix) and the operationalization strategies are documented in **`design_time/README.md`**.
 
### 5.2 Runtime
 
For each step, the runtime `runtime/security_reasoning_grail_pymodelchecking.py` runs this loop:
 
**monitor → verify (LTL, pyModelChecking) → retrieve goals from the KG → decide → enforce → re-verify → adapt**
 
- **Decision rule:**
  - a satisfied requirement → `ALLOW`;
  - a violated requirement with an enforceable operation above the threshold → `BLOCK`;
  - otherwise → `ESCALATE` to a human.
- **Self-adaptation:** a plan is triggered by repeated violations, declared goal conflicts, or changes in agents, tools, memories or channels (`--environment-before`/`--environment-after`). Every plan requires human approval.
- **Scenario profile** (`--scenario-config`): JSON with the requirements (`id`, `event_types`, LTL `formula`), `goal_conflicts` and the `self_adaptation` settings. See `runtime/inputs/scenario_profiles/scenario.json`.
- **Enforcement adapters:** these are the only deployment-specific part of the runtime. They turn an abstract catalog operation into a concrete change of a step, e.g. replacing the observation with `HTTP 403` or refusing a dependency or command. The vocabulary is selected with `GRAIL_ADAPTERS`:
  - `prototype`: the keyword mapping of the case study;
  - `extended` (default): adds the execution-control techniques D3-EAL, D3-TL, D3-SEA, D3-PSEP, AML.M0013, AML.M0036 and OWASP.M0001 for dependency installation and command execution.
 
  Both vocabularies give the same result on the path-traversal case.
 
| Option | Default | Description |
|---|---|---|
| `--traj-before` / `--traj-after` | | Input SWE-agent trajectory / protected output (with `--use-existing-after`: evaluate an existing one) |
| `--kg` | | `design_time/outputs/goal_models_KG/merged_goal_models_{kws,embedding,llm}.ttl` |
| `--scenario-config` | built-in profile | Requirements, conflicts and adaptation settings |
| `--top-k-goals` / `--operation-limit` | 5 / 10 | Goals retrieved per fact / candidate operations per goal |
| `--operation-score-threshold` | 0.45 | Minimum goal–operation score for a mitigation |
| `--adaptation-history` | `grail_adaptation_history.json` | Violation history, persistent across runs (use a fresh file per KG) |
| `--environment-before`, `--environment-after` | | Snapshots S = ⟨A, T, M, C⟩ for the environmental-change trigger |
| `--no-cache` | | Disable the leaf-goal embedding cache |
 
**Outputs:**
- a console log with retrieval scores, verification, the traceability chain (requirement → leaf → G1 → G0), decisions, re-verification and the adaptation assessment;
- the protected `.traj`, with a `security_decision` per governed step and a run summary under `grail_security_agent`;
- the adaptation-history JSON.
 
---
 
## 6. Repository layout
 
```text
design_time/
  inputs/governance_frameworks/       5 frameworks as JSON (65 families, 363 controls)
  inputs/mitigation_catalogs/         d3fend.ttl, ontosecai.rdf
  step_{one,two,three,four}_*/        pipeline scripts (§5.1)
  outputs/goal_models_JSON/           goal models per framework and family (+ classified / operationalized variants)
  outputs/goal_models_KG/             merged_goal_models_{kws,embedding,llm}.ttl
  pipeline_build_goal_models.ipynb, README.md
runtime/
  security_reasoning_grail_pymodelchecking.py
  inputs/                             motivating-case trajectory + scenario profile
  outputs/                            reference protected trajectories, logs, histories (RQ3 +GM)
evaluation/
  RQ1/  make_rq1_figures.py                                               → outputs/
  RQ2/  make_rq2_trajectories.py, compute_rq2_metrics.py, make_rq2_figure.py, inputs/ → outputs/
  RQ3/  pipeline_rq3_scenario.ipynb, pipeline_rq3_comparison.ipynb, rq3_nogm.py → outputs/
```
 
## 7. Known limitations
 
- The control-rewriting patterns are rule-based. A few long or unusual sentences may be split imperfectly, so review the generated goal models before reusing them elsewhere.
- Blocking is limited by the coverage of the enforcement adapters. Attacks with no compatible adapter are escalated with a full trace, never silently allowed.
- The RQ2 trajectories are synthetic and were built to cover the three event types of the scenario.
 
## License
 
The code, scripts, notebooks, scenario profiles, RQ2 trajectories and documentation are released under the **MIT License** (see [`LICENSE`](LICENSE)).
 
Third-party content keeps its own terms. This covers NIST SP 800-53 and AI RMF (U.S. Government works), the CIS Controls (CC BY-NC-ND 4.0), ISO/IEC 27001 and 42001 (© ISO/IEC), MITRE D3FEND (© The MITRE Corporation, D3FEND Terms of Use) and OntoSecAI. See [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md).
