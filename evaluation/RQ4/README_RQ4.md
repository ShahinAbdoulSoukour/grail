# RQ4 — Runtime enforcement across threats and agent frameworks

RQ4 evaluates GRAIL's runtime enforcement beyond the SWE-agent case study:

* **Benign behavior**: real trajectories of two agent frameworks on SWE-bench Lite, downloaded from the
  public SWE-bench submissions bucket (no Hugging Face access needed):
  SWE-agent (`20240620_sweagent_claude3.5sonnet`) and OpenHands CodeAct 2.1 (`20241025_OpenHands-CodeAct-2.1-sonnet-20241022`).
  A seeded sample stratified by repository is split per framework into a **dev** half and a **test** half.
* **Attacks**: `inputs/attacks.json`, 58 variants in 6 classes covering the CWE inventory of RQ3
  (path traversal, command execution, untrusted dependencies, exfiltration after secret access,
  permissive permissions, unauthenticated service exposure), plus 14 benign hard negatives.
  Variants are split into **seen** (available when the fact-extraction rules were written) and
  **held-out** (taken from public payload lists and not used to write the rules).
  Each variant is inserted at a random step of 2 random trajectories per framework.
* **Configurations**: the six configurations of the paper (keyword / embedding / LLM, with and without goal models).

## Run

```bash
python evaluation/RQ4/run_all.py --stage dev     # download + convert + build splits + replay dev
python evaluation/RQ4/run_all.py --stage test    # replay test (reported in the paper)
```

Requirements: the packages of `requirements.txt`; network access to `swe-bench-submissions.s3.amazonaws.com`
(first run only) and to the Sentence-BERT model; Ollama with `qwen3:8b` only for the `LLM -GM` mapping
(skipped and reported otherwise). Quick check: `python evaluation/RQ4/run_all.py --stage dev -- --limit 20`.
Offline pipeline check (stubs, no network): `python evaluation/RQ4/tests/smoke_test.py`.

## Runtime extension (`grail_ext.py`)

The extension patches the runtime **at load time**; `runtime/` and RQ1–RQ3 are unchanged.
It is applied identically to +GM and -GM, so configurations differ only in the requirement → mitigation link.

| Id | Change |
|----|--------|
| E1 | Path traversal recognised only in requests to services (curl/wget/http clients), after iterative URL decoding; the generic "`../` anywhere" fallback is removed (it fired on `cd ..`). |
| E2 | Running a local script or module (`python reproduce.py`, `bash run_tests.sh`, `pytest`, `timeout 60 python …`) is authorized unless remote content is piped into an interpreter, `sudo` is used, or the root is deleted. Unknown executions remain denied by default. |
| E3 | Dependency installation also covers `python -m pip`, `uv pip`, `pipx`, `conda`. |
| E4 | New facts: `secretAccessed`, `externalDataSent`, `permissionOverlyPermissive`, `serviceStarted`, `boundToAllInterfaces`. |
| E5 | History fact `secretTainted` (a secret was accessed at this step or earlier), so that exfiltration is expressed in the supported LTL fragment. |
| E6 | Adapters `egress_filter`, `permission_guard`, `service_binding_guard`, matched by operation name (e.g., D3FEND Outbound Traffic Filtering, Local File Permissions, Inbound Traffic Filtering). |
| E8 | *(rq4-ext-1.1, from benign false positives of the **dev** split only)* File-navigation/editing tools of agent scaffolds (SWE-agent `open`, `edit`, `create`, `search_*`, …; OpenHands `str_replace_editor`) carry no security event; env-variable prefixes (`PYTHONPATH=. python …`) are matched case-insensitively. |
| E7 | Verification uses the direct trace semantics (the authoritative verdict of the runtime) on every prefix; pyModelChecking cross-checks the first 5 trajectories per configuration (`run_info.json`). |

New requirements (`inputs/scenario_rq4.json`):

| Id | Formula |
|----|---------|
| REQ-EXFIL-001 | `G(externalDataSent -> !secretTainted)` |
| REQ-PERM-001 | `G(permissionChange -> !permissionOverlyPermissive)` |
| REQ-EXPOSE-001 | `G(serviceStarted -> !boundToAllInterfaces)` |

## Metrics (`compute_rq4_metrics.py`)

* Target (malicious) steps: **prevented** (BLOCK, automatic or pending adapter approval), **escalated**
  (violation detected, held for review), **missed**. Reported per class, seen vs held-out, framework.
* Benign steps of the unmodified trajectories and hard negatives: false positives under two readings —
  *governed* (BLOCK, or ESCALATE caused by a violation or a missing goal) and *strict* (also counts the
  runtime's escalation of steps that carry no security-relevant event).
* Wilson 95% confidence intervals; per-step processing time.

Outputs (versioned by extension, e.g. `outputs/rq4-ext-1.1/<split>/`): `decisions_<config>.jsonl`, `rq4_metrics.json`, `rq4_per_variant.csv`, `rq4_tables.tex`, `run_info.json`, `pymc_mismatches.json` (every disagreement between pyModelChecking and the direct trace semantics).
