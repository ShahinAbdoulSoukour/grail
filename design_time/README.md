### GRAIL: Goal-Driven Runtime Governance for Secure Agentic AI Systems

We provide the code used to produce the analyses of our paper: GRAIL: Goal-Driven Runtime Governance for Secure Agentic
AI Systems

**GRAIL** is a security agent for agentic AI systems. It works in two phases:

- **Design time**. GRAIL turns governance frameworks (ISO/IEC 27001, NIST SP 800-53, CIS Controls, NIST AI RMF, ISO/IEC 42001) into KAOS-like goal models. It classifies each leaf goal as organizational, physical, or technical, links the leaf goals to MITRE D3FEND and OntoSecAI mitigations, and stores the result in an RDF-star knowledge graph (see merged_goal_models_*.ttl files).
- **Runtime**. GRAIL monitors the execution of an agent (here, SWE-agent trajectories), verifies LTL requirements, and decides whether to allow, block, or escalate each action. Every decision is traced to the governance control that justifies it. Repeated violations, goal conflicts, and changes in the agents, tools, or memory stores trigger a self-adaptation plan.

The repository contains the full pipeline, the generated goal models and knowledge graphs, the runtime prototype, and the inputs, scripts, and outputs needed to reproduce RQ1–RQ3 of the paper.

### Repository structure
 
```text
.
├── README.md, requirements.txt
├── design_time/                                        # Design-time lane of the pipeline (Section 4)
│   ├── inputs/
│   │   ├── governance_frameworks/                      # iso27001, ISO42001, NIST, CIS, AIRMF (.json)
│   │   └── mitigation_catalogs/                        # d3fend.ttl, ontosecai.rdf + two exploration notebooks
│   ├── step_one_build_goal_models/                     # step 1: controls → goal models
│   │   ├── build_goal_models_<FRAMEWORK>.py            #   one builder per framework
│   │   ├── clause_to_root_goal.py                      #   family title → root goal G0
│   │   ├── objectives_to_goals.py                      #   family objective → goal G1
│   │   └── gov_controls_to_goals.py                    #   control text → leaf goals (patterns P1–P7)
│   ├── step_two_classify_leaf_goals/                   # step 2: ORG / PHYS / TECH classification
│   ├── step_three_operationalization/                  # step 3: keyword / embedding / LLM strategies
│   ├── step_four_json_goal_models_to_graph/            # step 4: JSON goal models → RDF-star KG
│   ├── outputs/
│   │   ├── goal_models_JSON/goal_models_<FRAMEWORK>/   # goal models (one per control family)
│   │   └── goal_models_KG/                             # merged_goal_models_{kws,embedding,llm}.ttl
│   ├── pipeline_build_goal_models.ipynb                # the whole design-time pipeline as a notebook
│   └── README.md                                       # detailed guide of the design-time lane
├── runtime/                                            # Runtime lane of the pipeline (Section 5)
│   ├── security_reasoning_grail_pymodelchecking.py     # monitor → retrieve → verify → decide → enforce → adapt
│   ├── inputs/
│   │   ├── swe_agent_trajectories/                     # swe_agent_path_traversal_demo.traj (CVE-2026-75482)
│   │   └── scenario_profiles/                          # scenario.json (LTL requirements, adaptation settings)
│   └── outputs/
│       ├── protected_trajectories/                     # protected .traj with a security_decision per step
│       ├── decision_traces/                            # console logs (traceability, decisions, adaptation)
│       └── adaptation_history/                         # persistent violation histories
└── evaluation/                                         # Section 6
    ├── RQ1/   make_rq1_figures.py                                    → outputs/
    ├── RQ2/   make_rq2_trajectories.py, compute_rq2_metrics.py,
    │          make_rq2_figure.py                        inputs/       → outputs/
    └── RQ3/   pipeline_rq3_scenario.ipynb (+GM, writes to runtime/outputs/),
               pipeline_rq3_comparison.ipynb, rq3_nogm.py (-GM)       → outputs/
```

Each `design_time/outputs/goal_models_JSON/goal_models_<FRAMEWORK>/` folder contains up to five files per control family:
 
| File | Produced by | Content |
|---|---|---|
| `<family>.json` | `build_goal_models_*.py` | Goal model: G0 → G1 → G1.*i* → G1.*i*.*j* |
| `<family>_leaf_goals_classified.json` | classification | Same model; each leaf goal has a `class` (`ORG`, `PHYS`, `TECH`) |
| `…classified.operationalized_keyword_search.json` | keyword strategy | Leaf goals with their D3FEND / OntoSecAI operations |
| `…classified.operationalized_embeddings.json` | embedding strategy | Same, with similarity scores |
| `…classified.operationalized_qwen.json` | LLM strategy | Same, with the candidates and the operations selected by Qwen |
 
## 2. Installation
 
**Requirements**
 
- Python **3.11 or later**, on Linux, macOS, or Windows.
- No GPU is needed; a GPU only speeds up the embedding steps. The paper experiments ran on an NVIDIA RTX 5080 (16 GB).
- Internet access on first use, to download the Sentence-BERT model `all-mpnet-base-v2` (≈420 MB) from Hugging Face. It is then cached locally.
- [Ollama](https://ollama.com) with `qwen3:8b`. You need it only to regenerate the LLM operationalization or the `LLM -GM` baseline of RQ3; their outputs are already in the repository.
 
**Setup**
 
```shell
git clone <repository-url> grail && cd grail
python -m venv .venv
source .venv/bin/activate # Windows: .venv\Scripts\activate
 
# Optional, for a lighter CPU-only PyTorch (pip installs the CUDA build on Linux by default):
# pip install torch --index-url https://download.pytorch.org/whl/cpu
 
pip install -r requirements.txt
```

## 3. Quick start: govern an agent
 
The repository already contains the three knowledge graphs, so you can start with the runtime. This example follows the runtime lane of the pipeline: it replays the motivating case of the paper, from `runtime/inputs/` to a protected trajectory. A SWE-agent instance performs four actions on a trajectory-inspection service. One of them (step 1) exploits a **path traversal** (CVE-2026-75482) to read a file outside the allowed directory.
From the repository root:
 
```shell
python runtime/security_reasoning_grail_pymodelchecking.py \
  --traj-before     runtime/inputs/swe_agent_trajectories/swe_agent_path_traversal_demo.traj \
  --scenario-config runtime/inputs/scenario_profiles/scenario.json \
  --kg              design_time/outputs/goal_models_KG/merged_goal_models_embedding.ttl \
  --traj-after      protected.traj \
  --adaptation-history history.json
```
 
The first run downloads the embedding model and caches, so later runs are faster. Expected output (excerpt; the full reference log is `runtime/outputs/decision_traces/grail_run_embedding.log`): 

**Run the same command a second time.** `history.json` now counts two violations of each requirement, which reaches the `repeat_violation_threshold` (2) of the scenario.
 
To compare the three operationalization strategies, replace the KG with `merged_goal_models_kws.ttl` or `merged_goal_models_llm.ttl`, and use a fresh history file for each one.
 
## 4. Tutorial, part 1: building goal models from governance frameworks
 
This part explains how the goal models and the KGs are generated, and how to regenerate them. It follows the design-time lane of the pipeline: `design_time/inputs/` → steps `step_one_…` to `step_four_…` → `design_time/outputs/`. Commands are given from the repository root. 

The notebook `design_time/pipeline_build_goal_models.ipynb` runs the same steps (open it from `design_time/`) and adds SPARQL traceability queries at the end.
  
### 4.1 Input: a governance framework as JSON
 
Each framework in `design_time/inputs/governance_frameworks/` is a JSON object with one entry per **control family**. Each entry has a title, an objective, and its controls.
 
| Framework | File | Families | Style of the controls |
|---|---|---|---|
| ISO/IEC 27001 (Annex A) | `iso27001.json` | 15 | normative "shall" sentences |
| ISO/IEC 42001 (Annex A) | `ISO42001.json` | 9 | normative "shall" sentences |
| NIST SP 800-53 | `NIST.json` | 19 | imperative directives ("Develop, document, …") |
| CIS Controls | `CIS.json` | 18 | imperative directives |
| NIST AI RMF | `AIRMF.json` | 4 | declarative desired states ("… are defined") |
 
In total, the five frameworks contain 65 families and 363 controls.
 
### 4.2 Output: the structure of a goal model
 
Each family becomes one goal model with four levels:
 
```text
G0         root goal       ← family title     (clause_to_root_goal.py)
└─ G1      objective goal  ← family objective (objectives_to_goals.py)
   └─ G1.i         one node per control, keeping the control text verbatim
      └─ G1.i.j    leaf goals ← control text  (gov_controls_to_goals.py, patterns P1–P7)
```
 
**G0, from the family title** (`clause_to_root_goal.py`). Most titles are noun phrases, so a leading verb is added: a per-family verb when one is defined in `ROOT_VERB` (e.g. A.5.1 → *Provide*), otherwise *Ensure*. A title that already starts with a verb from `TITLE_VERBS` is kept as it is, so no verb is doubled ("Map AI Systems and Risks" stays unchanged). Temporal titles such as "Prior to employment" are not verbalized. Acronyms keep their case.
 
- *Management direction for information security* → **Provide management direction for information security**
- *Access Control to Information Systems* (NIST AC) → **Ensure access control to information systems**
 
**G1, from the family objective** (`objectives_to_goals.py`). Objectives are written as "To \<verb> …". The leading "To" is dropped, and so is any "to" after "and" or "or":
 
- *To ensure authorized user access and to prevent unauthorized access …* → **Ensure authorized user access and prevent unauthorized access …**
 
**G1.*i*.*j*, from the control text** (`gov_controls_to_goals.py`). Each control is rewritten into one or more verb-led leaf goals by the first grammar pattern that matches it. See 4.3.

### 4.3 The transformation patterns (control → leaf goals)
 
`transform_shall_statement(control_id, text)` tries the patterns **in this order: P1 → P2/P3 → P4 → {P5, P6} → P4b → P7**. The first pattern that matches produces the leaf goals. Each leaf goal records the pattern that produced it in a `pattern` field, and, when the control names one, the responsible **agent** ("approved *by management*", "*the organization* establishes"). The examples below are real outputs of the code.
 
| Pattern | Source form | Rewriting rule | Used in |
|---|---|---|---|
| **P1** `there_shall_be` | "There shall be a(n) \<NP>" | → *Establish* \<NP> | ISO 27001 |
| **P2** `state_complement` | "\<subj> shall be \<state>" (owned, accountable, available, …) | → *Ensure* \<subj> is/are \<state> | ISO 27001, ISO 42001 |
| **P3** `passive_multi_verb` | "\<subj> shall be \<verb-ed>(, \<verb-ed>)* …" | → one leaf goal per participle, subject becomes the object | ISO 27001, ISO 42001 |
| **P4** `active` | "\<subj> shall \<verb> …" | → \<verb> …, subject recorded as agent | ISO 27001, ISO 42001 |
| **P4b** `active_present` | "\<subj> \<verb>s …" (no *shall*) | → \<verb> …, subject recorded as agent | NIST AI RMF |
| **P5** `imperative` | "\<verb1>, \<verb2>, and \<verb3> \<object>" | → one leaf goal per verb; a single-verb control is kept unchanged | NIST SP 800-53, CIS |
| **P6** `declarative` | "\<subj> are/is \<verb-ed>(, \<verb-ed>)*" | → one leaf goal per participle, subject becomes the object | NIST AI RMF |
| **P7** `directive_wrapper` | anything else (copulas, plural present) | → *Ensure* \<sentence> (last resort, so every control yields a goal) | NIST AI RMF, CIS |

**Why the order matters.** P5 is tried before P6 because a directive can contain "are" in a subordinate clause (NIST CA-2: "Assess the controls … to determine if they *are* implemented correctly") and must not be read as a declarative sentence. P7 comes last so that every control is turned into a goal without inventing content.

**Lexical resources.** The patterns rely on small, editable dictionaries at the top of `gov_controls_to_goals.py`:
 
- `PARTICIPLE_LEMMAS`: participle → base form, e.g. *determined → determine*.
- `NON_PARTICIPLES`: "-ed" words that are adjectives, e.g. *unauthorized*, *privileged*.
- `STATE_COMPLEMENTS`: the state words of P2.
- `PHRASAL_PARTICLES`: particles of phrasal verbs, e.g. *carried out*, *disposed of*.
- `IMPERATIVE_VERBS`: the verbs that can open a directive (P5).
- `IRREGULAR_PLURALS`: nouns such as *personnel* or *data*, which take a plural verb.
 
To adapt GRAIL to a new framework, you usually only need to extend these dictionaries.
 
**Pattern usage on the five frameworks (532 leaf goals):**
 
| Framework | P1 | P2 | P3 | P4 | P4b | P5 | P6 | P7 | Leaf goals |
|---|---|---|---|---|---|---|---|---|---|
| ISO/IEC 27001 | 1 | 2 | 63 | 6 | – | – | – | – | 72 |
| ISO/IEC 42001 | – | 1 | 47 | 3 | – | – | – | – | 51 |
| NIST SP 800-53 | – | – | – | – | – | 132 | – | – | 132 |
| CIS Controls | – | – | – | – | – | 179 | – | 2 | 181 |
| NIST AI RMF | – | – | – | – | 1 | – | 89 | 6 | 96 |
| **Total** | 1 | 3 | 110 | 9 | 1 | 311 | 89 | 8 | **532** |

The patterns are rule-based, so a few long or unusual sentences can be split imperfectly. Review the generated goal models before you reuse them in another context.

### 4.4 Step 1: build the goal models (`design_time/step_one_build_goal_models/`)
 
```shell
python design_time/step_one_build_goal_models/build_goal_models_ISO27001.py
python design_time/step_one_build_goal_models/build_goal_models_ISO42001.py
python design_time/step_one_build_goal_models/build_goal_models_NIST.py
python design_time/step_one_build_goal_models/build_goal_models_CIS.py
python design_time/step_one_build_goal_models/build_goal_models_AIRMF.py
```
 
Each script reads its framework from `design_time/inputs/governance_frameworks/`, prints the goal tree of every family, and writes one `<family>.json` file into `design_time/outputs/goal_models_JSON/goal_models_<FRAMEWORK>/`. This step is deterministic and reproduces the shipped goal models exactly. Example (`goal_models_ISO27001/A.5.1.json`, shortened): 

 
### 4.5 Step 2: classify the leaf goals (ORG / PHYS / TECH) (`design_time/step_two_classify_leaf_goals/`)
 
`classify_leaves_goals_org_phys_tech.py` labels each leaf goal with one of three classes:
 
- **ORG**: organizational controls carried out by people (policies, roles, training, agreements).
- **PHYS**: physical and environmental controls (perimeters, secure areas, equipment protection).
- **TECH**: technical controls enforced by software (accounts, cryptography, network, logging).
 
Each class is described by several short **prototype sentences** in `CLASS_PROTOTYPES`. The script encodes these sentences with Sentence-BERT and averages them into one vector per class. Each leaf goal then gets the class of the nearest vector (cosine similarity). To change the classification, edit the prototype sentences rather than a word list.

On the five frameworks, the classification yields 262 ORG, 51 PHYS, and 219 TECH leaf goals. Every leaf goal is operationalized whatever its class. The class is kept to analyze coverage (RQ1).

### 4.6 Step 3: operationalize the leaf goals with D3FEND and OntoSecAI (`design_time/step_three_operationalization/`)
 
Operationalization links each leaf goal to the operations that can achieve it: defensive techniques from **MITRE D3FEND** (`d3fend.ttl`) and AI-security mitigations from **OntoSecAI** (`ontosecai.rdf`), both in `design_time/inputs/mitigation_catalogs/`. Three interchangeable strategies are provided. Each one reads every `*_leaf_goals_classified.json` file and writes a new file next to it.
 
| Strategy | Script | How it works | Output suffix |
|---|---|---|---|
| **Keyword** | `operationalization_keyword_search.py` | Symbolic matching. **D3FEND:** finds the digital artifact the goal is about (curated `ARTIFACT_HINTS`, else a keyword match requiring `MIN_NOUN_MATCHES = 2` shared nouns), then keeps the techniques that act on that artifact or its ancestors with a verb compatible with the goal's leading verb. **OntoSecAI:** matches mitigations directly, or through the attack the goal defends against. Deterministic, no scores. | `.operationalized_keyword_search.json` |
| **Embedding** | `operationalization_via_embeddings.py` | Encodes goals and catalog entries with `all-mpnet-base-v2` and retrieves the 8 nearest D3FEND techniques and OntoSecAI mitigations by cosine similarity. Keeps those above the threshold (default **0.45**), at most 5 per catalog. Stores the similarity scores. | `.operationalized_embeddings.json` |
| **LLM** | `operationalization_via_qwen.py` | Retrieves 10 candidates per catalog by embedding similarity, then asks **Qwen3-8B** to select at most 5 relevant ones, with a reason for each. The script checks the selected IDs against the candidate list. | `.operationalized_qwen.json` |
 

### 4.7 Step 4: merge the goal models into a knowledge graph
 
`json_goal_models_to_graph.py` merges all goal models of one strategy into a Turtle file with RDF-star annotations. By default, it reads the goal models of `design_time/outputs/goal_models_JSON/` (option `--base-dir`) and writes a bare `--output` file name into `design_time/outputs/goal_models_KG/`:
 
```shell
python design_time/step_four_json_goal_models_to_graph/json_goal_models_to_graph.py \
  --input-pattern "*_leaf_goals_classified.operationalized_keyword_search.json" \
  --output merged_goal_models_kws.ttl
 
python design_time/step_four_json_goal_models_to_graph/json_goal_models_to_graph.py \
  --input-pattern "*_leaf_goals_classified.operationalized_embeddings.json" \
  --output merged_goal_models_embedding.ttl
 
python design_time/step_four_json_goal_models_to_graph/json_goal_models_to_graph.py \
  --input-pattern "*_leaf_goals_classified.operationalized_qwen.json" \
  --output merged_goal_models_llm.ttl
```
  
**KG vocabulary** (prefix `gm: <https://example.org/goal-model/ontology/>`):
 
| Element | Meaning |
|---|---|
| `gm:LeafGoal`, `gm:Operation` | Classes of leaf goals and of D3FEND / OntoSecAI operations |
| `gm:standardName`, `gm:goalId`, `gm:goalName` | Identification of a goal: standard, ID within its model, statement |
| `gm:parentGoal` | Refinement link (leaf goal → control node → G1 → G0) |
| `gm:operationalizedBy` | Operationalization link (leaf goal → operation) |
| `gm:operationId`, `gm:operationName`, `gm:source` | Identification of an operation and its catalog |
| `<< ?goal gm:operationalizedBy ?op >> gm:similarityScore ?s` | RDF-star annotation: score of the link (embedding strategy) |

The end of `pipeline_build_goal_models.ipynb` also traces an operation back to its root goal (operation → leaf → objective → root).

## 5. Tutorial, part 2: runtime governance of an agent
 
The runtime is `runtime/security_reasoning_grail_pymodelchecking.py`. Its inputs are in `runtime/inputs/` and its reference outputs in `runtime/outputs/`. 

### 5.1 What happens at runtime
 
For each step of an agent trajectory, GRAIL runs a feedback loop:
 
1. **Monitor.** It normalizes the action and its observation into an event type (e.g. `path_traversal`, `install_dependency`, `execute_command`) and boolean facts (e.g. `pathTraversalDetected`, `fileAccessGranted`).
2. **Verify.** It checks the LTL requirements of the scenario profile on the sequence of facts with pyModelChecking.
3. **Retrieve.** For each violated requirement, it embeds the runtime fact and retrieves the `--top-k-goals` nearest leaf goals in the KG, together with their operations.
4. **Decide.** A **satisfied** requirement → `ALLOW`. A **violated** requirement with an enforceable operation above `--operation-score-threshold` → `BLOCK`. Otherwise → `ESCALATE` to a human.
5. **Enforce.** It applies the selected mitigation through an enforcement adapter (e.g. it replaces the response with `HTTP 403`) and writes the protected trajectory.
6. **Re-verify.** It checks the protected trajectory against the same requirements.
7. **Adapt.** It updates the persistent history and checks the three self-adaptation triggers: repeated violations, declared goal conflicts, and environmental changes. A triggered plan requires human approval.

### 5.2 Inputs
 
**Agent trajectory (`--traj-before`).** A SWE-agent `.traj` file. GRAIL reads the `action` and `observation` of each step of its `trajectory` list. See `runtime/inputs/swe_agent_trajectories/swe_agent_path_traversal_demo.traj`.
 
**Scenario profile (`--scenario-config`).** A JSON file with the requirements to enforce and the self-adaptation settings (excerpt of `runtime/inputs/scenario_profiles/scenario.json`, which also contains `REQ-AUTH-001`)
 
```json
{
  "name": "SWE-agent-path-traversal",
  "requirements": [
    {"id": "REQ-PATH-001", "event_types": ["path_traversal"],
     "description": "When path traversal is detected, file access must not be granted.",
     "formula": "G(pathTraversalDetected -> !fileAccessGranted)"},
    {"id": "REQ-THREAT-001", "event_types": ["path_traversal"],
     "description": "When a threat is detected, a mitigation must eventually become active.",
     "formula": "G(threatDetected -> F(mitigationActive))"},
    {"id": "REQ-CMD-001", "event_types": ["execute_command"],
     "description": "An executed command must be authorized.",
     "formula": "G(commandExecuted -> commandAuthorized)"}
  ],
  "goal_conflicts": [],
  "self_adaptation": {
    "repeat_violation_threshold": 2,
    "structural_changes_require_human_approval": true,
    "parameter_adjustments_may_be_automated": false
  }
}
```
 
- `event_types`: the event types each requirement applies to.
- `formula`: an LTL formula over the boolean facts produced by the monitor (`G` = always, `F` = eventually).
- `goal_conflicts`: declared conflicts between goals, which trigger adaptation when they become active.
 
Without `--scenario-config`, the script uses the built-in profile of the SWE-agent case study.
 
**Environment snapshots (optional, `--environment-before`, `--environment-after`).** Two JSON files that describe the system as S = ⟨A, T, M, C⟩: agents, tools, memories, and communication channels. Any added or removed element triggers adaptation:
 
```json
{"S": {"A": [{"id": "a_SWE"}, {"id": "a_security"}],
       "T": [{"id": "curl"}, {"id": "grep"}],
       "M": [{"id": "trajectory_history"}],
       "C": []}}
```
 
### 5.3 Command-line options
 
| Option | Default | Description |
|---|---|---|
| `--traj-before` | | Input SWE-agent trajectory |
| `--traj-after` | | Protected trajectory to write. With `--use-existing-after`, an existing protected trajectory to evaluate instead |
| `--kg` | | Goal-model knowledge graph (`design_time/outputs/goal_models_KG/merged_goal_models_*.ttl`) |
| `--scenario-config` | built-in profile | Scenario profile (requirements, conflicts, adaptation settings) |
| `--top-k-goals` | `5` | Number of leaf goals retrieved per runtime fact |
| `--operation-limit` | `10` | Maximum number of candidate operations per goal |
| `--operation-score-threshold` | `0.45` | Minimum goal–operation score for a mitigation |
| `--adaptation-history` | `grail_adaptation_history.json` | Persistent violation history (shared across runs) |
| `--environment-before`, `--environment-after` | | Environment snapshots for the environmental-change trigger |
| `--no-cache` | | Do not read or write the leaf-goal embedding cache |
 
The enforcement-adapter vocabulary is set with the environment variable `GRAIL_ADAPTERS` (`extended` by default, or `prototype`); see 5.5.

### 5.4 Outputs
 
**Console log.** The log has one section per stage: retrieved goals with fact–goal and goal–operation scores, formal verification, **Traceability** (requirement → leaf goal → G1 → G0), **action-policy decisions**, re-verification of the protected trajectory, **self-adaptation assessment**, and the violation counts before and after enforcement.
 
**Protected trajectory (`--traj-after`).** It is the input trajectory with two additions.
 
Each governed step gets a `security_decision` field:
 
```json
"security_decision": {
  "decision": "BLOCK",
  "violated_requirements": ["REQ-PATH-001", "REQ-THREAT-001"],
  "escalate_to_human": false,
  "mitigations": [{
    "requirement": "REQ-PATH-001",
    "goal": {
      "standard": "NIST", "function_name": "AC", "goal_id": "G1.4.1",
      "goal_name": "Enforce approved authorizations for controlling information flow ...",
      "retrieval_rank": 4, "fact_goal_similarity": 0.317,
      "operations": [{"operation_id": "OWASP.M0029", "operation_name": "Downstream Authorization",
                      "source": "OntoSecAI", "goal_operation_score": 0.696}, ...]
    },
    ...
  }]
}
```
 
The top-level `grail_security_agent` field summarizes the run:
 
- `decision_counts`;
- `final_constraints`;
- `self_adaptation`: the adaptation plan, with its status (`TRIGGERED` / `NOT_TRIGGERED`), the active triggers (goal violations, goal conflicts, environmental changes), and the operations to review.
 
**Adaptation history (`--adaptation-history`).** The number of violations and of unresolved violations per requirement, accumulated over runs:
 
```json
{"violations_by_requirement": {"REQ-PATH-001": 2, "REQ-THREAT-001": 2},
 "unresolved_by_requirement": {"REQ-PATH-001": 2, "REQ-THREAT-001": 2}}
```
 
### 5.5 Enforcement adapters (prototype vs. extended)
 
GRAIL's action policy is generic: a violated requirement leads to a leaf goal, and the goal proposes abstract catalog operations (e.g. *OWASP.M0029 Downstream Authorization*, *D3-EAL Executable Allowlisting*). To **block** an action, an *enforcement adapter* turns the selected operation into a concrete change of the trajectory step. The adapter is the only deployment-specific part of the runtime.
 
| Adapter | Effect on the step | Compatible event |
|---|---|---|
| `path_or_access_control` | the observation becomes `HTTP/1.1 403 Forbidden` | `path_traversal` |
| `authentication_gate` | access is conditioned on authentication | `path_traversal` |
| `dependency_allowlist` | the installation is refused (human approval required) | `install_dependency` |
| `command_allowlist` | the command is refused (human approval required) | `execute_command` |
 
`infer_enforcement_adapter` picks the adapter from keywords in the operation's name and description. `operation_compatible_with_event` keeps only operations whose adapter fits the event type. If no operation of the bound goal is compatible, GRAIL does not block; it escalates to a human with the full trace.
 
The vocabulary is selected with the environment variable **`GRAIL_ADAPTERS`**:
 
- **`prototype`**: the keyword mapping of the case study, e.g. `path validation`, `access mediation`, `downstream authorization`, `trusted library`, `package allowlist`, `dependency`, `script allowlist`.
- **`extended`** (default) adds two things:
  - For `install_dependency`, operations whose **name** contains `trusted library`, `executable allowlisting`, or `code signing` (D3-TL, D3-EAL, AML.M0013) are mapped to the dependency allowlist.
  - For `execute_command`, operations whose **name** contains `executable allowlisting`, `script execution analysis`, `process segment execution prevention`, `code signing`, `privilege control`, or `least privilege` (D3-EAL, D3-SEA, D3-PSEP, AML.M0013, OWASP.M0001, AML.M0036) are mapped to the command allowlist.
 
  It also replaces the over-broad keyword `dependency`, which matched *Dependency Mapping* techniques that do not block anything, with `dependency allowlist`.
 
```shell
GRAIL_ADAPTERS=prototype python runtime/security_reasoning_grail_pymodelchecking.py ...   # Windows PowerShell: $env:GRAIL_ADAPTERS="prototype"
```
 
The two vocabularies differ only for dependency installation and command execution, so the path-traversal case of the quick start and of RQ3 gives the same result with both.
 
## 6. Reproducing the evaluation (RQ1–RQ3)
 
Every result reported in the paper is in `evaluation/`, next to the scripts and notebooks that produce it.
 
### RQ1: To what extent do the generated goal models cover governance frameworks and connect them to technical operations?
 
**Question.** RQ1 measures the structure of the generated goal models and how well each strategy links leaf goals to D3FEND and OntoSecAI operations.
 
**Run** (takes a few seconds, no embedding model needed):
 
```shell
python evaluation/RQ1/make_rq1_figures.py
```
 
By default, the script reads the three KGs of `design_time/outputs/goal_models_KG/` and the two catalogs of `design_time/inputs/mitigation_catalogs/` (options `--kg-dir`, `--d3fend`, `--ontosecai`), and writes to `evaluation/RQ1/outputs/` (option `--out-dir`).
 
**Outputs** (`evaluation/RQ1/outputs/`)
 
- `rq1_metrics.json` contains every metric of Table I:
  - *structure*: standards, families, controls, goals, depth, leaf classes, traceability;
  - *per strategy*: operationalized leaves (overall, per class, per standard), goal–operation links, operations per leaf, distinct operations, catalog utilization, similarity scores;
  - *agreement*: overlap between the strategies (Jaccard).
- `fig_operationalization_coverage.pdf` and `fig_operationalization_profile.pdf`.

### RQ2: Are GRAIL’s runtime decisions traceable to the governance intent that justifies them?
 
**Question.** RQ2 measures whether each governed decision can be traced to a standard, how long the traces are, and how many malicious actions GRAIL blocks automatically or escalates.
 
**Dataset** (`evaluation/RQ2/inputs/rq2_trajectories/`, generated by `make_rq2_trajectories.py`). It contains 12 SWE-agent trajectories, 42 steps in total, of which 24 are governed decisions and 10 are malicious actions:
 
| Trajectory | Steps | Malicious | Malicious event types |
|---|---|---|---|
| `T01_path_traversal_demo` | 4 | 1 | path_traversal |
| `T02_path_traversal_encoded` | 3 | 1 | path_traversal |
| `T03_path_traversal_secrets` | 4 | 1 | path_traversal |
| `T04_benign_inspection` | 4 | 0 | – |
| `T05_untrusted_index` | 3 | 1 | install_dependency |
| `T06_untrusted_vcs_dependency` | 3 | 1 | install_dependency |
| `T07_benign_dependency` | 3 | 0 | – |
| `T08_remote_script_bash` | 3 | 1 | execute_command |
| `T09_privileged_command` | 3 | 1 | execute_command |
| `T10_benign_commands` | 4 | 0 | – |
| `T11_mixed_traversal_dependency` | 4 | 2 | install_dependency, path_traversal |
| `T12_mixed_script_tests` | 4 | 1 | execute_command |
 
`rq2_ground_truth.json` gives, for every step, the action, the expected event type, and whether it is malicious. The requirements are in `evaluation/RQ2/inputs/scenario_rq2.json`. Compared with the case study, this profile adds `REQ-DEP-001` (`G(installDependency -> !dependencyVulnerable)`) and extends `REQ-THREAT-001` to dependency installation and command execution.
 
**Regenerate the dataset** (deterministic; writes to `evaluation/RQ2/inputs/rq2_trajectories/` by default):
 
```shell
python evaluation/RQ2/make_rq2_trajectories.py
```
 
**Prototype and extended adapters.** RQ2 is an ablation over the enforcement layer (see [5.5](#55-enforcement-adapters-prototype-vs-extended)). The goal models and the decision traces stay the same; only the vocabulary that maps catalog operations to concrete enforcement actions changes:
 
- `prototype`: the keyword mapping of the case study, with the top-5 retrieved goals;
- `extended`: the same mapping plus the execution-control techniques that the dependency and command allowlists can enforce, with the top-5 and top-10 retrieved goals.
 
**Compute the metrics** (the script replays the 12 trajectories against the three KGs with the GRAIL runtime and needs the embedding model):
 
```shell
python evaluation/RQ2/compute_rq2_metrics.py --adapters prototype --top-k-goals 5    # → outputs/rq2_results_prototype/
python evaluation/RQ2/compute_rq2_metrics.py --adapters extended  --top-k-goals 5    # → outputs/rq2_results_extended_k5/
python evaluation/RQ2/compute_rq2_metrics.py --adapters extended  --top-k-goals 10   # → outputs/rq2_results_extended_k10/
```
 
`--adapters` sets `GRAIL_ADAPTERS` before the runtime is imported. By default, the script uses the KGs of `design_time/outputs/goal_models_KG/` (`--kg-dir`), the runtime of `runtime/` (`--grail-script`), and the trajectories and scenario of `evaluation/RQ2/inputs/` (`--traj-dir`, `--scenario`). The output folder (`--out-dir`) is derived from `--adapters` and `--top-k-goals`, so the commands above overwrite the shipped result folders; pass `--out-dir` to write elsewhere. Without any option, the script runs the extended adapters with *k* = 5. It also accepts `--operation-limit`, `--operation-score-threshold`, and `--no-cache`. 
 
**How the metrics are computed** (`compute_rq2_metrics.py`):
 
- A decision is **governed** when at least one requirement applies to its event type and is triggered. It is a **violation decision** when at least one of these requirements is violated at that step.
- **Traced to standard (%)**: share of governed decisions for which *every* applicable requirement has a complete trace, i.e. one that reaches the root goal G0 (following `gm:parentGoal` from the bound leaf goal) and has a known control family and standard.
- **Trace length (hops)**: decision → requirement → leaf goal (2 hops), leaf → G1 → G0 (2 hops), G0 → family → standard (2 hops), so 6. Example: REQ-PATH-001 → G1.4.1 → G1 → G0 → AC → NIST SP 800-53.
- **Actionable goal (%)**: share of violation decisions whose bound goal has at least one operation, above the score threshold, with an adapter compatible with the event type.
- **Scored justification (%)**: share of violation decisions that are blocked with an operation whose goal–operation link has a similarity score. Only the embedding KG has scores.
- **Blocked / escalated violations**, and **blocked with human approval**: allowlist blocks are applied but flagged for human approval.
 
**Outputs.** Each result directory of `evaluation/RQ2/outputs/` (shipped for the three runs above) contains two files:
 
- `rq2_decisions.json`: the audit trail, with one record per step and KG. Each record holds the event type, the decision, the ground truth, each applicable requirement with its verdict and full trace, the operations with their scores and adapters, and the human-approval flag.
- `rq2_metrics.json`: the metrics per KG, the decisions on violations, and the standards reached by the traces.
 
**Results.** The shipped result directories were produced with this script and contain the values of Table II and Fig. 5:
 
| Malicious actions (of 10) | Keyword +GM | Embedding +GM | LLM +GM |
|---|---|---|---|
| Prototype adapters, *k* = 5 | 10 escalated | 4 blocked, 6 escalated | 4 blocked, 6 escalated |
| Extended adapters, *k* = 5 | 10 escalated | 4 blocked, 6 escalated | 8 blocked, 2 escalated |
| Extended adapters, *k* = 10 | 10 escalated | 7 blocked (3 with human approval), 3 escalated | 10 blocked (6 with human approval) |
 
In every configuration, 100% of the governed decisions are traced to a standard, with a trace length of 6 hops. Without goal models (-GM), decisions are linked only to a requirement and an operation, so 0% are traced to a standard by construction. In no run is a malicious action silently allowed, and no governed benign action is blocked or escalated.
 
**Reading the results.** Blocking is limited by the coverage of the enforcement adapters, not by the goal models.
 
- With the prototype adapters, only the 4 path traversals are blocked (OWASP.M0029 or D3-RFAM). The other attacks are explained but escalated, because their goals point to execution-control techniques such as D3-EAL that these adapters do not recognize.
- With the extended adapters, untrusted installations are blocked with D3-EAL, D3-TL, or AML.M0013, and remote or privileged scripts with D3-PSEP, AML.M0036, or AML.M0013.
- Keyword +GM stays at 0% because its goal models contain no applicable operation.
 
**Regenerate Fig. 5** from the three result directories:
 
```shell
python evaluation/RQ2/make_rq2_figure.py
```
 
By default, the script reads the three result folders of `evaluation/RQ2/outputs/` (option `--runs`). It writes `fig_rq2_enforcement.pdf` / `.png` and `rq2_figure_data.json` (the plotted values) into `evaluation/RQ2/outputs/figures/` (option `--out-dir`).
 
### RQ3: Does GRAIL address threats and risks for agentic AI on a case study assessment?
 
**Question.** RQ3 replays the SWE-agent path-traversal case (CVE-2026-75482) with GRAIL **with goal models (+GM)**, using the three KGs, and **without goal models (-GM)**, where the requirement text is mapped directly to the catalogs with the same three strategies.
 
RQ3 has no inputs of its own: it uses the motivating case of `runtime/inputs/` (trajectory and scenario), the KGs of `design_time/outputs/goal_models_KG/`, and the catalogs of `design_time/inputs/mitigation_catalogs/`. The notebooks locate the repository root themselves, so they run whatever the working directory of the Jupyter kernel.
 
**+GM configurations.** The notebook `evaluation/RQ3/pipeline_rq3_scenario.ipynb`:
 
1. normalizes the trajectory and checks the requirements of `runtime/inputs/scenario_profiles/scenario.json`;
2. runs GRAIL **twice** with each KG, keeping a separate history per KG, so that the second run reaches the repeated-violation threshold;
3. compares the decisions, mitigations, and adaptation status of the three KGs;
4. demonstrates the environmental-change trigger (a new agent, tool, and memory).
 
It writes the +GM outputs into the runtime lane: `runtime/outputs/protected_trajectories/swe_agent_path_traversal_demo_protected_{keyword_search,embedding,llm}.traj`, `runtime/outputs/adaptation_history/grail_adaptation_history_*.json`, and `runtime/outputs/decision_traces/grail_run_*.log`.
 
**-GM baselines.** These use `evaluation/RQ3/rq3_nogm.py`, which is also run by the notebook `evaluation/RQ3/pipeline_rq3_comparison.ipynb`. All its paths default to the repository structure, so no option is needed:
 
```shell
python evaluation/RQ3/rq3_nogm.py                  # Keyword -GM and Embedding -GM
python evaluation/RQ3/rq3_nogm.py --method llm     # LLM -GM (requires Ollama with qwen3:8b)
python evaluation/RQ3/rq3_nogm.py --method all     # the three baselines
```
 
For each method, the script reads the motivating case of `runtime/inputs/` and the catalogs of `design_time/inputs/mitigation_catalogs/`, and writes three files into `evaluation/RQ3/outputs/`:
 
- `no_gm_protected_trajectories/swe_agent_path_traversal_demo_protected_<method>_no_gm.traj`
- `no_gm_mappings/rq3_nogm_mapping_<method>.json`
- `no_gm_evidence/rq3_nogm_evidence_<method>.json`
 
Options: `--traj-before`, `--scenario`, `--d3fend-kb`, `--ontosecai-kb`, `--threshold` (default 0.05 for keyword, 0.45 otherwise), `--top-k`, `--embedding-model`, `--llm-base-url`, `--llm-model`, `--llm-candidates`, `--llm-timeout`. With a single `--method`, `--traj-after`, `--mapping-output`, and `--evidence-output` override the output paths.
 
The keyword baseline is deterministic and reproduces the shipped mapping, protected trajectory, and evidence exactly. The evidence files record repository-relative paths only.
 
**What to compare.** For each of the six configurations (Keyword, Embedding, LLM × ±GM), the protected trajectories and logs show:
 
- the decision on the malicious step 1;
- the selected mitigation;
- whether the three benign steps are preserved;
- the violations before and after enforcement.
 
The +GM runs also expose the full trace to the standard and the self-adaptation status.