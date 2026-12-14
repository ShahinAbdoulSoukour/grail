## Design time: from governance frameworks to a goal-model knowledge graph
 
This folder implements the **design-time lane** of GRAIL (Fig. 1 of the artifact paper). It turns five governance frameworks into KAOS-like **goal models**, classifies their leaf goals, links them to mitigations from **MITRE D3FEND** and **OntoSecAI**, and merges everything into an **RDF-star knowledge graph (KG)**. The runtime (`../runtime/`) uses this KG to justify and enforce its decisions.
 
```text
inputs/governance_frameworks/
        │
        ▼
step_one_build_goal_models/ ────────────► outputs/goal_models_JSON/   (G0 → G1 → controls → leaf goals)
        │
        ▼
step_two_classify_leaf_goals/ ──────────► outputs/goal_models_JSON/   (+ ORG / PHYS / TECH class)
        │
        ▼
step_three_operationalization/ ◄──────── inputs/mitigation_catalogs/  (D3FEND, OntoSecAI)
        │                    └──────────► outputs/goal_models_JSON/   (+ operations, per strategy)
        ▼
step_four_json_goal_models_to_graph/ ───► outputs/goal_models_KG/     (one RDF-star KG per strategy)
```
 
Each block of the figure is a folder: the inputs, one folder per step (`step_one_…` to `step_four_…`), and the outputs.

### Folder structure
 
```text
design_time/
├── inputs/
│   ├── governance_frameworks/        # iso27001.json, ISO42001.json, NIST.json, CIS.json, AIRMF.json
│   └── mitigation_catalogs/          # d3fend.ttl (MITRE D3FEND), ontosecai.rdf (OntoSecAI)
│                                     #   + explore_*_knowledge_base.ipynb (SPARQL exploration)
├── step_one_build_goal_models/
│   ├── build_goal_models_<FRAMEWORK>.py   # one builder per framework (entry points)
│   ├── clause_to_root_goal.py             # family title      → root goal G0
│   ├── objectives_to_goals.py             # family objective  → objective goal G1
│   └── gov_controls_to_goals.py           # control text      → leaf goals (patterns P1–P7, P4b)
├── step_two_classify_leaf_goals/
│   └── classify_leaves_goals_org_phys_tech.py # ORG / PHYS / TECH (Sentence-BERT prototypes)
├── step_three_operationalization/
│   ├── operationalization_keyword_search.py   # strategy 1: symbolic keyword matching
│   ├── operationalization_via_embeddings.py   # strategy 2: embedding similarity (scored links)
│   └── operationalization_via_qwen.py         # strategy 3: LLM selection (Qwen3-8B)
├── step_four_json_goal_models_to_graph/
│   └── json_goal_models_to_graph.py           # JSON goal models → RDF-star Turtle
├── outputs/
│   ├── goal_models_JSON/goal_models_<FRAMEWORK>/   # one goal model per control family (5 files each)
│   └── goal_models_KG/                             # merged_goal_models_{kws,embedding,llm}.ttl
└── pipeline_build_goal_models.ipynb             # the whole pipeline + SPARQL traceability queries
```
 
### Run the whole pipeline

The notebook `pipeline_build_goal_models.ipynb` runs the same steps (open it from `design_time/`). It ends with SPARQL queries that trace an operation back to its leaf, objective, and root goals.

### Inputs
 
#### Governance frameworks (`inputs/governance_frameworks/`)
 
Each framework is a JSON object with one entry per **control family**. Each entry has a title, an objective, and its controls.

| Framework | File | Families | Controls | Style of the controls |
|---|---|---|---|---|
| ISO/IEC 27001 (Annex A) | `iso27001.json` | 15 | 47 | normative "shall" sentences |
| ISO/IEC 42001 (Annex A) | `ISO42001.json` | 9 | 36 | normative "shall" sentences |
| NIST SP 800-53 | `NIST.json` | 19 | 74 | imperative directives |
| CIS Controls | `CIS.json` | 18 | 148 | imperative directives |
| NIST AI RMF | `AIRMF.json` | 4 | 58 | declarative desired states |
| **Total** | | **65** | **363** | |
 
#### Mitigation catalogs (`inputs/mitigation_catalogs/`)
 
- `d3fend.ttl`: the MITRE D3FEND ontology (v1.6). Its defensive techniques (e.g. *D3-EAL Executable Allowlisting*) are linked to the digital artifacts they act on.
- `ontosecai.rdf`: the OntoSecAI ontology. Its AI-security mitigations (e.g. *OWASP.M0029 Downstream Authorization*, *AML.M0013 Code Signing*) are linked to the attacks they counter.

### Step 1: build the goal models (`step_one_build_goal_models/`)
 
Each family becomes one goal model with four levels:
 
```text
G0         root goal       ← family title     (clause_to_root_goal.py)
└─ G1      objective goal  ← family objective (objectives_to_goals.py)
   └─ G1.i         one node per control (control text kept verbatim)
      └─ G1.i.j    leaf goals ← control text  (gov_controls_to_goals.py)
```
 
- **G0, from the title.** If the title is a noun phrase, a leading verb is added: *Ensure* by default, or the per-family verb set in `ROOT_VERB`. For example, "Management direction for information security" becomes **Provide management direction for information security**. Titles that already start with a verb are kept unchanged.
- **G1, from the objective.** The leading "To" is removed, and so is "to" after "and" or "or". For example, "To ensure authorized user access and to prevent …" becomes **Ensure authorized user access and prevent …**.
- **Leaf goals, from the control text.** `transform_shall_statement()` applies the first grammar pattern that matches, in the order **P1 → P2/P3 → P4 → {P5, P6} → P4b → P7**. When the control names an agent ("approved *by management*"), it is recorded.
 
| Pattern | Source form | Example (input → leaf goals) |
|---|---|---|
| **P1** there shall be | "There shall be a(n) ⟨NP⟩" | *There shall be a formal … disciplinary process …* → **Establish** a formal … disciplinary process … |
| **P2** state complement | "⟨subj⟩ shall be ⟨state⟩" | *Assets … shall be owned* → **Ensure** assets … are owned |
| **P3** passive, multi-verb | "⟨subj⟩ shall be ⟨verb-ed⟩, ⟨verb-ed⟩ …" | *A set of policies … shall be defined, approved by management, published and communicated …* → **Define** / **Approve** (agent: management) / **Publish** / **Communicate** a set of policies … |
| **P3** + disjunctive trigger | "… at planned intervals **or if** …" | *… shall be reviewed at planned intervals or if significant changes occur …* → **Review** … at planned intervals / **Review** … if significant changes occur |
| **P4** active | "⟨subj⟩ shall ⟨verb⟩ …" | *The contractual agreements … shall state …* → **State** … (agent: the contractual agreements …) |
| **P4b** active present | "⟨subj⟩ ⟨verb⟩s …" | *The organization establishes mechanisms …* → **Establish** mechanisms … (agent: the organization) |
| **P5** imperative | "⟨verb1⟩, ⟨verb2⟩, and ⟨verb3⟩ ⟨object⟩" | *Develop, document, and disseminate policy …* → **Develop** / **Document** / **Disseminate** policy … |
| **P6** declarative | "⟨subj⟩ are ⟨verb-ed⟩, ⟨verb-ed⟩ …" | *Roles … are clearly defined, documented, and understood* → **Define** / **Document** / **Understand** roles … |
| **P7** fallback | anything else | *Evaluations … meet applicable requirements …* → **Ensure** evaluations … meet applicable requirements … |
 
The order matters. P5 is tried before P6 because a directive can contain "are" in a subordinate clause. P7 guarantees that every control yields at least one goal, without inventing content.
 
Pattern usage on the five frameworks:
 
| Framework | P1 | P2 | P3 | P4 | P4b | P5 | P6 | P7 | Leaf goals |
|---|---|---|---|---|---|---|---|---|---|
| ISO/IEC 27001 | 1 | 2 | 63 | 6 | – | – | – | – | 72 |
| ISO/IEC 42001 | – | 1 | 47 | 3 | – | – | – | – | 51 |
| NIST SP 800-53 | – | – | – | – | – | 132 | – | – | 132 |
| CIS Controls | – | – | – | – | – | 179 | – | 2 | 181 |
| NIST AI RMF | – | – | – | – | 1 | – | 89 | 6 | 96 |
| **Total** | 1 | 3 | 110 | 9 | 1 | 311 | 89 | 8 | **532** |
 
The patterns rely on small dictionaries at the top of `gov_controls_to_goals.py`:
 
- `PARTICIPLE_LEMMAS`: participle → base form;
- `NON_PARTICIPLES`: "-ed" adjectives such as *unauthorized*;
- `STATE_COMPLEMENTS`;
- `PHRASAL_PARTICLES`;
- `IMPERATIVE_VERBS`;
- `IRREGULAR_PLURALS`.

### Step 2: classify the leaf goals (`step_two_classify_leaf_goals/`)
 
Each leaf goal is labeled with one of three classes:
 
- **ORG**: organizational, carried out by people (policies, roles, training, agreements);
- **PHYS**: physical or environmental (perimeters, secure areas, equipment);
- **TECH**: technical, enforced by software (accounts, cryptography, network, logging).
 
Each class is described by several **prototype sentences** (`CLASS_PROTOTYPES`). They are encoded with Sentence-BERT and averaged into one vector per class, and each leaf goal takes the class of the nearest vector (cosine similarity). To change the classification, edit the prototype sentences.
 
The module has no CLI. `classify_leaf_goal(model)` adds a `class` field to every leaf of a goal model; see the loop in [Run the whole pipeline](#run-the-whole-pipeline).
 
Output: `<family>_leaf_goals_classified.json`, next to each goal model. Result: 262 ORG, 51 PHYS, 219 TECH leaf goals. Every leaf goal is operationalized in step 3 whatever its class; the class is kept to analyze coverage (RQ1).


### Step 3: operationalize the leaf goals (`step_three_operationalization/`)
 
Each strategy reads every `*_leaf_goals_classified.json` file and writes a new file next to it, linking each leaf goal to D3FEND techniques and OntoSecAI mitigations.
 
| Strategy | Script | How it works | Output suffix |
|---|---|---|---|
| **Keyword** | `operationalization_keyword_search.py` | Symbolic and deterministic, with no scores. **D3FEND:** finds the digital artifact the goal is about (curated `ARTIFACT_HINTS`, else at least `MIN_NOUN_MATCHES = 2` shared nouns), then keeps the techniques that act on this artifact or its ancestors with a verb compatible with the goal's leading verb. **OntoSecAI:** matches mitigations directly, or through the attack the goal defends against. | `.operationalized_keyword_search.json` |
| **Embedding** | `operationalization_via_embeddings.py` | Encodes goals and catalog entries with `all-mpnet-base-v2`, retrieves the 8 nearest entries per catalog, and keeps those above the threshold (default **0.45**), at most 5 per catalog. Each link gets a **similarity score**. Options: `--d3fend-threshold`, `--ontosecai-threshold`, `--model`. | `.operationalized_embeddings.json` |
| **LLM** | `operationalization_via_qwen.py` | Retrieves 10 candidates per catalog by embedding similarity, then asks **Qwen3-8B** to select at most 5, each with a reason. The selected IDs are checked against the candidates. The endpoint and sampling settings are at the top of the script (`LLAMA_BASE_URL`, `LLAMA_MODEL`, `TEMPERATURE`, `MAX_TOKENS`, …). | `.operationalized_qwen.json` |
 
Some families can return an `LLM error`; in our run, CIS.1, CIS.2, CIS.11, CIS.12, AC, CA, CP, GOVERN, and MANAGE did. Rerun the LLM script for these families only by setting `INPUT_PATTERN` to their file names.

### Step 4: merge into a knowledge graph (`step_four_json_goal_models_to_graph/`)
 
`json_goal_models_to_graph.py` merges the goal models of **one strategy** into one Turtle file with RDF-star annotations.
 
- **Input:** the files matching `--input-pattern` under `--base-dir`, which defaults to `outputs/goal_models_JSON/`.
- **Output:** the `--output` file. A bare file name is written to `outputs/goal_models_KG/`.
 
| Strategy | `--input-pattern` | `--output` |
|---|---|---|
| Keyword | `*_leaf_goals_classified.operationalized_keyword_search.json` | `merged_goal_models_kws.ttl` |
| Embedding | `*_leaf_goals_classified.operationalized_embeddings.json` (default) | `merged_goal_models_embedding.ttl` |
| LLM | `*_leaf_goals_classified.operationalized_qwen.json` | `merged_goal_models_llm.ttl` |
 
KG vocabulary (prefix `gm: <https://example.org/goal-model/ontology/>`):
 
| Element | Meaning |
|---|---|
| `gm:LeafGoal`, `gm:Operation` | Leaf goals; D3FEND / OntoSecAI operations |
| `gm:standardName`, `gm:goalId`, `gm:goalName` | Standard, ID within the goal model, and statement of a goal |
| `gm:parentGoal` | Refinement: leaf goal → control node → G1 → G0 |
| `gm:operationalizedBy` | Operationalization: leaf goal → operation |
| `gm:operationId`, `gm:operationName`, `gm:source` | ID, name, and catalog of an operation |
| `<< ?goal gm:operationalizedBy ?op >> gm:similarityScore ?s` | RDF-star score of a link (embedding strategy) |