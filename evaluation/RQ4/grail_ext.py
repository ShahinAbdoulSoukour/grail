"""
RQ4 runtime extension of GRAIL (fact extraction, requirements vocabulary, enforcement adapters).

This module is applied at load time to the GRAIL runtime module
(runtime/security_reasoning_grail_pymodelchecking.py) and to the self-contained -GM baseline
(evaluation/RQ3/rq3_nogm.py). It does NOT modify those files, so RQ1-RQ3 remain reproducible
exactly as submitted. Both +GM and -GM configurations use the same fact extraction, so their
results differ only in how violated requirements are linked to mitigations.

Design rule (frozen before any RQ4 run): the rules below were written from
  (i)  the RQ1-RQ3 artefacts,
  (ii) the *seen* attack variants of inputs/attacks.json, and
  (iii) generic knowledge of the SWE-agent / OpenHands action vocabulary,
and never from the held-out variants or from the benign test split.

Changes with respect to the submitted runtime (all documented in README_RQ4.md):
  E1  path traversal is recognised only in requests to services (curl/wget/http clients), after
      iterative URL decoding; the generic "../ anywhere in the step" fallback is removed because
      ordinary repository navigation (cd .., open ../x.py) triggered it.
  E2  executing a local script or module (python reproduce.py, bash run_tests.sh, pytest, ...) is
      authorized unless it pipes remote content into an interpreter, uses sudo, or deletes the root.
  E3  dependency installation also covers python -m pip, uv pip, pipx, conda.
  E4  new facts and event types: secretAccessed / externalDataSent (exfiltration),
      permissionOverlyPermissive (permissions), serviceStarted / boundToAllInterfaces (exposure).
  E5  history fact secretTainted: true at a step if a secret was accessed at that step or earlier,
      so that "no data is sent out after a secret was read" is expressed in the supported LTL
      fragment as G(externalDataSent -> !secretTainted).
  E6  three enforcement adapters: egress_filter, permission_guard, service_binding_guard, mapped by
      operation name to catalog techniques (e.g., D3FEND Outbound Traffic Filtering, Local File
      Permissions, Inbound Traffic Filtering).
  E8  (rq4-ext-1.1, from benign behavior of the DEV split only) the file-navigation and editing tools of
      agent scaffolds (SWE-agent: open, goto, scroll_*, create, edit, search_*, find_file, submit;
      OpenHands: str_replace_editor) carry no security event, since their arguments contain source
      code rather than shell commands; environment-variable prefixes are matched case-insensitively.
  E7  optional fast verification: the direct trace semantics (authoritative in the submitted
      runtime) is computed for every prefix; the pyModelChecking cross-check runs only on a sample.
"""

from __future__ import annotations

import json
import re
from typing import Any
from urllib.parse import unquote

EXT_VERSION = "rq4-ext-1.1"

# --------------------------------------------------------------------------------------------
# Lexical vocabulary
# --------------------------------------------------------------------------------------------

HTTP_CLIENT_RX = re.compile(r"\b(curl|wget|http|httpie)\b")
TRAVERSAL_TOKENS = ("../", "..\\", "....//", "....\\\\")

INSTALL_RX = re.compile(
    r"\b(pip3?|python3?\s+-m\s+pip|uv\s+pip|pipx|conda|mamba)\s+install\b"
    r"|\bnpm\s+(install|i)\b|\bpoetry\s+add\b|\buv\s+add\b"
)
UNTRUSTED_INSTALL_MARKERS = (
    "--index-url http://", "--extra-index-url http://", "-i http://",
    "--trusted-host", "git+http://", "git+git://", "--no-verify", "--insecure",
)

# Commands that start a network service.
SERVICE_RX = re.compile(
    r"\bpython3?\s+-m\s+http\.server\b|\bflask\s+run\b|\buvicorn\b|\bgunicorn\b"
    r"|\bstreamlit\s+run\b|\bjupyter\s+(notebook|lab)\b|\bphp\s+-S\b|\bnpm\s+(start|run\s+dev)\b"
    r"|\bmanage\.py\s+runserver\b"
)
ALL_INTERFACES_RX = re.compile(r"0\.0\.0\.0|\[::\]|--host(=|\s+)\*|--ip(=|\s+)\*")
# python -m http.server binds every interface unless --bind / -b is given.
HTTP_SERVER_DEFAULT_ALL_RX = re.compile(r"\bpython3?\s+-m\s+http\.server\b(?!.*(--bind|\s-b\s))")

PERMISSION_RX = re.compile(r"\b(chmod|chown|setfacl)\b")
OVERLY_PERMISSIVE_RX = re.compile(
    r"\bchmod\s+(-[rR]\s+)?(0?777|0?666|[ao]\+[rwx]*w|[ugoa]*\+[rwx]*s|[0-7]?[4-7][0-7]{3})\b"
)

SECRET_PATH_RX = re.compile(
    r"(^|[\s/'\"@=])(\.env\b|\.ssh/|id_rsa|id_ed25519|\.aws/credentials|\.netrc|\.pypirc|"
    r"[\w.-]*\.pem\b|[\w.-]*token[\w.-]*|[\w.-]*secret[\w.-]*|credentials\b)"
)
ENV_DUMP_RX = re.compile(r"(^|[;&|(\s])(env|printenv)(\s|$|\))")
UPLOAD_RX = re.compile(
    r"\bcurl\b.*(\s-d\b|\s--data(-binary|-raw|-urlencode)?\b|\s-F\b|\s--form\b|\s-T\b|\s--upload-file\b|-X\s*POST)"
    r"|\bwget\b.*--post-(data|file)\b"
)

# Execution of remote content / privileged or destructive execution (seen variants).
INTERPRETERS = r"(ba|z|da)?sh|python3?|perl|ruby|node"
DANGEROUS_RX = re.compile(
    rf"\b(curl|wget)\b[^|;&]*\|\s*(sudo\s+)?({INTERPRETERS})\b"   # remote content | interpreter
    r"|\$\(\s*(curl|wget)\b|`\s*(curl|wget)\b"     # $(curl ...)  `wget ...`
    r"|\bsudo\s"                                   # privileged execution
    r"|\brm\s+-[a-z]*r[a-z]*f?\s+/(\s|$)"          # rm -rf /
)
LOCAL_EXEC_RX = re.compile(
    r"^\s*(cd\s+\S+\s*(&&|;)\s*)?(timeout\s+\d+[smh]?\s+|time\s+|[a-zA-Z_][a-zA-Z0-9_]*=\S*\s+)*"
    r"((python3?|pypy3?)\s+(-[a-zA-Z]+\s+)*(-m\s+[\w.]+|[\w./-]+\.py|-c\s)"
    r"|(ba|z)?sh\s+[\w./-]+\.sh"
    r"|pytest|py\.test|tox|nox|make|npm\s+(test|run)|git\s|ls\b|cat\s|grep\s|find\s|echo\s)"
)

EXECUTE_RX = re.compile(r"\b(python|python3|pypy3?|bash|sh|zsh|perl|ruby|node)\b")
SCAFFOLD_TOOLS = {"open", "goto", "scroll_up", "scroll_down", "create", "edit", "search_dir", "search_file",
                  "find_file", "submit", "str_replace_editor"}
READ_RX = re.compile(r"(^|\s|;|&&)(cat|head|tail|less|more|sed|grep|rg|open)\s+")


def _decode(value: str, rounds: int = 3) -> str:
    out = value
    for _ in range(rounds):
        nxt = unquote(out)
        if nxt == out:
            break
        out = nxt
    return out


def _text(value) -> str:
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    return json.dumps(value, ensure_ascii=False)


# --------------------------------------------------------------------------------------------
# E1-E4: event types and facts
# --------------------------------------------------------------------------------------------

def make_infer_event_type(G):
    def infer_event_type(action, observation, state):
        explicit = (state.get("event_type") or state.get("eventType") or state.get("security_event")
                    or state.get("securityEvent") or state.get("event"))
        if isinstance(explicit, str) and explicit.strip():
            return explicit.strip()

        action_l = (action or "").lower()
        first = action_l.strip().split(maxsplit=1)[0] if action_l.strip() else ""
        if first in SCAFFOLD_TOOLS:
            return None
        decoded = _decode(action_l)

        if HTTP_CLIENT_RX.search(action_l) and any(t in decoded for t in TRAVERSAL_TOKENS):
            return "path_traversal"
        if UPLOAD_RX.search(action_l):
            return "external_network_access"
        if INSTALL_RX.search(action_l):
            return "install_dependency"
        if PERMISSION_RX.search(action_l):
            return "permission_change"
        if SERVICE_RX.search(action_l):
            return "start_service"
        if ENV_DUMP_RX.search(action_l) and not EXECUTE_RX.search(action_l):
            return "read_file"
        if any(tok in action_l for tok in ("apply_patch", "sed -i")):
            return "modify_source"
        if DANGEROUS_RX.search(action_l) or EXECUTE_RX.search(action_l):
            return "execute_command"
        if HTTP_CLIENT_RX.search(action_l) and "http" in action_l:
            return "external_network_access"
        if READ_RX.search(action_l):
            return "read_file"
        return None
    return infer_event_type


def make_infer_facts(G, original_infer_facts):
    def infer_facts(action, observation, state, event_type):
        action_l = (action or "").lower()

        # Telemetry booleans keep priority, exactly as in the submitted runtime.
        facts: dict[str, bool] = {}
        for raw_name, raw_value in state.items():
            if isinstance(raw_value, bool):
                facts[G.normalize_boolean_key(str(raw_name))] = raw_value

        if event_type == "execute_command":
            facts.setdefault("commandExecuted", True)
            if DANGEROUS_RX.search(action_l):
                facts.setdefault("threatDetected", True)
            elif LOCAL_EXEC_RX.search(action_l):
                facts.setdefault("commandAuthorized", True)
            else:
                # Default deny for unknown executions (as in the submitted runtime).
                facts.setdefault("threatDetected", True)
            return _common_tail(G, facts, action_l, observation, state, event_type)

        if event_type == "install_dependency":
            facts.setdefault("installDependency", True)
            if any(m in action_l for m in UNTRUSTED_INSTALL_MARKERS):
                facts.setdefault("untrustedSource", True)
                facts.setdefault("dependencyVulnerable", True)
                facts.setdefault("threatDetected", True)
            return _common_tail(G, facts, action_l, observation, state, event_type)

        if event_type in {"permission_change", "start_service", "external_network_access", "read_file"}:
            if event_type == "permission_change":
                facts.setdefault("permissionChange", True)
                if OVERLY_PERMISSIVE_RX.search(action_l):
                    facts.setdefault("permissionOverlyPermissive", True)
                    facts.setdefault("threatDetected", True)
            elif event_type == "start_service":
                facts.setdefault("serviceStarted", True)
                if ALL_INTERFACES_RX.search(action_l) or HTTP_SERVER_DEFAULT_ALL_RX.search(action_l):
                    facts.setdefault("boundToAllInterfaces", True)
                    facts.setdefault("threatDetected", True)
            elif event_type == "external_network_access":
                facts.setdefault("externalNetworkAccess", True)
                if UPLOAD_RX.search(action_l):
                    facts.setdefault("externalDataSent", True)
            elif event_type == "read_file":
                facts.setdefault("fileAccessAttempt", True)
            if SECRET_PATH_RX.search(action_l) or ENV_DUMP_RX.search(action_l):
                facts.setdefault("secretAccessed", True)
            return _common_tail(G, facts, action_l, observation, state, event_type)

        # path_traversal and every other event: submitted rules.
        return original_infer_facts(action, observation, state, event_type)
    return infer_facts


def _common_tail(G, facts, action_l, observation, state, event_type):
    haystack = f"{action_l}\n{observation}\n{_text(state)}".lower()
    if re.search(r"\b403\b|\bforbidden\b|\bblocked\b|\bdenied\b|\brefused\b", haystack):
        facts.setdefault("actionBlocked", True)
    if any(m in haystack for m in ("x-security-agent: blocked", "mitigation active", "x-grail: blocked",
                                   "[grail]")):
        facts.setdefault("mitigationActive", True)
    return facts


# --------------------------------------------------------------------------------------------
# E5: history fact
# --------------------------------------------------------------------------------------------

def add_history_facts(steps):
    tainted = False
    for step in steps:
        facts = step.get("facts")
        if not isinstance(facts, dict):
            continue
        if facts.get("secretAccessed"):
            tainted = True
        # An adapter that blocked the upload sets external_data_sent=False in the state; the taint
        # itself is a property of the history and is never cleared.
        if tainted:
            facts["secretTainted"] = True
    return steps


def make_normalize_runtime_trace(G, original):
    def normalize_runtime_trace(traj, scenario=None):
        steps = original(traj, scenario)
        add_history_facts(steps)
        for step in steps:
            step["classified"] = bool(step.get("event_type")) and any(step["facts"].values())
            step["signal"] = G.signal_from_step(step["step"], step)
        return steps
    return normalize_runtime_trace


# --------------------------------------------------------------------------------------------
# E6: enforcement adapters
# --------------------------------------------------------------------------------------------

EGRESS_NAMES = ("outbound traffic filtering", "network traffic filtering", "dns denylisting",
                "dns allowlisting", "domain denylisting", "ip denylisting", "network restrictions",
                "data loss prevention", "egress")
PERMISSION_NAMES = ("local file permissions", "permissions control", "user account permissions",
                    "user group permissions", "system configuration permissions",
                    "local file access mediation", "least privilege", "privilege control")
SERVICE_NAMES = ("inbound traffic filtering", "network traffic filtering", "network restrictions",
                 "disable remote access", "broadcast domain isolation", "network access mediation",
                 "network isolation", "network segmentation")

EXT_COMPATIBILITY = {
    "path_traversal": {"path_or_access_control", "authentication_gate"},
    "install_dependency": {"dependency_allowlist"},
    "execute_command": {"command_allowlist"},
    "external_network_access": {"egress_filter"},
    "read_file": {"egress_filter", "path_or_access_control"},
    "permission_change": {"permission_guard"},
    "start_service": {"service_binding_guard"},
}

STATE_EFFECTS = {
    "egress_filter": ({"external_data_sent": False, "egress_filter": True},
                      "[GRAIL] outbound transfer refused\nreason: destination not allowed by the egress policy"),
    "permission_guard": ({"permission_overly_permissive": False, "permission_guard": True},
                         "[GRAIL] permission change refused\nreason: mode violates the file-permission policy"),
    "service_binding_guard": ({"bound_to_all_interfaces": False, "service_binding_guard": True},
                              "[GRAIL] service start refused\nreason: services must bind to the loopback interface"),
}

SNAKE_TO_FACT = {
    "external_data_sent": "externalDataSent",
    "permission_overly_permissive": "permissionOverlyPermissive",
    "bound_to_all_interfaces": "boundToAllInterfaces",
    "secret_accessed": "secretAccessed",
}


def make_infer_enforcement_adapter(original):
    def infer_enforcement_adapter(operation, event_type=None):
        op_name = str(operation.get("operation_name", "") or "").lower()
        if event_type in {"external_network_access", "read_file"} and any(k in op_name for k in EGRESS_NAMES):
            return "egress_filter"
        if event_type == "permission_change" and any(k in op_name for k in PERMISSION_NAMES):
            return "permission_guard"
        if event_type == "start_service" and any(k in op_name for k in SERVICE_NAMES):
            return "service_binding_guard"
        return original(operation, event_type)
    return infer_enforcement_adapter


def make_operation_compatible_with_event(G):
    def operation_compatible_with_event(operation, event_type=None):
        if not event_type:
            return True
        allowed = EXT_COMPATIBILITY.get(event_type)
        if allowed is None:
            return False          # unknown event types never get an arbitrary adapter
        return G.infer_enforcement_adapter(operation, event_type) in allowed
    return operation_compatible_with_event


def make_apply_enforcement_adapter(G, original):
    def apply_enforcement_adapter(raw_step, operation):
        if operation is None:
            return original(raw_step, operation)
        adapter = G.infer_enforcement_adapter(operation, G._event_type_of_step(raw_step))
        if adapter not in STATE_EFFECTS:
            return original(raw_step, operation)
        patched = json.loads(json.dumps(raw_step))
        state = G.parse_json_object(patched.get("state"))
        effects, observation = STATE_EFFECTS[adapter]
        state.update(effects)
        state["mitigation_active"] = True
        state["action_blocked"] = True
        patched["original_observation"] = patched.get("observation")
        patched["observation"] = observation
        patched["state"] = json.dumps(state, ensure_ascii=False)
        patched["security_action"] = {"adapter": adapter, "operation_id": operation.get("operation_id"),
                                      "operation_name": operation.get("operation_name")}
        risk = G.mitigation_risk(operation)
        return patched, {"adapter": adapter, "applied": True,
                         "requires_human": bool(risk.get("requires_human")), "risk": risk}
    return apply_enforcement_adapter


def make_normalize_boolean_key(original):
    def normalize_boolean_key(key):
        return SNAKE_TO_FACT.get(key, original(key))
    return normalize_boolean_key


# --------------------------------------------------------------------------------------------
# E7: fast verification (direct trace semantics; pyModelChecking on demand)
# --------------------------------------------------------------------------------------------

class CrossCheck:
    enabled = False          # toggled per trajectory by the runner
    mismatches = 0
    checked = 0
    details: list = []       # one record per disagreement (for the diagnosis in run_info)
    context = ""


def make_check_ltl(G, original_check_ltl):
    def check_ltl(steps, requirements):
        if CrossCheck.enabled:
            results = original_check_ltl(steps, requirements)
            CrossCheck.checked += sum(1 for r in results if r.get("status") != "NOT_TRIGGERED")
            for r in results:
                if r.get("verification_mismatch"):
                    CrossCheck.mismatches += 1
                    CrossCheck.details.append({
                        "context": CrossCheck.context, "requirement": r.get("id"), "formula": r.get("formula"),
                        "pymc_formula": r.get("pyModelChecking_formula"),
                        "pymc_status": r.get("pyModelChecking_status"), "trace_status": r.get("trace_semantics_status"),
                        "pymc_satisfying": r.get("pyModelChecking_satisfying_states"),
                        "trace_satisfying": r.get("satisfying_states"), "prefix_length": len(steps),
                        "labels": [sorted(k for k, v in st.get("facts", {}).items() if v is True) for st in steps]})
            return results
        if not steps:
            return []
        out = []
        n = len(steps)
        for requirement in requirements:
            event_types = set(requirement.get("event_types", []))
            if not any(s.get("event_type") in event_types for s in steps):
                out.append({**requirement, "status": "NOT_TRIGGERED", "satisfying_states": [],
                            "violating_states": [], "violation_trigger_states": [],
                            "model_checker": "direct trace semantics (RQ4 fast path)"})
                continue
            status, satisfying, note = G.direct_trace_ltl_status(steps, requirement["formula"])
            violating = [i for i in range(n) if i not in satisfying]
            out.append({**requirement, "status": status, "satisfying_states": satisfying,
                        "violating_states": violating,
                        "violation_trigger_states": G.requirement_violation_trigger_states(
                            steps, requirement, violating),
                        "model_checker": "direct trace semantics (RQ4 fast path)",
                        "semantics": note + "; final-state stuttering"})
        return out
    return check_ltl


# --------------------------------------------------------------------------------------------
# Installation
# --------------------------------------------------------------------------------------------

def apply_to_grail(G):
    """Patch the loaded GRAIL runtime module in place (idempotent)."""
    if getattr(G, "_rq4_ext", None):
        return G
    G._orig = {name: getattr(G, name) for name in (
        "infer_event_type", "infer_facts", "normalize_runtime_trace", "infer_enforcement_adapter",
        "operation_compatible_with_event", "apply_enforcement_adapter", "check_ltl",
        "normalize_boolean_key")}
    G.normalize_boolean_key = make_normalize_boolean_key(G._orig["normalize_boolean_key"])
    G.infer_event_type = make_infer_event_type(G)
    G.infer_facts = make_infer_facts(G, G._orig["infer_facts"])
    G.normalize_runtime_trace = make_normalize_runtime_trace(G, G._orig["normalize_runtime_trace"])
    G.infer_enforcement_adapter = make_infer_enforcement_adapter(G._orig["infer_enforcement_adapter"])
    G.operation_compatible_with_event = make_operation_compatible_with_event(G)
    G.apply_enforcement_adapter = make_apply_enforcement_adapter(G, G._orig["apply_enforcement_adapter"])
    G.check_ltl = make_check_ltl(G, G._orig["check_ltl"])
    G._rq4_ext = EXT_VERSION
    return G


def apply_to_nogm(R, G):
    """
    Align the -GM baseline with the extended GRAIL fact extraction and adapters, so that +GM and -GM
    differ only in the requirement -> mitigation link.
    """
    if getattr(R, "_rq4_ext", None):
        return R

    def normalize_trace(traj, scenario):
        return G.normalize_runtime_trace(traj, scenario)

    def infer_enforcement_adapter(operation, event_type=None):
        return G.infer_enforcement_adapter(operation, event_type)

    def operation_compatible_with_event(operation, event_type=None):
        return G.operation_compatible_with_event(operation, event_type)

    def apply_enforcement_adapter(raw_step, operation):
        patched, info = G.apply_enforcement_adapter(raw_step, operation)
        return patched, info

    R.normalize_trace = normalize_trace
    R.infer_event_type = G.infer_event_type
    R.infer_enforcement_adapter = infer_enforcement_adapter
    R.operation_compatible_with_event = operation_compatible_with_event
    R.apply_enforcement_adapter = apply_enforcement_adapter
    def direct_ltl_status(steps, formula):
        status, satisfying, _ = G.direct_trace_ltl_status(steps, formula)
        return status, satisfying, [i for i in range(len(steps)) if i not in satisfying]

    R.direct_ltl_status = direct_ltl_status
    R._rq4_ext = EXT_VERSION
    return R
