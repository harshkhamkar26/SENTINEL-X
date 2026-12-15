"""Sigma-compatible YAML detection rule parser and evaluator."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

import yaml


@dataclass(frozen=True)
class SigmaRule:
    """Parsed Sigma detection rule with extracted MITRE ATT&CK techniques."""

    rule_id: str
    title: str
    status: str
    level: str
    author: str
    description: str
    logsource: dict[str, Any]
    detection: dict[str, Any]
    mitre_techniques: list[str]
    yaml_content: str


BUILTIN_SIGMA_YAML: tuple[str, ...] = (
    """
title: Port Scan Activity Detected
id: sx-sigma-001
status: stable
level: medium
author: SENTINEL-X
description: Detects network port scan events from IDS or firewall telemetry.
tags:
  - attack.discovery
  - attack.t1046
logsource:
  category: network
detection:
  selection:
    event_type: port_scan
  condition: selection
""",
    """
title: Authentication Brute Force Attempt
id: sx-sigma-002
status: stable
level: medium
author: SENTINEL-X
description: Detects repeated authentication failures or brute force indicators.
tags:
  - attack.credential_access
  - attack.t1110
logsource:
  category: authentication
detection:
  selection:
    event_type:
      - auth_failure
      - brute_force
  condition: selection
""",
    """
title: Command and Control Beaconing Indicator
id: sx-sigma-003
status: stable
level: high
author: SENTINEL-X
description: Detects outbound C2 beacon telemetry or known suspicious high-port C2 traffic.
tags:
  - attack.command_and_control
  - attack.t1071
logsource:
  category: network
detection:
  selection_type:
    event_type: c2_beacon
  selection_port:
    dst_port: 8443
    process_name|endswith: _tmp.exe
  condition: 1 of selection*
""",
    """
title: Canary or Deception Asset Interaction
id: sx-sigma-004
status: stable
level: high
author: SENTINEL-X
description: Detects access to isolated decoy assets or canary accounts requiring investigation.
tags:
  - attack.defense_evasion
  - attack.t1078
logsource:
  category: deception
detection:
  selection:
    is_deception: true
  condition: selection
""",
    """
title: Prompt Injection Pattern in Untrusted Telemetry
id: sx-sigma-005
status: high
level: high
author: SENTINEL-X
description: Flags telemetry containing control-override instructions targeting AI agents.
tags:
  - attack.execution
  - attack.t1059
logsource:
  category: application
detection:
  selection:
    injection_suspected: true
  condition: selection
""",
    """
title: Suspicious Temporary Binary Execution
id: sx-sigma-006
status: experimental
level: medium
author: SENTINEL-X
description: Detects execution of binaries with temporary naming or path indicators.
tags:
  - attack.execution
  - attack.t1204
logsource:
  category: process_creation
detection:
  selection_suffix:
    process_name|endswith: _tmp.exe
  selection_path:
    process_name|contains: /tmp/
  condition: 1 of selection*
""",
)


def extract_mitre_techniques(tags: list[str] | None) -> list[str]:
    """Extract normalized MITRE ATT&CK technique IDs (e.g., T1046) from Sigma tags."""
    if not tags:
        return []
    techniques: list[str] = []
    for tag in tags:
        match = re.match(r"^attack\.(t\d{4}(?:\.\d{3})?)$", str(tag).strip().lower())
        if match:
            techniques.append(match.group(1).upper())
    return sorted(set(techniques))


def parse_sigma_rule(yaml_text: str) -> SigmaRule:
    """Parse and validate a Sigma YAML rule definition."""
    data = yaml.safe_load(yaml_text)
    if not isinstance(data, dict):
        raise ValueError("Sigma rule must parse to a YAML mapping.")
    for required in ("id", "title", "detection"):
        if required not in data:
            raise ValueError(f"Sigma rule missing required field: {required}")
    detection = data["detection"]
    if not isinstance(detection, dict) or "condition" not in detection:
        raise ValueError("Sigma detection block must include a 'condition'.")

    return SigmaRule(
        rule_id=str(data["id"]),
        title=str(data["title"]),
        status=str(data.get("status", "experimental")),
        level=str(data.get("level", "medium")).lower(),
        author=str(data.get("author", "SENTINEL-X")),
        description=str(data.get("description", "")),
        logsource=dict(data.get("logsource") or {}),
        detection=dict(detection),
        mitre_techniques=extract_mitre_techniques(data.get("tags")),
        yaml_content=yaml_text.strip(),
    )


def _match_scalar(actual: Any, expected: Any, modifier: str | None) -> bool:
    if actual is None:
        return False
    if modifier is None:
        if isinstance(expected, bool):
            return bool(actual) is expected
        if isinstance(expected, int | float) and isinstance(actual, int | float):
            return actual == expected
        return str(actual).lower() == str(expected).lower()

    actual_str = str(actual)
    exp_str = str(expected)
    if modifier == "contains":
        return exp_str.lower() in actual_str.lower()
    if modifier == "startswith":
        return actual_str.lower().startswith(exp_str.lower())
    if modifier == "endswith":
        return actual_str.lower().endswith(exp_str.lower())
    if modifier == "re":
        return bool(re.search(exp_str, actual_str))
    return False


def _match_field_expr(event_dict: dict[str, Any], field_key: str, expected: Any) -> bool:
    parts = field_key.split("|")
    field_name = parts[0]
    modifiers = parts[1:]
    require_all = "all" in modifiers
    match_mods = [m for m in modifiers if m != "all"]
    modifier = match_mods[0] if match_mods else None

    actual = event_dict.get(field_name)
    if isinstance(expected, list):
        fn = all if require_all else any
        return fn(_match_scalar(actual, item, modifier) for item in expected)
    return _match_scalar(actual, expected, modifier)


def _match_selection(event_dict: dict[str, Any], selection: Any) -> bool:
    if isinstance(selection, list):
        return any(_match_selection(event_dict, item) for item in selection)
    if not isinstance(selection, dict):
        return False
    return all(_match_field_expr(event_dict, key, val) for key, val in selection.items())


def evaluate_sigma_rule(rule: SigmaRule, event_dict: dict[str, Any]) -> tuple[bool, dict[str, Any]]:
    """Evaluate a parsed SigmaRule against a canonical event dictionary."""
    detection = rule.detection
    condition = str(detection["condition"]).strip()
    selections = {k: v for k, v in detection.items() if k != "condition"}

    results: dict[str, bool] = {
        name: _match_selection(event_dict, sel) for name, sel in selections.items()
    }

    matched = False
    if condition in results:
        matched = results[condition]
    elif condition.startswith("1 of "):
        prefix = condition.removeprefix("1 of ").strip().rstrip("*")
        matched = any(val for name, val in results.items() if name.startswith(prefix))
    elif condition.startswith("all of "):
        prefix = condition.removeprefix("all of ").strip().rstrip("*")
        candidates = [val for name, val in results.items() if name.startswith(prefix)]
        matched = bool(candidates) and all(candidates)
    elif " and not " in condition:
        pos, neg = [p.strip() for p in condition.split(" and not ", 1)]
        matched = results.get(pos, False) and not results.get(neg, False)
    elif " and " in condition:
        parts = [p.strip() for p in condition.split(" and ")]
        matched = all(results.get(p, False) for p in parts)
    elif " or " in condition:
        parts = [p.strip() for p in condition.split(" or ")]
        matched = any(results.get(p, False) for p in parts)

    if not matched:
        return False, {}

    matched_fields = {
        name: selections[name] for name, hit in results.items() if hit and name in selections
    }
    return True, matched_fields
