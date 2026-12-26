"""Configuration, policy, and detection-rule loading and validation."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from winmon.models import DetectionRule, EventClassification, Severity
from winmon.utils import find_project_root, load_json_file, resolve_project_path

_VALID_LOG_LEVELS = {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}
_VALID_MONITORING_MODES = {"polling"}


@dataclass
class AgentPaths:
    baselines_dir: Path
    snapshots_dir: Path
    logs_dir: Path
    reports_dir: Path
    policies_file: Path
    rules_file: Path


@dataclass
class AgentConfig:
    """Validated runtime configuration for the monitoring agent."""

    agent_name: str
    agent_version: str
    monitoring_mode: str
    polling_interval_seconds: float
    max_duration_seconds: float | None
    collect_signatures: bool
    signature_timeout_seconds: float
    signature_cache_max_entries: int
    collect_service_security_descriptors: bool
    duplicate_suppression_window_seconds: float
    log_level: str
    console_alerts: bool
    highlight_severities: list[str]
    min_console_severity: str
    paths: AgentPaths
    root_dir: Path


@dataclass
class PolicyConfig:
    """Validated authorization, path-trust, lineage, and exclusion policy."""

    policy_version: str
    process_whitelist: list[dict[str, Any]] = field(default_factory=list)
    process_blacklist: list[str] = field(default_factory=list)
    trusted_path_prefixes: list[str] = field(default_factory=list)
    untrusted_path_prefixes: list[str] = field(default_factory=list)
    suspicious_name_patterns: list[dict[str, Any]] = field(default_factory=list)
    script_interpreters: list[str] = field(default_factory=list)
    suspicious_parent_child_pairs: list[dict[str, Any]] = field(default_factory=list)
    script_parent_watch_list: list[str] = field(default_factory=list)
    exclusions: list[dict[str, Any]] = field(default_factory=list)
    expected_service_accounts: list[str] = field(default_factory=list)
    service_trusted_path_prefixes: list[str] = field(default_factory=list)
    service_untrusted_path_prefixes: list[str] = field(default_factory=list)


def load_agent_config(
    config_path: Path | None = None, root_dir: Path | None = None
) -> AgentConfig:
    """Load and validate `agent_config.json`."""
    resolved_root = (root_dir or find_project_root()).resolve()
    cfg_file = (
        config_path.resolve()
        if config_path is not None
        else resolved_root / "config" / "agent_config.json"
    )
    raw = load_json_file(cfg_file)
    if not isinstance(raw, dict):
        raise ValueError(f"Agent config must be a JSON object: {cfg_file}")

    monitoring_mode = str(raw.get("monitoring_mode", "polling")).lower()
    if monitoring_mode not in _VALID_MONITORING_MODES:
        raise ValueError(
            f"Unsupported monitoring_mode '{monitoring_mode}'. "
            f"Valid modes: {sorted(_VALID_MONITORING_MODES)}"
        )

    polling_interval = float(raw.get("polling_interval_seconds", 5.0))
    if polling_interval <= 0:
        raise ValueError("polling_interval_seconds must be > 0.")

    raw_max_dur = raw.get("max_duration_seconds")
    max_duration = float(raw_max_dur) if raw_max_dur is not None else None
    if max_duration is not None and max_duration <= 0:
        raise ValueError("max_duration_seconds must be > 0 when set.")

    sig_timeout = float(raw.get("signature_timeout_seconds", 5.0))
    if sig_timeout <= 0:
        raise ValueError("signature_timeout_seconds must be > 0.")

    sig_cache_max = int(raw.get("signature_cache_max_entries", 512))
    if sig_cache_max < 0:
        raise ValueError("signature_cache_max_entries must be >= 0.")

    dedup_window = float(raw.get("duplicate_suppression_window_seconds", 300.0))
    if dedup_window < 0:
        raise ValueError("duplicate_suppression_window_seconds must be >= 0.")

    log_level = str(raw.get("log_level", "INFO")).upper()
    if log_level not in _VALID_LOG_LEVELS:
        raise ValueError(
            f"Invalid log_level '{log_level}'. Valid: {sorted(_VALID_LOG_LEVELS)}"
        )

    highlight_severities = list(raw.get("highlight_severities", ["High", "Critical"]))
    for sev in highlight_severities:
        Severity.from_str(str(sev))

    min_console_severity = str(raw.get("min_console_severity", "Informational"))
    Severity.from_str(min_console_severity)

    raw_paths = raw.get("paths")
    if not isinstance(raw_paths, dict):
        raise ValueError("Agent config requires a 'paths' object.")
    required_path_keys = (
        "baselines_dir",
        "snapshots_dir",
        "logs_dir",
        "reports_dir",
        "policies_file",
        "rules_file",
    )
    for key in required_path_keys:
        if not raw_paths.get(key):
            raise ValueError(f"Agent config paths missing required key '{key}'.")

    paths = AgentPaths(
        baselines_dir=resolve_project_path(resolved_root, raw_paths["baselines_dir"]),
        snapshots_dir=resolve_project_path(resolved_root, raw_paths["snapshots_dir"]),
        logs_dir=resolve_project_path(resolved_root, raw_paths["logs_dir"]),
        reports_dir=resolve_project_path(resolved_root, raw_paths["reports_dir"]),
        policies_file=resolve_project_path(resolved_root, raw_paths["policies_file"]),
        rules_file=resolve_project_path(resolved_root, raw_paths["rules_file"]),
    )

    return AgentConfig(
        agent_name=str(raw.get("agent_name", "Windows Service & Process Monitoring Agent")),
        agent_version=str(raw.get("agent_version", "1.0.0")),
        monitoring_mode=monitoring_mode,
        polling_interval_seconds=polling_interval,
        max_duration_seconds=max_duration,
        collect_signatures=bool(raw.get("collect_signatures", True)),
        signature_timeout_seconds=sig_timeout,
        signature_cache_max_entries=sig_cache_max,
        collect_service_security_descriptors=bool(
            raw.get("collect_service_security_descriptors", True)
        ),
        duplicate_suppression_window_seconds=dedup_window,
        log_level=log_level,
        console_alerts=bool(raw.get("console_alerts", True)),
        highlight_severities=[Severity.from_str(str(s)).value for s in highlight_severities],
        min_console_severity=Severity.from_str(min_console_severity).value,
        paths=paths,
        root_dir=resolved_root,
    )


def load_policy_config(policy_path: Path) -> PolicyConfig:
    """Load and validate `policies.json`."""
    raw = load_json_file(policy_path)
    if not isinstance(raw, dict):
        raise ValueError(f"Policy config must be a JSON object: {policy_path}")

    patterns = raw.get("suspicious_name_patterns", [])
    if not isinstance(patterns, list):
        raise ValueError("suspicious_name_patterns must be a list.")
    for idx, entry in enumerate(patterns):
        if not isinstance(entry, dict) or not entry.get("pattern"):
            raise ValueError(f"suspicious_name_patterns[{idx}] requires 'pattern'.")
        try:
            re.compile(str(entry["pattern"]), re.IGNORECASE)
        except re.error as exc:
            raise ValueError(
                f"Invalid regex in suspicious_name_patterns[{idx}]: {exc}"
            ) from exc
        if "severity" in entry:
            Severity.from_str(str(entry["severity"]))

    pairs = raw.get("suspicious_parent_child_pairs", [])
    if not isinstance(pairs, list):
        raise ValueError("suspicious_parent_child_pairs must be a list.")
    for idx, pair in enumerate(pairs):
        if not isinstance(pair, dict) or not pair.get("parent") or not pair.get("child"):
            raise ValueError(
                f"suspicious_parent_child_pairs[{idx}] requires 'parent' and 'child'."
            )
        if "severity" in pair:
            Severity.from_str(str(pair["severity"]))

    whitelist = raw.get("process_whitelist", [])
    if not isinstance(whitelist, list):
        raise ValueError("process_whitelist must be a list.")
    for idx, item in enumerate(whitelist):
        if isinstance(item, str):
            continue
        if not isinstance(item, dict) or not item.get("name"):
            raise ValueError(f"process_whitelist[{idx}] must be a string or object with 'name'.")

    blacklist = raw.get("process_blacklist", [])
    if not isinstance(blacklist, list):
        raise ValueError("process_blacklist must be a list.")

    return PolicyConfig(
        policy_version=str(raw.get("policy_version", "1.0.0")),
        process_whitelist=list(whitelist),
        process_blacklist=[str(item) for item in blacklist],
        trusted_path_prefixes=[str(p) for p in raw.get("trusted_path_prefixes", [])],
        untrusted_path_prefixes=[str(p) for p in raw.get("untrusted_path_prefixes", [])],
        suspicious_name_patterns=list(patterns),
        script_interpreters=[str(s).lower() for s in raw.get("script_interpreters", [])],
        suspicious_parent_child_pairs=list(pairs),
        script_parent_watch_list=[
            str(s).lower() for s in raw.get("script_parent_watch_list", [])
        ],
        exclusions=list(raw.get("exclusions", [])),
        expected_service_accounts=[
            str(a) for a in raw.get("expected_service_accounts", [])
        ],
        service_trusted_path_prefixes=[
            str(p) for p in raw.get("service_trusted_path_prefixes", [])
        ],
        service_untrusted_path_prefixes=[
            str(p) for p in raw.get("service_untrusted_path_prefixes", [])
        ],
    )


def load_detection_rules(rules_path: Path) -> list[DetectionRule]:
    """Load and validate declarative detection rules from `rules.json`."""
    raw = load_json_file(rules_path)
    if not isinstance(raw, dict) or not isinstance(raw.get("rules"), list):
        raise ValueError(f"Rules config must be a JSON object containing a 'rules' list: {rules_path}")

    seen_ids: set[str] = set()
    rules: list[DetectionRule] = []
    required_fields = (
        "rule_id",
        "name",
        "description",
        "category",
        "event_classification",
        "severity",
        "conditions",
        "recommended_action",
    )

    for idx, entry in enumerate(raw["rules"]):
        if not isinstance(entry, dict):
            raise ValueError(f"rules[{idx}] must be a JSON object.")
        for key in required_fields:
            if key not in entry or entry[key] in (None, ""):
                raise ValueError(f"rules[{idx}] missing required field '{key}'.")
        rule_id = str(entry["rule_id"]).strip()
        if rule_id in seen_ids:
            raise ValueError(f"Duplicate rule_id detected: '{rule_id}'.")
        seen_ids.add(rule_id)

        severity = Severity.from_str(str(entry["severity"])).value
        classification = EventClassification.from_str(
            str(entry["event_classification"])
        ).value
        if not isinstance(entry["conditions"], dict):
            raise ValueError(f"Rule '{rule_id}' conditions must be a JSON object.")

        rules.append(
            DetectionRule(
                rule_id=rule_id,
                name=str(entry["name"]),
                description=str(entry["description"]),
                category=str(entry["category"]),
                event_classification=classification,
                severity=severity,
                conditions=dict(entry["conditions"]),
                recommended_action=str(entry["recommended_action"]),
                enabled=bool(entry.get("enabled", True)),
                limitations=str(entry.get("limitations", "")),
            )
        )
    return rules
