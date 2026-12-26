"""Baseline-to-current snapshot comparison engine (Module F)."""

from __future__ import annotations

from typing import Iterable

from winmon.models import (
    Baseline,
    DiffResult,
    FieldChange,
    ModifiedEntry,
    ProcessRecord,
    ServiceRecord,
)
from winmon.utils import normalize_path, utc_now_iso

_TRACKED_SERVICE_FIELDS = (
    "binary_path",
    "startup_type",
    "account",
    "service_type",
    "display_name",
)


def _norm_service_field(field_name: str, value: object) -> str:
    if value is None:
        return ""
    if field_name == "binary_path":
        return normalize_path(str(value))
    return str(value).strip().lower()


def compare_processes(
    baseline: Baseline | None,
    current_records: Iterable[ProcessRecord],
    timestamp: str | None = None,
) -> DiffResult:
    """Compare process records using stable `(name|normalized_path)` keys."""
    now = timestamp or utc_now_iso()
    base_map: dict[str, ProcessRecord] = {}
    if baseline is not None:
        for raw in baseline.records:
            rec = ProcessRecord.from_dict(raw)
            base_map[rec.stable_key] = rec

    curr_map: dict[str, ProcessRecord] = {}
    for rec in current_records:
        curr_map.setdefault(rec.stable_key, rec)

    added: list[dict] = []
    removed: list[dict] = []
    unchanged = 0

    for key, rec in sorted(curr_map.items()):
        if key not in base_map:
            added.append(rec.to_dict())
        else:
            unchanged += 1

    if baseline is not None:
        for key, rec in sorted(base_map.items()):
            if key not in curr_map:
                removed.append(rec.to_dict())

    return DiffResult(
        kind="process",
        baseline_timestamp=baseline.updated_at if baseline is not None else None,
        current_timestamp=now,
        added=added,
        removed=removed,
        modified=[],
        unchanged_count=unchanged,
    )


def compare_services(
    baseline: Baseline | None,
    current_records: Iterable[ServiceRecord],
    timestamp: str | None = None,
) -> DiffResult:
    """Compare Windows service records by service name, distinguishing config changes."""
    now = timestamp or utc_now_iso()
    base_map: dict[str, ServiceRecord] = {}
    if baseline is not None:
        for raw in baseline.records:
            rec = ServiceRecord.from_dict(raw)
            base_map[rec.stable_key] = rec

    curr_map: dict[str, ServiceRecord] = {}
    for rec in current_records:
        curr_map[rec.stable_key] = rec

    added: list[dict] = []
    removed: list[dict] = []
    modified: list[ModifiedEntry] = []
    unchanged = 0

    for key, curr in sorted(curr_map.items()):
        if key not in base_map:
            added.append(curr.to_dict())
            continue
        prev = base_map[key]
        changes: list[FieldChange] = []
        for fname in _TRACKED_SERVICE_FIELDS:
            # Skip comparing fields that became inaccessible so we never fabricate a change
            if fname in curr.access_denied_fields or fname in prev.access_denied_fields:
                continue
            old_val = getattr(prev, fname)
            new_val = getattr(curr, fname)
            if _norm_service_field(fname, old_val) != _norm_service_field(fname, new_val):
                changes.append(FieldChange(field_name=fname, old_value=old_val, new_value=new_val))
        if changes:
            modified.append(
                ModifiedEntry(
                    key=key,
                    name=curr.name,
                    changes=changes,
                    baseline_record=prev.to_dict(),
                    current_record=curr.to_dict(),
                )
            )
        else:
            unchanged += 1

    if baseline is not None:
        for key, prev in sorted(base_map.items()):
            if key not in curr_map:
                removed.append(prev.to_dict())

    return DiffResult(
        kind="service",
        baseline_timestamp=baseline.updated_at if baseline is not None else None,
        current_timestamp=now,
        added=added,
        removed=removed,
        modified=modified,
        unchanged_count=unchanged,
    )
