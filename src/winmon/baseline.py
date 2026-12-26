"""Explicit baseline snapshot creation, loading, validation, and integrity checks (Module F)."""

from __future__ import annotations

from pathlib import Path
from typing import Iterable

from winmon.models import Baseline, ProcessRecord, ServiceRecord
from winmon.utils import (
    compute_canonical_sha256,
    get_host_summary,
    load_json_file,
    utc_now_iso,
    write_json_atomic,
)

BASELINE_SCHEMA_VERSION = "1.0"
PROCESS_BASELINE_FILENAME = "process_baseline.json"
SERVICE_BASELINE_FILENAME = "service_baseline.json"


class BaselineError(RuntimeError):
    """Raised when a baseline file is missing, malformed, or fails integrity checks."""


def _deduplicate_process_records(records: Iterable[ProcessRecord]) -> list[dict]:
    """Deduplicate active processes by stable_key so baseline represents known binaries."""
    unique: dict[str, dict] = {}
    for rec in records:
        key = rec.stable_key
        if key not in unique:
            unique[key] = rec.to_dict()
    return [unique[k] for k in sorted(unique)]


def _deduplicate_service_records(records: Iterable[ServiceRecord]) -> list[dict]:
    unique: dict[str, dict] = {}
    for rec in records:
        key = rec.stable_key
        if key not in unique:
            unique[key] = rec.to_dict()
    return [unique[k] for k in sorted(unique)]


class BaselineManager:
    """Manages explicit process and service baselines with SHA-256 verification."""

    def __init__(self, baselines_dir: Path) -> None:
        self.baselines_dir = Path(baselines_dir)

    def path_for(self, kind: str) -> Path:
        if kind == "process":
            return self.baselines_dir / PROCESS_BASELINE_FILENAME
        if kind == "service":
            return self.baselines_dir / SERVICE_BASELINE_FILENAME
        raise ValueError(f"Unsupported baseline kind '{kind}'. Expected 'process' or 'service'.")

    def save_process_baseline(
        self,
        records: Iterable[ProcessRecord],
        data_source: str = "live",
        notes: str = "",
        preserve_created_at: str | None = None,
    ) -> tuple[Baseline, Path]:
        """Explicitly create or update the process baseline snapshot."""
        now = utc_now_iso()
        serialized = _deduplicate_process_records(records)
        digest = compute_canonical_sha256(serialized)
        baseline = Baseline(
            schema_version=BASELINE_SCHEMA_VERSION,
            kind="process",
            created_at=preserve_created_at or now,
            updated_at=now,
            host_summary=get_host_summary(),
            data_source=data_source,
            records=serialized,
            record_count=len(serialized),
            sha256_digest=digest,
            notes=notes,
        )
        out_path = self.path_for("process")
        write_json_atomic(out_path, baseline.to_dict())
        return baseline, out_path

    def save_service_baseline(
        self,
        records: Iterable[ServiceRecord],
        data_source: str = "live",
        notes: str = "",
        preserve_created_at: str | None = None,
    ) -> tuple[Baseline, Path]:
        """Explicitly create or update the service baseline snapshot."""
        now = utc_now_iso()
        serialized = _deduplicate_service_records(records)
        digest = compute_canonical_sha256(serialized)
        baseline = Baseline(
            schema_version=BASELINE_SCHEMA_VERSION,
            kind="service",
            created_at=preserve_created_at or now,
            updated_at=now,
            host_summary=get_host_summary(),
            data_source=data_source,
            records=serialized,
            record_count=len(serialized),
            sha256_digest=digest,
            notes=notes,
        )
        out_path = self.path_for("service")
        write_json_atomic(out_path, baseline.to_dict())
        return baseline, out_path

    def load(self, kind: str, path: Path | None = None) -> Baseline:
        """Load and strictly validate a baseline file including SHA-256 digest."""
        target = Path(path) if path is not None else self.path_for(kind)
        if not target.exists():
            raise BaselineError(f"Baseline file not found: {target}")
        try:
            raw = load_json_file(target)
        except (FileNotFoundError, ValueError) as exc:
            raise BaselineError(f"Failed to read baseline '{target}': {exc}") from exc

        if not isinstance(raw, dict):
            raise BaselineError(f"Baseline '{target}' must be a JSON object.")

        required = (
            "schema_version",
            "kind",
            "created_at",
            "updated_at",
            "records",
            "record_count",
            "sha256_digest",
        )
        for key in required:
            if key not in raw:
                raise BaselineError(f"Baseline '{target}' missing required field '{key}'.")

        if str(raw["kind"]) != kind:
            raise BaselineError(
                f"Baseline kind mismatch in '{target}': expected '{kind}', got '{raw['kind']}'."
            )
        if not isinstance(raw["records"], list):
            raise BaselineError(f"Baseline '{target}' field 'records' must be a list.")
        if int(raw["record_count"]) != len(raw["records"]):
            raise BaselineError(
                f"Baseline '{target}' record_count mismatch "
                f"({raw['record_count']} != {len(raw['records'])})."
            )

        expected_digest = compute_canonical_sha256(raw["records"])
        if str(raw["sha256_digest"]) != expected_digest:
            raise BaselineError(
                f"Baseline integrity check failed for '{target}': SHA-256 digest mismatch."
            )

        # Validate individual record schemas
        for idx, rec in enumerate(raw["records"]):
            if not isinstance(rec, dict):
                raise BaselineError(f"Baseline '{target}' record[{idx}] is not an object.")
            try:
                if kind == "process":
                    ProcessRecord.from_dict(rec)
                else:
                    ServiceRecord.from_dict(rec)
            except ValueError as exc:
                raise BaselineError(f"Baseline '{target}' invalid record[{idx}]: {exc}") from exc

        return Baseline(
            schema_version=str(raw["schema_version"]),
            kind=str(raw["kind"]),
            created_at=str(raw["created_at"]),
            updated_at=str(raw["updated_at"]),
            host_summary=dict(raw.get("host_summary", {})),
            data_source=str(raw.get("data_source", "live")),
            records=list(raw["records"]),
            record_count=int(raw["record_count"]),
            sha256_digest=str(raw["sha256_digest"]),
            notes=str(raw.get("notes", "")),
        )

    def try_load(self, kind: str) -> tuple[Baseline | None, str | None]:
        """Attempt to load a baseline, returning `(baseline, error_message)`."""
        try:
            return self.load(kind), None
        except BaselineError as exc:
            return None, str(exc)

    def load_process_records(self, path: Path | None = None) -> tuple[Baseline, list[ProcessRecord]]:
        bl = self.load("process", path=path)
        return bl, [ProcessRecord.from_dict(r) for r in bl.records]

    def load_service_records(self, path: Path | None = None) -> tuple[Baseline, list[ServiceRecord]]:
        bl = self.load("service", path=path)
        return bl, [ServiceRecord.from_dict(r) for r in bl.records]

    def process_keys(self, baseline: Baseline | None) -> set[str] | None:
        if baseline is None:
            return None
        return {ProcessRecord.from_dict(r).stable_key for r in baseline.records}
