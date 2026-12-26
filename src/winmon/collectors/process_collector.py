"""Active Windows process enumeration collector (Module A)."""

from __future__ import annotations

from typing import Iterable, Protocol

import psutil

from winmon.models import ProcessRecord
from winmon.signature import SignatureChecker
from winmon.utils import epoch_to_iso, normalize_path, utc_now_iso


class ProcessProvider(Protocol):
    """Protocol implemented by live and synthetic process providers."""

    def collect(self) -> list[ProcessRecord]:
        ...


class StaticProcessProvider:
    """Returns pre-loaded or synthetic process records for testing and demos."""

    def __init__(self, records: Iterable[ProcessRecord]) -> None:
        self._records = list(records)

    def collect(self) -> list[ProcessRecord]:
        return [ProcessRecord.from_dict(r.to_dict()) for r in self._records]


def _resolve_parent_names(records: list[ProcessRecord]) -> None:
    """Populate `parent_name` while guarding against PID reuse via creation time."""
    by_pid: dict[int, ProcessRecord] = {rec.pid: rec for rec in records}
    for rec in records:
        if rec.ppid is None or rec.ppid <= 0:
            if rec.parent_name is None and "parent_name" not in rec.unavailable_fields:
                rec.unavailable_fields.append("parent_name")
            continue
        parent = by_pid.get(rec.ppid)
        if parent is None:
            if rec.parent_name is None and "parent_name" not in rec.unavailable_fields:
                rec.unavailable_fields.append("parent_name")
            continue
        # Guard against PID reuse: a parent cannot legitimately start after its child.
        if (
            parent.create_time is not None
            and rec.create_time is not None
            and parent.create_time > rec.create_time + 1.0
        ):
            rec.parent_name = None
            if "parent_name_pid_reused" not in rec.unavailable_fields:
                rec.unavailable_fields.append("parent_name_pid_reused")
            continue
        rec.parent_name = parent.name


class ProcessCollector:
    """Read-only active process collector powered by `psutil`."""

    def __init__(
        self,
        signature_checker: SignatureChecker | None = None,
        collect_signatures: bool = True,
    ) -> None:
        self.signature_checker = signature_checker
        self.collect_signatures = collect_signatures

    def collect(self) -> list[ProcessRecord]:
        """Enumerate active processes safely without raising on denied/exited entries."""
        timestamp = utc_now_iso()
        records: list[ProcessRecord] = []

        for proc in psutil.process_iter():
            record = self._collect_single(proc, timestamp)
            if record is not None:
                records.append(record)

        _resolve_parent_names(records)

        if self.collect_signatures and self.signature_checker is not None:
            exe_paths = [r.exe_path for r in records if r.exe_path]
            sig_map = self.signature_checker.check_many(exe_paths)
            for rec in records:
                if not rec.exe_path:
                    rec.signature_status = "Unavailable"
                    continue
                res = sig_map.get(normalize_path(rec.exe_path))
                if res is not None:
                    rec.signature_status = res.status
                    rec.signature_signer = res.signer
        return records

    def _collect_single(self, proc: psutil.Process, timestamp: str) -> ProcessRecord | None:
        access_denied: list[str] = []
        unavailable: list[str] = []

        try:
            pid = proc.pid
            name = proc.name() or ""
        except (psutil.NoSuchProcess, psutil.ZombieProcess):
            return None
        except psutil.AccessDenied:
            return ProcessRecord(
                pid=getattr(proc, "pid", -1),
                name="<access_denied>",
                collection_timestamp=timestamp,
                access_denied_fields=["name"],
                data_source="live",
            )

        def _read_field(field_name: str, getter):
            try:
                value = getter()
                if value is None or value == "" or value == []:
                    unavailable.append(field_name)
                    return None
                return value
            except psutil.AccessDenied:
                access_denied.append(field_name)
                return None
            except (psutil.NoSuchProcess, psutil.ZombieProcess):
                raise
            except (OSError, ValueError, RuntimeError):
                unavailable.append(field_name)
                return None

        try:
            ppid = _read_field("ppid", proc.ppid)
            exe_path = _read_field("exe_path", proc.exe)
            cmdline = _read_field("cmdline", proc.cmdline)
            create_time = _read_field("create_time", proc.create_time)
            username = _read_field("username", proc.username)
            status = _read_field("status", proc.status)
        except (psutil.NoSuchProcess, psutil.ZombieProcess):
            return None

        return ProcessRecord(
            pid=pid,
            name=name,
            ppid=int(ppid) if ppid is not None else None,
            parent_name=None,
            exe_path=str(exe_path) if exe_path is not None else None,
            cmdline=list(cmdline) if isinstance(cmdline, list) else cmdline,
            create_time=float(create_time) if create_time is not None else None,
            create_time_iso=epoch_to_iso(float(create_time)) if create_time is not None else None,
            username=str(username) if username is not None else None,
            status=str(status) if status is not None else None,
            signature_status="NotChecked",
            signature_signer=None,
            collection_timestamp=timestamp,
            access_denied_fields=sorted(set(access_denied)),
            unavailable_fields=sorted(set(unavailable)),
            data_source="live",
        )
