"""Read-only Windows service enumeration and safe auditing collector (Module C)."""

from __future__ import annotations

import platform
import re
from typing import Any, Iterable, Protocol

from winmon.models import ServiceRecord
from winmon.signature import SignatureChecker
from winmon.utils import extract_executable_path, normalize_path, utc_now_iso

# Standard Windows service & generic access right bitmasks
_SERVICE_CHANGE_CONFIG = 0x0002
_DELETE = 0x00010000
_WRITE_DAC = 0x00040000
_WRITE_OWNER = 0x00080000
_GENERIC_WRITE = 0x40000000
_GENERIC_ALL = 0x10000000
_SERVICE_ALL_ACCESS = 0x000F01FF

_RISKY_RIGHTS: list[tuple[int, str]] = [
    (_SERVICE_ALL_ACCESS, "SERVICE_ALL_ACCESS"),
    (_GENERIC_ALL, "GENERIC_ALL"),
    (_SERVICE_CHANGE_CONFIG, "SERVICE_CHANGE_CONFIG"),
    (_GENERIC_WRITE, "GENERIC_WRITE"),
    (_WRITE_DAC, "WRITE_DAC"),
    (_WRITE_OWNER, "WRITE_OWNER"),
    (_DELETE, "DELETE"),
]

_BROAD_TRUSTEES: dict[str, str] = {
    "S-1-1-0": "Everyone",
    "WD": "Everyone",
    "S-1-5-11": "Authenticated Users",
    "AU": "Authenticated Users",
    "S-1-5-32-545": "BUILTIN\\Users",
    "BU": "BUILTIN\\Users",
    "S-1-5-4": "Interactive",
    "IU": "Interactive",
}

_ACE_RE = re.compile(r"\(([^)]+)\)")
_SDDL_RIGHT_CODES: dict[str, str] = {
    "GA": "GENERIC_ALL",
    "GW": "GENERIC_WRITE",
    "WD": "WRITE_DAC",
    "WO": "WRITE_OWNER",
    "SD": "DELETE",
    "DC": "SERVICE_CHANGE_CONFIG",
}

_SERVICE_STATES: dict[int, str] = {
    1: "stopped",
    2: "start_pending",
    3: "stop_pending",
    4: "running",
    5: "continue_pending",
    6: "pause_pending",
    7: "paused",
}

_START_TYPES: dict[int, str] = {
    0: "boot",
    1: "system",
    2: "auto",
    3: "manual",
    4: "disabled",
}


class ServiceProvider(Protocol):
    """Protocol implemented by live and synthetic service providers."""

    def collect(self) -> list[ServiceRecord]:
        ...


class StaticServiceProvider:
    """Returns pre-loaded or synthetic service records for testing and demos."""

    def __init__(self, records: Iterable[ServiceRecord]) -> None:
        self._records = list(records)

    def collect(self) -> list[ServiceRecord]:
        return [ServiceRecord.from_dict(r.to_dict()) for r in self._records]


def _format_service_type(service_type: int | None) -> str | None:
    if service_type is None:
        return None
    flags: list[str] = []
    if service_type & 0x00000001:
        flags.append("kernel_driver")
    if service_type & 0x00000002:
        flags.append("file_system_driver")
    if service_type & 0x00000010:
        flags.append("own_process")
    if service_type & 0x00000020:
        flags.append("share_process")
    if service_type & 0x00000100:
        flags.append("interactive_process")
    if not flags:
        return f"type_{service_type:#x}"
    return ",".join(flags)


def evaluate_access_mask(mask: int) -> list[str]:
    """Return names of risky write/modify rights set in a Windows access mask."""
    found: list[str] = []
    for bit, label in _RISKY_RIGHTS:
        if bit == _SERVICE_ALL_ACCESS:
            if (mask & _SERVICE_ALL_ACCESS) == _SERVICE_ALL_ACCESS:
                found.append(label)
        elif mask & bit:
            found.append(label)
    return found


def _extract_sddl_rights(rights_str: str) -> set[str]:
    matched: set[str] = set()
    if rights_str.startswith("0x") or rights_str.startswith("0X"):
        try:
            matched.update(evaluate_access_mask(int(rights_str, 16)))
        except ValueError:
            pass
    else:
        for code, label in _SDDL_RIGHT_CODES.items():
            if code in rights_str:
                matched.add(label)
    return matched


def analyze_sddl_for_broad_rights(sddl: str | None) -> list[str]:
    """Inspect an SDDL DACL in canonical order for un-denied broad modify ACEs.

    Tracks explicit Deny ACEs encountered prior to Allow ACEs for the same broad
    trustee so patterns like `D:(D;;DCWD;;;BU)(A;;DCWD;;;BU)` do not trigger
    false positives. This remains a heuristic check, not a full effective-token
    access evaluation.
    """
    if not sddl or "D:" not in sddl:
        return []
    dacl_section = sddl.split("D:", 1)[1]
    if "S:" in dacl_section:
        dacl_section = dacl_section.split("S:", 1)[0]

    denied_by_trustee: dict[str, set[str]] = {}
    allowed_by_trustee: dict[str, set[str]] = {}

    for ace_body in _ACE_RE.findall(dacl_section):
        parts = ace_body.split(";")
        if len(parts) < 6:
            continue
        ace_type, _flags, rights_str, _obj_guid, _inh_guid, trustee = parts[:6]
        if ace_type not in ("A", "D"):
            continue
        trustee_label = _BROAD_TRUSTEES.get(trustee.upper())
        if not trustee_label:
            continue

        matched = _extract_sddl_rights(rights_str)
        if not matched:
            continue

        if ace_type == "D":
            denied_by_trustee.setdefault(trustee_label, set()).update(matched)
        else:
            effective = matched - denied_by_trustee.get(trustee_label, set())
            if effective:
                allowed_by_trustee.setdefault(trustee_label, set()).update(effective)

    findings: list[str] = []
    for trustee_label, rights in allowed_by_trustee.items():
        findings.append(f"{trustee_label}: {', '.join(sorted(rights))}")
    return findings


def _is_access_denied_winerror(exc: Exception) -> bool:
    winerror = getattr(exc, "winerror", None)
    if winerror in (5, 1314):  # ERROR_ACCESS_DENIED, ERROR_PRIVILEGE_NOT_HELD
        return True
    args = getattr(exc, "args", ())
    return bool(args and args[0] in (5, 1314))


class ServiceCollector:
    """Read-only Windows service collector using `pywin32` SCM APIs."""

    def __init__(
        self,
        signature_checker: SignatureChecker | None = None,
        collect_signatures: bool = True,
        collect_security_descriptors: bool = True,
    ) -> None:
        self.signature_checker = signature_checker
        self.collect_signatures = collect_signatures
        self.collect_security_descriptors = collect_security_descriptors

    def collect(self) -> list[ServiceRecord]:
        """Enumerate Win32 services safely under standard least-privilege access."""
        if platform.system() != "Windows":
            raise RuntimeError("Live ServiceCollector is supported only on Windows.")

        import win32con
        import win32security
        import win32service

        timestamp = utc_now_iso()
        records: list[ServiceRecord] = []

        scm = win32service.OpenSCManager(
            None, None, win32service.SC_MANAGER_ENUMERATE_SERVICE
        )
        try:
            raw_services = win32service.EnumServicesStatusEx(
                scm,
                win32service.SERVICE_WIN32,
                win32service.SERVICE_STATE_ALL,
            )
            for svc_entry in raw_services:
                record = self._inspect_service(
                    scm,
                    svc_entry,
                    timestamp,
                    win32service,
                    win32security,
                    win32con,
                )
                records.append(record)
        finally:
            win32service.CloseServiceHandle(scm)

        if self.collect_signatures and self.signature_checker is not None:
            exe_paths = [r.executable_path for r in records if r.executable_path]
            sig_map = self.signature_checker.check_many(exe_paths)
            for rec in records:
                if not rec.executable_path:
                    rec.signature_status = "Unavailable"
                    continue
                res = sig_map.get(normalize_path(rec.executable_path))
                if res is not None:
                    rec.signature_status = res.status
                    rec.signature_signer = res.signer

        return records

    def _inspect_service(
        self,
        scm: Any,
        svc_entry: dict[str, Any],
        timestamp: str,
        win32service: Any,
        win32security: Any,
        win32con: Any,
    ) -> ServiceRecord:
        name = str(svc_entry.get("ServiceName", ""))
        display_name = svc_entry.get("DisplayName")
        status_block = svc_entry.get("ServiceStatusProcess") or {}
        current_state = _SERVICE_STATES.get(
            int(status_block.get("CurrentState", 0)), "unknown"
        )
        svc_type = _format_service_type(status_block.get("ServiceType"))
        pid = status_block.get("ProcessId") or None

        access_denied: list[str] = []
        unavailable: list[str] = []

        description: str | None = None
        startup_type: str | None = None
        binary_path: str | None = None
        account: str | None = None
        delayed_auto: bool | None = None
        sddl: str | None = None
        sec_findings: list[str] = []

        can_query_config = False
        can_read_sd = False
        svc_handle = None

        access_attempts = []
        if self.collect_security_descriptors:
            access_attempts.append(
                (
                    win32service.SERVICE_QUERY_CONFIG
                    | win32service.SERVICE_QUERY_STATUS
                    | win32con.READ_CONTROL,
                    True,
                    True,
                )
            )
        access_attempts.append(
            (
                win32service.SERVICE_QUERY_CONFIG | win32service.SERVICE_QUERY_STATUS,
                True,
                False,
            )
        )
        access_attempts.append((win32service.SERVICE_QUERY_STATUS, False, False))

        for mask, cfg_flag, sd_flag in access_attempts:
            try:
                svc_handle = win32service.OpenService(scm, name, mask)
                can_query_config = cfg_flag
                can_read_sd = sd_flag
                break
            except Exception as exc:
                if _is_access_denied_winerror(exc):
                    continue
                unavailable.append("service_handle")
                break

        if svc_handle is not None:
            try:
                if can_query_config:
                    try:
                        cfg = win32service.QueryServiceConfig(svc_handle)
                        svc_type = _format_service_type(cfg[0]) or svc_type
                        startup_type = _START_TYPES.get(int(cfg[1]), "unknown")
                        binary_path = str(cfg[3]) if cfg[3] else None
                        account = str(cfg[7]) if cfg[7] else None
                        if cfg[8]:
                            display_name = str(cfg[8])
                    except Exception as exc:
                        target = access_denied if _is_access_denied_winerror(exc) else unavailable
                        target.extend(["startup_type", "binary_path", "account"])

                    try:
                        desc = win32service.QueryServiceConfig2(
                            svc_handle, win32service.SERVICE_CONFIG_DESCRIPTION
                        )
                        description = str(desc) if desc else None
                    except Exception as exc:
                        if _is_access_denied_winerror(exc):
                            access_denied.append("description")
                        else:
                            unavailable.append("description")

                    if startup_type == "auto":
                        try:
                            delayed_auto = bool(
                                win32service.QueryServiceConfig2(
                                    svc_handle,
                                    win32service.SERVICE_CONFIG_DELAYED_AUTO_START_INFO,
                                )
                            )
                            if delayed_auto:
                                startup_type = "auto_delayed"
                        except Exception:
                            delayed_auto = None
                else:
                    access_denied.extend(["startup_type", "binary_path", "account"])

                if self.collect_security_descriptors:
                    if can_read_sd:
                        try:
                            sd = win32service.QueryServiceObjectSecurity(
                                svc_handle, win32security.DACL_SECURITY_INFORMATION
                            )
                            sddl = win32security.ConvertSecurityDescriptorToStringSecurityDescriptor(
                                sd,
                                win32security.SDDL_REVISION_1,
                                win32security.DACL_SECURITY_INFORMATION,
                            )
                            sec_findings = analyze_sddl_for_broad_rights(sddl)
                        except Exception as exc:
                            target = access_denied if _is_access_denied_winerror(exc) else unavailable
                            target.append("security_descriptor_sddl")
                    else:
                        access_denied.append("security_descriptor_sddl")
            finally:
                win32service.CloseServiceHandle(svc_handle)
        else:
            if "service_handle" not in unavailable:
                access_denied.extend(["startup_type", "binary_path", "account"])
                if self.collect_security_descriptors:
                    access_denied.append("security_descriptor_sddl")

        if not description and "description" not in access_denied and "description" not in unavailable:
            unavailable.append("description")
        if not binary_path and "binary_path" not in access_denied and "binary_path" not in unavailable:
            unavailable.append("binary_path")

        return ServiceRecord(
            name=name,
            display_name=str(display_name) if display_name else None,
            description=description,
            status=current_state,
            startup_type=startup_type,
            binary_path=binary_path,
            executable_path=extract_executable_path(binary_path),
            account=account,
            service_type=svc_type,
            pid=int(pid) if pid else None,
            delayed_auto_start=delayed_auto,
            signature_status="NotChecked",
            signature_signer=None,
            security_descriptor_sddl=sddl,
            security_findings=sec_findings,
            collection_timestamp=timestamp,
            access_denied_fields=sorted(set(access_denied)),
            unavailable_fields=sorted(set(unavailable)),
            data_source="live",
        )
