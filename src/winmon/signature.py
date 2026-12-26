"""Read-only, cached Authenticode signature inspection for Windows binaries."""

from __future__ import annotations

import json
import os
import platform
import subprocess
from collections import OrderedDict
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

from winmon.utils import normalize_path

_PS_BATCH_SCRIPT = r"""
$raw = [Console]::In.ReadToEnd()
if ([string]::IsNullOrWhiteSpace($raw)) { Write-Output '[]'; exit 0 }
$paths = $raw | ConvertFrom-Json
if ($paths -is [string]) { $paths = @($paths) }
$results = @()
foreach ($p in $paths) {
    try {
        if (-not (Test-Path -LiteralPath $p -PathType Leaf)) {
            $results += [pscustomobject]@{ path = $p; status = 'FileNotFound'; signer = $null }
            continue
        }
        $sig = Get-AuthenticodeSignature -LiteralPath $p -ErrorAction Stop
        $signer = $null
        if ($sig.SignerCertificate -ne $null) {
            $signer = $sig.SignerCertificate.Subject
        }
        $results += [pscustomobject]@{
            path = $p
            status = $sig.Status.ToString()
            signer = $signer
        }
    } catch {
        $results += [pscustomobject]@{ path = $p; status = 'CheckUnavailable'; signer = $null }
    }
}
$results | ConvertTo-Json -Compress -Depth 3
"""


@dataclass(frozen=True)
class SignatureResult:
    """Normalized Authenticode signature result."""

    status: str
    signer: str | None = None


class SignatureChecker:
    """Checks Authenticode signatures read-only with bounded stat-based caching."""

    def __init__(
        self,
        enabled: bool = True,
        timeout_seconds: float = 5.0,
        max_cache_entries: int = 512,
        batch_size: int = 40,
    ) -> None:
        self.enabled = enabled and platform.system() == "Windows"
        self.timeout_seconds = max(1.0, float(timeout_seconds))
        self.max_cache_entries = max(0, int(max_cache_entries))
        self.batch_size = max(1, int(batch_size))
        self._cache: OrderedDict[tuple[str, int, int], SignatureResult] = OrderedDict()

    def _stat_key(self, path: str) -> tuple[str, int, int] | None:
        norm = normalize_path(path)
        if not norm:
            return None
        try:
            st = os.stat(path)
        except OSError:
            return None
        return (norm, int(st.st_size), int(st.st_mtime_ns))

    def _cache_get(self, key: tuple[str, int, int]) -> SignatureResult | None:
        if self.max_cache_entries == 0:
            return None
        res = self._cache.get(key)
        if res is not None:
            self._cache.move_to_end(key)
        return res

    def _cache_put(self, key: tuple[str, int, int], result: SignatureResult) -> None:
        if self.max_cache_entries == 0:
            return
        self._cache[key] = result
        self._cache.move_to_end(key)
        while len(self._cache) > self.max_cache_entries:
            self._cache.popitem(last=False)

    def check_one(self, path: str | None) -> SignatureResult:
        """Check a single executable path."""
        if not path:
            return SignatureResult("NotChecked", None)
        return self.check_many([path]).get(normalize_path(path), SignatureResult("CheckUnavailable", None))

    def check_many(self, paths: Iterable[str | None]) -> dict[str, SignatureResult]:
        """Batch-check unique executable paths, returning map keyed by normalized path."""
        results: dict[str, SignatureResult] = {}
        if not self.enabled:
            for p in paths:
                if p:
                    results[normalize_path(p)] = SignatureResult("NotChecked", None)
            return results

        pending: dict[str, tuple[str, tuple[str, int, int]]] = {}
        for raw_path in paths:
            if not raw_path:
                continue
            norm = normalize_path(raw_path)
            if not norm or norm in results or norm in pending:
                continue
            key = self._stat_key(raw_path)
            if key is None:
                if not Path(raw_path).exists():
                    results[norm] = SignatureResult("FileNotFound", None)
                else:
                    results[norm] = SignatureResult("CheckUnavailable", None)
                continue
            cached = self._cache_get(key)
            if cached is not None:
                results[norm] = cached
                continue
            pending[norm] = (raw_path, key)

        if not pending:
            return results

        items = list(pending.items())
        for start in range(0, len(items), self.batch_size):
            chunk = items[start : start + self.batch_size]
            chunk_paths = [orig for _, (orig, _) in chunk]
            chunk_results = self._run_powershell_batch(chunk_paths)
            for norm, (orig, key) in chunk:
                res = chunk_results.get(normalize_path(orig), SignatureResult("CheckUnavailable", None))
                self._cache_put(key, res)
                results[norm] = res

        return results

    def _run_powershell_batch(self, paths: list[str]) -> dict[str, SignatureResult]:
        """Invoke read-only PowerShell Get-AuthenticodeSignature using stdin JSON."""
        out: dict[str, SignatureResult] = {}
        timeout = max(self.timeout_seconds, 0.5 * len(paths) + 3.0)
        try:
            proc = subprocess.run(
                [
                    "powershell.exe",
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    _PS_BATCH_SCRIPT,
                ],
                input=json.dumps(paths),
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
        except (OSError, subprocess.SubprocessError):
            for p in paths:
                out[normalize_path(p)] = SignatureResult("CheckUnavailable", None)
            return out

        if proc.returncode != 0 or not proc.stdout.strip():
            for p in paths:
                out[normalize_path(p)] = SignatureResult("CheckUnavailable", None)
            return out

        try:
            parsed = json.loads(proc.stdout.strip())
        except json.JSONDecodeError:
            for p in paths:
                out[normalize_path(p)] = SignatureResult("CheckUnavailable", None)
            return out

        if isinstance(parsed, dict):
            parsed = [parsed]
        if isinstance(parsed, list):
            for entry in parsed:
                if not isinstance(entry, dict):
                    continue
                ep = entry.get("path")
                if not ep:
                    continue
                out[normalize_path(str(ep))] = SignatureResult(
                    status=str(entry.get("status") or "CheckUnavailable"),
                    signer=str(entry["signer"]) if entry.get("signer") else None,
                )
        return out
