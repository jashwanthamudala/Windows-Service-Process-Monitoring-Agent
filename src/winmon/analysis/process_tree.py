"""Process lineage and parent-child relationship analysis (Module B)."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Iterable

from winmon.config import PolicyConfig
from winmon.models import ProcessRecord
from winmon.utils import path_matches_any_prefix


@dataclass
class ProcessTree:
    """In-memory PID/PPID tree guarded against PID reuse via creation times."""

    nodes_by_pid: dict[int, ProcessRecord] = field(default_factory=dict)
    children_by_pid: dict[int, list[int]] = field(default_factory=dict)
    roots: list[int] = field(default_factory=list)
    pid_reuse_warnings: list[int] = field(default_factory=list)

    def get_chain(self, pid: int, max_depth: int = 12) -> list[str]:
        """Return multi-level execution chain from oldest visible ancestor to `pid`."""
        chain_records: list[ProcessRecord] = []
        visited: set[int] = set()
        current_pid: int | None = pid
        depth = 0

        while current_pid is not None and current_pid not in visited and depth < max_depth:
            visited.add(current_pid)
            rec = self.nodes_by_pid.get(current_pid)
            if rec is None:
                break
            chain_records.append(rec)
            if rec.ppid is None or rec.ppid <= 0 or rec.ppid == rec.pid:
                break
            parent = self.nodes_by_pid.get(rec.ppid)
            if parent is None:
                # Preserve direct parent_name if known from snapshot even when exited
                if rec.parent_name:
                    chain_records.append(
                        ProcessRecord(pid=rec.ppid, name=rec.parent_name, data_source=rec.data_source)
                    )
                break
            if (
                parent.create_time is not None
                and rec.create_time is not None
                and parent.create_time > rec.create_time + 1.0
            ):
                break
            current_pid = rec.ppid
            depth += 1

        chain_records.reverse()
        return [r.name for r in chain_records]

    def to_summary_dict(self) -> dict[str, object]:
        return {
            "total_nodes": len(self.nodes_by_pid),
            "root_count": len(self.roots),
            "pid_reuse_warnings": list(self.pid_reuse_warnings),
        }


@dataclass
class ProcessLineageEvent:
    """Normalized lineage finding candidate passed into the Detection Rules Engine."""

    event_type: str  # "parent_child_pair", "script_from_watched_parent", "child_in_untrusted_dir"
    process: ProcessRecord
    parent_name: str
    chain: list[str]
    description: str
    severity_override: str | None = None
    is_newly_observed_edge: bool = False
    matched_prefix: str | None = None


class ProcessTreeAnalyzer:
    """Builds process trees and identifies abnormal or newly observed execution chains."""

    def __init__(self, policy: PolicyConfig) -> None:
        self.policy = policy
        self._observed_edges: set[tuple[str, str]] = set()
        self._pair_lookup: dict[tuple[str, str], dict[str, object]] = {}
        for pair in policy.suspicious_parent_child_pairs:
            if not pair.get("enabled", True):
                continue
            key = (str(pair["parent"]).strip().lower(), str(pair["child"]).strip().lower())
            self._pair_lookup[key] = pair
        self._scripts = {s.strip().lower() for s in policy.script_interpreters}
        self._watched_parents = {p.strip().lower() for p in policy.script_parent_watch_list}

    def build_tree(self, processes: Iterable[ProcessRecord]) -> ProcessTree:
        """Construct a `ProcessTree` from a snapshot, handling missing parents and PID reuse."""
        tree = ProcessTree()
        for rec in processes:
            tree.nodes_by_pid[rec.pid] = rec
            tree.children_by_pid.setdefault(rec.pid, [])

        for rec in tree.nodes_by_pid.values():
            parent = tree.nodes_by_pid.get(rec.ppid) if rec.ppid is not None else None
            if parent is None or parent.pid == rec.pid:
                tree.roots.append(rec.pid)
                continue
            if (
                parent.create_time is not None
                and rec.create_time is not None
                and parent.create_time > rec.create_time + 1.0
            ):
                tree.pid_reuse_warnings.append(rec.pid)
                tree.roots.append(rec.pid)
                continue
            if not rec.parent_name:
                rec.parent_name = parent.name
            tree.children_by_pid.setdefault(parent.pid, []).append(rec.pid)

        return tree

    def analyze(self, processes: Iterable[ProcessRecord]) -> tuple[ProcessTree, list[ProcessLineageEvent]]:
        """Build tree and emit structured lineage candidate events."""
        proc_list = list(processes)
        tree = self.build_tree(proc_list)
        events: list[ProcessLineageEvent] = []

        for rec in proc_list:
            parent_name = rec.parent_name
            if not parent_name and rec.ppid is not None and rec.ppid in tree.nodes_by_pid:
                if rec.pid not in tree.pid_reuse_warnings:
                    parent_name = tree.nodes_by_pid[rec.ppid].name
            if not parent_name:
                continue

            parent_l = parent_name.strip().lower()
            child_l = rec.name.strip().lower()
            edge = (parent_l, child_l)
            is_new_edge = edge not in self._observed_edges
            self._observed_edges.add(edge)

            chain = tree.get_chain(rec.pid)
            chain_text = " -> ".join(chain) if chain else f"{parent_name} -> {rec.name}"

            # 1. Explicit configured parent-child pair (e.g., winword.exe -> powershell.exe)
            pair = self._pair_lookup.get(edge)
            if pair is not None:
                events.append(
                    ProcessLineageEvent(
                        event_type="parent_child_pair",
                        process=rec,
                        parent_name=parent_name,
                        chain=chain,
                        description=str(
                            pair.get("description") or f"Abnormal chain observed: {chain_text}"
                        ),
                        severity_override=str(pair["severity"]) if pair.get("severity") else None,
                        is_newly_observed_edge=is_new_edge,
                    )
                )
            elif child_l in self._scripts and parent_l in self._watched_parents:
                # 2. Script interpreter launched by watched parent
                events.append(
                    ProcessLineageEvent(
                        event_type="script_from_watched_parent",
                        process=rec,
                        parent_name=parent_name,
                        chain=chain,
                        description=(
                            f"Script interpreter '{rec.name}' spawned by watched parent "
                            f"'{parent_name}' ({chain_text})"
                        ),
                        is_newly_observed_edge=is_new_edge,
                    )
                )

            # 3. Child executable located in temporary / user-writable directory
            matched_prefix = path_matches_any_prefix(
                rec.exe_path, self.policy.untrusted_path_prefixes
            )
            if matched_prefix is not None:
                events.append(
                    ProcessLineageEvent(
                        event_type="child_in_untrusted_dir",
                        process=rec,
                        parent_name=parent_name,
                        chain=chain,
                        description=(
                            f"Parent '{parent_name}' launched '{rec.name}' from untrusted/temporary "
                            f"directory matching '{matched_prefix}' ({chain_text})"
                        ),
                        is_newly_observed_edge=is_new_edge,
                        matched_prefix=matched_prefix,
                    )
                )

        return tree, events
