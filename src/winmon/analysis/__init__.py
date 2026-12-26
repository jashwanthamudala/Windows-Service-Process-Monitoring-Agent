"""Analysis modules for process lineage, authorization, and service auditing."""

from winmon.analysis.authorization import AuthorizationAnalyzer, ProcessAuthAssessment
from winmon.analysis.process_tree import ProcessLineageEvent, ProcessTree, ProcessTreeAnalyzer
from winmon.analysis.service_auditor import ServiceAuditAssessment, ServiceAuditor

__all__ = [
    "AuthorizationAnalyzer",
    "ProcessAuthAssessment",
    "ProcessLineageEvent",
    "ProcessTree",
    "ProcessTreeAnalyzer",
    "ServiceAuditAssessment",
    "ServiceAuditor",
]
