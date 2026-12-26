"""Process and service collector modules."""

from winmon.collectors.process_collector import ProcessCollector, StaticProcessProvider
from winmon.collectors.service_collector import ServiceCollector, StaticServiceProvider

__all__ = [
    "ProcessCollector",
    "StaticProcessProvider",
    "ServiceCollector",
    "StaticServiceProvider",
]
