"""Phase 5: MITM / traffic capture (stub — mitmproxy)."""
from __future__ import annotations

from typing import Any, Dict, List

from utils.models import ModuleResult
from utils.scanner_base import ScannerModule as BaseScannerModule


class ScannerModule(BaseScannerModule):
    async def run(self, results: Dict[str, Any], flags: Dict[str, Any]) -> ModuleResult:
        port = flags.get('port', 8080)
        self.logger.info('[phase5_traffic_interception_mode] MITM stub', {'port': port})
        if flags.get('dry_run'):
            findings: List[Dict[str, Any]] = [
                {
                    'type': 'dry_run',
                    'description': f'Would launch mitmproxy on port {port} (authorized environments only)',
                    'severity': 'info',
                },
            ]
            return self.format_result(
                'Phase5TrafficInterceptionMode',
                'info',
                findings,
                'Use only with explicit consent and proper TLS trust configuration.',
            )
        findings = [{'type': 'stub', 'description': 'mitmproxy integration hook', 'severity': 'info'}]
        return self.format_result(
            'Phase5TrafficInterceptionMode',
            'medium',
            findings,
            'Export captures under reports/traffic_logs/ with retention policy.',
        )
