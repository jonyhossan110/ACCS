"""Phase 5: JS AST endpoint discovery (stub — Node/acorn optional)."""
from __future__ import annotations

from typing import Any, Dict, List

from utils.models import ModuleResult
from utils.scanner_base import ScannerModule as BaseScannerModule


class ScannerModule(BaseScannerModule):
    async def run(self, results: Dict[str, Any], flags: Dict[str, Any]) -> ModuleResult:
        self.logger.info('[phase5_hidden_endpoint_discovery_js] JS analyzer stub')
        if flags.get('dry_run'):
            findings: List[Dict[str, Any]] = [
                {
                    'type': 'dry_run',
                    'description': 'Would run js_analyzer (Node + acorn) for fetch/XHR/GraphQL URLs',
                    'severity': 'info',
                },
            ]
            return self.format_result(
                'Phase5HiddenEndpointDiscoveryJs',
                'info',
                findings,
                'Install Node and acorn; wire js_analyzer/hidden_endpoint_discovery.js.',
            )
        findings = [{'type': 'stub', 'description': 'Client-side endpoint extraction hook', 'severity': 'info'}]
        return self.format_result(
            'Phase5HiddenEndpointDiscoveryJs',
            'medium',
            findings,
            'Merge discovered URLs with server-side recon.',
        )
