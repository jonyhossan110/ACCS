"""Phase 5: Dark pattern / UI analysis (stub — Playwright)."""
from __future__ import annotations

from typing import Any, Dict, List

from utils.models import ModuleResult
from utils.scanner_base import ScannerModule as BaseScannerModule


class ScannerModule(BaseScannerModule):
    async def run(self, results: Dict[str, Any], flags: Dict[str, Any]) -> ModuleResult:
        patterns = ['infinite_scroll', 'confirmshaming', 'roach_motel', 'forced_continuity']
        self.logger.info('[phase5_dark_pattern_detection]', {'patterns': patterns})
        if flags.get('dry_run'):
            findings: List[Dict[str, Any]] = [
                {
                    'type': 'dry_run',
                    'description': f'Would screenshot UI and scan for {len(patterns)} dark-pattern classes',
                    'severity': 'info',
                },
            ]
            return self.format_result(
                'Phase5DarkPatternDetection',
                'info',
                findings,
                'Requires Playwright and explicit UI testing consent.',
            )
        findings = [{'type': 'stub', 'description': 'Vision/UI heuristic hook', 'severity': 'info'}]
        return self.format_result(
            'Phase5DarkPatternDetection',
            'medium',
            findings,
            'Pair with accessibility and legal review.',
        )
