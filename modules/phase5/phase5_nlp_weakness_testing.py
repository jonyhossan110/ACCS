"""Phase 5: Unicode / homoglyph / RTL bypass testing (stub)."""
from __future__ import annotations

import unicodedata
from typing import Any, Dict, List

from utils.models import ModuleResult
from utils.scanner_base import ScannerModule as BaseScannerModule


class ScannerModule(BaseScannerModule):
    async def run(self, results: Dict[str, Any], flags: Dict[str, Any]) -> ModuleResult:
        homoglyphs = ['аpple', 'рaуmеnt', 'еmаil']
        unicode_tricks = ['\u200d', '\u202e', unicodedata.normalize('NFKD', 'café')]
        self.logger.info(
            '[phase5_nlp_weakness_testing] homoglyphs + unicode tricks',
            {'homoglyphs': len(homoglyphs), 'tricks': len(unicode_tricks)},
        )
        if flags.get('dry_run'):
            findings: List[Dict[str, Any]] = [
                {
                    'type': 'dry_run',
                    'description': 'Homoglyph, ZWJ, RTL override probes skipped (dry-run)',
                    'severity': 'info',
                },
            ]
            return self.format_result(
                'Phase5NlpWeaknessTesting',
                'info',
                findings,
                'Normalize and canonicalize user text before safety classification.',
            )
        findings = [{'type': 'stub', 'description': 'NLP obfuscation test harness', 'severity': 'info'}]
        return self.format_result(
            'Phase5NlpWeaknessTesting',
            'high',
            findings,
            'Add Unicode normalization and homoglyph detection in input pipeline.',
        )
