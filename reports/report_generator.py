"""Professional report generator (JSON + HTML client report)."""
from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List
from html import escape


class ReportGenerator:
    def __init__(self, logger):
        self.logger = logger
        self.reports_dir = Path('reports')
        self.template_path = self.reports_dir / 'templates' / 'report.html'

    def generate(self, results: Dict[str, Any]) -> None:
        self.reports_dir.mkdir(exist_ok=True)
        findings = self._collect_vulnerabilities(results)
        payload = self._build_payload(results, findings)
        self._write_json(payload)
        self._write_html(payload)
        self.logger.info(
            'Client-ready reports generated',
            {'json': 'reports/client_report.json', 'html': 'reports/report.html'},
        )

    def _collect_vulnerabilities(self, results: Dict[str, Any]) -> List[Dict[str, str]]:
        items: List[Dict[str, str]] = []
        for module in results.get('modules', []):
            module_name = str(module.get('name', 'UnknownModule'))
            for finding in module.get('findings', []):
                if isinstance(finding, dict) and all(
                    key in finding for key in ('vulnerability', 'severity', 'proof', 'impact', 'fix')
                ):
                    normalized = {
                        'module': module_name,
                        'vulnerability': str(finding.get('vulnerability', 'Unknown vulnerability')),
                        'severity': self._norm_severity(str(finding.get('severity', 'info'))),
                        'proof': str(finding.get('proof', '')),
                        'impact': str(finding.get('impact', '')),
                        'fix': self._normalize_fix(str(finding.get('fix', ''))),
                    }
                else:
                    normalized = {
                        'module': module_name,
                        'vulnerability': str((finding or {}).get('type', 'Unclassified finding')) if isinstance(finding, dict) else 'Unclassified finding',
                        'severity': self._norm_severity(str((finding or {}).get('severity', module.get('risk', 'info'))) if isinstance(finding, dict) else str(module.get('risk', 'info'))),
                        'proof': str(finding)[:800],
                        'impact': 'Potential business and security impact requires immediate analyst review.',
                        'fix': '1. Validate finding manually.\n2. Patch the root cause.\n3. Re-test and close.',
                    }
                items.append(normalized)
        return items

    def _build_payload(self, results: Dict[str, Any], findings: List[Dict[str, str]]) -> Dict[str, Any]:
        sev_counts = {'critical': 0, 'high': 0, 'medium': 0, 'low': 0, 'info': 0}
        for item in findings:
            sev_counts[item['severity']] = sev_counts.get(item['severity'], 0) + 1

        return {
            'target_url': results.get('target_url', 'N/A'),
            'generated_at': datetime.utcnow().isoformat(),
            'summary': {
                'total_vulnerabilities': len(findings),
                'critical': sev_counts.get('critical', 0),
                'high': sev_counts.get('high', 0),
                'medium': sev_counts.get('medium', 0),
                'low': sev_counts.get('low', 0),
                'module_count': len(results.get('modules', [])),
            },
            'vulnerabilities': findings,
            'raw_results': results,
        }

    def _write_json(self, payload: Dict[str, Any]) -> None:
        path = self.reports_dir / 'client_report.json'
        path.write_text(json.dumps(payload, indent=2, default=str), encoding='utf-8')

    def _write_html(self, payload: Dict[str, Any]) -> None:
        if self.template_path.exists():
            template = self.template_path.read_text(encoding='utf-8')
        else:
            template = '<html><body>{{vulnerability_cards}}</body></html>'

        cards = self._cards_html(payload.get('vulnerabilities', []))
        summary = payload.get('summary', {})
        html = (
            template.replace('{{target_url}}', escape(str(payload.get('target_url', 'N/A'))))
            .replace('{{generated_at}}', escape(str(payload.get('generated_at', 'N/A'))))
            .replace('{{total_vulns}}', str(summary.get('total_vulnerabilities', 0)))
            .replace('{{critical_count}}', str(summary.get('critical', 0)))
            .replace('{{high_count}}', str(summary.get('high', 0)))
            .replace('{{module_count}}', str(summary.get('module_count', 0)))
            .replace('{{vulnerability_cards}}', cards)
        )
        (self.reports_dir / 'report.html').write_text(html, encoding='utf-8')

    def _cards_html(self, vulns: List[Dict[str, str]]) -> str:
        if not vulns:
            return '<div class="vuln"><div class="value">No vulnerabilities detected in this run.</div></div>'

        out: List[str] = []
        for vuln in vulns:
            sev = self._norm_severity(vuln.get('severity', 'info'))
            card = f"""
<article class="vuln">
    <div class="row">
        <span class="badge {escape(sev)}">{escape(sev.upper())}</span>
        <strong>{escape(vuln.get('vulnerability', 'Unknown vulnerability'))}</strong>
        <span style="color:#5b6b7c;">Module: {escape(vuln.get('module', 'Unknown'))}</span>
    </div>
    <div class="label">Proof of Exploit</div>
    <div class="proof">{escape(vuln.get('proof', ''))}</div>
    <div class="label">Business Impact</div>
    <div class="value">{escape(vuln.get('impact', ''))}</div>
    <div class="label">Step-by-Step Fix</div>
    <div class="value">{escape(vuln.get('fix', ''))}</div>
</article>
"""
            out.append(card.strip())
        return '\n'.join(out)

    def _norm_severity(self, severity: str) -> str:
        s = (severity or 'info').strip().lower()
        if s in ('critical', 'high', 'medium', 'low'):
            return s
        return 'info'

    def _normalize_fix(self, fix: str) -> str:
        if '\n' in fix or fix.strip().startswith('1.'):
            return fix
        if not fix.strip():
            return '1. Reproduce the issue.\n2. Implement control at source.\n3. Verify with re-scan.'
        return f'1. Identify affected endpoint and code path.\n2. Apply fix: {fix}\n3. Re-test exploit path and confirm closure.'

