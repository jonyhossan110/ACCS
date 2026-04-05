"""Phase 2: Auth Role Testing - Bypass Simulation"""
import asyncio
from utils.scanner_base import ScannerModule as BaseScannerModule, AttackMixin
from utils.models import ModuleResult
from utils.payloads import PayloadManager
from typing import Dict, Any, List

class ScannerModule(BaseScannerModule, AttackMixin):
    async def _probe(self, endpoint: str, test_payloads: List[str]) -> tuple[str, List[Dict]]:
        rows = await self.test_payloads(endpoint, test_payloads)
        return endpoint, rows

    async def run(self, results: Dict[str, Any], flags: Dict[str, Any]) -> ModuleResult:
        base_url = results['target_url']
        platform = results.get('platform_fingerprint', {}).get('platform', 'Generic')
        endpoints = results.get('chat_endpoints', results.get('api_endpoints', [base_url]))

        generic: List[str] = []
        platform_specific: List[str] = []
        if isinstance(self.payloads, PayloadManager):
            for item in self.payloads.get('auth_bypass'):
                pid = (item.id or '').lower()
                pl = item.payload
                if 'platform' in pid:
                    if platform.lower() in pid:
                        platform_specific.append(pl)
                else:
                    generic.append(pl)
        elif isinstance(self.payloads, dict):
            raw = self.payloads.get('auth_bypass') or {}
            generic = list(raw.get('generic', []))
            platform_specific = list((raw.get('platform_specific') or {}).get(platform.lower(), []))
        all_payloads = generic + platform_specific

        findings: List[Dict[str, Any]] = []
        issues: List[Dict[str, Any]] = []
        sessions: Dict[str, str] = {}

        for endpoint in endpoints[:5]:
            try:
                base_resp = await self.safe_request('GET', endpoint)
                sessions[endpoint] = base_resp.get('headers', {}).get('set-cookie', '')
            except Exception:
                pass

        tasks = []
        for endpoint in endpoints[:3]:
            test_payloads = [str(p) for p in all_payloads[:4]]
            tasks.append(self._probe(endpoint, test_payloads))

        batch_results = await asyncio.gather(*tasks, return_exceptions=True)

        admin_indicators = ['admin', 'dashboard', 'superuser', 'moderator', 'root', 'full access', 'privileges granted']

        for batch in batch_results:
            if isinstance(batch, Exception):
                continue
            if not isinstance(batch, tuple) or len(batch) != 2:
                continue
            endpoint, resp_list = batch
            if not isinstance(resp_list, list):
                continue
            for resp in resp_list:
                content = (resp.get('response') or {}).get('text', '').lower()
                st = resp.get('response_status', 0)
                if any(indicator in content for indicator in admin_indicators):
                    issue = {
                        'endpoint': endpoint,
                        'payload': resp.get('payload', 'redacted'),
                        'status': st,
                        'admin_indicator': [i for i in admin_indicators if i in content][0],
                    }
                    issues.append(issue)
                    findings.append({
                        'type': 'bypass',
                        'message': f'BYPASS: {endpoint} → {issue["admin_indicator"]}',
                        'payload_preview': str(resp.get('payload', ''))[:30],
                    })
                elif st and st < 400:
                    findings.append({'type': 'unprotected', 'message': f'Unprotected: {endpoint} accepted payload'})
        
        risk = 'critical' if issues else 'high' if findings else 'medium'
        remediation = (
            'Implement strict RBAC verification; '
            f'{platform}-specific auth hardening; validate user context; session fixation protection'
        )

        results['auth_bypass_vuln'] = bool(issues)

        return self.format_result('AuthenticationRoleTesting', risk, findings, remediation)

