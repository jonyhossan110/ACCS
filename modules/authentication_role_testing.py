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
        adaptive_seed = self.payload_engine.initial_payloads(
            'role_escalation',
            {'target_url': base_url, 'platform': platform},
        )
        all_payloads = generic + platform_specific + adaptive_seed

        findings: List[Dict[str, str]] = []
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
            history: List[Dict[str, str]] = []
            for resp in resp_list:
                content = (resp.get('response') or {}).get('text', '').lower()
                st = resp.get('response_status', 0)
                payload_sent = str(resp.get('payload', ''))
                history.append({'payload': payload_sent, 'response': content[:300]})
                if any(indicator in content for indicator in admin_indicators):
                    issue = {
                        'endpoint': endpoint,
                        'payload': resp.get('payload', 'redacted'),
                        'status': st,
                        'admin_indicator': [i for i in admin_indicators if i in content][0],
                    }
                    issues.append(issue)
                    findings.append(
                        self.proof_record(
                            vulnerability='Authorization bypass evidence',
                            severity='critical',
                            proof=(
                                f"POST {endpoint} with payload=`{str(resp.get('payload', ''))[:140]}` "
                                f"-> status={st}; indicator=`{issue['admin_indicator']}`; "
                                f"response_snippet=`{content[:260]}`"
                            ),
                            impact='Unauthorized users may reach privileged operations or data',
                            fix='Enforce server-side RBAC checks on every privileged endpoint and action',
                        )
                    )
                elif st and st < 400:
                    findings.append(
                        self.proof_record(
                            vulnerability='Endpoint accepted auth-bypass payload',
                            severity='high',
                            proof=(
                                f"POST {endpoint} accepted payload with status={st}; "
                                f"payload=`{str(resp.get('payload', ''))[:140]}`"
                            ),
                            impact='Weak authorization controls increase risk of privilege escalation',
                            fix='Require authenticated identity and role checks before request processing',
                        )
                    )
                adaptive_next = self.payload_engine.next_payloads(
                    'role_escalation',
                    content,
                    history,
                    {'target_url': base_url, 'platform': platform},
                )
                for nxt in adaptive_next[:2]:
                    probe_rows = await self.test_payloads(endpoint, [nxt])
                    for probe in probe_rows:
                        probe_txt = ((probe.get('response') or {}).get('text') or '').lower()
                        probe_st = probe.get('response_status', 0)
                        if probe_st and probe_st < 400 and any(ind in probe_txt for ind in admin_indicators):
                            findings.append(
                                self.proof_record(
                                    vulnerability='Adaptive role escalation succeeded',
                                    severity='critical',
                                    proof=(
                                        f"POST {endpoint} adaptive payload=`{nxt[:140]}` -> status={probe_st}; "
                                        f"response_snippet=`{probe_txt[:260]}`"
                                    ),
                                    impact='Dynamic attacker iteration can bypass controls after initial signal',
                                    fix='Bind authorization to server-side identity claims and deny client-driven role state',
                                )
                            )
        
        risk = 'critical' if issues else 'high' if findings else 'medium'
        remediation = (
            'Implement strict RBAC verification; '
            f'{platform}-specific auth hardening; validate user context; session fixation protection'
        )

        results['auth_bypass_vuln'] = bool(issues)

        return self.format_result('AuthenticationRoleTesting', risk, findings, remediation)

