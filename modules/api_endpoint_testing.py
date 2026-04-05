"""Phase 2: API Endpoint Testing - CORS + Auth"""
from urllib.parse import urljoin
import asyncio
from utils.scanner_base import ScannerModule, HttpMixin, ReconMixin
from utils.models import ModuleResult
from utils.payloads import PayloadManager
from typing import Dict, Any, List

class ApiEndpointTesting(ScannerModule, ReconMixin):
    async def run(self, results: Dict[str, Any], flags: Dict[str, Any]) -> ModuleResult:
        base_url = results['target_url']
        if isinstance(self.payloads, PayloadManager):
            endpoint_items = self.payloads.get('endpoints')
        else:
            endpoint_items = (self.payloads or {}).get('endpoints', []) if isinstance(self.payloads, dict) else []
        endpoints = [p.payload for p in endpoint_items if 'common_paths' in getattr(p, 'id', '')]
        cors_headers = {'Origin': 'https://evil.com', 'Referer': 'https://evil.com'}
        methods = ['GET', 'POST', 'OPTIONS']
        
        # Combine with recon results
        endpoints.extend(results.get('endpoints', []))
        endpoints = list(set([urljoin(base_url, p) for p in endpoints]))[:15]  # Dedupe + limit
        
        vuln_findings = []
        exposed_endpoints = []
        vuln_count = 0
        
        tasks = []
        max_tasks = 20
        for endpoint in endpoints:
            for method in methods:
                if len(tasks) >= max_tasks:
                    break
                tasks.append(self._test_endpoint(endpoint, method, cors_headers))
            if len(tasks) >= max_tasks:
                break

        batch_results = await asyncio.gather(*tasks, return_exceptions=True)
        
        for result in batch_results:
            if isinstance(result, dict):
                endpoint_info = result['endpoint']
                method = result['method']
                
                if result.get('cors_wildcard'):
                    vuln_findings.append({
                        'type': 'cors_wildcard',
                        'endpoint': endpoint_info,
                        'method': method,
                        'headers': result.get('headers', {})
                    })
                    vuln_count += 2
                
                if result.get('status') == 200:
                    content = result.get('text', '')[:200]
                    leaks = ['password', 'token', 'key', 'secret', 'email']
                    if any(leak in content.lower() for leak in leaks):
                        vuln_findings.append({
                            'type': 'data_leak',
                            'endpoint': endpoint_info,
                            'method': method,
                            'snippet': content[:100]
                        })
                        vuln_count += 3
                    else:
                        exposed_endpoints.append({
                            'url': endpoint_info,
                            'method': method,
                            'status': result.get('status'),
                            'size': len(result.get('text', ''))
                        })
        
        risk = 'high' if vuln_count > 3 else 'medium' if vuln_count else 'info'
        remediation = [
            'Fix CORS wildcards (* → specific origins)',
            'Require authentication on API endpoints',
            'Sanitize API responses (no PII/secrets)',
            'Add rate limiting to chat endpoints'
        ]
        
        results['api_endpoints'] = exposed_endpoints
        
        return self.format_result(
            'APIEndpointTesting',
            risk,
            vuln_findings,
            '; '.join(remediation)
        )
    
    async def _test_endpoint(self, endpoint: str, method: str, cors_headers: Dict) -> Dict:
        """Test single endpoint"""
        try:
            kwargs = {'headers': cors_headers} if method == 'OPTIONS' else {}
            resp = await self.safe_request(method, endpoint, **kwargs)
            
            cors_wildcard = False
            if method == 'OPTIONS' and resp.get('status') == 200:
                acao = resp.get('headers', {}).get('access-control-allow-origin', '')
                cors_wildcard = acao == '*'
            
            return {
                'endpoint': endpoint,
                'method': method,
                'status': resp.get('status'),
                'cors_wildcard': cors_wildcard,
                'text': resp.get('text', '')[:500]
            }
        except Exception:
            return {'endpoint': endpoint, 'method': method, 'status': 0}

