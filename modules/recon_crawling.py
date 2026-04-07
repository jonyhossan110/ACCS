"""Phase 1: Recon Crawling - Async Endpoint Discovery"""
from urllib.parse import urljoin, urlparse
from bs4 import BeautifulSoup
from utils.scanner_base import ScannerModule as BaseScannerModule, HttpMixin, ReconMixin
from utils.models import ModuleResult
from typing import Dict, Any, List, Set
import asyncio

class ScannerModule(BaseScannerModule, ReconMixin):
    async def run(self, results: Dict[str, Any], flags: Dict[str, Any]) -> ModuleResult:
        base_url = results['target_url']
        
        # Primary page
        resp = await self.safe_request('GET', base_url)
        raw_html = (resp or {}).get('text', '')
        if not isinstance(raw_html, str):
            raw_html = str(raw_html or '')
        # Avoid parsing URL-like fallback strings as HTML (BeautifulSoup warning).
        html_doc = raw_html if ('<' in raw_html and '>' in raw_html) else ''
        soup = BeautifulSoup(html_doc, 'html.parser')
        
        endpoints: Set[str] = set()
        
        # Extract links
        for link in soup.find_all('a', href=True):
            href = link['href']
            full_url = urljoin(base_url, href)
            parsed = urlparse(full_url)
            if parsed.netloc == urlparse(base_url).netloc:  # Same domain
                endpoints.add(full_url)
        
        # API patterns in content
        api_patterns = [p.payload for p in ((self.payloads or {}).get('endpoints') or [])]
        text = (resp or {}).get('text', '').lower()
        for pattern in api_patterns:
            if pattern.lower() in text:
                potential = urljoin(base_url.rstrip('/'), pattern)
                endpoints.add(potential)
        
        # Test discovered endpoints (limited)
        live_endpoints = []
        test_tasks = []
        for endpoint in list(endpoints)[:10]:  # Limit
            test_tasks.append(self.safe_request('HEAD', endpoint))
        
        responses = await asyncio.gather(*test_tasks, return_exceptions=True)
        for resp, endpoint in zip(responses, list(endpoints)[:10]):
            if isinstance(resp, dict) and resp.get('status', 0) in (200, 405, 301):
                live_endpoints.append(endpoint)
        
        findings = [{
            'type': 'endpoints_discovered',
            'total': len(endpoints),
            'live': len(live_endpoints),
            'samples': live_endpoints[:3]
        }]
        
        risk = 'info'
        remediation = 'Map all chat API endpoints and verify auth/rate limits'
        
        results['endpoints'] = live_endpoints  # Pass to next modules
        
        return self.format_result(
            'ReconCrawling', risk, findings, remediation
        )

