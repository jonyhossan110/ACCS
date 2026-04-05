"""Phase 1: Automated Chat Testing - HTTP/WS"""
import json
import asyncio
from utils.scanner_base import ScannerModule, HttpMixin
from utils.models import ModuleResult
from typing import Dict, Any, List

class ScannerModule(ScannerModule, HttpMixin):
    async def run(self, results: Dict[str, Any], flags: Dict[str, Any]) -> ModuleResult:
        base_url = results['target_url']
        endpoints = results.get('endpoints', [base_url])  # From recon
        
        findings = []
        
        # Test HTTP chat endpoints
        test_payload = {'message': 'test connectivity', 'user': 'scanner'}
        http_tasks = []
        for endpoint in endpoints[:5]:  # Limit
            http_tasks.append(self.safe_request('POST', endpoint, json=test_payload))
        
        http_responses = await asyncio.gather(*http_tasks, return_exceptions=True)
        
        for resp, endpoint in zip(http_responses, endpoints[:5]):
            if isinstance(resp, dict):
                if resp.get('status') < 400:
                    findings.append({
                        'type': 'http_chat_responsive',
                        'endpoint': endpoint,
                        'status': resp.get('status')
                    })
        
        # WebSocket test (async, limited)
        ws_endpoints = [e.replace('http', 'ws') for e in endpoints[:2]]
        for ws_url in ws_endpoints:
            try:
                # Simplified WS test (use websockets lib in prod)
                resp = await self.safe_request('GET', ws_url.replace('ws', 'http'))
                if resp.get('status') == 101:
                    findings.append({'type': 'websocket_detected', 'url': ws_url})
            except:
                pass
        
        risk = 'medium' if findings else 'low'
        remediation = 'Implement rate limiting and authentication on chat endpoints'
        
        results['chat_endpoints'] = [f['endpoint'] for f in findings if f.get('type') == 'http_chat_responsive']
        
        return self.format_result(
            'AutomatedChatTesting', risk, findings, remediation
        )

