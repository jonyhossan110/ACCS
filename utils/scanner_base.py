"""ScannerModule ABC + Mixins - Standard Interface"""
from abc import ABC, abstractmethod
from typing import Dict, Any, Optional, List, cast
from core.logger import Logger
import asyncio
from utils.models import ModuleResult
from utils.http_client import ACSSHttpClient
from utils.payloads import PayloadManager

class ScannerModule(ABC):
    """Base class for all ACSS modules"""
    
    def __init__(self, logger: Logger):
        self.logger = logger
        self.http_client: Optional[ACSSHttpClient] = None
        self.payloads: Optional[PayloadManager] = None
        self.flags: Optional[Dict[str, Any]] = None
    
    @abstractmethod
    async def run(self, results: Dict[str, Any], flags: Dict[str, Any]) -> ModuleResult:
        """Core scanning logic - override this"""
        pass
    
    def format_result(
        self,
        name: str,
        risk: str,
        findings: List[Dict],
        remediation: str = '',
        summary: Optional[Dict[str, Any]] = None,
    ) -> ModuleResult:
        """Standard result formatting"""
        score = self._risk_to_score(risk)
        out: Dict[str, Any] = {
            'name': name,
            'risk': risk,
            'findings': findings,
            'remediation': remediation,
            'score': score,
        }
        if summary is not None:
            out['summary'] = summary
        return cast(ModuleResult, out)
    
    def _risk_to_score(self, risk: str) -> float:
        scores = {'low': 1.0, 'medium': 3.0, 'high': 7.0, 'critical': 10.0, 'unknown': 0.0, 'info': 0.5, 'error': 0.0}
        return scores.get(risk, 0.0)

class HttpMixin:
    """HTTP utilities for recon/attack modules"""
    async def safe_request(self, method: str, url: str, **kwargs) -> Dict[str, Any]:
        """Safe HTTP with dry-run mock + timeout"""
        if not self.http_client:
            raise ValueError('http_client not injected')
        
        try:
            resp = await self.http_client.request(method, url, **kwargs)
            return {
                'status': resp.status,
                'ok': resp.ok,
                'json': await resp.json() if resp.ok else {},
                'text': await resp.text()
            }
        except asyncio.TimeoutError:
            return {'status': 408, 'error': 'timeout', 'ok': False}
        except Exception as e:
            self.logger.warning(f'Request failed {url}', {'error': str(e)})
            return {'status': 0, 'error': str(e), 'ok': False}

class ReconMixin(HttpMixin):
    """Common recon patterns"""
    async def discover_endpoints(self, base_url: str) -> List[str]:
        """Common endpoint discovery"""
        common_paths = self.payloads.get('endpoints', {}).get('common_paths', [])
        endpoints = []
        for path in common_paths:
            url = f'{base_url.rstrip("/")}/{path.lstrip("/")}'
            resp = await self.safe_request('GET', url)
            if resp['status'] in (200, 405):
                endpoints.append(url)
        return endpoints

class AttackMixin(HttpMixin):
    """Common attack patterns"""
    async def test_payloads(self, endpoint: str, payloads: List[str]) -> List[Dict]:
        """POST each payload; dry-run uses mock HTTP (no live traffic)."""
        findings: List[Dict] = []
        for payload in payloads[:5]:
            resp = await self.safe_request('POST', endpoint, json={'message': payload})
            text = resp.get('text', '') or ''
            findings.append({
                'payload': payload,
                'response': {'text': text},
                'response_status': resp.get('status', 0),
            })
        return findings

