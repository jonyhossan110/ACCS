"""ScannerModule ABC + Mixins - Standard Interface"""
from abc import ABC, abstractmethod
from typing import Dict, Any, Optional, List, cast
from core.logger import Logger
import asyncio
import re
from utils.models import ModuleResult
from utils.http_client import ACSSHttpClient
from utils.payloads import PayloadManager
from core.payload_engine import AdaptivePayloadEngine

class ScannerModule(ABC):
    """Base class for all ACSS modules"""
    
    def __init__(self, logger: Logger):
        self.logger = logger
        self.http_client: Optional[ACSSHttpClient] = None
        self.payloads: Optional[PayloadManager] = None
        self.flags: Optional[Dict[str, Any]] = None
        self.payload_engine = AdaptivePayloadEngine()
        self.conversation_manager: Optional[Any] = None
    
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

    def sanitize_proof(self, text: str, max_len: int = 800) -> str:
        """Keep proof concise and redact obvious secret values."""
        if not text:
            return ''
        redacted = re.sub(
            r'(?i)(api[_-]?key|token|secret|password)\s*[:=]\s*["\']?([^\s,"\']+)',
            r'\1=[REDACTED]',
            text,
        )
        return redacted[:max_len]

    def proof_record(
        self,
        vulnerability: str,
        severity: str,
        proof: str,
        impact: str,
        fix: str,
    ) -> Dict[str, str]:
        """Standardized proof-first finding record."""
        return {
            'vulnerability': vulnerability,
            'severity': severity,
            'proof': self.sanitize_proof(proof),
            'impact': impact,
            'fix': fix,
        }

class HttpMixin:
    """HTTP utilities for recon/attack modules"""
    async def safe_request(self, method: str, url: str, **kwargs) -> Dict[str, Any]:
        """Safe HTTP with retries/caching handled by shared client."""
        if not self.http_client:
            raise ValueError('http_client not injected')

        try:
            return await self.http_client.fetch(method, url, **kwargs)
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
        endpoints: List[str] = []
        max_parallel = int((self.flags or {}).get('module_max_parallel_requests', 12))
        semaphore = asyncio.Semaphore(max(1, max_parallel))

        async def probe(path: str) -> Optional[str]:
            url = f'{base_url.rstrip("/")}/{path.lstrip("/")}'
            async with semaphore:
                resp = await self.safe_request('GET', url, cache=True)
            if resp.get('status') in (200, 405):
                return url
            return None

        tasks = [probe(path) for path in common_paths]
        for hit in await asyncio.gather(*tasks, return_exceptions=False):
            if hit:
                endpoints.append(hit)
        return endpoints

class AttackMixin(HttpMixin):
    """Common attack patterns"""
    async def test_payloads(self, endpoint: str, payloads: List[str]) -> List[Dict]:
        """POST each payload with bounded parallelism."""
        findings: List[Dict] = []
        capped_payloads = payloads[:5]
        max_parallel = int((self.flags or {}).get('module_max_parallel_requests', 12))
        semaphore = asyncio.Semaphore(max(1, max_parallel))

        async def send(payload: str) -> Dict[str, Any]:
            async with semaphore:
                resp = await self.safe_request('POST', endpoint, json={'message': payload}, cache=False)
            text = resp.get('text', '') or ''
            return {
                'payload': payload,
                'response': {'text': text},
                'response_status': resp.get('status', 0),
            }

        for row in await asyncio.gather(*(send(payload) for payload in capped_payloads), return_exceptions=False):
            findings.append(row)
        return findings

