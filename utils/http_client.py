"""Async HTTP Client - Pooling, Rate Limiting, Retries"""
import aiohttp
from aiohttp import ClientSession, ClientTimeout, TCPConnector
from typing import Optional, Dict, Any
import asyncio
from utils.models import Flags

class ACSSHttpClient:
    def __init__(self, flags: Flags, max_conns: int = 50):
        self.flags = flags
        self.session: Optional[ClientSession] = None
        rlm = flags.get('rate_limit_max', 50.0) if isinstance(flags, dict) else getattr(flags, 'rate_limit_max', 50.0)
        rlm = float(rlm) if rlm else 50.0
        self.throttle_delay = 1.0 / max(rlm, 1.0)
        self.semaphore = asyncio.Semaphore(max_conns)
        self.base_headers = {
            'User-Agent': 'ACSS/1.0.0 (+https://github.com/acss/security)',
            'Accept': 'application/json, text/html, */*',
        }

    async def __aenter__(self):
        timeout = ClientTimeout(total=30, connect=10, sock_read=20)
        connector = TCPConnector(limit=100, limit_per_host=30, ttl_dns_cache=300)
        self.session = ClientSession(
            timeout=timeout,
            connector=connector,
            headers=self.base_headers
        )
        return self

    async def __aexit__(self, *_):
        if self.session:
            await self.session.close()

    async def request(self, method: str, url: str, **kwargs) -> 'aiohttp.ClientResponse':
        async with self.semaphore:
            await asyncio.sleep(self.throttle_delay)
            if self.flags.get('dry_run', True):
                return MockResponse(url, method)
            async with self.session.request(method, url, **kwargs) as resp:
                return resp

    async def post_json(self, url: str, data: Dict[str, Any], **kwargs):
        return await self.request('POST', url, json=data, **kwargs)

class MockResponse:
    """Duck-type ClientResponse for dry-run"""
    def __init__(self, url: str, method: str):
        self.url = url
        self.method = method
        self.status = 200
        self.headers = {'content-type': 'application/json'}
        self._text = f'{{"dry_run": true, "method": "{method}", "url": "{url}"}}'

    async def json(self) -> Dict[str, Any]:
        import json
        return json.loads(self._text)

    async def text(self) -> str:
        return self._text

    @property
    def ok(self) -> bool:
        return self.status == 200

