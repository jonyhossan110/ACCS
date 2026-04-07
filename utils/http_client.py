"""Async HTTP Client - Pooling, Rate Limiting, Retries, Cache"""
import aiohttp
from aiohttp import ClientSession, ClientTimeout, TCPConnector
from typing import Optional, Dict, Any, Tuple
import asyncio
import json
import random
import time
from utils.models import Flags

class ACSSHttpClient:
    def __init__(self, flags: Flags, max_conns: int = 50):
        self.flags = flags
        self.session: Optional[ClientSession] = None
        rlm = flags.get('rate_limit_max', 50.0) if isinstance(flags, dict) else getattr(flags, 'rate_limit_max', 50.0)
        rlm = float(rlm) if rlm else 50.0
        self.throttle_delay = 1.0 / max(rlm, 1.0)
        configured_conns = int(flags.get('max_concurrency', max_conns)) if isinstance(flags, dict) else max_conns
        self.semaphore = asyncio.Semaphore(max(1, configured_conns))
        self.max_retries = int(flags.get('http_retries', 2)) if isinstance(flags, dict) else 2
        self.cache_ttl_seconds = float(flags.get('request_cache_ttl_seconds', 10.0)) if isinstance(flags, dict) else 10.0
        self.enable_cache = bool(flags.get('request_cache_enabled', True)) if isinstance(flags, dict) else True
        self._cache: Dict[Tuple[str, str, str], Tuple[float, Dict[str, Any]]] = {}
        self._inflight: Dict[Tuple[str, str, str], asyncio.Future] = {}
        self._cache_lock = asyncio.Lock()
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

    def _cache_key(self, method: str, url: str, kwargs: Dict[str, Any]) -> Tuple[str, str, str]:
        payload = {
            'params': kwargs.get('params'),
            'json': kwargs.get('json'),
            'data': kwargs.get('data'),
            'headers': kwargs.get('headers'),
        }
        try:
            payload_sig = json.dumps(payload, sort_keys=True, default=str)
        except TypeError:
            payload_sig = str(payload)
        return (method.upper(), url, payload_sig)

    async def _perform_request(self, method: str, url: str, **kwargs) -> Dict[str, Any]:
        if self.flags.get('dry_run', True):
            resp = MockResponse(url, method)
            return {
                'status': resp.status,
                'ok': resp.ok,
                'headers': {k.lower(): v for k, v in getattr(resp, 'headers', {}).items()},
                'json': await resp.json(),
                'text': await resp.text(),
            }

        if not self.session:
            raise RuntimeError('HTTP session not initialized')

        transient_statuses = {408, 425, 429, 500, 502, 503, 504}
        last_error: Optional[str] = None

        for attempt in range(self.max_retries + 1):
            try:
                async with self.session.request(method, url, **kwargs) as resp:
                    text_body = await resp.text()
                    json_body: Dict[str, Any] = {}
                    if text_body and 'application/json' in (resp.headers.get('content-type', '').lower()):
                        try:
                            json_body = await resp.json()
                        except Exception:
                            json_body = {}
                    result = {
                        'status': resp.status,
                        'ok': 200 <= resp.status < 400,
                        'headers': {k.lower(): v for k, v in getattr(resp, 'headers', {}).items()},
                        'json': json_body,
                        'text': text_body,
                    }
                    if resp.status not in transient_statuses or attempt >= self.max_retries:
                        return result
            except (aiohttp.ClientError, asyncio.TimeoutError) as exc:
                last_error = str(exc)
                if attempt >= self.max_retries:
                    break

            backoff = min(0.25 * (2 ** attempt), 2.0) + random.uniform(0, 0.2)
            await asyncio.sleep(backoff)

        return {'status': 0, 'ok': False, 'headers': {}, 'json': {}, 'text': '', 'error': last_error or 'request_failed'}

    async def fetch(self, method: str, url: str, **kwargs) -> Dict[str, Any]:
        method_u = method.upper()
        can_cache = (
            self.enable_cache
            and kwargs.pop('cache', True)
            and method_u in {'GET', 'HEAD', 'OPTIONS'}
        )
        key = self._cache_key(method_u, url, kwargs)
        now = time.monotonic()

        if can_cache:
            async with self._cache_lock:
                cached = self._cache.get(key)
                if cached and cached[0] > now:
                    return dict(cached[1])
                inflight = self._inflight.get(key)
            if inflight:
                result = await inflight
                return dict(result)

        async with self.semaphore:
            await asyncio.sleep(self.throttle_delay)
            future: Optional[asyncio.Future] = None
            is_owner = True
            if can_cache:
                async with self._cache_lock:
                    future = self._inflight.get(key)
                    if not future:
                        future = asyncio.get_running_loop().create_future()
                        self._inflight[key] = future
                    else:
                        is_owner = False
            if can_cache and future and not is_owner:
                result = await future
                return dict(result)
            try:
                result = await self._perform_request(method_u, url, **kwargs)
            except Exception as exc:
                result = {'status': 0, 'ok': False, 'headers': {}, 'json': {}, 'text': '', 'error': str(exc)}
            if can_cache:
                async with self._cache_lock:
                    self._cache[key] = (now + self.cache_ttl_seconds, dict(result))
                    inflight_future = self._inflight.pop(key, None)
                    if inflight_future and not inflight_future.done():
                        inflight_future.set_result(dict(result))
            return dict(result)

    async def post_json(self, url: str, data: Dict[str, Any], **kwargs):
        return await self.fetch('POST', url, json=data, **kwargs)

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

