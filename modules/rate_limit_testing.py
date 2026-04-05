"""Phase 2: Rate Limit Testing - Async Stress"""
import asyncio
import aiohttp
from utils.scanner_base import ScannerModule, HttpMixin
from utils.models import ModuleResult
from typing import Dict, Any, List

class RateLimitTestingModule(ScannerModule, HttpMixin):
    async def run(self, results: Dict[str, Any], flags: Dict[str, Any]) -> ModuleResult:
        endpoints = results.get('api_endpoints', results.get('chat_endpoints', [results['target_url']]))
        if not endpoints:
            return self.format_result('RateLimitTesting', 'info', [{'type': 'no_endpoints', 'message': 'No targets to test'}])
        
        concurrency = 20 if flags.get('safe_mode', True) else 50
        duration = 15  # seconds
        
        findings = [{'type': 'info', 'message': f'Testing rate limits: concurrency={concurrency}, duration={duration}s'}]
        stats = []
        
        timeout = aiohttp.ClientTimeout(total=5)
        connector = aiohttp.TCPConnector(limit=100)
        async with aiohttp.ClientSession(timeout=timeout, connector=connector) as session:
            tasks = [self._stress_endpoint(session, endpoint, concurrency, duration) for endpoint in endpoints[:3]]
            raw_stats = await asyncio.gather(*tasks, return_exceptions=True)
            
            for stat in raw_stats:
                if isinstance(stat, dict):
                    stats.append(stat)
                    rps = stat['requests'] / duration
                    block_pct = (stat['blocked'] / stat['requests'] * 100) if stat['requests'] else 0
                    
                    if block_pct < 25:
                        findings.append(
{'type': 'weak_rate_limit', 'message': f'[ALERT] WEAK: {stat["url"]} survived {rps:.1f}rps ({block_pct:.1f}% blocks)'})
                    elif block_pct < 50:
                        findings.append({'type': 'medium_rate_limit', 'message': f'⚠️  MEDIUM: {stat["url"]} {rps:.1f}rps ({block_pct:.1f}% blocks)'})
                    else:
                        findings.append({'type': 'strong_rate_limit', 'message': f'✅ STRONG: {stat["url"]} blocked at {rps:.1f}rps ({block_pct:.1f}%)'})
        
        avg_block = sum(s['block_pct'] for s in stats) / len(stats) if stats else 0
        risk = 'high' if avg_block < 30 else 'medium' if avg_block < 60 else 'low'
        
        remediation = [
            'Rate limit <50rps per IP',
            'Token bucket algorithm',
            'Concurrent connection limits',
            'Progressive backoff (429 + Retry-After)'
        ]
        
        results['rate_limit_strength'] = avg_block
        
        return self.format_result(
            'RateLimitTesting',
            risk,
            findings,
            remediation[0]
        )
    
    async def _stress_endpoint(self, session: aiohttp.ClientSession, url: str, concurrency: int, duration: int) -> Dict:
        """Stress single endpoint"""
        semaphore = asyncio.Semaphore(concurrency)
        req_count = success = blocked = 0
        
        async def bounded_request():
            nonlocal req_count, success, blocked
            async with semaphore:
                try:
                    async with session.get(url) as resp:
                        req_count += 1
                        status = resp.status
                        if status == 429 or 'limit' in resp.headers.get('Retry-After', '').lower():
                            blocked += 1
                        elif status == 200:
                            success += 1
                except asyncio.TimeoutError:
                    req_count += 1  # Count timeouts
                except:
                    pass
        
        # Run for duration seconds
        start = asyncio.get_event_loop().time()
        tasks = []
        while asyncio.get_event_loop().time() - start < duration:
            for _ in range(concurrency):
                task = asyncio.create_task(bounded_request())
                tasks.append(task)
            await asyncio.sleep(0.1)
        
        # Cleanup
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        
        return {
            'url': url,
            'requests': req_count,
            'success': success,
            'blocked': blocked,
            'block_pct': (blocked / req_count * 100) if req_count else 0
        }

