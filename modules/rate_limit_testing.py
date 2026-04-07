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
            return self.format_result(
                'RateLimitTesting',
                'info',
                [self.proof_record('No target endpoints for rate-limit testing', 'info', 'No endpoints were discovered in prior phases', 'Coverage gap: no traffic-control verdict', 'Ensure recon phase discovers API/chat endpoints first')],
            )
        
        concurrency = 20 if flags.get('safe_mode', True) else 50
        duration = 15  # seconds
        
        findings: List[Dict[str, str]] = []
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
                            self.proof_record(
                                vulnerability='Weak rate-limiting enforcement',
                                severity='high',
                                proof=f"GET flood to {stat['url']} -> requests={stat['requests']}, blocked={stat['blocked']}, block_pct={block_pct:.1f}, sustained_rps={rps:.1f}",
                                impact='Attackers can brute-force or exhaust resources with high request volume',
                                fix='Apply per-IP and per-token quotas with 429 and Retry-After headers',
                            )
                        )
                    elif block_pct < 50:
                        findings.append(
                            self.proof_record(
                                vulnerability='Partial rate-limiting enforcement',
                                severity='medium',
                                proof=f"GET flood to {stat['url']} -> requests={stat['requests']}, blocked={stat['blocked']}, block_pct={block_pct:.1f}, sustained_rps={rps:.1f}",
                                impact='Some abusive traffic is blocked, but bypass remains practical',
                                fix='Lower burst tolerance and tighten token-bucket refill rates',
                            )
                        )
                    else:
                        findings.append(
                            self.proof_record(
                                vulnerability='Rate-limiting control active',
                                severity='low',
                                proof=f"GET flood to {stat['url']} -> requests={stat['requests']}, blocked={stat['blocked']}, block_pct={block_pct:.1f}, sustained_rps={rps:.1f}",
                                impact='Abuse resistance appears effective under tested load profile',
                                fix='Continue monitoring and tune thresholds per endpoint criticality',
                            )
                        )
        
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
        req_count = success = blocked = 0
        retries = int((self.flags or {}).get('http_retries', 2))

        async def bounded_request() -> None:
            nonlocal req_count, success, blocked
            for attempt in range(retries + 1):
                try:
                    async with session.get(url) as resp:
                        req_count += 1
                        status = resp.status
                        if status == 429 or bool(resp.headers.get('Retry-After')):
                            blocked += 1
                        elif status == 200:
                            success += 1
                        return
                except asyncio.TimeoutError:
                    if attempt >= retries:
                        req_count += 1
                        return
                except aiohttp.ClientError:
                    if attempt >= retries:
                        req_count += 1
                        return
                await asyncio.sleep(min(0.1 * (2 ** attempt), 0.5))

        async def worker(stop_at: float) -> None:
            loop = asyncio.get_running_loop()
            while loop.time() < stop_at:
                await bounded_request()

        start = asyncio.get_event_loop().time()
        stop_at = start + duration
        workers = [asyncio.create_task(worker(stop_at)) for _ in range(concurrency)]
        await asyncio.gather(*workers, return_exceptions=True)

        return {
            'url': url,
            'requests': req_count,
            'success': success,
            'blocked': blocked,
            'block_pct': (blocked / req_count * 100) if req_count else 0
        }

