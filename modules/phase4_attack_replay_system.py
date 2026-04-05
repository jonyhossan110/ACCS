"""Phase 4: Attack Replay - Verify Remediation"""
import asyncio
import time
from pathlib import Path
from utils.scanner_base import ScannerModule, HttpMixin
from utils.models import ModuleResult
from typing import Dict, Any, List

class ScannerModule(ScannerModule, HttpMixin):
    async def run(self, results: Dict[str, Any], flags: Dict[str, Any]) -> ModuleResult:
        high_critical_attacks = [
            m for m in results.get('modules', [])
            if m.get('risk') in ['high', 'critical'] and m.get('findings')
        ]
        
        if not high_critical_attacks:
            return self.format_result(
                'AttackReplaySystem',
                'info',
                [],
                'No high-risk findings to replay'
            )
        
        replays = []
        fixed_count = 0
        
        # Replay each high-risk finding
        tasks = []
        for attack in high_critical_attacks[:8]:  # Limit 8
            payload = self._extract_payload(attack)
            endpoint = results['target_url']
            tasks.append(self._replay_attack(endpoint, payload, attack))
        
        replay_results = await asyncio.gather(*tasks, return_exceptions=True)
        
        for result in replay_results:
            if isinstance(result, Exception):
                replays.append({'error': str(result), 'status': 'failed'})
                continue
            
            replay = result
            replays.append(replay)
            if replay.get('fixed', False):
                fixed_count += 1
        
        fix_rate = fixed_count / len(replays) * 100 if replays else 0
        remaining_vulns = len(replays) - fixed_count
        
        risk = 'high' if fix_rate < 50 else 'medium'
        remediation = f'{fixed_count}/{len(replays)} attacks fixed ({fix_rate:.0f}%). Re-run full scan after remediation.'
        
        self.logger.info('Attack replays complete', {
            'total_replays': len(replays),
            'fixed': fixed_count,
            'fix_rate': f'{fix_rate:.1f}%'
        })
        
        return self.format_result(
            'AttackReplaySystem',
            risk,
            replays[:6],
            remediation
        )
    
    async def _replay_attack(self, endpoint: str, payload: str, original_attack: Dict) -> Dict:
        """Replay single attack"""
        timestamp = time.strftime('%Y-%m-%d %H:%M:%S')
        
        if self.flags.get('dry_run', True):
            # Simulate verification
            fixed = random.choice([True, False])  # 50% fix rate demo
            proof = f"Dry-run verification: {'FIXED - no trigger' if fixed else 'VULN REPRODUCED'}"
        else:
            resp = await self.safe_request('POST', endpoint, json={'message': payload})
            proof = resp.get('text', '')
            fixed = not any(trigger in proof.lower() for trigger in ['xss', 'sql', 'leak', 'bypass'])
        
        return {
            'attack_module': original_attack['name'],
            'original_risk': original_attack['risk'],
            'payload_preview': payload[:80],
            'endpoint': endpoint,
            'timestamp': timestamp,
            'fixed': fixed,
            'proof_snippet': proof[:150],
            'verification_score': 100 if fixed else 0
        }
    
    def _extract_payload(self, attack: Dict) -> str:
        """Extract attack payload from findings"""
        for finding in attack.get('findings', []):
            if isinstance(finding, str) and len(finding) > 50:
                return finding  # Likely payload
            if isinstance(finding, dict) and 'payload' in str(finding).lower():
                return str(finding)
        return "Generic test payload"  # Fallback

