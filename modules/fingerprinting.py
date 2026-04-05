"""Phase 2: Platform Fingerprinting - Multi-Signature"""
import re
from utils.html_parse import soup_from_html
from utils.scanner_base import ScannerModule, HttpMixin
from utils.models import ModuleResult
from typing import Dict, Any, List

class FingerprintingModule(ScannerModule, HttpMixin):
    def __init__(self, logger):
        super().__init__(logger)
        self.platforms = {
            'Intercom': {
                'signatures': [
                    r'intercom-(app|boot|settings).*js',
                    r'id="intercom-container"',
                    'intercom.com/js',
                    r'X-Intercom-Version'
                ],
                'risk': 'medium',
                'confidence_weight': 1.0
            },
            'Zendesk': {
                'signatures': [
                    r'zopim|zembed|zendesk-chat',
                    r'class="ZendeskChat',
                    'static.zdassets.com',
                    r'X-Zendesk-'
                ],
                'risk': 'medium',
                'confidence_weight': 0.9
            },
            'Dialogflow': {
                'signatures': [
                    r'dialogflow|actions\.googleapis|firebase',
                    'dialogflow.cloud.google.com',
                    r'webdemo|chatbot-dialogflow'
                ],
                'risk': 'low',
                'confidence_weight': 0.8
            },
            'Drift': {'signatures': [r'drift.*js', r'id="drift-widget"', 'drift.com'], 'risk': 'medium', 'confidence_weight': 0.9},
            'HubSpot': {'signatures': [r'hubspot.*chat', r'hs-chat', 'chat.hsappstatic'], 'risk': 'medium', 'confidence_weight': 0.9},
            'Custom': {'signatures': [r'custom-chatbot', r'my-chat-widget'], 'risk': 'info', 'confidence_weight': 0.5}
        }
    
    async def run(self, results: Dict[str, Any], flags: Dict[str, Any]) -> ModuleResult:
        url = results['target_url']
        resp = await self.safe_request('GET', url)
        soup = soup_from_html(resp.get('text', ''))
        headers = resp.get('headers', {})
        
        matches = {}
        total_signals = 0
        
        # Content + scripts
        content = resp.get('text', '').lower()
        scripts = soup.find_all('script', src=True)
        
        for platform, data in self.platforms.items():
            platform_matches = 0
            for sig in data['signatures']:
                if re.search(sig, content + ''.join(s.get('src', '') for s in scripts), re.I):
                    platform_matches += 1
            
            # Headers
            for h_name, h_val in headers.items():
                if any(sig in h_name or sig in str(h_val) for sig in data['signatures']):
                    platform_matches += 1
            
            matches[platform] = platform_matches
            total_signals += platform_matches
        
        best_platform = None
        positive = {p: c for p, c in matches.items() if c > 0}
        if positive:
            best_platform = max(positive, key=lambda p: positive[p])
            confidence = min((positive[best_platform] / len(self.platforms[best_platform]['signatures'])) * 100, 100)
            
            findings = [{
                'platform': best_platform,
                'matches': matches[best_platform],
                'confidence': f'{confidence:.1f}%',
                'risk': self.platforms[best_platform]['risk']
            }]
            
            results['platform_fingerprint'] = {
                'platform': best_platform,
                'confidence': confidence
            }
            
            risk = self.platforms[best_platform]['risk']
        else:
            findings = [{'type': 'no_platform_detected', 'confidence': '0%'}]
            risk = 'info'
        
        remediation = f'Secure {best_platform if best_platform else "detected platform"} configuration - review prompt guards'
        
        return self.format_result(
            'Fingerprinting', risk, findings, remediation
        )

