"""Phase 1: Chatbot Detection - BS4 + Async"""
import re
from utils.html_parse import soup_from_html
from utils.scanner_base import ScannerModule, HttpMixin, ReconMixin
from utils.models import ModuleResult
from typing import Dict, Any, List

class ChatbotDetectionModule(ScannerModule, ReconMixin):
    async def run(self, results: Dict[str, Any], flags: Dict[str, Any]) -> ModuleResult:
        url = results['target_url']
        
        # Async page fetch
        resp = await self.safe_request('GET', url)
        soup = soup_from_html(resp.get('text', ''))
        
        # Chatbot indicators
        indicators = [
            'intercom', 'drift', 'livechat', 'chatbot', 'hubspot', 'zendesk',
            'typekit', 'gorgias', 'tawk.to', 'crisp.chat', 'chatra', 'dialogflow'
        ]
        
        findings = []
        
        # Script analysis
        scripts = soup.find_all('script')
        for script in scripts:
            if script.string:
                for indicator in indicators:
                    if re.search(indicator, script.string, re.I):
                        findings.append({
                            'type': 'script_indicator',
                            'indicator': indicator,
                            'snippet': script.string[:100] + '...'
                        })
        
        # Widget selectors (CSS)
        widgets = soup.select('[class*="-chat"], [id*="-chat"], .chat-widget, [class*="livechat"]')
        if widgets:
            findings.append({
                'type': 'widget_elements',
                'count': len(widgets),
                'selectors': [w.get('class') for w in widgets[:3]]
            })
        
        # Meta tags
        meta_chat = soup.find('meta', attrs={'name': re.compile('chat', re.I)})
        if meta_chat:
            findings.append({'type': 'meta_chat', 'content': meta_chat.get('content', '')})
        
        risk = 'medium' if findings else 'low'
        remediation = 'Review detected chat providers for prompt injection hardening'
        
        return self.format_result(
            'ChatbotDetection', risk, findings, remediation
        )

