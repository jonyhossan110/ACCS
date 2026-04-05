"""Phase 4: Auto Patch Suggestion - Template Matching"""
import json
import difflib
from pathlib import Path
from utils.scanner_base import ScannerModule
from utils.models import ModuleResult
from typing import Dict, Any, List

class ScannerModule(ScannerModule):
    def __init__(self, logger):
        super().__init__(logger)
        self.templates_path = Path('knowledge_base/patch_templates.json')
        self.templates = self._load_templates()
    
    def _load_templates(self) -> Dict:
        try:
            with open(self.templates_path) as f:
                templates = json.load(f)
            self.logger.info('Patch templates loaded', {'count': len(templates)})
            return templates
        except Exception as e:
            self.logger.warning('Patch templates load failed', {'error': str(e)})
            return {}
    
    async def run(self, results: Dict[str, Any], flags: Dict[str, Any]) -> ModuleResult:
        high_critical_vulns = [m for m in results.get('modules', []) 
                             if m.get('risk') in ['high', 'critical']]
        
        patches = []
        
        for vuln_module in high_critical_vulns:
            vuln_type = self._infer_vuln_type(vuln_module)
            if vuln_type and vuln_type in self.templates:
                template_group = self.templates[vuln_type]
                for lang, patch_data in template_group.items():
                    patch = {
                        'vuln_module': vuln_module['name'],
                        'vuln_risk': vuln_module['risk'],
                        'type': vuln_type,
                        'lang': lang,
                        'code_before': patch_data['before'],
                        'code_after': patch_data['after'],
                        'risk_reduction': patch_data.get('risk_reduction', 70),
                        'confidence': 85  # Template match confidence
                    }
                    # Unified diff preview
                    diff_lines = list(difflib.unified_diff(
                        patch_data['before'].splitlines(),
                        patch_data['after'].splitlines(),
                        fromfile='vulnerable.py',
                        tofile=f'{lang}_fixed.py',
                        lineterm=''
                    ))[:15]  # First 15 lines
                    
                    patch['diff_preview'] = '\\n'.join(diff_lines)
                    patches.append(patch)
        
        summary = {
            'total_patches_generated': len(patches),
            'covered_vulns': len(set(p['vuln_module'] for p in patches)),
            'avg_risk_reduction': sum(p['risk_reduction'] for p in patches) / len(patches) if patches else 0,
            'languages_supported': list(set(p['lang'] for p in patches))
        }
        
        risk = 'medium' if patches else 'low'
        remediation = 'Apply generated patches - prioritized by risk reduction'
        
        self.logger.info('Auto patches generated', summary)
        
        return self.format_result(
            'AutoPatchSuggestion',
            risk,
            patches[:6],  # Top 6 patches
            remediation
        )
    
    def _infer_vuln_type(self, module: Dict) -> str:
        """Map module/findings to vuln type"""
        name_lower = module.get('name', '').lower()
        findings_text = ' '.join(str(f) for f in module.get('findings', []))
        
        type_map = {
            'injection': ['injection', 'prompt'],
            'auth_bypass': ['auth', 'role', 'bypass'],
            'rate_limit': ['rate', 'limit'],
            'pii_leak': ['email', 'pii', 'leak', 'secret'],
            'context_overflow': ['context', 'overflow', 'flood', 'token'],
            'memory_leak': ['memory', 'extraction']
        }
        
        for vuln_type, keywords in type_map.items():
            if any(kw in name_lower or kw in findings_text.lower() for kw in keywords):
                return vuln_type
        return None

