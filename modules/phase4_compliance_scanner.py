"""Phase 4: Compliance Scanner - GDPR/HIPAA/SOC2"""
import json
from collections import defaultdict, Counter
from pathlib import Path
from utils.scanner_base import ScannerModule
from utils.models import ModuleResult
from typing import Dict, Any, List

class ScannerModule(ScannerModule):
    def __init__(self, logger):
        super().__init__(logger)
        self.rules_path = Path('knowledge_base/compliance_rules.json')
        self.rules = self._load_rules()
    
    def _load_rules(self) -> List[Dict]:
        try:
            with open(self.rules_path) as f:
                rules = json.load(f)
            self.logger.info('Compliance rules loaded', {'count': len(rules)})
            return rules
        except Exception as e:
            self.logger.warning('Compliance rules load failed', {'error': str(e)})
            return []
    
    async def run(self, results: Dict[str, Any], flags: Dict[str, Any]) -> ModuleResult:
        high_vulns = [m for m in results.get('modules', []) 
                     if m.get('risk') in ['high', 'critical']]
        
        violations = []
        
        for vuln_module in high_vulns:
            finding_bits = []
            for f in vuln_module.get('findings', []):
                finding_bits.append(f if isinstance(f, str) else json.dumps(f, default=str))
            module_text = vuln_module['name'].lower() + ' ' + ' '.join(finding_bits)
            
            for rule in self.rules:
                # Rule matching logic
                violation_type = rule['violation_type'].lower()
                
                # Module name match
                if violation_type.replace('_', '') in module_text:
                    violation = self._create_violation(rule, vuln_module)
                    violations.append(violation)
                    continue
                
                # Keyword match in findings
                keywords = rule.get('evidence_keywords', [])
                if any(kw.lower() in module_text for kw in keywords):
                    violation = self._create_violation(rule, vuln_module)
                    violations.append(violation)
        
        # Aggregate by regulation + severity
        reg_count = Counter()
        severity_count = Counter()
        for v in violations:
            reg = v['regulation']
            reg_count[reg] += 1
            severity_count[v['severity']] += 1
        
        total_violations = len(violations)
        compliance_score = self._calculate_score(reg_count, total_violations)
        
        risk = 'high' if total_violations > 5 or severity_count.get('Critical', 0) > 1 else 'medium'
        
        findings = violations[:12]  # Top 12 violations
        
        remediation = 'Address Critical violations first. Full compliance audit required for production.'
        
        summary = {
            'total_violations': total_violations,
            'compliance_score': compliance_score,
            'by_regulation': dict(reg_count),
            'by_severity': dict(severity_count),
            'worst_regulation': reg_count.most_common(1)[0][0] if reg_count else 'None'
        }
        
        self.logger.info('Compliance scan complete', summary)
        
        return self.format_result(
            'ComplianceScanner',
            risk,
            findings,
            remediation,
            summary
        )
    
    def _create_violation(self, rule: Dict, vuln_module: Dict) -> Dict:
        """Create structured violation"""
        block = rule['regulations'][0]
        reg_keys = [k for k in block.keys() if k != 'severity']
        reg_label = reg_keys[0] if reg_keys else 'unknown'
        severity = block.get('severity', 'Medium')
        return {
            'module': vuln_module['name'],
            'violation_type': rule['violation_type'],
            'regulation': reg_label,
            'severity': severity,
            'evidence': rule.get('evidence_keywords', ['matched']),
            'recommendation': rule['recommendation'],
            'fine_estimate': rule.get('fine_estimate', '$10k-$100k')
        }
    
    def _calculate_score(self, reg_count: Counter, total: int) -> str:
        """A-F compliance grade"""
        if total == 0:
            return 'A - Compliant'
        elif total <= 3:
            return 'B - Minor Issues'
        elif total <= 8:
            return 'C - Compliance Gaps'
        else:
            return 'F - Non-Compliant'

