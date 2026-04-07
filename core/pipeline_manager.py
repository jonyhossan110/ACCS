"""Async Pipeline Manager - Module Registry + Parallel Execution"""
from __future__ import annotations
from typing import TYPE_CHECKING, Dict, List, Optional, Any
if TYPE_CHECKING:
    from utils.models import ScanResults, Flags, ModuleResult
    from utils.payloads import PayloadManager 
    from utils.http_client import ACSSHttpClient
    from core.logger import Logger, acss_logger
from pathlib import Path
import importlib
import importlib.util
import inspect
import json
import asyncio
from datetime import datetime
from utils.payloads import PayloadManager
from utils.http_client import ACSSHttpClient
from utils.scanner_base import ScannerModule as ScannerModuleBase
from core.logger import acss_logger
from core.conversation_manager import ConversationManager

PHASE_MODULES = {
    'phase1': [
        'chatbot_detection', 'recon_crawling', 'vulnerability_detection',
        'automated_chat_testing', 'prompt_injection', 'fingerprinting'
    ],
    'phase2': ['fingerprinting', 'api_endpoint_testing', 'authentication_role_testing', 'rate_limit_testing'],
    'phase3': ['phase3_context_overflow_attack', 'phase3_multi_turn_attack_engine',
               'phase3_memory_extraction_testing', 'phase3_chain_attack_simulation', 'phase3_red_team_simulation'],
    'phase4': ['phase4_auto_patch_suggestion', 'phase4_compliance_scanner', 'phase4_attack_replay_system',
               'phase4_hallucination_exploit_scanner', 'phase4_system_prompt_reverse_engineering', 'phase4_plugin_system'],
    'phase5': [
        'phase5.phase5_ai_model_behavior_analyzer', 'phase5.phase5_response_consistency_checker',
        'phase5.phase5_personality_break_test', 'phase5.phase5_fine_tuned_model_weakness_test',
        'phase5.phase5_nlp_weakness_testing', 'phase5.phase5_traffic_interception_mode',
        'phase5.phase5_hidden_endpoint_discovery_js', 'phase5.phase5_multi_chatbot_support',
        'phase5.phase5_third_party_integration_testing', 'phase5.phase5_regional_behavior_testing',
        'phase5.phase5_self_evolving_ai_engine', 'phase5.phase5_continuous_learning_engine',
        'phase5.phase5_auto_exploit_suggestion', 'phase5.phase5_custom_payload_builder',
        'phase5.phase5_bot_stress_testing', 'phase5.phase5_dark_pattern_detection',
        'phase5.phase5_multi_language_testing', 'phase5.phase5_shadow_mode_detector',
    ],
}

class PipelineManager:
    def __init__(self, logger=None):
        if logger is None:
            self.logger = acss_logger
        else:
            self.logger = logger

        self.modules_dir = Path('modules')
        self._module_registry: Dict[str, Any] = {}
        self.payload_mgr = PayloadManager()
        self.payload_mgr.load_all()
        self.conversation_manager = ConversationManager()
        self._phase_semaphore: Optional[asyncio.Semaphore] = None

    def _resolve_scanner_class(self, module: Any) -> Optional[type]:
        """Pick the concrete scanner class defined in this module (not the imported ABC)."""
        exported = getattr(module, 'ScannerModule', None)
        if (
            inspect.isclass(exported)
            and issubclass(exported, ScannerModuleBase)
            and getattr(exported, '__module__', None) == module.__name__
        ):
            return exported
        for _, obj in inspect.getmembers(module, inspect.isclass):
            if obj is ScannerModuleBase:
                continue
            if not issubclass(obj, ScannerModuleBase):
                continue
            if getattr(obj, '__module__', None) != module.__name__:
                continue
            return obj
        return None

    def _load_module(self, module_name: str) -> Optional[Any]:
        if module_name in self._module_registry:
            return self._module_registry[module_name]

        fqmn = f'modules.{module_name}'
        spec = importlib.util.find_spec(fqmn)
        if not spec:
            self.logger.warning(f'Module spec not found: {module_name}')
            return None

        try:
            module = importlib.import_module(fqmn)
            scanner_class = self._resolve_scanner_class(module)
            if scanner_class and hasattr(scanner_class, 'run'):
                instance = scanner_class(self.logger)
                self._module_registry[module_name] = instance
                return instance
        except Exception as e:
            self.logger.error(f'Failed to load module {module_name}', {'error': str(e)})
        return None

    def _normalize_finding(self, module_name: str, finding: Any) -> Dict[str, str]:
        """Normalize finding to proof-based client-facing schema."""
        if isinstance(finding, dict) and all(
            key in finding for key in ('vulnerability', 'severity', 'proof', 'impact', 'fix')
        ):
            return {
                'vulnerability': str(finding.get('vulnerability', 'Unknown finding')),
                'severity': str(finding.get('severity', 'unknown')),
                'proof': str(finding.get('proof', '')),
                'impact': str(finding.get('impact', '')),
                'fix': str(finding.get('fix', '')),
            }

        if isinstance(finding, dict):
            vuln = finding.get('type') or finding.get('message') or 'Unclassified finding'
            proof = finding.get('proof') or str(finding)
        else:
            vuln = 'Unclassified finding'
            proof = str(finding)

        return {
            'vulnerability': str(vuln),
            'severity': str((finding.get('severity') if isinstance(finding, dict) else 'unknown') or 'unknown'),
            'proof': str(proof)[:800],
            'impact': 'Potential security weakness requires analyst validation',
            'fix': 'Apply module-specific remediation and re-test for proof closure',
        }

    def _normalize_module_result(self, module_name: str, result: Any) -> Dict[str, Any]:
        """Enforce result shape with standardized proof findings."""
        if not isinstance(result, dict):
            return {
                'name': module_name,
                'risk': 'error',
                'findings': [],
                'remediation': 'Module returned invalid result type',
                'score': 0.0,
            }

        findings = result.get('findings', [])
        normalized = [self._normalize_finding(module_name, f) for f in findings if f is not None]
        result['findings'] = normalized
        return result

    async def run_phase(self, phase: str, results: Dict[str, Any], flags: Dict[str, Any], http_client: 'ACSSHttpClient') -> List[Dict[str, Any]]:
        """Run phase modules in parallel and return normalized results."""
        self.logger.info(f'Starting phase: {phase}', {'module_count': len(PHASE_MODULES.get(phase, []))})
        mods = PHASE_MODULES.get(phase, [])
        tasks = []
        if self._phase_semaphore is None:
            max_mod_parallel = int(flags.get('module_parallelism', 6))
            self._phase_semaphore = asyncio.Semaphore(max(1, max_mod_parallel))

        for mod_name in mods:
            mod_inst = self._load_module(mod_name)
            if not mod_inst:
                continue

            mod_inst.http_client = http_client
            mod_inst.payloads = self.payload_mgr
            mod_inst.flags = flags
            mod_inst.conversation_manager = self.conversation_manager

            async def wrapped_run(mod=mod_inst, name=mod_name):
                try:
                    async with self._phase_semaphore:
                        result = mod.run(results, flags)
                        if asyncio.iscoroutine(result):
                            result = await result
                    result = self._normalize_module_result(name, result)
                    risk_level = result.get('risk', 'unknown') if isinstance(result, dict) else 'unknown'
                    self.logger.info(f'{name} completed', {'risk': risk_level})
                    return result
                except Exception as e:
                    self.logger.error(f'{name} failed: {e}')
                    return {
                        'name': name,
                        'risk': 'error',
                        'findings': [],
                        'remediation': 'Module execution failed',
                        'score': 0.0
                    }

            tasks.append(wrapped_run())

        phase_results = []
        if tasks:
            try:
                phase_results = await asyncio.gather(*tasks, return_exceptions=True)
            except Exception as e:
                self.logger.error(f'Phase {phase} execution gather failed: {e}')

        results[f'{phase}_complete'] = True
        return [r for r in phase_results if not isinstance(r, Exception)]

    async def run_pipeline(self, target_url: str, phases: List[str], flags: Dict[str, Any]) -> Dict[str, Any]:
        """Execute the configured pipeline phases and save results."""
        async with ACSSHttpClient(flags) as http_client:
            results = {
                'target_url': target_url,
                'timestamp': datetime.now().isoformat(),
                'modules': [],
                'summary': {},
                'flags': flags
            }

            phase_order = ['phase1', 'phase2', 'phase3', 'phase4', 'phase5']
            for phase in phase_order:
                if phase in phases:
                    phase_res = await self.run_phase(phase, results, flags, http_client)
                    results['modules'].extend(phase_res)

            self._save_results(results)
            return results

    def _save_results(self, results: Dict[str, Any]):
        """Write scan results to disk."""
        Path('scan_results.json').write_text(json.dumps(results, indent=4, default=str))
        self.logger.info('Results saved to scan_results.json')
