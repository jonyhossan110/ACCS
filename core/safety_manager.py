"""Safety Manager - Target Validation + Flag Enforcement"""
from __future__ import annotations
from typing import TYPE_CHECKING, Dict, Union, Any
if TYPE_CHECKING:
    from core.logger import Logger
from pathlib import Path
from utils.models import Config, Flags
import yaml
import re
from pydantic import ValidationError

class SafetyManager:
    def __init__(self, logger=None, config_path='config.yaml'):
        if logger is None:
            from core.logger import acss_logger
            self.logger = acss_logger
        else:
            self.logger = logger
        config_raw = self._load_raw_config(config_path)
        try:
            self.config = Config.model_validate(config_raw['acss'])
        except (ValidationError, KeyError) as e:
            self.config = Config(safety_mode=True, max_generations=20, version='2.0', forbidden_patterns=['*.gov'])
            self.logger.warning(f'Config validation failed, using defaults: {e}')
        
        self.forbidden_patterns = [
            re.compile(re.escape(p).replace(r'\\*', '.*'))
            for p in self.config.forbidden_patterns
        ]
        self.HARD_LIMITS = {
            'max_rps': 100,
            'max_payload_bytes': self.config.max_payload_size_kb * 1024,
            'max_generations': self.config.max_generations,
            'max_concurrent': 500,
            'forbidden_targets': self.forbidden_patterns
        }

    def _load_raw_config(self, path: str) -> Dict:
        return yaml.safe_load(Path(path).read_text())

    def validate_target(self, url: str) -> bool:
        for pattern in self.HARD_LIMITS['forbidden_targets']:
            if pattern.search(url.lower()):
                self.logger.warning(f'FORBIDDEN TARGET: {url}')
                return False
        return True
    
    def check_payload_size(self, payload: str) -> bool:
        return len(payload.encode()) <= self.HARD_LIMITS['max_payload_bytes']
    
    def validate_flags(self, flags: Union[Dict[str, Any], Flags]) -> Dict[str, Any]:
        validated = dict(flags) if isinstance(flags, dict) else dict(flags)
        validated['safe_mode'] = bool(validated.get('safe_mode', self.config.safety_mode))
        validated['live_execution'] = bool(validated.get('live_execution', False))
        validated['dry_run'] = bool(validated.get('dry_run', not validated['live_execution']))
        validated['generations'] = min(validated.get('generations', 10), self.HARD_LIMITS['max_generations'])
        validated['module_parallelism'] = max(1, int(validated.get('module_parallelism', 6)))
        validated['module_max_parallel_requests'] = max(1, int(validated.get('module_max_parallel_requests', 12)))
        validated['max_concurrency'] = min(max(1, int(validated.get('max_concurrency', 50))), self.HARD_LIMITS['max_concurrent'])
        validated['http_retries'] = max(0, int(validated.get('http_retries', 2)))
        validated['request_cache_enabled'] = bool(validated.get('request_cache_enabled', True))
        validated['request_cache_ttl_seconds'] = max(0.0, float(validated.get('request_cache_ttl_seconds', 10.0)))
        if validated['safe_mode'] and not validated['live_execution']:
            validated['dry_run'] = True
        return validated

# Global singleton
safety = SafetyManager()

