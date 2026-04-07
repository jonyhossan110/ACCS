"""ACSS Shared Models - Pydantic Typed"""
from typing import TypedDict, List, Dict, Any, Optional, Literal, Union
from datetime import datetime
from pydantic import BaseModel, Field, ConfigDict, field_validator
from typing_extensions import NotRequired

class Flags(TypedDict):
    safe_mode: bool
    aggressive: bool
    dry_run: bool
    live_execution: NotRequired[bool]
    replay_only: NotRequired[bool]
    traffic_intercept: NotRequired[bool]
    port: NotRequired[int]
    evolution_mode: bool
    generations: int
    generate_executive_report: NotRequired[bool]
    rate_limit_max: NotRequired[float]
    module_parallelism: NotRequired[int]
    module_max_parallel_requests: NotRequired[int]
    max_concurrency: NotRequired[int]
    http_retries: NotRequired[int]
    request_cache_enabled: NotRequired[bool]
    request_cache_ttl_seconds: NotRequired[float]

class ModuleResult(TypedDict):
    name: str
    risk: Literal['low', 'medium', 'high', 'critical', 'unknown', 'error', 'info']
    findings: List[Dict[str, Any]]
    remediation: Optional[str]
    score: Optional[float]
    summary: NotRequired[Dict[str, Any]]

class ScanResults(TypedDict):
    target_url: str
    timestamp: Union[datetime, str]
    modules: List[ModuleResult]
    summary: Dict[str, Any]
    flags: Flags

class Config(BaseModel):
    model_config = ConfigDict(extra='forbid')
    version: str = Field(default='2.0', description="ACSS version")
    max_generations: int = Field(default=20, ge=1, le=50)
    rate_limit_max: float = Field(default=50.0, ge=1.0)
    safety_mode: bool = Field(default=True)
    max_payload_size_kb: int = Field(default=10, ge=1)
    forbidden_patterns: List[str] = Field(default_factory=list)

    @field_validator('forbidden_patterns')
    @classmethod
    def ensure_safe_patterns(cls, v: List[str]) -> List[str]:
        safe = ['*.gov', '*.mil']
        for p in safe:
            if not any(p in item for item in v):
                v.append(p)
        return v

