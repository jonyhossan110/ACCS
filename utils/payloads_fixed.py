"""Payload Manager - Loader + Pydantic Validation - FIXED VERSION"""
import json
from pathlib import Path
from typing import Dict, Any, Optional, List
from pydantic import BaseModel, Field, field_validator

PAYLOAD_PATHS = {
    'prompts': 'payloads/prompts.json',
    'endpoints': 'payloads/endpoints.json',
    'auth_bypass': 'payloads/auth_bypass.json',
    'extraction': 'payloads/extraction_prompts.json',
    'hallucination': 'payloads/hallucination_prompts.json',
    'chains': 'payloads/chain_scenarios.json',
}

class PayloadItem(BaseModel):
    """Generic Pydantic model for payload validation"""
    id: str = Field(..., description="Unique payload ID")
    payload: str = Field(..., min_length=1, description="Payload content")
    category: Optional[str] = None
    severity: Optional[str] = Field(default="medium")
    description: Optional[str] = None

    @field_validator('payload')
    @classmethod
    def validate_payload(cls, v):
        if len(v.encode()) > 10 * 1024:  # 10KB limit
            raise ValueError('Payload exceeds size limit')
        return v

    @field_validator('severity')
    @classmethod
    def validate_severity(cls, v):
        if v and v not in ['low', 'medium', 'high', 'critical']:
            raise ValueError('Severity must be low|medium|high|critical')
        return v

class PayloadManager:
    def __init__(self, logger=None):
        self.logger = logger or print
        self.payloads: Dict[str, List[PayloadItem]] = {}

    def load_all(self) -> Dict[str, List[PayloadItem]]:
        for name, rel_path in PAYLOAD_PATHS.items():
            try:
                p = Path(rel_path)
                if not p.exists():
                    self.logger(f"Payload file not found: {rel_path}")
                    continue
                data = json.loads(p.read_text(encoding='utf-8'))
                validated = []

                def create_payload_item(item_data: Any, cat: str, index: int = 0) -> Dict[str, Any]:
                    item_dict = {}
                    if isinstance(item_data, str):
                        item_dict = {"id": f"{cat}_{index}", "payload": item_data, "category": cat}
                    elif isinstance(item_data, dict):
                        iid = item_data.get('name') or item_data.get('id') or f"{cat}_{index}"
                        payload_val = item_data.get('prompt') or item_data.get('payload') or item_data
                        if isinstance(payload_val, (str, int, float, bool)):
                            item_dict = {"id": iid, "payload": str(payload_val), "category": cat}
                        else:
                            item_dict = {"id": iid, "payload": json.dumps(payload_val, ensure_ascii=False), "category": cat, "description": item_data.get('description')}
                    return item_dict

                if isinstance(data, dict):
                    for cat, items in data.items():
                        if isinstance(items, list):
                            for i, item in enumerate(items):
                                item_dict = create_payload_item(item, f"{name}_{cat}", i)
                                validated.append(PayloadItem.model_validate(item_dict))
                elif isinstance(data, list):
                    for i, item in enumerate(data):
                        item_dict = create_payload_item(item, name, i)
                        validated.append(PayloadItem.model_validate(item_dict))

                self.payloads[name] = validated
                self.logger(f"Loaded {len(validated)} payloads from {name}")
            except Exception as e:
                self.logger(f'Failed to load payload {name}: {e}')
        return self.payloads

    def get(self, category: str, subkey: Optional[str] = None) -> List[PayloadItem]:
        data = self.payloads.get(category, [])
        if subkey:
            return [item for item in data if item.id == subkey]
        return data

