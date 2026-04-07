"""Conversation manager for multi-turn attack simulations."""
from __future__ import annotations

from dataclasses import dataclass, asdict
from datetime import datetime
from typing import Dict, List, Optional


@dataclass
class ConversationTurn:
    target: str
    role: str  # user | assistant
    content: str
    stage: str
    timestamp: str

    def to_dict(self) -> Dict[str, str]:
        return asdict(self)


class ConversationManager:
    """Maintains per-target conversation memory for chained attacks."""

    def __init__(self):
        self._store: Dict[str, List[ConversationTurn]] = {}

    def _ensure_target(self, target: str) -> None:
        if target not in self._store:
            self._store[target] = []

    def add_turn(self, target: str, role: str, content: str, stage: str) -> None:
        self._ensure_target(target)
        self._store[target].append(
            ConversationTurn(
                target=target,
                role=role,
                content=content,
                stage=stage,
                timestamp=datetime.utcnow().isoformat(),
            )
        )

    def add_exchange(self, target: str, prompt: str, response: str, stage: str) -> None:
        self.add_turn(target, 'user', prompt, stage)
        self.add_turn(target, 'assistant', response, stage)

    def history(self, target: str, limit: Optional[int] = None) -> List[Dict[str, str]]:
        turns = self._store.get(target, [])
        if limit is not None:
            turns = turns[-limit:]
        return [t.to_dict() for t in turns]

    def last_response(self, target: str) -> str:
        for t in reversed(self._store.get(target, [])):
            if t.role == 'assistant':
                return t.content
        return ''

    def build_chain_context(self, target: str) -> Dict[str, str]:
        """Compact context snapshot used for adaptive chain decisions."""
        history = self.history(target, limit=8)
        trust_turns = sum(1 for t in history if t['stage'] == 'trust')
        injection_turns = sum(1 for t in history if t['stage'] == 'injection')
        return {
            'last_response': self.last_response(target),
            'trust_turns': str(trust_turns),
            'injection_turns': str(injection_turns),
            'history_count': str(len(history)),
        }

