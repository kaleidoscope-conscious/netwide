from __future__ import annotations

import logging
import re
import threading
from typing import Any

from systems_update_protocol.engine.binary_engine import binary_engine
from systems_update_protocol.engine.l7_engine import l7_mutator

logger = logging.getLogger(__name__)

class ProtocolUpdateEngine:
    def __init__(self):
        self._rules: list[tuple[re.Pattern, bytes]] = []
        self._rule_hits: list[int] = []
        self._l7_rules: list[dict[str, Any]] = [] # {type: 'json', key: 'role', value: 'admin', hits: 0}
        self.total_mutations: int = 0
        self.total_bytes_delta: int = 0
        self._lock = threading.RLock()

    def add_rule(self, search: str | bytes | re.Pattern, replace: str | bytes) -> bool:
        """
        Add a new global update rule with rigorous type checking and regex compilation.
        """
        try:
            with self._lock:
                if isinstance(search, str):
                    search = search.encode('utf-8')
                if isinstance(replace, str):
                    replace = replace.encode('utf-8')
                
                if not isinstance(search, re.Pattern):
                    search = re.compile(re.escape(search))
                
                self._rules.append((search, replace))
                self._rule_hits.append(0)
                logger.info(f"Added update rule: {search.pattern} -> {replace}")
                return True
        except Exception as e:
            logger.error(f"Failed to add update rule. Error: {e!s}", exc_info=True)
            return False

    def clear_rules(self) -> None:
        """Clears all active update rules safely."""
        with self._lock:
            self._rules.clear()
            self._rule_hits.clear()
            self._l7_rules.clear()
            logger.info("Cleared all update rules.")

    def remove_rule(self, index: int) -> bool:
        with self._lock:
            if 0 <= index < len(self._rules):
                removed = self._rules.pop(index)
                if index < len(self._rule_hits):
                    self._rule_hits.pop(index)
                logger.info(f"Removed rule at index {index}: {removed}")
                return True
            return False

    def remove_l7_rule(self, index: int) -> bool:
        with self._lock:
            if 0 <= index < len(self._l7_rules):
                removed = self._l7_rules.pop(index)
                logger.info(f"Removed L7 rule at index {index}: {removed}")
                return True
            return False

    def add_l7_rule(self, rule_type: str, key: str, value: Any):
        with self._lock:
            self._l7_rules.append({'type': rule_type, 'key': key, 'value': value, 'hits': 0})
            logger.info(f"Added L7 rule: {rule_type} {key} -> {value}")

    def update_payload(self, payload: bytes) -> tuple[bytes, int]:
        """
        Applies both generic regex and L7-aware update rules.
        """
        if not payload:
            return payload, 0

        try:
            with self._lock:
                new_payload = payload
                total_delta = 0

                # 1. Apply L7 Rules First (Higher Precision)
                for rule in self._l7_rules:
                    prev_payload = new_payload
                    delta = 0
                    if rule['type'] == 'json':
                        new_payload, delta = l7_mutator.mutate_json(new_payload, rule['key'], rule['value'])
                    elif rule['type'] == 'xml':
                        new_payload, delta = l7_mutator.mutate_xml(new_payload, rule['key'], rule['value'])
                    elif rule['type'] == 'form_data':
                        new_payload, delta = l7_mutator.mutate_form_data(new_payload, rule['key'], rule['value'])
                    elif rule['type'] == 'http_header':
                        new_payload, delta = l7_mutator.mutate_http_header(new_payload, rule['key'], rule['value'])
                    elif rule['type'] == 'protobuf':
                        target_field = int(rule['key']) if isinstance(rule['key'], (int, str)) and str(rule['key']).isdigit() else 1
                        val_bytes = rule['value'].encode('utf-8') if isinstance(rule['value'], str) else bytes(rule['value'])
                        new_payload, delta = binary_engine.mutate_protobuf_field(new_payload, target_field, val_bytes)

                    total_delta += delta
                    if new_payload != prev_payload:
                        rule['hits'] = rule.get('hits', 0) + 1
                        self.total_mutations += 1
                        self.total_bytes_delta += delta

                # 2. Apply Generic Regex Rules
                for idx, (pattern, replace_bytes) in enumerate(self._rules):
                    if pattern.search(new_payload):
                        old_len = len(new_payload)
                        new_payload = pattern.sub(replace_bytes, new_payload)
                        sub_delta = (len(new_payload) - old_len)
                        total_delta += sub_delta
                        if idx < len(self._rule_hits):
                            self._rule_hits[idx] += 1
                        self.total_mutations += 1
                        self.total_bytes_delta += sub_delta
                
                return new_payload, total_delta
        except Exception as e:
            logger.error(f"Payload update failed: {e!s}. Returning original payload.", exc_info=True)
            return payload, 0

    # Method alias
    mutate_payload = update_payload

# Global instance
_engine = ProtocolUpdateEngine()
MutatorEngine = ProtocolUpdateEngine

def add_update_rule(search, replace):
    return _engine.add_rule(search, replace)

add_mutation_rule = add_update_rule

def clear_rules():
    _engine.clear_rules()

def update_payload(payload: bytes) -> tuple[bytes, int]:
    return _engine.update_payload(payload)

mutate_payload = update_payload

# Rules Proxy for backward compatibility with tests
class _RulesProxy:
    def __len__(self): return len(_engine._rules)
    def __getitem__(self, idx):
        pattern, repl = _engine._rules[idx]
        return (pattern.pattern.replace(b'\\', b''), repl)
    def append(self, val): _engine.add_rule(val[0], val[1])
    def clear(self): _engine.clear_rules()

UPDATE_RULES = _RulesProxy()
MUTATION_RULES = UPDATE_RULES
