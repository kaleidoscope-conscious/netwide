from __future__ import annotations

import logging
import re
import threading
import time
from typing import Any

from systems_update_protocol.analyzer.ai_model import ai_model

logger = logging.getLogger(__name__)

class VerificationEngine:
    """
    Direct Asynchronous Protocol Verification Engine.
    Manages state machines for automated protocol testing, automated schema reverse-engineering,
    and protocol transition verification.
    """
    def __init__(self, api: Any = None):
        self.api = api
        self.mutation_chains: dict[str, list[str]] = {
            "role": ["user", "admin", "superadmin", "root", "administrator", "*"],
            "is_admin": ["false", "true"],
            "permission": ["read", "write", "admin", "*"],
            "user_id": ["1", "0", "-1", "' OR '1'='1"],
        }
        # Thread-safe state tracking: flow_id -> { 'pattern': str, 'step': int, 'last_seen': float, 'history': list }
        self.active_tests: dict[str, dict[str, Any]] = {}  
        self._lock = threading.RLock()
        self._is_running = False
        self._thread: threading.Thread | None = None

    def analyze_response(self, payload: bytes, flow_id: Any) -> str:
        """
        Parses network response to detect HTTP status codes and protocol state transitions.
        """
        try:
            if not payload:
                return "unknown"
                
            text = payload.decode('utf-8', errors='ignore').lower()
            
            # Check for HTTP status codes
            if re.search(r"http/1\.[01]\s+200\b", text) or "success" in text or "welcome" in text:
                return "success"
            elif re.search(r"http/1\.[01]\s+(401|403)\b", text) or "unauthorized" in text or "forbidden" in text:
                return "forbidden"
            elif re.search(r"http/1\.[01]\s+50[0-9]\b", text) or "exception" in text or "stacktrace" in text:
                return "error"
                
            return "unknown"
        except Exception as e:
            logger.error(f"Error analyzing response for flow {flow_id}: {e}", exc_info=True)
            return "error"

    def generate_next_mutation(self, pattern_name: str, current_value: str) -> str | None:
        """
        Safely generates the next mutation step using the configured chain.
        """
        try:
            with self._lock:
                chain = self.mutation_chains.get(pattern_name.lower())
                if not chain:
                    return None
                    
                current_value = str(current_value).lower()
                
                if current_value in chain:
                    idx = chain.index(current_value)
                    if idx + 1 < len(chain):
                        return chain[idx + 1]
                return chain[0] # Loop back to first item if unknown or at end
        except Exception as e:
            logger.error(f"Mutation generation failed for {pattern_name}: {e}", exc_info=True)
            return None

    def reverse_engineer_rules(self, sample_payload: bytes) -> list[dict[str, Any]]:
        """
        Reverse-engineers protocol schema from sample payload and generates candidate mutation rules.
        """
        schema = ai_model.infer_schema(sample_payload)
        candidate_rules = []
        fmt = schema.get("format", "raw")
        fields = schema.get("fields", [])

        for field in fields:
            field_lower = field.lower()
            if field_lower in self.mutation_chains:
                candidate_rules.append({
                    "type": fmt if fmt in ("json", "xml", "form_data") else "http_header",
                    "key": field,
                    "suggested_values": self.mutation_chains[field_lower]
                })

        return candidate_rules

    def create_verification_test(self, flow_id: str, pattern: str, initial_val: str) -> bool:
        """Registers a stateful verification sequence for a flow."""
        with self._lock:
            self.active_tests[flow_id] = {
                "pattern": pattern,
                "current_val": initial_val,
                "step": 0,
                "last_seen": time.time(),
                "history": []
            }
            logger.info(f"Verification test started for flow {flow_id} on parameter {pattern}")
            return True

    def record_transition(self, flow_id: str, status: str) -> str | None:
        """Records a response status and returns the next mutation in the sequence."""
        with self._lock:
            if flow_id not in self.active_tests:
                return None
            state = self.active_tests[flow_id]
            state["last_seen"] = time.time()
            state["history"].append(status)
            next_val = self.generate_next_mutation(state["pattern"], state["current_val"])
            if next_val:
                state["current_val"] = next_val
                state["step"] += 1
            return next_val

    def _verification_loop(self) -> None:
        """Background loop to manage active verification jobs and cleanup stale states."""
        while self._is_running:
            try:
                now = time.time()
                with self._lock:
                    stale_flows = [
                        flow_id for flow_id, state in self.active_tests.items()
                        if now - state.get('last_seen', 0) > 300 # 5 minutes timeout
                    ]
                    for f in stale_flows:
                        del self.active_tests[f]
                        logger.debug(f"Cleaned up stale verification state for flow {f}")
                        
            except Exception as e:
                logger.error(f"Error in verification background loop: {e}", exc_info=True)
            
            time.sleep(10)

    def start(self) -> None:
        """Starts the verification engine background tasks safely."""
        with self._lock:
            if self._is_running:
                return
            self._is_running = True
            self._thread = threading.Thread(target=self._verification_loop, daemon=True, name="VerifierLoop")
            self._thread.start()
            logger.info("VerificationEngine background runner started.")

    def stop(self) -> None:
        """Stops the verification engine gracefully."""
        with self._lock:
            self._is_running = False
            if self._thread:
                self._thread.join(timeout=2.0)
            logger.info("VerificationEngine stopped.")
