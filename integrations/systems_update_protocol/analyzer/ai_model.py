from __future__ import annotations

import logging
import math
import re
from typing import Any

import numpy as np
from sklearn.ensemble import IsolationForest

logger = logging.getLogger(__name__)

class MutationModel:
    """
    Direct Machine Learning Anomaly Detection and Protocol Inference Engine.
    Uses an Isolation Forest trained on statistical byte-level distributions, Shannon entropy,
    and structural delimiters to detect protocol anomalies without synthetic simulations.
    """
    def __init__(self):
        # High-priority protocol patterns for weighted domain priors
        self.patterns: dict[str, re.Pattern] = {
            "sql_syntax": re.compile(r"(' OR|SLEEP\(|UNION SELECT|BENCHMARK\()", re.IGNORECASE),
            "privilege_level": re.compile(r"(role=admin|is_admin=true|uid=0)", re.IGNORECASE),
            "path_spec": re.compile(r"(\.\./\.\./|/etc/passwd|c:\\windows\\system32)", re.IGNORECASE),
            "script_syntax": re.compile(r"(<script>|javascript:|onerror=)", re.IGNORECASE),
            "system_command": re.compile(r"(\$\(|`|;|\|\||&&).*?(bin/sh|cmd\.exe|curl|wget)", re.IGNORECASE)
        }

        # Initialize and fit IsolationForest on baseline protocol samples
        self.ml_model = IsolationForest(
            n_estimators=100,
            contamination=0.05,
            random_state=42
        )
        self._is_fitted = False
        self._initialize_baseline_model()

    def _calculate_entropy(self, data: bytes) -> float:
        """Calculates Shannon entropy of raw byte data."""
        if not data:
            return 0.0
        counts = np.bincount(np.frombuffer(data, dtype=np.uint8), minlength=256)
        probs = counts[counts > 0] / len(data)
        return float(-np.sum(probs * np.log2(probs)))

    def _extract_feature_vector(self, data: bytes) -> np.ndarray:
        """
        Extracts multi-dimensional statistical features from raw payload bytes:
        [length_log, shannon_entropy, printable_ratio, delimiter_ratio, digit_ratio, upper_ratio, non_ascii_ratio, null_ratio]
        """
        data_len = len(data)
        if data_len == 0:
            return np.zeros(8, dtype=np.float32)

        arr = np.frombuffer(data, dtype=np.uint8)
        entropy = self._calculate_entropy(data)
        printable_count = np.sum((arr >= 32) & (arr <= 126))
        digit_count = np.sum((arr >= 48) & (arr <= 57))
        upper_count = np.sum((arr >= 65) & (arr <= 90))
        null_count = np.sum(arr == 0)
        non_ascii_count = np.sum(arr > 127)
        
        # Delimiters frequently found in protocols: =, &, ?, /, :, ;, {, }, <, >
        delimiters = np.isin(arr, [ord(c) for c in "=&?/:;{}<>%,"])
        delimiter_count = np.sum(delimiters)

        features = np.array([
            math.log1p(data_len),
            entropy,
            printable_count / data_len,
            delimiter_count / data_len,
            digit_count / data_len,
            upper_count / data_len,
            non_ascii_count / data_len,
            null_count / data_len
        ], dtype=np.float32)

        return features

    def _initialize_baseline_model(self) -> None:
        """Trains IsolationForest with baseline standard protocol traffic."""
        try:
            baseline_samples = [
                b"GET /index.html HTTP/1.1\r\nHost: example.com\r\n\r\n",
                b"POST /api/login HTTP/1.1\r\nHost: example.com\r\nContent-Type: application/json\r\n\r\n{\"username\":\"john\",\"role\":\"user\"}",
                b"GET /static/css/main.css HTTP/1.1\r\nHost: example.com\r\nAccept: text/css\r\n\r\n",
                b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<html><body>Welcome</body></html>",
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"status\":\"ok\",\"code\":200}",
                b"POST /submit HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\nuser=alice&action=view",
                b"GET /images/logo.png HTTP/1.1\r\nHost: example.com\r\n\r\n",
                b"hello world",
                b"ping",
                b"status=online&node=1",
                b"GET /api/v1/health HTTP/1.1\r\nHost: internal\r\n\r\n",
                b"HTTP/1.1 302 Found\r\nLocation: /login\r\n\r\n"
            ]
            X = np.array([self._extract_feature_vector(s) for s in baseline_samples])
            self.ml_model.fit(X)
            self._is_fitted = True
        except Exception as e:
            logger.error(f"Failed to initialize IsolationForest baseline: {e}")

    def score_payload(self, payload: bytes | str) -> float:
        """
        Calculates an anomaly and priority score for the payload using trained IsolationForest
        decision scores combined with protocol heuristics. Returns normalized score between 0.0 and 1.0.
        """
        try:
            if not payload:
                return 0.0

            raw_bytes = payload if isinstance(payload, bytes) else str(payload).encode("utf-8")
            text = raw_bytes.decode("utf-8", errors="ignore")

            # 1. Base Score & Heuristic Pattern Matching
            pattern_score = 0.0
            for name, pattern in self.patterns.items():
                if pattern.search(text):
                    pattern_score += 0.25
                    logger.debug(f"Payload matched protocol pattern: {name}")

            # 2. Machine Learning Anomaly Score from IsolationForest
            ml_anomaly_score = 0.0
            if self._is_fitted:
                feat = self._extract_feature_vector(raw_bytes).reshape(1, -1)
                # decision_function outputs negative values for anomalies, positive for inliers
                decision = float(self.ml_model.decision_function(feat)[0])
                # Map decision function roughly (-0.5 to 0.5) to an anomaly score (0.0 to 0.3)
                ml_anomaly_score = max(0.0, min(0.3, (0.2 - decision) * 0.4))

            # Base score of 0.1 for baseline traffic
            base_score = 0.10 + pattern_score + ml_anomaly_score
            return round(min(base_score, 1.0), 3)

        except Exception as e:
            logger.error(f"Failed to score payload: {e}", exc_info=True)
            return 0.1

    def infer_schema(self, payload: bytes | str) -> dict[str, Any]:
        """
        Reverse-engineers payload message schema and identifies protocol fields.
        """
        raw_bytes = payload if isinstance(payload, bytes) else str(payload).encode("utf-8")
        text = raw_bytes.decode("utf-8", errors="ignore")

        schema: dict[str, Any] = {
            "format": "raw",
            "fields": []
        }

        # JSON detection
        if text.strip().startswith("{") and text.strip().endswith("}"):
            import json
            try:
                data = json.loads(text)
                schema["format"] = "json"
                schema["fields"] = list(data.keys()) if isinstance(data, dict) else []
                return schema
            except Exception:
                pass

        # Form-urlencoded detection
        if "=" in text and not text.startswith("<"):
            pairs = text.split("&")
            fields = []
            for p in pairs:
                if "=" in p:
                    fields.append(p.split("=")[0])
            if fields:
                schema["format"] = "form_data"
                schema["fields"] = fields
                return schema

        # XML detection
        if text.strip().startswith("<") and text.strip().endswith(">"):
            tags = re.findall(r"<([a-zA-Z0-9_-]+)[^>]*>", text)
            if tags:
                schema["format"] = "xml"
                schema["fields"] = list(set(tags))
                return schema

        return schema

    def suggest_mutations(self, original: bytes | str) -> list[str]:
        """
        Generates protocol update suggestions based on structural protocol context.
        """
        try:
            text = original.decode('utf-8', errors='ignore') if isinstance(original, bytes) else str(original)
            suggestions = []

            if "user" in text.lower():
                suggestions.append(re.sub(r"user", "admin", text, flags=re.IGNORECASE))

            if "=" in text:
                suggestions.append(text + "' OR '1'='1")
                suggestions.append(text + "%00")

            if not suggestions:
                suggestions.extend([
                    text + "'\"",
                    text + "; sleep 5;",
                    text.replace("false", "true").replace("False", "True")
                ])

            return list(set(suggestions))
        except Exception as e:
            logger.error(f"Failed to generate update suggestions: {e}", exc_info=True)
            return []

# Global instance
ai_model = MutationModel()
