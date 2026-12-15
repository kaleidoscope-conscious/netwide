from __future__ import annotations

import logging
import re
import threading
import time
from typing import Any

from scapy.all import IP, Raw, sniff

logger = logging.getLogger(__name__)

class ProtocolAnalyzer:
    """
    Real-time pattern mining engine for automated protocol and parameter discovery.
    Includes continuous packet streaming, protocol detection, and thread-safe queues.
    """
    def __init__(self):
        self.findings: list[dict[str, Any]] = []
        self.stream_packets: list[dict[str, Any]] = []
        self.total_packets_seen: int = 0
        self._findings_lock = threading.RLock()
        self._is_running = False
        
        self.targets = {
            "JWT": re.compile(r"eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+"),
            "API_KEY": re.compile(r"(api[_-]key|auth[_-]token|bearer)\s*[:=]\s*([A-Za-z0-9\-\._~]{16,})", re.IGNORECASE),
            "SENSITIVE_PARAM": re.compile(r"(\brole\b|\badmin\b|\bdebug\b|\bis_admin\b)\s*=\s*(true|false|user|guest|admin)", re.IGNORECASE),
            "AWS_KEY": re.compile(r"AKIA[0-9A-Z]{16}"),
        }

    def start_sniffer(self, interface: str | None = None) -> None:
        """Start the background packet sniffing task safely."""
        if self._is_running:
            logger.warning("Protocol analyzer sniffer is already running.")
            return
            
        self._is_running = True
        thread = threading.Thread(target=self._run, args=(interface,), daemon=True, name="ProtocolAnalyzerSniffer")
        thread.start()
        logger.info("Protocol analyzer engine active.")

    def stop_sniffer(self) -> None:
        """Signals the sniffer to stop."""
        self._is_running = False
        logger.info("Protocol analyzer engine stopping.")

    def _run(self, interface: str | None = None) -> None:
        """Sniffing loop with robust exception boundaries."""
        try:
            sniff(
                filter="tcp", 
                prn=self._process, 
                store=0, 
                iface=interface,
                stop_filter=lambda x: not self._is_running
            )
        except Exception as e:
            logger.critical(f"Fatal error in protocol analyzer sniffer: {e}", exc_info=True)
        finally:
            self._is_running = False

    def _process(self, pkt: Any) -> None:
        """Processes packets, extracting live stream items and matching patterns."""
        try:
            if not pkt.haslayer(IP):
                return

            self.total_packets_seen += 1

            if not pkt.haslayer(Raw):
                return
                
            payload_bytes = pkt[Raw].load
            if not payload_bytes:
                return
                
            payload = payload_bytes.decode('utf-8', errors='ignore')

            # Extract IP and port
            from scapy.all import TCP, UDP
            sport = pkt[TCP].sport if pkt.haslayer(TCP) else (pkt[UDP].sport if pkt.haslayer(UDP) else 0)
            dport = pkt[TCP].dport if pkt.haslayer(TCP) else (pkt[UDP].dport if pkt.haslayer(UDP) else 0)
            flow_str = f"{pkt[IP].src}:{sport} ➔ {pkt[IP].dst}:{dport}"

            # Ignore own internal dashboard API polling to avoid infinite feedback loops
            if sport == 1337 or dport == 1337:
                if "/api/stream" in payload or "/api/rules" in payload:
                    return

            # Classify protocol & smart suggestions
            category = "TCP Data"
            proto = "TCP Flow"
            key_sugg = "role"
            val_sugg = "admin"
            action_sugg = "upgrade_role"
            path = "/"

            if payload.startswith(("GET ", "POST ", "PUT ", "DELETE ", "HEAD ", "PATCH ")):
                lines = payload.splitlines()
                first_line = lines[0] if lines else ""
                parts = first_line.split()
                method = parts[0] if len(parts) > 0 else "HTTP"
                path = parts[1] if len(parts) > 1 else "/"
                category = f"{method} {path[:24]}"
                proto = "HTTP/1.1"

                if "auth" in path.lower() or "login" in path.lower() or "user" in path.lower():
                    category = "Auth / Login"
                    action_sugg = "upgrade_role"
                elif "api" in path.lower():
                    category = "API Request"
                    action_sugg = "mask_data"

            elif payload.startswith(("{", "[")):
                category = "JSON Payload"
                proto = "JSON/REST"
                path = "/json/body"

            if "password" in payload.lower():
                key_sugg = "password"
                val_sugg = "********"
                action_sugg = "mask_data"
            elif "api_key" in payload.lower() or "bearer" in payload.lower() or "auth_token" in payload.lower():
                key_sugg = "api_key"
                val_sugg = "[PROTECTED]"
                action_sugg = "mask_data"
            elif "is_admin" in payload.lower():
                key_sugg = "is_admin"
                val_sugg = "true"
                action_sugg = "upgrade_role"
            elif "role" in payload.lower():
                key_sugg = "role"
                val_sugg = "admin"
                action_sugg = "upgrade_role"

            clean_sample = payload.strip()[:180].replace('\r', ' ').replace('\n', ' ')

            stream_item = {
                "id": f"pkt-{self.total_packets_seen}",
                "timestamp": time.strftime("%H:%M:%S"),
                "category": category,
                "protocol": proto,
                "flow": flow_str,
                "path": path,
                "sample": clean_sample,
                "key_suggestion": key_sugg,
                "val_suggestion": val_sugg,
                "recommended_action": action_sugg
            }

            with self._findings_lock:
                if len(self.stream_packets) > 300:
                    self.stream_packets.pop(0)
                self.stream_packets.append(stream_item)

                # Check specific security pattern targets
                for name, pattern in self.targets.items():
                    matches = pattern.findall(payload)
                    if matches:
                        finding = {
                            "type": name,
                            "data": list(set(matches)),
                            "flow": flow_str
                        }
                        if len(self.findings) > 1000:
                            self.findings.pop(0)
                        self.findings.append(finding)
                        logger.info(f"🔍 Protocol Finding: {name} detected in flow {flow_str}")

        except Exception as e:
            logger.error(f"Error processing packet in protocol analyzer: {e}", exc_info=True)

# Global instance
analyzer = ProtocolAnalyzer()
