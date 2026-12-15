from __future__ import annotations

import base64
import logging
import threading
from collections import deque

logger = logging.getLogger(__name__)

class TelemetryEngine:
    """
    Telemetry and Data Synchronization over Protocol Flows.
    Transfers status and telemetry chunks inside protocol metadata streams.
    Implemented with thread safety and robust queue management.
    """
    def __init__(self):
        self.active_jobs: dict[str, deque[str]] = {} # Key: flow_id, Value: chunk_queue
        self._lock = threading.RLock()

    def add_job(self, flow_id: str, data: str) -> bool:
        """Adds a new telemetry job safely."""
        try:
            if not data:
                raise ValueError("Data cannot be empty")
                
            # Encode and chunk data robustly
            encoded = base64.b64encode(data.encode('utf-8')).decode('ascii')
            chunks = [encoded[i:i+32] for i in range(0, len(encoded), 32)]
            
            with self._lock:
                if flow_id not in self.active_jobs:
                    self.active_jobs[flow_id] = deque()
                self.active_jobs[flow_id].extend(chunks)
                
            logger.info(f"Telemetry job started/appended for {flow_id}: {len(chunks)} chunks added.")
            return True
        except Exception as e:
            logger.error(f"Failed to add telemetry job for {flow_id}: {e}", exc_info=True)
            return False

    def get_next_chunk(self, flow_id: str) -> str | None:
        """Retrieves the next chunk safely."""
        try:
            with self._lock:
                if self.active_jobs.get(flow_id):
                    chunk = self.active_jobs[flow_id].popleft()
                    
                    # Cleanup empty queues to prevent memory leaks
                    if not self.active_jobs[flow_id]:
                        del self.active_jobs[flow_id]
                        
                    return chunk
            return None
        except Exception as e:
            logger.error(f"Failed to get next chunk for {flow_id}: {e}", exc_info=True)
            return None

# Global instance
telemetry_engine = TelemetryEngine()
