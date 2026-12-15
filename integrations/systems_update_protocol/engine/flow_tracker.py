import logging
import re
import threading
import time
from collections import defaultdict
from typing import Any

logger = logging.getLogger(__name__)

class FlowTracker:
    """
    Advanced SEQ/ACK Offset Tracker and Stateful TCP Stream Reassembler.
    Tracks 'forward' and 'reverse' offsets to maintain TCP synchronization and
    reassembles out-of-order and split TCP segments into contiguous application streams.
    Implemented with thread safety and memory management.
    """
    def __init__(self):
        # Key: (src_ip, src_port, dst_ip, dst_port)
        # Value: {
        #   'fwd_offset': int,
        #   'rev_offset': int,
        #   'last_seen': float,
        #   'stream_buffer': bytearray,
        #   'out_of_order': Dict[int, bytes],
        #   'next_seq': Optional[int]
        # }
        self.flows: dict[tuple[str, int, str, int], dict[str, Any]] = defaultdict(
            lambda: {
                'fwd_offset': 0,
                'rev_offset': 0,
                'last_seen': time.time(),
                'stream_buffer': bytearray(),
                'out_of_order': {},
                'next_seq': None
            }
        )
        self.gc_interval = 60
        self.last_gc = time.time()
        self._lock = threading.RLock()

    def get_flow_key(self, pkt: Any) -> tuple[str, int, str, int]:
        try:
            from scapy.all import IP, TCP
            if not (pkt.haslayer(IP) and pkt.haslayer(TCP)):
                raise ValueError("Packet missing IP/TCP layers")
            return (pkt[IP].src, pkt[TCP].sport, pkt[IP].dst, pkt[TCP].dport)
        except Exception as e:
            logger.error(f"Failed to extract flow key: {e}")
            raise

    def get_reverse_key(self, pkt: Any) -> tuple[str, int, str, int]:
        try:
            from scapy.all import IP, TCP
            if not (pkt.haslayer(IP) and pkt.haslayer(TCP)):
                raise ValueError("Packet missing IP/TCP layers")
            return (pkt[IP].dst, pkt[TCP].dport, pkt[IP].src, pkt[TCP].sport)
        except Exception as e:
            logger.error(f"Failed to extract reverse key: {e}")
            raise

    def update_fwd_offset(self, pkt: Any, delta: int) -> None:
        if delta == 0:
            return
            
        try:
            key = self.get_flow_key(pkt)
            rev_key = self.get_reverse_key(pkt)
            
            with self._lock:
                self.flows[key]['fwd_offset'] += delta
                self.flows[key]['last_seen'] = time.time()
                
                # Sync to reverse flow's expectation
                self.flows[rev_key]['rev_offset'] += delta
                
            self._gc()
        except Exception as e:
            logger.error(f"Failed to update forward offset: {e}", exc_info=True)

    def adjust_packet(self, pkt: Any) -> Any:
        """
        Applies offsets to the current packet's SEQ and ACK safely.
        """
        try:
            from scapy.all import TCP
            key = self.get_flow_key(pkt)
            
            with self._lock:
                if key not in self.flows:
                    return pkt
                    
                flow = self.flows[key]
                
                # Apply forward offset to our Sequence number
                if flow['fwd_offset'] != 0:
                    pkt[TCP].seq = (pkt[TCP].seq + flow['fwd_offset']) & 0xFFFFFFFF
                    
                # Apply reverse offset (from mutations in the other direction) to our ACK
                if flow['rev_offset'] != 0:
                    pkt[TCP].ack = (pkt[TCP].ack - flow['rev_offset']) & 0xFFFFFFFF
                    
            return pkt
        except Exception as e:
            logger.error(f"Failed to adjust packet SEQ/ACK: {e}", exc_info=True)
            return pkt

    def add_segment(self, pkt: Any) -> tuple[bytes, bool]:
        """
        Inserts a TCP segment into the flow's reassembly queue and returns
        (current_contiguous_bytes, is_complete).
        Handles out-of-order delivery, re-sequencing, and message boundary detection.
        """
        try:
            from scapy.all import TCP, Raw
            if not (pkt.haslayer(TCP) and pkt.haslayer(Raw)):
                return b"", False

            key = self.get_flow_key(pkt)
            seq = pkt[TCP].seq
            payload = bytes(pkt[Raw].load)
            payload_len = len(payload)
            if payload_len == 0:
                return bytes(self.flows[key]['stream_buffer']), False

            with self._lock:
                flow = self.flows[key]
                flow['last_seen'] = time.time()

                if flow['next_seq'] is None:
                    flow['next_seq'] = seq

                expected = flow['next_seq']

                if seq == expected:
                    flow['stream_buffer'].extend(payload)
                    expected = (expected + payload_len) & 0xFFFFFFFF
                    
                    # Drain any contiguous out-of-order buffered segments
                    while expected in flow['out_of_order']:
                        next_chunk = flow['out_of_order'].pop(expected)
                        flow['stream_buffer'].extend(next_chunk)
                        expected = (expected + len(next_chunk)) & 0xFFFFFFFF
                        
                    flow['next_seq'] = expected
                elif ((seq - expected) & 0xFFFFFFFF) < 0x7FFFFFFF:
                    # Segment arrived ahead of time (out-of-order)
                    if len(flow['out_of_order']) < 128:  # Limit queue size per flow
                        flow['out_of_order'][seq] = payload
                else:
                    # Duplicate or retransmitted old segment, ignore
                    pass

                assembled = bytes(flow['stream_buffer'])
                is_complete = self._is_message_complete(assembled, pkt[TCP].flags)
                return assembled, is_complete
        except Exception as e:
            logger.error(f"Failed to add segment in TCP reassembly: {e}", exc_info=True)
            return b"", False

    def get_stream(self, pkt: Any) -> bytes:
        """Retrieves assembled stream bytes for a given packet flow."""
        try:
            key = self.get_flow_key(pkt)
            with self._lock:
                return bytes(self.flows[key]['stream_buffer'])
        except Exception:
            return b""

    def consume_stream(self, pkt: Any, count: int) -> None:
        """Removes consumed bytes from the stream buffer."""
        try:
            key = self.get_flow_key(pkt)
            with self._lock:
                if key in self.flows:
                    buf = self.flows[key]['stream_buffer']
                    if count >= len(buf):
                        self.flows[key]['stream_buffer'] = bytearray()
                    else:
                        self.flows[key]['stream_buffer'] = buf[count:]
        except Exception as e:
            logger.error(f"Failed to consume stream: {e}", exc_info=True)

    def _is_message_complete(self, data: bytes, flags: int) -> bool:
        """Heuristically inspects data for L7 protocol message boundaries or TCP PSH/FIN."""
        if not data:
            return False

        # If TCP FIN flag is set (0x01)
        if flags & 0x01:
            return True

        # Check HTTP boundaries
        hdr_end = data.find(b"\r\n\r\n")
        if hdr_end != -1:
            headers = data[:hdr_end]
            body = data[hdr_end + 4:]
            
            # Check Content-Length
            cl_match = re.search(rb"Content-Length:\s*(\d+)", headers, re.IGNORECASE)
            if cl_match:
                content_len = int(cl_match.group(1))
                if len(body) >= content_len:
                    return True

            # Check chunked encoding termination (0\r\n\r\n)
            if re.search(rb"Transfer-Encoding:\s*chunked", headers, re.IGNORECASE):
                if b"\r\n0\r\n\r\n" in body or body.endswith(b"0\r\n\r\n"):
                    return True

        # Check JSON structural completeness
        start_idx = data.find(b"{")
        if start_idx != -1:
            depth = 0
            in_quote = False
            escape = False
            for b in data[start_idx:]:
                char = chr(b)
                if escape:
                    escape = False
                    continue
                if char == '\\':
                    escape = True
                    continue
                if char == '"':
                    in_quote = not in_quote
                    continue
                if not in_quote:
                    if char == '{':
                        depth += 1
                    elif char == '}':
                        depth -= 1
                        if depth == 0:
                            return True

        # TCP PSH flag (0x08)
        return bool(flags & 8)

    def _gc(self, max_age: int = 300) -> None:
        try:
            now = time.time()
            with self._lock:
                if now - self.last_gc > self.gc_interval:
                    stale = [k for k, v in self.flows.items() if now - v['last_seen'] > max_age]
                    for k in stale:
                        del self.flows[k]
                    self.last_gc = now
        except Exception as e:
            logger.error(f"Garbage collection failed in FlowTracker: {e}", exc_info=True)

tracker = FlowTracker()
