import json
import logging
import re
import urllib.parse
import xml.etree.ElementTree as ET
from typing import Any

logger = logging.getLogger(__name__)

class L7Mutator:
    """
    Advanced Layer 7 (Application) Mutation Engine.
    Handles JSON, XML, Form-Data, HTTP headers, and chunked transfer encoding with structural integrity.
    """

    @staticmethod
    def _is_http(payload: bytes) -> bool:
        """Determines if a payload begins with HTTP request or response lines."""
        return (
            payload.startswith((b"GET ", b"POST ", b"PUT ", b"DELETE ", b"PATCH ", b"HEAD ", b"OPTIONS ", b"HTTP/1."))
        )

    @staticmethod
    def _split_http(payload: bytes) -> tuple[bytes, bytes, bool]:
        """Splits an HTTP payload into header bytes and body bytes."""
        delimiter = b"\r\n\r\n"
        idx = payload.find(delimiter)
        if idx != -1:
            return payload[:idx + 4], payload[idx + 4:], True
        return b"", payload, False

    @staticmethod
    def _update_content_length(headers: bytes, new_body_len: int) -> bytes:
        """Updates or appends the Content-Length header to match new body length."""
        cl_pattern = re.compile(rb"(Content-Length:\s*)\d+(\r\n)", re.IGNORECASE)
        if cl_pattern.search(headers):
            return cl_pattern.sub(rb"\g<1>" + str(new_body_len).encode("ascii") + rb"\2", headers)
        return headers

    @staticmethod
    def _is_chunked(headers: bytes) -> bool:
        """Checks if headers specify chunked transfer encoding."""
        return re.search(rb"Transfer-Encoding:\s*chunked", headers, re.IGNORECASE) is not None

    @staticmethod
    def _decode_chunked(body: bytes) -> tuple[bytes, bool]:
        """Decodes an HTTP chunked body into continuous raw data."""
        try:
            decoded = bytearray()
            pos = 0
            while pos < len(body):
                line_end = body.find(b"\r\n", pos)
                if line_end == -1:
                    break
                chunk_header = body[pos:line_end].split(b";")[0].strip()
                if not chunk_header:
                    break
                chunk_len = int(chunk_header, 16)
                if chunk_len == 0:
                    return bytes(decoded), True
                chunk_data_start = line_end + 2
                chunk_data_end = chunk_data_start + chunk_len
                decoded.extend(body[chunk_data_start:chunk_data_end])
                pos = chunk_data_end + 2  # Skip trailing \r\n
            return bytes(decoded), False
        except Exception as e:
            logger.debug(f"Chunked decode error: {e}")
            return body, False

    @staticmethod
    def _encode_chunked(data: bytes) -> bytes:
        """Encodes raw data into HTTP chunked framing."""
        chunk_len_hex = f"{len(data):X}".encode("ascii")
        return chunk_len_hex + b"\r\n" + data + b"\r\n0\r\n\r\n"

    def mutate_json(self, payload: bytes, key: str, new_value: Any) -> tuple[bytes, int]:
        """
        Surgically mutates a value within a JSON payload while maintaining valid syntax,
        updating HTTP Content-Length or chunked framing when present.
        """
        try:
            headers, body, is_http = self._split_http(payload)
            is_chunked = is_http and self._is_chunked(headers)
            
            raw_body = body
            if is_chunked:
                raw_body, _ = self._decode_chunked(body)

            start_idx = raw_body.find(b"{")
            if start_idx == -1:
                return payload, 0

            prefix = raw_body[:start_idx]
            json_text = raw_body[start_idx:].decode("utf-8")
            json_data = json.loads(json_text)

            def update_recursive(d: Any, k: str, v: Any) -> bool:
                if isinstance(d, dict):
                    if k in d:
                        d[k] = v
                        return True
                    for val in d.values():
                        if isinstance(val, (dict, list)):
                            if update_recursive(val, k, v):
                                return True
                elif isinstance(d, list):
                    for item in d:
                        if isinstance(item, (dict, list)):
                            if update_recursive(item, k, v):
                                return True
                return False

            if update_recursive(json_data, key, new_value):
                new_json = json.dumps(json_data).encode("utf-8")
                new_raw_body = prefix + new_json

                if is_chunked:
                    new_body = self._encode_chunked(new_raw_body)
                    new_payload = headers + new_body
                elif is_http:
                    updated_headers = self._update_content_length(headers, len(new_raw_body))
                    new_payload = updated_headers + new_raw_body
                else:
                    new_payload = new_raw_body

                return new_payload, len(new_payload) - len(payload)

            return payload, 0
        except (json.JSONDecodeError, UnicodeDecodeError):
            return payload, 0
        except Exception as e:
            logger.error(f"L7 JSON mutation failed: {e}")
            return payload, 0

    def mutate_form_data(self, payload: bytes, key: str, new_value: str) -> tuple[bytes, int]:
        """
        Mutates URL-encoded form data safely and updates Content-Length if in HTTP.
        """
        try:
            headers, body, is_http = self._split_http(payload)
            target_body = body if is_http else payload
            decoded_body = target_body.decode("utf-8", errors="ignore")
            parsed = urllib.parse.parse_qs(decoded_body, keep_blank_values=True)

            if key in parsed:
                parsed[key] = [new_value]
                new_body = urllib.parse.urlencode(parsed, doseq=True).encode("utf-8")
                if is_http:
                    updated_headers = self._update_content_length(headers, len(new_body))
                    new_payload = updated_headers + new_body
                else:
                    new_payload = new_body
                return new_payload, len(new_payload) - len(payload)

            return payload, 0
        except Exception as e:
            logger.error(f"L7 Form-Data mutation failed: {e}")
            return payload, 0

    def mutate_xml(self, payload: bytes, tag: str, new_value: str) -> tuple[bytes, int]:
        """
        Mutates an XML tag's value while maintaining structural XML validity and HTTP headers.
        """
        try:
            headers, body, is_http = self._split_http(payload)
            target_body = body if is_http else payload

            # First attempt: ElementTree parsing for robust XML modification
            mutated = False
            try:
                root = ET.fromstring(target_body)
                for elem in root.iter():
                    elem_tag = elem.tag.split("}")[-1] if "}" in elem.tag else elem.tag
                    if elem_tag.lower() == tag.lower():
                        elem.text = str(new_value)
                        mutated = True
                if mutated:
                    new_body = ET.tostring(root, encoding="utf-8")
                else:
                    new_body = target_body
            except ET.ParseError:
                # Regex fallback for fragmented or non-standard XML
                tag_pattern = re.compile(
                    rf"(<{tag}\b[^>]*>)(.*?)(</{tag}>)".encode(),
                    re.IGNORECASE | re.DOTALL
                )
                if tag_pattern.search(target_body):
                    new_val_bytes = str(new_value).encode("utf-8")
                    new_body = tag_pattern.sub(rb"\g<1>" + new_val_bytes + rb"\3", target_body)
                    mutated = True
                else:
                    new_body = target_body

            if mutated:
                if is_http:
                    updated_headers = self._update_content_length(headers, len(new_body))
                    new_payload = updated_headers + new_body
                else:
                    new_payload = new_body
                return new_payload, len(new_payload) - len(payload)

            return payload, 0
        except Exception as e:
            logger.error(f"L7 XML mutation failed: {e}")
            return payload, 0

    @staticmethod
    def mutate_http_header(payload: bytes, header: str, value: str) -> tuple[bytes, int]:
        """
        Replaces or adds an HTTP header in a raw stream.
        """
        try:
            header_bytes = f"{header}:".encode("ascii")
            if header_bytes.lower() in payload.lower():
                pattern = re.compile(re.escape(header_bytes) + rb".*?\r\n", re.IGNORECASE)
                new_line = f"{header}: {value}\r\n".encode("ascii")
                new_payload = pattern.sub(new_line, payload)
            else:
                if b"\r\n\r\n" in payload:
                    new_payload = payload.replace(b"\r\n\r\n", f"\r\n{header}: {value}\r\n\r\n".encode("ascii"), 1)
                else:
                    new_payload = payload

            return new_payload, len(new_payload) - len(payload)
        except Exception as e:
            logger.error(f"L7 HTTP header mutation failed: {e}")
            return payload, 0

# Global instance
l7_mutator = L7Mutator()
