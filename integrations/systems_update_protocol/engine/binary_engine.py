from __future__ import annotations

import logging
import struct
from typing import Any

logger = logging.getLogger(__name__)

class BinaryProtocolEngine:
    """
    Direct Binary Protocol Parser and Mutation Engine.
    Provides schema-aware Protobuf varint and length-delimited manipulation,
    and HTTP/2 multiplexed frame parsing without corrupting binary framing.
    """

    # --- Protobuf Handling ---

    @staticmethod
    def decode_varint(buffer: bytes, offset: int = 0) -> tuple[int, int]:
        """
        Decodes a variable-length integer (varint) from buffer starting at offset.
        Returns (value, new_offset).
        """
        value = 0
        shift = 0
        while offset < len(buffer):
            byte = buffer[offset]
            offset += 1
            value |= (byte & 0x7F) << shift
            if not (byte & 0x80):
                return value, offset
            shift += 7
            if shift >= 64:
                raise ValueError("Varint exceeds 64 bits")
        raise ValueError("Unexpected EOF while decoding varint")

    @staticmethod
    def encode_varint(value: int) -> bytes:
        """Encodes an integer into standard Protobuf varint bytes."""
        out = bytearray()
        val = value & 0xFFFFFFFFFFFFFFFF
        while val >= 0x80:
            out.append((val & 0x7F) | 0x80)
            val >>= 7
        out.append(val & 0x7F)
        return bytes(out)

    def parse_protobuf_fields(self, data: bytes) -> list[dict[str, Any]]:
        """
        Parses raw serialized Protobuf into a list of parsed field descriptors:
        field_num, wire_type, raw_data / value.
        """
        fields = []
        offset = 0
        data_len = len(data)

        while offset < data_len:
            try:
                tag, offset = self.decode_varint(data, offset)
                field_num = tag >> 3
                wire_type = tag & 0x07

                if wire_type == 0:  # Varint
                    val, offset = self.decode_varint(data, offset)
                    fields.append({"field": field_num, "wire": 0, "value": val})
                elif wire_type == 1:  # 64-bit fixed
                    val = struct.unpack_from("<Q", data, offset)[0]
                    offset += 8
                    fields.append({"field": field_num, "wire": 1, "value": val})
                elif wire_type == 2:  # Length-delimited (string / bytes / message)
                    str_len, offset = self.decode_varint(data, offset)
                    str_bytes = data[offset:offset + str_len]
                    offset += str_len
                    fields.append({"field": field_num, "wire": 2, "value": str_bytes})
                elif wire_type == 5:  # 32-bit fixed
                    val = struct.unpack_from("<I", data, offset)[0]
                    offset += 4
                    fields.append({"field": field_num, "wire": 5, "value": val})
                else:
                    break
            except Exception as e:
                logger.debug(f"Protobuf parsing stopped at offset {offset}: {e}")
                break

        return fields

    def mutate_protobuf_field(self, data: bytes, target_field: int, new_bytes: bytes) -> tuple[bytes, int]:
        """
        Replaces the payload of a length-delimited Protobuf field (wire type 2),
        recalculating the varint length prefix and maintaining valid serialization.
        """
        try:
            offset = 0
            data_len = len(data)
            output = bytearray()
            modified = False

            while offset < data_len:
                tag_start = offset
                tag, offset = self.decode_varint(data, offset)
                field_num = tag >> 3
                wire_type = tag & 0x07

                if wire_type == 2 and field_num == target_field:
                    field_len, offset = self.decode_varint(data, offset)
                    offset += field_len  # Skip original data

                    # Write same tag, new varint length, and new data
                    tag_bytes = self.encode_varint((target_field << 3) | 2)
                    len_bytes = self.encode_varint(len(new_bytes))
                    output.extend(tag_bytes)
                    output.extend(len_bytes)
                    output.extend(new_bytes)
                    modified = True
                elif wire_type == 0:
                    _, offset = self.decode_varint(data, offset)
                    output.extend(data[tag_start:offset])
                elif wire_type == 1:
                    offset += 8
                    output.extend(data[tag_start:offset])
                elif wire_type == 2:
                    field_len, offset = self.decode_varint(data, offset)
                    offset += field_len
                    output.extend(data[tag_start:offset])
                elif wire_type == 5:
                    offset += 4
                    output.extend(data[tag_start:offset])
                else:
                    output.extend(data[tag_start:])
                    break

            if modified:
                result = bytes(output)
                return result, len(result) - len(data)
            return data, 0
        except Exception as e:
            logger.error(f"Failed to mutate protobuf field {target_field}: {e}")
            return data, 0

    # --- HTTP/2 Framing ---

    @staticmethod
    def parse_http2_frame_header(header_bytes: bytes) -> dict[str, int] | None:
        """
        Parses a standard 9-byte HTTP/2 frame header:
        Length (24 bits), Type (8 bits), Flags (8 bits), Stream ID (31 bits).
        """
        if len(header_bytes) < 9:
            return None
        length = (header_bytes[0] << 16) | (header_bytes[1] << 8) | header_bytes[2]
        frame_type = header_bytes[3]
        flags = header_bytes[4]
        stream_id = struct.unpack(">I", header_bytes[5:9])[0] & 0x7FFFFFFF
        return {
            "length": length,
            "type": frame_type,
            "flags": flags,
            "stream_id": stream_id
        }

    @staticmethod
    def build_http2_frame(frame_type: int, flags: int, stream_id: int, payload: bytes) -> bytes:
        """Constructs an HTTP/2 frame with 9-byte framing."""
        length = len(payload)
        header = bytearray(9)
        header[0] = (length >> 16) & 0xFF
        header[1] = (length >> 8) & 0xFF
        header[2] = length & 0xFF
        header[3] = frame_type & 0xFF
        header[4] = flags & 0xFF
        struct.pack_into(">I", header, 5, stream_id & 0x7FFFFFFF)
        return bytes(header) + payload

binary_engine = BinaryProtocolEngine()
