"""Zero-dependency Protobuf v3 wire codec, gRPC 5-byte LPM codec, and strict StatRequest validator.

Derived strictly from common/proto/server_status.proto (ServerStatus-Rust master 255ff33).
"""

from __future__ import annotations

import math
import struct
from typing import Any, Mapping

WT_VARINT = 0
WT_I64 = 1
WT_LEN = 2
WT_I32 = 5

U32_MAX = 0xFFFFFFFF
U64_MAX = 0xFFFFFFFFFFFFFFFF
TUPD_UNDERFLOW_SENTINELS = (4294967294, 4294967295)


class ProtoDecodeError(AssertionError):
    """Raised when Protobuf wire bytes or gRPC framing violate the protocol specification."""


# Field spec tuple: (name, kind, wire_type)
# kind in {"str", "bool", "uint32", "int32", "uint64", "double", "opt_str", "opt_sys", "opt_ip", "rep_disk"}

IP_INFO_SCHEMA: dict[int, tuple[str, str, int]] = {
    1: ("query", "str", WT_LEN),
    2: ("source", "str", WT_LEN),
    3: ("continent", "str", WT_LEN),
    4: ("country", "str", WT_LEN),
    5: ("region_name", "str", WT_LEN),
    6: ("city", "str", WT_LEN),
    7: ("isp", "str", WT_LEN),
    8: ("org", "str", WT_LEN),
    9: ("as", "str", WT_LEN),
    10: ("asname", "str", WT_LEN),
    11: ("lat", "double", WT_I64),
    12: ("lon", "double", WT_I64),
    13: ("timezone", "str", WT_LEN),
}

SYS_INFO_SCHEMA: dict[int, tuple[str, str, int]] = {
    1: ("name", "str", WT_LEN),
    2: ("version", "str", WT_LEN),
    3: ("os_name", "str", WT_LEN),
    4: ("os_arch", "str", WT_LEN),
    5: ("os_family", "str", WT_LEN),
    6: ("os_release", "str", WT_LEN),
    7: ("kernel_version", "str", WT_LEN),
    8: ("cpu_num", "uint32", WT_VARINT),
    9: ("cpu_brand", "str", WT_LEN),
    10: ("cpu_vender_id", "str", WT_LEN),
    11: ("host_name", "str", WT_LEN),
}

DISK_INFO_SCHEMA: dict[int, tuple[str, str, int]] = {
    1: ("name", "str", WT_LEN),
    2: ("mount_point", "str", WT_LEN),
    3: ("file_system", "str", WT_LEN),
    4: ("total", "uint64", WT_VARINT),
    5: ("used", "uint64", WT_VARINT),
    6: ("free", "uint64", WT_VARINT),
}

# Exact StatRequest schema: tags 1..4, 6..46 (tag 5 is explicitly unused/forbidden)
STAT_REQUEST_SCHEMA: dict[int, tuple[str, str, int]] = {
    1: ("name", "str", WT_LEN),
    2: ("version", "str", WT_LEN),
    3: ("latest_ts", "uint64", WT_VARINT),
    4: ("frame", "str", WT_LEN),
    # tag 5 intentionally omitted (FORBIDDEN)
    6: ("vnstat", "bool", WT_VARINT),
    7: ("online4", "bool", WT_VARINT),
    8: ("online6", "bool", WT_VARINT),
    9: ("uptime", "uint64", WT_VARINT),
    10: ("load_1", "double", WT_I64),
    11: ("load_5", "double", WT_I64),
    12: ("load_15", "double", WT_I64),
    13: ("ping_10010", "double", WT_I64),
    14: ("ping_189", "double", WT_I64),
    15: ("ping_10086", "double", WT_I64),
    16: ("time_10010", "double", WT_I64),
    17: ("time_189", "double", WT_I64),
    18: ("time_10086", "double", WT_I64),
    19: ("tcp", "uint32", WT_VARINT),
    20: ("udp", "uint32", WT_VARINT),
    21: ("process", "uint32", WT_VARINT),
    22: ("thread", "uint32", WT_VARINT),
    23: ("network_rx", "uint64", WT_VARINT),
    24: ("network_tx", "uint64", WT_VARINT),
    25: ("network_in", "uint64", WT_VARINT),
    26: ("network_out", "uint64", WT_VARINT),
    27: ("last_network_in", "uint64", WT_VARINT),
    28: ("last_network_out", "uint64", WT_VARINT),
    29: ("cpu", "double", WT_I64),
    30: ("memory_total", "uint64", WT_VARINT),
    31: ("memory_used", "uint64", WT_VARINT),
    32: ("swap_total", "uint64", WT_VARINT),
    33: ("swap_used", "uint64", WT_VARINT),
    34: ("hdd_total", "uint64", WT_VARINT),
    35: ("hdd_used", "uint64", WT_VARINT),
    36: ("custom", "opt_str", WT_LEN),
    37: ("sys_info", "opt_sys", WT_LEN),
    38: ("ip_info", "opt_ip", WT_LEN),
    39: ("gid", "str", WT_LEN),
    40: ("alias", "str", WT_LEN),
    41: ("weight", "uint64", WT_VARINT),
    42: ("type", "str", WT_LEN),
    43: ("location", "str", WT_LEN),
    44: ("notify", "bool", WT_VARINT),
    45: ("si", "bool", WT_VARINT),
    46: ("disks", "rep_disk", WT_LEN),
}

RESPONSE_SCHEMA: dict[int, tuple[str, str, int]] = {
    1: ("code", "int32", WT_VARINT),
    2: ("message", "str", WT_LEN),
}


def encode_varint(value: int) -> bytes:
    """Encode a signed/unsigned 64-bit integer as Protobuf base-128 varint."""
    if value < 0:
        value &= U64_MAX
    if value > U64_MAX:
        raise ValueError(f"varint overflow: {value}")
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def decode_varint(buf: bytes, pos: int) -> tuple[int, int]:
    """Decode base-128 varint from buf[pos:], rejecting truncation and >10 bytes."""
    result = 0
    shift = 0
    end = len(buf)
    count = 0
    while True:
        if pos >= end:
            raise ProtoDecodeError("Truncated varint in Protobuf wire data")
        b = buf[pos]
        pos += 1
        count += 1
        if count > 10:
            raise ProtoDecodeError("Varint exceeds maximum 10 bytes (64 bits)")
        if count == 10 and (b & 0xFE) != 0:
            raise ProtoDecodeError("10th varint byte overflows 64-bit unsigned integer")
        result |= (b & 0x7F) << shift
        if (b & 0x80) == 0:
            return result, pos
        shift += 7


def _encode_tag(tag: int, wire_type: int) -> bytes:
    return encode_varint((tag << 3) | wire_type)


def _encode_len_field(tag: int, raw: bytes) -> bytes:
    return _encode_tag(tag, WT_LEN) + encode_varint(len(raw)) + raw


def _encode_double_field(tag: int, val: float) -> bytes:
    if not math.isfinite(val):
        raise ValueError(f"Non-finite double for tag {tag}: {val!r}")
    return _encode_tag(tag, WT_I64) + struct.pack("<d", float(val))


def _default_dict_for_schema(schema: dict[int, tuple[str, str, int]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for _, (name, kind, _) in schema.items():
        if kind == "str":
            out[name] = ""
        elif kind == "bool":
            out[name] = False
        elif kind in ("uint32", "int32", "uint64"):
            out[name] = 0
        elif kind == "double":
            out[name] = 0.0
        elif kind in ("opt_str", "opt_sys", "opt_ip"):
            out[name] = None
        elif kind == "rep_disk":
            out[name] = []
    return out


def _decode_message(
    buf: bytes,
    schema: dict[int, tuple[str, str, int]],
    msg_name: str,
) -> tuple[dict[str, Any], set[int]]:
    obj = _default_dict_for_schema(schema)
    tags_seen: set[int] = set()
    pos = 0
    end = len(buf)
    while pos < end:
        key, pos = decode_varint(buf, pos)
        tag = key >> 3
        wire_type = key & 0x07
        if tag == 0:
            raise ProtoDecodeError(f"{msg_name}: illegal field tag 0")
        if msg_name == "StatRequest" and tag == 5:
            raise ProtoDecodeError("StatRequest: forbidden unused field tag 5 observed on wire")
        if tag not in schema:
            raise ProtoDecodeError(f"{msg_name}: unknown field tag {tag} (wire_type={wire_type})")
        field_name, kind, expected_wt = schema[tag]
        if wire_type != expected_wt:
            raise ProtoDecodeError(
                f"{msg_name}.{field_name} (tag {tag}): wire_type mismatch: got {wire_type}, expected {expected_wt}"
            )
        tags_seen.add(tag)

        if wire_type == WT_VARINT:
            val, pos = decode_varint(buf, pos)
            if kind == "bool":
                if val not in (0, 1):
                    raise ProtoDecodeError(
                        f"{msg_name}.{field_name} (tag {tag}): invalid bool varint {val}"
                    )
                obj[field_name] = bool(val)
            elif kind == "uint32":
                if val > U32_MAX:
                    raise ProtoDecodeError(
                        f"{msg_name}.{field_name} (tag {tag}): uint32 overflow {val}"
                    )
                obj[field_name] = val
            elif kind == "int32":
                if val >= (1 << 63):
                    val -= 1 << 64
                if val < -(1 << 31) or val > (1 << 31) - 1:
                    raise ProtoDecodeError(
                        f"{msg_name}.{field_name} (tag {tag}): int32 overflow {val}"
                    )
                obj[field_name] = val
            elif kind == "uint64":
                obj[field_name] = val
            else:
                raise ProtoDecodeError(f"{msg_name}: unexpected varint kind {kind}")
        elif wire_type == WT_I64:
            if pos + 8 > end:
                raise ProtoDecodeError(
                    f"{msg_name}.{field_name} (tag {tag}): truncated 64-bit double"
                )
            dval = struct.unpack_from("<d", buf, pos)[0]
            pos += 8
            if not math.isfinite(dval):
                raise ProtoDecodeError(
                    f"{msg_name}.{field_name} (tag {tag}): non-finite double {dval!r}"
                )
            obj[field_name] = dval
        elif wire_type == WT_LEN:
            length, pos = decode_varint(buf, pos)
            if pos + length > end:
                raise ProtoDecodeError(
                    f"{msg_name}.{field_name} (tag {tag}): length {length} exceeds remaining {end - pos} bytes"
                )
            chunk = buf[pos : pos + length]
            pos += length
            if kind in ("str", "opt_str"):
                try:
                    obj[field_name] = chunk.decode("utf-8", errors="strict")
                except UnicodeDecodeError as exc:
                    raise ProtoDecodeError(
                        f"{msg_name}.{field_name} (tag {tag}): invalid UTF-8: {exc}"
                    ) from exc
            elif kind == "opt_sys":
                sub, _ = _decode_message(chunk, SYS_INFO_SCHEMA, "SysInfo")
                obj[field_name] = sub
            elif kind == "opt_ip":
                sub, _ = _decode_message(chunk, IP_INFO_SCHEMA, "IpInfo")
                obj[field_name] = sub
            elif kind == "rep_disk":
                sub, _ = _decode_message(chunk, DISK_INFO_SCHEMA, "DiskInfo")
                obj[field_name].append(sub)
            else:
                raise ProtoDecodeError(f"{msg_name}: unexpected LEN kind {kind}")
        else:
            raise ProtoDecodeError(f"{msg_name}: unsupported wire_type {wire_type}")

    return obj, tags_seen


def _encode_message(data: Mapping[str, Any], schema: dict[int, tuple[str, str, int]]) -> bytes:
    out = bytearray()
    for tag in sorted(schema.keys()):
        field_name, kind, wire_type = schema[tag]
        if field_name not in data:
            continue
        val = data[field_name]
        if val is None:
            continue
        if kind == "str":
            if val != "":
                out.extend(_encode_len_field(tag, str(val).encode("utf-8")))
        elif kind == "opt_str":
            out.extend(_encode_len_field(tag, str(val).encode("utf-8")))
        elif kind == "bool":
            if bool(val):
                out.extend(_encode_tag(tag, WT_VARINT))
                out.extend(encode_varint(1))
        elif kind in ("uint32", "uint64", "int32"):
            ival = int(val)
            if ival != 0:
                out.extend(_encode_tag(tag, WT_VARINT))
                out.extend(encode_varint(ival))
        elif kind == "double":
            fval = float(val)
            if fval != 0.0:
                out.extend(_encode_double_field(tag, fval))
        elif kind == "opt_sys":
            out.extend(_encode_len_field(tag, encode_sys_info(val)))
        elif kind == "opt_ip":
            out.extend(_encode_len_field(tag, encode_ip_info(val)))
        elif kind == "rep_disk":
            for disk in val:
                out.extend(_encode_len_field(tag, encode_disk_info(disk)))
        else:
            raise ValueError(f"Unsupported field kind {kind}")
    return bytes(out)


def encode_sys_info(data: Mapping[str, Any]) -> bytes:
    return _encode_message(data, SYS_INFO_SCHEMA)


def decode_sys_info(buf: bytes) -> tuple[dict[str, Any], set[int]]:
    return _decode_message(buf, SYS_INFO_SCHEMA, "SysInfo")


def encode_ip_info(data: Mapping[str, Any]) -> bytes:
    return _encode_message(data, IP_INFO_SCHEMA)


def decode_ip_info(buf: bytes) -> tuple[dict[str, Any], set[int]]:
    return _decode_message(buf, IP_INFO_SCHEMA, "IpInfo")


def encode_disk_info(data: Mapping[str, Any]) -> bytes:
    return _encode_message(data, DISK_INFO_SCHEMA)


def decode_disk_info(buf: bytes) -> tuple[dict[str, Any], set[int]]:
    return _decode_message(buf, DISK_INFO_SCHEMA, "DiskInfo")


def encode_stat_request(data: Mapping[str, Any]) -> bytes:
    return _encode_message(data, STAT_REQUEST_SCHEMA)


def decode_stat_request(buf: bytes) -> tuple[dict[str, Any], set[int]]:
    return _decode_message(buf, STAT_REQUEST_SCHEMA, "StatRequest")


def encode_response(code: int = 0, message: str = "ok") -> bytes:
    return _encode_message({"code": code, "message": message}, RESPONSE_SCHEMA)


def decode_response(buf: bytes) -> tuple[dict[str, Any], set[int]]:
    return _decode_message(buf, RESPONSE_SCHEMA, "Response")


def validate_stat_request_wire(
    buf: bytes,
    *,
    require_name: bool = True,
    require_si_false: bool = True,
    check_tupd_underflow: bool = True,
) -> tuple[dict[str, Any], set[int]]:
    """Decode and strictly validate a raw Protobuf StatRequest payload."""
    if not buf:
        raise ProtoDecodeError("Empty Protobuf StatRequest body")
    if buf.startswith(b"\x1f\x8b"):
        raise ProtoDecodeError("Protobuf body appears gzip-compressed (uncompressed required)")

    decoded, tags_seen = decode_stat_request(buf)
    if 5 in tags_seen:
        raise ProtoDecodeError("Forbidden field tag 5 appeared in StatRequest")
    if require_name and not decoded["name"]:
        raise ProtoDecodeError("StatRequest.name (tag 1) must be non-empty")
    if require_si_false and decoded["si"] is not False:
        raise ProtoDecodeError(f"StatRequest.si (tag 45) must be False on Linux, got {decoded['si']!r}")
    if not (0.0 <= decoded["cpu"] <= 100.0):
        raise ProtoDecodeError(f"StatRequest.cpu out of 0..100 range: {decoded['cpu']}")
    for pf in ("ping_10010", "ping_189", "ping_10086"):
        if not (0.0 <= decoded[pf] <= 100.0):
            raise ProtoDecodeError(f"StatRequest.{pf} out of 0..100 range: {decoded[pf]}")
    for tf in ("time_10010", "time_189", "time_10086"):
        if decoded[tf] < 0.0:
            raise ProtoDecodeError(f"StatRequest.{tf} must be >= 0: {decoded[tf]}")
    if check_tupd_underflow:
        for cf in ("tcp", "udp", "process", "thread"):
            if decoded[cf] in TUPD_UNDERFLOW_SENTINELS:
                raise ProtoDecodeError(
                    f"StatRequest.{cf} exhibits BusyBox uint32 underflow sentinel: {decoded[cf]}"
                )
    return decoded, tags_seen


def validate_http_protobuf_request(
    headers: Mapping[str, str],
    body: bytes,
    *,
    require_name: bool = True,
    require_si_false: bool = True,
) -> tuple[dict[str, Any], set[int]]:
    """Validate HTTP headers (Content-Type, uncompressed) + Protobuf StatRequest wire bytes."""
    norm = {k.lower(): v for k, v in headers.items()}
    ct = norm.get("content-type", "")
    if not ct.lower().startswith("application/octet-stream"):
        raise ProtoDecodeError(
            f"Expected Content-Type starting with 'application/octet-stream', got {ct!r}"
        )
    ce = norm.get("content-encoding", "").strip().lower()
    if ce and ce != "identity":
        raise ProtoDecodeError(
            f"HTTP Protobuf request MUST be uncompressed; got Content-Encoding: {ce!r}"
        )
    return validate_stat_request_wire(
        body,
        require_name=require_name,
        require_si_false=require_si_false,
    )


def encode_grpc_frame(payload: bytes, compressed: int = 0) -> bytes:
    """Wrap raw Protobuf bytes in a 5-byte gRPC Length-Prefixed-Message frame."""
    if compressed not in (0, 1):
        raise ValueError(f"Invalid gRPC compressed flag: {compressed}")
    return struct.pack(">BI", compressed, len(payload)) + payload


def decode_grpc_frame(frame: bytes) -> bytes:
    """Unwrap and validate an uncompressed 5-byte gRPC Length-Prefixed-Message frame."""
    if len(frame) < 5:
        raise ProtoDecodeError(f"Truncated gRPC frame header: {len(frame)} bytes (< 5)")
    compressed, length = struct.unpack(">BI", frame[:5])
    if compressed != 0:
        raise ProtoDecodeError(
            f"gRPC frame must be uncompressed (compressed=0), got compressed={compressed}"
        )
    if len(frame) != 5 + length:
        raise ProtoDecodeError(
            f"gRPC frame length mismatch: header declares {length} bytes, body has {len(frame) - 5}"
        )
    return frame[5:]
