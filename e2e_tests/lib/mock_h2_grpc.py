"""Pure-stdlib HTTP/2 (h2c + TLS ALPN h2 + mTLS) gRPC mock server with complete RFC 7541 HPACK decoder."""

from __future__ import annotations

import socket
import socketserver
import ssl
import struct
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Mapping, Optional, Sequence

from .config import format_host_port
from .proto_wire import (
    decode_grpc_frame,
    decode_response,
    encode_grpc_frame,
    encode_response,
    validate_stat_request_wire,
)

H2_CLIENT_PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"

# HTTP/2 Frame Types (RFC 7540)
FT_DATA = 0x0
FT_HEADERS = 0x1
FT_PRIORITY = 0x2
FT_RST_STREAM = 0x3
FT_SETTINGS = 0x4
FT_PUSH_PROMISE = 0x5
FT_PING = 0x6
FT_GOAWAY = 0x7
FT_WINDOW_UPDATE = 0x8
FT_CONTINUATION = 0x9

# HTTP/2 Frame Flags
FLAG_END_STREAM = 0x1
FLAG_ACK = 0x1
FLAG_END_HEADERS = 0x4
FLAG_PADDED = 0x8
FLAG_PRIORITY = 0x20

# RFC 7541 Appendix A: 61-entry Static Table (1-indexed; entry 0 is placeholder)
HPACK_STATIC_TABLE: tuple[tuple[str, str], ...] = (
    ("", ""),  # index 0 unused
    (":authority", ""),
    (":method", "GET"),
    (":method", "POST"),
    (":path", "/"),
    (":path", "/index.html"),
    (":scheme", "http"),
    (":scheme", "https"),
    (":status", "200"),
    (":status", "204"),
    (":status", "206"),
    (":status", "304"),
    (":status", "400"),
    (":status", "404"),
    (":status", "500"),
    ("accept-charset", ""),
    ("accept-encoding", "gzip, deflate"),
    ("accept-language", ""),
    ("accept-ranges", ""),
    ("accept", ""),
    ("access-control-allow-origin", ""),
    ("age", ""),
    ("allow", ""),
    ("authorization", ""),
    ("cache-control", ""),
    ("content-disposition", ""),
    ("content-encoding", ""),
    ("content-language", ""),
    ("content-length", ""),
    ("content-location", ""),
    ("content-range", ""),
    ("content-type", ""),
    ("cookie", ""),
    ("date", ""),
    ("etag", ""),
    ("expect", ""),
    ("expires", ""),
    ("from", ""),
    ("host", ""),
    ("if-match", ""),
    ("if-modified-since", ""),
    ("if-none-match", ""),
    ("if-range", ""),
    ("if-unmodified-since", ""),
    ("last-modified", ""),
    ("link", ""),
    ("location", ""),
    ("max-forwards", ""),
    ("proxy-authenticate", ""),
    ("proxy-authorization", ""),
    ("range", ""),
    ("referer", ""),
    ("refresh", ""),
    ("retry-after", ""),
    ("server", ""),
    ("set-cookie", ""),
    ("strict-transport-security", ""),
    ("transfer-encoding", ""),
    ("user-agent", ""),
    ("vary", ""),
    ("via", ""),
    ("www-authenticate", ""),
)

# RFC 7541 Appendix B: Huffman codes & bit lengths for symbols 0..255 (EOS 256 = 0x3fffffff, len 30)
_HUFFMAN_CODES: tuple[int, ...] = (
    0x1FF8, 0x7FFFD8, 0xFFFFFE2, 0xFFFFFE3, 0xFFFFFE4, 0xFFFFFE5, 0xFFFFFE6, 0xFFFFFE7,
    0xFFFFFE8, 0xFFFFEA, 0x3FFFFFFC, 0xFFFFFE9, 0xFFFFFEA, 0x3FFFFFFD, 0xFFFFFEB, 0xFFFFFEC,
    0xFFFFFED, 0xFFFFFEE, 0xFFFFFEF, 0xFFFFFF0, 0xFFFFFF1, 0xFFFFFF2, 0x3FFFFFFE, 0xFFFFFF3,
    0xFFFFFF4, 0xFFFFFF5, 0xFFFFFF6, 0xFFFFFF7, 0xFFFFFF8, 0xFFFFFF9, 0xFFFFFFA, 0xFFFFFFB,
    0x14, 0x3F8, 0x3F9, 0xFFA, 0x1FF9, 0x15, 0xF8, 0x7FA,
    0x3FA, 0x3FB, 0xF9, 0x7FB, 0xFA, 0x16, 0x17, 0x18,
    0x0, 0x1, 0x2, 0x19, 0x1A, 0x1B, 0x1C, 0x1D,
    0x1E, 0x1F, 0x5C, 0xFB, 0x7FFC, 0x20, 0xFFB, 0x3FC,
    0x1FFA, 0x21, 0x5D, 0x5E, 0x5F, 0x60, 0x61, 0x62,
    0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6A,
    0x6B, 0x6C, 0x6D, 0x6E, 0x6F, 0x70, 0x71, 0x72,
    0xFC, 0x73, 0xFD, 0x1FFB, 0x7FFF0, 0x1FFC, 0x3FFC, 0x22,
    0x7FFD, 0x3, 0x23, 0x4, 0x24, 0x5, 0x25, 0x26,
    0x27, 0x6, 0x74, 0x75, 0x28, 0x29, 0x2A, 0x7,
    0x2B, 0x76, 0x2C, 0x8, 0x9, 0x2D, 0x77, 0x78,
    0x79, 0x7A, 0x7B, 0x7FFE, 0x7FC, 0x3FFD, 0x1FFD, 0xFFFFFFC,
    0xFFFE6, 0x3FFFD2, 0xFFFE7, 0xFFFE8, 0x3FFFD3, 0x3FFFD4, 0x3FFFD5, 0x7FFFD9,
    0x3FFFD6, 0x7FFFDA, 0x7FFFDB, 0x7FFFDC, 0x7FFFDD, 0x7FFFDE, 0xFFFFEB, 0x7FFFDF,
    0xFFFFEC, 0xFFFFED, 0x3FFFD7, 0x7FFFE0, 0xFFFFEE, 0x7FFFE1, 0x7FFFE2, 0x7FFFE3,
    0x7FFFE4, 0x1FFFDC, 0x3FFFD8, 0x7FFFE5, 0x3FFFD9, 0x7FFFE6, 0x7FFFE7, 0xFFFFEF,
    0x3FFFDA, 0x1FFFDD, 0xFFFE9, 0x3FFFDB, 0x3FFFDC, 0x7FFFE8, 0x7FFFE9, 0x1FFFDE,
    0x7FFFEA, 0x3FFFDD, 0x3FFFDE, 0xFFFFF0, 0x1FFFDF, 0x3FFFDF, 0x7FFFEB, 0x7FFFEC,
    0x1FFFE0, 0x1FFFE1, 0x3FFFE0, 0x1FFFE2, 0x7FFFED, 0x3FFFE1, 0x7FFFEE, 0x7FFFEF,
    0xFFFEA, 0x3FFFE2, 0x3FFFE3, 0x3FFFE4, 0x7FFFF0, 0x3FFFE5, 0x3FFFE6, 0x7FFFF1,
    0x3FFFFE0, 0x3FFFFE1, 0xFFFEB, 0x7FFF1, 0x3FFFE7, 0x7FFFF2, 0x3FFFE8, 0x1FFFFEC,
    0x3FFFFE2, 0x3FFFFE3, 0x3FFFFE4, 0x7FFFFDE, 0x7FFFFDF, 0x3FFFFE5, 0xFFFFF1, 0x1FFFFED,
    0x7FFF2, 0x1FFFE3, 0x3FFFFE6, 0x7FFFFE0, 0x7FFFFE1, 0x3FFFFE7, 0x7FFFFE2, 0xFFFFF2,
    0x1FFFE4, 0x1FFFE5, 0x3FFFFE8, 0x3FFFFE9, 0xFFFFFFD, 0x7FFFFE3, 0x7FFFFE4, 0x7FFFFE5,
    0xFFFEC, 0xFFFFF3, 0xFFFED, 0x1FFFE6, 0x3FFFE9, 0x1FFFE7, 0x1FFFE8, 0x7FFFF3,
    0x3FFFEA, 0x3FFFEB, 0x1FFFFEE, 0x1FFFFEF, 0xFFFFF4, 0xFFFFF5, 0x3FFFFEA, 0x7FFFF4,
    0x3FFFFEB, 0x7FFFFE6, 0x3FFFFEC, 0x3FFFFED, 0x7FFFFE7, 0x7FFFFE8, 0x7FFFFE9, 0x7FFFFEA,
    0x7FFFFEB, 0xFFFFFFE, 0x7FFFFEC, 0x7FFFFED, 0x7FFFFEE, 0x7FFFFEF, 0x7FFFFF0, 0x3FFFFEE,
)

_HUFFMAN_LENS: tuple[int, ...] = (
    13, 23, 28, 28, 28, 28, 28, 28, 28, 24, 30, 28, 28, 30, 28, 28,
    28, 28, 28, 28, 28, 28, 30, 28, 28, 28, 28, 28, 28, 28, 28, 28,
    6, 10, 10, 12, 13, 6, 8, 11, 10, 10, 8, 11, 8, 6, 6, 6,
    5, 5, 5, 6, 6, 6, 6, 6, 6, 6, 7, 8, 15, 6, 12, 10,
    13, 6, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
    7, 7, 7, 7, 7, 7, 7, 7, 8, 7, 8, 13, 19, 13, 14, 6,
    15, 5, 6, 5, 6, 5, 6, 6, 6, 5, 7, 7, 6, 6, 6, 5,
    6, 7, 6, 5, 5, 6, 7, 7, 7, 7, 7, 15, 11, 14, 13, 28,
    20, 22, 20, 20, 22, 22, 22, 23, 22, 23, 23, 23, 23, 23, 24, 23,
    24, 24, 22, 23, 24, 23, 23, 23, 23, 21, 22, 23, 22, 23, 23, 24,
    22, 21, 20, 22, 22, 23, 23, 21, 23, 22, 22, 24, 21, 22, 23, 23,
    21, 21, 22, 21, 23, 22, 23, 23, 20, 22, 22, 22, 23, 22, 22, 23,
    26, 26, 20, 19, 22, 23, 22, 25, 26, 26, 26, 27, 27, 26, 24, 25,
    19, 21, 26, 27, 27, 26, 27, 24, 21, 21, 26, 26, 28, 27, 27, 27,
    20, 24, 20, 21, 22, 21, 21, 23, 22, 22, 25, 25, 24, 24, 26, 23,
    26, 27, 26, 26, 27, 27, 27, 27, 27, 28, 27, 27, 27, 27, 27, 26,
)


class _HuffNode:
    __slots__ = ("left", "right", "sym")

    def __init__(self) -> None:
        self.left: Optional["_HuffNode"] = None
        self.right: Optional["_HuffNode"] = None
        self.sym: int = -1


def _build_huffman_root() -> _HuffNode:
    root = _HuffNode()
    for sym in range(256):
        code = _HUFFMAN_CODES[sym]
        nbits = _HUFFMAN_LENS[sym]
        node = root
        for shift in range(nbits - 1, -1, -1):
            bit = (code >> shift) & 1
            if bit == 0:
                if node.left is None:
                    node.left = _HuffNode()
                node = node.left
            else:
                if node.right is None:
                    node.right = _HuffNode()
                node = node.right
        node.sym = sym
    return root


_HUFFMAN_ROOT = _build_huffman_root()


class HpackError(ValueError):
    """Raised on malformed HPACK header blocks or invalid Huffman padding."""


def huffman_decode(data: bytes) -> bytes:
    """Decode RFC 7541 Appendix B Huffman-encoded bytes with strict EOS/padding checks."""
    out = bytearray()
    node = _HUFFMAN_ROOT
    bits_since_sym = 0
    all_ones_since_sym = True
    for byte in data:
        for shift in range(7, -1, -1):
            bit = (byte >> shift) & 1
            bits_since_sym += 1
            if bit == 0:
                all_ones_since_sym = False
                nxt = node.left
            else:
                nxt = node.right
            if nxt is None:
                # Reached EOS prefix or invalid branch
                raise HpackError("Invalid Huffman code or embedded EOS symbol")
            node = nxt
            if node.sym >= 0:
                out.append(node.sym)
                node = _HUFFMAN_ROOT
                bits_since_sym = 0
                all_ones_since_sym = True
    if bits_since_sym > 7 or (bits_since_sym > 0 and not all_ones_since_sym):
        raise HpackError(
            f"Invalid Huffman trailing padding: {bits_since_sym} bits, all_ones={all_ones_since_sym}"
        )
    return bytes(out)


def huffman_encode(data: bytes) -> bytes:
    """Encode bytes using RFC 7541 Appendix B Huffman table with 1-bit EOS padding."""
    out = bytearray()
    acc = 0
    acc_bits = 0
    for b in data:
        code = _HUFFMAN_CODES[b]
        nbits = _HUFFMAN_LENS[b]
        acc = (acc << nbits) | code
        acc_bits += nbits
        while acc_bits >= 8:
            acc_bits -= 8
            out.append((acc >> acc_bits) & 0xFF)
            acc &= (1 << acc_bits) - 1
    if acc_bits > 0:
        pad = 8 - acc_bits
        out.append(((acc << pad) | ((1 << pad) - 1)) & 0xFF)
    return bytes(out)


def _decode_hpack_int(buf: bytes, pos: int, prefix_bits: int) -> tuple[int, int]:
    if pos >= len(buf):
        raise HpackError("Truncated HPACK integer")
    mask = (1 << prefix_bits) - 1
    val = buf[pos] & mask
    pos += 1
    if val < mask:
        return val, pos
    shift = 0
    while True:
        if pos >= len(buf):
            raise HpackError("Truncated HPACK multi-byte integer")
        b = buf[pos]
        pos += 1
        val += (b & 0x7F) << shift
        if (b & 0x80) == 0:
            return val, pos
        shift += 7
        if shift > 63:
            raise HpackError("HPACK integer overflow")


def _encode_hpack_int(val: int, prefix_bits: int, prefix_mask: int = 0) -> bytes:
    max_prefix = (1 << prefix_bits) - 1
    if val < max_prefix:
        return bytes([prefix_mask | val])
    out = bytearray([prefix_mask | max_prefix])
    val -= max_prefix
    while val >= 128:
        out.append((val & 0x7F) | 0x80)
        val >>= 7
    out.append(val)
    return bytes(out)


def _decode_hpack_string(buf: bytes, pos: int) -> tuple[str, int]:
    if pos >= len(buf):
        raise HpackError("Truncated HPACK string header")
    is_huff = bool(buf[pos] & 0x80)
    length, pos = _decode_hpack_int(buf, pos, 7)
    if pos + length > len(buf):
        raise HpackError(f"HPACK string length {length} exceeds buffer")
    raw = buf[pos : pos + length]
    pos += length
    if is_huff:
        raw = huffman_decode(raw)
    return raw.decode("utf-8", errors="replace"), pos


def _encode_hpack_string(text: str) -> bytes:
    raw = text.encode("utf-8")
    return _encode_hpack_int(len(raw), 7, 0x00) + raw


class HpackDecoder:
    """Complete RFC 7541 HPACK decoder maintaining dynamic table state per HTTP/2 connection."""

    def __init__(self, max_table_size: int = 4096) -> None:
        self.max_table_size = max_table_size
        self.dynamic_table: list[tuple[str, str]] = []
        self.dynamic_size = 0

    def _entry_size(self, name: str, value: str) -> int:
        return len(name.encode("utf-8")) + len(value.encode("utf-8")) + 32

    def _evict(self) -> None:
        while self.dynamic_size > self.max_table_size and self.dynamic_table:
            old_name, old_val = self.dynamic_table.pop()
            self.dynamic_size -= self._entry_size(old_name, old_val)

    def _add_dynamic(self, name: str, value: str) -> None:
        sz = self._entry_size(name, value)
        if sz > self.max_table_size:
            self.dynamic_table.clear()
            self.dynamic_size = 0
            return
        self.dynamic_table.insert(0, (name, value))
        self.dynamic_size += sz
        self._evict()

    def _lookup(self, index: int) -> tuple[str, str]:
        if index <= 0:
            raise HpackError(f"Illegal HPACK table index {index}")
        if index < len(HPACK_STATIC_TABLE):
            return HPACK_STATIC_TABLE[index]
        dyn_idx = index - len(HPACK_STATIC_TABLE)
        if dyn_idx >= len(self.dynamic_table):
            raise HpackError(
                f"HPACK dynamic index {index} out of bounds (dyn len={len(self.dynamic_table)})"
            )
        return self.dynamic_table[dyn_idx]

    def decode(self, block: bytes) -> list[tuple[str, str]]:
        """Decode an HPACK header block fragment into ordered (name, value) pairs."""
        headers: list[tuple[str, str]] = []
        pos = 0
        end = len(block)
        while pos < end:
            first = block[pos]
            if first & 0x80:
                # Indexed Header Field (1xxxxxxx, 7-bit prefix)
                idx, pos = _decode_hpack_int(block, pos, 7)
                headers.append(self._lookup(idx))
            elif first & 0x40:
                # Literal Header Field with Incremental Indexing (01xxxxxx, 6-bit prefix)
                idx, pos = _decode_hpack_int(block, pos, 6)
                if idx == 0:
                    name, pos = _decode_hpack_string(block, pos)
                else:
                    name, _ = self._lookup(idx)
                value, pos = _decode_hpack_string(block, pos)
                headers.append((name, value))
                self._add_dynamic(name, value)
            elif first & 0x20:
                # Dynamic Table Size Update (001xxxxx, 5-bit prefix)
                new_max, pos = _decode_hpack_int(block, pos, 5)
                self.max_table_size = new_max
                self._evict()
            else:
                # Literal without Indexing (0000xxxx) or Never Indexed (0001xxxx), 4-bit prefix
                idx, pos = _decode_hpack_int(block, pos, 4)
                if idx == 0:
                    name, pos = _decode_hpack_string(block, pos)
                else:
                    name, _ = self._lookup(idx)
                value, pos = _decode_hpack_string(block, pos)
                headers.append((name, value))
        return headers


def encode_hpack_headers(headers: Sequence[tuple[str, str]]) -> bytes:
    """Encode headers using RFC 7541 static index (:status 200) and literal-without-indexing."""
    out = bytearray()
    for name, value in headers:
        lname = name.lower()
        if lname == ":status" and value == "200":
            out.append(0x88)  # Static index 8
        elif lname == ":method" and value == "POST":
            out.append(0x83)  # Static index 3
        elif lname == ":scheme" and value == "http":
            out.append(0x86)  # Static index 6
        elif lname == ":scheme" and value == "https":
            out.append(0x87)  # Static index 7
        else:
            out.append(0x00)  # Literal without indexing, new name
            out.extend(_encode_hpack_string(lname))
            out.extend(_encode_hpack_string(value))
    return bytes(out)


def _pack_h2_frame(frame_type: int, flags: int, stream_id: int, payload: bytes) -> bytes:
    length = len(payload)
    hdr = bytes(
        [
            (length >> 16) & 0xFF,
            (length >> 8) & 0xFF,
            length & 0xFF,
            frame_type & 0xFF,
            flags & 0xFF,
        ]
    )
    return hdr + struct.pack("!I", stream_id & 0x7FFFFFFF) + payload


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError("EOF while reading HTTP/2 stream")
        buf.extend(chunk)
    return bytes(buf)


def _read_h2_frame(sock: socket.socket) -> tuple[int, int, int, bytes]:
    hdr = _recv_exact(sock, 9)
    length = (hdr[0] << 16) | (hdr[1] << 8) | hdr[2]
    frame_type = hdr[3]
    flags = hdr[4]
    stream_id = struct.unpack("!I", hdr[5:9])[0] & 0x7FFFFFFF
    payload = _recv_exact(sock, length) if length > 0 else b""
    return frame_type, flags, stream_id, payload


@dataclass
class CapturedGRPCRequest:
    """Single unary gRPC RPC captured by MockH2GRPCServer."""

    headers: dict[str, str]
    method: str
    path: str
    content_type: str
    te: str
    authorization: str
    ssr_auth: str
    raw_frame: bytes
    decoded_proto: Optional[dict[str, Any]] = None
    proto_tags: set[int] = field(default_factory=set)
    validation_error: Optional[str] = None
    grpc_status_sent: int = 0
    timestamp: float = 0.0


class _DualStackH2Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 128

    def __init__(
        self,
        server_address: tuple[str, int],
        handler_cls,
        *,
        ssl_context: Optional[ssl.SSLContext] = None,
    ) -> None:
        self.address_family = socket.AF_INET6 if ":" in server_address[0] else socket.AF_INET
        self._ssl_context = ssl_context
        super().__init__(server_address, handler_cls)

    def finish_request(self, request, client_address) -> None:
        if self._ssl_context is not None:
            request.settimeout(5.0)
            try:
                tls_conn = self._ssl_context.wrap_socket(request, server_side=True)
            except (ssl.SSLError, OSError):
                try:
                    request.close()
                except OSError:
                    pass
                return
            tls_conn.settimeout(None)
            try:
                self.RequestHandlerClass(tls_conn, client_address, self)
            finally:
                try:
                    tls_conn.close()
                except OSError:
                    pass
        else:
            self.RequestHandlerClass(request, client_address, self)

    def handle_error(self, request, client_address) -> None:
        pass


class MockH2GRPCServer:
    """Pure-stdlib HTTP/2 (h2c or TLS ALPN 'h2' + optional mTLS) mock gRPC Unary server."""

    def __init__(
        self,
        *,
        host: str = "127.0.0.1",
        port: int = 0,
        ssl_context: Optional[ssl.SSLContext] = None,
        grpc_status: int = 0,
        grpc_message: str = "",
        status_sequence: Optional[Sequence[int]] = None,
        expected_single_auth: Optional[Mapping[str, str]] = None,
        expected_group_auth: Optional[Mapping[str, str]] = None,
        auto_validate: bool = True,
    ) -> None:
        self.host = host
        self._req_port = port
        self._ssl_context = ssl_context
        self.grpc_status = grpc_status
        self.grpc_message = grpc_message
        self._status_seq = list(status_sequence) if status_sequence else []
        self._seq_idx = 0
        self.expected_single_auth = dict(expected_single_auth) if expected_single_auth else None
        self.expected_group_auth = dict(expected_group_auth) if expected_group_auth else None
        self.auto_validate = auto_validate

        self.port: int = 0
        self._cond = threading.Condition()
        self._requests: list[CapturedGRPCRequest] = []
        self._server: Optional[_DualStackH2Server] = None
        self._thread: Optional[threading.Thread] = None

    @property
    def scheme(self) -> str:
        return "grpcs" if self._ssl_context is not None else "grpc"

    @property
    def grpc_url(self) -> str:
        return f"{self.scheme}://{format_host_port(self.host, self.port)}"

    def _next_status(self) -> int:
        if self._status_seq:
            idx = min(self._seq_idx, len(self._status_seq) - 1)
            self._seq_idx += 1
            return self._status_seq[idx]
        return self.grpc_status

    def _check_auth(self, authorization: str, ssr_auth: str) -> bool:
        if self.expected_single_auth is None and self.expected_group_auth is None:
            return True
        if "@_@" not in authorization:
            return False
        user, pwd = authorization.split("@_@", 1)
        if ssr_auth.strip() == "group":
            return bool(self.expected_group_auth and self.expected_group_auth.get(user) == pwd)
        return bool(self.expected_single_auth and self.expected_single_auth.get(user) == pwd)

    def start(self) -> "MockH2GRPCServer":
        parent = self

        class Handler(socketserver.BaseRequestHandler):
            def handle(self) -> None:
                sock: socket.socket = self.request
                sock.settimeout(15.0)
                send_lock = threading.Lock()

                def send_frame(ft: int, fl: int, sid: int, payload: bytes) -> None:
                    raw = _pack_h2_frame(ft, fl, sid, payload)
                    with send_lock:
                        sock.sendall(raw)

                try:
                    preface = _recv_exact(sock, len(H2_CLIENT_PREFACE))
                    if preface != H2_CLIENT_PREFACE:
                        return
                    # Send initial server SETTINGS (empty) + generous connection WINDOW_UPDATE
                    send_frame(FT_SETTINGS, 0, 0, b"")
                    send_frame(FT_WINDOW_UPDATE, 0, 0, struct.pack("!I", 1048576))

                    hpack_dec = HpackDecoder()
                    stream_hdr_frags: dict[int, bytearray] = {}
                    stream_headers: dict[int, dict[str, str]] = {}
                    stream_data: dict[int, bytearray] = {}
                    stream_end_stream: set[int] = set()

                    while True:
                        ft, flags, sid, payload = _read_h2_frame(sock)
                        if ft == FT_SETTINGS:
                            if not (flags & FLAG_ACK):
                                send_frame(FT_SETTINGS, FLAG_ACK, 0, b"")
                        elif ft == FT_PING:
                            if not (flags & FLAG_ACK):
                                send_frame(FT_PING, FLAG_ACK, 0, payload[:8])
                        elif ft == FT_WINDOW_UPDATE:
                            continue
                        elif ft == FT_GOAWAY:
                            break
                        elif ft == FT_RST_STREAM:
                            stream_hdr_frags.pop(sid, None)
                            stream_headers.pop(sid, None)
                            stream_data.pop(sid, None)
                            stream_end_stream.discard(sid)
                        elif ft == FT_HEADERS:
                            pos = 0
                            pad_len = 0
                            if flags & FLAG_PADDED:
                                if len(payload) < 1:
                                    raise HpackError("Malformed FT_HEADERS: FLAG_PADDED set on empty payload")
                                pad_len = payload[0]
                                pos += 1
                            if flags & FLAG_PRIORITY:
                                if pos + 5 > len(payload):
                                    raise HpackError("Malformed FT_HEADERS: FLAG_PRIORITY truncated")
                                pos += 5
                            if pos + pad_len > len(payload):
                                raise HpackError(
                                    f"Malformed FT_HEADERS: padding {pad_len} exceeds payload length {len(payload) - pos}"
                                )
                            end = len(payload) - pad_len if pad_len else len(payload)
                            frag = payload[pos:end]
                            stream_hdr_frags.setdefault(sid, bytearray()).extend(frag)
                            stream_data.setdefault(sid, bytearray())
                            if flags & FLAG_END_STREAM:
                                stream_end_stream.add(sid)
                            if flags & FLAG_END_HEADERS:
                                pairs = hpack_dec.decode(bytes(stream_hdr_frags.pop(sid)))
                                hmap = stream_headers.setdefault(sid, {})
                                for k, v in pairs:
                                    hmap[k.lower()] = v
                                if sid in stream_end_stream:
                                    stream_end_stream.discard(sid)
                                    self._finish_stream(
                                        sid,
                                        stream_headers.pop(sid, {}),
                                        bytes(stream_data.pop(sid, b"")),
                                        send_frame,
                                    )
                        elif ft == FT_CONTINUATION:
                            stream_hdr_frags.setdefault(sid, bytearray()).extend(payload)
                            if flags & FLAG_END_HEADERS:
                                pairs = hpack_dec.decode(bytes(stream_hdr_frags.pop(sid)))
                                hmap = stream_headers.setdefault(sid, {})
                                for k, v in pairs:
                                    hmap[k.lower()] = v
                                if sid in stream_end_stream:
                                    stream_end_stream.discard(sid)
                                    self._finish_stream(
                                        sid,
                                        stream_headers.pop(sid, {}),
                                        bytes(stream_data.pop(sid, b"")),
                                        send_frame,
                                    )
                        elif ft == FT_DATA:
                            pos = 0
                            pad_len = 0
                            if flags & FLAG_PADDED:
                                if len(payload) < 1:
                                    raise HpackError("Malformed FT_DATA: FLAG_PADDED set on empty payload")
                                pad_len = payload[0]
                                pos += 1
                            if pos + pad_len > len(payload):
                                raise HpackError(
                                    f"Malformed FT_DATA: padding {pad_len} exceeds payload length {len(payload) - pos}"
                                )
                            end = len(payload) - pad_len if pad_len else len(payload)
                            chunk = payload[pos:end]
                            stream_data.setdefault(sid, bytearray()).extend(chunk)
                            if len(payload) > 0:
                                inc = struct.pack("!I", len(payload))
                                send_frame(FT_WINDOW_UPDATE, 0, 0, inc)
                                if not (flags & FLAG_END_STREAM):
                                    send_frame(FT_WINDOW_UPDATE, 0, sid, inc)
                            if flags & FLAG_END_STREAM:
                                stream_end_stream.discard(sid)
                                self._finish_stream(
                                    sid,
                                    stream_headers.pop(sid, {}),
                                    bytes(stream_data.pop(sid, b"")),
                                    send_frame,
                                )
                except (EOFError, OSError, HpackError):
                    return

            def _finish_stream(
                self,
                sid: int,
                hdrs: dict[str, str],
                raw_frame: bytes,
                send_frame,
            ) -> None:
                method = hdrs.get(":method", "")
                path = hdrs.get(":path", "")
                ct = hdrs.get("content-type", "")
                te = hdrs.get("te", "")
                auth = hdrs.get("authorization", "")
                ssr_auth = hdrs.get("ssr-auth", "")

                decoded_proto = None
                proto_tags: set[int] = set()
                val_err: Optional[str] = None

                if parent.auto_validate:
                    try:
                        proto_bytes = decode_grpc_frame(raw_frame)
                        decoded_proto, proto_tags = validate_stat_request_wire(proto_bytes)
                    except AssertionError as exc:
                        val_err = str(exc)

                with parent._cond:
                    if not parent._check_auth(auth, ssr_auth):
                        status_code = 16
                        msg = "invalid user/group && pass"
                    else:
                        status_code = parent._next_status()
                        msg = parent.grpc_message if status_code != 0 else ""

                    rec = CapturedGRPCRequest(
                        headers=hdrs,
                        method=method,
                        path=path,
                        content_type=ct,
                        te=te,
                        authorization=auth,
                        ssr_auth=ssr_auth,
                        raw_frame=raw_frame,
                        decoded_proto=decoded_proto,
                        proto_tags=proto_tags,
                        validation_error=val_err,
                        grpc_status_sent=status_code,
                        timestamp=time.monotonic(),
                    )
                    parent._requests.append(rec)
                    parent._cond.notify_all()

                if status_code == 0:
                    resp_hdr = encode_hpack_headers(
                        [
                            (":status", "200"),
                            ("content-type", "application/grpc"),
                        ]
                    )
                    resp_data = encode_grpc_frame(encode_response(0, "ok"), compressed=0)
                    trailers = encode_hpack_headers(
                        [
                            ("grpc-status", "0"),
                            ("grpc-message", ""),
                        ]
                    )
                    send_frame(FT_HEADERS, FLAG_END_HEADERS, sid, resp_hdr)
                    send_frame(FT_DATA, 0, sid, resp_data)
                    send_frame(FT_HEADERS, FLAG_END_HEADERS | FLAG_END_STREAM, sid, trailers)
                else:
                    # Trailers-only gRPC error response
                    trailers = encode_hpack_headers(
                        [
                            (":status", "200"),
                            ("content-type", "application/grpc"),
                            ("grpc-status", str(status_code)),
                            ("grpc-message", msg or "unauthenticated"),
                        ]
                    )
                    send_frame(FT_HEADERS, FLAG_END_HEADERS | FLAG_END_STREAM, sid, trailers)

        self._server = _DualStackH2Server(
            (self.host, self._req_port),
            Handler,
            ssl_context=self._ssl_context,
        )
        self.port = self._server.server_address[1]
        self._thread = threading.Thread(
            target=self._server.serve_forever,
            kwargs={"poll_interval": 0.05},
            daemon=True,
        )
        self._thread.start()
        return self

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=3.0)
            self._thread = None

    def get_requests(self) -> list[CapturedGRPCRequest]:
        with self._cond:
            return list(self._requests)

    def clear_requests(self) -> None:
        with self._cond:
            self._requests.clear()

    def wait_for_requests(self, min_count: int = 1, timeout: float = 12.0) -> list[CapturedGRPCRequest]:
        deadline = time.monotonic() + timeout
        with self._cond:
            while len(self._requests) < min_count:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise AssertionError(
                        f"Timed out after {timeout:.1f}s waiting for {min_count} gRPC request(s) "
                        f"on {self.grpc_url}; received {len(self._requests)}"
                    )
                self._cond.wait(timeout=min(remaining, 0.2))
            return list(self._requests)

    def __enter__(self) -> "MockH2GRPCServer":
        return self.start()

    def __exit__(self, exc_type, exc, tb) -> None:
        self.stop()


def send_grpc_unary_request(
    host: str,
    port: int,
    proto_body: bytes,
    *,
    authorization: str = "h1@_@p1",
    ssr_auth: str = "single",
    ssl_context: Optional[ssl.SSLContext] = None,
    server_hostname: Optional[str] = None,
    timeout: float = 5.0,
) -> tuple[dict[str, str], Optional[dict[str, Any]]]:
    """Minimal pure-stdlib HTTP/2 unary gRPC client for harness self-tests."""
    raw_sock = socket.create_connection((host, port), timeout=timeout)
    sock: socket.socket = raw_sock
    try:
        if ssl_context is not None:
            sock = ssl_context.wrap_socket(
                raw_sock,
                server_hostname=server_hostname or host,
            )
            alpn = sock.selected_alpn_protocol()
            if alpn != "h2":
                raise AssertionError(f"Expected ALPN 'h2', negotiated {alpn!r}")
        sock.settimeout(timeout)
        sock.sendall(H2_CLIENT_PREFACE)
        sock.sendall(_pack_h2_frame(FT_SETTINGS, 0, 0, b""))

        scheme = "https" if ssl_context is not None else "http"
        req_hdrs = encode_hpack_headers(
            [
                (":method", "POST"),
                (":scheme", scheme),
                (":path", "/server_status.ServerStatus/Report"),
                (":authority", format_host_port(host, port)),
                ("content-type", "application/grpc"),
                ("te", "trailers"),
                ("authorization", authorization),
                ("ssr-auth", ssr_auth),
            ]
        )
        sock.sendall(_pack_h2_frame(FT_HEADERS, FLAG_END_HEADERS, 1, req_hdrs))
        sock.sendall(_pack_h2_frame(FT_DATA, FLAG_END_STREAM, 1, encode_grpc_frame(proto_body)))

        dec = HpackDecoder()
        resp_headers: dict[str, str] = {}
        resp_data = bytearray()
        while True:
            ft, flags, sid, payload = _read_h2_frame(sock)
            if ft == FT_SETTINGS and not (flags & FLAG_ACK):
                sock.sendall(_pack_h2_frame(FT_SETTINGS, FLAG_ACK, 0, b""))
            elif ft == FT_PING and not (flags & FLAG_ACK):
                sock.sendall(_pack_h2_frame(FT_PING, FLAG_ACK, 0, payload[:8]))
            elif sid == 1 and ft == FT_HEADERS:
                for k, v in dec.decode(payload):
                    resp_headers[k.lower()] = v
                if flags & FLAG_END_STREAM:
                    break
            elif sid == 1 and ft == FT_DATA:
                resp_data.extend(payload)
                if flags & FLAG_END_STREAM:
                    break

        decoded_resp: Optional[dict[str, Any]] = None
        if resp_data:
            inner = decode_grpc_frame(bytes(resp_data))
            decoded_resp, _ = decode_response(inner)
        return resp_headers, decoded_resp
    finally:
        try:
            sock.close()
        except OSError:
            pass
