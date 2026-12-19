"""BLTE (Block Table Encoding) format parser."""

from __future__ import annotations

import hashlib
import struct
import zlib
from io import BytesIO
from typing import TYPE_CHECKING, BinaryIO

import structlog
from pydantic import BaseModel, Field

from cascette_tools.core.types import CompressionMode, EncryptionType
from cascette_tools.formats.base import FormatParser

logger = structlog.get_logger()

try:
    import lz4.block

    has_lz4 = True
except ImportError:
    lz4 = None  # type: ignore[assignment]
    has_lz4 = False

# BLTE '4' (LZ4) stream framing, verified against the Battle.net-Setup
# binary (Ghidra RE 2026-08-18): a 10-byte header (format 0x01, BE32
# compressed total, BE32 decompressed total, block-size exponent k with
# 0x400 <= 2^k <= 0x10000) followed by back-to-back raw LZ4 blocks.
# Non-final blocks decompress to exactly 2^k bytes; matches may reference
# the preceding 64 KiB of output. This replaces the prior single-block
# lz4.block format (4-byte LE size prefix + one block), which matched no
# Blizzard binary.
LZ4_DEFAULT_BLOCK_SIZE = 0x4000
LZ4_DICT_WINDOW = 0x10000
LZ4_HEADER_SIZE = 10
MAX_DECOMPRESSION_SIZE = 1024**3  # 1 GiB


def _compress_lz4_bnl(data: bytes) -> bytes:
    """Compress data into the bnl LZ4 stream framing."""
    if not has_lz4 or lz4 is None:
        raise ValueError("LZ4 support not available - install lz4")

    blocks = bytearray()
    dict_tail = b""
    offset = 0
    while offset < len(data):
        n = min(LZ4_DEFAULT_BLOCK_SIZE, len(data) - offset)
        block = lz4.block.compress(
            data[offset : offset + n], store_size=False, dict=dict_tail
        )
        blocks.extend(block)
        # Maintain the output tail as the dictionary window for the next block.
        dict_tail = (dict_tail + data[offset : offset + n])[-LZ4_DICT_WINDOW:]
        offset += n

    # Empty input produces the header alone (both totals zero).
    exponent = LZ4_DEFAULT_BLOCK_SIZE.bit_length() - 1  # 2^14 = 16 KiB
    return (
        b"\x01"
        + len(blocks).to_bytes(4, "big")
        + len(data).to_bytes(4, "big")
        + bytes([exponent])
        + bytes(blocks)
    )


def _decompress_lz4_bnl(data: bytes) -> bytes:
    """Decompress a bnl-framed LZ4 payload."""
    if not has_lz4 or lz4 is None:
        raise ValueError("LZ4 support not available - install lz4")

    if len(data) < LZ4_HEADER_SIZE:
        raise ValueError("data too short for the 10-byte bnl header")

    if data[0] != 0x01:
        raise ValueError(f"unsupported format byte 0x{data[0]:02X}")

    compressed_total = int.from_bytes(data[1:5], "big")
    decompressed_total = int.from_bytes(data[5:9], "big")
    exponent = data[9]
    if exponent >= 32:
        raise ValueError(f"block-size exponent {exponent} out of range")
    block_size = 1 << exponent
    # RE (DecoderZ::Decode @ lz4decode.cpp:0x8e): 0x400 <= 2^k <= 0x10000.
    if not (0x400 <= block_size <= 0x10000):
        raise ValueError(f"block size 0x{block_size:X} out of range (0x400..=0x10000)")

    if decompressed_total > MAX_DECOMPRESSION_SIZE:
        raise ValueError(f"decompressed size {decompressed_total} exceeds limit")

    if compressed_total + LZ4_HEADER_SIZE != len(data):
        raise ValueError("header compressed total does not match payload size")

    src = data[LZ4_HEADER_SIZE:]
    src_pos = 0
    output = bytearray()

    while len(output) < decompressed_total:
        cap = min(decompressed_total - len(output), block_size)

        # Walk one block's LZ4 token stream to find its input extent. A block
        # ends when its output reaches the cap or its literals end at input
        # end (the framing invariant of the streaming core).
        ip = 0
        block_out = 0
        while True:
            if src_pos + ip >= compressed_total:
                raise ValueError("truncated block stream")
            token = src[src_pos + ip]
            ip += 1

            lit_len = token >> 4
            if lit_len == 15:
                while True:
                    if src_pos + ip >= compressed_total:
                        raise ValueError("truncated literal length")
                    ext = src[src_pos + ip]
                    ip += 1
                    lit_len += ext
                    if ext != 255:
                        break

            if src_pos + ip + lit_len > compressed_total:
                raise ValueError("literals exceed block stream")
            ip += lit_len
            block_out += lit_len
            if block_out > cap:
                raise ValueError("block output exceeds cap")

            if block_out == cap or src_pos + ip == compressed_total:
                break

            # Match part: 2-byte offset + optional length extension.
            if src_pos + ip + 2 > compressed_total:
                raise ValueError("truncated match offset")
            ip += 2
            match_len = token & 0x0F
            if match_len == 15:
                while True:
                    if src_pos + ip >= compressed_total:
                        raise ValueError("truncated match length")
                    ext = src[src_pos + ip]
                    ip += 1
                    match_len += ext
                    if ext != 255:
                        break
            block_out += match_len + 4
            if block_out > cap:
                raise ValueError("block output exceeds cap")

        # Decode with dictionary continuity: matches may reference the
        # preceding 64 KiB of already-produced output.
        dict_tail = bytes(output[-LZ4_DICT_WINDOW:])
        block = src[src_pos : src_pos + ip]
        try:
            decoded = lz4.block.decompress(block, uncompressed_size=cap, dict=dict_tail)
        except Exception as e:
            raise ValueError(f"LZ4 decompression failed: {e}") from e

        if len(decoded) != cap:
            raise ValueError(
                f"block decompressed to {len(decoded)} bytes, expected {cap}"
            )

        output.extend(decoded)
        src_pos += ip

    if src_pos != compressed_total:
        raise ValueError("trailing bytes after the final block")

    return bytes(output)


try:
    from Crypto.Cipher import ARC4, Salsa20  # type: ignore[import-untyped]

    has_crypto = True
    if TYPE_CHECKING:
        # Type stubs for crypto modules when type checking
        from typing import Protocol

        class CipherProtocol(Protocol):
            """Protocol for cipher objects."""

            def decrypt(self, data: bytes) -> bytes: ...

        class Salsa20Module(Protocol):
            """Protocol for Salsa20 module."""

            @staticmethod
            def new(key: bytes, nonce: bytes) -> CipherProtocol: ...

        class ARC4Module(Protocol):
            """Protocol for ARC4 module."""

            @staticmethod
            def new(key: bytes) -> CipherProtocol: ...
except ImportError:
    ARC4 = None  # type: ignore[assignment]
    Salsa20 = None  # type: ignore[assignment]
    has_crypto = False


class _FrameAccumulator:
    """Accumulated output for one BLTE frame level."""

    def __init__(
        self, expected_size: int | None, expected_checksum: bytes | None
    ) -> None:
        self.expected_size = expected_size
        self.expected_checksum = expected_checksum
        self.output = bytearray()


class BLTEChunk(BaseModel):
    """BLTE chunk information."""

    compressed_size: int = Field(description="Compressed size")
    decompressed_size: int = Field(description="Decompressed size")
    checksum: bytes = Field(description="MD5 checksum of compressed data")
    decompressed_checksum: bytes | None = Field(
        default=None,
        description="MD5 checksum of decompressed data (extended format only)",
    )
    compression_mode: CompressionMode = Field(description="Compression mode")
    data: bytes = Field(description="Chunk data")
    encryption_type: EncryptionType | None = Field(
        default=None, description="Encryption type"
    )
    encryption_key_name: bytes | None = Field(
        default=None, description="Encryption key name (8 bytes)"
    )
    encryption_iv: bytes | None = Field(
        default=None, description="Encryption IV (up to 8 bytes)"
    )


class BLTEHeader(BaseModel):
    """BLTE file header."""

    magic: bytes = Field(description="Magic bytes (BLTE)")
    header_size: int = Field(description="Header size")
    flags: int | None = Field(default=None, description="Flags")
    chunk_count: int | None = Field(default=None, description="Number of chunks")

    def is_single_chunk(self) -> bool:
        """Check if this is a single chunk file."""
        return self.header_size == 0


class BLTEFile(BaseModel):
    """Complete BLTE file structure."""

    header: BLTEHeader = Field(description="File header")
    chunks: list[BLTEChunk] = Field(description="Data chunks")


class TACTKeyStore:
    """Simple TACT key store for encryption."""

    def __init__(self):
        self.keys: dict[bytes, bytes] = {}

    def add_key(self, key_name: bytes, key_value: bytes) -> bool:
        """Add a TACT key to the store.

        Duplicate key IDs with the same value are accepted; duplicates with a
        different value are rejected and keep the original key.
        """
        existing = self.keys.get(key_name)
        if existing is not None:
            if existing != key_value:
                logger.warning(
                    "duplicate_tact_key_id_different_value",
                    key_name=key_name.hex(),
                )
                return False
            return True
        self.keys[key_name] = key_value
        return True

    def get_key(self, key_name: bytes) -> bytes | None:
        """Get a TACT key by name."""
        return self.keys.get(key_name)


class BLTEParser(FormatParser[BLTEFile]):
    """Parser for BLTE format."""

    BLTE_MAGIC = b"BLTE"
    ENCRYPTION_KEY_NAME_SIZE = 8

    def __init__(self, key_store: TACTKeyStore | None = None):
        """Initialize parser with optional key store."""
        self.key_store = key_store or TACTKeyStore()

    def parse(self, data: bytes | BinaryIO) -> BLTEFile:
        """Parse BLTE file.

        Args:
            data: Binary data or stream

        Returns:
            Parsed BLTE file
        """
        if isinstance(data, bytes):
            stream = BytesIO(data)
        else:
            stream = data

        # Parse header
        header = self._parse_header(stream)

        # Parse chunks
        chunks = self._parse_chunks(stream, header)

        return BLTEFile(header=header, chunks=chunks)

    def decode(self, data: bytes | BinaryIO) -> bytes:
        """Parse a BLTE file and return the fully decoded payload.

        Convenience over parse() + decompress(). Chunk ``data`` on the
        parsed model is the raw per-mode payload (still zlib- or LZ4-
        compressed for Z/L chunks); this method is the safe way to get
        the original content bytes.

        Args:
            data: BLTE-encoded binary data or stream

        Returns:
            Fully decoded payload (all chunks decompressed, encrypted
            chunks decrypted via the key store)

        Raises:
            ValueError: If parsing or decompression fails, or an encrypted
                chunk has no matching TACT key
        """
        return self.decompress(self.parse(data))

    def _parse_header(self, stream: BinaryIO) -> BLTEHeader:
        """Parse BLTE header."""
        # Check BLTE magic
        magic = stream.read(4)
        if magic != self.BLTE_MAGIC:
            raise ValueError(f"Invalid BLTE magic: {magic}")

        # Read header size
        header_size_bytes = stream.read(4)
        if len(header_size_bytes) != 4:
            raise ValueError("Incomplete header size")
        header_size = struct.unpack(">I", header_size_bytes)[0]

        header = BLTEHeader(magic=magic, header_size=header_size)

        if header_size > 0:
            if header_size < 12:
                raise ValueError(f"Invalid BLTE header size: {header_size}")

            # Multi-chunk file with extended header
            flags_bytes = stream.read(1)
            if len(flags_bytes) != 1:
                raise ValueError("Incomplete flags")
            flags = flags_bytes[0]
            if flags not in (0x0F, 0x10):
                raise ValueError(f"Unknown BLTE header flags: 0x{flags:02X}")

            # Read chunk count (24-bit big-endian)
            chunk_count_bytes = stream.read(3)
            if len(chunk_count_bytes) != 3:
                raise ValueError("Incomplete chunk count")
            chunk_count = struct.unpack(">I", b"\x00" + chunk_count_bytes)[0]
            if chunk_count == 0:
                raise ValueError("Invalid BLTE chunk count: 0")

            header.flags = flags
            header.chunk_count = chunk_count

        return header

    def _parse_chunks(self, stream: BinaryIO, header: BLTEHeader) -> list[BLTEChunk]:
        """Parse chunks from BLTE data."""
        chunks: list[BLTEChunk] = []

        if header.is_single_chunk():
            # Single chunk - read rest of stream
            chunk_data = stream.read()
            chunk = self._parse_single_chunk(chunk_data)
            chunks.append(chunk)
        else:
            # Multi-chunk file - read chunk info table first
            if header.chunk_count is None or header.flags is None:
                raise ValueError("Chunk count or flags not available")

            # Check if this is extended format (0x10) or standard format (0x0F)
            is_extended = header.flags == 0x10

            chunk_infos: list[tuple[int, int, bytes, bytes | None]] = []
            for _ in range(header.chunk_count):
                comp_size_bytes = stream.read(4)
                decomp_size_bytes = stream.read(4)
                checksum_bytes = stream.read(16)

                if (
                    len(comp_size_bytes) != 4
                    or len(decomp_size_bytes) != 4
                    or len(checksum_bytes) != 16
                ):
                    raise ValueError("Incomplete chunk info")

                comp_size = struct.unpack(">I", comp_size_bytes)[0]
                decomp_size = struct.unpack(">I", decomp_size_bytes)[0]
                checksum = checksum_bytes

                # Read decompressed checksum if extended format
                decomp_checksum = None
                if is_extended:
                    decomp_checksum_bytes = stream.read(16)
                    if len(decomp_checksum_bytes) != 16:
                        raise ValueError(
                            "Incomplete decompressed checksum in extended format"
                        )
                    decomp_checksum = decomp_checksum_bytes

                chunk_infos.append((comp_size, decomp_size, checksum, decomp_checksum))

            info_size = 40 if is_extended else 24
            expected_header_size = 12 + header.chunk_count * info_size
            if header.header_size != expected_header_size:
                raise ValueError(
                    f"Invalid BLTE header size: {header.header_size} "
                    f"(expected {expected_header_size})"
                )

            # Read and parse chunks
            for comp_size, decomp_size, checksum, decomp_checksum in chunk_infos:
                chunk_data = stream.read(comp_size)
                if len(chunk_data) != comp_size:
                    raise ValueError(
                        f"Incomplete chunk data: expected {comp_size}, got {len(chunk_data)}"
                    )

                if checksum and checksum != b"\x00" * 16:
                    actual_checksum = hashlib.md5(chunk_data).digest()
                    if actual_checksum != checksum:
                        raise ValueError(
                            "Chunk compressed checksum mismatch: "
                            f"expected {checksum.hex()}, got {actual_checksum.hex()}"
                        )

                chunk = self._parse_chunk(chunk_data, comp_size, decomp_size)
                chunk.checksum = checksum
                chunk.decompressed_checksum = decomp_checksum
                chunks.append(chunk)

        return chunks

    def _parse_single_chunk(self, data: bytes) -> BLTEChunk:
        """Parse single chunk without size info."""
        if not data:
            raise ValueError("Empty chunk data")

        mode_byte = data[0:1]
        chunk_data = data[1:]

        # Check if encrypted
        if mode_byte == CompressionMode.ENCRYPTED.encode():
            return self._parse_encrypted_chunk(chunk_data, len(data), 0)

        # Regular compression
        try:
            compression_mode = CompressionMode(mode_byte.decode())
        except (ValueError, UnicodeDecodeError) as e:
            raise ValueError(f"Unknown compression mode: {mode_byte}") from e

        return BLTEChunk(
            compressed_size=len(data),
            decompressed_size=0,  # Unknown for single chunk
            checksum=b"",
            compression_mode=compression_mode,
            data=chunk_data,
        )

    def _parse_chunk(self, data: bytes, comp_size: int, decomp_size: int) -> BLTEChunk:
        """Parse chunk with known sizes."""
        if not data:
            raise ValueError("Empty chunk data")

        mode_byte = data[0:1]
        chunk_data = data[1:]

        # Check if encrypted
        if mode_byte == CompressionMode.ENCRYPTED.encode():
            return self._parse_encrypted_chunk(chunk_data, comp_size, decomp_size)

        # Regular compression
        try:
            compression_mode = CompressionMode(mode_byte.decode())
        except (ValueError, UnicodeDecodeError) as e:
            raise ValueError(f"Unknown compression mode: {mode_byte}") from e

        return BLTEChunk(
            compressed_size=comp_size,
            decompressed_size=decomp_size,
            checksum=b"",
            compression_mode=compression_mode,
            data=chunk_data,
        )

    def _parse_encrypted_chunk(
        self, data: bytes, comp_size: int, decomp_size: int
    ) -> BLTEChunk:
        """Parse encrypted chunk.

        Wire format after the leading 'E' mode byte (already consumed):
          [0]      key_name_length  (must be 8)
          [1..8]   key_name         (8 bytes)
          [9]      iv_length        (max 8)
          [10..]   iv               (iv_length bytes)
          [10+iv_length]  algorithm ('S' = Salsa20)
          [11+iv_length..] encrypted payload
        """
        # Minimum: key_name_length(1) + key_name(8) + iv_length(1) + algorithm(1) = 11
        if len(data) < 11:
            raise ValueError("Encrypted chunk header too small")

        key_name_length = data[0]
        if key_name_length != self.ENCRYPTION_KEY_NAME_SIZE:
            raise ValueError(
                f"Invalid key_name_length {key_name_length}: must be {self.ENCRYPTION_KEY_NAME_SIZE}"
            )

        key_name = data[1 : 1 + self.ENCRYPTION_KEY_NAME_SIZE]
        iv_length = data[1 + self.ENCRYPTION_KEY_NAME_SIZE]
        if iv_length > 8:
            raise ValueError(f"iv_length {iv_length} exceeds maximum of 8")

        header_end = 1 + self.ENCRYPTION_KEY_NAME_SIZE + 1 + iv_length
        if len(data) < header_end + 1:
            raise ValueError(
                "Encrypted chunk header truncated (missing algorithm byte)"
            )

        iv = data[1 + self.ENCRYPTION_KEY_NAME_SIZE + 1 : header_end]
        # Zero-pad IV to 8 bytes (agent behaviour: read into zero-initialised buffer)
        iv = iv.ljust(8, b"\x00")

        algorithm_byte = data[header_end]
        try:
            encryption_type = EncryptionType(algorithm_byte)
        except ValueError as e:
            raise ValueError(
                f"Unknown encryption algorithm: {algorithm_byte:02x}"
            ) from e

        encrypted_data = data[header_end + 1 :]

        return BLTEChunk(
            compressed_size=comp_size,
            decompressed_size=decomp_size,
            checksum=b"",
            compression_mode=CompressionMode.ENCRYPTED,
            data=encrypted_data,
            encryption_type=encryption_type,
            encryption_key_name=key_name,
            encryption_iv=iv,
        )

    def decompress(self, obj: BLTEFile) -> bytes:
        """Decompress BLTE file.

        Args:
            obj: Parsed BLTE file

        Returns:
            Decompressed data
        """
        result = BytesIO()

        for i, chunk in enumerate(obj.chunks):
            try:
                decompressed = self._decompress_chunk(chunk)
                result.write(decompressed)
            except Exception as e:
                raise ValueError(f"Failed to decompress chunk {i}: {e}") from e

        return result.getvalue()

    def _decompress_chunk(self, chunk: BLTEChunk) -> bytes:
        """Decompress individual chunk."""
        data = chunk.data

        # Handle encryption first
        if chunk.compression_mode == CompressionMode.ENCRYPTED:
            data = self._decrypt_chunk(chunk)
            # After decryption, parse inner compression type
            if len(data) == 0:
                return b""

            inner_mode_byte = data[0:1]
            try:
                compression_mode = CompressionMode(inner_mode_byte.decode())
            except (ValueError, UnicodeDecodeError) as e:
                raise ValueError(
                    f"Unknown inner compression mode: {inner_mode_byte}"
                ) from e

            data = data[1:]  # Skip compression type byte
        else:
            compression_mode = chunk.compression_mode

        # Decompress based on compression mode
        result = self._decompress_block_data(compression_mode, data)

        if chunk.decompressed_size > 0 and len(result) != chunk.decompressed_size:
            raise ValueError(
                f"Chunk decompressed size mismatch: expected "
                f"{chunk.decompressed_size}, got {len(result)}"
            )
        if (
            chunk.decompressed_checksum
            and chunk.decompressed_checksum != b"\x00" * 16
        ):
            actual = hashlib.md5(result).digest()
            if actual != chunk.decompressed_checksum:
                raise ValueError(
                    "Chunk decompressed checksum mismatch: expected "
                    f"{chunk.decompressed_checksum.hex()}, got {actual.hex()}"
                )
        return result

    def _decrypt_chunk(self, chunk: BLTEChunk) -> bytes:
        """Decrypt an encrypted chunk using TACT keys."""
        if not has_crypto:
            raise ValueError("Encryption support not available - install pycryptodome")

        if not chunk.encryption_key_name:
            raise ValueError("No encryption key name provided")

        # Get encryption key from key store
        key = self.key_store.get_key(chunk.encryption_key_name)
        if not key:
            raise ValueError(
                f"Encryption key not found: {chunk.encryption_key_name.hex()}"
            )

        iv = chunk.encryption_iv or b"\x00" * 8

        # Decrypt based on encryption type
        if chunk.encryption_type == EncryptionType.SALSA20:
            return self._decrypt_salsa20(chunk.data, key, iv)
        elif chunk.encryption_type == EncryptionType.ARC4:
            return self._decrypt_arc4(chunk.data, key)
        else:
            raise ValueError(f"Unsupported encryption type: {chunk.encryption_type}")

    def _decrypt_salsa20(self, data: bytes, key: bytes, iv: bytes) -> bytes:
        """Decrypt using Salsa20 stream cipher.

        The IV comes from the 'E' block header (not prepended to the ciphertext).
        Key is 16 bytes, doubled to 32 bytes for Salsa20's 256-bit key schedule
        (Tau constant: "expand 16-byte k").
        """
        if not has_crypto or Salsa20 is None:
            raise ValueError("Crypto support not available - install pycryptodome")
        if len(key) == 0 or len(key) > 16:
            raise ValueError("Salsa20 key must be 1..=16 bytes")
        key = key.ljust(16, b"\x00")

        nonce = iv[:8].ljust(8, b"\x00")

        # Expand 16-byte key to 32 bytes (matches agent's key doubling)
        full_key = key * 2

        # Type ignore for optional crypto dependency - cipher type is dynamic
        cipher = Salsa20.new(key=full_key, nonce=nonce)  # type: ignore[attr-defined]
        return cipher.decrypt(data)  # type: ignore[no-any-return]

    def _decrypt_arc4(self, data: bytes, key: bytes) -> bytes:
        """Decrypt using ARC4 stream cipher."""
        if not has_crypto or ARC4 is None:
            raise ValueError("Crypto support not available - install pycryptodome")
        if len(key) == 0 or len(key) > 16:
            raise ValueError("ARC4 key must be 1..=16 bytes")
        key = key.ljust(16, b"\x00")
        # Type ignore for optional crypto dependency - cipher type is dynamic
        cipher = ARC4.new(key)  # type: ignore[attr-defined]
        return cipher.decrypt(data)  # type: ignore[no-any-return]

    def _decompress_block_data(
        self, compression_mode: CompressionMode, data: bytes
    ) -> bytes:
        """Decompress a single block based on compression type."""
        if compression_mode == CompressionMode.NONE:
            return data
        elif compression_mode == CompressionMode.ZLIB:
            try:
                return zlib.decompress(data)
            except zlib.error as e:
                raise ValueError(f"ZLIB decompression failed: {e}") from e
        elif compression_mode == CompressionMode.LZ4:
            return _decompress_lz4_bnl(data)
        elif compression_mode == CompressionMode.FRAME:
            return self._decompress_frame(data)
        else:
            raise ValueError(f"Unsupported compression mode: {compression_mode}")

    def _decompress_frame(self, data: bytes) -> bytes:
        """Decompress frame-compressed data.

        A BLTE 'F' chunk payload is a complete inner BLTE container. Nested
        frames are expanded iteratively with no artificial depth limit.
        Legacy 3-byte-length frame streams are also accepted.
        """
        if data.startswith(self.BLTE_MAGIC):
            return self._decompress_blte_frame_iterative(data)

        # Legacy frame stream: frame_size(3 LE) + type(1) + frame_data.
        offset = 0
        result = bytearray()

        while offset < len(data):
            if offset + 4 > len(data):
                break

            frame_size = int.from_bytes(data[offset : offset + 3], "little")
            if frame_size < 1:
                raise ValueError("Invalid frame size: 0")
            offset += 3

            frame_comp_type = data[offset : offset + 1]
            offset += 1

            if offset + frame_size - 1 > len(data):
                raise ValueError("Truncated frame data")
            frame_data = data[offset : offset + frame_size - 1]
            offset += frame_size - 1

            try:
                frame_compression_mode = CompressionMode(frame_comp_type.decode())
            except (ValueError, UnicodeDecodeError) as e:
                raise ValueError(
                    f"Unknown frame compression type: {frame_comp_type}"
                ) from e

            decompressed = self._decompress_block_data(
                frame_compression_mode, frame_data
            )
            result.extend(decompressed)

        return bytes(result)

    def _decompress_blte_frame_iterative(self, data: bytes) -> bytes:
        """Expand a BLTE frame payload and any nested frames iteratively."""
        inner = self.parse(data)

        # Work items are ("chunk", BLTEChunk) or ("end_frame", None).
        work: list[tuple[str, BLTEChunk | None]] = [
            ("chunk", chunk) for chunk in reversed(inner.chunks)
        ]
        accumulators: list[_FrameAccumulator] = [_FrameAccumulator(None, None)]

        def finalize(accum: _FrameAccumulator) -> bytes:
            output = bytes(accum.output)
            if (
                accum.expected_size is not None
                and len(output) != accum.expected_size
            ):
                raise ValueError(
                    f"Frame decompressed size mismatch: expected "
                    f"{accum.expected_size}, got {len(output)}"
                )
            if (
                accum.expected_checksum
                and accum.expected_checksum != b"\x00" * 16
            ):
                actual = hashlib.md5(output).digest()
                if actual != accum.expected_checksum:
                    raise ValueError(
                        "Frame decompressed checksum mismatch: expected "
                        f"{accum.expected_checksum.hex()}, got {actual.hex()}"
                    )
            return output

        while work:
            kind, chunk = work.pop()
            if kind == "chunk":
                assert chunk is not None
                if chunk.compression_mode == CompressionMode.FRAME:
                    nested = self.parse(chunk.data)
                    expected_size = (
                        chunk.decompressed_size if chunk.decompressed_size > 0 else None
                    )
                    accumulators.append(
                        _FrameAccumulator(
                            expected_size, chunk.decompressed_checksum
                        )
                    )
                    work.append(("end_frame", None))
                    for nested_chunk in reversed(nested.chunks):
                        work.append(("chunk", nested_chunk))
                else:
                    decompressed = self._decompress_chunk(chunk)
                    buf = accumulators[-1].output
                    if len(buf) + len(decompressed) > MAX_DECOMPRESSION_SIZE:
                        raise ValueError("Decompressed size exceeds limit")
                    buf.extend(decompressed)
            else:
                frame_output = finalize(accumulators.pop())
                buf = accumulators[-1].output
                if len(buf) + len(frame_output) > MAX_DECOMPRESSION_SIZE:
                    raise ValueError("Decompressed size exceeds limit")
                buf.extend(frame_output)

        return finalize(accumulators.pop())

    def build(self, obj: BLTEFile) -> bytes:
        """Build BLTE binary data from file structure.

        Args:
            obj: BLTE file structure

        Returns:
            Binary BLTE data
        """
        result = BytesIO()

        # Write magic
        result.write(self.BLTE_MAGIC)

        # Write header size
        result.write(struct.pack(">I", obj.header.header_size))

        # Write extended header if multi-chunk
        if not obj.header.is_single_chunk():
            if obj.header.flags is None or obj.header.chunk_count is None:
                raise ValueError("Multi-chunk file missing flags or chunk count")

            result.write(struct.pack("B", obj.header.flags))
            result.write(struct.pack(">I", obj.header.chunk_count)[1:])  # 24-bit

            # Check if this is extended format
            is_extended = obj.header.flags == 0x10

            # Write chunk info table
            for chunk in obj.chunks:
                result.write(struct.pack(">I", chunk.compressed_size))
                result.write(struct.pack(">I", chunk.decompressed_size))
                result.write(chunk.checksum)

                # Write decompressed checksum if extended format
                if is_extended:
                    if chunk.decompressed_checksum is None:
                        # If no decompressed checksum provided, write zeros
                        result.write(b"\x00" * 16)
                    else:
                        result.write(chunk.decompressed_checksum)

        # Write chunk data
        for chunk in obj.chunks:
            result.write(chunk.compression_mode.encode())

            if chunk.compression_mode == CompressionMode.ENCRYPTED:
                if chunk.encryption_type is None or chunk.encryption_key_name is None:
                    raise ValueError("Encrypted chunk missing encryption info")
                # Wire format: key_name_length(1) + key_name(8) + iv_length(1) + iv + algorithm(1)
                iv = chunk.encryption_iv or b"\x00" * 8
                iv_trimmed = (
                    iv.rstrip(b"\x00") or b"\x00"
                )  # keep at least 1 byte if all zero
                result.write(
                    struct.pack("B", self.ENCRYPTION_KEY_NAME_SIZE)
                )  # key_name_length = 8
                result.write(chunk.encryption_key_name)
                result.write(struct.pack("B", len(iv_trimmed)))  # iv_length
                result.write(iv_trimmed)
                result.write(struct.pack("B", chunk.encryption_type.value))  # algorithm

            result.write(chunk.data)

        return result.getvalue()


class BLTEBuilder:
    """Builder for BLTE format files."""

    def __init__(self):
        """Initialize BLTE builder."""
        pass

    def build(self, obj: BLTEFile) -> bytes:
        """Build BLTE file from object.

        Args:
            obj: BLTE file object to build

        Returns:
            Binary BLTE data
        """
        # Use the existing build logic from BLTEParser
        parser = BLTEParser()
        return parser.build(obj)

    @classmethod
    def create_single_chunk(
        cls, data: bytes, compression: CompressionMode = CompressionMode.NONE
    ) -> BLTEFile:
        """Create a single chunk BLTE file.

        Args:
            data: Raw data to encode
            compression: Compression mode to use

        Returns:
            BLTE file object
        """
        # Compress data based on mode
        compressed_data: bytes = data
        if compression == CompressionMode.ZLIB:
            compressed_data = zlib.compress(data)
        elif compression == CompressionMode.LZ4:
            compressed_data = _compress_lz4_bnl(data)

        # For Frame chunks the payload is an inner BLTE container; its
        # decompressed size is the inner decoded output, not payload length.
        decompressed_size = len(data)
        if compression == CompressionMode.FRAME:
            decompressed_size = len(BLTEParser().decode(data))

        # Create chunk
        chunk = BLTEChunk(
            compressed_size=len(compressed_data),
            decompressed_size=decompressed_size,
            checksum=hashlib.new(
                "md5", compression.encode() + compressed_data
            ).digest(),  # BLTE spec checksum
            compression_mode=compression,
            data=compressed_data,
        )

        # Create header for single chunk
        header = BLTEHeader(
            magic=b"BLTE",
            header_size=0,  # Single chunk indicator
            flags=None,
            chunk_count=None,
        )

        return BLTEFile(header=header, chunks=[chunk])

    @classmethod
    def create_multi_chunk(
        cls, chunks: list[tuple[bytes, CompressionMode]]
    ) -> BLTEFile:
        """Create a multi-chunk BLTE file.

        Args:
            chunks: List of (data, compression_mode) tuples

        Returns:
            BLTE file object
        """
        import hashlib

        blte_chunks: list[BLTEChunk] = []
        for data, compression in chunks:
            # Compress data based on mode
            compressed_data: bytes = data
            if compression == CompressionMode.ZLIB:
                compressed_data = zlib.compress(data)
            elif compression == CompressionMode.LZ4:
                compressed_data = _compress_lz4_bnl(data)

            decompressed_size = len(data)
            if compression == CompressionMode.FRAME:
                decompressed_size = len(BLTEParser().decode(data))

            # Create chunk
            # compressed_size includes the 1-byte mode prefix written by build()
            chunk = BLTEChunk(
                compressed_size=len(compressed_data) + 1,
                decompressed_size=decompressed_size,
                checksum=hashlib.new(
                    "md5", compression.encode() + compressed_data
                ).digest(),  # BLTE spec checksum
                compression_mode=compression,
                data=compressed_data,
            )
            blte_chunks.append(chunk)

        # Calculate header size: 8 (magic + header_size) + 4 (flags + chunk_count) + (24 bytes per chunk)
        # The on-disk header_size includes the 8-byte BLTE preamble
        header_size = 12 + len(chunks) * 24

        # Create header for multi-chunk
        header = BLTEHeader(
            magic=b"BLTE",
            header_size=header_size,
            flags=0x0F,  # Standard flags for multi-chunk
            chunk_count=len(chunks),
        )

        return BLTEFile(header=header, chunks=blte_chunks)

    @classmethod
    def create_multi_chunk_extended(
        cls, chunks: list[tuple[bytes, CompressionMode]]
    ) -> BLTEFile:
        """Create a multi-chunk BLTE file with extended format (0x10).

        Extended format includes MD5 checksums for both compressed and decompressed data.

        Args:
            chunks: List of (data, compression_mode) tuples

        Returns:
            BLTE file object with extended format
        """
        import hashlib

        blte_chunks: list[BLTEChunk] = []
        for data, compression in chunks:
            # Compress data based on mode
            compressed_data: bytes = data
            if compression == CompressionMode.ZLIB:
                compressed_data = zlib.compress(data)
            elif compression == CompressionMode.LZ4:
                compressed_data = _compress_lz4_bnl(data)

            decompressed_payload = data
            if compression == CompressionMode.FRAME:
                decompressed_payload = BLTEParser().decode(data)
            # Create chunk with both checksums
            # compressed_size includes the 1-byte mode prefix written by build()
            chunk = BLTEChunk(
                compressed_size=len(compressed_data) + 1,
                decompressed_size=len(decompressed_payload),
                checksum=hashlib.new(
                    "md5", compression.encode() + compressed_data
                ).digest(),  # BLTE spec checksum
                decompressed_checksum=hashlib.new(
                    "md5", decompressed_payload
                ).digest(),
                compression_mode=compression,
                data=compressed_data,
            )
            blte_chunks.append(chunk)

        # Calculate header size: 8 (magic + header_size) + 4 (flags + chunk_count) + (40 bytes per chunk)
        # The on-disk header_size includes the 8-byte BLTE preamble
        header_size = 12 + len(chunks) * 40

        # Create header for multi-chunk extended format
        header = BLTEHeader(
            magic=b"BLTE",
            header_size=header_size,
            flags=0x10,  # Extended flags for multi-chunk
            chunk_count=len(chunks),
        )

        return BLTEFile(header=header, chunks=blte_chunks)


def decompress_blte(data: bytes, key_store: TACTKeyStore | None = None) -> bytes:
    """Convenience function to decompress BLTE data.

    Args:
        data: BLTE-encoded data
        key_store: Optional TACT key store for encrypted chunks

    Returns:
        Decompressed data
    """
    parser = BLTEParser(key_store)
    obj = parser.parse(data)
    return parser.decompress(obj)


def is_blte(data: bytes) -> bool:
    """Check if data appears to be BLTE-encoded.

    Args:
        data: Data to check

    Returns:
        True if data starts with BLTE magic
    """
    return len(data) >= 4 and data[:4] == b"BLTE"
