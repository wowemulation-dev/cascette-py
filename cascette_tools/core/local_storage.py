"""Local CASC storage implementation matching Battle.net structure.

This module implements the official CASC directory structure:
- Data/data/ - Local CASC archives (bucket-based)
- Data/indices/ - CDN archive indices
- Data/config/ - Configuration files
- Data/shmem/ - Shared memory files

Key concepts:
1. 16 hash buckets (0x00-0x0F): XOR-fold of first 9 encoding key bytes
2. Index files (.idx): Map 9-byte truncated keys to archive locations
3. Data files (.data): Sequential content storage
"""

from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import structlog

from cascette_tools.core.integrity import IntegrityError
from cascette_tools.crypto.jenkins import hashlittle, hashlittle2

logger = structlog.get_logger()


# CASC directory constants
DATA_DIR = "data"
INDICES_DIR = "indices"
CONFIG_DIR = "config"
SHMEM_DIR = "shmem"
ECACHE_DIR = "ecache"
# Local file header size (30 bytes) preceding each BLTE entry in data files,
# and the 480-byte segment header (16 reconstruction headers, one per bucket).
# Verified against a client-written 1.13.2.31650 store: each entry is
# [30-byte LocalHeader][BLTE payload], and the IDX encoded_size INCLUDES the
# 30-byte header (idx size 13061932 = 30 + 13061902-byte payload).
LOCAL_HEADER_SIZE = 0x1E  # 30 bytes
SEGMENT_HEADER_SIZE = 0x1E0  # 480 bytes

# Jenkins hash seed for LocalHeader checksum_a (matching
# tact::containerhandler::ValidateLocalFileHeader).
CHECKSUM_A_SEED = 0x3D6BE971

# Lookup table for checksum_b phase-2 XOR mask. Extracted from
# WoW.exe 1.13.2.31650 at 0x14217D690; indexed by (global_offset + 0x1E) & 0xF.
CHECKSUM_B_LUT = [
    0x049396B8,
    0x72A82A9B,
    0xEE626CCA,
    0x9917754F,
    0x15DE40B1,
    0xF5A8A9B6,
    0x421EAC7E,
    0xA9D55C9A,
    0x317FD40C,
    0x04FAF80D,
    0x3D6BE971,
    0x52933CFD,
    0x27F64B7D,
    0xC6F5C11B,
    0xD5757E3A,
    0x6C388745,
]


@dataclass
class LocalFileHeader:
    """30-byte local file header preceding each BLTE entry in data files.

    Layout (matches cascette-rs LocalHeader and Agent.exe writes):
    - 0x00: 16 bytes — encoding key (full 16 bytes reversed; the client
      stores the complete reversed key, verified byte-identical against a
      client-written entry)
    - 0x10: 4 bytes — encoded_size LE (includes this 30-byte header)
    - 0x14: 2 bytes — flags (1 = normal entry)
    - 0x16: 4 bytes — checksum_a (Jenkins hash of bytes 0..22, seed 0x3D6BE971)
    - 0x1A: 4 bytes — checksum_b (XOR accumulation + LUT mask)
    """

    encoding_key: bytes  # 16 bytes, reversed byte order
    encoded_size: int  # total entry size including the 30-byte header
    flags: int = 1
    checksum_a: int = 0
    checksum_b: int = 0

    @classmethod
    def new(
        cls,
        encoding_key: bytes,
        encoded_size: int,
        global_offset: int,
        flags: int = 0,
    ) -> LocalFileHeader:
        """Create a header, computing both checksums.

        Args:
            encoding_key: Full 16-byte encoding key (stored reversed)
            encoded_size: Total entry size including this 30-byte header
            global_offset: Byte position of this header across all data files
            flags: 0 for normal data entries, 1 for segment reconstruction
                headers (verified against a client-written 1.13.2.31650
                store: 614/632 data-entry headers carry flags=0)
        """
        reversed_key = encoding_key[::-1]
        header = cls(
            encoding_key=reversed_key,
            encoded_size=encoded_size,
            flags=flags,
            checksum_a=0,
            checksum_b=0,
        )
        # checksum_a must be computed first (bytes 0x16-0x19 are read during
        # checksum_b accumulation).
        header.checksum_a = cls.compute_checksum_a(header.to_bytes())
        header.checksum_b = cls.compute_checksum_b(header.to_bytes(), global_offset)
        return header

    def to_bytes(self) -> bytes:
        """Serialize the 30-byte header."""
        return (
            self.encoding_key[:16].ljust(16, b"\x00")
            + struct.pack("<I", self.encoded_size)
            + struct.pack("<H", self.flags)
            + struct.pack("<I", self.checksum_a)
            + struct.pack("<I", self.checksum_b)
        )

    @classmethod
    def from_bytes(cls, data: bytes) -> LocalFileHeader:
        """Parse a 30-byte header."""
        if len(data) < LOCAL_HEADER_SIZE:
            raise ValueError(
                f"Local file header too small: {len(data)} < {LOCAL_HEADER_SIZE}"
            )
        return cls(
            encoding_key=data[0x00:0x10],
            encoded_size=struct.unpack("<I", data[0x10:0x14])[0],
            flags=struct.unpack("<H", data[0x14:0x16])[0],
            checksum_a=struct.unpack("<I", data[0x16:0x1A])[0],
            checksum_b=struct.unpack("<I", data[0x1A:0x1E])[0],
        )

    def original_encoding_key(self) -> bytes:
        """Recover the full 16-byte key from the reversed field."""
        return self.encoding_key[::-1]

    @staticmethod
    def compute_checksum_a(header_bytes: bytes) -> int:
        """checksum_a: Jenkins hash of bytes 0..22 with seed 0x3D6BE971."""
        return hashlittle(header_bytes[:0x16], CHECKSUM_A_SEED) & 0xFFFFFFFF

    @staticmethod
    def compute_checksum_b(header_bytes: bytes, global_offset: int) -> int:
        """checksum_b: XOR accumulation + LUT-derived mask.

        Phase 1: XOR-accumulate bytes 0..26 into a 4-byte register,
        rotating by (global_offset + i) & 3.
        Phase 2: mask = LUT[(global_offset + 0x1E) & 0xF] ^ (global_offset + 0x1E);
        result[j] = accum[j] ^ mask[j] for the rotation of (global_offset + 0x1A).
        """
        accum = [0, 0, 0, 0]
        for i, byte in enumerate(header_bytes[:0x1A]):
            accum[(global_offset + i) & 3] ^= byte

        offset_plus_header = (global_offset + LOCAL_HEADER_SIZE) & 0xFFFFFFFF
        lut_index = offset_plus_header & 0xF
        mask_u32 = (CHECKSUM_B_LUT[lut_index] ^ offset_plus_header) & 0xFFFFFFFF
        mask = struct.pack("<I", mask_u32)

        result = bytearray(4)
        for i in range(4):
            j = (global_offset + 0x1A + i) & 3
            result[i] = accum[j] ^ mask[j]
        return int.from_bytes(bytes(result), "little")

    def validate_checksums(self, base_offset: int) -> bool:
        """Validate both checksum fields against the header contents."""
        raw = self.to_bytes()
        expected_a = self.compute_checksum_a(raw)
        expected_b = self.compute_checksum_b(raw, base_offset)
        return self.checksum_a == expected_a and self.checksum_b == expected_b


def generate_segment_key(
    path_hash: bytes, segment_count: int, target_bucket: int
) -> bytes:
    """Generate a 16-byte key for a segment reconstruction header.

    Starts from the 16-byte path hash, encodes the segment count in bytes
    [1] and [2] (big-endian), then brute-forces byte [0] until the first
    9 bytes hash to the target bucket with seed 1.
    """
    key = bytearray(path_hash)
    key[1] = segment_count & 0xFF
    key[2] = (segment_count >> 8) & 0xFF
    for probe in range(0x100):
        key[0] = probe
        if compute_bucket(bytes(key[:9]), seed=1) == target_bucket:
            return bytes(key)
    key[0] = 0
    return bytes(key)


def build_segment_header(segment_index: int, path_hash: bytes) -> bytes:
    """Build the 480-byte segment header (16 reconstruction headers).

    One 30-byte LocalHeader per KMT bucket, each with a generated key that
    hashes to its bucket index (seed 1), encoded_size = 0x1E (the header
    size itself), and valid checksums.
    """
    seg_base = segment_index * (1 << 30)
    enc_size = LOCAL_HEADER_SIZE
    parts = []
    for bucket in range(16):
        key = generate_segment_key(path_hash, segment_index, bucket)
        global_offset = seg_base + bucket * LOCAL_HEADER_SIZE
        header = LocalFileHeader.new(key, enc_size, global_offset, flags=1)
        parts.append(header.to_bytes())
    return b"".join(parts)


@dataclass
class LocalIndexEntry:
    """Entry in a local index file (18-byte format).

    Format:
    - 9 bytes: Truncated encoding key
    - 5 bytes: Archive location (1 byte high + 4 bytes packed)
    - 4 bytes: Size (little-endian)
    """

    key: bytes  # 9 bytes truncated encoding key
    archive_id: int  # Archive file number
    archive_offset: int  # Offset within archive
    size: int  # Content size

    def to_bytes(self) -> bytes:
        """Serialize entry to 18 bytes."""
        # Key (9 bytes)
        key_bytes = self.key[:9].ljust(9, b"\x00")

        # Archive location (5 bytes)
        # High byte: upper bits of archive_id
        index_high = (self.archive_id >> 2) & 0xFF
        # Low 4 bytes: lower 2 bits of archive_id in top 2 bits + 30-bit offset
        archive_low = self.archive_id & 0x03
        index_low = (archive_low << 30) | (self.archive_offset & 0x3FFFFFFF)

        # Pack as big-endian
        location_bytes = struct.pack(">B", index_high) + struct.pack(">I", index_low)

        # Size (4 bytes, little-endian)
        size_bytes = struct.pack("<I", self.size)

        return key_bytes + location_bytes + size_bytes

    @classmethod
    def from_bytes(cls, data: bytes) -> LocalIndexEntry:
        """Parse entry from 18 bytes."""
        if len(data) < 18:
            raise ValueError(f"Entry data too small: {len(data)} < 18")

        key = data[:9]

        # Parse archive location (5 bytes)
        index_high = data[9]
        index_low = struct.unpack(">I", data[10:14])[0]

        # Extract archive ID and offset
        archive_id = (index_high << 2) | (index_low >> 30)
        archive_offset = index_low & 0x3FFFFFFF

        # Parse size (little-endian)
        size = struct.unpack("<I", data[14:18])[0]

        return cls(
            key=key, archive_id=archive_id, archive_offset=archive_offset, size=size
        )


@dataclass
class UpdateEntry:
    """Entry in the update section of a V7 index file (24-byte format).

    The update section uses an LSM-tree structure with 512-byte pages.
    Each entry is 24 bytes:
    - 4 bytes: Hash guard (LE) — hashlittle(entry_bytes[4:24], 0) | 0x80000000
    - 9 bytes: Truncated encoding key
    - 5 bytes: Archive location (same packing as LocalIndexEntry)
    - 4 bytes: Size (LE)
    - 1 byte: Status (0=normal, 3=delete, 6=hdr-nonres, 7=data-nonres)
    - 1 byte: Padding
    """

    hash_guard: int  # 4 bytes LE
    key: bytes  # 9 bytes truncated encoding key
    archive_id: int
    archive_offset: int
    size: int  # 4 bytes LE
    status: int  # 1 byte

    def to_bytes(self) -> bytes:
        """Serialize entry to 24 bytes."""
        key_bytes = self.key[:9].ljust(9, b"\x00")

        # Archive location (5 bytes, same as LocalIndexEntry)
        index_high = (self.archive_id >> 2) & 0xFF
        archive_low = self.archive_id & 0x03
        index_low = (archive_low << 30) | (self.archive_offset & 0x3FFFFFFF)
        location_bytes = struct.pack(">B", index_high) + struct.pack(">I", index_low)

        return (
            struct.pack("<I", self.hash_guard)
            + key_bytes
            + location_bytes
            + struct.pack("<I", self.size)
            + struct.pack("BB", self.status, 0)
        )

    @classmethod
    def from_bytes(cls, data: bytes) -> UpdateEntry:
        """Parse entry from 24 bytes."""
        if len(data) < 24:
            raise ValueError(f"Update entry data too small: {len(data)} < 24")

        hash_guard = struct.unpack("<I", data[0:4])[0]
        key = data[4:13]

        # Parse archive location (5 bytes)
        index_high = data[13]
        index_low = struct.unpack(">I", data[14:18])[0]
        archive_id = (index_high << 2) | (index_low >> 30)
        archive_offset = index_low & 0x3FFFFFFF

        size = struct.unpack("<I", data[18:22])[0]
        status = data[22]

        return cls(
            hash_guard=hash_guard,
            key=key,
            archive_id=archive_id,
            archive_offset=archive_offset,
            size=size,
            status=status,
        )

    @classmethod
    def from_index_entry(cls, entry: LocalIndexEntry, status: int = 0) -> UpdateEntry:
        """Create an UpdateEntry from a LocalIndexEntry.

        Computes the hash guard automatically.
        """
        # Hash guard: hashlittle(bytes[4..23]) over the 19 bytes after the
        # guard (ekey + location + size + status), matching cascette-rs
        # UpdateEntry::compute_hash_guard. The padding byte is excluded.
        key_bytes = entry.key[:9].ljust(9, b"\x00")
        index_high = (entry.archive_id >> 2) & 0xFF
        archive_low = entry.archive_id & 0x03
        index_low = (archive_low << 30) | (entry.archive_offset & 0x3FFFFFFF)
        location_bytes = struct.pack(">B", index_high) + struct.pack(">I", index_low)
        payload = (
            key_bytes
            + location_bytes
            + struct.pack("<I", entry.size)
            + struct.pack("BB", status, 0)
        )
        hash_guard = hashlittle(payload[0:19], 0) | 0x80000000

        return cls(
            hash_guard=hash_guard,
            key=entry.key[:9],
            archive_id=entry.archive_id,
            archive_offset=entry.archive_offset,
            size=entry.size,
            status=status,
        )


# Update section constants (V7 idx, matching cascette-rs and the 1.13.2
# reference installation):
# - Update section starts at a 4KB-aligned boundary after the sorted section.
# - Update pages are 0x200 bytes with 21 entries of 24 bytes (8 bytes pad).
# - Minimum update section size is 0x7800 bytes (60 pages).
# - Reference 1.13.2 files are IDX_FILE_SIZE bytes; the update section fills
#   the remainder. Larger sorted sections grow the file to the next 64 KB
#   boundary so the minimum update area is always present.
UPDATE_PAGE_SIZE = 0x200  # 512-byte pages
UPDATE_ENTRIES_PER_PAGE = 21
UPDATE_SECTION_ALIGNMENT = 0x1000  # 4KB alignment after sorted section
UPDATE_SECTION_MIN_SIZE = 0x7800  # 60 pages
IDX_FILE_SIZE = 0x30000  # Reference 1.13.2 idx files are 192 KB


@dataclass
class LocalIndexHeader:
    """Header for local index file (V7 format).

    Format (16 bytes):
    - 2 bytes: Version (0x07)
    - 1 byte: Bucket (0x00-0x0F)
    - 1 byte: Extra bytes (0)
    - 1 byte: Encoded size length (4)
    - 1 byte: Storage offset length (5)
    - 1 byte: EKey length (9)
    - 1 byte: File offset bits (30)
    - 8 bytes: Segment size (little-endian uint64)
    """

    version: int = 7
    bucket: int = 0
    extra_bytes: int = 0
    encoded_size_length: int = 4
    storage_offset_length: int = 5
    ekey_length: int = 9
    file_offset_bits: int = 30
    # Total addressable space across the virtual data files. Semantics
    # changed with the 1.15.6 client generation (verified against its
    # own bootstrap store): 1.15.5-and-earlier clients write
    # (1 << file_offset_bits) * 256 = 0x4000000000 (256 GiB over 256
    # archives); the 1.15.6 client writes and REQUIRES
    # 0xFFC0000000 (1023 GiB) — a store with the old value is rejected
    # with "Truncated KMT update section" / needs-repair.
    segment_size: int = 0xFFC0000000

    def to_bytes(self) -> bytes:
        """Serialize header to 16 bytes (without guarded block header)."""
        return struct.pack(
            "<HBBBBBB",
            self.version,
            self.bucket,
            self.extra_bytes,
            self.encoded_size_length,
            self.storage_offset_length,
            self.ekey_length,
            self.file_offset_bits,
        ) + struct.pack("<Q", self.segment_size)


def compute_bucket(encoding_key: bytes, seed: int = 0) -> int:
    """Compute bucket ID from encoding key using XOR-fold.

    Agent.exe formula:
      xor = ekey[0] ^ ekey[1] ^ ... ^ ekey[8]
      bucket = (((xor >> 4) ^ xor) + seed) & 0x0F

    Args:
        encoding_key: Encoding key (at least 9 bytes)
        seed: Hash seed (0 = key lookup, 1 = segment header reconstruction)

    Returns:
        Bucket ID (0x00-0x0F)
    """
    xor_val = 0
    for i in range(min(9, len(encoding_key))):
        xor_val ^= encoding_key[i]
    return (((xor_val >> 4) ^ xor_val) + seed) & 0x0F


def format_idx_filename(bucket: int, generation: int = 1) -> str:
    """Format index filename for a bucket.

    Filename format is `{bucket:02x}{generation:08x}.idx` — the generation
    is HEX-encoded, matching cascette-rs and real Battle.net installations
    (e.g. `000000000a.idx` for bucket 0, generation 10).

    Args:
        bucket: Bucket ID (0x00-0x0F)
        generation: File generation number

    Returns:
        Filename like "0000000001.idx" or "0f0000000c.idx"
    """
    return f"{bucket:02x}{generation:08x}.idx"


def format_data_filename(archive_id: int) -> str:
    """Format data filename for an archive.

    Args:
        archive_id: Archive ID

    Returns:
        Filename like "data.000" or "data.001"
    """
    return f"data.{archive_id:03d}"


def _local_index_entry_list() -> list[LocalIndexEntry]:
    """Factory function for creating typed empty list of LocalIndexEntry."""
    return []


def _update_entry_list() -> list[UpdateEntry]:
    """Factory function for creating typed empty list of UpdateEntry."""
    return []


@dataclass
class LocalIndexFileInfo:
    """Parsed information from a local index file."""

    version: int
    bucket: int
    ekey_length: int
    storage_offset_length: int
    encoded_size_length: int
    file_offset_bits: int
    segment_size: int
    entries: list[LocalIndexEntry] = field(default_factory=_local_index_entry_list)
    update_entries: list[UpdateEntry] = field(default_factory=_update_entry_list)


def parse_local_idx_file(data: bytes) -> LocalIndexFileInfo:
    """Parse a local .idx file (V7 format with guarded blocks).

    V7 file layout:
      0x00: Guarded block header (8 bytes) — header block
      0x08: File header (16 bytes, H bytes total header payload)
      pad:  zero padding to the 16-byte aligned entry block
      entry_block: Guarded block header (8 bytes) — sorted section block
      entries: sorted entries (N * 18 bytes for V7)
      Pad to 4KB-aligned boundary after the sorted section
      aligned: Update section (512-byte pages, up to 21 entries each)

    Args:
        data: Raw .idx file bytes

    Returns:
        LocalIndexFileInfo with parsed header, sorted entries, and update entries

    Raises:
        ValueError: If data is too short or format is invalid
    """
    if len(data) < 40:
        raise ValueError(f"Data too short for local idx file: {len(data)} < 40")

    # Parse header guarded block (8 bytes)
    header_block_size = struct.unpack("<I", data[0:4])[0]
    header_block_hash = struct.unpack("<I", data[4:8])[0]

    if header_block_size < 16:
        raise ValueError(
            f"Invalid local idx header block size: {header_block_size} < 16"
        )
    if len(data) < 8 + header_block_size:
        raise ValueError(
            f"Truncated local idx header: need {8 + header_block_size}, have {len(data)}"
        )

    # Validate header hash
    header_data = data[8 : 8 + header_block_size]
    actual_header_hash = hashlittle(header_data, 0)
    if actual_header_hash != header_block_hash:
        raise ValueError(
            f"Header block hash mismatch: expected {header_block_hash:#010x}, "
            f"actual {actual_header_hash:#010x}"
        )

    # Parse IndexHeaderV2 (first 16 bytes of the guarded header payload)
    version = struct.unpack("<H", data[8:10])[0]
    bucket = data[10]
    extra_bytes = data[11]
    encoded_size_length = data[12]
    storage_offset_length = data[13]
    ekey_length = data[14]
    file_offset_bits = data[15]
    segment_size = struct.unpack("<Q", data[16:24])[0]

    if bucket > 0x0F:
        raise ValueError(f"Invalid bucket index in header: {bucket:#04x}")
    if extra_bytes != 0:
        logger.warning("Unknown local idx flags", flags=f"{extra_bytes:#04x}")
    if version < 7:
        raise ValueError(f"Unsupported local index version: {version}")
    if version == 7:
        if (
            encoded_size_length != 4
            or storage_offset_length != 5
            or ekey_length != 9
        ):
            raise ValueError(
                "Invalid V7 header field sizes: "
                f"size={encoded_size_length}, location={storage_offset_length}, "
                f"ekey={ekey_length} (expected 4/5/9)"
            )
    elif version == 8:
        # KMT v8 uses 16-byte EKeys and 64-bit storage offsets.
        if encoded_size_length != 4 or ekey_length not in (9, 16):
            raise ValueError(
                "Invalid V8 header field sizes: "
                f"size={encoded_size_length}, ekey={ekey_length}"
            )
        if storage_offset_length not in (5, 8):
            raise ValueError(
                f"Invalid V8 storage offset length: {storage_offset_length}"
            )
    else:
        logger.warning(f"Unexpected index version: {version} (expected 7 or 8)")
    if segment_size == 0:
        raise ValueError("Invalid local idx segment size: 0")

    # Entry size: key + location + size
    entry_size = ekey_length + storage_offset_length + encoded_size_length

    # Entry block starts at the 16-byte aligned offset after the header block:
    # entryBlock = (H + 0x17) & ~0xF
    entry_block_offset = (header_block_size + 0x17) & ~0x0F
    if entry_block_offset + 8 > len(data):
        raise ValueError(
            f"Truncated local idx entry block at offset {entry_block_offset:#x}"
        )

    # Parse entry block guarded header (8 bytes)
    entry_block_size = struct.unpack(
        "<I", data[entry_block_offset : entry_block_offset + 4]
    )[0]
    entry_block_hash = struct.unpack(
        "<I", data[entry_block_offset + 4 : entry_block_offset + 8]
    )[0]

    # Entry data starts after the guarded header
    entry_data_start = entry_block_offset + 8
    if entry_data_start + entry_block_size > len(data):
        raise ValueError(
            f"Truncated local idx sorted entries: need "
            f"{entry_data_start + entry_block_size}, have {len(data)}"
        )
    entry_data = data[entry_data_start : entry_data_start + entry_block_size]

    # Validate sorted section hash. Accept all documented writer variants:
    # 1. incremental hashlittle2 per entry (Agent.exe, compare pc)
    # 2. iterative hashlittle per entry (blizzget)
    # 3. single hashlittle over the whole sorted block
    if entry_data:
        chunks = [
            entry_data[offset : offset + entry_size]
            for offset in range(0, len(entry_data) - entry_size + 1, entry_size)
        ]
        pc, pb = 0, 0
        for chunk in chunks:
            pc, pb = hashlittle2(chunk, pc, pb)
        alt_hash = 0
        for chunk in chunks:
            alt_hash = hashlittle(chunk, alt_hash)
        whole_hash = hashlittle(entry_data, 0)
        if entry_block_hash not in (pc, alt_hash, whole_hash):
            raise ValueError(
                f"Entry block hash mismatch: expected {entry_block_hash:#010x}, "
                f"actual {pc:#010x}"
            )
    elif entry_block_hash not in (0, hashlittle(b"", 0)):
        raise ValueError(
            f"Entry block hash mismatch for empty section: {entry_block_hash:#010x}"
        )

    # Parse sorted entries
    entries: list[LocalIndexEntry] = []
    offset = 0

    if entry_size == 18:
        while offset + entry_size <= len(entry_data):
            entry_bytes = entry_data[offset : offset + entry_size]

            # Skip empty entries (all zeros in key)
            if entry_bytes[:ekey_length] == b"\x00" * ekey_length:
                offset += entry_size
                continue

            try:
                entry = LocalIndexEntry.from_bytes(entry_bytes)
                entries.append(entry)
            except ValueError:
                pass

            offset += entry_size
    elif entry_data:
        logger.warning(
            "Unsupported local index entry size for sorted parse",
            entry_size=entry_size,
            version=version,
        )

    # Parse update section (4KB-aligned after the sorted section).
    update_entries: list[UpdateEntry] = []
    sorted_end = entry_data_start + entry_block_size
    update_section_offset = (sorted_end + UPDATE_SECTION_ALIGNMENT - 1) & ~(
        UPDATE_SECTION_ALIGNMENT - 1
    )
    if len(data) > update_section_offset:
        update_data = data[update_section_offset:]
        if len(update_data) < UPDATE_SECTION_MIN_SIZE:
            raise ValueError(
                f"Truncated update section: {len(update_data)} bytes "
                f"(need at least {UPDATE_SECTION_MIN_SIZE})"
            )

        page_offset = 0
        stop = False
        while (
            not stop and page_offset + UPDATE_PAGE_SIZE <= len(update_data)
        ):
            page = update_data[page_offset : page_offset + UPDATE_PAGE_SIZE]
            # Empty page: first hash guard is zero
            if page[0:4] == b"\x00\x00\x00\x00":
                break
            for slot in range(UPDATE_ENTRIES_PER_PAGE):
                slot_offset = slot * 24
                entry_bytes = page[slot_offset : slot_offset + 24]
                if entry_bytes[0:4] == b"\x00\x00\x00\x00":
                    stop = True
                    break
                try:
                    uentry = UpdateEntry.from_bytes(entry_bytes)
                except ValueError:
                    stop = True
                    break
                payload = entry_bytes[4:23]
                expected_guard = hashlittle(payload, 0) | 0x80000000
                if uentry.hash_guard != expected_guard:
                    raise ValueError(
                        f"Update entry hash guard mismatch: expected "
                        f"{expected_guard:#010x}, actual {uentry.hash_guard:#010x}"
                    )
                update_entries.append(uentry)
            page_offset += UPDATE_PAGE_SIZE

    return LocalIndexFileInfo(
        version=version,
        bucket=bucket,
        ekey_length=ekey_length,
        storage_offset_length=storage_offset_length,
        encoded_size_length=encoded_size_length,
        file_offset_bits=file_offset_bits,
        segment_size=segment_size,
        entries=entries,
        update_entries=update_entries,
    )


class LocalStorage:
    """Manages local CASC storage structure."""

    def __init__(
        self,
        base_path: Path,
        *,
        shmem_version: int = 5,
        kmt_segment_size: int = 0xFFC0000000,
    ):
        """Initialize local storage.

        Args:
            base_path: Base installation directory (e.g., /path/to/wow)
            shmem_version: Shmem protocol version (4 or 5, default 5)
            kmt_segment_size: KMT idx header segment_size (total addressable
                space). 0xFFC0000000 (1023 GiB) for 1.15.6+ clients; 0x4000000000
                (256 GiB) for 1.15.5-and-earlier clients (verified against the
                31650 reference store).
        """
        self.base_path = base_path
        self.data_path = base_path / "Data" / DATA_DIR
        self.indices_path = base_path / "Data" / INDICES_DIR
        self.config_path = base_path / "Data" / CONFIG_DIR
        self.shmem_path = base_path / "Data" / SHMEM_DIR
        self.ecache_path = base_path / "Data" / ECACHE_DIR
        self.shmem_version = shmem_version
        self.kmt_segment_size = kmt_segment_size

        # Track current archive state
        self.current_archive_id = 0
        self.current_archive_offset = 0
        self.bucket_entries: dict[int, list[LocalIndexEntry]] = {
            i: [] for i in range(16)
        }

        # Track generation numbers for each bucket (starts at 1)
        self.bucket_generations: dict[int, int] = dict.fromkeys(range(16), 1)

        # Deduplication: track (truncated_key, size) of written entries
        self._written_keys: dict[bytes, int] = {}

    def initialize(self) -> None:
        """Create directory structure matching Battle.net."""
        logger.info(f"Initializing CASC storage at {self.base_path}")

        # Create directories
        # Create directories. shmem and ecache are deliberately NOT created:
        # they are client-managed runtime artifacts that the client rebuilds
        # when the core data (config/indices/data) is valid. Creating them
        # with a guessed format pollutes the install and can trip the
        # client's shared-memory bind check.
        for path in [
            self.data_path,
            self.indices_path,
            self.config_path,
        ]:
            path.mkdir(parents=True, exist_ok=True)
            logger.debug(f"Created directory: {path}")

        # Detect existing generation numbers from index files
        self._detect_existing_generations()

    def _detect_existing_generations(self) -> None:
        """Detect existing index file generations.

        Sets each bucket's generation to the highest existing generation so
        flush_indices rewrites the same files in place (fresh buckets stay
        at generation 1). Matches the reference install, where one idx file
        per bucket serves a build; upgrades create new generations.
        """
        import re

        if not self.data_path.exists():
            return

        # Pattern: {bucket:02x}{generation:08x}.idx
        idx_pattern = re.compile(r"^([0-9a-f]{2})([0-9a-f]{8})\.idx$", re.IGNORECASE)

        for idx_file in self.data_path.glob("*.idx"):
            match = idx_pattern.match(idx_file.name)
            if match:
                bucket = int(match.group(1), 16)
                generation = int(match.group(2), 16)
                # Set to max existing generation (not +1) so we rewrite
                # the same file on resume.
                if generation > self.bucket_generations[bucket]:
                    self.bucket_generations[bucket] = generation

        logger.debug(f"Detected generations: {self.bucket_generations}")

    def load_existing_entries(self) -> None:
        """Load entries from existing idx files into bucket_entries.

        Used on resume: previously downloaded files are tracked in the
        install state, but their index entries only exist on disk. Without
        reloading, flush_indices would rewrite idx files with only the
        in-memory entries, dropping all prior downloads.

        Also restores `current_archive_id` / `current_archive_offset` to the
        end of the last written entry so resumed installs append new data
        after existing entries instead of overwriting them.
        """
        import re

        if not self.data_path.exists():
            return
        idx_pattern = re.compile(r"^([0-9a-f]{2})([0-9a-f]{8})\.idx$", re.IGNORECASE)

        max_end_offset = 0
        max_end_archive = 0
        loaded_segment_size: int | None = None
        for idx_file in self.data_path.glob("*.idx"):
            match = idx_pattern.match(idx_file.name)
            if not match:
                continue
            bucket = int(match.group(1), 16)
            try:
                info = parse_local_idx_file(idx_file.read_bytes())
            except Exception as e:
                logger.warning(f"Failed to parse {idx_file.name}: {e}")
                continue
            if loaded_segment_size is None and info.segment_size:
                loaded_segment_size = info.segment_size
            existing = {e.key for e in self.bucket_entries[bucket]}
            for entry in info.entries:
                if entry.key not in existing:
                    self.bucket_entries[bucket].append(entry)
                    self._written_keys[entry.key] = entry.size
                end = entry.archive_offset + entry.size
                if end > max_end_offset:
                    max_end_offset = end
                    max_end_archive = entry.archive_id
            logger.debug(
                f"Loaded {len(info.entries)} entries from {idx_file.name} (bucket {bucket:02x})"
            )

        if loaded_segment_size is not None:
            self.kmt_segment_size = loaded_segment_size

        if max_end_offset > 0:
            self.current_archive_id = max_end_archive
            # Round to a 0x10 boundary like the agent's write pointer; the
            # next entry's 30-byte header starts here.
            self.current_archive_offset = max_end_offset
            logger.debug(
                "Restored write position",
                archive_id=self.current_archive_id,
                offset=self.current_archive_offset,
            )

    def _write_empty_index(self, path: Path, bucket: int) -> None:
        """Write an empty index file for a bucket."""
        self._write_index_file(path, bucket, [])
        logger.debug(f"Created empty index: {path}")

    def write_content(
        self,
        encoding_key: bytes,
        data: bytes,
        *,
        expected_ckey: bytes | None = None,
    ) -> LocalIndexEntry:
        """Write content to local storage.

        Args:
            encoding_key: Full encoding key (16 bytes)
            data: Content data to write (raw BLTE-encoded bytes)
            expected_ckey: If provided, verify decompressed content MD5
                matches this content key. Only meaningful when data is
                the decompressed content, not the raw BLTE blob.

        Returns:
            Index entry for the written content

        Raises:
            IntegrityError: If expected_ckey is provided and MD5
                of data does not match
        """
        truncated_key = encoding_key[:9]

        # Deduplication: skip if already written with same size
        if truncated_key in self._written_keys:
            existing_size = self._written_keys[truncated_key]
            if existing_size == len(data):
                logger.debug(
                    "Skipping duplicate write",
                    ekey=encoding_key.hex(),
                    size=len(data),
                )
                # Return a dummy entry pointing to the existing data
                # (the real entry is already in bucket_entries)
                bucket = compute_bucket(encoding_key)
                for entry in self.bucket_entries[bucket]:
                    if entry.key == truncated_key:
                        return entry
                # Fallthrough: key tracked but entry not found (shouldn't happen)

        # Verify content key if provided
        if expected_ckey is not None:
            actual_md5 = hashlib.new("md5", data).digest()  # TACT CKey is MD5
            if actual_md5 != expected_ckey:
                raise IntegrityError(
                    f"Content key mismatch for ekey {encoding_key.hex()}: "
                    f"expected {expected_ckey.hex()}, got {actual_md5.hex()}",
                    expected=expected_ckey.hex(),
                    actual=actual_md5.hex(),
                    key_hex=encoding_key.hex(),
                )

        # Determine bucket
        bucket = compute_bucket(encoding_key)

        # Total entry size: 30-byte local header + BLTE payload. The IDX
        # encoded_size INCLUDES the header (matches the client: idx size
        # 13061932 = 30-byte header + 13061902-byte payload).
        total_size = LOCAL_HEADER_SIZE + len(data)

        # Write to current data file
        data_path = self.data_path / format_data_filename(self.current_archive_id)

        # Check if we need a new archive (1GB limit, counting header + payload)
        if self.current_archive_offset + total_size > 0x40000000:
            self.current_archive_id += 1
            self.current_archive_offset = 0
            data_path = self.data_path / format_data_filename(self.current_archive_id)

        # Create a new data file: write the 480-byte segment header
        # (16 reconstruction headers, one per KMT bucket) at offset 0.
        if self.current_archive_offset == 0:
            path_hash = hashlib.new("md5", str(self.data_path).encode()).digest()
            seg_header = build_segment_header(self.current_archive_id, path_hash)
            try:
                with open(data_path, "wb") as f:
                    f.write(seg_header)
            except OSError as e:
                msg = f"Cannot create data archive {data_path}: {e}"
                raise IntegrityError(msg) from e
            self.current_archive_offset = SEGMENT_HEADER_SIZE

            # Index the 16 reconstruction headers in the KMT (B3 fix).
            # The client indexes each segment's reconstruction header in the
            # .idx file of its seed-1 bucket: key = generated segment key,
            # archive_id = this segment, archive_offset = bucket*30, size = 30
            # (the header itself). Verified against the client-built
            # 1.13.2.31650 store: 64 reconstruction entries (4 segments x 16
            # buckets) present in the KMT.
            for recon_slot in range(16):
                lh = LocalFileHeader.from_bytes(
                    seg_header[
                        recon_slot * LOCAL_HEADER_SIZE : (recon_slot + 1)
                        * LOCAL_HEADER_SIZE
                    ]
                )
                recon_key = lh.original_encoding_key()[:9]
                recon_bucket = compute_bucket(recon_key, seed=1)
                entry = LocalIndexEntry(
                    key=recon_key,
                    archive_id=self.current_archive_id,
                    archive_offset=recon_slot * LOCAL_HEADER_SIZE,
                    size=LOCAL_HEADER_SIZE,
                )
                self.bucket_entries[recon_bucket].append(entry)
            logger.debug(
                "Indexed segment reconstruction headers",
                segment=self.current_archive_id,
            )
        # Global offset = segment base + file offset. Used for header checksums.
        global_offset = (
            self.current_archive_id * (1 << 30) + self.current_archive_offset
        )

        # Build the 30-byte local header with checksums, then write
        # [local header][BLTE payload].
        local_header = LocalFileHeader.new(encoding_key, total_size, global_offset)
        try:
            with open(data_path, "ab") as f:
                f.write(local_header.to_bytes())
                f.write(data)
        except OSError as e:
            msg = f"Cannot write to data archive {data_path}: {e}"
            raise IntegrityError(msg) from e

        # Create index entry. The offset points at the START of the 30-byte
        # header (not the BLTE payload), matching the client's layout.
        entry = LocalIndexEntry(
            key=truncated_key,
            archive_id=self.current_archive_id,
            archive_offset=self.current_archive_offset,
            size=total_size,
        )

        # Update offset and track entry
        self.current_archive_offset += total_size
        self.bucket_entries[bucket].append(entry)
        self._written_keys[truncated_key] = len(data)
        return entry

    def flush_indices(self) -> None:
        """Write all bucket entries to index files.

        Entries are sorted by truncated key before writing. The client
        binary-searches the sorted section (cascette-rs load_index sorts on
        read); unsorted entries break lookups.
        """
        for bucket in range(16):
            entries = self.bucket_entries[bucket]
            if not entries:
                continue

            entries_sorted = sorted(entries, key=lambda e: e.key)

            generation = self.bucket_generations[bucket]
            idx_path = self.data_path / format_idx_filename(bucket, generation)
            self._write_index_file(idx_path, bucket, entries_sorted)
            logger.info(f"Wrote index {idx_path.name}: {len(entries_sorted)} entries")

        # shmem is deliberately NOT written here: it is a client-managed
        # runtime artifact the client rebuilds on startup. See the note in
        # initialize().

    def _write_shmem_file(self) -> None:
        """Write the shmem control file using ShmemControl."""
        from cascette_tools.core.shmem import ShmemControl

        shmem_file = self.data_path / "shmem"

        # Build Windows-style path string
        data_path_str = str(self.data_path).replace("/", "\\")
        path_string = f"Global\\{data_path_str}"

        # Compute total data size from archive files
        data_size = 0
        for data_file in self.data_path.glob("data.*"):
            if data_file.is_file():
                data_size += data_file.stat().st_size
        if data_size == 0:
            data_size = 0x1000  # Must be non-zero

        shmem = ShmemControl(
            version=self.shmem_version,
            initialized=True,
            path_string=path_string,
            data_size=data_size,
            generations=[self.bucket_generations[i] for i in range(16)],
        )
        shmem.write(shmem_file)

    def _write_index_file(
        self, path: Path, bucket: int, entries: list[LocalIndexEntry]
    ) -> None:
        """Write index file with the V7 layout the 1.13.2 client accepts.

        Layout (matches cascette-rs and the reference installation):
          0x00: Guarded block header (8 bytes) — header block
          0x08: File header (16 bytes)
          0x18: Padding (8 bytes, zeros) — align to 0x20
          0x20: Guarded block header (8 bytes) — sorted section block
          0x28: Sorted entries (N * 18 bytes)
          Pad to 4KB-aligned boundary after the sorted section
          aligned: Update section (24-byte entries in 4KB pages), file
                   padded to IDX_FILE_SIZE (0x30000) total
        """
        header = LocalIndexHeader(bucket=bucket, segment_size=self.kmt_segment_size)
        header_data = header.to_bytes()  # 16 bytes

        # Serialize sorted entries
        entries_data = b"".join(entry.to_bytes() for entry in entries)

        # Header hash: hashlittle of header data
        header_hash = hashlittle(header_data, 0)

        # Sorted section hash: iterative hashlittle2 per entry
        pc, pb = 0, 0
        for entry in entries:
            pc, pb = hashlittle2(entry.to_bytes(), pc, pb)
        entries_hash = pc

        sorted_section_end = 0x28 + len(entries_data)
        update_start = (sorted_section_end + UPDATE_SECTION_ALIGNMENT - 1) & ~(
            UPDATE_SECTION_ALIGNMENT - 1
        )
        # Reference 1.13.2 files are IDX_FILE_SIZE bytes; larger sorted
        # sections grow the file to the next 64 KB boundary while always
        # keeping at least UPDATE_SECTION_MIN_SIZE bytes of update area.
        min_size = update_start + UPDATE_SECTION_MIN_SIZE
        rounded_size = (min_size + 0xFFFF) & ~0xFFFF
        target_size = max(IDX_FILE_SIZE, rounded_size)
        update_size = target_size - update_start

        try:
            with open(path, "wb") as f:
                # 0x00: Header guarded block (8 bytes)
                f.write(struct.pack("<I", len(header_data)))
                f.write(struct.pack("<I", header_hash))

                # 0x08: Header data (16 bytes)
                f.write(header_data)

                # 0x18: Padding to 0x20 (8 bytes)
                f.write(b"\x00" * 8)

                # 0x20: Entry guarded block header (8 bytes)
                f.write(struct.pack("<I", len(entries_data)))
                f.write(struct.pack("<I", entries_hash))

                # 0x28: Sorted entries
                f.write(entries_data)

                # Pad sorted section to the 4KB-aligned update section start
                padding_needed = update_start - sorted_section_end
                if padding_needed > 0:
                    f.write(b"\x00" * padding_needed)

                # Update section (empty pages; the client reads from the
                # aligned boundary to EOF).
                f.write(b"\x00" * update_size)
        except OSError as e:
            msg = f"Cannot write index file {path}: {e}"
            raise IntegrityError(msg) from e

    def insert_entry(
        self, bucket: int, entry: LocalIndexEntry, status: int = 0
    ) -> None:
        """Append an UpdateEntry to the update section of a bucket's .idx file.

        This writes a single entry to the update section without rewriting the
        sorted section. Used for marking entries as non-resident or adding
        single entries incrementally.

        Args:
            bucket: Bucket ID (0x00-0x0F)
            entry: Index entry to insert
            status: Update entry status (0=normal, 3=delete, 6=hdr-nonres, 7=data-nonres)
        """
        generation = self.bucket_generations[bucket]
        idx_path = self.data_path / format_idx_filename(bucket, generation)

        if not idx_path.exists():
            logger.warning(f"Index file not found for bucket {bucket}: {idx_path}")
            return

        update_entry = UpdateEntry.from_index_entry(entry, status)
        update_bytes = update_entry.to_bytes()

        # Read existing file to find the aligned update section start
        file_data = idx_path.read_bytes()
        entry_block_size = int.from_bytes(file_data[0x20:0x24], "little")
        sorted_end = 0x28 + entry_block_size
        update_offset = (sorted_end + UPDATE_SECTION_ALIGNMENT - 1) & ~(
            UPDATE_SECTION_ALIGNMENT - 1
        )
        if len(file_data) < update_offset:
            logger.warning(f"Index file too small for update section: {idx_path}")
            return

        # Find the first empty slot inside a 512-byte update page
        # (21 entries per page, 8 bytes trailing padding).
        pos: int | None = None
        page_start = update_offset
        while page_start + UPDATE_PAGE_SIZE <= len(file_data):
            for slot in range(UPDATE_ENTRIES_PER_PAGE):
                slot_pos = page_start + slot * 24
                if file_data[slot_pos : slot_pos + 4] == b"\x00\x00\x00\x00":
                    pos = slot_pos
                    break
            if pos is not None:
                break
            page_start += UPDATE_PAGE_SIZE
        if pos is None:
            # No free slot in existing pages; append a new page.
            pos = page_start
            with open(idx_path, "ab") as f:
                gap = pos - len(file_data)
                if gap > 0:
                    f.write(b"\x00" * gap)
                f.write(b"\x00" * UPDATE_PAGE_SIZE)

        # Write the update entry at the found position
        try:
            with open(idx_path, "rb+") as f:
                f.seek(pos)
                f.write(update_bytes)
        except OSError as e:
            msg = f"Cannot update index file {idx_path}: {e}"
            raise IntegrityError(msg) from e

    def save_cdn_index(self, archive_hash: str, data: bytes) -> Path:
        """Save a downloaded CDN archive index.

        Args:
            archive_hash: Archive hash
            data: Index file data

        Returns:
            Path to saved file
        """
        path = self.indices_path / f"{archive_hash.lower()}.index"
        path.write_bytes(data)
        return path

    def save_config(self, config_hash: str, data: bytes) -> Path:
        """Save a configuration file.

        Args:
            config_hash: Config hash
            data: Config file data

        Returns:
            Path to saved file
        """
        # Create hash-based subdirectory structure
        h = config_hash.lower()
        subdir = self.config_path / h[:2] / h[2:4]
        subdir.mkdir(parents=True, exist_ok=True)

        path = subdir / h
        path.write_bytes(data)
        return path

    def find_entry(self, encoding_key: bytes) -> LocalIndexEntry | None:
        """Find an index entry by encoding key (9-byte prefix match).

        Searches in-memory bucket_entries for an entry whose truncated key
        matches the first 9 bytes of encoding_key.

        Args:
            encoding_key: Full encoding key (at least 9 bytes)

        Returns:
            Matching LocalIndexEntry, or None if not found
        """
        truncated = encoding_key[:9]
        bucket = compute_bucket(encoding_key)
        for entry in self.bucket_entries[bucket]:
            if entry.key == truncated:
                return entry
        return None

    def read_content(self, entry: LocalIndexEntry) -> bytes:
        """Read content from a local data archive by index entry.

        Handles the 30-byte local header if present (agent-format entries),
        mirroring cascette-rs `read_content`: if the bytes at offset+30 are
        BLTE magic, the header is skipped and the BLTE payload returned.
        Entries without a header (direct BLTE, e.g. from CDN) return the
        raw bytes at the offset.

        Args:
            entry: Index entry specifying archive location and size

        Returns:
            Raw bytes (BLTE-encoded) from the archive, header stripped

        Raises:
            FileNotFoundError: If the data archive does not exist
            ValueError: If read returned fewer bytes than expected
        """
        data_path = self.data_path / format_data_filename(entry.archive_id)
        try:
            with open(data_path, "rb") as f:
                f.seek(entry.archive_offset)
                data = f.read(entry.size)
        except OSError as e:
            msg = f"Cannot read from data archive {data_path}: {e}"
            raise IntegrityError(msg) from e
        if len(data) != entry.size:
            raise ValueError(
                f"Short read from {data_path}: got {len(data)}, expected {entry.size}"
            )

        # Agent-format entries: [30-byte LocalHeader][BLTE payload].
        if (
            len(data) >= LOCAL_HEADER_SIZE + 4
            and data[LOCAL_HEADER_SIZE : LOCAL_HEADER_SIZE + 4] == b"BLTE"
        ):
            header = LocalFileHeader.from_bytes(data[:LOCAL_HEADER_SIZE])
            global_offset = entry.archive_id * (1 << 30) + entry.archive_offset
            if not header.validate_checksums(global_offset):
                raise IntegrityError(
                    f"Local header checksum mismatch at archive "
                    f"{entry.archive_id} offset {entry.archive_offset:#x}",
                    key_hex=entry.key.hex(),
                )
            return data[LOCAL_HEADER_SIZE:]
        return data

    def get_statistics(self) -> dict[str, Any]:
        """Get storage statistics.

        Returns:
            Dictionary with storage statistics including:
            - base_path: Base installation path as string
            - total_entries: Total number of index entries across all buckets
            - buckets: Per-bucket statistics with count and total_size
        """
        buckets_stats: dict[str, dict[str, int]] = {}

        for bucket in range(16):
            entries = self.bucket_entries[bucket]
            if entries:
                total_size = sum(e.size for e in entries)
                buckets_stats[f"{bucket:02x}"] = {
                    "count": len(entries),
                    "total_size": total_size,
                }

        stats: dict[str, Any] = {
            "base_path": str(self.base_path),
            "total_entries": sum(
                len(entries) for entries in self.bucket_entries.values()
            ),
            "buckets": buckets_stats,
        }

        return stats
