"""Tests for TVFS format parser."""

import struct
from io import BytesIO

import pytest

from cascette_tools.formats.tvfs import (
    TVFSEntry,
    TVFSFile,
    TVFSHeader,
    TVFSParser,
    TVFSV3Parser,
)


class TestTVFSEntry:
    """Test TVFS entry model."""

    def test_create_entry(self):
        """Test creating a TVFS entry."""
        ckey = b"1234567890123456"  # 16 bytes
        path_hash = 0x1234567890ABCDEF
        file_data_id = 12345

        entry = TVFSEntry(
            ckey=ckey,
            path_hash=path_hash,
            file_data_id=file_data_id,
        )

        assert entry.ckey == ckey
        assert entry.path_hash == path_hash
        assert entry.file_data_id == file_data_id
        assert entry.flags == 0

    def test_entry_string_representation(self):
        """Test entry string representation."""
        ckey = b"1234567890123456"
        entry = TVFSEntry(
            ckey=ckey,
            path_hash=0x1234567890ABCDEF,
            file_data_id=12345,
        )

        str_repr = str(entry)
        assert "FileDataID:12345" in str_repr
        assert "3132333435363738" in str_repr  # hex of first 8 bytes of ckey
        assert "1234567890abcdef" in str_repr


class TestTVFSHeader:
    """Test TVFS header model."""

    def test_create_header(self):
        """Test creating a TVFS header."""
        header = TVFSHeader(
            magic=b"TVFS",
            version=1,
            flags=0x07,
            data_version=2,
            reserved=0,
            block_count=10,
            entry_count=100,
            max_file_data_id=99999,
        )

        assert header.magic == b"TVFS"
        assert header.version == 1
        assert header.flags == 0x07
        assert header.data_version == 2
        assert header.block_count == 10
        assert header.entry_count == 100
        assert header.max_file_data_id == 99999

    def test_header_string_representation(self):
        """Test header string representation."""
        header = TVFSHeader(
            magic=b"TVFS",
            version=1,
            flags=0x07,
            data_version=2,
            reserved=0,
            block_count=10,
            entry_count=100,
            max_file_data_id=99999,
        )

        str_repr = str(header)
        assert "TVFS v1" in str_repr
        assert "100 entries" in str_repr
        assert "max FileDataID: 99999" in str_repr


class TestTVFSFile:
    """Test TVFS file model."""

    def test_create_file(self):
        """Test creating a TVFS file."""
        header = TVFSHeader(
            magic=b"TVFS",
            version=1,
            flags=0x07,
            data_version=2,
            reserved=0,
            block_count=1,
            entry_count=2,
            max_file_data_id=20000,
        )

        entries = [
            TVFSEntry(
                ckey=b"1234567890123456",
                path_hash=0x1111111111111111,
                file_data_id=10000,
            ),
            TVFSEntry(
                ckey=b"6543210987654321",
                path_hash=0x2222222222222222,
                file_data_id=20000,
            ),
        ]

        tvfs_file = TVFSFile(header=header, entries=entries)

        assert tvfs_file.header == header
        assert len(tvfs_file.entries) == 2
        assert tvfs_file.entries == entries

    def test_get_entry_by_file_data_id(self):
        """Test getting entry by file data ID."""
        entries = [
            TVFSEntry(
                ckey=b"1234567890123456",
                path_hash=0x1111111111111111,
                file_data_id=10000,
            ),
            TVFSEntry(
                ckey=b"6543210987654321",
                path_hash=0x2222222222222222,
                file_data_id=20000,
            ),
        ]

        header = TVFSHeader(
            magic=b"TVFS",
            version=1,
            flags=0,
            data_version=0,
            block_count=1,
            entry_count=2,
            max_file_data_id=20000,
        )

        tvfs_file = TVFSFile(header=header, entries=entries)

        # Test finding existing entries
        entry = tvfs_file.get_entry_by_file_data_id(10000)
        assert entry is not None
        assert entry.file_data_id == 10000
        assert entry.ckey == b"1234567890123456"

        # Test not finding entries
        entry = tvfs_file.get_entry_by_file_data_id(99999)
        assert entry is None

    def test_get_entries_by_path_hash(self):
        """Test getting entries by path hash."""
        entries = [
            TVFSEntry(
                ckey=b"1234567890123456",
                path_hash=0x1111111111111111,
                file_data_id=10000,
            ),
            TVFSEntry(
                ckey=b"6543210987654321",
                path_hash=0x1111111111111111,  # Same path hash
                file_data_id=20000,
            ),
            TVFSEntry(
                ckey=b"abcdefghijklmnop",
                path_hash=0x2222222222222222,  # Different path hash
                file_data_id=30000,
            ),
        ]

        header = TVFSHeader(
            magic=b"TVFS",
            version=1,
            flags=0,
            data_version=0,
            block_count=1,
            entry_count=3,
            max_file_data_id=30000,
        )

        tvfs_file = TVFSFile(header=header, entries=entries)

        # Test finding entries with same path hash
        matching_entries = tvfs_file.get_entries_by_path_hash(0x1111111111111111)
        assert len(matching_entries) == 2
        assert all(e.path_hash == 0x1111111111111111 for e in matching_entries)

        # Test finding single entry
        matching_entries = tvfs_file.get_entries_by_path_hash(0x2222222222222222)
        assert len(matching_entries) == 1
        assert matching_entries[0].file_data_id == 30000

        # Test finding no entries
        matching_entries = tvfs_file.get_entries_by_path_hash(0x9999999999999999)
        assert len(matching_entries) == 0

    def test_get_entry_by_content_key(self):
        """Test getting entry by content key."""
        entries = [
            TVFSEntry(
                ckey=b"1234567890123456",
                path_hash=0x1111111111111111,
                file_data_id=10000,
            ),
            TVFSEntry(
                ckey=b"6543210987654321",
                path_hash=0x2222222222222222,
                file_data_id=20000,
            ),
        ]

        header = TVFSHeader(
            magic=b"TVFS",
            version=1,
            flags=0,
            data_version=0,
            block_count=1,
            entry_count=2,
            max_file_data_id=20000,
        )

        tvfs_file = TVFSFile(header=header, entries=entries)

        # Test finding existing entry
        entry = tvfs_file.get_entry_by_content_key(b"1234567890123456")
        assert entry is not None
        assert entry.file_data_id == 10000

        # Test not finding entry
        entry = tvfs_file.get_entry_by_content_key(b"nonexistentckey!")
        assert entry is None


class TestTVFSParser:
    """Test TVFS parser."""

    def test_parse_empty_file(self):
        """Test parsing empty TVFS file."""
        parser = TVFSParser()

        # Create minimal valid TVFS data with 0 entries
        data = struct.pack(">4sBBBBIII", b"TVFS", 1, 0x07, 2, 0, 1, 0, 0)

        tvfs_file = parser.parse(data)

        assert tvfs_file.header.magic == b"TVFS"
        assert tvfs_file.header.version == 1
        assert tvfs_file.header.entry_count == 0
        assert len(tvfs_file.entries) == 0

    def test_parse_single_entry(self):
        """Test parsing TVFS file with single entry."""
        parser = TVFSParser()

        # Create header
        header_data = struct.pack(">4sBBBBIII", b"TVFS", 1, 0x07, 2, 0, 1, 1, 12345)

        # Create single entry
        ckey = b"1234567890123456"  # 16 bytes
        path_hash = 0x1111111111111111
        file_data_id = 12345

        entry_data = (
            ckey + struct.pack("<Q", path_hash) + struct.pack("<I", file_data_id)
        )

        data = header_data + entry_data

        tvfs_file = parser.parse(data)

        assert tvfs_file.header.entry_count == 1
        assert tvfs_file.header.max_file_data_id == 12345
        assert len(tvfs_file.entries) == 1

        entry = tvfs_file.entries[0]
        assert entry.ckey == ckey
        assert entry.path_hash == path_hash
        assert entry.file_data_id == file_data_id

    def test_parse_multiple_entries(self):
        """Test parsing TVFS file with multiple entries."""
        parser = TVFSParser()

        # Create header for 3 entries
        header_data = struct.pack(">4sBBBBIII", b"TVFS", 1, 0x07, 2, 0, 1, 3, 30000)

        # Create three entries
        entries_data = b""

        test_entries = [
            (b"1111111111111111", 0x1111111111111111, 10000),
            (b"2222222222222222", 0x2222222222222222, 20000),
            (b"3333333333333333", 0x3333333333333333, 30000),
        ]

        for ckey, path_hash, file_data_id in test_entries:
            entry_data = (
                ckey + struct.pack("<Q", path_hash) + struct.pack("<I", file_data_id)
            )
            entries_data += entry_data

        data = header_data + entries_data

        tvfs_file = parser.parse(data)

        assert tvfs_file.header.entry_count == 3
        assert len(tvfs_file.entries) == 3

        for i, (expected_ckey, expected_hash, expected_id) in enumerate(test_entries):
            entry = tvfs_file.entries[i]
            assert entry.ckey == expected_ckey
            assert entry.path_hash == expected_hash
            assert entry.file_data_id == expected_id

    def test_parse_from_stream(self):
        """Test parsing TVFS file from stream."""
        parser = TVFSParser()

        # Create test data
        header_data = struct.pack(">4sBBBBIII", b"TVFS", 1, 0x07, 2, 0, 1, 1, 12345)
        ckey = b"1234567890123456"
        entry_data = (
            ckey + struct.pack("<Q", 0x1111111111111111) + struct.pack("<I", 12345)
        )
        data = header_data + entry_data

        stream = BytesIO(data)
        tvfs_file = parser.parse(stream)

        assert len(tvfs_file.entries) == 1
        assert tvfs_file.entries[0].ckey == ckey

    def test_parse_invalid_magic(self):
        """Test parsing with invalid magic."""
        parser = TVFSParser()

        # Create data with invalid magic
        data = struct.pack(">4sBBBBIII", b"INVALID", 1, 0x07, 2, 0, 1, 0, 0)

        with pytest.raises(ValueError, match="Invalid magic"):
            parser.parse(data)

    def test_parse_truncated_header(self):
        """Test parsing with truncated header."""
        parser = TVFSParser()

        # Create truncated data (only 10 bytes instead of 20)
        data = b"TVFS123456"

        with pytest.raises(ValueError, match="Invalid header size"):
            parser.parse(data)

    def test_parse_truncated_entry(self):
        """Test parsing with truncated entry."""
        parser = TVFSParser()

        # Create header saying there's 1 entry
        header_data = struct.pack(">4sBBBBIII", b"TVFS", 1, 0x07, 2, 0, 1, 1, 12345)

        # But only provide partial entry data (10 bytes instead of 28)
        partial_entry = b"1234567890"
        data = header_data + partial_entry

        with pytest.raises(ValueError, match="Invalid entry 0 size"):
            parser.parse(data)

    def test_build_empty_file(self):
        """Test building empty TVFS file."""
        parser = TVFSParser()

        header = TVFSHeader(
            magic=b"TVFS",
            version=1,
            flags=0x07,
            data_version=2,
            reserved=0,
            block_count=1,
            entry_count=0,
            max_file_data_id=0,
        )

        tvfs_file = TVFSFile(header=header, entries=[])
        data = parser.build(tvfs_file)

        # Should be exactly 20 bytes (header only)
        assert len(data) == 20

        # Verify header is correct
        expected_header = struct.pack(">4sBBBBIII", b"TVFS", 1, 0x07, 2, 0, 1, 0, 0)
        assert data == expected_header

    def test_build_single_entry(self):
        """Test building TVFS file with single entry."""
        parser = TVFSParser()

        header = TVFSHeader(
            magic=b"TVFS",
            version=1,
            flags=0x07,
            data_version=2,
            reserved=0,
            block_count=1,
            entry_count=1,
            max_file_data_id=12345,
        )

        ckey = b"1234567890123456"
        entry = TVFSEntry(
            ckey=ckey,
            path_hash=0x1111111111111111,
            file_data_id=12345,
        )

        tvfs_file = TVFSFile(header=header, entries=[entry])
        data = parser.build(tvfs_file)

        # Should be 48 bytes (20 header + 28 entry)
        assert len(data) == 48

        # Verify we can parse it back
        parsed = parser.parse(data)
        assert len(parsed.entries) == 1
        assert parsed.entries[0].ckey == ckey

    def test_build_multiple_entries(self):
        """Test building TVFS file with multiple entries."""
        parser = TVFSParser()

        header = TVFSHeader(
            magic=b"TVFS",
            version=1,
            flags=0x07,
            data_version=2,
            reserved=0,
            block_count=1,
            entry_count=2,
            max_file_data_id=20000,
        )

        entries = [
            TVFSEntry(
                ckey=b"1111111111111111",
                path_hash=0x1111111111111111,
                file_data_id=10000,
            ),
            TVFSEntry(
                ckey=b"2222222222222222",
                path_hash=0x2222222222222222,
                file_data_id=20000,
            ),
        ]

        tvfs_file = TVFSFile(header=header, entries=entries)
        data = parser.build(tvfs_file)

        # Should be 76 bytes (20 header + 2 * 28 entries)
        assert len(data) == 76

        # Verify we can parse it back
        parsed = parser.parse(data)
        assert len(parsed.entries) == 2
        assert parsed.entries[0].file_data_id == 10000
        assert parsed.entries[1].file_data_id == 20000

    def test_build_invalid_content_key(self):
        """Test building with invalid content key length."""
        parser = TVFSParser()

        header = TVFSHeader(
            magic=b"TVFS",
            version=1,
            flags=0x07,
            data_version=2,
            reserved=0,
            block_count=1,
            entry_count=1,
            max_file_data_id=12345,
        )

        # Create entry with invalid content key (only 10 bytes instead of 16)
        entry = TVFSEntry(
            ckey=b"1234567890",  # Too short
            path_hash=0x1111111111111111,
            file_data_id=12345,
        )

        tvfs_file = TVFSFile(header=header, entries=[entry])

        with pytest.raises(ValueError, match="content key must be 16 bytes"):
            parser.build(tvfs_file)

    def test_round_trip_parsing(self):
        """Test round-trip parsing: parse → build → parse."""
        parser = TVFSParser()

        # Create original data
        original_entries = [
            TVFSEntry(
                ckey=b"1111111111111111",
                path_hash=0x1111111111111111,
                file_data_id=10000,
            ),
            TVFSEntry(
                ckey=b"2222222222222222",
                path_hash=0x2222222222222222,
                file_data_id=20000,
            ),
            TVFSEntry(
                ckey=b"3333333333333333",
                path_hash=0x3333333333333333,
                file_data_id=30000,
            ),
        ]

        original_header = TVFSHeader(
            magic=b"TVFS",
            version=1,
            flags=0x07,
            data_version=2,
            reserved=0,
            block_count=1,
            entry_count=3,
            max_file_data_id=30000,
        )

        original_file = TVFSFile(header=original_header, entries=original_entries)

        # Build → Parse → Build
        data1 = parser.build(original_file)
        parsed_file = parser.parse(data1)
        data2 = parser.build(parsed_file)

        # Data should be identical
        assert data1 == data2

        # Parsed file should match original
        assert parsed_file.header.magic == original_header.magic
        assert parsed_file.header.version == original_header.version
        assert parsed_file.header.entry_count == original_header.entry_count
        assert len(parsed_file.entries) == len(original_entries)

        for original, parsed in zip(original_entries, parsed_file.entries, strict=True):
            assert original.ckey == parsed.ckey
            assert original.path_hash == parsed.path_hash
            assert original.file_data_id == parsed.file_data_id

    def test_validate_good_data(self):
        """Test validating good TVFS data."""
        parser = TVFSParser()

        header = TVFSHeader(
            magic=b"TVFS",
            version=1,
            flags=0x07,
            data_version=2,
            reserved=0,
            block_count=1,
            entry_count=1,
            max_file_data_id=12345,
        )

        entry = TVFSEntry(
            ckey=b"1234567890123456",
            path_hash=0x1111111111111111,
            file_data_id=12345,
        )

        tvfs_file = TVFSFile(header=header, entries=[entry])
        data = parser.build(tvfs_file)

        is_valid, message = parser.validate(data)
        assert is_valid
        assert message == "Valid"

    def test_validate_bad_data(self):
        """Test validating bad TVFS data."""
        parser = TVFSParser()

        # Create invalid data (wrong magic, but correct length)
        data = struct.pack(">4sBBBBIII", b"INVD", 1, 0x07, 2, 0, 1, 0, 0)

        is_valid, message = parser.validate(data)
        assert not is_valid
        assert "Invalid magic" in message

    def test_calculate_path_hash(self):
        """Test path hash calculation (placeholder implementation)."""
        parser = TVFSParser()

        # Test basic functionality
        hash1 = parser.calculate_path_hash("test/path")
        hash2 = parser.calculate_path_hash("test/path")
        hash3 = parser.calculate_path_hash("different/path")

        # Same path should give same hash
        assert hash1 == hash2

        # Different paths should give different hashes (with high probability)
        assert hash1 != hash3

        # Should return 64-bit integers
        assert isinstance(hash1, int)
        assert 0 <= hash1 <= 0xFFFFFFFFFFFFFFFF

    def test_find_entries_by_path_hash(self):
        """Test finding entries by path hash helper method."""
        parser = TVFSParser()

        entries = [
            TVFSEntry(
                ckey=b"1111111111111111",
                path_hash=0x1111111111111111,
                file_data_id=10000,
            ),
            TVFSEntry(
                ckey=b"2222222222222222",
                path_hash=0x1111111111111111,  # Same hash
                file_data_id=20000,
            ),
            TVFSEntry(
                ckey=b"3333333333333333",
                path_hash=0x2222222222222222,  # Different hash
                file_data_id=30000,
            ),
        ]

        header = TVFSHeader(
            magic=b"TVFS",
            version=1,
            flags=0,
            data_version=0,
            block_count=1,
            entry_count=3,
            max_file_data_id=30000,
        )

        tvfs_file = TVFSFile(header=header, entries=entries)

        # Test finding multiple entries with same hash
        matching = parser.find_entries_by_path_hash(tvfs_file, 0x1111111111111111)
        assert len(matching) == 2
        assert all(e.path_hash == 0x1111111111111111 for e in matching)

    def test_find_entry_by_file_data_id(self):
        """Test finding entry by file data ID helper method."""
        parser = TVFSParser()

        entries = [
            TVFSEntry(
                ckey=b"1111111111111111",
                path_hash=0x1111111111111111,
                file_data_id=10000,
            ),
            TVFSEntry(
                ckey=b"2222222222222222",
                path_hash=0x2222222222222222,
                file_data_id=20000,
            ),
        ]

        header = TVFSHeader(
            magic=b"TVFS",
            version=1,
            flags=0,
            data_version=0,
            block_count=1,
            entry_count=2,
            max_file_data_id=20000,
        )

        tvfs_file = TVFSFile(header=header, entries=entries)

        # Test finding existing entry
        entry = parser.find_entry_by_file_data_id(tvfs_file, 10000)
        assert entry is not None
        assert entry.file_data_id == 10000
        assert entry.ckey == b"1111111111111111"

        # Test not finding entry
        entry = parser.find_entry_by_file_data_id(tvfs_file, 99999)
        assert entry is None


class TestTVFSEdgeCases:
    """Test edge cases and error conditions."""

    def test_large_entries(self):
        """Test handling large number of entries."""
        parser = TVFSParser()

        # Create file with 1000 entries
        num_entries = 1000
        header = TVFSHeader(
            magic=b"TVFS",
            version=1,
            flags=0x07,
            data_version=2,
            reserved=0,
            block_count=1,
            entry_count=num_entries,
            max_file_data_id=num_entries - 1,
        )

        entries = []
        for i in range(num_entries):
            # Create proper 16-byte content key
            ckey = f"{i:016d}".encode()[:16].ljust(16, b"\x00")
            entries.append(
                TVFSEntry(
                    ckey=ckey,
                    path_hash=(i * 0x1111111111111111) & 0xFFFFFFFFFFFFFFFF,
                    file_data_id=i,
                )
            )

        tvfs_file = TVFSFile(header=header, entries=entries)
        data = parser.build(tvfs_file)

        # Should be able to parse it back
        parsed = parser.parse(data)
        assert len(parsed.entries) == num_entries
        assert parsed.entries[500].file_data_id == 500

    def test_max_values(self):
        """Test with maximum values (except version which must be 1)."""
        parser = TVFSParser()

        header = TVFSHeader(
            magic=b"TVFS",
            version=1,  # Must be 1 (validated)
            flags=255,  # Max uint8
            data_version=255,  # Max uint8
            reserved=255,  # Max uint8
            block_count=0xFFFFFFFF,  # Max uint32
            entry_count=1,
            max_file_data_id=0xFFFFFFFF,  # Max uint32
        )

        entry = TVFSEntry(
            ckey=b"\xff" * 16,  # All 0xFF bytes
            path_hash=0xFFFFFFFFFFFFFFFF,  # Max uint64
            file_data_id=0xFFFFFFFF,  # Max uint32
        )

        tvfs_file = TVFSFile(header=header, entries=[entry])
        data = parser.build(tvfs_file)

        # Should be able to parse it back
        parsed = parser.parse(data)
        assert parsed.header.version == 1
        assert parsed.entries[0].path_hash == 0xFFFFFFFFFFFFFFFF

    def test_zero_values(self):
        """Test with zero values (except version which must be 1)."""
        parser = TVFSParser()

        header = TVFSHeader(
            magic=b"TVFS",
            version=1,  # Must be 1 (validated)
            flags=0,
            data_version=0,
            reserved=0,
            block_count=0,
            entry_count=1,
            max_file_data_id=0,
        )

        entry = TVFSEntry(
            ckey=b"\x00" * 16,  # All zero bytes
            path_hash=0,
            file_data_id=0,
        )

        tvfs_file = TVFSFile(header=header, entries=[entry])
        data = parser.build(tvfs_file)

        # Should be able to parse it back
        parsed = parser.parse(data)
        assert parsed.header.version == 1
        assert parsed.entries[0].path_hash == 0
        assert parsed.entries[0].ckey == b"\x00" * 16

    def test_unsupported_version_rejected(self):
        """Test that version != 1 is rejected during parsing."""
        parser = TVFSParser()
        data = struct.pack(">4sBBBBIII", b"TVFS", 2, 0, 0, 0, 0, 0, 0)

        with pytest.raises(ValueError, match="Unsupported TVFS version: 2"):
            parser.parse(data)

    def test_version_zero_rejected(self):
        """Version 0 is rejected per Agent.exe FileManifestReader::ParseHeader.

        tact::FileManifestReader::ParseHeader (0x6cea7f) rejects version == 0
        with: 'Unsupported file manifest version: 0. This client only supports
        non-zero versions <= 1'.
        """
        parser = TVFSParser()
        data = struct.pack(">4sBBBBIII", b"TVFS", 0, 0, 0, 0, 0, 0, 0)

        with pytest.raises(ValueError, match="Unsupported TVFS version: 0"):
            parser.parse(data)


class TestTVFSBuilderAndEdgeCases:
    """Test TVFSBuilder class methods and other uncovered paths."""

    def test_tvfs_file_str(self):
        """TVFSFile.__str__ returns a readable string."""
        from cascette_tools.formats.tvfs import TVFSFile, TVFSHeader

        header = TVFSHeader(
            magic=b"TVFS",
            version=1,
            flags=0,
            data_version=1,
            block_count=0,
            entry_count=0,
            max_file_data_id=0,
        )
        tvfs = TVFSFile(header=header, entries=[])
        assert "TVFS" in str(tvfs)

    def test_builder_build(self):
        """TVFSBuilder.build() delegates to TVFSParser.build()."""
        from cascette_tools.formats.tvfs import (
            TVFSBuilder,
            TVFSFile,
            TVFSHeader,
        )

        header = TVFSHeader(
            magic=b"TVFS",
            version=1,
            flags=0,
            data_version=1,
            block_count=0,
            entry_count=0,
            max_file_data_id=0,
        )
        tvfs = TVFSFile(header=header, entries=[])
        builder = TVFSBuilder()
        result = builder.build(tvfs)
        assert result[:4] == b"TVFS"

    def test_create_empty(self):
        """TVFSBuilder.create_empty() returns a valid empty TVFSFile."""
        from cascette_tools.formats.tvfs import TVFSBuilder, TVFSParser

        tvfs = TVFSBuilder.create_empty()
        assert tvfs.header.version == 1
        assert len(tvfs.entries) == 0
        parser = TVFSParser()
        binary = parser.build(tvfs)
        parsed = parser.parse(binary)
        assert parsed.header.version == 1

    def test_create_with_entries(self):
        """TVFSBuilder.create_with_entries() sets entry_count and max_file_data_id."""
        from cascette_tools.formats.tvfs import TVFSBuilder, TVFSEntry, TVFSParser

        entries = [
            TVFSEntry(ckey=b"\x01" * 16, path_hash=111, file_data_id=10),
            TVFSEntry(ckey=b"\x02" * 16, path_hash=222, file_data_id=20),
        ]
        tvfs = TVFSBuilder.create_with_entries(entries)
        assert tvfs.header.entry_count == 2
        assert tvfs.header.max_file_data_id == 20
        parser = TVFSParser()
        binary = parser.build(tvfs)
        parsed = parser.parse(binary)
        assert len(parsed.entries) == 2


# ---------------------------------------------------------------------------
# TVFS v3 (CASC v3) parser tests
# ---------------------------------------------------------------------------


def _build_v3_tvfs(paths: list[tuple[str, int]], cft: list[tuple[bytes, int]]) -> bytes:
    """Build a minimal TVFS v3 file: path table (files), VFS table, CFT."""
    # CFT: ekey(9) + encoded_size(4) + ckey(9) + est(1) + patch(1) for flags=7
    # flags 0x07: include ckey + est + patch. cft sizes: cft_offs_size=1 (small), est_offs_size=1.
    # Simplest: build CFT first (its size determines cft_offs_size).
    cft_data = b""
    for ekey, enc_size in cft:
        assert len(ekey) == 9
        cft_data += ekey + enc_size.to_bytes(4, "big")
        cft_data += bytes(9)  # ckey
        cft_data += b"\x00"  # est index (1 byte)
        cft_data += b"\x00"  # patch offset (1 byte)
    cft_size = len(cft_data)

    # VFS table: for each path, one span: file_offset(4)+span_length(4)+cft_offset(1)
    vfs_data = b""
    for i, (_, vfs_off) in enumerate(paths):
        _ = vfs_off
        vfs_data += b"\x01"  # span_count = 1
        vfs_data += (0).to_bytes(4, "big")  # file_offset
        vfs_data += (100).to_bytes(4, "big")  # span_length
        cft_off = i * (9 + 4 + 9 + 1 + 1)
        vfs_data += cft_off.to_bytes(1, "big")
    vfs_size = len(vfs_data)

    # Path table: each path is a single-level fragment
    path_data = b""
    for path, vfs_off in paths:
        # separator + name fragment (len byte + name) + 0xFF + NodeValue(vfs_off)
        name = path.encode()
        path_data += b"\x00" + bytes([len(name)]) + name
        path_data += b"\xff" + vfs_off.to_bytes(4, "big")

    path_off = 46
    path_sz = len(path_data)
    cft_off = path_off + path_sz
    vfs_off = cft_off + cft_size

    header = bytearray()
    header += b"TVFS"
    header += bytes([1, 46, 9, 9])  # version, header_size, ekey_size, pkey_size
    header += (0x07).to_bytes(4, "big")  # flags: ckey+est+patch
    header += path_off.to_bytes(4, "big")
    header += path_sz.to_bytes(4, "big")
    header += vfs_off.to_bytes(4, "big")
    header += vfs_size.to_bytes(4, "big")
    header += cft_off.to_bytes(4, "big")
    header += cft_size.to_bytes(4, "big")
    header += (1).to_bytes(2, "big")  # max_depth
    header += path_off.to_bytes(4, "big")  # est offset (fake)
    header += (0).to_bytes(4, "big")  # est size

    blob = bytes(header) + path_data + cft_data + vfs_data
    return blob


class TestTVFSV3HeaderValidation:
    """TVFS v3 header field validation."""

    def _minimal_header(
        self, ekey_size: int = 9, pkey_size: int = 9, header_size: int = 38
    ) -> bytes:
        header = bytearray()
        header += b"TVFS"
        header += bytes([1, header_size, ekey_size, pkey_size])
        header += (0).to_bytes(4, "big")
        header += (38).to_bytes(4, "big") + (0).to_bytes(4, "big")
        header += (38).to_bytes(4, "big") + (0).to_bytes(4, "big")
        header += (38).to_bytes(4, "big") + (0).to_bytes(4, "big")
        header += (0).to_bytes(2, "big")
        return bytes(header)

    def test_accepts_key_sizes_1_to_16(self) -> None:
        parser = TVFSV3Parser()
        for size in (1, 9, 16):
            tf = parser.parse(self._minimal_header(ekey_size=size, pkey_size=size))
            assert tf.header.ekey_size == size

    def test_rejects_out_of_range_key_sizes(self) -> None:
        with pytest.raises(ValueError, match="Invalid TVFS v3 key sizes"):
            TVFSV3Parser().parse(self._minimal_header(ekey_size=17))
        with pytest.raises(ValueError, match="Invalid TVFS v3 key sizes"):
            TVFSV3Parser().parse(self._minimal_header(pkey_size=0))

    def test_rejects_short_header_size(self) -> None:
        with pytest.raises(ValueError, match="Invalid TVFS v3 header size"):
            TVFSV3Parser().parse(self._minimal_header(header_size=37))


class TestTVFSV3Parser:
    """Tests for the CASC v3 TVFS parser."""

    def test_parse_header_v3(self):
        """Parse the 46-byte v3 header with EST fields."""
        cft = [(bytes(range(1, 10)), 100), (bytes(range(10, 19)), 200)]
        paths = [("dir/file1", 0), ("dir/file2", 10)]
        data = _build_v3_tvfs(paths, cft)
        parser = TVFSV3Parser()
        tf = parser.parse(data)

        assert tf.header.magic == b"TVFS"
        assert tf.header.format_version == 1
        assert tf.header.header_size == 46
        assert tf.header.ekey_size == 9
        assert tf.header.flags == 0x07
        assert tf.header.has_encoding_spec()
        assert tf.header.includes_content_keys()
        assert tf.header.has_patch_support()

    def test_parse_cft_entries(self):
        """Parse CFT entries with all optional fields (flags=7)."""
        cft = [(bytes(range(1, 10)), 100), (bytes(range(10, 19)), 200)]
        paths = [("dir/file1", 0), ("dir/file2", 10)]
        data = _build_v3_tvfs(paths, cft)
        tf = TVFSV3Parser().parse(data)

        assert len(tf.container_entries) == 2
        e0 = tf.container_entries[0]
        assert e0.ekey == bytes(range(1, 10))
        assert e0.encoded_size == 100
        assert e0.content_key is not None
        assert e0.est_index == 0
        assert e0.patch_offset == 0

    def test_parse_paths_and_resolution(self):
        """Resolve file paths to ekeys via path table -> VFS -> CFT."""
        cft = [(bytes(range(1, 10)), 100), (bytes(range(10, 19)), 200)]
        paths = [("dir/file1", 0), ("dir/file2", 10)]
        data = _build_v3_tvfs(paths, cft)
        tf = TVFSV3Parser().parse(data)

        assert len(tf.path_files) == 2
        p2e = tf.path_to_ekey()
        assert len(p2e) == 2
        # VFS offset 0 -> first CFT entry; offset 12 -> second
        assert p2e["dir/file1"] == bytes(range(1, 10))
        assert p2e["dir/file2"] == bytes(range(10, 19))

    def test_cft_ekey_set(self):
        """Distinct ekeys from the CFT."""
        cft = [(bytes(range(1, 10)), 100), (bytes(range(10, 19)), 200)]
        data = _build_v3_tvfs([("a", 0)], cft)
        tf = TVFSV3Parser().parse(data)
        assert tf.cft_ekey_set() == {bytes(range(1, 10)), bytes(range(10, 19))}

    def test_rejects_short_data(self):
        """Data shorter than the 38-byte header is rejected."""
        with pytest.raises(ValueError):
            TVFSV3Parser().parse(b"TVFS" + b"\x00" * 10)

    def test_rejects_bad_magic(self):
        """Non-TVFS magic is rejected."""
        cft = [(bytes(range(1, 10)), 100)]
        data = _build_v3_tvfs([("a", 0)], cft)
        data = b"XXXX" + data[4:]
        with pytest.raises(ValueError):
            TVFSV3Parser().parse(data)

    def test_resolves_flat_cft_patched_vfs(self):
        """Resolution handles the flat 9-byte ekey CFT (1.15.4+ patched VFS).

        Patched VFS shards store the CFT as a flat array of 9-byte ekeys;
        span cft_offsets are multiples of ekey_size (9), NOT of the
        flag-derived entry size (27 with flags=0x7). The GCD-derived stride
        must resolve every span offset."""
        # Build a TVFS with a flat 9-byte CFT: 6 ekeys, spans at offsets
        # 0, 9, 18, 27, 36, 45 (2 full + 2 partial 27-byte "entries").
        ekeys = [bytes([i + 1]) * 9 for i in range(6)]
        cft_data = b"".join(ekeys)
        cft_sz = len(cft_data)
        cft_offs_size = 1 if cft_sz <= 0xFF else (2 if cft_sz <= 0xFFFF else 3)

        # VFS table: 6 single-span entries pointing at each 9-byte ekey
        vfs_data = b""
        for i in range(6):
            vfs_data += b"\x01"  # span_count
            vfs_data += (0).to_bytes(4, "big")  # file_offset
            vfs_data += (100).to_bytes(4, "big")  # span_length
            vfs_data += (i * 9).to_bytes(cft_offs_size, "big")

        # Path table: one path per span
        path_data = b""
        for i in range(6):
            name = f"file{i}".encode()
            path_data += b"\x00" + bytes([len(name)]) + name
            path_data += b"\xff" + (i * (1 + 8 + cft_offs_size)).to_bytes(4, "big")

        path_off = 46
        path_sz = len(path_data)
        cft_off = path_off + path_sz
        vfs_off = cft_off + cft_sz

        header = bytearray()
        header += b"TVFS"
        header += bytes([1, 46, 9, 9])
        header += (0x07).to_bytes(4, "big")  # flags: ckey + est + patch
        header += path_off.to_bytes(4, "big") + path_sz.to_bytes(4, "big")
        header += vfs_off.to_bytes(4, "big") + len(vfs_data).to_bytes(4, "big")
        header += cft_off.to_bytes(4, "big") + cft_sz.to_bytes(4, "big")
        header += (0).to_bytes(2, "big")  # max_depth
        header += (0).to_bytes(4, "big") + (0).to_bytes(4, "big")  # est off/sz
        data = bytes(header) + path_data + cft_data + vfs_data

        tf = TVFSV3Parser().parse(data)
        assert len(tf.path_files) == 6
        p2e = tf.path_to_ekey()
        # Every span offset (0, 9, 18, 27, 36, 45) is a multiple of 9 but
        # only 0 and 27 are multiples of the flag-derived entry size 27.
        assert len(p2e) == 6
        for i in range(6):
            assert p2e[f"file{i}"] == ekeys[i]

    def test_flat_cft_partial_align(self):
        """A flat CFT with a non-multiple-of-27 span still resolves."""
        # Mirrors the 1.15.4 patched shard: spans at 9 and 18 land mid-27.
        ekeys = [bytes([i + 1]) * 9 for i in range(3)]
        cft_data = b"".join(ekeys)
        cft_sz = len(cft_data)
        cft_offs_size = 1
        vfs_data = b""
        for off in (0, 9, 18):
            vfs_data += b"\x01" + (0).to_bytes(4, "big") + (100).to_bytes(4, "big")
            vfs_data += off.to_bytes(cft_offs_size, "big")
        path_data = b""
        for i in range(3):
            name = f"f{i}".encode()
            path_data += b"\x00" + bytes([len(name)]) + name
            path_data += b"\xff" + (i * (1 + 8 + cft_offs_size)).to_bytes(4, "big")
        path_off = 46
        cft_off = path_off + len(path_data)
        vfs_off = cft_off + cft_sz
        header = bytearray()
        header += b"TVFS"
        header += bytes([1, 46, 9, 9])
        header += (0x07).to_bytes(4, "big")
        header += path_off.to_bytes(4, "big") + len(path_data).to_bytes(4, "big")
        header += vfs_off.to_bytes(4, "big") + len(vfs_data).to_bytes(4, "big")
        header += cft_off.to_bytes(4, "big") + cft_sz.to_bytes(4, "big")
        header += (
            (0).to_bytes(2, "big") + (0).to_bytes(4, "big") + (0).to_bytes(4, "big")
        )
        data = bytes(header) + path_data + cft_data + vfs_data
        tf = TVFSV3Parser().parse(data)
        p2e = tf.path_to_ekey()
        assert len(p2e) == 3
        assert p2e["f0"] == ekeys[0]
        assert p2e["f1"] == ekeys[1]  # span at 9
        assert p2e["f2"] == ekeys[2]  # span at 18
