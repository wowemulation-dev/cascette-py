"""Detect file-format versions for a build from CDN content.

Given a build config + CDN config, fetches the manifests the client
downloads (root, install, download, size, encoding) and reports their
format versions, plus the CDN archive index footer version and BLTE magic.
This is the CDN-side half of the per-build format registry; the
container-side half (client CAS: idx, local headers, segment headers,
shmem) is detected from a local install.

Format versions are recorded per build so drift across branches
(1.13 / 1.14 / 1.15) can be observed rather than assumed.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from cascette_tools.core.cdn import CDNClient
from cascette_tools.core.types import Product
from cascette_tools.formats.archive import ArchiveIndexParser
from cascette_tools.formats.blte import decompress_blte, is_blte
from cascette_tools.formats.config import (
    BuildConfigParser,
    CDNConfigParser,
    ConfigFileInfo,
)
from cascette_tools.formats.download import DownloadParser
from cascette_tools.formats.encoding import EncodingParser
from cascette_tools.formats.install import InstallParser
from cascette_tools.formats.root import RootParser
from cascette_tools.formats.size import SizeParser


@dataclass
class BuildFormats:
    """Detected format versions for one build."""

    root_version: int | None = None
    install_version: int | None = None
    download_version: int | None = None
    size_version: int | None = None
    # Presence of the size manifest. Distinguishes an era build that
    # predates the size manifest (False) from one not yet scanned (None).
    size_present: bool | None = None
    encoding_version: int | None = None
    archive_index_version: int | None = None
    blte_magic: str | None = None
    vfs_version: int | None = None
    vfs_manifests: int | None = None

    # Structural markers beyond the coarse version ints. The version
    # bytes above (esp. download_version, a raw header byte) are not a
    # monotonic canonical format id across the retail timeline, so we also
    # record the per-format structural fields that actually vary.
    dl_flag_size: int | None = None
    dl_has_checksum: int | None = None
    dl_base_priority: int | None = None
    dl_hash_size: int | None = None
    dl_entries: int | None = None
    archives: int | None = None
    patch_archives: int | None = None
    patch_config_present: int | None = None
    patch_manifest_present: int | None = None
    # Container-side (filled by a local install scan, not CDN)
    idx_version: int | None = None
    local_header_version: int | None = None
    segment_header_bytes: int | None = None
    shmem_version: int | None = None
    # KMT idx header segment_size (bytes 0x10-0x18, LE u64): total
    # addressable space. 0x4000000000 (256 GiB) for 1.15.5-and-earlier
    # generations; 0xFFC0000000 (1023 GiB) since 1.15.6 — a store with a
    # mismatched value is rejected by the client (needs-repair).
    kmt_segment_size: int | None = None

    # Diagnostics
    warnings: list[str] = field(default_factory=list)

    def to_columns(self) -> dict[str, int | str | None]:
        """Return the CDN-side fields as a column-name → value mapping."""
        return {
            "root_version": self.root_version,
            "install_version": self.install_version,
            "download_version": self.download_version,
            "size_version": self.size_version,
            "size_present": self.size_present,
            "encoding_version": self.encoding_version,
            "archive_index_version": self.archive_index_version,
            "blte_magic": self.blte_magic,
            "vfs_version": self.vfs_version,
            "vfs_manifests": self.vfs_manifests,
            "dl_flag_size": self.dl_flag_size,
            "dl_has_checksum": self.dl_has_checksum,
            "dl_base_priority": self.dl_base_priority,
            "dl_hash_size": self.dl_hash_size,
            "dl_entries": self.dl_entries,
            "archives": self.archives,
            "patch_archives": self.patch_archives,
            "patch_config_present": self.patch_config_present,
            "patch_manifest_present": self.patch_manifest_present,
        }


def detect_cdn_formats(
    build_config_hash: str,
    cdn_config_hash: str,
    *,
    product: Product = Product.WOW_CLASSIC,
    region: str = "us",
) -> BuildFormats:
    """Fetch a build's manifests from CDN and detect their format versions.

    Args:
        build_config_hash: Build config hash from the versions endpoint
        cdn_config_hash: CDN config hash from the versions endpoint
        product: Product enum for the CDN path
        region: CDN region

    Returns:
        BuildFormats with CDN-side versions and any warnings.
    """
    fmts = BuildFormats()
    cdn = CDNClient(product, region=region)
    try:
        # Build config
        bc_raw = cdn.fetch_config(build_config_hash, config_type="build")
        bc_data = decompress_blte(bc_raw) if is_blte(bc_raw) else bc_raw
        bc = BuildConfigParser().parse(bc_data)

        # CDN config (archive index footer version needs one index file)
        cc_raw = cdn.fetch_config(cdn_config_hash, config_type="cdn")
        cc_data = decompress_blte(cc_raw) if is_blte(cc_raw) else cc_raw
        cc = CDNConfigParser().parse(cc_data)

        # Structural markers from build + CDN config: archive counts and
        # whether the build declares a patch layer (patch_config / patch
        # manifest). Distinguishes patch-able builds (e.g. 6.0.2.19033 has
        # patch_config + 34 patch_archives) from pure-base ones.
        fmts.archives = len(cc.archives)
        fmts.patch_archives = len(cc.patch_archives)
        fmts.patch_config_present = 1 if bc.patch_config else 0
        fmts.patch_manifest_present = 1 if bc.patch else 0
        # Encoding file: version from the header
        enc_info = bc.get_encoding_info()
        if enc_info and enc_info.encoding_key:
            try:
                enc_raw = cdn.fetch_data(enc_info.encoding_key)
                enc_data = decompress_blte(enc_raw) if is_blte(enc_raw) else enc_raw
                enc = EncodingParser().parse(enc_data)
                fmts.encoding_version = enc.header.version
            except Exception as e:  # noqa: BLE001
                fmts.warnings.append(f"encoding: {e}")
        else:
            fmts.warnings.append("encoding: no encoding key in build config")

        # BLTE magic: from the raw encoding file (first 4 bytes)
        if enc_info and enc_info.encoding_key:
            try:
                raw4 = cdn.fetch_data(enc_info.encoding_key)[:4]
                fmts.blte_magic = raw4.hex().upper()
            except Exception:  # noqa: BLE001
                pass

        # Manifest EKey: modern build configs list an inline encoding key;
        # older builds (6.0/7.x-era and before) list only a content key, so
        # resolve it through the encoding table -- same as the root file.
        def _manifest_ekey(info: ConfigFileInfo | None) -> str | None:
            if info is None:
                return None
            if info.encoding_key:
                return info.encoding_key
            if info.content_key:
                return _resolve_ekey(cdn, enc_info, bc, info.content_key)
            return None

        # Root manifest (TVFS): resolve CKey -> EKey via encoding, then parse
        root_ckey = bc.root
        if root_ckey:
            try:
                root_ekey = _resolve_ekey(cdn, enc_info, bc, root_ckey)
                if root_ekey:
                    root_raw = cdn.fetch_data(root_ekey)
                    root_data = (
                        decompress_blte(root_raw) if is_blte(root_raw) else root_raw
                    )
                    root = RootParser().parse(root_data)
                    fmts.root_version = root.header.version
                else:
                    fmts.warnings.append("root: ekey not resolvable")
            except Exception as e:  # noqa: BLE001
                fmts.warnings.append(f"root: {e}")

        # Install manifest
        inst_info = bc.get_install_info()
        inst_ekey = _manifest_ekey(inst_info)
        if inst_ekey:
            try:
                inst_raw = cdn.fetch_data(inst_ekey)
                inst_data = decompress_blte(inst_raw) if is_blte(inst_raw) else inst_raw
                inst = InstallParser().parse(inst_data)
                fmts.install_version = inst.version
            except Exception as e:  # noqa: BLE001
                fmts.warnings.append(f"install: {e}")

        # Download manifest
        dl_info = bc.get_download_info()
        dl_ekey = _manifest_ekey(dl_info)
        if dl_ekey:
            try:
                dl_raw = cdn.fetch_data(dl_ekey)
                dl_data = decompress_blte(dl_raw) if is_blte(dl_raw) else dl_raw
                dl = DownloadParser().parse(dl_data)
                fmts.download_version = dl.header.version
                fmts.dl_flag_size = dl.header.flag_size
                fmts.dl_has_checksum = 1 if dl.header.has_checksum else 0
                fmts.dl_base_priority = dl.header.base_priority
                fmts.dl_hash_size = dl.header.ekey_size
                fmts.dl_entries = dl.header.entry_count
            except Exception as e:  # noqa: BLE001
                fmts.warnings.append(f"download: {e}")

        # Size manifest: version from the 15-byte DS header (byte 2).
        size_info = bc.get_size_info()
        size_ekey = _manifest_ekey(size_info)
        # Presence is decided by whether the build declares a size manifest;
        # False means the build predates the size manifest (pre-8.3).
        fmts.size_present = size_ekey is not None
        if size_ekey:
            try:
                sz_raw = cdn.fetch_data(size_ekey)
                sz_data = decompress_blte(sz_raw) if is_blte(sz_raw) else sz_raw
                # version is header byte 2 after the "DS" magic
                if len(sz_data) >= 3:
                    fmts.size_version = sz_data[2]
                try:
                    sz = SizeParser().parse(sz_data)
                    fmts.size_version = sz.header.version
                except Exception as e:  # noqa: BLE001
                    fmts.warnings.append(f"size (parse): {e}")
            except Exception as e:  # noqa: BLE001
                fmts.warnings.append(f"size: {e}")
        # VFS (TVFS) layer: present in 1.14.4+ build configs as
        # vfs-root + vfs-N. Read the vfs-root manifest header version and
        # count the numbered manifests. Absent on pre-1.14.4 builds.
        vfs_root_info = bc.get_vfs_root_info()
        vfs_entries = bc.get_vfs_entries()
        if vfs_root_info is not None or vfs_entries:
            fmts.vfs_manifests = 1 + len(vfs_entries)  # vfs-root + vfs-N
            root_ekey = (
                vfs_root_info.encoding_key
                if vfs_root_info is not None
                else (vfs_entries[0][1].encoding_key if vfs_entries else None)
            )
            if root_ekey:
                try:
                    vfs_raw = cdn.fetch_data(root_ekey)
                    vfs_data = decompress_blte(vfs_raw) if is_blte(vfs_raw) else vfs_raw
                    if len(vfs_data) >= 5 and vfs_data[:4] == b"TVFS":
                        fmts.vfs_version = vfs_data[4]
                except Exception as e:  # noqa: BLE001
                    fmts.warnings.append(f"vfs: {e}")
        else:
            fmts.vfs_manifests = 0

        # Archive index footer version: parse the first archive's index
        if cc.archives:
            try:
                idx_raw = cdn.fetch_data(cc.archives[0], is_index=True)
                idx = ArchiveIndexParser().parse(idx_raw)
                fmts.archive_index_version = idx.footer.version
            except Exception as e:  # noqa: BLE001
                fmts.warnings.append(f"archive_index: {e}")
        else:
            fmts.warnings.append("archive_index: no archives in CDN config")
    finally:
        cdn.close()
    return fmts


def _resolve_ekey(
    cdn: CDNClient, enc_info: object, bc: object, ckey: str
) -> str | None:
    """Resolve a content key to an encoding key via the encoding file."""
    from cascette_tools.formats.encoding import EncodingParser

    if enc_info is None or not getattr(enc_info, "encoding_key", None):
        return None
    enc_raw = cdn.fetch_data(enc_info.encoding_key)  # type: ignore[attr-defined]
    enc_data = decompress_blte(enc_raw) if is_blte(enc_raw) else enc_raw
    parser = EncodingParser()
    enc_file = parser.parse(enc_data)
    ekeys = parser.find_content_key(enc_data, enc_file, bytes.fromhex(ckey))
    return ekeys[0].hex() if ekeys else None


def loose_files_for_build(
    build_config_hash: str,
    cdn_config_hash: str,
    *,
    product: Product = Product.WOW_CLASSIC,
    region: str = "us",
    tag_filter: set[str] | None = None,
) -> list[str]:
    """Enumerate a build's loose content files (hex EKeys).

    Loose files are standalone CDN files at ``data/<aa>/<bb>/<ekey>`` that are
    packed in no data archive. On 8.3+ CDN configs they are listed in the
    ``file-index``; older builds (6.0-7.1) have no file-index, so they are
    derived as the download-manifest content EKeys absent from every data-
    archive index (mirroring build_file_tree's fallback). Manifests are not
    part of the download manifest, so they are naturally excluded.

    Args:
        build_config_hash: Build config hash from the versions endpoint.
        cdn_config_hash: CDN config hash from the versions endpoint.
        product: Product enum for the CDN path.
        region: CDN region.
        tag_filter: Optional set of download tags; None lists every
            download-manifest entry.

    Returns:
        Sorted list of loose-file EKeys (hex, lowercase).
    """
    cdn = CDNClient(product, region=region)
    idx_parser = ArchiveIndexParser()
    try:
        bc_data = cdn.fetch_config(build_config_hash, config_type="build")
        bc = BuildConfigParser().parse(
            decompress_blte(bc_data) if is_blte(bc_data) else bc_data
        )
        cc_data = cdn.fetch_config(cdn_config_hash, config_type="cdn")
        cc = CDNConfigParser().parse(
            decompress_blte(cc_data) if is_blte(cc_data) else cc_data
        )

        enc_info = bc.get_encoding_info()
        dl_info = bc.get_download_info()
        if not dl_info or not dl_info.content_key:
            return []
        dl_ekey = _resolve_ekey(cdn, enc_info, bc, dl_info.content_key)
        if not dl_ekey:
            return []

        dl_raw = cdn.fetch_data(dl_ekey)
        dl_data = decompress_blte(dl_raw) if is_blte(dl_raw) else dl_raw
        dl = DownloadParser().parse(dl_data)

        download_ekeys: list[str] = []
        for e in dl.entries:
            tags = set(getattr(e, "tags", None) or [])
            if tag_filter is None or tag_filter.issubset(tags):
                download_ekeys.append(bytes(e.ekey).hex())

        # Every EKey present in any data archive index.
        archive_ekeys: set[str] = set()
        for archive_hash in cc.archives:
            try:
                idx_raw = cdn.fetch_data(archive_hash, is_index=True)
                idx = idx_parser.parse(idx_raw)
                for chunk in idx.chunks:
                    for entry in chunk.entries:
                        archive_ekeys.add(bytes(entry.ekey).hex())
            except Exception:
                continue

        return sorted(k for k in download_ekeys if k not in archive_ekeys)
    finally:
        cdn.close()


def detect_container_formats(install_path: str) -> BuildFormats:
    """Detect container-side format versions from a local CAS install.

    Reads ``Data/data``: the idx files (KMT version), the segment header
    (480 bytes, 16 reconstruction headers), the 30-byte LocalHeader
    structure, and the shmem protocol version (if present).

    Args:
        install_path: Root of a local installation (containing ``Data/data``)

    Returns:
        BuildFormats with container-side versions filled in.
    """
    from pathlib import Path

    from cascette_tools.core.local_storage import (
        LOCAL_HEADER_SIZE,
        LocalFileHeader,
        parse_local_idx_file,
    )

    fmts = BuildFormats()
    data_dir = Path(install_path) / "Data" / "data"
    if not data_dir.exists():
        fmts.warnings.append("container: Data/data not found")
        return fmts

    # IDX version + KMT header segment_size: parse the first idx file
    idx_files = sorted(data_dir.glob("*.idx"))
    if idx_files:
        try:
            raw_idx = idx_files[0].read_bytes()
            info = parse_local_idx_file(raw_idx)
            fmts.idx_version = info.version
            if len(raw_idx) >= 0x18:
                # Header bytes 0x10-0x18 (LE u64): total addressable space.
                # 0x4000000000 (256 GiB) pre-1.15.6; 0xFFC0000000 since.
                fmts.kmt_segment_size = int.from_bytes(raw_idx[0x10:0x18], "little")
        except Exception as e:  # noqa: BLE001
            fmts.warnings.append(f"container idx: {e}")
    else:
        fmts.warnings.append("container: no idx files")

    # Segment header: data.000 first 480 bytes, 16 x 30-byte LocalHeaders
    d0 = data_dir / "data.000"
    if d0.exists():
        head = d0.read_bytes()[:480]
        if len(head) >= 480:
            fmts.segment_header_bytes = 480
            _ = LocalFileHeader.from_bytes(head[:LOCAL_HEADER_SIZE])
            fmts.local_header_version = 30  # fixed 30-byte structure
        else:
            fmts.warnings.append("container: data.000 too small for segment header")
    else:
        fmts.warnings.append("container: no data.000")

    # shmem protocol version: byte 0 of the shmem file (client-written v4)
    shmem_file = data_dir / "shmem"
    if shmem_file.exists():
        fmts.shmem_version = shmem_file.read_bytes()[0]

    return fmts
