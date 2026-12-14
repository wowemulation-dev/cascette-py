"""Installation commands implementing the NGDP/CASC installation workflow.

Implements the agent.exe installation flow:

1. Fetch BuildConfig and CDNConfig
2. Download encoding file directly from CDN
3. Parse encoding file to resolve content keys
4. Fetch install/download manifests using resolved encoding keys
5. Install content to CASC container storage

Key insight: The encoding file IS available as a loose CDN file.
Archive-groups are generated LOCALLY by Battle.net client.
"""

from __future__ import annotations

import asyncio
from collections import defaultdict
from pathlib import Path
from typing import Any, cast

import click
import structlog
from pydantic import BaseModel, Field
from rich.console import Console
from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, TextColumn
from rich.table import Table

from cascette_tools.core.build_update import (
    classify_files,
    compare_configs,
)
from cascette_tools.core.cdn import CDNClient
from cascette_tools.core.cdn_archive_fetcher import (
    CdnArchiveFetcher,
    parse_cdn_config_archives,
)
from cascette_tools.core.config import AppConfig
from cascette_tools.core.containerless_storage import ContainerlessStorage
from cascette_tools.core.containerless_update import (
    classify_containerless_files,
)
from cascette_tools.core.download_queue import DownloadQueue, DownloadResult
from cascette_tools.core.encoding_cache import EncodingCache
from cascette_tools.core.install_state import InstallState
from cascette_tools.core.integrity import IntegrityError
from cascette_tools.core.local_storage import (
    LocalIndexEntry,
    LocalStorage,
    compute_bucket,
    parse_local_idx_file,
)
from cascette_tools.core.product_state import (
    ProductInfo,
    generate_all_state_files,
)
from cascette_tools.core.types import LocaleConfig, Product
from cascette_tools.core.utils import PathNormalizer, format_size
from cascette_tools.formats.blte import BLTEBuilder, decompress_blte, is_blte
from cascette_tools.formats.build_info import (
    BuildInfoParser,
    LocalBuildInfo,
    create_build_info,
    parse_tag_queries,
    update_last_activated,
)
from cascette_tools.formats.config import (
    BuildConfigParser,
    CDNConfigParser,
    PatchConfigParser,
)
from cascette_tools.formats.download import DownloadEntry, DownloadParser, DownloadTag
from cascette_tools.formats.encoding import EncodingFile, EncodingParser, is_encoding
from cascette_tools.formats.file_db import FileDatabase, FileDatabaseParser
from cascette_tools.formats.install import InstallEntry, InstallParser, InstallTag
from cascette_tools.formats.patch_archive import PatchArchiveParser, PatchEntry
from cascette_tools.formats.size import (
    SizeFile,
    SizeParser,
    SizeTag,
    apply_client_tag_queries,
    apply_tag_query,
    is_file_selected,
)
from cascette_tools.formats.zbsdiff import ZbsdiffParser

logger = structlog.get_logger()

# Derive product choices from the Product enum so they stay in sync.
PRODUCT_CHOICES = [p.value for p in Product]


def _get_context_objects(ctx: click.Context) -> tuple[AppConfig, Console, bool, bool]:
    """Extract common context objects."""
    config: AppConfig = ctx.obj["config"]
    console: Console = ctx.obj["console"]
    verbose: bool = ctx.obj["verbose"]
    debug: bool = ctx.obj["debug"]
    return config, console, verbose, debug


def _ecache_path(install_path: Path) -> Path:
    """Resolve the cascette-py ecache location for an install.

    The ecache is a cascette-py-internal CKey->EKey lookup cache used for
    fast delta computation during update(). It is deliberately NOT stored
    inside the client install's Data/ tree: the client manages its own
    Data/ecache at runtime, and writing a foreign ecache pollutes the
    install. Keyed by install path so updates against different installs
    do not collide.
    """
    import hashlib

    data_dir = Path.home() / ".local" / "share" / "cascette-tools"
    key = hashlib.sha256(str(install_path.resolve()).encode()).hexdigest()[:16]
    return data_dir / "ecache" / key


def _populate_ecache(
    ecache_path: Path,
    encoding_data: bytes,
    encoding_file: EncodingFile,
    encoding_parser: EncodingParser,
) -> EncodingCache:
    """Build an encoding cache from a parsed encoding file.

    Iterates all CKey pages and writes CKey->EKey mappings to disk.
    Returns the populated and flushed EncodingCache.
    """
    ecache = EncodingCache(base_path=ecache_path)
    ecache.initialize()

    for page_idx in range(encoding_file.header.ckey_page_count):
        page = encoding_parser.load_ckey_page_sequential(
            encoding_data, encoding_file, page_idx
        )
        for entry in page.entries:
            if entry.encoding_keys:
                ecache.write_entry(entry.content_key, entry.encoding_keys[0], 0)

    ecache.flush()
    return ecache


def get_product_enum(product_code: str) -> Product:
    """Map product code string to Product enum.

    Uses Product StrEnum directly — the enum value IS the product code.
    """
    try:
        return Product(product_code)
    except ValueError:
        raise ValueError(f"Unknown product code: {product_code}") from None


def default_subfolder(product: str) -> str:
    """Product subfolder for loose files, derived from the product code.

    WoW Classic Era and Titan builds place their loose install files under
    ``_classic_era_`` / ``_classic_titan_`` respectively; World of Warcraft
    Forever uses ``_forever_``; all other WoW products use ``_classic_``. A
    ``None`` subfolder (user did not pass ``--subfolder``) resolves to this
    value.
    """
    if product == Product.WOW_CLASSIC_ERA.value:
        return "_classic_era_"
    if product == Product.WOW_CLASSIC_TITAN.value:
        return "_classic_titan_"
    if product == Product.WOW_FOREVER.value:
        return "_forever_"
    return "_classic_"


@click.group()
def install() -> None:
    """Install and manage game content via the NGDP/CASC pipeline."""


@install.command()
@click.argument("build_config_hash", type=str)
@click.argument("cdn_config_hash", type=str)
@click.argument("install_path", type=click.Path(path_type=Path))
@click.option(
    "--product",
    "-r",
    type=click.Choice(PRODUCT_CHOICES),
    default="wow_classic_era",
    help="Product code for Ribbit lookup",
)
@click.option(
    "--region",
    type=click.Choice(["us", "eu", "kr", "tw", "cn"]),
    default=None,
    help="CDN region (default: from config, initially 'kr')",
)
@click.option(
    "--platform",
    type=click.Choice(["Windows", "OSX", "Android", "iOS"]),
    default="Windows",
    help="Target platform",
)
@click.option(
    "--arch",
    type=click.Choice(["x86_64", "x86_32", "arm64"]),
    default="x86_64",
    help="Target architecture",
)
@click.option(
    "--locale",
    type=click.Choice(
        ["enUS", "deDE", "esES", "esMX", "frFR", "koKR", "ptBR", "ruRU", "zhCN", "zhTW"]
    ),
    default="enUS",
    help="Target locale",
)
@click.option(
    "--max-archives",
    "-m",
    type=int,
    default=0,
    help="Maximum archives to download indices for (0 = all)",
)
@click.option(
    "--max-files",
    "-f",
    type=int,
    default=0,
    help="Maximum files to install (0 = all)",
)
@click.option(
    "--priority",
    "-P",
    type=int,
    default=255,
    help="Maximum priority level to install (0 = critical, 255 = all; container mode only)",
)
@click.option(
    "--force",
    is_flag=True,
    default=False,
    help="Override existing .build.info even if config hashes differ (container mode only)",
)
@click.option(
    "--subfolder",
    type=str,
    default=None,
    help="Product subfolder for loose files (container mode only). "
    "Defaults to _classic_era_ / _classic_titan_ for those products, "
    "else _classic_.",
)
@click.option(
    "--loose-only",
    is_flag=True,
    default=False,
    help="Install only install-manifest loose files, skip CASC population (container mode only)",
)
@click.option(
    "--shmem-version",
    type=click.Choice(["4", "5"]),
    default="5",
    help="Shmem protocol version (container mode only)",
)
@click.pass_context
def install_product(
    ctx: click.Context,
    build_config_hash: str,
    cdn_config_hash: str,
    install_path: Path,
    product: str,
    region: str | None,
    platform: str,
    arch: str,
    locale: str,
    max_archives: int,
    max_files: int,
    priority: int,
    force: bool,
    subfolder: str | None,
    loose_only: bool,
    shmem_version: str,
) -> None:
    """Install a product, dispatching on the build config's storage mode.

    The build config's ``build-file-db`` key is the single discriminator
    (A2 alignment with the verified agent workflow): a config carrying it
    installs in containerless mode (loose files + SQLite file DB); a config
    without it installs in container mode (CASC archives). This is the
    unified entry point; the mode-specific commands remain available for
    direct use and auto-dispatch the same way.
    BUILD_CONFIG_HASH and CDN_CONFIG_HASH are the hashes from the versions
    endpoint. INSTALL_PATH is the installation directory.
    """
    config_obj, _console, _verbose, _debug = _get_context_objects(ctx)
    region = region or config_obj.default_region

    # Delegate to install_to_casc, which reads the build config and
    # auto-routes to containerless when build-file-db is present.
    try:
        ctx.invoke(
            install_to_casc,
            build_config_hash=build_config_hash,
            cdn_config_hash=cdn_config_hash,
            install_path=install_path,
            product=product,
            max_archives=max_archives,
            max_files=max_files,
            priority=priority,
            platform=platform,
            arch=arch,
            locale=locale,
            region=region,
            resume=True,
            force=force,
            subfolder=subfolder,
            loose_only=loose_only,
            shmem_version=shmem_version,
        )
    except click.ClickException:
        raise
    except Exception as e:
        logger.error("Install dispatch failed", error=str(e))
        raise click.ClickException(f"Install dispatch failed: {e}") from e


@install.command()
@click.argument("build_config_hash", type=str)
@click.option(
    "--product",
    "-r",
    type=click.Choice(PRODUCT_CHOICES),
    default="wow_classic_era",
    help="Product code for Ribbit lookup",
)
@click.option(
    "--region",
    type=click.Choice(["us", "eu", "kr", "tw", "cn"]),
    default=None,
    help="CDN region (default: from config, initially 'kr')",
)
@click.pass_context
def resolve_manifests(
    ctx: click.Context,
    build_config_hash: str,
    product: str,
    region: str | None,
) -> None:
    """Resolve all manifests starting from a build config hash.

    BUILD_CONFIG_HASH is the hash from the versions endpoint.

    This demonstrates the complete NGDP resolution chain:
    1. BuildConfig -> encoding key
    2. Encoding file -> install/root content key resolution
    3. Install manifest -> file list and sizes
    """
    config_obj, console, verbose, _ = _get_context_objects(ctx)
    region = region or config_obj.default_region

    try:
        # Initialize CDN client with Ribbit integration
        product_enum = get_product_enum(product)
        cdn_client = CDNClient(product_enum, region=region)

        # Step 1: Fetch and parse BuildConfig
        console.print("[cyan]Step 1:[/cyan] Fetching BuildConfig...")
        build_config_data = cdn_client.fetch_config(
            build_config_hash, config_type="build"
        )
        build_config = BuildConfigParser().parse(build_config_data)

        encoding_info = build_config.get_encoding_info()
        install_info = build_config.get_install_info()
        download_info = build_config.get_download_info()

        table = Table(title="BuildConfig")
        table.add_column("Field", style="cyan")
        table.add_column("Value", style="green")
        table.add_row("Build Name", build_config.build_name or "N/A")
        table.add_row("Build UID", build_config.build_uid or "N/A")
        table.add_row("Root Content Key", build_config.root or "N/A")
        table.add_row(
            "Encoding Content Key",
            encoding_info.content_key if encoding_info else "N/A",
        )
        table.add_row(
            "Encoding Encoding Key",
            encoding_info.encoding_key if encoding_info else "N/A",
        )
        table.add_row(
            "Encoding Size",
            f"{encoding_info.size:,}"
            if encoding_info and encoding_info.size
            else "N/A",
        )
        table.add_row(
            "Install Content Key", install_info.content_key if install_info else "N/A"
        )
        table.add_row(
            "Install Size",
            f"{install_info.size:,}" if install_info and install_info.size else "N/A",
        )
        table.add_row(
            "Download Content Key",
            download_info.content_key if download_info else "N/A",
        )
        table.add_row(
            "Download Size",
            f"{download_info.size:,}"
            if download_info and download_info.size
            else "N/A",
        )
        console.print(table)

        if not encoding_info or not encoding_info.encoding_key:
            raise click.ClickException("No encoding key found in BuildConfig")

        # Step 2: Fetch encoding file directly from CDN
        console.print("\n[cyan]Step 2:[/cyan] Fetching encoding file from CDN...")
        console.print(f"  Using encoding key: {encoding_info.encoding_key}")

        encoding_data = cdn_client.fetch_data(encoding_info.encoding_key)
        console.print(f"  Downloaded: {len(encoding_data):,} bytes")

        # Decompress BLTE if needed
        if is_blte(encoding_data):
            console.print("  Format: BLTE compressed")
            encoding_data = decompress_blte(encoding_data)
            console.print(f"  Decompressed: {len(encoding_data):,} bytes")

        # Parse encoding file
        if not is_encoding(encoding_data):
            raise click.ClickException("Downloaded data is not a valid encoding file")

        console.print("\n[cyan]Step 3:[/cyan] Parsing encoding file...")
        encoding_parser = EncodingParser()
        encoding_file = encoding_parser.parse(encoding_data)

        console.print(f"  Version: {encoding_file.header.version}")
        console.print(f"  CKey pages: {encoding_file.header.ckey_page_count}")
        console.print(f"  EKey pages: {encoding_file.header.ekey_page_count}")
        console.print(f"  ESpec entries: {len(encoding_file.espec_table)}")

        # Step 4: Look up install manifest encoding key
        if install_info:
            console.print("\n[cyan]Step 4:[/cyan] Resolving install manifest...")
            install_ckey = bytes.fromhex(install_info.content_key)

            # Find encoding key for install manifest
            install_ekeys = encoding_parser.find_content_key(
                encoding_data, encoding_file, install_ckey
            )

            if install_ekeys:
                install_ekey = install_ekeys[0].hex()
                console.print(f"  Found encoding key: {install_ekey}")

                # Fetch install manifest
                console.print("\n[cyan]Step 5:[/cyan] Fetching install manifest...")
                install_data = cdn_client.fetch_data(install_ekey)
                console.print(f"  Downloaded: {len(install_data):,} bytes")

                if is_blte(install_data):
                    install_data = decompress_blte(install_data)
                    console.print(f"  Decompressed: {len(install_data):,} bytes")

                # Parse install manifest
                console.print("\n[cyan]Step 6:[/cyan] Parsing install manifest...")
                install_parser = InstallParser()
                install_manifest = install_parser.parse(install_data)

                # Display statistics
                table = Table(title="Install Manifest Summary")
                table.add_column("Metric", style="cyan")
                table.add_column("Value", style="green")
                table.add_row("Total Entries", f"{len(install_manifest.entries):,}")
                table.add_row("Total Tags", str(len(install_manifest.tags)))

                # Calculate sizes
                total_size = sum(e.size for e in install_manifest.entries)
                table.add_row(
                    "Total Size",
                    f"{total_size:,} bytes ({total_size / (1024**3):.2f} GB)",
                )

                # Show tag breakdown
                tag_names = [t.name for t in install_manifest.tags]
                table.add_row(
                    "Tags",
                    ", ".join(tag_names[:10]) + ("..." if len(tag_names) > 10 else ""),
                )

                console.print(table)

                # Show sample files
                if verbose and install_manifest.entries:
                    console.print("\n[bold]Sample Files (first 10):[/bold]")
                    for entry in install_manifest.entries[:10]:
                        console.print(f"  {entry.filename} ({entry.size:,} bytes)")
            else:
                console.print(
                    "[yellow]  Install manifest content key not found in encoding file[/yellow]"
                )

        # Step 7: Look up and fetch download manifest
        if download_info:
            console.print("\n[cyan]Step 7:[/cyan] Resolving download manifest...")
            download_ckey = bytes.fromhex(download_info.content_key)

            download_ekeys = encoding_parser.find_content_key(
                encoding_data, encoding_file, download_ckey
            )
            if download_ekeys:
                download_ekey = download_ekeys[0].hex()
                console.print(f"  Found encoding key: {download_ekey}")

                # Fetch download manifest
                console.print("\n[cyan]Step 8:[/cyan] Fetching download manifest...")
                download_data = cdn_client.fetch_data(download_ekey)
                console.print(f"  Downloaded: {len(download_data):,} bytes")

                if is_blte(download_data):
                    download_data = decompress_blte(download_data)
                    console.print(f"  Decompressed: {len(download_data):,} bytes")

                # Parse download manifest
                console.print("\n[cyan]Step 9:[/cyan] Parsing download manifest...")
                download_parser = DownloadParser()
                download_manifest = download_parser.parse(download_data)

                # Calculate priority distribution
                priority_buckets: dict[
                    int, tuple[int, int]
                ] = {}  # priority -> (count, total_size)
                for entry in download_manifest.entries:
                    if entry.priority not in priority_buckets:
                        priority_buckets[entry.priority] = (0, 0)
                    count, size = priority_buckets[entry.priority]
                    priority_buckets[entry.priority] = (count + 1, size + entry.size)

                total_entries = len(download_manifest.entries)
                total_size = sum(e.size for e in download_manifest.entries)

                # Display download statistics
                table = Table(title="Download Manifest Summary")
                table.add_column("Metric", style="cyan")
                table.add_column("Value", style="green")
                table.add_row("Total Entries", f"{total_entries:,}")
                table.add_row("Total Tags", str(len(download_manifest.tags)))
                table.add_row(
                    "Total Size",
                    f"{total_size:,} bytes ({total_size / (1024**3):.2f} GB)",
                )
                table.add_row("Priority Levels", str(len(priority_buckets)))
                console.print(table)

                # Show priority breakdown
                priority_table = Table(title="Download Priority Distribution")
                priority_table.add_column("Priority", style="cyan", justify="right")
                priority_table.add_column("Files", style="green", justify="right")
                priority_table.add_column("Size", style="yellow", justify="right")
                priority_table.add_column("Description", style="dim")

                for priority in sorted(priority_buckets.keys())[
                    :15
                ]:  # Show top 15 priorities
                    count, size = priority_buckets[priority]
                    desc = ""
                    if priority <= 10:
                        desc = "Critical (executables, shaders)"
                    elif priority <= 50:
                        desc = "High (core game data)"
                    elif priority <= 100:
                        desc = "Normal"
                    else:
                        desc = "Low (optional content)"

                    priority_table.add_row(
                        str(priority), f"{count:,}", f"{size / (1024**2):.1f} MB", desc
                    )

                if len(priority_buckets) > 15:
                    priority_table.add_row(
                        "...", "...", "...", f"({len(priority_buckets) - 15} more)"
                    )

                console.print(priority_table)

                # Show tags
                tag_names = [t.name for t in download_manifest.tags]
                console.print(f"\n[bold]Available Tags:[/bold] {', '.join(tag_names)}")
            else:
                console.print(
                    "[yellow]  Download manifest content key not found in encoding file[/yellow]"
                )

        console.print(
            Panel.fit(
                "[green]Resolution chain complete![/green]\n\n"
                "This demonstrates that:\n"
                "1. Encoding file is available as loose CDN file (using encoding key from BuildConfig)\n"
                "2. Install/download manifests are resolved via encoding file\n"
                "3. Archive-groups are NOT needed for manifest resolution",
                title="Success",
            )
        )

        # Close CDN client
        cdn_client.close()

    except Exception as e:
        logger.error("Resolution failed", error=str(e))
        raise click.ClickException(f"Resolution failed: {e}") from e


@install.command()
@click.option(
    "--product",
    "-p",
    type=click.Choice(PRODUCT_CHOICES),
    default="wow_classic_era",
    help="Product code",
)
@click.option(
    "--region",
    "-r",
    type=click.Choice(["us", "eu", "kr", "tw", "cn"]),
    default="us",
    help="Region",
)
@click.pass_context
def discover_latest(ctx: click.Context, product: str, region: str) -> None:
    """Discover latest build for a product and resolve its manifests.

    This is a convenience command that queries the TACT versions endpoint
    to get the latest build config hash, then resolves all manifests.
    """
    from cascette_tools.core.tact import TACTClient

    config_obj, console, _, _ = _get_context_objects(ctx)
    region = region or config_obj.default_region

    try:
        # Use TACTClient for querying versions
        tact_client = TACTClient(region=region)
        product_enum = get_product_enum(product)

        console.print(f"[cyan]Querying versions for:[/cyan] {product}")

        # Get latest build for the requested region
        latest = tact_client.get_latest_build(product_enum)

        if not latest:
            raise click.ClickException(
                f"No version found for product '{product}' in region '{region}'"
            )

        build_config_hash = latest.get("BuildConfig", "")
        cdn_config_hash = latest.get("CDNConfig", "")
        version = latest.get("VersionsName", "")
        build_id = latest.get("BuildId", "")

        table = Table(title=f"Latest {product} Build")
        table.add_column("Field", style="cyan")
        table.add_column("Value", style="green")
        table.add_row("Version", version)
        table.add_row("Build ID", build_id)
        table.add_row("Build Config", build_config_hash)
        table.add_row("CDN Config", cdn_config_hash)
        console.print(table)

        # Validate BuildConfig hash before proceeding
        if not build_config_hash:
            raise click.ClickException(
                "BuildConfig hash is empty or missing in version data. "
                "This may indicate a temporary API issue or no builds are available."
            )

        # Validate hash format (should be 32-character hex string)
        if len(build_config_hash) != 32 or not all(
            c in "0123456789abcdef" for c in build_config_hash.lower()
        ):
            raise click.ClickException(
                f"Invalid BuildConfig hash format: '{build_config_hash}'. "
                "Expected 32-character hexadecimal string."
            )

        # Now invoke the resolve command with new parameters
        console.print("\n[bold]Resolving manifests...[/bold]\n")
        ctx.invoke(
            resolve_manifests,
            build_config_hash=build_config_hash,
            product=product,
            region=region,
        )

    except Exception as e:
        logger.error("Discovery failed", error=str(e))
        raise click.ClickException(f"Discovery failed: {e}") from e


@install.command()
@click.argument("cdn_config_hash", type=str)
@click.argument("encoding_key", type=str)
@click.argument("output_path", type=click.Path(path_type=Path))
@click.option(
    "--product",
    "-r",
    type=click.Choice(PRODUCT_CHOICES),
    default="wow_classic_era",
    help="Product code for Ribbit lookup",
)
@click.option(
    "--region",
    type=click.Choice(["us", "eu", "kr", "tw", "cn"]),
    default=None,
    help="CDN region (default: from config, initially 'kr')",
)
@click.option(
    "--max-archives",
    "-m",
    type=int,
    default=0,
    help="Maximum archives to download (0 = all)",
)
@click.option("--no-decompress", is_flag=True, help="Don't decompress BLTE data")
@click.pass_context
def extract_from_archives(
    ctx: click.Context,
    cdn_config_hash: str,
    encoding_key: str,
    output_path: Path,
    product: str,
    region: str | None,
    max_archives: int,
    no_decompress: bool,
) -> None:
    """Extract a file from CDN archives by encoding key.

    This command downloads archive indices, builds an index map,
    then extracts the specified file using HTTP range requests.

    CDN_CONFIG_HASH is the CDN config hash from versions endpoint.
    ENCODING_KEY is the encoding key (32 hex chars) to extract.
    OUTPUT_PATH is where to save the extracted file.
    """
    from rich.progress import (
        BarColumn,
        Progress,
        SpinnerColumn,
        TaskProgressColumn,
        TextColumn,
    )

    config_obj, console, _, _ = _get_context_objects(ctx)
    region = region or config_obj.default_region

    try:
        # Parse encoding key
        ekey = bytes.fromhex(encoding_key)
        if len(ekey) != 16:
            raise click.ClickException(
                "Encoding key must be 32 hex characters (16 bytes)"
            )

        # Initialize CDN client
        product_enum = get_product_enum(product)
        cdn_client = CDNClient(product_enum, region=region)

        # Step 1: Fetch CDN config
        console.print("[cyan]Step 1:[/cyan] Fetching CDN config...")
        cdn_config_data = cdn_client.fetch_config(cdn_config_hash, config_type="cdn")
        archives = parse_cdn_config_archives(cdn_config_data.decode())

        if not archives:
            raise click.ClickException("No archives found in CDN config")

        console.print(f"  Found {len(archives)} archives")

        if max_archives > 0:
            archives = archives[:max_archives]
            console.print(f"  Limiting to first {max_archives} archives")

        # Step 2: Download archive indices via CDNClient
        console.print(
            f"\n[cyan]Step 2:[/cyan] Downloading {len(archives)} archive indices..."
        )

        fetcher = CdnArchiveFetcher(cdn_client=cdn_client)

        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            BarColumn(),
            TaskProgressColumn(),
            console=console,
        ) as progress:
            task = progress.add_task("Downloading indices...", total=len(archives))

            for archive_hash in archives:
                progress.update(task, advance=1)
                index_data = cdn_client.fetch_data(archive_hash, is_index=True)
                fetcher.load_index_from_bytes(archive_hash, index_data)

        console.print(f"  Loaded {len(archives)} indices")
        console.print(
            f"  Total entries in index map: {fetcher.index_map.total_entries:,}"
        )

        # Step 3: Find and extract the file
        console.print("\n[cyan]Step 3:[/cyan] Extracting file...")
        console.print(f"  Looking for encoding key: {encoding_key}")

        location = fetcher.index_map.find(ekey)
        if not location:
            raise click.ClickException(
                "Encoding key not found in any downloaded archive index"
            )

        console.print(f"  Found in archive: {location.archive_hash}")
        console.print(f"  Offset: {location.offset}, Size: {location.size:,} bytes")

        # Fetch the file via CDNClient
        console.print("\n[cyan]Step 4:[/cyan] Fetching file from archive...")
        data = fetcher.fetch_file_via_cdn(
            cdn_client, ekey, decompress=not no_decompress
        )

        if data is None:
            raise click.ClickException("Failed to fetch file from archive")

        # Save to output
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_bytes(data)

        console.print(
            Panel.fit(
                f"[green]File extracted successfully![/green]\n\n"
                f"Archive: {location.archive_hash}\n"
                f"Offset: {location.offset}\n"
                f"Compressed size: {location.size:,} bytes\n"
                f"Output size: {len(data):,} bytes\n"
                f"Saved to: {output_path}",
                title="Success",
            )
        )

        cdn_client.close()

    except click.ClickException:
        raise
    except Exception as e:
        logger.error("Extraction failed", error=str(e))
        raise click.ClickException(f"Extraction failed: {e}") from e


@install.command()
@click.argument("build_config_hash", type=str)
@click.argument("cdn_config_hash", type=str)
@click.argument("output_dir", type=click.Path(path_type=Path))
@click.option(
    "--product",
    "-r",
    type=click.Choice(PRODUCT_CHOICES),
    default="wow_classic_era",
    help="Product code for Ribbit lookup",
)
@click.option(
    "--region",
    type=click.Choice(["us", "eu", "kr", "tw", "cn"]),
    default=None,
    help="CDN region (default: from config, initially 'kr')",
)
@click.option(
    "--max-archives",
    "-m",
    type=int,
    default=100,
    help="Maximum archives to download (0 = all)",
)
@click.option(
    "--max-files", "-f", type=int, default=10, help="Maximum files to extract"
)
@click.option(
    "--priority",
    "-P",
    type=int,
    default=0,
    help="Only extract files with this priority or lower",
)
@click.pass_context
def extract_priority_files(
    ctx: click.Context,
    build_config_hash: str,
    cdn_config_hash: str,
    output_dir: Path,
    product: str,
    region: str | None,
    max_archives: int,
    max_files: int,
    priority: int,
) -> None:
    """Extract high-priority files from download manifest.

    This demonstrates the full installation workflow:
    1. Resolve download manifest
    2. Filter by priority and tags
    3. Download archive indices
    4. Extract files using range requests

    BUILD_CONFIG_HASH is the build config hash.
    CDN_CONFIG_HASH is the CDN config hash.
    OUTPUT_DIR is where to save extracted files.
    """
    from rich.progress import (
        BarColumn,
        Progress,
        SpinnerColumn,
        TaskProgressColumn,
        TextColumn,
    )

    config_obj, console, verbose, _ = _get_context_objects(ctx)
    region = region or config_obj.default_region

    try:
        # Initialize CDN client
        product_enum = get_product_enum(product)
        cdn_client = CDNClient(product_enum, region=region)

        # Step 1: Fetch and parse BuildConfig
        console.print("[cyan]Step 1:[/cyan] Fetching BuildConfig...")
        build_config_data = cdn_client.fetch_config(
            build_config_hash, config_type="build"
        )
        build_config = BuildConfigParser().parse(build_config_data)

        encoding_info = build_config.get_encoding_info()
        download_info = build_config.get_download_info()

        if not encoding_info or not encoding_info.encoding_key:
            raise click.ClickException("No encoding key in BuildConfig")

        console.print(f"  Build: {build_config.build_name}")

        # Step 2: Fetch encoding file
        console.print("\n[cyan]Step 2:[/cyan] Fetching encoding file...")
        encoding_data = cdn_client.fetch_data(encoding_info.encoding_key)

        if is_blte(encoding_data):
            encoding_data = decompress_blte(encoding_data)

        encoding_parser = EncodingParser()
        encoding_file = encoding_parser.parse(encoding_data)
        console.print(f"  Loaded {encoding_file.header.ckey_page_count} CKey pages")

        # Step 3: Resolve and fetch download manifest
        if not download_info:
            raise click.ClickException("No download manifest in BuildConfig")

        console.print("\n[cyan]Step 3:[/cyan] Resolving download manifest...")
        download_ckey = bytes.fromhex(download_info.content_key)
        download_ekeys = encoding_parser.find_content_key(
            encoding_data, encoding_file, download_ckey
        )

        if not download_ekeys:
            raise click.ClickException("Download manifest not found in encoding file")

        download_ekey = download_ekeys[0].hex()
        console.print(f"  Encoding key: {download_ekey}")

        download_data = cdn_client.fetch_data(download_ekey)
        if is_blte(download_data):
            download_data = decompress_blte(download_data)

        download_parser = DownloadParser()
        download_manifest = download_parser.parse(download_data)

        # Filter by priority
        entries = [e for e in download_manifest.entries if e.priority <= priority]
        console.print(f"  Found {len(entries)} entries with priority <= {priority}")

        if max_files > 0:
            entries = entries[:max_files]
            console.print(f"  Limiting to first {max_files} files")

        # Step 4: Fetch CDN config and download archive indices
        console.print("\n[cyan]Step 4:[/cyan] Fetching CDN config...")
        cdn_config_data = cdn_client.fetch_config(cdn_config_hash, config_type="cdn")
        archives = parse_cdn_config_archives(cdn_config_data.decode())

        if max_archives > 0:
            archives = archives[:max_archives]

        console.print(f"  Downloading {len(archives)} archive indices...")

        fetcher = CdnArchiveFetcher(cdn_client=cdn_client)

        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            BarColumn(),
            TaskProgressColumn(),
            console=console,
        ) as progress:
            task = progress.add_task("Downloading indices...", total=len(archives))

            for archive_hash in archives:
                progress.update(task, advance=1)
                index_data = cdn_client.fetch_data(archive_hash, is_index=True)
                fetcher.load_index_from_bytes(archive_hash, index_data)

        console.print(f"  Index map: {fetcher.index_map.total_entries:,} entries")

        # Step 5: Extract files
        console.print(f"\n[cyan]Step 5:[/cyan] Extracting {len(entries)} files...")
        output_dir.mkdir(parents=True, exist_ok=True)

        extracted = 0
        failed = 0

        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            BarColumn(),
            TaskProgressColumn(),
            console=console,
        ) as progress:
            task = progress.add_task("Extracting files...", total=len(entries))

            for entry in entries:
                progress.update(task, advance=1)

                # Extract file via CDNClient
                data = fetcher.fetch_file_via_cdn(
                    cdn_client, entry.ekey, decompress=True
                )

                if data is None:
                    failed += 1
                    if verbose:
                        console.print(f"  [red]Failed:[/red] {entry.ekey.hex()}")
                    continue

                # Save to output directory
                # Use encoding key as filename since we don't have paths
                output_file = output_dir / f"{entry.ekey.hex()}.bin"
                output_file.write_bytes(data)
                extracted += 1

                if verbose:
                    console.print(
                        f"  [green]Extracted:[/green] {entry.ekey.hex()} ({len(data):,} bytes)"
                    )

        # Summary
        table = Table(title="Extraction Summary")
        table.add_column("Metric", style="cyan")
        table.add_column("Value", style="green")
        table.add_row("Total files", str(len(entries)))
        table.add_row("Extracted", str(extracted))
        table.add_row("Failed", str(failed))
        table.add_row("Output directory", str(output_dir))
        console.print(table)

        cdn_client.close()

    except click.ClickException:
        raise
    except Exception as e:
        logger.error("Extraction failed", error=str(e))
        raise click.ClickException(f"Extraction failed: {e}") from e


def filter_entries_by_tags(
    entries: list[DownloadEntry],
    tags: list[DownloadTag],
    platform: str | None = None,
    arch: str | None = None,
    locale: str | None = None,
    tags_string: str | None = None,
) -> list[DownloadEntry]:
    """Filter download entries by platform, architecture, and locale tags.

    Two evaluation modes:

    - ``tags_string`` given: apply the .build.info Tags column verbatim with
      the client's selection rule (required tags AND, optional ``?`` tags
      any-match, union of target and base queries). This matches the
      client-built store bit-for-bit at the selection level.
    - otherwise: build a query from platform/arch/locale and apply the
      Agent.exe group semantics (OR within tag type, AND between types).

    Tag masks are per-manifest: they index the entries of the manifest
    they were parsed from. The size manifest's tags are NEVER used here —
    it exists only so the Battle.net agent can estimate download sizes,
    and its masks index a different entry order than the download
    manifest (verified on 1.13.2.31650: the enUS masks overlap in only
    82,839 of 131,907 indices).

    Args:
        entries: List of DownloadEntry objects
        tags: List of DownloadTag objects (with bitmasks) from the download
            manifest
        platform: Platform filter (e.g., "Windows", "OSX")
        arch: Architecture filter (e.g., "x86_64", "arm64")
        locale: Locale filter (e.g., "enUS", "deDE")
        tags_string: Optional raw .build.info Tags column value

    Returns:
        Filtered list of entries
    """
    if not tags_string and not (platform or arch or locale):
        # No filters, return all entries
        return entries

    effective_tags = [
        SizeTag(
            name=tag.name,
            tag_id=tag.tag_type,
            tag_type=tag.tag_type,
            file_indices=[],
            bit_mask=tag.file_mask,
        )
        for tag in tags
    ]

    query_desc = (
        tags_string
        if tags_string
        else ",".join(part for part in (platform, arch, locale) if part)
    )
    if tags_string:
        # Client rule: required-AND + optional-ANY, unioned over queries.
        queries = parse_tag_queries(tags_string)
        bitmap = apply_client_tag_queries(effective_tags, queries, len(entries))
    else:
        bitmap = apply_tag_query(effective_tags, query_desc, len(entries))

    # Filter entries based on bitmap
    filtered: list[DownloadEntry] = []
    for i, entry in enumerate(entries):
        if is_file_selected(bitmap, i):
            filtered.append(entry)

    logger.debug(
        "Filtered %d entries to %d using query '%s'",
        len(entries),
        len(filtered),
        query_desc,
    )
    return filtered


async def _load_archive_indices(
    cdn_client: CDNClient,
    cdn_config_archives: list[str],
    storage: LocalStorage,
    console: Console,
    max_archives: int = 0,
) -> tuple[CdnArchiveFetcher, int]:
    """Fetch archive indices from local cache and CDN.

    Two-phase approach: first scan local cache (Data/indices/) for previously
    downloaded index files, then fetch remaining indices from CDN concurrently.

    Args:
        cdn_client: CDN client for fetching data
        cdn_config_archives: List of archive hashes from CDN config
        storage: Local storage for saving index files
        console: Rich console for output
        max_archives: Limit archive count (0 = all)

    Returns:
        (CdnArchiveFetcher with loaded indices, count of loaded archives)
    """
    from rich.progress import (
        BarColumn,
        Progress,
        SpinnerColumn,
        TaskProgressColumn,
        TextColumn,
    )

    archives = cdn_config_archives
    if max_archives > 0:
        archives = archives[:max_archives]
        console.print(f"  [yellow]Warning: Limited to {max_archives} archives[/yellow]")

    fetcher = CdnArchiveFetcher(cdn_client=cdn_client)

    # Phase 1: Load from local cache
    need_download: list[str] = []
    cached = 0
    for archive_hash in archives:
        local_path = storage.indices_path / f"{archive_hash.lower()}.index"
        if fetcher.load_index_from_file(archive_hash, local_path):
            cached += 1
        else:
            need_download.append(archive_hash)

    if cached > 0:
        console.print(f"  Loaded {cached} indices from cache")

    # Phase 2: Download missing indices from CDN
    downloaded = 0
    failed = 0
    if need_download:
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            BarColumn(),
            TaskProgressColumn(),
            console=console,
        ) as progress:
            task = progress.add_task("Downloading indices...", total=len(need_download))

            semaphore = asyncio.Semaphore(12)
            lock = asyncio.Lock()

            async def fetch_one(archive_hash: str) -> None:
                nonlocal downloaded, failed
                try:
                    async with semaphore:
                        index_data = await cdn_client.fetch_data_async(
                            archive_hash, is_index=True
                        )

                    async with lock:
                        fetcher.load_index_from_bytes(archive_hash, index_data)
                        local_path = (
                            storage.indices_path / f"{archive_hash.lower()}.index"
                        )
                        if not local_path.exists():
                            local_path.write_bytes(index_data)
                        downloaded += 1
                except Exception:
                    logger.warning("Failed to download index %s", archive_hash)
                    async with lock:
                        failed += 1
                finally:
                    progress.update(task, advance=1)

            tasks = [fetch_one(h) for h in need_download]
            await asyncio.gather(*tasks)

    total_loaded = cached + downloaded
    console.print(f"  Index map: {fetcher.index_map.total_entries:,} entries")
    parts = [
        f"{cached} cached" if cached else "",
        f"{downloaded} downloaded" if downloaded else "",
    ]
    if failed:
        parts.append(f"{failed} failed")
    detail = ", ".join(p for p in parts if p)
    console.print(f"  Archives: {total_loaded}/{len(archives)} loaded ({detail})")
    return fetcher, total_loaded


async def _download_casc_files(
    pending_entries: list[DownloadEntry],
    fetcher: CdnArchiveFetcher,
    cdn_client: CDNClient,
    storage: LocalStorage,
    install_state: InstallState,
    console: Console,
) -> tuple[int, int, int, int]:
    """Download and install CASC files from the download manifest.

    Extracted from install_to_casc Step 7 so that both install and update
    commands can reuse the same download logic.

    Args:
        pending_entries: Download entries not yet installed
        fetcher: Archive fetcher with loaded indices
        cdn_client: CDN client for fetching data
        storage: Local storage for writing content
        install_state: State tracker for resume support
        console: Rich console for output

    Returns:
        (installed, failed, integrity_errors, total_bytes)
    """
    from rich.progress import (
        BarColumn,
        DownloadColumn,
        Progress,
        SpinnerColumn,
        TaskProgressColumn,
        TextColumn,
        TransferSpeedColumn,
    )

    pending_total_size = sum(e.size for e in pending_entries)

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(),
        TaskProgressColumn(),
        DownloadColumn(),
        TransferSpeedColumn(),
        console=console,
    ) as progress:
        task = progress.add_task(
            "Installing files...",
            total=pending_total_size,
        )

        installed = 0
        failed = 0
        integrity_errors = 0
        total_bytes = 0

        queue = DownloadQueue(max_concurrency=12, max_per_host=3, max_retries=3)

        entry_priority: dict[str, int] = {
            e.ekey.hex(): e.priority for e in pending_entries
        }

        sorted_entries = sorted(pending_entries, key=lambda e: e.priority)

        for dl_entry in sorted_entries:
            ekey = dl_entry.ekey

            async def make_factory(ek: bytes = ekey) -> DownloadResult:
                # Try archive fetch first (range request).
                data = await fetcher.fetch_file_via_cdn_async(
                    cdn_client,
                    ek,
                    decompress=False,
                    verify=True,
                )
                source = ""
                loc = fetcher.index_map.find(ek)
                if loc:
                    source = loc.archive_hash
                # Fall back to the loose CDN blob. Some files (e.g. the
                # root manifest) are not in any archive index — they are
                # served as loose files under data/xx/yy/{ekey}.
                if data is None:
                    try:
                        data = await cdn_client.fetch_data_async(ek.hex(), quiet=True)
                        source = "loose"
                    except Exception:
                        data = None
                return DownloadResult(
                    ekey=ek,
                    data=data,
                    error=None
                    if data is not None
                    else "Not found in archives or loose",
                    source=source,
                )

            await queue.submit(
                priority=dl_entry.priority,
                ekey=dl_entry.ekey,
                coro_factory=make_factory,
            )

        async for result in queue.run(total=len(sorted_entries)):
            ekey_hex = result.ekey.hex()
            pri = entry_priority.get(ekey_hex, 0)

            if result.data is None:
                failed += 1
                install_state.mark_failed(result.ekey, pri)
                if install_state.should_save():
                    install_state.save()
                continue

            try:
                storage.write_content(result.ekey, result.data)
            except IntegrityError as e:
                integrity_errors += 1
                logger.warning(
                    "Integrity error writing content",
                    ekey=ekey_hex,
                    error=str(e),
                )
                install_state.mark_failed(result.ekey, pri)
                if install_state.should_save():
                    install_state.save()
                continue

            installed += 1
            total_bytes += len(result.data)
            install_state.mark_downloaded(result.ekey, len(result.data), pri)
            progress.update(task, advance=len(result.data))

            if install_state.should_save():
                install_state.save()

    return installed, failed, integrity_errors, total_bytes


def _fetch_patch_config_and_indices(
    build_config: Any,
    cdn_config: Any,
    cdn_client: CDNClient,
    storage: LocalStorage,
    console: Console,
) -> None:
    """Fetch the patch config and patch archive indices into the install.

    Mirrors the client's fresh-install behavior (B1 alignment): the client
    fetches the patch config (referenced by the build config's
    ``patch-config`` key) into ``Data/config/`` and all patch-related
    index files into ``Data/indices/``. Verified against the client-built
    1.13.2.31650 store: 135 extra indices = 131 patch-archives plus
    archive-group, patch-archive-group, file-index, and patch-file-index.

    Args:
        build_config: Parsed build config (may carry ``patch_config``)
        cdn_config: Parsed CDN config (carries ``patch_archives`` etc.)
        cdn_client: CDN client for fetching
        storage: Local storage for saving configs and indices
        console: Rich console for output
    """
    patch_config_hash = getattr(build_config, "patch_config", None)
    console.print("\n[cyan]Step 5.5:[/cyan] Fetching patch config and patch indices...")
    try:
        if patch_config_hash:
            patch_config_data = cdn_client.fetch_config(
                patch_config_hash, config_type="patch"
            )
            storage.save_config(patch_config_hash, patch_config_data)
            console.print(f"  PatchConfig: {patch_config_hash}")
        else:
            # Some builds (e.g. 1.13.3.33155) carry no patch-config key but
            # the CDN config still lists patch archives / file indices that
            # the client fetches on first start. Continue with the CDN-
            # config-driven parts regardless.
            console.print("  [dim]No patch config in build config[/dim]")

        # Patch archive indices from the CDN config
        patch_archives = getattr(cdn_config, "patch_archives", None) or []
        console.print(f"  Patch archives: {len(patch_archives)}")
        saved_indices = 0
        for pa_hash in patch_archives:
            try:
                idx_data = cdn_client.fetch_patch(pa_hash, is_index=True)
                storage.save_cdn_index(pa_hash, idx_data)
                saved_indices += 1
            except Exception as e:
                logger.warning(
                    "Failed to fetch patch archive index",
                    hash=pa_hash,
                    error=str(e),
                )

        # archive-group / patch-archive-group are LOCALLY GENERATED
        # mega-indices (the client merges the individual CDN archive
        # indices; they are never served from the CDN). Generate them from
        # the saved Data/indices files. file-index and patch-file-index are
        # real CDN files (data and patch content types respectively) and
        # are fetched normally. All four are stored as `.index` files in
        # Data/indices/ (verified in the real agent install at
        # ~/Downloads/battle.net/agent).
        extra_indices: list[tuple[str, str]] = []  # (hash, content_type)
        for attr, content_type in (
            ("file_index", "data"),
            ("patch_file_index", "patch"),
        ):
            val = getattr(cdn_config, attr, None)
            if val:
                extra_indices.append((val, content_type))
        for idx_hash, content_type in extra_indices:
            try:
                if content_type == "data":
                    # Data-type index: {hash}.index under the data tree.
                    idx_data = cdn_client.fetch_data(idx_hash, is_index=True)
                else:
                    idx_data = cdn_client.fetch_patch(idx_hash, is_index=True)
                storage.save_cdn_index(idx_hash, idx_data)
                saved_indices += 1
            except Exception as e:
                logger.warning(
                    "Failed to fetch group/file index",
                    hash=idx_hash,
                    error=str(e),
                )

        # Locally generate the archive-group mega-indices from the
        # individual archive indices already saved above (data archives from
        # Step 5, patch archives from the loop above). The client generates
        # these during install; the CDN never serves them.
        from cascette_tools.formats.cdn_archive import generate_group_index

        archive_group_hash = getattr(cdn_config, "archive_group", None)
        if archive_group_hash:
            if generate_group_index(
                storage.indices_path,
                getattr(cdn_config, "archives", None) or [],
                archive_group_hash,
                is_patch=False,
            ):
                saved_indices += 1
            else:
                logger.warning(
                    "Failed to generate archive-group index",
                    hash=archive_group_hash,
                )

        patch_archive_group_hash = getattr(cdn_config, "patch_archive_group", None)
        if patch_archive_group_hash:
            if generate_group_index(
                storage.indices_path,
                getattr(cdn_config, "patch_archives", None) or [],
                patch_archive_group_hash,
                is_patch=True,
            ):
                saved_indices += 1
            else:
                logger.warning(
                    "Failed to generate patch archive-group index",
                    hash=patch_archive_group_hash,
                )

        console.print(f"  Saved {saved_indices} patch index files to Data/indices/")

        # Patch manifest (B6-patch): the client fetches the patch manifest
        # from the build config's `patch` key (content key) into the CASC
        # store on first start (the only remaining CDN request on cold
        # start). Verified against the client-built 1.13.2.31650 store: the
        # manifest is stored RAW (no BLTE wrapping) as the first entry after
        # the segment header, keyed by its CONTENT key (not an encoding
        # key), with a 30-byte local header and a KMT entry. Only builds
        # with a `patch` key (e.g. 1.13.2/1.13.3 early) have one; later
        # builds (e.g. 1.13.3.33155) omit it entirely.
        patch_key = getattr(build_config, "patch", None)
        patch_size = getattr(build_config, "patch_size", None)
        if patch_key:
            try:
                patch_key_hex = patch_key.split()[0]
                patch_manifest_raw = cdn_client.fetch_patch(patch_key_hex)
                if len(patch_manifest_raw) != int(patch_size or 0):
                    logger.warning(
                        "Patch manifest size mismatch",
                        expected=patch_size,
                        actual=len(patch_manifest_raw),
                    )
                storage.write_content(bytes.fromhex(patch_key_hex), patch_manifest_raw)
                console.print(
                    f"  Patch manifest: {patch_key_hex} ({len(patch_manifest_raw):,} bytes)"
                )
            except Exception as e:
                logger.warning(
                    "Failed to fetch/write patch manifest",
                    hash=patch_key,
                    error=str(e),
                )
                console.print(
                    f"  [yellow]Patch manifest unavailable: {e!s:.80}[/yellow]"
                )
    except Exception as e:
        logger.warning(
            "Failed to fetch patch config/indices during install",
            error=str(e),
        )
        console.print(f"  [yellow]Patch data unavailable: {e!s:.80}[/yellow]")


def _fetch_patch_manifest(
    cdn_client: CDNClient,
    patch_config_hash: str,
) -> dict[bytes, PatchEntry]:
    """Fetch patch config and build new_ckey→PatchEntry lookup.

    Steps:
    1. Fetch and parse patch config from CDN
    2. For each patch archive hash, fetch the PA file from CDN
    3. BLTE-decode if needed, then parse with PatchArchiveParser
    4. Return lookup keyed by new_content_key

    Args:
        cdn_client: CDN client for fetching data
        patch_config_hash: Hash of the patch config file

    Returns:
        Dict mapping new_content_key → PatchEntry
    """
    # Fetch patch config
    patch_config_data = cdn_client.fetch_config(patch_config_hash, config_type="patch")
    patch_config = PatchConfigParser().parse(patch_config_data)

    if not patch_config.patch_archives:
        logger.info("Patch config has no patch archives")
        return {}

    # Fetch and parse all patch archives
    lookup: dict[bytes, PatchEntry] = {}
    pa_parser = PatchArchiveParser()

    for pa_hash in patch_config.patch_archives:
        try:
            pa_data = cdn_client.fetch_patch(pa_hash)

            # BLTE-decode if needed
            if is_blte(pa_data):
                pa_data = decompress_blte(pa_data)

            pa_file = pa_parser.parse(pa_data)

            for entry in pa_file.entries:
                lookup[entry.new_content_key] = entry

        except Exception as e:
            logger.warning(
                "Failed to fetch/parse patch archive",
                hash=pa_hash,
                error=str(e),
            )

    logger.info("Loaded patch manifest", entries=len(lookup))
    return lookup


def _fetch_vfs_files(
    build_config: Any,
    cdn_client: CDNClient,
    storage: LocalStorage,
    console: Console,
) -> int:
    """Fetch the build-config loose files the client reads on a fresh install.

    Two groups are covered:

    - **VFS (TVFS) manifests**: 1.14.4+ builds carry a ``vfs-root``/``vfs-N``
      block (CASC v3 TVFS layer). The client reads these manifests on a
      fresh install; the download manifest does not include them, so
      without this step the client re-fetches every VFS ekey from the CDN
      on first start (observed: 149 requests on 1.14.4.51001).
    - **Patch-index manifest**: the build config's ``patch-index`` key is
      likewise a loose file the client fetches when it is absent from the
      store (residual 1 request after the VFS fix).

    Files are stored keyed by their encoding key (the second hash in each
    field), same as any other loose CDN file.

    Returns the number of files written.
    """
    vfs_info = build_config.get_vfs_root_info()
    vfs_entries = build_config.get_vfs_entries()
    patch_index_info = build_config.get_patch_index_info()
    patch_config_hash = getattr(build_config, "patch_config", None)

    targets: list[tuple[str, str]] = []
    if vfs_info is not None and vfs_info.encoding_key:
        targets.append(("vfs-root", vfs_info.encoding_key))
    for index, info in vfs_entries:
        if info.encoding_key:
            targets.append((f"vfs-{index}", info.encoding_key))
    if patch_index_info is not None and patch_index_info.encoding_key:
        targets.append(("patch-index", patch_index_info.encoding_key))

    # 1.15.4+: the patch config carries `patch-entry = vfs:<shard>:` lines.
    # Each record names a PATCHED VFS shard by its ekey (the first hash in
    # the record group: patched_ekey patched_size patch_blob_ekey patch_blob_size).
    # The client resolves the patched VFS tree on a fresh install; without
    # these shards it re-fetches ~200 content files from the CDN (observed:
    # 5382 requests on 1.15.4.56738).
    patched_vfs_ekeys: list[str] = []
    if patch_config_hash:
        try:
            patch_config_data = cdn_client.fetch_config(
                patch_config_hash, config_type="patch"
            )
            for line in patch_config_data.decode(
                "utf-8", errors="replace"
            ).splitlines():
                if line.startswith("patch-entry = vfs:"):
                    parts = line.split()
                    # parts: [patch-entry, =, vfs:NAME:, ckey, csize, ekey,
                    #         esize, espec, then record groups of 4]
                    if len(parts) >= 10:
                        rest = parts[8:]
                        for i in range(0, len(rest) - 3, 4):
                            patched_vfs_ekeys.append(rest[i])
        except Exception as e:
            logger.warning("Failed to parse patch config for VFS shards", error=str(e))

    for i, ekey_hex in enumerate(patched_vfs_ekeys):
        targets.append((f"vfs-patched-{i}", ekey_hex))
    if not targets:
        return 0

    console.print(
        f"\n[cyan]Step 7.5:[/cyan] Fetching {len(targets)} build-config loose files..."
    )
    written = 0
    for name, ekey_hex in targets:
        try:
            ekey = bytes.fromhex(ekey_hex)
            raw = cdn_client.fetch_data(ekey_hex)
            storage.write_content(ekey, raw)
            written += 1
        except Exception as e:
            logger.warning(
                "Failed to fetch/write build-config loose file",
                name=name,
                error=str(e),
            )
            console.print(f"  [yellow]{name} unavailable: {e!s:.80}[/yellow]")
    console.print(f"  Wrote {written}/{len(targets)} loose files")
    return written


def _resolve_root_content(
    build_config: Any,
    root_ckey: str | None,
    ecache: EncodingCache | None,
    encoding_parser: EncodingParser,
    encoding_data: bytes,
    encoding_file: EncodingFile,
    download_entries: list[DownloadEntry],
    cdn_client: CDNClient,
    storage: LocalStorage,
    console: Console,
    fetcher: CdnArchiveFetcher,
    loose_only: bool,
) -> None:
    """Resolve the root manifest and fetch its content (agent install model).

    The root manifest drives the content set; the download manifest only
    tag-filters it. Without this pass, 1.15.4+ clients re-fetch content
    (WDC5/BLP2/REVM) from the CDN on first start.
    """
    if not root_ckey or loose_only:
        return
    try:
        root_ekeys = _resolve_ekey(
            bytes.fromhex(root_ckey),
            ecache,
            encoding_parser,
            encoding_data,
            encoding_file,
        )
        if not root_ekeys:
            return
        sel_prefixes = {e.ekey.hex()[:18] for e in download_entries}
        asyncio.run(
            _fetch_root_content(
                build_config,
                root_ekeys[0],
                cdn_client,
                storage,
                console,
                encoding_parser,
                encoding_data,
                encoding_file,
                sel_prefixes,
                fetcher,
            )
        )
    except Exception as e:
        logger.warning("Root content resolution failed", error=str(e))
        console.print(
            f"  [yellow]Root content resolution unavailable: {e!s:.80}[/yellow]"
        )


async def _fetch_root_content(
    build_config: Any,
    root_ekey: bytes,
    cdn_client: CDNClient,
    storage: LocalStorage,
    console: Console,
    encoding_parser: EncodingParser,
    encoding_data: bytes,
    encoding_file: EncodingFile,
    selected_ekey_prefixes: set[str],
    fetcher: CdnArchiveFetcher,
) -> int:
    """Fetch content files resolved from the root manifest.

    Mirrors the agent's install model (battle.net-agent install_operation):
    the ROOT manifest drives the content set, not the download manifest.
    The download manifest is used only for tag selection; the root manifest
    (TVFS CFT ekeys, or MFST/TSFM content keys resolved through the
    encoding table) enumerates the actual content to fetch.

    1.15.4+ (e.g. 1.15.4.56738) uses a MFST/TSFM root with 214k content
    keys; the patched VFS tree references content beyond the download
    manifest's 141k selected ekeys. Without this pass the client re-fetches
    ~544 content files (WDC5/BLP2/REVM) from the CDN on first start
    (observed: 7200 requests, no login).

    Args:
        build_config: Parsed build config
        root_ekey: Encoding key of the root manifest
        cdn_client: CDN client
        storage: Local storage
        console: Rich console
        encoding_parser/encoding_data/encoding_file: encoding table access
        selected_ekey_prefixes: 9-byte ekey prefixes from the tag filter
        fetcher: Archive fetcher with loaded indices

    Returns:
        Number of content files written.
    """
    from cascette_tools.formats.root import RootParser
    from cascette_tools.formats.tvfs import TVFSV3Parser

    try:
        raw = cdn_client.fetch_data(root_ekey.hex())
        data = decompress_blte(raw) if is_blte(raw) else raw
    except Exception as e:
        logger.warning("Failed to fetch root manifest", error=str(e))
        return 0

    # Enumerate root entries -> (ckey or ekey, is_ekey)
    root_entries: list[tuple[bytes, bool]] = []
    if len(data) >= 4 and data[:4] == b"TVFS":
        tvfs = TVFSV3Parser().parse(data)
        for ce in tvfs.container_entries:
            root_entries.append((ce.ekey, True))
    else:
        rf = RootParser().parse(data)
        for blk in rf.blocks:
            for rec in blk.records:
                root_entries.append((rec.content_key, False))

    console.print(
        f"\n[cyan]Step 7.4:[/cyan] Resolving {len(root_entries):,} root entries..."
    )

    # Resolve each entry to candidate ekeys. Track BOTH the 9-byte prefix
    # (KMT store lookup key) and the full 16-byte ekey: archive indices and
    # loose CDN URLs key on the full key — fetching by prefix 404s
    # (verified: 1.15.1.53181 root entries fetched by prefix all failed).
    prefix_to_ekey: dict[str, bytes] = {}
    if root_entries and root_entries[0][1]:
        # TVFS root: CFT ekeys directly
        for e, _is_ekey in root_entries:
            prefix_to_ekey[e.hex()[:18]] = e
    else:
        # MFST/TSFM root: ckey -> encoding table -> ekey
        for ckey, _is_ekey in root_entries:
            ekeys = encoding_parser.find_content_key(encoding_data, encoding_file, ckey)
            if ekeys:
                for ek in ekeys:
                    prefix_to_ekey.setdefault(ek.hex()[:18], ek)

    console.print(f"  Resolved {len(prefix_to_ekey):,} candidate ekeys")

    # Tag filter: keep only entries whose ekey prefix is in the selection
    if selected_ekey_prefixes:
        prefix_to_ekey = {
            p: ek for p, ek in prefix_to_ekey.items() if p in selected_ekey_prefixes
        }

    # Determine which are already in the store (KMT 9-byte prefixes)
    store_prefixes: set[str] = set()
    for bucket in storage.bucket_entries.values():
        for entry in bucket:
            store_prefixes.add(entry.key.hex())
    missing_prefixes = sorted(p for p in prefix_to_ekey if p not in store_prefixes)
    console.print(
        f"  After tag filter: {len(prefix_to_ekey):,}; "
        f"missing from store: {len(missing_prefixes):,}"
    )

    if not missing_prefixes:
        return 0

    from cascette_tools.core.download_queue import DownloadQueue, DownloadResult

    queue = DownloadQueue(max_concurrency=12, max_per_host=3, max_retries=3)
    for prefix in missing_prefixes:
        full_ekey = prefix_to_ekey[prefix]

        async def make_factory(ek: bytes = full_ekey) -> DownloadResult:
            # Try archive fetch first (range request by full key).
            data = await fetcher.fetch_file_via_cdn_async(
                cdn_client, ek, decompress=False, verify=False
            )
            source = ""
            loc = fetcher.index_map.find(ek)
            if loc:
                source = loc.archive_hash
            # Fall back to the loose CDN blob (full 32-char ekey URL).
            if data is None:
                try:
                    data = await cdn_client.fetch_data_async(ek.hex(), quiet=True)
                    source = "loose"
                except Exception:
                    data = None
            return DownloadResult(
                ekey=ek,
                data=data,
                error=None if data is not None else "not found",
                source=source,
            )

        await queue.submit(priority=0, ekey=full_ekey, coro_factory=make_factory)

    written = 0
    async for result in queue.run(total=len(missing_prefixes)):
        if result.data is None:
            continue
        try:
            storage.write_content(result.ekey, result.data)
            written += 1
        except Exception as e:
            logger.warning(
                "Failed to write root content",
                ekey=result.ekey.hex()[:12],
                error=str(e),
            )

    console.print(f"  Wrote {written}/{len(missing_prefixes)} root content files")
    return written


async def _patch_casc_files(
    patchable: dict[bytes, tuple[bytes, bytes]],
    patch_lookup: dict[bytes, PatchEntry],
    fetcher: CdnArchiveFetcher,
    cdn_client: CDNClient,
    storage: LocalStorage,
    console: Console,
) -> tuple[int, int, int]:
    """Apply binary patches to produce new file versions.

    For each patchable file:
    1. Fetch old content (CDN archive first, local storage fallback)
    2. Fetch patch blob from CDN patch path
    3. Apply ZBSDIFF patch
    4. Verify MD5 of new content matches expected CKey
    5. BLTE-wrap and write to local storage

    Args:
        patchable: CKey → (new_EKey, old_EKey) for patchable files
        patch_lookup: new_content_key → PatchEntry from PA manifest
        fetcher: Archive fetcher with loaded CDN indices
        cdn_client: CDN client for fetching data
        storage: Local storage for reading old / writing new content
        console: Rich console for progress output

    Returns:
        (patched_count, failed_count, total_bytes_written)
    """
    import hashlib

    from rich.progress import (
        BarColumn,
        Progress,
        SpinnerColumn,
        TaskProgressColumn,
        TextColumn,
    )

    from cascette_tools.core.types import CompressionMode

    patched = 0
    failed = 0
    total_bytes = 0
    semaphore = asyncio.Semaphore(8)

    zbsdiff_parser = ZbsdiffParser()

    async def patch_one(
        ckey: bytes,
        new_ekey: bytes,
        old_ekey: bytes,
    ) -> tuple[bool, int]:
        """Patch a single file. Returns (success, bytes_written)."""
        pa_entry = patch_lookup.get(ckey)
        if pa_entry is None:
            return False, 0

        async with semaphore:
            try:
                # 1. Fetch old content (decompressed)
                old_data = await fetcher.fetch_file_via_cdn_async(
                    cdn_client,
                    old_ekey,
                    decompress=True,
                )
                if old_data is None:
                    # Fallback: read from local storage
                    local_entry = storage.find_entry(old_ekey)
                    if local_entry is not None:
                        raw = storage.read_content(local_entry)
                        if is_blte(raw):
                            old_data = decompress_blte(raw)
                        else:
                            old_data = raw

                if old_data is None:
                    logger.warning(
                        "Cannot find old content for patching",
                        ekey=old_ekey.hex(),
                    )
                    return False, 0

                # 2. Fetch patch blob
                patch_ekey_hex = pa_entry.patch_encoding_key.hex()
                patch_data = await cdn_client.fetch_patch_async(
                    patch_ekey_hex,
                    quiet=True,
                )

                # BLTE-decode patch if needed
                if is_blte(patch_data):
                    patch_data = decompress_blte(patch_data)

                # 3. Apply ZBSDIFF patch
                patch_file = zbsdiff_parser.parse(patch_data)
                new_content = zbsdiff_parser.apply_patch(old_data, patch_file)

                # 4. Verify MD5
                actual_md5 = hashlib.new(
                    "md5", new_content
                ).digest()  # TACT CKey is MD5
                if actual_md5 != pa_entry.new_content_key:
                    logger.warning(
                        "Patch result MD5 mismatch",
                        expected=pa_entry.new_content_key.hex(),
                        actual=actual_md5.hex(),
                    )
                    return False, 0

                # 5. BLTE-wrap
                blte_file = BLTEBuilder.create_single_chunk(
                    new_content,
                    CompressionMode.ZLIB,
                )
                blte_blob = BLTEBuilder().build(blte_file)

                # 6. Write to storage
                storage.write_content(new_ekey, blte_blob)

                return True, len(blte_blob)

            except Exception as e:
                logger.warning(
                    "Patch failed for file",
                    ckey=ckey.hex(),
                    error=str(e),
                )
                return False, 0

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(),
        TaskProgressColumn(),
        console=console,
    ) as progress:
        task = progress.add_task(
            "Applying patches...",
            total=len(patchable),
        )

        # Create all patch tasks
        tasks: list[asyncio.Task[tuple[bool, int]]] = []
        items = list(patchable.items())

        for ckey, (new_ekey, old_ekey) in items:
            t = asyncio.create_task(patch_one(ckey, new_ekey, old_ekey))
            tasks.append(t)

        # Collect results as they complete
        for coro in asyncio.as_completed(tasks):
            success, nbytes = await coro
            if success:
                patched += 1
                total_bytes += nbytes
            else:
                failed += 1
            progress.update(task, advance=1)

    return patched, failed, total_bytes


def _fmt_size(nbytes: int) -> str:
    """Format byte count as human-readable string."""
    if nbytes >= 1024**3:
        return f"{nbytes / (1024**3):.1f} GB"
    if nbytes >= 1024**2:
        return f"{nbytes / (1024**2):.1f} MB"
    if nbytes >= 1024:
        return f"{nbytes / 1024:.1f} KB"
    return f"{nbytes} B"


def _show_priority_table(
    console: Console,
    entries: list[DownloadEntry],
    state: InstallState,
    title: str = "Download Priority Distribution",
) -> None:
    """Display a Rich table of per-priority file counts and sizes."""
    buckets: dict[int, tuple[int, int]] = {}
    for entry in entries:
        count, size = buckets.get(entry.priority, (0, 0))
        buckets[entry.priority] = (count + 1, size + entry.size)

    tbl = Table(title=title)
    tbl.add_column("Priority", style="cyan", justify="right")
    tbl.add_column("Files", style="green", justify="right")
    tbl.add_column("Size", style="yellow", justify="right")
    tbl.add_column("Status", style="dim")

    for pri in sorted(buckets):
        count, size = buckets[pri]
        ps = state.priority_stats.get(pri)
        if ps and ps.completed >= ps.total:
            status = "done"
        elif ps and ps.completed > 0:
            status = f"{ps.completed}/{ps.total} done"
        else:
            status = "pending"
        tbl.add_row(str(pri), f"{count:,}", _fmt_size(size), status)

    console.print(tbl)


def _resolve_ekey(
    ckey: bytes,
    ecache: EncodingCache | None,
    encoding_parser: EncodingParser | None,
    encoding_data: bytes | None,
    encoding_file: Any | None,
) -> list[bytes] | None:
    """Resolve CKey to EKey(s), preferring ecache over encoding file.

    Args:
        ckey: Content key to look up
        ecache: Encoding cache (if loaded)
        encoding_parser: Encoding parser (if encoding file was downloaded)
        encoding_data: Raw encoding file data
        encoding_file: Parsed encoding file structure

    Returns:
        List of encoding keys, or None if not found
    """
    if ecache is not None:
        entry = ecache.lookup(ckey)
        if entry is not None:
            return [entry.encoding_key]

    if (
        encoding_parser is not None
        and encoding_data is not None
        and encoding_file is not None
    ):
        return encoding_parser.find_content_key(encoding_data, encoding_file, ckey)

    return None


@install.command()
@click.argument("build_config_hash", type=str)
@click.argument("cdn_config_hash", type=str)
@click.argument("install_path", type=click.Path(path_type=Path))
@click.option(
    "--product",
    "-r",
    type=click.Choice(PRODUCT_CHOICES),
    default="wow_classic_era",
    help="Product code for Ribbit lookup",
)
@click.option(
    "--max-archives",
    "-m",
    type=int,
    default=0,
    help="Maximum archives to download indices for (0 = all)",
)
@click.option(
    "--max-files", "-f", type=int, default=0, help="Maximum files to install (0 = all)"
)
@click.option(
    "--priority",
    "-P",
    type=int,
    default=255,
    help="Maximum priority level to install (0 = critical, 255 = all)",
)
@click.option(
    "--platform",
    type=click.Choice(["Windows", "OSX", "Android", "iOS"]),
    default="Windows",
    help="Target platform",
)
@click.option(
    "--arch",
    type=click.Choice(["x86_64", "x86_32", "arm64"]),
    default="x86_64",
    help="Target architecture",
)
@click.option(
    "--locale",
    type=click.Choice(
        ["enUS", "deDE", "esES", "esMX", "frFR", "koKR", "ptBR", "ruRU", "zhCN", "zhTW"]
    ),
    default="enUS",
    help="Target locale",
)
@click.option(
    "--region",
    type=click.Choice(["us", "eu", "kr", "tw", "cn"]),
    default=None,
    help="CDN region (default: from config, initially 'kr')",
)
@click.option(
    "--resume/--no-resume",
    default=True,
    help="Resume from existing .build.info (default: True)",
)
@click.option(
    "--force",
    is_flag=True,
    default=False,
    help="Override existing .build.info even if config hashes differ",
)
@click.option(
    "--subfolder",
    type=str,
    default=None,
    help="Product subfolder for loose files (e.g. _classic_, _retail_). "
    "Empty string places loose files at the install root. Defaults to "
    "_classic_era_ / _classic_titan_ for those products, else _classic_.",
)
@click.option(
    "--loose-only",
    is_flag=True,
    default=False,
    help="Install only the install manifest loose files (Wow.exe, DLLs, "
    "locale packs) plus layout metadata. Skip the download manifest CASC "
    "archive population entirely.",
)
@click.option(
    "--shmem-version",
    type=click.Choice(["4", "5"]),
    default="5",
    help="Shmem protocol version (4=base, 5=exclusive access + PID tracking)",
)
@click.pass_context
def install_to_casc(
    ctx: click.Context,
    build_config_hash: str,
    cdn_config_hash: str,
    install_path: Path,
    product: str,
    max_archives: int,
    max_files: int,
    priority: int,
    platform: str,
    arch: str,
    locale: str,
    region: str | None,
    resume: bool,
    force: bool,
    subfolder: str | None,
    loose_only: bool,
    shmem_version: str,
) -> None:
    """Install files to proper local CASC storage structure.

    This command creates a Battle.net-compatible installation:
    - Data/data/ - CASC archives with bucket-based indices (.idx files)
    - Data/indices/ - Downloaded CDN archive indices
    - Data/config/ - Configuration files

    BUILD_CONFIG_HASH is the build config hash from versions endpoint.
    CDN_CONFIG_HASH is the CDN config hash from versions endpoint.
    INSTALL_PATH is the installation directory (e.g., /path/to/wow).
    """
    config_obj, console, _verbose, _debug = _get_context_objects(ctx)
    region = region or config_obj.default_region
    subfolder = subfolder if subfolder is not None else default_subfolder(product)

    try:
        # Step 0: Resume detection - check for existing .build.info
        build_info_path = install_path / ".build.info"
        existing_info: LocalBuildInfo | None = None

        if build_info_path.exists():
            console.print("[cyan]Step 0:[/cyan] Checking existing installation...")
            try:
                parser = BuildInfoParser()
                existing_info = parser.parse_file(str(build_info_path))
                console.print("  Found existing .build.info")
                console.print(f"  Build key: {existing_info.build_key}")
                console.print(f"  CDN key: {existing_info.cdn_key}")

                # Validate hashes match
                if (
                    existing_info.build_key != build_config_hash
                    or existing_info.cdn_key != cdn_config_hash
                ):
                    if not force:
                        console.print(
                            "[yellow]  Config hashes differ from existing installation:[/yellow]"
                        )
                        console.print(f"    Existing build: {existing_info.build_key}")
                        console.print(f"    Requested build: {build_config_hash}")
                        console.print(f"    Existing CDN: {existing_info.cdn_key}")
                        console.print(f"    Requested CDN: {cdn_config_hash}")
                        raise click.ClickException(
                            "Config hashes differ. Use --force to override or --no-resume to start fresh."
                        )
                    console.print(
                        "[yellow]  --force: Overriding existing configuration[/yellow]"
                    )
                    existing_info = None  # Force fresh installation
                elif resume:
                    console.print(
                        "  [green]Resuming from existing configuration[/green]"
                    )
                    # Use existing configuration for platform, arch, locale
                    if existing_info.platform:
                        platform = existing_info.platform
                    if existing_info.architecture:
                        arch = existing_info.architecture
                    if existing_info.locale_configs:
                        locale = existing_info.locale_configs[0].code
                    if existing_info.region:
                        region = existing_info.region.lower()

            except ValueError as e:
                console.print(
                    f"[yellow]  Failed to parse existing .build.info: {e}[/yellow]"
                )
                if not force:
                    raise click.ClickException(
                        "Corrupted .build.info file. Use --force to override."
                    ) from e
                console.print("[yellow]  --force: Starting fresh installation[/yellow]")

        # Display tag configuration table
        tag_table = Table(title="Installation Configuration")
        tag_table.add_column("Category", style="cyan")
        tag_table.add_column("Selected", style="green")
        tag_table.add_row("Platform", platform)
        tag_table.add_row("Architecture", arch)
        tag_table.add_row("Locale", locale)
        tag_table.add_row("Region", region.upper())
        tag_table.add_row("Content", "speech, text")
        console.print(tag_table)

        # Initialize local storage
        console.print(f"\n[cyan]Initializing CASC storage at:[/cyan] {install_path}")
        storage = LocalStorage(install_path, shmem_version=int(shmem_version))
        storage.initialize()
        # Path normalizer for install-manifest loose files. Shared across
        # all writes so directory casing is canonicalized to the first
        # occurrence (e.g. "Utils" vs "UTILS"), matching cascette-rs.
        path_normalizer = PathNormalizer()

        console.print("  Created: Data/data/")
        console.print("  Created: Data/indices/")
        console.print("  Created: Data/config/")

        # Initialize CDN client with proper Ribbit integration and fallback support
        product_enum = get_product_enum(product)
        cdn_client = CDNClient(product_enum, region=region)
        console.print(f"  Product: {product}, Region: {region}")

        # CDNClient handles caching internally via DiskCache
        console.print("  CDN client initialized with Ribbit integration")

        # Step 1: Fetch and save configs (CDNClient handles caching)
        console.print("\n[cyan]Step 1:[/cyan] Fetching and saving configs...")

        # Build config
        build_config_data = cdn_client.fetch_config(
            build_config_hash, config_type="build"
        )
        console.print(f"  BuildConfig: {build_config_hash}")
        # Also save to local CASC config directory
        storage.save_config(build_config_hash, build_config_data)
        build_config = BuildConfigParser().parse(build_config_data)
        console.print(f"  Build: {build_config.build_name}")

        # Automatic storage-mode dispatch (A2): a build config carrying
        # build-file-db is a containerless build. Route to the containerless
        # pipeline regardless of which command was invoked.
        if build_config.get_file_db_info() is not None:
            console.print(
                "[cyan]Containerless mode[/cyan] "
                "(build-file-db present; routing to containerless install)"
            )
            cdn_client.close()
            ctx.invoke(
                install_containerless,
                build_config_hash=build_config_hash,
                cdn_config_hash=cdn_config_hash,
                install_path=install_path,
                product=product,
                region=region,
                platform=platform,
                arch=arch,
                locale=locale,
                max_archives=max_archives,
                max_files=max_files,
            )
            return
        console.print("[cyan]Container mode[/cyan] (CASC archives)")
        encoding_info = build_config.get_encoding_info()
        install_info = build_config.get_install_info()
        download_info = build_config.get_download_info()
        size_info = build_config.get_size_info()

        # CDN config
        cdn_config_data = cdn_client.fetch_config(cdn_config_hash, config_type="cdn")
        console.print(f"  CDNConfig: {cdn_config_hash}")
        # Also save to local CASC config directory
        storage.save_config(cdn_config_hash, cdn_config_data)
        cdn_config = CDNConfigParser().parse(cdn_config_data)
        console.print(f"  Archives: {len(cdn_config.archives)}")

        if not encoding_info or not encoding_info.encoding_key:
            raise click.ClickException("No encoding key in BuildConfig")

        # Step 1.5: Create .build.info early (locks configuration before downloads)
        # Initialize version_str with a default value
        version_str: str = ""

        if existing_info is None:
            console.print("\n[cyan]Creating .build.info...[/cyan]")

            # Extract version from build name (e.g., "WOW-65300patch1.15.8" -> "1.15.8.65300")
            import re

            if build_config.build_name:
                match = re.search(r"(\d+)patch([\d.]+)", build_config.build_name)
                if match:
                    build_id, version = match.groups()
                    version_str = f"{version}.{build_id}"

            # Create build info with selected configuration
            build_info = create_build_info(
                branch=region,
                build_config_hash=build_config_hash,
                cdn_config_hash=cdn_config_hash,
                cdn_path=cdn_client.cdn_path or "",
                cdn_hosts=cdn_client.cdn_hosts or [],
                version=version_str,
                product=product,
                platform=platform,
                architecture=arch,
                locale=locale,
                region=region,
                has_speech=True,
                has_text=True,
                install_key=(
                    install_info.encoding_key
                    if install_info and install_info.encoding_key
                    else ""
                ),
                im_size=None,
                keyring="",
            )

            # Write .build.info
            build_info_parser = BuildInfoParser()
            build_info_path.write_bytes(build_info_parser.build(build_info))
            console.print(f"  Created: {build_info_path}")
            console.print("  [dim]Configuration locked before downloads[/dim]")
        else:
            console.print("\n[cyan]Using existing .build.info...[/cyan]")
            build_info = existing_info
            if not version_str and existing_info.version:
                version_str = existing_info.version

        # Step 2: Load ecache and fetch encoding file. The ecache accelerates
        # CKey->EKey lookups only; the encoding file itself must still be
        # fetched and written into the CASC store (cascette-rs reads it from
        # the local archives, and the client expects it resident).
        ecache_path = _ecache_path(install_path)
        ecache: EncodingCache | None = None
        encoding_parser: EncodingParser | None = None
        encoding_data: bytes | None = None
        encoding_file: Any = None

        # Try loading existing ecache first
        if ecache_path.exists():
            ecache = EncodingCache.load(ecache_path)

        console.print("\n[cyan]Step 2:[/cyan] Fetching encoding file...")
        encoding_ekey = bytes.fromhex(encoding_info.encoding_key)
        encoding_data_raw = cdn_client.fetch_data(encoding_info.encoding_key)
        console.print(f"  Size: {len(encoding_data_raw):,} bytes")

        # Write raw encoding file to local CASC storage
        storage.write_content(encoding_ekey, encoding_data_raw)
        console.print("  Written to local storage")

        # Decompress for parsing
        encoding_data = encoding_data_raw
        if is_blte(encoding_data):
            encoding_data = decompress_blte(encoding_data)

        encoding_parser = EncodingParser()
        encoding_file = encoding_parser.parse(encoding_data)
        console.print(f"  Parsed: {encoding_file.header.ckey_page_count} CKey pages")

        # Step 2a: Populate ecache if it is empty/absent; otherwise reuse it
        if ecache is None or ecache.entry_count() == 0:
            console.print("\n[cyan]Step 2a:[/cyan] Populating encoding cache...")
            ecache = _populate_ecache(
                ecache_path, encoding_data, encoding_file, encoding_parser
            )
            console.print(f"  Cached {ecache.entry_count():,} CKey→EKey mappings")
        else:
            console.print(
                f"  Using ecache ({ecache.entry_count():,} entries) for lookups"
            )
        # Step 2b: Fetch and parse size manifest (if present)
        size_file: SizeFile | None = None
        if size_info and size_info.encoding_key:
            console.print("\n[cyan]Step 2b:[/cyan] Resolving size manifest...")
            size_ckey = bytes.fromhex(size_info.content_key)
            size_ekeys = _resolve_ekey(
                size_ckey, ecache, encoding_parser, encoding_data, encoding_file
            )

            if size_ekeys:
                size_ekey = size_ekeys[0]
                console.print(f"  Encoding key: {size_ekey.hex()}")

                try:
                    size_data_raw = cdn_client.fetch_data(size_ekey.hex())
                    storage.write_content(size_ekey, size_data_raw)

                    size_data = size_data_raw
                    if is_blte(size_data):
                        size_data = decompress_blte(size_data)

                    size_parser = SizeParser()
                    size_file = size_parser.parse(size_data)
                    console.print(f"  Entries: {len(size_file.entries):,}")

                    if size_file.header.total_size:
                        console.print(
                            f"  Total build size: {_fmt_size(size_file.header.total_size)}"
                        )

                    # Tags are parsed by SizeParser.parse() (they live between
                    # the header and the entries in the DS layout).
                    if size_file.tags:
                        console.print(f"  Tags: {len(size_file.tags)}")
                except Exception as e:
                    logger.warning(
                        "Failed to fetch/parse size manifest, continuing without it",
                        error=str(e),
                    )
                    size_file = None
            else:
                console.print(
                    "  [yellow]Size manifest not found in encoding file[/yellow]"
                )
        elif size_info:
            # Size manifest has content key but no encoding key - try direct CDN fetch
            console.print(
                "\n[cyan]Step 2b:[/cyan] Size manifest has no encoding key, skipping"
            )

        # Step 3: Resolve and fetch download manifest
        if not download_info:
            raise click.ClickException("No download manifest in BuildConfig")

        console.print("\n[cyan]Step 3:[/cyan] Resolving download manifest...")
        download_ckey = bytes.fromhex(download_info.content_key)
        download_ekeys = _resolve_ekey(
            download_ckey, ecache, encoding_parser, encoding_data, encoding_file
        )

        if not download_ekeys:
            raise click.ClickException(
                "Download manifest not found in encoding file or ecache"
            )

        download_ekey = download_ekeys[0]
        download_ekey_hex = download_ekey.hex()
        console.print(f"  Encoding key: {download_ekey_hex}")

        # Fetch download manifest (CDNClient handles caching)
        download_data_raw = cdn_client.fetch_data(download_ekey_hex)
        console.print(f"  Size: {len(download_data_raw):,} bytes")
        # Write to local CASC storage
        storage.write_content(download_ekey, download_data_raw)
        console.print("  Written download manifest to local storage")

        download_data = download_data_raw
        if is_blte(download_data):
            download_data = decompress_blte(download_data)

        download_parser = DownloadParser()
        download_manifest = download_parser.parse(download_data)
        console.print(
            f"  Total entries in manifest: {len(download_manifest.entries):,}"
        )

        # Display available tags
        tag_names = [t.name for t in download_manifest.tags]
        console.print(f"  Available tags: {', '.join(sorted(tag_names))}")

        # Step 4: Filter by priority and tags
        console.print("\n[cyan]Step 4:[/cyan] Filtering download manifest...")
        console.print(f"  Platform: {platform}")
        console.print(f"  Architecture: {arch}")
        console.print(f"  Locale: {locale}")
        console.print(f"  Max priority: {priority}")

        # Display total build size from size manifest if available
        if size_file and size_file.header.total_size:
            console.print(
                f"  Total build size (from size manifest): "
                f"{_fmt_size(size_file.header.total_size)}"
            )

        # Filter by priority
        download_entries: list[DownloadEntry] = [
            e for e in download_manifest.entries if e.priority <= priority
        ]
        console.print(
            f"  After priority filter (<= {priority}): {len(download_entries):,} entries"
        )

        # Filter by tags (platform, arch, locale)
        # The size manifest is only for download-size estimation (agent
        # behavior); tag filtering always uses the download manifest's own
        # tags.
        download_entries = filter_entries_by_tags(
            download_entries,
            download_manifest.tags,
            platform=platform,
            arch=arch,
            locale=locale,
            tags_string=build_info.tags if build_info else None,
        )
        console.print(f"  After tag filtering: {len(download_entries):,} entries")

        # Calculate total size
        total_filtered_size = sum(e.size for e in download_entries)
        console.print(f"  Total filtered size: {_fmt_size(total_filtered_size)}")

        # Load or create install state for resume tracking
        install_state = InstallState.load(install_path, build_config_hash)
        if install_state is not None:
            already_done = len(install_state.downloaded)
            console.print(
                f"\n  [green]Resuming:[/green] {already_done:,} files already downloaded"
            )
            console.print(
                f"  Previously written: {_fmt_size(install_state.total_bytes_written)}"
            )
            # Reload existing idx entries so flush_indices does not drop
            # prior downloads from the index files.
            storage.load_existing_entries()
        else:
            install_state = InstallState(install_path, build_config_hash)

        # Initialize priority stats from the full filtered set
        install_state.init_priority_stats(download_entries)

        # Show per-priority overview
        _show_priority_table(console, download_entries, install_state)

        # Filter out already-downloaded entries
        pending_entries = install_state.get_pending_entries(download_entries)
        if len(pending_entries) < len(download_entries):
            skipped = len(download_entries) - len(pending_entries)
            console.print(f"  Skipping {skipped:,} already-downloaded files")

        # Step 5: Download archive indices FIRST (needed for both install and download files)
        # This is critical - most files are in archives, not loose on CDN
        console.print("\n[cyan]Step 5:[/cyan] Loading/downloading archive indices...")
        console.print("  (Required before extracting any files)")

        archives = cdn_config.archives

        fetcher, _indices_loaded = asyncio.run(
            _load_archive_indices(
                cdn_client,
                archives,
                storage,
                console,
                max_archives=max_archives,
            )
        )
        # Step 5.5: Fetch patch config + patch indices (B1 alignment)
        # The client fetches the patch config and all patch-archive index
        # files into Data/config/ and Data/indices/ on a fresh install
        # (verified against the client-built 1.13.2.31650 store: 135 extra
        # indices = 131 patch-archives + archive-group + patch-archive-group
        # + file-index + patch-file-index). cascette-py previously only
        # fetched patch data during update(); the fresh install lacked it.
        _fetch_patch_config_and_indices(
            build_config, cdn_config, cdn_client, storage, console
        )

        # Now we can fetch files using the archive indices
        install_entries_extracted = 0
        if install_info:
            console.print(
                "\n[cyan]Step 6:[/cyan] Processing install manifest (executables)..."
            )
            install_ckey = bytes.fromhex(install_info.content_key)
            install_ekeys = _resolve_ekey(
                install_ckey, ecache, encoding_parser, encoding_data, encoding_file
            )

            if install_ekeys:
                install_ekey = install_ekeys[0]
                console.print(f"  Encoding key: {install_ekey.hex()}")

                # Try to fetch install manifest from archives first, then loose via CDNClient
                install_data_raw = fetcher.fetch_file_via_cdn(
                    cdn_client, install_ekey, decompress=False
                )
                if install_data_raw is None:
                    # Fallback to loose file via CDNClient
                    install_data_raw = cdn_client.fetch_data(install_ekey.hex())

                storage.write_content(install_ekey, install_data_raw)

                install_data = install_data_raw
                if is_blte(install_data):
                    install_data = decompress_blte(install_data)

                install_parser = InstallParser()
                install_manifest = install_parser.parse(install_data)
                console.print(
                    f"  Total install entries: {len(install_manifest.entries):,}"
                )

                # Filter install entries by tags using bitmap operations
                def filter_install_entries(
                    install_entries: list[InstallEntry],
                    install_tags: list[InstallTag],
                    plat: str | None,
                    ar: str | None,
                    loc: str | None,
                ) -> list[InstallEntry]:
                    """Filter install entries by platform, arch, locale.
                    Uses bitmap-based tag filtering matching Agent.exe behavior.
                    """
                    # Build tag query from parameters
                    query_parts: list[str] = []
                    if plat:
                        query_parts.append(plat)
                    if ar:
                        query_parts.append(ar)
                    if loc:
                        query_parts.append(loc)
                    query = ",".join(query_parts) if query_parts else ""

                    if not query:
                        # No filters, return all entries
                        return install_entries

                    # Create SizeTag objects from InstallTag for apply_tag_query
                    from cascette_tools.formats.size import SizeTag

                    size_tags = [
                        SizeTag(
                            name=tag.name,
                            tag_id=tag.tag_type,
                            tag_type=tag.tag_type,
                            file_indices=[],
                            bit_mask=tag.bit_mask,
                        )
                        for tag in install_tags
                    ]

                    # Apply tag query to get selection bitmap
                    bitmap = apply_tag_query(size_tags, query, len(install_entries))

                    # Filter entries based on bitmap
                    filtered: list[InstallEntry] = []
                    for i, entry in enumerate(install_entries):
                        if is_file_selected(bitmap, i):
                            filtered.append(entry)
                    return filtered

                install_filtered = filter_install_entries(
                    install_manifest.entries,
                    install_manifest.tags,
                    platform,
                    arch,
                    locale,
                )
                console.print(
                    f"  After tag filtering: {len(install_filtered):,} entries"
                )

                # Extract install files to filesystem using archive fetcher
                if install_filtered:
                    console.print(
                        f"  Extracting {len(install_filtered)} files to filesystem..."
                    )

                    for inst_entry in install_filtered:
                        # Look up encoding keys for this content key
                        file_ekeys = _resolve_ekey(
                            inst_entry.md5_hash,
                            ecache,
                            encoding_parser,
                            encoding_data,
                            encoding_file,
                        )
                        if not file_ekeys:
                            console.print(
                                f"    [yellow]Skip:[/yellow] {inst_entry.filename} (not in encoding)"
                            )
                            continue

                        # Try each encoding key until one succeeds
                        # (matches Rust behavior - content keys can have multiple
                        # encoding keys for different compression strategies)
                        file_data: bytes | None = None
                        for file_ekey in file_ekeys:
                            try:
                                # Try archive fetch first (range request)
                                file_data = fetcher.fetch_file_via_cdn(
                                    cdn_client, file_ekey, decompress=True
                                )

                                if file_data is None:
                                    # Fallback to loose file via CDNClient
                                    # Use quiet=True since missing files are expected
                                    # for old builds
                                    try:
                                        ekey_hex = file_ekey.hex()
                                        file_data = cdn_client.fetch_data(
                                            ekey_hex, quiet=True
                                        )
                                        if is_blte(file_data):
                                            file_data = decompress_blte(file_data)
                                    except Exception:
                                        file_data = None

                                if file_data is not None:
                                    break  # Success with this encoding key

                            except Exception:
                                continue  # Try next encoding key

                        if file_data is None:
                            console.print(
                                f"    [yellow]Not found:[/yellow] {inst_entry.filename}"
                            )
                            continue

                        try:
                            # Normalize Windows paths and place loose files
                            # under the product subfolder (e.g. _classic_),
                            # matching Agent.exe's LooseFileHandler behavior.
                            fname = path_normalizer.normalize(inst_entry.filename)
                            target_root = (
                                install_path / subfolder if subfolder else install_path
                            )
                            output_file = target_root / fname
                            output_file.parent.mkdir(parents=True, exist_ok=True)
                            output_file.write_bytes(file_data)
                            install_entries_extracted += 1

                        except Exception as e:
                            console.print(
                                f"    [red]Error:[/red] {inst_entry.filename}: {e}"
                            )

                    console.print(f"  Extracted {install_entries_extracted} files")
            else:
                console.print(
                    "  [yellow]Install manifest not found in encoding file[/yellow]"
                )
        else:
            console.print("\n[cyan]Step 6:[/cyan] No install manifest in BuildConfig")

        # Step 7: Install CASC files from download manifest
        if loose_only:
            installed = 0
            failed = 0
            integrity_errors = 0
            total_bytes = 0
            console.print(
                "\n[cyan]Step 7:[/cyan] --loose-only: skipping download manifest CASC population"
            )
            console.print(
                "  The wow client will bootstrap Data/{config,data,indices} "
                "from the CDN on first launch."
            )
        else:
            if max_files > 0:
                pending_entries = pending_entries[:max_files]

            console.print(
                f"\n[cyan]Step 7:[/cyan] Installing {len(pending_entries)} files to local CASC..."
            )
            console.print("  Concurrent connections: 12 global, 3 per host")

            installed, failed, integrity_errors, total_bytes = asyncio.run(
                _download_casc_files(
                    pending_entries,
                    fetcher,
                    cdn_client,
                    storage,
                    install_state,
                    console,
                )
            )

        # Final state save after all downloads
        install_state.save()

        # Step 7.4: Fetch content resolved from the ROOT manifest (agent
        # install model: the root drives the content set, the download
        # manifest only tag-filters). 1.15.4+ roots (MFST/TSFM or TVFS)
        # reference content beyond the download-manifest selection; the
        # client re-fetches it from the CDN otherwise.
        root_ckey = getattr(build_config, "root", None)
        _resolve_root_content(
            build_config,
            root_ckey,
            ecache,
            encoding_parser,
            encoding_data,
            encoding_file,
            download_entries,
            cdn_client,
            storage,
            console,
            fetcher,
            loose_only,
        )

        # Step 7.5: Fetch VFS (TVFS) manifest files (1.14.4+ builds).
        # The client reads these on a fresh install; without them it
        # re-fetches every vfs-* ekey from the CDN on first start.
        _fetch_vfs_files(build_config, cdn_client, storage, console)

        # Step 8: Update .build.info with last activated timestamp
        console.print("\n[cyan]Step 8:[/cyan] Updating .build.info timestamp...")
        build_info = update_last_activated(build_info)
        build_info_parser = BuildInfoParser()
        build_info_path.write_bytes(build_info_parser.build(build_info))
        console.print(f"  Updated: {build_info_path}")
        console.print(f"  Last Activated: {build_info.last_activated}")

        # Step 9: Flush index files
        console.print("\n[cyan]Step 9:[/cyan] Writing local index files...")
        storage.flush_indices()

        # Show bucket distribution
        # LocalStorage.get_statistics() returns dict without type args
        stats: dict[str, Any] = cast(dict[str, Any], storage.get_statistics())  # type: ignore[reportUnknownMemberType]
        total_entries_count: int = stats.get("total_entries", 0)
        console.print(f"  Total entries: {total_entries_count:,}")

        bucket_table = Table(title="Bucket Distribution")
        bucket_table.add_column("Bucket", style="cyan")
        bucket_table.add_column("Entries", style="green", justify="right")
        bucket_table.add_column("Size", style="yellow", justify="right")

        buckets: dict[str, Any] = stats.get("buckets", {})
        for bucket_id, bucket_stats in sorted(buckets.items()):
            bucket_table.add_row(
                str(bucket_id),
                f"{bucket_stats.get('count', 0):,}",
                f"{bucket_stats.get('total_size', 0) / 1024:.1f} KB",
            )

        console.print(bucket_table)

        # Step 10: Generate product state files
        console.print("\n[cyan]Step 10:[/cyan] Generating product state files...")

        # Determine product code from build config
        # Use the requested product code for state files. build_product is
        # a display name (e.g. "WoW"), not the TACT product code.
        product_code = product
        product_info = ProductInfo(
            product_code=product_code,
            version=version_str or "1.0.0.00000",
            build_config=build_config_hash,
            region=region,
            locale=locale,
            install_path=install_path,
            game_subfolder=subfolder or None,
            install_key=(
                install_info.encoding_key
                if install_info and install_info.encoding_key
                else None
            ),
            tags=build_info.tags if build_info else "",
            total_downloaded=total_bytes,
        )

        state_files = generate_all_state_files(product_info, install_path)
        for file_name, file_path in state_files.items():
            console.print(f"  Created: {file_name} ({file_path})")

        # Per-priority results
        _show_priority_table(
            console,
            download_entries,
            install_state,
            title="Per-Priority Results",
        )

        # Summary
        summary_table = Table(title="Installation Summary")
        summary_table.add_column("Metric", style="cyan")
        summary_table.add_column("Value", style="green")
        summary_table.add_row("Install path", str(install_path))
        summary_table.add_row("Build", build_config.build_name or "N/A")
        summary_table.add_row("Platform", platform)
        summary_table.add_row("Architecture", arch)
        summary_table.add_row("Locale", locale)
        summary_table.add_row("Priority filter", f"<= {priority}")
        summary_table.add_row("Install manifest files", f"{install_entries_extracted}")
        summary_table.add_row("CASC files installed", f"{installed:,}")
        summary_table.add_row("CASC files failed", str(failed))
        summary_table.add_row("Integrity errors", str(integrity_errors))
        summary_table.add_row("Total data written", _fmt_size(total_bytes))
        summary_table.add_row("Archive indices", f"{len(archives)}")
        summary_table.add_row("State files created", f"{len(state_files)}")
        console.print(summary_table)

        # Clean up state file on successful completion (no failures)
        if failed == 0 and integrity_errors == 0:
            install_state.cleanup()
            console.print(
                "  [dim]Install state file removed (all files succeeded)[/dim]"
            )

        console.print(
            Panel.fit(
                f"[green]Installation complete![/green]\n\n"
                f"The CASC storage structure has been created at:\n"
                f"  {install_path}/Data/data/    - Local archives with .idx files\n"
                f"  {install_path}/Data/indices/ - CDN archive indices\n"
                f"  {install_path}/Data/config/  - Configuration files\n"
                f"  {install_path}/.product.db   - Product database\n"
                f"  {install_path}/.build.info   - Build information\n"
                f"  {install_path}/Launcher.db   - Launcher state",
                title="Success",
            )
        )

        # Close CDN client
        cdn_client.close()

    except click.ClickException:
        raise
    except Exception as e:
        logger.error("Installation failed", error=str(e))
        raise click.ClickException(f"Installation failed: {e}") from e


@install.command()
@click.argument("install_path", type=click.Path(path_type=Path))
@click.option(
    "--product",
    "-r",
    type=click.Choice(PRODUCT_CHOICES),
    default="wow_classic_era",
    help="Product code for Ribbit lookup",
)
@click.option(
    "--region",
    type=click.Choice(["us", "eu", "kr", "tw", "cn"]),
    default="us",
    help="CDN region",
)
@click.option(
    "--build-config-hash",
    type=str,
    default=None,
    help="New build config hash (default: query latest from Ribbit)",
)
@click.option(
    "--cdn-config-hash",
    type=str,
    default=None,
    help="New CDN config hash (default: query latest from Ribbit)",
)
@click.option(
    "--priority",
    "-P",
    type=int,
    default=255,
    help="Maximum priority level to install (0 = critical, 255 = all)",
)
@click.option(
    "--max-files",
    "-f",
    type=int,
    default=0,
    help="Maximum files to download (0 = all)",
)
@click.pass_context
def update(
    ctx: click.Context,
    install_path: Path,
    product: str,
    region: str | None,
    build_config_hash: str | None,
    cdn_config_hash: str | None,
    priority: int,
    max_files: int,
) -> None:
    """Incrementally update an existing CASC installation to a new build.

    Compares old ecache against new encoding file to determine which files
    need downloading. Files that are unchanged are skipped; obsolete files
    are marked non-resident.

    INSTALL_PATH is the root of an existing installation (must contain .build.info).
    """
    config_obj, console, _verbose, _debug = _get_context_objects(ctx)
    region = region or config_obj.default_region

    try:
        # Step 1: Read existing .build.info
        console.print("[cyan]Step 1:[/cyan] Reading existing installation...")
        build_info_path = install_path / ".build.info"

        if not build_info_path.exists():
            raise click.ClickException(
                f"No .build.info found at {install_path}. "
                "Use install-to-casc for a fresh installation."
            )

        parser = BuildInfoParser()
        existing_info = parser.parse_file(str(build_info_path))
        old_build_key = existing_info.build_key
        old_cdn_key = existing_info.cdn_key

        console.print(f"  Current build: {old_build_key}")
        console.print(f"  Current CDN: {old_cdn_key}")

        # Extract platform/arch/locale from existing installation
        platform = existing_info.platform or "Windows"
        arch = existing_info.architecture or "x86_64"
        locale = "enUS"
        if existing_info.locale_configs:
            locale = existing_info.locale_configs[0].code
        if existing_info.region:
            region = existing_info.region.lower()

        console.print(f"  Platform: {platform}, Arch: {arch}, Locale: {locale}")

        # Step 2: Resolve new build
        console.print("\n[cyan]Step 2:[/cyan] Resolving new build...")
        product_enum = get_product_enum(product)

        if build_config_hash is None or cdn_config_hash is None:
            from cascette_tools.core.tact import TACTClient

            tact_client = TACTClient(region=region)
            latest = tact_client.get_latest_build(product_enum)
            if not latest:
                raise click.ClickException(
                    f"No version found for product '{product}' in region '{region}'"
                )
            if build_config_hash is None:
                build_config_hash = latest.get("BuildConfig", "")
            if cdn_config_hash is None:
                cdn_config_hash = latest.get("CDNConfig", "")
            console.print(f"  Latest build: {build_config_hash}")
            console.print(f"  Latest CDN: {cdn_config_hash}")

        if build_config_hash == old_build_key:
            console.print("[green]Already up to date.[/green]")
            return

        console.print(f"  Old build: {old_build_key}")
        console.print(f"  New build: {build_config_hash}")

        # Step 3: Fetch new configs
        console.print("\n[cyan]Step 3:[/cyan] Fetching new configs...")
        cdn_client = CDNClient(product_enum, region=region)
        storage = LocalStorage(install_path)
        storage.initialize()

        build_config_data = cdn_client.fetch_config(
            build_config_hash, config_type="build"
        )
        storage.save_config(build_config_hash, build_config_data)
        new_build_config = BuildConfigParser().parse(build_config_data)
        console.print(f"  New build: {new_build_config.build_name}")

        cdn_config_data = cdn_client.fetch_config(cdn_config_hash, config_type="cdn")
        storage.save_config(cdn_config_hash, cdn_config_data)
        new_cdn_config = CDNConfigParser().parse(cdn_config_data)
        console.print(f"  Archives: {len(new_cdn_config.archives)}")

        # Step 4: Compare configs (informational)
        console.print("\n[cyan]Step 4:[/cyan] Comparing build configs...")
        try:
            old_build_config_data = cdn_client.fetch_config(
                old_build_key, config_type="build"
            )
            old_build_config = BuildConfigParser().parse(old_build_config_data)
            config_diff = compare_configs(old_build_config, new_build_config)

            if config_diff:
                diff_table = Table(title="Config Changes")
                diff_table.add_column("Field", style="cyan")
                diff_table.add_column("Old", style="red")
                diff_table.add_column("New", style="green")
                for field_name, (old_val, new_val) in config_diff.items():
                    diff_table.add_row(
                        field_name,
                        (old_val or "")[:32] + "..."
                        if old_val and len(old_val) > 32
                        else old_val or "",
                        (new_val or "")[:32] + "..."
                        if new_val and len(new_val) > 32
                        else new_val or "",
                    )
                console.print(diff_table)
            else:
                console.print("  No manifest field changes detected")
        except Exception as e:
            console.print(
                f"  [dim]Could not fetch old build config for comparison: {e!s:.80}[/dim]"
            )
            console.print("  [dim]Skipping config diff (informational only)[/dim]")

        # Step 5: Load old ecache
        console.print("\n[cyan]Step 5:[/cyan] Loading encoding cache...")
        ecache_path = _ecache_path(install_path)
        old_ecache = EncodingCache.load(ecache_path)

        if old_ecache is None or old_ecache.entry_count() == 0:
            raise click.ClickException(
                "No encoding cache found. Cannot compute delta without ecache. "
                "Consider running a fresh install instead."
            )

        console.print(f"  Loaded {old_ecache.entry_count():,} cached entries")

        # Step 6: Fetch new encoding file
        console.print("\n[cyan]Step 6:[/cyan] Fetching new encoding file...")
        encoding_info = new_build_config.get_encoding_info()

        if not encoding_info or not encoding_info.encoding_key:
            raise click.ClickException("No encoding key in new BuildConfig")

        encoding_data_raw = cdn_client.fetch_data(encoding_info.encoding_key)
        encoding_ekey = bytes.fromhex(encoding_info.encoding_key)
        storage.write_content(encoding_ekey, encoding_data_raw)

        encoding_data = encoding_data_raw
        if is_blte(encoding_data):
            encoding_data = decompress_blte(encoding_data)

        if not is_encoding(encoding_data):
            raise click.ClickException("Downloaded data is not a valid encoding file")

        encoding_parser = EncodingParser()
        encoding_file = encoding_parser.parse(encoding_data)
        console.print(f"  CKey pages: {encoding_file.header.ckey_page_count}")

        # Step 7: Classify files (initial pass without patch info)
        console.print("\n[cyan]Step 7:[/cyan] Classifying files...")
        delta = classify_files(
            old_ecache, encoding_data, encoding_file, encoding_parser
        )

        # Step 7.5: Fetch patch manifest and reclassify with patch info
        patch_lookup: dict[bytes, PatchEntry] = {}
        if new_build_config.patch_config:
            console.print("\n[cyan]Step 7.5:[/cyan] Fetching patch manifest...")
            try:
                patch_lookup = _fetch_patch_manifest(
                    cdn_client,
                    new_build_config.patch_config,
                )
                console.print(f"  Loaded {len(patch_lookup):,} patch entries")

                if patch_lookup:
                    # Reclassify with patch awareness
                    delta = classify_files(
                        old_ecache,
                        encoding_data,
                        encoding_file,
                        encoding_parser,
                        patch_lookup=patch_lookup,
                    )
                    console.print(
                        f"  {delta.patch_count:,} files patchable, "
                        f"{delta.download_count:,} need full download"
                    )
            except Exception as e:
                logger.warning("Failed to load patch manifest", error=str(e))
                console.print(
                    f"  [yellow]Patch manifest unavailable: {e!s:.80}[/yellow]"
                )
                console.print(
                    "  [dim]Falling back to full download for changed files[/dim]"
                )
        else:
            console.print("  [dim]No patch config in build config[/dim]")

        delta_table = Table(title="Build Delta Summary")
        delta_table.add_column("Classification", style="cyan")
        delta_table.add_column("Count", style="green", justify="right")
        delta_table.add_row("Unchanged", f"{delta.unchanged_count:,}")
        delta_table.add_row("Needs patch", f"{delta.patch_count:,}")
        delta_table.add_row("Needs download", f"{delta.download_count:,}")
        delta_table.add_row("Obsolete", f"{delta.obsolete_count:,}")
        console.print(delta_table)

        # Step 7.6: Apply patches
        patched_count = 0
        patch_failed = 0
        patch_bytes = 0
        fetcher: CdnArchiveFetcher | None = None
        if delta.patch_count > 0 and patch_lookup:
            console.print(
                f"\n[cyan]Step 7.6:[/cyan] Applying {delta.patch_count:,} patches..."
            )

            # Load archive indices (needed for fetching old content)
            console.print("  Loading archive indices...")
            fetcher, _indices_loaded = asyncio.run(
                _load_archive_indices(
                    cdn_client,
                    new_cdn_config.archives,
                    storage,
                    console,
                )
            )

            patched_count, patch_failed, patch_bytes = asyncio.run(
                _patch_casc_files(
                    delta.patchable_ekeys,
                    patch_lookup,
                    fetcher,
                    cdn_client,
                    storage,
                    console,
                )
            )

            console.print(
                f"  Patched: {patched_count:,}, Failed: {patch_failed:,}, "
                f"Bytes written: {_fmt_size(patch_bytes)}"
            )

            # Move failed patches into new_ekeys for download fallback
            if patch_failed > 0:
                patched_ckeys: set[bytes] = set()
                for ckey in delta.patchable_ekeys:
                    local_entry = storage.find_entry(
                        delta.patchable_ekeys[ckey][0],  # new_ekey
                    )
                    if local_entry is not None:
                        patched_ckeys.add(ckey)

                for ckey, (new_ekey, _old_ekey) in delta.patchable_ekeys.items():
                    if ckey not in patched_ckeys:
                        delta.new_ekeys[ckey] = new_ekey
                        delta.download_count += 1

                console.print(
                    f"  {patch_failed:,} failed patches queued for full download"
                )

        if delta.download_count == 0 and delta.patch_count == patched_count:
            console.print("[green]No files need downloading. Update complete.[/green]")
            # Still update ecache and .build.info even if nothing to download
        else:
            # Step 8: Fetch download manifest and filter
            console.print("\n[cyan]Step 8:[/cyan] Resolving download manifest...")
            download_info = new_build_config.get_download_info()

            if not download_info:
                raise click.ClickException("No download manifest in new BuildConfig")

            download_ckey = bytes.fromhex(download_info.content_key)
            download_ekeys = encoding_parser.find_content_key(
                encoding_data, encoding_file, download_ckey
            )

            if not download_ekeys:
                raise click.ClickException(
                    "Download manifest not found in new encoding file"
                )

            download_ekey = download_ekeys[0]
            download_data_raw = cdn_client.fetch_data(download_ekey.hex())
            storage.write_content(download_ekey, download_data_raw)

            download_data = download_data_raw
            if is_blte(download_data):
                download_data = decompress_blte(download_data)

            download_parser = DownloadParser()
            download_manifest = download_parser.parse(download_data)
            console.print(f"  Total entries: {len(download_manifest.entries):,}")

            # Filter by priority
            download_entries: list[DownloadEntry] = [
                e for e in download_manifest.entries if e.priority <= priority
            ]

            # Filter by tags
            download_entries = filter_entries_by_tags(
                download_entries,
                download_manifest.tags,
                platform=platform,
                arch=arch,
                locale=locale,
            )
            console.print(f"  After filtering: {len(download_entries):,}")

            # Cross-reference: keep only entries whose CKey resolves to needs_download
            # We need CKey→EKey from new encoding to match download entries (which have EKeys)
            download_ekey_set = set(delta.new_ekeys.values())
            update_entries = [
                e for e in download_entries if e.ekey in download_ekey_set
            ]
            console.print(f"  Entries needing download: {len(update_entries):,}")

            if max_files > 0:
                update_entries = update_entries[:max_files]
                console.print(f"  Limited to: {len(update_entries):,}")

            # Step 9: Download changed files
            if update_entries:
                console.print("\n[cyan]Step 9:[/cyan] Downloading changed files...")

                install_state = InstallState(install_path, build_config_hash)
                install_state.init_priority_stats(update_entries)

                # Reuse fetcher from step 7.6 if already loaded
                if fetcher is None:
                    fetcher, _indices_loaded = asyncio.run(
                        _load_archive_indices(
                            cdn_client,
                            new_cdn_config.archives,
                            storage,
                            console,
                        )
                    )

                installed, failed, _integrity_errors, total_bytes = asyncio.run(
                    _download_casc_files(
                        update_entries,
                        fetcher,
                        cdn_client,
                        storage,
                        install_state,
                        console,
                    )
                )
                install_state.save()

                console.print(
                    f"  Installed: {installed:,}, Failed: {failed}, Bytes: {_fmt_size(total_bytes)}"
                )
            else:
                console.print(
                    "\n[cyan]Step 9:[/cyan] No matching download entries to fetch"
                )

        # Step 10: Mark obsolete files as non-resident
        if delta.obsolete_ekeys:
            console.print(
                f"\n[cyan]Step 10:[/cyan] Marking {len(delta.obsolete_ekeys)} obsolete files..."
            )
            for _ckey, old_ekey in delta.obsolete_ekeys:
                bucket = compute_bucket(old_ekey)
                entry = LocalIndexEntry(
                    key=old_ekey[:9], archive_id=0, archive_offset=0, size=0
                )
                storage.insert_entry(bucket, entry, status=7)  # data-nonres
            console.print("  Obsolete files marked as non-resident")

        # Step 11: Update ecache from new encoding file
        console.print("\n[cyan]Step 11:[/cyan] Rebuilding encoding cache...")
        ecache = _populate_ecache(
            ecache_path, encoding_data, encoding_file, encoding_parser
        )
        console.print(f"  Cached {ecache.entry_count():,} CKey→EKey mappings")

        # Step 12: Update .build.info
        console.print("\n[cyan]Step 12:[/cyan] Updating .build.info...")

        import re

        version_str = ""
        if new_build_config.build_name:
            match = re.search(r"(\d+)patch([\d.]+)", new_build_config.build_name)
            if match:
                build_id, version = match.groups()
                version_str = f"{version}.{build_id}"

        build_info = create_build_info(
            branch=region,
            build_config_hash=build_config_hash,
            cdn_config_hash=cdn_config_hash,
            cdn_path=cdn_client.cdn_path or "",
            cdn_hosts=cdn_client.cdn_hosts or [],
            version=version_str,
            product=product,
            platform=platform,
            architecture=arch,
            locale=locale,
            region=region,
            has_speech=True,
            has_text=True,
            install_key="",
            im_size=None,
            keyring="",
        )
        build_info = update_last_activated(build_info)
        build_info_parser = BuildInfoParser()
        build_info_path.write_bytes(build_info_parser.build(build_info))
        console.print(f"  Updated: {build_info_path}")

        # Step 13: Flush indices
        console.print("\n[cyan]Step 13:[/cyan] Flushing indices...")
        storage.flush_indices()

        console.print(
            Panel.fit(
                f"[green]Update complete![/green]\n\n"
                f"Old build: {old_build_key}\n"
                f"New build: {build_config_hash}\n"
                f"Unchanged: {delta.unchanged_count:,}\n"
                f"Patched: {patched_count:,}\n"
                f"Downloaded: {delta.download_count:,}\n"
                f"Obsolete: {delta.obsolete_count:,}",
                title="Success",
            )
        )

        cdn_client.close()

    except click.ClickException:
        raise
    except Exception as e:
        logger.error("Update failed", error=str(e))
        raise click.ClickException(f"Update failed: {e}") from e


@install.command("build-ecache")
@click.argument("install_path", type=click.Path(exists=True, path_type=Path))
@click.option(
    "--product",
    "-r",
    type=click.Choice(PRODUCT_CHOICES),
    required=True,
    help="Product code for CDN lookup",
)
@click.option(
    "--region",
    type=click.Choice(["us", "eu", "kr", "tw", "cn"]),
    default="us",
    help="CDN region",
)
@click.pass_context
def build_ecache(
    ctx: click.Context,
    install_path: Path,
    product: str,
    region: str | None,
) -> None:
    """Bootstrap an encoding cache from CDN for an existing installation.

    Reads .build.info to find the build config, fetches the encoding file
    from CDN, and populates the cascette-py ecache (outside the client
    install, under ~/.local/share/cascette-tools/ecache/) with CKey->EKey
    mappings.

    This is useful for old installations that lack an ecache,
    enabling them to be used with the update command.
    INSTALL_PATH is the root of an existing installation (must contain .build.info).
    """
    config_obj, console, _verbose, _debug = _get_context_objects(ctx)
    region = region or config_obj.default_region

    try:
        # Step 1: Read .build.info
        console.print("[cyan]Step 1:[/cyan] Reading .build.info...")
        build_info_path = install_path / ".build.info"

        if not build_info_path.exists():
            raise click.ClickException(f"No .build.info found at {install_path}.")

        parser = BuildInfoParser()
        existing_info = parser.parse_file(str(build_info_path))
        build_key = existing_info.build_key

        if not build_key:
            raise click.ClickException("No Build Key in .build.info")

        console.print(f"  Build config: {build_key}")

        # Step 2: Fetch build config from CDN
        console.print("\n[cyan]Step 2:[/cyan] Fetching build config...")
        product_enum = get_product_enum(product)
        cdn_client = CDNClient(product_enum, region=region)

        build_config_data = cdn_client.fetch_config(build_key, config_type="build")
        build_config = BuildConfigParser().parse(build_config_data)
        console.print(f"  Build name: {build_config.build_name}")

        encoding_info = build_config.get_encoding_info()
        if not encoding_info or not encoding_info.encoding_key:
            raise click.ClickException("No encoding key in BuildConfig")

        console.print(f"  Encoding EKey: {encoding_info.encoding_key}")

        # Step 3: Fetch and parse encoding file
        console.print("\n[cyan]Step 3:[/cyan] Fetching encoding file...")
        encoding_data_raw = cdn_client.fetch_data(encoding_info.encoding_key)
        console.print(f"  Downloaded: {len(encoding_data_raw):,} bytes")

        encoding_data = encoding_data_raw
        if is_blte(encoding_data):
            encoding_data = decompress_blte(encoding_data)

        if not is_encoding(encoding_data):
            raise click.ClickException("Downloaded data is not a valid encoding file")

        encoding_parser = EncodingParser()
        encoding_file = encoding_parser.parse(encoding_data)
        console.print(f"  CKey pages: {encoding_file.header.ckey_page_count}")

        # Step 4: Populate ecache
        console.print("\n[cyan]Step 4:[/cyan] Populating encoding cache...")
        ecache_path = _ecache_path(install_path)
        ecache = _populate_ecache(
            ecache_path, encoding_data, encoding_file, encoding_parser
        )

        console.print(
            Panel.fit(
                f"[green]Encoding cache built.[/green]\n\n"
                f"Build: {build_config.build_name}\n"
                f"Entries: {ecache.entry_count():,}\n"
                f"Path: {ecache_path}",
                title="build-ecache",
            )
        )

        cdn_client.close()

    except click.ClickException:
        raise
    except Exception as e:
        logger.error("build-ecache failed", error=str(e))
        raise click.ClickException(f"build-ecache failed: {e}") from e


# ---------------------------------------------------------------------------
# Containerless mode commands
# ---------------------------------------------------------------------------


def _save_file_db(install_path: Path, data: bytes) -> Path:
    """Save the raw file database blob for future delta updates.

    Stores at {install_path}/.cascette/file_db.sqlite.
    """
    cascette_dir = install_path / ".cascette"
    cascette_dir.mkdir(parents=True, exist_ok=True)
    db_path = cascette_dir / "file_db.sqlite"
    db_path.write_bytes(data)
    return db_path


def _load_saved_file_db(install_path: Path) -> FileDatabase | None:
    """Load previously saved file database, if present."""
    db_path = install_path / ".cascette" / "file_db.sqlite"
    if not db_path.exists():
        return None
    try:
        return FileDatabaseParser().parse(db_path.read_bytes())
    except Exception:
        return None


async def _download_containerless_files(
    entries: list[tuple[bytes, bytes | None, str]],
    fetcher: CdnArchiveFetcher,
    cdn_client: CDNClient,
    storage: ContainerlessStorage,
    console: Console,
) -> tuple[int, int, int]:
    """Download and write loose files for containerless installation.

    Args:
        entries: List of (ekey, ckey, relative_path) tuples
        fetcher: Archive fetcher with loaded CDN indices
        cdn_client: CDN client for fetching data
        storage: Containerless storage backend
        console: Rich console for output

    Returns:
        (installed, failed, total_bytes)
    """
    from rich.progress import (
        BarColumn,
        DownloadColumn,
        Progress,
        SpinnerColumn,
        TaskProgressColumn,
        TextColumn,
        TransferSpeedColumn,
    )

    installed = 0
    failed = 0
    total_bytes = 0

    queue = DownloadQueue(max_concurrency=12, max_per_host=3, max_retries=3)

    for ekey, _ckey, _rel_path in entries:

        async def make_factory(ek: bytes = ekey) -> DownloadResult:
            # Try archive first, then loose
            data = await fetcher.fetch_file_via_cdn_async(
                cdn_client,
                ek,
                decompress=False,
                verify=True,
            )
            if data is None:
                # Fallback to loose file
                try:
                    data = await cdn_client.fetch_data_async(ek.hex())
                except Exception:
                    data = None
            source = ""
            loc = fetcher.index_map.find(ek)
            if loc:
                source = loc.archive_hash
            return DownloadResult(
                ekey=ek,
                data=data,
                error=None if data is not None else "Not found",
                source=source,
            )

        await queue.submit(priority=0, ekey=ekey, coro_factory=make_factory)

    # Build lookup for ckey verification
    ckey_lookup: dict[bytes, bytes] = {}
    for ekey, ckey, _rel_path in entries:
        if ckey is not None:
            ckey_lookup[ekey] = ckey

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(),
        TaskProgressColumn(),
        DownloadColumn(),
        TransferSpeedColumn(),
        console=console,
    ) as progress:
        task = progress.add_task("Installing files...", total=len(entries))

        async for result in queue.run(total=len(entries)):
            if result.data is None:
                failed += 1
                progress.update(task, advance=1)
                continue

            try:
                # BLTE-decode if needed
                content = result.data
                if is_blte(content):
                    content = decompress_blte(content)

                # Write to filesystem
                expected_ckey = ckey_lookup.get(result.ekey)
                storage.write_content(
                    result.ekey,
                    content,
                    expected_ckey=expected_ckey,
                )
                installed += 1
                total_bytes += len(content)
            except (IntegrityError, KeyError) as e:
                logger.warning(
                    "Failed to write file",
                    ekey=result.ekey.hex(),
                    error=str(e),
                )
                failed += 1

            progress.update(task, advance=1)

    return installed, failed, total_bytes


@install.command("install-containerless")
@click.argument("build_config_hash", type=str)
@click.argument("cdn_config_hash", type=str)
@click.argument("install_path", type=click.Path(path_type=Path))
@click.option(
    "--product",
    "-r",
    type=click.Choice(
        [
            "wow",
            "wow_classic",
            "wow_classic_era",
            "wow_classic_titan",
            "wow_anniversary",
            "wowf",
        ]
    ),
    default="wow_classic_era",
    help="Product code for Ribbit lookup",
)
@click.option(
    "--region",
    type=click.Choice(["us", "eu", "kr", "tw", "cn"]),
    default="us",
    help="CDN region",
)
@click.option(
    "--platform",
    type=click.Choice(["Windows", "OSX", "Android", "iOS"]),
    default="Windows",
    help="Target platform",
)
@click.option(
    "--arch",
    type=click.Choice(["x86_64", "x86_32", "arm64"]),
    default="x86_64",
    help="Target architecture",
)
@click.option(
    "--locale",
    type=click.Choice(
        [
            "enUS",
            "deDE",
            "esES",
            "esMX",
            "frFR",
            "koKR",
            "ptBR",
            "ruRU",
            "zhCN",
            "zhTW",
        ]
    ),
    default="enUS",
    help="Target locale",
)
@click.option(
    "--max-archives",
    "-m",
    type=int,
    default=0,
    help="Maximum archives to download indices for (0 = all)",
)
@click.option(
    "--max-files",
    "-f",
    type=int,
    default=0,
    help="Maximum files to install (0 = all)",
)
@click.pass_context
def install_containerless(
    ctx: click.Context,
    build_config_hash: str,
    cdn_config_hash: str,
    install_path: Path,
    product: str,
    region: str | None,
    platform: str,
    arch: str,
    locale: str,
    max_archives: int,
    max_files: int,
) -> None:
    """Install files in containerless mode (loose files on disk).

    Containerless builds use a SQLite file database instead of CASC
    archives. Files are written directly to their final filesystem paths.

    BUILD_CONFIG_HASH is the build config hash from versions endpoint.
    CDN_CONFIG_HASH is the CDN config hash from versions endpoint.
    INSTALL_PATH is the installation directory.
    """
    config_obj, console, _verbose, _debug = _get_context_objects(ctx)
    region = region or config_obj.default_region

    try:
        # Step 1: Fetch and parse configs
        console.print("[cyan]Step 1:[/cyan] Fetching configs...")

        product_enum = get_product_enum(product)
        cdn_client = CDNClient(product_enum, region=region)

        build_config_data = cdn_client.fetch_config(
            build_config_hash,
            config_type="build",
        )
        build_config = BuildConfigParser().parse(build_config_data)
        console.print(f"  Build: {build_config.build_name}")

        # Automatic storage-mode dispatch (A2): a build config WITHOUT
        # build-file-db is a container (CASC) build. Route to the container
        # pipeline regardless of which command was invoked.
        file_db_info = build_config.get_file_db_info()
        if file_db_info is None:
            console.print(
                "[cyan]Container mode[/cyan] "
                "(no build-file-db; routing to CASC container install)"
            )
            cdn_client.close()
            ctx.invoke(
                install_to_casc,
                build_config_hash=build_config_hash,
                cdn_config_hash=cdn_config_hash,
                install_path=install_path,
                product=product,
                max_archives=max_archives,
                max_files=max_files,
                priority=255,
                platform=platform,
                arch=arch,
                locale=locale,
                region=region,
                resume=True,
                force=False,
                subfolder=default_subfolder(product),
                loose_only=False,
                shmem_version="5",
            )
            return
        console.print(
            f"[cyan]Containerless mode[/cyan] "
            f"(build-file-db: {file_db_info.content_key})"
        )

        cdn_config_data = cdn_client.fetch_config(
            cdn_config_hash,
            config_type="cdn",
        )
        cdn_config = CDNConfigParser().parse(cdn_config_data)
        console.print(f"  Archives: {len(cdn_config.archives)}")

        # Step 2: Fetch encoding file (needed to resolve file DB ekey)
        console.print("\n[cyan]Step 2:[/cyan] Fetching encoding file...")
        encoding_info = build_config.get_encoding_info()
        if not encoding_info or not encoding_info.encoding_key:
            raise click.ClickException("No encoding key in BuildConfig")

        encoding_data = cdn_client.fetch_data(encoding_info.encoding_key)
        if is_blte(encoding_data):
            encoding_data = decompress_blte(encoding_data)

        encoding_parser = EncodingParser()
        encoding_file = encoding_parser.parse(encoding_data)
        console.print(f"  CKey pages: {encoding_file.header.ckey_page_count}")

        # Step 3: Resolve and fetch file database
        console.print("\n[cyan]Step 3:[/cyan] Fetching file database...")
        file_db_ckey = bytes.fromhex(file_db_info.content_key)

        # Try encoding key first (if available), then resolve via encoding
        file_db_raw: bytes | None = None
        if file_db_info.encoding_key:
            try:
                file_db_raw = cdn_client.fetch_data(file_db_info.encoding_key)
            except Exception:
                pass

        if file_db_raw is None:
            # Resolve via encoding file
            file_db_ekeys = encoding_parser.find_content_key(
                encoding_data,
                encoding_file,
                file_db_ckey,
            )
            if not file_db_ekeys:
                raise click.ClickException("File database not found in encoding file")
            file_db_raw = cdn_client.fetch_data(file_db_ekeys[0].hex())

        # BLTE-decode if needed
        file_db_decoded = file_db_raw
        if is_blte(file_db_decoded):
            file_db_decoded = decompress_blte(file_db_decoded)

        console.print(f"  Downloaded: {len(file_db_decoded):,} bytes")

        # Parse file database
        file_db = FileDatabaseParser().parse(file_db_decoded)
        console.print(f"  Entries: {len(file_db.entries):,}")
        console.print(f"  Tags: {len(file_db.tags)}")

        # Step 4: Filter by tags
        console.print("\n[cyan]Step 4:[/cyan] Filtering by tags...")
        filtered_entries = file_db.filter_by_tags(
            platform=platform,
            arch=arch,
            locale=locale,
        )
        console.print(f"  After filtering: {len(filtered_entries):,} entries")

        if max_files > 0:
            filtered_entries = filtered_entries[:max_files]
            console.print(f"  Limited to {max_files} files")

        # Step 5: Initialize storage
        console.print(
            f"\n[cyan]Step 5:[/cyan] Initializing storage at {install_path}..."
        )
        storage = ContainerlessStorage(install_path)
        storage.set_file_database(file_db)
        storage.initialize()

        # Step 6: Load archive indices
        console.print("\n[cyan]Step 6:[/cyan] Loading archive indices...")
        # Use a temporary LocalStorage just for index caching
        temp_storage = LocalStorage(install_path)
        temp_storage.indices_path.mkdir(parents=True, exist_ok=True)
        fetcher, _loaded = asyncio.run(
            _load_archive_indices(
                cdn_client,
                cdn_config.archives,
                temp_storage,
                console,
                max_archives,
            )
        )

        # Step 7: Download files
        console.print(
            f"\n[cyan]Step 7:[/cyan] Installing {len(filtered_entries)} files..."
        )

        download_list: list[tuple[bytes, bytes | None, str]] = [
            (entry.ekey, entry.ckey, entry.relative_path) for entry in filtered_entries
        ]

        installed, failed, total_bytes = asyncio.run(
            _download_containerless_files(
                download_list,
                fetcher,
                cdn_client,
                storage,
                console,
            )
        )

        # Step 8: Save file database for future updates
        console.print("\n[cyan]Step 8:[/cyan] Saving file database...")
        db_path = _save_file_db(install_path, file_db_decoded)
        console.print(f"  Saved to: {db_path}")

        # Step 9: Create .build.info
        console.print("\n[cyan]Step 9:[/cyan] Creating .build.info...")
        import re

        version_str = ""
        if build_config.build_name:
            match = re.search(r"(\d+)patch([\d.]+)", build_config.build_name)
            if match:
                build_id, version = match.groups()
                version_str = f"{version}.{build_id}"

        build_info = create_build_info(
            branch=region,
            build_config_hash=build_config_hash,
            cdn_config_hash=cdn_config_hash,
            cdn_path=cdn_client.cdn_path or "",
            cdn_hosts=cdn_client.cdn_hosts or [],
            version=version_str,
            product=product,
            platform=platform,
            architecture=arch,
            locale=locale,
            region=region,
        )
        build_info = update_last_activated(build_info)

        build_info_path = install_path / ".build.info"
        build_info_parser = BuildInfoParser()
        build_info_path.write_bytes(build_info_parser.build(build_info))
        console.print(f"  Created: {build_info_path}")

        # Step 10: Generate product state files
        console.print("\n[cyan]Step 10:[/cyan] Generating product state files...")
        product_code = product
        product_info = ProductInfo(
            product_code=product_code,
            version=version_str or "1.0.0.00000",
            build_config=build_config_hash,
            region=region,
            locale=locale,
            install_path=install_path,
            tags=build_info.tags if build_info else "",
            total_downloaded=total_bytes,
        )
        state_files = generate_all_state_files(product_info, install_path)
        for file_name in state_files:
            console.print(f"  Created: {file_name}")

        # Summary
        summary = Table(title="Containerless Installation Summary")
        summary.add_column("Metric", style="cyan")
        summary.add_column("Value", style="green")
        summary.add_row("Install path", str(install_path))
        summary.add_row("Build", build_config.build_name or "N/A")
        summary.add_row("Platform", platform)
        summary.add_row("Locale", locale)
        summary.add_row("File DB entries", f"{len(file_db.entries):,}")
        summary.add_row("Filtered entries", f"{len(filtered_entries):,}")
        summary.add_row("Files installed", f"{installed:,}")
        summary.add_row("Files failed", str(failed))
        summary.add_row("Total data written", _fmt_size(total_bytes))
        console.print(summary)

        console.print(
            Panel.fit(
                f"[green]Containerless installation complete![/green]\n\n"
                f"Files are stored directly at:\n"
                f"  {install_path}/\n"
                f"File database saved to:\n"
                f"  {install_path}/.cascette/file_db.sqlite",
                title="Success",
            )
        )

        cdn_client.close()

    except click.ClickException:
        raise
    except Exception as e:
        logger.error("Containerless install failed", error=str(e))
        raise click.ClickException(f"Containerless install failed: {e}") from e


@install.command("update-containerless")
@click.argument("install_path", type=click.Path(path_type=Path))
@click.option(
    "--product",
    "-r",
    type=click.Choice(
        [
            "wow",
            "wow_classic",
            "wow_classic_era",
            "wow_classic_titan",
            "wow_anniversary",
            "wowf",
        ]
    ),
    default="wow_classic_era",
    help="Product code for Ribbit lookup",
)
@click.option(
    "--region",
    type=click.Choice(["us", "eu", "kr", "tw", "cn"]),
    default="us",
    help="CDN region",
)
@click.option(
    "--build-config-hash",
    type=str,
    default=None,
    help="New build config hash (default: query latest from Ribbit)",
)
@click.option(
    "--cdn-config-hash",
    type=str,
    default=None,
    help="New CDN config hash (default: query latest from Ribbit)",
)
@click.option(
    "--max-archives",
    "-m",
    type=int,
    default=0,
    help="Maximum archives to download indices for (0 = all)",
)
@click.option(
    "--delete-obsolete/--no-delete-obsolete",
    default=False,
    help="Delete files that are obsolete in the new build",
)
@click.pass_context
def update_containerless(
    ctx: click.Context,
    install_path: Path,
    product: str,
    region: str | None,
    build_config_hash: str | None,
    cdn_config_hash: str | None,
    max_archives: int,
    delete_obsolete: bool,
) -> None:
    """Update a containerless installation to a new build.

    Compares on-disk files against the new file database to determine
    which files need downloading. Unchanged files are skipped.

    INSTALL_PATH is the root of an existing containerless installation.
    """
    config_obj, console, _verbose, _debug = _get_context_objects(ctx)
    region = region or config_obj.default_region

    try:
        # Step 1: Read existing .build.info
        console.print("[cyan]Step 1:[/cyan] Reading existing installation...")
        build_info_path = install_path / ".build.info"

        if not build_info_path.exists():
            raise click.ClickException(
                f"No .build.info found at {install_path}. Is this a valid installation?"
            )

        existing_info = BuildInfoParser().parse_file(str(build_info_path))
        old_build_key = existing_info.build_key
        console.print(f"  Current build: {old_build_key}")

        # Get platform/locale from existing install
        platform = existing_info.platform or "Windows"
        arch = existing_info.architecture or "x86_64"
        locale = "enUS"
        if existing_info.locale_configs:
            locale = existing_info.locale_configs[0].code

        # Step 2: Determine new build
        if build_config_hash is None or cdn_config_hash is None:
            console.print("\n[cyan]Step 2:[/cyan] Querying latest build from Ribbit...")
            from cascette_tools.core.tact import TACTClient

            tact_client = TACTClient(region=region)
            product_enum = get_product_enum(product)
            latest = tact_client.get_latest_build(product_enum)
            if not latest:
                raise click.ClickException("No version found for product")

            build_config_hash = build_config_hash or latest.get("BuildConfig", "")
            cdn_config_hash = cdn_config_hash or latest.get("CDNConfig", "")
            console.print(f"  New build: {build_config_hash}")
        else:
            console.print(
                f"\n[cyan]Step 2:[/cyan] Using provided build: {build_config_hash}"
            )

        if build_config_hash == old_build_key:
            console.print("[green]Already up to date.[/green]")
            return

        # Step 3: Fetch new configs
        console.print("\n[cyan]Step 3:[/cyan] Fetching new configs...")
        product_enum = get_product_enum(product)
        cdn_client = CDNClient(product_enum, region=region)

        build_config_data = cdn_client.fetch_config(
            build_config_hash,
            config_type="build",
        )
        build_config = BuildConfigParser().parse(build_config_data)
        console.print(f"  New build: {build_config.build_name}")

        file_db_info = build_config.get_file_db_info()
        if file_db_info is None:
            raise click.ClickException(
                "New build config does not have build-file-db field."
            )

        cdn_config_data = cdn_client.fetch_config(
            cdn_config_hash,
            config_type="cdn",
        )
        cdn_config = CDNConfigParser().parse(cdn_config_data)

        # Step 4: Fetch new file database
        console.print("\n[cyan]Step 4:[/cyan] Fetching new file database...")
        encoding_info = build_config.get_encoding_info()
        if not encoding_info or not encoding_info.encoding_key:
            raise click.ClickException("No encoding key in BuildConfig")

        encoding_data = cdn_client.fetch_data(encoding_info.encoding_key)
        if is_blte(encoding_data):
            encoding_data = decompress_blte(encoding_data)

        encoding_parser = EncodingParser()
        encoding_file = encoding_parser.parse(encoding_data)

        file_db_ckey = bytes.fromhex(file_db_info.content_key)

        file_db_raw: bytes | None = None
        if file_db_info.encoding_key:
            try:
                file_db_raw = cdn_client.fetch_data(file_db_info.encoding_key)
            except Exception:
                pass

        if file_db_raw is None:
            file_db_ekeys = encoding_parser.find_content_key(
                encoding_data,
                encoding_file,
                file_db_ckey,
            )
            if not file_db_ekeys:
                raise click.ClickException("File database not found in encoding file")
            file_db_raw = cdn_client.fetch_data(file_db_ekeys[0].hex())

        file_db_decoded = file_db_raw
        if is_blte(file_db_decoded):
            file_db_decoded = decompress_blte(file_db_decoded)

        new_file_db = FileDatabaseParser().parse(file_db_decoded)
        console.print(f"  New file DB: {len(new_file_db.entries):,} entries")

        # Step 5: Load old file database
        console.print("\n[cyan]Step 5:[/cyan] Loading old file database...")
        old_file_db = _load_saved_file_db(install_path)
        if old_file_db is not None:
            console.print(f"  Old file DB: {len(old_file_db.entries):,} entries")
        else:
            console.print("  No saved file DB found (full comparison)")

        # Step 6: Compute delta
        console.print("\n[cyan]Step 6:[/cyan] Computing delta...")
        delta = classify_containerless_files(
            install_path,
            old_file_db,
            new_file_db,
            console,
        )
        console.print(f"  Unchanged: {delta.unchanged_count:,}")
        console.print(f"  Need download: {delta.download_count:,}")
        console.print(f"  Obsolete: {delta.obsolete_count:,}")

        installed = 0
        failed = 0
        total_bytes = 0

        if delta.download_count == 0:
            console.print("[green]No files need downloading.[/green]")
        else:
            # Step 7: Initialize storage and load indices
            console.print("\n[cyan]Step 7:[/cyan] Loading archive indices...")
            storage = ContainerlessStorage(install_path)
            storage.set_file_database(new_file_db)

            temp_storage = LocalStorage(install_path)
            temp_storage.indices_path.mkdir(parents=True, exist_ok=True)
            fetcher, _loaded = asyncio.run(
                _load_archive_indices(
                    cdn_client,
                    cdn_config.archives,
                    temp_storage,
                    console,
                    max_archives,
                )
            )

            # Step 8: Download changed files
            console.print(
                f"\n[cyan]Step 8:[/cyan] Downloading {delta.download_count} files..."
            )
            download_list: list[tuple[bytes, bytes | None, str]] = [
                (entry.ekey, entry.ckey, entry.relative_path)
                for entry in delta.download_entries
            ]

            installed, failed, total_bytes = asyncio.run(
                _download_containerless_files(
                    download_list,
                    fetcher,
                    cdn_client,
                    storage,
                    console,
                )
            )

        # Step 9: Handle obsolete files
        deleted_count = 0
        if delete_obsolete and delta.obsolete_paths:
            console.print(
                f"\n[cyan]Step 9:[/cyan] Deleting {len(delta.obsolete_paths)} obsolete files..."
            )
            for rel_path in delta.obsolete_paths:
                full_path = install_path / rel_path
                if full_path.exists():
                    full_path.unlink()
                    deleted_count += 1
            console.print(f"  Deleted: {deleted_count}")
        elif delta.obsolete_paths:
            console.print(
                f"\n[dim]  {len(delta.obsolete_paths)} obsolete files "
                f"(use --delete-obsolete to remove)[/dim]"
            )

        # Step 10: Save new file database
        console.print("\n[cyan]Step 10:[/cyan] Saving new file database...")
        db_path = _save_file_db(install_path, file_db_decoded)
        console.print(f"  Saved to: {db_path}")

        # Step 11: Update .build.info
        console.print("\n[cyan]Step 11:[/cyan] Updating .build.info...")
        import re

        version_str = ""
        if build_config.build_name:
            match = re.search(r"(\d+)patch([\d.]+)", build_config.build_name)
            if match:
                build_id, version = match.groups()
                version_str = f"{version}.{build_id}"

        build_info = create_build_info(
            branch=region,
            build_config_hash=build_config_hash,
            cdn_config_hash=cdn_config_hash,
            cdn_path=cdn_client.cdn_path or "",
            cdn_hosts=cdn_client.cdn_hosts or [],
            version=version_str,
            product=product,
            platform=platform,
            architecture=arch,
            locale=locale,
            region=region,
        )
        build_info = update_last_activated(build_info)

        build_info_parser = BuildInfoParser()
        build_info_path.write_bytes(build_info_parser.build(build_info))
        console.print(f"  Updated: {build_info_path}")

        # Summary
        summary = Table(title="Containerless Update Summary")
        summary.add_column("Metric", style="cyan")
        summary.add_column("Value", style="green")
        summary.add_row("Install path", str(install_path))
        summary.add_row("Old build", old_build_key)
        summary.add_row("New build", build_config_hash)
        summary.add_row("Unchanged", f"{delta.unchanged_count:,}")
        summary.add_row(
            "Downloaded",
            f"{installed:,}" if delta.download_count > 0 else "0",
        )
        if delta.download_count > 0:
            summary.add_row("Failed", str(failed))
            summary.add_row("Data written", _fmt_size(total_bytes))
        summary.add_row("Obsolete", f"{delta.obsolete_count:,}")
        if deleted_count:
            summary.add_row("Deleted", str(deleted_count))
        console.print(summary)

        console.print(
            Panel.fit(
                f"[green]Containerless update complete![/green]\n\n"
                f"Old build: {old_build_key}\n"
                f"New build: {build_config_hash}\n"
                f"Unchanged: {delta.unchanged_count:,}\n"
                f"Downloaded: {delta.download_count:,}\n"
                f"Obsolete: {delta.obsolete_count:,}",
                title="Success",
            )
        )

        cdn_client.close()

    except click.ClickException:
        raise
    except Exception as e:
        logger.error("Containerless update failed", error=str(e))
        raise click.ClickException(f"Containerless update failed: {e}") from e


# ---------------------------------------------------------------------------
# Installation state analysis (from install_analyzer.py)
# ---------------------------------------------------------------------------


class BuildInfoTags(BaseModel):
    """Tags parsed from .build.info file."""

    platform: str | None = Field(
        default=None, description="Target platform (e.g., Windows)"
    )
    architecture: str | None = Field(
        default=None, description="Target architecture (e.g., x86_64)"
    )
    locale_configs: list[LocaleConfig] = Field(
        default_factory=list, description="Installed locale configurations"
    )  # pyright: ignore[reportUnknownVariableType]
    region: str | None = Field(default=None, description="Target region (e.g., EU)")
    raw_tags: str = Field(default="", description="Raw tag string from .build.info")

    @property
    def locales(self) -> list[str]:
        """List of locale codes for backward compatibility."""
        return [lc.code for lc in self.locale_configs]

    @property
    def locale(self) -> str | None:
        """Primary locale (first in list) for backward compatibility."""
        return self.locale_configs[0].code if self.locale_configs else None

    @property
    def locale_display(self) -> str:
        """Format all locales with content flags for display."""
        if not self.locale_configs:
            return ""
        return ", ".join(lc.display() for lc in self.locale_configs)


class InstallationState(BaseModel):
    """Represents the current state of an installation."""

    install_path: Path = Field(description="Installation root path")
    product_code: str = Field(description="Product code (e.g., wow_classic_era)")
    build_config_hash: str | None = Field(default=None, description="Build config hash")
    cdn_config_hash: str | None = Field(default=None, description="CDN config hash")
    local_entries: dict[str, LocalIndexEntry] = Field(
        default_factory=dict, description="Local idx entries by hex key"
    )
    local_data_size: int = Field(
        default=0, description="Total size of local .data files"
    )
    local_entry_count: int = Field(
        default=0, description="Total number of local entries"
    )
    tags: BuildInfoTags = Field(
        default_factory=BuildInfoTags, description="Tags from .build.info"
    )
    shmem_version: int | None = Field(
        default=None, description="Detected shmem protocol version"
    )


class InstallationProgress(BaseModel):
    """Progress information for an installation."""

    total_entries: int = Field(description="Total entries needed")
    downloaded_entries: int = Field(description="Entries already downloaded")
    total_size: int = Field(description="Total size needed in bytes")
    downloaded_size: int = Field(description="Size already downloaded")
    priority_breakdown: dict[int, dict[str, int | float]] = Field(
        description="Breakdown by priority level"
    )
    missing_entries: list[str] = Field(
        default_factory=list, description="Missing encoding keys (first 100)"
    )
    tags_used: BuildInfoTags | None = Field(
        default=None, description="Tags used for filtering"
    )


def _parse_build_info_tags(install_path: Path) -> BuildInfoTags:
    """Parse tags from .build.info file."""
    build_info_path = install_path / ".build.info"
    if not build_info_path.exists():
        return BuildInfoTags()

    try:
        parser = BuildInfoParser()
        info = parser.parse_file(str(build_info_path))

        return BuildInfoTags(
            platform=info.platform,
            architecture=info.architecture,
            locale_configs=info.locale_configs,
            region=info.region,
            raw_tags=info.tags,
        )

    except Exception as e:
        logger.warning(f"Failed to parse .build.info tags: {e}")
        return BuildInfoTags()


def _scan_local_installation(
    install_path: Path, product_code: str
) -> InstallationState:
    """Scan a local installation and gather state information."""
    state = InstallationState(install_path=install_path, product_code=product_code)

    # Prefer .build.info for config hashes; the Data/config scan below is
    # a fallback because it cannot distinguish build from CDN config.
    build_info_path = install_path / ".build.info"
    if build_info_path.exists():
        try:
            info = BuildInfoParser().parse_file(str(build_info_path))
            state.build_config_hash = info.build_key or None
            state.cdn_config_hash = info.cdn_key or None
        except Exception as e:
            logger.warning(f"Failed to read .build.info: {e}")

    state.tags = _parse_build_info_tags(install_path)
    if state.tags.platform:
        logger.info(
            f"Detected tags: {state.tags.platform} {state.tags.architecture} {state.tags.locale_display}"
        )

    # Support multiple CASC root layouts:
    #   WoW:    <install>/Data/
    #   agent:  <install>/data/<product_code>/   (lowercase, product subdir)
    #   bna:    <install>/.battle.net/<product_code>/
    data_path_candidates = [
        install_path / ".battle.net" / product_code,  # bna: .battle.net/bna/
        install_path / "Data" / product_code,
        install_path / "Data",
        install_path / "data" / product_code,  # agent: data/agent/
        install_path / "data",
    ]
    data_path = next(
        (p for p in data_path_candidates if p.exists()), install_path / "Data"
    )

    logger.info(f"Scanning installation at {data_path}")

    # Config files live under the shared CASC root (parent of the product subdir),
    # or directly under the product subdir for dedicated installs.
    config_roots = (
        [data_path, data_path.parent] if data_path.name == product_code else [data_path]
    )
    for config_root in config_roots:
        config_path = config_root / "config"
        if config_path.exists():
            for config_file in config_path.rglob("*"):
                if config_file.is_file() and len(config_file.name) == 32:
                    state.build_config_hash = config_file.name
                    logger.debug(f"Found config: {config_file.name}")
                    break
        if state.build_config_hash:
            break

    idx_locations = [
        data_path,
        data_path / "data",
        install_path / "Data" / "data",
    ]

    for idx_dir in idx_locations:
        if not idx_dir.exists():
            continue

        for idx_file in idx_dir.glob("*.idx"):
            if not idx_file.is_file():
                continue

            try:
                name = idx_file.stem
                if len(name) == 10 and name.isalnum():
                    idx_data = idx_file.read_bytes()
                    idx_info = parse_local_idx_file(idx_data)

                    for entry in idx_info.entries:
                        hex_key = entry.key.hex()
                        state.local_entries[hex_key] = entry

                    logger.debug(
                        f"Parsed {idx_file.name}: {len(idx_info.entries)} entries (v{idx_info.version})"
                    )

            except Exception as e:
                logger.warning(f"Failed to parse {idx_file}: {e}")

    state.local_entry_count = len(state.local_entries)

    data_file_dirs = [
        data_path,
        data_path / "data",
        install_path / "Data" / "data",
    ]

    for data_dir in data_file_dirs:
        if not data_dir.exists():
            continue

        for data_file in data_dir.glob("data.*"):
            if data_file.is_file():
                state.local_data_size += data_file.stat().st_size

    shmem_locations = [
        data_path / "shmem",
        data_path / "data" / "shmem",
        install_path / "Data" / "data" / "shmem",
    ]
    for shmem_path in shmem_locations:
        if shmem_path.exists() and shmem_path.is_file():
            try:
                shmem_data = shmem_path.read_bytes()
                if len(shmem_data) >= 1:
                    state.shmem_version = shmem_data[0]
                    logger.debug(
                        f"Detected shmem protocol version: {state.shmem_version}"
                    )
            except Exception as e:
                logger.warning(f"Failed to read shmem file: {e}")
            break

    logger.info(
        f"Found {state.local_entry_count} local entries, {format_size(state.local_data_size)} data"
    )

    return state


def _filter_entries_by_build_info_tags(
    entries: list[Any],
    manifest_tags: list[Any],
    build_info_tags: BuildInfoTags,
) -> list[Any]:
    """Filter download manifest entries by tags from .build.info."""
    platform_tags = {"Windows", "OSX", "Android", "iOS", "PS5", "Web", "XBSX"}
    arch_tags = {"x86_32", "x86_64", "arm64"}
    locale_tags = {
        "enUS",
        "deDE",
        "esES",
        "esMX",
        "frFR",
        "koKR",
        "ptBR",
        "ruRU",
        "zhCN",
        "zhTW",
    }

    required_tags: list[str] = []
    if build_info_tags.platform:
        required_tags.append(build_info_tags.platform)
    if build_info_tags.architecture:
        required_tags.append(build_info_tags.architecture)
    if build_info_tags.locale:
        required_tags.append(build_info_tags.locale)

    if not required_tags:
        return entries

    filtered: list[Any] = []
    for entry in entries:
        entry_tags = set(entry.tags)

        entry_platform_tags = entry_tags & platform_tags
        if entry_platform_tags and build_info_tags.platform:
            if build_info_tags.platform not in entry_platform_tags:
                continue

        entry_arch_tags = entry_tags & arch_tags
        if entry_arch_tags and build_info_tags.architecture:
            if build_info_tags.architecture not in entry_arch_tags:
                continue

        entry_locale_tags = entry_tags & locale_tags
        if entry_locale_tags and build_info_tags.locale:
            if build_info_tags.locale not in entry_locale_tags:
                continue

        filtered.append(entry)

    return filtered


def _calculate_progress(
    state: InstallationState,
    download_manifest: Any,
    tags: list[str] | None = None,
    use_build_info_tags: bool = True,
) -> InstallationProgress:
    """Calculate installation progress by comparing local state to download manifest."""
    entries = download_manifest.entries
    tags_used = None

    if tags:
        entries = [e for e in entries if any(t in e.tags for t in tags)]
        tags_used = BuildInfoTags(raw_tags=", ".join(tags))
    elif use_build_info_tags and state.tags.platform:
        entries = _filter_entries_by_build_info_tags(
            entries, download_manifest.tags, state.tags
        )
        tags_used = state.tags

    priority_groups: dict[int, list[Any]] = defaultdict(list)
    for entry in entries:
        priority_groups[entry.priority].append(entry)

    total_entries = len(entries)
    total_size = sum(e.size for e in entries)

    downloaded_entries = 0
    downloaded_size = 0
    missing: list[str] = []

    priority_breakdown: dict[int, dict[str, int | float]] = {}

    for priority in sorted(priority_groups.keys()):
        group = priority_groups[priority]
        group_total = len(group)
        group_size = sum(e.size for e in group)
        group_downloaded = 0
        group_downloaded_size = 0

        for entry in group:
            truncated_key = entry.ekey[:9].hex()

            if truncated_key in state.local_entries:
                group_downloaded += 1
                group_downloaded_size += entry.size
                downloaded_entries += 1
                downloaded_size += entry.size
            else:
                if len(missing) < 100:
                    missing.append(entry.ekey.hex())

        priority_breakdown[priority] = {
            "total_entries": group_total,
            "downloaded_entries": group_downloaded,
            "total_size": group_size,
            "downloaded_size": group_downloaded_size,
            "percent": (group_downloaded / group_total * 100) if group_total > 0 else 0,
        }

    return InstallationProgress(
        total_entries=total_entries,
        downloaded_entries=downloaded_entries,
        total_size=total_size,
        downloaded_size=downloaded_size,
        priority_breakdown=priority_breakdown,
        missing_entries=missing,
        tags_used=tags_used,
    )


@install.command("scan-state")
@click.argument("install_path", type=click.Path(exists=True, path_type=Path))
@click.option(
    "--product",
    "-p",
    type=str,
    default=None,
    help="Product code override. When omitted, read from .build.info.",
)
@click.pass_context
def scan_state(ctx: click.Context, install_path: Path, product: str | None) -> None:
    """Scan a local installation and show current state.

    INSTALL_PATH is the root of the game installation (e.g., /path/to/World of Warcraft).

    The product code defaults to the .build.info Product column.
    """
    if product is None:
        build_info_path = install_path / ".build.info"
        if build_info_path.exists():
            try:
                info = BuildInfoParser().parse_file(str(build_info_path))
                if info.product:
                    product = info.product
            except Exception as e:
                logger.warning(f"Failed to read .build.info product: {e}")
        if product is None:
            product = "wow_classic_era"
    _config, console, verbose, _ = _get_context_objects(ctx)

    try:
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            console=console,
            transient=True,
        ) as progress:
            progress.add_task(description="Scanning installation...", total=None)
            state = _scan_local_installation(install_path, product)

        table = Table(title="Local Installation State")
        table.add_column("Property", style="cyan")
        table.add_column("Value", style="white")

        table.add_row("Install Path", str(state.install_path))
        table.add_row("Product Code", state.product_code)
        table.add_row("Build Config", state.build_config_hash or "Not found")
        table.add_row("Local Entries", f"{state.local_entry_count:,}")
        table.add_row("Local Data Size", format_size(state.local_data_size))

        if state.shmem_version is not None:
            table.add_row("Shmem Protocol", f"V{state.shmem_version}")
        else:
            table.add_row("Shmem Protocol", "Not found")

        if state.tags.platform:
            tags_str = f"{state.tags.platform} {state.tags.architecture or ''} {state.tags.locale_display}"
            table.add_row("Installed Config", tags_str.strip())
        else:
            table.add_row("Installed Config", "Not detected (no .build.info)")

        console.print(table)

        if verbose and state.local_entries:
            sample_table = Table(title="Sample Local Entries (first 10)")
            sample_table.add_column("Key (truncated)", style="yellow")
            sample_table.add_column("Archive", style="blue")
            sample_table.add_column("Size", style="green")

            for key, entry in list(state.local_entries.items())[:10]:
                sample_table.add_row(
                    key, f"data.{entry.archive_id:03d}", format_size(entry.size)
                )

            console.print(sample_table)

    except Exception as e:
        logger.error("Failed to scan installation", error=str(e))
        raise click.ClickException(f"Failed to scan installation: {e}") from e


@install.command("progress")
@click.argument("install_path", type=click.Path(exists=True, path_type=Path))
@click.argument("download_hash", type=str)
@click.option(
    "--product",
    "-p",
    type=str,
    default="wow_classic_era",
    help="Product code (e.g., wow_classic_era)",
)
@click.option(
    "--tags",
    "-t",
    type=str,
    multiple=True,
    help="Tags to filter by (e.g., Windows, enUS)",
)
@click.pass_context
def install_progress(
    ctx: click.Context,
    install_path: Path,
    download_hash: str,
    product: str,
    tags: tuple[str, ...],
) -> None:
    """Calculate installation progress against download manifest.

    INSTALL_PATH is the game installation root.
    DOWNLOAD_HASH is the download manifest hash from build config.
    """
    config, console, verbose, _ = _get_context_objects(ctx)

    try:
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            console=console,
            transient=True,
        ) as prog:
            prog.add_task(description="Scanning local installation...", total=None)
            state = _scan_local_installation(install_path, product)

        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            console=console,
            transient=True,
        ) as prog:
            prog.add_task(description="Fetching download manifest...", total=None)

            cdn_config = config.create_cdn_config(Product.WOW)
            cdn_client = CDNClient(Product.WOW, config=cdn_config)
            download_data = cdn_client.fetch_data(download_hash)

        from cascette_tools.formats.download import DownloadParser as _DP

        parser = _DP()
        download_manifest = parser.parse(download_data)

        tag_list = list(tags) if tags else None
        prog_result = _calculate_progress(state, download_manifest, tag_list)

        overall_pct = (
            (prog_result.downloaded_size / prog_result.total_size * 100)
            if prog_result.total_size > 0
            else 0
        )

        summary_table = Table(title="Installation Progress")
        summary_table.add_column("Metric", style="cyan")
        summary_table.add_column("Value", style="white")

        summary_table.add_row("Total Entries", f"{prog_result.total_entries:,}")
        summary_table.add_row(
            "Downloaded Entries", f"{prog_result.downloaded_entries:,}"
        )
        summary_table.add_row("Total Size", format_size(prog_result.total_size))
        summary_table.add_row(
            "Downloaded Size", format_size(prog_result.downloaded_size)
        )
        summary_table.add_row("Overall Progress", f"{overall_pct:.1f}%")

        console.print(summary_table)

        priority_table = Table(title="Progress by Priority Level")
        priority_table.add_column("Priority", style="cyan")
        priority_table.add_column("Entries", style="white")
        priority_table.add_column("Size", style="green")
        priority_table.add_column("Progress", style="yellow")

        for priority in sorted(prog_result.priority_breakdown.keys()):
            breakdown = prog_result.priority_breakdown[priority]
            priority_table.add_row(
                str(priority),
                f"{breakdown['downloaded_entries']:,}/{breakdown['total_entries']:,}",
                f"{format_size(int(breakdown['downloaded_size']))}/{format_size(int(breakdown['total_size']))}",
                f"{breakdown['percent']:.1f}%",
            )

        console.print(priority_table)

        if verbose and prog_result.missing_entries:
            console.print("\n[yellow]First 10 missing entries:[/yellow]")
            for key in prog_result.missing_entries[:10]:
                console.print(f"  {key}")

    except Exception as e:
        logger.error("Failed to calculate progress", error=str(e))
        raise click.ClickException(f"Failed to calculate progress: {e}") from e


@install.command("show-config")
@click.argument("build_config_path", type=click.Path(exists=True, path_type=Path))
@click.pass_context
def show_config(ctx: click.Context, build_config_path: Path) -> None:
    """Parse and display a build config file.

    BUILD_CONFIG_PATH is the path to a build config file.
    """
    _config, console, _verbose, _ = _get_context_objects(ctx)

    try:
        data = build_config_path.read_bytes()
        from cascette_tools.formats.config import BuildConfigParser as _BCP

        build_config = _BCP().parse(data)

        table = Table(title="Build Configuration")
        table.add_column("Key", style="cyan")
        table.add_column("Value", style="white")

        if hasattr(build_config, "model_dump"):
            for key, value in build_config.model_dump().items():
                if value is not None:
                    if isinstance(value, list):
                        value = " ".join(str(v) for v in cast(list[object], value))
                    table.add_row(key, str(value))
        else:
            for key, value in vars(build_config).items():
                if value is not None:
                    table.add_row(key, str(value))

        console.print(table)

    except Exception as e:
        logger.error("Failed to parse build config", error=str(e))
        raise click.ClickException(f"Failed to parse build config: {e}") from e
