"""TACT HTTPS client with API response caching."""

from __future__ import annotations

import os
import time

import httpx
import structlog

from cascette_tools.core.cache import DiskCache
from cascette_tools.core.config import TACTConfig
from cascette_tools.core.types import Product

logger = structlog.get_logger()


class BPSVParser:
    """Parser for Blizzard Pipe-Separated Values format.

    Implements the TACT BPSV protocol as observed in Agent.exe (TACT 3.13.3).
    See tact::PsvReader::ParseHeaderLine, ParseDataRow, and ParseMetadataLine.
    """

    _SEQN_PREFIX = "## seqn = "

    @staticmethod
    def _is_legacy_typed_header(line: str) -> bool:
        """Whether a line is a legacy typed ``##seqn!DEC:4`` schema header."""
        return line.lower().startswith("##seqn!")

    @staticmethod
    def _parse_seqn_line(line: str) -> int | None:
        """Parse a ``## seqn`` metadata line with common separators."""
        stripped = line.strip()
        if stripped.startswith("## seqn"):
            rest = stripped[len("## seqn") :]
        elif stripped.startswith("##seqn") and not stripped.lower().startswith(
            "##seqn!"
        ):
            rest = stripped[len("##seqn") :]
        else:
            return None
        rest = rest.strip()
        if not rest:
            return None
        for sep in ("=", ":"):
            if rest.startswith(sep):
                rest = rest[1:].strip()
                break
        try:
            return int(rest.strip())
        except ValueError:
            return None

    def extract_sequence_number(self, manifest: str) -> int | None:
        """Extract the Ribbit sequence number from a BPSV document.

        Supports the ``## seqn = N`` metadata line and legacy typed
        ``##seqn!DEC:4`` first-column schemas.

        Returns the sequence number, or None if not present.
        """
        lines = [line.strip() for line in manifest.splitlines()]
        typed_header = False
        data_seen = False
        for line in lines:
            if not line:
                continue
            seqn = self._parse_seqn_line(line)
            if seqn is not None:
                return seqn
            if self._is_legacy_typed_header(line):
                typed_header = True
                continue
            if line.startswith("#"):
                continue
            if not data_seen and typed_header:
                first_value = line.split("|", 1)[0].strip()
                if first_value:
                    try:
                        return int(first_value)
                    except ValueError:
                        return None
                return None
            data_seen = True
        return None

    def parse(self, manifest: str) -> list[dict[str, str]]:
        """Parse BPSV manifest into list of dictionaries.

        Implements tact::PsvReader::ParseDataRow (0x6f18b2).
        Comment handling matches tact::PsvReader::ParseMetadataLine (0x6f1d1c):
        - Lines beginning with '#' are comments and are skipped (including '## seqn').
        - The header line defines column names via 'name!TYPE:width' syntax.

        Args:
            manifest: BPSV manifest text

        Returns:
            List of parsed entries
        """
        if not manifest.strip():
            return []

        lines = [line.strip() for line in manifest.strip().split("\n") if line.strip()]
        if not lines:
            return []

        # Skip leading comment/metadata lines to find the header. A legacy
        # typed header begins with "##seqn!" and is not a comment.
        header_line = None
        header_idx = 0
        for i, line in enumerate(lines):
            if self._is_legacy_typed_header(line):
                header_line = line
                header_idx = i
                break
            if not line.startswith("#"):
                header_line = line
                header_idx = i
                break

        if header_line is None:
            return []

        # Parse header to get column names
        # Format: ColumnName!TYPE:SIZE|ColumnName2!TYPE:SIZE
        # Type names are case-insensitive per tact::PsvReader::ParseHeaderLine (0x6f19e6)
        columns: list[str] = []
        for column_def in header_line.split("|"):
            if "!" in column_def:
                column_name = column_def.split("!")[0]
            else:
                column_name = column_def
            columns.append(column_name)

        # Parse data lines, skipping comment lines (# prefix)
        results: list[dict[str, str]] = []
        for line in lines[header_idx + 1 :]:
            if not line or line.startswith("#"):
                continue

            values = line.split("|")
            entry: dict[str, str] = {}

            for i, column in enumerate(columns):
                if i < len(values):
                    entry[column] = values[i]
                else:
                    entry[column] = ""  # Missing value

            results.append(entry)

        return results


class TACTClient:
    """TACT HTTPS client with API response caching.

    Handles queries to TACT endpoints (versions, cdns, bgdl)
    with automatic caching of responses in ~/.cache/cascette/api/.
    """

    def __init__(
        self,
        region: str = "us",
        config: TACTConfig | None = None,
        base_url: str | None = None,
    ):
        """Initialize TACT client.

        Args:
            region: Region code (us, eu, kr, tw, cn, sg)
            config: Optional TACT configuration
            base_url: Optional Ribbit base URL override, e.g.
                "http://localhost:8000/tpr/wow" for a local mirror that
                serves seeded versions/cdns files. When set, endpoints are
                fetched from `{base_url}/versions` and `{base_url}/cdns`
                instead of the live Ribbit HTTPS v2 endpoint.
        """
        self.region = region
        self.config = config or TACTConfig()
        self.cache = DiskCache()  # Uses same structure as Rust
        self.session = None
        # Env override mirrors cascette-rs's CASCETTE_AGENT_CDN_HOSTS pattern:
        # point the Ribbit fetches at a local mirror serving seeded files.
        if base_url is None:
            base_url = os.environ.get("CASCETTE_RIBBIT_BASE_URL")
        self.base_url = base_url
        self._base_url = base_url or f"https://{region}.version.battle.net"

    def _build_url(self, endpoint: str, product: Product) -> str:
        """Build URL for TACT endpoint.

        Args:
            endpoint: API endpoint (versions, cdns, bgdl)
            product: Product code

        Returns:
            Full URL for the endpoint
        """
        if self.base_url is not None:
            # Local mirror mode: seeded files live at
            # {base_url}/{endpoint} (e.g. /tpr/wow/versions).
            return f"{self.base_url}/{endpoint}"
        # Ribbit HTTPS v2: /v2/products/{product}/{endpoint}
        return f"{self._base_url}/v2/products/{product.value}/{endpoint}"

    def extract_seqn(self, manifest: str) -> int | None:
        """Extract the Ribbit sequence number from a BPSV manifest.

        Args:
            manifest: Raw BPSV manifest text

        Returns:
            Sequence number, or None if absent
        """
        return BPSVParser().extract_sequence_number(manifest)

    def _fetch_with_retry(self, url: str) -> str:
        """Fetch URL with retry logic.

        Args:
            url: URL to fetch

        Returns:
            Response text

        Raises:
            httpx.HTTPStatusError: If all retries fail
        """
        last_error = None

        for attempt in range(self.config.max_retries + 1):
            try:
                with httpx.Client(
                    timeout=self.config.timeout, verify=self.config.verify_ssl
                ) as client:
                    response = client.get(url)
                    response.raise_for_status()
                    return response.text

            except httpx.HTTPError as e:
                last_error = e
                if attempt < self.config.max_retries:
                    wait_time = 2**attempt  # Exponential backoff
                    logger.debug(
                        "tact_retry",
                        url=url,
                        attempt=attempt + 1,
                        wait=wait_time,
                        error=str(e),
                    )
                    time.sleep(wait_time)
                    continue
                break

        # All retries failed
        logger.error("tact_fetch_failed", url=url, error=str(last_error))
        if last_error:
            raise last_error
        raise httpx.HTTPError(f"Failed to fetch {url}")

    def fetch_versions(self, product: Product) -> str:
        """Fetch product versions with caching.

        Args:
            product: Product code

        Returns:
            Version manifest as string
        """
        cache_key = f"tact:{self.region}:{product.value}:versions"

        # Check cache first
        cached = self.cache.get_api(cache_key)
        if cached:
            logger.debug("cache_hit", key=cache_key, type="api")
            return cached

        # Fetch from TACT endpoint
        url = self._build_url("versions", product)
        response = self._fetch_with_retry(url)

        # Store in cache
        self.cache.put_api(cache_key, response)
        logger.debug("tact_fetched", endpoint="versions", product=product.value)

        return response

    def fetch_cdns(self, product: Product) -> str:
        """Fetch CDN configuration with caching.

        Args:
            product: Product code

        Returns:
            CDN manifest as string
        """
        cache_key = f"tact:{self.region}:{product.value}:cdns"

        # Check cache first
        cached = self.cache.get_api(cache_key)
        if cached:
            logger.debug("cache_hit", key=cache_key, type="api")
            return cached

        # Fetch from TACT endpoint
        url = self._build_url("cdns", product)
        response = self._fetch_with_retry(url)

        # Store in cache
        self.cache.put_api(cache_key, response)
        logger.debug("tact_fetched", endpoint="cdns", product=product.value)

        return response

    def fetch_bgdl(self, product: Product) -> str:
        """Fetch background download configuration with caching.

        Args:
            product: Product code

        Returns:
            BGDL manifest as string
        """
        cache_key = f"tact:{self.region}:{product.value}:bgdl"

        # Check cache first
        cached = self.cache.get_api(cache_key)
        if cached:
            logger.debug("cache_hit", key=cache_key, type="api")
            return cached

        # Fetch from TACT endpoint
        url = self._build_url("bgdl", product)
        response = self._fetch_with_retry(url)

        # Store in cache
        self.cache.put_api(cache_key, response)
        logger.debug("tact_fetched", endpoint="bgdl", product=product.value)

        return response

    def parse_versions(self, manifest: str) -> list[dict[str, str]]:
        """Parse versions manifest.

        Args:
            manifest: BPSV manifest text

        Returns:
            List of version entries
        """
        parser = BPSVParser()
        return parser.parse(manifest)

    def parse_cdns(self, manifest: str) -> list[dict[str, str]]:
        """Parse CDN manifest.

        Args:
            manifest: BPSV manifest text

        Returns:
            List of CDN entries
        """
        parser = BPSVParser()
        return parser.parse(manifest)

    def parse_bgdl(self, manifest: str) -> list[dict[str, str]]:
        """Parse BGDL manifest.

        Args:
            manifest: BPSV manifest text

        Returns:
            List of BGDL entries
        """
        parser = BPSVParser()
        return parser.parse(manifest)

    def get_latest_build(self, product: Product) -> dict[str, str] | None:
        """Get latest build information for a product.

        Args:
            product: Product code

        Returns:
            Latest build info or None if not found
        """
        manifest = self.fetch_versions(product)
        versions = self.parse_versions(manifest)

        # Filter by region and get first (latest)
        for entry in versions:
            if entry.get("Region") == self.region:
                return entry
        return None

    def get_cdn_servers(self, product: Product) -> list[str]:
        """Get CDN server list for a product.

        Args:
            product: Product code

        Returns:
            List of CDN server URLs
        """
        manifest = self.fetch_cdns(product)
        cdns = self.parse_cdns(manifest)

        # Filter by region and extract servers
        for entry in cdns:
            if entry.get("Name") == self.region:
                hosts = entry.get("Hosts", "").split()
                return [f"http://{host}" for host in hosts]
        return []

    def get_cdn_path(self, product: Product) -> str | None:
        """Get CDN path for a product.

        Args:
            product: Product code

        Returns:
            CDN path or None if not found
        """
        manifest = self.fetch_cdns(product)
        cdns = self.parse_cdns(manifest)

        # Filter by region and extract path
        for entry in cdns:
            if entry.get("Name") == self.region:
                return entry.get("Path")
        return None

    def clear_cache(self, product: Product | None = None) -> int:
        """Clear cached API responses.

        Args:
            product: Optional product to clear (all if None)

        Returns:
            Number of entries cleared
        """
        # For now, just clear expired entries
        # TODO: Implement product-specific clearing
        return self.cache.clear_expired()
