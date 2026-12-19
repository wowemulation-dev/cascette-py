"""TACT encryption key database management."""

from __future__ import annotations

import json
import sqlite3
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import structlog
from pydantic import BaseModel, Field

from cascette_tools.core.config import AppConfig

logger = structlog.get_logger()


def _is_valid_tact_hex(value: str, min_bytes: int, max_bytes: int) -> bool:
    """Validate an even-length hex string within a byte length range."""
    text = value.strip()
    if len(text) < min_bytes * 2 or len(text) > max_bytes * 2:
        return False
    if len(text) % 2 != 0:
        return False
    try:
        bytes.fromhex(text)
    except ValueError:
        return False
    return True


def _parse_tact_key_fields(key_name: str, key_value: str) -> tuple[bytes, bytes] | None:
    """Validate and decode a TACT key ID (4-16 bytes) and value (1-16 bytes)."""
    if not _is_valid_tact_hex(key_name, 4, 16):
        return None
    if not _is_valid_tact_hex(key_value, 1, 16):
        return None
    try:
        return bytes.fromhex(key_name), bytes.fromhex(key_value)
    except ValueError:
        return None


class TACTKey(BaseModel):
    """TACT encryption key entry."""

    key_name: str = Field(description="Key name (8 bytes hex)")
    key_value: str = Field(description="Key value (16 bytes hex)")
    description: str | None = Field(default=None, description="Key description")
    product_family: str = Field(default="wow", description="Product family")
    verified: bool = Field(default=False, description="Community verified")


class TACTKeyManager:
    """Manages TACT encryption keys from wowdev/TACTKeys."""

    GITHUB_RAW_URL = (
        "https://raw.githubusercontent.com/wowdev/TACTKeys/refs/heads/master"
    )
    CACHE_LIFETIME = timedelta(hours=24)

    def __init__(self, config: AppConfig | None = None) -> None:
        """Initialize TACT key manager.

        Args:
            config: Application configuration
        """
        self.config = config or AppConfig()
        self.db_path = self.config.data_dir / "tact_keys.db"
        self.cache_dir = self.config.data_dir / "tact_cache"
        self.cache_dir.mkdir(parents=True, exist_ok=True)

        self._conn: sqlite3.Connection | None = None
        self._client: httpx.Client | None = None
        self._init_db()

    @property
    def conn(self) -> sqlite3.Connection:
        """Get or create database connection."""
        if self._conn is None:
            self._conn = sqlite3.connect(str(self.db_path))
            self._conn.row_factory = sqlite3.Row
        return self._conn

    @property
    def client(self) -> httpx.Client:
        """Get or create HTTP client."""
        if self._client is None:
            self._client = httpx.Client(
                timeout=30.0,
                follow_redirects=True,
                headers={"User-Agent": "cascette-tools/0.1.0"},
            )
        return self._client

    def _init_db(self) -> None:
        """Initialize database schema for TACT keys."""
        with self.conn:
            self.conn.executescript("""
                CREATE TABLE IF NOT EXISTS tact_keys (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    key_name TEXT NOT NULL UNIQUE,
                    key_value TEXT NOT NULL,
                    description TEXT,
                    product_family TEXT DEFAULT 'wow',
                    verified INTEGER DEFAULT 0,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                );

                CREATE INDEX IF NOT EXISTS idx_key_name ON tact_keys(key_name);
                CREATE INDEX IF NOT EXISTS idx_product_family ON tact_keys(product_family);
            """)

        logger.info("tact_keys_db_initialized", path=str(self.db_path))

    def get_key(self, key_name: str | bytes) -> TACTKey | None:
        """Get a TACT key by name.

        Args:
            key_name: Key name (hex string or bytes)

        Returns:
            TACT key if found, None otherwise
        """
        # Convert bytes to hex string if needed
        if isinstance(key_name, bytes):
            key_name_str = key_name.hex().upper()
        else:
            key_name_str = key_name.upper()

        row = self.conn.execute(
            "SELECT * FROM tact_keys WHERE key_name = ?", (key_name_str,)
        ).fetchone()

        if row:
            return TACTKey(
                key_name=str(row["key_name"]),
                key_value=str(row["key_value"]),
                description=str(row["description"])
                if row["description"] is not None
                else None,
                product_family=str(row["product_family"]),
                verified=bool(row["verified"]),
            )

        return None

    def add_key(self, key: TACTKey) -> bool:
        """Add or update a TACT key.

        Args:
            key: TACT key to add

        Returns:
            True if added/updated, False on error
        """
        try:
            with self.conn:
                self.conn.execute(
                    """
                    INSERT OR REPLACE INTO tact_keys
                    (key_name, key_value, description, product_family, verified, updated_at)
                    VALUES (?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
                """,
                    (
                        key.key_name.upper(),
                        key.key_value.upper(),
                        key.description,
                        key.product_family,
                        int(key.verified),
                    ),
                )
            return True
        except sqlite3.Error as e:
            logger.error("tact_key_add_failed", error=str(e))
            return False

    def get_all_keys(self) -> list[TACTKey]:
        """Get all TACT keys from database.

        Returns:
            List of all TACT keys
        """
        rows = self.conn.execute("SELECT * FROM tact_keys").fetchall()

        keys: list[TACTKey] = []
        for row in rows:
            keys.append(
                TACTKey(
                    key_name=str(row["key_name"]),
                    key_value=str(row["key_value"]),
                    description=str(row["description"])
                    if row["description"] is not None
                    else None,
                    product_family=str(row["product_family"]),
                    verified=bool(row["verified"]),
                )
            )

        return keys

    def get_keys_by_family(self, family: str) -> list[TACTKey]:
        """Get TACT keys for a product family.

        Args:
            family: Product family (e.g., 'wow', 'battlenet')

        Returns:
            List of TACT keys for the family
        """
        rows = self.conn.execute(
            "SELECT * FROM tact_keys WHERE product_family = ?", (family,)
        ).fetchall()

        keys: list[TACTKey] = []
        for row in rows:
            keys.append(
                TACTKey(
                    key_name=str(row["key_name"]),
                    key_value=str(row["key_value"]),
                    description=str(row["description"])
                    if row["description"] is not None
                    else None,
                    product_family=str(row["product_family"]),
                    verified=bool(row["verified"]),
                )
            )

        return keys

    def fetch_wowdev_keys(self, force_refresh: bool = False) -> list[TACTKey]:
        """Fetch TACT keys from wowdev/TACTKeys repository.

        Args:
            force_refresh: Force fetch even if cache is valid

        Returns:
            List of TACT keys
        """
        cache_file = self.cache_dir / "wowdev_keys.json"
        metadata_file = self.cache_dir / "wowdev_metadata.json"

        # Check cache validity
        if not force_refresh and cache_file.exists() and metadata_file.exists():
            try:
                with open(metadata_file) as f:
                    metadata: dict[str, Any] = json.load(f)

                fetch_time = datetime.fromisoformat(str(metadata["fetch_time"]))
                if datetime.now(UTC) - fetch_time < self.CACHE_LIFETIME:
                    # Cache is valid, load from cache
                    with open(cache_file) as f:
                        data: list[dict[str, Any]] = json.load(f)

                    keys = [TACTKey(**k) for k in data]
                    logger.info("tact_keys_from_cache", count=len(keys))
                    return keys
            except Exception as e:
                logger.warning("tact_cache_load_failed", error=str(e))

        # Fetch from GitHub
        logger.info("fetching_tact_keys_from_github")

        try:
            # Fetch WoW keys CSV
            response = self.client.get(f"{self.GITHUB_RAW_URL}/WoW.txt")
            response.raise_for_status()

            keys: list[TACTKey] = []
            seen: dict[str, str] = {}
            for line in response.text.strip().split("\n"):
                # Skip comments and empty lines
                stripped = line.strip()
                if (
                    not stripped
                    or stripped.startswith("#")
                    or stripped.startswith("//")
                ):
                    continue

                # Format: "keyname keyvalue" (space-separated hex strings)
                parts = stripped.split()
                if len(parts) < 2:
                    continue

                key_name = parts[0].strip().upper()
                key_value = parts[1].strip().upper()
                if _parse_tact_key_fields(key_name, key_value) is None:
                    logger.warning(
                        "invalid_tact_key_line", key_name=key_name
                    )
                    continue
                existing = seen.get(key_name)
                if existing is not None:
                    if existing != key_value:
                        logger.warning(
                            "duplicate_tact_key_id_different_value",
                            key_name=key_name,
                        )
                    continue
                seen[key_name] = key_value

                key = TACTKey(
                    key_name=key_name,
                    key_value=key_value,
                    description=None,
                    product_family="wow",
                    verified=True,  # wowdev keys are community verified
                )
                keys.append(key)

            # Cache the results
            with open(cache_file, "w") as f:
                json.dump([k.model_dump() for k in keys], f, indent=2)

            with open(metadata_file, "w") as f:
                json.dump(
                    {
                        "fetch_time": datetime.now(UTC).isoformat(),
                        "key_count": len(keys),
                        "source": "wowdev/TACTKeys",
                    },
                    f,
                    indent=2,
                )

            logger.info("tact_keys_fetched", count=len(keys))
            return keys

        except httpx.HTTPError as e:
            logger.error("tact_keys_fetch_failed", error=str(e))
            # Try to return cached data if available
            if cache_file.exists():
                with open(cache_file) as f:
                    data_list: list[dict[str, Any]] = json.load(f)
                keys_fallback = [TACTKey(**k) for k in data_list]
                logger.warning("using_stale_tact_cache", count=len(keys_fallback))
                return keys_fallback
            return []

    def import_keys(self, keys: list[TACTKey]) -> int:
        """Import TACT keys into database.

        Args:
            keys: List of TACT keys to import

        Returns:
            Number of keys imported/updated
        """
        if not keys:
            return 0

        rows = []
        seen: dict[str, str] = {}
        for key in keys:
            key_name = key.key_name.upper()
            key_value = key.key_value.upper()
            existing = seen.get(key_name)
            if existing is not None:
                if existing != key_value:
                    logger.warning(
                        "duplicate_tact_key_id_different_value",
                        key_name=key_name,
                    )
                continue
            seen[key_name] = key_value
            rows.append(
                (
                    key_name,
                    key_value,
                    key.description,
                    key.product_family,
                    int(key.verified),
                )
            )

        try:
            with self.conn:
                self.conn.executemany(
                    """
                    INSERT OR REPLACE INTO tact_keys
                    (key_name, key_value, description, product_family, verified, updated_at)
                    VALUES (?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
                    """,
                    rows,
                )
            imported = len(rows)
        except sqlite3.Error as e:
            logger.error("tact_keys_import_failed", error=str(e))
            imported = 0

        logger.info("tact_keys_imported", count=imported)
        return imported

    def sync_with_wowdev(self) -> int:
        """Sync database with latest wowdev/TACTKeys.

        Returns:
            Number of keys imported/updated
        """
        keys = self.fetch_wowdev_keys(force_refresh=True)
        return self.import_keys(keys)

    def get_statistics(self) -> dict[str, Any]:
        """Get database statistics.

        Returns:
            Dictionary with statistics
        """
        stats: dict[str, Any] = {
            "total_keys": 0,
            "verified": 0,
            "unverified": 0,
            "by_family": {},
        }

        # Total keys
        row = self.conn.execute("SELECT COUNT(*) as cnt FROM tact_keys").fetchone()
        stats["total_keys"] = int(row["cnt"]) if row else 0

        # Verified/unverified
        verified_row = self.conn.execute(
            "SELECT COUNT(*) as cnt FROM tact_keys WHERE verified = 1"
        ).fetchone()
        stats["verified"] = int(verified_row["cnt"]) if verified_row else 0
        stats["unverified"] = stats["total_keys"] - stats["verified"]

        # By product family
        rows = self.conn.execute("""
            SELECT product_family, COUNT(*) as cnt
            FROM tact_keys
            GROUP BY product_family
        """).fetchall()

        for row in rows:
            stats["by_family"][str(row["product_family"])] = int(row["cnt"])

        return stats

    def export_keys(self, output_path: Path, product_family: str | None = None) -> None:
        """Export TACT keys to JSON file.

        Args:
            output_path: Path to save JSON file
            product_family: Optional family filter
        """
        if product_family:
            keys = self.get_keys_by_family(product_family)
        else:
            keys = self.get_all_keys()

        export_data: dict[str, Any] = {
            "exported_at": datetime.now(UTC).isoformat(),
            "total_keys": len(keys),
            "product_family_filter": product_family,
            "keys": [key.model_dump() for key in keys],
        }

        with open(output_path, "w") as f:
            json.dump(export_data, f, indent=2)

        logger.info("tact_keys_exported", path=str(output_path), count=len(keys))

    def close(self) -> None:
        """Close database connection and HTTP client."""
        if self._conn:
            self._conn.close()
            self._conn = None
        if self._client:
            self._client.close()
            self._client = None

    def __enter__(self) -> TACTKeyManager:
        """Context manager entry."""
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        """Context manager exit."""
        self.close()


def create_blte_key_store(
    manager: TACTKeyManager, product_family: str = "wow"
) -> dict[bytes, bytes]:
    """Create a BLTE-compatible key store from database.

    Args:
        manager: TACT key manager
        product_family: Product family to load keys for

    Returns:
        Dictionary mapping key names (bytes) to key values (bytes)
    """
    keys = manager.get_keys_by_family(product_family)

    key_store: dict[bytes, bytes] = {}
    for key in keys:
        parsed = _parse_tact_key_fields(key.key_name, key.key_value)
        if parsed is None:
            logger.warning("invalid_tact_key", key_name=key.key_name)
            continue
        key_name_bytes, key_value_bytes = parsed
        existing = key_store.get(key_name_bytes)
        if existing is not None:
            if existing != key_value_bytes:
                logger.warning(
                    "duplicate_tact_key_id_different_value",
                    key_name=key.key_name,
                )
            continue
        key_store[key_name_bytes] = key_value_bytes

    return key_store
