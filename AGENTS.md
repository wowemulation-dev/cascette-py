# AGENTS.md

Agent instructions for working in the cascette-py codebase.

## Quick Start

```bash
# Setup
uv sync --all-extras

# Run CLI
uv run cascette --help

# Run tests (80% coverage minimum enforced)
uv run pytest

# Pre-commit checks (ALL must pass)
uv run ruff check cascette_tools tests && uv run pyright cascette_tools && uv run pytest
```

## Session Initialization

When starting a session in this project, immediately activate the Serena project:

- Call `mcp__plugin_serena_serena__activate_project` with project: "cascette-py"

## Communication and Writing Guidelines

Use Markdown, no emojis. These guidelines apply to all communication: conversations,
documentation, commit messages, changelogs, and code comments.

### Honesty and Accuracy

All statements must be realistic and factual. Provide honest assessments rather than
making things sound like achievements.

- Do not glorify, overstate, or exaggerate capabilities
- Describe what actually exists and works, not what might work or is planned
- Avoid "complete" unless every feature is implemented and tested
- Use accurate terms: "working", "functional", "pending", or "planned"
- Clearly state when you do not know something
- Say when you consider something a bad plan rather than avoiding the topic
- Be the devil's advocate when appropriate

### Language Style

- Use simple, direct language
- Write short sentences that state facts
- Remove filler words and subjective qualifiers
- Every sentence should convey necessary information

### Avoid These Words

These restrictions apply to prose (conversations, documentation, comments,
commit messages). They do not apply when the words are used as programming
language keywords, identifiers, or technical terms in code.

- Quality descriptors: "robust", "excellent", "comprehensive", "powerful"
- Subjective terms: "clean", "safe", "elegant", "beautiful"
- Unnecessary modifiers: "very", "really", "quite", "extremely"
- Marketing language: "cutting-edge", "state-of-the-art", "modern"

### Structure

- Lead with facts, not descriptions
- Remove redundant explanations
- Focus on what users need to know
- List what exists, not its quality

### Git Commits and Tags

Follow the [Conventional Commits](https://www.conventionalcommits.org/en/v1.0.0/)
specification. Apply the same honesty and language rules to commit messages
and tag annotations.

## Task Execution and Parallelization

**MANDATORY: Use parallelization with specialized agents whenever possible.**

1. **Use specialized agents proactively**: Delegate subtasks to specialized agents
   (e.g., `test-automator`, `code-reviewer`, `refactorer`, `debugger`) rather than
   performing all work directly.

2. **Parallelize independent tasks**: When multiple tasks have no dependencies,
   execute them in parallel by sending a single message with multiple tool calls.

3. **Single message for parallel execution**: Never send sequential messages for
   independent tasks. Group all parallel invocations in one message.

### When Sequential Execution Is Required

Only use sequential execution when tasks have explicit dependencies:

- Task B requires output from Task A
- Task B modifies files created by Task A
- Task B validates results from Task A

In all other cases, parallel execution is MANDATORY.

### Examples of Required Parallelization

**Testing and code review after implementation:**

```python
# REQUIRED: Single message with both Task calls
Task(subagent_type="test-automator", ...)
Task(subagent_type="code-reviewer", ...)
```

**Multiple independent format parsers:**

```python
# REQUIRED: Single message with all Task calls
Task(subagent_type="python-expert", prompt="Implement BLTE parser")
Task(subagent_type="python-expert", prompt="Implement encoding parser")
Task(subagent_type="python-expert", prompt="Implement root parser")
```

**Code quality checks:**

```python
# REQUIRED: Single message with all Task calls
Task(subagent_type="python-expert", prompt="Run ruff checks")
Task(subagent_type="python-expert", prompt="Run pyright checks")
Task(subagent_type="test-automator", prompt="Run pytest with coverage")
```

## Knowledge Management with MCP

This project uses the knowledge-graph MCP to maintain persistent memory across sessions.
This helps track discoveries, document edge cases, and preserve context about
NGDP/CASC format implementations.

### When to Use Knowledge Storage

**Before starting any task:**

1. Search existing knowledge for relevant context:
   - Format parsing discoveries
   - Known edge cases and their solutions
   - Build-specific quirks (version changes, etc.)
   - Cross-references to Rust implementation details

**After completing tasks:**

1. Store new discoveries as entities
2. Link related concepts with relations
3. Add observations for future reference

### Knowledge Organization

Use these entity types for consistent organization:

- **`ngdp_format`**: File format details (BLTE, encoding, root, etc.)
- **`parser_implementation`**: Parser-specific implementation notes
- **`edge_case`**: Unusual data patterns that require special handling
- **`build_version`**: Build-specific behavior changes
- **`rust_port_note`**: Details relevant to the Rust implementation
- **`test_case`**: Notable test scenarios and their outcomes
- **`bug_fix`**: Solutions to previously encountered issues

### Best Practices

1. **Use descriptive entity names**: `BLTE_Frame_Header_V2` not `blte_thing`
2. **Be specific in observations**: Include build numbers, file hashes, line numbers
3. **Create relations liberally**: Connect related formats, bugs, and solutions
4. **Search before adding**: Avoid duplicate entities
5. **Update existing entities**: Use `aim_add_observations` rather than creating duplicates
6. **Document test data**: Reference specific test files in `test_data/` directory

### Usage Examples

**Search before implementing a new parser:**

```json
aim_search_nodes({
  "query": "encoding parser page structure"
})
```

**Store a format discovery:**

```json
aim_create_entities({
  "entities": [{
    "name": "BLTE_Encrypted_Block_Structure",
    "entityType": "ngdp_format",
    "observations": [
      "Encrypted blocks use mode 'E' (0x45)",
      "Requires TACT key lookup before decompression",
      "Block header still contains uncompressed size field"
    ]
  }]
})
```

**Link related discoveries:**

```json
aim_create_relations({
  "relations": [{
    "from": "BLTE_Encrypted_Block_Structure",
    "to": "TACT_Key_Database",
    "relationType": "requires"
  }]
})
```

**Add observations to existing knowledge:**

```json
aim_add_observations({
  "observations": [{
    "entityName": "Root_V2_Empty_Locale_Mask",
    "contents": [
      "Also observed in build 8.1.0.28294",
      "Confirmed fixed in 8.2.0+ versions"
    ]
  }]
})
```

**Document an edge case:**

```json
aim_create_entities({
  "entities": [{
    "name": "Root_V2_Empty_Locale_Mask",
    "entityType": "edge_case",
    "observations": [
      "Some root files have locale_mask=0x00 in build 8.0.1.27101",
      "Parser must handle as 'all locales' rather than error",
      "Affects WoW Classic Era product specifically"
    ]
  }]
})
```

**Track Rust port requirements:**

```json
aim_create_entities({
  "entities": [{
    "name": "Encoding_Page_Verification",
    "entityType": "rust_port_note",
    "observations": [
      "Python uses checksum validation in encoding.py:142",
      "Rust implementation should use same FNV-1a hash algorithm",
      "Test with encoding file from build 10.2.0.52038"
    ]
  }]
})
```

### Knowledge Maintenance

Periodically review stored knowledge:

```json
aim_read_graph({})

aim_search_nodes({"query": "build 9.0"})
```

Remove outdated or incorrect information:

```json
aim_delete_entities({
  "entityNames": ["Obsolete_Parser_Approach"]
})
```

## Project Overview

Python tools for parsing Blizzard's NGDP/CASC formats. Used to test format parsing logic
before implementing in the Rust project at `~/Repos/github.com/wowemulation-dev/cascette-rs`.

- **Language**: Python 3.12+
- **Package Manager**: uv
- **CLI Framework**: Click with Rich output
- **Data Models**: Pydantic v2
- **HTTP Client**: httpx (async)
- **Logging**: structlog
- **Caching**: diskcache

## Code Organization

```text
cascette_tools/
├── __main__.py              # CLI entry point, registers 8 command groups
├── core/                    # Shared functionality
│   ├── types.py             # Pydantic models (BuildInfo, Product, CDNConfig, etc.)
│   ├── config.py            # AppConfig with CDN URLs, timeouts, paths
│   ├── cdn.py               # CDN client (Ribbit primary, community mirror fallback)
│   ├── cdn_archive_fetcher.py   # Archive index downloading, HTTP range extraction
│   ├── cache.py             # Multi-layer disk caching
│   ├── build_update.py      # Build update orchestration
│   ├── containerless_storage.py  # Containerless CASC storage mode
│   ├── containerless_update.py   # Containerless update logic
│   ├── download_queue.py    # Prioritized download queue management
│   ├── encoding_cache.py    # Encoding file caching layer
│   ├── install_state.py     # Installation state tracking
│   ├── integrity.py         # Data integrity verification
│   ├── local_storage.py     # Local CASC directory structure
│   ├── product_state.py     # Battle.net agent state files
│   ├── shmem.py             # Shared memory segment handling
│   ├── tact.py              # TACT encryption key handling
│   └── utils.py             # Hex conversion, MD5, Jenkins96 hash
├── formats/                 # Binary format parsers
│   ├── base.py              # FormatParser[T: BaseModel] abstract base
│   ├── blte.py              # BLTE compression (modes: N/Z/L/E/F)
│   ├── blte_integration.py  # BLTE integration helpers
│   ├── encoding.py          # Encoding file (CKey/EKey lookup)
│   ├── root.py              # Root file (versions 1-4)
│   ├── config.py            # Build/CDN/product/patch config parsers
│   ├── build_info.py        # .build.info file parser
│   ├── archive.py           # CDN archive index
│   ├── cdn_archive.py       # CDN archive format
│   ├── file_db.py           # File database format
│   ├── install.py           # Install manifest
│   ├── download.py          # Download manifest
│   ├── patch_archive.py     # Patch archive (PA) format
│   ├── size.py              # Size-related format parsing
│   ├── zbsdiff.py           # ZBSDIFF binary diff
│   └── tvfs.py              # TVFS virtual file system
├── commands/                # Click CLI command groups (8 groups)
│   ├── cdn.py               # cdn: config, data, build, encoding, batch, patch, manifests, verify-pa, zbsdiff
│   ├── inspect.py           # inspect: blte, encoding, config, archive, stats, dependencies, coverage, compression
│   ├── install.py           # install: resolve-manifests, discover-latest, extract-from-archives,
│   │                        #          extract-priority-files, install-to-casc, install-containerless,
│   │                        #          build-ecache, update, update-containerless, scan-state, progress, show-config
│   ├── archive.py           # archive: examine, scan, find, validate-mapping, find-key, extract-key
│   ├── builds.py            # builds: sync, list, search, stats, export, import
│   ├── validate.py          # validate: format, integrity, roundtrip, relationships, batch
│   ├── tact.py              # tact: sync, list, search, export, stats, import
│   └── listfile.py          # listfile: sync, list, search, lookup, export, stats, import
├── database/                # External data integrations
│   ├── wago.py              # Wago.tools API client
│   ├── tact_keys.py         # TACT key database
│   └── listfile.py          # FileDataID-to-path mapping
└── crypto/                  # Cryptographic utilities
    └── jenkins.py           # Bob Jenkins lookup3 hash
```

## Key Patterns

### FormatParser Generic Pattern

All format parsers inherit from `FormatParser[T: BaseModel]` in `formats/base.py`:

```python
from cascette_tools.formats.base import FormatParser
from cascette_tools.core.types import SomeModel

class MyFormatParser(FormatParser[SomeModel]):
    def parse(self, data: bytes) -> SomeModel:
        # Parse binary data into Pydantic model
        ...

    def build(self, model: SomeModel) -> bytes:
        # Build binary data from Pydantic model
        ...
```

### CLI Command Pattern

Commands use Click decorators, access config/console via context:

```python
import click
from rich.console import Console

@click.group()
def my_command_group():
    """Command group description."""
    pass

@my_command_group.command()
@click.argument("file_path", type=click.Path(exists=True))
@click.pass_context
def examine(ctx: click.Context, file_path: str):
    config = ctx.obj["config"]
    console: Console = ctx.obj["console"]

    # Use Rich for output
    console.print(f"Examining {file_path}")
```

### Pydantic Model Pattern

Python 3.12 generic syntax with `ConfigDict(extra="allow")` for flexibility:

```python
from pydantic import BaseModel, ConfigDict

class MyModel(BaseModel):
    model_config = ConfigDict(extra="allow")

    field1: str
    field2: int | None = None
```

### Testing Pattern

Fixtures in `tests/conftest.py` provide CLI mocking:

```python
from click.testing import CliRunner
from tests.conftest import mock_cdn_response

def test_my_command(cli_runner: CliRunner):
    result = cli_runner.invoke(my_command, ["arg1", "--option", "value"])
    assert result.exit_code == 0
```

## Commands Reference

### Testing

```bash
uv run pytest                           # All tests with coverage
uv run pytest -m unit                   # Unit tests only
uv run pytest -m integration            # Integration tests (may need network)
uv run pytest -m "not slow"             # Exclude slow tests
uv run pytest tests/test_formats/       # Specific test directory
uv run pytest --cov-report=html         # HTML coverage report
```

### Code Quality

```bash
uv run ruff check cascette_tools tests  # Linting
uv run ruff check --fix cascette_tools tests  # Auto-fix linting issues
uv run pyright cascette_tools           # Type checking
uv run black cascette_tools tests       # Code formatting
mado check "**/*.md"                    # Markdown linting
```

### CLI Usage

```bash
uv run python -m cascette_tools --help  # Main help

# Build database
uv run python -m cascette_tools builds sync             # Fetch build database (run first)
uv run python -m cascette_tools builds list --product wow
uv run python -m cascette_tools builds search "11.0"

# Format inspection
uv run python -m cascette_tools inspect blte <file> -o <output>
uv run python -m cascette_tools inspect encoding <hash>
uv run python -m cascette_tools inspect config <hash>
uv run python -m cascette_tools inspect stats <file>
uv run python -m cascette_tools inspect compression <file>
uv run python -m cascette_tools inspect coverage <encoding_file>

# CDN data fetching
uv run python -m cascette_tools cdn config <hash>
uv run python -m cascette_tools cdn data <hash>
uv run python -m cascette_tools cdn manifests --product wow

# Archive operations
uv run python -m cascette_tools archive examine <index_file>
uv run python -m cascette_tools archive find-key <cdn_config> <ekey>
uv run python -m cascette_tools archive extract-key <cdn_config> <ekey>

# Validation
uv run python -m cascette_tools validate format <file>
uv run python -m cascette_tools validate integrity <file>
uv run python -m cascette_tools validate roundtrip <file>

# Database management
uv run python -m cascette_tools tact sync               # Sync TACT keys
uv run python -m cascette_tools listfile sync           # Sync listfile database

# Installation pipeline
uv run python -m cascette_tools install discover-latest
uv run python -m cascette_tools install resolve-manifests <hash>
uv run python -m cascette_tools install scan-state <install_path>
uv run python -m cascette_tools install progress <path> <hash>
```

## Pre-Commit Checklist

All of these MUST pass before committing:

```bash
uv run ruff check cascette_tools tests  # Linting
uv run pyright cascette_tools           # Type checking
mado check "**/*.md"                    # Markdown linting
uv run pytest                           # Tests with coverage (80% min)
```

If any fail, fix issues before committing. Use `uv run ruff check --fix` for
automatic fixes where possible.

## Design Patterns

1. **Generic Parsers**: `FormatParser[T: BaseModel]` base class. Each parser implements
   `parse()` and `build()` for roundtrip support.
2. **Pydantic Models**: All data structures use Pydantic v2 with strict type checking.
   Python 3.12 generic syntax (`class Foo[T]`).
3. **Async HTTP**: httpx for CDN requests. CDNClient uses Ribbit servers as primary
   source with community mirror fallback.
4. **Disk Caching**: diskcache library for CDN response caching.
5. **Structured Logging**: structlog throughout the codebase.
6. **Rich Output**: Rich library for terminal tables, progress bars, status spinners.

### Data Flow

1. User invokes CLI command
2. Command fetches data via CDNClient (with disk caching)
3. Format parser processes binary data into Pydantic models
4. Command formats and displays results via Rich console

### NGDP Resolution Chain

```text
Ribbit/Versions → BuildConfig → Encoding File → Install/Download Manifests
                → CDN Config  → Archive Indices → File Extraction
```

Key findings:

- Encoding file is a loose CDN file (downloadable directly by hash)
- Archive-groups are locally generated (not on CDN)
- Resolution: BuildConfig provides encoding key, encoding file maps content keys
  to encoding keys, manifests resolved via encoding file

## Testing

- 1356 test functions across 48 test files
- 80% coverage target (currently ~21%)
- Fixtures in `tests/conftest.py` for CLI mocking, CDN responses
- Test markers: `unit`, `integration`, `slow`

### Test Organization

```text
tests/
├── conftest.py              # Shared fixtures (CLI mocks, format data generators)
├── test_cli.py              # Main CLI integration tests
├── test_commands/           # 6 command test modules (cdn, inspect x2, listfile, tact, validate)
├── test_formats/            # 16 format parser test modules
├── test_core/               # 18 core module test files
├── test_database/           # 3 database test files
├── test_crypto/             # 1 cryptographic utility test file
├── test_wago_client.py      # Additional Wago client tests
└── test_listfile_manager.py # Additional listfile tests
```

### Modules Without Dedicated Tests

These command modules lack dedicated test files:

- Commands: `builds.py`, `install.py`, `archive.py` (partial coverage via integration tests)

## Important Gotchas

1. **BLTE Encryption**: Mode 'E' requires TACT key lookup before decompression.
   See `core/tact.py` and `formats/blte.py`.

2. **Root File Versions**: Root files have versions 1-4 with different structures.
   Parser detects version using magic bytes (TSFM/MFST).

3. **Local CASC Storage**: 16 hash buckets (0x00-0x0F) based on encoding key's first
   nibble. V7 index format with 18-byte entries.

4. **CDN Sources**: Ribbit servers are primary, `cdn.arctium.tools` is fallback.

5. **Encoding File Resolution**: Encoding file is a loose CDN file (downloadable by
   hash), not in archives. Archive-groups are locally generated.

## Implementation Notes

### BLTE Decompression

The BLTE parser handles compression modes N (none), Z (zlib), L (lz4), E (encrypted,
requires TACT keys via Salsa20/ARC4), and F (recursive BLTE frame). Supports
single-chunk and multi-chunk files with mixed compression modes per chunk.

### Format Versioning

Root files have versions 1-4 with different structures. The parser detects version
using magic bytes (TSFM/MFST). Check version compatibility when adding features.

### Local CASC Storage

The `local_storage.py` module implements Battle.net's local CASC directory structure:

- 16 hash buckets (0x00-0x0F) based on encoding key's first nibble
- V7 index format with 18-byte entries (9-byte truncated key, 5-byte archive location,
  4-byte size)
- Data directory layout: `Data/data/`, `Data/indices/`, `Data/config/`, `Data/shmem/`

### CDN Architecture

`cdn.py` uses Ribbit servers as primary source for version/CDN information, with
`cdn.arctium.tools` as community mirror fallback. The `cdn_archive_fetcher.py` module
handles parallel archive index downloading, builds an in-memory IndexMap for encoding
key lookups, and uses HTTP range requests for file extraction from archives.

### Product State Management

`product_state.py` generates the Battle.net agent files:

- `.build.info`: Tab-separated build metadata with resume support
- `.product.db`: SQLite-format product database
- Agent state files for installation tracking

### Wago.tools Integration

The `WagoClient` class provides build metadata:

- 24-hour cache duration
- SQLite database storage
- Retry logic for failed requests

### BlizzTrack API

BlizzTrack archives NGDP manifest history for all Blizzard products. It is a
complement to Wago.tools: Wago focuses on WoW build databases with decoded
metadata, while BlizzTrack covers all TACT products (including `agent`,
`bna`, `bns2`, game clients, etc.) and preserves full version history via
sequence numbers.

**Base URL**: `https://blizztrack.com/api/`
**Swagger spec**: `https://blizztrack.com/swagger/doc.json`

#### Endpoints

| Endpoint | Description |
|---|---|
| `GET /summary` | Recent manifest changes across all products. Paginated (`page`, `limit`). |
| `GET /manifest/{tact}/versions` | Current versions manifest for a product. Add `?seqn=<n>` for a historical snapshot. |
| `GET /manifest/{tact}/cdns` | Current CDN config for a product. |
| `GET /manifest/{tact}/bgdl` | Background download manifest (game clients only, not infrastructure products). |
| `GET /manifest/{tact}/seqn` | Paginated history of all recorded seqns for a file type. Params: `file` (versions/cdns/bgdl), `page`, `limit`. |

The `{tact}` path parameter is the TACT product code — the same code used in
NGDP `versions` and `cdns` manifests (e.g. `agent`, `wow`, `wow_classic`,
`wow_classic_era`, `pro`).

#### Response Structure

All responses wrap results in `{"success": true, "result": {...}}`.

A `versions` response includes per-region entries:

```json
{
  "seqn": 3568387,
  "tact": "agent",
  "type": "versions",
  "created_at": "2026-02-23T16:03:11.330006Z",
  "encrypted": false,
  "name": "Battle.net Agent",
  "data": [
    {
      "name": "Americas",
      "build_config": "4e4525fb80e2c0e58ca0e6d6415a4687",
      "build_id": 9390,
      "cdn_config": "749c65c34e2990780795343aea69c255",
      "region": "us",
      "version_name": "2.39.4.9390",
      "product_config": "e4e39428296f4009228ac3ecc91909fb"
    }
  ]
}
```

The `seqn` history endpoint returns paginated results with `total` and
`total_pages` fields, making it possible to walk the full build history.

#### Example curl usage

```bash
# Current versions for agent
curl -s "https://blizztrack.com/api/manifest/agent/versions" | python3 -m json.tool

# CDN hosts for agent
curl -s "https://blizztrack.com/api/manifest/agent/cdns" | python3 -m json.tool

# All recorded version snapshots (paginated)
curl -s "https://blizztrack.com/api/manifest/agent/seqn?file=versions&page=1&limit=10" | python3 -m json.tool

# A specific historical snapshot by seqn
curl -s "https://blizztrack.com/api/manifest/agent/versions?seqn=3524803" | python3 -m json.tool

# Recent changes across all products
curl -s "https://blizztrack.com/api/summary" | python3 -m json.tool
```

#### Wago.tools vs BlizzTrack

| | Wago.tools | BlizzTrack |
|---|---|---|
| Product scope | WoW family | All TACT products |
| Build history depth | Extensive WoW records | All recorded seqn snapshots |
| Metadata richness | Decoded WoW build info | Raw manifest data |
| CDN config history | No | Yes |
| Non-WoW products | No | Yes (`agent`, `bna`, etc.) |

Use Wago.tools when you need decoded WoW build metadata or want to search by
version string. Use BlizzTrack when you need CDN configs, non-WoW products,
or want to retrieve a manifest at a specific point in time via seqn.

### Jenkins Hash

`crypto/jenkins.py` implements Bob Jenkins' lookup3 hash functions (`hashlittle2`,
`hashword2`). Used for CASC bucket assignment and index file verification.

## Utility Scripts

The `scripts/` directory contains data collection utilities:

- `scrape_wiki_builds.py`: Scrape build info from Warcraft Wiki, identify builds
  missing from local database
- `import_missing_builds.py`: Search Wago.tools for missing builds, import to
  SQLite database
- `fetch_all_builds.py`: Batch fetch builds with manifests, populate EKEY fields.
  Supports timeouts and failure logging

See `scripts/README.md` for usage details.

## Documentation

The `docs/` directory contains:

- `battlenet-install-process.md`: Forensic analysis of Battle.net's 7-phase
  installation sequence based on file timestamp analysis
- `full-install-poc-plan.md`: Installation POC status, findings, and WoW Classic
  Era statistics (encoding file sizes, manifest counts, priority distribution)
- `full-installation-execution-plan.md`: Execution plan for the full TACT/CASC
  installation pipeline from product discovery to local CASC storage

## WowWiki (MediaWiki)

A MediaWiki instance is available at `https://wowwiki.k8s.kogito.corp/` for
documenting technical aspects of Blizzard NGDP/TACT and World of Warcraft Classic.

The wiki can be accessed programmatically using the Playwright MCP or the
`playwright-cli` skill.

### Accounts

| Account | Username | Password | Purpose |
|---|---|---|---|
| Admin | `admin` | `Yna8JQnPNvLc` | MediaWiki configuration, skins, extensions only |
| Editor | `Danielsreichenbach` | `3wLLUMzResUWE8HWBDcZ` | Content editing (Daniel S. Reichenbach) |

Use the `Danielsreichenbach` account for all content editing. Use the `admin`
account only for MediaWiki system configuration (skins, extensions, namespaces,
permissions, etc.).

### Content Scope

- NGDP/TACT protocol documentation (CDN structure, manifest formats, resolution chain)
- CASC file format specifications (BLTE, encoding, root, archive indices)
- World of Warcraft Classic technical documentation
- Build version history and format changes across game versions

## Common Development Tasks

### Adding a New Format Parser

1. Create parser class inheriting from `FormatParser[T]` in `cascette_tools/formats/`
2. Define Pydantic model for the format structure
3. Implement `parse()` and `build()` methods
4. Add CLI command in `cascette_tools/commands/`
5. Register command group in `__main__.py`
6. Write tests with real-world samples

### Extending CLI Commands

1. Add new command function in appropriate module under `commands/`
2. Use Click decorators for arguments and options
3. Register in `__main__.py` via `cli.add_command()`
4. Use Rich console for formatted output
5. Access config and console via `ctx.obj["config"]` and `ctx.obj["console"]`

### Debugging Network Issues

- Check CDN availability: `uv run python -m cascette_tools cdn config <hash> --debug`
- View cache status: `ls -la ~/.local/share/cascette-tools/`
- Clear cache if corrupted: `rm -rf ~/.local/share/cascette-tools/cache/`

### Global CLI Options

All commands accept these top-level options:

- `--config, -c PATH`: Configuration file path
- `--verbose, -v`: Enable verbose output
- `--debug, -d`: Enable debug output
- `--output, -o [rich|json|plain]`: Output format (default: rich)
- `--version`: Show version information

## Working with the Rust Project

When testing features for the Rust project at `~/Repos/github.com/wowemulation-dev/cascette-rs`:

1. **Document Format Details**: Comment any undocumented format fields you discover
2. **Save Test Files**: Keep example files that show edge cases in `test_data/`
3. **Note Version Changes**: Record specific build numbers where formats changed
4. **Test Multiple Products**: Check wow, wow_classic, and wow_classic_era
