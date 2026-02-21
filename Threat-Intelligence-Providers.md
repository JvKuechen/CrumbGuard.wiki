# Threat Intelligence Providers

This page documents CrumbGuard's threat intelligence (TI) lookup system: the tiered provider architecture, per-provider details, the caching layer, API key configuration, and how the `--enable-ti` flag controls external network calls.

## Overview

CrumbGuard queries external threat intelligence providers to enrich signature findings with reputation data. The system is designed around three principles:

1. **Opt-in only** -- no external calls happen without the `--enable-ti` flag.
2. **Tiered fallback** -- providers are queried in tier order, cheapest and fastest first.
3. **Cache everything** -- results are stored in SQLite so repeated scans do not re-query providers.

The entry point is `scripts/lookup_hashes.py`, which extracts unique SHA256 hashes from signature collector output and passes them through the `HashLookup` orchestrator in `scripts/providers/lookup.py`.

```
collect_signatures.py --> lookup_hashes.py --enable-ti --> enriched JSON
                              |
                              v
                       HashLookup orchestrator
                         |  |  |  |
                         v  v  v  v
                       Tier 0  1  2  3
                       (local, CIRCL, keyed, VT)
                              |
                              v
                       SQLite cache (lookup_cache.db)
```

## The `--enable-ti` Flag

The `--enable-ti` flag is **required** to run `lookup_hashes.py`. Without it, the script prints an error and exits with code 1. This is a deliberate safety measure: CrumbGuard is designed to work fully offline, and external API calls should be a conscious choice.

```
python scripts/lookup_hashes.py --enable-ti --file findings/scan.json
```

Without `--enable-ti`, the script refuses to run:

```
Error: --enable-ti flag is required.

This script makes external network calls to threat
intelligence APIs. Use --enable-ti to opt in.
```

The rest of the pipeline (collection, classification, reporting) works without any external calls. Tier 0 (Authenticode signer verification) is always available as a local signal.

## Tiered Architecture

Providers are organized into tiers based on cost and availability. The `HashLookup` orchestrator queries them in tier order for every hash. All providers that are available (key present, if required) are queried -- not just the first one to return a result.

| Tier | Provider | Key Required | Query Type | Rate Limit Delay | Signal |
|------|----------|:------------:|------------|:----------------:|--------|
| 0 | Authenticode (local) | No | Local verification | None | Highest confidence for "known-good Microsoft" |
| 1 | CIRCL hashlookup | No | SHA256, SHA1, MD5 | 0.5s | NSRL reference set matching |
| 2 | MalwareBazaar | Yes (free) | SHA256, SHA1, MD5 | 0.5s | Malware family identification |
| 2 | ThreatFox | Yes (free) | SHA256, MD5 | 0.5s | IOC correlation and campaign context |
| 2 | AbuseIPDB | Yes (free) | IP address | 0.5s | IP reputation scoring |
| 3 | VirusTotal | Yes (free) | SHA256, SHA1, MD5 | 16.0s | Multi-engine scan verdicts |

**Rate limit delays** are per-provider, applied between sequential individual lookups. The delay is defined by the `rate_limit_sleep` attribute on each provider class. Most providers use the base class default of 0.5 seconds. VirusTotal overrides this to 16 seconds because its free tier allows only 4 requests per minute.

### Verdict Aggregation

When multiple providers return results for the same hash, the `HashLookup.summarize()` method combines them:

- **known_bad wins** -- if any provider says known_bad, the combined verdict is known_bad.
- **known_good next** -- if no provider says known_bad but one says known_good, the combined verdict is known_good.
- **unknown otherwise** -- if all providers return unknown (or error), the combined verdict is unknown.
- **Confidence** -- the maximum confidence score across all non-error provider results.
- **Error results are excluded** from verdict aggregation (they do not count as "unknown").

The combined result includes per-provider details so that downstream consumers can see exactly which providers contributed what.

## Provider Reference

### Tier 0: Authenticode (Local)

Tier 0 is not a network provider. It is the Authenticode signer information collected locally by `collect_signatures.py`. A valid Microsoft Authenticode signature is the highest-confidence signal that a binary is legitimate. This signal is always available without any network calls.

The signature collector extracts signer name, signer status (Valid, NotSigned, HashMismatch, etc.), and SHA256 hash for each binary. The classification engine uses this data in its signature cross-reference pass.

### Tier 1: CIRCL Hashlookup

**Provider class**: `CIRCLProvider` in `scripts/providers/circl.py`

| Property | Value |
|----------|-------|
| API endpoint | `https://hashlookup.circl.lu/lookup/<type>/<hash>` |
| Method | GET |
| Authentication | None (public API) |
| Supported types | SHA256, SHA1, MD5 |
| Timeout | 15 seconds |
| Rate limit delay | 0.5 seconds (base class default) |
| Bulk support | No (see note below) |

**What it checks**: CIRCL's hashlookup service includes the NSRL (National Software Reference Library) dataset, which catalogs known software. A hit in NSRL generally means the file is a known, legitimate binary.

**Known limitation**: The documented bulk lookup endpoint (`/bulk/`) has been returning HTTP 404 since approximately 2026-02. CrumbGuard uses sequential single-hash lookups as a workaround.

**Known limitation**: The NSRL snapshot (version 2023.09.2 as of this writing) does not contain recent Windows 11 build hashes. Authenticode signer verification (Tier 0) is a more reliable signal for current Windows binaries.

**Response parsing and verdict mapping**:

| Condition | Verdict | Confidence |
|-----------|---------|:----------:|
| `KnownMalicious` field is truthy | known_bad | 90 |
| `source` field contains "NSRL" | known_good | 80 |
| Present in DB but no strong signal | unknown | 30 |
| HTTP 404 (not in database) | unknown | 0 |

**Details extracted**: `file_name` (from the `FileName` field), `source` (the database source string), and `known_malicious` (if truthy).

### Tier 2: MalwareBazaar

**Provider class**: `MalwareBazaarProvider` in `scripts/providers/malwarebazaar.py`

| Property | Value |
|----------|-------|
| API endpoint | `https://mb-api.abuse.ch/api/v1/` |
| Method | POST (form-encoded) |
| Authentication | `Auth-Key` header |
| Supported types | SHA256, SHA1, MD5 |
| Timeout | 10 seconds |
| Rate limit delay | 0.5 seconds (base class default) |

**What it checks**: MalwareBazaar is a malware sample repository run by abuse.ch. If a hash matches, the file is a confirmed malware sample. This provides high-confidence malware family identification.

**API key**: Free. Register at https://bazaar.abuse.ch/api/ to get an Auth-Key. The key name in `config/api_keys.json` is `"malwarebazaar"`.

**Request format**: POST body is form-encoded: `query=get_info&hash=<sha256>`.

**Response parsing and verdict mapping**:

| Condition | Verdict | Confidence |
|-----------|---------|:----------:|
| `query_status` is "ok" with data | known_bad | 95 |
| `query_status` is "hash_not_found" | unknown | 0 |
| Other/unexpected status | unknown | 0 |

**Details extracted** (when found): `malware_family` (from the `signature` field), `file_type`, `first_seen`, and `tags` (list).

### Tier 2: ThreatFox

**Provider class**: `ThreatFoxProvider` in `scripts/providers/threatfox.py`

| Property | Value |
|----------|-------|
| API endpoint | `https://threatfox-api.abuse.ch/api/v1/` |
| Method | POST (JSON) |
| Authentication | `Auth-Key` header |
| Supported types | SHA256, MD5 |
| Timeout | 10 seconds |
| Rate limit delay | 0.5 seconds (base class default) |

**What it checks**: ThreatFox is an IOC (Indicator of Compromise) sharing platform run by abuse.ch. It correlates file hashes with known threat campaigns, malware families, and associated network indicators. A hit means the hash has been reported in the context of a real threat campaign.

**API key**: Free. Register at https://threatfox.abuse.ch/api/ to get an Auth-Key. The key name in `config/api_keys.json` is `"threatfox"`. Note: MalwareBazaar and ThreatFox are both abuse.ch services, but they use the same key format.

**Request format**: POST body is JSON: `{"query": "search_hash", "hash": "<sha256>"}`.

**Response parsing and verdict mapping**:

| Condition | Verdict | Confidence |
|-----------|---------|:----------:|
| `query_status` is "ok" with data | known_bad | 85 |
| `query_status` is "no_result" | unknown | 0 |
| Other/unexpected status | unknown | 0 |

**Details extracted** (when found): `malware_families` (set of unique malware names), `threat_types` (set of threat type labels), `ioc_count`, and `iocs` (first 10 IOC entries, each with `ioc`, `ioc_type`, and `confidence`).

### Tier 2: AbuseIPDB

**Provider class**: `AbuseIPDBProvider` in `scripts/providers/abuseipdb.py`

| Property | Value |
|----------|-------|
| API endpoint | `https://api.abuseipdb.com/api/v2/check` |
| Method | GET with query parameters |
| Authentication | `Key` header |
| Supported types | IP address only |
| Timeout | 10 seconds |
| Rate limit delay | 0.5 seconds (base class default) |
| Free tier limit | 1,000 checks per day |

**What it checks**: AbuseIPDB provides IP address reputation scores based on community abuse reports. This is used by the `IPLookup` orchestrator (separate from `HashLookup`) to check remote IP addresses found in network connections.

**API key**: Free. Register at https://www.abuseipdb.com/api to get an API key. The key name in `config/api_keys.json` is `"abuseipdb"`.

**Request format**: GET with query parameters: `ipAddress=<ip>&maxAgeInDays=90&verbose=`.

**Response parsing and verdict mapping**:

| Condition | Verdict | Confidence |
|-----------|---------|:----------:|
| `abuseConfidenceScore` >= 75 | known_bad | min(score, 95) |
| `abuseConfidenceScore` >= 25 | unknown | score |
| `abuseConfidenceScore` < 25 | known_good | max(100 - score, 60) |

**Details extracted**: `abuse_score`, `total_reports`, `country`, `isp`, `is_public`, and `usage_type`.

### Tier 3: VirusTotal

**Provider class**: `VirusTotalProvider` in `scripts/providers/virustotal.py`

| Property | Value |
|----------|-------|
| API endpoint | `https://www.virustotal.com/api/v3/files/<hash>` |
| Method | GET |
| Authentication | `x-apikey` header |
| Supported types | SHA256, SHA1, MD5 |
| Timeout | 15 seconds |
| Rate limit delay | **16.0 seconds** (free tier: 4 requests/minute) |

**What it checks**: VirusTotal aggregates results from 70+ antivirus engines. A file's detection ratio (e.g., 15/72) indicates how many engines flagged it. This is the most comprehensive but also the most rate-limited provider.

**API key**: Free. Register at https://www.virustotal.com/gui/join-us to get an API key. The key name in `config/api_keys.json` is `"virustotal"`.

**Why Tier 3**: The free tier limits lookups to 4 per minute. With a 16-second delay between requests, scanning 100 hashes takes approximately 27 minutes. VirusTotal is queried last, after all cheaper providers have been consulted. CrumbGuard does not filter which hashes go to VT -- all hashes are queried if the key is configured.

**Response parsing and verdict mapping**:

| Condition | Verdict | Confidence |
|-----------|---------|:----------:|
| `malicious` >= 5 | known_bad | min(95, 50 + malicious * 2) |
| `malicious` >= 1 (but < 5) | known_bad | 40 + malicious * 5 |
| `suspicious` >= 3 | unknown | 30 |
| All engines say harmless/undetected | known_good | min(85, 40 + harmless) |
| No analysis stats (total == 0) | unknown | 0 |
| HTTP 404 | unknown | 0 |
| HTTP 429 | error | 0 (rate limit exceeded) |

**Details extracted**: `detection_ratio` (string like "5/72"), `malicious`, `suspicious`, `undetected`, `harmless`, `file_names` (first 5), and `threat_label` (from VirusTotal's popular threat classification).

**Note**: VirusTotal responses can be very large. The raw API response is intentionally omitted from cached results to save space.

## The LookupResult Class

All providers return `LookupResult` objects (defined in `scripts/providers/base.py`). These are **plain objects with attributes** -- not dicts. Access fields via attribute syntax, not subscript notation.

```python
result = provider.lookup(sha256_hash, "sha256")

# Correct -- attribute access:
result.verdict       # "known_good", "known_bad", "unknown", or "error"
result.confidence    # int, 0-100
result.details       # dict with provider-specific context
result.provider      # str, e.g. "circl"
result.query         # str, the hash that was queried
result.query_type    # str, e.g. "sha256"
result.found         # bool, whether the provider had a record
result.error         # str or None, error message if verdict is "error"
result.raw_response  # dict or None, full API response (when available)

# Wrong -- dict subscript (will raise TypeError):
result["verdict"]    # TypeError: 'LookupResult' object is not subscriptable
```

`LookupResult.to_dict()` serializes the result for JSON output and caching. The serialized form omits `raw_response` and only includes `error` if it is non-None.

## The ProviderBase Class

All providers inherit from `ProviderBase` (in `scripts/providers/base.py`), which defines:

| Class Attribute | Type | Description |
|-----------------|------|-------------|
| `name` | str | Provider identifier (e.g., "circl", "malwarebazaar") |
| `tier` | int | Tier number (1, 2, or 3) |
| `requires_key` | bool | Whether an API key is needed |
| `supports_bulk` | bool | Whether the provider has a bulk API |
| `supported_types` | tuple | Query types this provider handles (e.g., ("sha256", "md5")) |
| `rate_limit_sleep` | float | Seconds to sleep between sequential lookups (default: 0.5) |

| Instance Attribute | Type | Description |
|--------------------|------|-------------|
| `api_key` | str or None | The API key (passed at init) |
| `timeout` | int | HTTP request timeout in seconds |

Key methods:

- `is_available()` -- returns `True` if the provider can be used (key present if required).
- `lookup(query, query_type)` -- abstract method; each provider implements this.
- `lookup_bulk(queries, query_type)` -- default implementation iterates `lookup()`. Subclasses with bulk APIs can override.
- `_make_result(...)` -- helper that creates a `LookupResult` with the provider's name pre-filled.
- `_make_error(query, query_type, error_msg)` -- helper for error results (verdict="error", confidence=0).

## SQLite Cache

All provider results are cached in SQLite at `findings/cache/lookup_cache.db`. The cache is managed by the `LookupCache` class in `scripts/providers/cache.py`.

### Schema

```sql
CREATE TABLE lookup_cache (
    query       TEXT NOT NULL,     -- hash or IP (stored uppercase)
    query_type  TEXT NOT NULL,     -- "sha256", "md5", "ip", etc.
    provider    TEXT NOT NULL,     -- "circl", "malwarebazaar", etc.
    found       INTEGER NOT NULL,  -- 0 or 1
    verdict     TEXT NOT NULL,     -- "known_good", "known_bad", "unknown"
    confidence  INTEGER NOT NULL,  -- 0-100
    details     TEXT NOT NULL,     -- JSON string of provider-specific context
    error       TEXT,              -- error message or NULL
    cached_at   TEXT NOT NULL,     -- ISO 8601 UTC timestamp
    PRIMARY KEY (query, query_type, provider)
);
```

The primary key is `(query, query_type, provider)`, meaning each hash/IP can have one cached result per provider. An index on `(provider, cached_at)` supports provider-specific purge operations.

### TTL and Persistence

Cache entries persist indefinitely by default. Hash reputation is considered stable -- a file hash that is known_good today will still be known_good tomorrow. This means that after the first scan, subsequent scans for the same binaries hit only the local cache with no network calls.

Two purge methods are available:

- `purge_provider(provider_name)` -- deletes all entries for a specific provider.
- `purge_older_than(days)` -- deletes entries older than N days.

### Bulk Operations

The cache provides `get_bulk()` and `put_bulk()` methods for efficient batch reads and writes. `get_bulk()` chunks queries into groups of 500 to stay within SQLite's variable limit. This is important for large scans with hundreds of unique hashes.

The `HashLookup` orchestrator uses bulk operations: before querying any provider, it calls `get_bulk()` to check which hashes already have cached results for that provider. Only uncached hashes are sent to the provider. After receiving results, `put_bulk()` stores them all at once.

Error results (verdict="error") are intentionally **not** cached. This ensures that transient failures (timeouts, rate limits) are retried on the next run rather than permanently stored.

### Cache Statistics

`LookupCache.stats()` returns a summary:

```python
{
    "total": 342,
    "by_provider": {
        "circl": {"known_good": 280, "unknown": 50},
        "malwarebazaar": {"unknown": 330},
        "virustotal": {"known_good": 200, "known_bad": 2, "unknown": 130}
    }
}
```

### WAL Mode

The cache uses SQLite's WAL (Write-Ahead Logging) journal mode (`PRAGMA journal_mode=WAL`). This allows concurrent reads and writes without locking, which matters when multiple processes might access the cache.

## API Key Configuration

API keys are managed by `scripts/providers/config.py`.

### File Location

Keys are stored in `config/api_keys.json` (gitignored). A template with placeholder values is committed at `config/api_keys.example.json`:

```json
{
  "malwarebazaar": "YOUR_ABUSECH_AUTH_KEY",
  "threatfox": "YOUR_ABUSECH_AUTH_KEY",
  "abuseipdb": "YOUR_ABUSEIPDB_KEY",
  "alienvault_otx": "YOUR_OTX_API_KEY",
  "nvd": "YOUR_NVD_API_KEY",
  "virustotal": "YOUR_VIRUSTOTAL_API_KEY"
}
```

### Setup

```
copy config\api_keys.example.json config\api_keys.json
```

Then edit `config/api_keys.json` and replace the placeholder values with your actual keys.

### Placeholder Filtering

`config.load_api_keys()` automatically filters out placeholder values. A key is excluded if:

- It is an empty string.
- It is not a string type.
- It starts with `"YOUR_"`.

This means it is safe to leave placeholder values in the config file for providers you have not registered for. They will be silently ignored, and those providers will be skipped.

### Graceful Degradation

If `config/api_keys.json` does not exist, `load_api_keys()` returns an empty dict. The `HashLookup` orchestrator will still initialize with whatever providers are available (CIRCL requires no key and is always available). Providers whose keys are missing or filtered out are simply excluded from the provider list.

## The HashLookup Orchestrator

`HashLookup` in `scripts/providers/lookup.py` ties everything together. Its `lookup_hashes(hashes)` method:

1. Normalizes all hashes to uppercase.
2. For each provider (in tier order):
   a. Calls `cache.get_bulk()` to find already-cached results.
   b. Identifies which hashes still need lookup.
   c. Queries the provider for uncached hashes (with `rate_limit_sleep` delays between sequential calls).
   d. Caches non-error results via `cache.put_bulk()`.
   e. Appends all results (cached and fresh) to the per-hash result list.
3. Returns a dict mapping each hash to its list of provider results.

The `summarize()` method then combines the per-hash result lists into a single verdict per hash.

## The IPLookup Orchestrator

`IPLookup` in `scripts/providers/lookup.py` is a simpler orchestrator for IP address reputation. Currently, AbuseIPDB is the only IP-capable provider. It follows the same pattern: check cache, query if uncached, cache non-error results.

## Adding a New Provider

To add a new threat intelligence provider:

1. Create `scripts/providers/<name>.py` with a class that inherits from `ProviderBase`.
2. Set the class attributes: `name`, `tier`, `requires_key`, `supports_bulk`, `supported_types`, and `rate_limit_sleep` (if different from the 0.5s default).
3. Implement the `lookup(query, query_type)` method. Return `LookupResult` objects via `self._make_result()` or `self._make_error()`.
4. Add the provider's key name to `config/api_keys.example.json`.
5. Register the provider in the appropriate orchestrator (`HashLookup._init_providers()` for hash-based, `IPLookup._init_providers()` for IP-based) in `scripts/providers/lookup.py`.

All providers use only the Python standard library (`urllib.request`, `json`). No third-party HTTP libraries are used.
