# File Analysis (Deep Scan)

CrumbGuard's file analysis pipeline inspects actual binary files on disk using five local analyzers. This goes deeper than the signature collector's `Get-AuthenticodeSignature` check: it verifies catalog signatures, parses PE structure for anomalies, runs YARA pattern matching, detects behavioral capabilities, and scans against ClamAV malware signatures.

The pipeline is orchestrated by `scripts/analyze_files.py`, which reads signature findings (file paths + SHA256 hashes), runs every available analyzer in cost order, caches results, and outputs enriched findings with a combined verdict.

---

## Table of Contents

- [Overview](#overview)
- [Analyzer Chain](#analyzer-chain)
  - [1. SignTool (Authenticode Catalog Verification)](#1-signtool-authenticode-catalog-verification)
  - [2. PE Heuristics (Structure Analysis)](#2-pe-heuristics-structure-analysis)
  - [3. YARA-X (Rule-Based Pattern Matching)](#3-yara-x-rule-based-pattern-matching)
  - [4. capa (Capability Detection)](#4-capa-capability-detection)
  - [5. ClamAV (Signature-Based AV Scanning)](#5-clamav-signature-based-av-scanning)
- [Authenticode Collector Signal](#authenticode-collector-signal)
- [Result Aggregation](#result-aggregation)
- [Setup](#setup)
- [Caching](#caching)
- [The --out Flag](#the---out-flag)

---

## Overview

The file analysis pipeline sits between collection and classification in the main audit flow:

```
collect_all.py  -->  analyze_files.py  -->  classify_scan.py
                         |
                         +-- SignTool         (30s timeout, catalog sigs)
                         +-- PE Heuristics    (30s timeout, structure flags)
                         +-- YARA-X           (30s timeout, pattern matching)
                         +-- capa             (120s timeout, capability ID)
                         +-- ClamAV           (60s timeout, malware sigs)
```

Key design points:

- **Cost-ordered execution.** Analyzers run cheapest-first. SignTool and PE heuristics are fast; capa is expensive (10-60 seconds per file) and runs last.
- **Graceful degradation.** Each analyzer checks `is_available()` at startup. Missing tools are skipped with a stderr message. The pipeline works with any subset of analyzers, down to zero (in which case it passes data through unchanged).
- **Local only.** All five analyzers are Tier 0 -- they run locally and never make network calls.
- **Cached results.** Every analyzer result is stored in the shared SQLite cache. Re-running the pipeline against the same files skips already-analyzed binaries.

### Usage

```bash
# Analyze files from a scan, save enriched output for classification
python scripts/analyze_files.py --file findings/scan.json --out findings/analyzed.json

# Pipe from stdin
python scripts/analyze_files.py < findings/scan.json

# Full pipeline
python scripts/collect_all.py --quiet
python scripts/analyze_files.py --file findings/scan_*.json --out findings/analyzed.json
python scripts/classify_scan.py --file findings/analyzed.json
```

---

## Analyzer Chain

All five analyzers inherit from `AnalyzerBase` (`scripts/providers/analyzer_base.py`), which provides:

- `analyze(file_path, sha256)` -- abstract method, returns a `LookupResult`
- `is_available()` -- checks if the analyzer's tool dependency exists
- `_make_result()` / `_make_error()` -- helpers that create `LookupResult` objects with `query_type="file_analysis"` and the analyzer's name as `provider`

Every analyzer result follows the `LookupResult` schema:

```json
{
  "provider": "<analyzer_name>",
  "query": "<sha256>",
  "query_type": "file_analysis",
  "found": true,
  "verdict": "known_good | known_bad | unknown | error",
  "confidence": 0-100,
  "details": { ... }
}
```

### 1. SignTool (Authenticode Catalog Verification)

**Source:** `scripts/providers/signtool_analyzer.py`

**What it does:** Verifies Authenticode signatures using `signtool.exe` from the Windows SDK. Unlike `Get-AuthenticodeSignature` (used by the signature collector), SignTool checks both embedded AND catalog signatures. Many legitimate Windows binaries (especially in System32) are signed via catalog files rather than embedded signatures. Without SignTool, these appear "unsigned" and generate false positives.

**Availability check:** Searches for `signtool.exe` under `Program Files (x86)\Windows Kits\10\bin\<version>\x64\`. Tries the latest SDK version directory first.

**Timeout:** 30 seconds.

**Command:** `signtool.exe verify /pa /v <file_path>` -- `/pa` uses the default authentication policy, `/v` enables verbose output with signer details.

**Verdict mapping:**

| signtool result | Verdict | Confidence | Rationale |
|-----------------|---------|------------|-----------|
| Valid (exit 0), Microsoft signer | `known_good` | 95 | Strong positive signal |
| Valid (exit 0), third-party signer | `known_good` | 85 | Valid but lower confidence without vendor matching |
| Hash mismatch | `known_bad` | 95 | File content does not match the signed hash -- tampering indicator |
| Unsigned (no signature found) | `unknown` | 0 | Absence of signature is neutral, not malicious |
| Invalid (cert chain, revocation, etc.) | `unknown` | 30 | Not necessarily malicious -- could be expired cert, missing intermediate CA, CRL unavailable |

**Key detail:** The `invalid` case maps to `unknown`, NOT `known_bad`. Certificate chain issues, revocation check failures, and catalog mismatches are common for legitimate software. Only an explicit hash mismatch (file content was modified after signing) maps to `known_bad`.

**Output details include:** `signer` (extracted from "Issued to:" or CN= in verbose output), `catalog_signed` (boolean), `verification_status` (valid/unsigned/invalid/hash_mismatch), and `error_hint` for invalid results.

---

### 2. PE Heuristics (Structure Analysis)

**Source:** `scripts/providers/pe_heuristics_analyzer.py`

**What it does:** Parses PE (Portable Executable) headers using Python's `struct` module (no external dependencies) and evaluates sections, security features, and metadata against rules defined in `rules/pe_heuristics.json`. This analyzer produces FLAGS, not verdicts -- all results have `verdict="unknown"`. The flags (high entropy, RWX sections, missing ASLR, packer signatures) are informational signals for human review that do not override positive signals from signature verification.

**Availability check:** Always available. Uses only Python stdlib (`struct`, `ctypes`, `math`).

**Timeout:** 30 seconds.

**Verdict:** Always `unknown`. Confidence is derived from a points-based suspicion score:

| Score Range | Confidence | Meaning |
|-------------|------------|---------|
| >= 60 | 60 | High suspicion -- multiple anomalies |
| >= 30 | 40 | Medium suspicion |
| >= 10 | 20 | Low suspicion |
| < 10 | 0 | No anomalies detected |

**Checks performed (with scoring from `rules/pe_heuristics.json`):**

| Check | Points | Description |
|-------|--------|-------------|
| Very high entropy section (>= 7.8) | 35 | Section likely packed or encrypted. Shannon entropy measured on up to 1MB of section data. Minimum section size of 4096 bytes to avoid flagging tiny padding. |
| High entropy section (>= 7.2) | 20 | Section possibly packed. |
| Suspicious section name | 30 | Matches known packer/protector names: UPX0/1/2, .packed, .encrypt, .vmp0/1, .vmprotect, .themida, .enigma, .aspack, .adata, .nsp0/1, .petite. Case-insensitive substring match. |
| RWX section | 25 | Section with Read+Write+Execute permissions. Indicates self-modifying code or runtime unpacking. Can be legitimate in .NET/JIT binaries. |
| Missing ASLR | 15 | `IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE` not set. Expected on all modern binaries. |
| Missing DEP/NX | 15 | `IMAGE_DLLCHARACTERISTICS_NX_COMPAT` not set. Expected on all modern binaries. |
| Missing CFG (System32 only) | 5 | Control Flow Guard not set, but only flagged for binaries in System32 (Microsoft binaries should have this). |
| Missing version info (System32 only) | 10 | No `FileVersionInfo` resource. Third-party binaries commonly lack this, but System32 binaries should have it. |

**Additional output:** Section table with name, raw size, entropy, and permission bits (R/W/X). PE bitness (PE32 vs PE32+). Security feature summary (ASLR, DEP, CFG). File version info (company, product, description) extracted via the Windows `version.dll` API through ctypes.

---

### 3. YARA-X (Rule-Based Pattern Matching)

**Source:** `scripts/providers/yara_analyzer.py`

**What it does:** Scans files against YARA rules using `yr.exe` (the YARA-X CLI from VirusTotal). Parses JSON output to extract rule matches with their metadata (severity, category, description). Like PE heuristics, YARA produces FLAGS for review -- it never emits `known_good` or `known_bad`.

**Availability check:** Looks for `yr.exe` in the `tools/` directory AND at least one rules directory under `rules/yara/`. Both must be present. Rules directories are loaded in order: `rules/yara/custom/` first, then any subdirectories under `rules/yara/external/`.

**Timeout:** 30 seconds.

**Command:** `yr.exe scan --output-format json --print-meta <rules_dirs...> <file_path>`

**Verdict:** Always `unknown`. Confidence is based on the highest-severity match:

| Highest Match Severity | Confidence |
|------------------------|------------|
| `high` | 70 |
| `medium` | 40 |
| `low` | 10 |
| No matches | 0 |

**Output details include:** `matches` (array of match objects with rule name, severity, category, description), `match_count`, and `max_severity`. Each match entry reflects the rule's metadata fields as authored in the `.yar` file.

**Rule organization:** Custom rules go in `rules/yara/custom/`. External rule sets (e.g., downloaded community rules) go in subdirectories under `rules/yara/external/`. Custom rules are always scanned first.

---

### 4. capa (Capability Detection)

**Source:** `scripts/providers/capa_analyzer.py`

**What it does:** Runs Mandiant's FLARE capa tool against PE binaries to identify capabilities using MITRE ATT&CK and Malware Behavior Catalog (MBC) mappings. capa performs deep binary analysis to determine what a file CAN do (process injection, credential access, network communication, evasion, etc.) regardless of whether it actually does those things at runtime.

This is the most expensive analyzer: 10-60 seconds per file. It runs last in the chain.

**Availability check:** Looks for `capa.exe` in the `tools/` directory.

**Timeout:** 120 seconds. Uses `subprocess.Popen` with explicit `proc.kill()` on timeout (instead of `subprocess.run`) to avoid hangs when stdout buffers fill up.

**Command:** `capa.exe -j --os windows <file_path>` -- `-j` for JSON output.

**Verdict:** Always `unknown`. Capabilities inform, they do not convict. Confidence is based on risk assessment of detected capabilities:

| Risk Level | Confidence | Trigger |
|------------|------------|---------|
| High | 60 | 2+ high-risk ATT&CK tactics or MBC objectives |
| Medium | 30 | 1 high-risk or 2+ medium-risk indicators |
| Low | 10 | Non-benign capabilities detected, but no high/medium risk |
| None | 0 | Only benign capabilities or no capabilities at all |

**High-risk ATT&CK tactics:** Defense Evasion, Credential Access, Lateral Movement, Exfiltration, Impact.

**Medium-risk ATT&CK tactics:** Persistence, Privilege Escalation, Command and Control, Collection.

**High-risk MBC objectives:** Anti-Behavioral Analysis, Anti-Static Analysis, Defense Evasion, Cryptography.

**Benign capability namespaces (filtered from risk assessment):** host-interaction/cli, host-interaction/file-system/*, host-interaction/gui, host-interaction/log, host-interaction/mutex, host-interaction/process/create, host-interaction/registry, linking/runtime-linking, load-code/pe, executable/resource. These are standard operations that nearly all software performs.

**Output details include:** `total_capabilities`, `capabilities` (array with name and namespace), `attack_techniques` (array with ATT&CK ID, tactic, technique, subtechnique), `mbc_behaviors` (array with MBC ID, objective, behavior, method), `risk_level`, `high_risk_indicators` count, `medium_risk_indicators` count.

**Note:** Windows Defender may flag `capa.exe` itself as a false positive. See the [capa GitHub issue](https://github.com/mandiant/capa/issues/2025) for details. If this happens, add an exclusion for the `tools/` directory.

---

### 5. ClamAV (Signature-Based AV Scanning)

**Source:** `scripts/providers/clamav_analyzer.py`

**What it does:** Scans files using `clamscan.exe` (the ClamAV command-line scanner) against ClamAV's virus signature database. This is a traditional signature-based scanner. A positive (infected) result is a strong `known_bad` signal. A clean result is neutral -- absence of a signature match does NOT mean the file is safe, only that it is not in ClamAV's database.

**Availability check:** Searches for `clamscan.exe` in PATH first, then in common install locations: `Program Files\ClamAV\`, `Program Files (x86)\ClamAV\`, `ProgramData\ClamAV\`.

**Timeout:** 60 seconds.

**Command:** `clamscan.exe --no-summary --stdout <file_path>`

**Verdict mapping:**

| clamscan exit code | Verdict | Confidence | Rationale |
|--------------------|---------|------------|-----------|
| 0 (no virus) | `unknown` | 0 | Clean scan is neutral. Absence of signature match provides no positive or negative signal. |
| 1 (virus found) | `known_bad` | 85 | Strong negative signal. ClamAV signature matched. |
| 2 (error) | `error` | -- | Scan failed (e.g., file access issue, corrupt database). |

**Output details include:** `scan_result` ("clean" or "infected"), `signature` (malware family/name extracted from "FOUND" line, e.g., "Win.Trojan.Agent-12345").

---

## Authenticode Collector Signal

Before any analyzer runs, `analyze_files.py` injects a baseline signal from the signature collector's `Get-AuthenticodeSignature` data. This is important because:

1. `Get-AuthenticodeSignature` checks both embedded and catalog signatures at the PowerShell level.
2. It provides a baseline signal even when SignTool is not installed (no Windows SDK) or when SignTool's SDK version does not match the system's catalog version.
3. It ensures that every file has at least one data point before analyzer-specific results are added.

The baseline signal is created by `_collector_signal()` from the `signer_status` and `signer_name` fields captured during signature collection:

| Collector signer_status | Injected verdict | Confidence |
|-------------------------|------------------|------------|
| `Valid`, Microsoft signer | `known_good` | 90 |
| `Valid`, other signer | `known_good` | 80 |
| `NotSigned` | `unknown` | 0 |
| Other (HashMismatch, etc.) | Not injected | -- |

The injected result uses `provider: "authenticode_collector"` so it is distinguishable from analyzer results in the summary. Other statuses (HashMismatch, Unknown) are not injected as baseline signals -- they are left for SignTool to handle with its more detailed verification.

---

## Result Aggregation

After all analyzers complete, `_summarize_analysis()` combines results for each file into a single summary. The aggregation logic:

1. **Collect all non-error verdicts** from every analyzer result (including the authenticode_collector baseline signal).

2. **Apply precedence rules:**

   | Condition | Combined Verdict | Rationale |
   |-----------|-----------------|-----------|
   | Any `known_bad` AND any `known_good` | `unknown` | **Conflicting signals.** Escalated to human review. Example: SignTool says valid signature, but ClamAV matches a malware signature. This can happen with signed malware or false positives and requires a human to adjudicate. |
   | Any `known_bad`, no `known_good` | `known_bad` | Bad signal wins. |
   | Any `known_good`, no `known_bad` | `known_good` | Good signal wins. |
   | No `known_bad` and no `known_good` | `unknown` | No conclusive signal from any analyzer. |

3. **Set confidence** to the maximum confidence value from results whose verdict matches the combined verdict (or from all non-error results if the combined verdict is `unknown` due to conflict).

4. **Attach per-analyzer details** keyed by provider name (e.g., `"signtool"`, `"pe_heuristics"`, `"yara"`, `"capa"`, `"clamav"`, `"authenticode_collector"`).

5. **Flag conflicts** with `"conflicting_signals": true` in the summary when both `known_good` and `known_bad` are present.

The summary is attached to each signature finding as `finding.data.file_analysis`:

```json
{
  "data": {
    "path": "C:\\Windows\\System32\\example.exe",
    "sha256": "ABCD...",
    "signer_status": "Valid",
    "signer_name": "Microsoft Windows",
    "file_analysis": {
      "verdict": "known_good",
      "confidence": 95,
      "analyzers_run": 4,
      "details": {
        "authenticode_collector": { ... },
        "signtool": { ... },
        "pe_heuristics": { ... },
        "yara": { ... }
      }
    }
  }
}
```

The downstream `classify_scan.py` script reads this `file_analysis` field during its signature cross-reference pass (Pass 3) to make informed decisions about binary integrity.

---

## Setup

### setup_tools.py

The `scripts/setup_tools.py` script downloads YARA-X and capa from official GitHub releases, verifies SHA256 checksums against pinned hashes in `tools/manifest.json`, and extracts the executables to the `tools/` directory.

```bash
# Download all available tools
python scripts/setup_tools.py

# List tools and their install status
python scripts/setup_tools.py --list

# Install a specific tool
python scripts/setup_tools.py --tool yara_x
python scripts/setup_tools.py --tool capa
```

The download process for each tool:
1. Check if the tool is already installed (executable exists in `tools/`).
2. Download the release archive from the pinned URL.
3. Verify the SHA256 checksum against the pinned hash. **If the hash does not match, the download is rejected** -- this protects against corrupted or tampered downloads. The error message includes both expected and actual hashes so you can verify the hash at the release page and update `tools/manifest.json` if a new release has been published.
4. Extract the target executable from the zip archive.

### manifest.json

The `tools/manifest.json` file pins exact versions and checksums for each downloadable tool:

```json
{
  "yara_x": {
    "version": "1.9.0",
    "url": "https://github.com/VirusTotal/yara-x/releases/download/v1.9.0/yara-x-v1.9.0-x86_64-pc-windows-msvc.zip",
    "sha256": "a75b20f3d451c83e1a56d47c78afcbd7f12e4d807b4d206894045f02e484fb20",
    "extract": "yr.exe",
    "license": "BSD-3-Clause"
  },
  "capa": {
    "version": "9.3.1",
    "url": "https://github.com/mandiant/capa/releases/download/v9.3.1/capa-v9.3.1-windows.zip",
    "sha256": "d6e05a7c0c2171c4e476032d205267c03787db2ecedb7717e45a64b9f5895023",
    "extract": "capa.exe",
    "license": "Apache-2.0"
  },
  "clamav": {
    "version": "1.5.1",
    "note": "Install ClamAV separately via MSI from https://www.clamav.net/downloads -- GPLv2 licensed, not auto-downloaded",
    "license": "GPLv2"
  }
}
```

To update a tool version: change the `version`, `url`, and `sha256` fields. The `sha256` field must match the downloaded archive (not the extracted executable).

### SignTool

SignTool (`signtool.exe`) comes with the Windows SDK. No separate download is needed. If you have Visual Studio or the Windows SDK installed, SignTool is already present. The analyzer auto-discovers it under `Program Files (x86)\Windows Kits\10\bin\<version>\x64\`.

If SignTool is not found, the analyzer is skipped. The authenticode_collector baseline signal still provides signature data from `Get-AuthenticodeSignature`.

### ClamAV (Manual Install)

ClamAV is GPLv2-licensed and distributed as an MSI installer, so `setup_tools.py` does not auto-download it. To install:

1. Download the ClamAV MSI from [https://www.clamav.net/downloads](https://www.clamav.net/downloads).
2. Run the installer. The default install location is `C:\Program Files\ClamAV\`.
3. Run `freshclam.exe` to download the latest virus signature database.
4. Verify: `clamscan.exe --version` should print the ClamAV version and database info.

The ClamAV analyzer searches for `clamscan.exe` in PATH and common install locations automatically.

### PE Heuristics

No setup required. The PE heuristics analyzer uses only Python stdlib (`struct`, `ctypes`, `math`) and is always available. Its rules are loaded from `rules/pe_heuristics.json`.

---

## Caching

All analyzer results are cached in the shared SQLite database at `findings/cache/lookup_cache.db` (the same database used by threat intelligence provider lookups).

### Cache Key

Each cached entry is uniquely identified by three fields:

| Field | Value |
|-------|-------|
| `query` | SHA256 hash (uppercased) |
| `query_type` | `"file_analysis"` |
| `provider` | Analyzer name (`"signtool"`, `"pe_heuristics"`, `"yara"`, `"capa"`, `"clamav"`) |

### Cache Behavior

- **Before analyzing:** For each analyzer, `_run_analyzers()` calls `cache.get_bulk()` to retrieve all cached results for the current file set. Files with cached results are skipped.
- **After analyzing:** Non-error results are cached via `cache.put_bulk()`. Error results are generally NOT cached, so the analyzer will retry on the next run. The one exception is **timeout errors for expensive analyzers** (like capa) -- these ARE cached to avoid re-running a 120-second analysis that will time out again.
- **Cache lifetime:** Entries persist indefinitely. File analysis results are stable -- a binary's PE structure, signature, and YARA matches do not change unless the file itself changes (which would change the SHA256 hash and create a new cache key).

### Progress Reporting

During execution, the pipeline reports per-analyzer progress to stderr:

```
Analyzing 87 unique files...
Active analyzers: signtool, pe_heuristics, yara, capa, clamav
  authenticode_collector: 85 baseline signals
  signtool: analyzing 12 files (75 cached)...
    [1/12] signtool: example.exe
    [2/12] signtool: another.dll
  pe_heuristics: all 87 cached
  yara: analyzing 87 files (0 cached)...
  ...
```

### Final Summary

After all analyzers complete, a summary is printed to stderr:

```
File analysis complete:
  72 known_good (valid signature)
  0 known_bad (tampered/malicious)
  15 unknown (unsigned/unverified)
  0 conflicting signals (needs human review)
  Cache: 435 total entries
```

---

## The --out Flag

```bash
python scripts/analyze_files.py --file findings/scan.json --out findings/analyzed.json
```

The `--out` flag writes the enriched JSON to a file in addition to stdout. This exists because the enriched data (with `file_analysis` fields attached to signature findings) needs to be passed to `classify_scan.py` for the signature cross-reference pass (Pass 3).

Without `--out`, the enriched JSON goes only to stdout. This works for piping (`analyze_files.py | classify_scan.py`) but loses the intermediate state. With `--out`, the enriched data is saved to disk so it can be:

1. Inspected manually to review per-analyzer results before classification.
2. Re-fed to `classify_scan.py` without re-running analysis (the file analysis data is already attached).
3. Used as input for debugging when a classification result seems wrong -- you can check what each analyzer reported for a specific file.

The output directory is created automatically if it does not exist. The file is written with `newline="\n"` (LF line endings) and UTF-8 encoding.
