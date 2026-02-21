# Architecture

This page describes CrumbGuard's architecture: how the pipeline works, what principles guide the design, how data flows through the system, and where to extend it.

## System Overview

CrumbGuard is a three-stage pipeline: **collect**, **classify**, **report**. Each stage is a standalone Python script that reads JSON input and writes JSON output. The stages compose via files in `findings/` or via stdout piping.

```
                              rules/*.json
                                  |
                                  v
+-----------------+    +-------------------+    +-------------------+
|  collect_all.py |    |  classify_scan.py |    | generate_report.py|
|                 |    |                   |    |                   |
| 10 collectors   |--->| 1. Per-finding    |--->| Markdown report   |
| (PowerShell     |    |    classification |    | with executive    |
|  via runner.py) |    | 2. Instance count |    | summary, severity |
|                 |    |    validation     |    | breakdown, and    |
| Output:         |    | 3. Signature      |    | recommendations   |
| scan_*.json     |    |    cross-ref      |    |                   |
|                 |    | Output:           |    | Output:           |
|                 |    | classified_*.json |    | report_*.md       |
+-----------------+    +-------------------+    +-------------------+
       |                        |
       v                        v
  findings/                findings/               reports/
  scan_<ts>.json           classified_<ts>.json     report_<ts>.md


Optional side-pipelines:

  analyze_files.py          Enriches scan data with PE heuristics,
                            YARA, capa, ClamAV, SignTool results

  lookup_hashes.py          Queries threat intel providers (CIRCL,
  --enable-ti               MalwareBazaar, ThreatFox, AbuseIPDB)

  cve/cpe_mapper.py    -->  cve/nvd_sync.py  -->  cve/cve_scan.py
  (software -> CPE)         (NVD API fetch)       (CPE -> CVE match)
```

### The Three Buckets

Every finding ends in one of three buckets:

| Bucket | Meaning | Action |
|--------|---------|--------|
| **KNOWN_GOOD** | Matches a rule for expected system behavior (e.g., svchost.exe signed by Microsoft, running from System32, with services.exe as parent). | Auto-skipped in reports. |
| **KNOWN_BAD** | Matches a rule for known-suspicious behavior (e.g., unsigned binary in a system path, disabled firewall, WMI persistence with encoded commands). | Auto-flagged with a severity level. |
| **UNKNOWN** | No rule matches in either direction. | Requires manual review or agent-assisted triage. |

### Severity Levels

- **CRITICAL** -- Active threats, disabled Defender, privileged unknown processes, IFEO hijacks, WMI persistence, AppInit_DLLs non-empty, Authenticode hash mismatch.
- **HIGH** -- Unsigned binaries in system paths, suspicious persistence in Run keys/tasks, firewall disabled, LOLBin execution from services, unexpected signer on a system process.
- **MEDIUM** -- Unusual network connections, non-standard listeners, stale patches, config drift, system process connecting to high ports.
- **LOW** -- Missing optional hardening (PowerShell logging, Credential Guard), dormant user accounts, informational findings.
- **INFO** -- Expected items noted for completeness, third-party signed binaries awaiting triage.

## Design Principles

### Read-Only

Every script is a read-only collector. Nothing kills processes, stops services, deletes files, modifies the registry, or changes firewall rules. If remediation is needed, the report presents it as a recommendation. The human decides.

### Data-Driven Rules

Detection logic lives in JSON files under `rules/`, not in Python code. To add a detection rule, edit the appropriate JSON file. The rules engine (`scripts/lib/engine.py`) contains structural classification logic (severity routing, multi-signal evaluation, type dispatch), but the detection criteria themselves are data:

| Rule File | Purpose |
|-----------|---------|
| `rules/process_expectations.json` | ~30 core Windows processes with expected signers, parents, paths, instance counts |
| `rules/persistence_expectations.json` | Known-good persistence items (Defender, updaters, drivers, Winlogon, BootExecute) |
| `rules/persistence_surfaces.json` | Autoruns-aligned persistence locations and what makes them suspicious |
| `rules/network_indicators.json` | Suspicious ports, C2 patterns, DNS red flags, firewall expectations, ephemeral port context |
| `rules/security_config.json` | Hardening checks (UAC, firewall, SMBv1, RDP, Secure Boot, etc.) |
| `rules/service_expectations.json` | Known-good system binary patterns, vendor services, trusted service accounts |
| `rules/task_heuristics.json` | Scheduled task red flags (encoded PowerShell, LOLBins, high-entropy names) |
| `rules/pe_heuristics.json` | PE structure anomaly rules for file analysis |
| `rules/cpe_mappings.json` | Software-to-CPE mappings for CVE scanning |
| `rules/allowlist.json` | User-approved items (grows over time via triage workflow) |

### Multi-Signal Classification

A single field is never sufficient for classification. The engine evaluates findings using multiple signals together:

- **Process**: name + executable path + parent process + signer + user/SID + command line
- **Network**: listener/connection + owning process + port + remote address + bind address
- **Persistence**: entry type + location + command line + signer + task properties (RunAs, entropy, path)
- **Service**: name + binary path + service account + collector flags (unquoted path, etc.)
- **Signature**: signer name + signer status + file path + hash

This reduces false positives from name-only matching and catches masquerading where a binary uses a legitimate name but has the wrong signer, path, or parent.

### LLMs Are Mortar, Scripts Are Bricks

Python scripts in `scripts/` collect data deterministically. They produce the same output given the same system state, every time. LLM agents handle the soft parts: triaging UNKNOWN findings by gathering evidence, citing sources, and proposing allowlist entries. The human approves or rejects every proposal.

Scripts are bricks -- solid, predictable, testable. LLMs are mortar -- flexible, contextual, filling the gaps between what rules can express and what requires judgment.

### Opt-In External Communication

No scan sends data externally by default. Threat intelligence lookups (hash reputation, IP reputation) require the explicit `--enable-ti` flag. CVE scanning requires manual pipeline invocation. The system is fully functional in air-gapped mode using only local Authenticode verification as its Tier 0 signal.

## Data Flow

### Stage 1: Collection

`collect_all.py` orchestrates 10 collector scripts. Each collector is an independent Python script that:

1. Invokes PowerShell commands through `scripts/lib/runner.py`
2. Parses the results
3. Pre-flags obvious anomalies (e.g., process with no executable path, unsigned binary)
4. Outputs structured JSON to stdout using `scripts/lib/output.py` helpers

```
collect_all.py
  |
  +-- subprocess.run(collect_processes.py)   --> JSON stdout
  +-- subprocess.run(collect_persistence.py) --> JSON stdout
  +-- subprocess.run(collect_network.py)     --> JSON stdout
  +-- subprocess.run(collect_signatures.py)  --> JSON stdout
  +-- subprocess.run(collect_defender.py)    --> JSON stdout
  +-- subprocess.run(collect_security_config.py) --> JSON stdout
  +-- subprocess.run(collect_services.py)    --> JSON stdout
  +-- subprocess.run(collect_software.py)    --> JSON stdout
  +-- subprocess.run(collect_users.py)       --> JSON stdout
  +-- subprocess.run(collect_updates.py)     --> JSON stdout
  |
  v
Combined JSON --> findings/scan_<timestamp>.json  (file)
             --> stdout                           (for piping)
```

Each collector returns a result dict with this schema (produced by `output.make_result()`):

```json
{
  "collector": "processes",
  "timestamp": "2026-02-21T12:00:00+00:00",
  "status": "ok",
  "warnings": [],
  "findings": [
    {
      "type": "process",
      "data": { "Name": "svchost.exe", "ExecutablePath": "...", ... },
      "flags": []
    }
  ]
}
```

`collect_all.py` wraps all collector results into a combined scan document:

```json
{
  "scan_type": "full",
  "timestamp": "...",
  "status": "ok",
  "collectors_run": 10,
  "collectors_failed": 0,
  "total_findings": 450,
  "errors": [],
  "results": [ ... collector results ... ]
}
```

### The PowerShell Layer

All PowerShell invocations go through `scripts/lib/runner.py`. This is a deliberate chokepoint. Runner.py provides three functions:

| Function | Returns | Use Case |
|----------|---------|----------|
| `run_ps(command, timeout)` | `str` (stdout) | Raw text output |
| `run_ps_json(command, timeout)` | `list[dict]` (parsed) | Structured data (auto-appends `ConvertTo-Json`) |
| `run_ps_text(command, timeout)` | `(stdout, stderr, returncode)` | When you need exit code or stderr |

Runner.py handles two platform-specific issues that Git Bash introduces:

1. **MSYS2 path expansion**: Git Bash converts `/Flag` arguments to `C:/Program Files/Git/Flag`. Runner.py invokes PowerShell directly via `subprocess.run()` with a list of arguments, avoiding shell interpretation.
2. **`$_` escaping**: Git Bash eats `$_` before PowerShell can see it. Runner.py passes commands as a single `-Command` string argument to avoid this.

### Stage 2: Classification

`classify_scan.py` loads the scan JSON and runs three passes:

**Pass 1: Per-finding classification** via `engine.classify_finding()`. This function dispatches to type-specific classifiers:

```
classify_finding(finding, rules)
  |
  +-- "process" in type   --> classify_process()
  +-- "network" in type   --> classify_network()
  |     +-- listener      -->   _classify_listener()
  |     +-- dns           -->   _classify_dns()
  |     +-- firewall      -->   _classify_firewall()
  |     +-- connection    -->   _classify_connection()
  +-- persistence types   --> classify_persistence()
  +-- "service" type      --> classify_service()
  +-- "signature" in type --> classify_signature()
  +-- "security_config"   --> classify_security_config()
  +-- "cve" type          --> classify_cve()
  +-- "software" type     --> classify_software()
  +-- "user" type         --> classify_user()
  +-- "update" type       --> classify_update()
```

Each classifier returns `{"verdict": "...", "severity": "...", "reasons": [...]}` which gets attached to the finding as `finding["classification"]`.

Every classifier checks the allowlist first. If a finding matches an allowlist entry, it is immediately returned as KNOWN_GOOD. The allowlist uses AND logic: every criterion specified in an entry must match (kind, name, path_pattern, port, process_pattern).

**Pass 2: Instance count validation** (`check_instance_counts()`). Singleton processes defined in `process_expectations.json` with `expected_max_instances` are verified. If lsass.exe, services.exe, or similar processes appear more than the expected number of times, all instances are escalated -- this catches process masquerading (MITRE ATT&CK T1036).

**Pass 3: Signature cross-reference** (`cross_reference_signatures()`). Processes that were classified KNOWN_GOOD by name/path/parent rules are checked against their Authenticode signature data. If the binary is unsigned, has a hash mismatch, or is signed by an unexpected party, the verdict is escalated. This catches name masquerading where path and parent checks pass but the binary itself has been replaced.

After all three passes, the classified data is written to `findings/classified_<timestamp>.json`.

### Stage 3: Reporting

`generate_report.py` reads the classified JSON and produces a Markdown report with:

- Executive summary with overall risk level and severity breakdown
- Detailed write-ups for CRITICAL and HIGH findings
- Tables for MEDIUM, LOW, and INFO findings
- Summary of UNKNOWN findings needing manual review
- Analysis coverage (which collectors ran, which failed)
- Actionable recommendations

Reports are saved to `reports/report_<timestamp>.md`.

### Optional: File Analysis

`analyze_files.py` runs five local analyzers on binaries from signature findings, in cost order:

1. **SignTool** -- Authenticode catalog verification (Windows SDK)
2. **PE heuristics** -- Entropy analysis, suspicious section names, packer detection (built-in)
3. **YARA-X** -- Rule-based pattern matching
4. **capa** -- Capability detection (identifies what a binary can do)
5. **ClamAV** -- Signature-based antivirus scanning

Analyzers auto-detect availability (`is_available()`) and skip gracefully if not installed. Results are cached in the SQLite cache at `findings/cache/lookup_cache.db`.

### Optional: Threat Intelligence

`lookup_hashes.py --enable-ti` queries external providers in a tiered architecture:

| Tier | Provider | Key Required | Signal |
|------|----------|-------------|--------|
| 0 (local) | Authenticode signer | No | Highest confidence for "known-good Microsoft" |
| 1 (no key) | CIRCL hashlookup | No | NSRL reference set matching |
| 2 (free key) | MalwareBazaar | Yes | Malware family identification |
| 2 (free key) | ThreatFox | Yes | IOC correlation |
| 2 (free key) | AbuseIPDB | Yes | IP address reputation |
| 3 (free key) | VirusTotal | Yes | Multi-engine scan results (rate-limited) |

All results are cached in SQLite (`findings/cache/lookup_cache.db`). API keys are loaded from `config/api_keys.json` by `scripts/providers/config.py`, which filters out placeholder values (`YOUR_*` prefixed strings).

### Optional: CVE Scanning

A separate four-step pipeline maps installed software to known vulnerabilities:

1. `collect_software.py` -- Inventories installed software from the Windows registry
2. `cve/cpe_mapper.py` -- Maps software names and versions to CPE 2.3 identifiers using `rules/cpe_mappings.json`
3. `cve/nvd_sync.py` -- Fetches CVE data from the NVD API v2.0 for matched CPEs
4. `cve/cve_scan.py` -- Cross-references installed CPEs against the local CVE cache

CVE findings can be merged into the main classification pipeline via `classify_scan.py --cve`, where they receive severity based on CVSS scores and appear alongside other findings in the report.

## Directory Layout

```
crumbguard/
  CLAUDE.md                  # Claude Code agent instructions
  AGENTS.md                  # Agent-agnostic instructions for any LLM agent
  rules/                     # [COMMITTED] Data-driven detection rules (JSON)
    process_expectations.json
    persistence_expectations.json
    persistence_surfaces.json
    network_indicators.json
    security_config.json
    service_expectations.json
    task_heuristics.json
    pe_heuristics.json
    cpe_mappings.json
    allowlist.json
    yara/                    # Custom YARA rule files
  scripts/                   # [COMMITTED] Python collectors and pipeline scripts
    collect_all.py           #   Orchestrator (runs all 10 collectors)
    collect_processes.py     #   Process inventory with parent chain
    collect_persistence.py   #   Run keys, tasks, WMI, IFEO, AppInit, etc.
    collect_network.py       #   TCP/UDP listeners, connections, DNS cache
    collect_signatures.py    #   Authenticode signature verification
    collect_defender.py      #   Defender status and signature age
    collect_security_config.py  # Security hardening checks
    collect_services.py      #   Windows service inventory
    collect_software.py      #   Installed software from registry
    collect_users.py         #   Local user accounts and admin group
    collect_updates.py       #   Installed hotfixes and patch currency
    classify_scan.py         #   Rules engine classification + post-passes
    generate_report.py       #   Markdown report generator
    analyze_files.py         #   File analysis orchestrator (5 analyzers)
    lookup_hashes.py         #   Threat intelligence hash lookups
    baseline_save.py         #   Save current state as baseline
    baseline_diff.py         #   Diff current state against a saved baseline
    preflight.py             #   Environment verification (Python, PS, admin)
    setup_tools.py           #   Download YARA-X and capa
    url_lint.py              #   Audit URLs in committed files
    redact.py                #   Redact sensitive paths from reports
    lib/                     #   Core libraries
      engine.py              #     Rules engine (classification logic)
      runner.py              #     PowerShell execution layer (chokepoint)
      output.py              #     JSON output schema helpers
    providers/               #   Threat intel + file analyzer implementations
      circl.py               #     CIRCL hashlookup (NSRL)
      malwarebazaar.py       #     abuse.ch MalwareBazaar
      threatfox.py           #     abuse.ch ThreatFox
      abuseipdb.py           #     AbuseIPDB IP reputation
      signtool_analyzer.py   #     SignTool catalog verification
      pe_heuristics_analyzer.py  # PE structure analysis
      yara_analyzer.py       #     YARA-X rule scanning
      capa_analyzer.py       #     capa capability detection
      clamav_analyzer.py     #     ClamAV signature scanning
      cache.py               #     SQLite result cache
      config.py              #     API key management
    cve/                     #   CVE scanning pipeline
      cpe_mapper.py          #     Software -> CPE mapping
      nvd_sync.py            #     NVD API data fetcher
      cve_scan.py            #     CPE -> CVE cross-reference
  config/                    # [GITIGNORED] API key configuration
    api_keys.example.json    #   Template with placeholder keys (committed)
    api_keys.json            #   Actual keys (gitignored)
  findings/                  # [GITIGNORED] Scan output and caches
    scan_*.json              #   Raw collector output
    classified_*.json        #   Classified output
    cache/                   #   SQLite caches
      lookup_cache.db        #     TI provider + file analysis cache
      cve_cache.db           #     NVD CVE data cache
  reports/                   # [GITIGNORED] Generated Markdown reports
  baselines/                 # [GITIGNORED] Saved system snapshots
  tools/                     # [GITIGNORED] External tool binaries (YARA-X, capa)
  samples/                   # [COMMITTED] Sample data for testing the pipeline
  docs/                      # [COMMITTED] Extended documentation
```

The `[GITIGNORED]` directories contain machine-specific data -- scan output with file paths, usernames, and IP addresses; API keys; downloaded tool binaries. These never enter version control.

The `[COMMITTED]` directories contain the detection logic and pipeline code. Rules are data: editing `rules/*.json` changes detection behavior without touching Python code.

## Extension Points

### Adding a New Collector

1. Create `scripts/collect_<name>.py`.
2. Use `scripts/lib/runner.py` to invoke PowerShell commands (`run_ps_json()` for structured data, `run_ps()` for raw text).
3. Use `scripts/lib/output.py` to produce output:
   - `make_finding(type, data, flags)` for each item
   - `make_result(collector_name, findings, warnings, status)` for the collector envelope
   - `emit(result)` to write JSON to stdout and exit
4. Add the script filename to the `COLLECTORS` list in `scripts/collect_all.py`.
5. If the new finding type needs classification, add a `classify_<type>()` function in `scripts/lib/engine.py` and register it in `classify_finding()`'s type dispatch.

### Adding a Detection Rule

Edit the appropriate `rules/*.json` file. The engine picks up new rules on the next classification run.

For example, to add a process expectation for a new system binary, add an entry to `rules/process_expectations.json` with:

```json
"newprocess.exe": {
  "expected_path_patterns": ["c:/windows/system32/newprocess.exe"],
  "expected_parents": ["services.exe"],
  "expected_signers": ["Microsoft Windows"],
  "expected_max_instances": 1,
  "severity_if_suspicious": "HIGH"
}
```

### Adding a File Analyzer

1. Create a class in `scripts/providers/` that provides `is_available()` and `analyze(path)` methods.
2. Register it in `scripts/analyze_files.py` in the `_get_analyzers()` function.
3. Respect cost ordering: cheapest analyzers run first (SignTool, PE heuristics), most expensive last (ClamAV).

### Adding a Threat Intelligence Provider

1. Create a module in `scripts/providers/` (e.g., `newprovider.py`).
2. Use `scripts/providers/config.py` (`load_api_keys()`) to load the API key.
3. Use `scripts/providers/cache.py` (`LookupCache`) to cache results in SQLite.
4. Register the provider in `scripts/lookup_hashes.py`.
5. Add the provider's key name to `config/api_keys.example.json`.

### Adding an Allowlist Entry

Allowlist entries are added through the triage workflow, not by hand-editing. Each entry requires:

```json
{
  "kind": "process",
  "name": "example.exe",
  "path_pattern": "program files/example",
  "signer": "Example Inc.",
  "date_added": "2026-02-21",
  "reason": "Expected vendor software per MS Learn and vendor docs",
  "sources": ["https://learn.microsoft.com/...", "https://vendor.com/docs/..."],
  "approved_by": "claude+user"
}
```

The `approved_by` field is always `"user"` or `"claude+user"`. Auto-whitelisting without user confirmation is never permitted.

### Adding a Security Config Check

Add a new entry to `rules/security_config.json` with a unique `check_id`, description, expected value, and `severity_if_wrong`. The corresponding collector (`collect_security_config.py` or `collect_defender.py`) must produce findings with that `check_id` in the data field.
