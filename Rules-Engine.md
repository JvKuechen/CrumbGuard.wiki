# Rules Engine

The rules engine (`scripts/lib/engine.py`) is CrumbGuard's classification core. It takes raw findings from collectors, evaluates them against data-driven rule files in `rules/`, and sorts each finding into one of three buckets:

- **KNOWN_GOOD** -- matches an allowlist entry or known-good expectation; auto-skipped in reports.
- **KNOWN_BAD** -- matches suspicious criteria with an assigned severity; auto-flagged.
- **UNKNOWN** -- no match in either direction; queued for agent-assisted triage.

All classification is **multi-signal**: the engine checks name, path, signer, parent process, command line, and other fields together. It never classifies on a single field in isolation.

---

## Table of Contents

1. [Overview](#overview)
2. [Rule File Reference](#rule-file-reference)
3. [Classification Functions](#classification-functions)
4. [Severity Assignment](#severity-assignment)
5. [Multi-Signal Evaluation](#multi-signal-evaluation)
6. [Adding New Rules](#adding-new-rules)

---

## Overview

The entry point is `classify_finding()`. It inspects the `type` field of a finding dict and dispatches to the appropriate classifier:

```
classify_finding(finding, rules)
    |
    |-- "process" in type         --> classify_process()
    |-- "network"/"connection"/
    |   "firewall" in type        --> classify_network()
    |-- "persistence"/"task"/
    |   "startup"/"run_key"/
    |   "wmi"/"ifeo"/"appinit"/
    |   "winlogon"/"boot" in type --> classify_persistence()
    |-- type == "service"         --> classify_service()
    |-- "signature" in type       --> classify_signature()
    |-- "security_config"/
    |   "defender" in type        --> classify_security_config()
    |-- type == "cve"             --> classify_cve()
    |-- type starts with
    |   "software"                --> classify_software()
    |-- type starts with "user"   --> classify_user()
    |-- type starts with "update" --> classify_update()
    |-- anything else             --> UNKNOWN with "unclassified type"
```

Every classifier returns a dict with three keys:

| Key | Type | Description |
|-----|------|-------------|
| `verdict` | string | `KNOWN_GOOD`, `KNOWN_BAD`, or `UNKNOWN` |
| `severity` | string or None | `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFO`, or `None` |
| `reasons` | list of strings | Human-readable explanations for the classification |

### Rule Loading

`load_rules()` reads all rule files from `rules/` into a single dict:

```python
{
    "process_expectations": ...,
    "persistence_expectations": ...,
    "persistence_surfaces": ...,
    "network_indicators": ...,
    "security_config": ...,
    "task_heuristics": ...,
    "service_expectations": ...,
    "allowlist": ...,
}
```

### Allowlist Check

Every classifier calls `_check_allowlist()` first. If the finding matches an allowlist entry, it returns `KNOWN_GOOD` immediately without further evaluation. The allowlist uses AND logic: every criterion specified in an entry must match. Supported fields:

| Field | Match type | Description |
|-------|-----------|-------------|
| `kind` | exact or prefix | Must match the finding type (e.g., `"network"` matches `"network_connection"`) |
| `name` | exact (case-insensitive) | Matches the finding's Name/DisplayName |
| `name_pattern` | prefix (case-insensitive) | Matches the start of the finding's name |
| `path_pattern` | substring (case-insensitive) | Matches within the finding's path |
| `port` | exact | Matches local_port/LocalPort |
| `port_range` | range (e.g., `"49152-65535"`) | Matches a local port within the range |
| `process_pattern` | substring (case-insensitive) | Matches within ProcessName |

Safety rules:
- A **kind-only entry** (no name, path, port, or process) suppresses all findings of that kind. The engine warns on kind-only entries for high-value kinds (process, signature, service, network, persistence) via `validate_allowlist()`.
- A **name-only entry** without a kind is rejected (too broad -- would suppress across all categories).

---

## Rule File Reference

All rule files live in `rules/` and use JSON format. Each file has a `_meta` key with a description and references; this key is skipped during classification.

### process_expectations.json

**Purpose:** Defines expected attributes for core Windows processes. Used by `classify_process()` to detect masquerading (T1036) and process tampering.

**Schema per entry (keyed by process name):**

| Field | Type | Description |
|-------|------|-------------|
| `expected_signers` | list of strings | Authenticode signer names (e.g., `"Microsoft Windows"`) |
| `expected_path_patterns` | list of strings | fnmatch path patterns (e.g., `"C:\\\\Windows\\\\System32\\\\svchost.exe"`) |
| `expected_parents` | list of strings | Process names that are valid parents |
| `allow_null_path` | boolean | If true, null/empty path is not flagged (kernel/protected processes, or non-admin scans) |
| `expected_max_instances` | integer | Maximum expected running instances; used by `classify_scan.py` for singleton validation (T1036) |
| `suspicious_cmdline_patterns` | list of strings | Regex patterns matched against CommandLine (e.g., encoded PowerShell) |
| `suspicious_indicators` | list of strings | Human-readable descriptions of what is suspicious |
| `notes` | string | Context for analysts |
| `severity_if_suspicious` | string | Severity to assign when a suspicious condition is met |

**Example entry:**

```json
"svchost.exe": {
    "expected_signers": ["Microsoft Windows"],
    "expected_path_patterns": ["C:\\\\Windows\\\\System32\\\\*", "C:\\\\Windows\\\\SysWOW64\\\\*"],
    "expected_parents": ["services.exe"],
    "allow_null_path": true,
    "suspicious_indicators": ["parent is not services.exe", "missing -k flag in cmdline"],
    "notes": "Service Host. Many instances expected. Always started by services.exe with -k flag.",
    "severity_if_suspicious": "HIGH"
}
```

The file currently contains approximately 50 entries covering kernel processes (System Idle Process, System, Secure System, Registry, Memory Compression), session managers (smss.exe, csrss.exe, wininit.exe, winlogon.exe), service infrastructure (services.exe, lsass.exe, svchost.exe), shell processes (explorer.exe, dwm.exe, sihost.exe), LOLBins (powershell.exe, cmd.exe, rundll32.exe, regsvr32.exe, mshta.exe, certutil.exe, bitsadmin.exe), Defender processes (MsMpEng.exe, NisSrv.exe), and hardware-specific processes (atieclxx.exe, atiesrxx.exe).

---

### persistence_expectations.json

**Purpose:** Defines known-good persistence items. Used by `_matches_persistence_expectations()` inside `classify_persistence()`. Items matching these patterns are classified KNOWN_GOOD if both name and value/action match.

**Top-level sections:**

| Section | Description |
|---------|-------------|
| `run_keys` | Known-good Run/RunOnce registry entries |
| `scheduled_tasks` | Known-good scheduled tasks |
| `startup_folder` | Expected startup folder items |
| `winlogon` | Expected Winlogon shell and userinit values |
| `boot_execute` | Expected BootExecute values |

**run_keys entry schema:**

| Field | Type | Description |
|-------|------|-------------|
| `name` | string | Registry value name (fnmatch, case-insensitive) |
| `value_pattern` | string | fnmatch pattern for the registry value data |
| `expected_signer` | string | Expected Authenticode signer (informational) |
| `notes` | string | Description |

**Example:**

```json
{
    "name": "SecurityHealth",
    "value_pattern": "*SecurityHealth*",
    "expected_signer": "Microsoft Windows",
    "notes": "Windows Security / Defender tray icon"
}
```

**scheduled_tasks entry schema:**

| Field | Type | Description |
|-------|------|-------------|
| `name_pattern` | string | fnmatch pattern for TaskName |
| `action_pattern` | string | fnmatch pattern for the task's action string |
| `expected_signer` | string | Expected signer of the action binary |
| `notes` | string | Description |

**winlogon entry schema:**

| Field | Type | Description |
|-------|------|-------------|
| `shell_pattern` | string | fnmatch pattern for Shell value (default: `"explorer.exe"`) |
| `userinit_pattern` | string | fnmatch pattern for Userinit value |

**boot_execute entry schema:**

| Field | Type | Description |
|-------|------|-------------|
| `value_pattern` | string | fnmatch pattern for BootExecute value (default: `"autocheck autochk *"`) |

---

### persistence_surfaces.json

**Purpose:** Defines what persistence locations to check and what is suspicious in each. Modeled after Sysinternals Autoruns categories. Used by the persistence collector rather than the engine directly, but loaded by `load_rules()` for completeness.

**Schema per entry (keyed by surface ID):**

| Field | Type | Description |
|-------|------|-------------|
| `surface` | string | Human-readable name |
| `mitre` | string | MITRE ATT&CK technique ID |
| `queries` | list of strings | PowerShell queries to enumerate this surface |
| `suspicious_criteria` | list of strings | Conditions that make an item suspicious |
| `severity_if_suspicious` | string | Default severity level |

**Example entry:**

```json
"run_keys_hklm": {
    "surface": "Registry Run Keys (Machine)",
    "mitre": "T1547.001",
    "queries": [
        "Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run' ..."
    ],
    "suspicious_criteria": [
        "Value points to %TEMP%, %APPDATA%, or user Downloads folder",
        "Value contains .vbs, .ps1, .bat, .hta, .js script extensions",
        "Value contains encoded command, IEX, or download cradle"
    ],
    "severity_if_suspicious": "HIGH"
}
```

Surfaces covered: `run_keys_hklm`, `run_keys_hkcu`, `startup_folders`, `scheduled_tasks`, and others aligned with Autoruns categories.

---

### network_indicators.json

**Purpose:** Defines network indicators of compromise -- suspicious ports, connection patterns, DNS behaviors, and firewall expectations. Used by `classify_network()` and its sub-classifiers.

**Top-level sections:**

| Section | Used by | Description |
|---------|---------|-------------|
| `suspicious_ports` | `_classify_connection()`, `_classify_listener()` | Port-to-severity mapping |
| `suspicious_listeners` | `_classify_listener()` | Listener behavior rules |
| `connection_patterns` | `_classify_connection()` | Connection behavior patterns (e.g., beaconing) |
| `dns_suspicious_patterns` | `_classify_dns()` | DNS cache analysis patterns |
| `ephemeral_port_context` | `_classify_listener()` | Windows RPC dynamic port range context |
| `firewall_expectations` | `_classify_firewall()` | Expected firewall profile configuration |

**suspicious_ports schema (`ports` object):**

Each key is a port number (string). Value:

| Field | Type | Description |
|-------|------|-------------|
| `label` | string | What this port typically indicates |
| `severity` | string | Severity if matched |

**Example:**

```json
"4444": {"label": "Metasploit default", "severity": "CRITICAL"},
"9050": {"label": "Tor SOCKS", "severity": "HIGH"},
"8080": {"label": "Alt HTTP (review process)", "severity": "MEDIUM"}
```

Currently includes 17 suspicious ports covering common C2 channels (Metasploit, RATs, IRC, Back Orifice), proxy/tunnel ports (SOCKS, Tor), and alternative HTTP/HTTPS ports.

**dns_suspicious_patterns schema (`patterns` list):**

| Field | Type | Description |
|-------|------|-------------|
| `id` | string | Pattern identifier: `high_entropy_subdomain`, `known_bad_tlds`, `tor_domains` |
| `description` | string | What the pattern detects |
| `severity` | string | Severity if matched |

**ephemeral_port_context:**

| Field | Type | Description |
|-------|------|-------------|
| `range` | string | Port range (default `"49152-65535"`) |
| `severity_if_unknown_process` | string | Severity for non-system processes in this range |

**firewall_expectations schema (`checks` list):**

| Field | Type | Description |
|-------|------|-------------|
| `profile` | string | Firewall profile name: `Domain`, `Private`, `Public` |
| `expected_enabled` | boolean | Must be enabled |
| `expected_default_inbound` | string | Expected default inbound action (`"Block"`) |
| `severity_if_wrong` | string | Severity if misconfigured |

---

### security_config.json

**Purpose:** Defines Windows security configuration checks. Each entry specifies a PowerShell query, the expected good state, and the severity if misconfigured. Used by `classify_security_config()`.

**Schema per entry (keyed by check ID):**

| Field | Type | Description |
|-------|------|-------------|
| `title` | string | Human-readable check name |
| `query` | string | PowerShell command to evaluate the setting |
| `expected` | object | Expected values with descriptions |
| `severity_if_wrong` | string | Severity when the check fails |
| `notes` | string | Context and caveats |

**Example entry:**

```json
"uac": {
    "title": "User Account Control",
    "query": "Get-ItemProperty 'HKLM:\\SOFTWARE\\...' | Select-Object EnableLUA ...",
    "expected": {
        "EnableLUA": {"value": 1, "description": "UAC is enabled"},
        "ConsentPromptBehaviorAdmin": {"value": [2, 5], "description": "prompt for creds or consent"},
        "PromptOnSecureDesktop": {"value": 1, "description": "Secure desktop enabled"}
    },
    "severity_if_wrong": "CRITICAL",
    "notes": "UAC disabled (EnableLUA=0) is a critical security gap."
}
```

**Checks currently defined (14 total):**

| Check ID | Severity if wrong | What it checks |
|----------|-------------------|----------------|
| `uac` | CRITICAL | UAC enabled, consent prompt behavior, secure desktop |
| `defender_realtime` | CRITICAL | Real-time protection, behavior monitoring, IOAV, NIS |
| `defender_signatures` | HIGH | Antivirus/antispyware signature age (max 3 days) |
| `firewall` | CRITICAL | All firewall profiles enabled, default inbound Block |
| `smb_v1` | CRITICAL | SMBv1 disabled (WannaCry/EternalBlue vector) |
| `rdp_status` | HIGH | RDP disabled on workstations |
| `rdp_nla` | HIGH | Network Level Authentication required if RDP is on |
| `powershell_execution_policy` | MEDIUM | Not Unrestricted or Bypass at machine scope |
| `powershell_logging` | MEDIUM | Script block logging enabled |
| `secure_boot` | HIGH | Secure Boot enabled |
| `credential_guard` | MEDIUM | VBS / Credential Guard running |
| `lsa_protection` | HIGH | RunAsPPL enabled for LSASS |
| `auto_admin_logon` | CRITICAL | AutoAdminLogon disabled |
| `guest_account` | HIGH | Guest account disabled |
| `windows_update_age` | HIGH | Most recent patch within 45 days |

---

### service_expectations.json

**Purpose:** Defines known-good service binary patterns, vendor services, trusted locations, and trusted service accounts. Used by `classify_service()` to classify Windows services in a tiered approach.

**Top-level sections:**

| Section | Type | Description |
|---------|------|-------------|
| `binary_patterns` | object | Known system binaries by path pattern (Tier 1) |
| `vendor_services` | object | Known vendor services by service name pattern (Tier 2) |
| `trusted_locations` | list of strings | fnmatch patterns for trusted binary locations (Tier 3) |
| `trusted_accounts` | list of strings | Standard Windows service accounts |

**binary_patterns schema (keyed by label):**

| Field | Type | Description |
|-------|------|-------------|
| `path_pattern` | string | fnmatch pattern for the service binary path |
| `reason` | string | Why this binary is known-good |

**Example:**

```json
"svchost": {
    "path_pattern": "*\\system32\\svchost.exe*",
    "reason": "Windows Service Host process in System32"
}
```

Currently includes approximately 30 system binary patterns covering svchost, lsass, dllhost, msdtc, spoolsv, SearchIndexer, DriverStore binaries, WMI (wbem), Defender, OpenSSH, TrustedInstaller, and more.

**vendor_services schema (keyed by fnmatch name pattern):**

| Field | Type | Description |
|-------|------|-------------|
| `vendor` | string | Vendor name |
| `reason` | string | Service purpose |

**Example:**

```json
"GoogleChrome*": {"vendor": "Google", "reason": "Google Chrome service"},
"MullvadVPN": {"vendor": "Mullvad", "reason": "Mullvad VPN daemon"}
```

Currently includes approximately 40 vendor patterns covering ASUS, AMD, Google, Microsoft Edge, Mozilla, Corsair, Razer, Mullvad, Malwarebytes, Epic Games, Steam, Dolby, Docker, Sandboxie, Visual Studio, Realtek, and others.

**trusted_accounts list:**

```json
["LocalSystem", "NT AUTHORITY\\LocalService", "NT AUTHORITY\\NetworkService",
 "NT AUTHORITY\\SYSTEM", "NT Authority\\LocalService", "NT Authority\\NetworkService"]
```

Per-user services (null/empty account) and `NT SERVICE\\*` managed accounts are also treated as trusted in the code.

---

### task_heuristics.json

**Purpose:** Defines heuristics for identifying suspicious scheduled tasks. Based on MITRE detection strategy DET0441. Used by `classify_persistence()` when the finding subtype is a scheduled task.

**Top-level sections:**

| Section | Description |
|---------|-------------|
| `action_red_flags` | Regex patterns matched against task action strings |
| `task_properties_red_flags` | Structural checks on task properties |
| `known_legitimate_patterns` | Patterns for tasks that can be auto-skipped |

**action_red_flags schema (`patterns` list):**

| Field | Type | Description |
|-------|------|-------------|
| `id` | string | Pattern identifier |
| `regex` | string | Regular expression (case-insensitive) |
| `description` | string | What the pattern detects |
| `severity` | string | Severity if matched |

**Patterns currently defined (8):**

| ID | Severity | Detects |
|----|----------|---------|
| `encoded_powershell` | HIGH | `-enc` / `-encodedCommand` in action |
| `hidden_window` | HIGH | `-WindowStyle Hidden` execution |
| `download_cradle` | CRITICAL | DownloadString, DownloadFile, IEX, Invoke-WebRequest |
| `base64_decode` | HIGH | FromBase64String / `[Convert]` usage |
| `temp_path_execution` | HIGH | Execution from Temp/AppData/tmp directories |
| `lolbin_execution` | HIGH | Task runs mshta, regsvr32, rundll32, certutil, bitsadmin, wscript, cscript |
| `network_path` | MEDIUM | UNC/network path in action |
| `url_in_action` | HIGH | Direct HTTP/FTP URL in action |

**task_properties_red_flags schema (`rules` list):**

| Field | Type | Description |
|-------|------|-------------|
| `id` | string | Rule identifier |
| `condition` | string | Human-readable condition |
| `context` | string | Why this matters |
| `severity` | string | Severity if matched |

**Rules currently defined (4):**

| ID | Severity | Condition |
|----|----------|-----------|
| `system_run_as` | MEDIUM | Task runs as SYSTEM or NT AUTHORITY\SYSTEM |
| `root_path_task` | MEDIUM | TaskPath is `\` (root, not in a vendor subfolder) |
| `high_entropy_name` | MEDIUM | TaskName has >8 consecutive mixed alphanumeric chars |
| `disabled_but_present` | LOW | Task state is Disabled (possible remnant of compromise) |

---

### pe_heuristics.json

**Purpose:** Defines PE (Portable Executable) analysis thresholds and patterns. These produce **flags** for human review, not verdicts. Used by the signature/PE analysis pipeline, not directly by engine.py classification.

**Top-level sections:**

| Section | Description |
|---------|-------------|
| `entropy` | Shannon entropy thresholds per section |
| `suspicious_section_names` | Section names indicating packing/encryption |
| `rwx_sections` | Read+Write+Execute section flag |
| `security_features` | Expected PE security features (ASLR, DEP, CFG) |
| `version_info` | Missing FileVersionInfo flags |
| `scoring` | Points-based scoring with severity thresholds |

**entropy thresholds:**

| Field | Value | Meaning |
|-------|-------|---------|
| `high_threshold` | 7.2 | Possible packing/encryption (max is 8.0) |
| `very_high_threshold` | 7.8 | Strong indicator of packing/encryption |
| `min_section_size` | 4096 | Sections smaller than this are not flagged |

**suspicious_section_names patterns:**

`UPX0`, `UPX1`, `UPX2`, `.packed`, `.encrypt`, `.vmp0`, `.vmp1`, `.vmprotect`, `.themida`, `.enigma`, `.aspack`, `.adata`, `.nsp0`, `.nsp1`, `.petite`

**security_features:**

| Feature | Flag if missing | Notes |
|---------|----------------|-------|
| ASLR (0x0040) | Yes | Missing is suspicious for modern binaries |
| DEP / NX (0x0100) | Yes | Missing is suspicious for modern binaries |
| CFG (0x4000) | Only for Microsoft binaries | Expected for Microsoft, not flagged for third-party |

**scoring:**

Points accumulate per finding. Severity thresholds: LOW >= 10, MEDIUM >= 30, HIGH >= 60.

| Flag | Points |
|------|--------|
| High entropy section | 20 |
| Very high entropy section | 35 |
| Suspicious section name | 30 |
| RWX section | 25 |
| No ASLR | 15 |
| No DEP | 15 |
| No CFG (Microsoft only) | 5 |
| No version info in System32 | 10 |

---

### allowlist.json

**Purpose:** User-approved items that should be classified KNOWN_GOOD regardless of other signals. Starts as an empty array `[]`. Grows over time via the `/triage` workflow.

**Schema per entry:**

| Field | Required | Type | Description |
|-------|----------|------|-------------|
| `kind` | Yes | string | Finding type to match (e.g., `"process"`, `"network_listener"`, `"service"`) |
| `name` | No | string | Exact name match (case-insensitive) |
| `name_pattern` | No | string | Name prefix match (case-insensitive) |
| `path_pattern` | No | string | Path substring match (case-insensitive) |
| `port` | No | integer | Exact port match |
| `port_range` | No | string | Port range (e.g., `"49152-65535"`) |
| `process_pattern` | No | string | ProcessName substring match |
| `check_id` | No | string | For `security_config` kind: matches the check ID |
| `date_added` | Yes | string | ISO date when entry was added |
| `reason` | Yes | string | Why this was allowlisted |
| `sources` | Yes | list of strings | Reference URLs supporting the decision |
| `approved_by` | Yes | string | `"user"` or `"agent+user"` (never just `"agent"`) |

**Example entry:**

```json
{
    "kind": "security_config",
    "check_id": "secure_boot",
    "name": "Secure Boot",
    "date_added": "2026-02-15",
    "reason": "User dual-boots with NVMe swap; Secure Boot intentionally off",
    "sources": ["https://learn.microsoft.com/en-us/windows-hardware/design/device-experiences/oem-secure-boot"],
    "approved_by": "agent+user"
}
```

---

## Classification Functions

### classify_process()

**File:** `scripts/lib/engine.py`

Classifies process findings. Evaluation order:

1. **Allowlist check** -- returns KNOWN_GOOD if matched.
2. **Lookup in process_expectations** by process name.
3. If a rule exists:
   - If `allow_null_path` is true and path is empty, strip path-related flags.
   - Check path against `expected_path_patterns` using fnmatch. Mismatch raises HIGH.
   - Check parent against `expected_parents`. Mismatch raises HIGH.
   - Check command line against `suspicious_cmdline_patterns` using regex. Match raises the rule's `severity_if_suspicious` (default MEDIUM).
   - If no reasons accumulated, return KNOWN_GOOD.
4. If no rule exists, the process falls through to UNKNOWN with reason "not in process expectations."
5. If reasons exist with a severity, return KNOWN_BAD. Otherwise UNKNOWN/INFO.

### classify_network()

**File:** `scripts/lib/engine.py`

Routes network findings to four sub-classifiers based on the finding type:

- **`_classify_connection()`** -- Established TCP connections. Clears flags for loopback (127.0.0.1, ::1). Checks remote port against `suspicious_ports`. Flags system processes connecting to high ports (>10000).
- **`_classify_listener()`** -- TCP listeners. Checks local port against `suspicious_ports`. Flags non-system processes on low ports (<1024) as HIGH. Flags non-system processes binding all interfaces (0.0.0.0/::) on non-standard ports. Evaluates ephemeral port range (49152-65535) context.
- **`_classify_dns()`** -- DNS cache entries. Checks domain against `dns_suspicious_patterns`: known-bad TLDs (.top, .xyz, .tk, etc.), Tor-related domains, high-entropy subdomains (>15 alphanumeric chars).
- **`_classify_firewall()`** -- Firewall profile findings. Checks each profile against `firewall_expectations`: disabled profiles and default-inbound set to Allow.

Network findings with no classification signal default to UNKNOWN/INFO (not KNOWN_GOOD), because network context always warrants review.

### classify_persistence()

**File:** `scripts/lib/engine.py`

Classifies persistence findings (startup items, Run keys, scheduled tasks, WMI subscriptions, IFEO, AppInit_DLLs, Winlogon, boot execute). Evaluation order:

1. **Allowlist check**.
2. **Task heuristics** (if finding is a scheduled task):
   - Action red flags: regex patterns from `task_heuristics.json` against the action string.
   - Task property red flags: SYSTEM run-as, root path tasks, high-entropy names, disabled-but-present.
3. **Collector flag escalation**: keywords in flags determine severity:
   - "critical", "appinit", "ifeo", "wmi" --> CRITICAL
   - "high", "unsigned", "temp", "encoded" --> HIGH
   - Everything else --> MEDIUM
4. **Persistence expectations**: checks `_matches_persistence_expectations()` for run_keys, scheduled_tasks, startup_folder, winlogon, and boot_execute subtypes.
5. Falls through to UNKNOWN/INFO if no match.

### classify_service()

**File:** `scripts/lib/engine.py`

Classifies Windows service findings using a three-tier approach:

1. **Allowlist check**.
2. **Collector flags** -- if the collector flagged issues (unquoted path, writable location, temp directory, high entropy), escalate to KNOWN_BAD.
3. **Tier 1: Binary pattern match** -- match service binary path against `binary_patterns` in `service_expectations.json`. If the binary matches a known system pattern AND the account is a trusted Windows account (or NT SERVICE\*), return KNOWN_GOOD. If the binary matches but the account is non-standard, return UNKNOWN/MEDIUM.
4. **Tier 2: Vendor service match** -- match service name against `vendor_services` patterns (fnmatch). Returns UNKNOWN/INFO with vendor annotation. Vendor services are not auto-approved because they need signer verification from the signature collector.
5. **Tier 3: Trusted location** -- binary in a trusted location (System32, Program Files, DriverStore) with a standard account. Returns UNKNOWN/INFO (less confident, needs signer verification).
6. **Default**: UNKNOWN/INFO with "not in service expectations."

### classify_signature()

**File:** `scripts/lib/engine.py`

Classifies Authenticode signature findings. Uses signer as primary signal (Tier 0):

1. **Allowlist check**.
2. **HashMismatch** -- always KNOWN_BAD/CRITICAL (possible binary tampering).
3. **Valid Microsoft signature** -- signer starts with "Microsoft Windows", "Microsoft Corporation", or "Microsoft Windows Publisher" / "Microsoft Windows Hardware Compatibility Publisher" --> KNOWN_GOOD.
4. **Valid third-party signature** -- UNKNOWN/INFO. Users can allowlist specific signers via triage.
5. **NotSigned** -- unsigned binary in System32/SysWOW64 is HIGH; unsigned elsewhere is MEDIUM.
6. **sha256 == "ERROR"** -- access denied, UNKNOWN/INFO.
7. **Default** -- UNKNOWN/INFO with "no strong signer signal."

### classify_security_config()

**File:** `scripts/lib/engine.py`

Classifies security configuration findings from Defender and security_config collectors:

1. **Allowlist check** (supports both check_id matching and generic matching).
2. **No flags** --> KNOWN_GOOD ("configuration check passed").
3. **With flags** -- looks up the check_id in `security_config.json` to get `severity_if_wrong`. Special escalation: "ACTIVE threat" in flags --> CRITICAL; "DISABLED" in flags --> at least HIGH.

### classify_cve()

**File:** `scripts/lib/engine.py`

Classifies CVE findings based on CVSS severity. Maps CVSS severity directly to CrumbGuard severity: CRITICAL --> CRITICAL, HIGH --> HIGH, MEDIUM --> MEDIUM, LOW --> LOW. All CVE findings are KNOWN_BAD (a known vulnerability exists).

### classify_software()

**File:** `scripts/lib/engine.py`

Returns KNOWN_GOOD for all software inventory findings. Software items are informational only -- the CVE pipeline handles vulnerability assessment separately.

### classify_user()

**File:** `scripts/lib/engine.py`

Classifies user account and admin group findings:

1. **Allowlist check**.
2. **No flags** --> KNOWN_GOOD.
3. **With flags** -- keyword-based severity:
   - "built-in" + "enabled" (e.g., Guest account) --> MEDIUM
   - "password" (e.g., no password required) --> HIGH
   - "dormant" (stale accounts) --> LOW
   - "administrators" (high admin count) --> MEDIUM
   - Default --> LOW

### classify_update()

**File:** `scripts/lib/engine.py`

Classifies update/hotfix findings:

1. Individual hotfix entries (`update_hotfix` type) --> KNOWN_GOOD (informational).
2. Summary findings with no flags --> KNOWN_GOOD.
3. Summary findings with flags:
   - "stale" / "days old" / "days since" --> MEDIUM
   - "error" / "could not" --> LOW
   - Default --> LOW

---

## Severity Assignment

### Severity Levels

CrumbGuard uses five severity levels plus None, ordered from lowest to highest:

| Level | Ordinal | Meaning |
|-------|---------|---------|
| None | - | No issue (KNOWN_GOOD findings) |
| INFO | 0 | Noted for completeness, no action needed |
| LOW | 1 | Missing optional hardening, informational |
| MEDIUM | 2 | Unusual behavior, non-standard configuration, worth reviewing |
| HIGH | 3 | Unsigned system binaries, suspicious persistence, firewall issues |
| CRITICAL | 4 | Active threats, disabled Defender, privilege escalation, credential exposure |

### Severity Escalation

The engine uses `_max_severity()` to track the highest severity found during classification. When multiple suspicious conditions are detected in a single finding, the final severity is the maximum of all individual hits.

```python
_SEVERITY_ORDER = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}

def _max_severity(current, new):
    if current is None:
        return new
    return current if _SEVERITY_ORDER[current] >= _SEVERITY_ORDER[new] else new
```

### What Makes Each Severity

**CRITICAL triggers:**
- Authenticode hash mismatch (binary tampering)
- Connections to ports 4444 (Metasploit) or 31337 (Back Orifice)
- UAC disabled, Defender real-time protection off, SMBv1 enabled
- Firewall disabled on Domain or Public profiles
- AutoAdminLogon enabled (plaintext credentials in registry)
- Active Defender threat detection
- CVSS CRITICAL CVEs
- Suspicious indicators on kernel/security processes (System, smss, lsass, services.exe, MsMpEng.exe)
- Download cradle patterns in scheduled tasks

**HIGH triggers:**
- Process path mismatch (e.g., svchost.exe outside System32)
- Process parent mismatch (e.g., lsass.exe not from wininit.exe)
- Unsigned binary in System32/SysWOW64
- Non-system process listening on low port (<1024)
- Connections to RAT/backdoor ports (5555, 1337, IRC, Tor)
- Unquoted service path with spaces
- Encoded PowerShell / hidden window / LOLBin in scheduled tasks
- RDP enabled, NLA disabled, stale Defender signatures, LSA protection off
- User account with no password

**MEDIUM triggers:**
- System process outbound to high port (>10000)
- Non-system listener on all interfaces
- Non-system process in ephemeral port range
- PowerShell execution policy set to Unrestricted/Bypass
- Credential Guard not running, script block logging off
- Task running as SYSTEM, root path task, high-entropy task name
- Service with unusual or high-entropy characteristics

**LOW triggers:**
- DNS cache entries with known-bad TLDs
- Disabled-but-present scheduled tasks
- Dormant user accounts
- Stale Windows Update patches

---

## Multi-Signal Evaluation

The engine combines multiple fields to avoid false positives. Key multi-signal patterns:

### Process Classification

A process is not classified on name alone. The engine checks:

1. **Name** -- looks up the rule in `process_expectations.json`
2. **Path** -- compared against `expected_path_patterns` using fnmatch
3. **Parent** -- compared against `expected_parents`
4. **Command line** -- matched against `suspicious_cmdline_patterns` (regex)
5. **Signer** -- used in cross-reference pass by `classify_scan.py`
6. **Instance count** -- singleton processes (lsass, services.exe, etc.) with `expected_max_instances` are validated in a separate pass

A process matches KNOWN_GOOD only if name is in expectations AND path, parent, and cmdline all pass. A single mismatch on path or parent escalates to KNOWN_BAD.

### Service Classification

Services use a tiered evaluation combining:

1. **Binary path** -- fnmatch against known system patterns
2. **Service account** -- must be a trusted Windows account (LocalSystem, NT AUTHORITY\*, NT SERVICE\*)
3. **Service name** -- fnmatch against known vendor patterns
4. **Collector flags** -- unquoted paths, writable locations, temp execution

A system binary with a trusted account is KNOWN_GOOD. The same binary with a non-standard account is UNKNOWN/MEDIUM (suspicious).

### Signature Classification

Signature evaluation uses:

1. **Signer status** -- Valid, NotSigned, HashMismatch, or error
2. **Signer name** -- compared against known Microsoft signer prefixes
3. **File path** -- system directory binaries have higher severity when unsigned

### Allowlist Matching

The allowlist uses AND logic across all specified criteria:

- If `kind` is specified, the finding type must match.
- If `name` is specified, the finding name must match exactly.
- If `path_pattern` is specified, the finding path must contain it.
- If `port` or `port_range` is specified, the local port must match.
- If `process_pattern` is specified, the process name must contain it.

All specified criteria must pass. This prevents overly broad suppression -- for example, allowlisting a port only for a specific process, not all processes.

### Path Normalization

All path comparisons go through `_normalize_path()` which:

1. Converts backslashes to forward slashes
2. Collapses doubled slashes (from JSON escaping)
3. Converts to lowercase

This ensures consistent matching regardless of how paths are represented in collector output versus rule files.

---

## Adding New Rules

### Adding a Process Expectation

Edit `rules/process_expectations.json`. Add a new key with the exact process name:

```json
"yourprocess.exe": {
    "expected_signers": ["Vendor Name"],
    "expected_path_patterns": ["C:\\\\Program Files\\\\Vendor\\\\yourprocess.exe"],
    "expected_parents": ["services.exe"],
    "allow_null_path": false,
    "expected_max_instances": 1,
    "suspicious_indicators": ["wrong parent", "wrong path"],
    "notes": "Description of the process.",
    "severity_if_suspicious": "HIGH"
}
```

- Use double-escaped backslashes (`\\\\`) in path patterns since JSON requires one level and fnmatch requires another.
- Omit fields that do not apply (e.g., leave `expected_parents` as `[]` if many parents are valid).
- Set `allow_null_path` to `true` if the process path is commonly null when scanned without admin privileges.

### Adding a Persistence Expectation

Edit `rules/persistence_expectations.json`. Add to the appropriate section:

**Run key:**
```json
{"name": "MyApp", "value_pattern": "*MyApp*", "expected_signer": "Vendor", "notes": "Description"}
```

**Scheduled task:**
```json
{"name_pattern": "MyAppUpdate*", "action_pattern": "*MyApp*update*", "expected_signer": "Vendor", "notes": "Description"}
```

Both `name` and `value_pattern` / `action_pattern` use fnmatch syntax (case-insensitive).

### Adding a Network Indicator

Edit `rules/network_indicators.json`.

**New suspicious port:**
Add to `suspicious_ports.ports`:
```json
"12345": {"label": "Description of threat", "severity": "HIGH"}
```

**New DNS pattern:**
Add to `dns_suspicious_patterns.patterns`:
```json
{"id": "my_pattern_id", "description": "What it detects", "severity": "MEDIUM"}
```
Note: DNS pattern logic is implemented in `_classify_dns()` in engine.py, so a new pattern ID also requires a code change to evaluate it.

**New firewall check:**
Add to `firewall_expectations.checks`:
```json
{"profile": "ProfileName", "expected_enabled": true, "expected_default_inbound": "Block", "severity_if_wrong": "HIGH"}
```

### Adding a Security Config Check

Edit `rules/security_config.json`. Add a new keyed entry:

```json
"my_check_id": {
    "title": "Human-Readable Title",
    "query": "PowerShell command to evaluate the setting",
    "expected": {
        "FieldName": {"value": true, "description": "What the good state is"}
    },
    "severity_if_wrong": "HIGH",
    "notes": "Context for analysts."
}
```

The collector (`collect_security_config.py`) must also be updated to run this query and produce flags. The engine uses the `check_id` to look up `severity_if_wrong`.

### Adding a Service Expectation

Edit `rules/service_expectations.json`.

**System binary (Tier 1):**
Add to `binary_patterns`:
```json
"my_label": {
    "path_pattern": "*\\system32\\myservice.exe*",
    "reason": "Description of the system service"
}
```

**Vendor service (Tier 2):**
Add to `vendor_services`:
```json
"MyVendor*": {"vendor": "Vendor Name", "reason": "Service description"}
```
The key is an fnmatch pattern matched against the service name (case-insensitive).

### Adding a Task Heuristic

Edit `rules/task_heuristics.json`.

**Action red flag:**
Add to `action_red_flags.patterns`:
```json
{"id": "my_flag_id", "regex": "(?i)pattern", "description": "What it detects", "severity": "HIGH"}
```

**Task property red flag:**
Add to `task_properties_red_flags.rules`:
```json
{"id": "my_rule_id", "condition": "Human-readable condition", "context": "Why it matters", "severity": "MEDIUM"}
```
Note: Task property rules require corresponding evaluation logic in `classify_persistence()` in engine.py.

### Adding an Allowlist Entry

Allowlist entries are added through the `/triage` workflow and require user approval. The format:

```json
{
    "kind": "process",
    "name": "myapp.exe",
    "path_pattern": "program files/myvendor",
    "date_added": "2026-02-21",
    "reason": "Known vendor application, verified by signer",
    "sources": ["https://vendor.com/docs", "https://learn.microsoft.com/..."],
    "approved_by": "agent+user"
}
```

Required fields: `kind`, `date_added`, `reason`, `sources`, `approved_by`. At least one matching criterion (name, path_pattern, port, etc.) beyond kind is recommended to prevent overly broad suppression.
