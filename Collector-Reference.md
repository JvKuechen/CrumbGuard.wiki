# Collector Reference

CrumbGuard uses modular Python collector scripts that gather system data via PowerShell commands routed through `scripts/lib/runner.py`. Each collector outputs JSON to stdout following the standard schema defined in `scripts/lib/output.py`. This page documents every collector, what it collects, and how.

---

## Table of Contents

- [Output Schema](#output-schema)
- [collect_all.py (Orchestrator)](#collect_allpy-orchestrator)
- [collect_processes.py](#collect_processespy)
- [collect_persistence.py](#collect_persistencepy)
- [collect_network.py](#collect_networkpy)
- [collect_signatures.py](#collect_signaturespy)
- [collect_defender.py](#collect_defenderpy)
- [collect_security_config.py](#collect_security_configpy)
- [collect_services.py](#collect_servicespy)
- [collect_software.py](#collect_softwarepy)
- [collect_users.py](#collect_userspy)
- [collect_updates.py](#collect_updatespy)

---

## Output Schema

Every collector produces a JSON object with this structure:

```json
{
  "collector": "<collector_name>",
  "timestamp": "<ISO 8601 UTC>",
  "status": "ok | partial | error",
  "warnings": ["<non-fatal issue strings>"],
  "findings": [
    {
      "type": "<finding_type>",
      "data": { ... },
      "flags": ["<pre-flagged anomaly strings>"]
    }
  ]
}
```

- **type**: Category string used by the rules engine and `classify_scan.py` to route findings to the correct classifier.
- **data**: Raw collected data as a dict. Fields vary by collector.
- **flags**: Pre-flagged anomalies detected by the collector's own heuristics, before the rules engine runs. An empty list means no anomalies were detected at the collector level.

---

## collect_all.py (Orchestrator)

**Purpose:** Runs all collector scripts as subprocesses, combines their output into a single scan result, and writes it to both stdout and the `findings/` directory.

### Execution Order

Collectors run sequentially in this fixed order:

1. `collect_processes.py`
2. `collect_persistence.py`
3. `collect_network.py`
4. `collect_signatures.py`
5. `collect_defender.py`
6. `collect_security_config.py`
7. `collect_services.py`
8. `collect_software.py`
9. `collect_users.py`
10. `collect_updates.py`

### Timeout

Each collector subprocess has a **120-second timeout**. If a collector exceeds this, it is recorded as a failure with the warning "Timed out after 120s" and an empty findings list. The scan continues with remaining collectors.

### Error Handling

- If a collector script file is not found, it is recorded with status `"error"` and a warning.
- If a collector exits with a non-zero return code, or produces empty stdout, it is recorded as an error with up to 500 characters of stderr captured.
- If a collector produces invalid JSON, it is recorded as an error with the parse error message.
- The combined scan status is `"ok"` if all collectors succeed, or `"partial"` if any collector failed.

### Output Format

The combined output is a JSON object:

```json
{
  "scan_type": "full",
  "timestamp": "<ISO 8601 UTC>",
  "status": "ok | partial",
  "collectors_run": 10,
  "collectors_failed": 0,
  "total_findings": 0,
  "errors": ["<list of failed script names>"],
  "results": ["<array of individual collector outputs>"]
}
```

The combined scan is also written to `findings/scan_<timestamp>.json`.

### CLI Flags

- `--quiet` or `-q`: Suppresses JSON output to stdout (still writes to the findings file). Progress messages always go to stderr.

---

## collect_processes.py

**What it collects:** Enumerates all running processes with name, PID, parent PID, parent name, executable path, and command line. Pre-flags anomalies like processes in temp directories, svchost parent-chain violations, lsass parent mismatches, PID 4 masquerading, and name typosquatting.

### PowerShell Commands

```powershell
Get-CimInstance Win32_Process
| Select-Object Name, ProcessId, ParentProcessId, ExecutablePath, CommandLine
| ConvertTo-Json -Depth 3 -Compress
```

### Finding Types

| Type | Description |
|------|-------------|
| `process` | One finding per running process |

### Key Data Fields

| Field | Description |
|-------|-------------|
| `Name` | Process name (e.g., `svchost.exe`) |
| `ProcessId` | PID |
| `ParentProcessId` | Parent PID |
| `ParentName` | Resolved parent process name (added by collector via PID lookup) |
| `ExecutablePath` | Full path to the binary on disk (may be null for kernel/protected processes) |
| `CommandLine` | Full command line arguments |

### Pre-Flag Heuristics

- **No executable path**: Flagged unless the process is in the known null-path set (System, Idle, Registry, Memory Compression, Secure System, smss.exe, csrss.exe, wininit.exe, winlogon.exe, services.exe, lsass.exe, fontdrvhost.exe, LsaIso.exe, svchost.exe).
- **Temp/Downloads path**: Binary running from `\temp\`, `\tmp\`, `\appdata\local\temp\`, or `\downloads\`.
- **svchost.exe violations**: Parent is not services.exe, or missing `-k` flag in command line (when command line is available).
- **lsass.exe parent**: Parent is not wininit.exe.
- **System PID check**: System process with PID other than 4.
- **Name masquerading**: Detects typosquatting variants of svchost, lsass, csrss, and explorer (e.g., `svch0st`, `isass`, `exp1orer`).

### Admin Requirements

None. `Get-CimInstance Win32_Process` works without elevation, though `ExecutablePath` may be null for protected/kernel processes running under SYSTEM.

### Gotchas

- Kernel and protected processes (smss.exe, csrss.exe, lsass.exe, etc.) return null for `ExecutablePath` when queried without SYSTEM privileges. This is normal and handled by the `_KNOWN_NULL_PATH` set.
- `CommandLine` may also be null for protected processes, so the svchost `-k` flag check only fires when command line data is actually available.

---

## collect_persistence.py

**What it collects:** Enumerates persistence mechanisms aligned to Sysinternals Autoruns categories: registry Run keys, startup folders, scheduled tasks (non-Microsoft), WMI event subscriptions, AppInit_DLLs, IFEO debugger hijacks, Winlogon Shell/Userinit modifications, and BootExecute entries.

### PowerShell Commands

**Run Keys** (5 registry paths queried):
```powershell
# For each of: HKLM Run, HKLM RunOnce, HKLM Run (WOW64), HKCU Run, HKCU RunOnce
Get-ItemProperty '<reg_path>' -ErrorAction SilentlyContinue
# Properties parsed via PSObject.Properties, filtered to exclude PS* metadata
```

**Startup Folders** (2 locations):
```powershell
Get-ChildItem ($env:APPDATA + '\Microsoft\Windows\Start Menu\Programs\Startup') -ErrorAction SilentlyContinue
| Select-Object Name, FullName, LastWriteTime
| ConvertTo-Json -Depth 2 -Compress

Get-ChildItem ($env:ProgramData + '\Microsoft\Windows\Start Menu\Programs\StartUp') -ErrorAction SilentlyContinue
| Select-Object Name, FullName, LastWriteTime
| ConvertTo-Json -Depth 2 -Compress
```

**Scheduled Tasks** (non-Microsoft only):
```powershell
Get-ScheduledTask
| Where-Object {$_.TaskPath -notlike '\Microsoft\*'}
| ForEach-Object { ... TaskName, TaskPath, State, Actions, Principal ... }
| ConvertTo-Json -Depth 3 -Compress
```

**WMI Event Subscriptions** (3 classes):
```powershell
# For each of: __EventFilter, __EventConsumer, __FilterToConsumerBinding
Get-CimInstance -Namespace root/subscription -ClassName <class>
-ErrorAction SilentlyContinue
| Select-Object * | ConvertTo-Json -Depth 3 -Compress
```

**AppInit_DLLs** (2 registry paths):
```powershell
Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows' -ErrorAction SilentlyContinue
| Select-Object AppInit_DLLs, LoadAppInit_DLLs
| ConvertTo-Json -Compress

# Also checks WOW6432Node variant
```

**IFEO (Image File Execution Options)**:
```powershell
Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options'
-ErrorAction SilentlyContinue
| ForEach-Object { ... check for Debugger property ... }
| ConvertTo-Json -Depth 2 -Compress
```

**Winlogon Shell/Userinit**:
```powershell
Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
| Select-Object Shell, Userinit
| ConvertTo-Json -Compress
```

**BootExecute**:
```powershell
Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager'
| Select-Object BootExecute
| ConvertTo-Json -Compress
```

### Finding Types

| Type | Description |
|------|-------------|
| `persistence_run_key` | Registry Run/RunOnce key entry |
| `persistence_startup_folder` | File in a startup folder |
| `persistence_scheduled_task` | Non-Microsoft scheduled task |
| `persistence_wmi` | WMI event subscription (filter, consumer, or binding) |
| `persistence_appinit` | Non-empty AppInit_DLLs or LoadAppInit_DLLs enabled |
| `persistence_ifeo` | IFEO Debugger key set (image hijack) |
| `persistence_winlogon` | Modified Winlogon Shell or Userinit |
| `persistence_boot_execute` | Non-default BootExecute entry |

### Key Data Fields

All persistence findings include a `subtype` field matching the persistence category. Additional fields vary:

- **run_key**: `source`, `registry_path`, `name`, `value`
- **startup_folder**: `source`, `name`, `path`, `last_modified`
- **scheduled_task**: `name`, `path`, `state`, `Actions`, `principal`
- **wmi_subscription**: `wmi_class`, `data`
- **appinit_dlls**: `registry_path`, `AppInit_DLLs`, `LoadAppInit_DLLs`
- **ifeo**: `target`, `debugger`
- **winlogon**: `Shell`, `Userinit`
- **boot_execute**: `BootExecute` (list of values)

### Pre-Flag Heuristics

- **Run keys**: Temp/AppData/Downloads paths, script file extensions (.vbs, .js, .ps1, .bat, .cmd, .hta, .wsf), encoded/eval commands (encodedcommand, iex, invoke-expression).
- **Startup folder**: Script files or raw executables directly in the startup folder.
- **Scheduled tasks**: LOLBin execution (powershell, cmd, wscript, cscript, mshta, rundll32, regsvr32, certutil, bitsadmin), encoded/hidden execution, URLs in actions, temp directory execution, root-path tasks, SYSTEM principal on non-Microsoft tasks.
- **WMI**: Any WMI event subscription is flagged (uncommon on consumer workstations).
- **AppInit_DLLs**: Non-empty AppInit_DLLs value, or LoadAppInit_DLLs enabled.
- **IFEO**: Any Debugger key is flagged as a hijack.
- **Winlogon**: Shell is not `explorer.exe`, or Userinit is missing `userinit.exe` or has extra comma-separated entries.
- **BootExecute**: Any entry other than the default `autocheck autochk *`.

### Admin Requirements

None for registry reads. Scheduled task enumeration via `Get-ScheduledTask` works without elevation for visible tasks.

### Gotchas

- `Get-ScheduledTask` filters out `\Microsoft\*` tasks to reduce noise, but a malicious task placed under a custom path like `\Microsoft-Update\` would still be captured.
- WMI event subscription queries require the `root/subscription` namespace, which is always available but may return empty results if no subscriptions exist (normal for consumer systems).
- The Run key collector uses a custom `|SPLIT|` delimiter to separate name-value pairs because PowerShell property names/values can contain most characters.

---

## collect_network.py

**What it collects:** Enumerates established TCP connections (with process name resolution), TCP listeners, DNS client cache entries, and firewall profile status. Pre-flags suspicious ports, unexpected listeners, suspicious DNS entries, and disabled firewall profiles.

### PowerShell Commands

**PID-to-process map**:
```powershell
Get-CimInstance Win32_Process
| Select-Object ProcessId, Name
| ConvertTo-Json -Depth 2 -Compress
```

**Established TCP connections**:
```powershell
Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue
| Select-Object LocalAddress, LocalPort, RemoteAddress, RemotePort, OwningProcess, State
| ConvertTo-Json -Depth 2 -Compress
```

**TCP listeners**:
```powershell
Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue
| Select-Object LocalAddress, LocalPort, OwningProcess
| ConvertTo-Json -Depth 2 -Compress
```

**DNS cache**:
```powershell
Get-DnsClientCache -ErrorAction SilentlyContinue
| Select-Object Entry, RecordName, Data, TimeToLive
| ConvertTo-Json -Depth 2 -Compress
```

**Firewall profiles**:
```powershell
Get-NetFirewallProfile
| Select-Object Name, Enabled, DefaultInboundAction, DefaultOutboundAction
| ConvertTo-Json -Depth 2 -Compress
```

### Finding Types

| Type | Description |
|------|-------------|
| `network_connection` | Established TCP connection |
| `network_listener` | Listening TCP socket |
| `network_dns` | DNS cache entry (only emitted if flags are present) |
| `network_firewall` | Firewall profile status |

### Key Data Fields

- **network_connection**: `LocalAddress`, `LocalPort`, `RemoteAddress`, `RemotePort`, `OwningProcess`, `State`, `ProcessName` (resolved from PID map)
- **network_listener**: `LocalAddress`, `LocalPort`, `OwningProcess`, `ProcessName`, `State` (always "Listen")
- **network_dns**: `Entry`, `RecordName`, `Data`, `TimeToLive`
- **network_firewall**: `Name`, `Enabled`, `DefaultInboundAction`, `DefaultOutboundAction`

### Pre-Flag Heuristics

- **Connections**: Connections to known suspicious ports (4444, 5555, 1337, 6667-6669, 9050-9051, 9150, 31337, 12345). System processes (svchost, services, lsass, csrss) connecting to ports above 10000. Loopback connections (127.0.0.1, ::1) are always skipped.
- **Listeners**: Non-system processes listening on all interfaces (0.0.0.0 or ::) on ports above 1024. System listener processes (system, svchost.exe, services.exe, lsass.exe, lsm.exe, wininit.exe) are skipped. Listening on a known suspicious port.
- **DNS**: Suspicious TLDs (.top, .xyz, .tk, .ml, .ga, .cf, .gq, .buzz, .club), Tor-related domains (.onion, torproject), high-entropy subdomains (segments longer than 20 characters with 15+ alphanumeric characters).
- **Firewall**: Profile disabled, or default inbound action set to Allow (should be Block).

### Admin Requirements

None for basic queries. `Get-DnsClientCache` works without elevation.

### Gotchas

- DNS cache entries are only emitted as findings when they have flags. Clean DNS entries are silently discarded to reduce noise.
- The firewall `Enabled` field may be an int (1/2), bool, or string depending on the PowerShell version. The collector handles all representations.
- `DefaultInboundAction` may be a .NET enum integer (2=Block, 4=Allow) or a string ("Block"/"Allow") depending on the system.
- The `_SYSTEM_LISTENER_PROCS` set must be kept in sync with the identical set in `scripts/lib/engine.py`.

---

## collect_signatures.py

**What it collects:** Computes SHA256 hashes and retrieves Authenticode signature status for every unique executable path among running processes. This is the input for the hash lookup pipeline (`lookup_hashes.py`).

### PowerShell Commands

A single batched pipeline:
```powershell
$paths = (Get-CimInstance Win32_Process
| Where-Object { $_.ExecutablePath }
| Select-Object -ExpandProperty ExecutablePath -Unique);
$results = @();
foreach ($p in $paths) {
  if (Test-Path -LiteralPath $p -PathType Leaf) {
    try {
      $h = (Get-FileHash -LiteralPath $p -Algorithm SHA256 -ErrorAction Stop).Hash;
      $sig = Get-AuthenticodeSignature -LiteralPath $p -ErrorAction SilentlyContinue;
      $signer = '';
      $status = 'Unknown';
      if ($sig) {
        $status = $sig.Status.ToString();
        if ($sig.SignerCertificate) {
          $signer = $sig.SignerCertificate.Subject
        }
      };
      $results += [PSCustomObject]@{
        Path=$p; SHA256=$h;
        SignerSubject=$signer; SignerStatus=$status
      }
    } catch {
      $results += [PSCustomObject]@{
        Path=$p; SHA256='ERROR';
        SignerSubject=''; SignerStatus='AccessDenied'
      }
    }
  }
};
$results | ConvertTo-Json -Depth 3 -Compress
```

### Finding Types

| Type | Description |
|------|-------------|
| `signature` | One finding per unique executable path |

### Key Data Fields

| Field | Description |
|-------|-------------|
| `path` | Full path to the binary |
| `sha256` | SHA256 hash of the file, or `"ERROR"` if access was denied |
| `signer_name` | Extracted CN from the X.509 subject (e.g., "Microsoft Windows") |
| `signer_subject` | Full X.509 signer subject string |
| `signer_status` | Authenticode status: Valid, NotSigned, HashMismatch, Unknown, AccessDenied, etc. |

### Pre-Flag Heuristics

- **Access denied**: SHA256 is "ERROR" (could not read the file).
- **Not signed**: Binary has no Authenticode signature.
- **Hash mismatch**: Signature exists but the file hash does not match (possible tampering).
- **Unusual status**: Any signer status not in the expected set (Valid, NotSigned, Unknown, AccessDenied, UnknownError).
- **Unsigned in system directory**: Unsigned binary located in `Windows\System32` or `Windows\SysWOW64`.

### Admin Requirements

None, but access-denied errors will occur for protected binaries that the current user cannot read. These are recorded with `SHA256='ERROR'` and `SignerStatus='AccessDenied'`.

### Gotchas

- The PowerShell command uses a **120-second timeout** (passed via `run_ps_json(cmd, timeout=120)`) because signature collection for 50-150 unique binaries can be slow.
- Uses `-LiteralPath` throughout to handle paths containing square brackets or other special characters.
- The `_extract_cn()` helper parses the `CN=` field from X.509 subject strings. If no CN is found, it falls back to the full subject string.
- Only unique executable paths are processed (deduplicated by `Select-Object -Unique`), so multiple instances of the same binary (e.g., multiple svchost.exe) only generate one signature finding.

---

## collect_defender.py

**What it collects:** Queries Windows Defender status (real-time protection, behavior monitoring, IOAV, NIS, antivirus enabled), signature currency (age in days), and recent threat detections from `Get-MpThreat`.

### PowerShell Commands

**Defender status**:
```powershell
Get-MpComputerStatus
| Select-Object RealTimeProtectionEnabled, BehaviorMonitorEnabled,
  IoavProtectionEnabled, NISEnabled, AntivirusEnabled, AMRunningMode,
  AntivirusSignatureLastUpdated, AntispywareSignatureLastUpdated,
  AntivirusSignatureAge, AntispywareSignatureAge
| ConvertTo-Json -Depth 3 -Compress
```

**Recent threats**:
```powershell
Get-MpThreat -ErrorAction SilentlyContinue
| Select-Object ThreatName, ThreatID, IsActive, StatusID, SeverityID,
  InitialDetectionTime, LastThreatStatusChangeTime, Resources
| ConvertTo-Json -Depth 4 -Compress
```

### Finding Types

| Type | Description |
|------|-------------|
| `security_config_defender` | Defender protection status (one finding) |
| `security_config_defender_signatures` | Signature age check (one finding) |
| `defender_threat` | One finding per detected threat |
| `defender_threat_summary` | Summary when no threats exist (threat_count=0) |

### Key Data Fields

- **security_config_defender**: `RealTimeProtectionEnabled`, `BehaviorMonitorEnabled`, `IoavProtectionEnabled`, `NISEnabled`, `AntivirusEnabled`, `AMRunningMode`
- **security_config_defender_signatures**: `AntivirusSignatureAge`, `AntispywareSignatureAge`, `AntivirusSignatureLastUpdated`, `AntispywareSignatureLastUpdated`
- **defender_threat**: `ThreatName`, `ThreatID`, `IsActive`, `StatusID`, `SeverityID`, `InitialDetectionTime`, `LastThreatStatusChangeTime`, `Resources`

### Pre-Flag Heuristics

- **Status checks**: Flags if any of RealTimeProtectionEnabled, BehaviorMonitorEnabled, IoavProtectionEnabled, or AntivirusEnabled is False. Flags non-normal `AMRunningMode` (e.g., passive mode when a third-party AV is primary).
- **Signature age**: Flags if antivirus or antispyware signatures are older than 3 days.
- **Threats**: Flags active threats (`IsActive=true`). Flags high-severity threats (SeverityID >= 4; scale: 1=Low, 2=Medium, 4=High, 5=Severe).

### Admin Requirements

`Get-MpComputerStatus` and `Get-MpThreat` may require elevation on some configurations. The collector handles failures gracefully with warnings.

### Gotchas

- If Defender is not the primary antivirus (e.g., a third-party AV is installed), `Get-MpComputerStatus` may report passive mode or some features as disabled. This is expected behavior, not a compromise indicator.
- `Get-MpThreat` returns empty when no threats have been detected, which the collector represents as a `defender_threat_summary` finding with `threat_count: 0`.
- Signature age values (`AntivirusSignatureAge`, `AntispywareSignatureAge`) are integers representing days, provided directly by the Defender API.

---

## collect_security_config.py

**What it collects:** Runs a battery of security hardening checks defined in `rules/security_config.json`, compares actual system values against expected baselines, and flags deviations. Checks cover UAC, Defender real-time protection, Defender signature currency, firewall profiles, SMBv1, RDP, PowerShell execution policy and logging, Secure Boot, Credential Guard/VBS, LSA Protection (RunAsPPL), auto-admin logon, guest account status, and Windows Update patch currency.

### PowerShell Commands

Commands are data-driven from `rules/security_config.json`. Each check has a `query` field. Examples:

```powershell
# UAC
Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
| Select-Object EnableLUA, ConsentPromptBehaviorAdmin, ConsentPromptBehaviorUser, PromptOnSecureDesktop
| ConvertTo-Json

# SMBv1
Get-SmbServerConfiguration | Select-Object EnableSMB1Protocol | ConvertTo-Json

# Secure Boot (special-cased)
Confirm-SecureBootUEFI

# LSA Protection
Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -Name RunAsPPL -ErrorAction SilentlyContinue
| Select-Object RunAsPPL | ConvertTo-Json

# Credential Guard
Get-CimInstance -ClassName Win32_DeviceGuard -Namespace root\Microsoft\Windows\DeviceGuard
-ErrorAction SilentlyContinue
| Select-Object VirtualizationBasedSecurityStatus, SecurityServicesRunning | ConvertTo-Json
```

The full list of 15 checks and their queries is in `rules/security_config.json`.

### Finding Types

| Type | Description |
|------|-------------|
| `security_config` | One finding per check, with the check result and any deviations |

### Key Data Fields

| Field | Description |
|-------|-------------|
| `check_id` | Identifier from the rules file (e.g., `uac`, `smb_v1`, `secure_boot`) |
| `title` | Human-readable check title |
| `status` | `"checked"` or `"error"` (if the query failed) |
| `result` | Actual values returned by the query |
| `expected` | Expected values from the rules file |

### Checks Defined in security_config.json

| Check ID | Title | Severity if Wrong |
|----------|-------|-------------------|
| `uac` | User Account Control | CRITICAL |
| `defender_realtime` | Windows Defender Real-Time Protection | CRITICAL |
| `defender_signatures` | Defender Signature Currency | HIGH |
| `firewall` | Windows Firewall Status | CRITICAL |
| `smb_v1` | SMBv1 Protocol (should be disabled) | CRITICAL |
| `rdp_status` | Remote Desktop Protocol | HIGH |
| `rdp_nla` | RDP Network Level Authentication | HIGH |
| `powershell_execution_policy` | PowerShell Execution Policy | MEDIUM |
| `powershell_logging` | PowerShell Script Block Logging | MEDIUM |
| `secure_boot` | Secure Boot Status | HIGH |
| `credential_guard` | Credential Guard / VBS | MEDIUM |
| `lsa_protection` | LSA Protection (RunAsPPL) | HIGH |
| `auto_admin_logon` | Automatic Admin Logon | CRITICAL |
| `guest_account` | Guest Account Status | HIGH |
| `windows_update_age` | Windows Update Patch Currency | HIGH |

### Pre-Flag Heuristics

Flags are generated by comparing actual values to expected values. Special evaluation logic exists for:

- **Firewall**: Checks all three profiles (Domain, Private, Public) are enabled with inbound=Block.
- **Defender signatures**: Parses PowerShell `/Date(timestamp)/` format and checks age against 3-day max.
- **Windows Update age**: Checks most recent hotfix is within 45 days.
- **PowerShell execution policy**: Checks for Unrestricted or Bypass at MachinePolicy or LocalMachine scope.
- **Credential Guard**: Checks VirtualizationBasedSecurityStatus=2 (running) and SecurityServicesRunning includes 1 (Credential Guard).
- **Secure Boot**: Special-cased because `Confirm-SecureBootUEFI` returns a bare boolean.
- **Generic checks**: For all other checks, each expected key-value pair is compared against the actual result.

### Admin Requirements

Some checks require elevation:
- `Confirm-SecureBootUEFI` may require admin.
- `Get-SmbServerConfiguration` may require admin.
- The collector records failed queries as warnings and still emits a finding with `status: "error"`.

### Gotchas

- `Confirm-SecureBootUEFI` returns a bare boolean, not JSON. The collector wraps it in a try/catch that produces `{SecureBoot: true/false}`.
- PowerShell dates in `/Date(timestamp)/` format include milliseconds and optional timezone offset (e.g., `/Date(1708300000000+0000)/`). The collector's `_parse_date_age_days()` handles both formats plus ISO 8601 strings.
- Firewall queries return multiple objects (one per profile), which the collector keeps as a list rather than collapsing.
- Credential Guard availability depends on Windows edition (Enterprise/Education or Win 11 22H2+ Pro). Query failure on unsupported editions is normal.

---

## collect_services.py

**What it collects:** Enumerates all Windows services with name, display name, state, start mode, binary path, and service account. Pre-flags suspicious binary locations, unquoted service paths, high-entropy service names, and SYSTEM services with binaries in user profiles.

### PowerShell Commands

```powershell
Get-CimInstance Win32_Service
| Select-Object Name, DisplayName, State, StartMode, PathName, StartName, Description
| ConvertTo-Json -Depth 3 -Compress
```

This command uses a **60-second timeout**.

### Finding Types

| Type | Description |
|------|-------------|
| `service` | One finding per Windows service |

### Key Data Fields

| Field | Description |
|-------|-------------|
| `Name` | Service short name |
| `DisplayName` | Human-readable service name |
| `State` | Running, Stopped, etc. |
| `StartMode` | Auto, Manual, Disabled, Boot, System |
| `PathName` | Full service binary path with arguments |
| `StartName` | Service account (LocalSystem, NT AUTHORITY\LocalService, etc.) |
| `Description` | Service description text |

### Pre-Flag Heuristics

- **Suspicious binary location**: Service binary in `/temp/`, `/tmp/`, `/appdata/local/temp/`, `/downloads/`, or `/desktop/`.
- **SYSTEM service in user profile**: Service running as LocalSystem with binary under `/users/` but not under `/windows/`.
- **Unquoted service path**: Binary path is not quoted, and the directory portion of the path contains spaces. This is a known privilege escalation vector where an attacker places a binary at an intermediate path segment.
- **High-entropy service name**: Shannon entropy above 4.2 bits for service names 8+ characters long (after stripping Windows per-user suffixes like `_1a2b3c` and version number suffixes). Random-looking service names are a malware indicator.
- **No binary path**: Running service with no `PathName` value, unless it is a known DLL-hosted service (LSM, gpsvc, ProfSvc, Schedule).

### Admin Requirements

None. `Get-CimInstance Win32_Service` works without elevation.

### Gotchas

- The collector includes an extensive `_KNOWN_SERVICE_PREFIXES` list (100+ prefixes) used by the rules engine to reduce noise from known Microsoft services.
- The `_extract_binary_path()` helper handles both quoted and unquoted paths, and attempts to separate the binary path from command-line arguments. For unquoted paths, it reassembles space-separated segments until it encounters what looks like a flag argument (starting with `-` or `/`).
- The Shannon entropy threshold of 4.2 was chosen to flag random strings like `a8f3b2c9d1e5` while allowing normal service names. Per-user service suffixes (e.g., `_1a2b3c`) and version number suffixes are stripped before the entropy calculation.

---

## collect_software.py

**What it collects:** Builds an installed software inventory for CVE matching. Sources: registry uninstall keys (HKLM + HKCU, 64-bit + 32-bit), Windows OS version/build, and high-value runtime versions (Python, .NET, Java, Node.js, Git) via passive registry discovery.

### PowerShell Commands

**Windows OS version**:
```powershell
[PSCustomObject]@{
  ProductName = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').ProductName;
  DisplayVersion = (...).DisplayVersion;
  CurrentBuild = (...).CurrentBuild;
  UBR = (...).UBR;
  EditionID = (...).EditionID;
  BuildLabEx = (...).BuildLabEx
} | ConvertTo-Json -Compress
```

**Registry uninstall keys** (3 paths in one query):
```powershell
$paths = @(
  'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
  'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*',
  'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'
);
# Get-ItemProperty, filter to items with DisplayName, deduplicate by DisplayName
```

This command uses a **30-second timeout**.

**Runtimes** (passive registry discovery):
```powershell
# Python: HKLM:\SOFTWARE\Python\PythonCore\*\InstallPath
# .NET: HKLM:\SOFTWARE\dotnet\Setup\InstalledVersions\x64\sharedhost
# Node.js: HKLM:\SOFTWARE\Node.js
# Java: HKLM:\SOFTWARE\JavaSoft\Java Runtime Environment
# Git: HKLM:\SOFTWARE\GitForWindows (CurrentVersion property)
```

This command uses a **15-second timeout**.

### Finding Types

| Type | Description |
|------|-------------|
| `software_os` | Windows OS version and build information |
| `software_installed` | Application from registry uninstall keys |
| `software_runtime` | High-value runtime (Python, .NET, Java, Node.js, Git) |

### Key Data Fields

- **software_os**: `ProductName`, `DisplayVersion`, `CurrentBuild`, `UBR`, `EditionID`, `BuildLabEx`, `version` (computed as `CurrentBuild.UBR`), `software_type` ("os"), `vendor` ("Microsoft"), `name` (corrected product name)
- **software_installed**: `name`, `version`, `vendor`, `install_date`, `install_location`, `software_type` ("application")
- **software_runtime**: `name`, `version`, `vendor`, `software_type` ("runtime")

### Pre-Flag Heuristics

None. This collector does not pre-flag findings. Its output is consumed by the CVE pipeline (`cpe_mapper.py` -> `nvd_sync.py` -> `cve_scan.py`).

### Admin Requirements

None for registry reads.

### Gotchas

- **Does NOT use `Win32_Product`**. The WMI `Win32_Product` class triggers MSI reconfiguration on every query, which is extremely slow and can have side effects. Registry uninstall keys are the preferred source.
- **Windows 11 detection**: The Windows registry reports `"Windows 10 Pro"` even on Windows 11 systems. The collector corrects this by checking if `CurrentBuild >= 22000` (the Windows 11 threshold) and replacing "10" with "11" in the product name.
- **Passive runtime discovery**: Runtime versions are read from registry keys and file metadata only. The collector never executes binaries like `python --version` because a trojaned binary earlier in PATH could produce arbitrary output, violating the read-only principle.
- **Deduplication**: Registry software entries are deduplicated by `(name.lower(), version)` to avoid double-counting 64-bit and 32-bit installs. System components (`SystemComponent=1`) are also filtered out.

---

## collect_users.py

**What it collects:** Enumerates local user accounts with status, last logon, and password requirements. Also enumerates Administrators group membership. Pre-flags enabled built-in accounts that should be disabled, accounts without passwords, dormant accounts, and unexpected admin group members.

### PowerShell Commands

**Local users**:
```powershell
Get-LocalUser
| Select-Object Name, Enabled, LastLogon, PasswordRequired, PasswordLastSet, Description, SID
| ConvertTo-Json -Depth 3 -Compress
```

**Administrators group members**:
```powershell
Get-LocalGroupMember -Group 'Administrators' -ErrorAction SilentlyContinue
| Select-Object Name, ObjectClass, PrincipalSource
| ConvertTo-Json -Depth 3 -Compress
```

### Finding Types

| Type | Description |
|------|-------------|
| `user_account` | One finding per local user account |
| `user_admin_group` | Administrators group membership summary (one finding) |

### Key Data Fields

- **user_account**: `Name`, `Enabled`, `LastLogon`, `PasswordRequired`, `PasswordLastSet`, `Description`, `SID`
- **user_admin_group**: `group` ("Administrators"), `member_count`, `members` (array of member objects with Name, ObjectClass, PrincipalSource)

### Pre-Flag Heuristics

- **Built-in accounts**: Flags if `Guest`, `DefaultAccount`, or `WDAGUtilityAccount` is enabled (these should be disabled).
- **No password required**: Flags enabled accounts where `PasswordRequired` is False.
- **Dormant accounts**: Flags enabled accounts whose last logon was more than 90 days ago.
- **Admin group**: Flags unexpected accounts in the Administrators group (any user not named "administrator"). Flags groups nested inside the Administrators group. Flags if the Administrators group has more than 3 members.

### Admin Requirements

`Get-LocalUser` and `Get-LocalGroupMember` work without elevation for local accounts.

### Gotchas

- `LastLogon` comes as a PowerShell `/Date(timestamp)/` string from PS 5.1 or ISO 8601 from PS 7. The collector's `_logon_age_days()` handles both formats.
- The `EXPECTED_ADMINS` set only contains `"administrator"` (lowercase). All other accounts in the Administrators group are flagged for review. The user can whitelist legitimate admin accounts via the triage workflow.
- `DOMAIN\user` format is handled by extracting just the username portion via `rsplit("\\", 1)[-1]`.

---

## collect_updates.py

**What it collects:** Enumerates installed Windows hotfixes (KB articles) via `Get-HotFix` and checks patch currency. Reports individual KBs and a summary finding with the age of the most recent patch.

### PowerShell Commands

```powershell
Get-HotFix
| Select-Object HotFixID, Description, InstalledBy, InstalledOn
| Sort-Object InstalledOn -Descending
| ConvertTo-Json -Depth 3 -Compress
```

### Finding Types

| Type | Description |
|------|-------------|
| `update_hotfix` | One finding per installed hotfix |
| `update_summary` | Patch currency summary with age of newest patch |

### Key Data Fields

- **update_hotfix**: `HotFixID`, `Description`, `InstalledBy`, `InstalledOn`
- **update_summary**: `hotfix_count`, `kb_ids` (list of all KB IDs), `newest_kb`, `newest_age_days`, `status`

### Pre-Flag Heuristics

- **Stale patching**: Flags if the most recent hotfix is older than 60 days (the `STALE_THRESHOLD_DAYS` constant).

### Admin Requirements

None. `Get-HotFix` works without elevation.

### Gotchas

- `InstalledOn` dates come in `/Date(timestamp)/` format from PS 5.1 and ISO 8601 from PS 7. The collector's `_date_age_days()` handles both.
- `Get-HotFix` only returns OS-level hotfixes (cumulative updates, security patches). It does not include application updates or .NET patches installed via separate mechanisms.
- The 60-day stale threshold is more lenient than the 45-day threshold used by `collect_security_config.py`'s `windows_update_age` check. Both checks exist because they serve different purposes: the security config check is a hardening baseline, while this collector provides the full KB inventory for CVE cross-referencing.
- KB IDs from this collector are used downstream for Windows CVE cross-referencing to determine which vulnerabilities have been patched.
