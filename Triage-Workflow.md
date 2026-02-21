# Triage Workflow

Triage is the process of reviewing UNKNOWN findings -- items the rules engine could not classify as either KNOWN_GOOD or KNOWN_BAD. The agent reviews these findings, gathers evidence, and presents a recommendation to the user for approval.

This page documents when triage happens, what evidence is required, how whitelisting decisions are made, and when to escalate instead of triaging.

---

## Table of Contents

1. [When Triage Happens](#when-triage-happens)
2. [Evidence Requirements](#evidence-requirements)
3. [Verification Step](#verification-step)
4. [Rollback Step](#rollback-step)
5. [Whitelisting Decision](#whitelisting-decision)
6. [Escalation Triggers](#escalation-triggers)
7. [Step-by-Step Example](#step-by-step-example)

---

## When Triage Happens

Triage occurs after the classification pipeline (`collect_all.py` -> `classify_scan.py`) produces findings with an `UNKNOWN` verdict. The pipeline runs three passes:

1. **Per-finding classification** -- `engine.classify_finding()` evaluates each finding against rules and the allowlist.
2. **Instance count validation** -- singleton processes (lsass.exe, services.exe, etc.) with `expected_max_instances` are checked for duplicates (MITRE T1036, process masquerading).
3. **Signature cross-reference** -- processes classified KNOWN_GOOD in pass 1 are re-checked against signature data. If the binary is unsigned or has an unexpected signer, the verdict is escalated.

After these passes, any finding still carrying an UNKNOWN verdict is queued for triage. Common sources of UNKNOWN findings:

- **Processes not in expectations.** Third-party applications (browsers, VPN clients, game launchers) are not in `process_expectations.json` and fall through to UNKNOWN.
- **Third-party signatures.** Valid Authenticode signatures from non-Microsoft signers are UNKNOWN/INFO -- the signer is a positive signal but not sufficient for auto-approval.
- **Vendor services.** Services matching vendor patterns in `service_expectations.json` are UNKNOWN/INFO. They need signer verification for full KNOWN_GOOD status.
- **Network findings with no strong signal.** Listeners and connections that do not hit any suspicious-port or pattern rule default to UNKNOWN/INFO.

The `/triage` skill reviews these findings and presents recommendations. The `/audit` skill also incorporates triage when generating the final report.

---

## Evidence Requirements

Before proposing to whitelist any item, two or more independent sources must be cited. Acceptable source categories:

| Source | Examples |
|--------|----------|
| Microsoft Learn | Process documentation, service descriptions, registry reference |
| MITRE ATT&CK | Technique pages that explain the legitimate use of a process or persistence mechanism |
| CISA | Advisories, known-exploited vulnerability catalog |
| Vendor documentation | Official docs from the software vendor (installation guides, FAQ, security pages) |
| Sysinternals documentation | Process descriptions from Mark Russinovich's utilities documentation |

### What Qualifies as Evidence

- The item is **signed by a known vendor** with a valid Authenticode signature.
- The item **matches a known install pattern** -- it is in the expected directory, with the expected parent process, using the expected command-line arguments.
- The item's behavior is **documented** by the vendor or by Microsoft as part of normal operation.

### What Does NOT Qualify

- A single source (one URL is not enough).
- "I have seen this before" without a reference.
- Forum posts or Stack Overflow answers (these are not authoritative sources for security decisions).
- The absence of negative reports ("no one says it is malware" is not evidence that it is safe).

---

## Verification Step

Every triage recommendation must include a specific command or action the user can run to independently confirm the finding is legitimate. The verification step must be:

1. **Concrete** -- an actual command, not "check if it looks right."
2. **Read-only** -- it must not modify system state.
3. **Targeted** -- it verifies the specific item in question, not a general category.

### Common Verification Patterns

**Verify a process signer:**

```
python scripts/collect_signatures.py | python -m json.tool
```

Check that the process binary has a valid Authenticode signature from the expected vendor.

**Verify a process parent chain:**

```
python scripts/collect_processes.py | python -m json.tool
```

Confirm the process has the expected parent (e.g., `services.exe` for service-hosted processes).

**Verify a service binary path:**

Check that the service binary exists at the expected path and is signed:

```
python scripts/collect_services.py | python -m json.tool
```

**Verify a persistence entry:**

```
python scripts/collect_persistence.py | python -m json.tool
```

Confirm the Run key or scheduled task points to a signed binary in the expected vendor directory.

**Verify a network listener owner:**

```
python scripts/collect_network.py | python -m json.tool
```

Confirm which process owns the port and whether it matches the expected application.

---

## Rollback Step

Every triage recommendation must include a rollback or remediation step -- what to do if the item turns out to be malicious. This step is presented as a recommendation to the user, never executed automatically.

CrumbGuard is strictly read-only and will never perform remediation actions itself.

### Common Rollback Patterns

| Finding Type | Rollback Approach |
|-------------|-------------------|
| Process | Terminate the process, quarantine the binary, investigate parent chain |
| Persistence (Run key) | Delete the registry value, quarantine the referenced binary |
| Persistence (Scheduled task) | Disable or delete the task, quarantine the action binary |
| Service | Stop and disable the service, quarantine the binary, reset to manual start |
| Network listener | Identify and stop the owning process, block the port in firewall |

The rollback step gives the user a concrete action path if their investigation reveals the item is not legitimate after all.

---

## Whitelisting Decision

The decision to add an item to the allowlist follows a strict protocol:

1. The agent presents the finding with evidence (2+ sources, verification step, rollback step).
2. The agent proposes an allowlist entry with all required fields (`kind`, `name`/`path_pattern`/etc., `date_added`, `reason`, `sources`, `approved_by`).
3. The user reviews the evidence and the proposed entry.
4. The user explicitly confirms or rejects the addition.
5. If confirmed, the entry is added to `rules/allowlist.json` with `approved_by` set to `"agent+user"`.

### Rules

- **Never auto-whitelist.** The agent must not add entries to the allowlist without user confirmation, regardless of confidence level.
- **Signed + known install pattern.** An item may be whitelisted only if it is signed by a known vendor AND matches a known install pattern. Unsigned items should not be whitelisted.
- **Scoped entries.** Entries should be as narrow as possible. Use `kind` + `name` + `path_pattern` together. Avoid kind-only or port-only entries for high-value kinds (see [[Allowlist Reference]] for safety guards).
- **If uncertain, do not whitelist.** If evidence suggests the item is benign but cannot be fully confirmed, set the verdict to UNKNOWN with severity LOW or INFO and let the user decide. Not every UNKNOWN finding needs to be whitelisted -- some are simply informational.

---

## Escalation Triggers

Some findings must NOT be triaged. If any of the following conditions are true, the agent must stop the triage workflow immediately and present the findings to the user for manual investigation:

| Trigger | Why |
|---------|-----|
| Item is actively communicating with external IPs | Possible C2 (command and control) channel. Needs immediate network forensics, not triage. |
| Item is modifying other processes or system files | Possible code injection or file tampering. Active compromise indicator. |
| Item matches known malware signatures or IOC patterns | Threat intelligence hit. Should be treated as confirmed threat, not triaged as unknown. |
| Defender is disabled and cannot be explained | Security tooling disabled is a strong compromise indicator, especially if no allowlist entry explains it. |
| Multiple suspicious findings correlate | New persistence mechanism + new network listener + new unsigned process appearing together suggests coordinated compromise. |

### Escalation Format

When escalating, present:

1. What was found (finding type, name, path, relevant data).
2. Why it triggered escalation (which trigger condition matched).
3. What the user should investigate (specific questions to answer).
4. Do NOT attempt to classify, whitelist, or dismiss the finding.

---

## Step-by-Step Example

This example walks through triaging an unknown process finding from start to finish.

### 1. The Finding

After running `/audit`, the classification pipeline produces this UNKNOWN finding:

```json
{
    "type": "process",
    "data": {
        "Name": "CorsairGamingAudioConfig.exe",
        "ExecutablePath": "C:\\Program Files\\Corsair\\CORSAIR iCUE 5 Software\\CorsairGamingAudioConfig.exe",
        "ParentName": "CorsairService.exe",
        "CommandLine": "\"C:\\Program Files\\Corsair\\CORSAIR iCUE 5 Software\\CorsairGamingAudioConfig.exe\"",
        "PID": 9284
    },
    "flags": [],
    "verdict": "UNKNOWN",
    "severity": "INFO",
    "reasons": ["not in process expectations"]
}
```

The process is not in `process_expectations.json` (which only covers core Windows processes), so it falls through to UNKNOWN.

### 2. Gather Evidence

Check two or more sources to identify the process:

- **Source 1 (Vendor documentation):** Corsair iCUE is peripheral management software from Corsair. The `CorsairGamingAudioConfig.exe` binary handles audio device configuration for Corsair headsets. It is part of the standard iCUE installation in `C:\Program Files\Corsair\`.
  Reference: `https://www.corsair.com/us/en/icue`

- **Source 2 (Signature verification):** Run `python scripts/collect_signatures.py` and check the signer. The binary is signed by "Corsair Memory, Inc." with a valid Authenticode signature.

Additional signals:

- The path (`C:\Program Files\Corsair\CORSAIR iCUE 5 Software\`) is a standard vendor installation directory.
- The parent process (`CorsairService.exe`) is the Corsair service, which is expected.
- The command line is a simple quoted path with no suspicious arguments.

### 3. Provide Verification Step

```
python scripts/collect_signatures.py | python -m json.tool
```

The user should look for the entry matching `CorsairGamingAudioConfig.exe` and confirm:

- `signer_status` is `"Valid"`
- `signer_name` starts with `"Corsair"`
- `path` matches `C:\Program Files\Corsair\...`

### 4. Provide Rollback Step

If the binary turns out to be illegitimate:

- Uninstall Corsair iCUE via Settings > Apps > Installed apps.
- If uninstall is not possible, stop the CorsairService service and quarantine the binary.
- Check for persistence entries (Run keys, scheduled tasks) referencing Corsair paths and remove them.

### 5. Propose Allowlist Entry

```json
{
    "kind": "process",
    "name": "corsairgamingaudioconfig.exe",
    "path_pattern": "program files/corsair",
    "date_added": "2026-02-21",
    "reason": "Corsair iCUE audio config process, signed by Corsair Memory Inc.",
    "sources": [
        "https://www.corsair.com/us/en/icue",
        "https://help.corsair.com/hc/en-us/articles/360025166712-Perform-a-clean-reinstallation-of-iCUE"
    ],
    "approved_by": "agent+user"
}
```

Note: the `name` field is lowercase because matching is case-insensitive. The `path_pattern` uses forward slashes and is also case-insensitive (normalized by `_normalize_path()`).

### 6. Wait for User Confirmation

Present the evidence, verification step, rollback step, and proposed entry to the user. Do not add the entry until the user explicitly confirms.

If the user says "yes, whitelist this," add the entry to `rules/allowlist.json`. If the user says "no" or wants to investigate further, leave the finding as UNKNOWN and move on.

### 7. After Whitelisting

On the next scan, the rules engine will match this finding against the new allowlist entry. Because `kind` (process), `name` (corsairgamingaudioconfig.exe), and `path_pattern` (program files/corsair) all match, `_check_allowlist()` returns True and the finding is classified KNOWN_GOOD with reason `"allowlisted"`. It will no longer appear in the UNKNOWN findings queue.
