# Classification Deep Dive

The classification pipeline (`scripts/classify_scan.py`) takes raw scan output from `collect_all.py` and runs every finding through a three-pass classification process. Pass 1 classifies each finding individually using the rules engine. Pass 2 validates singleton process instance counts. Pass 3 cross-references KNOWN_GOOD process classifications against Authenticode signature data. The result is a classified JSON file with a verdict, severity, and reasons attached to every finding.

This page documents the internal mechanics of each pass. For the rules engine itself (individual classifiers, rule file formats, severity levels), see [[Rules Engine]].

---

## Table of Contents

1. [Overview: The 3-Pass Pipeline](#overview-the-3-pass-pipeline)
2. [Pass 1: Per-Finding Classification](#pass-1-per-finding-classification)
3. [Pass 2: Instance Count Validation](#pass-2-instance-count-validation)
4. [Pass 3: Signature Cross-Reference](#pass-3-signature-cross-reference)
5. [Output Format](#output-format)
6. [validate_allowlist()](#validate_allowlist)

---

## Overview: The 3-Pass Pipeline

The pipeline is orchestrated by the `main()` function in `classify_scan.py` (lines 355-473). The sequence is:

```
collect_all.py output (scan JSON)
    |
    v
[Optional] merge_cve_data() -- appends CVE findings if --cve flag provided
    |
    v
load_rules() -- loads all rules/*.json into a single dict
    |
    v
validate_allowlist() -- warns about overly broad allowlist entries
    |
    v
Pass 1: classify_all() -- per-finding classification via engine.classify_finding()
    |
    v
Pass 2: check_instance_counts() -- singleton process validation (T1036)
    |
    v
Pass 3: cross_reference_signatures() -- KNOWN_GOOD process vs. signature data
    |
    v
recount() -- recount verdicts if any post-classification alerts fired
    |
    v
Output: classified_<timestamp>.json + stdout JSON + stderr summary
```

The three passes are independent and sequential. Passes 2 and 3 can escalate verdicts set by Pass 1, but they never downgrade them. If either post-classification pass produces alerts, `recount()` (lines 254-273) rebuilds the summary counts from scratch to reflect the updated verdicts.

---

## Pass 1: Per-Finding Classification

**Function:** `classify_all()` in `classify_scan.py` (lines 54-84)

This pass iterates over every finding in the scan data and calls `engine.classify_finding()` on each one. The classification result is attached to the finding in-place as a `classification` key.

### How It Works

```python
for collector_result in scan_data.get("results", []):
    for finding in collector_result.get("findings", []):
        result = classify_finding(finding, rules)
        finding["classification"] = result
```

The scan data structure is a list of collector results, each containing a list of findings. The loop walks the entire nested structure. For each finding, the returned dict (with keys `verdict`, `severity`, `reasons`) is stored directly on the finding object.

### Dispatch by Type

`classify_finding()` in `engine.py` (lines 1053-1078) inspects the `type` field of each finding and routes to the appropriate classifier. The dispatch logic uses substring and prefix matching:

| Condition | Classifier Called |
|-----------|-------------------|
| `"process"` in type | `classify_process()` |
| `"network"` or `"connection"` or `"firewall"` in type | `classify_network()` |
| Any of `"persistence"`, `"task"`, `"startup"`, `"run_key"`, `"wmi"`, `"ifeo"`, `"appinit"`, `"winlogon"`, `"boot"` in type | `classify_persistence()` |
| type == `"service"` | `classify_service()` |
| `"signature"` in type | `classify_signature()` |
| `"security_config"` or `"defender"` in type | `classify_security_config()` |
| type == `"cve"` | `classify_cve()` |
| type starts with `"software"` | `classify_software()` |
| type starts with `"user"` | `classify_user()` |
| type starts with `"update"` | `classify_update()` |
| Anything else | Returns `UNKNOWN` with reason `"unclassified type: <type>"` |

### Allowlist Check First

Every individual classifier (`classify_process`, `classify_network`, `classify_persistence`, `classify_signature`, `classify_service`, `classify_security_config`, `classify_user`) calls `_check_allowlist()` as its first operation. If the finding matches an allowlist entry, the classifier returns immediately:

```python
{"verdict": "KNOWN_GOOD", "severity": None, "reasons": ["allowlisted"]}
```

No further evaluation is performed. This means the allowlist short-circuits all subsequent rule checks, suspicious pattern matching, and flag analysis.

`_check_allowlist()` in `engine.py` (lines 73-193) uses AND logic across all criteria specified in an allowlist entry. The supported matching fields are:

- **kind**: exact match or prefix match against finding type (e.g., `"network"` matches `"network_connection"`)
- **name / name_pattern**: exact or prefix match (case-insensitive) against the finding's Name/DisplayName
- **path_pattern**: substring match (case-insensitive, path-normalized) against the finding's path
- **port / port_range**: exact or range match against local_port/LocalPort
- **process_pattern**: substring match against ProcessName

Safety guardrails in the allowlist matching logic:

1. **Kind-only entries** (no name, path, port, or process criteria) suppress all findings of that kind. This is permitted but flagged by `validate_allowlist()` for high-value kinds.
2. **Name-only entries without a kind** are rejected (lines 185-188). A name without a kind would suppress across all finding categories (process, service, persistence), which is too broad.
3. **Empty entries** (no criteria at all) match nothing (line 170, `continue`).

### Rules Loading

`load_rules()` in `engine.py` (lines 35-46) reads all eight rule files from the `rules/` directory into a single dict:

```python
{
    "process_expectations": ...,     # process_expectations.json
    "persistence_expectations": ..., # persistence_expectations.json
    "persistence_surfaces": ...,     # persistence_surfaces.json
    "network_indicators": ...,       # network_indicators.json
    "security_config": ...,          # security_config.json
    "task_heuristics": ...,          # task_heuristics.json
    "service_expectations": ...,     # service_expectations.json
    "allowlist": ...,                # allowlist.json
}
```

Each file is loaded via `_load_json()` (lines 26-32), which returns an empty dict if the file does not exist. This means the pipeline degrades gracefully if a rule file is missing -- it simply has no rules of that type, and findings fall through to UNKNOWN.

### Count Tracking

`classify_all()` tracks counts as it classifies (lines 62-84):

- `KNOWN_GOOD`, `KNOWN_BAD`, `UNKNOWN` -- verdict tallies
- `total` -- total findings processed
- `by_severity` -- dict of severity level to count (e.g., `{"CRITICAL": 2, "HIGH": 5}`)

These initial counts may be invalidated by Passes 2 and 3, which is why `recount()` runs afterward if any alerts are generated.

---

## Pass 2: Instance Count Validation

**Function:** `check_instance_counts()` in `classify_scan.py` (lines 87-144)

This pass detects process masquerading (MITRE ATT&CK T1036) by checking whether singleton processes have more running instances than expected. Certain Windows processes -- such as `lsass.exe`, `services.exe`, `wininit.exe` -- must have exactly one instance. A second instance is a strong indicator that an attacker has named a malicious binary after a system process.

### How It Works

**Step 1: Count instances** (lines 99-110)

The pass iterates over all findings of type `process` and counts how many times each process name appears. It also collects references to the actual finding objects so it can modify their classifications later.

```python
proc_counts = {}    # name -> count
proc_findings = {}  # name -> [finding, finding, ...]
for collector_result in scan_data.get("results", []):
    for finding in collector_result.get("findings", []):
        if finding.get("type") != "process":
            continue
        name = finding.get("data", {}).get("Name", "")
        proc_counts[name] = proc_counts.get(name, 0) + 1
        proc_findings.setdefault(name, []).append(finding)
```

**Step 2: Check against expected_max_instances** (lines 113-143)

For each process name that has a rule in `process_expectations.json` with an `expected_max_instances` field, the actual count is compared to the expected maximum:

```python
for name, count in proc_counts.items():
    rule = expectations.get(name)
    if not rule:
        continue
    max_inst = rule.get("expected_max_instances")
    if max_inst is None:
        continue
    if count > max_inst:
        # Generate alert and escalate all instances
```

**Step 3: Escalate all instances** (lines 132-142)

When a violation is found, ALL instances of that process are escalated -- not just the "extra" ones. The reasoning is that when a masquerading binary exists alongside the real one, there is no way to determine which is legitimate from instance count alone.

The escalation logic:

```python
for finding in proc_findings[name]:
    cls = finding.get("classification", {})
    cls["instance_count_alert"] = alert_msg
    # Only escalate if currently KNOWN_GOOD or UNKNOWN
    if cls.get("verdict") in ("KNOWN_GOOD", "UNKNOWN"):
        cls["verdict"] = "UNKNOWN"
        cls["severity"] = rule.get("severity_if_suspicious", "CRITICAL")
        if alert_msg not in cls.get("reasons", []):
            cls.setdefault("reasons", []).append(alert_msg)
```

Key details:

- The new verdict is `UNKNOWN`, not `KNOWN_BAD`. This is intentional -- the engine flags the anomaly but defers the final determination to triage, because the legitimate instance is among the duplicates.
- Findings already classified as `KNOWN_BAD` are not touched (line 137 condition). A KNOWN_BAD process remains KNOWN_BAD.
- The severity comes from the rule's `severity_if_suspicious` field, which defaults to `CRITICAL` for most singleton processes.
- An `instance_count_alert` string is added to the classification dict as a marker, separate from the reasons list.

### Which Processes Have Instance Limits

The `expected_max_instances` field is defined per-process in `rules/process_expectations.json`. Typical singleton processes include:

- `lsass.exe` -- Local Security Authority (expected max: 1)
- `services.exe` -- Service Control Manager (expected max: 1)
- `wininit.exe` -- Windows Initialization (expected max: 1)
- `winlogon.exe` -- Windows Logon (expected max: 1 per session)
- `smss.exe` -- Session Manager (expected max: 1 master + 1 per session)

Processes like `svchost.exe` do not have this field set because many instances are normal.

### Alert Output

Each violation produces an alert dict (lines 121-131):

```json
{
    "type": "instance_count",
    "process": "lsass.exe",
    "count": 2,
    "expected_max": 1,
    "severity": "CRITICAL",
    "message": "lsass.exe: 2 instances found (expected max 1) -- possible masquerading (T1036)"
}
```

These alerts are collected and included in the output under `classification.post_classification_alerts`.

---

## Pass 3: Signature Cross-Reference

**Function:** `cross_reference_signatures()` in `classify_scan.py` (lines 147-251)

This pass catches a specific attack scenario: a process passes all the name/path/parent checks in Pass 1 and is classified KNOWN_GOOD, but its actual binary on disk is unsigned or signed by the wrong entity. This can happen when an attacker replaces a legitimate binary with a malicious one at the same path (T1036.005 -- Match Legitimate Name or Location).

### How It Works

**Step 1: Build the signature map** (lines 161-168)

The pass builds a lookup table from file path (lowercase) to signature finding. This uses the output of the signature collector, which records Authenticode signer information for each binary.

```python
sig_map = {}
for collector_result in scan_data.get("results", []):
    for finding in collector_result.get("findings", []):
        if finding.get("type") != "signature":
            continue
        path = finding.get("data", {}).get("path", "")
        if path:
            sig_map[path.lower()] = finding
```

**Step 2: Check each KNOWN_GOOD process** (lines 171-250)

The pass only examines process findings that were classified `KNOWN_GOOD` by Pass 1. For each one, it looks up the binary's path in the signature map and checks three conditions.

**Condition A: Unsigned binary (lines 200-213)**

If `signer_status == "NotSigned"`:

- The verdict is escalated from `KNOWN_GOOD` to `UNKNOWN`.
- Severity is set to `HIGH`.
- Alert type: `signature_mismatch`.

This catches the case where a binary at `C:\Windows\System32\svchost.exe` matches the expected path and parent but has no Authenticode signature -- a red flag since all legitimate Windows system binaries are signed.

**Condition B: Hash mismatch (lines 216-229)**

If `signer_status == "HashMismatch"`:

- The verdict is escalated from `KNOWN_GOOD` to `KNOWN_BAD`.
- Severity is set to `CRITICAL`.
- Alert type: `signature_mismatch`.

This is the most severe finding. A hash mismatch means the binary's content does not match its Authenticode signature, which indicates the file was modified after signing -- a strong indicator of tampering.

**Condition C: Wrong signer (lines 232-249)**

If the process has `expected_signers` defined in its rule and the actual signer name does not start with any of the expected signer strings:

- The verdict is escalated from `KNOWN_GOOD` to `UNKNOWN`.
- Severity is set to `HIGH`.
- Alert type: `signer_mismatch`.

This catches the case where a binary is validly signed, but by an unexpected entity. For example, `lsass.exe` should be signed by "Microsoft Windows" -- if it is signed by "SomeOtherVendor", the signer mismatch is flagged.

The signer comparison uses prefix matching (line 233):

```python
if not any(signer_name.startswith(s) for s in expected_signers):
```

This accommodates Microsoft's signer name variations (e.g., "Microsoft Windows" vs. "Microsoft Windows Publisher").

### Skipped Cases

- Processes with no `ExecutablePath` are skipped (line 184) -- there is nothing to look up in the signature map.
- Processes whose path is not in the signature map are skipped (line 189) -- the signature collector may not have covered every binary (e.g., access denied, or the process exited before signature collection).
- Processes not classified KNOWN_GOOD are skipped (line 176) -- only Pass 1 KNOWN_GOOD verdicts are cross-referenced.

### Alert Output

Signature alerts use the same structure as instance count alerts:

```json
{
    "type": "signature_mismatch",
    "process": "svchost.exe",
    "path": "C:\\Windows\\System32\\svchost.exe",
    "severity": "HIGH",
    "message": "svchost.exe: classified KNOWN_GOOD by process rules but binary is unsigned -- possible masquerading"
}
```

Signer mismatch alerts include additional fields:

```json
{
    "type": "signer_mismatch",
    "process": "lsass.exe",
    "path": "C:\\Windows\\System32\\lsass.exe",
    "expected_signers": ["Microsoft Windows"],
    "actual_signer": "Unknown Publisher",
    "severity": "HIGH",
    "message": "lsass.exe: expected signer [Microsoft Windows] but found 'Unknown Publisher' -- verify legitimacy"
}
```

---

## Output Format

### Classified JSON File

The pipeline writes `findings/classified_<timestamp>.json` (lines 437-442). This file contains the full scan data with classification metadata added.

### Top-Level Structure

The classified JSON has the same structure as the scan input, plus a `classification` key at the top level:

```json
{
    "scan_start": "2026-02-21T10:00:00+00:00",
    "scan_end": "2026-02-21T10:01:30+00:00",
    "results": [
        {
            "collector": "collect_processes",
            "status": "ok",
            "warnings": [],
            "findings": [...]
        },
        ...
    ],
    "classification": {
        "timestamp": "2026-02-21T10:01:35+00:00",
        "source": "findings/scan_2026-02-21_100000.json",
        "rules_loaded": 8,
        "counts": {
            "KNOWN_GOOD": 150,
            "KNOWN_BAD": 3,
            "UNKNOWN": 22,
            "total": 175,
            "by_severity": {
                "CRITICAL": 1,
                "HIGH": 2,
                "MEDIUM": 5,
                "LOW": 3,
                "INFO": 14
            }
        },
        "post_classification_alerts": [...]
    }
}
```

The `classification` metadata is added at lines 428-434:

| Field | Type | Description |
|-------|------|-------------|
| `timestamp` | string | UTC ISO timestamp of classification |
| `source` | string | Path to the input scan file (or `"stdin"`) |
| `rules_loaded` | integer | Number of rule files loaded (normally 8) |
| `counts` | object | Verdict and severity tallies (after all passes) |
| `post_classification_alerts` | list | Combined alerts from Pass 2 and Pass 3 |

### Per-Finding Classification

Each individual finding in the `results[].findings[]` array gains a `classification` key:

```json
{
    "type": "process",
    "data": {
        "Name": "svchost.exe",
        "ExecutablePath": "C:\\Windows\\System32\\svchost.exe",
        "ParentName": "services.exe",
        "CommandLine": "C:\\Windows\\system32\\svchost.exe -k netsvcs -p"
    },
    "flags": [],
    "classification": {
        "verdict": "KNOWN_GOOD",
        "severity": null,
        "reasons": ["matches expectations"]
    }
}
```

If a post-classification pass escalated the finding, additional keys may be present:

```json
{
    "classification": {
        "verdict": "UNKNOWN",
        "severity": "CRITICAL",
        "reasons": [
            "matches expectations",
            "lsass.exe: 2 instances found (expected max 1) -- possible masquerading (T1036)"
        ],
        "instance_count_alert": "lsass.exe: 2 instances found (expected max 1) -- possible masquerading (T1036)"
    }
}
```

The `instance_count_alert` key is only present on findings escalated by Pass 2. The reasons list accumulates across all passes -- Pass 1 reasons are preserved and Pass 2/3 reasons are appended.

### Stderr Summary

In addition to the JSON output, a human-readable summary is printed to stderr (lines 450-469):

```
Classification complete (findings/scan_2026-02-21_100000.json)
  Total findings: 175
  KNOWN_GOOD: 150
  KNOWN_BAD:  3
  UNKNOWN:    22
  By severity: CRITICAL=1, HIGH=2, MEDIUM=5, LOW=3, INFO=14
  Post-classification alerts: 1
    [CRITICAL] lsass.exe: 2 instances found (expected max 1) -- possible masquerading (T1036)
  Saved to: findings/classified_2026-02-21_100135.json
```

Severities are sorted in the summary from CRITICAL (highest) to INFO (lowest).

### Command-Line Options

| Flag | Description |
|------|-------------|
| `--file <path>` | Classify a specific scan file |
| `--stdin` | Read scan JSON from stdin (for piping from `collect_all.py`) |
| `--cve <path>` | Merge CVE findings from `cve_scan.py` output before classification |
| `-q` / `--quiet` | Suppress JSON output to stdout (only write file + stderr summary) |
| (no flags) | Auto-discovers the latest `scan_*.json` in `findings/` |

---

## validate_allowlist()

**Function:** `validate_allowlist()` in `engine.py` (lines 197-233)

This function is called before classification begins (line 412 of `classify_scan.py`). It inspects the allowlist for entries that are overly broad and could inadvertently suppress legitimate findings.

### What It Checks

The function specifically looks for **kind-only entries** -- allowlist entries that specify a `kind` but have no narrowing criteria (no `name`, `name_pattern`, `path_pattern`, `port`, `port_range`, or `process_pattern`).

A kind-only entry suppresses every finding of that type. For example:

```json
{"kind": "process", "date_added": "2026-02-21", "reason": "suppress all", ...}
```

This would classify every process finding as KNOWN_GOOD, hiding all process-related threats.

### Which Kinds Trigger Warnings

Warnings are only emitted for **high-value kinds** where blanket suppression would be dangerous. The high-value set is defined at lines 209-213:

```python
high_value_kinds = {
    "process", "signature", "service",
    "network", "network_connection", "network_listener",
    "persistence",
}
```

Kind-only entries for low-value kinds (e.g., `defender_signatures`, `software`, `update_hotfix`) do not trigger warnings. This is intentional -- some finding categories produce large volumes of expected output where kind-only suppression is a reasonable choice.

### Warning Format

For each offending entry, a warning is emitted to stderr:

```
WARNING: allowlist entry 3: kind-only 'process' suppresses ALL process findings
-- add name/path/port criteria to narrow scope
```

The warning includes the entry index (0-based position in the allowlist array) so the user can locate and fix the entry.

### What It Does Not Check

`validate_allowlist()` does not:

- Validate the structure of allowlist entries (missing required fields, typos in field names).
- Check for duplicate entries.
- Check for conflicts between entries.
- Remove or modify any entries -- it is purely advisory.

The warnings are printed to stderr by `main()` in `classify_scan.py` (lines 413-414) before classification begins. They do not affect classification behavior.
