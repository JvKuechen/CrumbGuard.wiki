# Allowlist Reference

The allowlist (`rules/allowlist.json`) contains user-approved items that the rules engine classifies as KNOWN_GOOD regardless of other signals. It starts as an empty array and grows over time as findings are triaged via the `/triage` workflow.

Every classifier in the engine calls `_check_allowlist()` before any other evaluation. If a finding matches an allowlist entry, it returns KNOWN_GOOD immediately and skips all further checks.

---

## Table of Contents

1. [Entry Format](#entry-format)
2. [Matching Logic (AND Semantics)](#matching-logic-and-semantics)
3. [Kind Matching](#kind-matching)
4. [Safety Guards](#safety-guards)
5. [Examples](#examples)
6. [Approval Model](#approval-model)

---

## Entry Format

Each allowlist entry is a JSON object with matching criteria and metadata fields.

### Matching Criteria

These fields control which findings the entry suppresses. All are optional, but at least one matching criterion beyond `kind` is recommended to avoid overly broad suppression.

| Field | Type | Match Method | Description |
|-------|------|-------------|-------------|
| `kind` | string | Exact or prefix | Finding type. `"network"` matches `"network_connection"`, `"network_listener"`, etc. |
| `name` | string | Exact (case-insensitive) | Matches the finding's `Name`, `name`, or `DisplayName` field. |
| `name_pattern` | string | Prefix (case-insensitive) | Matches the beginning of the finding's name. |
| `path_pattern` | string | Substring (case-insensitive) | Matches anywhere within the finding's path (ExecutablePath, PathName, path, or value). |
| `port` | integer | Exact | Matches `local_port` or `LocalPort` in network findings. |
| `port_range` | string | Range (e.g., `"49152-65535"`) | Matches a local port within the inclusive range. |
| `process_pattern` | string | Substring (case-insensitive) | Matches within the finding's `ProcessName` or `Name`. |
| `check_id` | string | Exact | For `security_config` entries only. Matches the check ID directly (bypasses `_check_allowlist` and is handled inline by `classify_security_config()`). |

### Metadata Fields

These fields are required for audit trail and do not affect matching.

| Field | Required | Type | Description |
|-------|----------|------|-------------|
| `date_added` | Yes | string | ISO date when the entry was added (e.g., `"2026-02-21"`). |
| `reason` | Yes | string | Human-readable explanation of why this was allowlisted. |
| `sources` | Yes | list of strings | Reference URLs supporting the decision (MS Learn, MITRE, vendor docs, etc.). |
| `approved_by` | Yes | string | Who approved: `"user"` or `"claude+user"`. See [Approval Model](#approval-model). |
| `signer` | No | string | Informational only. Records the expected Authenticode signer. Not used in matching. |

---

## Matching Logic (AND Semantics)

All criteria specified in an entry must match the finding. This is AND logic, not OR logic.

If an entry specifies `kind`, `name`, and `path_pattern`, then the finding must match all three to be suppressed. If any one criterion fails, the entry does not match and the engine moves to the next entry.

**Why this matters:** In an earlier version of the engine, matching short-circuited when `kind` + `name` matched, silently ignoring `path_pattern`. This was a bug fixed in round 4. The current implementation enforces strict AND semantics:

```
has_name_criteria and not name_match   --> skip (continue to next entry)
has_path_criteria and not path_match   --> skip
has_port_criteria and not port_match   --> skip
has_process_criteria and not process_match --> skip
```

Only when every specified criterion passes does the entry match. This prevents a `name`-level match from accidentally suppressing findings with unexpected paths.

### Practical Consequence

If you allowlist `svchost.exe` with `path_pattern: "system32"`, it will NOT suppress a `svchost.exe` found in `C:\Users\Public\` -- the path criterion will fail. This is the intended behavior: multi-signal matching prevents masquerading binaries from hiding behind an allowlist entry meant for the legitimate copy.

---

## Kind Matching

The `kind` field supports two match modes:

1. **Exact match:** `finding_type == entry_kind` (e.g., kind `"service"` matches type `"service"`).
2. **Prefix match:** `finding_type.startswith(entry_kind + "_")` (e.g., kind `"network"` matches type `"network_connection"` and `"network_listener"`).

This means `"network"` as a kind will match `network_connection`, `network_listener`, `network_dns`, and `network_firewall` -- but will NOT match `network` by substring in an unrelated type. The underscore delimiter prevents false matches like a hypothetical type `"networking_stats"` from matching kind `"network"`.

---

## Safety Guards

### Kind-Only Warning

A kind-only entry (no name, path, port, or process criteria) suppresses **all** findings of that kind. The engine's `validate_allowlist()` function emits a warning for kind-only entries on these high-value kinds:

- `process`
- `signature`
- `service`
- `network`, `network_connection`, `network_listener`
- `persistence`

Kind-only entries are appropriate for low-value kinds like `defender_signatures` (signature age is informational and often noisy). They are dangerous for high-value kinds because they would hide real threats. For example, a kind-only `process` entry would suppress every process finding, including masquerading binaries.

**Warning format:**

```
allowlist entry 3: kind-only 'process' suppresses ALL process findings
-- add name/path/port criteria to narrow scope
```

### Name-Only Rejection

A name-only entry (has `name` or `name_pattern` but no `kind`, no `path_pattern`, no `port`, no `process_pattern`) is silently rejected and will never match. This prevents a single name from suppressing findings across all categories -- a name like `"svchost"` would otherwise suppress process, service, persistence, and signature findings simultaneously.

To fix a name-only entry, add a `kind` field to scope it to a specific finding category.

### Port-Only Scope Problem

An entry with only `kind` and `port` (no `process_pattern`) will suppress all findings on that port regardless of which process owns it. For example:

```json
{
    "kind": "network_listener",
    "port": 443,
    "date_added": "2026-02-21",
    "reason": "HTTPS traffic",
    "sources": ["https://learn.microsoft.com/..."],
    "approved_by": "user"
}
```

This suppresses port 443 for **every** process -- nginx, malware, a reverse shell -- all become KNOWN_GOOD. To scope a port entry to a specific process, add `process_pattern`:

```json
{
    "kind": "network_listener",
    "port": 443,
    "process_pattern": "nginx",
    "date_added": "2026-02-21",
    "reason": "nginx HTTPS listener",
    "sources": ["https://nginx.org/en/docs/"],
    "approved_by": "claude+user"
}
```

Now only nginx on port 443 is suppressed. Any other process listening on 443 remains classified normally.

---

## Examples

### Example 1: Known Process

Allowlist a third-party application that consistently appears as UNKNOWN.

```json
{
    "kind": "process",
    "name": "mullvadvpn.exe",
    "path_pattern": "program files/mullvad vpn",
    "date_added": "2026-02-15",
    "reason": "Mullvad VPN client process, signed by Mullvad VPN AB",
    "sources": [
        "https://mullvad.net/en/help/verifying-signatures/",
        "https://github.com/mullvad/mullvadvpn-app"
    ],
    "approved_by": "claude+user"
}
```

**What it matches:** A finding of type `process` where Name is `mullvadvpn.exe` (case-insensitive) AND the path contains `program files/mullvad vpn`. Both criteria must pass. A `mullvadvpn.exe` running from a temp directory would NOT match.

### Example 2: Network Listener with Process Scope

Allowlist a specific application listening on a specific port.

```json
{
    "kind": "network_listener",
    "port": 8384,
    "process_pattern": "syncthing",
    "date_added": "2026-02-18",
    "reason": "Syncthing GUI listener on localhost",
    "sources": [
        "https://docs.syncthing.net/users/config.html",
        "https://docs.syncthing.net/users/firewall.html"
    ],
    "approved_by": "user"
}
```

**What it matches:** A `network_listener` finding where the local port is 8384 AND the process name contains `syncthing`. Other processes listening on 8384 are not affected.

### Example 3: Persistence Item (Run Key)

Allowlist a startup entry for a known application.

```json
{
    "kind": "persistence",
    "name": "discord",
    "name_pattern": "discord",
    "path_pattern": "discord/update.exe",
    "date_added": "2026-02-20",
    "reason": "Discord auto-updater Run key, signed by Discord Inc.",
    "sources": [
        "https://support.discord.com/hc/en-us/articles/115004301447",
        "https://discord.com/safety"
    ],
    "approved_by": "claude+user"
}
```

**What it matches:** A persistence finding where the name starts with `discord` (via `name_pattern`) AND the path/value contains `discord/update.exe`. Both must pass.

### Example 4: Security Configuration Exception

Allowlist a specific security check that fails for a known reason.

```json
{
    "kind": "security_config",
    "check_id": "secure_boot",
    "name": "Secure Boot",
    "date_added": "2026-02-15",
    "reason": "User dual-boots with NVMe swap; Secure Boot intentionally off",
    "sources": [
        "https://learn.microsoft.com/en-us/windows-hardware/design/device-experiences/oem-secure-boot"
    ],
    "approved_by": "claude+user"
}
```

**What it matches:** This entry uses the `check_id` field, which is handled by `classify_security_config()` directly rather than the generic `_check_allowlist()` function. It suppresses only the specific `secure_boot` check.

---

## Approval Model

Every allowlist entry must have an `approved_by` field recording who authorized the suppression.

| Value | Meaning |
|-------|---------|
| `"user"` | The user explicitly requested this addition (e.g., "yes, whitelist this"). |
| `"claude+user"` | Claude proposed the entry with evidence, the user reviewed and confirmed. |

**Never use `"claude"` alone.** The user must always confirm before an entry is added to the allowlist. This is enforced by policy, not by code -- the engine does not validate the `approved_by` value, but the triage protocol requires user confirmation for every addition.

### Why User Approval is Required

The allowlist permanently suppresses findings. A false suppression hides real threats. Since CrumbGuard is a security tool, the cost of a false negative (missed threat) is higher than the cost of a false positive (extra noise). The user-approval gate ensures that every suppression is a deliberate, informed decision backed by cited evidence.

See [[Triage Workflow]] for the full evidence and approval process.
