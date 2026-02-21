# CrumbGuard Wiki

> This wiki is designed to be cloned alongside the main repo (`git clone https://github.com/JvKuechen/CrumbGuard.wiki.git wiki`) so that LLM agents have access to extended documentation.

CrumbGuard is a local-first Windows 11 security audit tool that augments Windows Defender with the deeper checks a paid security researcher would run. It collects system state through read-only Python collectors, classifies every finding into KNOWN_GOOD, KNOWN_BAD, or UNKNOWN using a data-driven JSON rules engine, and generates severity-ranked Markdown reports with actionable recommendations.

## Table of Contents

### Getting Started

- [[Architecture]] -- Pipeline overview, core philosophy, directory layout, and data flow from collectors through classification to reports.

### Core Pipeline

- [[Collector Reference]] -- All 10 collectors documented: what each one collects, how to run it, and what output to expect.
- [[Rules Engine]] -- How detection rules in `rules/*.json` work, how findings are matched, and how to add or modify rules.
- [[Classification Deep Dive]] -- The three classification passes (per-finding, instance count validation, signature cross-reference), verdict logic, and severity assignment.
- [[Allowlist Reference]] -- Schema of `rules/allowlist.json`, how entries are added via triage, required fields, and the approval model.
- [[Triage Workflow]] -- Protocol for reviewing UNKNOWN findings: evidence requirements, source citation, verification steps, and the user-approval gate.

### Optional Pipelines

- [[CVE Pipeline]] -- Software inventory, CPE mapping, NVD API sync, and CVE cross-referencing. Includes NVD API key setup and `--manual-only` usage.
- [[File Analysis (Deep Scan)]] -- The five local file analyzers (SignTool, PE heuristics, YARA-X, capa, ClamAV): setup, cost ordering, and how results feed back into classification.
- [[Threat Intelligence Providers]] -- Tiered provider architecture (Tier 0 through Tier 3), API key configuration, SQLite caching, and per-provider details.

### Reference

- [[Troubleshooting]] -- Common issues: MSYS2 path expansion, PowerShell `$_` escaping, UTF-16 BOM handling, admin elevation requirements, and platform-specific gotchas.
