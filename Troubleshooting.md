# Troubleshooting

This page covers common issues, their causes, and how to resolve them.

## Installation and Environment

### "python is not recognized as an internal or external command"

**Cause**: Python is not on your system PATH.

**Fix**: Either add Python to PATH (the installer has a checkbox for this), or use the `py` launcher instead, which is installed separately and is usually on PATH even when `python` is not:

```
py scripts/preflight.py
py scripts/collect_all.py
```

If neither `python` nor `py` works, reinstall Python from https://www.python.org/downloads/ and check the "Add Python to PATH" box during installation.

### PowerShell execution policy errors

**Cause**: The system's PowerShell execution policy may restrict script execution.

**This is a non-issue for CrumbGuard**. All PowerShell invocations go through `scripts/lib/runner.py`, which calls PowerShell with the `-NoProfile -NonInteractive` flags and passes commands via the `-Command` parameter (not as script files). No execution policy change is needed.

If you see an execution policy error, it likely means a command was invoked outside of runner.py. All PowerShell should route through the runner.

### Access denied on some collectors

**Cause**: Some Windows APIs require administrator privileges to return full data. For example, security event logs and certain registry hives are restricted.

**Fix**: Run your terminal as administrator:

1. Right-click Windows Terminal (or your preferred terminal).
2. Select "Run as administrator."
3. Run your CrumbGuard commands from there.

CrumbGuard collectors are designed to degrade gracefully when run without admin -- they collect what they can and skip what they cannot. However, for the most complete scan, administrator privileges are recommended.

### capa flagged by Windows Defender

**Cause**: Windows Defender occasionally flags `capa.exe` (a legitimate Mandiant analysis tool) as a false positive. This is a known upstream issue documented at https://github.com/mandiant/capa/issues/2025.

**Fix**: Add an exclusion for the `tools/capa.exe` file in Windows Defender:

1. Open Windows Security -> Virus & threat protection -> Manage settings.
2. Scroll to Exclusions -> Add or remove exclusions.
3. Add a File exclusion pointing to your `tools/capa.exe` path.

Alternatively, if you do not need capa analysis, simply skip running `setup_tools.py` -- CrumbGuard works without it. The `analyze_files.py` script auto-detects which tools are available and skips unavailable ones.

## Threat Intelligence Lookups

### CIRCL/NSRL bulk endpoint returns 404

**Cause**: The CIRCL hashlookup bulk endpoint (`/bulk/`) has been unavailable since approximately 2026-02. The server returns HTTP 404 for bulk requests.

**CrumbGuard handles this automatically**. The CIRCL provider (`scripts/providers/circl.py`) uses sequential single-hash lookups with a 0.5-second delay between requests. No configuration change is needed.

If you see HTTP 404 errors in stderr output referencing CIRCL, they are from individual hash lookups where the hash was simply not found in the database (a normal "not found" response from CIRCL uses HTTP 404). These are not errors -- they mean the hash is not in the NSRL dataset.

### NSRL does not have recent Windows 11 hashes

**Cause**: The NSRL (National Software Reference Library) snapshot used by CIRCL (version 2023.09.2 as of this writing) does not contain hashes for recent Windows 11 builds. This means many legitimate, up-to-date Windows system binaries return "unknown" from CIRCL.

**This is expected behavior**. Authenticode signer verification (Tier 0, local) is a more reliable signal for current Windows binaries than NSRL hash matching. If a binary is signed by "Microsoft Windows" with a valid Authenticode signature, it is trustworthy regardless of whether CIRCL recognizes the hash.

The classification engine accounts for this: a valid Microsoft Authenticode signature takes precedence over a missing NSRL entry.

### VirusTotal lookups are very slow

**Cause**: The VirusTotal free API tier allows only 4 requests per minute. CrumbGuard's VirusTotal provider sleeps 16 seconds between requests to stay within this limit.

**Expected duration**: For 100 unique hashes, VirusTotal lookups take approximately 27 minutes. This is by design -- VirusTotal is Tier 3 and is queried last.

**Mitigation**: Results are cached in SQLite. After the first scan, subsequent scans for the same binaries hit only the local cache. You can also remove or leave blank the `virustotal` key in `config/api_keys.json` to skip VirusTotal entirely and rely on Tier 1-2 providers.

## PowerShell and Shell Issues

### PowerShell redirect writes UTF-16 BOM

**Cause**: PowerShell's `>` redirect operator writes output in UTF-16 LE encoding with a BOM (Byte Order Mark). Python's `utf-8` or `utf-8-sig` codecs cannot read this correctly. Note that `utf-8-sig` only handles the UTF-8 BOM (EF BB BF) -- it does not handle UTF-16 (FF FE).

**Fix**: CrumbGuard's collector scripts avoid this issue by using the `--out` flag (where available) to write JSON directly from Python, bypassing PowerShell's redirect. The internal `_load_json_file()` helper in relevant scripts detects and handles BOM variants.

If you encounter encoding errors when manually redirecting PowerShell output, use one of these approaches:

- Use the script's `--out` flag to write output directly: `python scripts/collect_signatures.py --out findings/signatures.json`
- In PowerShell, pipe through `Out-File` with explicit encoding: `... | Out-File -Encoding utf8 output.json`

### Git Bash eats `$_` in PowerShell commands

**Cause**: Git Bash (MSYS2) interprets `$_` as a shell variable before PowerShell sees it. This silently strips pipeline variables from PowerShell commands, producing empty or incorrect results.

**This is handled automatically by runner.py**. All PowerShell invocations go through `scripts/lib/runner.py`, which passes commands via `subprocess.run()` with a list of arguments (not through the shell). This bypasses Git Bash's variable expansion entirely.

**Do not bypass runner.py** by calling PowerShell directly from Git Bash. If you need to test a PowerShell command manually, use a native PowerShell terminal (not Git Bash).

### MSYS2 path expansion on `/flag` arguments

**Cause**: Git Bash's MSYS2 layer rewrites arguments that start with `/` to Windows paths. For example, `/Flag` becomes `C:/Program Files/Git/Flag`. This breaks PowerShell parameters that use a leading slash.

**This is handled automatically by runner.py**. Because runner.py calls `subprocess.run()` with an explicit argument list and does not go through the Git Bash shell, MSYS2 path expansion does not apply.

If you see unexpected path-like values in error messages (e.g., `C:/Program Files/Git/...` where a flag name was expected), it means a command was routed through Git Bash instead of runner.py.

## Collector-Specific Issues

### Signature collection takes a long time

**Cause**: The signature collector (`collect_signatures.py`) verifies Authenticode signatures for every unique binary found by the process and persistence collectors. For a typical system with 50-150 unique binaries, this takes 60-120 seconds.

**This is normal**. The collector uses a 120-second timeout for the PowerShell signature verification command. If you see "timeout" warnings, the system may have an unusually large number of unique binaries, or a binary on a slow/remote path is delaying verification.

There is no way to speed this up significantly -- Authenticode verification involves reading each binary's embedded signature and checking it against the certificate chain.

### Windows reports "Windows 10 Pro" but the system is Windows 11

**Cause**: The Windows registry key that stores the operating system name (`ProductName` under `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion`) reports "Windows 10 Pro" even on Windows 11 systems. Microsoft did not update this registry value when they released Windows 11.

**CrumbGuard handles this**. The software collector and CVE pipeline use the build number to distinguish Windows versions:

- Build >= 22000 = Windows 11
- Build < 22000 = Windows 10

If you see "Windows 10 Pro" in raw collector output, this is the unprocessed registry value and does not indicate that you are running the wrong OS. The classified output will show the correct Windows version.

### Windows CVE matches seem inflated

**Cause**: Windows patches do not change the build number. Even after installing all available updates, the build number remains the same (e.g., 22631), which means the NVD CVE data may show vulnerabilities that have actually been patched via cumulative updates.

**Mitigation**: The CVE pipeline notes this as a known limitation. For accurate Windows vulnerability assessment, cross-reference CVE matches with installed KBs (hotfixes) from the updates collector. A CVE that is "fixed in KB5034765" is not a real finding if that KB is installed.

## Optional Tool Issues

### freshclam.conf.sample needs copying for ClamAV

**Cause**: ClamAV ships with a `freshclam.conf.sample` file but not an active `freshclam.conf`. The `freshclam` command (which downloads virus definitions) will not run until the config file is properly set up.

**Fix**:

1. Navigate to the ClamAV install directory (usually `C:\Program Files\ClamAV`).
2. Copy `freshclam.conf.sample` to `freshclam.conf`.
3. Open `freshclam.conf` in a text editor. Find the line that says `Example` and remove or comment it out.
4. Ensure the `DatabaseMirror` line is uncommented (it should point to `database.clamav.net`).
5. Run `freshclam` in an administrator terminal to download definitions.

ClamAV is entirely optional. CrumbGuard's file analysis pipeline (`analyze_files.py`) auto-detects ClamAV availability and skips it if not installed.

## General Tips

### Running the preflight check

Before debugging specific issues, run the preflight script:

```
python scripts/preflight.py
```

This checks for Python version, PowerShell availability, administrator privileges, and other environment requirements. It reports any problems it finds.

### Checking cache state

If you suspect stale cached data is causing incorrect results, you can inspect the cache:

```python
# From a Python REPL in the project root
import sys
sys.path.insert(0, "scripts/providers")
from cache import LookupCache

cache = LookupCache()
print(cache.stats())
cache.close()
```

To purge all cached results for a specific provider:

```python
cache = LookupCache()
cache.purge_provider("circl")  # or "malwarebazaar", "virustotal", etc.
cache.close()
```

To purge results older than a certain number of days:

```python
cache = LookupCache()
cache.purge_older_than(30)
cache.close()
```

### Finding log output

CrumbGuard scripts write JSON data to stdout and human-readable progress/status messages to stderr. If you are piping scripts together and want to see progress:

```
python scripts/collect_all.py 2>collect.log | python scripts/classify_scan.py --stdin 2>classify.log
```

Or use the `-q` (quiet) flag to suppress stdout JSON and rely on the saved files:

```
python scripts/collect_all.py -q
python scripts/classify_scan.py -q
```

Progress and summary information always goes to stderr regardless of the quiet flag.
