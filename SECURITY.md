# Security Policy — NetLedger

NetLedger is a local-first, strictly read-only outbound connection logger and anomaly auditor backed by local SQLite storage and Windows IP Helper / WinTrust APIs.

## Supported Versions

| Version | Security Support |
| --- | --- |
| `0.1.x` (`main`) | Supported |
| Older snapshots | Unsupported — upgrade to the latest release or build from `main` |

## Security Boundaries & Safe Defaults

- **Strictly Read-Only / No Kernel Driver:** NetLedger never installs packet drivers, WFP callouts, or firewall rules, and never terminates or modifies observed processes.
- **Local Privacy & Least-Privilege Storage:**
  - Zero telemetry and zero outbound HTTP/cloud reporting.
  - Optional local reverse-DNS lookups (`getnameinfo`) can be disabled completely with `--no-dns` for air-gapped hosts.
  - On Unix systems, `Store::open` enforces owner-only (`0600`) file permissions on the SQLite database file and its `-wal`/`-shm` sidecars so local process/destination history is not exposed to other local accounts.
  - On Windows, the default ledger lives inside the current user's `%LOCALAPPDATA%\NetLedger\` profile directory protected by per-user NTFS ACLs.
  - Retention defaults to 90 days (`retention_days = Some(90)`) with bounded DNS cache capacity (`4096` entries).
- **Locked Dependency Resolution:** `Cargo.lock` is committed and CI/release workflows enforce `--locked` builds.

## Reporting a Vulnerability

Please do **not** open a public GitHub issue for security vulnerabilities (such as SQL injection, CSV formula injection in exports, Authenticode verification bypasses, or Win32 FFI memory-safety flaws).

Report vulnerabilities privately via **GitHub Security Advisories**:
<https://github.com/byahmadammar/netledger/security/advisories/new>

Please include:
- NetLedger version (`netledger --version`) and OS version
- Minimal synthetic reproduction steps (e.g. using `--demo` or synthetic SQLite records)
- Expected vs. observed behavior

We aim to acknowledge reports within **48 hours** and publish fixes with regression tests in `tests/`.

## Release Verification Procedure

Every tagged GitHub Release publishes per-archive `.sha256` sidecars, a consolidated `SHA256SUMS.txt`, a CycloneDX 1.5 JSON SBOM (`netledger-v<version>-sbom.cdx.json`), and GitHub SLSA Build Provenance attestations.

### 1. Verify Archive Integrity (`SHA-256`)

Windows (PowerShell):
```powershell
$expected = (Get-Content .\netledger-v0.1.0-x86_64-pc-windows-msvc.zip.sha256).Split(' ')[0].Trim().ToLowerInvariant()
$actual = (Get-FileHash .\netledger-v0.1.0-x86_64-pc-windows-msvc.zip -Algorithm SHA256).Hash.ToLowerInvariant()
if ($actual -ne $expected) { throw "SHA-256 mismatch: $actual != $expected" }
Write-Host "SHA-256 verified: $actual"
```

Linux:
```bash
sha256sum -c SHA256SUMS.txt --ignore-missing
```

### 2. Verify SLSA Build Provenance (`gh`)

```bash
gh attestation verify netledger-v0.1.0-x86_64-pc-windows-msvc.zip --repo byahmadammar/netledger
```

### 3. Inspect Dependency Inventory (SBOM)

Inspect `netledger-v<version>-sbom.cdx.json` to audit every locked Cargo crate and license included in the release.
