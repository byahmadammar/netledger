<p align="center">
  <img src="assets/banner.svg" alt="NetLedger — Local-first, strictly read-only Windows outbound connection logger in Rust" width="100%" />
</p>

<p align="center">
  <strong>Local-first, strictly read-only Windows outbound connection logger in Rust — IP Helper APIs, Authenticode verification, SQLite WAL, and <code>ratatui</code> TUI.</strong><br/>
  <strong>أداة محلية للقراءة فقط بلغة Rust لتسجيل ومراقبة الاتصالات الصادرة على Windows — بواجهات IP Helper والتحقق من التوقيع الرقمي وقاعدة SQLite وواجهة ratatui الطرفية.</strong>
</p>

<p align="center">
  <a href="https://www.rust-lang.org"><img src="https://img.shields.io/badge/Rust-1.89%2B-orange?style=for-the-badge&logo=rust&logoColor=white" alt="Rust 1.89+" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-yellow?style=for-the-badge" alt="License: MIT" /></a>
  <a href="https://github.com/byahmadammar/netledger/actions"><img src="https://img.shields.io/github/actions/workflow/status/byahmadammar/netledger/ci.yml?style=for-the-badge&label=CI" alt="CI Status" /></a>
  <a href="#strictly-read-only-design-no-packet-driver-needed-in-v1"><img src="https://img.shields.io/badge/Mode-Read--Only%20%C2%B7%20No%20Driver-0ea5e9?style=for-the-badge" alt="Strictly Read-Only, No Driver" /></a>
  <a href="#testing--code-quality"><img src="https://img.shields.io/badge/Clippy-0%20warnings-22c55e?style=for-the-badge" alt="Clippy 0 warnings" /></a>
</p>

<p align="center">
  <strong>Language / اللغة:</strong> <a href="#english">English</a> · <a href="#العربية">العربية</a>
</p>

---

## English

### Overview

**NetLedger** gives Windows users and security analysts clear, local-first visibility into outbound network activity per process—without kernel drivers, packet capture engines, cloud telemetry, or firewall tampering.

Using only standard read-only Windows APIs, NetLedger continuously inspects active outbound TCPv4/TCPv6 sockets, resolves owning executables and their SHA-256 hashes, verifies embedded Authenticode and Windows Catalog signatures, learns a per-process baseline in a local SQLite ledger, raises deduplicated alerts on unfamiliar outbound destinations or binary changes, and exports filtered CSV, JSON, and NDJSON reports.

### Interface Showcase (Aegis Native Graphite TUI)

<p>
  <img src="docs/screenshots/netledger-tui.png" alt="NetLedger v0.2.0 Aegis Native Graphite TUI with Live Inspector" width="100%" />
</p>

- **Aegis Native Graphite TUI & Live Inspector (`i`):** Four-tab real-time dashboard (**Live**, **Alerts**, **Processes**, **Baseline**) with a toggleable side-by-side **Live Inspector** pane (`i` to toggle, `J`/`K` to scroll, `Enter` for full-screen detail modal), quick semantic filters (`f`/`F`, `c`/`0` reset), and multi-mode sorting (`s`/`S`).
- **Responsive Viewport Support (`60×18`..`136×36+`):** Adapts table column budgets, tab labels, inspector layout, and wrapped modal scroll clamping smoothly from compact `60×18` terminals up to `136×36+` widescreens, with pinned exit/help keys in the footer and full `NO_COLOR` support.
- **Panic-Safe Terminal Guard:** Idempotent `TerminalGuard` + `Once`-installed panic hook guarantees raw mode, alternate screen, and cursor visibility are always restored on normal exit or unexpected panic.

### Strictly Read-Only Design (No Packet Driver Needed in v1)

NetLedger v1 is built around a strict non-invasive guarantee:

- **Zero kernel drivers:** No Npcap, WinPcap, WFP callouts, or NDIS filter drivers.
- **Zero socket or firewall mutation:** Mutating APIs such as `SetTcpEntry` are never imported or invoked; NetLedger never blocks, resets, or alters live traffic.
- **Zero elevation required:** Opens processes with `PROCESS_QUERY_LIMITED_INFORMATION` and falls back to read-only `CreateToolhelp32Snapshot` for protected/PPL system processes (marked cleanly as `AccessDenied`).
- **Offline-safe signature & revocation verification:** `WinVerifyTrust` runs with `WTD_UI_NONE`, `WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT`, and `WTD_CACHE_ONLY_URL_RETRIEVAL` so NetLedger checks local OS CRL/OCSP revocation caches without ever triggering surprise outbound connections.
- **Air-gap ready, FCrDNS & IPv6/DNS hardened:** Live DNS resolution performs Forward-Confirmed Reverse DNS (FCrDNS: `getnameinfo` PTR followed by forward `getaddrinfo` verification so spoofed PTR records never suppress baseline alerts, while skipping private/RFC1918/link-local IPs by default to prevent LAN LLMNR/mDNS leaks). `is_verified_dns_hostname` rejects PTR hostnames containing unsafe control/`BiDi` characters, path/bracket/colon delimiters (`[`, `]`, `/`, `\`, `:`), or raw/bracketed IP literals, and endpoints use canonical bracketed `[ipv6]:port` formatting. Pass `--no-dns` for strict zero-outbound-packet operation.
- **Display & Export Hardening (BiDi / ANSI / CSV Smuggling):** Centralized sanitization (`src/sanitize.rs`) strips 7-bit and 8-bit ANSI CSI / OSC (`OSC 52` clipboard hijack, `OSC 8` hyperlinks, `OSC 0/2` title spoofing) / DCS / C1 escapes, Unicode `BiDi` Trojan-Source overrides (`U+202A..=U+202E`, `U+2066..=U+2069`, `U+200E..=U+200F`, `U+061C`), BOM (`U+FEFF`), and C0/C1/DEL/NUL controls across TUI, CLI, and CSV/JSON/NDJSON exports while leaving persisted SQLite baseline keys verbatim. CSV exports also neutralize formula-smuggling payloads (`=`, `+`, `-`, `@`, `|`, `\t`, `\r`, `\n`) even when disguised behind leading whitespace, control bytes, `BiDi` overrides, or BOM.
- **Data minimization & local retention:** SQLite runs with `PRAGMA secure_delete = ON`, `PRAGMA auto_vacuum = INCREMENTAL`, and owner-only permissions on both Unix (`0600`/`0700`) and Windows (Protected DACL); configure retention via `--retention-days <N>`, securely wipe history with `netledger purge --older-than-days <N>` (preserving unreviewed open alerts) or `netledger purge --all` (WAL truncate + `VACUUM`), and scrub usernames/local IPs/private endpoints when sharing reports via `netledger export --redact`.

### Key Features

| Capability | Implementation Details |
|---|---|
| **Outbound Connection Tracking** | `GetExtendedTcpTable` (`TCP_TABLE_OWNER_MODULE_ALL`, `AF_INET` & `AF_INET6`) with `GetProcessTimes` PID-reuse detection, canonical `[ipv6]:port` formatting, and dual-stack listener-aware outbound filtering (excludes `LISTEN`, `SYN_RCVD`, loopback/IPv4-mapped loopback by default, and accepted inbound server connections while retaining `SYN_SENT` and client-initiated sessions). |
| **Process & Binary Verification** | `QueryFullProcessImageNameW`, streaming SHA-256 hashing cached by `(path, size, mtime)`, embedded `WinVerifyTrust` + multi-catalog Windows Catalog fallback (`CryptCATAdmin*`, SHA-256 → SHA-1), and TOCTOU-free publisher Common Name extraction via `WTHelperProvDataFromStateData` / `CertGetNameStringW`. |
| **Baseline Learning Engine** | Starts in `Learning` mode (default 24h, configurable or manually lockable), learns FCrDNS-verified per-process destination rules (with strict PTR hostname validation), then transitions to `Monitoring` mode. Supports `domain_or_ip_port` (default, resilient to CDN IP rotation with a cloud/tunnel/DDNS deny-collapse list protecting `amazonaws.com`, `googleusercontent.com`, `1e100.net`, `run.app`, etc.), `host_or_ip_port`, and `exact_ip_port`. |
| **Structured Anomaly Alerts** | Deduplicated alerts with cooldown windows for: `NewDestination`, `NewPort`, `NewProcess`, `UnsignedBinary`, `InvalidSignature` (tampered/revoked/untrusted), and `BinaryChanged` (SHA-256 drift or signature degradation on a baselined executable). |
| **Local-First SQLite Ledger** | Embedded SQLite (`rusqlite` bundled, WAL mode, indexed queries, schema migrations, configurable automatic retention pruning & incremental vacuum). Default path: `%LOCALAPPDATA%\NetLedger\netledger.db`. |
| **Aegis Native Graphite TUI** | Non-blocking multi-threaded `ratatui` console with 4 views (**Live**, **Alerts**, **Processes**, **Baseline**), side-by-side **Live Inspector** (`i` toggle, `J`/`K` scroll) + `Enter` full-screen detail modal, responsive `60×18`..`136×36+` layout budgets, `NO_COLOR` mode, panic-safe terminal guard, real-time `/` search, `f`/`F` quick filters, `s`/`S` sorting, one-key alert triage (`t`/`a`/`d`), `L` lock/learn toggle, and `e`/`E` instant CSV/JSON export. |
| **Hardened CSV / JSON / NDJSON Export** | Export `connections`, `destinations`, `alerts`, `baseline`, or `processes` with centralized BiDi/ANSI/C1 sanitization and OWASP CSV formula-smuggling neutralization (including `|` and leading whitespace/control/`BiDi`/BOM prefixes) to file or stdout with process, remote, port, signature, time-range, open-only, and limit filters. |
| **Cross-Platform Demo Mode** | Built-in `--demo` Windows workstation telemetry simulator (plus a read-only Linux `/proc/net/tcp` fallback for development) so you can explore the TUI and alert workflows anywhere. |

### Architecture

```text
+-----------------------------------------------------------------------------+
|  Windows Read-Only Collection Layer (Zero Drivers, Zero Socket Mutation)    |
|  - GetExtendedTcpTable (TCPv4 / TCPv6, PID-reuse & dual-stack filter)       |
|  - OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION) + GetProcessTimes         |
|  - WinVerifyTrust + CryptCATAdmin* + WTHelper* + LRU-cached SHA-256         |
|  - Local TTL-cached FCrDNS (getnameinfo + forward confirm, or --no-dns)     |
+-------------------------------------+---------------------------------------+
                                      |
                                      v
+-----------------------------------------------------------------------------+
|  Polling & Baseline Engine (src/engine.rs, src/baseline.rs)                 |
|  - Active socket session diffing (logs new sessions & state transitions)    |
|  - Learning -> Monitoring lifecycle (auto-expiry or manual lock/resume)     |
|  - Multi-tenant-safe registrable domain matching + binary change detection  |
|  - Deduplicated alert generation with cooldowns                             |
+-------------------------------------+---------------------------------------+
                                      |
                                      v
+-----------------------------------------------------------------------------+
|  Local SQLite WAL Ledger (src/store.rs)                                     |
|  Tables: processes | destinations | connection_events | baseline_rules |    |
|          alerts | app_meta | schema_migrations                              |
+------------------+-----------------------------+----------------------------+
                   |                             |
                   v                             v
    +-----------------------------+   +----------------------------------+
    |  Interactive ratatui TUI    |   |  CLI & Forensic Exporters        |
    |  Live / Alerts / Procs /    |   |  watch / status / baseline /     |
    |  Baseline + Inspector       |   |  alerts / export (CSV/JSON/NDJ)  |
    +-----------------------------+   +----------------------------------+
```

### Installation, Build & Run

#### Install on Windows via Scoop
```powershell
scoop bucket add byahmadammar https://github.com/byahmadammar/scoop-bucket
scoop install byahmadammar/netledger
```

Prebuilt Windows (`.zip`) and Linux (`.tar.gz`) release archives—with `.sha256` sidecars, consolidated `SHA256SUMS.txt`, CycloneDX SBOMs, and SLSA build provenance attestations—are also published on [GitHub Releases](https://github.com/byahmadammar/netledger/releases).

#### Prerequisites (Building from Source)
- Rust `1.89+` (`rustup`, `cargo`). SQLite is statically bundled via `rusqlite`, so no external SQLite DLL is needed.

#### Native Windows Build
```powershell
git clone https://github.com/byahmadammar/netledger.git
cd netledger
cargo build --release --locked
.\target\release\netledger.exe
```

#### Cross-Compile a Windows `.exe` from Linux
```bash
rustup target add x86_64-pc-windows-gnu
sudo apt-get install -y gcc-mingw-w64-x86-64
cargo build --release --locked --target x86_64-pc-windows-gnu
# Produces: target/x86_64-pc-windows-gnu/release/netledger.exe
```

#### Try Immediately in Demo Mode (Any OS)
```bash
cargo run -- --demo tui
```

### CLI Usage Examples

```powershell
# Launch interactive TUI (default subcommand)
netledger

# Launch TUI with a 2-hour initial learning window and strict IP+port baseline matching
netledger --learn-hours 2 --scope exact_ip_port tui

# Air-gapped headless monitoring with NDJSON output (zero DNS lookups)
netledger --no-dns watch --json

# Check database statistics and baseline mode
netledger status

# Lock the learned baseline immediately and switch to Monitoring mode
netledger baseline lock

# Resume learning for 30 minutes (preserves existing trusted rules)
netledger baseline learn --minutes 30

# Manually trust an outbound destination for a process
netledger baseline trust --process "C:\Program Files\Git\usr\bin\ssh.exe" --remote github.com --port 22

# Review and triage open alerts
netledger alerts list
netledger alerts trust 4
netledger alerts ack 5
netledger alerts dismiss 6

# Export open alerts as pretty JSON
netledger export --dataset alerts --format json --open-only --output alerts.json

# Export all unsigned binary connections as CSV
netledger export --dataset connections --format csv --signature unsigned --output unsigned_conns.csv

# Stream destinations as NDJSON to stdout
netledger export --dataset destinations --format ndjson --process chrome
```

### TUI Keyboard Shortcuts

| Key | Action |
|---|---|
| `1` / `2` / `3` / `4` | Switch between **Live**, **Alerts**, **Processes**, and **Baseline** tabs |
| `Tab` / `Shift+Tab` / `←` `→` / `h` `l` | Cycle next / previous tab |
| `j` / `k` / `↑` / `↓` | Move selection up / down (`g`/`G` top/bottom, `PgUp`/`PgDn` jump 10) |
| `i` | Toggle side-by-side **Live Inspector** pane (full-width table when hidden) |
| `J` / `K` | Scroll the **Live Inspector** pane down / up |
| `Enter` | Open / close full-screen **Detail Inspector** modal (exe path, SHA-256, signer, catalog, FCrDNS, reason) |
| `/` | Live search current tab (process, IP, hostname, signature status, alert kind/status; `Ctrl+U` clears input) |
| `f` / `F` | Cycle quick semantic filter (`All` → `Untrusted` → `New/Alert` → `Baselined`) |
| `c` / `0` | Reset search query and quick filter |
| `s` / `S` | Cycle sort order (`Anomaly↓`, `Process↑`, `Endpoint↑`, `Hits↓`, `Recent↓`) |
| `Esc` | Close modal popup, clear active filters, or quit if idle |
| `t` | Trust selected alert (or live connection) and promote it into the baseline |
| `a` / `d` | Acknowledge (`a`) or Dismiss (`d`) the selected alert on the **Alerts** tab |
| `x` / `Delete` | Remove the selected rule on the **Baseline** tab |
| `L` | Toggle **Learning** ↔ **Monitoring** mode (locks baseline immediately or resumes 1h learning) |
| `e` / `E` | Export active tab dataset to **CSV** (`e`) or **JSON** (`E`) in `--export-dir` |
| `Space` / `p` / `r` | Pause/resume live polling (`Space`/`p`) or trigger immediate refresh (`r`) |
| `?` / `q` | Toggle keyboard help overlay (`?`) or quit (`q` / `Ctrl+C`) |

### Testing & Code Quality

```bash
# Run all unit and integration tests (including headless ratatui TestBackend tests)
cargo test --all-targets --locked

# Lint with zero warnings on native target
cargo clippy --all-targets --locked -- -D warnings

# Lint Windows IP Helper & WinTrust code from Linux
cargo clippy --target x86_64-pc-windows-gnu --all-targets --locked -- -D warnings
```

### Known v1 Limitations & Roadmap

Because NetLedger v1 is strictly read-only with no kernel driver or ETW session:
1. **Short-lived TCP connections** that open and close entirely between two poll intervals (default `1000ms`, tunable down to `100ms` via `--poll-ms`) may not be captured.
2. **UDP remote endpoints** are not exposed by Windows `GetExtendedUdpTable` (only local bound sockets and PIDs are available without ETW/WFP), so outbound destination logging focuses accurately on TCPv4/TCPv6 rather than fabricating UDP peer data.
3. **Protected / PPL system processes** (e.g., `System` PID 4 or EDR services) may deny `OpenProcess` when running without administrator privileges; NetLedger resolves their name via read-only ToolHelp snapshots and marks signature status as `AccessDenied`.

Planned for future versions: optional opt-in Windows ETW (`Microsoft-Windows-Kernel-Network`) collector for sub-millisecond TCP/UDP events, DNS query correlation via ETW (`Microsoft-Windows-DNS-Client`), and signed Windows MSI/winget releases.

---

<a id="العربية"></a>
<div dir="rtl">

## العربية

### نظرة عامة

**NetLedger** هي أداة محلية بالكامل (Local-First) ومخصّصة للقراءة فقط (Strictly Read-Only) مكتوبة بلغة **Rust** لتسجيل ومراقبة الاتصالات الصادرة على نظام **Windows** لكل عملية على حدة، وذلك باستخدام واجهات **Windows IP Helper APIs** وقاعدة بيانات **SQLite** وواجهة طرفية تفاعلية مبنية على **ratatui** — دون الحاجة لأي تعريف نواة (Kernel/Packet Driver) أو تعديل على جدار الحماية أو أي قياس عن بُعد (Telemetry).

تراقب الأداة اتصالات TCP الصادرة (IPv4 و IPv6)، وتحدد المسار الكامل للملف التنفيذي وبصمته الرقمية (**SHA-256**)، وتتحقق من حالة التوقيع الرقمي (**Authenticode** و **Windows Catalog**)، ثم تتعلم تلقائيًا سلوك الاتصالات المعتاد لكل برنامج (**Baseline**) وتُطلق تنبيهات فورية عند ظهور وجهات أو منافذ غريبة أو عمليات غير موقّعة أو عند تغيّر بصمة ملف تنفيذي موثوق، مع دعم التصدير إلى **CSV** و **JSON** و **NDJSON**.

### ضمان القراءة فقط بالكامل (بدون تعريف حزم في الإصدار v1)

صُمّم الإصدار الأول من NetLedger ليكون آمنًا وغير تدخّلي بنسبة 100%:

- **بدون أي تعريفات نواة:** لا يعتمد على Npcap أو WinPcap أو WFP Callouts أو أي محرك التقاط حزم.
- **لا تعديل على الشبكة أو الجدار الناري:** لا يتم استدعاء أي واجهة قادرة على إنهاء الاتصالات (مثل `SetTcpEntry`)، والأداة تراقب فقط دون حظر أو تعديل حركة المرور.
- **لا يتطلب صلاحيات المسؤول (Administrator):** يستخدم أقل صلاحية قراءة (`PROCESS_QUERY_LIMITED_INFORMATION`) مع بديل للقراءة فقط عبر `CreateToolhelp32Snapshot` لعرض أسماء العمليات المحمية بأمان وتصنيف توقيعها كـ `AccessDenied`.
- **تحقق آمن من التوقيع والإبطال دون اتصال خارجي:** يعمل `WinVerifyTrust` مع أعلام `WTD_UI_NONE` و `WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT` و `WTD_CACHE_ONLY_URL_RETRIEVAL` للاستفادة من ذاكرة الإبطال المحلية (CRL/OCSP) دون إطلاق أي طلبات شبكة صادرة غير متوقعة.
- **دعم العمل المعزول وتحصين `FCrDNS` و IPv6/DNS:** يجري التحليل العكسي عبر `getnameinfo` متبوعًا بتأكيد أمامي (`FCrDNS` عبر `getaddrinfo`) لمنع تزوير سجلات PTR من تجاوز تنبيهات خط الأساس (مع تخطّي عناوين الشبكة الخاصة/المحلية افتراضيًا لمنع بث LLMNR/mDNS)، مع رفض أسماء PTR التي تحتوي محارف تحكم أو `BiDi` أو فواصل مسار/أقواس (`[`, `]`, `/`, `\`, `:`) أو عناوين IP صريحة، وتنسيق عناوين IPv6 بصيغة قياسية `[ipv6]:port`. ويمكن تعطيل DNS تمامًا عبر `--no-dns` لضمان صفر حزم صادرة.
- **تطهير العرض ومنع تهريب معادلات CSV (`BiDi` / `ANSI` / `CSV`):** يزيل المطهّر المركزي (`src/sanitize.rs`) تسلسلات ANSI/OSC (`OSC 52` و `OSC 8` و `OSC 0/2`) و DCS و C1 ومحارف التوجيه الثنائي (**BiDi Trojan-Source**) و BOM ومحارف التحكم في الواجهة الطرفية وسطر الأوامر والتصدير (CSV/JSON/NDJSON) مع إبقاء مفاتيح خط الأساس في SQLite دون تغيير، كما يعطّل حقن معادلات CSV (`=`, `+`, `-`, `@`, `|`, `\t`, `\r`, `\n`) حتى عند إخفائها خلف مسافات أو محارف تحكم أو `BiDi` أو BOM. كما تعمل قاعدة SQLite مع `PRAGMA auto_vacuum = INCREMENTAL` وصلاحيات محصورة بالمستخدم على Unix و Windows (Protected DACL)، ويدعم `netledger purge` حذف السجل بأمان مع الحفاظ على التنبيهات المفتوحة غير المراجعة، و `netledger export --redact` لتنقيح التقارير قبل مشاركتها.

### المزايا الرئيسية

| الميزة | التفاصيل التقنية |
|---|---|
| **رصد الاتصالات الصادرة لكل عملية** | قراءة جداول TCPv4 و TCPv6 عبر `GetExtendedTcpTable` (`TCP_TABLE_OWNER_MODULE_ALL`) مع رصد إعادة استخدام PID عبر `GetProcessTimes` وتنسيق `[ipv6]:port` وفرز دقيق مزدوج المكدس يستبعد منافذ الاستماع (`LISTEN`) والاتصالات الواردة المقبولة و `SYN_RCVD`، ويركز على الاتصالات الصادرة الفعلية. |
| **التحقق من التوقيع الرقمي وبصمة الملف** | استخراج مسار الملف التنفيذي عبر `QueryFullProcessImageNameW`، وحساب بصمة `SHA-256` مع التخزين المؤقت LRU حسب حجم الملف ووقت تعديله، والتحقق عبر `WinVerifyTrust` وجميع كتالوجات ويندوز المطابقة (`CryptCATAdmin*`)، واستخراج اسم الناشر (Signer CN) مباشرة من حالة WinTrust عبر `WTHelperProvDataFromStateData`. |
| **تعلّم خط الأساس التلقائي (Baseline Learning)** | تبدأ الأداة بوضع **التعلّم (`Learning`)** لمدة قابلة للتخصيص (افتراضيًا 24 ساعة أو قفل يدوي فوري)، ثم تنتقل إلى وضع **المراقبة (`Monitoring`)** مع نطاق مطابقة ذكي للنطاقات المؤكَّدة بـ `FCrDNS` يحمي من تغيّر عناوين IP لشبكات CDN مع منع التعميم الخطر على نطاقات الاستضافة المشتركة والأنفاق مثل `amazonaws.com` و `googleusercontent.com` و `1e100.net` و `run.app`. |
| **نظام تنبيهات منظم بدون إزعاج مكرر** | يولّد تنبيهات مجمّعة (مع فترة تهدئة Cooldown) لحالات: وجهة جديدة (`NewDestination`)، منفذ جديد (`NewPort`)، عملية جديدة (`NewProcess`)، ملف غير موقّع (`UnsignedBinary`)، توقيع تالف أو غير موثوق (`InvalidSignature`)، وتغيّر بصمة أو تراجع توقيع ملف موثوق سابقًا (`BinaryChanged`). |
| **سجل محلي سريع بقاعدة SQLite WAL** | قاعدة بيانات محلية مدمجة في `%LOCALAPPDATA%\NetLedger\netledger.db` بنمط `WAL` و `auto_vacuum = INCREMENTAL` وفهارس سريعة وترحيل تلقائي للمخطط وتنظيف دوري للأحداث القديمة. |
| **واجهة Aegis Native Graphite الطرفية (`ratatui` TUI)** | واجهة غير محجوبة بأربعة تبويبات (**Live**، **Alerts**، **Processes**، **Baseline**) ولوحة **فحص حي جانبية (`i`)** قابلة للتمرير (`J`/`K`) مع نافذة تفاصيل كاملة (`Enter`)، وتصميم متجاوب من `60×18` حتى `136×36+`، وحماية تلقائية لاستعادة الطرفية عند الأعطال (`TerminalGuard` + panic hook)، ودعم `NO_COLOR`، وبحث فوري (`/`)، وفلاتر سريعة (`f`/`F`)، وفرز متعدد (`s`/`S`)، واعتماد/إقرار التنبيهات بضغطة زر (`t`/`a`/`d`)، وتصدير فوري (`e`/`E`). |
| **التصدير المحصّن إلى CSV و JSON و NDJSON** | تصدير أي جدول (`connections`، `destinations`، `alerts`، `baseline`، `processes`) مع تطهير `BiDi`/`ANSI`/`C1` وتحييد محصّن لتهريب معادلات CSV وفلاتر حسب العملية، العنوان البعيد، المنفذ، حالة التوقيع، النطاق الزمني، أو التنبيهات المفتوحة فقط. |
| **وضع المحاكاة (`--demo`)** | بيئة محاكاة واقعية لمحطة عمل Windows تتيح تجربة التعلّم والتنبيهات والواجهة الطرفية والتصدير فورًا على أي نظام تشغيل. |

### التثبيت والبناء والتشغيل على نظام Windows

#### التثبيت السريع عبر Scoop

</div>

```powershell
scoop bucket add byahmadammar https://github.com/byahmadammar/scoop-bucket
scoop install byahmadammar/netledger
```

<div dir="rtl">

#### البناء من المصدر

</div>

```powershell
# المتطلبات: Rust 1.89+ (قاعدة بيانات SQLite مدمجة تلقائيًا دون ملفات DLL إضافية)
cargo build --release --locked
.\target\release\netledger.exe
```

<div dir="rtl">

#### التشغيل الفوري في وضع المحاكاة (`--demo`)

</div>

```bash
cargo run -- --demo tui
```

<div dir="rtl">

### أمثلة لأوامر سطر الأوامر (CLI)

</div>

```powershell
# فتح الواجهة الطرفية التفاعلية (الأمر الافتراضي)
netledger

# تشغيل المراقبة في الخلفية بصيغة NDJSON بدون استعلامات DNS
netledger --no-dns watch --json

# عرض ملخص الحالة والإحصاءات
netledger status

# قفل خط الأساس والانتقال الفوري إلى وضع المراقبة
netledger baseline lock

# استئناف التعلّم لمدة 30 دقيقة مع الاحتفاظ بالقواعد السابقة
netledger baseline learn --minutes 30

# إضافة وجهة موثوقة يدويًا لعملية محددة
netledger baseline trust --process "C:\Program Files\Git\usr\bin\ssh.exe" --remote github.com --port 22

# استعراض التنبيهات المفتوحة والتعامل معها
netledger alerts list
netledger alerts trust 4
netledger alerts ack 5

# تصدير التنبيهات المفتوحة بصيغة JSON
netledger export --dataset alerts --format json --open-only --output alerts.json

# تصدير اتصالات الملفات غير الموقّعة بصيغة CSV
netledger export --dataset connections --format csv --signature unsigned --output unsigned_conns.csv
```

<div dir="rtl">

### اختصارات الواجهة الطرفية (TUI)

| الاختصار | الوظيفة |
|---|---|
| `1` / `2` / `3` / `4` | التنقل بين تبويبات: الاتصالات الحية، التنبيهات، العمليات، وخط الأساس |
| `Tab` / `Shift+Tab` / `←` `→` / `h` `l` | التبديل إلى التبويب التالي أو السابق |
| `j` / `k` / `↑` / `↓` | تحريك المؤشر للأعلى والأسفل (`g`/`G` للبداية والنهاية، `PgUp`/`PgDn` للقفز 10 صفوف) |
| `i` | إظهار أو إخفاء لوحة **الفحص الحي (Live Inspector)** الجانبية |
| `J` / `K` | تمرير محتوى لوحة الفحص الحي للأعلى والأسفل |
| `Enter` | فتح/إغلاق نافذة التفاصيل الكاملة (المسار، بصمة SHA-256، الناشر، FCrDNS، سبب التنبيه) |
| `/` | فتح شريط البحث الفوري (`Ctrl+U` لمسح النص، `Esc` للإغلاق أو إلغاء التصفية) |
| `f` / `F` | تدوير الفلتر السريع (`All` → `Untrusted` → `New/Alert` → `Baselined`) |
| `c` / `0` | إعادة ضبط البحث والفلتر السريع |
| `s` / `S` | تغيير ترتيب الجدول (`Anomaly↓`، `Process↑`، `Endpoint↑`، `Hits↓`، `Recent↓`) |
| `t` | الوثوق بالتنبيه أو الاتصال المحدد وترقيته مباشرةً إلى خط الأساس |
| `a` / `d` | تأكيد الاطلاع (`a`) أو تجاهل (`d`) التنبيه المحدد |
| `x` / `Delete` | حذف قاعدة من تبويب خط الأساس (`Baseline`) |
| `L` | التبديل بين وضع التعلّم (`Learning`) ووضع المراقبة (`Monitoring`) |
| `e` / `E` | تصدير بيانات التبويب الحالي فورًا إلى `CSV` (`e`) أو `JSON` (`E`) |
| `Space` / `p` / `r` | إيقاف/استئناف التحديث الحي (`Space`/`p`) أو التحديث الفوري (`r`) |
| `?` / `q` | عرض دليل الاختصارات (`?`) أو الخروج من البرنامج (`q` / `Ctrl+C`) |

### القيود المعروفة في الإصدار الأول (v1) وخارطة الطريق

نظرًا لالتزام الإصدار الأول بالقراءة فقط دون أي تعريف نواة:

1. **الاتصالات القصيرة جدًا** التي تبدأ وتُغلق بالكامل بين دورتَي فحص (الافتراضي `1000ms` ويمكن خفضه حتى `100ms` عبر `--poll-ms`) قد لا تظهر في اللقطة الدورية.
2. **اتصالات UDP البعيدة** لا توفر واجهة `GetExtendedUdpTable` في Windows عناوين الطرف البعيد لها (تُظهر المنافذ المحلية فقط)، لذا يركز سجل الوجهات الصادرة بدقة على اتصالات TCPv4/TCPv6 دون افتراض بيانات غير دقيقة.
3. **العمليات المحمية في النظام** (مثل `System` أو خدمات الحماية PPL) قد ترفض `OpenProcess` دون صلاحيات مسؤول؛ وتتعامل NetLedger معها بسلاسة عبر عرض اسمها وتصنيف توقيعها كـ `AccessDenied`.

في الإصدارات القادمة: خيار متقدم اختياري للرصد عبر Windows ETW لالتقاط اتصالات TCP/UDP فائقة القِصر وربط استعلامات DNS المحلية مباشرةً بالعمليات.

</div>

---

## License

MIT License — see [LICENSE](LICENSE).
