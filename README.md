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

### Strictly Read-Only Design (No Packet Driver Needed in v1)

NetLedger v1 is built around a strict non-invasive guarantee:

- **Zero kernel drivers:** No Npcap, WinPcap, WFP callouts, or NDIS filter drivers.
- **Zero socket or firewall mutation:** Mutating APIs such as `SetTcpEntry` are never imported or invoked; NetLedger never blocks, resets, or alters live traffic.
- **Zero elevation required:** Opens processes with `PROCESS_QUERY_LIMITED_INFORMATION` and falls back to read-only `CreateToolhelp32Snapshot` for protected/PPL system processes (marked cleanly as `AccessDenied`).
- **Offline-safe signature & revocation verification:** `WinVerifyTrust` runs with `WTD_UI_NONE`, `WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT`, and `WTD_CACHE_ONLY_URL_RETRIEVAL` so NetLedger checks local OS CRL/OCSP revocation caches without ever triggering surprise outbound connections.
- **Air-gap ready, FCrDNS-hardened & DNS privacy:** Live DNS resolution performs Forward-Confirmed Reverse DNS (FCrDNS: `getnameinfo` PTR followed by forward `getaddrinfo` verification so spoofed PTR records never suppress baseline alerts, while skipping private/RFC1918/link-local IPs by default to prevent LAN LLMNR/mDNS leaks). Pass `--no-dns` for strict zero-outbound-packet operation.
- **Data minimization & local retention:** SQLite runs with `PRAGMA secure_delete = ON`, `PRAGMA auto_vacuum = INCREMENTAL`, and owner-only permissions on both Unix (`0600`/`0700`) and Windows (Protected DACL); configure retention via `--retention-days <N>`, securely wipe history with `netledger purge --older-than-days <N>` (preserving unreviewed open alerts) or `netledger purge --all` (WAL truncate + `VACUUM`), and scrub usernames/local IPs/private endpoints when sharing reports via `netledger export --redact`.

### Key Features

| Capability | Implementation Details |
|---|---|
| **Outbound Connection Tracking** | `GetExtendedTcpTable` (`TCP_TABLE_OWNER_MODULE_ALL`, `AF_INET` & `AF_INET6`) with `GetProcessTimes` PID-reuse detection and dual-stack listener-aware outbound filtering (excludes `LISTEN`, `SYN_RCVD`, loopback/IPv4-mapped loopback by default, and accepted inbound server connections while retaining `SYN_SENT` and client-initiated sessions). |
| **Process & Binary Verification** | `QueryFullProcessImageNameW`, streaming SHA-256 hashing cached by `(path, size, mtime)`, embedded `WinVerifyTrust` + multi-catalog Windows Catalog fallback (`CryptCATAdmin*`, SHA-256 → SHA-1), and TOCTOU-free publisher Common Name extraction via `WTHelperProvDataFromStateData` / `CertGetNameStringW`. |
| **Baseline Learning Engine** | Starts in `Learning` mode (default 24h, configurable or manually lockable), learns FCrDNS-verified per-process destination rules, then transitions to `Monitoring` mode. Supports `domain_or_ip_port` (default, resilient to CDN IP rotation with a cloud/tunnel/DDNS deny-collapse list protecting `amazonaws.com`, `googleusercontent.com`, `1e100.net`, `run.app`, etc.), `host_or_ip_port`, and `exact_ip_port`. |
| **Structured Anomaly Alerts** | Deduplicated alerts with cooldown windows for: `NewDestination`, `NewPort`, `NewProcess`, `UnsignedBinary`, `InvalidSignature` (tampered/revoked/untrusted), and `BinaryChanged` (SHA-256 drift or signature degradation on a baselined executable). |
| **Local-First SQLite Ledger** | Embedded SQLite (`rusqlite` bundled, WAL mode, indexed queries, schema migrations, configurable automatic retention pruning & incremental vacuum). Default path: `%LOCALAPPDATA%\NetLedger\netledger.db`. |
| **Interactive `ratatui` TUI** | Non-blocking multi-threaded console with 4 views (**Live**, **Alerts**, **Processes**, **Baseline**), real-time `/` filtering, `Enter` full metadata inspector, one-key alert triage (`t` trust into baseline, `a` acknowledge, `d` dismiss), `L` lock/learn toggle, and `e`/`E` instant CSV/JSON export. |
| **CSV / JSON / NDJSON Export** | Export `connections`, `destinations`, `alerts`, `baseline`, or `processes` (with automatic CSV formula-injection neutralization) to file or stdout with process, remote, port, signature, time-range, open-only, and limit filters. |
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

### Build & Run

#### Prerequisites
- Rust `1.89+` (`rustup`, `cargo`). SQLite is statically bundled via `rusqlite`, so no external SQLite DLL is needed.

#### Native Windows Build
```powershell
git clone https://github.com/byahmadammar/netledger.git
cd netledger
cargo build --release
.\target\release\netledger.exe
```

#### Cross-Compile a Windows `.exe` from Linux
```bash
rustup target add x86_64-pc-windows-gnu
sudo apt-get install -y gcc-mingw-w64-x86-64
cargo build --release --target x86_64-pc-windows-gnu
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
| `Tab` / `Shift+Tab` | Cycle next / previous tab |
| `j` / `k` / `↑` / `↓` | Move selection up / down (`g`/`G` top/bottom, `PgUp`/`PgDn` jump 10) |
| `Enter` | Open / close full **Detail Inspector** (exe path, SHA-256, signer, catalog, DNS, reason) |
| `/` | Filter current tab (process, IP, hostname, signature status, alert kind/status) |
| `Esc` | Close modal popup or clear active filter |
| `t` | Trust selected alert (or live connection) and promote it into the baseline |
| `a` / `d` | Acknowledge (`a`) or Dismiss (`d`) the selected alert on the **Alerts** tab |
| `x` | Remove the selected rule on the **Baseline** tab |
| `L` | Toggle **Learning** ↔ **Monitoring** mode (locks baseline immediately or resumes 1h learning) |
| `e` / `E` | Export active tab dataset to **CSV** (`e`) or **JSON** (`E`) in `--export-dir` |
| `Space` / `r` | Pause/resume live polling (`Space`) or trigger immediate refresh (`r`) |
| `?` / `q` | Toggle keyboard help overlay (`?`) or quit (`q` / `Ctrl+C`) |

### Testing & Code Quality

```bash
# Run all unit and integration tests (including headless ratatui TestBackend tests)
cargo test

# Lint with zero warnings on native target
cargo clippy --all-targets -- -D warnings

# Lint Windows IP Helper & WinTrust code from Linux
cargo clippy --target x86_64-pc-windows-gnu --all-targets -- -D warnings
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
- **دعم العمل المعزول وتحصين `FCrDNS` وخصوصية DNS:** يجري التحليل العكسي عبر `getnameinfo` متبوعًا بتأكيد أمامي (`FCrDNS` عبر `getaddrinfo`) لمنع تزوير سجلات PTR من تجاوز تنبيهات خط الأساس (مع تخطّي عناوين الشبكة الخاصة/المحلية افتراضيًا لمنع بث LLMNR/mDNS)، ويمكن تعطيله تمامًا عبر الخيار `--no-dns` لضمان صفر حزم صادرة. كما تعمل قاعدة SQLite مع `PRAGMA auto_vacuum = INCREMENTAL` وصلاحيات محصورة بالمستخدم على Unix و Windows (Protected DACL)، ويدعم `netledger purge` حذف السجل بأمان مع الحفاظ على التنبيهات المفتوحة غير المراجعة، و `netledger export --redact` لتنقيح التقارير قبل مشاركتها.

### المزايا الرئيسية

| الميزة | التفاصيل التقنية |
|---|---|
| **رصد الاتصالات الصادرة لكل عملية** | قراءة جداول TCPv4 و TCPv6 عبر `GetExtendedTcpTable` (`TCP_TABLE_OWNER_MODULE_ALL`) مع رصد إعادة استخدام PID عبر `GetProcessTimes` وفرز دقيق مزدوج المكدس يستبعد منافذ الاستماع (`LISTEN`) والاتصالات الواردة المقبولة و `SYN_RCVD`، ويركز على الاتصالات الصادرة الفعلية. |
| **التحقق من التوقيع الرقمي وبصمة الملف** | استخراج مسار الملف التنفيذي عبر `QueryFullProcessImageNameW`، وحساب بصمة `SHA-256` مع التخزين المؤقت LRU حسب حجم الملف ووقت تعديله، والتحقق عبر `WinVerifyTrust` وجميع كتالوجات ويندوز المطابقة (`CryptCATAdmin*`)، واستخراج اسم الناشر (Signer CN) مباشرة من حالة WinTrust عبر `WTHelperProvDataFromStateData`. |
| **تعلّم خط الأساس التلقائي (Baseline Learning)** | تبدأ الأداة بوضع **التعلّم (`Learning`)** لمدة قابلة للتخصيص (افتراضيًا 24 ساعة أو قفل يدوي فوري)، ثم تنتقل إلى وضع **المراقبة (`Monitoring`)** مع نطاق مطابقة ذكي للنطاقات المؤكَّدة بـ `FCrDNS` يحمي من تغيّر عناوين IP لشبكات CDN مع منع التعميم الخطر على نطاقات الاستضافة المشتركة والأنفاق مثل `amazonaws.com` و `googleusercontent.com` و `1e100.net` و `run.app`. |
| **نظام تنبيهات منظم بدون إزعاج مكرر** | يولّد تنبيهات مجمّعة (مع فترة تهدئة Cooldown) لحالات: وجهة جديدة (`NewDestination`)، منفذ جديد (`NewPort`)، عملية جديدة (`NewProcess`)، ملف غير موقّع (`UnsignedBinary`)، توقيع تالف أو غير موثوق (`InvalidSignature`)، وتغيّر بصمة أو تراجع توقيع ملف موثوق سابقًا (`BinaryChanged`). |
| **سجل محلي سريع بقاعدة SQLite WAL** | قاعدة بيانات محلية مدمجة في `%LOCALAPPDATA%\NetLedger\netledger.db` بنمط `WAL` و `auto_vacuum = INCREMENTAL` وفهارس سريعة وترحيل تلقائي للمخطط وتنظيف دوري للأحداث القديمة. |
| **واجهة طرفية تفاعلية (`ratatui` TUI)** | واجهة غير محجوبة متعددة الخيوط بأربعة تبويبات (**الاتصالات الحية Live**، **التنبيهات Alerts**، **العمليات والتوقيعات Processes**، **قواعد خط الأساس Baseline**) مع تصفية فورية (`/`)، ونافذة فحص تفصيلي (`Enter`)، واعتماد أو إقرار التنبيهات بضغطة زر (`t` / `a` / `d`)، وتصدير سريع (`e` / `E`). |
| **التصدير إلى CSV و JSON و NDJSON** | تصدير أي جدول (`connections`، `destinations`، `alerts`، `baseline`، `processes`) مع تحييد تلقائي لحقن معادلات CSV وفلاتر حسب العملية، العنوان البعيد، المنفذ، حالة التوقيع، النطاق الزمني، أو التنبيهات المفتوحة فقط. |
| **وضع المحاكاة (`--demo`)** | بيئة محاكاة واقعية لمحطة عمل Windows تتيح تجربة التعلّم والتنبيهات والواجهة الطرفية والتصدير فورًا على أي نظام تشغيل. |

### البناء والتشغيل على نظام Windows

</div>

```powershell
# المتطلبات: Rust 1.89+ (قاعدة بيانات SQLite مدمجة تلقائيًا دون ملفات DLL إضافية)
cargo build --release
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
| `Tab` / `Shift+Tab` | التبديل إلى التبويب التالي أو السابق |
| `j` / `k` / `↑` / `↓` | تحريك المؤشر للأعلى والأسفل (`g`/`G` للبداية والنهاية) |
| `Enter` | عرض التفاصيل الكاملة (المسار، بصمة SHA-256، الناشر، DNS، سبب التنبيه) |
| `/` | فتح شريط البحث والتصفية الفورية (`Esc` لإلغاء التصفية أو إغلاق النافذة) |
| `t` | الوثوق بالتنبيه أو الاتصال المحدد وترقيته مباشرةً إلى خط الأساس |
| `a` / `d` | تأكيد الاطلاع (`a`) أو تجاهل (`d`) التنبيه المحدد |
| `x` | حذف قاعدة من تبويب خط الأساس (`Baseline`) |
| `L` | التبديل بين وضع التعلّم (`Learning`) ووضع المراقبة (`Monitoring`) |
| `e` / `E` | تصدير بيانات التبويب الحالي فورًا إلى `CSV` (`e`) أو `JSON` (`E`) |
| `Space` / `r` | إيقاف/استئناف التحديث الحي (`Space`) أو التحديث الفوري (`r`) |
| `?` / `q` | عرض دليل الاختصارات (`?`) أو الخروج من البرنامج (`q`) |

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
