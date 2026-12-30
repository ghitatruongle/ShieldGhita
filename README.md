# Shield Ghita

<div align="center">

**Master Internet Controller & Ultra-Fast Network Security Shield for Windows**

[![Version](https://img.shields.io/badge/version-0.1.5--beta1-blue.svg)](https://github.com/ghitatruongle/ShieldGhita)
[![License](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Platform](https://img.shields.io/badge/platform-Windows%2010%20%7C%2011-0078D6.svg)](https://microsoft.com)

[🇬🇧 English](#-english) &nbsp; | &nbsp; [🇻🇳 Tiếng Việt](#-tiếng-việt)

</div>

---

# 🇬🇧 English

**Shield Ghita** is a comprehensive, ultra-lightweight Windows network security controller and system-wide adblocker built with **Rust** and a modern **Slint UI** interface for peak performance, ultra-low resource usage, and rock-solid stability.

---

## Key Features

### 1. System-Wide Ad & Tracker Blocker
- **Comprehensive Ad Blocking**: Eliminates intrusive video ads, audio ads, banners, pop-ups, and trackers across all platforms:
  - **Video & Livestream**: YouTube, Twitch, TikTok, Facebook Video, etc.
  - **Music & Streaming**: Spotify, SoundCloud, Zing MP3, etc.
  - **Browsers & Desktop Apps**: Chrome, Edge, Firefox, Brave, and all native Windows applications.
- **IPv4 & IPv6 Block Answers**: Returns `0.0.0.0` (Type A) and `::` (Type AAAA) for immediate connection dropping without breaking HTTPS handshake lifecycles. *Honest scope:* block answers cover both address families, while LAN scanning and device control are IPv4-only.
- **World-Class Threat Feeds**: Integrated with AdGuard DNS Filter, OISD, StevenBlack Hosts, and Anudeep Adservers with scheduled automatic updates.
- **Real-Time In-App Toast Notifications**: Instant, smooth floating alerts whenever an ad or malicious tracker is intercepted.

### 2. Low-Latency Parallel DNS Racing & Memory Cache
- **Parallel Racing Engine**: Dispatches concurrent upstream queries to trusted DoH endpoints (Cloudflare `1.1.1.1`, Google `8.8.8.8`, Quad9 `9.9.9.9`), automatically adopting the fastest response.
- **Ultra-Fast In-Memory DNS Cache**: Delivers sub-`0.1ms` resolution times for frequently requested domain queries.

### 3. Active Local Area Network (LAN) Scanner
- **Active Layer 2 ARP Subnet Sweep**: Concurrently scans all 254 IP addresses across the local `/24` subnet using fast native `SendARP` Win32 API.
- **Detailed Hardware & Service Discovery**: Inspects IP address, MAC address, Hardware Manufacturer (OUI/Vendor), ICMP ping latency, NetBIOS hostnames, and open service ports (CCTV Camera, Smart TV, Mobile Phone, PC/Laptop, IoT).
- **Open Ports Risk Audit**: Probes 38 common service ports per device with HIGH / MEDIUM / SAFE risk badges and actionable hardening advice.
- **Detection Confidence Score**: Every device row shows how confidently it was identified (vendor + mDNS + SSDP + NetBIOS signals).

### 4. Intrusion Detection & Prevention (IDS / IPS)
- **DNS Flood / DoS Detection**: Flags abnormal per-client query bursts with an always-on hard rate limit that stays active even when IDS is toggled off.
- **DNS Tunneling & Data Exfiltration Watch**: Entropy analysis flags suspiciously encoded subdomains used for covert tunnels.
- **Underground Network Blocking**: Auto-drops queries to `.onion`, `.bit`, `.bazar` underground networks via NXDOMAIN drops. *Honest scope:* this is TLD-level blocking only — there is no botnet/C2 domain feed behind it.
- **ARP Spoofing / MITM Watchdog**: Detects unexpected changes of your gateway's MAC address. *Honest scope:* checked at every LAN scan (about every 2.5 minutes) and when you press Rescan — not a packet-level real-time monitor.
- **Inbound Port Scan Detection**: Flags remote hosts probing many distinct local ports within a short window, with optional IPS isolation of the scanner. *Honest scope:* reads the local socket table about every 3 seconds, so it sees probes against **open (listening)** ports; scans of closed ports leave nothing there to read.
- **Real-Time Incident Feed**: Color-coded incident log (CRITICAL / HIGH) with the exact IPS action taken for each threat, plus a live Security Score (0–100).

### 5. Real-time Traffic & Connection Inspector
- Live upload and download bandwidth throughput metrics read directly from kernel counters.
- Comprehensive active socket inspector tracking processes (PID, Process Name, Protocol, Local and Remote IP/Port tuples).

### 6. Master Internet Lock & Fail-Safe DNS Restoration
- **Master Internet Lock**: Cut internet for this PC **and** every LAN device using this DNS, with one click during security incidents. *Honest scope:* it blackholes DNS resolution and blocks outbound connections through WFP (full blocking needs Administrator rights — otherwise DNS-only and the app tells you so). LAN devices, loopback and local multicast stay reachable while locked. Unlock restores the network in one click, and the canary auto-lock releases itself after 5 minutes.
- **100% Fail-Safe DNS Restoration**: Backs up and automatically restores original network DNS settings (DHCP or Static) upon graceful shutdown or crash recovery.
- **Stealth Background Execution**: Zero black console window flashes or flickering during startup and background operation.

### 7. Settings, Multi-Language Support & Desktop Comfort
- In-app dynamic language switching between **English 🇬🇧**, **Tiếng Việt 🇻🇳**, **简体中文 🇨🇳** and **Русский 🇷🇺**; the setup installer itself runs in English, Tiếng Việt or 简体中文 and sets the startup language (switch to Русский in-app).
- Configurable settings for Windows autostart, close-to-tray / minimize-to-tray, start hidden in tray, ad-blocking notifications, and custom filter rules (blacklist + whitelist with validation).
- Resizable main window that remembers its position and size between sessions.
- One-click CSV export of the full DNS query log.
- Live ad-block statistics for **today** and **this week** that persist across restarts.
- One-click **Latest Release** shortcut (version badge & Settings) opening the newest GitHub installer page in your browser.
- Automatic cleanup of rotated log files older than 14 days to keep the data folder lean.
- Smart blocklist refreshes via conditional downloads (HTTP ETag): daily updates cost kilobytes instead of megabytes when sources are unchanged.

### 8. Offline Static File Analyzer 🔬
- **Safe, Read-Only Inspection**: Pick any file (executables, scripts, documents, trace files) and the app performs fully offline static analysis in a memory sandbox — it never executes the code and never uploads the file anywhere.
- **Hidden-Payload Detection**: Uncovers disguised PE executables, RTLO/double-extension masquerades (`invoice.pdf.exe`), zero-width steganography, backtick & caret obfuscation, malicious Base64 payloads, deceptive "friendly greeting" wrappers, and dangerous LOLBin commands (PowerShell hidden windows, AMSI bypass, credential dumping, ransomware shadow-copy deletion, and more).
- **Multi-Hash Integrity**: Computes MD5 / SHA-1 / SHA-256 over the entire file plus Shannon-entropy packing detection, with a transparent 0–100 risk score and per-finding severity (CRITICAL / HIGH / MEDIUM), sorted worst-first. Copy any hash in one click, export a full text report, or reveal the file in Explorer.
- **Honest Scope**: A heuristic triage aid, not a full antivirus — analysis covers the first 8 MiB while hashes always cover the whole file.

### 9. Location / Drive Scan 🗂️
- **Folder & Drive Sweep**: Point Shield Ghita at any folder or disk and it walks matching files with a smooth progress bar, estimated file count, and live ETA.
- **Alert Only — Never Deletes**: Malicious or suspicious files are listed and logged as incidents; the app never removes or quarantines your data.
- **Operator Tools**: Filter by extension, stop mid-scan and keep a truthful progress snapshot, click a threat to reveal / copy path / deep-scan that file, and export the threat list as CSV.

### 10. Ad-Block Statistics & Per-Device Control 📊
- **Per-Device Blocking Modes**: Shield Ghita IS your LAN DNS server, so every device can run its own policy — Default, Trusted (ad-blocking exempt) or Strict (block everything, e.g. child lock) — persisted across restarts.
- **Timed Pause**: Suspend ad blocking for 5/15/30 minutes with a live countdown and resume anytime.
- **Live Statistics**: Top blocked domains, top blocked clients and a 48-hour hourly histogram, with one-click CSV export and a clear-stats button.
- **Hosts File Hygiene**: One-click check of the system hosts file for DNS-overriding entries that would break ad blocking or redirect to phishing.
- **Smaller Memory Footprint**: Blocklists are compacted before caching — subdomains covered by a blocked parent suffix are dropped, cutting RAM with zero coverage loss.

### 11. Antivirus & Quarantine 🛡
- **Signature Matching**: Offline SHA-256 signature database (including the industry-standard EICAR test vector) checked on every scan, with an optional update feed (`av_signature_url` in config.toml).
- **Real-time Guard**: New files landing in Downloads, Desktop or USB drives are scanned within seconds (separate toggle, off by default).
- **Ransomware Canary**: Honey files plus mass-mutation detection — tampering triggers a CRITICAL incident and an emergency Master Internet Lock.
- **Honest scope (canary auto-lock)**: both canary switches are **off by default**. When tripped, the auto-lock cuts internet for this PC **and** every LAN device using this DNS (DNS + WFP) for **5 minutes**, then auto-releases; LAN devices stay reachable while locked and **Unlock now** releases it immediately. Hover the ⓘ next to each switch for the full note.
- **Encrypted Quarantine**: Malicious files are moved into an AES-256-encrypted vault (key sealed with Windows DPAPI) and the original is securely overwritten (3 passes) — restore is bit-exact, delete is unrecoverable.
- **Manual Quarantine**: Quarantine any file on demand from the Antivirus tab.

### 12. Security & Vulnerability Audit 🔎
- **Local Windows Audit**: SMBv1, RDP/NLA, UAC, firewall profiles, Windows Update age, startup entries, LSA protection and blank-password policy — all via locale-free registry checks.
- **LAN Device Audit**: Risky service ports (Telnet, RTSP, RDP, SMB) per device with severity badges and concrete hardening advice.
- **Honest Scope (for this LAN audit)**: A read-only audit — Shield Ghita reports and advises, it never changes your system configuration. (The separate Hardening feature applies only the registry fixes you explicitly choose, each with one-click rollback.)

### 13. Vault — Encrypted File Safe 🔐 (new in 0.1.5-alpha1, previously Admin-only)
- **AES-256-GCM file & folder encryption** with an Argon2id-derived key: encrypt any file or whole folder into a `.sgvault` container and restore it bit-exact with the password.
- **Password generator + clipboard auto-clear** (30s) and **secure delete** (3-pass overwrite + rename + remove) for the original file after encryption.
- ⚠️ **There is no escrow**: if you lose the vault password, the data is unrecoverable — keep a copy in a safe place.

### 14. Hardening — One-Click Registry Fixes 🧱 (new in 0.1.5-alpha1, previously Admin-only)
- **8 safety patches**: SMBv1 off, RDP Network Level Authentication, LSA PPL, UAC, AutoRun, RestrictAnonymous, LLMNR off, mDNS off — against WannaCry-style worms, credential theft and LAN name-capture.
- **Every fix is reversible**: the previous registry value is backed up to `hardening_backup.json` before each apply, and one-click rollback restores it exactly (including values that did not exist before).

### 15. Wireless — Wi-Fi Security Audit 📡 (new in 0.1.5-beta1, previously Admin-only)
- **Probability-ordered auditing**: lists every visible AP with real BSSID, channel (2.4/5/6 GHz) and RSSI, read from the Windows WLAN API instead of parsing localized `netsh` text — works on any system language.
- **Security per BSSID**: authentication and cipher are decoded from the AP's RSN/WPA information elements, so two APs sharing one SSID but offering different security show separately.
- **Stored-key audit**: scores saved Wi-Fi profiles, flags weak keys, and detects one passphrase reused across several networks.
- **Default-credential audit** on LAN hosts (HTTP Basic) and **TLS certificate audit** (expiry, protocol version, SHA-256 fingerprint), with a local HTML report.
- **PSK probing** with a kill switch and a per-attempt audit log. Every attempt builds a throwaway profile named `SGWIFI-<hex>` (never the real SSID), deletes only profiles carrying that prefix, restores the network you were connected to, and waits out a 10-minute cooldown between rounds.
- ⚠️ **Honest scope**: probing only works against networks you already saved or that are visible around this machine. Testing a *foreign* AP requires enabling an explicit switch with a two-step confirmation. WPA3/PMKID capture and handshake cracking need monitor mode + a special driver — **not included**.

### 16. Radio — RF scanning & station listening 📻 (new in 0.1.5-beta1)
- **SDR detection** over PnP (RTL2832/RTL2838/Bulk-In interface): finds the dongle and reports its status; connection is made through the `rtl_tcp` protocol (5-byte command frames, `RTL0` header) so the DSP never touches the USB driver directly.
- **FM band scan 87.5–108 MHz** in 100 kHz steps by relative power, peaks kept 300 kHz apart, capped at 12 stations and sorted strongest-first.
- **Real demodulation**: 8-bit IQ → complex baseband → phase discriminator → 65-tap sinc decimator (1.2 MS/s → 48 kHz) → 50 µs de-emphasis → DC block → WASAPI playback.
- **Internet radio fallback** via radio-browser.info when no dongle is attached, decoded with symphonia from a live, non-seekable HTTP stream.
- ⚠️ Own thread owns the audio device — the UI only holds a command channel, so the WASAPI sink never crosses threads. `rtl_tcp` must already be running (`rtl_sdr -a 127.0.0.1 -p 1234` or the bundled taskbar equivalent).


---

## Installation & Getting Started

### 1. Pre-built Setup Installer
- Download `ShieldGhita_Setup_v0.1.5-beta1.exe` and execute with **Administrator** privileges.
- The installer itself runs in English, Tiếng Việt or 简体中文, sets the application language to match (switch to Русский from in-app settings), automatically terminates running instances, cleanly uninstalls previous versions, and deploys the new release safely.

### 2. Build From Source (For Developers)
Requires **Rust** (Cargo toolchain) and an elevated **Administrator** terminal:

```bash
# Check source code integrity
cargo check

# Run automated test suites
cargo test

# Launch release binary
cargo run --release
```

---

## Security & Legal Disclaimer

> [!CAUTION]
> **PLEASE READ CAREFULLY BEFORE USING THIS SOFTWARE**
>
> 1. **Educational & Research Purpose**: This project is developed solely for **learning, networking research, and personal cybersecurity experimentation**.
> 2. **Technical Disclaimer**: The authors and contributors **assume no liability or responsibility** for any system failure, hardware/software damage, network interruption, or data loss resulting from the use of this software. You use this application at your own risk.
> 3. **Legal Disclaimer**: Any unlawful usage, unauthorized network exploitation, cyber attacks, or violation of applicable local/international regulations using this tool or its source code is strictly prohibited. The authors bear no responsibility for any misconduct or misuse by end users.

---

# 🇻🇳 Tiếng Việt

**Shield Ghita** là ứng dụng bảo vệ mạng và chặn quảng cáo toàn diện dành cho máy tính (Windows), được xây dựng bằng **Rust** và giao diện **Slint UI** hiện đại, siêu nhẹ, tiết kiệm tài nguyên và bảo vệ quyền riêng tư người dùng.

---

## Tính năng nổi bật

### 1. Chặn quảng cáo đa nền tảng (System-wide Adblocker)
- **Chặn quảng cáo toàn diện**: Loại bỏ triệt để quảng cáo video, âm thanh, banner, pop-up và theo dõi người dùng trên mọi nền tảng:
  - **Video & Livestream**: YouTube, Twitch, TikTok, Facebook Video...
  - **Âm nhạc & Streaming**: Spotify, SoundCloud, Zing MP3, Nhaccuatui...
  - **Trình duyệt & Ứng dụng**: Chrome, Edge, Firefox, Brave và tất cả các phần mềm chạy trên máy.
- **Trả lời chặn IPv4 & IPv6**: Trả về `0.0.0.0` (Type A) và `::` (Type AAAA) giúp ngắt kết nối quảng cáo tức thì mà không làm treo các kết nối HTTPS. *Phạm vi trung thực:* câu trả lời chặn phủ cả hai họ địa chỉ, còn quét và kiểm soát thiết bị chỉ làm với IPv4.
- **Tích hợp bộ lọc hàng đầu thế giới**: Hỗ trợ AdGuard DNS Filter, OISD, StevenBlack Hosts, Anudeep Adservers cùng tính năng tự động cập nhật định kỳ.
- **Thông báo chặn thời gian thực**: Hiển thị Toast thông báo nổi trực quan ngay khi phát hiện và chặn quảng cáo/mã theo dõi ngầm.

### 2. Tăng tốc mạng với Parallel DNS Racing
- **Đua truy vấn song song (Parallel Racing)**: Gửi truy vấn đồng thời tới các upstream DoH uy tín (Cloudflare `1.1.1.1`, Google `8.8.8.8`, Quad9 `9.9.9.9`), tự động lấy phản hồi từ máy chủ nhanh nhất.
- **Bộ nhớ đệm siêu tốc (In-Memory DNS Cache)**: Phân giải các tên miền thường dùng trong thời gian dưới `0.1ms`.

### 3. Quét chủ động thiết bị mạng LAN (Active LAN Scanner)
- **Quét toàn bộ dải mạng /24**: Sử dụng `SendARP` Win32 API quét đồng thời 254 IP trong mạng nội bộ, khắc phục hoàn toàn tình trạng thiếu thiết bị của bảng ARP thụ động.
- **Nhận diện thiết bị thông minh**: Hiển thị chi tiết IP, MAC, nhà sản xuất (Vendor/OUI), độ trễ (Ping latency), tên NetBIOS và phân loại Camera, Smart TV, Điện thoại, Máy tính, IoT.
- **Kiểm toán cổng mở & rủi ro**: Quét 38 cổng dịch vụ phổ biến trên từng thiết bị, gắn nhãn rủi ro CAO / TRUNG BÌNH / AN TOÀN kèm khuyến nghị khắc phục cụ thể.
- **Điểm tin cậy nhận diện (Confidence)**: Mỗi thiết bị hiển thị độ tin cậy nhận dạng dựa trên tín hiệu Vendor + mDNS + SSDP + NetBIOS.

### 4. Phát hiện & Ngăn chặn xâm nhập (IDS / IPS)
- **Phát hiện DNS Flood / DoS**: Cảnh báo truy vấn bất thường theo từng máy client với cơ chế giới hạn tần suất nền tảng luôn hoạt động kể cả khi IDS đang tắt.
- **Giám sát DNS Tunneling & Rò rỉ dữ liệu**: Phân tích Entropy phát hiện subdomain mã hóa bất thường dùng để đào hầm dữ liệu trái phép.
- **Chặn mạng ngầm**: Tự động chặn truy vấn tới các mạng ngầm `.onion`, `.bit`, `.bazar` bằng NXDOMAIN Drop. *Phạm vi trung thực:* chỉ chặn ở mức TLD — không có nguồn dữ liệu miền Botnet/C2 phía sau.
- **Giám sát ARP Spoofing / MITM**: Phát hiện địa chỉ MAC của Gateway thay đổi bất thường. *Phạm vi trung thực:* được kiểm tra mỗi chu kỳ quét LAN (khoảng 2,5 phút) hoặc khi bấm Quét lại — không phải giám sát gói tin thời gian thực.
- **Phát hiện quét cổng vào (Inbound Port Scan)**: Gắn cờ máy từ xa dò nhiều cổng cục bộ khác nhau trong khoảng thời gian ngắn, tùy chọn tự cách ly bằng IPS. *Phạm vi trung thực:* đọc bảng socket cục bộ khoảng 3 giây/lần nên chỉ thấy probe vào **cổng đang mở (đang lắng nghe)**; quét cổng đóng không để lại gì trong bảng này để đọc.
- **Nhật ký sự cố thời gian thực**: Ghi log phân màu theo mức độ (CRITICAL / HIGH) kèm biện pháp IPS đã thực thi và Điểm An ninh trực tiếp (0–100).

### 5. Giám sát kết nối & Lưu lượng thời gian thực (Traffic Monitor)
- Thống kê chi tiết băng thông Tải về (Download) và Tải lên (Upload) trực tiếp từ Kernel không gây tốn CPU.
- Theo dõi toàn bộ các kết nối mạng đang hoạt động theo từng tiến trình (PID, Process Name, Protocol, Local/Remote IP & Port).

### 6. Khóa mạng khẩn cấp & Cơ chế hoàn nguyên DNS an toàn 100%
- **Master Internet Lock**: Cắt Internet của máy này **và** mọi thiết bị LAN dùng DNS này chỉ với một click khi phát hiện nguy cơ bảo mật. *Phạm vi trung thực:* chặn phân giải DNS và chặn kết nối ra ngoài qua WFP (chặn hoàn toàn cần quyền Admin — nếu không chỉ khóa DNS và app sẽ báo cho bạn). Thiết bị LAN, loopback và multicast nội bộ vẫn dùng được khi đang khóa. Mở khóa trả mạng lại trong một click, và khóa tự động của canary tự mở sau 5 phút.
- **Khôi phục DNS thông minh 100%**: Tự động sao lưu và hoàn nguyên cấu hình DNS gốc (DHCP hoặc IP tĩnh) của máy khi đóng app hoặc khi gặp sự cố, đảm bảo máy tính không bao giờ bị mất mạng.
- **Chạy ngầm hoàn toàn êm ái (Stealth Execution)**: Loại bỏ triệt để các cửa sổ console đen nhấp nháy khi app chạy nền.

### 7. Cài đặt, Đa ngôn ngữ & Trải nghiệm Desktop
- Chuyển đổi ngôn ngữ linh hoạt ngay trong app giữa **Tiếng Việt 🇻🇳**, **English 🇬🇧**, **简体中文 🇨🇳** và **Русский 🇷🇺**; trình cài đặt chạy bằng English / Tiếng Việt / 简体中文 và đặt ngôn ngữ khởi động theo đó (đổi sang Русский ngay trong app).
- Tùy chỉnh tự khởi động cùng Windows, đóng/thu nhỏ vào khay hệ thống, khởi động ẩn trong khay, bật/tắt thông báo chặn quảng cáo và bộ lọc tùy chỉnh (Blacklist + Whitelist có kiểm tra hợp lệ).
- Cửa sổ thay đổi kích thước tự do, ghi nhớ vị trí và kích thước giữa các lần chạy.
- Xuất nhật ký truy vấn DNS ra file CSV chỉ với một nút bấm.
- Thống kê chặn quảng cáo theo **hôm nay** và **tuần này**, được lưu lại giữa các lần chạy.
- Nút **Bản mới nhất** một chạm (badge phiên bản & Cài đặt) mở trang GitHub Release mới nhất trên trình duyệt.
- Tự động dọn các file log cũ quá 14 ngày để thư mục dữ liệu luôn gọn nhẹ.
- Cập nhật bộ lọc thông minh qua tải có điều kiện (HTTP ETag): khi nguồn không đổi, mỗi lần làm mới chỉ tốn vài KB thay vì hàng chục MB.

### 8. Phân Tích Tệp Tĩnh Offline 🔬
- **Kiểm tra an toàn, chỉ đọc**: Chọn bất kỳ tệp nào (file thực thi, script, tài liệu, tệp dấu vết) và ứng dụng phân tích tĩnh hoàn toàn offline trong sandbox bộ nhớ — không bao giờ chạy code và không bao giờ tải tệp đi đâu.
- **Phát hiện mã độc ẩn**: Phát hiện file PE ngụy trang, giả mạo phần mở rộng kép/RTLO (`invoice.pdf.exe`), steganography ký tự vô hình (zero-width), obfuscation bằng backtick & caret, payload Base64 độc hại, vỏ bọc "lời chào thân mật" đánh lừa, và các lệnh LOLBin nguy hiểm (PowerShell ẩn cửa sổ, vượt mặt AMSI, đánh cắp credential, xóa shadow copy của ransomware...).
- **Đa mã băm toàn vẹn**: Tính MD5 / SHA-1 / SHA-256 trên toàn bộ tệp kèm phát hiện đóng gói bằng entropy Shannon, với điểm rủi ro minh bạch 0–100 và mức độ từng phát hiện (CRITICAL / HIGH / MEDIUM), xếp nặng trước. Copy hash một chạm, xuất báo cáo text, hoặc mở vị trí tệp trong Explorer.
- **Phạm vi trung thực**: Là công cụ phân loại theo heuristic, không phải phần mềm diệt virus đầy đủ — phân tích phủ 8 MiB đầu tiên trong khi mã băm luôn phủ toàn bộ tệp.

### 9. Quét Thư Mục / Ổ Đĩa 🗂️
- **Quét theo vị trí**: Chỉ Shield Ghita vào thư mục hoặc ổ đĩa bất kỳ — thanh tiến độ mượt, ước lượng số tệp và ETA trực tiếp.
- **Chỉ cảnh báo — KHÔNG xoá**: Tệp độc hại/nghi vấn được liệt kê và ghi sự cố; ứng dụng không bao giờ gỡ hay cách ly dữ liệu của bạn.
- **Công cụ vận hành**: Lọc theo đuôi tệp, dừng giữa chừng vẫn giữ % thật, click mối nguy để mở chỗ tệp / copy đường dẫn / soi sâu, xuất danh sách CSV.

### 10. Thống Kê Chặn & Điều Khiển Theo Thiết Bị 📊
- **Chế độ chặn theo từng thiết bị**: Shield Ghita chính là máy chủ DNS của LAN nên mỗi thiết bị có thể có chính sách riêng — Mặc định, Tin cậy (miễn chặn) hoặc Nghiêm ngặt (chặn toàn bộ, kiểu khoá trẻ em) — lưu lại kể cả khi khởi động lại.
- **Tạm dừng có hẹn giờ**: Nghỉ chặn 5/15/30 phút với đồng hồ đếm ngược, tiếp tục bất cứ lúc nào.
- **Thống kê trực tiếp**: Top tên miền bị chặn, top thiết bị bị chặn, biểu đồ theo giờ 48 giờ, xuất CSV một chạm, nút xoá thống kê.
- **Vệ sinh file hosts**: Kiểm tra một chạm file hosts hệ thống xem có mục ghi đè DNS làm hỏng việc chặn quảng cáo hoặc chuyển hướng lừa đảo.
- **Tiết kiệm RAM hơn**: Blocklist được nén trước khi lưu — tên miền con bị tên miền cha che phủ sẽ bị loại bỏ, giảm RAM mà không mất độ phủ.

### 11. Diệt Virus & Cách Ly 🛡
- **Đối chiếu chữ ký**: Cơ sở dữ liệu chữ ký SHA-256 offline (bao gồm mẫu kiểm thử EICAR tiêu chuẩn ngành) chạy trên mọi lần quét, hỗ trợ nguồn cập nhật qua `av_signature_url` trong config.toml.
- **Bảo vệ thời gian thực**: Tệp mới xuất hiện ở Downloads, Desktop hoặc ổ USB được quét trong vài giây (công tắc riêng, mặc định tắt).
- **Canary chống ransomware**: Tệp mồi + phát hiện đổi tên/xóa hàng loạt — bị đụng tới là báo CRITICAL và kích hoạt Khóa Mạng Khẩn cấp.
- **Phạm vi trung thực (khóa mạng của canary)**: cả hai công tắc canary **mặc định tắt**. Khi bị kích hoạt, khóa mạng cắt Internet của máy này **và** mọi thiết bị LAN dùng DNS này (DNS + WFP) trong **5 phút** rồi tự mở; khi đang khóa vẫn vào được thiết bị trong LAN, bấm **Mở khoá ngay** để mở ngay. Di chuột vào ⓘ cạnh từng công tắc để xem ghi chú đầy đủ.
- **Cách ly mã hóa**: Tệp độc được chuyển vào kho mã hóa AES-256 (khóa bọc bằng DPAPI của Windows), bản gốc bị ghi đè an toàn 3 vòng — khôi phục nguyên vẹn, xóa là mất hẳn.
- **Cách ly thủ công**: Cách ly bất kỳ tệp nào ngay từ tab Diệt Virus.

### 12. Kiểm Toán Bảo Mật & Lỗ Hổng 🔎
- **Kiểm toán Windows cục bộ**: SMBv1, RDP/NLA, UAC, cấu hình tường lửa, tuổi bản vá Windows Update, danh sách tự khởi động, bảo vệ LSA, chính sách mật khẩu rỗng — toàn bộ qua registry không phụ thuộc ngôn ngữ hệ thống.
- **Kiểm toán thiết bị LAN**: Cổng dịch vụ rủi ro (Telnet, RTSP, RDP, SMB) trên từng thiết bị với nhãn mức độ và khuyến nghị gia cố cụ thể.
- **Phạm vi trung thực (riêng mục kiểm toán LAN này)**: Chỉ đọc — Shield Ghita báo cáo và khuyến nghị, không bao giờ tự thay đổi cấu hình máy bạn. (Tính năng Chống Hack riêng chỉ áp dụng những bản vá registry bạn chủ động chọn, mỗi bản vá đều có rollback một chạm.)

### 13. Vault — Két sắt mã hóa 🔐 (mới trong 0.1.5-alpha1, trước đây chỉ có ở bản Admin)
- **Mã hóa tệp/thư mục AES-256-GCM** với khóa dẫn xuất Argon2id: đóng gói mọi tệp hoặc cả thư mục thành `.sgvault` và mở lại nguyên vẹn bằng mật khẩu.
- **Sinh mật khẩu + clipboard tự xóa** (30 giây) và **xóa an toàn** (ghi đè 3 vòng + đổi tên + xóa) tệp gốc sau khi mã hóa.
- ⚠️ **Không có escrow**: mất mật khẩu vault = mất dữ liệu vĩnh viễn — hãy giữ mật khẩu ở nơi an toàn.

### 14. Chống Hack — Vá registry một chạm 🧱 (mới trong 0.1.5-alpha1, trước đây chỉ có ở bản Admin)
- **8 bản vá an toàn**: tắt SMBv1, bật RDP Network Level Authentication, LSA PPL, UAC, AutoRun, RestrictAnonymous, tắt LLMNR, tắt mDNS — chống sâu kiểu WannaCry, đánh cắp credential và bắt tên miền cục bộ.
- **Mọi bản vá đều hoàn tác được**: giá trị registry cũ được backup vào `hardening_backup.json` trước khi áp dụng, rollback một chạm khôi phục chính xác (kể cả giá trị chưa từng tồn tại).

### 15. Không dây — Kiểm toán an ninh Wi-Fi 📡 (mới trong 0.1.5-beta1, trước đây chỉ có ở bản Admin)
- **Dò AP theo thứ tự xác suất**: liệt kê mọi AP đang phát kèm BSSID thật, kênh (2,4/5/6 GHz) và RSSI, đọc trực tiếp từ WLAN API của Windows thay vì bóc chữ `netsh` đã bản địa hóa — máy để ngôn ngữ nào cũng chạy.
- **Bảo mật theo từng BSSID**: thuật toán xác thực và mã hóa được giải mã từ information element RSN/WPA của AP, nên hai AP cùng SSID nhưng khác bảo mật hiện thành hai dòng riêng.
- **Kiểm toán khóa đã lưu**: chấm điểm profile Wi-Fi đã lưu, đánh dấu khóa yếu, phát hiện một mật khẩu bị dùng lại cho nhiều mạng.
- **Kiểm toán mật khẩu mặc định** trên host trong LAN (HTTP Basic) và **kiểm toán chứng chỉ TLS** (hạn, phiên bản giao thức, fingerprint SHA-256), kèm báo cáo HTML lưu tại máy.
- **Thử PSK** có kill switch và audit từng lần thử. Mỗi lần thử tạo profile tạm tên riêng `SGWIFI-<hex>` (không bao giờ trùng SSID thật), chỉ xóa profile mang đúng tiền tố đó, khôi phục lại mạng đang kết nối và nghỉ 10 phút giữa hai lượt.
- ⚠️ **Phạm vi trung thực**: chỉ thử được trên mạng bạn đã lưu hoặc đang thấy quanh máy. Thử trên AP **lạ** phải bật một công tắc riêng với xác nhận hai bước. Bắt PMKID/bắt tay WPA và phá khóa cần monitor mode + driver riêng — **không có trong bản này**.

### 16. Radio — Dò sóng vô tuyến & nghe đài 📻 (mới trong 0.1.5-beta1)
- **Nhận diện SDR** qua PnP (RTL2832/RTL2838/Bulk-In interface): tìm thiết bị và báo trạng thái; kết nối qua giao thức `rtl_tcp` (khung lệnh 5 byte, header `RTL0`) nên phần DSP không đụng trực tiếp driver USB.
- **Quét băng FM 87.5–108 MHz** bước 100 kHz theo công suất tương đối, giữ đỉnh cách nhau 300 kHz, tối đa 12 đài, xếp mạnh trước.
- **Giải điều chế thật**: IQ 8-bit → baseband phức → phân biệt pha → bộ decimate sinc 65 tap (1,2 MS/s → 48 kHz) → de-emphasis 50 µs → chặn DC → phát qua WASAPI.
- **Nghe đài Internet** qua radio-browser.info khi không có thiết bị, giải mã symphonia từ luồng HTTP sống không seek được.
- ⚠️ Thiết bị âm thanh nằm trọn trong một thread riêng — UI chỉ giữ kênh lệnh, sink WASAPI không bao giờ đi qua thread khác. `rtl_tcp` phải chạy sẵn (`rtl_sdr -a 127.0.0.1 -p 1234` hoặc tiện ích tương đương).


---

## Hướng dẫn cài đặt & Sử dụng

### 1. Cài đặt nhanh qua bộ Setup
- Tải tệp cài đặt `ShieldGhita_Setup_v0.1.5-beta1.exe` và chạy với quyền **Administrator**.
- Trình cài đặt hỗ trợ tiếng Việt / English / 简体中文, đặt ngôn ngữ ứng dụng theo lựa chọn đó (đổi sang Русский ngay trong app), tự động dừng ứng dụng cũ, dọn sạch phiên bản trước và cập nhật phiên bản mới một cách an toàn.

### 2. Chạy từ mã nguồn (Dành cho Developer)
Yêu cầu đã cài đặt **Rust** (Cargo) và chạy Terminal với quyền **Administrator**:

```bash
# Kiểm tra mã nguồn
cargo check

# Chạy kiểm thử tự động
cargo test

# Chạy ứng dụng
cargo run --release
```

---

## Cảnh báo & Miễn trừ trách nhiệm (Disclaimer)

> [!CAUTION]
> **QUAN TRỌNG: VUI LÒNG ĐỌC KỸ TRƯỚC KHI SỬ DỤNG**
>
> 1. **Mục đích nghiên cứu**: Dự án này được phát triển hoàn toàn vì mục đích **học tập, nghiên cứu kỹ thuật mạng và bảo mật cá nhân**.
> 2. **Miễn trừ trách nhiệm kỹ thuật**: Tác giả và những người đóng góp **không chịu bất kỳ trách nhiệm nào** đối với mọi sự cố hệ thống, hỏng hóc phần cứng/phần mềm, gián đoạn kết nối hoặc mất mát dữ liệu phát sinh trong quá trình sử dụng phần mềm này. Người dùng tự chịu mọi rủi ro khi cài đặt và sử dụng.
> 3. **Miễn trừ trách nhiệm pháp lý**: Nghiêm cấm tuyệt đối việc sử dụng phần mềm hoặc bất kỳ phần mã nguồn nào vào các mục đích bất hợp pháp, phá hoại hệ thống mạng, tấn công mạng hoặc vi phạm pháp luật hiện hành. Tác giả hoàn toàn không chịu trách nhiệm đối với bất kỳ hành vi sai trái hoặc lạm dụng nào từ phía người sử dụng.


