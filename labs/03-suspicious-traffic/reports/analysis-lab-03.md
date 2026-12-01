# Case 03 — Điều tra lưu lượng đáng ngờ (SOC Tier 1 Triage)

## 1. Tóm tắt Triage & Quyết định xử lý (BLUF)

| Thuộc tính | Giá trị |
|---|---|
| **Alert / Trigger** | `[Điền mô tả cảnh báo kích hoạt điều tra, vd: Nghi vấn tải payload và kết nối C2 từ trang giả mạo]` |
| **Verdict** | `[True Positive / Benign True Positive / False Positive]` |
| **Severity / Priority** | `[Critical / High / Medium / Low — lý do ngắn gọn 1 câu]` |
| **Confidence** | `[High / Medium / Low]` |
| **Affected Asset** | IP: `[...]` \| MAC: `[...]` \| Hostname: `[...]` \| User: `[...]` |
| **Recommended Action** | `[Escalate to Tier 2 / IR — tóm tắt hành động ưu tiên]` |

**Tóm tắt điều tra (3–4 câu):**

[Viết trực diện theo chuẩn BLUF: Vào lúc `<thời gian UTC>`, máy trạm `<Hostname / IP>` (tài khoản `<Username>`) phát sinh truy vấn tới tên miền giả mạo `<domain defanged>`. Tiếp đó, máy tải chuỗi script qua HTTP và thiết lập kết nối C2 tới `<các IP defanged>` kèm hành vi cài đặt công cụ điều khiển từ xa. Kết quả đối chiếu Threat Intelligence xác nhận các hạ tầng liên quan bị gắn cờ độc hại. Đề xuất escalate lên SOC Tier 2 / IR để kiểm tra trạng thái thực thi trên endpoint và cân nhắc cô lập máy.]

---

## 2. Thông tin dữ liệu và toàn vẹn bằng chứng

| Thuộc tính | Giá trị |
|---|---|
| **File phân tích** | `[Tên file .pcap]` |
| **SHA-256 (PCAP)** | `[Mã SHA-256]` |
| **Nguồn dữ liệu** | `[URL / Nguồn bài tập — ghi chú chỉ dùng cho mục đích huấn luyện]` |
| **Định dạng capture** | `[PCAP / PCAPNG]` |
| **Tổng số frame** | `[Tổng số packet]` |
| **Khung thời gian (UTC)** | `[YYYY-MM-DD HH:MM:SS UTC → YYYY-MM-DD HH:MM:SS UTC]` |
| **Thời lượng capture** | `[Thời lượng]` |
| **Công cụ phân tích** | `[Wireshark x.x.x]` |

---

## 3. Nhận diện tài sản bị ảnh hưởng (Asset Identification)

| Trường thông tin | Giá trị quan sát được | Frame / Giao thức đối chiếu |
|---|---|---|
| **IP nội bộ** | `[...]` | `[...]` |
| **MAC Address** | `[...]` | `[...]` |
| **Hostname** | `[...]` | `[...]` |
| **Tài khoản người dùng** | `[...]` | `[...]` |
| **AD Domain / Realm** | `[...]` | `[...]` |

**Ghi nhận:** [Mô tả ngắn gọn cách đối chiếu từ Ethernet II, IPv4, DHCP/NBNS và Kerberos `AS-REQ` để xác nhận định danh máy trạm. Xem [E01 — Asset Identification](../screenshots/asset-identification-kerberos.png).]

---

## 4. Triage tổng quan (Macro Analysis)

* **Protocol Hierarchy:** `[Ghi nhận tỷ lệ giao thức nổi bật hoặc giao thức/port bất thường]`
* **Conversations & Top Talkers:** `[Liệt kê các cặp IP có lưu lượng bytes/packets cao nhất hoặc thời lượng kết nối kéo dài bất thường]`
* **Điểm bất thường khoanh vùng được:** `[Giải thích ngắn gọn căn cứ để pivot từ thống kê tổng quan sang điều tra các domain/IP cụ thể]`

---

## 5. Chuỗi tấn công và phân tích kỹ thuật

### 5.1. Timeline sự kiện (UTC)

| Thời gian (UTC) | Frame | Stream | Nguồn → Đích | Giao thức | Sự kiện quan sát được |
|---|---|---|---|---|---|
| `[HH:MM:SS]` | `[...]` | `[-]` | `[...]` → `[...]` | DNS | `[Truy vấn domain giả mạo ...]` |
| `[HH:MM:SS]` | `[...]` | `[...]` | `[...]` → `[...]` | TLS / HTTPS | `[Client Hello tới domain giả mạo ...]` |
| `[HH:MM:SS]` | `[...]` | `tcp.stream == 60` | `[...]` → `[...]` | HTTP | `[Tải payload giai đoạn 1 ...]` |
| `[HH:MM:SS]` | `[...]` | `tcp.stream == 61` | `[...]` → `[...]` | HTTP | `[Tải script PowerShell / RMM & bắt đầu beacon ...]` |
| `[HH:MM:SS]` | `[...]` | `[...]` | `[...]` → `[...]` | HTTP / RMM | `[Traffic DynGate / TeamViewer ...]` |
| `[HH:MM:SS]` | `[...]` | `[...]` | `[...]` → `[...]` | TLSv1.2 | `[Kết nối tới C2 IP trần ...]` |

### 5.2. Giai đoạn 1 — Truy cập trang giả mạo (Initial Access / DNS & TLS)

* **Display filter sử dụng:** `[Ví dụ: dns && ip.src == ...]`
* **Kết quả phân tích:**
  * [Ghi nhận các truy vấn DNS tới tên miền giả mạo (nhớ defang), IP phân giải được, mã phản hồi và thời điểm.]
  * [Ghi nhận kết nối TLS Client Hello (SNI) tương ứng nếu có.]
* **Bằng chứng:** Xem [E02 — DNS queries tới tên miền giả mạo](../screenshots/dns-queries-fake-domains.png).

### 5.3. Giai đoạn 2 — Tải Payload nhiều giai đoạn & Lạm dụng RMM (HTTP Delivery)

* **Display filter sử dụng:** `[Ví dụ: http.request && ip.dst == ...]`
* **Kết quả phân tích:**
  * **Stream 60 (Frame `[...]`):** [Mô tả request tải script giai đoạn 1, phản hồi `200 OK`, nội dung VBScript và lệnh PowerShell ẩn gọi tải tiếp `29842.ps1`.]
  * **Stream 61 (Frame `[...]`):** [Mô tả chuỗi tải `29842.ps1`, các thành phần TeamViewer, `pas.ps1`, và các thông điệp trạng thái như `startup shortcut created` / `RunRH`.]
  * **Hoạt động RMM (Frame `[...]`):** [Mô tả traffic sử dụng User-Agent `DynGate` tới hạ tầng TeamViewer và ý nghĩa trong bối cảnh sự cố.]
* **Bằng chứng:** Xem [E03 — Follow HTTP Stream 60 (VBScript dropper)](../screenshots/http-stream-60-vbscript-dropper.png) và [E04 — HTTP delivery và C2 beaconing](../screenshots/http-payload-delivery-and-c2-beaconing.png).

### 5.4. Giai đoạn 3 — Kết nối Command & Control (C2)

* **Display filter sử dụng:** `[Ví dụ: ip.addr == ... || tls.handshake.type == 1]`
* **Kết quả phân tích:**
  * **Kênh HTTP C2 (`5[.]252[.]153[.]241:80`):** [Mô tả chu kỳ beacon `GET /1517096937`, tần suất lặp lại (~5 giây/lần), mã phản hồi và các tham số `?k=...` quan sát được.]
  * **Kênh TLS C2 #1 (`45[.]125[.]66[.]32:2917`):** [Mô tả port phi chuẩn, không qua DNS, SNI là IP trần, chứng chỉ Self-signed, tổng dung lượng trao đổi.]
  * **Kênh TLS C2 #2 (`45[.]125[.]66[.]252:443`):** [Mô tả kết nối trực tiếp IP không qua DNS, không có SNI tên miền, chứng chỉ Self-signed, hành vi trao đổi Application Data định kỳ.]
* **Bằng chứng:** Xem [E05 — C2 TLS trên port 2917](../screenshots/c2-tls-sni-45-125-66-32-port-2917.png) và [E06 — C2 TLS tới 45.125.66.252](../screenshots/c2-tls-handshake-45-125-66-252.png).

---

## 6. Danh sách IOC (Defanged) & Threat Intelligence

| Loại IOC | Giá trị (Defanged) | Ngữ cảnh trong PCAP | Kết quả Threat Intelligence (VirusTotal / Khác) |
|---|---|---|---|
| **Domain** | `[google-authenticator[.]burleson-appliance[.]net]` | `[DNS query & TLS SNI frame ...]` | `[X/Y vendors malicious — ghi đúng kết quả bạn tra]` |
| **Domain** | `[authenticatoor[.]org]` | `[DNS query & TLS SNI frame ...]` | `[...]` |
| **Domain** | `[appointedtimeagriculture[.]com]` | `[DNS query & TLS SNI frame ...]` | `[...]` |
| **IP (HTTP Delivery/C2)** | `[5[.]252[.]153[.]241]` | `[Port 80 — Stream 60, 61]` | `[15/92 security vendors flagged malicious; PA; Community Score -58]` |
| **IP (TLS C2)** | `[45[.]125[.]66[.]32]` | `[Port 2917 — TLSv1.2 Self-signed]` | `[5/92 security vendors flagged malicious; LT; AS 133398]` |
| **IP (TLS C2)** | `[45[.]125[.]66[.]252]` | `[Port 443 — TLSv1.2 Self-signed]` | `[10/92 security vendors flagged malicious; LT; AS 133398]` |
| **URL** | `[hxxp://5[.]252[.]153[.]241/api/file/get-file/264872]` | `[Dropper VBScript]` | `[...]` |
| **URL** | `[hxxp://5[.]252[.]153[.]241/api/file/get-file/29842.ps1]` | `[PowerShell payload]` | `[...]` |
| **User-Agent** | `[Mozilla/4.0 (compatible; MSIE 6.0; DynGate)]` | `[TeamViewer / RMM traffic]` | `[Ghi chú công cụ hợp pháp bị lạm dụng]` |

**Ghi chú hạ tầng liên quan:** [Nêu nhận xét nếu phát hiện các IP C2 thuộc cùng ASN / dải mạng `/22`.]

---

## 7. Đánh giá, MITRE ATT&CK và Khoảng mù điều tra (Blind Spots)

### 7.1. Đánh giá tác động (Phạm vi quan sát được)
[Kết luận khách quan những gì bằng chứng PCAP chứng minh được: đã truy cập trang giả, đã tải script và công cụ RMM, đã duy trì beacon/kênh C2; đồng thời nêu rõ những gì chưa khẳng định được.]

### 7.2. MITRE ATT&CK Mapping (Observed Network Indicators)

| Tactic | Technique ID & Name | Bằng chứng quan sát trong PCAP |
|---|---|---|
| `[...]` | `[vd: T1105 — Ingress Tool Transfer]` | `[...]` |
| `[...]` | `[vd: T1071.001 — Web Protocols]` | `[...]` |
| `[...]` | `[vd: T1219 — Remote Access Software]` | `[...]` |

### 7.3. Khoảng mù điều tra & Giới hạn dữ liệu (Blind Spots)
* [Kênh TLS `45[.]125[.]66[.]32:2917` và `45[.]125[.]66[.]252:443` được mã hóa nên không quan sát được nội dung trao đổi hay có hành vi đánh cắp dữ liệu (exfiltration) hay không.]
* [Chỉ từ PCAP không quan sát được process tree, tệp ghi trên đĩa, hay khóa persistence tại endpoint — cần đối chiếu log EDR / Sysmon.]
* [Lưu ý khả năng có nội dung script bị làm rối (Base64 trong `29842.ps1`) cần giải mã tĩnh hoặc chuyển Tier 2 phân tích sâu hơn nếu cần.]

---

## 8. Đề xuất bàn giao & Ngăn chặn (Escalate to Tier 2 / IR)

### 8.1. Hành động ưu tiên ngay
- [ ] **Endpoint / EDR (`DESKTOP-L8C5GSJ`):** [Kiểm tra process PowerShell, VBScript, TeamViewer, shortcut trong Startup, và các file được ghi xuống đĩa; cân nhắc Network Isolate.]
- [ ] **Network / Scope Check:** [Tìm kiếm trong log DNS/Proxy/Firewall xem còn host nào khác kết nối tới các IOC ở mục 6 hay dải `45[.]125[.]64[.]0/22` không.]
- [ ] **Containment (chờ phê duyệt L2/IR):** [Đề xuất chặn IP/Domain trên Firewall, Proxy, DNS Sinkhole.]

### 8.2. Detection & Reusable Filters
* Bộ Wireshark display filter tái sử dụng: `[Liên kết tới file trong filters/ nếu bổ sung]`
* Đề xuất rule phát hiện trên SIEM/IDS: `[Ví dụ: cảnh báo HTTP tới IP trần tải .ps1 / VBScript, hoặc TLS tới IP trần dùng self-signed cert trên port phi chuẩn]`

---

## 9. Phụ lục bằng chứng

| Mã | Mô tả bằng chứng | Nguồn |
|---|---|---|
| E01 | Định danh máy nạn nhân qua Kerberos AS-REQ (frame 250) | [asset-identification-kerberos.png](../screenshots/asset-identification-kerberos.png) |
| E02 | Truy vấn DNS tới các domain giả mạo | [dns-queries-fake-domains.png](../screenshots/dns-queries-fake-domains.png) |
| E03 | Follow HTTP Stream 60 — VBScript dropper tải `29842.ps1` | [http-stream-60-vbscript-dropper.png](../screenshots/http-stream-60-vbscript-dropper.png) |
| E04 | HTTP delivery và chuỗi beacon tới `5.252.153.241:80` | [http-payload-delivery-and-c2-beaconing.png](../screenshots/http-payload-delivery-and-c2-beaconing.png) |
| E05 | Kết nối TLS C2 tới `45.125.66.32:2917` (SNI là IP trần) | [c2-tls-sni-45-125-66-32-port-2917.png](../screenshots/c2-tls-sni-45-125-66-32-port-2917.png) |
| E06 | Kết nối TLS C2 tới `45.125.66.252:443` (Client Hello không SNI) | [c2-tls-handshake-45-125-66-252.png](../screenshots/c2-tls-handshake-45-125-66-252.png) |
| E07 | Tra cứu VirusTotal IP `5[.]252[.]153[.]241` (`15/92` vendors) | [vt-lookup-5-252-153-241.png](../screenshots/vt-lookup-5-252-153-241.png) |
| E08 | Tra cứu VirusTotal IP `45[.]125[.]66[.]32` (`5/92` vendors) | [vt-lookup-45-125-66-32.png](../screenshots/vt-lookup-45-125-66-32.png) |
| E09 | Tra cứu VirusTotal IP `45[.]125[.]66[.]252` (`10/92` vendors) | [vt-lookup-45-125-66-252.png](../screenshots/vt-lookup-45-125-66-252.png) |
