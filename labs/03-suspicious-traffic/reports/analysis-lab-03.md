# Case 03 — Điều tra lưu lượng đáng ngờ (SOC Tier 1 Triage)

## 1. Tóm tắt Triage & Quyết định xử lý (BLUF)

| Thuộc tính | Giá trị |
|---|---|
| **Alert / Trigger** | `Cảnh báo tải đoạn script nghi vấn qua HTTP và kết nối ra IP C2 bất thường từ máy trạm nội bộ` |
| **Verdict** | `True Positive` |
| **Severity / Priority** | `High` - Lý do: Đã xác nhận chuỗi tải dropper VBScript/PowerShell, cài công cụ RMM (TeamViewer) và duy trì nhiều kênh C2 từ một máy trạm; chưa nâng lên Critical vì trong PCAP chưa thấy có dấu hiệu lây lan ngang (Lateral Movement) sang Domain Controller (10.1.17.2) hay tác động diện rộng |
| **Confidence** | `High` |
| **Affected Asset** | IP: `10.1.17.215` \| MAC: `00:d0:b7:26:4a:74` \| Hostname: `DESKTOP-L8C5GSJ` \| User: `shutchenson` |
| **Recommended Action** | Escalate lên SOC Tier 2 / IR để kiểm tra thực thi trên endpoint `DESKTOP-L8C5GSJ` và cô lập host nếu xác nhận xâm nhập |

**Tóm tắt điều tra (3–4 câu):**

Vào lúc `2025-01-22 19:45:34 UTC`, máy trạm `10.1.17.215` (tài khoản có username: `shutchenson`, hostname: `DESKTOP-L8C5GSJ`) phát sinh truy vấn tới các tên miền giả mạo `google-authenticator[.]burleson-appliance[.]net` và `authenticatoor[.]org`. Tiếp đó, máy tải chuỗi script qua HTTP và thiết lập kết nối C2 tới `45[.]125[.]66[.]252`, `45[.]125[.]66[.]32`, và `5[.]252[.]153[.]241` kèm hành vi cài đặt công cụ điều khiển từ xa, cụ thể là TeamViewer. Kết quả đối chiếu Threat Intelligence xác nhận các hạ tầng liên quan bị gắn cờ độc hại. Đề xuất escalate lên SOC Tier 2 / IR để kiểm tra trạng thái thực thi trên endpoint và cân nhắc cô lập máy.

---

## 2. Thông tin dữ liệu và toàn vẹn bằng chứng

| Thuộc tính | Giá trị |
|---|---|
| **File phân tích** | `2025-01-22-traffic-analysis-exercise.pcap` |
| **SHA-256 (PCAP)** | `e59db1c07c6fdefafa0abdbca03248c341cdc36c09c34753204d3162802a3586` |
| **Nguồn dữ liệu** | `https://www.malware-traffic-analysis.net/2025/01/22/index.html` |
| **Định dạng capture** | `PCAP` |
| **Tổng số frame** | `39427` |
| **Khung thời gian (UTC)** | `2025-01-22 19:44:56 UTC → 2025-01-22 20:38:18 UTC` |
| **Thời lượng capture** | `00:53:22` |
| **Công cụ phân tích** | `Wireshark 4.6.10` |

---

## 3. Nhận diện tài sản bị ảnh hưởng (Asset Identification)

| Trường thông tin | Giá trị quan sát được | Frame / Giao thức đối chiếu |
|---|---|---|
| **IP nội bộ** | `10.1.17.215` | `250 / KRB5` |
| **MAC Address** | `00:d0:b7:26:4a:74` | `250 / KRB5` |
| **Hostname** | `DESKTOP-L8C5GSJ` | `250 / KRB5` |
| **Tài khoản người dùng** | `shutchenson` | `250 / KRB5` |
| **AD Domain / Realm** | `BLUEMOONTUESDAY` | `250 / KRB5` |

**Ghi nhận:** Source MAC: `Intel_26:4a:74 (00:d0:b7:26:4a:74)`, địa chỉ IP là Src: 10.1.17.215. Cuối cùng, Kerberos `AS-REQ` giúp xác định hostname, tài khoản người dùng (username), và AD Domain thông qua `addresses`, `cname-string`, và `realm`. Xem [E01 — Asset Identification](../screenshots/asset-identification-kerberos.png).

---

## 4. Triage tổng quan (Macro Analysis)

* **Protocol Hierarchy:** Tổng dung lượng capture ghi nhận `39 427` frames (`~26.13 MB`), phân bố chính như sau:
  - **Tầng vận chuyển / mạng:** **TCP** chiếm áp đảo `93.21%` (`36 749` frames), **UDP** chiếm `5.88%` (`2 318` frames), phần nhỏ còn lại là **ARP** (`0.86%`) và **ICMP** (`0.05%`).
  - **Lưu lượng ứng dụng nổi bật:** **TLS** chiếm `14.02%` số gói (`5 529` frames) nhưng chiếm tới `61.61%` tổng dung lượng (`~16.10 MB`); **HTTP** chiếm `3.18%` số gói (`1 253` frames), đáng chú ý nhánh dữ liệu nhị phân (**Data**) chỉ gồm `21` frames nhưng chiếm tới `25.00%` tổng dung lượng (`~6.53 MB`).
  - **Giao thức nền & nội bộ:** Ghi nhận **DNS** (`3.83%`, `1 512` frames), **QUIC** (`1.14%`) và các giao thức Active Directory nội bộ (`DCE/RPC`, `LDAP`, `SMB2`, `Kerberos`).
* **Conversations & Top Talkers:**
  - `10.1.17.215 ↔ 45[.]125[.]66[.]32` đứng đầu về số packet (`10,940`), dung lượng (`10MB`)
  - `10.1.17.215 ↔ 5[.]252[.]153[.]241` đứng thứ hai về số packet (`9,076`), dung lượng (`7MB`), thời lượng dài nhất trong toàn bộ phiên capture (`3142.3s`)
  - Các IP ngoài đáng chú ý khác như `82[.]221[.]136[.]26` và `45[.]125[.]66[.]252`.
* **Điểm bất thường khoanh vùng được:** Dựa vào giao thức TCP, quan sát được IP `45[.]125[.]66[.]32` kết nối cổng lạ với số cổng là `2917`. IP `45[.]125[.]66[.]252` tự kết nối bằng giao thức `TLSv1.2` HTTPS, không gửi extension `server_name` (SNI), và sử dụng chứng chỉ tự ký (`Self-signed certificate`). IP `5[.]252[.]153[.]241` giao tiếp HTTP (port `80`) trực tiếp tới IP trần không qua tên miền, thời lượng kéo dài bất thường (`3 142.3s`) với mật độ packet cao.

---

## 5. Chuỗi tấn công và phân tích kỹ thuật

### 5.1. Timeline sự kiện (UTC)

| Thời gian (UTC) | Frame | Stream | Nguồn → Đích | Giao thức | Sự kiện quan sát được |
|---|---|---|---|---|---|
| `19:45:34` | `2321` | `udp.stream == 45` | `10.1.17.215` → `10.1.17.2` | DNS | Truy vấn domain giả mạo `google-authenticator[.]burleson-appliance[.]net` |
| `19:45:34` | `2342` | `tcp.stream == 49` | `10.1.17.215` → `104[.]21[.]64[.]1` | TLS / HTTPS | Client Hello tới `104[.]21[.]64[.]1:443` (`SNI = google-authenticator[.]burleson-appliance[.]net`) |
| `19:45:35` | `2364` | `udp.stream == 47` | `10.1.17.215` → `10.1.17.2` | DNS | Truy vấn domain giả mạo `authenticatoor[.]org` |
| `19:45:36` | `2381` | `tcp.stream == 50` | `10.1.17.215` → `82[.]221[.]136[.]26` | TLS / HTTPS | Client Hello tới `82[.]221[.]136[.]26:443` (`SNI = authenticatoor[.]org`) |
| `19:45:56` | `5031` | `tcp.stream == 60` | `10.1.17.215` → `5[.]252[.]153[.]241` | HTTP | Tải payload giai đoạn 1 (`GET /api/file/get-file/264872`) |
| `19:45:58` | `5063 / 5073` | `tcp.stream == 61` | `10.1.17.215` → `5[.]252[.]153[.]241` | HTTP | Tải script `29842.ps1` và bắt đầu beacon `GET /1517096937` |
| `19:47:01` | `8002` | `tcp.stream == 61` | `10.1.17.215` → `5[.]252[.]153[.]241` | HTTP / RMM | Tải gói `TeamViewer` từ `5[.]252[.]153[.]241` |
| `19:55:07` | `15982` | `tcp.stream == 163` | `10.1.17.215` → `185[.]188[.]32[.]26` | HTTP / RMM | Traffic `DynGate` tới `master16[.]teamviewer[.]com` |
| `19:59:38` | `19292` | `tcp.stream == 162` | `10.1.17.215` → `5[.]252[.]153[.]241` | HTTP | Gửi báo cáo `?k=script:%20RunRH,%20status:%20OK,%20message:%20PS%20process%20started` |
| `19:59:46` | `19305` | `tcp.stream == 262` | `10.1.17.215` → `45[.]125[.]66[.]32` | TLSv1.2 | Kết nối tới C2 IP trần qua cổng `2917` |
| `20:00:14` | `23423` | `tcp.stream == 288` | `10.1.17.215` → `45[.]125[.]66[.]252` | TLSv1.2 | Kết nối tới C2 IP trần qua cổng `443` |

### 5.2. Giai đoạn 1 — Truy cập trang giả mạo (Initial Access / DNS & TLS)

* **Display filter sử dụng:** `dns && ip.src == 10.1.17.215`
* **Kết quả phân tích:**
  - Ghi nhận các truy vấn DNS tới tên miền giả mạo `google-authenticator[.]burleson-appliance[.]net` trả về IP được phân giải `104[.]21[.]64[.]1`, và `authenticatoor[.]org` trả về `82[.]221[.]136[.]26` mã phản hồi đều là `No error(0)`.
  * Ghi nhận kết nối TLS Client Hello tới các tên miền giả mạo: đích `104[.]21[.]64[.]1:443` (`SNI = google-authenticator[.]burleson-appliance[.]net`, frame `2342`) và đích `82[.]221[.]136[.]26:443` (`SNI = authenticatoor[.]org`, frame `2381`).
* **Bằng chứng:** [E02 — DNS queries tới tên miền giả mạo](../screenshots/dns-queries-fake-domains.png).

### 5.3. Giai đoạn 2 — Tải Payload nhiều giai đoạn & Lạm dụng RMM (HTTP Delivery)

* **Display filter sử dụng:** `http.request && (ip.dst == 5.252.153.241 || ip.dst == 185.188.32.26)`
* **Kết quả phân tích:**
  * **Stream 60 (Frame `5031`, `19:45:56 UTC`):** Máy nạn nhân gửi `GET /api/file/get-file/264872` tới `5[.]252[.]153[.]241:80` (User-Agent `Mozilla/4.0 (compatible; MSIE 7.0; ...)`), nhận phản hồi `200 OK` (frame `5033`, `417` bytes) chứa đoạn `<script language="VBScript">`. Đoạn script này gọi `cmd /c start /min powershell -NoProfile -WindowStyle Hidden` để tải và thực thi tiếp `29842.ps1` qua `iex`.
  * **Stream 61 (Frame `5063`–`13677`, `19:45:58`–`19:47:05 UTC`):** PowerShell gửi `GET /api/file/get-file/29842.ps1` và nhận phản hồi `200 OK` (`1 512` bytes, frame `5071`) chứa mã PowerShell bị làm rối bằng Base64. Sau các lượt beacon nhận được phản hồi `200 OK` ở frame `8000`, client tải tiếp các thành phần của TeamViewer (`TeamViewer`, `Teamviewer_Resource_fr`, `TV`) và script `pas.ps1` (frame `8002`–`13671`), rồi gửi báo cáo trạng thái `startup shortcut created; status = success` về C2 tại frame `13677` (cùng các báo cáo `script: RunRH, status: OK, message: PS process started` ở các stream sau như frame `19292`, stream `162`).
  * **Hoạt động RMM (Frame `15982`, Stream `163`, `19:55:07 UTC`):** Máy nạn nhân phát sinh lưu lượng HTTP tới `master16[.]teamviewer[.]com` (`185[.]188[.]32[.]26:80`) với User-Agent `Mozilla/4.0 (compatible; MSIE 6.0; DynGate)` (kèm các truy vấn DNS `ping3[.]dyngate[.]com`), xác nhận công cụ điều khiển từ xa TeamViewer đã chạy và kết nối ra ngoài hạ tầng TeamViewer.
* **Bằng chứng:** [E03 — Follow HTTP Stream 60 (VBScript dropper)](../screenshots/http-stream-60-vbscript-dropper.png) và [E04 — HTTP delivery và C2 beaconing](../screenshots/http-payload-delivery-and-c2-beaconing.png).

### 5.4. Giai đoạn 3 — Kết nối Command & Control (C2)

* **Display filter sử dụng:** `(ip.addr == 10.1.17.215 and tls.handshake.type == 1) or (http.request && ip.dst == 5.252.153.241)`
* **Kết quả phân tích:**
  * **Kênh HTTP C2 (`5[.]252[.]153[.]241:80`):** Chu kỳ beacon `GET /1517096937` được gửi với tần suất lặp lại (~5 giây/lần), nhận mã phản hồi `404 Not Found` khi chưa có lệnh, và mã phản hồi `200 OK` tại frame `8000` để kích hoạt TeamViewer; các tham số `?k=script:%20RunRH,%20status:%20OK,%20message:%20PS%20process%20started` quan sát được tại frame `19292` (stream `162`) vẫn trả về `404 Not Found` (frame `19294`).
  * **Kênh TLS C2 #1 (`45[.]125[.]66[.]32:2917`):** Kết nối với port phi chuẩn (`2917`), không qua DNS, SNI là IP trần, chứng chỉ Self-signed, tổng dung lượng trao đổi (`10MB`).
  * **Kênh TLS C2 #2 (`45[.]125[.]66[.]252:443`):** Kết nối trực tiếp IP không qua DNS, không có SNI tên miền, chứng chỉ Self-signed, hành vi trao đổi Application Data định kỳ (~5 giây/lần).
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
