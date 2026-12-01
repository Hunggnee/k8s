# Docker và Kubernetes Security Testing

Dự án kiểm thử bảo mật container image, Kubernetes manifest và cụm Kubernetes đang chạy.
Các script trong `scripts/` điều phối scanner, kiểm tra dữ liệu và sinh báo cáo.

## 1. Chọn script cần chạy

| Script | Đầu vào | Công cụ / phạm vi | Kết quả chính |
| --- | --- | --- | --- |
| [check_tools.sh](scripts/check_tools.sh) | Môi trường hiện tại | Kiểm tra lệnh, phiên bản và kết nối Kubernetes | Thông tin trên terminal |
| [run_image.sh](scripts/run_image.sh) | Đúng 1 image reference | Trivy image: vulnerability và secret | JSON thô, metadata, JSON chuẩn hóa, HTML/PDF/CSV |
| [run_manifest.sh](scripts/run_manifest.sh) | Một YAML/YML hoặc toàn bộ `manifests/` | Kubesec, Trivy config, Trivy secret | JSON theo công cụ, JSON chuẩn hóa, HTML/PDF/CSV |
| [run_k8s.sh](scripts/run_k8s.sh) | Context kubectl hiện tại | Trivy K8s và node-collector | JSON thô, JSON chuẩn hóa, HTML/PDF và 2 CSV |
| [run_kube_hunter.sh](scripts/run_kube_hunter.sh) | IP master/worker hoặc 1 IP chỉ định | kube-hunter remote | JSON theo mục tiêu, HTML/PDF/CSV |

Các pipeline chạy độc lập. `run_k8s.sh` không gọi kube-hunter; `run_kube_hunter.sh` không gọi Trivy.
Quét manifest không triển khai manifest lên cụm. Quét image không build hoặc push image.

## 2. Môi trường và cách gọi

- Thư mục dự án: `~/thesis`; thư mục script: `~/thesis/scripts`.
- `scripts/` đã nằm trong PATH, vì vậy dùng trực tiếp tên lệnh như `run_k8s.sh`.
- Nếu cần xác nhận lệnh được gọi từ đâu: `command -v run_k8s.sh`.
- Các pipeline chính tìm project root từ vị trí script và dùng `python3` trong môi trường shell hiện tại.
- Không cần tự động kích hoạt venv. Chỉ dùng `~/thesis-env` khi chủ động lựa chọn môi trường đó.
- Các lệnh Python bên dưới dùng đường dẫn tương đối; chạy từ `~/thesis`.

| Pipeline | Thành phần cần có |
| --- | --- |
| Image | Python 3, Trivy, WeasyPrint cho PDF, cấu hình `report_module/config/image_normalization.json` |
| Manifest | Python 3, Kubesec, Trivy, WeasyPrint cho PDF |
| Trivy K8s | Python 3, Trivy, kubectl, kubeconfig/context hợp lệ, PyYAML, packaging, WeasyPrint và luật triage |
| kube-hunter | Python 3, kube-hunter trong PATH, kết nối mạng tới mục tiêu, WeasyPrint cho PDF |

Trivy có thể cần truy cập registry và tải/cập nhật cơ sở dữ liệu. `check_tools.sh` không kiểm tra đầy đủ
mọi dependency: nó không kiểm tra WeasyPrint, PyYAML hoặc tính hợp lệ của các file cấu hình.
Thông báo `[FAIL]` của script này cần đọc trên terminal; không dùng riêng exit code làm cổng kiểm tra tự động.

Cấu hình mặc định của pipeline image nằm tại
[image_normalization.json](report_module/config/image_normalization.json). File này khai báo nhóm kernel headers,
gợi ý rà soát footprint và lịch hỗ trợ có nguồn tham chiếu; không tự loại finding hoặc chấp nhận rủi ro.
Normalizer hiện nhận diện vòng đời Node.js, chưa đánh giá vòng đời Python. Cần rà lịch hỗ trợ khi bổ sung hệ điều hành/runtime khác.


### Lưu kết quả theo phiên

Đầu ra được nhóm theo loại: `manifest`, `image`, `k8s` và `kube-hunter`.
Mỗi lần gọi pipeline hoặc scanner/reporter tạo một session riêng, ví dụ
`20261113-090000-123456Z-a1b2c3d4` (UTC, microsecond và hậu tố ngẫu nhiên chống trùng).
Trong cùng pipeline, artifact dùng chung session ID và ID tương quan điều phối. Scan run ID được giữ từ nguồn; processing run ID và PDF render ID riêng biệt:

```text
results/
├── manifest/<session>/
├── image/<session>/
├── k8s/<session>/
└── kube-hunter/<session>/
    ├── raw/...
    ├── normalized/...
    ├── session.meta.json
    ├── SHA256SUMS
    └── stages/*.meta.json
reports/
├── manifest/<session>/...html, ...pdf
├── image/<session>/...html, ...pdf, ...csv
├── k8s/<session>/...html, ...pdf, ...csv
└── kube-hunter/<session>/...html, ...pdf, ...csv
```

Cả bốn loại đều có `raw/` và `normalized/` trong thư mục session.
Image giữ JSON Trivy trong `raw/trivy/`; manifest giữ `raw/kubesec/` và `raw/trivy/`.
K8s và kube-hunter lưu JSON trực tiếp trong `raw/`.
Pipeline kube-hunter lưu thêm `normalized/kube-hunter.normalized.json` từ chính
các target/tham chiếu được dùng cho HTML/PDF/CSV, gồm cả mục tiêu thiếu dữ liệu.

`session.meta.json` lưu thời điểm bắt đầu/kết thúc, trạng thái, mã thoát, lệnh gọi,
hash đầu vào, danh mục đầu ra cùng SHA-256/kích thước và đường dẫn theo loại.
`session.meta.json` và `SHA256SUMS` nằm trong cả thư mục results và reports của session.
Chạy `sha256sum -c SHA256SUMS` trong từng thư mục session để kiểm tra; hai file này
không tự hash chính chúng. Checksum rỗng nghĩa là thư mục chưa có artifact.

Dữ liệu của phiên cũ được giữ nguyên; reader vẫn đọc được bố cục timestamp làm cha
và bố cục legacy khi chưa có phiên mới cùng loại. Lỗi quét/sinh PDF lưu trạng thái
`error` hoặc `partial` (mã 3), giữ bằng chứng của các bước đã hoàn tất.
Chạy lại reporter tạo phiên mới, liên kết tới đường dẫn/hash đầu vào gốc.

`--output`, `--result-dir`, `--output-dir`, `--save-normalized`, `--csv` và `--csv-dir`
thêm thư mục session vào cơ sở tùy chỉnh. Ví dụ `--output out/report.pdf` lưu
`out/<session>/report.pdf`. Đường dẫn đã thuộc session hiện tại được giữ nguyên.

Reader mặc định chọn phiên mới nhất của đúng loại; bỏ qua thư mục raw rỗng do
reporter tạo, nhưng không dùng lại dữ liệu cũ thay cho một lần quét mới bị lỗi.
Trong pipeline chỉ đọc đúng session đang chạy. Để chọn bằng chứng cụ thể, truyền
đầy đủ `--json`, `--normalized` hoặc `--input-dir`.
Lệnh trợ giúp, `--validate` và normalizer chỉ in tóm tắt không tạo session đầu ra.


### Chỉ mục phiên và tra cứu báo cáo

Mở `reports/index.html` để tìm theo mục tiêu, scope, session ID và trạng thái. Mỗi loại có `reports/<loại>/index.html` và `index.csv`; results cũng có
các chỉ mục tương ứng. Chỉ mục được cập nhật tự động khi pipeline kết thúc, gồm cả phiên lỗi.
Giờ UTC được giữ trong metadata; chỉ mục hiển thị thêm giờ Việt Nam (UTC+7).

`single-manifest` và `all-manifests` phân biệt quét một YAML với quét toàn bộ thư mục.
`mode=report` là tạo lại báo cáo từ bằng chứng đã có; `source_session_id` chỉ phiên nguồn,
không được xem như một lần quét mới.

Trong HTML, mục lục nhảy tới từng phần; các liên kết CSV/JSON/metadata mở đúng dữ liệu
qua đường dẫn tương đối. Trạng thái thực thi và coverage ở phần đầu; hash, lệnh và log
chi tiết nằm trong phụ lục truy vết. Cùng HTML này được dùng khi tạo PDF.
Báo cáo image giới hạn bề rộng trên màn hình; tham chiếu raw ở phụ lục nằm trên
hàng riêng trải đủ chiều rộng và có thể tiếp tục trên trang sau.

Manifest xuất ba CSV: `*_trivy_config.csv`, `*_trivy_secret.csv` và `*_kubesec.csv`.
CSV Trivy chứa finding; Kubesec giữ nhóm critical/advise/passed và score riêng, không quy đổi
thành severity của Trivy. Các file giữ `raw_references` và bỏ Match/Code/giá trị secret.
Reporter manifest nhận `--csv-dir` và `--no-csv` như reporter K8s.

Xây lại chỉ mục cho dữ liệu có sẵn hoặc tạo lại báo cáo vào session mới, không chạy scanner:

```bash
python3 -B -m report_module.catalog
python3 -B tools/refresh_reports.py --no-pdf
```

Bỏ `--no-pdf` khi WeasyPrint có trong môi trường đang chọn. Có thể dùng `--family manifest`
hoặc `--source-session SESSION_ID` để giới hạn. Dữ liệu và báo cáo nguồn được giữ nguyên.

## 3. Luồng tổng quát

```mermaid
flowchart TD
    I[run_image.sh IMAGE] --> IS[scan_image.py / Trivy image]
    IS --> IR[JSON thô và metadata image]
    IR --> IG[report_image.py]
    IG --> IN[normalize_image.py trong bộ nhớ]
    IN --> IO[JSON chuẩn hóa và HTML/PDF/CSV image]

    M[run_manifest.sh] --> MS[scan_manifest.py]
    MS --> MR[JSON Kubesec / Trivy config / Trivy secret]
    MR --> MN[normalize_manifest.py]
    MN --> MJ[JSON chuẩn hóa manifest]
    MJ --> MG[report_manifest.py]
    MG --> MO[HTML/PDF/CSV manifest]

    K[run_k8s.sh] --> KS[scan_trivy_k8s.py / Trivy K8s]
    KS --> KR[JSON thô cluster]
    KR --> KN[normalize_k8s.py và triage_rules.yaml]
    KN --> KJ[JSON chuẩn hóa cluster]
    KJ --> KG[report_k8s.py]
    KG --> KO[HTML/PDF và 2 CSV cluster]

    H[run_kube_hunter.sh] --> HS[scan_kube_hunter.py / remote]
    HS --> HR[JSON theo IP mục tiêu]
    HR --> HG[report_kube_hunter.py]
    HG --> HO[HTML/PDF/CSV kube-hunter]
```

JSON thô là bằng chứng scanner. JSON chuẩn hóa phục vụ gộp trùng, phân loại và trình bày.
Image, manifest và Trivy K8s có artifact chuẩn hóa riêng. kube-hunter đọc JSON theo mục tiêu và metadata để tạo báo cáo.

## 4. Quét container image — `run_image.sh`

```bash
run_image.sh nginx:1.25
```

1. Kiểm tra đúng một image reference, Python và các module cần gọi.
2. Gọi [scan_image.py](scanners/scan_image.py): `trivy image --scanners vuln,secret`, xuất JSON và metadata.
3. Kiểm tra JSON tồn tại, không rỗng và có root object.
4. Gọi [report_image.py](report_module/generators/report_image.py) với JSON thô và `--save-normalized`.
5. Reporter gọi [normalize_image.py](report_module/normalize/normalize_image.py) trong bộ nhớ,
   lưu JSON chuẩn hóa rồi sinh HTML/PDF/CSV.

Tên image được chuyển thành `<stem>` an toàn: ký tự ngoài chữ, số, `.`, `_`, `-` đổi thành `_`,
bỏ `_` ở hai đầu và giới hạn 80 ký tự. Ví dụ `nginx:1.25` thành `nginx_1.25`.

| Đầu ra mặc định | Đường dẫn |
| --- | --- |
| JSON Trivy | `results/image/<session>/raw/trivy/<stem>.json` |
| Metadata quét | `results/image/<session>/raw/trivy/<stem>.meta.json` |
| JSON chuẩn hóa | `results/image/<session>/normalized/<stem>.normalized.json` |
| Báo cáo | `reports/image/<session>/image_report_<stem>.html`, `.pdf`, `.csv` |

Chuẩn hóa image gom advisory theo target/source package/version, giữ occurrence và evidence,
tách kernel headers khỏi KPI runtime và đánh giá base image theo cấu hình riêng.
Scanner mặc định có timeout 900 giây cho Trivy, Python chờ thêm 30 giây.
Các tùy chọn scanner như `--timeout`, `--skip-db-update`, `--gzip` không được wrapper shell chuyển tiếp;
muốn dùng chúng phải gọi scanner Python trực tiếp.

## 5. Quét manifest — `run_manifest.sh`

```bash
run_manifest.sh
run_manifest.sh privileged-pod.yaml
run_manifest.sh fixtures/baseline-secure-pod.yaml
```

Không có tham số: chọn các file `.yaml`/`.yml` trực tiếp trong `manifests/`, không quét đệ quy.
Có tham số: tìm file theo đường dẫn đã truyền hoặc theo tên trong `manifests/`.
`fixtures/` nằm ngoài tập quét mặc định; có thể truyền file trong đó để quét riêng.

1. Gọi [scan_manifest.py](scanners/scan_manifest.py).
2. Scanner chạy Kubesec cho các manifest, Trivy config để tìm misconfiguration,
   và Trivy secret để tìm thông tin nhạy cảm.
3. Scanner lưu payload gốc cùng metadata thực thi/đầu vào trong JSON có cấu trúc.
4. Wrapper kiểm tra JSON rồi gọi [normalize_manifest.py](report_module/normalize/normalize_manifest.py),
   lưu `results/manifest/<session>/normalized/<stem>.normalized.json` (`manifest` khi quét toàn bộ).
5. [report_manifest.py](report_module/generators/report_manifest.py) đọc `--normalized`,
   sinh HTML/PDF và không chạy lại scanner. JSON thô vẫn được hỗ trợ khi gọi reporter trực tiếp.

| Đầu ra | Quét toàn bộ | Quét một file `<stem>.yaml` |
| --- | --- | --- |
| Kubesec | `results/manifest/<session>/raw/kubesec/manifest-kubesec.json` | `results/manifest/<session>/raw/kubesec/<stem>-kubesec.json` |
| Trivy config | `results/manifest/<session>/raw/trivy/manifest-trivy.json` | `results/manifest/<session>/raw/trivy/<stem>-trivy.json` |
| Trivy secret | `results/manifest/<session>/raw/trivy/manifest-trivy-secret.json` | `results/manifest/<session>/raw/trivy/<stem>-trivy-secret.json` |
| Báo cáo HTML/PDF và CSV | `reports/manifest/<session>/manifest_report.*` | `reports/manifest/<session>/<stem>_report.*` |

`<stem>` là tên file bỏ phần mở rộng; các lần chạy ở session riêng nên không ghi đè. Inventory/hash phân biệt hai file cùng basename.
Kubesec trả exit code 2 do finding vẫn được scanner xem là thực thi thành công.
Lỗi toàn bộ trả 1; một phần công cụ thành công trả 3 và tiếp tục chuẩn hóa/báo cáo phần hợp lệ. Payload sai cấu trúc bị từ chối; raw chẩn đoán vẫn giữ. Trivy quét thư mục đệ quy, inventory phản ánh phạm vi đó; Kubesec giữ danh sách YAML trực tiếp.
Chuẩn hóa manifest gộp theo target/resource/check/scope/container/message, giữ occurrence và bằng chứng thực thi;
không gộp lỗi Pod với lỗi Container. Match/Code của secret bị loại khỏi dữ liệu báo cáo. Pipeline xuất ba CSV riêng cho Trivy config, secret và Kubesec.

## 6. Quét cụm đang chạy — `run_k8s.sh`

```bash
kubectl config current-context
run_k8s.sh
```

Wrapper không nhận tham số quét. Cụm được chọn theo context kubectl hiện tại, không theo hai IP cố định.
Cụm chưa có ứng dụng vẫn có thể quét các thành phần hệ thống.

1. Kiểm tra Python, scanner, normalizer, reporter, PyYAML, WeasyPrint và luật triage.
2. Gọi [scan_trivy_k8s.py](scanners/cluster/scan_trivy_k8s.py): lấy context và chạy `trivy k8s --report all --format json`.
3. Trivy mặc định dùng node-collector; tham số toleration cho phép collector được lập lịch trên master
   có taint `node-role.kubernetes.io/control-plane:NoSchedule`. Việc này tạo/dọn tài nguyên tạm trong cụm.
4. Scanner kiểm tra JSON, chỉ thay file thô cũ khi output hợp lệ.
5. Wrapper ghi JSON chuẩn hóa vào phiên hiện tại bằng [normalize_k8s.py](report_module/normalize/normalize_k8s.py)
   với [triage_rules.yaml](report_module/config/triage_rules.yaml).
6. Gọi [report_k8s.py](report_module/generators/report_k8s.py), chỉ đọc JSON chuẩn hóa,
   để sinh HTML/PDF và hai CSV đầy đủ.

| Đầu ra | Đường dẫn |
| --- | --- |
| JSON Trivy gốc | `results/k8s/<session>/raw/trivy-k8s.json` |
| JSON chuẩn hóa | `results/k8s/<session>/normalized/trivy-k8s.normalized.json` |
| HTML/PDF | `reports/k8s/<session>/k8s_report_<context>.html`, `.pdf` |
| CSV cấu hình | `reports/k8s/<session>/k8s_report_<context>_misconfigurations.csv` |
| CSV vulnerability | `reports/k8s/<session>/k8s_report_<context>_vulnerabilities.csv` |

`<context>` được làm sạch để dùng trong tên file; `kubernetes-admin@kubernetes` thành `kubernetes-admin_kubernetes`.
Trivy có timeout 10 phút; wrapper Python mặc định chờ tối đa 1.500 giây,
sau đó gửi SIGINT và chờ thêm tối đa 60 giây trước khi kill. Tài nguyên collector có thể còn sót khi lỗi.

Thời gian tải Vulnerability DB (khoảng 140 MiB) được tính vào timeout 10 phút của Trivy. Trên mạng chậm,
riêng bước tải có thể chiếm phần lớn thời gian này; nên cập nhật DB trước khi quét cụm:

```bash
trivy image --download-db-only && run_k8s.sh
```

Image và K8s dùng chung cache DB, nên quét image ngay sau đó thường không phải tải lại.

### Chuẩn hóa cluster và cách đọc số liệu

- **Misconfiguration:** chỉ lấy FAIL; gộp theo owner/check/container/scope/target/message, giữ mọi occurrence và evidence.
- **Vulnerability:** gộp theo owner/target/container/class/type/advisory/package/version; thiếu container giữ ranh giới Results; không gộp các target độc lập.
- **Root cause:** gom theo loại package/package/version/type để tổng hợp hướng nâng cấp.
- **CIS:** chỉ cộng `MisconfSummary` của `NodeInfo`; không cộng policy manifest `Node`.
- **Coverage:** `summary.node_coverage` và `warnings` ghi nhận node thiếu dữ liệu collector so với danh sách `Node` trong JSON thô.
- **Provenance:** `source_sha256` và `rules_sha256` đối chiếu đúng JSON nguồn và bộ luật.
- **Secret:** bản chuẩn hóa giữ metadata, không đưa giá trị secret vào báo cáo.

Luật được xét từ trên xuống; luật đầu tiên khớp được áp dụng. Nhãn xử lý:

| Nhãn | Ý nghĩa | Tính vào chỉ số “cần xử lý” của PDF |
| --- | --- | --- |
| ACTIONABLE | Cấu hình hoặc finding có thể xử lý trực tiếp | Có |
| UPGRADE | Xử lý bằng nâng component/image | Có |
| REVIEW | Cần đánh giá thủ công | Có |
| NO_FIX | Trivy chưa ghi nhận FixedVersion | Không; vẫn được báo cáo riêng |
| BY_DESIGN | Khớp giả định thiết kế, cần xác minh thực tế | Không; vẫn giữ tổng/CSV/căn cứ |
| NOT_APPLICABLE | Khớp giả định khác ngữ cảnh, chưa xác nhận false positive | Không; vẫn giữ tổng/CSV/căn cứ |

Gộp trùng không có nghĩa đã khắc phục finding. Hai nhãn giả định có classification_status=needs_verification; quyết định luật không chứng minh an toàn.
Mốc vá package chỉ giữ nhánh hiện tại khi mọi ràng buộc FixedVersion có mốc ổn định trên nhánh đó;
trường hợp khác dùng mốc ổn định cao nhất hoặc yêu cầu đánh giá. Đây là mốc tham khảo, không thay thế advisory.

PDF mặc định chỉ liệt kê chi tiết từ HIGH trở lên, tối đa 150 dòng mỗi bảng phụ lục và top 25 dòng mỗi bảng tổng hợp.
Danh sách đầy đủ nằm trong JSON/CSV. Các thẻ và bảng severity trình bày đủ C/H/M/L/U. NO_FIX được hiển thị riêng như rủi ro tồn tại,
bên cạnh KPI cần xử lý. Trường `unique_cves` giữ nghĩa legacy để tương thích;
dùng `unique_advisory_ids`, `unique_cve_ids`, `unique_non_cve_ids` cho số liệu mới.

### Chạy lại chuẩn hóa/báo cáo từ dữ liệu có sẵn

Các lệnh sau không chạy lại scanner:

```bash
python3 report_module/normalize/normalize_k8s.py
python3 report_module/generators/report_k8s.py
```

Chỉ tạo HTML và CSV khi không cần PDF:

```bash
python3 report_module/generators/report_k8s.py --no-pdf
```

Kiểm tra tính hợp lệ của luật chuẩn hóa:

```bash
python3 -B report_module/normalize/normalize_k8s.py --validate
```

## 7. Quét qua mạng — `run_kube_hunter.sh`

```bash
run_kube_hunter.sh
run_kube_hunter.sh --ip 192.168.10.20
run_kube_hunter.sh --ip 192.168.10.20 --output master-test.json
```

1. Không truyền IP: scanner quét tuần tự master `192.168.10.20` và worker `192.168.10.30`.
   Có thể đổi bằng `KH_MASTER_IP` / `KH_WORKER_IP`.
2. Gọi [scan_kube_hunter.py](scanners/cluster/scan_kube_hunter.py):
   `kube-hunter --remote <IP> --log WARNING --report json`, không bật `--active`.
3. Kiểm tra output hợp lệ, ghi JSON riêng theo mục tiêu; timeout mặc định 900 giây/mục tiêu.
4. Gọi [report_kube_hunter.py](report_module/generators/report_kube_hunter.py), đọc JSON trực tiếp để tạo HTML/PDF/CSV.

| Chế độ | JSON | Báo cáo |
| --- | --- | --- |
| Master + worker | `results/kube-hunter/<session>/raw/kube-hunter-master.json`, `kube-hunter-worker.json` | `reports/kube-hunter/<session>/kube_hunter_report.*` |
| Một IP | `results/kube-hunter/<session>/raw/kube-hunter-<IP>.json` | `reports/kube-hunter/<session>/kube_hunter_report_<tên-JSON-bỏ-đuôi>.*` |

`--output` chỉ dùng cùng `--ip` và đặt tên JSON, không phải PDF. Tên thiếu đuôi được thêm `.json`;
tên không chứa `/` lưu trong thư mục kết quả mặc định, đường dẫn có `/` được dùng theo đường dẫn truyền vào.

Scanner trả 0 khi mọi mục tiêu thành công, 3 khi thành công một phần, 1 khi tất cả thất bại.
Wrapper chấp nhận mã 3 và vẫn tạo báo cáo. Reporter dùng sidecar để loại JSON cũ sau lần thử lỗi;
mục tiêu đó được ghi thiếu dữ liệu mới. JSON legacy không có metadata được gắn trạng thái chưa xác minh.
Wrapper trả mã 3 khi quét một phần, kể cả khi tạo được báo cáo; phải đọc cảnh báo và thời gian dữ liệu.
Không tìm thấy node/service hoặc vulnerability qua mạng không chứng minh cụm an toàn.

JSON chuẩn hóa kube-hunter nằm ở `results/kube-hunter/<session>/normalized/kube-hunter.normalized.json`.
Tùy chọn `--save-normalized` của reporter cho phép đặt đường dẫn khác.

## 8. Mã thoát, dữ liệu cũ và quyền thực thi

Các pipeline phân biệt finding bảo mật với lỗi thực thi: có finding không tự làm pipeline thất bại.
Exit 0 cho biết các bước đã hoàn tất theo tiêu chí script, không phải chứng nhận an toàn hoặc bảo đảm quét đủ phạm vi.
Khi một bước lỗi, wrapper thường dừng và trả mã khác 0; báo cáo của lần trước có thể vẫn còn trên đĩa.

Mỗi lần chạy có thư mục timestamp riêng và từ chối ghi đè file đầu ra đã tồn tại trong phiên.
Hai lượt cùng mục tiêu lưu độc lập; scanner vẫn có thể tranh chấp cache hoặc tài nguyên cụm.
Đối chiếu session ID, run ID, metadata, SHA-256 và coverage trước khi so sánh.

## 9. Cron và tiện ích bảo trì

[health_check.sh](health_check.sh) ở thư mục gốc chỉ điều phối kiểm thử cụm đang chạy:
Trivy K8s + node-collector, chuẩn hóa, báo cáo Trivy, rồi kube-hunter remote và báo cáo kube-hunter.
Không gọi pipeline image/manifest độc lập và không tự tạo hoặc sửa crontab.

Script dùng `flock` trên `logs/health-check.lock` để chống chạy chồng; phiên sau trả 0 và ghi `SKIP`
nếu phiên trước còn chạy. Khi được cron gọi, script tự kích hoạt venv có sẵn
`~/thesis-env` trước khi tạo session và kiểm tra dependency. Script nhận diện tiến trình cha
`cron`/`crond` trên Linux; có thể gọi tường minh `health_check.sh --cron` để không phụ thuộc
việc nhận diện tiến trình cha. Đặt `HEALTH_CHECK_VENV=/đường/dẫn/venv` nếu dùng venv khác.
Venv thiếu `bin/activate` hoặc `bin/python3` thì script dừng với exit 1, không tự tạo/cài venv.
Chạy thủ công không có `--cron` vẫn dùng môi trường shell hiện tại.

Dòng cron dùng trong thực nghiệm (chạy 15 phút một lần; script không tự cài lịch):

```cron
*/15 * * * * /home/hung/thesis/health_check.sh --cron >> /home/hung/thesis/logs/cron.log 2>&1
```

Đường dẫn luật là `report_module/config/triage_rules.yaml`; cả hai reporter nằm trong `report_module/generators/`.

Mỗi lần health-check dùng cùng session ID cho `results/k8s/<session>/`,
`results/kube-hunter/<session>/` và các thư mục tương ứng trong reports.
`history/<session>/` giữ snapshot cluster, log và `metadata.txt`.
Metadata phiên và checksum liên kết các thư mục này; reporter chỉ đọc dữ liệu của phiên đó.
Các bước thực thi được lưu dưới `results/k8s/<session>/stages/` và liệt kê trong metadata của cả hai loại. IP dùng mặc định của scanner hoặc `KH_MASTER_IP`/`KH_WORKER_IP`.
Log đầy đủ nằm ở `history/<session>/pipeline.log`; `logs/run_all.log` ghi lượt SKIP khi đang khóa.

Exit 0 khi cả hai pipeline hoàn tất; exit 1 khi có bước lỗi; exit 3 khi một pipeline có dữ liệu partial/coverage chưa đủ nhưng vẫn sinh được báo cáo. Có finding bảo mật không tự làm phiên thất bại.
`KEEP_RUNS` mặc định 96; đặt 0 để giữ toàn bộ history. Retention chỉ áp dụng history,
không tự xóa các phiên trong results/reports.
Script chỉ cảnh báo `trivy-temp` còn lại; không tự xóa namespace. Retention chỉ xóa history có marker quản lý hợp lệ và đã hoàn tất, bỏ qua symlink/running/unmanaged. Không tự thay Crontab.

Bộ khôi phục Flannel và bằng chứng baseline của lab được lưu riêng tại
`$HOME/thesis-recovery/flannel-osfix-20261104/`, ngoài thư mục dự án.
Thư mục này giữ image `.tar`, checksum, Dockerfile, bản vá hoàn tác và kết quả quét trước/sau;
xem `RECOVERY.md` trong đó để dùng các đường dẫn mới.

Ba tiện ích bảo trì thủ công cũ (`y_env.sh`, `z_clear_in-output.sh`, `x_cls_his.sh`) không thuộc
pipeline chính và đã được loại khỏi cây dự án. Khi cần dùng venv, kích hoạt chủ động bằng
`source ~/thesis-env/bin/activate` trong cùng shell chạy lệnh.

Dọn kết quả quét (results/reports, giữ nguyên `logs/` và `history/`), luôn xem trước bằng `--dry-run`:

```bash
python3 tools/clear_scan_results.py --dry-run
python3 tools/clear_scan_results.py     # yêu cầu gõ XOA để xác nhận
```

## 10. Cấu trúc thư mục

Các scanner image và manifest nằm trực tiếp trong `scanners/`; hai scanner cluster
dùng chung `scanners/cluster/`. Tên file thể hiện vai trò: `scan_*` gọi công cụ quét,
`normalize_*` chuẩn hóa JSON, `report_*` sinh báo cáo.

```text
scanners/
├── scan_image.py
├── scan_manifest.py
└── cluster/
    ├── scan_trivy_k8s.py
    └── scan_kube_hunter.py
report_module/generators/
├── report_image.py
├── report_k8s.py
├── report_kube_hunter.py
└── report_manifest.py
```

| Đường dẫn | Vai trò |
| --- | --- |
| `scripts/` | Điều phối pipeline chính |
| `scanners/` | Gọi scanner theo image, manifest hoặc cluster |
| `manifests/` | Tập manifest được quét mặc định |
| `fixtures/` | Mẫu tham chiếu, chỉ quét khi chỉ định |
| `results/<image,manifest,k8s,kube-hunter>/<session>/raw/` | JSON và metadata scanner |
| `results/<image,manifest,k8s,kube-hunter>/<session>/normalized/` | JSON chuẩn hóa do pipeline tương ứng tạo |
| `report_module/normalize/` | Mã chuẩn hóa JSON |
| `report_module/config/` | Luật triage và cấu hình chuẩn hóa |
| `report_module/paths.py` | Đường dẫn gốc và config dùng chung |
| `report_module/catalog.py` | Chỉ mục HTML/CSV, mục tiêu và phạm vi của các phiên |
| `report_module/presentation.py` | Mục lục, liên kết dữ liệu và trạng thái ngắn gọn |
| `report_module/sessions.py`, `scripts/session.sh` | Phiên timestamp, metadata, checksum và đường dẫn đầu ra |
| `report_module/image_cluster_comparison.py` | Đơn vị advisory và đối chiếu image với workload trong cụm |
| `report_module/contracts.py`, `report_module/provenance.py` | Kiểm tra hợp đồng dữ liệu; tham chiếu raw (hash, JSON Pointer, run ID) |
| `report_module/privacy.py` | Che secret và chống CSV injection trong dữ liệu xuất |
| `report_module/html_helpers.py` | Hàm HTML dùng chung của bốn reporter (escape, badge, severity, xuất PDF) |
| `report_module/common.py`, `report_module/history.py` | Tiện ích chung, xuất PDF nguyên tử, retention của history |
| `report_module/generators/` | Mã sinh HTML/PDF/CSV |
| `tools/` | Tạo lại báo cáo, đối chiếu image/cụm, snapshot thực nghiệm, kiểm tra hợp đồng dữ liệu, chạy kiểm thử ngoại tuyến, dọn kết quả |
| `tests/` | Bộ kiểm thử ngoại tuyến (unittest) |
| `reports/` | Báo cáo theo từng đối tượng |
| `history/`, `logs/` | Lịch sử và log phục vụ luồng cron |

Đường dẫn mặc định của các module Python được quản lý tại `report_module/paths.py`.
Thư mục gốc được xác định từ vị trí mã nguồn, không phụ thuộc thư mục shell hiện tại
hoặc việc `results/` đã tồn tại. HTML/PDF/CSV được xuất vào `reports/`;
JSON thô và chuẩn hóa vẫn nằm trong `results/`.

## 11. Cải tiến provenance, chuẩn hóa và báo cáo

Trivy K8s và kube-hunter ghi `.meta.json` + `.scan.log` cạnh JSON thô, có run ID, hash và coverage. Nội dung diagnostics nguyên bản ở raw metadata nhạy cảm; scan log chỉ lưu trạng thái/hash, không in payload.
Cả bốn reporter dùng PDF tạm rồi replace; `.pdf.meta.json` ghi trạng thái xuất PDF và hash.
Khi xuất lỗi, PDF cũ được giữ nhưng metadata đánh dấu lần thử lỗi.

Đối chiếu image và workload trong cluster bằng đơn vị chung theo repo digest/source/advisory:

```bash
python3 -B tools/compare_image_cluster.py \
  --image results/image/<session>/normalized/hunggne_lab-app_deps-old-v1.normalized.json \
  --cluster results/k8s/<session>/normalized/trivy-k8s.normalized.json \
  --owner Deployment/security-lab/lab-app \
  --output results/k8s/<session>/normalized/lab-app.image-comparison.json
```

Hai JSON phải được tạo lại bằng normalizer mới để có `comparison_units`.
Không xác nhận cùng image chỉ từ tag. Thiếu digest hoặc digest không khớp trả trạng thái chưa thể đối chiếu.



## 12. Hợp đồng truy vết C04

- Image scanner ghi `THESIS_RUN_ID` (hoặc UUID của lần quét mới) vào sidecar.
  Normalized Image chỉ dùng scan run ID khi sidecar thành công và khớp SHA-256.
  JSON cũ thiếu run ID giữ `run_id: null`; `normalization.processing_run_id`
  là mã lần xử lý hiện tại, không phải bằng chứng cho lần quét lịch sử.
- Tham chiếu raw có dạng
  `{file, sha256, json_pointer, run_id}`. JSON Pointer dùng chỉ số gốc trước
  lọc/gộp trùng và escape RFC 6901. Mỗi occurrence Image giữ `raw_ref`;
  Manifest/K8s và lớp comparison giữ `raw_refs`.
- HTML chi tiết và CSV có tham chiếu raw. CSV thêm cột `raw_references`
  chứa một mảng JSON; một dòng gộp có thể dẫn tới nhiều bản ghi raw.
  kube-hunter ánh xạ trong reporter và lưu thêm JSON chuẩn hóa kèm nguồn/hash.
- `Results` và các mảng finding tùy chọn của Trivy chấp nhận thiếu/null như
  danh sách rỗng. Sai kiểu luôn là lỗi. Các mảng bắt buộc của normalized,
  `Resources` của K8s và ba mảng raw kube-hunter không chấp nhận null.
- Tạo lại normalized từ raw trước khi cần tham chiếu mới. Loader vẫn đọc
  normalized cũ, nhưng không tự bịa pointer hoặc scan run ID còn thiếu.

Kiểm thử hợp đồng chạy trong bộ nhớ. Kiểm thử phiên chạy pipeline với công cụ giả lập,
không truy cập registry/cụm thật; thư mục thử trong /tmp được tự động xóa sau mỗi test:

```bash
python3 -B -m unittest discover -s tests -v
python3 -B tools/run_offline_tests.py --output-dir /đường-dẫn-mới/offline-tests
python3 -B tools/verify_data_contract.py
```

`run_offline_tests.py` chạy cùng bộ test và lưu kết quả từng ca, kiểm tra cú pháp và import vào thư mục mới.
Với `verify_data_contract.py`, thêm `--output-dir /đường-dẫn-mới` để lưu normalized/HTML/CSV và verification.json cùng thư mục riêng, từ chối dùng lại thư mục đã tồn tại. Tiện ích không chạy scanner và không đổi raw/metadata. Có thể truyền --image, --k8s, --kubesec/--config/--secret và --hunter để chọn đúng phiên; không cố định tên image/CVE hoặc số finding.

## 13. Chuẩn bị và đối chiếu thực nghiệm

```bash
python3 -B tools/experiment.py snapshot --scope image-baseline --cache-condition warm --output /đường-dẫn-mới/baseline.snapshot.json
python3 -B tools/experiment.py compare-image --before /raw/before.json --after /raw/after.json --output /đường-dẫn-mới/comparison.json
python3 -B tools/experiment.py compare-k8s --before /normalized/before.json --after /normalized/after.json --output /đường-dẫn-mới/k8s-comparison.json
```

Snapshot chỉ dùng local version probes, không gọi API cluster hoặc scanner; --offline bỏ cả probes. Thêm --raw, --manifest, --lockfile, --db-file (lặp được) để băm đầu vào. So sánh gọi advisory biến mất là "no_longer_reported"; DB/phạm vi/flags thiếu hoặc đổi thì yêu cầu review. Package không được báo cáo không chứng minh pip đã gỡ package.

`tools/inspect_python_runtime.py` được chuẩn bị để chạy **bên trong image thử nghiệm** sau rebuild: ghi interpreter, module thực sự import, đường dẫn, phiên bản distribution và cài trùng/sai đường dẫn. Không tự chạy container. Sáu fixture trong `fixtures/security_review/` có expected_configuration_facts độc lập scanner; không tự deploy.

Raw JSON/raw metadata vẫn có thể chứa secret. Phiên mới hạn chế quyền file; không thay quyền dữ liệu lịch sử. Reporter recheck hash/pointer/định danh; nguồn lịch sử thiếu vẫn mở với cảnh báo, nguồn mâu thuẫn bị từ chối. Top-N và severity chỉ giới hạn trình bày. Dùng shell/Python hiện tại; Cron muốn venv phải chủ động kích hoạt trong chính lệnh Cron hoặc wrapper do người dùng cấu hình, không được giả định `source` ở một shell sẽ tồn tại sang lần gọi khác.
