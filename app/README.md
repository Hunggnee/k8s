# lab-app — ứng dụng kiểm thử scanner Kubernetes

Ứng dụng Flask nhỏ với dependencies cũ có chủ đích, dùng để so sánh quét image,
manifest và cụm. Thư mục này chuẩn bị đầu vào cho build; không tự build, push hoặc deploy.

Bản tổng hợp lệnh chạy hoàn toàn từ scanner đã có Docker và kubeconfig:
[scanner-commands.txt](scanner-commands.txt). Có luồng build/push/deploy/quét và
cách chuyển A sang B bằng cùng digest; bản C nâng dependency vẫn cần chuẩn bị riêng.

## Thành phần

| File | Vai trò |
| --- | --- |
| `app.py` | HTTP server cổng 8080: `/`, `/healthz`, `/versions` |
| `requirements.txt` | Bốn dependencies trực tiếp được chọn cho bài lab |
| `requirements.lock.txt` | Toàn bộ dependencies, phiên bản chính xác và hash wheel |
| `dependency-lock.metadata.json` | Nguồn PyPI, yêu cầu phụ thuộc và các wheel được chọn |
| `Dockerfile` | Python 3.12 slim, cài từ lockfile, mặc định UID/GID 10001 |
| `.dockerignore` | Chỉ đưa file phục vụ build vào build context |
| `k8s/namespace.yaml` | Namespace `security-lab` |
| `k8s/deployment-weak.yaml` | Deployment chạy root, cấu hình yếu có chủ đích |
| `k8s/deployment-hardened.yaml` | Cùng Deployment/image, bật hardening để so sánh |
| `k8s/service.yaml` | Service ClusterIP cổng 8080 |

## Thiết kế thí nghiệm

1. **A:** image `deps-old-v1` + manifest yếu: quan sát CVE/advisory và misconfiguration.
2. **B:** cùng digest image A + manifest hardened: quan sát misconfiguration giảm,
   vulnerability của image giữ nguyên.
3. **C (tạo sau):** cập nhật dependencies, giữ manifest hardened: quan sát vulnerability giảm.

Hai manifest là phương án thay thế của cùng Deployment `lab-app`, không phải hai workload.
**Không apply cả thư mục `k8s/` bằng một lệnh:** thứ tự áp dụng hai Deployment sẽ quyết định cấu hình cuối.
Lưu kết quả mỗi trạng thái riêng vì pipeline của thesis ghi đè tên output cố định.

App dùng Flask development server, tắt debugger và reloader, không có endpoint thực thi lệnh,
không nhận URL tùy ý và không lưu secret. Đây là fixture phục vụ scanner, không phải server production.
Cài phiên bản bị ảnh hưởng giúp kiểm tra phát hiện theo phiên bản; không chứng minh app thỏa điều kiện khai thác CVE.

## Dependencies có chủ đích

- `Flask==3.0.0`: framework.
- `Werkzeug==3.0.1`: thuộc phạm vi advisory CVE-2024-34069 (liên quan debugger).
- `requests==2.31.0`: thuộc phạm vi advisory CVE-2024-35195.
- `urllib3==2.0.7`: thuộc phạm vi advisory CVE-2024-37891.

Nguồn:
- https://github.com/pallets/werkzeug/security/advisories/GHSA-2g68-c3qc-8985
- https://github.com/psf/requests/security/advisories/GHSA-9wx4-h78v-vm56
- https://github.com/urllib3/urllib3/security/advisories/GHSA-34jh-p97f-mpxf

Lockfile nhắm **CPython 3.12 / Linux amd64**, phù hợp các node hiện có.
Docker chỉ cài từ lockfile và kiểm tra `pip check`. Không sửa riêng requirements.txt rồi mong image thay đổi;
phải cập nhật cả lockfile/hash và metadata nếu thay dependencies. Các dependency gián tiếp được ghim riêng,
nhưng chưa thể coi chúng hoặc base image là không có CVE trước khi quét thực tế.

## Chuẩn bị base image

Mặc định là `python:3.12-slim-bookworm`. Tag có thể thay đổi; cần quét base trước để xác định số finding nền.
Nếu cần so sánh tái lập, ghi lại digest và truyền qua `BASE_IMAGE` khi build. Digest có thể được xem sau khi pull:

```bash
docker pull --platform linux/amd64 python:3.12-slim-bookworm
docker image inspect python:3.12-slim-bookworm --format '{{index .RepoDigests 0}}'
```

Dùng chuỗi `python@sha256:...` thực tế nhận được làm giá trị build arg; không dùng placeholder làm image reference.

## Build và kiểm tra trên scanner — các lệnh để chạy sau

```bash
cd /home/hung/app
docker build --platform linux/amd64 -t hunggne/lab-app:deps-old-v1 .
```

Hoặc build với base đã chọn theo digest:

```bash
# Thay giá trị ví dụ bằng digest thực trước khi thực hiện.
docker build --platform linux/amd64 \
  --build-arg BASE_IMAGE=python@sha256:<digest-thuc> \
  -t hunggne/lab-app:deps-old-v1 .
```

Kiểm tra endpoint và metadata package bằng Flask test client trong container, không cần mở cổng:

```bash
docker run --name lab-app-smoke hunggne/lab-app:deps-old-v1 \
  python -c 'from app import app; c=app.test_client(); assert c.get("/healthz").status_code == 200; print(c.get("/").get_json()); print(c.get("/versions").get_json())'
```

Container smoke được giữ lại sau khi chạy để kiểm tra; việc xóa container là thao tác dọn riêng.
Có thể dùng `run_image.sh hunggne/lab-app:deps-old-v1` của thesis để quét. Pipeline image hiện cần
`report_module/config/image_normalization.json` hợp lệ; nếu file còn thiếu thì bước chuẩn hóa/báo cáo sẽ lỗi.
Điều này không ảnh hưởng lệnh `docker build`.

## Push image — chạy sau khi kiểm tra

```bash
docker push hunggne/lab-app:deps-old-v1
docker image inspect hunggne/lab-app:deps-old-v1 --format '{{json .RepoDigests}}'
```

Docker Hub cần có quyền push repository `hunggne/lab-app`; lệnh đăng nhập được thực hiện riêng nếu cần.
Đổi tên repository trong cả lệnh build/push và hai manifest nếu dùng tài khoản khác.
Khi chốt thí nghiệm, thay image trong **cả hai manifest** bằng cùng digest `docker.io/hunggne/lab-app@sha256:...`.
Không sửa tag giữa các trạng thái A và B. Repository private cần imagePullSecret trong `security-lab`.
Worker dùng containerd và tự tải image từ registry; image trong Docker của scanner không tự xuất hiện trên worker.

## Triển khai từ scanner hoặc máy có kubeconfig — các lệnh để chạy sau

Scanner đã có kubeconfig có thể dùng trực tiếp `k8s/`, không cần copy lên master.
Nếu dùng máy khác, copy `k8s/` lên máy đó. Kiểm tra worker có label `kubernetes.io/hostname=worker`;
chỉnh nodeSelector trong cả hai manifest nếu label thực tế khác.

```bash
kubectl get node worker --show-labels
kubectl apply -f k8s/namespace.yaml
kubectl apply -f k8s/deployment-weak.yaml
kubectl apply -f k8s/service.yaml
kubectl rollout status deployment/lab-app -n security-lab --timeout=120s
kubectl get pods -n security-lab -o wide
kubectl logs deployment/lab-app -n security-lab
```

Mở kết nối cục bộ để kiểm tra (một terminal giữ port-forward, terminal khác chạy curl):

```bash
kubectl port-forward -n security-lab service/lab-app 8080:8080
```

```bash
curl http://127.0.0.1:8080/healthz
curl http://127.0.0.1:8080/versions
```

Bản yếu dự kiến `/versions` trả UID/GID 0; bản hardened trả 10001.
Cả hai có requests/limits, probe, một replica, cùng nodeSelector và Service.
Bản yếu không drop capabilities, cho phép privilege escalation, root filesystem ghi được và thiếu seccomp.
Không dùng privileged, hostNetwork, hostPath hoặc quyền truy cập API Kubernetes trong bài đầu này.
Nếu cluster áp Pod Security restricted, manifest yếu có thể bị từ chối; cần ghi nhận policy này khi thiết kế phép đo.

Quét cụm từ scanner bằng `run_k8s.sh`; ứng dụng trong namespace người dùng dự kiến có finding ACTIONABLE.
Trivy đọc image và cấu hình, không cần kích hoạt CVE qua HTTP. kube-hunter remote có thể không có finding mới.
Quét riêng manifest từ scanner (đường dẫn tuyệt đối để dùng với script thesis):

```bash
run_manifest.sh /home/hung/app/k8s/deployment-weak.yaml
```

Chuyển sang trạng thái B sau khi lưu kết quả trạng thái A:

```bash
kubectl apply -f k8s/deployment-hardened.yaml
kubectl rollout status deployment/lab-app -n security-lab --timeout=120s
```

Các lệnh build cài package bên trong image; push, chạy container, apply manifest và dọn tài nguyên
là thao tác thực thi riêng. Khi nhờ Codex chạy, tuân thủ yêu cầu xác nhận trong AGENTS.md của phiên làm việc.

## Script dựng và gỡ app

Chạy trên máy có kubectl/kubeconfig quản trị; dùng Python 3 trong shell hiện tại.

- `./deploy_vulnerable.sh`: image trong `deployment-weak.yaml`, cấu hình yếu (trạng thái A).
- `./deploy_fixed.sh`: image trong `deployment-hardened.yaml`, cấu hình hardened (trạng thái B).
- Hai script thay thế cùng Deployment/Service `security-lab/lab-app`, không dựng song song.
- Bản fixed hiện chỉ sửa manifest. Image mặc định vẫn là `deps-old-v1`; CVE của image chưa được vá.

~~~bash
/home/hung/app/deploy_vulnerable.sh
/home/hung/app/deploy_fixed.sh

# Xem trạng thái app hiện tại:
/home/hung/app/deploy_fixed.sh status

# Gỡ Deployment và Service hiện tại, giữ namespace security-lab:
/home/hung/app/deploy_fixed.sh --remove
# Hoặc:
/home/hung/app/deploy_vulnerable.sh remove

# Chỉ xuất manifest cục bộ, không thay đổi cụm:
/home/hung/app/deploy_fixed.sh --dry-run

# Chọn image/tag/digest đã build và push trước đó:
/home/hung/app/deploy_fixed.sh --image "$IMAGE_DIGEST"
~~~

`--image` chỉ thay image trong dữ liệu triển khai, giữ nguyên manifest gốc.
Image mới phải phục vụ cùng app/port/health và hỗ trợ UID/GID trong manifest.
Các script không build, push hay cài package. Chạy deploy/remove sẽ thay đổi tài nguyên cụm.
Sau deploy, script chờ rollout và kiểm tra DNS, HTTP health qua Service, UID/GID.
Log và manifest đã render nằm trong `runs/<timestamp>-<variant>-<action>/`.
Nếu đang có lượt quét/khôi phục giữ khóa hoặc có tiến trình quét được phát hiện,
script dừng trước khi thay đổi app. Dùng `--context` để chỉ định context, `--timeout`
để đổi thời gian chờ (mặc định 180 giây).
