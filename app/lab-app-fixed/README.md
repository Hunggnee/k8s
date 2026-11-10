# lab-app: dependency đã vá (trạng thái C)

Image đích: `hunggne/lab-app:deps-fixed-v1`.
Mã gốc: `/home/hung/app/app.py`; chỉ đổi định danh phiên bản trả về từ endpoint `/`.
Giữ cổng 8080, UID/GID 10001 và các endpoint `/`, `/healthz`, `/versions`.

## Phạm vi

Dùng chính image `deps-old-v1` làm nền, kiểm tra Image ID trước khi build.
Giữ nguyên OS và Python để đo riêng tác động của việc nâng dependency Python.
Đây là fixture lab; các CVE tầng OS còn tồn tại phải được báo cáo riêng.
Flask development server vẫn dùng như mẫu gốc, debugger/reloader tắt.

Mọi dependency và pip dùng khi build được ghim trong `requirements.lock.txt` kèm hash wheel.
`dependency-lock.metadata.json` lưu nguồn PyPI, yêu cầu Python và phụ thuộc.
Đích hỗ trợ: CPython 3.12 / Linux amd64.

## Build và kiểm tra

Thư mục build: `/home/hung/app/lab-app-fixed`. Có thể gọi script từ bất kỳ thư mục nào.
Script tìm scanner và ghi kết quả trong `$HOME/thesis`; có thể chỉ định project khác bằng `THESIS_PROJECT_ROOT`:

```bash
bash /home/hung/app/lab-app-fixed/build_and_check.sh
```

Script thực hiện:
1. Kiểm tra đúng image nền và tag đích chưa tồn tại.
2. Build image mới; cài/nâng package bên trong image.
3. Lưu định danh image vào `build-result.json`.
4. Chạy rồi tự xóa một container smoke test: không mạng, filesystem chỉ đọc,
   UID/GID 10001, bỏ capabilities; kiểm tra 12 package runtime, 3 endpoint và pip không còn.
   `pip check` chạy trong bước build trước khi gỡ pip cùng mã vendored của installer.
5. Quét và tạo JSON/HTML/CSV. Tạo thêm PDF nếu có WeasyPrint trong PATH; không tự cài renderer.

Khi Codex chạy, các bước cài/nâng package, tạo/xóa container và dọn file tạm của
pipeline cần xác nhận theo `AGENTS.md`.
Script này không push image hoặc triển khai Kubernetes.

Chỉ build image:

```bash
docker build --pull=false --platform linux/amd64 \
  -t hunggne/lab-app:deps-fixed-v1 /home/hung/app/lab-app-fixed
```

Đối chiếu kết quả của hai image theo package/advisory và mức severity.
Công cụ `compare_image_cluster.py` phục vụ đối chiếu cùng image giữa image scan
và cluster scan, không phải công cụ diff trực tiếp hai image có digest khác nhau.

Pip là công cụ build và không cần cho các endpoint của fixture. Sau khi cài từ lockfile và chạy pip check, Dockerfile gỡ pip khỏi runtime; không sửa package trên host.

Nếu DNS trong mạng bridge Docker không truy cập được PyPI:

```bash
DOCKER_BUILD_NETWORK=host bash /home/hung/app/lab-app-fixed/build_and_check.sh
```

Script mặc định bảo vệ tag đã tồn tại. Chỉ khi chủ động thay thế kết quả build của chính fixture này, thêm `ALLOW_REBUILD=1`; lưu kết quả quét cần giữ trước khi chạy lại.
