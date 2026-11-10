#!/usr/bin/env bash
# Dựng/gỡ lab-app bằng manifest và image hiện có, không build/push image.
# Hai script quản lý cùng security-lab/lab-app; --remove gỡ bản đang chạy.
# Bản fixed chỉ harden manifest; muốn vá dependency phải chọn image đã vá.
set -euo pipefail
command -v python3 >/dev/null 2>&1 || {
    printf '%s\n' 'LỖI: Không tìm thấy python3.' >&2
    exit 1
}
APP_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
exec python3 -B - "$APP_DIR" vulnerable "$@" <<'PY'
import argparse
import datetime as dt
import fcntl
import json
from pathlib import Path
import shutil
import subprocess
import sys

ROOT = Path(sys.argv[1])
VARIANT = sys.argv[2]
NS, NAME = "security-lab", "lab-app"
MANIFEST = "deployment-hardened.yaml" if VARIANT == "hardened" else "deployment-weak.yaml"
PROG = "deploy_fixed.sh" if VARIANT == "hardened" else "deploy_vulnerable.sh"


class AppError(Exception):
    pass


def log(message):
    print(message, file=sys.stderr, flush=True)


class App:
    def __init__(self, args):
        self.args = args
        self.context = ""
        self.history = None
        self.handles = []

    def run(self, args, data=None, timeout=40, local=False, required=True):
        command = ["kubectl"]
        if not local:
            command += ["--context", self.context,
                        "--request-timeout=" + str(max(10, timeout - 5)) + "s"]
        command += args
        result = subprocess.run(command, input=data, text=True, capture_output=True,
                                timeout=timeout)
        if self.history:
            with (self.history / "commands.log").open("a") as stream:
                stream.write("\n" + dt.datetime.now().astimezone().isoformat() + " " +
                             " ".join(command) + "\n" + result.stdout + result.stderr +
                             "\nexit=" + str(result.returncode) + "\n")
        if required and result.returncode:
            raise AppError("Lệnh thất bại: " + " ".join(args) + "\n" +
                           (result.stderr or result.stdout)[-2000:])
        return result

    def get(self, kind, name, namespace=NS):
        return self.run(["get", kind, name, "-n", namespace,
                         "--ignore-not-found", "-o", "json"]).stdout.strip()

    def render(self):
        items = []
        for filename in ("namespace.yaml", "service.yaml", MANIFEST):
            # --local: đọc YAML bằng kubectl, không cần PyYAML hoặc truy cập API.
            output = self.run(["patch", "--local", "--type=merge", "-f",
                              str(ROOT / "k8s" / filename), "-p", "{}", "-o", "json"],
                              local=True).stdout
            items.append(json.loads(output))
        namespace, service, deployment = items
        if namespace.get("kind") != "Namespace" or namespace["metadata"]["name"] != NS:
            raise AppError("namespace.yaml không trỏ tới namespace security-lab.")
        for obj, kind in ((service, "Service"), (deployment, "Deployment")):
            if (obj.get("kind") != kind or obj["metadata"]["name"] != NAME or
                    obj["metadata"].get("namespace") != NS):
                raise AppError("Manifest không đúng " + kind + " security-lab/lab-app.")
        if (deployment["spec"]["selector"]["matchLabels"] != {"app": NAME} or
                service["spec"]["selector"] != {"app": NAME}):
            raise AppError("Selector app đã thay đổi; dừng để tránh tác động workload khác.")
        containers = deployment["spec"]["template"]["spec"]["containers"]
        app_containers = [c for c in containers if c["name"] == "app"]
        if len(app_containers) != 1:
            raise AppError("Không xác định được container app trong manifest.")
        if self.args.image:
            app_containers[0]["image"] = self.args.image
        for obj in (service, deployment):
            labels = obj["metadata"].setdefault("labels", {})
            labels["app.kubernetes.io/managed-by"] = "lab-app-scripts"
            labels["lab-app-variant"] = VARIANT
        return {"apiVersion": "v1", "kind": "List", "items": items}

    def lock(self):
        # Khóa chung cho hai script và phối hợp với run_cron.sh/fix_k8s_network.sh.
        for path in (Path.home() / ".lab_app_deploy.lock",
                     Path("/tmp/thesis_run_all.lock")):
            try:
                handle = path.open("a")
            except PermissionError:
                handle = path.open("r")
            try:
                fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                handle.close()
                raise AppError("Đang có lượt deploy/gỡ/quét/khôi phục giữ khóa: " + str(path))
            self.handles.append(handle)
        scans = subprocess.run(
            ["pgrep", "-af", "[r]un_cron.sh|[r]un_k8s.sh|[r]un_hunter.sh|[t]rivy k8s|[k]ube-hunter"],
            text=True, capture_output=True)
        if scans.returncode == 0:
            raise AppError("Có lượt quét đang chạy; chưa thay đổi app:\n" + scans.stdout)
        if scans.returncode != 1:
            raise AppError("Không kiểm tra được tiến trình quét.")

    def existing(self):
        for kind in ("deployment", "service"):
            output = self.get(kind, NAME)
            if not output:
                continue
            obj = json.loads(output)
            selector = obj["spec"]["selector"]
            if kind == "deployment":
                selector = selector.get("matchLabels")
            owner = obj["metadata"].get("labels", {}).get("app.kubernetes.io/managed-by")
            if selector != {"app": NAME} or owner not in (None, "lab-app-scripts"):
                raise AppError("Không nhận diện được tài nguyên lab-app: " + kind +
                               "; dừng để tránh ghi đè/gỡ tài nguyên khác.")
            (self.history / (kind + "-before.json")).write_text(
                json.dumps(obj, ensure_ascii=False, indent=2))

    def deploy(self, bundle):
        deployment = bundle["items"][2]
        selector = deployment["spec"]["template"]["spec"].get("nodeSelector", {})
        if selector:
            expression = ",".join(k + "=" + v for k, v in selector.items())
            nodes = json.loads(self.run(["get", "nodes", "-l", expression, "-o", "json"]).stdout)["items"]
            if not nodes or not any(any(c["type"] == "Ready" and c["status"] == "True"
                                      for c in n["status"].get("conditions", [])) for n in nodes):
                raise AppError("Không có node Ready khớp nodeSelector: " + expression)
        self.run(["get", "--raw=/readyz"])
        payload = json.dumps(bundle, ensure_ascii=False, indent=2)
        (self.history / "rendered-manifest.json").write_text(payload + "\n")
        app = next(c for c in deployment["spec"]["template"]["spec"]["containers"]
                   if c["name"] == "app")
        log("Image: " + app["image"])
        if VARIANT == "hardened":
            log("Bản fixed dùng manifest hardened; mức vá CVE phụ thuộc image đã chọn.")
        log(self.run(["apply", "-f", "-"], data=payload).stdout.strip())
        log(self.run(["-n", NS, "rollout", "status", "deployment/" + NAME,
                      "--timeout=" + str(self.args.timeout) + "s"],
                     timeout=self.args.timeout + 20).stdout.strip())
        if deployment["spec"].get("replicas", 1) < 1:
            raise AppError("Manifest đang scale 0; chưa có app chạy để kiểm tra.")
        pod_context = deployment["spec"]["template"]["spec"].get("securityContext", {})
        uid = app.get("securityContext", {}).get("runAsUser", pod_context.get("runAsUser"))
        gid = app.get("securityContext", {}).get("runAsGroup", pod_context.get("runAsGroup"))
        code = """
import json, os, socket, urllib.request
opener=urllib.request.build_opener(urllib.request.ProxyHandler({}))
def read(url):
    with opener.open(url,timeout=5) as response:
        assert response.status==200, response.status
        return json.loads(response.read())
assert read("http://127.0.0.1:8080/healthz").get("status")=="ok"
assert read("http://lab-app.security-lab.svc.cluster.local:8080/healthz").get("status")=="ok"
versions=read("http://127.0.0.1:8080/versions")
if EXPECT_UID is not None: assert os.getuid()==EXPECT_UID, os.getuid()
if EXPECT_GID is not None: assert os.getgid()==EXPECT_GID, os.getgid()
print(json.dumps({"uid":os.getuid(),"gid":os.getgid(),
 "kubernetes_dns":socket.gethostbyname("kubernetes.default.svc.cluster.local"),
 "http_local":200,"http_service":200,"versions":versions}))
"""
        result = self.run(["-n", NS, "exec", "-i", "deployment/" + NAME,
                          "-c", "app", "--", "python3", "-B", "-"],
                         data="EXPECT_UID=" + repr(uid) + "\nEXPECT_GID=" +
                              repr(gid) + "\n" + code, timeout=60)
        (self.history / "health.json").write_text(result.stdout)
        log("Đã dựng app; HTTP local/Service, DNS và UID/GID đúng manifest.")
        self.status()

    def remove(self):
        # Hai bản thay thế cùng workload: --remove gỡ bản lab-app đang hiện hữu.
        log(self.run(["-n", NS, "delete", "deployment/" + NAME, "service/" + NAME,
                      "--ignore-not-found", "--cascade=foreground", "--wait=true",
                      "--timeout=" + str(self.args.timeout) + "s"],
                     timeout=self.args.timeout + 20).stdout.strip())
        if self.get("deployment", NAME) or self.get("service", NAME):
            raise AppError("Chưa gỡ hết Deployment/Service lab-app.")
        log("Đã gỡ Deployment và Service lab-app. Namespace security-lab được giữ lại.")

    def status(self):
        print(self.run(["get", "deployment,service,pods", "-n", NS,
                        "-l", "app=" + NAME, "-o", "wide"]).stdout, end="")

    def execute(self):
        bundle = self.render() if self.args.action == "deploy" else None
        if self.args.dry_run:
            if bundle:
                print(json.dumps(bundle, ensure_ascii=False, indent=2))
            else:
                print("Sẽ gỡ deployment/security-lab/lab-app và service/security-lab/lab-app.")
                print("Giữ namespace security-lab.")
            return
        self.context = self.args.context or self.run(
            ["config", "current-context"], local=True).stdout.strip()
        if not self.context:
            raise AppError("Chưa chọn kubectl context.")
        log("Context: " + self.context + " | bản: " + VARIANT +
            " | hành động: " + self.args.action)
        if self.args.action == "status":
            self.status()
            return
        self.lock()
        stamp = dt.datetime.now().astimezone().strftime("%Y%m%d-%H%M%S-%f")
        self.history = ROOT / "runs" / (stamp + "-" + VARIANT + "-" + self.args.action)
        self.history.mkdir(parents=True, exist_ok=False, mode=0o700)
        log("Bằng chứng: " + str(self.history))
        self.existing()
        if self.args.action == "deploy":
            self.deploy(bundle)
        else:
            self.remove()

    def close(self):
        for handle in reversed(self.handles):
            handle.close()  # Không xóa file lock.


def main():
    parser = argparse.ArgumentParser(prog=PROG,
        description="Dựng/gỡ security-lab/lab-app từ manifest " + MANIFEST +
        ". Hai script thay thế cùng app; bản fixed chỉ harden manifest.")
    parser.add_argument("action", nargs="?", choices=("deploy", "remove", "status"),
                        default="deploy", help="mặc định deploy; remove để gỡ app")
    parser.add_argument("--remove", action="store_true", help="tương đương hành động remove")
    parser.add_argument("--image", help="dùng image/tag/digest khác; mặc định đọc từ manifest")
    parser.add_argument("--context", help="kubectl context; mặc định context hiện tại")
    parser.add_argument("--timeout", type=int, default=180, help="timeout rollout/gỡ, mặc định 180s")
    parser.add_argument("--dry-run", action="store_true", help="chỉ in kế hoạch/manifest cục bộ, không đổi cụm")
    args = parser.parse_args(sys.argv[3:])
    if args.remove:
        if args.action == "status":
            parser.error("--remove không dùng với status.")
        args.action = "remove"
    if args.timeout < 1:
        parser.error("--timeout phải > 0.")
    if args.image is not None and (not args.image or args.action != "deploy"
                       or any(c.isspace() for c in args.image) or args.image.startswith("-")):
        parser.error("--image chỉ dùng khi deploy, không chứa khoảng trắng hoặc bắt đầu bằng '-'.")
    if args.action == "status" and args.dry_run:
        parser.error("status không dùng với --dry-run.")
    if not shutil.which("kubectl"):
        parser.error("Không tìm thấy kubectl.")
    app = App(args)
    status = "failed"
    try:
        app.execute()
        status = "success"
        return 0
    except KeyboardInterrupt:
        log("Đã ngắt; chưa thể kết luận hành động hoàn tất.")
        return 130
    except Exception as exc:
        log("LỖI: " + str(exc))
        if app.history:
            try:
                app.run(["-n", NS, "get", "pods", "-l", "app=" + NAME, "-o", "wide"],
                        required=False, timeout=20)
                app.run(["-n", NS, "get", "events", "--sort-by=.lastTimestamp"],
                        required=False, timeout=20)
            except Exception as diagnostic_error:
                log("Không lấy đủ chẩn đoán: " + str(diagnostic_error))
        return 1
    finally:
        if app.history:
            (app.history / "summary.json").write_text(json.dumps({
                "status": status, "variant": VARIANT, "action": args.action,
                "context": app.context, "finished_at": dt.datetime.now().astimezone().isoformat()
            }, ensure_ascii=False, indent=2) + "\n")
        app.close()


if __name__ == "__main__":
    sys.exit(main())

PY
