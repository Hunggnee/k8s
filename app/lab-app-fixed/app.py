"""Small Flask application used as a Kubernetes scanner fixture."""
import os
from importlib.metadata import version

from flask import Flask, jsonify

app = Flask(__name__)
PACKAGES = ("Flask", "Werkzeug", "requests", "urllib3", "Jinja2", "MarkupSafe",
            "click", "itsdangerous", "blinker", "certifi", "charset-normalizer", "idna")


@app.get("/")
def index():
    return jsonify(app="lab-app", version="deps-fixed-v1", purpose="Kubernetes security scanning lab")


@app.get("/healthz")
def health():
    return jsonify(status="ok"), 200


@app.get("/versions")
def versions():
    return jsonify(packages={name: version(name) for name in PACKAGES},
                   uid=os.getuid(), gid=os.getgid())


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8080, debug=False, use_reloader=False)
