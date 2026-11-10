"""Verify locked packages and fixture endpoints without opening a network port."""
import json
import os
import importlib.util
from importlib.metadata import version

from app import app

expected = {"blinker":"1.9.0","certifi":"2026.10.23","charset-normalizer":"3.5.2","click":"8.5.0","Flask":"3.1.3","idna":"3.20","itsdangerous":"2.2.0","Jinja2":"3.1.6","MarkupSafe":"3.0.4","requests":"2.34.2","urllib3":"2.8.0","Werkzeug":"3.1.9"}
actual = {name: version(name) for name in expected}
assert actual == expected, (actual, expected)
assert (os.getuid(), os.getgid()) == (10001, 10001)
client = app.test_client()
for endpoint in ("/", "/healthz", "/versions"):
    response = client.get(endpoint)
    assert response.status_code == 200, (endpoint, response.status_code)
assert client.get("/").get_json()["version"] == "deps-fixed-v1"
assert client.get("/healthz").get_json() == {"status": "ok"}
reported = client.get("/versions").get_json()
assert (reported["uid"], reported["gid"]) == (10001, 10001)
assert len(reported["packages"]) == 12
assert all(reported["packages"][name] == actual[name] for name in reported["packages"])
assert importlib.util.find_spec("pip") is None, "pip must not be present in runtime"
print(json.dumps({"smoke": "passed", "endpoints": ["/", "/healthz", "/versions"],
                  "uid": os.getuid(), "gid": os.getgid(), "packages": actual}))
