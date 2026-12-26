"""End-to-end tests on a synthetic HAR (no real capture required)."""

from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

SENTINEL_BEARER = "SENTINEL-BEARER-VALUE-1234"
SENTINEL_PASSWORD = "SENTINEL-PASSWORD-5678"
SENTINEL_COOKIE = "SENTINEL-COOKIE-9012"


def har_entry(method, url, query=None, headers=None, req_body=None, req_mime=None, status=200, resp_body=None, resp_mime="application/json"):
    query = query or []
    headers = headers or []
    req_headers = list(headers)
    resp_headers = [{"name": "Content-Type", "value": resp_mime}]
    request = {
        "method": method,
        "url": url,
        "httpVersion": "HTTP/1.1",
        "queryString": [{"name": k, "value": v} for k, v in query],
        "headers": [{"name": k, "value": v} for k, v in req_headers],
        "cookies": [],
        "headersSize": -1,
        "bodySize": len(req_body or ""),
    }
    if req_body is not None:
        request["postData"] = {"mimeType": req_mime or "application/json", "text": req_body}
    response = {
        "status": status,
        "statusText": "OK",
        "httpVersion": "HTTP/1.1",
        "headers": resp_headers,
        "cookies": [],
        "content": {"size": len(resp_body or ""), "mimeType": resp_mime, "text": resp_body or ""},
        "redirectURL": "",
        "headersSize": -1,
        "bodySize": len(resp_body or ""),
    }
    return {"startedDateTime": "2026-12-13T00:00:00Z", "time": 5, "request": request, "response": response, "cache": {}, "timings": {"send": 0, "wait": 1, "receive": 1}}


def build_har(path: Path) -> None:
    entries = [
        har_entry(
            "GET", "https://api.example.test/api/v1/users/123?verbose=true",
            query=[("verbose", "true")],
            headers=[("Authorization", f"Bearer {SENTINEL_BEARER}"), ("Accept", "application/json")],
            resp_body=json.dumps({"id": 123, "name": "Ada", "admin": False}),
        ),
        har_entry(
            "GET", "https://api.example.test/api/v1/users/456?verbose=false",
            query=[("verbose", "false")],
            headers=[("Authorization", f"Bearer {SENTINEL_BEARER}")],
            resp_body=json.dumps({"id": 456, "name": "Grace"}),
        ),
        har_entry(
            "POST", "https://api.example.test/api/v1/users",
            headers=[("Authorization", f"Bearer {SENTINEL_BEARER}"), ("Content-Type", "application/json")],
            req_body=json.dumps({"name": "Lin", "email": "lin@example.test", "password": SENTINEL_PASSWORD}),
            status=201,
            resp_body=json.dumps({"id": 789, "name": "Lin"}),
        ),
        har_entry(
            "POST", "https://api.example.test/graphql",
            headers=[("Content-Type", "application/json")],
            req_body=json.dumps({
                "operationName": "GetOrder",
                "query": "query GetOrder($orderId: ID!) { order(id: $orderId) { id total } }",
                "variables": {"orderId": "ord-1"},
            }),
            resp_body=json.dumps({"data": {"order": {"id": 1, "total": 9.5}}}),
        ),
        har_entry(
            "GET", "https://api.example.test/_next/static/app.js",
            status=200, resp_body="console.log(1)", resp_mime="text/javascript",
        ),
        har_entry(
            "GET", "https://api.example.test/api/v1/orders/9",
            headers=[("Cookie", f"session={SENTINEL_COOKIE}")],
            status=404,
            resp_body=json.dumps({"error": "not found"}),
        ),
    ]
    har = {"log": {"version": "1.2", "creator": {"name": "rea-api-mcp-tests", "version": "1"}, "entries": entries}}
    path.write_text(json.dumps(har))


class RecordingStub(BaseHTTPRequestHandler):
    seen: list[dict] = []

    def _send(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else b""
        type(self).seen.append({
            "method": self.command,
            "path": self.path,
            "headers": {k.lower(): v for k, v in self.headers.items()},
            "body": body.decode("utf-8", "replace"),
        })
        payload = json.dumps({"id": 42, "name": "StubAda", "admin": True}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    do_GET = _send
    do_POST = _send

    def log_message(self, *args):
        pass


class ReaApiMcpEndToEndTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.work = Path(cls.tmp.name)
        cls.har = cls.work / "capture.har"
        build_har(cls.har)
        cls.outdir = cls.work / "out"
        env = dict(os.environ)
        env["PYTHONPATH"] = str(ROOT)
        result = subprocess.run(
            [sys.executable, "-m", "rea_api_mcp", str(cls.har), "--outdir", str(cls.outdir), "--no-rea", "--env-prefix", "EXAMPLE_API"],
            capture_output=True, text=True, cwd=str(ROOT), env=env, timeout=120,
        )
        cls.cli_result = result
        assert result.returncode == 0, result.stdout + result.stderr

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def out_text(self, name: str) -> str:
        return (self.outdir / name).read_text()

    def test_outputs_exist_and_grouping(self):
        for name in ("openapi.json", "api-spec.yaml", "mcp_server.py", "post_call_api.py", "manifest.json"):
            self.assertTrue((self.outdir / name).exists(), name)
        manifest = json.loads(self.out_text("manifest.json"))
        self.assertEqual(manifest["lane"]["source"], "har-fallback")
        self.assertGreaterEqual(manifest["entries_skipped"].get("static-content-type", 0) + manifest["entries_skipped"].get("static-extension", 0), 1) if manifest["entries_skipped"] else self.fail("expected static skip")
        doc = json.loads(self.out_text("openapi.json"))
        self.assertEqual(doc["openapi"], "3.1.0")
        paths = doc["paths"]
        self.assertIn("/api/v1/users/{user_id}", paths)
        self.assertIn("get", paths["/api/v1/users/{user_id}"])
        self.assertIn("post", paths["/api/v1/users"])
        self.assertIn("/graphql", paths)
        self.assertIn("/api/v1/orders/{order_id}", paths)
        # grouped: users/123 and users/456 became one operation
        get_user = paths["/api/v1/users/{user_id}"]["get"]
        verbose = [p for p in get_user["parameters"] if p["name"] == "verbose"]
        self.assertEqual(len(verbose), 1)
        self.assertEqual(verbose[0]["schema"]["type"], "boolean")
        self.assertTrue(verbose[0]["required"])
        op_ids = [manifest_op["operation_id"] for manifest_op in manifest["operations"]]
        self.assertEqual(len(op_ids), len(set(op_ids)))
        self.assertTrue(any("GetOrder" in oid for oid in op_ids), op_ids)
        # required fields from POST /users response example(s)
        created = paths["/api/v1/users"]["post"]["responses"]["201"]["content"]["application/json"]["schema"]
        self.assertEqual(set(created.get("required", [])), {"id", "name"})

    def test_no_secret_values_anywhere(self):
        combined = "\n".join(self.out_text(name) for name in ("openapi.json", "api-spec.yaml", "mcp_server.py", "post_call_api.py", "manifest.json"))
        for sentinel in (SENTINEL_BEARER, SENTINEL_PASSWORD, SENTINEL_COOKIE):
            self.assertNotIn(sentinel, combined)
        manifest = json.loads(self.out_text("manifest.json"))
        kinds = {m["kind"] for m in manifest["auth_mechanisms"]}
        self.assertIn("http_auth_header", kinds)
        self.assertIn("cookie", kinds)

    def test_yaml_shape_sanity(self):
        yaml_text = self.out_text("api-spec.yaml")
        self.assertIn("openapi: 3.1.0", yaml_text)
        self.assertIn("/api/v1/users/{user_id}", yaml_text)

    def test_generated_files_compile(self):
        for name in ("mcp_server.py", "post_call_api.py"):
            target = self.outdir / name
            compile(target.read_text(), str(target), "exec")

    def test_mcp_server_and_client_against_stub(self):
        RecordingStub.seen = []
        server = ThreadingHTTPServer(("127.0.0.1", 0), RecordingStub)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            base = f"http://127.0.0.1:{port}"
            env = dict(os.environ)
            env["EXAMPLE_API_BASE_URL"] = base
            env["EXAMPLE_API_BEARER_TOKEN"] = "stub-token-from-env"
            env["PYTHONPATH"] = str(ROOT)
            # --- MCP stdio flow ---
            proc = subprocess.Popen(
                [sys.executable, str(self.outdir / "mcp_server.py")],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env,
            )
            try:
                def rpc(payload):
                    proc.stdin.write(json.dumps(payload) + "\n")
                    proc.stdin.flush()
                    line = proc.stdout.readline()
                    self.assertTrue(line.strip(), "no MCP response line")
                    return json.loads(line)

                init = rpc({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
                self.assertIn("result", init)
                tools = rpc({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})["result"]["tools"]
                names = [t["name"] for t in tools]
                user_tool = next(t for t in tools if "users" in t["description"].lower() and "{user_id}" in t["description"])
                self.assertIn("user_id", user_tool["inputSchema"]["properties"])
                call = rpc({
                    "jsonrpc": "2.0", "id": 3, "method": "tools/call",
                    "params": {"name": user_tool["name"], "arguments": {"user_id": 42, "verbose": True}},
                })
                self.assertFalse(call["result"].get("isError"), call)
                self.assertIn("StubAda", call["result"]["content"][0]["text"])
            finally:
                proc.stdin.close()
                proc.terminate()
                proc.wait(timeout=10)
                proc.stdout.close()
                proc.stderr.close()
            self.assertTrue(RecordingStub.seen, "stub saw no MCP-originated request")
            first = RecordingStub.seen[-1]
            self.assertTrue(first["path"].startswith("/api/v1/users/42"), first["path"])
            self.assertIn("verbose=true", first["path"])
            self.assertEqual(first["headers"].get("authorization"), "Bearer stub-token-from-env")

            # --- typed client flow ---
            os.environ["EXAMPLE_API_BEARER_TOKEN"] = "stub-token-from-env"
            RecordingStub.seen = []
            spec = importlib.util.spec_from_file_location("post_call_api_gen", self.outdir / "post_call_api.py")
            module = importlib.util.module_from_spec(spec)
            sys.modules["post_call_api_gen"] = module  # dataclasses need the module registered
            spec.loader.exec_module(module)
            client = module.ExampleClient(base_url=base)
            method = next(name for name in dir(client) if name.startswith("get") and "User" in name)
            result_obj = getattr(client, method)(42, verbose=True)
            self.assertEqual(getattr(result_obj, "name", None), "StubAda")
            self.assertTrue(RecordingStub.seen)
            self.assertEqual(RecordingStub.seen[-1]["headers"].get("authorization"), "Bearer stub-token-from-env")
        finally:
            server.shutdown()
            server.server_close()


class ReaLaneTest(unittest.TestCase):
    def test_rea_lane_if_available(self):
        import shutil

        if not shutil.which("rea"):
            self.skipTest("rea not on PATH")
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            har = work / "capture.har"
            build_har(har)
            outdir = work / "out"
            env = dict(os.environ)
            env["PYTHONPATH"] = str(ROOT)
            result = subprocess.run(
                [sys.executable, "-m", "rea_api_mcp", str(har), "--outdir", str(outdir), "--env-prefix", "EXAMPLE_API"],
                capture_output=True, text=True, cwd=str(ROOT), env=env, timeout=300,
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            manifest = json.loads((outdir / "manifest.json").read_text())
            # REA succeeding is preferred; a recorded rea_error with fallback is also acceptable.
            self.assertIn(manifest["lane"]["source"], ("rea", "har-fallback"))
            combined = "\n".join((outdir / n).read_text() for n in ("openapi.json", "api-spec.yaml", "mcp_server.py", "post_call_api.py", "manifest.json"))
            self.assertNotIn(SENTINEL_BEARER, combined)
            self.assertNotIn(SENTINEL_PASSWORD, combined)


if __name__ == "__main__":
    unittest.main()
