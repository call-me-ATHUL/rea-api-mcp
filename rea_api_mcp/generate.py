"""Generation of the standalone MCP server and typed Python client."""

from __future__ import annotations

import json
import keyword
import re
from typing import Any

from .infer import Operation
from .openapi import operation_to_spec


def _py_ident(name: str) -> str:
    ident = re.sub(r"[^A-Za-z0-9_]", "_", name)
    if not ident or ident[0].isdigit():
        ident = "_" + ident
    if keyword.iskeyword(ident):
        ident += "_"
    return ident


def _pascal(name: str) -> str:
    parts = [p for p in re.split(r"[^A-Za-z0-9]+", name) if p]
    return "".join(p[0].upper() + p[1:] for p in parts) or "Root"


def _py_type(schema: Any) -> str:
    if not isinstance(schema, dict):
        return "Any"
    if "anyOf" in schema:
        return "Any"
    t = schema.get("type")
    if t == "integer":
        base = "int"
    elif t == "number":
        base = "float"
    elif t == "boolean":
        base = "bool"
    elif t == "string":
        base = "str"
    elif t == "array":
        base = f"list[{_py_type(schema.get('items') or {})}]"
    elif t == "object":
        base = "dict[str, Any]"
    else:
        base = "Any"
    if schema.get("nullable") and base != "Any":
        return f"Optional[{base}]"
    return base


def tool_input_schema(spec: dict[str, Any]) -> dict[str, Any]:
    props: dict[str, Any] = {}
    required: list[str] = []
    for pp in spec.get("path_params", []):
        props[pp["name"]] = {"type": pp.get("type", "string")}
        required.append(pp["name"])
    for qp in spec.get("query_params", []):
        props[qp["name"]] = {"type": qp.get("type", "string")}
        if qp.get("required"):
            required.append(qp["name"])
    gql = spec.get("graphql")
    if gql:
        var_schema = gql.get("variables_schema") or {}
        for key, subschema in (var_schema.get("properties") or {}).items():
            props[key] = subschema
            if key in (var_schema.get("required") or []):
                required.append(key)
    else:
        req = spec.get("request_schema") or {}
        if isinstance(req, dict) and req.get("type") == "object":
            for key, subschema in (req.get("properties") or {}).items():
                props[key] = subschema
                if key in (req.get("required") or []):
                    required.append(key)
        elif spec.get("request_schema"):
            props["_raw_body"] = {"description": "Raw JSON body (overrides inferred fields)"}
    return {"type": "object", "properties": props, "required": required, "additionalProperties": True}


MCP_SERVER_TEMPLATE = r'''#!/usr/bin/env python3
"""Generated MCP server (stdio, JSON-RPC 2.0). Stdlib only.

Auth values are read from environment variables at call time; nothing
secret is stored in this file.
"""

import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request

PREFIX = __PREFIX__
DEFAULT_BASE_URL = __DEFAULT_BASE__
OPS = json.loads(__OPS_JSON__)
AUTH = json.loads(__AUTH_JSON__)
SERVER_NAME = __SERVER_NAME__
TOOL_SCHEMAS = json.loads(__TOOL_SCHEMAS_JSON__)
BY_ID = {op["operation_id"]: op for op in OPS}


def _auth_headers():
    headers = {}
    for entry in AUTH:
        value = os.environ.get(entry["env"])
        if not value:
            continue
        if entry.get("scheme"):
            headers[entry["header"]] = entry["scheme"] + " " + value
        else:
            headers[entry["header"]] = value
    return headers


def _base_url():
    return os.environ.get(PREFIX + "_BASE_URL", DEFAULT_BASE_URL)


def _call_tool(name, arguments):
    op = BY_ID.get(name)
    if op is None:
        return {"content": [{"type": "text", "text": "unknown tool: " + str(name)}], "isError": True}
    arguments = arguments or {}
    path = op["path"]
    for pp in op.get("path_params", []):
        value = arguments.get(pp["name"])
        if value is None:
            return {"content": [{"type": "text", "text": "missing path param: " + pp["name"]}], "isError": True}
        path = path.replace("{" + pp["name"] + "}", urllib.parse.quote(str(value), safe=""))
    query_pairs = []
    for qp in op.get("query_params", []):
        value = arguments.get(qp["name"])
        if value is None:
            continue
        if isinstance(value, bool):
            value = "true" if value else "false"
        query_pairs.append((qp["name"], str(value)))
    url = _base_url().rstrip("/") + path
    if query_pairs:
        url += "?" + urllib.parse.urlencode(query_pairs)
    body = None
    gql = op.get("graphql")
    if gql:
        variables = {}
        var_props = ((gql.get("variables_schema") or {}).get("properties") or {})
        for key in var_props:
            if key in arguments:
                variables[key] = arguments[key]
        body = json.dumps({"query": gql["query"], "operationName": gql["operation_name"], "variables": variables}).encode()
    elif "_raw_body" in arguments:
        body = json.dumps(arguments["_raw_body"]).encode()
    else:
        req_schema = op.get("request_schema") or {}
        if isinstance(req_schema, dict) and req_schema.get("type") == "object":
            payload = {}
            for key in (req_schema.get("properties") or {}):
                if key in arguments:
                    payload[key] = arguments[key]
            if payload or op["method"] in ("POST", "PUT", "PATCH"):
                body = json.dumps(payload).encode()
        elif req_schema and op["method"] in ("POST", "PUT", "PATCH"):
            body = json.dumps(arguments).encode()
    headers = {"Accept": "application/json"}
    headers.update(_auth_headers())
    if body is not None:
        headers["Content-Type"] = "application/json"
    request = urllib.request.Request(url, data=body, headers=headers, method=op["method"])
    try:
        with urllib.request.urlopen(request, timeout=30) as resp:
            text = resp.read().decode("utf-8", "replace")
            status = resp.status
    except urllib.error.HTTPError as err:
        text = err.read().decode("utf-8", "replace")
        status = err.code
    except Exception as exc:
        return {"content": [{"type": "text", "text": "request failed: " + repr(exc)}], "isError": True}
    payload = {"status": status, "body": text}
    try:
        payload["json"] = json.loads(text)
    except Exception:
        pass
    return {
        "content": [{"type": "text", "text": json.dumps(payload, indent=2)}],
        "isError": status >= 400,
    }


def _handle(message):
    method = message.get("method")
    msg_id = message.get("id")
    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": SERVER_NAME, "version": "0.1.0"},
            },
        }
    if method and method.startswith("notifications/"):
        return None
    if method == "ping":
        return {"jsonrpc": "2.0", "id": msg_id, "result": {}}
    if method == "tools/list":
        tools = []
        for op in OPS:
            tools.append({
                "name": op["operation_id"],
                "description": op["method"] + " " + op["path"],
                "inputSchema": TOOL_SCHEMAS[op["operation_id"]],
            })
        return {"jsonrpc": "2.0", "id": msg_id, "result": {"tools": tools}}
    if method == "tools/call":
        params = message.get("params") or {}
        result = _call_tool(params.get("name"), params.get("arguments") or {})
        return {"jsonrpc": "2.0", "id": msg_id, "result": result}
    return {
        "jsonrpc": "2.0",
        "id": msg_id,
        "error": {"code": -32601, "message": "method not found: " + str(method)},
    }


def main():
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            message = json.loads(line)
        except Exception:
            continue
        response = _handle(message)
        if response is not None:
            sys.stdout.write(json.dumps(response) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    main()
'''


def generate_mcp_server(ops: list[Operation], auth_config: list[dict[str, Any]], prefix: str, base_url: str, app_name: str) -> str:
    specs = [operation_to_spec(op) for op in ops]
    tool_schemas = {spec["operation_id"]: tool_input_schema(spec) for spec in specs}
    out = MCP_SERVER_TEMPLATE
    out = out.replace("__PREFIX__", repr(prefix))
    out = out.replace("__DEFAULT_BASE__", repr(base_url))
    out = out.replace("__OPS_JSON__", repr(json.dumps(specs)))
    out = out.replace("__AUTH_JSON__", repr(json.dumps(auth_config)))
    out = out.replace("__TOOL_SCHEMAS_JSON__", repr(json.dumps(tool_schemas)))
    out = out.replace("__SERVER_NAME__", repr(f"{app_name}-mcp"))
    return out


def _dataclass_block(class_name: str, schema: dict[str, Any]) -> str:
    props = schema.get("properties") or {}
    required = set(schema.get("required") or [])
    fields = []
    for key in sorted(props, key=lambda k: (k not in required, k)):
        py_name = _py_ident(key)
        py_type = _py_type(props[key])
        if key in required:
            fields.append((key, py_name, py_type, False))
        else:
            fields.append((key, py_name, py_type, True))
    lines = ["@dataclass", f"class {class_name}:"]
    if not fields:
        lines.append("    pass")
        return "\n".join(lines)
    for _key, py_name, py_type, optional in fields:
        if optional and not py_type.startswith("Optional"):
            py_type = f"Optional[{py_type}]"
        if optional:
            lines.append(f"    {py_name}: {py_type} = None")
        else:
            lines.append(f"    {py_name}: {py_type}")
    return "\n".join(lines)


def _first_object_schema(op: Operation, *, request: bool) -> dict[str, Any] | None:
    if request:
        schema = op.request_schema
        if isinstance(schema, dict) and schema.get("type") == "object":
            return schema
        return None
    for status in sorted(op.responses.keys()):
        if status.startswith("2"):
            schema = op.responses[status].get("schema")
            if isinstance(schema, dict) and schema.get("type") == "object":
                return schema
    return None


def generate_client(ops: list[Operation], auth_config: list[dict[str, Any]], prefix: str, base_url: str, app_name: str) -> str:
    class_name = _pascal(app_name) + "Client"
    header_lines = [
        '"""Generated typed client. Stdlib only.',
        "",
        "Auth values are read from environment variables at call time.",
        '"""',
        "",
        "from __future__ import annotations",
        "",
        "import json",
        "import os",
        "import urllib.error",
        "import urllib.parse",
        "import urllib.request",
        "from dataclasses import dataclass",
        "from typing import Any, Optional",
        "",
        f"PREFIX = {prefix!r}",
        f"DEFAULT_BASE_URL = {base_url!r}",
        f"AUTH = {auth_config!r}",
        "",
        "",
        "class ApiError(RuntimeError):",
        "    def __init__(self, status: int, body: str):",
        '        super().__init__(f"API error {status}: {body[:500]}")',
        "        self.status = status",
        "        self.body = body",
        "",
        "",
    ]
    blocks: list[str] = []
    methods: list[str] = []
    for op in ops:
        pascal = _pascal(op.operation_id)
        req_schema = _first_object_schema(op, request=True)
        resp_schema = _first_object_schema(op, request=False)
        req_class = f"{pascal}Request" if req_schema else None
        resp_class = f"{pascal}Response" if resp_schema else None
        if req_schema:
            blocks.append(_dataclass_block(req_class, req_schema))
            blocks.append("")
        if resp_schema:
            blocks.append(_dataclass_block(resp_class, resp_schema))
            blocks.append("")

        method_name = _py_ident(op.operation_id)
        params: list[str] = ["self"]
        for pp in op.path_params:
            params.append(f"{_py_ident(pp['name'])}: {_py_type({'type': pp.get('type', 'string')})}")
        gql = op.graphql
        var_props: dict[str, Any] = {}
        var_required: list[str] = []
        if gql:
            var_schema = gql.get("variables_schema") or {}
            var_props = var_schema.get("properties") or {}
            var_required = list(var_schema.get("required") or [])
            for key in sorted(var_props, key=lambda k: (k not in var_required, k)):
                py_name = _py_ident(key)
                if key in var_required:
                    params.append(f"{py_name}: {_py_type(var_props[key])}")
                else:
                    params.append(f"{py_name}: Optional[{_py_type(var_props[key])}] = None")
        for qp in op.query_params:
            py_name = _py_ident(qp["name"])
            params.append(f"{py_name}: Optional[{_py_type({'type': qp.get('type', 'string')})}] = None")
        if req_schema:
            params.append(f"body: Optional[{req_class}] = None")
        elif not gql and op.request_schema:
            params.append("body: Any = None")
        return_hint = resp_class if resp_class else "Any"
        signature = ", ".join(params)
        body_lines: list[str] = []
        body_lines.append(f"    def {method_name}({signature}) -> {return_hint}:")
        body_lines.append(f'        """{op.method} {op.path}"""')
        body_lines.append(f"        path = {op.path!r}")
        for pp in op.path_params:
            body_lines.append(
                f'        path = path.replace("{{{pp["name"]}}}", urllib.parse.quote(str({_py_ident(pp["name"])}), safe=""))'
            )
        if op.query_params:
            body_lines.append("        query: dict[str, Any] = {}")
            for qp in op.query_params:
                py_name = _py_ident(qp["name"])
                body_lines.append(f'        if {py_name} is not None:')
                body_lines.append(
                    f'            query[{qp["name"]!r}] = "true" if {py_name} is True else "false" if {py_name} is False else {py_name}'
                )
        else:
            body_lines.append("        query = {}")
        if gql:
            body_lines.append("        variables: dict[str, Any] = {}")
            for key in var_props:
                py_name = _py_ident(key)
                body_lines.append(f"        if {py_name} is not None:")
                body_lines.append(f"            variables[{key!r}] = {py_name}")
            body_lines.append(
                f"        payload: Any = {{'query': {gql['query']!r}, 'operationName': {gql['operation_name']!r}, 'variables': variables}}"
            )
        elif req_schema:
            body_lines.append("        payload = None")
            body_lines.append("        if body is not None:")
            mapping = ", ".join(
                f"{key!r}: body.{_py_ident(key)}" for key in sorted((req_schema.get('properties') or {}).keys())
            )
            body_lines.append(f"            payload = {{{mapping}}}")
            body_lines.append("            payload = {k: v for k, v in payload.items() if v is not None}")
        elif op.request_schema or op.request_non_json:
            body_lines.append("        payload = body")
        else:
            body_lines.append("        payload = None")
        body_lines.append(f'        status, parsed = self._request({op.method!r}, path, query, payload)')
        if resp_class:
            body_lines.append("        if not isinstance(parsed, dict):")
            body_lines.append(f"            return {resp_class}()  # type: ignore[call-arg]")
            ctor = ", ".join(
                f"{_py_ident(k)}=parsed.get({k!r})" for k in sorted((resp_schema.get("properties") or {}).keys())
            )
            body_lines.append(f"        return {resp_class}({ctor})")
        else:
            body_lines.append("        return parsed")
        methods.append("\n".join(body_lines))

    client_lines = [
        f"class {class_name}:",
        "    def __init__(self, base_url: str | None = None):",
        "        self.base_url = (base_url or os.environ.get(PREFIX + \"_BASE_URL\", DEFAULT_BASE_URL)).rstrip(\"/\")",
        "",
        "    def _auth_headers(self) -> dict[str, str]:",
        "        headers: dict[str, str] = {}",
        "        for entry in AUTH:",
        "            value = os.environ.get(entry[\"env\"])",
        "            if not value:",
        "                continue",
        "            if entry.get(\"scheme\"):",
        "                headers[entry[\"header\"]] = entry[\"scheme\"] + \" \" + value",
        "            else:",
        "                headers[entry[\"header\"]] = value",
        "        return headers",
        "",
        "    def _request(self, method: str, path: str, query: dict[str, Any], payload: Any):",
        "        url = self.base_url + path",
        "        clean_query = {k: v for k, v in query.items() if v is not None}",
        "        if clean_query:",
        "            url += \"?\" + urllib.parse.urlencode(clean_query)",
        "        data = None",
        "        headers = {\"Accept\": \"application/json\"}",
        "        headers.update(self._auth_headers())",
        "        if payload is not None:",
        "            data = payload.encode() if isinstance(payload, str) else json.dumps(payload).encode()",
        "            headers[\"Content-Type\"] = \"application/json\"",
        "        request = urllib.request.Request(url, data=data, headers=headers, method=method)",
        "        try:",
        "            with urllib.request.urlopen(request, timeout=30) as resp:",
        "                text = resp.read().decode(\"utf-8\", \"replace\")",
        "                status = resp.status",
        "        except urllib.error.HTTPError as err:",
        "            text = err.read().decode(\"utf-8\", \"replace\")",
        "            status = err.code",
        "            raise ApiError(status, text)",
        "        try:",
        "            parsed = json.loads(text) if text else None",
        "        except Exception:",
        "            parsed = text",
        "        return status, parsed",
        "",
    ]
    if methods:
        client_lines.append("\n\n".join(methods))
    text = "\n".join(header_lines) + "\n".join(blocks) + "\n".join(client_lines) + "\n"
    # Indent method blocks: methods were generated without class indentation for def line alignment handling below.
    return text
