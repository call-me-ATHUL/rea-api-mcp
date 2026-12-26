"""Endpoint grouping, path templating, schema inference, auth classification."""

from __future__ import annotations

import hashlib
import json
import re
import uuid
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import unquote

from .har import REDACTED, Entry, is_secret_key

STATIC_EXTENSIONS = {
    ".js", ".mjs", ".css", ".map", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
    ".webp", ".avif", ".woff", ".woff2", ".ttf", ".otf", ".eot", ".wasm", ".mp3",
    ".mp4", ".webm", ".pdf", ".zip", ".gz",
}
TRACKING_HOST_HINTS = ("analytics", "doubleclick", "googletagmanager", "segment.io", "mixpanel", "hotjar", "fullstory")
UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
HEX_RE = re.compile(r"^[0-9a-fA-F]{16,}$")
NUMERIC_RE = re.compile(r"^\d+$")
BASE64ISH_RE = re.compile(r"^[A-Za-z0-9_-]{24,}$")


def is_id_segment(segment: str) -> bool:
    if not segment:
        return False
    if NUMERIC_RE.match(segment):
        return True
    if UUID_RE.match(segment):
        return True
    if HEX_RE.match(segment) and any(c.isalpha() for c in segment):
        return True
    if BASE64ISH_RE.match(segment) and any(c.isdigit() for c in segment) and any(c.isalpha() for c in segment):
        # Long word-like slugs should not be templated away wholesale.
        return len(segment) >= 32
    return False


def _singular(segment: str) -> str:
    if segment.endswith("ies") and len(segment) > 3:
        return segment[:-3] + "y"
    if segment.endswith("ses"):
        return segment[:-2]
    if segment.endswith("s") and len(segment) > 1:
        return segment[:-1]
    return segment


def template_path(path: str) -> tuple[str, list[dict[str, Any]]]:
    """Replace id-like segments with {param} placeholders."""
    parts = [p for p in path.split("/")]
    params: list[dict[str, Any]] = []
    used: set[str] = set()
    counters: dict[str, int] = {}
    out_parts: list[str] = []
    prev_literal = ""
    for part in parts:
        decoded = unquote(part)
        if part == "" or not is_id_segment(decoded):
            out_parts.append(part)
            if part:
                prev_literal = part
            continue
        base = f"{_singular(prev_literal)}_id" if prev_literal and not prev_literal.startswith("{") else "id"
        base = re.sub(r"[^A-Za-z0-9_]", "_", base) or "id"
        name = base
        if name in used:
            counters[base] = counters.get(base, 1) + 1
            name = f"{base}_{counters[base]}"
        used.add(name)
        kind = "integer" if NUMERIC_RE.match(decoded) else "string"
        params.append({"name": name, "type": kind})
        out_parts.append("{" + name + "}")
        prev_literal = ""
    templated = "/".join(out_parts) or "/"
    return templated, params


def redact_value(value: Any) -> Any:
    if isinstance(value, dict):
        return {k: (REDACTED if is_secret_key(str(k)) else redact_value(v)) for k, v in value.items()}
    if isinstance(value, list):
        return [redact_value(v) for v in value]
    return value


def schema_of(value: Any) -> dict[str, Any]:
    value = redact_value(value)
    if value is None:
        return {"nullable": True}
    if isinstance(value, bool):
        return {"type": "boolean"}
    if isinstance(value, int):
        return {"type": "integer"}
    if isinstance(value, float):
        return {"type": "number"}
    if isinstance(value, str):
        return {"type": "string"}
    if isinstance(value, list):
        items: dict[str, Any] = {}
        for item in value:
            items = merge_schema(items, schema_of(item)) if items else schema_of(item)
        return {"type": "array", "items": items or {"nullable": True}}
    if isinstance(value, dict):
        props = {str(k): schema_of(v) for k, v in value.items()}
        return {
            "type": "object",
            "properties": props,
            "required": sorted(props.keys()),
        }
    return {}


def merge_schema(a: dict[str, Any], b: dict[str, Any]) -> dict[str, Any]:
    if not a:
        return b
    if not b:
        return a
    a_nullable = a == {"nullable": True}
    b_nullable = b == {"nullable": True}
    if a_nullable and b_nullable:
        return a
    if a_nullable:
        return {**b, "nullable": True}
    if b_nullable:
        return {**a, "nullable": True}
    ta, tb = a.get("type"), b.get("type")
    if ta != tb:
        variants = []
        for cand in (a, b):
            if cand not in variants:
                variants.append(cand)
        merged_anyof = variants
        # Flatten one level if either side is already anyOf.
        flat: list[Any] = []
        for cand in merged_anyof:
            if isinstance(cand, dict) and "anyOf" in cand and "type" not in cand:
                flat.extend(cand["anyOf"])
            else:
                flat.append(cand)
        deduped: list[Any] = []
        for cand in flat:
            if cand not in deduped:
                deduped.append(cand)
        if len(deduped) == 1:
            return deduped[0]
        return {"anyOf": deduped[:6]}
    if ta == "object":
        props_a, props_b = a.get("properties", {}), b.get("properties", {})
        props = {}
        for key in sorted(set(props_a) | set(props_b)):
            if key in props_a and key in props_b:
                props[key] = merge_schema(props_a[key], props_b[key])
            else:
                props[key] = props_a.get(key) or props_b.get(key)
        required = sorted(set(a.get("required", [])) & set(b.get("required", [])))
        return {"type": "object", "properties": props, "required": required}
    if ta == "array":
        return {"type": "array", "items": merge_schema(a.get("items", {}), b.get("items", {}))}
    out = dict(a)
    if a.get("nullable") or b.get("nullable"):
        out["nullable"] = True
    return out


def infer_query_type(values: list[str]) -> str:
    if not values or all(v == REDACTED for v in values):
        return "string"

    def kind(v: str) -> str:
        if v.lower() in ("true", "false"):
            return "boolean"
        try:
            int(v)
            return "integer"
        except ValueError:
            pass
        try:
            float(v)
            return "number"
        except ValueError:
            return "string"

    kinds = {kind(v) for v in values if v != REDACTED}
    if len(kinds) == 1:
        return kinds.pop()
    if kinds <= {"integer", "number"}:
        return "number"
    return "string"


def parse_json_body(text: str | None) -> Any | None:
    if not text:
        return None
    try:
        return json.loads(text)
    except Exception:
        return None


@dataclass
class Operation:
    method: str
    path: str  # templated
    path_params: list[dict[str, Any]]
    operation_id: str = ""
    count: int = 0
    query_params: list[dict[str, Any]] = field(default_factory=list)
    _query_values: dict[str, list[str]] = field(default_factory=dict)
    _query_seen: dict[str, int] = field(default_factory=dict)
    request_mime: str | None = None
    request_schema: dict[str, Any] | None = None
    request_non_json: dict[str, int] = field(default_factory=dict)  # mime -> count
    responses: dict[str, dict[str, Any]] = field(default_factory=dict)  # status -> {mime, schema}
    _response_counts: dict[str, int] = field(default_factory=dict)
    graphql: dict[str, Any] | None = None  # {operation_name, operation_type, query, variables_schema}
    hosts: set[str] = field(default_factory=set)

    def add_query(self, query: list[tuple[str, str]]) -> None:
        seen_here = set()
        for name, value in query:
            self._query_values.setdefault(name, []).append(value)
            if name not in seen_here:
                self._query_seen[name] = self._query_seen.get(name, 0) + 1
                seen_here.add(name)

    def finalize_query(self) -> None:
        params = []
        for name in sorted(self._query_values):
            params.append(
                {
                    "name": name,
                    "type": infer_query_type(self._query_values[name]),
                    "required": self._query_seen.get(name, 0) >= self.count,
                }
            )
        self.query_params = params


def operation_id_for(method: str, templated_path: str, graphql_name: str | None = None) -> str:
    if graphql_name:
        base = re.sub(r"[^A-Za-z0-9_]", "_", graphql_name)
        return base or "graphqlOperation"
    words = [w for w in re.split(r"[^A-Za-z0-9]+", templated_path) if w]
    stem = "".join(w if w.islower() or w[0].isdigit() else w for w in words)
    # camelCase from segments, dropping param braces
    segments = [s.strip("{}") for s in templated_path.split("/") if s.strip("/")]
    parts: list[str] = []
    for seg in segments:
        if seg.startswith("{"):
            parts.append("By" + "".join(p.capitalize() for p in re.split(r"[^A-Za-z0-9]+", seg.strip("{}")) if p))
        else:
            for piece in re.split(r"[^A-Za-z0-9]+", seg):
                if piece:
                    parts.append(piece[0].upper() + piece[1:] if parts else piece[0].lower() + piece[1:])
    name = "".join(parts) or "root"
    return f"{method.lower()}{name[0].upper() + name[1:] if name else 'Root'}"


def graphql_info(entry: Entry) -> dict[str, Any] | None:
    if entry.method != "POST" or not entry.path.rstrip("/").endswith("/graphql"):
        return None
    body = parse_json_body(entry.request_body)
    if not isinstance(body, dict) or not isinstance(body.get("query"), str):
        return None
    query = body["query"]
    op_name = body.get("operationName") or ""
    match = re.search(r"\b(query|mutation|subscription)\s+([A-Za-z_][A-Za-z0-9_]*)?", query)
    op_type = match.group(1) if match else "query"
    if not op_name and match and match.group(2):
        op_name = match.group(2)
    if not op_name:
        op_name = "GraphQL_" + hashlib.sha256(query.encode()).hexdigest()[:8]
    variables = body.get("variables") if isinstance(body.get("variables"), dict) else {}
    return {
        "operation_name": str(op_name),
        "operation_type": op_type,
        "query": query,
        "variables_schema": schema_of(variables),
    }


def skip_reason(entry: Entry) -> str | None:
    path_lower = entry.path.lower()
    ext = "." + path_lower.rsplit(".", 1)[-1] if "." in path_lower.rsplit("/", 1)[-1] else ""
    if ext in STATIC_EXTENSIONS:
        return "static-extension"
    mime = (entry.response_mime or "").lower()
    if mime.startswith(("image/", "font/", "audio/", "video/")) or mime in (
        "text/css",
        "text/javascript",
        "application/javascript",
    ):
        return "static-content-type"
    host = entry.host.lower()
    if any(hint in host for hint in TRACKING_HOST_HINTS):
        return "tracking-host"
    return None


def classify_auth(entries: list[Entry]) -> list[dict[str, Any]]:
    mechanisms: dict[str, dict[str, Any]] = {}
    for entry in entries:
        headers = entry.header_map
        if "authorization" in headers:
            value = headers.get("authorization")
            scheme = value.split()[0].lower() if value else "redacted"
            key = f"authorization:{scheme}"
            mech = mechanisms.setdefault(
                key,
                {
                    "kind": "http_auth_header",
                    "header": "Authorization",
                    "scheme": scheme if value else None,
                    "value_redacted": value is None,
                    "count": 0,
                },
            )
            mech["count"] += 1
        for name in headers:
            if name in ("x-api-key", "api-key", "apikey"):
                key = f"api_key:{name}"
                mech = mechanisms.setdefault(
                    key, {"kind": "api_key_header", "header": name, "value_redacted": True, "count": 0}
                )
                mech["count"] += 1
            elif "csrf" in name or "xsrf" in name:
                key = f"csrf:{name}"
                mech = mechanisms.setdefault(
                    key, {"kind": "csrf_token_header", "header": name, "value_redacted": True, "count": 0}
                )
                mech["count"] += 1
        if "cookie" in headers or "cookie" in [n.lower() for n, _ in entry.headers]:
            mech = mechanisms.setdefault(
                "cookie", {"kind": "cookie", "header": "Cookie", "value_redacted": True, "count": 0}
            )
            mech["count"] += 1
        for qname, _ in entry.query:
            if is_secret_key(qname):
                key = f"query_secret:{qname}"
                mech = mechanisms.setdefault(
                    key, {"kind": "query_secret_param", "header": qname, "value_redacted": True, "count": 0}
                )
                mech["count"] += 1
    if not mechanisms:
        return []
    return [mechanisms[k] for k in sorted(mechanisms)]


def build_operations(entries: list[Entry], include_static: bool = False) -> tuple[list[Operation], dict[str, int]]:
    skipped: dict[str, int] = {}
    ops: dict[tuple[str, str, str], Operation] = {}
    for entry in entries:
        if not include_static:
            reason = skip_reason(entry)
            if reason:
                skipped[reason] = skipped.get(reason, 0) + 1
                continue
        templated, path_params = template_path(entry.path)
        ginfo = graphql_info(entry)
        gkey = ginfo["operation_name"] if ginfo else ""
        # Same operationName with different query text -> separate ops.
        if ginfo:
            gkey = ginfo["operation_name"] + ":" + hashlib.sha256(ginfo["query"].encode()).hexdigest()[:8]
        key = (entry.method, templated, gkey)
        op = ops.get(key)
        if op is None:
            op = Operation(method=entry.method, path=templated, path_params=path_params)
            ops[key] = op
        op.count += 1
        op.hosts.add(entry.host)
        # path param types: upgrade to string if any non-integer example merged via counts already by first; refine:
        for param in op.path_params:
            pass
        op.add_query(entry.query)
        # request body
        req_json = parse_json_body(entry.request_body)
        if ginfo:
            if op.graphql is None:
                op.graphql = {
                    "operation_name": ginfo["operation_name"],
                    "operation_type": ginfo["operation_type"],
                    "query": ginfo["query"],
                    "variables_schema": ginfo["variables_schema"],
                }
            else:
                op.graphql["variables_schema"] = merge_schema(
                    op.graphql["variables_schema"], ginfo["variables_schema"]
                )
            op.request_mime = "application/json"
            op.request_schema = None  # variables carried in graphql block
        elif req_json is not None:
            op.request_mime = entry.request_mime or "application/json"
            schema = schema_of(req_json)
            op.request_schema = merge_schema(op.request_schema or {}, schema)
        elif entry.request_body:
            mime = entry.request_mime or "application/octet-stream"
            op.request_non_json[mime] = op.request_non_json.get(mime, 0) + 1
            op.request_mime = op.request_mime or mime
        # response body
        status_key = str(entry.status) if entry.status is not None else "default"
        resp_json = parse_json_body(entry.response_body)
        slot = op.responses.setdefault(status_key, {"mime": entry.response_mime, "schema": None})
        op._response_counts[status_key] = op._response_counts.get(status_key, 0) + 1
        if resp_json is not None:
            slot["mime"] = entry.response_mime or "application/json"
            slot["schema"] = merge_schema(slot.get("schema") or {}, schema_of(resp_json))
        elif entry.response_body:
            slot["mime"] = slot.get("mime") or entry.response_mime
    out = list(ops.values())
    for op in out:
        op.finalize_query()
        op.operation_id = operation_id_for(
            op.method, op.path, op.graphql["operation_name"] if op.graphql else None
        )
    # Ensure uniqueness (same name from different templates).
    seen: dict[str, int] = {}
    for op in sorted(out, key=lambda o: (o.path, o.method, o.operation_id)):
        base = op.operation_id
        count = seen.get(base, 0) + 1
        seen[base] = count
        if count > 1:
            op.operation_id = f"{base}_{count}"
    out.sort(key=lambda o: (o.path, o.method, o.operation_id))
    return out, skipped


def stable_uuid(value: str) -> bool:
    try:
        uuid.UUID(value)
        return True
    except Exception:
        return False
