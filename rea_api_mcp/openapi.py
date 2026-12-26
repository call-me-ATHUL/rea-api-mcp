"""OpenAPI 3.1 document construction from inferred operations."""

from __future__ import annotations

import re
from typing import Any

from .infer import Operation


def env_prefix_for_host(host: str) -> str:
    host = re.sub(r"^(www|api)\.", "", host)
    label = host.split(".")[0] if host else "api"
    prefix = re.sub(r"[^A-Za-z0-9]", "_", label).strip("_").upper()
    return (prefix or "API") + "_API"


def auth_config_for(mechanisms: list[dict[str, Any]], prefix: str) -> list[dict[str, Any]]:
    """Env-var based auth injection config shared by both generated clients.

    Values are never stored; generated code reads them from the environment.
    """
    config: list[dict[str, Any]] = []
    for mech in mechanisms:
        kind = mech.get("kind")
        if kind == "http_auth_header":
            scheme = mech.get("scheme")
            if scheme == "bearer":
                config.append({"header": "Authorization", "env": f"{prefix}_BEARER_TOKEN", "scheme": "Bearer"})
            elif scheme == "basic":
                config.append({"header": "Authorization", "env": f"{prefix}_BASIC_AUTH", "scheme": "Basic"})
            else:
                config.append({"header": "Authorization", "env": f"{prefix}_AUTH_TOKEN", "scheme": None})
        elif kind in ("api_key_header", "csrf_token_header"):
            header = mech.get("header") or "X-API-Key"
            env_suffix = re.sub(r"[^A-Za-z0-9]", "_", header).upper()
            config.append({"header": header, "env": f"{prefix}_{env_suffix}", "scheme": None})
        elif kind == "cookie":
            config.append({"header": "Cookie", "env": f"{prefix}_COOKIE", "scheme": None})
    return config


def _param(name: str, where: str, ptype: str, required: bool, description: str = "") -> dict[str, Any]:
    schema: dict[str, Any] = {"type": ptype}
    param: dict[str, Any] = {"name": name, "in": where, "required": required, "schema": schema}
    if description:
        param["description"] = description
    return param


def build_openapi(
    ops: list[Operation],
    base_url: str,
    mechanisms: list[dict[str, Any]],
    prefix: str,
) -> dict[str, Any]:
    paths: dict[str, Any] = {}
    for op in ops:
        parameters: list[dict[str, Any]] = []
        for pp in op.path_params:
            parameters.append(_param(pp["name"], "path", pp.get("type", "string"), True))
        for qp in op.query_params:
            parameters.append(_param(qp["name"], "query", qp.get("type", "string"), bool(qp.get("required"))))
        operation: dict[str, Any] = {
            "operationId": op.operation_id,
            "summary": f"{op.method} {op.path}" + (f" ({op.graphql['operation_name']})" if op.graphql else ""),
            "description": f"Inferred from {op.count} observed call(s).",
            "parameters": parameters,
            "responses": {},
        }
        if op.graphql:
            var_schema = op.graphql.get("variables_schema") or {"type": "object", "properties": {}}
            body_schema = {
                "type": "object",
                "properties": {
                    "query": {"type": "string"},
                    "operationName": {"type": "string"},
                    "variables": var_schema,
                },
                "required": ["query"],
            }
            operation["requestBody"] = {
                "required": bool(var_schema.get("required")),
                "content": {"application/json": {"schema": body_schema}},
            }
        elif op.request_schema:
            operation["requestBody"] = {
                "required": True,
                "content": {(op.request_mime or "application/json"): {"schema": op.request_schema}},
            }
        elif op.request_non_json:
            mime = op.request_mime or next(iter(op.request_non_json))
            operation["requestBody"] = {
                "required": True,
                "content": {mime: {"schema": {"type": "string", "format": "binary"}}},
            }
        for status in sorted(op.responses.keys(), key=lambda s: (len(s), s)):
            slot = op.responses[status]
            code = "default" if status == "default" else status
            response: dict[str, Any] = {"description": f"Observed status {status}"}
            if slot.get("schema"):
                mime = slot.get("mime") or "application/json"
                response["content"] = {mime: {"schema": slot["schema"]}}
            elif slot.get("mime"):
                response["content"] = {slot["mime"]: {"schema": {"type": "string"}}}
            operation["responses"][code] = response
        if not operation["responses"]:
            operation["responses"]["default"] = {"description": "Observed response"}
        paths.setdefault(op.path, {})[op.method.lower()] = operation

    doc: dict[str, Any] = {
        "openapi": "3.1.0",
        "info": {
            "title": "REA-inferred API",
            "version": "0.1.0",
            "description": (
                "Generated by rea-api-mcp from a captured HTTP exchange. "
                "Schemas are inferred from observed examples; secret header/query/body "
                "values from the capture were redacted and are supplied via environment "
                "variables by the generated clients."
            ),
        },
        "servers": [{"url": base_url}] if base_url else [],
        "paths": paths,
    }
    schemes: dict[str, Any] = {}
    for mech in mechanisms:
        kind = mech.get("kind")
        if kind == "http_auth_header" and mech.get("scheme") == "bearer":
            schemes["bearerAuth"] = {"type": "http", "scheme": "bearer"}
        elif kind == "http_auth_header" and mech.get("scheme") == "basic":
            schemes["basicAuth"] = {"type": "http", "scheme": "basic"}
        elif kind in ("api_key_header", "csrf_token_header"):
            header = mech.get("header") or "X-API-Key"
            schemes[f"apiKey_{re.sub(r'[^A-Za-z0-9]', '', header)}"] = {
                "type": "apiKey",
                "in": "header",
                "name": header,
            }
        elif kind == "cookie":
            schemes["cookieAuth"] = {"type": "apiKey", "in": "header", "name": "Cookie"}
        elif kind == "query_secret_param":
            schemes[f"query_{re.sub(r'[^A-Za-z0-9]', '', mech.get('header') or 'secret')}"] = {
                "type": "apiKey",
                "in": "query",
                "name": mech.get("header"),
            }
    if schemes:
        doc["components"] = {"securitySchemes": schemes}
        doc["security"] = [{name: []} for name in schemes]
    return doc


def operation_to_spec(op: Operation) -> dict[str, Any]:
    """JSON-serializable per-operation spec embedded in generated clients."""
    spec: dict[str, Any] = {
        "operation_id": op.operation_id,
        "method": op.method,
        "path": op.path,
        "path_params": op.path_params,
        "query_params": op.query_params,
        "request_schema": op.request_schema,
        "request_mime": op.request_mime,
        "graphql": op.graphql,
        "responses": {k: {"mime": v.get("mime"), "schema": v.get("schema")} for k, v in op.responses.items()},
    }
    return spec
