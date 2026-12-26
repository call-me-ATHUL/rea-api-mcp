"""rea-api-mcp CLI: capture -> OpenAPI (json+yaml) + MCP server + typed client."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from collections import Counter
from pathlib import Path
from typing import Any

from .generate import generate_client, generate_mcp_server
from .har import CaptureError, load_capture, sha256_file
from .infer import build_operations, classify_auth
from .openapi import auth_config_for, build_openapi, env_prefix_for_host, operation_to_spec
from .yamlutil import dump_yaml


def infer_format(path: Path, explicit: str | None) -> str:
    if explicit:
        return explicit
    suffix = path.suffix.lower()
    if suffix == ".har":
        return "har"
    if suffix in (".flow", ".mitm"):
        return "mitmproxy"
    if suffix == ".saz":
        return "saz"
    if suffix == ".qlog":
        return "qlog"
    return "har"


def detect_base_url(ops_hosts: Counter[str], override: str | None) -> str:
    if override:
        return override.rstrip("/")
    if not ops_hosts:
        return ""
    host = ops_hosts.most_common(1)[0][0]
    return f"https://{host}"


def app_name_for(prefix: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", prefix.lower()).strip("-") or "api"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="rea-api-mcp",
        description="Turn a HAR/mitmproxy capture into OpenAPI + a generated MCP server and typed client (REA-first, HAR fallback).",
    )
    parser.add_argument("capture", type=Path, help="Capture file (.har, or mitmproxy/saz/qlog via REA)")
    parser.add_argument("--format", choices=["har", "mitmproxy", "saz", "qlog"], default=None)
    parser.add_argument("--outdir", type=Path, default=Path("rea-api-out"))
    parser.add_argument("--base-url", default=None, help="Override the detected API base URL")
    parser.add_argument("--env-prefix", default=None, help="Env var prefix for generated clients (default: from host)")
    parser.add_argument("--include-static", action="store_true", help="Keep static asset entries as operations")
    parser.add_argument("--no-rea", action="store_true", help="Skip REA; use the built-in HAR parser only")
    parser.add_argument("--rea-timeout", type=int, default=120)
    args = parser.parse_args(argv)

    capture: Path = args.capture
    if not capture.exists():
        print(f"error: capture not found: {capture}", file=sys.stderr)
        return 2
    fmt = infer_format(capture, args.format)
    try:
        entries, lane = load_capture(capture, fmt, use_rea=not args.no_rea, rea_timeout=args.rea_timeout)
    except CaptureError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if not entries:
        print("error: capture contained no entries", file=sys.stderr)
        return 2

    ops, skipped = build_operations(entries, include_static=args.include_static)
    mechanisms = classify_auth(entries)
    hosts = Counter()
    for entry in entries:
        hosts[entry.host] += 1
    base_url = detect_base_url(hosts, args.base_url)
    host_for_prefix = urlparse_host(base_url) or (hosts.most_common(1)[0][0] if hosts else "api")
    prefix = args.env_prefix or env_prefix_for_host(host_for_prefix)
    prefix = re.sub(r"[^A-Za-z0-9_]", "_", prefix).upper()
    app_name = app_name_for(prefix.removesuffix("_API") or prefix)
    auth_config = auth_config_for(mechanisms, prefix)

    openapi_doc = build_openapi(ops, base_url, mechanisms, prefix)

    outdir: Path = args.outdir
    outdir.mkdir(parents=True, exist_ok=True)
    (outdir / "openapi.json").write_text(json.dumps(openapi_doc, indent=2) + "\n", encoding="utf-8")
    (outdir / "api-spec.yaml").write_text(dump_yaml(openapi_doc), encoding="utf-8")
    (outdir / "mcp_server.py").write_text(
        generate_mcp_server(ops, auth_config, prefix, base_url, app_name), encoding="utf-8"
    )
    (outdir / "post_call_api.py").write_text(
        generate_client(ops, auth_config, prefix, base_url, app_name), encoding="utf-8"
    )
    manifest: dict[str, Any] = {
        "capture": str(capture),
        "capture_sha256": sha256_file(capture),
        "capture_bytes": capture.stat().st_size,
        "format": fmt,
        "lane": lane,
        "entries_total": len(entries),
        "entries_skipped": skipped,
        "operations": [operation_to_spec(op) for op in ops],
        "operation_count": len(ops),
        "auth_mechanisms": mechanisms,
        "auth_env": auth_config,
        "base_url": base_url,
        "env_prefix": prefix,
        "outputs": ["openapi.json", "api-spec.yaml", "mcp_server.py", "post_call_api.py", "manifest.json"],
        "notes": [
            "Secret header/query/body values from the capture were redacted at ingestion and never stored.",
            "Generated clients read auth values from environment variables at call time.",
            "Schemas are inferred from observed examples; unobserved fields may be missing.",
        ],
    }
    (outdir / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(
        f"rea-api-mcp: source={lane['source']} entries={len(entries)} "
        f"operations={len(ops)} skipped={sum(skipped.values())} outdir={outdir}"
    )
    return 0


def urlparse_host(url: str) -> str:
    from urllib.parse import urlparse

    return urlparse(url).hostname or ""


if __name__ == "__main__":
    raise SystemExit(main())
