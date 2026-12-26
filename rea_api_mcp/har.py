"""Capture loading: REA lane first, stdlib HAR fallback.

Secret-bearing header values are dropped at ingestion (name kept, value
set to None) so no downstream code can accidentally persist them. REA
already redacts transport credentials the same way; we re-apply the rule
to the fallback lane.
"""

from __future__ import annotations

import base64
import json
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlparse


SECRET_HEADER_EXACT = {
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "api-key",
    "apikey",
}
SECRET_HEADER_SUBSTRINGS = ("token", "secret", "password", "api-key", "apikey")


def is_secret_header(name: str) -> bool:
    lower = name.lower()
    return lower in SECRET_HEADER_EXACT or any(s in lower for s in SECRET_HEADER_SUBSTRINGS)


def is_secret_key(name: str) -> bool:
    """Query params / JSON body keys whose values must never be persisted."""
    lower = name.lower()
    return lower in SECRET_HEADER_EXACT or any(
        s in lower for s in ("token", "secret", "password", "passwd", "api_key", "apikey", "authorization", "cookie")
    )


REDACTED = "<redacted>"


@dataclass
class Entry:
    method: str
    url: str
    query: list[tuple[str, str]] = field(default_factory=list)
    headers: list[tuple[str, str | None]] = field(default_factory=list)
    request_body: str | None = None
    request_mime: str | None = None
    status: int | None = None
    response_body: str | None = None
    response_mime: str | None = None
    response_headers: list[tuple[str, str | None]] = field(default_factory=list)
    source: str = "har"  # "rea" or "har"

    @property
    def parsed(self):
        return urlparse(self.url)

    @property
    def path(self) -> str:
        return self.parsed.path or "/"

    @property
    def host(self) -> str:
        return self.parsed.hostname or ""

    @property
    def header_map(self) -> dict[str, str | None]:
        out: dict[str, str | None] = {}
        for name, value in self.headers:
            out[name.lower()] = value
        return out

    @property
    def response_header_map(self) -> dict[str, str | None]:
        out: dict[str, str | None] = {}
        for name, value in self.response_headers:
            out[name.lower()] = value
        return out


def _norm_headers(raw: Any) -> list[tuple[str, str | None]]:
    out: list[tuple[str, str | None]] = []
    if isinstance(raw, dict):
        items = list(raw.items())
    elif isinstance(raw, list):
        items = [(h.get("name", ""), h.get("value")) for h in raw if isinstance(h, dict)]
    else:
        items = []
    for name, value in items:
        if not name:
            continue
        if is_secret_header(str(name)):
            # Keep only the auth scheme word (e.g. "Bearer") for Authorization:
            # the scheme classifies the mechanism, the credential itself is dropped.
            scheme: str | None = None
            if str(name).lower() == "authorization" and value:
                parts = str(value).split(None, 1)
                if len(parts) == 2 and parts[0].isalpha() and len(parts[0]) <= 20:
                    scheme = parts[0]
            out.append((str(name), scheme))
        else:
            out.append((str(name), None if value is None else str(value)))
    return out


def _body_text(node: Any) -> tuple[str | None, str | None]:
    """Extract (text, mime) from HAR-ish or mitm-ish body containers."""
    if node is None:
        return None, None
    if isinstance(node, str):
        return node, None
    if isinstance(node, dict):
        text = node.get("text") or node.get("content")
        encoding = node.get("encoding")
        mime = node.get("mimeType") or node.get("mime_type") or node.get("content_type")
        if text is None and isinstance(node.get("bytes"), (bytes, bytearray)):
            text = base64.b64encode(bytes(node["bytes"])).decode()
            encoding = "base64"
        if text is not None and encoding == "base64":
            try:
                text = base64.b64decode(text).decode("utf-8", "replace")
            except Exception:
                pass
        return (str(text) if text is not None else None), mime
    return None, None


def normalize_entry(raw: dict, source: str) -> Entry | None:
    req = raw.get("request") if isinstance(raw.get("request"), dict) else {}
    resp = raw.get("response") if isinstance(raw.get("response"), dict) else {}
    method = str(req.get("method") or "GET").upper()
    url = req.get("url") or ""
    if not url:
        # mitmproxy-style: authority in headers, path embedded
        headers = _norm_headers(req.get("headers"))
        authority = dict((n.lower(), v) for n, v in headers).get(":authority") or req.get("host") or ""
        path = req.get("path") or "/"
        url = f"https://{authority}{path}" if authority else path
    query: list[tuple[str, str]] = []
    qs = req.get("queryString")
    if isinstance(qs, list):
        for item in qs:
            if isinstance(item, dict) and item.get("name") is not None:
                value = "" if item.get("value") is None else str(item["value"])
                query.append((str(item["name"]), REDACTED if is_secret_key(str(item["name"])) else value))
    if not query:
        query = [
            (k, REDACTED if is_secret_key(k) else v)
            for k, v in parse_qsl(urlparse(url).query, keep_blank_values=True)
        ]
    req_body, req_mime = _body_text(req.get("postData") or req.get("content") or req.get("body"))
    if req_mime is None:
        req_mime = _content_type(_norm_headers(req.get("headers")))
    resp_body, resp_mime = _body_text(resp.get("content") or resp.get("body"))
    if resp_mime is None:
        resp_mime = _content_type(_norm_headers(resp.get("headers")))
    status = resp.get("status") or resp.get("status_code") or resp.get("statusCode")
    try:
        status = int(status) if status is not None else None
    except (TypeError, ValueError):
        status = None
    return Entry(
        method=method,
        url=url,
        query=query,
        headers=_norm_headers(req.get("headers")),
        request_body=req_body,
        request_mime=req_mime,
        status=status,
        response_body=resp_body,
        response_mime=resp_mime,
        response_headers=_norm_headers(resp.get("headers")),
        source=source,
    )


def _content_type(headers: list[tuple[str, str | None]]) -> str | None:
    for name, value in headers:
        if name.lower() == "content-type" and value:
            return value.split(";")[0].strip().lower()
    return None


class CaptureError(RuntimeError):
    pass


def load_har_fallback(path: Path) -> list[Entry]:
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except Exception as exc:
        raise CaptureError(f"fallback HAR parse failed: {exc}") from exc
    entries_raw = (((data.get("log") or {}).get("entries")) or [])
    if not isinstance(entries_raw, list):
        raise CaptureError("fallback HAR parse failed: log.entries is not a list")
    out = []
    for raw in entries_raw:
        if isinstance(raw, dict):
            entry = normalize_entry(raw, source="har")
            if entry:
                out.append(entry)
    return out


def load_via_rea(path: Path, fmt: str, timeout: int = 120) -> list[Entry]:
    """Run REA inspect-web-network-capture and normalize its records.

    Raises CaptureError (with REA's redacted error message) on any failure
    so the caller can fall back and record the reason in the manifest.
    """
    rea = shutil.which("rea")
    if not rea:
        raise CaptureError("rea executable not found on PATH")
    cmd = [rea, "inspect-web-network-capture", str(path), fmt, "--format", "json", "--detail", "complete"]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired as exc:
        raise CaptureError(f"rea timed out after {timeout}s") from exc
    stdout = proc.stdout or ""
    try:
        payload = json.loads(stdout)
    except Exception as exc:
        raise CaptureError(f"rea output was not JSON (exit {proc.returncode}): {stdout[:200]}") from exc
    if proc.returncode != 0 or not isinstance(payload, dict) or "normalized_result" not in payload:
        message = payload.get("message") if isinstance(payload, dict) else None
        raise CaptureError(f"rea failed (exit {proc.returncode}): {message or stdout[:200]}")
    records = ((payload.get("normalized_result") or {}).get("records")) or []
    out = []
    for record in records:
        reported = record.get("reported") if isinstance(record, dict) else None
        if isinstance(reported, dict) and ("request" in reported or "response" in reported):
            entry = normalize_entry(reported, source="rea")
            if entry:
                out.append(entry)
    if not out:
        raise CaptureError("rea returned no usable records (unexpected shape); falling back")
    return out


def load_capture(path: Path, fmt: str, use_rea: bool = True, rea_timeout: int = 120) -> tuple[list[Entry], dict[str, Any]]:
    """Returns (entries, lane_info). lane_info is persisted in manifest.json."""
    lane: dict[str, Any] = {"source": "har-fallback", "rea_attempted": False}
    if use_rea:
        lane["rea_attempted"] = True
        try:
            entries = load_via_rea(path, fmt, timeout=rea_timeout)
            lane["source"] = "rea"
            return entries, lane
        except CaptureError as exc:
            lane["rea_error"] = str(exc)[:500]
    if fmt != "har":
        raise CaptureError(
            f"REA lane unavailable ({lane.get('rea_error')}) and the built-in fallback "
            f"only parses HAR; export a HAR or install REA to read {fmt} captures"
        )
    return load_har_fallback(path), lane


def sha256_file(path: Path) -> str:
    import hashlib

    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()
