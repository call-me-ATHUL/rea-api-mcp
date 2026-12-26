# rea-api-mcp — Live API-to-MCP Generator

Turn a captured HTTP exchange (HAR, or mitmproxy/SAZ/qlog via REA) from a
closed web app or Electron app into:

- `openapi.json` + `api-spec.yaml` — OpenAPI 3.1 with schemas inferred from
  the observed traffic
- `mcp_server.py` — a standalone, stdlib-only MCP server (stdio, JSON-RPC 2.0)
  with one tool per endpoint, so any AI agent can call the app directly
- `post_call_api.py` — a typed Python client (dataclasses + per-endpoint
  methods) for the same endpoints
- `manifest.json` — provenance: which lane produced the result, counts,
  auth mechanisms (names only), and skipped-entry reasons

## Usage

```bash
cd ~/Projects/rea-api-mcp

# REA lane (default): uses `rea inspect-web-network-capture`
python3 -m rea_api_mcp /path/to/capture.har --outdir ./out

# Built-in HAR parser only (no REA)
python3 -m rea_api_mcp /path/to/capture.har --outdir ./out --no-rea

# mitmproxy flow file (needs REA):
python3 -m rea_api_mcp capture.flow --format mitmproxy --outdir ./out

# Run the generated MCP server (e.g. from an MCP client config):
EXAMPLE_API_BASE_URL=https://api.example.com \
EXAMPLE_API_BEARER_TOKEN=... \
python3 ./out/mcp_server.py
```

Auth env vars are derived from the host (e.g. `EXAMPLE_API_BEARER_TOKEN`,
`EXAMPLE_API_API_KEY`, `EXAMPLE_API_COOKIE`); override with `--env-prefix`,
and the base URL with `--base-url` or `<PREFIX>_BASE_URL` at runtime.
See `manifest.json` (`auth_env`) for the exact list for your capture.

## How it works

1. **Capture loading.** REA runs first (`rea inspect-web-network-capture`);
   its `normalized_result.records[].reported` entries are normalized.
   REA already redacts transport credentials. If REA is missing/fails, a
   stdlib HAR parser takes over (the lane used is recorded in the manifest;
   `--no-rea` forces it).
2. **Inference.** Entries are grouped by method + templated path
   (numeric/UUID/hex segments become `{user_id}`-style params), JSON
   request/response schemas are merged across examples, query-param types
   and required-ness are inferred, static assets and tracking hosts are
   skipped by default (`--include-static` keeps them), and GraphQL POSTs
   become one operation per `operationName` with variables as tool inputs.
3. **Generation.** The OpenAPI document, MCP server, and typed client are
   emitted from the same inferred operation list.

## Security

Secret values are dropped at ingestion: `Authorization` keeps only its
scheme word (`Bearer`/`Basic`), `Cookie`/`Set-Cookie`/API-key/token headers
keep only their names, secret-looking query params and JSON body fields
(`password`, `token`, `secret`, …) are replaced with `<redacted>`. Generated
clients read real credentials from environment variables at call time —
nothing secret is written to any output file. Tests assert sentinel secrets
from the fixture appear nowhere in the outputs.

## Limitations

- Schemas are inferred from observed examples only: unobserved fields,
  optional fields seen once, and rare error shapes may be missing.
- The built-in fallback parses HAR only; mitmproxy/SAZ/qlog require REA.
- Generated clients target the captured host by default; use
  `<PREFIX>_BASE_URL` to point them at staging.
- Non-JSON bodies are summarized by content type, not schema-inferred.
- REA redacts credential header values wholesale, so a REA-lane capture
  yields a generic `*_AUTH_TOKEN` (full header value) env var instead of a
  scheme-specific bearer token; the HAR fallback preserves just the scheme.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

Uses a synthetic HAR fixture (grouping, GraphQL, static skip, 404 example)
and verifies: no sentinel secret leaks into any output, the generated MCP
server answers `initialize`/`tools/list`/`tools/call` over stdio against a
local stub HTTP server (path-param substitution + env auth header), the
typed client works against the same stub, and the REA lane runs end-to-end
when `rea` is available.
