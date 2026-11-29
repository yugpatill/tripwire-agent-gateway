# Deployment

This file tracks deployment constraints decided so far. The hosted demo is a static site; the gateway itself is self-hosted (Quickstart in the README).

## Static demo (GitHub Pages)

https://yugpatill.github.io/tripwire-agent-gateway/ is the web app built in **demo mode**: no gateway behind it, no API keys, no server code. It costs nothing to host.

- **Build flag**: `NEXT_PUBLIC_DEMO=1` with `NEXT_PUBLIC_BASE_PATH=/tripwire-agent-gateway`. `next.config.ts` then turns on `output: "export"`, the base path and trailing slashes, and turns off Cache Components and Partial Prefetching, which a static export cannot use. Without the flag the app is unchanged and talks to a gateway (`NEXT_PUBLIC_API_URL`).
- **Data**: the typed API client gets a recorded gateway as its `fetch` (`web/lib/demo/gateway.ts`). It answers the console's reads from `web/public/demo/` (filters and paging run in the browser), refuses every write with 403, and shifts recorded timestamps so the newest event reads as a minute ago. Playground runs play from the committed replays at their recorded pace. Every page shows a "Recorded demo" badge; custom attacks, live runs and sign-in are off.
- **Snapshot**: `gateway/scripts/export_demo_snapshot.py` signs in to a running gateway as the read-only demo account and saves every console read, the policy test of the active policy, the evaluation results and the playground replays. Before writing anything it runs every string through the gateway's secrets detector and checks for API keys, tokens, JWTs, password fields, private addresses, compose hostnames and local paths; it fails on any hit, except text that appears verbatim in the committed playground fixtures (the fictional `ghp_FAKE...` token, `/home/user/...` paths), which it lists. To refresh it: `make dev`, seed the demo data, then `cd gateway && uv run python scripts/export_demo_snapshot.py --out ../web/public/demo`.
- **Replays**: `web/scripts/sync-replays.mjs` rebuilds the demo's playground runs from `gateway/src/tripwire/playground/replays/` with the gateway's own default-variant rule, so a new replay reaches the site without a new snapshot.
- **Deploy**: `.github/workflows/pages.yml` runs on every push to `main` that touches `web/`, the replays or the workflow: sync replays, build, check the export (no secret-like values), upload, deploy. Repository setting: Settings, Pages, Build and deployment, Source: **GitHub Actions**.

## Gateway runtime image

- Built from `gateway/Dockerfile`, target `runtime`: multi-stage, `python:3.12-slim-bookworm`, non-root user `tripwire`, production dependencies only (no PyTorch, no dev tools).
- **Size budget: 900 MB.** Enforced in CI (`.github/workflows/gateway.yml`, job `image`); the build fails above it. CI gates on the larger of `docker image inspect .Size` and the unpacked filesystem size (`du -sxb /` inside the image), because the reported size differs by storage driver (containerd snapshotter reports compressed bytes).

| Date | Phase | Size | Notes |
|---|---|---|---|
| 2026-11-21 | 1 | 242 MB unpacked (336 MB in `docker image ls` on Docker Desktop, 71 MB compressed) | FastAPI, SQLAlchemy/asyncpg, Alembic, redis, structlog. No ML or NLP deps yet. |
| 2026-11-21 | 3 | 694 MB unpacked, before trimming | + onnxruntime, tokenizers, numpy, Presidio, spaCy + `en_core_web_sm` |
| 2026-11-21 | 3 | **460 MB** unpacked (674 MB in `docker image ls`) | Debug symbols stripped from extension modules (−184 MB); bundled test suites, pip/setuptools and phonenumbers geodata removed (−68 MB); + provider SDK for the LLM judge |
| 2026-11-21 | 3 | **641 MB** unpacked, with the classifier | + DeBERTa-v3-small int8 ONNX (172 MB). With DeBERTa-v3-base (243 MB) it would be about 712 MB. |
| 2026-11-27 | 4 | **502 MB** unpacked on x86 CI (484 MB arm64; 187 MB compressed) | + default classifier MiniLM-L6 int8 (23 MB) baked in from the `classifier-minilm-l6-v1` release asset. With the opt-in DeBERTa-v3-small instead: about 650 MB. |
| 2026-11-27 | 5 | **521 MB** unpacked on x86 CI (192 MB compressed) | + MCP SDK v2 (`mcp`, `mcp-types`, `httpx2`, `sse-starlette`, `jsonschema`), rapidfuzz |

Target: under **700 MB** with the classifier (the CI hard limit stays 900 MB): met.

**How the classifier gets into the image.** A `classifier` build stage downloads the release tarball named by the `CLASSIFIER_URL` build arg, verifies it against `CLASSIFIER_SHA256` (`ADD --checksum`, so a changed or tampered asset fails the build) and unpacks it to `/app/models/injection-classifier`, which `TRIPWIRE_CLASSIFIER_DIR` points to. The defaults pin `classifier-minilm-l6-v1`. To bake in another artifact:

```bash
docker build --target runtime --build-arg CLASSIFIER_URL=<tarball URL> --build-arg CLASSIFIER_SHA256=<sha256> -t tripwire-gateway gateway/
```

Or mount an artifact folder and set `TRIPWIRE_CLASSIFIER_DIR` to it at run time. The tarball must contain one top-level folder with `model.int8.onnx`, `tokenizer.json` and `config.json`.

The image makes no outbound calls at startup or while serving: spaCy's model is installed from a locked wheel, and the Public Suffix List used by Presidio comes from tldextract's bundled snapshot (verified with `--network none`).

```bash
docker build --target runtime -t tripwire-gateway gateway
docker image inspect tripwire-gateway --format '{{.Size}}'
```

## MCP proxy

- **Upstreams**: mount a YAML file and point `TRIPWIRE_MCP_UPSTREAMS` at it (format in [mcp.md](mcp.md#upstreams)). The image contains `/app/mcp/upstreams.docker.yaml` (the compose mock servers) and `upstreams.example.yaml`. Secrets for upstreams go in the gateway's environment and are referenced as `${VAR}`.
- **Host check**: `/v1/mcp` rejects requests whose `Host` (and browser `Origin`) is not allow-listed (DNS-rebinding protection from the MCP SDK). Behind a real hostname, set `TRIPWIRE_MCP_ALLOWED_HOSTS` (for example `tripwire.example.com,tripwire.example.com:*`) and `TRIPWIRE_MCP_ALLOWED_ORIGINS`; otherwise clients get 421.
- **Operator keys**: create them with `tripwire keys create --name <person> --role operator` and keep them out of agent configs. Agent keys cannot decide approvals.
- **Approval timeout**: `TRIPWIRE_APPROVAL_TIMEOUT_S` (default 120). Put the gateway behind a proxy whose idle timeout is longer than this, or held calls are cut off.
- **Mock servers**: the compose service `mock-mcp` (port 9100, bound to 127.0.0.1) is for the playground and demos only.

