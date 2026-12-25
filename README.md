<p align="center">
  <img src="argus-banner.png" alt="Argus — AI/ML Infrastructure Reconnaissance" width="720">
</p>

<h1 align="center">Argus</h1>

<p align="center">
  <strong>Open-source reconnaissance tool for discovering and fingerprinting exposed AI/ML infrastructure</strong>
</p>

<p align="center">
  <a href="#features">Features</a> •
  <a href="#installation">Installation</a> •
  <a href="#quick-start">Quick Start</a> •
  <a href="#usage">Usage</a> •
  <a href="#output">Output</a> •
  <a href="#architecture">Architecture</a> •
  <a href="#contributing">Contributing</a> •
  <a href="#license">License</a>
</p>

<p align="center">
  <a href="https://github.com/tuhin-kanti-ghosh/argus/releases"><img src="https://img.shields.io/github/v/release/tuhin-kanti-ghosh/argus?label=release&color=2ea043" alt="Release"></a>
  <a href="https://goreportcard.com/report/github.com/tuhin-kanti-ghosh/argus"><img src="https://goreportcard.com/badge/github.com/tuhin-kanti-ghosh/argus" alt="Go Report Card"></a>
  <a href="https://github.com/tuhin-kanti-ghosh/argus/blob/main/LICENSE"><img src="https://img.shields.io/github/license/tuhin-kanti-ghosh/argus?color=2ea043" alt="License"></a>
  <a href="https://github.com/tuhin-kanti-ghosh/argus/actions"><img src="https://github.com/tuhin-kanti-ghosh/argus/workflows/Go/badge.svg" alt="Build"></a>
  <a href="https://pkg.go.dev/github.com/tuhin-kanti-ghosh/argus"><img src="https://img.shields.io/badge/go.dev-reference-007d9c?logo=go&logoColor=white" alt="Go Reference"></a>
</p>

---

## Overview

**Argus** (from Greek Ἄργος, the many-eyed giant) is a purpose-built reconnaissance tool for mapping **exposed AI/ML infrastructure** across networks. It discovers, fingerprints, and classifies inference servers, vector databases, agent runtimes, orchestrators, notebook servers, and model registries — producing machine-readable findings for security teams, asset inventories, and compliance audits.

### What It Detects

| Service Class | Examples |
|---------------|----------|
| **Inference Servers** | Ollama, vLLM, TGI, LocalAI, LM Studio, KoboldCPP |
| **Vector Databases** | Qdrant, Chroma, Weaviate, Milvus, Pinecone (local), Redis Stack |
| **Agent Runtimes** | LangChain, LangGraph, AutoGen, CrewAI, Semantic Kernel, BabyAGI |
| **Orchestrators** | MLflow, Kubeflow, Airflow, Prefect, Dagster, Ray |
| **Notebook Servers** | Jupyter, JupyterHub, VS Code Server, Deepnote, Colab (local) |
| **Model Registries** | MLflow, Weights & Biases, Neptune, Comet, ClearML |

---

## Features

- **🔍 Multi-source target discovery** — Host, CIDR lists, ASN lookups, and engine imports (Shodan, Censys, FOFA JSON exports)
- **🎯 Precision fingerprinting** — Weighted multi-probe matching with negative controls; emits only when ≥2 probes match and score ≥ threshold
- **📊 Confidence scoring** — Three-tier classification: `certain` / `likely` / `possible` for ranking findings at scale
- **🔐 Authentication state detection** — Classifies endpoints as `open`, `key-required`, `basic-auth`, `redirect-to-login`, `open-but-empty`, `unknown`
- **🗺️ Route enumeration** — Maps exposed API paths, content types, and data-plane reachability after classification
- **📦 Model inventory extraction** — Pulls model lists from `/v1/models`, `/api/tags`, and vendor-specific endpoints
- **⚡ Active validation (opt-in)** — Completion/embedding probes with token budget caps for safe deep inspection
- **🛡️ Safety by default** — Read-only probes, per-host concurrency limits, global host cap, exclude lists, backoff on timeouts
- **📤 Machine-readable output** — JSONL (streaming), JSON, CSV, or SARIF with run manifest, evidence trail, and check results
- **🧾 Append-only evidence log** — `--evlog` records every probe, verdict, and finding as JSONL for after-the-fact reconstruction
- **⏯️ Resume & checkpoint** — `--resume` skips hosts already completed in a prior run
- **🧬 Model/runtime fingerprinting** — `/metrics` prefixes, error prose, `system_fingerprint`, stop-token leakage, and tokenizer canary (`--active --deep`)
- **🧩 Opt-in enrichment** — favicon murmur3 hash, local CVE index, HuggingFace model metadata
- **🌐 Passive discovery** — crt.sh subdomains and RIPE Stat ASN expansion (24h cache)
- **⚙️ Config file & fingerprint updater** — `.argus.yaml` defaults and `--update-fingerprints`
- **🔧 Extensible fingerprints** — YAML-based signatures with override directory for custom/private fingerprints
- **🧪 Fixture-tested** — Every fingerprint ships with a passing fixture test and negative controls

---

## Installation

### From Source (Recommended)

```bash
# Requires Go 1.22+
git clone https://github.com/tuhin-kanti-ghosh/argus.git
cd argus
go build -o argus ./cmd/argus
# or install to $GOPATH/bin
go install ./cmd/argus
```

**Single static binary** — `CGO_ENABLED=0`, no runtime dependencies.

### Verify Build

```bash
./argus --help
```

---

## Quick Start

```bash
# Single host scan (default AI port set)
argus --host 127.0.0.1

# CIDR list with JSON output
argus --cidr-file targets.txt --format json -o findings.json

# Import from Shodan/Censys export
argus --from-json shodan-export.json --ports 11434,8000,8080

# Active validation with token budget
argus --host 203.0.113.10 --active --token-budget 500
```

---

## Usage

### Target Specification

| Flag | Description |
|------|-------------|
| `--host` | Single hostname or IP |
| `--cidr-file` | File with CIDRs/hosts (one per line) |
| `--from-json` | Engine export JSON (array of hosts or objects with `host`/`ip`/`address`/`target`) |
| `--asn` | ASN expansion via RIPE Stat (cached 24h) |
| `--crt-sh` | Root domain; add subdomains from crt.sh |

### Port Control

| Flag | Description |
|------|-------------|
| `--ports` | Comma-separated ports or ranges: `8000,8080` or `8000-8010` |
| `--port-range` | Port range shorthand: `1-65535` |
| *(default)* | Built-in AI/ML port set (11434, 8000, 8080, 8888, 6333, 5000, 9000, 9001, 7860, 8501, 8188, ...) |

### Fingerprints

| Flag | Description |
|------|-------------|
| `--fingerprints` | Fingerprint directory (default: `./fingerprints`) |
| `--fingerprint-override` | Override directory (loads after defaults; replaces/extends) |
| `--update-fingerprints` | Fetch `fingerprints/` from GitHub (set `--fingerprint-repo` / `--fingerprint-ref`) and exit |

### Output

| Flag | Description |
|------|-------------|
| `-o`, `--output` | Output file (default: stdout) |
| `--format` | `jsonl` (streaming, default), `json`, `csv`, or `sarif` |
| `--evlog` | Append-only evidence log path (JSONL) |
| `--resume` | Checkpoint file; skip hosts completed in a prior run |
| `--enrich-favicon` | Compute favicon murmur3 hash |
| `--enrich-cve` | Map captured versions to a local CVE index (`--cve-index`) |
| `--enrich-hf` | Resolve model ids against the HuggingFace API |
| `--config` | Config file (`.argus.yaml`); CLI flags win |
| `-q` | Quiet progress output |

### Safety & Scope

| Flag | Default | Description |
|------|---------|-------------|
| `--active` | `false` | Enable active (completion/embedding) probes |
| `--timeout` | `10` | Per-request timeout (seconds) |
| `--retries` | `1` | Retries with exponential backoff |
| `--concurrency` | `4` | Per-host probe concurrency |
| `--workers` | `8` | Global host concurrency |
| `--max-hosts` | `10000` | Hard cap on expanded targets |
| `--force` | `false` | Override max-hosts cap |
| `--exclude-cidr` | | Comma-separated CIDRs to exclude |
| `--exclude-host` | | Comma-separated hosts to exclude |
| `--insecure` | `false` | Skip TLS certificate verification |
| `--token-budget` | `0` | Cap total completion tokens for `--active` |

### Other

| Flag | Default | Description |
|------|---------|-------------|
| `--user-agent` | `argus/0.1` | HTTP User-Agent header |

---

## Output

**JSONL** (default) — one finding per line, streamable:

```json
{
  "schema": "argus/v1",
  "run": {"id": "run-1700000000", "started": "2024-11-14T12:00:00Z", "version": "0.1.0"},
  "target": "127.0.0.1:11434",
  "service": {"id": "ollama", "name": "Ollama", "class": "inference-server"},
  "confidence": "certain",
  "score": 100,
  "version": "0.1.47",
  "auth_state": "open",
  "routes": [
    {"path": "/", "status": 200, "content_type": "text/plain", "real_data": true},
    {"path": "/api/tags", "status": 200, "content_type": "application/json", "real_data": true}
  ],
  "models": ["llama3.2:3b", "nomic-embed-text"],
  "evidence": [
    {"probe": "/", "matcher": "body-contains", "weight": 70, "snippet": "Ollama is running"}
  ],
  "checks": [
    {"path": "/api/tags", "risk": "low", "describe": "installed model inventory", "result": "models: llama3.2:3b, nomic-embed-text"}
  ],
  "sources": ["cli-host"]
}
```

### Key Fields

- **`confidence`** — `certain` (≥ `certain_threshold`), `likely` (≥ threshold), `possible` (below threshold but ≥2 probes)
- **`score`** — 0–100, capped; sum of probe matcher weights minus negatives
- **`auth_state`** — `open`, `open-but-empty`, `key-required`, `basic-auth`, `redirect-to-login`, `unknown`
- **`routes`** — Enumerated paths with status, content-type, and `real_data` flag (non-generic response)
- **`evidence`** — Full audit trail: every matched matcher with weight and response snippet
- **`checks`** — Read-only (or active) validation results per fingerprint's `checks` section

---

## Architecture

```
argus/
├── cmd/argus              # CLI entry point, flag parsing, orchestration
├── internal/
│   ├── authstate          # Authentication classification logic
│   ├── checkpoint         # Resume/checkpoint state
│   ├── checks             # Check runner (read-only + active validation, token budget)
│   ├── config             # Config file loading
│   ├── discover           # Target discovery (host, CIDR, ASN, crt.sh, JSON import)
│   ├── enrich             # Favicon murmur3, CVE index, HuggingFace metadata
│   ├── enumerate          # Route enumeration after classification
│   ├── evidence           # Append-only evidence log
│   ├── fingerprint        # Fingerprint loader, scorer, YAML parser
│   ├── modelfp            # Model/runtime fingerprinting
│   ├── probe              # HTTP client, URL builder, retries
│   ├── ratelimit          # Per-host concurrency limiter
│   ├── report             # JSONL/JSON/CSV/SARIF writers, run manifest
│   ├── scan               # Port scanner (TCP connect)
│   ├── scope              # Scope validation, exclude lists, host caps
│   └── update             # Fingerprint updater (GitHub)
├── fingerprints/          # Built-in YAML fingerprints
│   ├── agent/             # Agent runtime signatures
│   ├── inference/         # Inference server signatures
│   ├── notebook/          # Notebook server signatures
│   ├── orchestrator/      # Orchestrator signatures
│   ├── registry/          # Model registry signatures
│   └── vectordb/          # Vector database signatures
├── lab/                   # Docker Compose test environment
└── docs/                  # Manual, fingerprint schema
```

### Fingerprint Flow

1. **Discover** → Expand scope to target list (hosts + ports)
2. **Scan** → TCP connect scan per host/port
3. **Probe** → Execute fingerprint HTTP probes (rate-limited, concurrent)
4. **Score** → Weighted matcher evaluation with negative controls
5. **Classify** → Emit finding if score ≥ threshold AND ≥2 distinct probes matched
6. **Enumerate** → Map exposed routes from fingerprint `checks`
7. **Extract** → Pull model inventory from known endpoints
8. **Report** → Stream JSONL/JSON with full evidence trail

---

## Lab Environment

Validate fingerprints locally with the built-in lab:

```bash
cd lab
docker-compose up -d

# Brings up: Ollama, Qdrant, Chroma, MinIO, Jupyter, MLflow, nginx control
argus --host 127.0.0.1 --ports 11434,8000,6333,8888,5000,9000,9001,7860,8501,8188
```

---

## Contributing Fingerprints

1. Add a YAML file under `fingerprints/<class>/`
2. Follow [docs/fingerprint-schema.md](docs/fingerprint-schema.md)
3. Run `make sync-fingerprints` to update the embedded defaults copy
4. Run `go test ./...` — the fixture test (`TestFixturePerFingerprint`) and negative controls must pass
5. Open a PR with a brief description of the service and detection rationale

CI verifies `gofmt`, `go vet`, `diff -r fingerprints internal/fingerprint/defaults`, and the full test suite.

**Classes:** `inference-server`, `vector-database`, `orchestrator`, `notebook-server`, `agent-runtime`, `model-registry`

---

## Roadmap

- [x] ASN-based target discovery
- [ ] Distributed scanning mode
- [ ] TUI progress dashboard
- [x] Fingerprint auto-update mechanism
- [x] Model fingerprinting (architecture, quantization, family)
- [ ] SIEM integrations (Elastic, Splunk, Loki)
- [ ] Kubernetes CRD for continuous cluster scanning

---

## License

**MIT License** — see [LICENSE](LICENSE) for details.

Copyright (c) 2026 Tuhin Kanti Ghosh

---

## Acknowledgments

- Inspired by the need for AI/ML-specific attack surface mapping
- Built with Go's standard library and `gopkg.in/yaml.v3`
- Anime banner art: *Crimson Moon Cyber Warrior* (used with permission / original artwork)

---

<p align="center">
  <sub>Argus — The many-eyed guardian of your AI infrastructure.</sub>
</p>