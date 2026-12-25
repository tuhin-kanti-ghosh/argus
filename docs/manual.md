# argus manual

## What it does

argus maps a scope (host, CIDR list, ASN, or imported engine results) to every reachable AI/ML service and reports service class, version, authentication state, exposed routes, and data-plane reachability. Output is machine-readable (JSONL/JSON) for pipeline consumption.

## Use cases

1. **Asset inventory for AI/ML exposure.** Given your own IP ranges, enumerate Ollama, vLLM, Jupyter, Qdrant, MLflow, Ray, etc. and feed findings into your CMDB or vuln tracker.
2. **Third-party / supply-chain reconnaissance.** Assess a vendor's exposed AI endpoints before integration.
3. **Red-team / bug-bounty scoping.** Identify open inference endpoints, unauthenticated vector DBs, and agent runtimes in scope.
4. **Compliance and data-exposure audits.** Detect open data-bearing routes (model lists, experiment runs, collections) and classify auth state.
5. **CI guardrails.** Run against staging to ensure no unintended AI service ships publicly.
6. **Continuous monitoring.** Schedule runs; diff findings over time to catch drift.

## Typical workflows

### 1. Single host triage

```bash
argus --host 203.0.113.10
```

Scans the default AI port set, fingerprints each open port, enumerates checks, writes JSONL to stdout.

### 2. Subnet sweep

```bash
argus --cidr-file ranges.txt --workers 16 --concurrency 8 -o sweep.jsonl
```

`ranges.txt` contains CIDRs or hosts, one per line. `--max-hosts` (default 10000) guards against accidental huge expansions; use `--force` to override.

### 3. Import from Shodan/Censys/FOFA exports

```bash
argus --from-json shodan-export.json --ports 11434,8000,8080
```

Accepts arrays of hosts or objects with `host`/`ip`/`address`/`target`.

### 4. Active validation (opt-in)

```bash
argus --host 203.0.113.10 --active --token-budget 500
```

Enables completion/embedding probes and check endpoints that mutate state. `--token-budget` caps total completion tokens and aborts active probing per host when exceeded. Loud by design — read the docs before enabling.

### 5. Exclude sensitive ranges

```bash
argus --cidr-file ranges.txt --exclude-cidr 10.0.0.0/8,172.16.0.0/12 --exclude-host bastion.example.com
```

### 6. JSON for pipelines

```bash
argus --host 203.0.113.10 --format json -o findings.json
```

### 7. Custom fingerprints

```bash
argus --host 203.0.113.10 --fingerprint-override ./my-fingerprints
```

Override directory loads after defaults, so your signatures replace or extend shipped ones. See `docs/fingerprint-schema.md`.

### 8. Passive discovery (network)

```bash
argus --asn AS64500                 # RIPE Stat prefixes, cached 24h
argus --crt-sh example.com          # crt.sh subdomains
```

Both make outbound requests to free public APIs and are off by default.

### 9. Evidence log

```bash
argus --host 203.0.113.10 --evlog run.ev.jsonl
```

Append-only JSONL of every probe, finding, and host completion. Reconstruct any score after the fact.

### 10. Resume a long scan

```bash
argus --cidr-file ranges.txt --resume scan.cp.jsonl -o out.jsonl
```

Completed hosts are recorded in the checkpoint file and skipped on re-run. Output file is still written fresh — append or merge yourself.

### 11. Enrichment (opt-in)

```bash
argus --host 203.0.113.10 --enrich-favicon --enrich-cve --cve-index data/cve-index.json
argus --host 203.0.113.10 --enrich-hf
```

Appends a `extra` object to findings: `favicon_hash`, matched `cves`, `hf` model metadata. `--enrich-hf` calls the HuggingFace API.

### 12. Formats

```bash
argus --host 203.0.113.10 --format csv -o findings.csv
argus --host 203.0.113.10 --format sarif -o findings.sarif
argus --host 203.0.113.10 --format json -o findings.json
```

`csv` and `sarif` require `-o`. SARIF maps confidence to level (`certain`→error, `likely`→warning, else note).

### 13. Deep model fingerprinting

```bash
argus --host 203.0.113.10 --active --deep --token-budget 1000
```

Adds runtime classification from `/metrics`, error-prose, `system_fingerprint`, stop-token leakage, and tokenizer canary.

### 14. Config file

```yaml
# .argus.yaml
ports: "11434,8000,8080"
workers: 16
timeout: 8
active: false
```

```bash
argus --config .argus.yaml --host 203.0.113.10
```

CLI flags override config values.

### 15. Update fingerprints

```bash
argus --update-fingerprints --fingerprint-repo tuhin/argus --fingerprint-ref main
```

## Reading the output

- `confidence`: `certain`, `likely`, or `possible`. Filter on this when ranking thousands of hosts.
- `score`: 0-100, capped.
- `auth_state`: `open`, `open-but-empty`, `key-required`, `basic-auth`, `redirect-to-login`, `unknown`.
- `routes`: enumerated paths with status, content-type, `real_data` flag.
- `evidence`: every matched matcher with weight and snippet — the audit trail.
- `checks`: read-only (or active) validation results.
- `runtime`, `system_fingerprint`, `tokenizer_family`, `stop_tokens`, `error_prose`: model/runtime fingerprinting results.
- `extra`: enrichment output (`favicon_hash`, `cves`, `hf`).

A finding is only emitted when `score >= threshold` and at least two distinct probes matched. Precision over recall.

## Safety and scope

- Read-only by default. `--active` is required for completion/embedding probes.
- Scope safety: `--exclude-cidr`, `--exclude-host`, `--max-hosts` hard cap, refuses to start above the cap without `--force`.
- Never scan a port twice per host.
- Rate control: per-host concurrency (default 4), global host workers, backoff after 3 consecutive timeouts.
- Keep every paid/passive source behind a flag; the tool runs fully offline by default.

## Non-goals (v0.1)

- Exploitation (detection and read-only validation only).
- GUI (TUI progress only).
- Browser rendering (HTTP only; JS-required apps are noted in findings).
- Distributed scanning.

## Lab

`lab/docker-compose.yml` brings up Ollama, Qdrant, Chroma, MinIO, Jupyter, MLflow, and an nginx control. Use it to validate fingerprints before contributing.