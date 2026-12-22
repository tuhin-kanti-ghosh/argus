# Fingerprint schema

A fingerprint is a YAML document. Minimal example (Ollama):

```yaml
id: ollama
name: Ollama
class: inference-server
vendor: ollama
threshold: 60
certain: 100
probes:
  - method: GET
    path: /
    safe_probe: true
    matchers:
      - type: body-contains
        value: "Ollama is running"
        weight: 70
negatives:
  - type: body-contains
    value: "<html"
    weight: -15
checks:
  - path: /api/tags
    risk: low
    describe: installed model inventory
```

## Fields

- `id`: unique slug
- `name`: display name
- `class`: service class (inference-server, vector-database, orchestrator, notebook-server, agent-runtime, model-registry)
- `vendor`: optional
- `threshold`: minimum score to emit
- `certain` (or `certain_threshold`): score for "certain" confidence
- `probes`: list of HTTP probes
- `negatives`: matchers that subtract weight
- `checks`: routes to enumerate after classification
- `variants`: optional hints

## Probe fields

method, path, headers, body, follow_redirects, max_body_bytes (default 8192), timeout, safe_probe (bool), matchers.

## Matcher types

header, body-contains, body-regex, status, json-path, tls-san, favicon-hash, title. Each carries `weight` (int, negative allowed) and optional `capture`.

## Rules

- Emit only when score >= threshold AND at least 2 distinct probes matched.
- Score capped at 100.
- A fingerprint ships only with a passing fixture test in testdata/positive and a clean run against testdata/negative.