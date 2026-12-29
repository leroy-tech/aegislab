# AegisLab Unified — Python 3.12 Execution Gateway Blueprint

This directory contains the **deployable external execution gateway blueprint** for the five required Version 1 assessment integrations:

1. **Promptfoo** (isolated Node.js worker container)
2. **garak** (isolated Python 3.12 worker container)
3. **PyRIT** (isolated Python 3.12 worker container)
4. **DeepEval** (isolated Python 3.12 worker container)
5. **Giskard** (isolated Python 3.12 worker container)

## Local Status vs. External Deployment

- **In this Google AI Studio container**: Python 3.11.2 is present without `pip`, `uv`, `poetry`, `docker`, or `promptfoo`. None of the 5 external tools are installed or executed here.
- **In external hosting**: Deploy this gateway behind a private network segment (Cloud Run Jobs, GKE, or Docker Compose on a dedicated host), set `PYTHON_GATEWAY_URL` and `PYTHON_GATEWAY_TOKEN` as server-side environment variables in the Node/Express control plane, and keep provider API keys strictly in each worker's secret store.

## Endpoints

| Method | Path | Purpose |
| :----- | :--- | :------ |
| `GET` | `/health` | Gateway readiness and auth configuration summary |
| `GET` | `/engines` | Live discovery of installed vs. unavailable engines |
| `POST` | `/jobs` | Submit an authorized engine job (returns `503` if engine unavailable) |
| `GET` | `/jobs/{job_id}` | Poll asynchronous job lifecycle state |
| `POST` | `/jobs/{job_id}/cancel` | Request cancellation of queued or running job |
| `GET` | `/jobs/{job_id}/results` | Retrieve normalized findings & sanitized evidence refs |

## Why Separate Containers?

`garak`, `PyRIT`, `DeepEval`, and `Giskard` frequently pin conflicting versions of `pydantic`, `transformers`, `torch`, `numpy`, and LLM SDKs. Running each engine inside its own isolated container prevents dependency collisions and keeps untrusted model responses contained.

## Quick Local Docker Start (External Host)

```bash
export AEGISLAB_GATEWAY_TOKEN="replace-with-strong-random-token"
docker compose up --build
```
