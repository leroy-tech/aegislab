# Isolated Engine Worker Environments

All five Version 1 external engines have dedicated, isolated container blueprints and pinned dependency manifests (source-validated only; Docker is unavailable inside AI Studio):

- **Gateway**: `Dockerfile.gateway` + `requirements-gateway.txt` (Python 3.12)
- **Promptfoo**: `Dockerfile.promptfoo` + `package-promptfoo.json` (Node.js 22)
- **garak**: `Dockerfile.garak` + `requirements-garak.txt` (Python 3.12)
- **PyRIT**: `Dockerfile.pyrit` + `requirements-pyrit.txt` (Python 3.12)
- **DeepEval**: `Dockerfile.deepeval` + `requirements-deepeval.txt` (Python 3.12)
- **Giskard**: `Dockerfile.giskard` + `requirements-giskard.txt` (Python 3.12)

Each worker runs in its own container as non-root user `aegis`, with a read-only root filesystem, restricted `/tmp` tmpfs, resource limits, healthcheck, and `AEGISLAB_WORKER_TOKEN` bearer authentication. See `../NETWORK_SECURITY.md` for egress proxy and allowlisting design.
