#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
IMAGE_TAG="${EASYTIER_BENCH_IMAGE:-easytier-e2e:local}"

if ! command -v docker >/dev/null 2>&1; then
  echo "ERROR: docker is required to run benchmarks." >&2
  exit 1
fi

if ! docker image inspect "$IMAGE_TAG" >/dev/null 2>&1; then
  echo "[run-bench] Building Docker image ${IMAGE_TAG} from ${SCRIPT_DIR}/Dockerfile ..."
  docker build -t "$IMAGE_TAG" "$SCRIPT_DIR"
fi

exec python3 "${SCRIPT_DIR}/bench.py" --image "$IMAGE_TAG" "$@"
