#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p runtime reports
docker compose -f compose.yaml up -d --build
