#!/bin/sh
# Build and run the end-to-end test. Screenshots end up in tests/e2e/out.
set -eu
cd "$(dirname "$0")"
mkdir -p out && chmod 777 out
trap 'docker compose down -v --remove-orphans >/dev/null 2>&1' EXIT
docker compose build --quiet
docker compose run --rm browser
