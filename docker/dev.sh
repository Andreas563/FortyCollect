#!/bin/sh
# Run a command in the build container: docker/dev.sh cargo test -p forty-core
set -eu
cd "$(dirname "$0")/.."
docker image inspect fortycollect-dev >/dev/null 2>&1 || docker build -t fortycollect-dev -f docker/dev.Dockerfile docker
exec docker run --rm -v "$PWD:/src" -v fortycollect-dev-target:/target -v fortycollect-dev-cargo:/usr/local/cargo/registry \
  -v fortycollect-dev-node:/src/node_modules -e CARGO_TARGET_DIR=/target -w /src fortycollect-dev "$@"
