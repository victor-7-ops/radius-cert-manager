#!/usr/bin/env bash
# Wraps `docker compose build` so GIT_SHA is never forgotten -- it's
# been missed twice by hand (2026-12-10, 2026-12-11), each time leaving
# the running image's /health reporting GIT_SHA=unknown instead of the
# real SHA it's actually running.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
GIT_SHA=$(git rev-parse HEAD) docker compose build certmanager
