#!/usr/bin/env bash
set -e
cd "$(dirname "$0")"
export PYTHONUNBUFFERED=1
# Set 4D_OVERRIDE_TOKEN in your environment if operator overrides are needed.
# If unset, administrative override endpoints remain disabled (HTTP 503).
exec .venv/bin/python main.py
