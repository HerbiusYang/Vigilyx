#!/usr/bin/env bash
set -euo pipefail

# RUSTSEC-2023-0071 was removed from the JWT lock graph by using jsonwebtoken's
# aws-lc-rs backend. Fail if a future dependency change silently
# reintroduces the affected RSA line.
if grep -qE '^name = "rsa"$' Cargo.lock; then
  echo "RustSec guard failed: rsa has re-entered Cargo.lock" >&2
  exit 1
fi

# SQLx 0.9.1 resolves libsqlite3-sys 0.40.0 (patched for RUSTSEC-2026-0459), so
# no advisory exceptions are needed.
cargo audit
