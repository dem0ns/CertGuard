#!/usr/bin/env bash
set -euo pipefail

echo "==> CertGuard Xcode Cloud ci_post_clone"
echo "    CI_WORKFLOW=${CI_WORKFLOW:-local}"
echo "    CI_PRIMARY_REPOSITORY_PATH=${CI_PRIMARY_REPOSITORY_PATH:-$(pwd)}"
echo "    Swift version: $(swift --version | head -n 1)"
echo "    Zero external dependencies; project is ready to build."
