#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0

set -eo pipefail

case "${1:-}" in
    image)
        echo "version=${ImageOS:-unknown}-${ImageVersion:-unknown}" >> "$GITHUB_OUTPUT"
        ;;
    recipe)
        identity=$(python3 tools/ci/bootstrap_guest.py --print-recipe-identity --toolchain sail)
        if [[ ! "$identity" =~ ^[0-9a-f]{64}$ ]]; then
            echo "::error::bootstrap printed no toolchain recipe identity: $identity"
            exit 1
        fi
        echo "identity=$identity" >> "$GITHUB_OUTPUT"
        ;;
    bootstrap)
        /usr/bin/time -f "$GUEST_TIME" timeout --kill-after=60s 120m python3 tools/ci/bootstrap_guest.py \
            --root "$HOME/freehold-guest" --install-system --toolchain sail \
            --github-env "$GITHUB_ENV" --github-path "$GITHUB_PATH" \
            2>&1 | tee "$RUNNER_TEMP/guest-bootstrap-console.log"
        ;;
    solver)
        python3 - >> "$GITHUB_OUTPUT" <<'PY'
import json
import os
from pathlib import Path

record = json.loads((Path(os.environ["VOS_LOG_DIR"]) / "bootstrap.json").read_text(encoding="utf-8"))
print(f"identity=sail-{record['sail']}-z3-{record['solver_sha256']}-{record['snapshots']['sail'][:16]}")
PY
        ;;
    *)
        echo 'Unknown Sail setup step.' >&2
        exit 2
        ;;
esac
