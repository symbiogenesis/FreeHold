#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
set -eu

tool=$1
shift
case "$tool" in
    clang-format) exec "${UV_PROJECT_ENVIRONMENT:?}/bin/clang-format" -i -style=file "$@" ;;
    typos)
        "${UV_PROJECT_ENVIRONMENT:?}/bin/typos" --config model/.typos.toml --force-exclude "$@" || {
            status=$?
            # Only spelling findings are advisory.
            if [ "$status" -ne 2 ]; then
                exit "$status"
            fi
        } ;;
    *) exit 1 ;;
esac
