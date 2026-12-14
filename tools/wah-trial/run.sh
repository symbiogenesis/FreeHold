#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# One offline Linux host comparison. Keep the external header out of the tree.
set -eu
if [ "$#" -ne 1 ]; then
    echo "usage: sh $0 /path/to/wah.h" >&2
    exit 2
fi

work=$(mktemp -d /tmp/freehold-wah.XXXXXXXX)
trap 'rm -f -- "$work/wah.h" "$work/resume"; rmdir -- "$work"' EXIT
cp -- "$1" "$work/wah.h"
digest=ff300f4cc8b9f008f3fa0760ec401487ffbb775f6c7c8298d0c54857bda16357
printf '%s  %s\n' "$digest" "$work/wah.h" | sha256sum --check --status || {
    echo "WAH header digest mismatch" >&2
    exit 1
}
# Prevent ambient include paths from shadowing the verified copy.
unset CPATH C_INCLUDE_PATH
"${CC:-cc}" -std=c17 -Wall -Wextra -Wstrict-prototypes -Werror \
    -fsanitize=address,undefined -fno-sanitize-recover=all \
    -isystem "$work" "$(dirname "$0")/resume.c" -lm -o "$work/resume"
"$work/resume"
