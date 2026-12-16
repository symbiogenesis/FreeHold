#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0

set -euo pipefail

if [ "$#" -ne 1 ]; then
    echo "Usage: bash replay_sail.sh NATIVE_LANE_DIRECTORY < vectors.txt" >&2
    exit 2
fi

source_dir=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
runtime=$(sail --dir)/lib
mkdir -p -- "$1"
cd -- "$1"

sail --strict-var --strict-bitvector --strict-exponentials --no-memo-z3 \
    -c --c-no-main --c-no-mangle --c-preserve check_dictionary_vector \
    -o decode_sail "$source_dir/decode.sail" "$source_dir/test_decode.sail"

cc -std=c17 -Wall -Wextra -Werror -Wstrict-prototypes -I. -isystem "$runtime" \
    -c "$source_dir/replay_sail.c" -o replay_sail.o
cc -O2 -I "$runtime" decode_sail.c replay_sail.o \
    "$runtime/sail.c" "$runtime/rts.c" "$runtime/elf.c" \
    "$runtime/sail_config.c" "$runtime/sail_failure.c" "$runtime/cJSON.c" \
    -lgmp -lm -o replay_sail
./replay_sail
