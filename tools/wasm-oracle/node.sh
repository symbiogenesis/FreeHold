#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Run the Wasm oracle with a verified, versioned Node installation, leaving the
# system runtime alone. Arguments are passed directly to Node.
set -eu

node_version=26.15.1
case "$(uname -s):$(uname -m)" in
    Linux:aarch64|Linux:arm64)
        node_arch=arm64
        node_sha=47740c479c839dec174bfffccda8207540211c4d33031759fa168472f2fa6420
        binary_sha=62ef2e996f2243b00e542354359321a1fad6325906847ae49f6df1db3c2b5f5b
        ;;
    Linux:x86_64|Linux:amd64)
        node_arch=x64
        node_sha=382e7f8a496c242fcfa2063d23d7904cb5b0629a6cb059e26548f047511e41ae
        binary_sha=6ed25b3b5f44fc7cc4802bd4e71535b0a55a0b693f4d60c7f134b0ee06042a33
        ;;
    *)
        echo 'The oracle Node runtime supports Linux x64 and arm64.' >&2
        exit 1
        ;;
esac

# Checksums are from https://nodejs.org/dist/v26.15.1/SHASUMS256.txt.
node_name="node-v${node_version}-linux-${node_arch}"
node_root=${NODE_TOOLCHAIN_ROOT:-"${HOME}/build/toolchains"}
mkdir -p -- "$node_root"
node_root=$(cd "$node_root" && pwd -P)
node_prefix="$node_root/$node_name"

# The second digest covers bin/node extracted from that exact verified archive.
# Check it before asking even a previously installed executable for its version.
verify_node() {
    if [ ! -f "$1" ] || [ -L "$1" ] || [ ! -x "$1" ] ||
        [ "$(sha256sum < "$1")" != "$binary_sha  -" ]; then
        echo "Unexpected Node executable at $1; inspect it before retrying." >&2
        return 1
    fi
}

# The per-edition lock covers download and publication. A second invocation sees
# either a complete installation or waits; interruption leaves no partial prefix.
(
    flock -x 9
    if [ ! -x "$node_prefix/bin/node" ]; then
        if [ -e "$node_prefix" ]; then
            echo "Incomplete Node installation at $node_prefix; inspect it before retrying." >&2
            exit 1
        fi
        node_stage=$(mktemp -d "$node_root/.${node_name}.XXXXXX")
        trap 'rm -rf -- "$node_stage"' 0
        trap 'exit 1' HUP INT TERM
        echo "Installing Node.js v$node_version ($node_arch) in $node_prefix" >&2
        curl --fail --silent --show-error --location --retry 3 \
            --output "$node_stage/archive.tar.xz" \
            "https://nodejs.org/dist/v${node_version}/${node_name}.tar.xz"
        printf '%s  %s\n' "$node_sha" "$node_stage/archive.tar.xz" | sha256sum --check --status
        tar -xJf "$node_stage/archive.tar.xz" -C "$node_stage"
        verify_node "$node_stage/$node_name/bin/node"
        mv -- "$node_stage/$node_name" "$node_prefix"
    fi
    verify_node "$node_prefix/bin/node"
    if [ "$("$node_prefix/bin/node" --version)" != "v$node_version" ]; then
        echo "Unexpected Node version at $node_prefix; inspect it before retrying." >&2
        exit 1
    fi
) 9>"$node_root/.${node_name}.lock"

exec "$node_prefix/bin/node" "$@"
