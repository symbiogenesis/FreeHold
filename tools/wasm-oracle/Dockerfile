# SPDX-License-Identifier: Apache-2.0
# The host-side CertiCoq -> Wasm oracle (PLAN.md §0, M1.5):
# Gallina components exercised on a stock Wasm engine, no cross-toolchain, no
# target image, no machine model.
#
# CertiRocq and coq-wasm constrain this oracle to Rocq 9.1. The proof gate
# independently uses Rocq 9.3. The image supplies a bootstrap environment;
# the project switch below supplies the updated compiler and libraries.
#
# The image is published for linux/amd64 only, at every 9.1 tag, so on an arm64
# host this path wants emulation and the native recipe in README.md is the one
# that runs. This image exercises the Node smoke test. The native Python
# environment supplies the locked Wasmtime runner for complete vectors.
#
# The image is pinned by digest, so a tag pushed again cannot move it. Docker Hub
# gave this digest for both 9.1.1-ocaml-4.14.2-flambda and the floating
# 9.1-ocaml-4.14-flambda when read on 2026-09-30, each last pushed on 2026-08-28;
# the tag below is documentation, and the digest is what Docker pulls.
# Rechecked against the publisher and registry on 2026-10-19: both aliases and
# 9.1.1 still select this digest; no newer 9.1 release or 4.14.4 image is published.
FROM rocq/rocq-prover:9.1.1-ocaml-4.14.2-flambda@sha256:9a1e969649a3cc3c6f310d5be5a842e2187384560337c6c0807aba9f8565efba

# The base image's login shell activates its own switch and resets PATH.
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
USER root
RUN apt-get update \
    && apt-get install -y --no-install-recommends build-essential clang ccache curl xz-utils util-linux \
       ca-certificates rsync diffutils git unzip patch pkg-config m4 libgmp-dev \
    && install -d -o rocq -g rocq /home/rocq/freehold /home/rocq/oracle \
    && rm -rf /var/lib/apt/lists/*
# On a TLS-intercepting network (Cisco Umbrella here), place the proxy root CA
# beside this Dockerfile as proxy-root-ca.crt and uncomment:
# COPY wasm-oracle/proxy-root-ca.crt /usr/local/share/ca-certificates/
# RUN update-ca-certificates

USER rocq
# [Oracle bootstrap](../ci/bootstrap_oracle.py#docker) supplies the authenticated
# amd64 client, both reviewed package trees and the qualified switch export.
ARG INPUT_SHA256
ARG TOOLCHAIN_SWITCH
ARG OCAML_VERSION
ARG ORACLE_HOOK
ARG ORACLE_JOBS
WORKDIR /home/rocq/freehold
ENV OPAMROOT=/home/rocq/freehold/opam
ENV PATH=/home/rocq/freehold/bin:/usr/local/bin:/usr/bin:/bin
RUN --mount=from=oracle-inputs,source=inputs.tar,target=/tmp/inputs.tar \
    unset OPAMSWITCH OPAM_SWITCH_PREFIX OCAML_TOPLEVEL_PATH CAML_LD_LIBRARY_PATH OCAMLPATH COQPATH ROCQPATH \
    && printf '%s  /tmp/inputs.tar\n' "${INPUT_SHA256}" | sha256sum --check --strict - \
    && tar -xf /tmp/inputs.tar \
    && test "$(command -v opam)" = "$PWD/bin/opam" \
    && opam init --bare --no-setup --no-opamrc -y default "file://$PWD/repositories/default" \
    && opam repository add rocq-released "file://$PWD/repositories/rocq-released" --dont-select -y \
    && cp -R download-cache "$OPAMROOT/" \
    && diff -r --no-dereference repositories/default "$OPAMROOT/repo/default" \
    && diff -r --no-dereference repositories/rocq-released "$OPAMROOT/repo/rocq-released" \
    && rm -f "$OPAMROOT"/repo/state-*.cache \
    && if [[ -n "$ORACLE_HOOK" ]]; then \
         export OPAMJOBS="$ORACLE_JOBS" \
         && opam option --global "wrap-build-commands+=$ORACLE_HOOK" \
         && opam option --global "wrap-install-commands+=$ORACLE_HOOK"; \
       fi \
    && opam switch create "${TOOLCHAIN_SWITCH}" --empty \
       --repos=rocq-released,default --no-switch -y \
    && opam switch import --switch="${TOOLCHAIN_SWITCH}" certirocq.lock -y \
    && if [[ -n "$ORACLE_HOOK" ]]; then \
         opam option --global "wrap-build-commands-=$ORACLE_HOOK" \
         && opam option --global "wrap-install-commands-=$ORACLE_HOOK"; \
       fi \
    && opam switch set-invariant --switch="${TOOLCHAIN_SWITCH}" --no-action \
       "ocaml-base-compiler.${OCAML_VERSION}" -y
ENV OPAMSWITCH=${TOOLCHAIN_SWITCH}
ENTRYPOINT ["/home/rocq/freehold/bin/opam", "exec", "--"]

WORKDIR /home/rocq/oracle
RUN opam exec -- bash -ec 'test "$OPAM_SWITCH_PREFIX" = "$OPAMROOT/$OPAMSWITCH" && test "$(command -v rocq)" = "$OPAM_SWITCH_PREFIX/bin/rocq"'
COPY --chown=rocq:rocq wasm-oracle/demo.v wasm-oracle/run_demo.mjs wasm-oracle/node.sh ./
RUN sh node.sh --version
