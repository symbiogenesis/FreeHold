# SPDX-License-Identifier: Apache-2.0
"""Inventory exact dependency identities and optionally query the OSV advisory service."""

import argparse
import json
import platform
import re
import subprocess
import sys
import tomllib
import urllib.request
from collections import defaultdict
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import gitfanout_bootstrap
from vos import (
    arenaplan_pin,
    assembly_sources,
    compiler_component,
    corpus,
    devtools,
    model_dependencies,
    opam_client,
    openssl,
    receipts,
)
from vos.cli import release, rtl
from vos.jsonutil import unique_object

type Identity = tuple[str, str, str]
type Inventory = dict[Identity, set[str]]

_OSV = "https://api.osv.dev/v1/querybatch"
_COMMIT = re.compile(r"[0-9a-f]{40}")
_OPAM_LOCKS = ("sail", "proof-gate", "rocq", "quickchick", "certirocq", "rupicola", "contained-compiler")
_CARGO_LOCKS = ("tools/sail-isla/driver/Cargo.lock", "tools/sail-isla/isla.Cargo.lock",
                "tools/memory-planner/idealloc.Cargo.lock")
_PIP_LOCKS = ("tools/z3-requirements.txt",)
# The release tag spellings correspond to the reviewed download recipes.
_RELEASES = {
    ("tools/ci/actionlint.sh", "actionlint_version"): ("rhysd/actionlint", "v"),
    ("tools/ci/model_hooks.py", "OXFMT_VERSION"): ("oxc-project/oxc", "oxfmt_v"),
    ("tools/ci/shellcheck.py", "SHELLCHECK_VERSION"): ("koalaman/shellcheck", "v"),
    ("tools/vos/markdownlint.py", "VERSION"): ("rvben/rumdl", "v"),
    ("tools/vos/lychee.py", "VERSION"): ("lycheeverse/lychee", "lychee-v"),
    ("tools/vos/opam_client.py", "OPAM_VERSION"): ("ocaml/opam", ""),
    ("tools/pyproject.toml", "tool.uv.required-version"): ("astral-sh/uv", ""),
    ("tools/pyproject.toml", "project.requires-python"): ("python/cpython", "v"),
    ("tools/wasm-oracle/node.sh", "node_version"): ("nodejs/node", "v"),
}
# These upstream commits describe only the base of each locally curated tree.
_VENDORED = {
    "model/dependencies/elfio": "660e90514a2e80fba1c55f2cee07bbeda3d1c601",
    "model/dependencies/softfloat": "c7108fe3ed4138751b141840b1cc359af0f1d445",
}


def collect(root: Path, *, runner_packages: bool = False) -> tuple[Inventory, dict[str, str]]:
    """Read live lock owners; evidence snapshots and local private source stay out of scope."""
    selected: Inventory = defaultdict(set)
    gaps: dict[str, str] = {}

    def version(ecosystem: str, name: str, value: str, owner: str) -> None:
        if not all(isinstance(item, str) and item for item in (name, value)):
            raise ValueError(f"{owner}: incomplete package identity")
        selected[ecosystem, name, value].add(owner)

    def commit(value: str, owner: str) -> None:
        if not _COMMIT.fullmatch(value):
            raise ValueError(f"{owner}: missing full commit identity")
        selected["commit", "", value].add(owner)

    owner = "tools/uv.lock"
    uv = tomllib.loads((root / owner).read_text(encoding="utf-8"))["package"]
    for row in uv:
        if "registry" in row["source"]:
            version("PyPI", row["name"], row["version"], owner)
        elif row["source"] != {"virtual": "."}:
            gaps[f"{owner}: {row['name']}"] = "non-registry Python source needs an advisory identity"
    for owner in _PIP_LOCKS:
        text = (root / owner).read_text(encoding="utf-8").replace("\\\n", " ")
        for line in (line for line in text.splitlines() if line.strip() and not line.startswith("#")):
            pin = re.fullmatch(r"\s*([\w.-]+)==([^\s]+)(?:\s+--hash=sha256:[0-9a-f]{64})+\s*", line)
            if pin is None:
                raise ValueError(f"{owner}: expected a hash-pinned Python requirement")
            version("PyPI", pin[1], pin[2], owner)

    for owner in _CARGO_LOCKS:
        for row in tomllib.loads((root / owner).read_text(encoding="utf-8"))["package"]:
            source = row.get("source", "")
            if source == "registry+https://github.com/rust-lang/crates.io-index":
                version("crates.io", row["name"], row["version"], owner)
            elif source.startswith("git+"):
                commit(urlsplit(source).fragment, owner)
            else:
                gaps[f"{owner}: {row['name']}"] = "workspace or non-crates.io member; inspect its source pin"

    for lock in _OPAM_LOCKS:
        owner = f"tools/opam/{lock}.lock"
        text = (root / owner).read_text(encoding="utf-8")
        for package in compiler_component.installed(text):
            name, _, value = package.partition(".")
            version("opam", name, value, owner)
        for sha in re.findall(r'"git\+https://[^"\n]+#([0-9a-f]{40})"', text):
            commit(sha, owner)

    index = corpus.read_index(root)
    for owner, sha in index.gitlinks.items():
        commit(sha, owner)

    document = devtools.read(root, index.indexed)
    if findings := devtools.review_findings(root, index.indexed, document):
        raise ValueError("unverified development tool identities: " + "; ".join(findings))
    for action in document.actions:
        commit(action.commit, f"{devtools.DATA}: action {action.repository}")
    remaining = set(_RELEASES)
    for review in document.reviews:
        for site in review.owners:
            key = (site.path, site.key)
            if key in _RELEASES:
                repository, prefix = _RELEASES[key]
                edition, = review.reviewed
                version("GIT", f"https://github.com/{repository}.git", prefix + edition, site.path)
                remaining.discard(key)
            elif site.kind == "pre-commit-rev":
                revision, = review.reviewed
                commit(revision, f"{site.path}: {site.key}")
            elif key == ("tools/ci/model_hooks.py", "OXFMT_REVISION"):
                revision, = review.reviewed
                commit(revision, site.path)
            elif key == ("tools/ci/model_hook_comparison.py", "PRETTIER_VERSION"):
                edition, = review.reviewed
                version("npm", "prettier", edition, site.path)
    if remaining:
        raise ValueError(f"missing reviewed tool editions: {sorted(remaining)}")
    for name, metadata in opam_client.FROZEN_REPOSITORIES.items():
        commit(metadata.revision, f"tools/vos/opam_client.py: {name}")
    for directory, revision in _VENDORED.items():
        manifest = receipts.inputs(root, directory)
        content = receipts.digest_bytes(json.dumps(manifest, sort_keys=True).encode())
        commit(revision, f"{directory} (upstream base, local manifest sha256:{content})")
        gaps[directory] = "upstream query excludes local changes and packaging, which need separate review"

    for archive in model_dependencies.dependencies(root / "model"):
        owner = f"model archive: {archive.name} ({archive.algorithm}:{archive.digest})"
        ref = urlsplit(archive.url).path.rsplit("/", 1)[-1]
        if _COMMIT.fullmatch(ref):
            commit(ref, owner)
            continue
        tag = re.fullmatch(r"https://github\.com/([^/]+/[^/]+)/(?:archive/refs/tags/([^/]+)\.tar\.gz|"
                           r"releases/download/([^/]+)/[^/]+)", archive.url)
        if tag is None:
            gaps[owner] = "verified archive has a tag or release URL; review its upstream advisory feed"
        else:
            version("GIT", f"https://github.com/{tag[1]}.git", tag[2] or tag[3], owner)

    planner = arenaplan_pin.read(root)
    commit(planner.revision, arenaplan_pin.MANIFEST)
    commit(planner.proof_revision, arenaplan_pin.MANIFEST)
    commit(gitfanout_bootstrap.read(root)[0], "tools/gitfanout-pin.json")
    commit(assembly_sources.pin.verify(root / "tools"), assembly_sources.PIN)
    commit(release.CYCLONEDX_REVISION, "tools/vos/cli/release.py")
    commit(openssl.REVISION, "tools/vos/openssl.py")
    commit(openssl.CANDIDATE_REVISION, "tools/vos/openssl.py (qualification candidate)")
    commit(rtl.VERILATOR_TAGS[rtl.VERILATOR_PIN][1], "tools/vos/cli/rtl.py")
    gaps["source-built tools"] = "review non-registry components and local patches against upstream feeds"
    if runner_packages:
        installed, missing = _ubuntu_packages()
        for (ecosystem, name, value), owners in installed.items():
            selected[ecosystem, name, value].update(owners)
        gaps.update(missing)
    else:
        gaps["runner packages"] = "installed Ubuntu source package versions were outside this inventory"
    return selected, gaps


def _ubuntu_packages() -> tuple[Inventory, dict[str, str]]:
    from ci import bootstrap_guest

    try:
        distro = platform.freedesktop_os_release()
    except OSError:
        distro = {}
    release = distro.get("VERSION_ID")
    if distro.get("ID") != "ubuntu" or release is None or not release:
        return {}, {"runner packages": "requires an identifiable Ubuntu runner"}
    names = bootstrap_guest.packages(bootstrap_guest.TOOLCHAINS)
    done = subprocess.run(["dpkg-query", "-W", "-f=${Package}\t${source:Package}\t${source:Version}\t${Status}\n",
                           *names], capture_output=True, text=True, check=False, timeout=30)
    if done.returncode not in {0, 1}:
        raise ValueError(f"unable to inventory Ubuntu runner packages: dpkg-query exited {done.returncode}")
    found: Inventory = defaultdict(set)
    missing = dict.fromkeys(names, "build dependency absent from this audit runner")
    for line in done.stdout.splitlines():
        parts = line.split("\t")
        if len(parts) != 4 or parts[0] not in names:
            raise ValueError("malformed Ubuntu package inventory")
        package, source, version, status = parts
        if status == "install ok installed":
            if not source or not version:
                raise ValueError(f"{package}: missing Ubuntu source package identity")
            found[f"Ubuntu:{release}", source, version].add(f"runner: {package}")
            missing.pop(package, None)
    return found, {f"runner: {name}": details for name, details in missing.items()}


def query_osv(queries: list[dict[str, Any]]) -> object:
    request = urllib.request.Request(_OSV, data=json.dumps({"queries": queries}).encode(),
                                     headers={"Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(request, timeout=60) as reply:  # noqa: S310
        return json.load(reply, object_pairs_hook=unique_object)


def advisories(identities: Iterable[Identity], query: Callable[[list[dict[str, Any]]], object],
               ) -> dict[Identity, list[str]]:
    found: dict[Identity, list[str]] = {identity: [] for identity in sorted(identities)}
    pending = []
    for identity in found:
        ecosystem, name, value = identity
        request = ({"commit": value} if ecosystem == "commit" else
                   {"package": {"ecosystem": ecosystem, "name": name}, "version": value})
        pending.append((identity, request))
    seen: set[tuple[Identity, str]] = set()
    while pending:
        batch, pending = pending[:100], pending[100:]
        response = query([request for _, request in batch])
        if not isinstance(response, dict) or not isinstance(results := response.get("results"), list):
            raise TypeError("OSV did not return a results list")
        if len(results) != len(batch):
            raise ValueError("OSV result population differs from its query")
        for (identity, request), result in zip(batch, results, strict=True):
            if not isinstance(result, dict) or not isinstance(rows := result.get("vulns", []), list):
                raise TypeError("malformed OSV result")
            for row in rows:
                if not isinstance(row, dict) or not isinstance(vulnerability := row.get("id"), str) or not vulnerability:
                    raise ValueError("OSV result has no advisory ID")
                found[identity].append(vulnerability)
            token = result.get("next_page_token")
            if token is not None:
                if not isinstance(token, str) or not token or (identity, token) in seen:
                    raise ValueError("invalid or repeated OSV continuation token")
                seen.add((identity, token))
                pending.append((identity, {**request, "page_token": token}))
    return {identity: sorted(set(items)) for identity, items in found.items()}


def _report(root: Path, args: argparse.Namespace) -> tuple[int, int, int]:
    selected, gaps = collect(root, runner_packages=args.runner_packages)
    revision = subprocess.check_output(["git", "-C", str(root), "rev-parse", "HEAD"],
                                       timeout=30, text=True).strip()
    if not _COMMIT.fullmatch(revision):
        raise ValueError("cannot bind advisory report to the checkout revision")
    results = advisories(selected, query_osv) if args.query else {}
    rows = [{"ecosystem": ecosystem, "name": name, "version_or_commit": value,
             "owners": sorted(owners), "advisories": results.get((ecosystem, name, value))}
            for (ecosystem, name, value), owners in sorted(selected.items())]
    args.out.parent.mkdir(parents=True, exist_ok=True)
    receipts.write(args.out, {"schema": 1, "status": "queried" if args.query else "inventory_only",
                              "revision": revision, "identities": rows, "coverage_gaps": gaps})
    return len(rows), sum(bool(items) for items in results.values()), len(gaps)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="run.py dependency-audit", description=__doc__)
    parser.add_argument("--out", metavar="FILE", required=True, type=Path, help="report JSON path")
    parser.add_argument("--query", action="store_true", help="send exact identities to the OSV advisory service")
    parser.add_argument("--runner-packages", action="store_true", help="include selected installed Ubuntu packages")
    args = parser.parse_args(argv)
    try:
        rows, affected, gaps = _report(corpus.find_root(), args)
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError, KeyError, TypeError) as exc:
        print(f"dependency audit failed: {exc}", file=sys.stderr)
        return 1
    verdict = f"{affected} with reported advisories" if args.query else "inventory only"
    print(f"{rows} identities, {verdict}, {gaps} coverage gaps; see {args.out}")
    return 0
