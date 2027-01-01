# SPDX-License-Identifier: Apache-2.0
"""Reviewed opam client release, root format, and repository initialization.

[Guest bootstrap](../ci/bootstrap_guest.py) and [developer provisioning](cli/provision.py)
share the client release and root format. Guest CI, instrument qualification
and the Wasm oracle use locally materialized reviewed package metadata revisions.
"""

import hashlib
import re
import subprocess
import tarfile
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from itertools import zip_longest
from pathlib import Path, PurePosixPath
from tempfile import TemporaryDirectory

from vos import receipts

OPAM_VERSION = "2.6.1"

# Root format (`opam-root-version`) written by the reviewed client.
OPAM_ROOT_FORMAT = "2.6"

# Per-architecture release asset suffix and reviewed SHA-256 digest (`THIRD-PARTY.md`).
OPAM_HASHES: dict[str, tuple[str, str]] = {
    "aarch64": ("arm64", "8b24ef2f3f44a31763f54878454fb52afa1f2db7e00abed58b8d4e7ee7e290a6"),
    "x86_64": ("x86_64", "b533d393a6967150d6ef41cb3d71e147e93ecbabeb59e921aa412c0ae79ebe3d"),
}

# Repositories configured on root initialization (`default` selected, others `--dont-select`).
OPAM_REPOSITORIES: tuple[tuple[str, str], ...] = (
    ("default", "https://opam.ocaml.org"),
    ("rocq-released", "https://rocq-prover.org/opam/released"),
)

@dataclass(frozen=True)
class FrozenRepository:
    project: str
    revision: str
    archive_sha256: str
    metadata_sha256: str
    subdirectory: str = ""

    @property
    def url(self) -> str:
        return f"https://codeload.github.com/{self.project}/tar.gz/{self.revision}"

    @property
    def prefix(self) -> str:
        root = f"{self.project.split('/')[1]}-{self.revision}"
        return f"{root}/{self.subdirectory}" if self.subdirectory else root


# Guest CI imports qualified lock versions against the exact metadata reviewed for Q45.
# The archive and materialized metadata identities bind independent representations.
FROZEN_REPOSITORIES: dict[str, FrozenRepository] = {
    "default": FrozenRepository(
        "ocaml/opam-repository", "1fe9e288c5c3fbd89a8905c750758d4cdda6ac06",
        "9bbe72a7ccf5b581385fc67b3affbb48fcd202df175356de7ac8a26b2338a058",
        "bc059b9c6e6711166c2b7cec9ef11dece01a666d303abc0edbff353273dadf1a",
    ),
    "rocq-released": FrozenRepository(
        "rocq-prover/opam", "39ff49be3a18fbb4e1b482004f793b3d7c026a0d",
        "ab705b875d930a15d02856e43bd8c94fbee2e0f2a6cd08e803a9245f179c1036",
        "f67b99ebf36675ab7931db1a7a377948827d747c7c4b55ac96bb65db538f5bfa",
        "released",
    ),
}

ROCQ_REPOSITORIES = ("default", "rocq-released")


type RepositoryURLs = tuple[tuple[str, str], ...]


def create_route(repositories: RepositoryURLs) -> tuple[tuple[str, ...], ...]:
    """The commands that initialize an opam root at OPAMROOT."""
    return (
        ("opam", "init", "--bare", "--no-setup", "--no-opamrc", "-y", *repositories[0]),
        *(("opam", "repository", "add", name, url, "--dont-select", "-y")
          for name, url in repositories[1:]),
    )


CREATE_ROOT = create_route(OPAM_REPOSITORIES)

# Debian/Ubuntu packages required on PATH/system before running `CREATE_ROOT`.
ROOT_PREREQUISITES: tuple[str, ...] = ("bubblewrap", "ca-certificates", "curl", "tar", "unzip")

# The guest and qualification jobs build native code and read Git sources.
NATIVE_PACKAGES = ("build-essential", "git")
# Private switches use rsync for local metadata, patch for source changes,
# m4 for findlib and pkg-config and GMP for Zarith.
SWITCH_PACKAGES = (*ROOT_PREREQUISITES, "rsync", "patch", "pkg-config", "m4", "libgmp-dev")

_CONFIGURED_RE = re.compile(r'"([^"\r\n]+)"\s*\{\s*"([^"\r\n]+)"')
_STAMP_RE = re.compile(r'(?m)^stamp:\s*"([^"\r\n]*)"')
_FORMAT_RE = re.compile(r'(?m)^opam-root-version:\s*"([^"\r\n]*)"')


def missing_packages(packages: Sequence[str]) -> list[str]:
    """Query dpkg once. Exit 1 allows missing names, and multiarch matches are ambiguous."""
    done = subprocess.run(("dpkg-query", "-W", "-f=${Package}\t${Status}\n", *packages),
                          capture_output=True, text=True, check=False, timeout=60,
                          stdin=subprocess.DEVNULL)
    if done.returncode not in (0, 1):
        done.check_returncode()
    statuses: dict[str, list[str]] = {}
    for line in done.stdout.splitlines():
        name, separator, status = line.partition("\t")
        if not separator:
            raise ValueError(f"unrecognized dpkg-query output: {line!r}")
        statuses.setdefault(name, []).append(status)
    return [name for name in packages if statuses.get(name) != ["install ok installed"]]


def release_url(architecture: str) -> str:
    """Return the GitHub release URL for the reviewed opam binary on `architecture`."""
    return (f"https://github.com/ocaml/opam/releases/download/{OPAM_VERSION}/"
            f"opam-{OPAM_VERSION}-{architecture}-linux")


def install(destination: Path, machine: str) -> None:
    """Download, SHA-256-verify, and mark executable the reviewed opam binary for `machine`."""
    if machine not in OPAM_HASHES:
        raise ValueError(f"no reviewed opam binary for {machine}")
    if destination.is_symlink() or destination.parent.is_symlink():
        raise ValueError(f"{destination}: refusing an indirect opam installation")
    architecture, expected = OPAM_HASHES[machine]
    receipts.download(release_url(architecture), destination, expected)
    destination.chmod(0o755)


def root_format(root: Path) -> str:
    """Read `opam-root-version` from `<root>/config` (or `""` if absent/unreadable)."""
    try:
        found = _FORMAT_RE.search((root / "config").read_text(encoding="utf-8"))
    except OSError:
        return ""
    return str(found.group(1)) if found else ""


def root_exists(root: Path) -> bool:
    """Return True if `<root>/config` exists."""
    return (root / "config").is_file()


_RUN_RE = re.compile(r"([^0-9]*)([0-9]*)")


def _weight(char: str) -> int:
    """Return the Debian version-ordering weight for a non-digit character."""
    if char == "~":
        return -1
    if "A" <= char <= "Z" or "a" <= char <= "z":
        return ord(char)
    return 0x100 + ord(char)


def _compare_text(x: str, y: str) -> int:
    """Compare non-digit runs `x` and `y` under Debian version ordering (-1, 0, or 1)."""
    a, b = [*map(_weight, x), 0], [*map(_weight, y), 0]
    return (a > b) - (a < b)


def _compare_number(x: str, y: str) -> int:
    """Compare ASCII digit runs `x` and `y` numerically (-1, 0, or 1), with `""` as 0."""
    a, b = x.lstrip("0"), y.lstrip("0")
    return ((len(a), a) > (len(b), b)) - ((len(a), a) < (len(b), b))


def _compare_part(x: str, y: str) -> int:
    """Compare version components `x` and `y` across alternating non-digit and digit runs."""
    for (x_text, x_digits), (y_text, y_digits) in zip_longest(
            _RUN_RE.findall(x), _RUN_RE.findall(y), fillvalue=("", "")):
        if order := _compare_text(x_text, y_text) or _compare_number(x_digits, y_digits):
            return order
    return 0


def _components(version: str) -> tuple[str, str]:
    """Split `version` at the last `-` into `(upstream, revision)`."""
    upstream, hyphen, revision = version.rpartition("-")
    return (upstream, revision) if hyphen else (version, "")


def compare_versions(x: str, y: str) -> int:
    """Compare version strings `x` and `y` using opam/Debian Policy 5.6.12 ordering (-1, 0, 1)."""
    for x_part, y_part in zip(_components(x), _components(y), strict=True):
        if order := _compare_part(x_part, y_part):
            return order
    return 0


def newer_than_reviewed(fmt: str) -> bool:
    """Return True if root format `fmt` is newer than `OPAM_ROOT_FORMAT`."""
    return bool(fmt) and compare_versions(fmt, OPAM_ROOT_FORMAT) > 0


def older_than_reviewed(fmt: str) -> bool:
    """Return True if root format `fmt` is older than `OPAM_ROOT_FORMAT`."""
    return bool(fmt) and compare_versions(fmt, OPAM_ROOT_FORMAT) < 0


def root_gaps(root: Path, expected: RepositoryURLs | None = None) -> list[str]:
    """List format, repository, or metadata-stamp gaps in an existing opam root."""
    urls = OPAM_REPOSITORIES if expected is None else expected
    fmt = root_format(root)
    gaps: list[str] = []
    if not fmt:
        gaps.append("states no format")
    elif newer_than_reviewed(fmt):
        gaps.append(f"is in format {fmt}, newer than the reviewed client's "
                    f"{OPAM_ROOT_FORMAT}, which refuses to write to it")
    found = repositories(root)
    configured = {(repo["name"], repo["url"]) for repo in found}
    missing = [f"{name} {url}" for name, url in urls if (name, url) not in configured]
    if missing:
        gaps.append(f"lacks {', '.join(missing)}")
    unstamped = [repo["name"] for repo in found
                 if (repo["name"], repo["url"]) in urls and not repo["stamp"]]
    if unstamped:
        gaps.append(f"records no metadata stamp for {', '.join(unstamped)}")
    return gaps


def root_resumable(root: Path, expected: RepositoryURLs | None = None) -> bool:
    """Return True if the root can finish without running `opam init` again."""
    urls = OPAM_REPOSITORIES if expected is None else expected
    if not root_exists(root) or root_format(root) != OPAM_ROOT_FORMAT:
        return False
    found = repositories(root)
    configured = {(repo["name"], repo["url"]) for repo in found}
    fetched = {(repo["name"], repo["url"]) for repo in found if repo["stamp"]}
    return (urls[0] in fetched and fetched != set(urls)
            and any(configured == set(urls[:count]) for count in range(1, len(urls) + 1)))


def remaining_route(root: Path, expected: RepositoryURLs | None = None
                    ) -> tuple[tuple[str, ...], ...]:
    """Return the commands still needed to complete the root."""
    route = CREATE_ROOT if expected is None else create_route(expected)
    if not root_exists(root):
        return route
    fetched = {(repo["name"], repo["url"]) for repo in repositories(root) if repo["stamp"]}
    return tuple(argv for argv in route[1:] if (argv[3], argv[4]) not in fetched)


def initialized_format(root: Path) -> str:
    """Verify and return `root`'s format after initialization (`OPAM_ROOT_FORMAT`)."""
    found = root_format(root)
    if found != OPAM_ROOT_FORMAT:
        raise ValueError(f"{root} declares root format {found or 'none'}, not the "
                         f"reviewed client's {OPAM_ROOT_FORMAT}")
    return found


def _repo_file(root: Path, name: str) -> str:
    """Read `<root>/repo/<name>/repo` or its `<name>.tar.gz` archive member."""
    unpacked = root / "repo" / name / "repo"
    if unpacked.is_file():
        return unpacked.read_text(encoding="utf-8", errors="replace")
    packed = root / "repo" / f"{name}.tar.gz"
    if not packed.is_file():
        return ""
    try:
        with tarfile.open(packed, "r:gz") as archive:
            for member in archive.getmembers():
                if member.isfile() and Path(member.name).name == "repo" and (
                        len(Path(member.name).parts) <= 2):
                    stream = archive.extractfile(member)
                    if stream is not None:
                        return stream.read().decode("utf-8", errors="replace")
    except OSError, tarfile.TarError:
        return ""
    return ""


def repositories(root: Path) -> list[dict[str, str]]:
    """Read configured repositories (`name`, `url`, `stamp`) from `<root>/repo/repos-config`."""
    try:
        text = (root / "repo" / "repos-config").read_text(encoding="utf-8")
    except OSError:
        return []
    found: list[dict[str, str]] = []
    for name, url in _CONFIGURED_RE.findall(text):
        stamp = _STAMP_RE.search(_repo_file(root, name))
        found.append({"name": name, "url": url, "stamp": stamp.group(1) if stamp else ""})
    return found


_SWITCHES_RE = re.compile(r'(?m)^installed-switches:\s*(\[[^\]]*\]|"[^"\r\n]*")')
_QUOTED_RE = re.compile(r'"([^"\r\n]*)"')


def root_switches(root: Path) -> list[str]:
    """Read `installed-switches` from `<root>/config` without invoking opam."""
    try:
        found = _SWITCHES_RE.search((root / "config").read_text(encoding="utf-8"))
    except OSError:
        return []
    return [str(name) for name in _QUOTED_RE.findall(found.group(1))] if found else []


def initialized_repositories(root: Path, expected: RepositoryURLs | None = None
                             ) -> list[dict[str, str]]:
    """Verify the configured repository URLs and find their nonempty metadata stamps."""
    urls = OPAM_REPOSITORIES if expected is None else expected
    found = repositories(root)
    configured = sorted((repo["name"], repo["url"]) for repo in found)
    if configured != sorted(urls):
        listed = ", ".join(f"{name} {url}" for name, url in configured) or "no repositories"
        raise ValueError(f"{root} is configured with {listed}, not "
                         f"{', '.join(f'{name} {url}' for name, url in urls)}")
    unstamped = [repo["name"] for repo in found if not repo["stamp"]]
    if unstamped:
        raise ValueError(f"{root} records no metadata stamp for {', '.join(unstamped)}")
    return found


def frozen_urls(sources: Path, names: tuple[str, ...]) -> RepositoryURLs:
    """Bind opam to the private directory holding the reviewed package definitions."""
    return tuple((name, (sources / name).as_uri()) for name in names)


def metadata_identity(directory: Path) -> str:
    """Hash the exact file population and bytes of a local opam definition tree."""
    packages = directory / "packages"
    repo = directory / "repo"
    if (directory.is_symlink() or packages.is_symlink() or not packages.is_dir()
            or repo.is_symlink() or not repo.is_file()
            or {entry.name for entry in directory.iterdir()} != {"packages", "repo"}):
        raise ValueError(f"{directory}: missing or indirect opam metadata")
    files = [repo]
    for path in packages.rglob("*"):
        if path.is_symlink() or not (path.is_dir() or path.is_file()):
            raise ValueError(f"{path}: opam metadata is not an ordinary directory or file")
        if path.is_file():
            files.append(path)

    aggregate = hashlib.sha256()
    for relative, path in sorted((path.relative_to(directory).as_posix(), path)
                                 for path in files):
        aggregate.update(relative.encode("utf-8") + b"\0" + bytes.fromhex(receipts.digest(path)))
    return aggregate.hexdigest()


def _verified_metadata(directory: Path, pin: FrozenRepository) -> None:
    if metadata_identity(directory) != pin.metadata_sha256:
        raise ValueError(f"{directory}: metadata disagrees with reviewed revision {pin.revision}")


def _extract_metadata(archive_path: Path, destination: Path, pin: FrozenRepository) -> None:
    (destination / "packages").mkdir()
    prefix = pin.prefix + "/"
    with tarfile.open(archive_path, "r:gz") as archive:
        for member in archive:
            name = member.name
            if not name.startswith(prefix):
                continue
            relative = name.removeprefix(prefix)
            if relative != "repo" and not relative.startswith("packages/"):
                continue
            if member.isdir():
                continue
            path = PurePosixPath(relative)
            if (path.is_absolute() or ".." in path.parts or "\\" in relative
                    or not member.isfile() or (stream := archive.extractfile(member)) is None):
                raise ValueError(f"{archive_path}: invalid opam metadata member {name!r}")
            target = destination.joinpath(*path.parts)
            target.parent.mkdir(parents=True, exist_ok=True)
            with stream, target.open("xb") as output:
                output.write(stream.read())
    repo = destination / "repo"
    data = repo.read_bytes()
    if _STAMP_RE.search(data.decode("utf-8")):
        raise ValueError(f"{archive_path}: the reviewed root must omit its stamp")
    repo.write_bytes(data.rstrip(b"\n") + f'\nstamp: "{pin.revision}"\n'.encode())


def prepare_frozen_repository(sources: Path, downloads: Path, name: str) -> None:
    """Materialize one exact upstream repository as a verified local opam source."""
    pin = FROZEN_REPOSITORIES[name]
    destination = sources / name
    if sources.is_symlink() or destination.is_symlink():
        raise ValueError(f"{destination}: refusing an indirect metadata source")
    if destination.exists():
        _verified_metadata(destination, pin)
        return

    sources.mkdir(parents=True, exist_ok=True)
    archive = downloads / f"{pin.archive_sha256}.tar.gz"
    receipts.download(pin.url, archive, pin.archive_sha256)
    with TemporaryDirectory(prefix=f".{name}-", dir=sources) as staging:
        candidate = Path(staging) / "repository"
        candidate.mkdir()
        _extract_metadata(archive, candidate, pin)
        _verified_metadata(candidate, pin)
        candidate.rename(destination)


def verified_frozen_repositories(root: Path, found: list[dict[str, str]]) -> None:
    """Check the package definitions opam itself will read, including restored roots."""
    for repository in found:
        name = repository["name"]
        pin = FROZEN_REPOSITORIES[name]
        if repository["stamp"] != pin.revision:
            raise ValueError(f"{root}: {name} has an unexpected metadata stamp")
        # The local backend stores its definitions unpacked. A packed or indirect
        # substitute cannot stand in for that complete reviewed population.
        if (root / "repo" / f"{name}.tar.gz").exists():
            raise ValueError(f"{root}: unexpected packed metadata for local repository {name}")
        _verified_metadata(root / "repo" / name, pin)


def prepare_compiler_install(root: Path) -> None:
    """Seed OCaml's extra install file from the opam mirror after root verification."""
    from urllib.error import URLError

    recipe = root / "repo/default/packages/ocaml-compiler/ocaml-compiler.5.4.1/opam"
    extra = recipe.read_text(encoding="utf-8").partition('extra-source "ocaml-compiler.install" {')[2]
    (digest,) = re.findall(r'"sha256=([a-f0-9]{64})"', extra.partition("}")[0])
    cache = root / "download-cache"
    target = cache / "sha256" / digest[:2] / digest
    if cache.is_symlink() or target.is_symlink() or not target.resolve().is_relative_to(cache.resolve()):
        raise ValueError(f"indirect compiler cache entry: {target}")
    try:
        receipts.download(f"https://opam.ocaml.org/cache/sha256/{digest[:2]}/{digest}", target, digest)
    except (URLError, TimeoutError) as error:
        # The frozen recipe still has the original source URL and both checksums.
        print(f"OCaml install file mirror unavailable ({error}), using opam's upstream fetch", flush=True)


def prepare_menhir(cache: Path, sources: Path) -> Path:
    """Supply the frozen parser archive to all five packages sharing its source."""
    recipe = sources / "default/packages/menhir/menhir.20260209/opam"
    (value,) = re.findall(r'"sha512=([a-f0-9]{128})"', recipe.read_text(encoding="utf-8"))
    digest = str(value)
    target = cache / "sha512" / digest[:2] / digest
    if target.is_symlink() or not target.resolve().is_relative_to(cache.resolve()):
        raise ValueError(f"indirect Menhir cache entry: {target}")
    receipts.download(f"https://opam.ocaml.org/cache/sha512/{digest[:2]}/{digest}", target,
                      "69f0414b047d1d5b3507eb8277cd328a60d430bdff51de912b47adb2c25de4f3")
    if hashlib.sha512(target.read_bytes()).hexdigest() != digest:
        raise ValueError("cached Menhir archive differs from the frozen recipe")
    return target


def frozen_route(root: Path, sources: Path, names: tuple[str, ...]) -> Iterator[tuple[str, ...]]:
    """Prepare the reviewed local inputs before each outstanding initialization step."""
    if root.is_symlink() or (root / "repo").is_symlink():
        raise ValueError(f"{root}: refusing an indirect opam root")
    downloads = sources.parent / "downloads" / "opam-repositories"
    for argv in remaining_route(root, frozen_urls(sources, names)):
        name = argv[-2] if argv[1] == "init" else argv[3]
        prepare_frozen_repository(sources, downloads, name)
        yield argv


def frozen_manifest(sources: Path, names: tuple[str, ...]) -> list[dict[str, str]]:
    """The expected repository identities, in initialization order."""
    return [{"name": name, "url": url, "stamp": FROZEN_REPOSITORIES[name].revision,
             "metadata_sha256": FROZEN_REPOSITORIES[name].metadata_sha256,
             "archive_sha256": FROZEN_REPOSITORIES[name].archive_sha256}
            for name, url in frozen_urls(sources, names)]


def verify_frozen_root(root: Path, sources: Path, names: tuple[str, ...]) -> list[dict[str, str]]:
    """Require the complete reviewed population before allowing a switch operation."""
    if root.is_symlink() or (root / "repo").is_symlink():
        raise ValueError(f"{root}: refusing an indirect opam root")
    initialized_format(root)
    found = initialized_repositories(root, frozen_urls(sources, names))
    verified_frozen_repositories(root, found)
    # Force the solver to read the definitions just checked, including after a retry.
    for cache in (root / "repo").glob("state-*.cache"):
        cache.unlink()
    return frozen_manifest(sources, names)
