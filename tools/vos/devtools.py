# SPDX-License-Identifier: Apache-2.0
"""Authored licence-review identities and their generated development-tool view."""

import json
import re
import tomllib
from dataclasses import dataclass
from pathlib import Path
from string import Template
from typing import Any, cast

from vos import yamlutil
from vos.jsonutil import unique_object
from vos.pyversion import pinned_version
from vos.report import abbreviate_revisions
from vos.schema import validate
from vos.yamlutil import MappingNode, Node, ScalarNode, SequenceNode

DATA = "tools/development-tools.json"
SCHEMA = "tools/development-tools.schema.json"
RECORD = "THIRD-PARTY.md"
HEADING = "### Development tools, contained by use"
BEGIN = "<!-- generated:development-tools -->"
END = "<!-- /generated:development-tools -->"
SNAPSHOTS = "tools/opam/"
UV_LOCK = "tools/uv.lock"
HOOK_CONFIG = "model/.pre-commit-config.yaml"
TABLE = "development_tools_table"
WORKFLOWS = ".github/workflows/"
LOCAL_ACTIONS = ".github/actions/"
_USES_RE = re.compile(r"^[ \t]*(?:-[ \t]+)?(?P<key>uses):[ \t]*(.*?)[ \t]*$")
_ACTION_REF_RE = re.compile(
    r"(?P<reference>(?P<repository>[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)(?:/[^@\s]+)?@"
    r"(?P<commit>[0-9a-f]{40})) # (?P<release>v\d+\.\d+\.\d+)")
_LOCAL_ACTION_REF_RE = re.compile(
    r"\./(?P<alias>\.target-ci/)?(?P<directory>\.github/actions/[A-Za-z0-9_-]+(?:/[A-Za-z0-9_-]+)*)")


@dataclass(frozen=True)
class Review:
    """An authored edition whose licence evidence remains in the source template."""

    id: str
    tool: str
    subject: str
    reviewed: tuple[str, ...]
    owners: tuple[Owner, ...]


@dataclass(frozen=True)
class Row:
    """A reviewed component's cells, or an explicit decision owned elsewhere."""

    id: str
    tool: str
    license: str
    standing: str
    reviews: tuple[str, ...]
    disposition: str


@dataclass(frozen=True)
class Document:
    reviews: tuple[Review, ...]
    rows: tuple[Row, ...]
    template: Template
    actions: tuple[Action, ...]


@dataclass(frozen=True)
class Action:
    """One reviewed identity generates both the action's row and its licence URLs."""

    repository: str
    release: str
    commit: str
    license: str
    licence_paths: tuple[str, ...]
    description: str
    attribution: str
    notice: str

    def row(self) -> str:
        links = ", ".join(f"[{self.license} {path.rsplit('/', 1)[-1]}]"
                          f"(https://github.com/{self.repository}/blob/{self.commit}/{path})"
                          for path in self.licence_paths)
        attribution = f", {self.attribution}" if self.attribution else ""
        return (f"| {self.repository} | `{self.license}` | {self.description} The reviewed "
                f"{self.release} revision `{self.commit}` has an {links}{attribution}. "
                f"{self.notice} |")


def read(root: Path, indexed: frozenset[str]) -> Document:
    """Read explicit review identities; no value is inferred from installed editions."""
    if not {DATA, SCHEMA} <= indexed:
        raise ValueError("the development-tool review input and schema must both be tracked")
    data = json.loads((root / DATA).read_text(encoding="utf-8"),
                      object_pairs_hook=unique_object)
    validate(root / SCHEMA, data)
    decoded = cast("dict[str, Any]", data)
    reviews = tuple(Review(row["id"], row["tool"], row["subject"], tuple(row["reviewed"]),
                           tuple(Owner(**owner) for owner in row["owners"]))
                    for row in decoded["reviews"])
    names = [review.id for review in reviews]
    if len(names) != len(set(names)):
        raise ValueError("review identities must be unique")
    rows = tuple(Row(row["id"], row["tool"], row["license"], row["standing"],
                     tuple(row.get("reviews", [])), row.get("disposition", ""))
                 for row in decoded["rows"])
    if len({row.id for row in rows}) != len(rows):
        raise ValueError("development-tool row identities must be unique")
    lines = decoded["template"]
    template = Template("\n".join(lines))
    table_uses = sum(1 for match in Template.pattern.finditer(template.template)
                     if (match.group("named") or match.group("braced")) == TABLE)
    if lines.count("${" + TABLE + "}") != 1 or table_uses != 1:
        raise ValueError("the template needs one standalone development-tool table placeholder")
    if any(line.lstrip().startswith("|") for line in lines):
        raise ValueError("literal table rows are forbidden; declare each tool in rows")
    wanted = {f"{review.id}_{index}" for review in reviews
              for index, _ in enumerate(review.reviewed)}
    keys = {f"{review.id}_{index}": review.id for review in reviews
            for index, _ in enumerate(review.reviewed)}
    used = _identifiers(template.template)
    for row in rows:
        row_keys = set().union(*(_identifiers(cell) for cell in (
            row.tool, row.license, row.standing)))
        referenced = {keys[key] for key in row_keys if key in keys}
        if row_keys - keys.keys() or referenced != set(row.reviews):
            raise ValueError(f"{row.id}'s declared reviews must cover exactly its cell placeholders")
        used.update(row_keys)
    wanted.add(TABLE)
    if wanted != used:
        raise ValueError(f"template/review identities differ: missing {sorted(wanted - used)}, "
                         f"unknown {sorted(used - wanted)}")
    actions = tuple(Action(action["repository"], action["release"], action["commit"],
                           action["license"], tuple(action["licence_paths"]),
                           action["description"], action["attribution"], action["notice"])
                    for action in decoded["actions"])
    repositories = [action.repository for action in actions]
    if len(repositories) != len(set(repositories)):
        raise ValueError("action repository identities must be unique")
    if set(repositories) & {row.tool for row in rows}:
        raise ValueError("action repositories must use structured actions, never separate rows")
    return Document(reviews, rows, template, actions)


def _identifiers(text: str) -> set[str]:
    template = Template(text)
    if not template.is_valid():
        raise ValueError("the development-tool template has an invalid placeholder")
    return set(template.get_identifiers())


def render(document: Document) -> str:
    """Render only authored reviewed values, never the dependency owner's new value."""
    values = {f"{review.id}_{index}": value for review in document.reviews
              for index, value in enumerate(review.reviewed)}
    table = ["| Tool | License | Standing |", "| --- | --- | --- |"]
    table.extend("| " + " | ".join(Template(cell).substitute(values) for cell in (
        row.tool, row.license, row.standing)) + " |" for row in document.rows)
    table.extend(action.row() for action in document.actions)
    values[TABLE] = "\n".join(table)
    return document.template.substitute(values)


def view(text: str, body: str) -> str:
    """Replace one marked generated body without changing any surrounding bytes."""
    opening, closing = BEGIN + "\n", END + "\n"
    if text.count(opening) != 1 or text.count(closing) != 1:
        raise ValueError("the development-tool view needs one opening and closing marker")
    before, remainder = text.split(opening)
    _old, after = remainder.split(closing)
    if not before.endswith(HEADING + "\n"):
        raise ValueError("the development-tool view must immediately follow its heading")
    return before + opening + body + closing + after


def inspect(root: Path, indexed: frozenset[str], text: str) -> tuple[str | None, list[str]]:
    """Bind every authored reviewed edition to its owners and compute the current view."""
    try:
        document = read(root, indexed)
        expected = view(text, render(document))
    except (OSError, ValueError, TypeError, KeyError) as error:
        return None, [f"development-tool review input is unreadable: {error}"]
    return expected, review_findings(root, indexed, document)


def review_findings(root: Path, indexed: frozenset[str], document: Document) -> list[str]:
    """Check license and advisory identities against their live executable owners."""
    findings: list[str] = []
    owners = Owners(root, indexed)
    for review in document.reviews:
        fixed: set[str] = set()
        try:
            for owner in review.owners:
                fixed.update(owners.releases(owner))
        except OwnerError:
            continue
        if fixed != set(review.reviewed):
            findings.append(f"{review.tool}'s {review.subject}: reviewed "
                            f"{', '.join(review.reviewed)}, owners fix {', '.join(sorted(fixed))}; "
                            "a changed edition needs a licence reading, never an automatic update")
    _uv_census(owners, document.reviews, findings)
    _hook_census(owners, document.reviews, findings)
    _action_census(owners, document.actions, findings)
    findings.extend(owners.faults.values())
    return findings


def _scalar(node: object) -> str | None:
    value = node.value if isinstance(node, ScalarNode) else None
    return value if isinstance(value, str) else None


def _action_previous_steps(tree: Node) -> dict[int, list[MappingNode]]:
    """Keep checkout provenance inside the exact steps sequence that invokes an action."""
    previous: dict[int, list[MappingNode]] = {}
    for mapping in yamlutil.mappings(tree):
        steps = yamlutil.fields(mapping).get("steps")
        if not isinstance(steps, SequenceNode):
            continue
        preceding: list[MappingNode] = []
        for step in steps.value:
            if isinstance(step, MappingNode):
                previous[id(step)] = preceding.copy()
                preceding.append(step)
    return previous


def _trusted_action_alias(previous: list[MappingNode], directory: str) -> bool:
    for step in reversed(previous):
        fields = yamlutil.fields(step)
        reference, settings = _scalar(fields.get("uses")), fields.get("with")
        if reference is None or not reference.startswith("actions/checkout@"):
            continue
        if not isinstance(settings, MappingNode):
            return False
        values = yamlutil.fields(settings)
        destination = _scalar(values.get("path"))
        if destination is None or destination in ("", ".", "./") or any(
                token in destination for token in ("${{", "..", "\\")):
            return False
        if not (destination == ".target-ci" or destination.startswith(".target-ci/")):
            continue
        # A later checkout touching this alias must itself supply the reviewed source.
        return (re.fullmatch(r"actions/checkout@[0-9a-f]{40}", reference) is not None
                and destination == ".target-ci" and "if" not in fields
                and ("continue-on-error" not in fields or _scalar(fields["continue-on-error"]) == "false")
                and _scalar(values.get("ref")) == "${{ github.sha }}"
                and ("repository" not in values or _scalar(values["repository"]) == "${{ github.repository }}")
                and _scalar(values.get("sparse-checkout")) == directory
                and ("sparse-checkout-cone-mode" not in values
                     or _scalar(values["sparse-checkout-cone-mode"]) == "true"))
    return False


def _authored_action_file(owners: Owners, path: str) -> None:
    current = owners.root
    for part in Path(path).parts:
        current /= part
        if current.is_symlink():
            raise ValueError("local action metadata must not follow a symlink")


def _local_action_file(owners: Owners, reference: str, previous: list[MappingNode]) -> str:
    local = _LOCAL_ACTION_REF_RE.fullmatch(reference)
    if local is None:
        raise ValueError("local action reference must use a canonical .github/actions path without traversal or expressions")
    directory = local["directory"]
    if local["alias"] and not _trusted_action_alias(previous, directory):
        raise ValueError("local action alias needs an earlier same-repository checkout at github.sha supplying this action")
    candidates = [f"{directory}/{name}" for name in ("action.yml", "action.yaml")
                  if f"{directory}/{name}" in owners.indexed]
    if len(candidates) != 1:
        raise ValueError("local action needs exactly one tracked action.yml or action.yaml")
    _authored_action_file(owners, candidates[0])
    return candidates[0]


def _composite_action(tree: Node) -> None:
    runs = yamlutil.fields(tree).get("runs") if isinstance(tree, MappingNode) else None
    values = yamlutil.fields(runs) if isinstance(runs, MappingNode) else {}
    steps = values.get("steps")
    if _scalar(values.get("using")) != "composite" or not isinstance(steps, SequenceNode) or not steps.value:
        raise ValueError("authored local action metadata needs composite runs with nonempty steps")


def _workflow_jobs(tree: Node) -> set[int]:
    jobs = yamlutil.fields(tree).get("jobs") if isinstance(tree, MappingNode) else None
    return {id(job) for job in yamlutil.fields(jobs).values()
            if isinstance(job, MappingNode)} if isinstance(jobs, MappingNode) else set()


def _reusable_workflow(owners: Owners, reference: str) -> str:
    """A job may call a tracked workflow in this same revision, with no ref override."""
    path = reference.removeprefix("./")
    if not re.fullmatch(r"\.github/workflows/[A-Za-z0-9_-]+\.ya?ml", path) or path not in owners.indexed:
        raise ValueError("job needs a canonical, tracked local workflow")
    _authored_action_file(owners, path)
    tree = yamlutil.read(owners._text(path))
    triggers = yamlutil.fields(tree).get("on") if isinstance(tree, MappingNode) else None
    if not isinstance(triggers, MappingNode) or "workflow_call" not in yamlutil.fields(triggers):
        raise ValueError(f"{path} does not declare workflow_call")
    return path


def _action_census(owners: Owners, actions: tuple[Action, ...], findings: list[str]) -> None:
    """Audit all authored action metadata; only reachable references use a review."""
    reviewed = {action.repository: action for action in actions}
    workflows = sorted(path for path in owners.indexed
                       if path.startswith(WORKFLOWS) and path.endswith((".yml", ".yaml")))
    if not workflows:
        findings.append(f"the index carries no workflow under {WORKFLOWS}")
        return
    metadata = sorted(path for path in owners.indexed if path.startswith(LOCAL_ACTIONS)
                      and path.endswith(("/action.yml", "/action.yaml")))
    dependencies: dict[str, set[str]] = {}
    external: dict[str, set[str]] = {}
    references = 0
    unread = False
    for path in [*workflows, *metadata]:
        dependencies[path], external[path] = set(), set()
        try:
            if path in metadata:
                _authored_action_file(owners, path)
            source = owners._text(path)
        except OwnerError:
            unread = True
            continue
        except ValueError as error:
            findings.append(f"{path}: {error}")
            unread = True
            continue
        try:
            tree = yamlutil.read(source)
            if path in metadata:
                _composite_action(tree)
        except ValueError as error:
            findings.append(f"{path}: cannot read action references: {error}")
            unread = True
            continue
        source_lines = yamlutil.lines(source)
        previous = _action_previous_steps(tree)
        jobs = _workflow_jobs(tree) if path in workflows else set()
        for mapping in yamlutil.mappings(tree):
            for key, value in mapping.value:
                if key.value != "uses":
                    continue
                if path in workflows:
                    references += 1
                mark = yamlutil.start(key)
                where = f"{path}:{mark.line + 1}"
                line = _USES_RE.fullmatch(source_lines[mark.line])
                if line is None or line.start("key") != mark.column:
                    findings.append(f"{where}: action reference needs a bare block `uses:` key")
                    unread = True
                    continue
                if isinstance(value, ScalarNode) and value.value.startswith("./"):
                    if (value.value != line.group(2) or yamlutil.start(value).line != mark.line
                            or value.end_mark is None or value.end_mark.line != mark.line):
                        findings.append(f"{where}: parsed local action must equal its single-line reference")
                        unread = True
                        continue
                    try:
                        child = (_reusable_workflow(owners, value.value) if id(mapping) in jobs
                                 else _local_action_file(owners, value.value, previous.get(id(mapping), [])))
                        dependencies[path].add(child)
                    except OwnerError:
                        unread = True
                    except ValueError as error:
                        findings.append(f"{where}: {error}")
                        unread = True
                    continue
                pin = _ACTION_REF_RE.fullmatch(line.group(2))
                if pin is None:
                    findings.append(f"{where}: action reference must be "
                                    "owner/repo[/path]@<full commit> # vX.Y.Z")
                    unread = True
                    continue
                if (not isinstance(value, ScalarNode) or value.value != pin.group("reference")
                        or yamlutil.start(value).line != mark.line or value.end_mark is None
                        or value.end_mark.line != mark.line):
                    findings.append(f"{where}: parsed action reference must equal its single-line pin")
                    unread = True
                    continue
                repository, commit, release = pin.group("repository", "commit", "release")
                external[path].add(repository)
                if repository not in reviewed:
                    findings.append(f"{where}: runs {repository} with no structured action review")
                    continue
                action = reviewed[repository]
                if (commit, release) != (action.commit, action.release):
                    ran, wanted = abbreviate_revisions(commit, action.commit)
                    findings.append(f"{where}: runs {repository} at {ran} ({release}); "
                                    f"reviewed {wanted} ({action.release}); "
                                    "a changed identity needs a licence reading")
    visited: set[str] = set()

    def visit(path: str, active: tuple[str, ...]) -> None:
        if path in active:
            findings.append(f"{path}: recursive local action cycle: {' -> '.join((*active, path))}")
            return
        if path in visited:
            return
        visited.add(path)
        for child in sorted(dependencies.get(path, ())):
            visit(child, (*active, path))

    for path in dependencies:
        visit(path, ())
    reachable: set[str] = set()
    pending = workflows.copy()
    while pending:
        path = pending.pop()
        if path not in reachable:
            reachable.add(path)
            pending.extend(dependencies.get(path, ()))
    used = {repository for path in reachable for repository in external.get(path, ())}
    if not references and not unread:
        findings.append(f"no workflow under {WORKFLOWS} states an action reference")
    if references and not unread:
        findings.extend(f"{repository} has a review but no workflow runs it"
                        for repository in reviewed if repository not in used)


@dataclass(frozen=True)
class Owner:
    """An artifact here that fixes a release, and which entry of it does.

    `uv` is a package of a uv lock, `uv-required` the uv release a project requires,
    `opam` a package of one exported snapshot, `opam-pin` the commit one exported
    snapshot pins a package's source to, `opam-every` a package every snapshot
    under a directory installs and `opam-any` one some of them do, `assign` a quoted
    top-level assignment, `shell` an unquoted shell variable, `pre-commit` and
    `pre-commit-rev` the release a hook configuration's repository entry names after
    `# frozen:` and its full revision.
    """

    kind: str
    path: str
    key: str

    def label(self) -> str:
        if self.kind == "opam-pin":
            return f"the commit {self.path} pins {self.key} to"
        if self.kind == "opam-every":
            return f"the {self.key} every snapshot under {self.path} installs"
        if self.kind == "opam-any":
            return f"the {self.key} the snapshots under {self.path} install"
        return f"{self.path}'s {self.key}"


_HOOK_REPO_RE = re.compile(r"^[ \t]*-[ \t]+(?P<key>repo):[ \t]*(?P<url>.*?)[ \t]*$")


_HOOK_REV_LINE_RE = re.compile(
    r"""(?P<indent>[ \t]+)(?P<key>rev):[ \t]*(?P<q>["']?)"""
    r"""(?P<rev>[^\s"'#\\&*!|>%@`{}\[\],?:-][^\s"'#\\]*)(?P=q)"""
    r"""(?:[ \t]+#[ \t]*frozen:[ \t]*(?P<frozen>\S+))?[ \t]*""")


_FULL_COMMIT_RE = re.compile(r"[0-9a-f]{40}")


_HOOK_BUILTINS = frozenset({"meta", "builtin"})


def _hook_entries(text: str) -> list[tuple[str, MappingNode]]:
    """Actual hook entries, with canonical repository source lines retained as policy."""
    root = yamlutil.read(text)
    repos = yamlutil.fields(root).get("repos") if isinstance(root, MappingNode) else None
    if not isinstance(repos, SequenceNode):
        raise TypeError("the hook configuration needs a repos sequence")
    lines = yamlutil.lines(text)
    entries: list[tuple[str, MappingNode]] = []
    for entry in repos.value:
        if not isinstance(entry, MappingNode):
            raise TypeError("each hook repository must be a mapping")
        repo = yamlutil.fields(entry).get("repo")
        if not isinstance(repo, ScalarNode) or not repo.value:
            raise ValueError("each hook repository needs a nonempty repo string")
        source = _HOOK_REPO_RE.fullmatch(lines[yamlutil.start(repo).line])
        if source is None or source.group("url").strip("\"'") != repo.value:
            raise ValueError(f"line {yamlutil.start(repo).line + 1}: write the repository "
                             "as a block `- repo:` line")
        entries.append((repo.value, entry))
    return entries


class OwnerError(Exception):
    """An owner K-118 cannot read; its message is already among the reader's faults."""


def _lock_packages(packages: object) -> dict[str, list[str]]:
    """A uv lock's `[[package]]` array as each name's releases, or a TypeError."""
    if not isinstance(packages, list):
        raise TypeError("its package key is not an array of tables")
    table: dict[str, list[str]] = {}
    for package in cast("list[object]", packages):
        entry = cast("dict[str, object]", package) if isinstance(package, dict) else {}
        name, version = entry.get("name"), entry.get("version")
        if not isinstance(name, str) or not name or not isinstance(version, str) or not version:
            raise TypeError("a package entry states no name and version")
        if name == "freehold-tools" and entry.get("source") == {"virtual": "."}:
            continue
        if entry.get("source") != {"registry": "https://pypi.org/simple"}:
            raise TypeError(f"{name} has no reviewed PyPI source")
        table.setdefault(name, []).append(version)
    if not table:
        raise TypeError("the lock contains no external packages")
    return table


class Owners:
    """Each owner's releases, every file read once and every fault reported once.

    A fault is keyed by what failed, a file or one entry of it, so an unreadable lock
    is one finding however many rows it owns rather than one per row.
    """

    def __init__(self, root: Path, indexed: frozenset[str]) -> None:
        self.root = root
        self.indexed = indexed
        self.faults: dict[str, str] = {}
        self._texts: dict[str, str | None] = {}
        self._uv: dict[str, dict[str, list[str]]] = {}
        self._opam: dict[str, dict[str, list[str]]] = {}
        self._pins: dict[str, dict[str, list[str]]] = {}
        self._hook_configs: dict[str, list[tuple[str, MappingNode]]] = {}

    def _fault(self, key: str, message: str) -> OwnerError:
        self.faults.setdefault(key, message)
        return OwnerError(message)

    def _text(self, path: str) -> str:
        if path not in self._texts:
            text: str | None = None
            if path in self.indexed:
                try:
                    text = (self.root / path).read_text(encoding="utf-8")
                except OSError, UnicodeDecodeError:
                    text = None
            self._texts[path] = text
        text = self._texts[path]
        if text is None:
            raise self._fault(path, f"{path} is not in the repository or does not read as "
                              "text, so the releases it fixes are unread")
        return text

    def _uv_lock(self, path: str) -> dict[str, list[str]]:
        if path not in self._uv:
            text = self._text(path)
            try:
                self._uv[path] = _lock_packages(tomllib.loads(text)["package"])
            except (ValueError, TypeError, KeyError) as err:
                raise self._fault(path, f"{path} cannot supply its resolved releases: "
                                  f"{err}") from None
        return self._uv[path]

    def _snapshot(self, path: str) -> dict[str, list[str]]:
        if path not in self._opam:
            block = re.search(r"^installed:\s*\[(.*?)\]", self._text(path),
                              re.MULTILINE | re.DOTALL)
            if block is None:
                raise self._fault(path, f"{path} carries no installed closure, so the "
                                  "releases it fixes are unread")
            table: dict[str, list[str]] = {}
            for entry in re.findall(r'"([^"\r\n]*)"', block.group(1)):
                name, dot, version = entry.partition(".")
                if not (name and dot and version):
                    raise self._fault(path, f"{path} installs {entry!r}, which is not "
                                      "name.version")
                table.setdefault(name, []).append(version)
            self._opam[path] = table
        return self._opam[path]

    def _snapshot_pins(self, path: str) -> dict[str, list[str]]:
        """Each package an exported snapshot carries a definition of, with the commits
        its `url` block's `src` pins it to: `git+URL#commit`, the commit whole."""
        if path not in self._pins:
            table: dict[str, list[str]] = {}
            for block in re.finditer(r'^package "([^"\r\n]+)" \{(.*?)^\}', self._text(path),
                                     re.MULTILINE | re.DOTALL):
                table[block.group(1)] = re.findall(
                    r'\bsrc:\s*"git\+[^"#\s]+#([0-9a-f]{40})"', block.group(2))
            self._pins[path] = table
        return self._pins[path]

    def _snapshots(self) -> list[str]:
        found = sorted(rel for rel in self.indexed
                       if rel.startswith(SNAPSHOTS) and rel.endswith(".lock"))
        if not found:
            raise self._fault(SNAPSHOTS, f"the index carries no exported snapshot under "
                              f"{SNAPSHOTS}, so no switch's release can be read")
        return found

    def _one(self, owner: Owner, versions: list[str]) -> frozenset[str]:
        if len(versions) != 1:
            raise self._fault(owner.label(), f"{owner.label()} is stated {len(versions)} "
                              "times, so it fixes no one release")
        return frozenset(versions)

    def releases(self, owner: Owner) -> frozenset[str]:
        """What the owner fixes, or `OwnerError` once its fault is recorded."""
        if owner.kind == "python":
            if owner.path != "tools/pyproject.toml" or owner.key != "project.requires-python":
                raise self._fault(owner.label(), "the Python release must use project.requires-python")
            self._text(owner.path)
            try:
                return frozenset({pinned_version(self.root)})
            except (OSError, ValueError) as error:
                raise self._fault(owner.label(), str(error)) from None
        if owner.kind == "uv":
            return self._one(owner, self._uv_lock(owner.path).get(owner.key, []))
        if owner.kind == "opam":
            return self._one(owner, self._snapshot(owner.path).get(owner.key, []))
        if owner.kind == "opam-pin":
            return self._one(owner, self._snapshot_pins(owner.path).get(owner.key, []))
        if owner.kind in ("opam-every", "opam-any"):
            if owner.path != SNAPSHOTS:
                raise self._fault(owner.label(), f"snapshot inventories must use {SNAPSHOTS}")
            found: set[str] = set()
            for path in self._snapshots():
                versions = self._snapshot(path).get(owner.key, [])
                if versions or owner.kind == "opam-every":
                    found |= self._one(Owner("opam", path, owner.key), versions)
            if not found:
                raise self._fault(owner.label(), f"no snapshot under {owner.path} installs "
                                  f"{owner.key}")
            return frozenset(found)
        if owner.kind == "uv-required":
            if owner.key != "tool.uv.required-version":
                raise self._fault(owner.label(), "uv release owners must use tool.uv.required-version")
            try:
                required: object = tomllib.loads(self._text(owner.path))["tool"]["uv"][
                    "required-version"]
            except (ValueError, TypeError, KeyError) as err:
                raise self._fault(owner.label(), f"{owner.label()} cannot be read: "
                                  f"{err}") from None
            spelled = required if isinstance(required, str) else ""
            exact = re.fullmatch(r"==\s*([^,\s]+)", spelled)
            if exact is None:
                raise self._fault(owner.label(), f"{owner.label()} is {required!r}, which "
                                  "requires no one exact release")
            return frozenset({str(exact.group(1))})
        if owner.kind in ("assign", "shell"):
            key = re.escape(owner.key)
            spelled = (rf'(?m)^{key} = "([^"\r\n]*)"' if owner.kind == "assign"
                       else rf"(?m)^{key}=([^\s'\"#;]+)[ \t]*$")
            return self._one(owner, re.findall(spelled, self._text(owner.path)))
        if owner.kind in ("pre-commit", "pre-commit-rev"):
            rev, frozen = self._hook_rev(owner)
            if owner.kind == "pre-commit-rev":
                return frozenset({rev})
            return frozenset({(frozen or rev).removeprefix("v")})
        raise self._fault(owner.label(), f"{owner.label()} is of the unknown kind "
                          f"{owner.kind!r}")

    def _hooks(self, path: str) -> list[tuple[str, MappingNode]]:
        if path not in self._hook_configs:
            try:
                self._hook_configs[path] = _hook_entries(self._text(path))
            except (TypeError, ValueError) as error:
                raise self._fault(path, f"{path} cannot supply its hook repositories: "
                                  f"{error}") from None
        return self._hook_configs[path]

    def _hook_rev(self, owner: Owner) -> tuple[str, str]:
        """Read the actual entry's revision, preserving the frozen source-line policy."""
        named = [entry for repo, entry in self._hooks(owner.path) if repo == owner.key]
        if len(named) != 1:
            raise self._fault(owner.label(), f"{owner.label()}'s repository is stated "
                              f"{len(named)} times, so it fixes no one revision")
        values = yamlutil.fields(named[0])
        repo, rev = values["repo"], values.get("rev")
        lines = yamlutil.lines(self._text(owner.path))
        repo_line = _HOOK_REPO_RE.fullmatch(lines[yamlutil.start(repo).line])
        read = (_HOOK_REV_LINE_RE.fullmatch(lines[yamlutil.start(rev).line])
                if isinstance(rev, ScalarNode) else None)
        if (read is None or repo_line is None or read.start("key") != repo_line.start("key")
                or not isinstance(rev, ScalarNode) or read.group("rev") != rev.value):
            raise self._fault(owner.label(), f"{owner.label()} needs one `rev: <value>` line "
                              "at its repo key's column, carrying at most its `# frozen:` tag")
        return str(read.group("rev")), str(read.group("frozen") or "")


def _uv_census(owners: Owners, reviews: tuple[Review, ...], findings: list[str]) -> None:
    """Every distribution needs a reviewed owner, including indirect and optional tools."""
    try:
        packages = owners._uv_lock(UV_LOCK)
    except OwnerError:
        return
    named = {owner.key for review in reviews for owner in review.owners
             if owner.kind == "uv" and owner.path == UV_LOCK}
    findings.extend(f"{UV_LOCK} resolves {package} without a development-tool review"
                    for package in sorted(packages.keys() - named))


_LOCAL_HOOKS = {
    "clang-format": {"name": "clang-format", "types_or": ["c", "c++"]},
    "oxfmt": {"name": "Oxfmt", "types": ["text"], "files": r"\.(md|markdown|json|jsonc|ya?ml)$"},
    "typos": {"name": "Model spelling (advisory)", "types": ["text"], "verbose": "true"},
}


def _local_hook(entry: MappingNode) -> str | None:
    """Allow only an exact tool invocation with no environment or dependency overrides."""
    fields = yamlutil.fields(entry)
    hooks = fields.get("hooks")
    if set(fields) != {"repo", "hooks"} or not isinstance(hooks, SequenceNode) or len(hooks.value) != 1:
        return None
    hook = hooks.value[0]
    if not isinstance(hook, MappingNode):
        return None
    spec = yamlutil.fields(hook)
    name = _scalar(spec.get("id"))
    if name is None or name not in _LOCAL_HOOKS:
        return None
    expected = {"id": name, "language": "system", "entry": f"/bin/sh tools/ci/model-tool.sh {name}",
                **_LOCAL_HOOKS[name]}
    actual = {key: [_scalar(item) for item in value.value] if isinstance(value, SequenceNode)
              else _scalar(value) for key, value in spec.items()}
    return name if expected == actual else None


def _hook_census(owners: Owners, reviews: tuple[Review, ...], findings: list[str]) -> int:
    """Bind reviewed remote hooks and exactly the reviewed local tool invocations."""
    try:
        entries = owners._hooks(HOOK_CONFIG)
    except OwnerError:
        return 0
    named = {owner.key for review in reviews for owner in review.owners
             if owner.kind in ("pre-commit", "pre-commit-rev") and owner.path == HOOK_CONFIG}
    reviewed = {(owner.kind, owner.path, owner.key) for review in reviews for owner in review.owners}
    expected = {tool for tool in ("clang-format", "typos") if ("uv", UV_LOCK, tool) in reviewed}
    if all(("assign", "tools/ci/model_hooks.py", key) in reviewed
           for key in ("OXFMT_VERSION", "OXFMT_REVISION")):
        expected.add("oxfmt")
    local: set[str] = set()
    for url, entry in entries:
        where = f"{HOOK_CONFIG}:{yamlutil.start(entry).line + 1}"
        if url in _HOOK_BUILTINS or url in named:
            continue
        if url == "local":
            tool = _local_hook(entry)
            if tool is None or tool not in expected or tool in local:
                findings.append(f"{where} has an unreviewed or duplicate local hook")
            else:
                local.add(tool)
            continue
        try:
            rev, frozen = owners._hook_rev(Owner("pre-commit-rev", HOOK_CONFIG, url))
        except OwnerError:
            continue
        unpinned = ("" if _FULL_COMMIT_RE.fullmatch(rev) and frozen else
                    f", at `{rev}`, which is not a full commit with the `# frozen:` tag it "
                    "was read at either")
        findings.append(f"{where} runs hooks from {url}, which no development-tools row K-118 "
                        f"holds names, so nobody read the terms of the code it installs"
                        f"{unpinned}")
    findings.extend(f"{HOOK_CONFIG} is missing the reviewed {absent} hook"
                    for absent in sorted(expected - local))
    return len(entries)
