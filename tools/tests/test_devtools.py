# SPDX-License-Identifier: Apache-2.0
"""Review identities remain authored while generated prose and owners are checked."""

import copy
import json
from typing import cast

from tests.harness import TOOLS, Case, ensure, sandbox_tree
from vos import corpus, devtools

_LOCK = ('[[package]]\nname = "demo"\nversion = "1.2.3"\n'
         'source = { registry = "https://pypi.org/simple" }\n')


def _data() -> dict[str, object]:
    return {"schema": 2, "reviews": [{"id": "verilator", "tool": "Verilator", "subject": "release",
                                      "reviewed": ["1.2.3"], "owners": [
                                          {"kind": "uv", "path": "tools/uv.lock", "key": "demo"}]}],
            "rows": [{"id": "Verilator", "tool": "Verilator", "license": "MIT",
                      "standing": "Reviewed ${verilator_0}, licence evidence stays authored.",
                      "reviews": ["verilator"]}],
            "template": ["", "${development_tools_table}", "", ""],
            "actions": [{"repository": "example/action", "release": "v1.2.3",
                         "commit": "a" * 40, "license": "MIT", "licence_paths": ["LICENSE"],
                         "description": "Runs fixtures.", "attribution": "",
                         "notice": "No source redistributed."}]}


def _files(data: dict[str, object] | None = None) -> dict[str, str]:
    selected = _data() if data is None else data
    body = "\n".join(cast("list[str]", selected["template"]))
    body = body.replace("${development_tools_table}", "| Tool | License | Standing |\n"
                        "| --- | --- | --- |\n"
                        "| Verilator | MIT | Reviewed 1.2.3, licence evidence stays authored. |\n"
                        "| example/action | `MIT` | Runs fixtures. The reviewed v1.2.3 "
                        "revision `" + "a" * 40 + "` has an [MIT LICENSE](https://github.com/"
                        "example/action/blob/" + "a" * 40 + "/LICENSE). No source redistributed. |")
    return {devtools.DATA: json.dumps(selected),
            devtools.SCHEMA: (TOOLS / "development-tools.schema.json").read_text(encoding="utf-8"),
            devtools.RECORD: ("# Licences\n\n" + devtools.HEADING + "\n" + devtools.BEGIN + "\n"
                             + body + devtools.END + "\n#### Other\n\nUntouched 9.9.9.\n"),
            ".github/workflows/a.yml": "steps:\n  - uses: example/action@" + "a" * 40 + " # v1.2.3\n",
            "tools/uv.lock": _LOCK,
            devtools.HOOK_CONFIG: "repos: []\n"}


def _inspect(files: dict[str, str]) -> tuple[str | None, list[str]]:
    with sandbox_tree(files) as root:
        return devtools.inspect(root, frozenset(files), files.get(devtools.RECORD, ""))


def _identity_and_generated_bytes_are_independent() -> None:
    files = _files()
    expected, faults = _inspect(files)
    ensure(expected == files[devtools.RECORD] and not faults, f"review agreement: {faults!r}")
    moved = files[devtools.RECORD].replace("Reviewed 1.2.3", "Reviewed 2.0.0")
    expected, faults = _inspect({**files, devtools.RECORD: moved})
    ensure(expected == files[devtools.RECORD] and not faults,
           "a corrupt generated view is reproducible without editing the review")
    expected, faults = _inspect({**files, "tools/uv.lock": files["tools/uv.lock"].replace(
        '"1.2.3"', '"2.0.0"')})
    ensure(expected == files[devtools.RECORD] and len(faults) == 1
           and "reviewed 1.2.3, owners fix 2.0.0" in faults[0],
           f"a new dependency cannot manufacture a reading: {faults!r}")
    data = _data()
    reviews = cast("list[dict[str, object]]", data["reviews"])
    reviews[0]["reviewed"] = ["2.0.0"]
    _expected, faults = _inspect({**files, devtools.DATA: json.dumps(data)})
    ensure(len(faults) == 1 and "reviewed 2.0.0, owners fix 1.2.3" in faults[0],
           f"a moved review cannot pass over the installed edition: {faults!r}")


def _shape_and_template_membership_fail_closed() -> None:
    base = _data()
    bad: list[dict[str, object]] = [{**base, "schema": 3}, {**base, "reviews": []},
                                  {**base, "unknown": True}]
    for field, value in (("owners", []), ("reviewed", []), ("tool", ""),
                         ("reviewed", ["1.2.3", "1.2.3"])):
        changed = copy.deepcopy(base)
        cast("list[dict[str, object]]", changed["reviews"])[0][field] = value
        bad.append(changed)
    duplicate = copy.deepcopy(base)
    cast("list[object]", duplicate["reviews"]).append(
        cast("list[object]", duplicate["reviews"])[0])
    bad.append(duplicate)
    bad.extend({**base, "template": template} for template in (
        ["${unknown}"], ["nothing reviewed"], ["${demo_0"], ["${demo_1}"]))
    for data in bad:
        expected, faults = _inspect(_files(data))
        ensure(expected is None and bool(faults), f"malformed review/template passed: {data!r}")
    files = _files()
    duplicate_key = files[devtools.DATA].replace('"schema": 2', '"schema": 2, "schema": 2')
    expected, faults = _inspect({**files, devtools.DATA: duplicate_key})
    ensure(expected is None and bool(faults) and "duplicate JSON key" in faults[0],
           "duplicate source fields are refused before validation")
    expected, faults = _inspect({**files, devtools.SCHEMA: '{"type":"not-a-type"}'})
    ensure(expected is None and bool(faults), "an unreadable schema cannot pass")


def _markers_and_missing_sources_fail_closed() -> None:
    files = _files()
    for absent in (devtools.DATA, devtools.SCHEMA, devtools.RECORD, "tools/uv.lock",
                   devtools.HOOK_CONFIG):
        _expected, faults = _inspect({path: text for path, text in files.items() if path != absent})
        ensure(bool(faults), f"a missing owner or source passed: {absent}")
    record = files[devtools.RECORD]
    for broken in (record.replace(devtools.BEGIN, "missing"),
                   record.replace(devtools.END, "missing"),
                   record + devtools.BEGIN + "\n", record + devtools.END + "\n",
                   record.replace(devtools.HEADING, "### Elsewhere")):
        expected, faults = _inspect({**files, devtools.RECORD: broken})
        ensure(expected is None and bool(faults), "ambiguous generation boundaries must refuse")


def _owner_readers_cover_every_supported_identity() -> None:
    commit = "a" * 40
    files = {"tools/uv.lock": _LOCK,
             "tools/pyproject.toml": '[project]\nrequires-python = "==3.14.7"\n'
                                       '[tool.uv]\nrequired-version = "==1.2.3"\n',
             "tools/opam/x.lock": 'installed: ["demo.1.2.3"]\n'
                                  f'package "demo" {{\nurl {{ src: "git+x#{commit}" }}\n}}\n',
             "tools/opam/y.lock": 'installed: ["demo.1.2.3"]\n',
             "constant.py": 'VERSION = "1.2.3"\n', "constant.sh": 'version=1.2.3\n',
             devtools.HOOK_CONFIG: 'repos:\n  - repo: https://github.com/example/hooks\n'
                                  f'    rev: {commit} # frozen: v1.2.3\n'}
    rows = [("uv", "tools/uv.lock", "demo", "1.2.3"),
            ("uv-required", "tools/pyproject.toml", "tool.uv.required-version", "1.2.3"),
            ("python", "tools/pyproject.toml", "project.requires-python", "3.14.7"),
            ("opam", "tools/opam/x.lock", "demo", "1.2.3"),
            ("opam-pin", "tools/opam/x.lock", "demo", commit),
            ("opam-every", "tools/opam/", "demo", "1.2.3"),
            ("opam-any", "tools/opam/", "demo", "1.2.3"),
            ("assign", "constant.py", "VERSION", "1.2.3"),
            ("shell", "constant.sh", "version", "1.2.3"),
            ("pre-commit", devtools.HOOK_CONFIG, "https://github.com/example/hooks", "1.2.3"),
            ("pre-commit-rev", devtools.HOOK_CONFIG, "https://github.com/example/hooks", commit)]
    with sandbox_tree(files) as root:
        reader = devtools.Owners(root, frozenset(files))
        for kind, path, key, expected in rows:
            ensure(reader.releases(devtools.Owner(kind, path, key)) == {expected},
                   f"the {kind} owner lost its identity")
    # Every owner must still refuse an absent indexed source instead of assuming agreement.
    with sandbox_tree({}) as root:
        for kind, path, key, _expected in rows:
            reader = devtools.Owners(root, frozenset())
            try:
                reader.releases(devtools.Owner(kind, path, key))
            except devtools.OwnerError:
                ensure(bool(reader.faults), "an owner refusal must retain its diagnostic")
            else:
                raise AssertionError(f"missing {kind} source passed")


def _uv_inventory_is_total() -> None:
    files = _files()
    local = '[[package]]\nname = "freehold-tools"\nversion = "0"\nsource = { virtual = "." }\n'
    _expected, faults = _inspect({**files, devtools.UV_LOCK: local + _LOCK})
    ensure(not faults, f"the virtual root needs no upstream review: {faults!r}")
    indirect = _LOCK.replace('"demo"', '"indirect"')
    _expected, faults = _inspect({**files, devtools.UV_LOCK: _LOCK + indirect})
    ensure(len(faults) == 1 and "indirect" in faults[0], f"unreviewed package passed: {faults!r}")
    for changed in (local, _LOCK + _LOCK, _LOCK.replace("pypi.org", "elsewhere.invalid"),
                    _LOCK + local.replace("freehold-tools", "indirect")):
        _expected, faults = _inspect({**files, devtools.UV_LOCK: changed})
        ensure(bool(faults), f"ambiguous or unsupported package inventory passed: {changed}")


def _hook_inventory_requires_reviews() -> None:
    files = _files()
    for extra in ("repos:\n  - repo: local\n", "repos:\n  - repo: https://example.invalid/hooks\n"
                  + "    rev: " + "b" * 40 + " # frozen: v1.0.0\n",
                  "repos:\n  - {repo: unreviewed, rev: v1}\n"):
        _expected, faults = _inspect({**files, devtools.HOOK_CONFIG: extra})
        ensure(bool(faults), f"an unreviewed hook route passed: {extra!r}")


def _hook_yaml_population_and_source_policy() -> None:
    commit = "a" * 40
    url = "https://github.com/example/hooks"
    canonical = f"repos:\n  - repo: {url}\n    rev: {commit} # frozen: v1.2.3\n"
    # Comments and scalar bodies describe keys without adding repository entries.
    decoy = ("description: |\n  - repo: unreviewed\n    rev: unsafe\n"
             "# - repo: local\n")
    for text in (canonical, decoy + canonical,
                 canonical.replace(url, f'"{url}"'), canonical.replace(url, f"'{url}'")):
        with sandbox_tree({devtools.HOOK_CONFIG: text}) as root:
            reader = devtools.Owners(root, frozenset({devtools.HOOK_CONFIG}))
            ensure(reader.releases(devtools.Owner("pre-commit", devtools.HOOK_CONFIG, url))
                   == {"1.2.3"}, "real keys must retain their frozen release")
            ensure(reader.releases(devtools.Owner("pre-commit-rev", devtools.HOOK_CONFIG, url))
                   == {commit}, "quoted repository values must retain the reviewed commit")
    rejected = [
        canonical.replace(f"    rev: {commit}", f'    "rev": {commit}'),
        canonical.replace(f"    rev: {commit}", f"    rev: &pin {commit}"),
        canonical.replace("    rev:", "    details: |\n      rev:"),
        canonical.replace("    rev:", "    hooks:\n      - rev:"),
        canonical.replace("# frozen: v1.2.3", "# frozen: v1.2.3 # unrelated"),
        canonical.replace("    rev:", "    rev: |\n      "),
        canonical + f"  - repo: {url}\n    rev: {commit} # frozen: v1.2.3\n",
        canonical.replace("    rev:", "    rev: discarded\n    rev:"),
        canonical + "repos: []\n",
        f"repos: [{{repo: {url}, rev: {commit}}}]\n",
        f"repos:\n  - &repo {{repo: {url}, rev: {commit}}}\n  - *repo\n",
        canonical.replace("    rev:", "    <<: {rev: unsafe}\n    rev:"),
        canonical.replace("    rev:", "    rev: !unreviewed"),
        "repos: [\n", "repos: {}\n", "repos: [not-a-mapping]\n", "repos: [{}]\n",
    ]
    for text in rejected:
        with sandbox_tree({devtools.HOOK_CONFIG: text}) as root:
            reader = devtools.Owners(root, frozenset({devtools.HOOK_CONFIG}))
            try:
                reader.releases(devtools.Owner("pre-commit-rev", devtools.HOOK_CONFIG, url))
            except devtools.OwnerError:
                ensure(bool(reader.faults), "a YAML/source-policy refusal needs a diagnostic")
            else:
                raise AssertionError(f"an ambiguous or noncanonical hook pin passed: {text!r}")
    # Meta has no external revision; key-like scalar text remains only text.
    files = _files()
    text = decoy + "repos:\n  - repo: meta\n    hooks: [{id: check-useless-excludes}]\n"
    _expected, faults = _inspect({**files, devtools.HOOK_CONFIG: text})
    ensure(not faults, f"scalar/comment decoys must not become unreviewed repositories: {faults!r}")


def _view_preserves_unrelated_document_bytes() -> None:
    before = "outside\r\n" + devtools.HEADING + "\n" + devtools.BEGIN + "\n"
    after = devtools.END + "\nother\r\n"
    ensure(devtools.view(before + "old\n" + after, "new\n") == before + "new\n" + after,
           "generation may replace only its marked body")


def _rows_require_explicit_owners_or_dispositions() -> None:
    base = _data()
    damaged: list[dict[str, object]] = [
        {**base, "template": ["", extra, "${development_tools_table}", ""]}
        for extra in ("| Rogue | MIT | Unreviewed 9.9.9. |", "  | Rogue | MIT | Unreviewed. |",
                      "prefix ${development_tools_table}")]
    for key, value in (("reviews", []), ("reviews", ["unreviewed"]),
                       ("standing", "Unreviewed 9.9.9."),
                       ("tool", "Demo\n| Rogue | MIT | Unreviewed. |"),
                       ("license", "MIT | BSD-3-Clause"),
                       ("disposition", "A second conflicting treatment.")):
        changed = copy.deepcopy(base)
        cast("list[dict[str, object]]", changed["rows"])[0][key] = value
        damaged.append(changed)
    for key in ("reviews", "id", "license", "standing"):
        changed = copy.deepcopy(base)
        del cast("list[dict[str, object]]", changed["rows"])[0][key]
        damaged.append(changed)
    changed = copy.deepcopy(base)
    rows = cast("list[dict[str, object]]", changed["rows"])
    rows.append(copy.deepcopy(rows[0]))
    damaged.append(changed)
    changed = copy.deepcopy(base)
    cast("list[dict[str, object]]", changed["rows"]).append(
        {"id": "Rogue", "tool": "Rogue", "license": "MIT", "standing": "Unreviewed 9.9.9."})
    damaged.append(changed)
    for data in damaged:
        expected, faults = _inspect(_files(data))
        ensure(expected is None and bool(faults), f"unowned or malformed table input passed: {data!r}")
    declared = copy.deepcopy(base)
    cast("list[dict[str, object]]", declared["rows"]).append(
        {"id": "Measured", "tool": "Measured", "license": "MIT", "standing": "Measured at 9.9.9.",
         "disposition": "Historical measurement; no current dependency pin is claimed."})
    expected, faults = _inspect(_files(declared))
    ensure(not faults and expected is not None and "| Measured | MIT | Measured at 9.9.9. |" in expected,
           f"an explicit existing-style disposition remains allowed: {faults!r}")


def _fixed_owner_descriptors_cannot_name_ignored_fields() -> None:
    files = {"tools/opam/x.lock": 'installed: ["demo.1.2.3"]\n',
             "tools/pyproject.toml": '[tool.uv]\nrequired-version = "==1.2.3"\n'}
    with sandbox_tree(files) as root:
        for owner in (devtools.Owner("opam-any", "elsewhere/", "demo"),
                      devtools.Owner("opam-every", "tools/opam/unread/", "demo"),
                      devtools.Owner("uv-required", "tools/pyproject.toml", "ignored.field")):
            reader = devtools.Owners(root, frozenset(files))
            try:
                reader.releases(owner)
            except devtools.OwnerError:
                ensure(bool(reader.faults), "invalid owner descriptors must retain a refusal")
            else:
                raise AssertionError(f"an ignored owner path or key was accepted: {owner!r}")


def _verilator_review_binding_preserves_retired_rule_refusals() -> None:
    data = _data()
    reviews = cast("list[dict[str, object]]", data["reviews"])
    reviews[0]["owners"] = [{"kind": "assign", "path": "tools/vos/cli/rtl.py",
                              "key": "VERILATOR_PIN"},
                             {"kind": "uv", "path": devtools.UV_LOCK, "key": "demo"}]
    files = {**_files(data), "tools/vos/cli/rtl.py": 'VERILATOR_PIN = "1.2.3"\n'}
    expected, faults = _inspect(files)
    ensure(expected == files[devtools.RECORD] and not faults,
           f"the reviewed assignment and generated row must agree: {faults!r}")
    for source in ('VERILATOR_PIN = "2.0.0"\n', "",
                   'VERILATOR_PIN = "1.2.3"\nVERILATOR_PIN = "1.2.3"\n'):
        _expected, faults = _inspect({**files, "tools/vos/cli/rtl.py": source})
        ensure(bool(faults), f"a changed, absent or ambiguous assignment passed: {source!r}")
    _expected, faults = _inspect({path: content for path, content in files.items()
                                 if path != "tools/vos/cli/rtl.py"})
    ensure(bool(faults), "a missing indexed Verilator owner must refuse")
    moved_review = copy.deepcopy(data)
    cast("list[dict[str, object]]", moved_review["reviews"])[0]["reviewed"] = ["2.0.0"]
    _expected, faults = _inspect({**files, devtools.DATA: json.dumps(moved_review)})
    ensure(bool(faults), "a changed review must still match the enforced source release")
    moved = files[devtools.RECORD].replace("Reviewed 1.2.3", "Reviewed 2.0.0")
    expected, faults = _inspect({**files, devtools.RECORD: moved})
    ensure(expected == files[devtools.RECORD] and not faults,
           "the displayed edition is regenerated from its authored review")
    for fields in (("rows",), ("reviews",), ("rows", "reviews")):
        removed = copy.deepcopy(data)
        for field in fields:
            removed[field] = []
        # Keep unrelated data so a missing Verilator row cannot pass by satisfying
        # the general nonempty-list constraint with another tool's review.
        cast("list[dict[str, object]]", removed["reviews"]).append(
            {"id": "unrelated", "tool": "Other", "subject": "release", "reviewed": ["1.2.3"],
             "owners": [{"kind": "uv", "path": "tools/uv.lock", "key": "demo"}]})
        cast("list[dict[str, object]]", removed["rows"]).append(
            {"id": "Other", "tool": "Other", "license": "MIT", "standing": "${unrelated_0}",
             "reviews": ["unrelated"]})
        expected, faults = _inspect({**files, devtools.DATA: json.dumps(removed)})
        ensure(expected is None and bool(faults),
               f"removing the Verilator row or review must refuse: {fields!r}")
        if fields == ("rows", "reviews"):
            ensure("$.rows" in faults[0] and "does not contain" in faults[0],
                   f"the mandatory row schema must catch joint removal: {faults!r}")


def _shipped_review_view_and_owners_agree() -> None:
    root = TOOLS.parent
    text = (root / devtools.RECORD).read_text(encoding="utf-8")
    expected, faults = devtools.inspect(root, frozenset(corpus.read_index(root).files), text)
    ensure(expected == text and not faults,
           f"the structured migration must preserve all current review evidence: {faults!r}")


def _workflow_actions_keep_review_identity_and_population() -> None:
    files = _files()
    workflow = ".github/workflows/a.yml"
    source = files[workflow]
    sha = "a" * 40
    _expected, faults = _inspect({**files, workflow: source + source.split("steps:\n")[1].replace(
        "example/action@", "example/action/restore@")})
    ensure(not faults, f"sub-actions share their repository review: {faults!r}")
    for changed, reason in (
        (source.replace(sha, "a" * 39 + "b"), "a changed identity needs a licence reading"),
        (source.replace("v1.2.3", "v1.2.4"), "reviewed"),
        (source.replace(sha + " # v1.2.3", "v1"), "full commit"),
        (source.replace(" # v1.2.3", ""), "full commit"),
        (source + "      continuation\n", "invalid YAML"),
        (source.replace("example/action", "other/action"), "no structured action review"),
        (source.replace("uses:", '"u\\x73es":'), "bare block"),
        (source + "  - {uses: other/action@v1}\n", "bare block"),
        (source + "  - uses: other/action@v1\n    uses: other/action@v2\n", "duplicate YAML key"),
        (source + "  - &a {run: harmless}\n  - *a\n", "aliases and cycles"),
        ("jobs: {}\n", "states an action reference"),
        ("jobs: [", "invalid YAML"),
    ):
        _expected, faults = _inspect({**files, workflow: changed})
        ensure(any(reason in fault for fault in faults),
               f"changed or ambiguous workflow must refuse ({reason}): {faults!r}")
    _expected, faults = _inspect({path: value for path, value in files.items() if path != workflow})
    ensure(any("carries no workflow" in fault for fault in faults), "no workflow must refuse")
    data = _data()
    extra = copy.deepcopy(cast("list[dict[str, object]]", data["actions"])[0])
    extra["repository"] = "unused/action"
    cast("list[dict[str, object]]", data["actions"]).append(extra)
    _expected, faults = _inspect({**files, devtools.DATA: json.dumps(data)})
    ensure(any("unused/action has a review but no workflow runs it" in fault for fault in faults),
           f"unused action reviews must refuse: {faults!r}")
    _expected, faults = _inspect({**files, workflow: source + "  # uses: other/action@v1\n"
                                + "  - run: |\n      uses: other/action@v1\n"})
    ensure(not faults, f"comments and command scalar bodies declare no actions: {faults!r}")


def _action_declarations_generate_pinned_terms_without_independent_urls() -> None:
    files = _files()
    for field, value in (
        ("repository", ""), ("repository", "example/action/path"),
        ("repository", "../action"), ("repository", "example/.."),
        ("commit", "a" * 39), ("release", "main"),
        ("licence_paths", []), ("licence_paths", ["/"]),
        ("licence_paths", ["../LICENSE"]), ("licence_paths", ["dir/../LICENSE"]),
        ("licence_paths", ["LICENSE?raw=1"]), ("licence_paths", ["LICENSE#part"]), ("licence_paths", ["LICENSE\n"]),
        ("licence_paths", ["LICENSE", "LICENSE"]),
    ):
        data = _data()
        cast("list[dict[str, object]]", data["actions"])[0][field] = value
        expected, faults = _inspect({**files, devtools.DATA: json.dumps(data)})
        ensure(expected is None and bool(faults), f"malformed action field passed: {field}={value!r}")
    for field in ("repository", "commit", "release", "license", "description", "attribution", "notice"):
        data = _data()
        action = cast("list[dict[str, str]]", data["actions"])[0]
        action[field] += "\n"
        expected, faults = _inspect({**files, devtools.DATA: json.dumps(data)})
        ensure(expected is None and bool(faults), f"terminal newline passed: {field}")
    for field in ("license", "description", "attribution", "notice"):
        for url in ("https://github.com/example/action/tree/main", "www.github.com/example/action",
                    "[terms](https://github.com/other/repo)", '<a href="https://example.com">x</a>'):
            data = _data()
            cast("list[dict[str, object]]", data["actions"])[0][field] = url
            expected, faults = _inspect({**files, devtools.DATA: json.dumps(data)})
            ensure(expected is None and bool(faults), f"independent action URL passed: {field}")
    actions = cast("list[object]", _data()["actions"])
    for value in ([], [actions[0], actions[0]]):
        expected, faults = _inspect({**files, devtools.DATA: json.dumps({**_data(), "actions": value})})
        ensure(expected is None and bool(faults), "missing or duplicate action identities must refuse")
    expected, faults = _inspect({**files, devtools.RECORD: files[devtools.RECORD].replace(
        "/blob/" + "a" * 40 + "/LICENSE", "/blob/main/LICENSE")})
    ensure(expected == files[devtools.RECORD] and not faults,
           "stale generated licence URLs are restored from the single reviewed identity")


def _local_files(*, alias: bool = False) -> dict[str, str]:
    data = _data()
    checkout = ""
    if alias:
        review = copy.deepcopy(cast("list[dict[str, object]]", data["actions"])[0])
        review.update(repository="actions/checkout", commit="b" * 40)
        cast("list[dict[str, object]]", data["actions"]).append(review)
        checkout = ("  - uses: actions/checkout@" + "b" * 40 + " # v1.2.3\n"
                    "    with:\n      ref: ${{ github.sha }}\n      path: .target-ci\n"
                    "      sparse-checkout: .github/actions/fixture\n")
    files = _files(data)
    prefix = "./.target-ci/" if alias else "./"
    files[".github/workflows/a.yml"] = "steps:\n" + checkout + "  - uses: " + prefix + ".github/actions/fixture\n"
    files[".github/actions/fixture/action.yml"] = ("name: Authored fixture\nruns:\n  using: composite\n"
        "  steps:\n    - uses: example/action@" + "a" * 40 + " # v1.2.3\n")
    return files


def _local_composites_keep_pin_and_population_policy() -> None:
    files = _local_files()
    workflow, metadata = ".github/workflows/a.yml", ".github/actions/fixture/action.yml"
    source = files[metadata]
    _expected, faults = _inspect(files)
    ensure(not faults, f"a reachable authored composite supplies its external review usage: {faults!r}")
    nested = ".github/actions/nested/action.yaml"
    files[nested] = source
    files[metadata] = "name: Wrapper\nruns:\n  using: composite\n  steps:\n    - uses: ./.github/actions/nested\n"
    _expected, faults = _inspect(files)
    ensure(not faults, f"nested authored composite references are audited: {faults!r}")
    for changed, reason in (
            (source.replace("a" * 40, "c" * 40), "a changed identity needs a licence reading"),
            (source.replace("a" * 40 + " # v1.2.3", "v1"), "full commit"),
            (source.replace(" # v1.2.3", ""), "full commit"),
            (source.replace("example/action", "unreviewed/action"), "no structured action review"),
            (source.replace("uses:", '"uses":'), "bare block"),
            (source.replace("using: composite", "using: node24"), "composite runs"),
            ("runs: [", "invalid YAML")):
        _expected, faults = _inspect({**files, nested: changed})
        ensure(any(reason in fault for fault in faults), f"nested composite mutation escaped ({reason}): {faults!r}")
    _expected, faults = _inspect({**files, nested: files[metadata]})
    ensure(any("recursive local action cycle" in fault for fault in faults), f"cycles refuse: {faults!r}")
    unused = {**_local_files(), workflow: "steps:\n  - uses: ./.github/actions/empty\n",
              ".github/actions/empty/action.yml": "runs:\n  using: composite\n  steps:\n    - run: echo fixture\n"}
    _expected, faults = _inspect(unused)
    ensure(any("has a review but no workflow runs it" in fault for fault in faults),
           f"unused composites do not supply workflow usage: {faults!r}")
    _expected, faults = _inspect({**unused, metadata: source.replace("example/action", "unreviewed/action")})
    ensure(any("no structured action review" in fault for fault in faults),
           f"unused authored composites still require reviewed external pins: {faults!r}")


def _local_paths_fail_closed() -> None:
    files = _local_files()
    workflow, metadata = ".github/workflows/a.yml", ".github/actions/fixture/action.yml"
    for reference in ("./.github/actions/absent", "./.github/actions/fixture/../other", "./.github/actions//fixture",
                      "./.github/actions/${{ inputs.action }}", "./.github/actions/fixture@main",
                      "./other/action", ".\\.github\\actions\\fixture", "/outside/action"):
        _expected, faults = _inspect({**files, workflow: f"steps:\n  - uses: {reference}\n"})
        ensure(bool(faults), f"unsafe or unknown local reference passed: {reference!r}")
    for changed in (files[workflow].replace("fixture\n", "fixture # comment\n"),
                    files[workflow].replace("uses:", '"uses":'),
                    "steps:\n  - uses: >-\n      ./.github/actions/fixture\n"):
        _expected, faults = _inspect({**files, workflow: changed})
        ensure(bool(faults), "local references retain single-line bare-key policy")
    _expected, faults = _inspect({path: content for path, content in files.items() if path != metadata})
    ensure(any("exactly one tracked" in fault for fault in faults), f"missing metadata refuses: {faults!r}")
    _expected, faults = _inspect({**files, metadata.removesuffix("yml") + "yaml": files[metadata]})
    ensure(any("exactly one tracked" in fault for fault in faults), f"ambiguous metadata refuses: {faults!r}")
    with sandbox_tree(files) as root:
        _expected, faults = devtools.inspect(root, frozenset(path for path in files if path != metadata),
                                            files[devtools.RECORD])
        ensure(any("exactly one tracked" in fault for fault in faults),
               f"untracked working-tree metadata cannot authorize a local action: {faults!r}")


def _local_workflow_calls() -> None:
    files = _files()
    caller, called = ".github/workflows/caller.yml", ".github/workflows/a.yml"
    files[called] = "on:\n  workflow_call:\n" + files[called]
    files[caller] = f"jobs:\n  test:\n    uses: ./{called}\n"
    _expected, faults = _inspect(files)
    ensure(not faults, f"a job can call an audited workflow at its own revision: {faults!r}")
    for change, reason in (
            ({called: files[called].replace("workflow_call", "workflow_dispatch")}, "workflow_call"),
            ({called: files[called].replace("a" * 40, "b" * 40)}, "a changed identity"),
            ({caller: files[caller].replace("a.yml", "missing.yml")}, "tracked local workflow"),
            ({caller: files[caller].replace("a.yml", "a.yml@main")}, "tracked local workflow"),
            ({caller: files[caller].replace("a.yml", "../workflows/a.yml")}, "tracked local workflow"),
            ({caller: "steps:\n  - uses: ./" + called + "\n"}, "canonical .github/actions"),
            ({called: files[called] + files[caller]}, "recursive local action cycle")):
        _expected, faults = _inspect({**files, **change})
        ensure(any(reason in fault for fault in faults), f"workflow call escaped {reason}: {faults!r}")


def _local_alias_requires_its_own_dispatch_checkout() -> None:
    files = _local_files(alias=True)
    workflow = ".github/workflows/a.yml"
    source = files[workflow]
    _expected, faults = _inspect(files)
    ensure(not faults, f"a prior same-repository dispatch checkout supplies the local alias: {faults!r}")
    _expected, faults = _inspect({**files, workflow: source.replace("    with:\n", "    with:\n      repository: ${{ github.repository }}\n")})
    ensure(not faults, f"explicit current repository has the same trusted identity: {faults!r}")
    checkout, call = source.split("  - uses: ./.target-ci/", 1)
    call = "  - uses: ./.target-ci/" + call
    for changed in (
            source.replace("ref: ${{ github.sha }}", "ref: main"),
            source.replace("    with:\n", "    with:\n      repository: foreign/repository\n"),
            source.replace("path: .target-ci", "path: other"),
            source.replace("sparse-checkout: .github/actions/fixture", "sparse-checkout: .github/actions/other"),
            source.replace("    with:\n", "    if: false\n    with:\n"),
            source.replace("    with:\n", "    continue-on-error: true\n    with:\n"),
            source.replace("    with:\n", "    with:\n      sparse-checkout-cone-mode: false\n"),
            "steps:\n" + call + checkout.removeprefix("steps:\n"),
            "jobs:\n  first:\n    " + checkout.replace("\n", "\n    ").rstrip() + "\n  second:\n    steps:\n    " + call.replace("\n", "\n    ").rstrip() + "\n",
            checkout + checkout.removeprefix("steps:\n").replace("ref: ${{ github.sha }}", "ref: main") + call,
            checkout + "  - uses: actions/checkout@" + "b" * 40 + " # v1.2.3\n" + call,
            checkout + "  - uses: actions/checkout@" + "b" * 40 + " # v1.2.3\n    with:\n      ref: ${{ github.sha }}\n" + call):
        _expected, faults = _inspect({**files, workflow: changed})
        ensure(any("local action alias needs" in fault for fault in faults),
               f"an alias without its own prior trusted checkout passed: {faults!r}")


def _local_metadata_symlinks_refuse() -> None:
    files = _local_files()
    metadata = ".github/actions/fixture/action.yml"
    with sandbox_tree(files) as root:
        retained = root / "source.yml"
        retained.write_text(files[metadata], encoding="utf-8")
        (root / metadata).unlink()
        (root / metadata).symlink_to(retained)
        _expected, faults = devtools.inspect(root, frozenset(files), files[devtools.RECORD])
        ensure(any("must not follow a symlink" in fault for fault in faults),
               f"a metadata symlink cannot supply authored action source: {faults!r}")


def cases() -> list[Case]:
    return [Case("identity-and-generated-bytes-are-independent",
                 _identity_and_generated_bytes_are_independent),
            Case("shape-and-template-membership-fail-closed", _shape_and_template_membership_fail_closed),
            Case("markers-and-missing-sources-fail-closed", _markers_and_missing_sources_fail_closed),
            Case("owner-readers-cover-every-supported-identity", _owner_readers_cover_every_supported_identity),
            Case("all-locked-packages-need-review", _uv_inventory_is_total),
            Case("hook-inventory-requires-reviews", _hook_inventory_requires_reviews),
            Case("hook-yaml-population-and-source-policy", _hook_yaml_population_and_source_policy),
            Case("view-preserves-unrelated-document-bytes", _view_preserves_unrelated_document_bytes),
            Case("rows-require-explicit-owners-or-dispositions", _rows_require_explicit_owners_or_dispositions),
            Case("fixed-owner-descriptors-cannot-name-ignored-fields",
                 _fixed_owner_descriptors_cannot_name_ignored_fields),
            Case("verilator-review-binding-preserves-retired-rule-refusals",
                 _verilator_review_binding_preserves_retired_rule_refusals),
            Case("workflow-actions-keep-review-identity-and-population",
                 _workflow_actions_keep_review_identity_and_population),
            Case("action-declarations-generate-pinned-terms-without-independent-urls",
                 _action_declarations_generate_pinned_terms_without_independent_urls),
            Case("local-composites-keep-pin-and-population-policy", _local_composites_keep_pin_and_population_policy),
            Case("local-paths-fail-closed", _local_paths_fail_closed),
            Case("local-workflow-calls", _local_workflow_calls),
            Case("local-alias-requires-its-own-dispatch-checkout", _local_alias_requires_its_own_dispatch_checkout),
            Case("local-metadata-symlinks-refuse", _local_metadata_symlinks_refuse, lane="guest"),
            Case("shipped-review-view-and-owners-agree", _shipped_review_view_and_owners_agree)]
