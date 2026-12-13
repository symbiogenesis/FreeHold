# Optional native Sail language server

These commands run in the native guest lane; the Windows dispatcher takes the
same commands into WSL. No editor or agent extension is required.

```console
python tools/run.py sail-lsp install --json
python tools/run.py sail-lsp status --json
python tools/run.py sail-lsp serve
python tools/run.py sail-lsp qualify --json
```

Use `python3` on Linux. `serve` accepts standard LSP over JSON-RPC 2.0 with
Content-Length framing on stdin/stdout. Configure any LSP client to launch that
command from the checkout. This launcher always supplies a separate native
`--log-file`, so the server's own log stays in the lane's log location rather
than on the client's streams.
Configure the client to send `workspace/didChangeWatchedFiles` for
`**/*.sail` and `**/*.sail_project` in its workspace. This server does not request
dynamic watcher registration. The dependency-refresh patch handles these
standard notifications and `textDocument/didSave`; clients that omit both must
restart the server after an external dependency edit. UTF-16 positions and
incremental or full-buffer changes follow the server's advertised capabilities.

The optional install reads the complete existing `tools/opam/sail.lock` package
inventory and refuses drift. It builds the SHA-256-pinned archives in
[sources.lock.json](sources.lock.json) into the checkout's native
`sail-lsp/prefix`. It writes no opam switch and does not replace `sail`. The
private Libsail and the LSP server are built from the
[shared Sail release archive](../sail-source.json), also used by Isla and
emitter qualification. `install` checks the archive's SHA-256 and refuses a
version outside `tools/opam/sail.lock`. The `sail_lsp.opam` package
label inside an archive can lag its release; the archive, not that label,
identifies the server's source.
The dependency closure adds the LSP/JSON-RPC runtime, its JSON conversion and
UTF library, and the UTF library's build helper. Compiler, dune, Yojson, and
other build dependencies come from the existing exact lock without solving
another package graph. Sources and license notices remain in the native lane.

`status` verifies the receipt, current recipe identity and installed artifact
hashes. The recipe binds the archive and Sail locks, shared release pin, installer and
dependency-refresh patch. A change to any input makes the installation stale.
`install` reuses a valid installation or reports why it needs rebuilding.
Unreadable recipe inputs stop installation before cleanup.
[Archive lock](sources.lock.json) · [Sail lock](../opam/sail.lock) ·
[Installer](../vos/saillsp.py) · [Dependency patch](dependency-refresh.patch)

A rebuild verifies each archive's SHA-256, downloads missing or corrupt
archives again, and extracts the sources into fresh trees. It removes the old
receipt before emptying the prefix and configuration, so `status` can accept
only a completed rebuild. The native lane holds the installation, qualification
output and logs. The receipt records sources, licenses, inherited packages and
installed artifact hashes to detect drift. It relies on the integrity of the
local receipt.

[dependency-refresh.patch](dependency-refresh.patch) is the maintained local
change to [upstream handler.ml at the source pin](https://github.com/rems-project/sail/blob/3df54034910b31a1e00d948ee965b2e9603d68e0/src/sail_lsp/handler.ml).
It reloads changed compiler-owned file contents, preserves editor-owned unsaved
buffers, rebuilds project checking state, and publishes diagnostics for every
open document. Missing or unreadable dependencies clear typed state and produce
an explicit diagnostic. Restoring the dependency permits a new check. The patch
also adapts initialization and whole/partial text-change constructors to the
pinned LSP runtime while preserving those handlers' behavior. Its upstream
context and authored changes carry BSD-2-Clause; the selected upstream
[license notice](SAIL-LICENSE.md) is retained verbatim. No upstream compiler or
server source is otherwise vendored. Patch application requires the existing
native `patch` utility and refuses mismatched context (`--fuzz=0`).

The upstream dependency-refresh PR also covers symlink retargeting for open
buffers. Run the pinned FreeHold integration with its existing dependency and
project-isolation checks and a symlink-retarget case before retiring the patch.
[Upstream PR tracker](../../docs/implementation/upstream-prs.md#upstream-2)

`qualify` uses tracked two-file fixtures and opens the actual curated CHERI
source. It exercises initialization, diagnostics, hover, definition navigation,
an unsaved edit, a saved dependency edit, request cancellation, and a fresh
server process. Dependency regression also checks restoration, deletion, and
preservation of an unsaved dependent buffer. Its batch comparisons use the unchanged locked Sail with strict
flags on the same saved candidate bytes. Unsaved-buffer comparison materializes
the candidate only in its private native fixture. The default response budget
is 90 seconds per operation; `--timeout` accepts 1 through 600. Reports preserve
responses, separate live and batch timings, server peak RSS, transcripts, raw batch diagnostics and
exit codes. No timing here establishes a productivity improvement.

A failed capability remains failed in the report. Cancellation notifications
are advisory in LSP: a valid completed response passes the protocol check but
does not establish interrupted work. The separate work-interruption observation
is optional and remains false when unobserved. Terminating the server and
starting a new session provides the tested cancellation fallback. `qualify`
returns nonzero if any required check failed; `all_capabilities_passed` also
includes the optional observation. This does not disable the separately
launched server or grant it acceptance authority. Batch compilation and all
affected model, property, differential and proof gates retain their existing
meaning. The [shared workflow](../../docs/assurance/sail-assistance.md) owns that
policy; [the output schema](../sail-lsp.schema.json) owns status/report shapes.
