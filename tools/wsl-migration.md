# Restore the retained WSL environment on another computer

Back up the WSL distribution holding Q39 and Q43 artifacts and the matching
Windows contained-compiler checkout. On this host, back up the recovered
distribution below.

## Current host status

As of **2026-11-29**, the default WSL2 distribution is ARM64 `Ubuntu-26.04`.
It has Python 3.15 at `/usr/local/bin/python3`, [pinned uv](pyproject.toml),
native C/C++ tools, the [reviewed opam client](vos/opam_client.py), the
[pinned solver](vos/env.py#z3_install) and the locked [Sail and Rocq switches](opam/README.md).
`python tools/run.py provision --check --only gate` passes.
From Windows, `python tools/run.py model lane` reports native ext4 build and log roots.

The separate ARM64 WSL2 distribution uses the recovered image under
`C:\Users\symbi\WSL-Recovered-20261124`. Use `wsl --list --verbose` to find
its registered name ending in `-Restored`.
Before registration, the copy matched the source image's SHA-256 on `D:`.
It contains both sealed Q39 VM compilation candidates, the Q43 controller
receipt and cache index, installed switches and build logs. The compiler
binaries, source archives, locks, seals and Q43 metadata match the
[compilation catalog and index bundle](../docs/implementation/contracts/contained-compiler-reuse.md#retained-incomplete-compilation).

The recovered private compiler checkout at
`C:\Users\symbi\WSL-Recovered-20261124\verifiedos-cheri-compcert` contains the
recorded validator commit. Before reuse, validate the sealed inputs, libraries,
helpers and historical path bindings. An interrupted audit must start over.

The original three-root Sail census controls and readings remain unavailable.
Run full native census generation, validation and replay on
[GitHub-hosted Actions](../docs/implementation/contracts/sail-support-census.md#hosted-only-execution).

## Restore procedure for another computer

Run the examples in PowerShell. Use the artifact-bearing distribution for
`$oldDistro` and the new computer's installed distribution for `$newDistro`.
Set `$transfer` on both computers and update the matching WSL path under
`/mnt/` when the drive differs. Finish builds and close applications using
the old distribution. Keep archives and private compiler data outside the
public Git index.

## 1. Export on the old computer

[Microsoft's WSL command reference](https://learn.microsoft.com/en-us/windows/wsl/reference)
documents distribution export, import, termination and default selection.

```powershell
wsl --list --verbose
$oldDistro = 'Ubuntu'
$transfer = 'E:\FreeHold-transfer'
New-Item -ItemType Directory -Force -Path $transfer | Out-Null

$oldArchitecture = wsl --distribution $oldDistro --user root -- uname -m
if ($LASTEXITCODE -ne 0 -or -not $oldArchitecture) {
    throw 'Could not read the old architecture'
}
$oldArchitecture | Set-Content -Encoding ascii -LiteralPath "$transfer\architecture.txt" -ErrorAction Stop

wsl --terminate $oldDistro
if ($LASTEXITCODE -ne 0) { throw 'Could not stop the old distribution' }
wsl --export $oldDistro "$transfer\Ubuntu.tar"
if ($LASTEXITCODE -ne 0) { throw 'WSL export failed' }

(Get-FileHash -Algorithm SHA256 -LiteralPath "$transfer\Ubuntu.tar").Hash |
    Set-Content -Encoding ascii -LiteralPath "$transfer\Ubuntu.tar.sha256"
```

The export preserves the Linux filesystem, including builds, opam roots,
logs, caches, home directories and `/etc`.

Copy both Windows repositories with their hidden `.git` data, worktrees and
ignored outputs. Set `$compilerSource` to the checkout matching the retained
inputs. Use fresh transfer directories. Robocopy returns codes below 8 on
success.

```powershell
$oldRepos = 'C:\Users\symbi\source\repos'
$compilerSource = Join-Path $oldRepos 'verifiedos-cheri-compcert'
$repositories = @{
    'verifiedos-cheri-compcert' = $compilerSource
    'FreeHold' = Join-Path $oldRepos 'FreeHold'
}
foreach ($repoName in $repositories.Keys) {
    $source = $repositories[$repoName]
    if (-not (Test-Path -LiteralPath $source -PathType Container)) {
        throw "Missing repository: $source"
    }
    robocopy $source "$transfer\WindowsRepos\$repoName" /E /COPY:DAT /DCOPY:DAT /XJ /R:2 /W:2
    if ($LASTEXITCODE -ge 8) { throw "Repository copy failed: $repoName" }
}
if (Test-Path -LiteralPath "$env:USERPROFILE\.wslconfig") {
    Copy-Item -LiteralPath "$env:USERPROFILE\.wslconfig" -Destination "$transfer\old.wslconfig"
}
```

Keep the original directories until restoration passes. Compare the saved
`.wslconfig` to the new laptop's memory, CPU and disk settings. Back up any
junction targets separately because `/XJ` excludes them.

## 2. Check the transfer and architecture on the new computer

Verify the transferred archive against its saved SHA-256. For a VHDX backup,
use the saved digest and architecture for that image.

```powershell
$transfer = 'E:\FreeHold-transfer'
$expected = (Get-Content -LiteralPath "$transfer\Ubuntu.tar.sha256" -Raw -ErrorAction Stop).Trim()
$archiveHash = (Get-FileHash -Algorithm SHA256 -LiteralPath "$transfer\Ubuntu.tar" -ErrorAction Stop).Hash
if ($archiveHash -ne $expected) {
    throw 'The transferred WSL archive hash differs'
}
$oldArchitecture = (Get-Content -LiteralPath "$transfer\architecture.txt" -Raw -ErrorAction Stop).Trim()
```

Read the new guest's architecture. For a VHDX restore, set `$oldArchitecture`
from the backup record.

```powershell
wsl --list --verbose
$newDistro = 'Ubuntu'
$newArchitecture = wsl --distribution $newDistro --user root -- uname -m
if ($LASTEXITCODE -ne 0 -or -not $newArchitecture -or -not $oldArchitecture) {
    throw 'Both architectures are required to choose a restore route'
}
"Saved distribution: $oldArchitecture. New distribution: $newArchitecture."
```

Use step 3a if the architectures match and step 3b if they differ.

## 3a. Matching architectures: restore the whole distribution

Import under a fresh name and directory to preserve the installed guest.
[Microsoft's custom-distribution guide](https://learn.microsoft.com/en-us/windows/wsl/use-custom-distro)

```powershell
wsl --import FreeHold-Restored C:\WSL\FreeHold-Restored "$transfer\Ubuntu.tar" --version 2
if ($LASTEXITCODE -ne 0) { throw 'WSL import failed' }
```

For a verified offline `ext4.vhdx` backup, use the VHDX import command.

```powershell
wsl --import FreeHold-Restored C:\WSL\FreeHold-Restored "$transfer\ext4.vhdx" --vhd
if ($LASTEXITCODE -ne 0) { throw 'WSL import failed' }
```

After the import, check the restored paths before selecting the distribution
for the repository dispatcher, which invokes the default distribution as root.

```powershell
wsl --distribution FreeHold-Restored --user root -- ls -ld /root/build /root/.opam /root/logs
if ($LASTEXITCODE -ne 0) { throw 'Expected retained paths are missing' }
wsl --set-default FreeHold-Restored
if ($LASTEXITCODE -ne 0) { throw 'Could not set the WSL default' }
```

## 3b. Different architectures: retain old files separately

Extract the tar export into a fresh directory in `$newDistro`. Adjust the
archive path for the transfer drive.

```powershell
wsl --distribution $newDistro --user root -- mkdir /root/old-wsl-snapshot
if ($LASTEXITCODE -ne 0) { throw 'Use a fresh snapshot directory' }
wsl --distribution $newDistro --user root -- tar --numeric-owner --same-permissions -xpf /mnt/e/FreeHold-transfer/Ubuntu.tar -C /root/old-wsl-snapshot
if ($LASTEXITCODE -ne 0) { throw 'Snapshot extraction failed' }
wsl --distribution $newDistro --user root -- ls -ld /root/old-wsl-snapshot/root/build /root/old-wsl-snapshot/root/.opam /root/old-wsl-snapshot/root/logs
if ($LASTEXITCODE -ne 0) { throw 'Expected retained paths are missing' }
```

Keep the old system files and opam switches inside the snapshot directory
and retain the original tar. Rebuild the pinned toolchains for the new
architecture and regenerate outputs whose identities change. Historical
seals bind their original paths and executables. Start a fresh audit on
validated inputs for a new Q39 qualification.
[Local switch installation](opam/README.md#local-switch-installation) · [Hosted validation](../AGENTS.md#tool-execution-and-validation)

## 4. Restore the private Windows source and preserve the old public checkout

Use fresh destinations. Restore the contained compiler and its Git metadata
at their original path to preserve historical absolute-path bindings.

```powershell
$privateRepo = 'C:\Users\symbi\source\repos\verifiedos-cheri-compcert'
if (Test-Path -LiteralPath $privateRepo) { throw 'Private destination already exists; inspect it first' }
robocopy "$transfer\WindowsRepos\verifiedos-cheri-compcert" $privateRepo /E /COPY:DAT /DCOPY:DAT /XJ /R:2 /W:2
if ($LASTEXITCODE -ge 8) { throw 'Private repository restore failed' }

$oldPublicRepo = 'C:\Users\symbi\source\repos\FreeHold-old-snapshot'
if (Test-Path -LiteralPath $oldPublicRepo) { throw 'Public snapshot destination already exists' }
robocopy "$transfer\WindowsRepos\FreeHold" $oldPublicRepo /E /COPY:DAT /DCOPY:DAT /XJ /R:2 /W:2
if ($LASTEXITCODE -ge 8) { throw 'Public snapshot restore failed' }
```

Keep the active FreeHold checkout in place. Use the public snapshot to
reconcile ignored outputs and historical Git data. Snapshot worktrees may
still point to their original paths. With matching architecture and paths,
inspect the private worktrees and use the retained recipe to revalidate the
exact inputs read-only before starting a qualification. Interrupted audits
retain their failed verdicts.
[Retained compilation recipe](../docs/implementation/contracts/contained-compiler-reuse.md#retained-incomplete-compilation)
