# SPDX-License-Identifier: Apache-2.0
"""Command table and lane routing for [tools/run.py](../run.py).

Each [`Command`](#Command) entry binds a CLI command name to its module under
[vos/cli/](cli/__init__.py) (or [check.py](../check.py)), its summary, its execution
lane (`"host"` or `"guest"`), and any `host_ok` subcommands that can run on the host
without invoking the WSL guest toolchain. Keeping this table outside `vos.cli` avoids
importing `vos.cli.__init__` when inspecting command metadata.
"""

from dataclasses import dataclass, field


@dataclass(frozen=True)
class Command:
    """One command: what to import, what it decides, and where it can decide it."""

    name: str
    module: str
    decides: str
    lane: str = "host"
    # The subcommands of a guest command that answer on the host too, because they
    # read this checkout rather than drive a toolchain. Everything else in a guest
    # command hops.
    host_ok: frozenset[str] = field(default_factory=frozenset)

    def guest_only(self, argv: list[str]) -> bool:
        """Whether this invocation must run in the guest rather than here."""
        if self.lane != "guest":
            return False
        return not argv or argv[0] not in self.host_ok


# The order is the order `run.py` lists them in: the gates first, then the documents,
# then the model and the loops over it, then the generators, then the proofs.
COMMANDS: tuple[Command, ...] = (
    Command("gate", "vos.cli.gate",
            "the host gates over this tree, in one run and one verdict"),
    Command("check", "check",
            "every derived fact against the artifact that owns it"),
    Command("selftest", "vos.cli.selftest",
            "every rule the checker carries, against its own mutant"),
    Command("typecheck", "vos.cli.typecheck",
            "the tools' own Python, under two pinned checkers"),
    Command("markdown", "vos.cli.markdown",
            "standard Markdown table syntax over indexed authored documents"),
    Command("prepare", "vos.cli.prepare",
            "format selected changed files with locked tools, without builds",
            lane="guest", host_ok=frozenset({"python"})),
    Command("test", "vos.cli.test",
            "the tools' own behavioral tests"),
    Command("floor-div", "vos.cli.floor_div",
            "plan checked constant signed floor division and emit RV64 arithmetic candidates"),
    Command("worktree", "vos.cli.worktree",
            "create and verify isolated checkouts with a provider-neutral root"),
    Command("fanout", "vos.cli.fanout",
            "integrate a local batch, record CI recommendations and retire its worktrees"),
    Command("instrument-ci", "vos.cli.instrument_ci",
            "dispatch the hosted QuickChick switch route and read its runs back"),
    Command("retain", "vos.cli.retain",
            "publish a new byte-bound retained bundle and its manifest citation"),
    Command("proof-search", "vos.cli.proof_search",
            "retrieve local proof examples as advisory source text, without a prover"),
    Command("rocq-census", "vos.cli.rocq_census",
            "emit native module metadata or census provenance in an explicit private lane",
            lane="guest", host_ok=frozenset({"--help"})),
    Command("sail-context", "vos.cli.sail_context",
            "retrieve Sail declarations and references from the compiler's source bundle"),
    Command("sail-assist", "vos.cli.sail_assist",
            "bounded repair checkpoints and byte-preserving compiler process receipts", "guest"),
    Command("sail-mcp", "vos.cli.sail_mcp",
            "read-only Sail context through versioned MCP over standard input/output"),
    Command("sail-lsp", "vos.cli.sail_lsp",
            "isolated pinned Sail language server and finite protocol qualification", "guest"),
    Command("sail-isla", "vos.cli.sail_isla",
            "optional symbolic permission cases, baseline replay and defect controls", "guest"),
    Command("sail-modular", "vos.cli.sail_modular",
            "generated C++ static-library partitioning and full-model comparison", "guest"),
    Command("coread", "vos.cli.coread",
            "a register entry against the prose it cites, and the reading recorded"),
    Command("view", "vos.cli.view",
            "the specification and the register woven into one reading view"),
    Command("compute-audit", "vos.cli.compute_audit",
            "pinned OpenCL core API inventory against the authored feature audit"),
    Command("blast", "vos.cli.blast",
            "what an edit to the apex statement re-opens, before the work starts"),
    Command("revocation", "vos.cli.revocation",
            "bounded revocation completion and address-reuse counterexamples"),
    Command("capability-reachability", "vos.cli.capability_reachability",
            "compare bounded synthetic capability authority with composition expectations"),
    Command("inference-admission", "vos.cli.inference_admission",
            "finite host residency and symbolic grant decisions for decoded shapes"),
    Command("resident-reads", "vos.cli.resident_reads",
            "run the bounded resident-read host reference and executed controls"),
    Command("allocation-churn", "vos.cli.allocation_churn",
            "captured teardown rates, swept footprints and reservation comparisons"),
    Command("ring-measurement", "vos.cli.ring_measurement",
            "captured ring parameters against the declared per-operation budgets"),
    Command("boot", "vos.cli.boot",
            "compose a roster image, boot it on the golden emulator and digest the run",
            lane="guest", host_ok=frozenset({"roster", "prepare-fixed-fixture"})),
    Command("composer", "vos.cli.composer",
            "compose fixed native artifacts and typed graphs", lane="guest",
            host_ok=frozenset({"compose", "fixture", "compare", "project", "check-project", "promote",
                               "build-record", "check-build-record", "bind-staged-boot-chain", "bind-sources",
                               "package-store", "compose-fixed", "check-fixed", "export-staged-mmode",
                               "export-copy-install"})),
    Command("admission", "vos.cli.admission",
            "bind admission inputs and reference decisions to image and graph bytes", lane="guest",
            host_ok=frozenset({"record", "emit-reference", "production-record",
                               "check-production-record"})),
    Command("supervisor", "vos.cli.supervisor",
            "compare the bounded supervisor C with its Gallina reference", lane="guest"),
    Command("boot-crypto", "vos.cli.boot_crypto",
            "compare boot signature C with standard vectors and independent oracles",
            lane="guest", host_ok=frozenset({"verify", "join"})),
    Command("copy-service", "vos.cli.copy_service",
            "compare the bounded copy-service C with its Gallina reference", lane="guest",
            host_ok=frozenset({"prepare-package"})),
    Command("holdfast-interfaces", "vos.cli.holdfast_interfaces",
            "export or check local declarations for a locked HoldFast workspace"),
    Command("holdfast-pin", "vos.cli.holdfast_pin",
            "inspect, sync and replay the pinned HoldFast pilot revision", lane="guest",
            host_ok=frozenset({"status", "check", "readiness", "packet-package", "sync", "publish", "update", "--help", "-h"})),
    Command("witness", "vos.cli.witness",
            "bounded witness quorum, recovery and policy-transition cases"),
    Command("session-binding", "vos.cli.session_binding",
            "bounded TLS and ensemble-link attestation, substitution and replay cases"),
    Command("phase-service", "vos.cli.phase_service",
            "synthetic joint issue acceptance and frame-state closure for Q22e"),
    Command("phase-schedule", "vos.cli.phase_schedule",
            "extract a finite phase contract or mode product from named schedule and resource inputs"),
    Command("phase-cost", "vos.cli.phase_cost",
            "compare declared workload, boundary, area and power cost intervals"),
    Command("phase-evaluate", "vos.cli.phase_evaluate",
            "join schedule identity, completion drain and costs for the zero-wait branch"),
    Command("phase-stall", "vos.cli.phase_stall",
            "bound stalls, boundary residency and drain over declared per-hart programs"),
    Command("storage-index", "vos.cli.storage_index",
            "bounded index cost, visibility and shared redo-recovery comparison"),
    Command("static-memory", "vos.cli.static_memory",
            "capacity ledgers, placements, service transformations and reclamation research"),
    Command("arenaplan-pin", "vos.cli.arenaplan_pin",
            "check the vendored ArenaPlan library or refresh it from a reviewed Git commit"),
    Command("memory-planner", "vos.cli.memory_planner",
            "portable checked layouts, retained baselines and framework demonstrations",
            lane="guest", host_ok=frozenset({"plan", "check", "solve", "verify", "demo", "contracts",
                                           "resources", "resource-proof", "structure-corpus"})),
    Command("memory-certificates", "vos.cli.memory_planner_certificates",
            "bounded allocation encodings and pinned external optimality certificates",
            lane="guest", host_ok=frozenset({"encode"})),
    Command("memory-candidates", "vos.cli.memory_planner_candidates",
            "pinned untrusted static-memory generators behind independent placement checks",
            lane="guest"),
    Command("assembly-compare", "vos.cli.assembly_compare",
            "stock assembly bytes under the compartment-annotation-only contract"),
    Command("matrix-margin", "vos.cli.matrix_margin",
            "sustained GEMM ratios and strongest-RVV campaign bindings"),
    Command("matrix-identity", "vos.cli.matrix_identity",
            "finite rational rank-48 identities and source-bound replay receipts"),
    Command("math-evidence", "vos.cli.math_evidence",
            "research evidence metadata and finite reference-composer dictionary shapes"),
    Command("compiler-diff", "vos.cli.compiler_diff",
            "M1.2f's two acceptance loops, against a contained ccomp and the Wasm oracle"),
    Command("compiler-build", "vos.cli.compiler_build",
            "build a contained compiler with validated default reuse and phase evidence",
            lane="guest", host_ok=frozenset({"--help", "-h"})),
    Command("compiler-relocation", "vos.cli.compiler_relocation",
            "verify explicit restored helper and lock byte identities without compiler reuse"),
    Command("vector-bitcount", "vos.cli.vector_bitcount",
            "generate independent vector cases and execute the hosted Sail adapter check",
            lane="guest", host_ok=frozenset({"emit", "check", "--help", "-h"})),
    Command("corpus-images", "vos.cli.corpus_images",
            "check reviewed per-member image baselines and extend them without changing old members"),
    Command("block-authority", "vos.cli.block_authority",
            "generate and check the block-device architectural authority corpus"),
    Command("boot-handoff", "vos.cli.boot_handoff",
            "M3.5's measured release of the boot core, against the golden emulator",
            lane="guest", host_ok=frozenset({"layout", "chain-join"})),
    Command("device-registers", "vos.cli.device_registers",
            "generate and check declared device-register field accessors"),
    Command("provision", "vos.cli.provision",
            "the lane this repository builds in, as an executable fact list",
            lane="guest"),
    Command("model", "vos.cli.model",
            "every loop over the curated Sail model", lane="guest",
            host_ok=frozenset({"config-keys", "validate-config", "asm",
                               "freeze-emit"})),
    Command("evidence", "vos.cli.evidence",
            "the whole exit-evidence sweep over the model, as one block",
            lane="guest"),
    Command("rtl", "vos.cli.rtl",
            "the authored RTL, its provenance, and the cross-check against the model",
            lane="guest", host_ok=frozenset({"provenance", "filelist"})),
    Command("oracle", "vos.cli.oracle",
            "the model-as-oracle vector generator", lane="guest",
            host_ok=frozenset({"list", "emit"})),
    Command("seed", "vos.cli.seed",
            "the seeded-defect generator, pointed at an oracle that must notice",
            lane="guest", host_ok=frozenset({"list"})),
    Command("ring", "vos.cli.ring",
            "the ring contract's generated interface artifact, from its two owners"),
    Command("release", "vos.cli.release",
            "the release manifest binding staged payload, SBOM and proof artifacts"),
    Command("dependency-audit", "vos.cli.dependency_audit",
            "the exact installed and locked dependency identities and their advisory results"),
    Command("placement", "vos.cli.placement",
            "the memory plan's placement problem, exported from its proof file, "
            "checked exactly and searched", lane="guest",
            host_ok=frozenset({"export", "check", "admit", "search"})),
    Command("quickchick", "vos.cli.quickchick",
            "the Gallina front's input side", lane="guest"),
    Command("kernel", "vos.cli.kernel",
            "M4.4's kernel C and trace reader against generated Gallina vectors",
            lane="guest", host_ok=frozenset({"reader"})),
    Command("testrig", "vos.cli.testrig",
            "the RVFI-DII rig", lane="guest",
            host_ok=frozenset({"protocol", "adapt", "bmc"})),
    Command("proofs", "vos.cli.proofs",
            "every shipped proof, and its assumptions against the declared set",
            lane="guest", host_ok=frozenset({"headers"})),
    Command("cic-corpus", "vos.cli.cic_corpus",
            "what the compiled proof corpus asks a CIC checker to decide, from Rocq",
            lane="guest"),
    Command("proof-reading", "vos.cli.proof_reading",
            "every compiled proof constant's elaborated reading, and two readings compared",
            lane="guest"),
)

BY_NAME: dict[str, Command] = {command.name: command for command in COMMANDS}

HELP_FLAGS = frozenset({"--help", "-h"})
LANE_REFERENCE = "tools/generated/command-lanes.md"


def help_declarations() -> frozenset[tuple[str, str]]:
    """Usage-only declarations; operational handlers still need independent fixtures."""
    return frozenset((command.name, flag) for command in COMMANDS
                     for flag in command.host_ok & HELP_FLAGS)


def lane_reference() -> str:
    """Generate the host exceptions from their dispatch owner, without prose copies."""
    lines = ["# Commands that answer on either lane", "",
             "Generated from `vos/commands.py`; repair with `python tools/run.py check --fix`.",
             "Operational entries exercise handlers; usage entries establish help alone.", "",
             "| Command | Operational handlers | Usage only |", "| --- | --- | --- |"]
    for command in COMMANDS:
        if not command.host_ok:
            continue
        operations = ", ".join(f"`{command.name} {sub}`"
                               for sub in sorted(command.host_ok - HELP_FLAGS)) or "n/a"
        usage = ", ".join(f"`{command.name} {sub}`"
                          for sub in sorted(command.host_ok & HELP_FLAGS)) or "n/a"
        lines.append(f"| `{command.name}` | {operations} | {usage} |")
    return "\n".join(lines) + "\n"
