# SPDX-License-Identifier: Apache-2.0
"""Command table and lane routing for [tools/run.py](../run.py).

Each [`Command`](#Command) entry binds a CLI command name to its module under
[vos/cli/](cli/__init__.py) (or [check.py](../check.py)), its summary, its execution
lane (`"host"` or `"guest"`) and any subcommands or help flags that can run on the
host without the WSL toolchain. Keeping this table outside `vos.cli` avoids
importing `vos.cli.__init__` when inspecting command metadata.
"""

from dataclasses import dataclass, field


@dataclass(frozen=True)
class Command:
    """A command's import path, help summary and execution lane."""

    name: str
    module: str
    summary: str
    lane: str = "host"
    # First arguments that let a guest command run on the host.
    host_exceptions: frozenset[str] = field(default_factory=frozenset)

    def guest_only(self, argv: list[str]) -> bool:
        """Whether this invocation must run in the guest rather than here."""
        if self.lane != "guest":
            return False
        return not argv or argv[0] not in self.host_exceptions


# The dispatcher lists commands in declaration order.
COMMANDS: tuple[Command, ...] = (
    Command("gate", "vos.cli.gate",
            "run host checks in parallel and report a combined verdict"),
    Command("check", "check",
            "verify derived facts against their sources and optionally repair them"),
    Command("licensing", "vos.cli.licensing",
            "check SPDX marks and explain tracked-file licensing rules"),
    Command("selftest", "vos.cli.selftest",
            "verify that each checker rule detects its seeded defects"),
    Command("typecheck", "vos.cli.typecheck",
            "run ty and Ruff on the Python tools for Linux and Windows"),
    Command("markdown", "vos.cli.markdown",
            "check table syntax in tracked Markdown documents"),
    Command("prepare", "vos.cli.prepare",
            "format selected changed files with locked tools, without builds",
            lane="guest", host_exceptions=frozenset({"python"})),
    Command("test", "vos.cli.test",
            "run the Python tools' behavioral tests"),
    Command("floor-div", "vos.cli.floor_div",
            "plan checked constant signed floor division and emit RV64 arithmetic candidates"),
    Command("worktree", "vos.cli.worktree",
            "list, create or verify isolated Git worktrees"),
    Command("fanout", "vos.cli.fanout",
            "integrate a local batch, record CI recommendations and retire its worktrees"),
    Command("instrument-ci", "vos.cli.instrument_ci",
            "dispatch a QuickChick switch build or inspect a hosted run"),
    Command("retain", "vos.cli.retain",
            "publish a retained evidence bundle and print its manifest citation"),
    Command("proof-search", "vos.cli.proof_search",
            "retrieve local proof examples as advisory source text, without a prover"),
    Command("rocq-census", "vos.cli.rocq_census",
            "emit native module metadata or census provenance in an explicit private lane",
            lane="guest", host_exceptions=frozenset({"--help"})),
    Command("sail-context", "vos.cli.sail_context",
            "retrieve Sail declarations and references from the compiler's source bundle"),
    Command("sail-assist", "vos.cli.sail_assist",
            "record bounded Sail repairs and compiler diagnostics", "guest"),
    Command("sail-mcp", "vos.cli.sail_mcp",
            "serve read-only Sail context over MCP standard input and output"),
    Command("sail-lsp", "vos.cli.sail_lsp",
            "install, run or qualify the pinned Sail language server", "guest"),
    Command("sail-isla", "vos.cli.sail_isla",
            "provision Isla or run symbolic permission checks and controls", "guest"),
    Command("sail-modular", "vos.cli.sail_modular",
            "compare partitioned and full builds of the generated C++ model", "guest"),
    Command("coread", "vos.cli.coread",
            "compare a register entry with its cited prose and record agreement"),
    Command("view", "vos.cli.view",
            "render each requirement alongside its specification text"),
    Command("compute-audit", "vos.cli.compute_audit",
            "check feature coverage against the pinned OpenCL core API registry"),
    Command("blast", "vos.cli.blast",
            "list definitions and theorems affected by an apex statement change"),
    Command("revocation", "vos.cli.revocation",
            "check bounded revocation completion and address reuse"),
    Command("capability-reachability", "vos.cli.capability_reachability",
            "compare bounded synthetic capability authority with composition expectations"),
    Command("inference-admission", "vos.cli.inference_admission",
            "check host residency and symbolic grants for decoded shapes"),
    Command("resident-reads", "vos.cli.resident_reads",
            "run the bounded resident-read host reference and executed controls"),
    Command("allocation-churn", "vos.cli.allocation_churn",
            "compare teardown rates and swept memory with reservations"),
    Command("ring-measurement", "vos.cli.ring_measurement",
            "check measured ring operations against their budgets"),
    Command("boot", "vos.cli.boot",
            "compose a roster image, boot it on the golden emulator and digest the run",
            lane="guest", host_exceptions=frozenset({"roster", "prepare-fixed-fixture", "export-roster-copy",
                                                     "export-roster-storage"})),
    Command("composer", "vos.cli.composer",
            "compose fixed native artifacts and typed graphs", lane="guest",
            host_exceptions=frozenset({"compose", "routes", "fixture", "compare", "project", "check-project",
                                       "promote", "build-record", "check-build-record", "bind-staged-boot-chain",
                                       "bind-sources", "package-store", "compose-fixed", "check-fixed",
                                       "export-staged-mmode", "export-copy-install"})),
    Command("admission", "vos.cli.admission",
            "bind admission inputs and reference decisions to image and graph bytes", lane="guest",
            host_exceptions=frozenset({"record", "emit-reference", "production-record",
                                       "check-production-record"})),
    Command("supervisor", "vos.cli.supervisor",
            "compare the bounded supervisor C with its Gallina reference", lane="guest"),
    Command("boot-crypto", "vos.cli.boot_crypto",
            "compare boot signature C with standard vectors and independent oracles",
            lane="guest", host_exceptions=frozenset({"verify", "join"})),
    Command("copy-service", "vos.cli.copy_service",
            "compare the bounded copy-service C with its Gallina reference", lane="guest",
            host_exceptions=frozenset({"prepare-package"})),
    Command("holdfast-interfaces", "vos.cli.holdfast_interfaces",
            "export or check local declarations for a locked HoldFast workspace"),
    Command("holdfast-pin", "vos.cli.holdfast_pin",
            "inspect, sync and replay the pinned HoldFast pilot revision", lane="guest",
            host_exceptions=frozenset({"status", "check", "readiness", "packet-package",
                                       "sync", "publish", "update", "--help", "-h"})),
    Command("witness", "vos.cli.witness",
            "check bounded witness quorums, recovery and policy transitions"),
    Command("session-binding", "vos.cli.session_binding",
            "check TLS and ensemble-link attestation, substitution and replay"),
    Command("phase-service", "vos.cli.phase_service",
            "check joint issue and frame-state closure on synthetic workloads"),
    Command("phase-schedule", "vos.cli.phase_schedule",
            "extract a finite phase contract or mode product from named schedule and resource inputs"),
    Command("phase-cost", "vos.cli.phase_cost",
            "compare declared workload, boundary, area and power cost intervals"),
    Command("phase-evaluate", "vos.cli.phase_evaluate",
            "join schedule identity, completion drain and costs for the zero-wait branch"),
    Command("phase-stall", "vos.cli.phase_stall",
            "bound stalls, boundary residency and drain over declared per-hart programs"),
    Command("storage-index", "vos.cli.storage_index",
            "compare bounded index costs, visibility and redo recovery"),
    Command("static-memory", "vos.cli.static_memory",
            "replay capacity, placement, service and reclamation experiments"),
    Command("arenaplan-pin", "vos.cli.arenaplan_pin",
            "prepare or check ArenaPlan, or refresh its pin from a reviewed Git commit"),
    Command("memory-planner", "vos.cli.memory_planner",
            "check and optimize portable memory layouts or run demonstrations",
            lane="guest", host_exceptions=frozenset({"plan", "check", "solve", "verify", "demo", "contracts",
                                                   "resources", "resource-proof", "structure-corpus"})),
    Command("memory-certificates", "vos.cli.memory_planner_certificates",
            "encode allocation bounds and verify optimality certificates",
            lane="guest", host_exceptions=frozenset({"encode"})),
    Command("memory-candidates", "vos.cli.memory_planner_candidates",
            "generate memory layouts and independently check their placement",
            lane="guest"),
    Command("assembly-compare", "vos.cli.assembly_compare",
            "compare assembly bytes allowing only compartment annotations"),
    Command("matrix-margin", "vos.cli.matrix_margin",
            "compare measured GEMM throughput and performance per watt with RVV"),
    Command("matrix-identity", "vos.cli.matrix_identity",
            "replay the rank-48 identity or verify a replay receipt"),
    Command("math-evidence", "vos.cli.math_evidence",
            "check research metadata and report reference-composer dictionary shapes"),
    Command("compiler-diff", "vos.cli.compiler_diff",
            "compare purecap execution with the C interpreter or Wasm oracle"),
    Command("compiler-build", "vos.cli.compiler_build",
            "build a contained compiler with validated default reuse and phase evidence",
            lane="guest", host_exceptions=frozenset({"--help", "-h"})),
    Command("compiler-relocation", "vos.cli.compiler_relocation",
            "verify explicit restored helper and lock byte identities without compiler reuse"),
    Command("vector-bitcount", "vos.cli.vector_bitcount",
            "generate independent vector cases and execute the hosted Sail adapter check",
            lane="guest", host_exceptions=frozenset({"emit", "check", "--help", "-h"})),
    Command("corpus-images", "vos.cli.corpus_images",
            "check reviewed per-member image baselines and extend them without changing old members"),
    Command("block-authority", "vos.cli.block_authority",
            "generate and check the block-device architectural authority corpus"),
    Command("boot-handoff", "vos.cli.boot_handoff",
            "check boot layouts, firmware handoff and target execution",
            lane="guest", host_exceptions=frozenset({"layout", "chain-join"})),
    Command("device-registers", "vos.cli.device_registers",
            "generate and check declared device-register field accessors"),
    Command("provision", "vos.cli.provision",
            "inspect the guest toolchain and optionally install missing components",
            lane="guest"),
    Command("model", "vos.cli.model",
            "build, inspect and test the curated Sail model", lane="guest",
            host_exceptions=frozenset({"config-keys", "validate-config", "asm", "freeze-emit"})),
    Command("evidence", "vos.cli.evidence",
            "build the model and record execution and proof evidence",
            lane="guest"),
    Command("rtl", "vos.cli.rtl",
            "check RTL provenance, elaboration and agreement with the Sail model",
            lane="guest", host_exceptions=frozenset({"provenance", "filelist"})),
    Command("oracle", "vos.cli.oracle",
            "generate test vectors from Sail oracle specifications", lane="guest",
            host_exceptions=frozenset({"list", "emit"})),
    Command("seed", "vos.cli.seed",
            "introduce Sail or Gallina defects and test oracle detection",
            lane="guest", host_exceptions=frozenset({"list"})),
    Command("ring", "vos.cli.ring",
            "generate or verify the Gallina ring contract"),
    Command("descriptor-trial", "vos.cli.descriptor_trial",
            "check generated staging and header validation against the ring declaration", lane="guest"),
    Command("release", "vos.cli.release",
            "generate or verify the release manifest and CycloneDX SBOM"),
    Command("dependency-audit", "vos.cli.dependency_audit",
            "inventory locked dependencies and optionally query OSV advisories"),
    Command("placement", "vos.cli.placement",
            "export, check and search for memory placements", lane="guest",
            host_exceptions=frozenset({"export", "check", "admit", "search"})),
    Command("quickchick", "vos.cli.quickchick",
            "run Gallina property and vector tests or verify the QuickChick source", lane="guest"),
    Command("kernel", "vos.cli.kernel",
            "compare kernel C and execution traces with Gallina vectors",
            lane="guest", host_exceptions=frozenset({"reader"})),
    Command("testrig", "vos.cli.testrig",
            "compare RVFI-DII execution and RTL frames with reference traces", lane="guest",
            host_exceptions=frozenset({"protocol", "adapt", "bmc"})),
    Command("proofs", "vos.cli.proofs",
            "compile and audit Rocq proofs, assumptions and evidence",
            lane="guest", host_exceptions=frozenset({"headers"})),
    Command("cic-corpus", "vos.cli.cic_corpus",
            "inspect compiled Rocq terms and report CIC checker requirements",
            lane="guest"),
    Command("proof-reading", "vos.cli.proof_reading",
            "record or compare elaborated Rocq proof constants",
            lane="guest"),
)

BY_NAME: frozendict[str, Command] = frozendict((command.name, command) for command in COMMANDS)

HELP_FLAGS = frozenset({"--help", "-h"})
LANE_REFERENCE = "tools/generated/command-lanes.md"


def help_declarations() -> frozenset[tuple[str, str]]:
    """Usage-only declarations; operational handlers still need independent fixtures."""
    return frozenset((command.name, flag) for command in COMMANDS
                     for flag in command.host_exceptions & HELP_FLAGS)


def lane_reference() -> str:
    """Generate the host exceptions from their dispatch owner, without prose copies."""
    lines = ["# Commands that answer on either lane", "",
             "Generated from `vos/commands.py`; repair with `python tools/run.py check --fix`.",
             "Operational entries exercise handlers; usage entries establish help alone.", "",
             "| Command | Operational handlers | Usage only |", "| --- | --- | --- |"]
    for command in COMMANDS:
        if not command.host_exceptions:
            continue
        operations = ", ".join(f"`{command.name} {argument}`"
                               for argument in sorted(command.host_exceptions - HELP_FLAGS)) or "n/a"
        usage = ", ".join(f"`{command.name} {argument}`"
                          for argument in sorted(command.host_exceptions & HELP_FLAGS)) or "n/a"
        lines.append(f"| `{command.name}` | {operations} | {usage} |")
    return "\n".join(lines) + "\n"
