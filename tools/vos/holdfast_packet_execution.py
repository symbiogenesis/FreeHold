# SPDX-License-Identifier: Apache-2.0
"""Check the linked packet projections against the executable, guard state and ordered retirements."""

import struct
from collections.abc import Mapping
from dataclasses import dataclass, field
from itertools import batched
from typing import TYPE_CHECKING, Any, Final

from vos import asm, dialect, holdfast_packet_entry, trace
from vos.holdfast_native_execution import PACKET_CASES
from vos.receipts import digest_bytes

if TYPE_CHECKING:
    from pathlib import Path

    from vos import image
    from vos.holdfast_packet_loans import Routines

CALLER_BYTES: Final = 320
FRAME_BOUND: Final = CALLER_BYTES + 240
INSTRUCTION_LIMIT: Final = 2000
_CASES: Final = (*PACKET_CASES, "truncated")
_NAMES: Final = tuple(name.replace("-", "_") for name in _CASES)
# The reviewed projections apply to one set of development images. In a live replay
# also compare each linked word, indirect transfer and transcript with its input.
_GENERATED: Final = {
    "ObservedPacket.v": "22cd0c5b266d5155cd10b71e0dad0ba18ae11dff854c97cb5cf6e4fc4856dd22",
    "LinkedPacket.v": "19060c3d0455c5e0cca94078d664a2e9f93c8543adecdf7819c372447d346115",
    "CallerPacket.v": "21ff0c4a962fb444e123ffc1d26f3f3281cbebc881a651b78078926ffd257bb4",
    "ExecutedPacket.v": "da09e94a008e343bc64d4dabefe4836c71b876bc09476f4e3c4071a8c6ca5b7c",
}
_SENTRY_GENERATED: Final = {
    **_GENERATED,
    "ExecutedPacket.v": "1e1a42141a6c016c559a608c38fc50d6f9b6e4d8f4c634984588286c31856c99",
}
_ROUNDTRIP_GENERATED: Final = {
    **_SENTRY_GENERATED,
    "ExecutedPacket.v": "e8c72d0412c282c5499e15c6a0d4a68b424475ae94e9a2ef95f6b0d502b4a510",
}
_HANDOFF_GENERATED: Final = {
    **_ROUNDTRIP_GENERATED,
    "ExecutedPacket.v": "0fedd2643e8ff0275b0b7ee288bb1041174727c493d0719231117ec16254afb9",
}
_SCHEDULE_GENERATED: Final = {
    **_HANDOFF_GENERATED,
    "ObservedPacket.v": "685619be00a995448945da5128166c066ddd05a40f5618ae105ddb9d00259c05",
    "ExecutedPacket.v": "02cea1273fbfc5328ba412396e6d3cfc061d37d5aa50de226374995b2663c65f",
}
_VERDICT_GENERATED: Final = {
    **_SCHEDULE_GENERATED,
    "ExecutedPacket.v": "04e8c5a6831bd047fb4b049908b9d20d00555471526ddfbc77367f5d151a525f",
}
_STORAGE_GENERATED: Final = {
    **_VERDICT_GENERATED,
    "ExecutedPacket.v": "b10f22962ee1a5817c87dd92004b45548b5969db7e9edbdf26b82593d6e40aee",
}
_FLOW_UNITS: Final = (
    "span_layout", "entry_exclusion", "entry_bridge", "guard_words", "image_flow",
    "frame_bound", "frame_integrity", "frame_alias", "frame_paths",
)
_UNITS: Final = (
    *_FLOW_UNITS, "history", "history_claim", "history_review", "publication", "publication_review",
    "context", "context_roots", "reentry", "context_review", "switcher", "switcher_review", "footprint",
    "caller_words", "caller_projection", "caller_switch", "frame_entry", "steps", "execution", "residue",
    "view", "scratch", "registers", "scrub", "interruption", "consumer", "privacy", "revocation", "owner",
    "readers", "dispatch", "session",
)


def _laws(module: str, names: str) -> list[str]:
    return [f"{module}.{name}" for name in names.split()]


def _per_case(module: str, case: str, names: str) -> list[str]:
    return [f"{module}.{name}_{case}" for name in names.split()]


def _flow() -> list[str]:
    refs = [
        *_laws("PacketGuardWords", "guard_decision metadata_before_entry"),
        *_laws("PacketImageFlow", "targets_closed frame_preservation stack_safety no_bypass refused_call certify"),
        *_laws("PacketFrameBound", "funding_preserved frame_bound"),
        *_laws("PacketFrameIntegrity", "data_preserved simulation restored integrity direct_range "
                                      "reload_available indirect_grants recorded_transfer"),
        *_laws("PacketFrameAlias", "tag_available indirect_ok step_ok"),
        *_laws("PacketFramePaths", "transfer_induction operands all_paths entered linked_transfers"),
    ]
    for name in _NAMES:
        refs.extend(_per_case("LinkedPacket", name, "certified bounded stack startup paths"))
        if name != "truncated":
            refs.extend(_per_case("LinkedPacket", name, "grants origins"))
    return refs


def _caller() -> list[str]:
    refs = [
        *_laws("PacketCallerWords", "drive_reaches_site caller_dispatch caller_enters caller_refused"),
        *_laws("PacketCallerProjection", "before_first_read join_history truncation retained_alias"),
        *_laws("PacketCallerSwitch", "suspend return_from_switch controls resume_external external_read"),
        "PacketFrameEntry.from_caller",
    ]
    for name in _NAMES[:-1]:
        refs.extend(_per_case("CallerPacket", name, "roots switch supplied aliases delivered return"))
    refs.extend(_per_case("CallerPacket", "truncated", "supplied roots switch"))
    refs.append("CallerPacket.external_full")
    return refs


def _execution(*, sentry: bool, roundtrip: bool, handoff: bool, schedule: bool, verdict: bool,
               storage: bool, owner: bool) -> list[str]:
    refs = [
        *_laws("PacketSteps", "sound compose"),
        *_laws("PacketExecution", "evaluated object_byte evidence to_memory no_metadata"),
    ]
    if storage:
        refs.extend((
            *_laws("PacketObservation", "instruction recover boundary first_difference frequency site certify"),
            *_laws("PacketCapabilityBits", "roundtrip unique exact_encoding reload boundary_cases"),
            *_laws("PacketStorage", "decodes save other_granule instruction"),
            *_laws("PacketStorageReplay", "instruction agreement prefix completed certify"),
        ))
    if owner:
        refs.extend((
            *_laws("PacketStorageCall", "lift contents marks exact_word words startup enter before_metadata "
                                       "refusal register"),
            *_laws("PacketStorageReader", "prefix wipe confinement start_reader grant_word seeking agreement "
                                         "payload readback issue"),
            *_laws("PacketStorageOwner", "restored selected commit deny release ownership handoff through"),
        ))
    if sentry:
        refs.extend(_laws("PacketGuardExecution", "instruction sequence reject program_legal bounded guard trace raw_inputs"))
        if storage:
            refs.extend(_laws("PacketGuardExecution", "schedule finished budget recover_site disclosure "
                                                      "equal_lengths first_fault"))
        refs.extend((
            *_laws("PacketSentry", "enter safe prefix dispatch stack progress first_exit before_metadata"),
            *_laws("PacketSentrySwitch", "through_switches stable descriptor restored_metadata all_cuts"),
        ))
    if roundtrip:
        refs.extend((
            *_laws("PacketStartup", "boot stack_writes first cross description complete initialized switches "
                                    "at_entry at_raw before_metadata refusal scalar opened"),
            *_laws("PacketRoundtrip", "read backed reuse access result_fields extend body_local validator"),
        ))
        if handoff:
            refs.extend(_laws("PacketRoundtrip", "arguments through"))
        refs.append("PacketRoundtrip.through_validator")
    if handoff:
        refs.extend((
            *_laws("PacketABI", "instruction replay"),
            "PacketDispatch.owner_rights",
            *_laws("PacketHandoff", "owner payload lookup reads release dispatch returned_view through_close"),
            *_laws("PacketRestart", "reuse after_drain"),
        ))
    refs.extend(_laws("PacketResidue", "instruction replay continuation progress"))
    if schedule:
        refs.append("PacketResidue.abort_control")
    refs.extend((
        "PacketResidue.arbitrary_state",
        *_laws("PacketView", "no_store grants consume"),
        *_laws("PacketConsumer", "derived instruction confinement handoff"),
        *_laws("PacketPrivacy", "instruction replay indistinguishable handoff"),
        *_laws("PacketScratch", "loaded_bytes stored_bytes instruction all_transfers unchanged coverage"),
        "PacketInterruption.interrupt",
        *_laws("PacketRevocation", "erased revoke cannot_store terminate"),
        *_laws("PacketOwner", "write_byte deny select_byte source exact_write restored checked_reader release"),
        "ExecutedPacket.gate_instruction",
        *_laws("PacketReaders", "endpoints invariant share stale close_any last_close finish"),
        *_laws("PacketDispatch", "initial refinement histories wrong_invocation retired_forever completion "
                                "indistinguishable privacy handoff"),
        *_laws("PacketSession", "unavailable stale transition monotone no_revival route drain invocation "
                               "issued_bound all_retired"),
    ))
    if handoff:
        refs.extend(_laws("PacketSession", "publish_bound chain_bound chain_stale retired_across_returns"))
    refs.extend((
        "ExecutedPacket.successive_calls",
        *_laws("PacketRegisters", "round_trip controls"),
        *_laws("PacketScrub", "scrub stale"),
    ))
    if handoff:
        refs.extend((
            *_laws("PacketCallback", "separate derived contained census initial instruction isolation"),
            *_laws("PacketCallbackPrivacy", "admission instruction replay indistinguishable save_private"),
            "PacketCallback.sound",
            *_laws("PacketCallbackContext", "retained refinement"),
            *_laws("PacketCallbackOrder", "external commute transport serialize sequences linked refusal"),
        ))
    if schedule:
        refs.extend(_laws("PacketSchedule", "charge insert remove count progress recover scheduled "
                                           "handoff refusal serial decision compose link"))
    if verdict:
        refs.extend((
            *_laws("PacketProgress", "switched replay progress across validator refusal"),
            *_laws("PacketTransport", "advance finish preserve transfer bounded delayed divergent aborted"),
            *_laws("PacketControl", "instruction fetched sentry preservation prefixes arguments certify"),
            *_laws("PacketResumedControl", "recover carry"),
            *_laws("PacketPhysicalStack", "certify cursor reload recover restore prefixes"),
            *_laws("PacketVerdict", "save_window load_window scrub_window switch schedule retire publication"),
        ))
    refs.extend(_laws("PacketInterruption", "suspend_prefix every_cut"))
    for name in _NAMES:
        if sentry:
            refs.extend(_per_case("ExecutedPacket", name, "guard sentry metadata"))
            if storage:
                refs.append(f"ExecutedPacket.disclosure_{name}")
            refs.extend(_per_case("ExecutedPacket", name, "callbacks resumed_metadata"))
        if roundtrip:
            refs.extend(_per_case("ExecutedPacket", name, "startup boundary"))
        if handoff:
            refs.append(f"ExecutedPacket.order_{name}")
        if schedule:
            refs.append(f"ExecutedPacket.schedule_{name}")
        if verdict:
            refs.extend(_per_case("ExecutedPacket", name, "progress control resumed_control physical verdict"))
        if name != "truncated":
            refs.extend(_per_case("ExecutedPacket", name,
                                  "view confined private reuse readers dispatch lifetime scratch interrupted"))
            if roundtrip:
                refs.extend(_per_case("ExecutedPacket", name, "funded roundtrip"))
            if handoff:
                refs.extend(_per_case("ExecutedPacket", name, "footprint handoff"))
        refs.extend(_per_case("ExecutedPacket", name, "execution independent"))
        if storage:
            refs.extend(_per_case("ExecutedPacket", name, "observations storage"))
    if owner:
        refs.append("StoredPacket.entry_truncated")
        for name in _NAMES[:-1]:
            refs.extend(_per_case("StoredPacket", name, "entry returned"))
    return refs


def _sentry_subjects(key: str) -> tuple[str, ...]:
    """Each callback and descriptor claim must use the image whose guard was executed."""
    image = f"LinkedPacket.image_{key}"
    return (
        f"Lemma checked_sentry_{key} : PacketSentry.check {image} = true.",
        f"Theorem sentry_{key} : PacketSentry.guarantee {image}.",
        f"Definition guard_{key} s args caller := PacketGuardExecution.guard {image} s args caller",
        f"PacketSentry.before_metadata {image} s args rows last dst pkt checked_sentry_{key}.",
        f"Theorem callbacks_{key} : PacketSentrySwitch.interruptible {image}.",
        f"PacketSentrySwitch.restored_metadata {image} s args last dst pkt checked_sentry_{key}.",
    )


def _roundtrip_subjects(key: str) -> tuple[str, ...]:
    """Bind the first raw state and validator return to one call, including its scratch bound."""
    image = f"LinkedPacket.image_{key}"
    if key == "truncated":
        return (
            f"Lemma startup_{key} : PacketStartup.witness {image} = Some CallerPacket.truncated_args.",
            f"Theorem boundary_{key} : PacketStartup.refused {image} transcript_{key}\n"
            "  CallerPacket.truncated_args CallerPacket.truncated_stores.\n"
            f"Proof. exact (PacketStartup.refusal _ _ _ _ checked_sentry_{key} startup_{key}\n"
            f"  eq_refl exact_{key}). Qed.",
        )
    args = f"ReviewedPacket.call_{key}"
    stores = f"ReviewedPacket.stores_{key}"
    return (
        f"Lemma startup_{key} : PacketStartup.witness {image} = Some {args}.",
        f"Theorem boundary_{key} : PacketStartup.ready {image} {args} {stores}.\n"
        f"Proof. apply (PacketStartup.before_metadata _ _ _ _ checked_sentry_{key}\n"
        f"  startup_{key} CallerPacket.switch_{key} CallerPacket.supplied_{key}).",
        f"Lemma funded_{key} : PacketScratch.funded {image} {args} {stores} = true.",
        f"Theorem roundtrip_{key} : PacketRoundtrip.roundtrip erased_run {image}\n"
        f"  transcript_{key} {args} {stores} ReviewedPacket.trace_{key}.\n"
        f"Proof. exact (PacketRoundtrip.through_validator _ _ _ _ _ _ _ _ checked_sentry_{key}\n"
        f"  startup_{key} CallerPacket.switch_{key} execution_{key} funded_{key}). Qed.",
    )


def _handoff_subjects(key: str) -> tuple[str, ...]:
    """Require callback order on both routes and a checked loan only after validator execution."""
    image = f"LinkedPacket.image_{key}"
    if key == "truncated":
        return (
            f"Theorem order_{key} : PacketCallbackOrder.rejected {image} transcript_{key}\n"
            "  CallerPacket.truncated_args CallerPacket.truncated_stores.\n"
            f"Proof. exact (PacketCallbackOrder.refusal _ _ _ _ boundary_{key}). Qed.",
        )
    args = f"ReviewedPacket.call_{key} ReviewedPacket.stores_{key}"
    subject = f"transcript_{key} {args} ReviewedPacket.trace_{key}"
    evidence = f"CallerPacket.switch_{key} execution_{key} funded_{key}"
    return (
        f"Theorem order_{key} : PacketCallbackOrder.serializable erased_run {image}\n"
        f"  {subject}.\n"
        f"Proof. exact (PacketCallbackOrder.linked _ _ _ _ _ _ _ _ startup_{key}\n"
        f"  {evidence}). Qed.",
        f"Lemma access_{key} : PacketOwner.check reader (tl owner) {image} {args} = true.",
        f"Lemma footprint_{key} : PacketHandoff.check reader (tl owner) {image} {args} = true.",
        f"Theorem handoff_{key} : PacketHandoff.complete reader (tl owner) erased_run {image}\n"
        f"  {subject}.\n"
        f"Proof. exact (PacketHandoff.through_close _ _ _ _ _ _ _ _ _ _ checked_sentry_{key}\n"
        f"  startup_{key} {evidence}\n"
        f"  access_{key} footprint_{key}). Qed.",
    )


def _schedule_subject(key: str) -> bytes:
    """Connect both phases to the same caller and transcript. Refusal has only the guard phase."""
    image = f"LinkedPacket.image_{key}"
    if key == "truncated":
        return (
            f"Theorem schedule_{key} : PacketSchedule.denied {image} transcript_{key}\n"
            "  CallerPacket.truncated_args CallerPacket.truncated_stores.\n"
            f"Proof. exact (PacketSchedule.refusal _ _ _ _ boundary_{key}). Qed."
        ).encode("ascii")
    return (
        f"Theorem schedule_{key} : PacketSchedule.joined reader (tl owner) erased_run {image}\n"
        f"  transcript_{key} ReviewedPacket.call_{key} ReviewedPacket.stores_{key} ReviewedPacket.trace_{key}.\n"
        f"Proof. apply PacketSchedule.link. exact (PacketSchedule.handoff _ _ _ _ _ _ _ _ _ _ checked_sentry_{key}\n"
        f"  startup_{key} CallerPacket.switch_{key} execution_{key} funded_{key}\n"
        f"  access_{key} footprint_{key}). Qed."
    ).encode("ascii")


def _verdict_subjects(key: str) -> tuple[str, ...]:
    """The final host store follows the protected prefix on both routes."""
    image = f"LinkedPacket.image_{key}"
    frames = f"LinkedPacket.frames_{key} {FRAME_BOUND}"
    verified = f"LinkedPacket.verified_{key}"
    before_store = f"(Nat.pred (length transcript_{key}))"
    entered = key != "truncated"
    args = f"ReviewedPacket.call_{key}" if entered else "CallerPacket.truncated_args"
    if entered:
        progress = (
            f"Theorem progress_{key} : PacketProgress.served reader (tl owner) erased_run {image}\n"
            f"  transcript_{key} {args} ReviewedPacket.stores_{key} ReviewedPacket.trace_{key}.\n"
            f"Proof. exact (PacketProgress.validator _ _ _ _ _ _ _ _ schedule_{key}). Qed."
        )
    else:
        progress = (
            f"Theorem progress_{key} : PacketProgress.rejected {image} transcript_{key}\n"
            f"  {args} CallerPacket.truncated_stores.\n"
            f"Proof. exact (PacketProgress.refusal _ _ _ _ schedule_{key}). Qed."
        )
    return (
        progress,
        f"Theorem control_{key} : PacketControl.confined {args} {image} {frames}.\n"
        f"Proof.\n  apply (PacketControl.certify _ _ _ _ {INSTRUCTION_LIMIT}); [exact (proj1 {verified})|\n"
        f"    |exact checked_sentry_{key}|exact (proj1 (proj2 {verified}))|]; vm_compute; reflexivity.\nQed.",
        f"Theorem resumed_control_{key} : PacketResumedControl.confined {args} {image}\n"
        f"  {frames} {str(entered).lower()}.\n"
        f"Proof. apply (PacketResumedControl.carry _ _ _ _ _ control_{key}). vm_compute. reflexivity. Qed.",
        f"Theorem physical_{key} : PacketPhysicalStack.safe {image} {frames} {before_store}.\n"
        "Proof. apply PacketPhysicalStack.prefixes. vm_compute. reflexivity. Qed.",
        f"Theorem verdict_{key} : PacketVerdict.complete {image} {before_store}.\n"
        f"Proof. exact (PacketVerdict.publication _ _ _ _ physical_{key}). Qed.",
    )


def _storage_subjects(key: str, visits: list[int]) -> tuple[str, ...]:
    """Bind the first guard decision, packed replay and per-word counts to the same execution."""
    image = f"LinkedPacket.image_{key}"
    counts = " ++\n    ".join("[" + "; ".join(map(str, group)) + "]" for group in batched(visits, 64, strict=False))
    return (
        f"Definition disclosure_{key} s a c rows t s' a' c' rows' t' :=\n"
        f"  PacketGuardExecution.disclosure {image} s a c rows t s' a' c' rows' t'\n"
        f"    (proj1 (PacketSentry.layout _ checked_sentry_{key})).",
        f"Definition storage_{key} := PacketStorageReplay.certify _ _ _ _ _ _ independent_{key}.\n"
        f"Definition visits_{key} : list N := {counts}.\n"
        f"Theorem observations_{key} : PacketObservation.certified (F.linked {image})\n"
        f"    transcript_{key} visits_{key}.\n"
        f"Proof. apply (PacketObservation.certify _ _ _ _ _ _ _ independent_{key}).\n"
        "  vm_compute. reflexivity. Qed.",
    )


def _owner_source() -> bytes:
    """Bind the packed entry and return to each replayed image. Guard refusal has no return proof."""
    preamble = (
        "From Stdlib Require Import Lists.List.\n"
        "Require Import packet_storage_call packet_storage_owner ExecutedPacket.\n"
        "Require LinkedPacket ReviewedPacket CallerPacket PacketAuthoredBinding.\n"
        "Import PacketAuthoredBinding.PacketAuthoredBinding.\n"
        "Theorem entry_truncated : PacketStorageCall.denied LinkedPacket.image_truncated\n"
        "  transcript_truncated CallerPacket.truncated_args CallerPacket.truncated_stores.\n"
        "Proof. exact (PacketStorageCall.refusal _ _ _ _ boundary_truncated). Qed.\n"
    )
    declarations = [preamble]
    for key in _NAMES[:-1]:
        image = f"LinkedPacket.image_{key}"
        call = f"ReviewedPacket.call_{key}"
        stores = f"ReviewedPacket.stores_{key}"
        switch = f"CallerPacket.switch_{key}"
        declarations.append(
            f"Theorem entry_{key} : PacketStorageCall.ready {image}\n"
            f"  {call} {stores}.\n"
            f"Proof. exact (PacketStorageCall.before_metadata _ _ _ _ boundary_{key}\n"
            f"  {switch}). Qed.\n"
            f"Theorem returned_{key} : PacketStorageOwner.complete reader (tl owner) erased_run\n"
            f"  {image} transcript_{key} {call}\n"
            f"  {stores} ReviewedPacket.trace_{key}.\n"
            f"Proof. exact (PacketStorageOwner.through _ _ _ _ _ _ _ _ _ _ checked_sentry_{key}\n"
            f"  startup_{key} {switch} execution_{key} access_{key} footprint_{key}). Qed.\n"
        )
    return "".join(declarations).encode("ascii")


def _histories(*, schedule: bool) -> list[str]:
    refs = [
        *_laws("PacketHistory", "publication_agrees replay_sound check_sound observed_sound"),
        *_laws("PacketPublication", "confined interleaving release isolation root_separation root_controls noninterference"),
        *_laws("PacketContext", "initial no_amplification confinement callbacks prefixes clean_root dormant_alias "
                               "callback_roundtrip"),
        *_laws("PacketContextRoots", "exact_closure decision private_tags controls"),
        *_laws("PacketSwitcher", "suspended match_path indistinguishable deliver nested"),
        "PacketSwitcherReview.reviewed_decision", "PacketSwitcher.deliver_from",
        *_laws("PacketSwitcherReview", "reviewed_external reviewed_paths reviewed_switch reviewed_nested"),
        *_laws("PacketReentry", "overlay_partition disjoint_call both_calls same_frame_excluded interpose"),
        *_laws("PacketFootprint", "checked_access untouched sound"),
    ]
    if schedule:
        refs.append("PacketFootprint.frame_reads")
    for name in _NAMES[:-1]:
        refs.extend(f"{kind}_{name}" for kind in ("observed", "isolated", "callbacks", "footprint"))
    refs.extend((
        "observed_truncated", "result_alias_exposed", "changed_histories_refused", "nested_checksum",
        "same_frame_refused", "changed_footprints_refused", "PacketHistoryReview.reviewed_history",
        "PacketPublicationReview.reviewed_isolation", "PacketContextReview.reviewed_callbacks",
        "PacketContextReview.reviewed_reentry",
    ))
    for name in _NAMES[:-1]:
        refs.extend(_per_case("ReviewedPacket", name, "reviewed reviewed_isolation reviewed_callbacks reviewed_footprint"))
    refs.append("ReviewedPacket.reviewed_truncated")
    return refs


def review(name: str, arguments: str, stores: str, events: str) -> str:
    """All four claims must bind the same arguments, including overwritten stores and repeated reads."""
    subject = f"call_{name} stores_{name} trace_{name}"
    lines = [
        f"Definition call_{name} := {arguments}.",
        f"Definition stores_{name} : B.Stores := [{stores}].",
        f"Definition trace_{name} : list Event := [{events}].",
    ]
    for suffix, claim, lemma in (
        ("", "PacketHistoryReview.conclusion", "observed"),
        ("_isolation", "PacketPublicationReview.expected", "isolated"),
        ("_callbacks", "PacketContextReview.expected_call", "callbacks"),
    ):
        lines.extend((
            f"Definition reviewed{suffix}_{name} :",
            f"  {claim} extracted_model erased_run {subject}",
            f"  := ObservedPacket.{lemma}_{name}.",
        ))
    lines.extend((
        f"Definition reviewed_footprint_{name} : PacketFootprint.guarantee {subject}",
        f"  := ObservedPacket.footprint_{name}.",
    ))
    return "\n".join(lines) + "\n"


def _sample(group: list[str]) -> str:
    _, pc, word = group[0].split()
    changes = []
    for row in group[1:]:
        kind, location, *middle, bits = row.split()
        event = {"X": "Register", "S": "Special", "R": "Load", "W": "Store"}[kind]
        index = location if kind in {"X", "S"} else f"{int(location, 16):#x}"
        changes.append(f"{event} {index} {' '.join(middle)} {int(bits, 16):#x}")
    return f"retired {int(pc, 16):#x} {int(word, 16):#x} [{'; '.join(changes)}]"


def _rows(items: list[str], width: int) -> str:
    return "[" + ";\n    ".join("; ".join(group) for group in batched(items, width, strict=False)) + "]"


def _transcript(key: str, records: list[str]) -> bytes:
    samples = [_sample(group) for group in trace.instruction_groups(records)]
    transcript = " ++\n    ".join(_rows(list(part), 1) for part in batched(samples, 64, strict=False))
    return f"Definition transcript_{key} : list Sample :=\n    {transcript}.".encode("ascii")


def _session(calls: list[dict[str, Any]]) -> bytes:
    """Use returned views to predict the checked reader's replies across all nine invocations."""
    if tuple(case["case"] for case in calls) != PACKET_CASES:
        raise ValueError("reader dispatch requires the ordered packet returns")
    steps = [("Invoke LinkedPacket.image_truncated 0", "None")]
    load = dialect.encode("lbu", [7, 0, 14], 0)
    for serial, row in enumerate(calls, 1):
        image_name = row["case"].replace("-", "_")
        request = f"Invoke LinkedPacket.image_{image_name} 0"
        first, second = f"(handle {serial} 0)", f"(handle {serial} 1)"
        completed = "Some Rejected" if row["error"] else f"Some (Borrowed {first})"
        steps.extend(((request, completed), (f"Ask (handle {serial - 1} 0) Close", "None")))
        if row["error"]:
            steps.append((f"Ask {first} Close", "None"))
            continue
        answer = "None"
        view = row["view"]
        if view["length"]:
            offset = view["cursor"]
            byte = bytes.fromhex(row["after"])[offset - 64]
            answer = (f"Some (Answer (Executed (retired F.base {load} "
                      f"[Load (C.frame+{offset}) 1 0 {byte}; Register 7 0 {byte}])))")
        steps.extend((
            (f"Ask {first} (Share 0)", f"Some (Answer (Issued {second}))"),
            (f"Ask {first} Close", "Some (Answer Closed)"),
            (request, "None"),
            (f"Ask {second} (Resume [{load}])", answer),
            (f"Ask {second} Close", "Some (Answer Closed)"),
        ))
    steps.append(("Invoke LinkedPacket.image_full 0", "None"))
    requests, replies = (";\n   ".join(items) for items in zip(*steps, strict=True))
    return (
        f"Definition calls_run := run_session reader (budget {len(calls)} 2 2) PacketSession.initial\n"
        f"  [{requests}].\nTheorem successive_calls : fst calls_run =\n  [{replies}] /\\\n"
        f"  serial (snd calls_run) = {len(calls)}%nat /\\ idle (snd calls_run) = true."
    ).encode("ascii")


def grant(pc: int, word: int, links: list[int], cursor_depth: int, depth: int, width: int) -> str:
    """Carry the complete live continuation stack, with the immediate caller first."""
    if not width <= depth <= cursor_depth <= FRAME_BOUND:
        raise ValueError("indirect packet transfer outside the linked stack")
    returns = _rows([f"0x{address:08x}" for address in links], 8)
    return f"PacketFrameIntegrity.observation {pc} {returns} 0x{word:08x} {cursor_depth} {depth} {width}"


@dataclass
class Linked:
    """Collect each case exactly once while the independent reader is replaying its trace."""

    directory: Path | None
    calls: list[dict[str, Any]]
    sentry: bool = False
    roundtrip: bool = False
    handoff: bool = False
    schedule: bool = False
    verdict: bool = False
    storage: bool = False
    owner: bool = False
    words: dict[str, int] = field(default_factory=dict, init=False)
    indirect: dict[str, int] = field(default_factory=dict, init=False)
    units: dict[str, bytes] = field(default_factory=dict, init=False)

    @property
    def generated(self) -> dict[str, str]:
        if self.owner:
            return {**_STORAGE_GENERATED, "StoredPacket.v": digest_bytes(_owner_source())}
        if self.storage:
            return _STORAGE_GENERATED
        if self.verdict:
            return _VERDICT_GENERATED
        if self.schedule:
            return _SCHEDULE_GENERATED
        if self.handoff:
            return _HANDOFF_GENERATED
        if self.roundtrip:
            return _ROUNDTRIP_GENERATED
        return _SENTRY_GENERATED if self.sentry else _GENERATED

    def __post_init__(self) -> None:
        if self.owner and not self.storage:
            raise ValueError("packet ownership requires the packed storage replay")
        if self.storage and not self.verdict:
            raise ValueError("packet storage requires the protected verdict")
        if self.verdict and not self.schedule:
            raise ValueError("packet verdict requires the callback schedule")
        if self.schedule and not self.handoff:
            raise ValueError("packet schedule requires the checked handoff")
        if self.handoff and not self.roundtrip:
            raise ValueError("packet handoff requires the resumed caller")
        if self.roundtrip and not self.sentry:
            raise ValueError("packet startup requires a checked sentry")
        if self.directory is not None:
            self.units = {
                name: holdfast_packet_entry._read_bound(self.directory / name, expected)
                for name, expected in self.generated.items()
            }
            if self.units["ExecutedPacket.v"].count(_session(self.calls)) != 1:
                raise ValueError("linked packet reader session differs from returned views")

    def check_routines(self, routines: Routines) -> None:
        """Check both trusted callers, including paths not exercised by any successful view."""
        source = self.units["ExecutedPacket.v"]
        for name in ("reader", "owner"):
            words = _rows([f"0x{word:08x}" for word in routines.words(name)], 8)
            if source.count(f"Definition {name} : list N := {words}.".encode("ascii")) != 1:
                raise ValueError(f"packet loan {name} instructions differ from the call layout")

    def check_transcript(self, key: str, records: list[str], visits: list[int] | None = None) -> None:
        """The schedule uses the uninterrupted retirements, excluding callback and restart costs."""
        source = self.units["ExecutedPacket.v"]
        if source.count(_transcript(key, records)) != 1:
            raise ValueError(f"{key} linked packet transcript differs")
        if self.schedule and source.count(_schedule_subject(key)) != 1:
            raise ValueError(f"{key} packet schedule projection differs")
        if self.verdict and any(source.count(s.encode("ascii")) != 1 for s in _verdict_subjects(key)):
            raise ValueError(f"{key} packet progress, control, stack or verdict projection differs")
        if self.storage and (visits is None or len(visits) == 0 or any(
                source.count(s.encode("ascii")) != 1 for s in _storage_subjects(key, visits))):
            raise ValueError(f"{key} packet disclosure, storage or observation projection differs")

    def observe(self, name: str, executable: image.ExecutableImage | None, size: int, grants: list[str],
                records: list[str], registers: list[int], visits: list[int] | None) -> None:
        if name in self.words or (name == "truncated") == bool(grants):
            raise ValueError("invalid linked packet transfer population")
        self.words[name] = size
        self.indirect[name] = len(grants)
        if executable is None:
            return
        key = name.replace("-", "_")
        (start, raw), = executable.regions
        words = _rows([f"0x{word:08x}" for word, in struct.iter_unpack("<I", raw)], 8)
        if start != asm.TEXT_BASE or len(raw) != 4 * size:
            raise ValueError(f"{name} linked text size differs")
        self.check_transcript(key, records, visits)
        roots = "; ".join(f"0x{value:016x}" for value in registers)
        args = "truncated_args" if key == "truncated" else f"ReviewedPacket.call_{key}"
        if self.sentry:
            subjects = _sentry_subjects(key)
            if self.roundtrip:
                subjects += _roundtrip_subjects(key)
            if self.handoff:
                subjects += _handoff_subjects(key)
            if any(self.units["ExecutedPacket.v"].count(s.encode("ascii")) != 1 for s in subjects):
                raise ValueError(f"{name} sentry, callback or validator projection differs")
        for filename, subject in (
            ("LinkedPacket.v", f"Theorem certified_{key} : certified image_{key}\n  {words} "),
            ("LinkedPacket.v", f"Definition transfers_{key} : list PacketFrameIntegrity.Observation := {_rows(grants, 1)}."),
            ("CallerPacket.v", f"Theorem roots_{key} : census LinkedPacket.image_{key} {args} [{roots}]."),
        ):
            if self.units[filename].count(subject.encode("ascii")) != 1:
                raise ValueError(f"{name} linked packet projection differs in {filename}")

    def proof(self, closure: Mapping[str, str], core: Mapping[str, str], review_source: bytes) -> dict[str, Any]:
        """Reconstruct both inventories from the reviewed source closure and checked program facts."""
        if tuple(self.words) != _CASES:
            raise ValueError("incomplete linked packet execution")
        digest = digest_bytes(review_source)
        if self.directory is not None:
            holdfast_packet_entry._read_bound(self.directory / "ReviewedPacket.v", digest)

        def sources(names: tuple[str, ...]) -> dict[str, str]:
            return {f"packet_{unit}.v": closure[f"tools/rocq/packet_{unit}.v"] for unit in names}

        flow = _flow()
        units = (*_UNITS, "guard_execution", "sentry", "sentry_switch") if self.sentry else _UNITS
        if self.roundtrip:
            units += ("startup", "roundtrip")
        if self.handoff:
            units += ("abi", "handoff", "restart", "callback", "callback_privacy", "callback_context", "callback_order")
        if self.schedule:
            units += ("schedule",)
        if self.verdict:
            units += ("progress", "transport", "control", "resumed_control", "physical_stack", "verdict")
        if self.storage:
            units += ("observation", "capability_bits", "storage", "storage_replay")
        if self.owner:
            units += ("storage_call", "storage_reader", "storage_owner")
        execution = _execution(sentry=self.sentry, roundtrip=self.roundtrip, handoff=self.handoff,
                               schedule=self.schedule, verdict=self.verdict, storage=self.storage, owner=self.owner)
        return {
            "axioms": [], "rocq_verified": True,
            "theorems": [*_histories(schedule=self.schedule), *flow, *_caller(), *execution],
            "unit_sha256": {**core, **sources(units), **self.generated, "ReviewedPacket.v": digest},
            "linked_control_flow": {
                "axioms": [], "rocq_verified": True, "theorems": flow,
                "unit_sha256": {**sources(_FLOW_UNITS), "LinkedPacket.v": self.generated["LinkedPacket.v"]},
                "executable_words": self.words, "indirect_accesses": self.indirect, "frame_bound_bytes": FRAME_BOUND,
            },
        }
