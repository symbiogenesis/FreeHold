# SPDX-License-Identifier: Apache-2.0
"""Independent offline readiness verification across pinned HoldFast handoff bundles."""

import gzip
import hashlib
import json
import re
from collections.abc import Mapping
from itertools import pairwise
from pathlib import Path
from typing import Any, Final, cast

from vos import (
    composition_packet,
    copy_envelope,
    copy_q25bb_client,
    holdfast_clight,
    holdfast_cold_branch,
    holdfast_copy,
    holdfast_entry_audit,
    holdfast_footprint,
    holdfast_frontend,
    holdfast_handoff_census,
    holdfast_native_execution,
    holdfast_packet_entry,
    holdfast_packet_memory,
    holdfast_pin,
    holdfast_q25ba,
    trace,
)
from vos.jsonutil import unique_object
from vos.retained_evidence import read_record, record_exists

SCHEMA: Final = "verifiedos-holdfast-readiness/1"

_SHA256_RE: Final = re.compile(r"[0-9a-f]{64}")
_REVISION_RE: Final = re.compile(r"[0-9a-f]{40}")
_COPY_PLACEMENT_BUNDLE: Final = "holdfast-q25bb-pin-74753bf-20261130"
_COPY_PLACEMENT_MANIFEST_SHA: Final = "4e92dbfde6a3c1c9ccfb752a48d59839b3927b4d0d2ccdaefb488848b9e71152"

_EXPECTED_DEPLOYED_CLAIMS: Final[dict[str, tuple[str, ...]]] = {
    "Q25ba": (
        "entry_descriptor_validity",
        "packet_functional_result",
        "returned_view_authority",
    ),
    "Q25bb": (
        "copy_service_exact_image_admission",
        "copy_service_installed_wiring",
        "copy_service_target_envelopes",
    ),
}

_NON_ACCEPTANCE_TOP_FLAGS: Final[tuple[str, ...]] = (
    "artifact_accepted",
    "production_admission",
    "full_machine_refinement_closed",
)
_PACKET_SOURCE: Final = "examples/first_slice.hf"
_PACKET_SOURCE_CORE: Final = "tools/toolchain/packet_source_core.py"
_PACKET_SOURCE_CORE_PROOF: Final = "tools/rocq/packet_authored_core.v"
_PACKET_HEADER_INPUTS: Final = {
    _PACKET_SOURCE_CORE: "608ddf8d42875283d9eb6e3256d148743db6c28d4eb208c4281c0f0c38b72797",
    _PACKET_SOURCE_CORE_PROOF: "6e7d2e0103713c1fdce8c363ebf1a1eadc916f94a45e0a493c2cdcea2999424d",
}
_PACKET_HEADER_PROGRAM: Final = {"magic_offset": 0, "magic_byte": 0x56, "flags_offset": 3, "flags_byte": 0x01}
_PACKET_HEADER_OPERATIONS: Final = ("magic byte read", "magic comparison", "flags byte read", "flags comparison")
_PACKET_HEADER_CLAIMS: Final = {
    "core_theorems": (
        "authored_header_matches_reference",
        "authored_header_reads_present_bytes",
        "authored_header_case_controls",
    ),
    "binding_theorems": ("binding_header_matches_reference", "binding_header_reads_present_bytes"),
}
# The retained Q25ba handoffs at these revisions predate the length proof.
_PRE_LENGTH_REVISIONS: Final = frozenset({
    "f64137a5f3c71def5f28e432054cb1635306afd8",
    "fed50ab17284e0e077467f183abef6658e4aeecc",
    "6b58087420739a35ba504bf8bf3f9f0f121c8961",
})
# The length proof landed before the authored framing proof.
_PRE_FRAMING_REVISIONS: Final = _PRE_LENGTH_REVISIONS | {"ab6802087abbe75a7c94d50fe7a7684b7c7db721"}
# These retained handoffs predate the Rocq binding of the scrub extent and copy program.
_PRE_WRITE_REVISIONS: Final = _PRE_FRAMING_REVISIONS | {"9e354edceff349c1c94ca749c6c014e65432f1d9"}
# These retained handoffs predate the source-bound returned-view byte and extent proofs.
_PRE_RETURNED_VIEW_REVISIONS: Final = _PRE_WRITE_REVISIONS | {"4ded1d72e021a409b0da8fc14dc2601a43bd906c"}
_PACKET_FRAMING_PROGRAM: Final = {"destination_minimum": 8, "packet_minimum": 4}
_PACKET_FRAMING_OPERATIONS: Final = ("destination extent", "packet extent", "disjoint call")
_PACKET_FRAMING_CLAIMS: Final = {
    "core_theorems": (
        "authored_framing_matches_reference",
        "authored_framing_accepts_disjoint_backing",
        "authored_framing_case_controls",
    ),
    "binding_theorems": (
        "binding_framing_sites_present",
        "binding_framing_matches_reference",
        "binding_framing_accepts_disjoint_backing",
    ),
}
_PACKET_LENGTH_PROGRAM: Final = {"byte_offset": 1, "payload_limit": 4, "packet_offset": 4, "destination_offset": 4}
_PACKET_LENGTH_OPERATIONS: Final = (
    "length byte read", "length widening", "payload limit", "packet extent", "destination extent",
)
_PACKET_LENGTH_CLAIMS: Final = {
    "core_theorems": (
        "authored_length_matches_reference",
        "authored_length_read_present",
        "authored_length_guards_payload_extents",
        "authored_length_case_controls",
    ),
    "binding_theorems": (
        "binding_length_matches_reference",
        "binding_length_read_present",
        "binding_length_guards_payload_extents",
    ),
}
_PACKET_COPY_PROGRAM: Final = {
    "header_writes": [[0, 0], [1, 1], [2, 2], [3, 3]],
    "destination_offset": 4,
    "packet_offset": 4,
}
_PACKET_COPY_OPERATIONS: Final = (
    "header write", "header write", "header write", "header write", "payload helper call",
    "destination slice", "packet slice", "payload copy",
)
_PACKET_COPY_CLAIMS: Final = {
    "core_theorems": ("authored_copy_case_controls", "authored_core_accepted_destination_matches_reference"),
    "binding_theorems": ("binding_copy_sites_present", "binding_accepted_destination_matches_reference"),
}
_PACKET_SCRUB_CLAIMS: Final = {
    "core_theorems": "authored_core_protocol_error_scrub_extent",
    "binding_theorems": "binding_protocol_error_scrub_extent",
}
_PACKET_SCRUB_EFFECT: Final = {"target": "dst", "offset": 0, "length": 8, "fill": 0}
_PACKET_RETURNED_VIEW: Final = {"origin": "dst", "offset": 4, "length_binding": "payloadLen", "read_only": True}
_PACKET_RETURNED_VIEW_CLAIMS: Final = {
    "core_theorems": (
        "authored_core_accepted_returns_readonly_view",
        "authored_core_returned_view_reads_payload",
        "authored_core_rejected_returns_no_view",
        "authored_returned_view_case_controls",
    ),
    "binding_theorems": (
        "binding_accepted_returns_readonly_view",
        "binding_returned_view_reads_payload",
        "binding_rejected_returns_no_view",
    ),
}
_PACKET_EXITS: Final = ("FramingShort", "BadMagicOrFlags", "LengthOutOfBounds", "ChecksumRejected", "ValidatedPacket")

_COPY_LIVE_ID_REVISION: Final = "72816185b77746ce789660e8e30a172abdb9dcce"
_PACKET_KERNEL_ERASURE_REVISION: Final = "3476540ad1f9ecd85de367dc329e21ab4ba3855c"
_PACKET_PREDICATE_REVISION: Final = "483efb37d91e34b2d7c86cb037a5cdc24e1546e1"
_PACKET_GUARD_INPUT_REVISION: Final = "6e00873d5fe0a85ffd954e099cc71fa6cfb75660"
_PACKET_DESTINATION_WRITE_REVISION: Final = "faab8f01a17d0b474c9eddab08dec7a315848cd9"
_PACKET_RETURN_SYNTAX_REVISION: Final = "6d4c8a208438190dce280a128f95852cbd9e51b1"
_PACKET_HELPER_SYNTAX_REVISION: Final = "8cb76e0c6328f3eed1d7ce79494fdd262656a201"
_PACKET_BODY_SYNTAX_REVISION: Final = holdfast_handoff_census.BODY_REVISION
_PRE_KERNEL_ERASURE_COMPOSED: Final = frozenset({
    "94a5d8832267a9db640c1b575ca7a3315ab74b15", "3969cf3d1df68c61657c6f57594b3d001b968030",
    _COPY_LIVE_ID_REVISION,
})
_PACKET_COMPOSED_REVISIONS: Final = frozenset({
    "3969cf3d1df68c61657c6f57594b3d001b968030",
    _COPY_LIVE_ID_REVISION,
    _PACKET_KERNEL_ERASURE_REVISION,
    _PACKET_PREDICATE_REVISION,
    _PACKET_GUARD_INPUT_REVISION,
    _PACKET_DESTINATION_WRITE_REVISION,
    _PACKET_RETURN_SYNTAX_REVISION,
    _PACKET_HELPER_SYNTAX_REVISION,
    _PACKET_BODY_SYNTAX_REVISION,
    holdfast_handoff_census.CONTRACT_REVISION,
    holdfast_handoff_census.REVIEWED_REVISION,
})
# These pilot revisions predate the guard parser evidence and the entry audit tool identities.
_PRE_GUARD_AND_ENTRY_REVISIONS: Final = _PRE_RETURNED_VIEW_REVISIONS | _PRE_KERNEL_ERASURE_COMPOSED | {
    _PACKET_KERNEL_ERASURE_REVISION, "3ad4cb88de59b5bf0773cba2786f9d3c30974c18",
    "5a1cc2b1ccf992a69953a3905a4323eb1b74c872", "6cb9e015187a61a3718d066ba51c12c1ba194923",
    "930ab67026cf4a85d007f4108747585004e72dec", "d781e97e8e7571f08ae4be7e80ac9689eaca19a3",
    "dce693784bc2afab6a9a3c957dff468d78ac76b3", "e7a33875740ca8d8513f5680f96761c8045e5515",
}
# The frozen validator's four headers, absolute byte intervals and syntax trees were
# read independently from its source. The generated binding checks the parser equations.
_PACKET_GUARD_PROJECTION: Final = "ea944a25bc798d2de0e1fc7cc39b0021fe25af182bdbeaaae4cdfb6d6635ab54"
_PACKET_GUARD_UNITS: Final = {
    "packet_authored_core.v": "fab413cfda853ca7c851cc3360f555e5cded4d1168b4be035a7f3ee1f5c534b0",
    "PacketAuthoredBinding.v": "dbab1e03b793903bf65a8ace3a1162efe45269380cbd168a6c5610daca7e009b",
}
# The next audited parser also checks the four local packet reads and the
# length widening, including their variable names and complete statements.
_PRE_GUARD_INPUT_REVISIONS: Final = _PRE_GUARD_AND_ENTRY_REVISIONS | {_PACKET_PREDICATE_REVISION}
_PACKET_GUARD_INPUT_PROJECTION: Final = "dc335d984a6375dd003215c3ff18ad075fcd02a889a87ad8907b45235551478f"
_PACKET_GUARD_INPUT_UNITS: Final = {
    "packet_authored_core.v": "c7604cafb1323ff07bfde73f0d3f0102ff8ac5385c00143ee82e94ae5b06780c",
    "PacketAuthoredBinding.v": "19dd9a045c0bceed4051f549d99489c89b08af5276f61ded6a60156c2bb1504c",
}
_PACKET_GUARD_INPUTS: Final = ("magic", "rawLen", "expectedChecksum", "flags", "payloadLen")
_PACKET_GUARD_STEPS: Final = ("StepCheckFraming", "StepCheckHeader", "StepCheckLength", "StepCheckChecksum")
# The next parser checks the complete scrub and four destination-write statements.
# These byte windows and the two proof units bind the same frozen source package.
_PRE_DESTINATION_WRITE_SYNTAX_REVISIONS: Final = _PRE_GUARD_INPUT_REVISIONS | {_PACKET_GUARD_INPUT_REVISION}
_PACKET_DESTINATION_WRITE_PROJECTION: Final = "36db2840c244f7cc4d026be3e2f318f46dbbd90c38b42f5740590864047011de"
_PACKET_DESTINATION_WRITE_UNITS: Final = {
    "packet_authored_core.v": "e995a2c85468115a945f670f1508896da21c23c4dd1b3d6c1b5c919ae9193856",
    "PacketAuthoredBinding.v": "6ef7da8a58e9ce6fe238619240775585c0f7f7329351c5b111406542ff663c54",
}
_PACKET_DESTINATION_WRITE_THEOREMS: Final = ("binding_parses_authored_destination_writes",)
# The same frozen validator now has a kernel-checked parser for all five exit
# statements, including the accepted packet's count and read-only view.
_PRE_RETURN_SYNTAX_REVISIONS: Final = _PRE_DESTINATION_WRITE_SYNTAX_REVISIONS | {_PACKET_DESTINATION_WRITE_REVISION}
_PACKET_RETURN_PROJECTION: Final = "af796699cb9a2eb91424fcdf0d1d52c4086bd6eb2bbcf4ae55570b740b310158"
_PACKET_RETURN_UNITS: Final = {
    "packet_authored_core.v": "64100b6d61af387608ccd6ce7bf209067e6add60a91ef1b88b8e323a63dfcc98",
    "PacketAuthoredBinding.v": "0332c99f89768624f391c5c5fe63e0668540c8faccfd473c55e8151dbf2e3a03",
}
_PACKET_RETURN_THEOREMS: Final = ("binding_parses_authored_returns",)
# The checksum and copy helper bodies and their calls are checked against the
# same frozen validator. Bind both reviewed parser and generated equations.
_PRE_HELPER_SYNTAX_REVISIONS: Final = _PRE_RETURN_SYNTAX_REVISIONS | {_PACKET_RETURN_SYNTAX_REVISION}
_PACKET_HELPER_PROJECTION: Final = "ac9f22623e6a513b5e84365c978f05e4856c7303e7142152b90d33aa935814ea"
_PACKET_HELPER_UNITS: Final = {
    "packet_authored_core.v": "f9282ed00450f253dd2e20f43f1f0b713e36eeb320fc4f27adda933bc86f72c0",
    "PacketAuthoredBinding.v": "5a769b3c124ced2b70890004bb653443023bbd5f36fa2b8d91d96b283c0c42a8",
}
_PACKET_HELPER_THEOREMS: Final = ("binding_parses_authored_helpers",)
_PACKET_HELPERS: Final = ("ComputePacketChecksum", "CopyPacketToDst")
# Complete executable validator body and the five interface declarations in the
# same reviewed source. The new binding and both extended proof sources were
# reproduced from the committed generator and frozen byte projection.
_PRE_BODY_SYNTAX_REVISIONS: Final = _PRE_HELPER_SYNTAX_REVISIONS | {_PACKET_HELPER_SYNTAX_REVISION}
_PRE_CONTRACT_REVISIONS: Final = _PRE_BODY_SYNTAX_REVISIONS | {_PACKET_BODY_SYNTAX_REVISION}
_PACKET_CONTRACT_PROJECTION: Final = "a9107babde8f579274c3a4dffaaf665b065a193e55c9542533de63b632c00765"
_PACKET_CONTRACT_UNITS: Final = {
    "packet_authored_core.v": "20e4c650d1e8e6959b9eecfcc08ec042044d8fd2fc12716ce23d42c71b1f9a82",
    "PacketAuthoredBinding.v": "6748d0bbf8807306b6b9f5bbd08362e171e5d3ac303000c24a2997474750927c",
}
_PACKET_CONTRACT_THEOREMS: Final = ("binding_parses_packet_contracts", "binding_guards_supply_helper_requirements")
_PACKET_FILE_UNITS: Final = {
    **_PACKET_CONTRACT_UNITS,
    "PacketAuthoredBinding.v": "3af5df3898a59856c6cc2688296d270d60ff1bb4200c562bafb289da77b3b534",
}
_PACKET_FILE_THEOREMS: Final = {
    "package_theorems": (
        "binding_parses_packet_file", "binding_packet_file_coverage", "binding_parses_outcome_definitions",
        "binding_packet_outcome_equality", "binding_elaborated_outcome", "binding_caller_restoration",
        "binding_reduced_limit_counterexample",
    ),
    "outcome_theorems": (
        "checked_outcome_classifier", "checked_outcome_equality", "changed_outcome_refused", "reduced_limit_breaks_equality",
    ),
}
_PACKET_RECONSTRUCTION_THEOREMS: Final = {
    **_PACKET_FILE_THEOREMS,
    "package_theorems": (
        *_PACKET_FILE_THEOREMS["package_theorems"],
        "binding_theorem_erasure_coverage", "binding_resolves_packet", "binding_typed_packet_erasure",
        "binding_resolved_execution", "binding_retained_resolution", "binding_retained_contract",
        "binding_auxiliary_erasure", "binding_packet_laws", "binding_resource_restoration",
        "binding_typed_file_erasure", "binding_erased_execution", "binding_erased_header",
        "binding_erased_scenarios", "binding_reconstructed_packet",
    ),
    "guard_site_theorems": ("binding_guard_source_sites", "binding_guard_word_equations", "binding_guard_nonoverflow"),
    "reconstruction_theorems": (
        "PacketTyping.resolve_sound", "PacketTyping.typing_controls", "PacketTyping.file_erasure_sound",
        "PacketContract.elaborated_guarantees", "PacketContract.execution_contract",
        "PacketAuxiliary.check_sound", "PacketAuxiliary.auxiliary_controls", "PacketAuxiliary.Loop.loop_annotations",
        "PacketAuxiliary.Loop.loop_controls", "PacketAuxiliary.header_execution", "PacketAuxiliary.header_control",
        "PacketLaws.fill_loop_witness", "PacketLaws.scenario_execution", "PacketLaws.view_controls",
        "PacketLaws.span_witnesses", "PacketLaws.packet_witnesses", "PacketLaws.check_sound", "PacketLaws.law_controls",
        "PacketResources.arena_preservation", "PacketResources.resource_restoration", "PacketResources.resource_controls",
    ),
}
_PACKET_SPAN_THEOREMS: Final = {
    **_PACKET_RECONSTRUCTION_THEOREMS,
    "package_theorems": (
        *_PACKET_RECONSTRUCTION_THEOREMS["package_theorems"][:-1],
        "binding_erased_resources", "binding_reconstructed_packet",
    ),
    "reconstruction_theorems": (
        *_PACKET_RECONSTRUCTION_THEOREMS["reconstruction_theorems"],
        "PacketResources.span_classifier", "PacketResources.span_resources", "PacketResources.span_controls",
    ),
}
_PACKET_STORED_THEOREMS: Final = {
    **_PACKET_SPAN_THEOREMS,
    "package_theorems": (
        *_PACKET_SPAN_THEOREMS["package_theorems"][:-1],
        "binding_guarded_resources", "binding_stored_result", "binding_entry_scenarios", "binding_reconstructed_packet",
    ),
    "reconstruction_theorems": (
        *_PACKET_SPAN_THEOREMS["reconstruction_theorems"],
        "PacketGuardedResources.checked_descriptors", "PacketGuardedResources.resource_inputs",
        "PacketGuardedResources.metadata_refusal", "PacketGuardedResources.metadata_frame",
        "PacketGuardedResources.guarded_execution", "PacketGuardedResources.history_controls",
        "PacketResultStorage.published_fields", "PacketResultStorage.publication_frame",
        "PacketResultStorage.read_view_descriptor", "PacketResultStorage.stored_result", "PacketResultStorage.result_controls",
    ),
}


def _stream_inventory(field: str, after: str, *added: str) -> tuple[str, ...]:
    names = _PACKET_STORED_THEOREMS[field]
    at = names.index(after) + 1
    return (*names[:at], *added, *names[at:])


_PACKET_STREAM_THEOREMS: Final = {
    **_PACKET_STORED_THEOREMS,
    "package_theorems": _stream_inventory(
        "package_theorems", "binding_resource_restoration", "binding_successive_packets",
    ),
    "reconstruction_theorems": _stream_inventory(
        "reconstruction_theorems", "PacketResources.resource_controls", "PacketResources.Stream.prefix_independence",
        "PacketResources.Stream.successive_packets", "PacketResources.Stream.stream_controls",
    ),
}
_PACKET_STREAM_BINDING: Final = "afa0fcfe29526ece9a970b742db15dbe52ef613c098d736f0f18e3723b71c0e2"
_PACKET_STORED_BINDING: Final = "e9c29bf29f00df65167782d0e23aaa997c042827cbbe956fe209a9443500493b"
_PACKET_SPAN_BINDING: Final = "d41c2f34727edbc8619785a2077a8b195d9c0d108f065423bc2c9cc16dd2610f"
_PACKET_RECONSTRUCTION_BINDING: Final = "37caa1d9eee066e1ad6b66045750ef3790b260db08d5021f55f5fd8cc7f07802"
_PACKET_INLINE_COMPARISON: Final = "c2ae696d25a767fdbc936ea7eab30cb51be273ac42bfe112bff399c99e0f36aa"
_PACKET_MODULE_ERASURE: Final = "9fd0647c5efc029191a122c3b278e3ebf1bf93f9acf8d8e1edc3ed2dd7b5d5b8"
_PACKET_BODY_PROJECTION: Final = "42ce8f17ed01247e2cd688aff726f0822d5d032c1b0580ba12ee879e07f16a96"
_PACKET_DECLARATION_PROJECTION: Final = "7abba3b40dc0f58653897d67d3104c03b1278e54463c46ad144f45efde20d8a2"
_PACKET_BODY_UNITS: Final = {
    "packet_authored_core.v": "6d5c566a26f0ad5426cf3aae4ed51b7efaf960e9f578d27bd2d5d0295a9d72d8",
    "PacketAuthoredBinding.v": "d2329398cb124cde200a5620178f5f3e3e8c4da614a10b531f1ee693c3e99fa8",
}
_PACKET_BODY_THEOREMS: Final = ("binding_parses_authored_validator_body",)
_PACKET_DECLARATION_THEOREMS: Final = ("binding_parses_packet_declarations",)
_PACKET_INTERFACE: Final = (
    "ValidationError", "ValidatedPacket", "CopyPacketToDst", "ComputePacketChecksum", "PrepareAndValidatePacket",
)
_PACKET_CORRESPONDENCE_PROOF: Final = "tools/rocq/packet_source_correspondence.v"
_PACKET_CORRESPONDENCE_SHA: Final = "2cf78275c4c713646994e3a486508319568dc6b1a7d425b214f8e559e89fdcf0"
_COPY_LIVE_ID_PRODUCER: Final = "tools/toolchain/copy_live_id_binding.py"
_COPY_SERVICE_LAWS: Final = holdfast_handoff_census.COPY_SERVICE_LAWS
_COPY_LIVE_ID_THEOREMS: Final = holdfast_handoff_census.COPY_LIVE_ID_THEOREMS
_COPY_FOOTPRINT_CONTROLS: Final = {
    "read_caller_on_refused_submit": 21,
    "read_past_accepted_submit": 22,
    "write_dest_on_refused_take": 23,
    "write_past_accepted_take": 24,
    "mutate_staging_on_refused_submit": 25,
    "scan_only_oldest_live_id": 27,
    "scan_all_physical_slots": 28,
}
_COPY_FOOTPRINT_CHECKS: Final = (
    "refused_submit_zero_caller_reads_and_staging_unchanged",
    "accepted_submit_reads_only_accepted_prefix",
    "refused_take_zero_destination_writes_and_ring_unchanged",
    "accepted_take_writes_only_payload_and_preserves_suffix",
    "wrapped_duplicate_refused_without_caller_reads_or_ring_changes",
    "retired_id_reused_with_stale_metadata_outside_live_interval",
)
_PACKET_ELABORATED_PROOF: Final = "tools/rocq/packet_elaborated_execution.v"
_PACKET_ENTRY_BRIDGE_PROOF: Final = "tools/rocq/packet_entry_bridge.v"
_PACKET_CHECKSUM_PROGRAM: Final = {"limit": 4, "payload_offset": 4, "seed": 90, "start": 0}
_PACKET_CHECKSUM_OPERATIONS: Final = (
    "seed", "loop range", "payload guard", "payload read", "accumulator update", "return value",
)
_PACKET_CHECKSUM_CLAIMS: Final = {
    "core_theorems": (
        "authored_checksum_matches_reference", "authored_checksum_reads_payload_prefix",
        "authored_checksum_reads_present_bytes", "authored_checksum_case_controls",
    ),
    "binding_theorems": ("binding_checksum_matches_reference", "binding_checksum_reads_present_bytes"),
}
_PACKET_RUNTIME_FUNCTIONS: Final = (
    "WritePacket8", "CopyPacketToDst", "ComputePacketChecksum", "PrepareAndValidatePacket",
)
_PACKET_ERASURE_THEOREMS: Final = (
    "equal_holdfast_d10_WritePacket8", "equal_holdfast_d10_WritePacket8_post_pkt",
    "equal_holdfast_d46_CopyPacketToDst", "equal_holdfast_d46_CopyPacketToDst_post_dst",
    "equal_holdfast_d53_ComputePacketChecksum",
    "equal_holdfast_d54_PrepareAndValidatePacket", "equal_holdfast_d54_PrepareAndValidatePacket_post_dst",
)
# The comparison checks all seven equalities and refuses swapped destination arguments.
_PACKET_ERASURE_COMPARISON: Final = "52f4d1428eef91b8bdb416fde3eca5803c94e72ff1f65591c4ff238496fb8e21"
_PACKET_ERASURE_UNITS: Final = {"HoldFastPrelude.v", "PacketOriginal.v", "PacketInstrumented.v", "PacketProofErasure.v"}
# Both sources were parsed, the prelude inlined in each cached elaboration, the source
# identity replaced in the qualified C, and the four native proof sources hashed.
_PACKET_ERASURE_INPUT_DIGEST: Final = "0b858cfda3d7f393da3072dac99622c189b1fc9ac5c7b873e0dfdad01c87bf8c"
_PACKET_RUNTIME_STEPS: Final = (
    "StepCheckFraming", "StepScrubWorkArea", "StepCheckHeader", "StepCheckLength",
    "StepCheckChecksum", "StepCopyPayload", "StepReturnReadOnlyView",
)
_PACKET_CORE_INVENTORY: Final = (
    "authored_core_matches_five_exits",
    "authored_core_framing_preserves_dst",
    "authored_core_protocol_error_scrubs_work_area",
    "authored_core_protocol_error_scrub_extent",
    "authored_core_accepted_destination_matches_reference",
    "authored_core_accepted_returns_readonly_view",
    "authored_core_returned_view_reads_payload",
    "authored_core_rejected_returns_no_view",
    "authored_core_proof_erasure_preserves_semantics",
    "authored_core_loans_restored_every_exit",
    "authored_core_guard_provenance_complete",
    "swapped_precedence_breaks_correspondence",
    "writable_view_breaks_authority",
    *_PACKET_FRAMING_CLAIMS["core_theorems"],
    *_PACKET_HEADER_CLAIMS["core_theorems"],
    *_PACKET_LENGTH_CLAIMS["core_theorems"],
    *_PACKET_CHECKSUM_CLAIMS["core_theorems"],
    "authored_copy_case_controls",
    "authored_returned_view_case_controls",
)
_PACKET_BINDING_INVENTORY: Final = (
    "binding_erasure_canonical",
    "binding_matches_five_exits",
    "binding_framing_preserves_dst",
    "binding_protocol_error_scrubs_work_area",
    "binding_protocol_error_scrub_extent",
    "binding_accepted_destination_matches_reference",
    "binding_accepted_returns_readonly_view",
    "binding_returned_view_reads_payload",
    "binding_rejected_returns_no_view",
    "binding_loans_restored_every_exit",
    "binding_guards_all_bound",
    "binding_guard_provenance_complete",
    *_PACKET_FRAMING_CLAIMS["binding_theorems"],
    *_PACKET_HEADER_CLAIMS["binding_theorems"],
    *_PACKET_LENGTH_CLAIMS["binding_theorems"],
    *_PACKET_CHECKSUM_CLAIMS["binding_theorems"],
    "binding_copy_sites_present",
    "binding_elaborated_execution",
    "binding_elaborated_classifier",
)
_PACKET_ENTRY_BRIDGE_THEOREMS: Final = (
    "guard_reach_raw_establishes_entry",
    "guard_reach_raw_metadata_and_backing",
    "missing_packet_initialization_not_established",
    "arena_address_bound_not_established",
    "valid_short_guard_enters_layout",
    "guard_without_metadata_does_not_establish_entry",
)
_PACKET_ENTRY_BRIDGE_PREMISES: Final = (
    "decoded_tag_seal_and_permissions",
    "36_bit_address_bounds",
    "initialized_descriptor_fields",
    "represented_destination_and_packet_spans",
)
_PACKET_STORE_HISTORY: Final = {
    "theorems": [
        "decoded_descriptor_valid", "caller_stores_establish_entry",
        "short_caller_stores_enter_layout", "invalid_caller_stores_refused",
    ],
    "premises": [
        "decoded_tag_seal_and_permissions", "36_bit_address_bounds",
        "exact_pre_entry_store_history", "successful_destination_and_packet_decoding",
    ],
}


class ReadinessError(ValueError):
    """Raised when a HoldFast handoff, bundle, or live pin fails readiness checks."""


def _sha256_bytes(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _sha256_file(path: Path) -> str:
    if not path.is_file():
        raise ReadinessError(f"missing required file: {path}")
    return _sha256_bytes(path.read_bytes())


def _load_json_object(path: Path, *, gzipped: bool = False, sha256: str | None = None) -> dict[str, Any]:
    if not path.is_file():
        raise ReadinessError(f"missing required JSON file: {path}")
    try:
        raw = path.read_bytes()
        if gzipped:
            raw = gzip.decompress(raw)
    except (OSError, EOFError) as exc:
        raise ReadinessError(f"cannot read JSON object from {path}: {exc}") from exc
    return _json_object(path, raw, sha256)


def _retained_bytes(path: Path) -> bytes:
    try:
        return read_record(path)
    except (OSError, ValueError) as exc:
        raise ReadinessError(f"cannot read retained record {path}: {exc}") from exc


def _retained_json(path: Path, *, sha256: str | None = None) -> dict[str, Any]:
    return _json_object(path, _retained_bytes(path), sha256)


def _json_object(path: Path, raw: bytes, sha256: str | None) -> dict[str, Any]:
    if sha256 is not None and _sha256_bytes(raw) != sha256:
        raise ReadinessError(f"{path} SHA-256 mismatch with receipt")
    try:
        loaded = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object)
    except ValueError as exc:
        raise ReadinessError(f"cannot read JSON object from {path}: {exc}") from exc
    if not isinstance(loaded, dict):
        raise ReadinessError(f"expected JSON object in {path}")
    return cast(dict[str, Any], loaded)


def _as_dict(value: object, label: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ReadinessError(f"{label}: expected JSON object")
    return cast(dict[str, Any], value)


def _require_hex(value: object, pattern: re.Pattern[str], label: str) -> str:
    if not isinstance(value, str) or pattern.fullmatch(value) is None:
        raise ReadinessError(f"{label}: expected matching hex digest, got {value!r}")
    return value


def _require_sha256(value: object, label: str) -> str:
    return _require_hex(value, _SHA256_RE, label)


def _require_revision(value: object, label: str, expected: str | None = None) -> str:
    revision = _require_hex(value, _REVISION_RE, label)
    if expected is not None and revision != expected:
        raise ReadinessError(f"{label}: expected revision {expected}, got {revision}")
    return revision


def _canonical_json(payload: Mapping[str, Any]) -> bytes:
    return json.dumps(
        dict(payload),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("ascii")


def canonical_handoff_digest(payload: Mapping[str, Any]) -> str:
    """Compute the compact canonical SHA-256 used by HoldFast handoff manifests."""
    copy = dict(payload)
    copy.pop("manifest_sha256", None)
    return _sha256_bytes(_canonical_json(copy))


def _verify_protected_entry_cases(report: Mapping[str, Any], expected_revision: str, label: str) -> None:
    _require_revision(report.get("producer_revision"), f"{label}.producer_revision", expected_revision)
    cases = _as_dict(report.get("cases"), f"{label}.cases")
    for case_name in ("overlap", "short", "truncated"):
        case = _as_dict(cases.get(case_name), f"{label}.cases.{case_name}")
        events = case.get("guard_memory_events")
        if type(events) is not int or events != 0:
            raise ReadinessError(f"{label}.cases.{case_name}: guard_memory_events must be integer 0")
        if case_name in ("overlap", "short"):
            if case.get("outcome") != "FramingShort":
                raise ReadinessError(f"{label}.cases.{case_name}: expected outcome FramingShort")
        else:
            pc = case.get("refusal_pc")
            if type(pc) is not int or not 0 <= pc < 1 << 36 or pc % 4:
                raise ReadinessError(f"{label}.cases.truncated: expected an aligned physical refusal_pc")


def _source_byte_span(value: object, label: str) -> tuple[int, int]:
    if isinstance(value, list) and len(value) == 2:
        start, end = value
        if type(start) is int and type(end) is int and 0 <= start < end:
            return start, end
    raise ReadinessError(f"{label}: expected a nonempty half-open source byte span")


def _packet_event_span(
    events: object, field: str, event: str, span_field: str = "span", *, program: str,
) -> tuple[int, int]:
    label = f"packet source-core {program} sites"
    if not isinstance(events, list):
        raise ReadinessError(f"{label}: expected events containing {event}")
    spans = [item.get(span_field) for item in events if isinstance(item, dict) and item.get(field) == event]
    if len(spans) != 1:
        raise ReadinessError(f"{label} require one {event} event")
    return _source_byte_span(spans[0], f"{label}.{event}.{span_field}")


def _verify_packet_framing(core: Mapping[str, Any], rocq: Mapping[str, Any], *, required: bool) -> None:
    inventories = {
        field: items if isinstance(items := rocq.get(field), list) else [] for field in _PACKET_FRAMING_CLAIMS
    }
    has_claims = any(
        claim in inventories[field] for field, claims in _PACKET_FRAMING_CLAIMS.items() for claim in claims
    )
    if not (required or "framing_program" in core or "framing_sites" in core or has_claims):
        return

    program = core.get("framing_program")
    if (
        not isinstance(program, dict) or program != _PACKET_FRAMING_PROGRAM
        or any(type(value) is not int for value in program.values())
    ):
        raise ReadinessError("packet source-core framing program must identify the checked destination and packet minima")
    if any(
        inventories[field].count(claim) != 1 for field, claims in _PACKET_FRAMING_CLAIMS.items() for claim in claims
    ):
        raise ReadinessError("packet source-core framing proof inventory is incomplete or contains duplicates")

    sites = core.get("framing_sites")
    if not isinstance(sites, list) or len(sites) != len(_PACKET_FRAMING_OPERATIONS):
        raise ReadinessError("packet source-core framing sites must identify both extents and disjointness")
    spans: list[tuple[int, int]] = []
    for site, operation in zip(sites, _PACKET_FRAMING_OPERATIONS, strict=True):
        if not isinstance(site, dict) or site.get("operation") != operation:
            raise ReadinessError(f"packet source-core framing sites: expected {operation}")
        spans.append(_source_byte_span(site.get("span"), f"packet source-core framing sites.{operation}"))

    destination, packet, disjoint = spans
    framing_start, framing_end = _packet_event_span(core.get("steps"), "step", "StepCheckFraming", program="framing")
    predicate_start, predicate_end = _packet_event_span(
        core.get("return_paths"), "exit", "FramingShort", "predicate_span", program="framing",
    )
    if not (
        framing_start <= predicate_start <= destination[0] and destination[1] <= packet[0]
        and packet[1] <= disjoint[0] and disjoint[1] <= predicate_end <= framing_end
    ):
        raise ReadinessError("packet source-core framing sites must order both extents and disjointness inside the guard")


def _verify_packet_header(core: Mapping[str, Any], rocq: Mapping[str, Any], *, required: bool) -> None:
    inventories = {
        field: items if isinstance(items := rocq.get(field), list) else [] for field in _PACKET_HEADER_CLAIMS
    }
    has_claims = any(
        claim in inventories[field] for field, claims in _PACKET_HEADER_CLAIMS.items() for claim in claims
    )
    if not (required or "header_program" in core or "header_sites" in core or has_claims):
        return

    program = core.get("header_program")
    if (
        not isinstance(program, dict) or program != _PACKET_HEADER_PROGRAM
        or any(type(value) is not int for value in program.values())
    ):
        raise ReadinessError("packet source-core header program must identify the checked magic and flags bytes")
    if any(claim not in inventories[field] for field, claims in _PACKET_HEADER_CLAIMS.items() for claim in claims):
        raise ReadinessError("packet source-core header proof inventory is incomplete")

    sites = core.get("header_sites")
    if not isinstance(sites, list) or len(sites) != len(_PACKET_HEADER_OPERATIONS):
        raise ReadinessError("packet source-core header sites must identify both reads and comparisons")
    spans: list[tuple[int, int]] = []
    for site, operation in zip(sites, _PACKET_HEADER_OPERATIONS, strict=True):
        if not isinstance(site, dict) or site.get("operation") != operation:
            raise ReadinessError(f"packet source-core header sites: expected {operation}")
        spans.append(_source_byte_span(site.get("span"), f"packet source-core header sites.{operation}"))

    magic_read, magic_comparison, flags_read, flags_comparison = spans
    first_read, second_read = sorted((magic_read, flags_read))
    steps = core.get("steps")
    _, framing_end = _packet_event_span(steps, "step", "StepCheckFraming", program="header")
    header_start, header_end = _packet_event_span(steps, "step", "StepCheckHeader", program="header")
    predicate_start, predicate_end = _packet_event_span(
        core.get("return_paths"), "exit", "BadMagicOrFlags", "predicate_span", program="header",
    )
    if not (framing_end <= first_read[0] and first_read[1] <= second_read[0] and second_read[1] <= header_start):
        raise ReadinessError("packet source-core header sites must place both distinct reads after framing and before the guard")
    if not (
        header_start <= predicate_start <= magic_comparison[0] and magic_comparison[1] <= flags_comparison[0]
        and flags_comparison[1] <= predicate_end <= header_end
    ):
        raise ReadinessError("packet source-core header sites must place both comparisons inside the guard predicate")


def _verify_packet_length(core: Mapping[str, Any], rocq: Mapping[str, Any], *, required: bool) -> None:
    inventories = {
        field: items if isinstance(items := rocq.get(field), list) else [] for field in _PACKET_LENGTH_CLAIMS
    }
    has_claims = any(
        claim in inventories[field] for field, claims in _PACKET_LENGTH_CLAIMS.items() for claim in claims
    )
    if not (required or "length_program" in core or "length_sites" in core or has_claims):
        return

    program = core.get("length_program")
    if (
        not isinstance(program, dict) or program != _PACKET_LENGTH_PROGRAM
        or any(type(value) is not int for value in program.values())
    ):
        raise ReadinessError("packet source-core length program must identify the checked byte, limit and span offsets")
    if any(claim not in inventories[field] for field, claims in _PACKET_LENGTH_CLAIMS.items() for claim in claims):
        raise ReadinessError("packet source-core length proof inventory is incomplete")

    sites = core.get("length_sites")
    if not isinstance(sites, list) or len(sites) != len(_PACKET_LENGTH_OPERATIONS):
        raise ReadinessError("packet source-core length sites must identify the read, widening and three checks")
    spans: list[tuple[int, int]] = []
    for site, operation in zip(sites, _PACKET_LENGTH_OPERATIONS, strict=True):
        if not isinstance(site, dict) or site.get("operation") != operation:
            raise ReadinessError(f"packet source-core length sites: expected {operation}")
        spans.append(_source_byte_span(site.get("span"), f"packet source-core length sites.{operation}"))

    read, widening, limit, packet_extent, destination_extent = spans
    steps = core.get("steps")
    _, framing_end = _packet_event_span(steps, "step", "StepCheckFraming", program="length")
    header_start, header_end = _packet_event_span(steps, "step", "StepCheckHeader", program="length")
    length_start, length_end = _packet_event_span(steps, "step", "StepCheckLength", program="length")
    checksum_start, _ = _packet_event_span(steps, "step", "StepCheckChecksum", program="length")
    predicate_start, predicate_end = _packet_event_span(
        core.get("return_paths"), "exit", "LengthOutOfBounds", "predicate_span", program="length",
    )
    if not (framing_end <= read[0] and read[1] <= widening[0] and widening[1] <= header_start):
        raise ReadinessError("packet source-core length sites must read and widen after framing and before the header guard")
    if not (
        header_end <= length_start <= predicate_start <= limit[0] and limit[1] <= packet_extent[0]
        and packet_extent[1] <= destination_extent[0] and destination_extent[1] <= predicate_end <= length_end <= checksum_start
    ):
        raise ReadinessError("packet source-core length sites must order all three checks inside the guard before checksum")


def _verify_packet_copy(core: Mapping[str, Any], rocq: Mapping[str, Any], *, required: bool) -> None:
    inventories = {
        field: items if isinstance(items := rocq.get(field), list) else [] for field in _PACKET_COPY_CLAIMS
    }
    has_copy_claims = any(
        claim in inventories[field] for field, claims in _PACKET_COPY_CLAIMS.items() for claim in claims
    )
    if not (required or "copy_program" in core or has_copy_claims):
        return

    program = core.get("copy_program")
    if not isinstance(program, dict) or _canonical_json(program) != _canonical_json(_PACKET_COPY_PROGRAM):
        raise ReadinessError("packet source-core copy program must identify the four header writes and both payload offsets")
    if any(
        inventories[field].count(claim) != 1 for field, claims in _PACKET_COPY_CLAIMS.items() for claim in claims
    ):
        raise ReadinessError("packet source-core copy proof inventory is incomplete or contains duplicates")

    sites = core.get("copy_sites")
    if not isinstance(sites, list) or len(sites) != len(_PACKET_COPY_OPERATIONS):
        raise ReadinessError("packet source-core copy sites must identify all header writes, the helper call, slices and copy")
    spans: list[tuple[int, int]] = []
    for index, (site, operation) in enumerate(zip(sites, _PACKET_COPY_OPERATIONS, strict=True)):
        if not isinstance(site, dict) or site.get("operation") != operation:
            raise ReadinessError(f"packet source-core copy sites: expected {operation}")
        if operation == "header write" and (type(site.get("index")) is not int or site["index"] != index):
            raise ReadinessError(f"packet source-core copy sites: expected header write at index {index}")
        spans.append(_source_byte_span(site.get("span"), f"packet source-core copy sites.{operation}"))

    first_header, second_header, third_header, fourth_header, call, destination, packet, copy = spans
    steps = core.get("steps")
    framing_start, _ = _packet_event_span(steps, "step", "StepCheckFraming", program="copy")
    _, checksum_end = _packet_event_span(steps, "step", "StepCheckChecksum", program="copy")
    copy_step = _packet_event_span(steps, "step", "StepCopyPayload", program="copy")
    return_start, return_end = _packet_event_span(steps, "step", "StepReturnReadOnlyView", program="copy")
    if not (
        checksum_end <= first_header[0] and first_header[1] <= second_header[0]
        and second_header[1] <= third_header[0] and third_header[1] <= fourth_header[0]
        and fourth_header[1] <= call[0] and call == copy_step and call[1] <= return_start
    ):
        raise ReadinessError("packet source-core copy sites must order header writes and the helper call before returning")
    if not (
        destination[1] <= packet[0] and packet[1] <= copy[0]
        and (copy[1] <= framing_start or return_end <= destination[0])
    ):
        raise ReadinessError("packet source-core copy sites must order both slices and payload copy in the separate helper")


def _verify_packet_scrub(core: Mapping[str, Any], rocq: Mapping[str, Any], *, required: bool) -> None:
    counts = [
        items.count(claim) if isinstance(items := rocq.get(field), list) else 0
        for field, claim in _PACKET_SCRUB_CLAIMS.items()
    ]
    if not required and not any(counts):
        return
    if any(count != 1 for count in counts):
        raise ReadinessError("packet source-core scrub proof inventory is incomplete or contains duplicates")

    calls = core.get("scrub_calls")
    if not isinstance(calls, list) or len(calls) != 1 or not isinstance(call := calls[0], dict):
        raise ReadinessError("packet source-core scrub must identify one call")
    effect = {field: value for field, value in call.items() if field != "span"}
    if _canonical_json(effect) != _canonical_json(_PACKET_SCRUB_EFFECT):
        raise ReadinessError("packet source-core scrub must zero exactly the first eight destination bytes")

    span = _source_byte_span(call.get("span"), "packet source-core scrub call")
    steps = core.get("steps")
    scrub = _packet_event_span(steps, "step", "StepScrubWorkArea", program="scrub")
    _, framing_end = _packet_event_span(steps, "step", "StepCheckFraming", program="scrub")
    header_start, _ = _packet_event_span(steps, "step", "StepCheckHeader", program="scrub")
    if span != scrub or not framing_end <= scrub[0] < scrub[1] <= header_start:
        raise ReadinessError("packet source-core scrub call must match its step between framing and header checks")


def _verify_packet_returned_view(core: Mapping[str, Any], rocq: Mapping[str, Any], *, required: bool) -> None:
    if not required and "returned_view" not in core:
        return
    view = _as_dict(core.get("returned_view"), "packet source-core returned view")
    projection = {field: value for field, value in view.items() if field not in {"slice_span", "read_only_span"}}
    if _canonical_json(projection) != _canonical_json(_PACKET_RETURNED_VIEW):
        raise ReadinessError("packet source-core returned view must read the destination payload at offset four")
    for field, claims in _PACKET_RETURNED_VIEW_CLAIMS.items():
        inventory = rocq.get(field)
        if not isinstance(inventory, list) or any(inventory.count(claim) != 1 for claim in claims):
            raise ReadinessError("packet source-core returned view proof inventory is incomplete or contains duplicates")

    paths = core.get("return_paths")
    if not isinstance(paths, list) or len(paths) != len(_PACKET_EXITS):
        raise ReadinessError("packet source-core returned view must describe all five exits")
    for path, name in zip(paths, _PACKET_EXITS, strict=True):
        success = name == "ValidatedPacket"
        if (
            not isinstance(path, dict) or path.get("exit") != name
            or path.get("outcome") != ("Ok" if success else "Err") or path.get("readonly_view") is not success
        ):
            raise ReadinessError(f"packet source-core returned view has an invalid {name} exit")

    steps = core.get("steps")
    _, copy_end = _packet_event_span(steps, "step", "StepCopyPayload", program="returned view")
    return_span = _packet_event_span(steps, "step", "StepReturnReadOnlyView", program="returned view")
    exit_span = _packet_event_span(paths, "exit", "ValidatedPacket", program="returned view")
    slice_start, slice_end = _source_byte_span(view.get("slice_span"), "packet source-core returned view slice")
    read_only_start, read_only_end = _source_byte_span(
        view.get("read_only_span"), "packet source-core returned view conversion"
    )
    if (
        exit_span != return_span
        or not copy_end <= return_span[0] <= slice_start == read_only_start < slice_end < read_only_end <= return_span[1]
    ):
        raise ReadinessError("packet source-core returned view sites must identify the slice and conversion in the return after copy")


def _composed_packet_required(handoff: Mapping[str, Any], proof_path: str) -> bool:
    closure = handoff.get("source_closure")
    revision = handoff.get("git_revision")
    return (isinstance(revision, str) and (
        revision in _PACKET_COMPOSED_REVISIONS or holdfast_handoff_census.requires_packet_reconstruction(revision)
    )) or (isinstance(closure, dict) and proof_path in closure)


def _verify_packet_checksum(core: Mapping[str, Any], rocq: Mapping[str, Any], *, required: bool) -> None:
    inventories = {
        field: items if isinstance(items := rocq.get(field), list) else [] for field in _PACKET_CHECKSUM_CLAIMS
    }
    has_claims = any(
        claim in inventories[field] for field, claims in _PACKET_CHECKSUM_CLAIMS.items() for claim in claims
    )
    if not (required or "checksum_program" in core or "checksum_sites" in core or has_claims):
        return
    program = core.get("checksum_program")
    if not isinstance(program, dict) or _canonical_json(program) != _canonical_json(_PACKET_CHECKSUM_PROGRAM):
        raise ReadinessError("packet source-core checksum program must identify the checked seed and payload prefix")
    if any(inventories[field].count(claim) != 1 for field, claims in _PACKET_CHECKSUM_CLAIMS.items()
           for claim in claims):
        raise ReadinessError("packet source-core checksum proof inventory is incomplete or contains duplicates")
    if required or "expected_checksum_offset" in core:
        offset = core.get("expected_checksum_offset")
        if type(offset) is not int or offset != 2:
            raise ReadinessError("packet source-core checksum expected byte offset differs")

    sites = core.get("checksum_sites")
    if not isinstance(sites, list) or len(sites) != len(_PACKET_CHECKSUM_OPERATIONS):
        raise ReadinessError("packet source-core checksum sites must identify all six helper operations")
    spans = []
    for site, operation in zip(sites, _PACKET_CHECKSUM_OPERATIONS, strict=True):
        if not isinstance(site, dict) or site.get("operation") != operation:
            raise ReadinessError(f"packet source-core checksum sites: expected {operation}")
        spans.append(_source_byte_span(site.get("span"), f"packet source-core checksum sites.{operation}"))
    seed, loop, guard, read, update, returned = spans
    steps = core.get("steps")
    framing_start, _ = _packet_event_span(steps, "step", "StepCheckFraming", program="checksum")
    if not (
        seed[1] <= loop[0] and loop[1] <= guard[0] and guard[1] <= update[0]
        <= read[0] < read[1] <= update[1] <= returned[0] and returned[1] <= framing_start
    ):
        raise ReadinessError("packet source-core checksum sites must order the helper and nest its payload read")
    _, length_end = _packet_event_span(steps, "step", "StepCheckLength", program="checksum")
    checksum_start, checksum_end = _packet_event_span(steps, "step", "StepCheckChecksum", program="checksum")
    copy_start, _ = _packet_event_span(steps, "step", "StepCopyPayload", program="checksum")
    predicate_start, predicate_end = _packet_event_span(
        core.get("return_paths"), "exit", "ChecksumRejected", "predicate_span", program="checksum",
    )
    if not length_end <= checksum_start <= predicate_start < predicate_end <= checksum_end <= copy_start:
        raise ReadinessError("packet source-core checksum predicate must be inside its guard after length and before copy")


def _verify_packet_proof_units(
    value: object, closure: Mapping[str, Any], committed: tuple[str, ...],
    generated: Mapping[str, str], label: str,
) -> None:
    units = _as_dict(value, f"{label}.unit_sha256")
    if units.keys() != set(committed) | generated.keys():
        raise ReadinessError(f"{label}: proof-unit inventory differs")
    for name in committed:
        expected = _require_sha256(closure.get(f"tools/rocq/{name}"), f"{label}.source_closure.{name}")
        if units[name] != expected:
            raise ReadinessError(f"{label}: proof-unit digest differs from source closure: {name}")
    for name, expected in generated.items():
        if units[name] != expected:
            raise ReadinessError(f"{label}: generated proof-unit digest differs: {name}")


def _verify_packet_kernel_erasure(neighbor: Mapping[str, Any], clean: Mapping[str, Any], *, revision: str) -> None:
    fields = {"rocq_verified", "source_package", "theorems", "refusal_control", "unit_sha256"}
    if revision in _PRE_KERNEL_ERASURE_COMPOSED and fields.isdisjoint(neighbor):
        return
    if (
        neighbor.get("rocq_verified") is not True or neighbor.get("theorems") != list(_PACKET_ERASURE_THEOREMS)
        or neighbor.get("refusal_control") != "swapped_destination_arguments"
    ):
        raise ReadinessError("packet kernel erasure requires the seven Rocq equalities and swapped destination refusal")

    package = _as_dict(neighbor.get("source_package"), "packet kernel erasure source package")
    digests = {"source_sha256", "syntax_sha256", "elaboration_sha256", "lowered_c_sha256"}
    if (
        package.keys() != digests | {"module"} or package["module"] != "HoldFast.FirstSlice"
        or clean.get("module") != package["module"]
    ):
        raise ReadinessError("packet kernel erasure instrumented source package differs")
    for field in digests:
        clean_digest = _require_sha256(clean.get(field), f"packet kernel erasure original {field}")
        if _require_sha256(package[field], f"packet kernel erasure instrumented {field}") == clean_digest:
            raise ReadinessError(f"packet kernel erasure instrumented {field} matches the original")
    units = _as_dict(neighbor.get("unit_sha256"), "packet kernel erasure proof units")
    expected_units = _PACKET_ERASURE_UNITS
    comparison = _PACKET_ERASURE_COMPARISON
    if holdfast_handoff_census.requires_packet_reconstruction(revision):
        expected_units = expected_units - {"PacketOriginal.v"} | {"FirstSlice.v"}
        comparison = _PACKET_INLINE_COMPARISON
    if units.keys() != expected_units or units["PacketProofErasure.v"] != comparison:
        raise ReadinessError("packet kernel erasure proof-unit inventory or comparison differs")
    if len({_require_sha256(value, f"packet kernel erasure {name}") for name, value in units.items()}) != len(units):
        raise ReadinessError("packet kernel erasure proof units must be distinct")
    inputs = {"original": clean, "instrumented": package, "units": units}
    if revision == _PACKET_KERNEL_ERASURE_REVISION and _sha256_bytes(_canonical_json(inputs)) != _PACKET_ERASURE_INPUT_DIGEST:
        raise ReadinessError("packet kernel erasure inputs differ from the reviewed source and proof units")


def _verify_module_erasure(coverage: Mapping[str, Any]) -> None:
    """Recover the exact theorem-free file, retaining the byte offsets of all survivors."""
    erasure = _as_dict(coverage.get("module_erasure"), "packet module erasure")
    core = _as_dict(coverage.get("core"), "packet module erasure core")
    record = _as_dict(core.get("packet_file"), "packet module erasure file")
    # The file reader has already compared the complete declaration list with the source.
    source = bytearray.fromhex(record["source_hex"])
    removed = []
    blocks = []
    for declaration in record["declarations"]:
        start, end = declaration["span"]
        kind = source[start:end].split(None, 2)[1].decode("ascii")
        if kind in ("definition", "theorem"):
            blocks.append({"kind": kind, "declaration": declaration["name"], "span": declaration["span"]})
        if kind == "theorem":
            removed.append(declaration["name"])
            source[start:end] = b" " * (end - start)
    if (len(removed) != 19 or erasure.get("erased_theorems") != removed
            or erasure.get("source_sha256") != _sha256_bytes(bytes(source))
            or _canonical_json({"blocks": core.get("module_proof_blocks")}) != _canonical_json({"blocks": blocks})):
        raise ReadinessError("packet theorem erasure differs from the complete source")


def _module_proof_units(coverage: Mapping[str, Any], package: Mapping[str, Any]) -> dict[str, str]:
    erasure = _as_dict(coverage.get("module_erasure"), "packet module erasure")
    if erasure.get("rocq_verified") is not True or erasure.get("original_elaboration_sha256") != package["elaboration_sha256"]:
        raise ReadinessError("packet module erasure requires Rocq replay on the original elaboration")
    units = _as_dict(erasure.get("unit_sha256"), "packet module erasure proof units")
    neighbor = _as_dict(coverage.get("pure_inline_proof_neighbor"), "packet inline proof neighbor")
    inline = _as_dict(neighbor.get("unit_sha256"), "packet inline erasure proof units")
    if (units.keys() != {"HoldFastPrelude.v", "FirstSlice.v", "PacketWithoutTheorems.v", "PacketModuleErasure.v"}
            or any(units[name] != inline.get(name) for name in ("HoldFastPrelude.v", "FirstSlice.v"))):
        raise ReadinessError("packet module erasure proof units differ from the inline proof")
    # The reviewed comparison binds the erased syntax and elaboration, the 24 surviving
    # terms, 35 contract equalities and their witnesses in both numbered modules.
    inputs = {key: value for key, value in erasure.items() if key != "rocq_verified"}
    if _sha256_bytes(_canonical_json(inputs)) != _PACKET_MODULE_ERASURE:
        raise ReadinessError("packet module erasure differs from the reviewed terms, contract statements and proof units")
    return {name: _require_sha256(value, f"packet module erasure {name}") for name, value in units.items()}


def _verify_packet_composed(
    coverage: Mapping[str, Any], closure: Mapping[str, Any], *, revision: str, required: bool,
) -> None:
    core = _as_dict(coverage.get("core"), "packet source-core projection")
    rocq = _as_dict(coverage.get("rocq"), "packet source-core Rocq replay")
    bindings = rocq.get("binding_theorems")
    if not (
        required or "runtime_projection_sha256" in core or "unit_sha256" in rocq
        or (isinstance(bindings, list) and "binding_elaborated_execution" in bindings)
    ):
        return
    if rocq.get("core_theorems") != list(_PACKET_CORE_INVENTORY) or bindings != list(_PACKET_BINDING_INVENTORY):
        raise ReadinessError("packet source-core composed proof inventory differs")
    package = _as_dict(core.get("source_package"), "packet source-core source package")
    committed: tuple[str, ...] = (
        "packet_authored_core.v", "packet_source_correspondence.v", "packet_span_layout.v", "packet_elaborated_execution.v",
    )
    if holdfast_handoff_census.requires_packet_file(revision):
        committed += ("packet_package_syntax.v", "packet_outcome_syntax.v", "sync_core.v", "packet_caller.v")
    generated = {
        "FirstSlice.v": _require_sha256(package.get("elaboration_sha256"), "packet source-core elaboration_sha256"),
        "PacketAuthoredBinding.v": _require_sha256(rocq.get("binding_sha256"), "packet source-core binding_sha256"),
    }
    if holdfast_handoff_census.requires_packet_reconstruction(revision):
        committed += ("packet_contract.v", "packet_auxiliary.v", "packet_laws.v", "packet_resources.v")
        if holdfast_handoff_census.requires_rejections(revision):
            committed += (
                "packet_entry_exclusion.v", "packet_entry_bridge.v", "packet_guarded_resources.v", "packet_result_storage.v",
            )
        # FirstSlice now imports a shared prelude, unlike the complete elaboration in the package.
        generated.update(_module_proof_units(coverage, package))
    elif "module_erasure" in coverage:
        raise ReadinessError("historical packet proof cannot claim module erasure")
    _verify_packet_proof_units(rocq.get("unit_sha256"), closure, committed, generated, "packet source-core composed proof")
    projections = _as_dict(core.get("runtime_projection_sha256"), "packet source-core runtime projection")
    if projections.keys() != set(_PACKET_RUNTIME_FUNCTIONS):
        raise ReadinessError("packet source-core runtime projection function inventory differs")
    for name, digest in projections.items():
        _require_sha256(digest, f"packet source-core runtime projection.{name}")
    if (
        core.get("proof_erasure_runtime_projection_identical") is not True
        or core.get("erased_runtime_steps") != list(_PACKET_RUNTIME_STEPS)
        or type(core.get("runtime_statement_count")) is not int
        or core["runtime_statement_count"] != 17
    ):
        raise ReadinessError("packet source-core runtime projection or erasure differs")
    steps = core.get("steps")
    if not isinstance(steps, list) or any(not isinstance(step, dict) for step in steps):
        raise ReadinessError("packet source-core runtime step inventory differs")
    if [step.get("step") for step in steps] != list(_PACKET_RUNTIME_STEPS):
        raise ReadinessError("packet source-core runtime step inventory differs")
    spans = [_source_byte_span(step.get("span"), "packet source-core runtime step") for step in steps]
    if any(left[1] > right[0] for left, right in pairwise(spans)):
        raise ReadinessError("packet source-core runtime step spans overlap or are out of order")
    neighbor = _as_dict(coverage.get("pure_inline_proof_neighbor"), "packet source-core pure inline proof neighbor")
    if (
        any(neighbor.get(field) is not True for field in (
            "erased_steps_identical", "normalized_c11_identical", "runtime_projection_identical",
        ))
        or type(neighbor.get("inline_proof_count")) is not int
        or neighbor["inline_proof_count"] != 6
        or neighbor.get("inline_proof_declarations") != list(_PACKET_RUNTIME_FUNCTIONS)
    ):
        raise ReadinessError("packet source-core pure inline proof neighbor erasure differs")
    _verify_packet_kernel_erasure(neighbor, package, revision=revision)


def _verify_entry_tools(
    handoff: Mapping[str, Any], selected: dict[str, Any], revision: str,
) -> dict[str, Any] | None:
    producers = handoff.get("local_producers")
    entry = producers.get("Q25ap") if isinstance(producers, dict) else None
    live = entry.get("live_check") if isinstance(entry, dict) else None
    if revision in _PRE_GUARD_AND_ENTRY_REVISIONS and not (isinstance(live, dict) and "target_tools" in live):
        return None
    live = _as_dict(live, "Q25ap live target tools")
    if handoff.get("run_live_checks") is not True or any(
        live.get(flag) is not True for flag in ("ran", "accepted", "ccomp_used", "sail_executed")
    ):
        raise ReadinessError("Q25ap target tools require live compiler and Sail execution")
    if set(selected) != {"ccomp", "simulator", "profile"} or live.get("target_tools") != selected:
        raise ReadinessError("Q25ap live target tools differ from the handoff selection")
    for role, record in selected.items():
        if set(record) != {"path", "sha256"} or not isinstance(record["path"], str) or not record["path"]:
            raise ReadinessError(f"Q25ap {role} tool identity requires a path and SHA-256")
    return selected


def verify_packet_guard_source(core: Mapping[str, Any], source: bytes) -> None:
    """Compare reported syntax windows to the committed validator."""
    package = _as_dict(core.get("source_package"), "packet guard source package")
    if _sha256_bytes(source) != package.get("source_sha256"):
        raise ReadinessError("packet guard source differs from the validator's source package")
    headers = core.get("guard_headers")
    if not isinstance(headers, list) or len(headers) != len(_PACKET_GUARD_STEPS):
        raise ReadinessError("packet guard proof requires four authored headers")
    for item in headers:
        header = _as_dict(item, "packet guard header")
        start, end = _source_byte_span(header.get("header_span"), "packet guard header")
        if end > len(source) or header.get("header_hex") != source[start:end].hex():
            raise ReadinessError("packet guard header bytes differ from the committed source window")
    if "guard_input_bindings" in core:
        inputs = _as_dict(core["guard_input_bindings"], "packet guard input bindings")
        for name, value in inputs.items():
            binding = _as_dict(value, f"packet guard input {name}")
            start, end = _source_byte_span(binding.get("statement_span"), f"packet guard input {name} statement")
            if end > len(source) or binding.get("statement_hex") != source[start:end].hex():
                raise ReadinessError(f"packet guard input {name} bytes differ from the committed source window")
    if "destination_write_statements" in core:
        statements = core["destination_write_statements"]
        if not isinstance(statements, list) or len(statements) != 5:
            raise ReadinessError("packet destination write proof requires five authored statements")
        for row in statements:
            statement = _as_dict(row, "packet destination write statement")
            start, end = _source_byte_span(statement.get("span"), "packet destination write statement")
            if end > len(source) or statement.get("statement_hex") != source[start:end].hex():
                raise ReadinessError("packet destination write bytes differ from the committed source window")
    if "return_statements" in core:
        statements = core["return_statements"]
        if not isinstance(statements, list) or len(statements) != len(_PACKET_EXITS):
            raise ReadinessError("packet return proof requires five authored statements")
        for row in statements:
            statement = _as_dict(row, "packet return statement")
            start, end = _source_byte_span(statement.get("span"), "packet return statement")
            if end > len(source) or statement.get("statement_hex") != source[start:end].hex():
                raise ReadinessError("packet return bytes differ from the committed source window")
    for field, byte_field in (("helper_bodies", "body_hex"), ("helper_call_statements", "statement_hex")):
        if field not in core:
            continue
        rows = _as_dict(core[field], f"packet {field}")
        for name, row in rows.items():
            statement = _as_dict(row, f"packet helper {name}")
            start, end = _source_byte_span(statement.get("span"), f"packet helper {name}")
            if end > len(source) or statement.get(byte_field) != source[start:end].hex():
                raise ReadinessError(f"packet helper {name} bytes differ from the committed source window")
    if "validator_body" in core:
        body = _as_dict(core["validator_body"], "packet validator body")
        start, end = _source_byte_span(body.get("span"), "packet validator body")
        if end > len(source) or body.get("body_hex") != source[start:end].hex():
            raise ReadinessError("packet validator body bytes differ from the committed source window")
    if "declaration_headers" in core:
        headers = _as_dict(core["declaration_headers"], "packet declaration headers")
        for name, value in headers.items():
            header = _as_dict(value, f"packet declaration {name}")
            start, end = _source_byte_span(header.get("span"), f"packet declaration {name}")
            if end > len(source) or header.get("header_hex") != source[start:end].hex():
                raise ReadinessError(f"packet declaration {name} bytes differ from the committed source window")
    if "contract_blocks" in core:
        _verify_contract_blocks(core, source=source)


def _verify_contract_blocks(core: Mapping[str, Any], *, source: bytes | None = None) -> None:
    """Check the entire gap between each reviewed signature and its opening brace."""
    blocks = _as_dict(core.get("contract_blocks"), "packet contract blocks")
    headers = _as_dict(core.get("declaration_headers"), "packet declaration headers")
    bodies = {**_as_dict(core.get("helper_bodies"), "packet helpers"),
              "PrepareAndValidatePacket": core.get("validator_body")}
    if blocks.keys() != bodies.keys() or blocks.keys() != set(_PACKET_INTERFACE[2:]):
        raise ReadinessError("packet contract blocks must cover the validator and both helpers")
    for name, value in blocks.items():
        block = _as_dict(value, f"packet contract {name}")
        header = _as_dict(headers.get(name), f"packet declaration {name}")
        body = _as_dict(bodies[name], f"packet body {name}")
        start, stop = _source_byte_span(block.get("span"), f"packet contract {name}")
        if (start != _source_byte_span(header.get("span"), f"packet declaration {name}")[1]
                or stop != _source_byte_span(body.get("span"), f"packet body {name}")[0]):
            raise ReadinessError(f"packet contract {name} must fill the signature-to-body interval")
        if source is not None and (stop > len(source) or block.get("contract_hex") != source[start:stop].hex()):
            raise ReadinessError(f"packet contract {name} bytes differ from the committed source window")


def _verify_packet_guard_inputs(core: Mapping[str, Any], package: Mapping[str, Any]) -> None:
    """Bind the reviewed initializer statements to the reported header and length reads."""
    inputs = _as_dict(core.get("guard_input_bindings"), "packet guard input bindings")
    if set(inputs) != set(_PACKET_GUARD_INPUTS):
        raise ReadinessError("packet guard input bindings require all five authored initializers")
    projection = {"source_sha256": package.get("source_sha256"), "guard_input_bindings": inputs}
    if _sha256_bytes(_canonical_json(projection)) != _PACKET_GUARD_INPUT_PROJECTION:
        raise ReadinessError("packet guard input bytes, names or spans differ from the frozen validator")
    sites = (
        ("magic", "header_sites", "magic byte read"),
        ("rawLen", "length_sites", "length byte read"),
        ("flags", "header_sites", "flags byte read"),
        ("payloadLen", "length_sites", "length widening"),
    )
    for name, key, operation in sites:
        span = _packet_event_span(core.get(key), "operation", operation, program="guard input")
        value_span = _source_byte_span(inputs[name]["value_span"], f"packet guard input {name} value")
        if span != value_span:
            raise ReadinessError(f"packet guard input {name} value differs from its reported execution site")
    # All five statements execute after the framing guard and scrub, before
    # evaluating any predicate that reads their values.
    _, scrub_end = _packet_event_span(core.get("steps"), "step", "StepScrubWorkArea", program="guard input")
    header_start, _ = _packet_event_span(core.get("steps"), "step", "StepCheckHeader", program="guard input")
    spans = [_source_byte_span(inputs[name]["statement_span"], f"packet guard input {name} statement")
             for name in _PACKET_GUARD_INPUTS]
    if not (scrub_end <= spans[0][0] and spans[-1][1] <= header_start):
        raise ReadinessError("packet guard input statements must follow the scrub and precede the header guard")


def _verify_packet_destination_writes(core: Mapping[str, Any], package: Mapping[str, Any]) -> None:
    """Bind the scrub and four destination writes to the frozen byte windows and execution sites."""
    statements = core.get("destination_write_statements")
    if not isinstance(statements, list) or len(statements) != 5:
        raise ReadinessError("packet destination write proof requires five authored statements")
    projection = {"source_sha256": package.get("source_sha256"), "destination_write_statements": statements}
    if _sha256_bytes(_canonical_json(projection)) != _PACKET_DESTINATION_WRITE_PROJECTION:
        raise ReadinessError("packet destination write bytes or spans differ from the frozen validator")
    calls = core.get("scrub_calls")
    copies = core.get("copy_sites")
    if not isinstance(calls, list) or len(calls) != 1 or not isinstance(copies, list) or len(copies) < 4:
        raise ReadinessError("packet destination write proof requires one scrub and four header write sites")
    sites = [*calls, *copies[:4]]
    for index, (statement, site) in enumerate(zip(statements, sites, strict=True)):
        row = _as_dict(statement, "packet destination write statement")
        reported = _as_dict(site, "packet destination write site")
        if index > 0 and (
            reported.get("operation") != "header write"
            or type(reported.get("index")) is not int or reported["index"] != index - 1
        ):
            raise ReadinessError("packet destination write statement differs from its reported execution site")
        if _source_byte_span(row.get("span"), "packet destination write statement") != _source_byte_span(
            reported.get("span"), "packet destination write site",
        ):
            raise ReadinessError("packet destination write statement differs from its reported execution site")


def _verify_packet_returns(core: Mapping[str, Any], package: Mapping[str, Any]) -> None:
    """Bind the five authored returns to their exact bytes and projected exit paths."""
    statements = core.get("return_statements")
    if not isinstance(statements, list) or len(statements) != len(_PACKET_EXITS):
        raise ReadinessError("packet return proof requires five authored statements")
    projection = {"source_sha256": package.get("source_sha256"), "return_statements": statements}
    if _sha256_bytes(_canonical_json(projection)) != _PACKET_RETURN_PROJECTION:
        raise ReadinessError("packet return bytes or spans differ from the frozen validator")
    paths = core.get("return_paths")
    for statement, name in zip(statements, _PACKET_EXITS, strict=True):
        row = _as_dict(statement, "packet return statement")
        reported = _packet_event_span(paths, "exit", name, program="return proof")
        if _source_byte_span(row.get("span"), "packet return statement") != reported:
            raise ReadinessError(f"packet return statement differs from its reported {name} exit")


def _verify_packet_helpers(core: Mapping[str, Any], package: Mapping[str, Any]) -> None:
    """Bind both complete helper bodies and calls to their projected execution sites."""
    bodies = _as_dict(core.get("helper_bodies"), "packet helper bodies")
    calls = _as_dict(core.get("helper_call_statements"), "packet helper calls")
    if set(bodies) != set(_PACKET_HELPERS) or set(calls) != set(_PACKET_HELPERS):
        raise ReadinessError("packet helper proof requires both checksum and copy bodies and calls")
    projection = {"source_sha256": package.get("source_sha256"),
                  "helper_bodies": bodies, "helper_call_statements": calls}
    if _sha256_bytes(_canonical_json(projection)) != _PACKET_HELPER_PROJECTION:
        raise ReadinessError("packet helper bytes, names or spans differ from the frozen validator")
    checksum_body, copy_body = (_source_byte_span(bodies[name]["span"], f"packet helper body {name}")
                                for name in _PACKET_HELPERS)
    checksum_call, copy_call = (_source_byte_span(calls[name]["span"], f"packet helper call {name}")
                                for name in _PACKET_HELPERS)
    for body, key, operations in (
        (checksum_body, "checksum_sites", _PACKET_CHECKSUM_OPERATIONS),
        (copy_body, "copy_sites", _PACKET_COPY_OPERATIONS[-3:]),
    ):
        for operation in operations:
            start, end = _packet_event_span(core.get(key), "operation", operation, program="helper proof")
            if not body[0] < start < end < body[1]:
                raise ReadinessError(f"packet helper {operation} must lie inside its authored body")
    length_exit = _packet_event_span(core.get("return_paths"), "exit", "LengthOutOfBounds", program="helper proof")
    checksum_guard = _packet_event_span(core.get("steps"), "step", "StepCheckChecksum", program="helper proof")
    copy_step = _packet_event_span(core.get("steps"), "step", "StepCopyPayload", program="helper proof")
    copy_site = _packet_event_span(core.get("copy_sites"), "operation", "payload helper call", program="helper proof")
    last_write = _source_byte_span(core["destination_write_statements"][-1]["span"], "last packet header write")
    success_exit = _packet_event_span(core.get("return_paths"), "exit", "ValidatedPacket", program="helper proof")
    framing = _packet_event_span(core.get("steps"), "step", "StepCheckFraming", program="helper proof")
    if not (copy_body[1] <= checksum_body[0] and checksum_body[1] <= framing[0]
            and length_exit[1] <= checksum_call[0] < checksum_call[1] <= checksum_guard[0]
            and last_write[1] <= copy_call[0] < copy_call[1] <= success_exit[0]
            and copy_call == copy_step == copy_site):
        raise ReadinessError("packet helper bodies or calls differ from the projected runtime order")


def _verify_packet_body_and_declarations(core: Mapping[str, Any], package: Mapping[str, Any]) -> None:
    """Bind the complete executable body and reviewed declaration headers to the frozen source."""
    body = _as_dict(core.get("validator_body"), "packet validator body")
    headers = _as_dict(core.get("declaration_headers"), "packet declaration headers")
    if set(headers) != set(_PACKET_INTERFACE):
        raise ReadinessError("packet declaration proof requires all five reviewed interface declarations")
    for name, value, digest in (
        ("validator_body", body, _PACKET_BODY_PROJECTION),
        ("declaration_headers", headers, _PACKET_DECLARATION_PROJECTION),
    ):
        if _sha256_bytes(_canonical_json({"source_sha256": package.get("source_sha256"), name: value})) != digest:
            raise ReadinessError(f"packet {name} bytes or spans differ from the frozen validator")
    body_start, body_end = _source_byte_span(body.get("span"), "packet validator body")
    first = _packet_event_span(core.get("steps"), "step", "StepCheckFraming", program="validator body")
    last = _packet_event_span(core.get("return_paths"), "exit", "ValidatedPacket", program="validator body")
    if not body_start < first[0] < last[1] < body_end:
        raise ReadinessError("packet validator body does not contain its first guard and final return")


def _verify_packet_file(core: Mapping[str, Any], rocq: Mapping[str, Any], revision: str) -> None:
    """Recover all top-level intervals from the exact FirstSlice source, including its outcome definitions."""
    reconstruct = holdfast_handoff_census.requires_packet_reconstruction(revision)
    theorems = _PACKET_RECONSTRUCTION_THEOREMS if reconstruct else _PACKET_FILE_THEOREMS
    if holdfast_handoff_census.requires_packet_schedule(revision):
        theorems = _PACKET_STREAM_THEOREMS
    elif holdfast_handoff_census.requires_rejections(revision):
        theorems = _PACKET_STORED_THEOREMS
    elif holdfast_handoff_census.requires_clight(revision):
        theorems = _PACKET_SPAN_THEOREMS
    for field, names in theorems.items():
        if rocq.get(field) != list(names):
            raise ReadinessError(f"packet file {field} inventory differs from the audited equations")
    record = _as_dict(core.get("packet_file"), "packet file")
    raw = record.get("source_hex")
    if record.keys() != {"source_hex", "declarations"} or not isinstance(raw, str):
        raise ReadinessError("packet file requires the complete source and declaration inventory")
    try:
        source = bytes.fromhex(raw)
    except ValueError as error:
        raise ReadinessError("invalid packet file source hex") from error
    if source.hex() != raw:
        raise ReadinessError("packet file source hex is not canonical")
    verify_packet_guard_source(core, source)

    # FirstSlice has one unindented signature per declaration. Strip the
    # optional region binder before reading the last identifier of the prefix.
    starts = [m.start() for m in re.finditer(rb"(?m)^(?:private|public) ", source)]
    declarations: list[dict[str, Any]] = []
    for start, next_start in pairwise([*starts, len(source)]):
        fragment = source[start:next_start].rstrip()
        signature = fragment.partition(b"\n")[0].partition(b"(")[0].partition(b"<region ")[0]
        name = signature.split()[-1]
        if not re.fullmatch(rb"[A-Za-z_][A-Za-z0-9_]*", name):
            raise ReadinessError("unexpected packet file declaration syntax")
        declarations.append({"name": name.decode("ascii"), "span": [start, start + len(fragment)]})
    if _canonical_json(record) != _canonical_json({"source_hex": raw, "declarations": declarations}):
        raise ReadinessError("packet file declarations differ from the complete ordered source intervals")
    if reconstruct:
        try:
            holdfast_frontend.packet_additions(core, source, reconstruct=True)
        except (IndexError, KeyError, TypeError, ValueError, OverflowError) as error:
            raise ReadinessError(f"packet guard source and C sites differ: {error}") from error


def _file_audit(coverage: Mapping[str, Any]) -> dict[str, Any]:
    core, rocq = coverage["core"], coverage["rocq"]
    if "module_erasure" in coverage:
        return {
            "file_declarations": len(core["packet_file"]["declarations"]),
            **{field: rocq[field] for field in _PACKET_RECONSTRUCTION_THEOREMS},
            "module_erasure": coverage["module_erasure"],
        }
    return {
        "file_declarations": len(core["packet_file"]["declarations"]),
        **{field: rocq[field] for field in _PACKET_FILE_THEOREMS},
    }


def verify_packet_guard_proof(core: Mapping[str, Any], rocq: Mapping[str, Any], revision: str) -> None:
    """Bind parser equations to the frozen source and audited syntax coverage."""
    contracts_required = revision not in _PRE_CONTRACT_REVISIONS
    file_required = holdfast_handoff_census.requires_packet_file(revision)
    reconstruct = holdfast_handoff_census.requires_packet_reconstruction(revision)
    if not reconstruct and ("lowered_c_hex" in core or "guard_site_theorems" in rocq or "reconstruction_theorems" in rocq):
        raise ReadinessError("historical packet proof cannot claim unaudited packet reconstruction")
    if not file_required and ("packet_file" in core or _PACKET_FILE_THEOREMS.keys() & rocq.keys()):
        raise ReadinessError("historical packet proof cannot claim unaudited file or outcome coverage")
    if not contracts_required and ("contract_blocks" in core or "contract_syntax_theorems" in rocq):
        raise ReadinessError("historical packet guard proof cannot claim unaudited contract syntax")
    body_required = revision not in _PRE_BODY_SYNTAX_REVISIONS
    if not body_required and (
        "validator_body" in core or "declaration_headers" in core
        or "validator_body_syntax_theorems" in rocq or "declaration_syntax_theorems" in rocq
    ):
        raise ReadinessError("historical packet guard proof cannot claim unaudited body or declaration syntax")
    helpers_required = revision not in _PRE_HELPER_SYNTAX_REVISIONS
    if not helpers_required and (
        "helper_bodies" in core or "helper_call_statements" in core or "helper_syntax_theorems" in rocq
    ):
        raise ReadinessError("historical packet guard proof cannot claim unaudited helper syntax")
    returns_required = revision not in _PRE_RETURN_SYNTAX_REVISIONS
    if not returns_required and ("return_statements" in core or "return_syntax_theorems" in rocq):
        raise ReadinessError("historical packet guard proof cannot claim unaudited return statements")
    destination_writes_required = revision not in _PRE_DESTINATION_WRITE_SYNTAX_REVISIONS
    if not destination_writes_required and (
        "destination_write_statements" in core or "destination_write_syntax_theorems" in rocq
    ):
        raise ReadinessError("historical packet guard proof cannot claim unaudited destination write statements")
    if revision in _PRE_GUARD_AND_ENTRY_REVISIONS and "guard_headers" not in core and "predicate_syntax_theorems" not in rocq:
        if "guard_input_bindings" in core:
            raise ReadinessError("packet guard input bindings require the audited parser equations")
        return
    expected_theorems = ["binding_parses_authored_predicates"]
    inputs_required = revision not in _PRE_GUARD_INPUT_REVISIONS
    if inputs_required:
        expected_theorems.append("binding_parses_authored_guard_inputs")
    if rocq.get("predicate_syntax_theorems") != expected_theorems:
        raise ReadinessError("packet guard proof requires the audited predicate parser equations")
    headers = core.get("guard_headers")
    if not isinstance(headers, list) or len(headers) != len(_PACKET_GUARD_STEPS):
        raise ReadinessError("packet guard proof requires four authored headers")
    for item, step, exit_name in zip(headers, _PACKET_GUARD_STEPS, _PACKET_EXITS[:-1], strict=True):
        header = _as_dict(item, "packet guard header")
        start, end = _source_byte_span(header.get("header_span"), "packet guard header")
        condition = _source_byte_span(header.get("condition_span"), "packet guard predicate")
        guard = _packet_event_span(core.get("steps"), "step", step, program="guard proof")
        paths = core.get("return_paths")
        reported = _packet_event_span(paths, "exit", exit_name, "predicate_span", program="guard proof")
        returned = _packet_event_span(paths, "exit", exit_name, program="guard proof")
        if not (guard[0] == start < condition[0] < condition[1] < end <= returned[0] < returned[1] <= guard[1]
                and condition == reported):
            raise ReadinessError(f"packet guard predicate and {exit_name} return must belong to the same authored branch")
    package = _as_dict(core.get("source_package"), "packet guard source package")
    projection = {"source_sha256": package.get("source_sha256"), "guard_headers": headers}
    if _sha256_bytes(_canonical_json(projection)) != _PACKET_GUARD_PROJECTION:
        raise ReadinessError("packet guard bytes, spans or syntax differ from the frozen validator")
    units = _as_dict(rocq.get("unit_sha256"), "packet guard proof units")
    if revision == _PACKET_PREDICATE_REVISION and any(units.get(k) != v for k, v in _PACKET_GUARD_UNITS.items()):
        raise ReadinessError("packet guard proof units differ from the reviewed byte parser and generated binding")
    if inputs_required:
        _verify_packet_guard_inputs(core, package)
        if reconstruct:
            binding = _PACKET_RECONSTRUCTION_BINDING
            if holdfast_handoff_census.requires_packet_schedule(revision):
                binding = _PACKET_STREAM_BINDING
            elif holdfast_handoff_census.requires_rejections(revision):
                binding = _PACKET_STORED_BINDING
            elif holdfast_handoff_census.requires_clight(revision):
                binding = _PACKET_SPAN_BINDING
            expected_units = {
                "packet_authored_core.v": holdfast_handoff_census.RECONSTRUCTION_SOURCES[_PACKET_SOURCE_CORE_PROOF],
                "PacketAuthoredBinding.v": binding,
            }
        elif file_required:
            expected_units = _PACKET_FILE_UNITS
        elif contracts_required:
            expected_units = _PACKET_CONTRACT_UNITS
        elif body_required:
            expected_units = _PACKET_BODY_UNITS
        elif helpers_required:
            expected_units = _PACKET_HELPER_UNITS
        elif returns_required:
            expected_units = _PACKET_RETURN_UNITS
        elif destination_writes_required:
            expected_units = _PACKET_DESTINATION_WRITE_UNITS
        else:
            expected_units = _PACKET_GUARD_INPUT_UNITS
        if (any(units.get(k) != v for k, v in expected_units.items())
                or rocq.get("binding_sha256") != expected_units["PacketAuthoredBinding.v"]):
            raise ReadinessError("packet guard input proof units differ from the reviewed byte parser and generated binding")
    elif "guard_input_bindings" in core:
        raise ReadinessError("historical packet guard proof cannot claim unaudited guard input bindings")
    if destination_writes_required:
        if rocq.get("destination_write_syntax_theorems") != list(_PACKET_DESTINATION_WRITE_THEOREMS):
            raise ReadinessError("packet destination write proof requires the audited parser equation")
        _verify_packet_destination_writes(core, package)
    if returns_required:
        if rocq.get("return_syntax_theorems") != list(_PACKET_RETURN_THEOREMS):
            raise ReadinessError("packet return proof requires the audited parser equation")
        _verify_packet_returns(core, package)
    if helpers_required:
        if rocq.get("helper_syntax_theorems") != list(_PACKET_HELPER_THEOREMS):
            raise ReadinessError("packet helper proof requires the audited parser equation")
        _verify_packet_helpers(core, package)
    if body_required:
        if rocq.get("validator_body_syntax_theorems") != list(_PACKET_BODY_THEOREMS):
            raise ReadinessError("packet validator body proof requires the audited parser equation")
        if rocq.get("declaration_syntax_theorems") != list(_PACKET_DECLARATION_THEOREMS):
            raise ReadinessError("packet declaration proof requires the audited parser equation")
        _verify_packet_body_and_declarations(core, package)
    if contracts_required:
        if rocq.get("contract_syntax_theorems") != list(_PACKET_CONTRACT_THEOREMS):
            raise ReadinessError("packet contracts require the parser and helper requirement theorems")
        _verify_contract_blocks(core)
        projection = {"source_sha256": package.get("source_sha256"), "contract_blocks": core["contract_blocks"]}
        if _sha256_bytes(_canonical_json(projection)) != _PACKET_CONTRACT_PROJECTION:
            raise ReadinessError("packet contract bytes differ from the frozen validator")
    if file_required:
        _verify_packet_file(core, rocq, revision)


def _verify_handoff_entry_bridge(handoff: Mapping[str, Any]) -> dict[str, Any] | None:
    producers = handoff.get("local_producers")
    producer = producers.get("Q25ap") if isinstance(producers, dict) else None
    live = producer.get("live_check") if isinstance(producer, dict) else None
    revision = _require_revision(handoff.get("git_revision"), "handoff.git_revision")
    history_required = holdfast_handoff_census.requires_packet_reconstruction(revision)
    required = history_required or _composed_packet_required(handoff, _PACKET_ENTRY_BRIDGE_PROOF)
    if not (required or (isinstance(live, dict) and "entry_bridge" in live)):
        return None
    live = _as_dict(live, "Q25ap entry bridge live check")
    if (
        handoff.get("run_live_checks") is not True or handoff.get("replay_rocq") is not True
        or any(live.get(flag) is not True for flag in ("ran", "accepted", "rocq_verified", "sail_executed", "ccomp_used"))
    ):
        raise ReadinessError("Q25ap entry bridge requires accepted live replay")
    bridge = _as_dict(live.get("entry_bridge"), "Q25ap entry bridge")
    if bridge.get("rocq_verified") is not True or bridge.get("axioms") != [] or bridge.get("deployed_claims_closed") is not False:
        raise ReadinessError("Q25ap entry bridge requires zero-axiom Rocq replay without deployed claims")
    if bridge.get("theorems") != list(_PACKET_ENTRY_BRIDGE_THEOREMS):
        raise ReadinessError("Q25ap entry bridge theorem inventory differs")
    if bridge.get("premises") != list(_PACKET_ENTRY_BRIDGE_PREMISES):
        raise ReadinessError("Q25ap entry bridge premise inventory differs")
    if (history_required != ("store_history" in bridge)
            or (history_required and bridge["store_history"] != _PACKET_STORE_HISTORY)):
        raise ReadinessError("Q25ap entry bridge store history inventory differs")
    closure = _as_dict(handoff.get("source_closure"), "Q25ap entry bridge source closure")
    _verify_packet_proof_units(
        bridge.get("unit_sha256"), closure,
        ("packet_entry_exclusion.v", "packet_span_layout.v", "packet_entry_bridge.v"), {}, "Q25ap entry bridge",
    )
    producer = _as_dict(producer, "Q25ap entry bridge producer")
    module = "tools/toolchain/packet_entry_audit.py"
    if producer.get("module_path") != module or producer.get("module_sha256") != _require_sha256(closure.get(module), module):
        raise ReadinessError("Q25ap entry bridge producer differs from committed closure")
    return bridge


def _verify_handoff_source_core(handoff: Mapping[str, Any], *, required: bool) -> dict[str, Any] | None:
    label = "handoff.local_producers.Q25at"
    producers = handoff.get("local_producers")
    raw_frontend = producers.get("Q25at") if isinstance(producers, dict) else None
    frontend = raw_frontend if isinstance(raw_frontend, dict) else {}
    live = frontend.get("live_check")
    source_closure = handoff.get("source_closure")
    header_required = isinstance(source_closure, dict) and any(
        source_closure.get(path) == digest for path, digest in _PACKET_HEADER_INPUTS.items()
    )
    source_core_present = isinstance(source_closure, dict) and any(
        path in source_closure for path in (_PACKET_SOURCE_CORE, _PACKET_SOURCE_CORE_PROOF)
    )
    revision = _require_revision(handoff.get("git_revision"), "handoff.git_revision")
    length_required = revision not in _PRE_LENGTH_REVISIONS and (required or source_core_present)
    framing_required = length_required and revision not in _PRE_FRAMING_REVISIONS
    writes_required = revision not in _PRE_WRITE_REVISIONS
    if not isinstance(live, dict) or "packet_source_core" not in live:
        if required or header_required or length_required or writes_required:
            raise ReadinessError(f"{label}: missing packet source-core coverage")
        return None
    if (
        handoff.get("run_live_checks") is not True
        or handoff.get("replay_rocq") is not True
        or live.get("ran") is not True
        or live.get("check") != "frontend-qualification"
        or live.get("accepted") is not True
        or live.get("rocq_verified") is not True
    ):
        raise ReadinessError(f"{label}: packet source-core coverage requires accepted Rocq replay")

    coverage = _as_dict(live["packet_source_core"], f"{label}.packet_source_core")
    if (
        type(coverage.get("schema")) is not int
        or coverage["schema"] != 1
        or coverage.get("item") != "Q25at"
        or coverage.get("accepted") is not True
        or coverage.get("deployed_claims_closed") is not False
    ):
        raise ReadinessError(f"{label}: malformed or overclaimed packet source-core coverage")

    closure = _as_dict(handoff.get("source_closure"), "handoff.source_closure")
    source_sha = _require_sha256(closure.get(_PACKET_SOURCE), f"handoff.source_closure.{_PACKET_SOURCE}")
    producer_sha = _require_sha256(closure.get(_PACKET_SOURCE_CORE), f"handoff.source_closure.{_PACKET_SOURCE_CORE}")
    _require_sha256(closure.get(_PACKET_SOURCE_CORE_PROOF), f"handoff.source_closure.{_PACKET_SOURCE_CORE_PROOF}")
    siblings = _as_dict(frontend.get("optional_sibling_modules"), f"{label}.optional_sibling_modules")
    if siblings.get(_PACKET_SOURCE_CORE) != producer_sha:
        raise ReadinessError(f"{label}: packet source-core producer differs from the committed closure")
    examples = _as_dict(live.get("example_sources"), f"{label}.live_check.example_sources")
    core = _as_dict(coverage.get("core"), f"{label}.packet_source_core.core")
    if core.get("deployed_claims_closed") is not False:
        raise ReadinessError(f"{label}: packet source-core projection asserts deployed claims")
    package = _as_dict(core.get("source_package"), f"{label}.packet_source_core.core.source_package")
    if (
        package.get("source_sha256") != source_sha
        or examples.get(_PACKET_SOURCE) != source_sha
    ):
        raise ReadinessError(f"{label}: packet source-core source differs from the committed validator")

    rocq = _as_dict(coverage.get("rocq"), f"{label}.packet_source_core.rocq")
    if rocq.get("rocq_verified") is not True or rocq.get("axioms") != []:
        raise ReadinessError(f"{label}: packet source-core binding requires Rocq replay with zero axioms")
    _require_sha256(rocq.get("binding_sha256"), f"{label}.packet_source_core.rocq.binding_sha256")
    _verify_packet_header(core, rocq, required=header_required or length_required)
    _verify_packet_length(core, rocq, required=length_required)
    _verify_packet_framing(core, rocq, required=framing_required)
    _verify_packet_copy(core, rocq, required=writes_required)
    _verify_packet_scrub(core, rocq, required=writes_required)
    _verify_packet_returned_view(core, rocq, required=revision not in _PRE_RETURNED_VIEW_REVISIONS)
    composed_required = _composed_packet_required(handoff, _PACKET_ELABORATED_PROOF)
    _verify_packet_checksum(core, rocq, required=composed_required)
    _verify_packet_composed(coverage, closure, revision=revision, required=composed_required)
    verify_packet_guard_proof(core, rocq, revision)
    if holdfast_handoff_census.requires_packet_reconstruction(revision):
        _verify_module_erasure(coverage)
    return coverage


def _packet_qualification(
    handoff: Mapping[str, Any], receipt_path: Path, *, gzipped: bool = False,
) -> dict[str, Any]:
    replay = _as_dict(handoff.get("packet_replay"), "handoff.packet_replay")
    receipt_sha = _require_sha256(replay.get("receipt_sha256"), "handoff.packet_replay.receipt_sha256")
    receipt = _load_json_object(receipt_path, gzipped=gzipped, sha256=receipt_sha)
    _require_revision(receipt.get("producer_revision"), "packet qualification producer_revision", handoff["git_revision"])
    if holdfast_handoff_census.requires_packet_sentry(handoff["git_revision"]):
        try:
            holdfast_q25ba.validate_packet_inputs(handoff, receipt)
        except ValueError as error:
            raise ReadinessError(f"packet qualification inputs differ: {error}") from error
    return receipt


def _verify_packet_source_package(
    coverage: Mapping[str, Any], handoff: Mapping[str, Any], receipt: Mapping[str, Any],
) -> dict[str, str]:
    if _verify_packet_destination_frame(handoff) is not None:
        replay = _as_dict(handoff.get("packet_replay"), "handoff.packet_replay")
        audit = _as_dict(replay.get("source_proof_audit"), "packet replay source proof audit")
        if receipt.get("packet_source_correspondence") != audit.get("packet_source_correspondence"):
            raise ReadinessError("packet destination frame classifier audit differs from the first-slice qualification")
        inputs = _as_dict(receipt.get("inputs"), "packet qualification inputs")
        if inputs.get(_PACKET_CORRESPONDENCE_PROOF) != _PACKET_CORRESPONDENCE_SHA:
            raise ReadinessError("packet destination frame proof source differs from the first-slice qualification")
    lowering = _as_dict(receipt.get("lowering_provenance"), "packet qualification lowering_provenance")
    package = _as_dict(coverage["core"].get("source_package"), "packet source-core source_package")
    digests: dict[str, str] = {}
    for package_field, receipt_field in (
        ("source_sha256", "source_sha256"),
        ("syntax_sha256", "syntax_sha256"),
        ("elaboration_sha256", "gallina_sha256"),
        ("lowered_c_sha256", "lowered_c_sha256"),
    ):
        digest = _require_sha256(package.get(package_field), f"packet source-core source_package.{package_field}")
        if digest != lowering.get(receipt_field) or (
            receipt_field != "syntax_sha256" and digest != receipt.get(receipt_field)
        ):
            raise ReadinessError(f"packet source-core {package_field} differs from first-slice qualification")
        digests[package_field] = digest
    return digests


def _verify_packet_destination_frame(handoff: Mapping[str, Any]) -> list[str] | None:
    """Bind the two abstract frame laws to the reviewed classifier proof inventory."""
    if handoff.get("git_revision") in _PRE_BODY_SYNTAX_REVISIONS:
        return None
    closure = _as_dict(handoff.get("source_closure"), "packet destination frame source closure")
    if closure.get(_PACKET_CORRESPONDENCE_PROOF) != _PACKET_CORRESPONDENCE_SHA:
        raise ReadinessError("packet destination frame proof source differs from the reviewed unit")
    replay = _as_dict(handoff.get("packet_replay"), "packet destination frame packet replay")
    proof_audit = _as_dict(replay.get("source_proof_audit"), "packet destination frame source proof audit")
    classifier = _as_dict(proof_audit.get("packet_source_correspondence"), "packet destination frame classifier audit")
    revision = _require_revision(handoff.get("git_revision"), "packet destination frame revision")
    if classifier.get("theorems") != list(holdfast_q25ba.classifier_theorems(revision)):
        raise ReadinessError("packet destination frame classifier theorem inventory differs")
    _require_sha256(classifier.get("statements_sha256"), "packet destination frame classifier statements")
    return list(holdfast_q25ba.DESTINATION_FRAME_THEOREMS)


def verify_handoff_payload(
    payload: dict[str, Any], *, expected_revision: str | None = None, require_packet_source_core: bool = False,
    core_report: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Verify integrity, revision binding, non-acceptance flags, and toolchain IDs of a handoff JSON."""
    if type(payload.get("schema")) is not int or payload.get("schema") != 1:
        raise ReadinessError(f"handoff.schema: expected integer 1, got {payload.get('schema')!r}")

    claimed_digest = _require_sha256(payload.get("manifest_sha256"), "handoff.manifest_sha256")
    computed_digest = canonical_handoff_digest(payload)
    if claimed_digest != computed_digest:
        raise ReadinessError(
            f"handoff.manifest_sha256 mismatch: claimed {claimed_digest}, computed {computed_digest}"
        )

    revision = _require_revision(payload.get("git_revision"), "handoff.git_revision", expected_revision)

    for flag in _NON_ACCEPTANCE_TOP_FLAGS:
        if payload.get(flag) is not False:
            raise ReadinessError(f"handoff.{flag}: premature acceptance {payload.get(flag)!r}; expected False")

    deployed_raw = _as_dict(payload.get("deployed_claims"), "handoff.deployed_claims")
    normalized_claims: dict[str, dict[str, bool]] = {}
    for suite, fields in _EXPECTED_DEPLOYED_CLAIMS.items():
        suite_obj = _as_dict(deployed_raw.get(suite), f"handoff.deployed_claims.{suite}")
        normalized_claims[suite] = {}
        for field in fields:
            val = suite_obj.get(field)
            if val is not False:
                raise ReadinessError(
                    f"handoff.deployed_claims.{suite}.{field}: premature claim {val!r}; expected False"
                )
            normalized_claims[suite][field] = False
        for extra_key, extra_val in suite_obj.items():
            if extra_key == "descriptions" or extra_key in normalized_claims[suite]:
                continue
            if isinstance(extra_val, bool):
                if extra_val is not False:
                    raise ReadinessError(
                        f"handoff.deployed_claims.{suite}.{extra_key}: unexpected True deployed claim"
                    )
                normalized_claims[suite][extra_key] = False

    project = holdfast_handoff_census.handoff_project(revision)
    tools_key = f"{project}_tools"
    if (payload.keys() & {"freehold_tools", "verifiedos_tools"} != {tools_key}
            or payload.get("scope") != f"holdfast-{project}-handoff-v1"):
        raise ReadinessError("handoff scope or target tool field differs from the pinned revision")
    tools_raw = _as_dict(payload.get(tools_key), f"handoff.{tools_key}")
    tools: dict[str, str] = {}
    for tool_name in ("ccomp", "simulator", "profile"):
        tool_entry = _as_dict(tools_raw.get(tool_name), f"handoff.{tools_key}.{tool_name}")
        tools[tool_name] = _require_sha256(
            tool_entry.get("sha256"), f"handoff.{tools_key}.{tool_name}.sha256"
        )

    result: dict[str, Any] = {
        "revision": revision,
        "manifest_sha256": claimed_digest,
        "target_tools": tools,
        "packet_entry_tools": _verify_entry_tools(payload, tools_raw, revision),
        "deployed_claims": normalized_claims,
        "non_acceptance": dict.fromkeys(_NON_ACCEPTANCE_TOP_FLAGS, False),
        "packet_source_core": _verify_handoff_source_core(
            payload,
            required=require_packet_source_core or (expected_revision is not None and revision not in _PRE_LENGTH_REVISIONS),
        ),
        "packet_entry_bridge": _verify_handoff_entry_bridge(payload),
        "packet_destination_frame": _verify_packet_destination_frame(payload),
    }
    try:
        holdfast_handoff_census.validate_handoff_census(payload, core_report=core_report)
    except ValueError as exc:
        raise ReadinessError(str(exc)) from exc
    result["producer_census_bound"] = revision not in holdfast_handoff_census.LEGACY_REVISIONS
    return result


def _first_slice_artifacts(qualification: Mapping[str, Any]) -> dict[str, str]:
    """Select the files regenerated in the compiler-backed packet replay."""
    target = _as_dict(qualification.get("compcert_sail"), "packet qualification target")
    programs = target.get("programs")
    if not isinstance(programs, list):
        raise ReadinessError("packet qualification requires compiled programs")
    slices = [row for row in programs if isinstance(row, dict) and row.get("name") == "first_slice"]
    if len(slices) != 1 or slices[0].get("source_sha256") != qualification.get("lowered_c_sha256"):
        raise ReadinessError("expected one compiled first_slice with the qualified C source")
    return {
        "first_slice.c": _require_sha256(qualification.get("lowered_c_sha256"), "lowered C"),
        "first_slice/first_slice.i": _require_sha256(slices[0].get("preprocessed_sha256"), "preprocessed C"),
        "first_slice/first_slice.light.c": _require_sha256(target.get("clight_sha256"), "Clight dump"),
        "first_slice/first_slice.s": _require_sha256(target.get("asm_sha256"), "assembly"),
    }


def _verify_first_slice_artifacts(directory: Path, expected: Mapping[str, str]) -> None:
    for name, digest in expected.items():
        if _sha256_file(directory / name) != digest:
            raise ReadinessError(f"portable packet artifact {name} differs from the qualification")


def protected_trace_records(name: str, case: Mapping[str, Any], raw: bytes) -> list[str]:
    """Bind a protected log to its report before comparing the normalized records."""
    if _sha256_bytes(raw) != case.get("log_sha256"):
        raise ReadinessError(f"protected {name} Sail log digest mismatch")
    records = trace.normalize_commit(raw.decode("utf-8").splitlines())
    if not records or trace.digest(records) != case.get("normalized_trace_digest"):
        raise ReadinessError(f"protected {name} normalized trace digest mismatch")
    return records


def _packet_identities(
    verified: Mapping[str, Any], report: Mapping[str, Any], qualification: Mapping[str, Any],
    directory: Path, *, retained: bool,
) -> dict[str, Any]:
    """Compare stable inputs and outputs across exports made in different build directories."""
    keys = ("assembly_sha256", "elf_sha256", "normalized_trace_digest")
    cases = {}
    for name in ("overlap", "short", "truncated"):
        case = report["cases"][name]
        identity = {key: case.get(key) for key in keys}
        if holdfast_handoff_census.requires_packet_reconstruction(verified["revision"]):
            try:
                raw = (gzip.decompress(_retained_bytes(directory / f"{name}.sail.log.gz")) if retained
                       else (directory / f"{name}.sail.log").read_bytes())
                records = protected_trace_records(name, case, raw)
            except (OSError, EOFError, UnicodeError) as exc:
                raise ReadinessError(f"cannot read protected {name} Sail log: {exc}") from exc
            identity["normalized_trace_sha256"] = trace.CommitDigest(records).hexdigest()
        cases[name] = identity
    first_slice = {}
    if holdfast_handoff_census.requires_clight(verified["revision"]):
        first_slice["first_slice"] = _first_slice_artifacts(qualification)
        try:
            first_slice["scalar_cold_branch"] = holdfast_cold_branch.identities(qualification)
            if holdfast_handoff_census.requires_representation(verified["revision"]):
                first_slice["packet_memory"] = holdfast_packet_memory.identities(qualification)
        except (KeyError, TypeError, ValueError) as exc:
            raise ReadinessError(f"packet first-slice simulator binding: {exc}") from exc
    return {
        "target_tools": verified["target_tools"],
        **first_slice,
        "component": {key: report.get(key) for key in (
            "component_sha256", "preprocessed_sha256", "component_assembly_sha256",
        )},
        "cases": cases,
    }


def verify_portable_bundle(
    bundle_dir: Path,
    *,
    expected_revision: str | None = None,
    configuration_path: Path | None = None,
    expected_identities: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Verify an exported HoldFast portable handoff directory offline."""
    if not bundle_dir.is_dir():
        raise ReadinessError(f"portable bundle directory does not exist: {bundle_dir}")

    handoff = _load_json_object(bundle_dir / "handoff.json")
    verified = verify_handoff_payload(handoff, expected_revision=expected_revision)
    revision = cast(str, verified["revision"])

    prot_meta = _as_dict(handoff.get("protected_entry"), "handoff.protected_entry")
    expected_report_sha = _require_sha256(
        prot_meta.get("report_sha256"), "handoff.protected_entry.report_sha256"
    )
    protected_dir = bundle_dir / "protected"
    report_path = protected_dir / "report.json"
    report = _load_json_object(report_path, sha256=expected_report_sha)
    _verify_protected_entry_cases(report, revision, "portable.protected.report")
    pkt_meta = _as_dict(handoff.get("packet_replay"), "handoff.packet_replay")
    expected_receipt_sha = _require_sha256(
        pkt_meta.get("receipt_sha256"), "handoff.packet_replay.receipt_sha256"
    )
    receipt_path = bundle_dir / "packet" / "qualification.json"
    actual_receipt_sha = _sha256_file(receipt_path)
    if actual_receipt_sha != expected_receipt_sha:
        raise ReadinessError(
            f"portable packet/qualification.json SHA-256 mismatch: {actual_receipt_sha} != {expected_receipt_sha}"
        )

    coverage = verified["packet_source_core"]
    entry_tools = verified["packet_entry_tools"]
    qualification = _packet_qualification(handoff, receipt_path) if coverage is not None or entry_tools is not None else {}
    identities = _packet_identities(verified, report, qualification, protected_dir, retained=False)
    if "first_slice" in identities:
        _verify_first_slice_artifacts(bundle_dir / "packet" / "artifacts", identities["first_slice"])
    if expected_identities is not None and identities != expected_identities:
        raise ReadinessError("portable tools, component or protected cases differ from the active Q25ba replay")
    full_export = holdfast_handoff_census.requires_packet_reconstruction(revision)
    if full_export:
        try:
            holdfast_packet_entry.replay(report_path, expected_report_sha, revision)
        except (ValueError, OSError, TypeError) as exc:
            raise ReadinessError(f"portable protected image replay: {exc}") from exc
    elif revision not in _PRE_BODY_SYNTAX_REVISIONS:
        try:
            holdfast_packet_entry.verify_compiler_process_logs(
                report, lambda name: (protected_dir / "compiler" / name).read_bytes(),
            )
        except (ValueError, OSError, TypeError) as exc:
            raise ReadinessError(f"portable protected compiler processes: {exc}") from exc
    if entry_tools is not None:
        expected = {"ccomp": entry_tools["ccomp"], "simulator": entry_tools["simulator"],
                    "configuration": entry_tools["profile"]}
        if report.get("producers") != expected:
            raise ReadinessError("portable protected report target tools differ from the Q25ap live check")

    comp_sha = _require_sha256(report.get("component_sha256"), "portable.protected.component_sha256")
    pre_sha = _require_sha256(report.get("preprocessed_sha256"), "portable.protected.preprocessed_sha256")
    asm_sha = _require_sha256(
        report.get("component_assembly_sha256"), "portable.protected.component_assembly_sha256"
    )

    for rel, expected_sha in (
        ("packet_component.c", comp_sha),
        ("compiler/packet_component.i", pre_sha),
        ("compiler/packet_component.s", asm_sha),
    ):
        actual = _sha256_file(protected_dir / rel)
        if actual != expected_sha:
            raise ReadinessError(f"portable protected/{rel} SHA-256 mismatch: {actual} != {expected_sha}")

    result: dict[str, Any] = {
        "ok": True,
        "bundle_dir": str(bundle_dir),
        "revision": revision,
        "manifest_sha256": verified["manifest_sha256"],
        "protected_report_sha256": expected_report_sha,
        "packet_identities": identities,
        "packet_receipt_sha256": actual_receipt_sha,
        "component_assembly_sha256": asm_sha,
        "deployed_claims": verified["deployed_claims"],
        "producer_census_bound": verified["producer_census_bound"],
        "primetime_ready": False,
    }
    if "packet_memory" in identities:
        try:
            events, checksums = holdfast_packet_memory.verify(bundle_dir / "packet" / "artifacts", qualification)
            calls = qualification["target_entry_observations"]["first_slice"]["calls"]
            expected = holdfast_native_execution.expected_packet_memory(calls)
        except (OSError, KeyError, TypeError, ValueError) as exc:
            raise ReadinessError(f"portable packet memory: {exc}") from exc
        if events != expected:
            raise ReadinessError("portable packet memory: ordered arena accesses differ from the packet inputs")
        result["packet_memory_sha256"] = _sha256_bytes(_canonical_json(events))
        result["checksum_returns"] = checksums
    if "scalar_cold_branch" in identities:
        try:
            result["scalar_cold_branch"] = holdfast_cold_branch.verify(
                bundle_dir / "packet" / "artifacts", qualification, identities["scalar_cold_branch"],
            )
        except (OSError, KeyError, TypeError, ValueError) as exc:
            raise ReadinessError(f"portable packet scalar cold-branch control: {exc}") from exc
    if entry_tools is not None:
        execution = _as_dict(qualification.get("execution_inputs"), "portable packet qualification execution inputs")
        files = _as_dict(execution.get("files"), "portable packet qualification execution files")
        if (execution.get("compcert_available") is not True
                or any(files.get(role) != record for role, record in entry_tools.items())):
            raise ReadinessError("portable packet qualification target tools differ from the Q25ap live check")
        result["packet_entry_tools"] = entry_tools
    if coverage is not None:
        core = coverage["core"]
        source_core: dict[str, Any] = {"source_package": _verify_packet_source_package(coverage, handoff, qualification)}
        for projection in ("framing", "length", "checksum", "copy"):
            if (program := f"{projection}_program") in core:
                sites = f"{projection}_sites"
                source_core.update({program: core[program], sites: len(core[sites])})
        if _PACKET_SCRUB_CLAIMS["binding_theorems"] in coverage["rocq"].get("binding_theorems", []):
            source_core["scrub_calls"] = core["scrub_calls"]
        if "returned_view" in core:
            source_core["returned_view"] = core["returned_view"]
        if "guard_headers" in core:
            source_core["guard_predicates"] = len(core["guard_headers"])
            source_core["predicate_syntax_theorems"] = coverage["rocq"]["predicate_syntax_theorems"]
        if "guard_input_bindings" in core:
            source_core["guard_inputs"] = len(core["guard_input_bindings"])
        if "destination_write_statements" in core:
            source_core["destination_writes"] = len(core["destination_write_statements"])
            source_core["destination_write_syntax_theorems"] = coverage["rocq"]["destination_write_syntax_theorems"]
        if "return_statements" in core:
            source_core["returns"] = len(core["return_statements"])
            source_core["return_syntax_theorems"] = coverage["rocq"]["return_syntax_theorems"]
        if "helper_bodies" in core:
            source_core["helper_bodies"] = len(core["helper_bodies"])
            source_core["helper_calls"] = len(core["helper_call_statements"])
            source_core["helper_syntax_theorems"] = coverage["rocq"]["helper_syntax_theorems"]
        if "validator_body" in core:
            source_core["validator_body_syntax_theorems"] = coverage["rocq"]["validator_body_syntax_theorems"]
            source_core["declaration_syntax_theorems"] = coverage["rocq"]["declaration_syntax_theorems"]
            source_core["declarations"] = len(core["declaration_headers"])
            source_core["destination_frame_theorems"] = verified["packet_destination_frame"]
        if "contract_blocks" in core:
            source_core["contract_blocks"] = len(core["contract_blocks"])
            source_core["contract_syntax_theorems"] = coverage["rocq"]["contract_syntax_theorems"]
        if "packet_file" in core:
            source_core.update(_file_audit(coverage))
        if "runtime_projection_sha256" in core:
            source_core["runtime_projection_sha256"] = core["runtime_projection_sha256"]
            source_core["composed_proof_units"] = coverage["rocq"]["unit_sha256"]
            source_core["proof_erasure_runtime_projection_identical"] = True
            if coverage["pure_inline_proof_neighbor"].get("rocq_verified") is True:
                source_core["kernel_erasure"] = coverage["pure_inline_proof_neighbor"]
        result["source_core"] = source_core
    if (bridge := verified["packet_entry_bridge"]) is not None:
        result["entry_bridge"] = bridge
    if full_export or (protected_dir / "short.s").is_file():
        stream, prot_report = composition_packet.extract_protected_stream(
            protected_dir, expected_revision=revision
        )
        elf_checks: list[tuple[Path, int]] = []
        for case_name in ("overlap", "short", "truncated"):
            elf_path = protected_dir / f"{case_name}.elf"
            case_obj = _as_dict(prot_report["cases"].get(case_name), f"portable.protected.cases.{case_name}")
            guard_pc = case_obj.get("guard_pc")
            if full_export and (type(guard_pc) is not int or not elf_path.is_file()):
                raise ReadinessError(f"portable protected case {case_name} lacks its ELF or guard PC")
            if elf_path.is_file() and type(guard_pc) is int:
                elf_checks.append((elf_path, guard_pc))
        assembled = composition_packet.assemble_standalone(
            stream,
            configuration_path=configuration_path,
            elf_checks=elf_checks,
        )
        result["packet_standalone_rx_bytes"] = assembled["rx_bytes"]
        result["packet_scalar_profile_verified"] = bool(assembled["scalar_profile"]["scalar_profile_verified"])
        result["raw_entry_excluded_from_exports"] = True
    return result


def _resolve_artifact_bundle(
    ev_root: Path,
    bundle_dir: Path,
    comparison: Mapping[str, Any],
    kind: str,
    active_rev: str,
) -> tuple[Path, str]:
    """Return the directory and revision holding full replay artifacts for ``kind``."""
    if comparison.get("replay_mode") != "reused":
        return bundle_dir, active_rev
    reused_from = _as_dict(comparison.get("reused_from"), f"{kind}.comparison.reused_from")
    orig_rev = _require_revision(reused_from.get("revision"), f"{kind}.comparison.reused_from.revision")
    rel = reused_from.get("path")
    if not isinstance(rel, str) or not rel.endswith("/manifest.json"):
        raise ReadinessError(f"{kind}.comparison.reused_from.path must end with '/manifest.json': {rel!r}")
    expected_sha = _require_sha256(reused_from.get("sha256"), f"{kind}.comparison.reused_from.sha256")
    manifest_path = (ev_root / rel).resolve()
    if not manifest_path.is_relative_to(ev_root.resolve()) or not manifest_path.is_file():
        raise ReadinessError(f"{kind}.comparison.reused_from manifest missing: {rel}")
    actual_sha = _sha256_file(manifest_path)
    if actual_sha != expected_sha:
        raise ReadinessError(f"{kind}.comparison.reused_from manifest SHA-256 {actual_sha} != {expected_sha}")
    orig_dir = manifest_path.parent
    orig_comp = _retained_json(orig_dir / "comparison.json")
    if orig_comp.get("replay_mode") == "reused":
        raise ReadinessError(f"{kind}.comparison.reused_from must reference a full replay, not another reused bundle")
    return orig_dir, orig_rev


def verify_development_clients(root: Path, revision: str, receipt: bytes, raw: bytes) -> dict[str, Any]:
    """Bind local client results to their own ordered inputs and reviewed HoldFast source closure."""
    from vos import holdfast_pool, holdfast_stage

    record = _json_object(Path("development-clients.json"), raw, None)
    fields = {"revision", "stage_transcripts_sha256", "pool_specs", "pool_reports"}
    if holdfast_handoff_census.requires_packet_owner(revision):
        fields.add("stage_index")
    if (record.keys() != fields
            or record["revision"] != revision
            or _canonical_json({"specs": record["pool_specs"]}) != _canonical_json(
                {"specs": holdfast_pool.specs(revision=revision)})):
        raise ReadinessError("HoldFast development client inputs differ")
    try:
        staging = holdfast_stage.verify(root, receipt, record["stage_transcripts_sha256"], revision=revision)
        if "stage_index" in fields:
            staging["surface"] = holdfast_stage.verify_index(root, revision, record["stage_index"])
        return {
            "staging": staging,
            "pools": holdfast_pool.verify(record["pool_reports"], revision=revision),
        }
    except ValueError as error:
        raise ReadinessError(f"HoldFast development client replay differs: {error}") from error


def verify_packet_clight(
    raw: bytes, dump: bytes, qualification: dict[str, Any], handoff: dict[str, Any],
    representation: bytes | None = None, read: bytes | None = None,
    caller: bytes | None = None, loop: bytes | None = None, decision: bytes | None = None,
    header: bytes | None = None,
) -> dict[str, Any]:
    """Check the packet replay before staging and reconstruct its summary offline."""
    report = _json_object(Path("packet-clight.json"), raw, None)
    try:
        holdfast_clight.verify(report, qualification, handoff["packet_replay"]["receipt_sha256"], handoff, dump)
    except (KeyError, TypeError, ValueError) as error:
        raise ReadinessError(f"packet Clight replay differs: {error}") from error
    assumptions = report["rocq"]["theorem_assumptions"]
    summary: dict[str, Any] = {
        "sha256": _sha256_bytes(raw),
        "sites": len(report["sites"]),
        "temporaries": len(report["typed_temporaries"]),
        "matched_instructions": report["typed_record"]["matched_instruction_count"],
        "theorems": len(assumptions),
        "assumptions": len({item for items in assumptions.values() for item in items}),
        "production_admission": report["production_admission"],
    }
    if holdfast_handoff_census.requires_representation(handoff["git_revision"]):
        if representation is None:
            raise ReadinessError("packet Clight representation report missing")
        supplement = _json_object(Path("packet-representation.json"), representation, None)
        try:
            holdfast_clight.verify_representation(supplement, report, handoff)
        except ValueError as error:
            raise ReadinessError(f"packet Clight representation differs: {error}") from error
        internal = supplement["internal_clight"]
        summary["representation"] = {
            "sha256": _sha256_bytes(representation),
            "nodes": len(internal["nodes"]),
            "operands": internal["operand_count"],
            "refusals": len(internal["refused_observations"]),
            "memory_theorems": len(supplement["memory"]["statement_sha256"]),
        }
        if holdfast_handoff_census.requires_packet_read(handoff["git_revision"]):
            from vos import holdfast_clight_read

            if read is None:
                raise ReadinessError("packet Clight read report missing")
            call = _json_object(Path("packet-read.json"), read, None)
            try:
                holdfast_clight_read.verify_read(call, supplement, handoff)
            except ValueError as error:
                raise ReadinessError(f"packet Clight read differs: {error}") from error
            summary["read"] = {
                "sha256": _sha256_bytes(read),
                "theorems": len(call["execution"]["statement_sha256"]),
                "nodes": len(call["internal_clight"]["reader"]["nodes"]),
                "external_call_laws_proved": call["execution"]["external_call_laws_proved"],
            }
            if holdfast_handoff_census.requires_packet_loop(handoff["git_revision"]):
                summary.update(_checksum_loop(call, handoff, caller, loop, decision, header, dump))
    return summary


def _checksum_loop(
    read: dict[str, Any], handoff: dict[str, Any], caller: bytes | None, loop: bytes | None,
    decision: bytes | None, header: bytes | None, dump: bytes,
) -> dict[str, Any]:
    from vos import holdfast_clight_caller, holdfast_clight_loop

    if caller is None or loop is None:
        raise ReadinessError("packet Clight caller and loop reports required")
    branch = _json_object(Path("packet-caller.json"), caller, None)
    whole = _json_object(Path("packet-loop.json"), loop, None)
    try:
        holdfast_clight_caller.verify_caller(branch, read, handoff)
    except ValueError as error:
        raise ReadinessError(f"packet Clight caller differs: {error}") from error
    try:
        holdfast_clight_loop.verify_loop(whole, branch, handoff)
    except ValueError as error:
        raise ReadinessError(f"packet Clight loop differs: {error}") from error
    summary: dict[str, Any] = {
        "caller": {
            "sha256": _sha256_bytes(caller),
            "linkage_theorems": len(branch["linkage"]["statement_sha256"]),
            "theorems": len(branch["caller"]["statement_sha256"]),
            "operations": len(branch["caller"]["operations"]),
        },
        "loop": {
            "sha256": _sha256_bytes(loop),
            "theorems": len(whole["loop"]["statement_sha256"]),
            "checked_modules": whole["loop"]["checked_modules"],
            "additional_moves": len(whole["loop"]["additional_moves"]),
            "external_call_laws_proved": whole["loop"]["external_call_laws_proved"],
        },
    }
    if holdfast_handoff_census.requires_packet_decision(handoff["git_revision"]):
        from vos import holdfast_clight_decision

        if decision is None:
            raise ReadinessError("packet Clight decision report required")
        validator = _json_object(Path("packet-decision.json"), decision, None)
        try:
            holdfast_clight_decision.verify_decision(validator, whole, handoff, dump)
        except ValueError as error:
            raise ReadinessError(f"packet Clight decision differs: {error}") from error
        proof = validator["decision"]
        summary["decision"] = {
            "sha256": _sha256_bytes(decision),
            "theorems": len(proof["statement_sha256"]),
            "checked_modules": proof["checked_modules"],
            "additional_moves": len(proof["additional_moves"]),
            "source_decision_proved": proof["source_decision_proved"],
            "rejection_entry_memory_proved": proof["rejection_entry_memory_proved"],
            "shortened_scrub_refused": proof["shortened_scrub_refused"],
            "guard_execution_proved": proof["guard_execution_proved"],
            "exit_blocks_proved": proof["exit_blocks_proved"],
            "external_call_laws_proved": proof["external_call_laws_proved"],
        }
        if holdfast_handoff_census.requires_packet_header(handoff["git_revision"]):
            from vos import holdfast_clight_header

            if header is None:
                raise ReadinessError("packet Clight header report required")
            prefix = _json_object(Path("packet-header.json"), header, None)
            try:
                holdfast_clight_header.verify_header(prefix, validator, handoff, dump)
            except ValueError as error:
                raise ReadinessError(f"packet Clight header differs: {error}") from error
            proof = prefix["header"]
            summary["header"] = {
                "sha256": _sha256_bytes(header),
                "theorems": len(proof["statement_sha256"]),
                "checked_modules": proof["checked_modules"],
                "additional_moves": len(proof["additional_moves"]),
                "header_reads_proved": proof["header_reads_proved"],
                "length_widening_proved": proof["length_widening_proved"],
                "checksum_as_flags_index_refused": proof["checksum_as_flags_index_refused"],
                "guard_execution_proved": proof["guard_execution_proved"],
                "exit_blocks_proved": proof["exit_blocks_proved"],
                "external_call_laws_proved": proof["external_call_laws_proved"],
            }
            if holdfast_handoff_census.requires_rejections(handoff["git_revision"]):
                for name in ("guards", "disjoint", "fill", "rejections"):
                    unit = prefix[name]
                    summary[name] = {
                        "theorems": len(unit["statement_sha256"]),
                        "additional_operations": len(unit["additional_operations"]),
                        **{key: value for key, value in unit.items() if key.endswith("_proved")},
                    }
            if holdfast_handoff_census.requires_operation_coverage(handoff["git_revision"]):
                inventory = prefix["operation_coverage"]
                summary["operation_coverage"] = {
                    "outside_fragment": len(inventory["outside_fragment"]),
                    **{key: inventory[key] for key in (
                        "assumed", "discharged", "silent_stores", "silent_preserving", "rows_sha256",
                        "external_call_laws_proved", "widened_scrub_refused", "address_as_move_refused",
                        "conditional_execution_replayed",
                    )},
                }
            if holdfast_handoff_census.requires_packet_success(handoff["git_revision"]):
                for name in ("writer", "copy", "publication"):
                    unit = prefix[name]
                    summary[name] = {
                        "theorems": len(unit["statement_sha256"]),
                        "additional_operations": len(unit["additional_operations"]),
                        **{key: value for key, value in unit.items() if key.endswith("_proved")},
                    }
                summary["operation_coverage"]["all_five_returns_proved"] = prefix["operation_coverage"]["all_five_returns_proved"]
            if holdfast_handoff_census.requires_packet_instance(handoff["git_revision"]):
                instance = prefix["instance"]
                summary["instance"] = {
                    "theorems": len(instance["statement_sha256"]),
                    **{key: instance[key] for key in (
                        "discharged", "rows_sha256", "instructions_sha256", "original_events_sha256",
                        "specialized_events_sha256", "replaced_assumptions", "machine_effects_proved",
                    )},
                }
    return summary


def verify_audit_tools(
    audit: Mapping[str, Any], selected: Mapping[str, Any], verification: Mapping[str, Any],
    project: str, manifest_sha256: str,
) -> None:
    """Require one compiler, simulator and profile identity at staging and offline verification."""
    sail = _as_dict(audit.get("sail_producers"), "sail_producers")
    if (set(sail) != {"simulator", "profile"}
            or {"ccomp": audit.get("ccomp_producer"), **sail} != selected
            or verification.get(f"{project}_tools") != selected
            or verification.get("manifest_sha256") != manifest_sha256):
        raise ReadinessError("Q25ap retained target tools or verification receipt differ from the live handoff")


def _verify_readiness_audits(
    q25ba_dir: Path,
    simulator_sha: str,
    profile_sha: str,
    q25ba_comparison: Mapping[str, Any],
    verified_handoff: Mapping[str, Any],
    handoff_verify: Mapping[str, Any],
    protected_report: Mapping[str, Any] | None = None,
) -> dict[str, Any] | None:
    meta = q25ba_comparison.get("readiness_audits")
    has_files = any(
        record_exists(q25ba_dir / name)
        for name in ("packet-entry-audit.json", "packet-source-core.json", "smt-trial.json")
    )
    coverage = verified_handoff["packet_source_core"]
    bridge = verified_handoff["packet_entry_bridge"]
    entry_tools = verified_handoff["packet_entry_tools"]
    if meta is None and not has_files and coverage is None and bridge is None and entry_tools is None:
        return None
    audits_out: dict[str, Any] = {}

    ea_path = q25ba_dir / "packet-entry-audit.json"
    if (record_exists(ea_path) or (isinstance(meta, Mapping) and "Q25ap_entry_audit" in meta)
            or bridge is not None or entry_tools is not None):
        ea_raw = _retained_bytes(ea_path)
        ea = _json_object(ea_path, ea_raw, None)
        if ea.get("production_admission") is not False:
            raise ReadinessError("q25ba/packet-entry-audit.json: production_admission must be False")
        if ea.get("rocq_verified") is not True or ea.get("axioms") != []:
            raise ReadinessError("q25ba/packet-entry-audit.json: Rocq verification must pass with zero axioms")
        sail_producers = _as_dict(ea.get("sail_producers"), "q25ba.packet-entry-audit.sail_producers")
        actual_sim = _require_sha256(
            _as_dict(sail_producers.get("simulator"), "sail_producers.simulator").get("sha256"),
            "q25ba.packet-entry-audit.sail_producers.simulator.sha256",
        )
        actual_prof = _require_sha256(
            _as_dict(sail_producers.get("profile"), "sail_producers.profile").get("sha256"),
            "q25ba.packet-entry-audit.sail_producers.profile.sha256",
        )
        if actual_sim != simulator_sha or actual_prof != profile_sha:
            raise ReadinessError("q25ba/packet-entry-audit.json Sail toolchain SHA-256 differs from handoff")
        if entry_tools is not None:
            if ea.get("sail_executed") is not True or ea.get("ccomp_used") is not True:
                raise ReadinessError("Q25ap retained entry audit requires compiler and Sail execution")
            project = holdfast_handoff_census.handoff_project(verified_handoff["revision"])
            verify_audit_tools(ea, entry_tools, handoff_verify, project, verified_handoff["manifest_sha256"])
        elif "ccomp_producer" in ea:
            raise ReadinessError("Q25ap recorded compiler identity lacks a live handoff binding")
        raw_excl = _as_dict(ea.get("raw_entry_exclusion"), "q25ba.packet-entry-audit.raw_entry_exclusion")
        if raw_excl.get("guard_binding") != "STB_GLOBAL" or raw_excl.get("raw_binding") != "STB_LOCAL":
            raise ReadinessError("q25ba/packet-entry-audit.json: unexpected raw-entry symtab bindings")
        cold = _as_dict(ea.get("cold_branch_control"), "q25ba.packet-entry-audit.cold_branch_control")
        if cold.get("scanner_refused") is not True or cold.get("sail_passing_trace_matches") is not True:
            raise ReadinessError("q25ba/packet-entry-audit.json: cold-branch scalar-profile control failed")
        entry_audit: dict[str, Any] = {"axioms": []}
        if entry_tools is not None:
            entry_audit["target_tools"] = entry_tools
        if bridge is not None:
            audit_bridge = _as_dict(ea.get("entry_bridge"), "q25ba.packet-entry-audit.entry_bridge")
            if _canonical_json(audit_bridge) != _canonical_json(bridge):
                raise ReadinessError("q25ba/packet-entry-audit.json entry bridge differs from handoff")
            entry_audit["entry_bridge"] = bridge
        elif "entry_bridge" in ea:
            raise ReadinessError("q25ba/packet-entry-audit.json entry bridge lacks live handoff binding")
        if holdfast_handoff_census.requires_packet_file(verified_handoff["revision"]):
            summary = _as_dict(_as_dict(meta, "q25ba.readiness_audits").get("Q25ap_entry_audit"), "Q25ap summary")
            if protected_report is None:
                raise ReadinessError("Q25ap requires the protected entry report")
            try:
                stops = holdfast_entry_audit.verify(ea, protected_report, summary, _sha256_bytes(ea_raw))
            except (ValueError, TypeError, KeyError, IndexError) as exc:
                raise ReadinessError(f"Q25ap adversarial audit: {exc}") from exc
            entry_audit["refusal_guard_steps"] = stops
        entry_audit.update(cases=len(ea.get("cases", [])), theorems=len(ea.get("theorems", [])))
        audits_out["Q25ap_entry_audit"] = entry_audit

    sc_path = q25ba_dir / "packet-source-core.json"
    sc_meta = meta.get("Q25at_source_core") if isinstance(meta, Mapping) else None
    if record_exists(sc_path) or sc_meta is not None or coverage is not None:
        expected_sha = None
        if isinstance(sc_meta, Mapping) and "sha256" in sc_meta:
            expected_sha = _require_sha256(sc_meta["sha256"], "q25ba.comparison.Q25at_source_core.sha256")
        sc = _retained_json(sc_path, sha256=expected_sha)
        if sc.get("accepted") is not True or sc.get("deployed_claims_closed") is not False:
            raise ReadinessError("q25ba/packet-source-core.json: must be accepted with deployed_claims_closed False")
        sc_rocq = _as_dict(sc.get("rocq"), "q25ba.packet-source-core.rocq")
        if sc_rocq.get("rocq_verified") is not True or sc_rocq.get("axioms") != []:
            raise ReadinessError("q25ba/packet-source-core.json: Rocq binding must pass with zero axioms")
        audits_out["Q25at_source_core"] = {
            "core_theorems": len(cast(list[Any], sc_rocq.get("core_theorems", []))),
            "binding_theorems": len(cast(list[Any], sc_rocq.get("binding_theorems", []))),
            "axioms": [],
        }
        if coverage is not None:
            normalized = {
                **sc,
                "rocq": {key: value for key, value in sc_rocq.items() if key not in {"compile_ms", "rocqchk_ms"}},
            }
            if _canonical_json(coverage) != _canonical_json(normalized):
                raise ReadinessError("q25ba/packet-source-core.json coverage differs from handoff")
            receipt_coverage = _as_dict(handoff_verify.get("packet_source_core"), "q25ba.handoff-verify.packet_source_core")
            if (
                handoff_verify.get("status") != "matched"
                or handoff_verify.get("git_revision") != verified_handoff["revision"]
                or handoff_verify.get("manifest_sha256") != verified_handoff["manifest_sha256"]
                or any(handoff_verify.get(flag) is not False for flag in _NON_ACCEPTANCE_TOP_FLAGS)
                or _canonical_json(receipt_coverage) != _canonical_json(coverage)
            ):
                raise ReadinessError("q25ba/handoff-verify.json packet source-core verification differs from handoff")
            audits_out["Q25at_source_core"]["handoff_bound"] = True
        sc_core = _as_dict(sc.get("core", {}), "q25ba.packet-source-core.core")
        if coverage is None:
            _verify_packet_header(sc_core, sc_rocq, required=False)
            _verify_packet_length(sc_core, sc_rocq, required=False)
            _verify_packet_framing(sc_core, sc_rocq, required=False)
            _verify_packet_copy(sc_core, sc_rocq, required=False)
            _verify_packet_scrub(sc_core, sc_rocq, required=False)
            _verify_packet_checksum(sc_core, sc_rocq, required=False)
        for projection in ("header", "length", "framing", "checksum", "copy"):
            if (program := f"{projection}_program") in sc_core:
                if coverage is None:
                    raise ReadinessError(f"q25ba: missing packet source-core coverage for the retained {projection} program")
                sites = f"{projection}_sites"
                audits_out["Q25at_source_core"].update({program: sc_core[program], sites: len(sc_core[sites])})
        if _PACKET_SCRUB_CLAIMS["binding_theorems"] in sc_rocq.get("binding_theorems", []):
            if coverage is None:
                raise ReadinessError("q25ba: missing packet source-core coverage for the retained scrub call")
            audits_out["Q25at_source_core"]["scrub_calls"] = sc_core["scrub_calls"]
        if "returned_view" in sc_core:
            if coverage is None:
                raise ReadinessError("q25ba: missing packet source-core coverage for the retained returned view")
            audits_out["Q25at_source_core"]["returned_view"] = sc_core["returned_view"]
        if "guard_headers" in sc_core or "predicate_syntax_theorems" in sc_rocq:
            if coverage is None:
                raise ReadinessError("q25ba: missing packet source-core coverage for the authored guard proof")
            audits_out["Q25at_source_core"].update({
                "guard_predicates": len(sc_core["guard_headers"]),
                "predicate_syntax_theorems": sc_rocq["predicate_syntax_theorems"],
            })
        if "guard_input_bindings" in sc_core:
            audits_out["Q25at_source_core"]["guard_inputs"] = len(sc_core["guard_input_bindings"])
        if "destination_write_statements" in sc_core or "destination_write_syntax_theorems" in sc_rocq:
            if coverage is None:
                raise ReadinessError("q25ba: missing packet source-core coverage for the authored destination writes")
            audits_out["Q25at_source_core"].update({
                "destination_writes": len(sc_core["destination_write_statements"]),
                "destination_write_syntax_theorems": sc_rocq["destination_write_syntax_theorems"],
            })
        if "return_statements" in sc_core or "return_syntax_theorems" in sc_rocq:
            if coverage is None:
                raise ReadinessError("q25ba: missing packet source-core coverage for the authored returns")
            audits_out["Q25at_source_core"].update({
                "returns": len(sc_core["return_statements"]),
                "return_syntax_theorems": sc_rocq["return_syntax_theorems"],
            })
        if "helper_bodies" in sc_core or "helper_call_statements" in sc_core or "helper_syntax_theorems" in sc_rocq:
            if coverage is None:
                raise ReadinessError("q25ba: missing packet source-core coverage for the authored helpers")
            audits_out["Q25at_source_core"].update({
                "helper_bodies": len(sc_core["helper_bodies"]),
                "helper_calls": len(sc_core["helper_call_statements"]),
                "helper_syntax_theorems": sc_rocq["helper_syntax_theorems"],
            })
        if "validator_body" in sc_core or "declaration_headers" in sc_core:
            if coverage is None:
                raise ReadinessError("q25ba: missing packet source-core coverage for the complete body and declarations")
            audits_out["Q25at_source_core"].update({
                "validator_body_syntax_theorems": sc_rocq["validator_body_syntax_theorems"],
                "declaration_syntax_theorems": sc_rocq["declaration_syntax_theorems"],
                "declarations": len(sc_core["declaration_headers"]),
                "destination_frame_theorems": verified_handoff["packet_destination_frame"],
            })
        if "contract_blocks" in sc_core:
            audits_out["Q25at_source_core"].update({
                "contract_blocks": len(sc_core["contract_blocks"]),
                "contract_syntax_theorems": sc_rocq["contract_syntax_theorems"],
            })
        if "packet_file" in sc_core:
            if coverage is None:
                raise ReadinessError("q25ba: missing packet source-core coverage for the full file")
            audits_out["Q25at_source_core"].update(_file_audit(coverage))
        if "runtime_projection_sha256" in sc_core:
            if coverage is None:
                raise ReadinessError("q25ba: missing packet source-core coverage for the composed execution")
            audits_out["Q25at_source_core"].update({
                "runtime_projection_sha256": sc_core["runtime_projection_sha256"],
                "composed_proof_units": sc_rocq["unit_sha256"],
                "proof_erasure_runtime_projection_identical": True,
            })
            neighbor = coverage["pure_inline_proof_neighbor"]
            if neighbor.get("rocq_verified") is True:
                audits_out["Q25at_source_core"]["kernel_erasure"] = neighbor

    st_path = q25ba_dir / "smt-trial.json"
    if record_exists(st_path) or (isinstance(meta, Mapping) and "Q25fe_smt_trial" in meta):
        st = _retained_json(st_path)
        if st.get("production_admission") is not False:
            raise ReadinessError("q25ba/smt-trial.json: production_admission must be False")
        st_rocq = _as_dict(st.get("rocq_replay"), "q25ba.smt-trial.rocq_replay")
        if (
            st_rocq.get("replayed") is not True
            or st_rocq.get("search_disabled") is not True
            or st_rocq.get("zero_axioms") is not True
            or st_rocq.get("reported_axioms") != []
        ):
            raise ReadinessError("q25ba/smt-trial.json: search-off zero-axiom Rocq replay required")
        counts = _as_dict(st.get("counts"), "q25ba.smt-trial.counts")
        audits_out["Q25fe_smt_trial"] = {
            "discharged_in_fragment": counts.get("discharged_in_fragment"),
            "negative_controls_refused": counts.get("negative_controls_refused"),
            "zero_axioms": True,
        }

    return audits_out


def _verify_copy_live_id(
    handoff: Mapping[str, Any],
    qual: Mapping[str, Any],
    comparison: Mapping[str, Any],
    qualification_sha: str,
    *,
    required: bool,
) -> dict[str, Any] | None:
    """Check the source-bound copy law extension without claiming machine refinement."""
    closure_value = handoff.get("source_closure")
    source_value = qual.get("source_example")
    if not required and not (
        (isinstance(closure_value, Mapping) and _COPY_LIVE_ID_PRODUCER in closure_value)
        or (isinstance(source_value, Mapping) and "live_id_binding" in source_value)
    ):
        return None
    closure = _as_dict(closure_value, "copy live-ID source closure")
    source = _as_dict(source_value, "copy-service source example")
    binding_value = source.get("live_id_binding")
    _require_sha256(closure.get(_COPY_LIVE_ID_PRODUCER), "copy live-ID producer")
    laws_sha = _require_sha256(closure.get("tools/rocq/copy_service_laws.v"), "copy live-ID laws")
    source_sha = _require_sha256(closure.get("examples/copy_service.hf"), "copy-service authored source")
    binding = _as_dict(binding_value, "copy live-ID binding")
    if (
        qual.get("item") != "Q25bb" or qual.get("accepted") is not True
        or qual.get("rocq_laws_verified") is not True or qual.get("rocq_laws_axioms") != []
        or qual.get("rocq_laws_theorems") != list(_COPY_SERVICE_LAWS)
        or source.get("source_sha256") != source_sha
        or source.get("rocq_replayed") is not True or source.get("rocq_axioms") != []
        or binding.get("rocq_replayed") is not True or binding.get("laws_sha256") != laws_sha
        or binding.get("theorems") != list(_COPY_LIVE_ID_THEOREMS)
    ):
        raise ReadinessError("copy live-ID proof inventory or source binding differs")
    binding_sha = _require_sha256(binding.get("binding_sha256"), "copy live-ID generated proof")
    if handoff.get("git_revision") == _COPY_LIVE_ID_REVISION and (
        binding_sha != "0729a4a88e92e310d2bc622fa51b7842f7524a0b3a46885cd669851bcddb2f4b"
    ):
        raise ReadinessError("copy live-ID generated proof digest differs from reviewed binding")
    summary = _as_dict(comparison.get("holdfast_local_qualification"), "copy-service comparison")
    if (
        summary.get("receipt_sha256") != qualification_sha or summary.get("laws_source_sha256") != laws_sha
        or summary.get("theorems") != len(_COPY_SERVICE_LAWS) or summary.get("axioms") != []
        or summary.get("live_id_binding") != binding
    ):
        raise ReadinessError("copy live-ID comparison does not bind the qualification and laws")
    replay = _as_dict(qual.get("revised_adapter_target_replay"), "copy-service footprint replay")
    controls = _as_dict(replay.get("footprint_controls"), "copy-service footprint controls")
    positive = _as_dict(controls.get("positive"), "copy-service positive footprint checks")
    negatives = _as_dict(controls.get("negative_controls"), "copy-service negative footprint checks")
    if (
        replay.get("installed_admission_claimed") is not False
        or replay.get("compcert_replayed") is not True or positive.get("passed") is not True
        or positive.get("checks") != list(_COPY_FOOTPRINT_CHECKS)
        or positive.get("optimizations") != {"-O0": {"returncode": 0}, "-O2": {"returncode": 0}}
        or set(negatives) != _COPY_FOOTPRINT_CONTROLS.keys()
    ):
        raise ReadinessError("copy live-ID footprint control inventory differs")
    for name, code in _COPY_FOOTPRINT_CONTROLS.items():
        control = _as_dict(negatives[name], f"copy-service footprint {name}")
        if control.get("caught") is not True or any(
            type(control.get(key)) is not int or control[key] != code
            for key in ("expected_exit", "observed_o0", "observed_o2")
        ):
            raise ReadinessError(f"copy live-ID footprint control did not catch {name}")
    replay_summary = _as_dict(summary.get("revised_adapter_target_replay"), "copy-service footprint comparison")
    if (
        replay_summary.get("footprint_fault_controls") != sorted(_COPY_FOOTPRINT_CONTROLS)
        or replay_summary.get("installed_admission_claimed") is not False
        or replay_summary.get("compcert_replayed") is not True
        or replay_summary.get("footprint_assembly_sha256") != replay.get("footprint_assembly_sha256")
    ):
        raise ReadinessError("copy live-ID footprint comparison differs")
    return {
        "source_sha256": source_sha,
        "laws_sha256": laws_sha,
        "binding_sha256": binding_sha,
        "laws": len(_COPY_SERVICE_LAWS),
        "binding_theorems": len(_COPY_LIVE_ID_THEOREMS),
        "footprint_controls": len(_COPY_FOOTPRINT_CONTROLS),
        "proof_replayed": False,
        "production_admission": False,
    }


def _verify_copy_source_law_join(
    handoff: Mapping[str, Any], receipt: Mapping[str, Any], qualification: Mapping[str, Any],
) -> None:
    """Join independently validated Q25bb live coverage to the retained qualification."""
    producers = _as_dict(handoff.get("local_producers"), "copy source-law producers")
    copy = _as_dict(producers.get("Q25bb"), "copy source-law Q25bb producer")
    live = _as_dict(copy.get("live_check"), "copy source-law live check")
    try:
        expected = holdfast_handoff_census.copy_source_law_coverage(qualification)
    except ValueError as exc:
        raise ReadinessError(str(exc)) from exc
    verified = _as_dict(receipt.get("copy_service_source_laws"), "copy source-law handoff verification coverage")
    if _canonical_json(live) != _canonical_json(expected) or _canonical_json(verified) != _canonical_json(expected):
        raise ReadinessError("copy source-law live or verification coverage differs from the retained qualification")


def _identity_member(directory: Path, name: str, entry: Mapping[str, Any], label: str) -> bytes:
    """Check the manifest against the logical record, independent of archive storage."""
    path = directory / name
    if (entry.get("path") != name or entry.get("encoding") != "identity"
            or not path.resolve().is_relative_to(directory.resolve()) or type(entry.get("bytes")) is not int):
        raise ReadinessError(f"{label} has an invalid path, encoding or size")
    raw = _retained_bytes(path)
    if entry["bytes"] != len(raw):
        raise ReadinessError(f"{label} has an invalid size")
    return raw


def _packet_gzip(directory: Path, members: Mapping[str, Any], name: str) -> bytes:
    """Bind both compressed and decoded packet inputs to the selected manifest."""
    entry = _as_dict(members.get(name), f"q25ba manifest member {name}")
    stored = _retained_bytes(directory / name)
    if (entry.get("path") != name or entry.get("encoding") != "gzip"
            or entry.get("stored_bytes") != len(stored) or entry.get("stored_sha256") != _sha256_bytes(stored)):
        raise ReadinessError(f"packet {name} storage differs from manifest")
    try:
        raw = gzip.decompress(stored)
    except (OSError, EOFError) as error:
        raise ReadinessError(f"invalid packet {name}") from error
    if entry.get("bytes") != len(raw) or entry.get("sha256") != _sha256_bytes(raw):
        raise ReadinessError(f"packet {name} differs from manifest")
    return raw


def _load_copy_members(
    directory: Path, manifest_sha: str,
) -> tuple[dict[str, dict[str, Any]], dict[str, str]]:
    """Read the specific identity-encoded Q25bb artifacts named by the full manifest."""
    manifest = _load_json_object(directory / "manifest.json", sha256=manifest_sha)
    files = _as_dict(manifest.get("files"), "q25bb manifest files")
    documents: dict[str, dict[str, Any]] = {}
    digests: dict[str, str] = {}
    for name in ("comparison.json", "report.json", "envelope.json", "controls.json", "native-parity.json",
                 "holdfast-qualification.json", "adapter-footprint.json", "retained-native-caller.json",
                 "package-cases.json", "original.lock", "reordered.lock", "stale-provider-lock.log"):
        label = f"q25bb manifest member {name}"
        entry = _as_dict(files.get(name), label)
        raw = _identity_member(directory, name, entry, label)
        sha = _require_sha256(entry.get("sha256"), label)
        if name == "stale-provider-lock.log":
            if _sha256_bytes(raw) != sha:
                raise ReadinessError("q25bb stale provider refusal log digest differs")
        else:
            documents[name] = _json_object(directory / name, raw, sha)
        digests[name] = sha
    return documents, digests


def _verify_copy_fixed_development_join(
    root: Path,
    report: Mapping[str, Any],
    envelope: Mapping[str, Any],
    comparison: Mapping[str, Any],
) -> dict[str, Any]:
    """Bind recorded development geometry to the independently retained placement comparison."""
    directory = root / holdfast_pin.EVIDENCE_REL / _COPY_PLACEMENT_BUNDLE
    manifest = _load_json_object(directory / "manifest.json", sha256=_COPY_PLACEMENT_MANIFEST_SHA)
    files = _as_dict(manifest.get("files"), "q25bb fixed placement manifest files")
    name = "fixed-development-join.json"
    label = "q25bb fixed placement manifest member"
    entry = _as_dict(files.get(name), label)
    raw = _identity_member(directory, name, entry, label)
    digest = _require_sha256(entry.get("sha256"), label)
    prior = _json_object(directory / name, raw, digest)
    if (prior.get("schema") != "verifiedos-holdfast-q25bb-fixed-development-join/1"
            or prior.get("frozen_source_revision") != copy_q25bb_client.FROZEN_SOURCE_REVISION
            or comparison.get("frozen_source_revision") != prior["frozen_source_revision"]
            or any(prior.get(flag) is not False for flag in (
                "authenticated_handoff", "production_admission", "qualified_producer", "trial_acceptance",
            ))):
        raise ReadinessError("q25bb fixed placement source or development scope differs")

    join = _as_dict(comparison.get("fixed_development_join"), "q25bb fixed development join")
    size = prior.get("copy_bytes")
    if (set(join) != {"service_rx_bytes", "service_rx_sha256", "public_abi_offsets"}
            or type(size) is not int or size <= 0
            or type(join.get("service_rx_bytes")) is not int or join["service_rx_bytes"] != size
            or join.get("service_rx_sha256") != _require_sha256(prior.get("copy_rx_sha256"), "q25bb placement RX")):
        raise ReadinessError("q25bb fixed development join extent or RX digest differs from retained placement")
    candidate_elf = _require_sha256(prior.get("candidate_elf_sha256"), "q25bb placement candidate ELF")
    if report.get("elf_sha256") != candidate_elf or envelope.get("elf_sha256") != candidate_elf:
        raise ReadinessError("q25bb fixed development join candidate ELF digest differs")

    def address(value: object) -> int:
        if not isinstance(value, str) or re.fullmatch(r"0x[0-9a-f]+", value) is None:
            raise ReadinessError("q25bb fixed development join has an invalid target address")
        return int(value, 16)

    base = prior.get("candidate_code_base")
    if type(base) is not int or base < 0 or base + size > 1 << 36:
        raise ReadinessError("q25bb fixed development join has an invalid retained code base")
    static = _as_dict(envelope.get("static_footprint"), "q25bb fixed placement envelope footprint")
    members = _as_dict(static.get("members"), "q25bb fixed placement envelope members")
    cursor = base
    for member_name in copy_envelope.MEMBER_GROUPS:
        member = _as_dict(members.get(member_name), f"q25bb fixed placement envelope member {member_name}")
        length = member.get("bytes")
        if (type(length) is not int or length <= 0 or address(member.get("start")) != cursor
                or address(member.get("end_exclusive")) != cursor + length):
            raise ReadinessError("q25bb fixed development join member geometry differs from retained placement")
        cursor += length
    if (type(static.get("service_text_bytes")) is not int or static["service_text_bytes"] != size
            or cursor != base + size):
        raise ReadinessError("q25bb fixed development join envelope extent differs")

    prior_offsets = _as_dict(prior.get("public_abi_offsets"), "q25bb retained placement ABI offsets")
    offsets = _as_dict(join.get("public_abi_offsets"), "q25bb fixed development join ABI offsets")
    operations = _as_dict(envelope.get("operations"), "q25bb fixed placement envelope operations")
    if any(set(mapping) != set(copy_envelope.PUBLIC_ENTRIES) for mapping in (prior_offsets, offsets, operations)):
        raise ReadinessError("q25bb fixed development join public ABI inventory differs")
    for operation in copy_envelope.PUBLIC_ENTRIES:
        offset = prior_offsets[operation]
        observation = _as_dict(operations[operation], f"q25bb fixed placement operation {operation}")
        if (type(offset) is not int or not 0 <= offset < size or type(offsets[operation]) is not int
                or offsets[operation] != offset or address(observation.get("entry_pc")) != base + offset):
            raise ReadinessError(f"q25bb fixed development join ABI offset or entry PC differs for {operation}")
    return {
        "placement_manifest_sha256": _COPY_PLACEMENT_MANIFEST_SHA,
        "placement_member_sha256": digest,
        "candidate_elf_sha256": candidate_elf,
        "candidate_code_base": base,
        "service_rx_bytes": size,
        "service_rx_sha256": join["service_rx_sha256"],
        "public_abi_offsets": offsets,
        "elf_replayed": False,
        "authenticated_handoff": False,
        "production_admission": False,
    }


def _verify_copy_target_replay(
    root: Path,
    artifact_revision: str,
    documents: Mapping[str, dict[str, Any]],
    digests: Mapping[str, str],
    handoff: Mapping[str, Any],
    active_comparison: Mapping[str, Any],
) -> dict[str, Any]:
    """Join the frozen target/parity reader and adapted-client development receipts."""
    report = documents["report.json"]
    envelope = documents["envelope.json"]
    controls = documents["controls.json"]
    parity = documents["native-parity.json"]
    comparison = documents["comparison.json"]
    qual = documents["holdfast-qualification.json"]
    footprint = documents["adapter-footprint.json"]
    for field, member in (("envelope_sha256", "envelope.json"), ("controls_sha256", "controls.json"),
                          ("native_parity_sha256", "native-parity.json")):
        if report.get(field) != digests[member]:
            raise ReadinessError(f"q25bb/report.json {field} disagrees with {member} bytes")
    try:
        copy_q25bb_client.validate_bundle(
            report, envelope, controls, parity,
            expected_revision=artifact_revision, root=root,
        )
    except (OSError, ValueError, KeyError, TypeError) as error:
        raise ReadinessError(f"q25bb retained target replay: {error}") from error

    # The active comparison may point at a full replay on an earlier pin. Its
    # carried observations must still be exactly those of the full replay.
    for field in ("prepared_outputs_matched", "standalone_c17_syntax_exit",
                  "matching_target_elfs_and_normalized_traces", "matching_native_exit_comparisons",
                  "fixed_development_join", "holdfast_local_qualification",
                  "holdfast_package_cases", "holdfast_retained_native_caller"):
        if field not in comparison or active_comparison.get(field) != comparison[field]:
            raise ReadinessError(f"q25bb active comparison differs from full replay: {field}")
    fixed_development = _verify_copy_fixed_development_join(root, report, envelope, comparison)
    target_controls = _as_dict(controls.get("controls"), "q25bb target controls")
    parity_checks = _as_dict(parity.get("parity_checks"), "q25bb native exit comparisons")
    operations = _as_dict(envelope.get("operations"), "q25bb target operations")
    if (comparison.get("matching_target_elfs_and_normalized_traces") != 1 + len(target_controls)
            or comparison.get("matching_native_exit_comparisons") != len(parity_checks)):
        raise ReadinessError("q25bb comparison target and native counts differ from the replay")

    closure = _as_dict(handoff.get("source_closure"), "q25bb handoff source closure")
    frozen = _as_dict(qual.get("frozen_c_client"), "q25bb frozen caller qualification")
    for path, suffix in ((copy_q25bb_client.HOLDFAST_CLIENT_C, "c"),
                         (copy_q25bb_client.HOLDFAST_CLIENT_H, "h")):
        expected = _require_sha256(closure.get(path), f"q25bb handoff caller {path}")
        for comp in (comparison, active_comparison):
            client_closure = _as_dict(comp.get("unchanged_holdfast_client_closure_sha256"), "q25bb caller closure")
            if client_closure.get(path) != expected:
                raise ReadinessError(f"q25bb comparison caller closure differs from handoff: {path}")
        if (report.get(f"holdfast_client_{suffix}_sha256") != expected
                or frozen.get(f"client_{suffix}_sha256") != expected):
            raise ReadinessError(f"q25bb target/qualification caller differs from handoff: {path}")

    _require_revision(footprint.get("holdfast_revision"), "q25bb footprint artifact revision", artifact_revision)
    for flag, expected_flag in copy_q25bb_client.NON_ACCEPTANCE_FLAGS.items():
        if flag not in footprint or footprint[flag] is not expected_flag:
            raise ReadinessError(f"q25bb footprint {flag} must be {expected_flag!r}")
    if (footprint.get("profile_sha256") != report.get("profile_sha256")
            or footprint.get("compiler_config_sha256") != report.get("compcert_ini_sha256")):
        raise ReadinessError("q25bb footprint profile or compiler configuration differs from target replay")
    source = _as_dict(qual.get("source_example"), "q25bb source example")
    lowered = _as_dict(source.get("lowered_receipt"), "q25bb lowered copy receipt")
    source_sha = _require_sha256(closure.get("examples/copy_service.hf"), "q25bb copy source closure")
    producer_sha = _require_sha256(closure.get("tools/toolchain/copy_service_trial.py"), "q25bb adapter producer closure")
    if (source.get("source_sha256") != source_sha or footprint.get("holdfast_example_sha256") != source_sha
            or footprint.get("holdfast_adapter_producer_sha256") != producer_sha
            or footprint.get("lowered_c_sha256") != _require_sha256(lowered.get("lowered_c_sha256"), "q25bb lowered C")):
        raise ReadinessError("q25bb footprint differs from the source-bound lowered adapter")
    summary = _as_dict(comparison.get("holdfast_local_qualification"), "q25bb comparison qualification")
    rev_replay = _as_dict(qual.get("revised_adapter_target_replay"), "q25bb revised adapter replay")
    cc = _as_dict(frozen.get("compcert"), "q25bb frozen caller compiler replay")
    adapter_sha = _require_sha256(frozen.get("adapter_sha256"), "q25bb qualified adapter")
    assembly_sha = _require_sha256(cc.get("assembly_sha256"), "q25bb qualified adapter assembly")
    footprint_sha = _require_sha256(cc.get("footprint_assembly_sha256"), "q25bb qualified footprint assembly")
    if (summary.get("receipt_sha256") != digests["holdfast-qualification.json"]
            or summary.get("holdfast_adapter_sha256") != adapter_sha
            or summary.get("compcert_assembly_sha256") != assembly_sha
            or rev_replay.get("adapter_sha256") != adapter_sha
            or rev_replay.get("assembly_sha256") != assembly_sha
            or rev_replay.get("footprint_assembly_sha256") != footprint_sha
            or rev_replay.get("installed_admission_claimed") is not False
            or rev_replay.get("compcert_replayed") is not True
            or cc.get("available") is not True
            or any(type(cc.get(field)) is not int or cc[field] != 0 for field in ("exit_code", "footprint_exit_code"))):
        raise ReadinessError("q25bb revised adapter qualification or compilation binding differs")
    for name in ("assembly_line_count", "footprint_assembly_line_count"):
        if type(cc.get(name)) is not int or cc[name] <= 0 or rev_replay.get(name) != cc[name]:
            raise ReadinessError(f"q25bb revised adapter {name} differs from compiler replay")
    if "reviewed_adapter_changes" in summary:
        reviewed = _as_dict(summary["reviewed_adapter_changes"], "q25bb reviewed adapter changes")
        measurements = _as_dict(qual.get("measurements"), "q25bb adaptation measurements")
        lowered_bytes = measurements.get("lowered_c_bytes")
        if type(lowered_bytes) is not int or lowered_bytes <= 0:
            raise ReadinessError("q25bb reviewed adapter lacks a positive lowered C size")
        current_values = {
            "adapter_sha256": adapter_sha,
            "assembly_sha256": assembly_sha,
            "footprint_assembly_sha256": footprint_sha,
            "assembly_line_count": cc["assembly_line_count"],
            "footprint_assembly_line_count": cc["footprint_assembly_line_count"],
            "lowered_c_sha256": lowered["lowered_c_sha256"],
            "source_map_sha256": _require_sha256(lowered.get("source_map_sha256"), "q25bb source map"),
            "lowered_c_bytes": lowered_bytes,
        }
        if set(reviewed) != set(current_values):
            raise ReadinessError("q25bb reviewed adapter field inventory differs")
        for name, current_value in current_values.items():
            field = _as_dict(reviewed[name], f"q25bb reviewed adapter {name}")
            if (set(field) != {"current", "previous"} or field["current"] != current_value
                    or type(field["current"]) is not type(current_value)):
                raise ReadinessError(f"q25bb reviewed adapter {name} differs from current qualification")

    observations = _as_dict(footprint.get("observations"), "q25bb purecap footprint observations")
    baseline = _as_dict(observations.get("baseline"), "q25bb footprint baseline")
    previous = _as_dict(observations.get("previous-adapter"), "q25bb footprint previous adapter")
    if baseline.get("adapter_sha256") != adapter_sha or baseline.get("caller_footprint_differences") != []:
        raise ReadinessError("q25bb purecap footprint baseline differs from the qualified adapter")
    purecap = _as_dict(summary.get("purecap_footprint"), "q25bb footprint comparison summary")
    if purecap.get("receipt_sha256") != digests["adapter-footprint.json"]:
        raise ReadinessError("q25bb purecap footprint comparison does not bind the footprint receipt")
    try:
        holdfast_footprint.verify_observations(footprint)
    except ValueError as error:
        raise ReadinessError(str(error)) from error
    for label, observation in (("current", baseline), ("previous", previous)):
        if type(observation.get("htif_code")) is not int or observation["htif_code"] != 0:
            raise ReadinessError(f"q25bb {label} purecap footprint has no passing exit")
        for field in ("retired", "text_bytes"):
            value = observation.get(field)
            if type(value) is not int or value <= 0 or purecap.get(f"{label}_{field}") != value:
                raise ReadinessError(f"q25bb {label} purecap footprint {field} differs from comparison")

    return {
        "artifact_revision": artifact_revision,
        "public_operation_entries": len(operations),
        "target_controls": len(target_controls),
        "native_exit_comparisons": len(parity_checks),
        "adapter_sha256": adapter_sha,
        "fixed_development_join": fixed_development,
        "target_replayed": False,
        "proof_replayed": False,
        "production_admission": False,
        "trial_acceptance": False,
    }


def _deployment_dependencies(
    handoff: Mapping[str, Any], verification: Mapping[str, Any],
    packet: Mapping[str, Any], copy: Mapping[str, Any],
) -> Mapping[str, str]:
    """Reconstruct the handoff from both clients' outstanding evidence."""
    inventory = _as_dict(packet.get("inventory"), "packet foundation inventory")
    dependencies = _as_dict(inventory.get("blocking_dependencies"), "packet blocking dependencies")
    pending = _as_dict(copy.get("pending_external_producers"), "copy pending producers")
    expected = {
        "M7.1", "Q2b", "Q25am", "Q25an", "Q25ao", "Q25ap", "Q25aq", "Q25as", "Q25at",
        "Q35b / Q35o / Q35p", "Q35c / Q35m / Q35k / Q35l", "Q35d / M1.2g / Q35j", "Q35n / Q35q", "Q39", "Q43",
    }
    combined = {key: value for key, value in dependencies.items() if isinstance(value, str) and value.strip()}
    installation = pending.get("M7.1")
    if (dependencies.keys() != expected or combined.keys() != expected
            or not isinstance(installation, str) or not installation.strip()):
        raise ReadinessError("packet or copy deployment dependencies missing")
    combined["M7.1"] += f" {installation}"
    if (handoff.get("blocking_dependencies") != combined
            or type(verification.get("blocking_dependencies_count")) is not int
            or verification["blocking_dependencies_count"] != len(combined)):
        raise ReadinessError("handoff deployment dependencies differ from packet and copy receipts")
    claims = _as_dict(handoff.get("deployed_claims"), "handoff claims")
    expected_claims = {client: dict.fromkeys(names, False) for client, names in _EXPECTED_DEPLOYED_CLAIMS.items()}
    if (claims.keys() != expected_claims.keys()
            or _canonical_json(_as_dict(verification.get("deployed_claims"), "verified claims"))
            != _canonical_json(expected_claims)):
        raise ReadinessError("verified deployment claims differ from the expected clients or obligations")
    for client, fields in expected_claims.items():
        claimed = _as_dict(claims[client], f"{client} deployment claims")
        descriptions = _as_dict(claimed.get("descriptions"), f"{client} deployment descriptions")
        if (claimed.keys() != fields.keys() | {"descriptions"} or descriptions.keys() != fields.keys()
                or any(not isinstance(text, str) or not text.strip() for text in descriptions.values())
                or any(claimed[name] is not False for name in fields)
                or (client == "Q25ba" and descriptions != inventory.get("missing_deployed_evidence"))):
            raise ReadinessError(f"{client} deployment claim inventory differs")
    return combined


def verify_active_pin(root: Path) -> dict[str, Any]:
    """Verify the active pin, cross-bundle toolchain consistency, and remaining primetime gates."""
    pin_errors = holdfast_pin.check_pin(root)
    if pin_errors:
        raise ReadinessError("; ".join(pin_errors))

    pin = holdfast_pin.load_pin(root)
    revision = _require_revision(pin.get("revision"), "pin.revision")
    previous_revision = _require_revision(pin.get("previous_revision"), "pin.previous_revision")

    replays = _as_dict(pin.get("replays"), "pin.replays")
    ev_root = root / holdfast_pin.EVIDENCE_REL
    bundle_dirs: dict[str, Path] = {}
    bundle_manifests: dict[str, dict[str, str]] = {}
    for kind in ("q25ba", "q25bb", "q35"):
        entry = _as_dict(replays.get(kind), f"pin.replays.{kind}")
        rel = entry.get("path")
        sha = _require_sha256(entry.get("sha256"), f"pin.replays.{kind}.sha256")
        if not isinstance(rel, str):
            raise ReadinessError(f"pin.replays.{kind}.path must be a string")
        manifest_path = ev_root / rel
        if not manifest_path.is_file():
            raise ReadinessError(f"missing bundle manifest: {manifest_path}")
        bundle_dirs[kind] = manifest_path.parent
        bundle_manifests[kind] = {"manifest": rel, "sha256": sha}

    q25ba_comparison = _retained_json(bundle_dirs["q25ba"] / "comparison.json")
    q25ba_dir, q25ba_rev = _resolve_artifact_bundle(
        ev_root, bundle_dirs["q25ba"], q25ba_comparison, "q25ba", revision
    )
    if revision not in _PRE_WRITE_REVISIONS and q25ba_rev in _PRE_WRITE_REVISIONS:
        raise ReadinessError("q25ba: the active pin requires a replay with checked packet write coverage")
    if revision not in _PRE_RETURNED_VIEW_REVISIONS and q25ba_rev in _PRE_RETURNED_VIEW_REVISIONS:
        raise ReadinessError("q25ba: the active pin requires a replay with checked packet returned-view coverage")
    if revision not in _PRE_GUARD_AND_ENTRY_REVISIONS and q25ba_rev in _PRE_GUARD_AND_ENTRY_REVISIONS:
        raise ReadinessError("q25ba: the active pin requires a replay with the authored guard proof")
    if revision not in _PRE_GUARD_INPUT_REVISIONS and q25ba_rev in _PRE_GUARD_INPUT_REVISIONS:
        raise ReadinessError("q25ba: the active pin requires a replay with the authored guard input proof")
    if revision not in _PRE_DESTINATION_WRITE_SYNTAX_REVISIONS and q25ba_rev in _PRE_DESTINATION_WRITE_SYNTAX_REVISIONS:
        raise ReadinessError("q25ba: the active pin requires a replay with the authored destination write proof")
    if revision not in _PRE_RETURN_SYNTAX_REVISIONS and q25ba_rev in _PRE_RETURN_SYNTAX_REVISIONS:
        raise ReadinessError("q25ba: the active pin requires a replay with the authored return proof")
    if revision not in _PRE_HELPER_SYNTAX_REVISIONS and q25ba_rev in _PRE_HELPER_SYNTAX_REVISIONS:
        raise ReadinessError("q25ba: the active pin requires a replay with the authored helper proof")
    if revision not in _PRE_BODY_SYNTAX_REVISIONS and q25ba_rev in _PRE_BODY_SYNTAX_REVISIONS:
        raise ReadinessError("q25ba: the active pin requires a replay with the complete validator body and declaration proof")
    if revision not in _PRE_CONTRACT_REVISIONS and q25ba_rev in _PRE_CONTRACT_REVISIONS:
        raise ReadinessError("q25ba: the active pin requires a replay with the packet contract proof")
    if (holdfast_handoff_census.requires_packet_file(revision)
            and not holdfast_handoff_census.requires_packet_file(q25ba_rev)):
        raise ReadinessError("q25ba: the active pin requires the complete packet file, outcome and caller proofs")
    if (holdfast_handoff_census.requires_packet_reconstruction(revision)
            and not holdfast_handoff_census.requires_packet_reconstruction(q25ba_rev)):
        raise ReadinessError("q25ba: the active pin requires packet reconstruction and theorem erasure")
    if holdfast_handoff_census.requires_clight(revision) and not holdfast_handoff_census.requires_clight(q25ba_rev):
        raise ReadinessError("q25ba: the active pin requires the packet Clight replay")
    if (holdfast_handoff_census.requires_representation(revision)
            and not holdfast_handoff_census.requires_representation(q25ba_rev)):
        raise ReadinessError("q25ba: the active pin requires the packet Clight representation replay")
    if (holdfast_handoff_census.requires_packet_read(revision)
            and not holdfast_handoff_census.requires_packet_read(q25ba_rev)):
        raise ReadinessError("q25ba: the active pin requires the packet Clight read replay")
    if (holdfast_handoff_census.requires_packet_loop(revision)
            and not holdfast_handoff_census.requires_packet_loop(q25ba_rev)):
        raise ReadinessError("q25ba: the active pin requires the packet Clight caller and loop replays")
    if (holdfast_handoff_census.requires_packet_decision(revision)
            and not holdfast_handoff_census.requires_packet_decision(q25ba_rev)):
        raise ReadinessError("q25ba: the active pin requires the packet Clight decision replay")
    if (holdfast_handoff_census.requires_packet_header(revision)
            and not holdfast_handoff_census.requires_packet_header(q25ba_rev)):
        raise ReadinessError("q25ba: the active pin requires the packet Clight header replay")
    if (holdfast_handoff_census.requires_rejections(revision)
            and not holdfast_handoff_census.requires_rejections(q25ba_rev)):
        raise ReadinessError("q25ba: the active pin requires the packet Clight rejection replay")
    if (holdfast_handoff_census.requires_operation_coverage(revision)
            and not holdfast_handoff_census.requires_operation_coverage(q25ba_rev)):
        raise ReadinessError("q25ba: the active pin requires the packet Clight operation inventory")
    if (holdfast_handoff_census.requires_packet_success(revision)
            and not holdfast_handoff_census.requires_packet_success(q25ba_rev)):
        raise ReadinessError("q25ba: the active pin requires the packet Clight success and publication replay")
    if (holdfast_handoff_census.requires_packet_instance(revision)
            and not holdfast_handoff_census.requires_packet_instance(q25ba_rev)):
        raise ReadinessError("q25ba: the active pin requires the Clight instance and protected histories")
    if (holdfast_handoff_census.requires_packet_execution(revision)
            and not holdfast_handoff_census.requires_packet_execution(q25ba_rev)):
        raise ReadinessError("q25ba: the active pin requires the linked packet execution and native parser")
    if (holdfast_handoff_census.requires_packet_sentry(revision)
            and not holdfast_handoff_census.requires_packet_sentry(q25ba_rev)):
        raise ReadinessError("q25ba: the active pin requires the sentry, guarded entry and reader close histories")
    if (holdfast_handoff_census.requires_packet_roundtrip(revision)
            and not holdfast_handoff_census.requires_packet_roundtrip(q25ba_rev)):
        raise ReadinessError("q25ba: the active pin requires the caller round trip and external assembler binding")
    if (holdfast_handoff_census.requires_packet_handoff(revision)
            and not holdfast_handoff_census.requires_packet_handoff(q25ba_rev)):
        raise ReadinessError("q25ba: the active pin requires the callback and restart handoff")
    if (holdfast_handoff_census.requires_packet_schedule(revision)
            and not holdfast_handoff_census.requires_packet_schedule(q25ba_rev)):
        raise ReadinessError("q25ba: the active pin requires packet schedules and successive packet laws")
    if (holdfast_handoff_census.requires_packet_verdict(revision)
            and not holdfast_handoff_census.requires_packet_verdict(q25ba_rev)):
        raise ReadinessError("q25ba: the active pin requires protected packet verdicts and physical stack proofs")
    if (holdfast_handoff_census.requires_packet_storage(revision)
            and not holdfast_handoff_census.requires_packet_storage(q25ba_rev)):
        raise ReadinessError("q25ba: the active pin requires packet storage and guard branch coverage")
    if (holdfast_handoff_census.requires_packet_owner(revision)
            and not holdfast_handoff_census.requires_packet_owner(q25ba_rev)):
        raise ReadinessError("q25ba: the active pin requires packed packet ownership and staging source ranges")
    handoff_verify_path = q25ba_dir / "handoff-verify.json"
    handoff_verify = _retained_json(handoff_verify_path) if record_exists(handoff_verify_path) else {}
    handoff = _load_json_object(q25ba_dir / "verifiedos-handoff.json.gz", gzipped=True)
    core_report = None
    frontend_producer = None
    full_comparison = q25ba_comparison
    if q25ba_rev not in holdfast_handoff_census.LEGACY_REVISIONS:
        full_comparison = _retained_json(q25ba_dir / "comparison.json")
        producers = _as_dict(full_comparison.get("live_producers"), "q25ba.comparison.live_producers")
        if holdfast_handoff_census.requires_packet_file(q25ba_rev):
            frontend_producer = _as_dict(producers.get("Q25at"), "q25ba.comparison.live_producers.Q25at")
        q25as = _as_dict(producers.get("Q25as"), "q25ba.comparison.live_producers.Q25as")
        report_sha = _require_sha256(q25as.get("report_sha256"), "q25ba.comparison.Q25as.report_sha256")
        core_report = _retained_json(q25ba_dir / "core.json", sha256=report_sha)
        if (
            any(q25as.get(key) != value for key, value in core_report.items())
            or type(handoff_verify.get("source_closure_count")) is not int
            or handoff_verify["source_closure_count"] != len(_as_dict(handoff.get("source_closure"), "handoff.source_closure"))
            or type(handoff_verify.get("local_producer_count")) is not int
            or handoff_verify["local_producer_count"] != len(_as_dict(handoff.get("local_producers"), "handoff.local_producers"))
        ):
            raise ReadinessError("q25ba: core report or producer census count differs from the handoff records")
    verified_handoff = verify_handoff_payload(
        handoff, expected_revision=q25ba_rev, require_packet_source_core="packet_source_core" in handoff_verify,
        core_report=core_report,
    )
    if revision not in _PRE_GUARD_AND_ENTRY_REVISIONS and verified_handoff["packet_entry_tools"] is None:
        raise ReadinessError("q25ba: the active pin requires a replay with Q25ap live target tools")
    reconstruction = holdfast_handoff_census.requires_packet_reconstruction(revision)
    if reconstruction and "store_history" not in (verified_handoff["packet_entry_bridge"] or {}):
        raise ReadinessError("q25ba: the active pin requires the caller store history proof")
    if (revision in _PACKET_COMPOSED_REVISIONS or reconstruction) and (
        verified_handoff["packet_entry_bridge"] is None
        or "runtime_projection_sha256" not in verified_handoff["packet_source_core"]["core"]
    ):
        raise ReadinessError("q25ba: the active pin requires the composed source proof and entry bridge")
    if q25ba_rev != revision and revision not in _PRE_KERNEL_ERASURE_COMPOSED and (
        revision == _PACKET_KERNEL_ERASURE_REVISION or q25ba_rev in _PRE_KERNEL_ERASURE_COMPOSED
    ):
        coverage = _as_dict(verified_handoff["packet_source_core"], "q25ba reused packet source-core coverage")
        _verify_packet_kernel_erasure(coverage["pure_inline_proof_neighbor"], coverage["core"]["source_package"], revision=revision)
    tools = cast(dict[str, str], verified_handoff["target_tools"])
    ccomp_sha = tools["ccomp"]
    simulator_sha = tools["simulator"]
    profile_sha = tools["profile"]

    bindings = _retained_json(q25ba_dir / "bindings.json")
    exec_inputs = _as_dict(bindings.get("execution_inputs"), "q25ba.bindings.execution_inputs")
    exec_files = _as_dict(exec_inputs.get("files"), "q25ba.bindings.execution_inputs.files")
    for key, expected_sha in (("ccomp", ccomp_sha), ("simulator", simulator_sha), ("profile", profile_sha)):
        item = _as_dict(exec_files.get(key), f"q25ba.bindings.execution_inputs.files.{key}")
        actual = _require_sha256(item.get("sha256"), f"q25ba.bindings.execution_inputs.files.{key}.sha256")
        if actual != expected_sha:
            raise ReadinessError(
                f"q25ba/bindings.json {key} SHA-256 {actual} differs from handoff {expected_sha}"
            )

    protected_report = _retained_json(q25ba_dir / "protected-entry-report.json")
    _verify_protected_entry_cases(protected_report, q25ba_rev, "q25ba.protected-entry-report")
    full_packet_manifest_sha = (
        bundle_manifests["q25ba"]["sha256"] if q25ba_dir == bundle_dirs["q25ba"]
        else _require_sha256(q25ba_comparison["reused_from"]["sha256"], "q25ba reused full manifest")
    )
    packet_manifest = _load_json_object(q25ba_dir / "manifest.json", sha256=full_packet_manifest_sha)
    members = _as_dict(packet_manifest.get("files"), "q25ba manifest files")

    def read_packet_member(name: str) -> bytes:
        label = f"q25ba manifest member {name}"
        entry = _as_dict(members.get(name), label)
        raw = _identity_member(q25ba_dir, name, entry, label)
        if _sha256_bytes(raw) != _require_sha256(entry.get("sha256"), label):
            raise ReadinessError(f"{label} digest differs")
        return raw

    if q25ba_rev not in _PRE_BODY_SYNTAX_REVISIONS:
        try:
            holdfast_packet_entry.verify_compiler_process_logs(protected_report, read_packet_member)
        except (ValueError, OSError, TypeError) as exc:
            raise ReadinessError(f"q25ba protected compiler processes: {exc}") from exc
    prot_producers = _as_dict(protected_report.get("producers"), "q25ba.protected-entry-report.producers")
    for key, expected_sha in (("ccomp", ccomp_sha), ("simulator", simulator_sha), ("configuration", profile_sha)):
        item = _as_dict(prot_producers.get(key), f"q25ba.protected-entry-report.producers.{key}")
        actual = _require_sha256(
            item.get("sha256"), f"q25ba.protected-entry-report.producers.{key}.sha256"
        )
        if actual != expected_sha:
            raise ReadinessError(
                f"q25ba/protected-entry-report.json {key} SHA-256 {actual} differs from handoff {expected_sha}"
            )

    q25bb_comparison = _retained_json(bundle_dirs["q25bb"] / "comparison.json")
    _require_revision(q25bb_comparison.get("holdfast_revision"), "q25bb.comparison.holdfast_revision", revision)
    for flag, expected_val in copy_q25bb_client.NON_ACCEPTANCE_FLAGS.items():
        if q25bb_comparison.get(flag) is not expected_val:
            raise ReadinessError(
                f"q25bb/comparison.json {flag}: expected {expected_val!r}, got {q25bb_comparison.get(flag)!r}"
            )
    q25bb_dir, q25bb_rev = _resolve_artifact_bundle(
        ev_root, bundle_dirs["q25bb"], q25bb_comparison, "q25bb", revision
    )
    orig_q25bb_comparison = q25bb_comparison
    if q25bb_dir != bundle_dirs["q25bb"]:
        orig_q25bb_comparison = _retained_json(q25bb_dir / "comparison.json")
        _require_revision(
            orig_q25bb_comparison.get("holdfast_revision"),
            "q25bb.reused_from.comparison.holdfast_revision",
            q25bb_rev,
        )
        for flag, expected_val in copy_q25bb_client.NON_ACCEPTANCE_FLAGS.items():
            if orig_q25bb_comparison.get(flag) is not expected_val:
                raise ReadinessError(
                    f"q25bb/reused_from/comparison.json {flag}: expected {expected_val!r}, got {orig_q25bb_comparison.get(flag)!r}"
                )

    full_manifest_sha = bundle_manifests["q25bb"]["sha256"]
    if q25bb_dir != bundle_dirs["q25bb"]:
        full_manifest_sha = _require_sha256(q25bb_comparison["reused_from"]["sha256"], "q25bb reused full manifest")
    copy_documents, copy_digests = _load_copy_members(q25bb_dir, full_manifest_sha)
    footprint = copy_documents["adapter-footprint.json"]
    for field, expected_sha in (("compiler_sha256", ccomp_sha), ("simulator_sha256", simulator_sha)):
        actual = _require_sha256(footprint.get(field), f"q25bb.adapter-footprint.{field}")
        if actual != expected_sha:
            raise ReadinessError(f"q25bb/adapter-footprint.json {field} {actual} != {expected_sha}")

    q25bb_report = copy_documents["report.json"]
    for field, expected_sha in (
        ("compiler_sha256", ccomp_sha),
        ("simulator_sha256", simulator_sha),
        ("profile_sha256", profile_sha),
    ):
        actual = _require_sha256(q25bb_report.get(field), f"q25bb.report.{field}")
        if actual != expected_sha:
            raise ReadinessError(f"q25bb/report.json {field} {actual} != {expected_sha}")

    qual = copy_documents["holdfast-qualification.json"]
    rev_replay = _as_dict(qual.get("revised_adapter_target_replay"), "q25bb.qual.revised_adapter_target_replay")
    actual_rev_cc = _require_sha256(
        rev_replay.get("ccomp_sha256"), "q25bb.qual.revised_adapter_target_replay.ccomp_sha256"
    )
    if actual_rev_cc != ccomp_sha:
        raise ReadinessError(
            f"q25bb/holdfast-qualification.json revised_adapter_target_replay.ccomp_sha256 {actual_rev_cc} != {ccomp_sha}"
        )
    frozen_client = _as_dict(qual.get("frozen_c_client"), "q25bb.qual.frozen_c_client")
    frozen_cc = _as_dict(frozen_client.get("compcert"), "q25bb.qual.frozen_c_client.compcert")
    actual_frozen_cc = _require_sha256(
        frozen_cc.get("ccomp_sha256"), "q25bb.qual.frozen_c_client.compcert.ccomp_sha256"
    )
    if actual_frozen_cc != ccomp_sha:
        raise ReadinessError(
            f"q25bb/holdfast-qualification.json frozen_c_client.compcert.ccomp_sha256 {actual_frozen_cc} != {ccomp_sha}"
        )

    copy_target_replay = _verify_copy_target_replay(
        root, q25bb_rev, copy_documents, copy_digests, handoff, q25bb_comparison,
    )
    copy_live_id = _verify_copy_live_id(
        handoff, qual, copy_documents["comparison.json"], copy_digests["holdfast-qualification.json"],
        required=revision in {_COPY_LIVE_ID_REVISION, _PACKET_KERNEL_ERASURE_REVISION},
    )
    copy_source_law_bound = q25ba_rev not in _PRE_BODY_SYNTAX_REVISIONS
    packet_qualification = _packet_qualification(handoff, q25ba_dir / "qualification.json.gz", gzipped=True)
    dependencies = None
    if copy_source_law_bound:
        _verify_copy_source_law_join(handoff, handoff_verify, qual)
        dependencies = _deployment_dependencies(handoff, handoff_verify, packet_qualification, qual)
        try:
            copy_target_replay["providers"] = holdfast_copy.verify_providers(
                {**copy_documents, "packet-qualification": packet_qualification}, copy_digests,
                _as_dict(handoff.get("source_closure"), "handoff source closure"),
            )
        except ValueError as error:
            raise ReadinessError(f"q25bb retained providers: {error}") from error

    q35_report = _retained_json(bundle_dirs["q35"] / "report.json")
    q35_hf = _as_dict(q35_report.get("holdfast"), "q35.report.holdfast")
    _require_revision(q35_hf.get("revision"), "q35.report.holdfast.revision", revision)
    preflight = _as_dict(q35_report.get("emitter_preflight"), "q35.report.emitter_preflight")
    model_inputs = _as_dict(preflight.get("model_inputs"), "q35.report.emitter_preflight.model_inputs")
    q35_cfg_sha = _require_sha256(
        model_inputs.get("configuration_sha256"), "q35.report.emitter_preflight.model_inputs.configuration_sha256"
    )
    if q35_cfg_sha != profile_sha:
        raise ReadinessError(f"q35/report.json configuration_sha256 {q35_cfg_sha} != {profile_sha}")

    readiness_audits = _verify_readiness_audits(
        q25ba_dir, simulator_sha, profile_sha, full_comparison, verified_handoff, handoff_verify, protected_report,
    )

    if holdfast_handoff_census.requires_clight(q25ba_rev):
        dump = _packet_gzip(q25ba_dir, members, "first_slice.light.c.gz")
        representation = (read_packet_member("packet-representation.json")
                          if holdfast_handoff_census.requires_representation(q25ba_rev) else None)
        read = read_packet_member("packet-read.json") if holdfast_handoff_census.requires_packet_read(q25ba_rev) else None
        need_loop = holdfast_handoff_census.requires_packet_loop(q25ba_rev)
        decision = None
        if holdfast_handoff_census.requires_packet_decision(q25ba_rev):
            from vos import holdfast_pilot

            decision = read_packet_member("packet-decision.json")
            try:
                holdfast_pilot.verify(
                    read_packet_member("pilot-review.json"),
                    _packet_gzip(q25ba_dir, members, "verifiedos-handoff.json.gz"), decision,
                    holdfast_pilot.predecessor(ev_root, pin, full_comparison),
                )
            except (KeyError, OSError, TypeError, ValueError) as error:
                raise ReadinessError(f"packet pilot review differs: {error}") from error
        clight = verify_packet_clight(
            read_packet_member("packet-clight.json"), dump, packet_qualification, handoff, representation, read,
            read_packet_member("packet-caller.json") if need_loop else None,
            read_packet_member("packet-loop.json") if need_loop else None,
            decision,
            read_packet_member("packet-header.json") if holdfast_handoff_census.requires_packet_header(q25ba_rev) else None,
        )
        metadata = _as_dict(full_comparison.get("readiness_audits"), "q25ba.readiness_audits")
        expected = _as_dict(metadata.get("packet_clight"), "q25ba.packet_clight")
        if readiness_audits is None or _canonical_json(expected) != _canonical_json(clight):
            raise ReadinessError("packet Clight summary differs from the verified replay")
        readiness_audits["packet_clight"] = clight
        if holdfast_handoff_census.requires_packet_instance(q25ba_rev):
            from vos import holdfast_packet_history

            history = _json_object(Path("protected-history.json"), read_packet_member("protected-history.json"), None)
            source_proof = _json_object(Path("packet-source-core.json"), read_packet_member("packet-source-core.json"), None)
            logs = {case: _packet_gzip(q25ba_dir, members, f"history-{case}.sail.log.gz")
                    for case in holdfast_packet_history.ALL_CASES}
            try:
                checked = holdfast_packet_history.verify(
                    history, handoff, protected_report, packet_qualification, logs, core=source_proof,
                )
            except ValueError as error:
                raise ReadinessError(f"protected history differs: {error}") from error
            declared = _as_dict(metadata.get("protected_history"), "q25ba.protected_history")
            if _canonical_json(declared) != _canonical_json(checked):
                raise ReadinessError("protected history summary differs from the verified replay")
            readiness_audits["protected_history"] = checked
            if holdfast_handoff_census.requires_packet_storage(q25ba_rev):
                from vos import holdfast_guard_branches

                name = "packet-entry-audit.json"
                raw = read_packet_member(name)
                audit = _json_object(Path(name), raw, metadata["Q25ap_entry_audit"]["sha256"])
                matrix = _as_dict(audit.get("guard_branches"), "Q25ap guard branches")
                try:
                    coverage = holdfast_guard_branches.verify(
                        matrix, history["cases"]["truncated"], logs["truncated"],
                        history["producers"], handoff["source_closure"],
                    )
                except (ValueError, TypeError, KeyError, IndexError, AttributeError) as error:
                    raise ReadinessError(f"Q25ap guard branch coverage differs: {error}") from error
                readiness_audits["Q25ap_entry_audit"]["guard_branches"] = coverage
        if holdfast_handoff_census.requires_operation_coverage(q25ba_rev):
            clients = verify_development_clients(
                root, q25ba_rev, read_packet_member("stage-lowering.json"), read_packet_member("development-clients.json"),
            )
            expected = _as_dict(metadata.get("development_clients"), "q25ba.development_clients")
            if _canonical_json(expected) != _canonical_json(clients):
                raise ReadinessError("development client summary differs from the verified replay")
            readiness_audits["development_clients"] = clients

    live_profile_path = root / "model" / "config" / "verifiedos.json"
    live_profile_sha = _sha256_file(live_profile_path)
    if live_profile_sha != profile_sha:
        raise ReadinessError(
            f"live model/config/verifiedos.json SHA-256 {live_profile_sha} differs from pinned {profile_sha}"
        )

    ready_locally = [
        "pin_metadata_and_document_sync",
        "q25ba_q25bb_q35_retained_replays",
        "cross_bundle_toolchain_and_profile_binding",
        "protected_packet_guard_zero_memory_events",
        "non_acceptance_flags_preserved_false",
        "q25bb_retained_target_envelope_and_native_parity",
        "q25bb_copy_caller_closure_and_adapter_binding",
        "q25bb_caller_accesses_and_overread_control",
    ]
    if verified_handoff["producer_census_bound"]:
        ready_locally.extend(("q25ar_retained_producer_census_source_closure",
                              "q25as_retained_abstract_caller_restoration_and_shared_authority"))
    if copy_source_law_bound:
        ready_locally.extend(("q25bb_retained_source_laws_handoff_and_qualification",
                              "q25bb_retained_caller_provider_locks_and_link_destinations"))
    if readiness_audits is not None:
        if "Q25ap_entry_audit" in readiness_audits:
            ready_locally.append("q25ap_q25aq_entry_exclusion_and_scalar_profile")
            if "entry_bridge" in readiness_audits["Q25ap_entry_audit"]:
                ready_locally.append("q25ap_abstract_guard_layout_bridge")
                if "store_history" in readiness_audits["Q25ap_entry_audit"]["entry_bridge"]:
                    ready_locally.append("q25ap_abstract_caller_store_history")
        if "Q25at_source_core" in readiness_audits:
            ready_locally.append("q25at_authored_packet_source_core")
            if (coverage := verified_handoff["packet_source_core"]) is not None:
                readiness_audits["Q25at_source_core"]["source_package"] = _verify_packet_source_package(
                    coverage, handoff, packet_qualification,
                )
            if "runtime_projection_sha256" in readiness_audits["Q25at_source_core"]:
                ready_locally.append("q25at_composed_source_execution_and_runtime_erasure")
            if "kernel_erasure" in readiness_audits["Q25at_source_core"]:
                ready_locally.append("q25at_packet_result_and_post_state_erasure")
            if "guard_predicates" in readiness_audits["Q25at_source_core"]:
                ready_locally.append("q25at_authored_guard_predicate_bytes")
            if "guard_inputs" in readiness_audits["Q25at_source_core"]:
                ready_locally.append("q25at_authored_guard_input_bytes")
            if "destination_writes" in readiness_audits["Q25at_source_core"]:
                ready_locally.append("q25at_authored_destination_write_bytes")
            if "returns" in readiness_audits["Q25at_source_core"]:
                ready_locally.append("q25at_authored_return_bytes")
            if "helper_bodies" in readiness_audits["Q25at_source_core"]:
                ready_locally.append("q25at_authored_helper_bytes")
            if "declarations" in readiness_audits["Q25at_source_core"]:
                ready_locally.extend(("q25at_complete_validator_body_and_declaration_bytes",
                                      "q25ba_abstract_destination_metadata_and_suffix_frame"))
            if "contract_blocks" in readiness_audits["Q25at_source_core"]:
                ready_locally.append("q25at_packet_contract_bytes_and_helper_requirements")
            if "file_declarations" in readiness_audits["Q25at_source_core"]:
                ready_locally.extend(("q25at_packet_file_and_outcome_equations", "q25as_authored_caller_restoration"))
            if "module_erasure" in readiness_audits["Q25at_source_core"]:
                ready_locally.extend(("q25at_packet_module_erasure_and_reconstruction", "q25at_packet_guard_word_equations"))
                if holdfast_handoff_census.requires_rejections(q25ba_rev):
                    ready_locally.extend(("q25at_guarded_packet_resources", "q25at_stored_packet_result_and_entry_scenarios"))
        if "packet_clight" in readiness_audits:
            ready_locally.extend(("q25at_erased_packet_span_resources", "q25ba_typed_clight_additions"))
            if "representation" in readiness_audits["packet_clight"]:
                ready_locally.append("q25ba_internal_clight_and_compcert_memory")
            if "read" in readiness_audits["packet_clight"]:
                ready_locally.append("q25ba_conditional_checksum_call")
            if "loop" in readiness_audits["packet_clight"]:
                ready_locally.append("q25ba_conditional_checksum_caller_and_loop")
            if "decision" in readiness_audits["packet_clight"]:
                ready_locally.append("q25ba_conditional_checksum_decision")
                ready_locally.append("q25ba_rejection_entry_memory")
                ready_locally.append("q25ba_pilot_review")
            if "header" in readiness_audits["packet_clight"]:
                ready_locally.append("q25ba_conditional_header_reads")
            if "rejections" in readiness_audits["packet_clight"]:
                ready_locally.extend(("q25ba_conditional_framing_to_decision", "q25ba_conditional_rejection_returns"))
            if "operation_coverage" in readiness_audits["packet_clight"]:
                ready_locally.append("q25ba_conditional_operation_inventory")
            if "publication" in readiness_audits["packet_clight"]:
                ready_locally.append("q25ba_conditional_validator_returns")
            if "instance" in readiness_audits["packet_clight"]:
                ready_locally.append("q25ba_clight_instance_operations")
        if "protected_history" in readiness_audits:
            ready_locally.append("q25ba_protected_all_exit_histories")
            if holdfast_handoff_census.requires_packet_execution(q25ba_rev):
                ready_locally.extend(("q25ba_linked_packet_execution", "q25ba_native_parser_runtime"))
            if holdfast_handoff_census.requires_packet_sentry(q25ba_rev):
                ready_locally.extend(("q25ba_sentry_guard_replay", "q25ba_packet_input_closure"))
            if holdfast_handoff_census.requires_packet_roundtrip(q25ba_rev):
                ready_locally.extend(("q25ba_caller_roundtrip", "q25ba_external_assembler_inputs"))
            if holdfast_handoff_census.requires_packet_handoff(q25ba_rev):
                ready_locally.append("q25ba_callback_handoff")
            if holdfast_handoff_census.requires_packet_schedule(q25ba_rev):
                ready_locally.extend(("q25ba_callback_schedule", "q25at_successive_packets"))
            if holdfast_handoff_census.requires_packet_verdict(q25ba_rev):
                ready_locally.extend(("q25ba_physical_stack", "q25ba_protected_verdicts"))
            if holdfast_handoff_census.requires_packet_storage(q25ba_rev):
                ready_locally.extend(("q25ba_packet_storage", "q25ba_guard_branches"))
            if holdfast_handoff_census.requires_packet_owner(q25ba_rev):
                ready_locally.append("q25ba_packed_packet_ownership")
        if "development_clients" in readiness_audits:
            ready_locally.extend(("indexed_staging_host_accesses", "q25bx_elastic_pool_histories"))
            if holdfast_handoff_census.requires_packet_owner(q25ba_rev):
                ready_locally.append("indexed_staging_source_ranges")
            if holdfast_handoff_census.requires_packet_sentry(q25ba_rev):
                ready_locally.append("q25bx_reader_close_authority")
        if "Q25fe_smt_trial" in readiness_audits:
            ready_locally.append("q25fe_reflective_smt_checker")

    scorecard: dict[str, Any] = {
        "schema": SCHEMA,
        "revision": revision,
        "previous_revision": previous_revision,
        "pin_ok": True,
        "cross_bundle_toolchain_consistent": True,
        "toolchain": {
            "ccomp_sha256": ccomp_sha,
            "simulator_sha256": simulator_sha,
            "profile_sha256": profile_sha,
        },
        "active_bundles": bundle_manifests,
        "packet_identities": _packet_identities(
            verified_handoff, protected_report, packet_qualification, q25ba_dir, retained=True,
        ),
        "copy_service_target_replay": copy_target_replay,
        "ready_locally": ready_locally,
        "pending_verifiedos_hosted_ci": ["Q35o", "Q35q", "Q35n", "Q39", "Q43"],
        "pending_verifiedos_producers": ["Q35p", "Q35b", "Q2b", "Q35k", "Q35l", "Q35d", "M7.1"],
        "pending_holdfast_producers": ["Q25am", "Q25an", "Q25ao", "Q25ap", "Q25aq", "Q25ar", "Q25as", "Q25at"],
        "deployed_claims": verified_handoff["deployed_claims"],
        "primetime_ready": False,
    }
    if dependencies is not None:
        scorecard["blocking_dependencies"] = dependencies
    if readiness_audits is not None:
        scorecard["readiness_audits"] = readiness_audits
    if frontend_producer is not None:
        digest = _require_sha256(frontend_producer.get("report_sha256"), "q25ba.comparison.Q25at.report_sha256")
        frontend = _retained_json(q25ba_dir / "frontend.json", sha256=digest)
        try:
            scorecard["frontend"] = holdfast_frontend.verify(
                frontend, frontend_producer, handoff, packet_qualification, qual,
            )
            if holdfast_handoff_census.requires_packet_decision(q25ba_rev):
                lowering = holdfast_frontend.verify_lowering(
                    frontend, _packet_gzip(q25ba_dir, members, "packet-lowering.json.gz"),
                    _packet_gzip(q25ba_dir, members, "packet-full.c.gz"), handoff, packet_qualification,
                )
                audits = _as_dict(full_comparison.get("readiness_audits"), "q25ba.readiness_audits")
                recorded = _as_dict(audits.get("packet_lowering"), "q25ba.packet_lowering")
                if readiness_audits is None or _canonical_json(recorded) != _canonical_json(lowering):
                    raise ReadinessError("packet lowering summary differs from the verified snapshot")
                readiness_audits["packet_lowering"] = lowering
                ready_locally.append("q25at_packet_guards_in_full_c")
        except ValueError as error:
            raise ReadinessError(f"retained frontend trial: {error}") from error
        ready_locally.append("q25at_packet_and_copy_guarded_lowerings")
    if copy_live_id is not None:
        scorecard["copy_live_id"] = copy_live_id
        ready_locally.append("q25bb_copy_live_id_source_binding")
    return scorecard
