# SPDX-License-Identifier: Apache-2.0
"""Independent checks of the reviewed HoldFast producer census and core laws.

The census is the consumer's reviewed expectation for the schema-1 handoff,
not an inventory reconstructed from the untrusted producer ledger.
Older retained handoffs used the same schema but predate the stronger control.
Future revisions must satisfy the latest reviewed scope or supply a new
reviewed expectation; a changed revision cannot turn off these checks.
"""

import re
from collections.abc import Mapping
from typing import Final, cast

# The historical handoff revisions already supported by the readiness reader.
# A new revision is not historical merely because its evidence lacks a field.
LEGACY_REVISIONS: Final = frozenset({
    "f594585fed3430e7c385f661ff73e3d70a6b4762",
    "f64137a5f3c71def5f28e432054cb1635306afd8",
    "fed50ab17284e0e077467f183abef6658e4aeecc",
    "6b58087420739a35ba504bf8bf3f9f0f121c8961",
    "ab6802087abbe75a7c94d50fe7a7684b7c7db721",
    "9e354edceff349c1c94ca749c6c014e65432f1d9",
    "4ded1d72e021a409b0da8fc14dc2601a43bd906c",
    "94a5d8832267a9db640c1b575ca7a3315ab74b15",
    "3969cf3d1df68c61657c6f57594b3d001b968030",
    "72816185b77746ce789660e8e30a172abdb9dcce",
    "3476540ad1f9ecd85de367dc329e21ab4ba3855c",
    "3ad4cb88de59b5bf0773cba2786f9d3c30974c18",
    "5a1cc2b1ccf992a69953a3905a4323eb1b74c872",
    "6cb9e015187a61a3718d066ba51c12c1ba194923",
    "930ab67026cf4a85d007f4108747585004e72dec",
    "d781e97e8e7571f08ae4be7e80ac9689eaca19a3",
    "dce693784bc2afab6a9a3c957dff468d78ac76b3",
    "e7a33875740ca8d8513f5680f96761c8045e5515",
    "483efb37d91e34b2d7c86cb037a5cdc24e1546e1",
    "6e00873d5fe0a85ffd954e099cc71fa6cfb75660",
    "faab8f01a17d0b474c9eddab08dec7a315848cd9",
    "6d4c8a208438190dce280a128f95852cbd9e51b1",
})

PRIOR_REVIEWED_REVISION: Final = "8cb76e0c6328f3eed1d7ce79494fdd262656a201"
BODY_REVISION: Final = "d52b107d1c88472550222fc8b609388a6b385e6a"
CONTRACT_REVISION: Final = "3726f1b98f2be40389de8f2dc80adc58c85796f0"
REVIEWED_REVISION: Final = "ad7cbdb5df73aacf5fc3f361488e3fb152d23c7f"

# Retained pins predate the FreeHold spelling of the handoff protocol.
_PRE_RENAME_REVISIONS: Final = LEGACY_REVISIONS | {
    PRIOR_REVIEWED_REVISION, BODY_REVISION, CONTRACT_REVISION, REVIEWED_REVISION,
    "db9179c7ee6e5aa042d245738359f39d47f39de1",
}


def handoff_project(revision: str) -> str:
    """Select the command, Python module and receipt vocabulary for the pinned producer."""
    return "verifiedos" if revision in _PRE_RENAME_REVISIONS else "freehold"


# Review the producer's exact scope and the core checker/proof pair together.
_PRIOR_REVIEWED_SOURCES: Final = {
    "tools/toolchain/verifiedos_handoff.py": "2febbfa42f736104b0998366b27e44e6fbabe699bad51d9840f9a9b890e518bb",
    "tools/toolchain/core_soundness.py": "a063500ea75d6f968b17c774f4f6bb19658d70ad8239f592acac4f071c440960",
    "tools/rocq/sync_core.v": "f34b456b0f0144d113a982f3156b630e6574e70a3012f10d0e6b3b54adcc657c",
}

_BODY_SOURCES: Final = {
    "tools/toolchain/verifiedos_handoff.py": "dc67cd48e545021c2962933b1f6811497e0a15a3c6ed9e8abaa65b5e5e58daea",
    "tools/toolchain/core_soundness.py": "5d33302e8b451ea178331bbfe83dd3fac62d37f91352c11bcc3ab3f0530197f1",
    "tools/rocq/sync_core.v": "24a1d90b45b61b410679812eb4ec25a20c8424057ba180f38c871e4cf0b3ae03",
    "tools/toolchain/copy_service_trial.py": "64f02e8a0f186dc4e97c7f2dec5ef75c9ec19a316fafb4504d9d36eab9fa2646",
    "tools/toolchain/copy_live_id_binding.py": "6811dc16241d1a21aa9dfcc8c93f174919b19ae9e5503d52e936a83b34fe54d0",
    "tools/rocq/copy_service_laws.v": "1a82e5d9762f4d52cc2b1fe348f2011ac889534636a26581d886ac62031ca48e",
    "examples/copy_service.hf": "895303801ffe7d8cd6f156868dfb6b1c95ad6e5143a51561d041c21e9e23c9c2",
}

_CONTRACT_SOURCES: Final = {
    **_BODY_SOURCES,
    "tools/toolchain/verifiedos_handoff.py": "9acd310e024d6a32fc591871540fa4a2aaf4966235c4db920369a2a566e7af52",
    "tools/toolchain/core_soundness.py": "97c58348e9d5e1167cf14e8dc4048bdc271a5dfcf579bf23d8a483b90dea1648",
    "tools/rocq/sync_core.v": "4ca1018c90ad3e344d6fbdc5b2ff548fb60b7399f2e3ab46b428afcd60d431d4",
    "tools/toolchain/packet_source_core.py": "80102839dedc6213803390ebb0d99e7a48ef7e09e82ea353cc69d1b418853817",
}

_REVIEWED_SOURCES: Final = {
    **_BODY_SOURCES,
    "tools/toolchain/verifiedos_handoff.py": "bc034a40fb88111464f37b9baffdebd75a655b2ccd67829c0de01dfbe042d298",
    "tools/toolchain/core_soundness.py": "2bf585fedfe0d9529189bbcbfd43aa36459d3699602a16775a712918d928f15c",
    "tools/toolchain/packet_source_core.py": "d9023fafeb11aeac981f87b179e949a445278a75c3c5860685d3750ee7885c0c",
    "tools/rocq/sync_core.v": "1aa825b7f5ea0077f917c1d7c6fbe9daa991f43e45c670a7a68b7f0dc50bc1e1",
    "tools/rocq/packet_caller.v": "d1c0a1d4729a01089f1283c15f9f1ea605fa8ad4794079c4afd040b6d6158649",
    "tools/toolchain/frontend_correspondence.py": "19cfeca62c9d10a39aa14633e888448cc93916dca0174490b2d8bb54539be69c",
    "tools/rocq/frontend_correspondence.v": "f4fde9daaac9aef1dbdfa9e3fa71d1b95e423f603db8074b4ec89a404972824f",
    "tools/rocq/packet_span_layout.v": "040f81d37c80d87f165561441a0060dfa41a42c84f88c3eba4f927ebf5a04daf",
    "tools/rocq/packet_authored_core.v": "20e4c650d1e8e6959b9eecfcc08ec042044d8fd2fc12716ce23d42c71b1f9a82",
    "tools/rocq/packet_package_syntax.v": "07c08e0b3e29bef7f986ed34def7ced19d62af4e342fa46d3c5e9c0ec91a502e",
    "tools/rocq/packet_outcome_syntax.v": "f92401acced9c639aac49fddadff8b383837131d67385a4b393e1e56098377b4",
    "examples/first_slice.hf": "60a0238a1f6cc6436d72e5533671166b317a226676751e599f554e16bd125fd3",
}

# The renamed handoff binds the entry bridge and the packet reconstruction
# to the same committed proof sources as the core, frontend and copy checks.
RECONSTRUCTION_SOURCES: Final = {
    **{path: digest for path, digest in _REVIEWED_SOURCES.items() if path != "tools/toolchain/verifiedos_handoff.py"},
    "tools/toolchain/freehold_handoff.py": "1a51f5635b3ddaac03f5265ac64b77fe0159e62e4bfc3d1a54a8eee73e361772",
    "tools/toolchain/packet_source_core.py": "7dcaca4750c43d2058f6addb14469eb51fea76aff1e9b1ef5046879a8064603f",
    "tools/toolchain/packet_entry_audit.py": "9f0654f3b4ac5a836a190a6aff5104c198195d682a762c0c38a359d895f1bdb8",
    "tools/toolchain/frontend_correspondence.py": "c1af48e8126e66929dffa595331c8ef9f64363f44c27966bd3f66490f3623e8f",
    "tools/toolchain/first_slice.py": "07baf49cb59a184305be84f4d897b45036356ef3ef831c5c345e320bd696c57b",
    "tools/toolchain/elaborate.py": "220b2fa7e0a6b04cec8d2ea1586757ba536e3df6d4ffda35e32f3ef223a89437",
    "tools/toolchain/copy_service_trial.py": "8358200a8eff1d958af18a33db46dad8e131a4d792e634c4203076170027effd",
    "tools/rocq/copy_service_laws.v": "8e25b5d00ac9a217d69afcc5ae25929316f18c42b19778471cb47bf20b8bee9d",
    "tools/rocq/packet_authored_core.v": "83aa335ce04e3c6a38b4161a89977880467b2c4474104118eb09a6b6950483bd",
    "tools/rocq/packet_package_syntax.v": "6363c40b4e58caa68c62a8cc7ed54f648c703372a740b1918cc10a8c18c72f7e",
    "tools/rocq/packet_source_correspondence.v": "2cf78275c4c713646994e3a486508319568dc6b1a7d425b214f8e559e89fdcf0",
    "tools/rocq/packet_elaborated_execution.v": "6a70462c7f37c0508837ddaf47abfdc9f9584a778ccd33e05adcf231a6e5fd4e",
    "tools/rocq/packet_contract.v": "d0dc42b9cd5dcf81c669fda9b8de27a82a7f85485f77fe917db42fd4903f1978",
    "tools/rocq/packet_auxiliary.v": "8d733caba8f8f1f4265287244f586b1c0adf98884825ee692cce77fd5d6e16fd",
    "tools/rocq/packet_laws.v": "564bd0f84c560e51ff9fa0f0fd7a3bf582552f42a74a1b12ceb2004d33ad2473",
    "tools/rocq/packet_resources.v": "dda3bb3c433c1d77c046c59a4717d28414dca0a8510c71221f6d373e5488d1fa",
    "tools/rocq/packet_entry_exclusion.v": "6c6569134fcc513220ae82078b8da12ae537d2b66f8458c7e53a96d5c5abcefd",
    "tools/rocq/packet_entry_bridge.v": "794203fd36045891f630e27949918b65005601e2450e9442c155b9c7bd0d4e21",
    "examples/copy_service.hf": "621bcbbc53e57ff7a6d0e5da31517a900fdea58709e1fbc9677f9c87b413a9ad",
}

RECONSTRUCTION_REVISION: Final = "6bd31752d5834781dab8b3a5d3996bac2c4bf29b"
CLIGHT_REVISION: Final = "724b31752fe7c17d5f1d810c5c037b30aaa59884"
CLIGHT_SOURCES: Final = {
    **RECONSTRUCTION_SOURCES,
    "tools/toolchain/parser/parser.mly": "5c78b025f12473cad049c2ff889bac1651895cddc3a5f52bb2821bc826acc2bc",
    "tools/toolchain/freehold_handoff.py": "7c4e9b55f9725de6dd865cdf24d1f5d50cf626f080e7d8d8db352ceb3e5a77be",
    "tools/toolchain/elaborate.py": "2a40ee70a475738d186b04ec00d15c0cfef38b1c825b19613a64b39001f4d1f9",
    "tools/toolchain/packet_source_core.py": "50168db9a33ab833d72fbbad2a12d8679c816644fcfc5d87302d0341117bb4ff",
    "tools/toolchain/opaque_loan_trial.py": "88875d60b47183eab73f68c758990ac1fbb9aff160769a7ad5acee603b50c6fb",
    "tools/toolchain/loan_pair_routes.py": "b52b142a86c48594a605bfa5afd90ff70c7e0c445237ede9d8d49406554ec0e7",
    "tools/toolchain/packet_clight.py": "5d335eab8f93e457ddfe5079cbfcecb20e43e9061a98b1bde1980db54d466da1",
    "tools/toolchain/packet_clight_dump.py": "d93cc510b147e7cda4a117221a46377c9223baec4ddd2ff6b9fd07a707e05bcb",
    "tools/toolchain/packet_clight_sites.py": "2386156afe54faddc7726a3cacbe3eb8f056f3bf794d9b0b658e35803561c21a",
    "tools/rocq/packet_resources.v": "68df9b573558464fc485ceb531f41d123c39e8bb8a8ac03ed6ca421765bbe440",
}

# The compiler shares source coordinates and full digests across elaboration
# and lowering. The cold-branch producer compares the normalized records.
SESSION_REVISION: Final = "33a470e70bc8e9dbbf469a0fa16fd9be26004662"
SESSION_SOURCES: Final = {
    **CLIGHT_SOURCES,
    "tools/toolchain/__init__.py": "1852f1ccb9e37d8ecc437929d284db29f962b2df661670503592443621ad51bc",
    "tools/toolchain/hashing.py": "32859a5656c16cbd2e577013c108a57a62e67ccd1ffba71f9f5aa1e444601235",
    "tools/toolchain/commit_trace.py": "f3fbaa1d202048189f3d5095427a7b0f3294bffcf9a6cf1c040a5c0aca929441",
    "tools/toolchain/source.py": "b1ea87c9881759f4e5b14c068fe37477243e38fb7612b52b51e4759266efd14e",
    "tools/toolchain/elaborate_protocol.py": "0e8d4304d984692d960238c932d7209638b30e2381c9c3b3f5c563880825fe07",
    "tools/toolchain/elaborate.py": "3c9b8d10d0199a4aa26419eb9a7dd87e6c27b9189ddc4cbe212e0528325de823",
    "tools/toolchain/sync_lowering.py": "206d346e181d48105b8cb7e32072241374784cd1b8140b47759adb28cbcc321d",
    "tools/toolchain/first_slice.py": "344d15e4bfa30d482e9c442d8f009e0538fa11ec90986aa7b73cafe343864c20",
    "tools/toolchain/packet_entry_audit.py": "f68012c74064aeac947fd9ba9956eab8e45cfcf2f932e3d4f556512b4e0426a5",
}


REPRESENTATION_REVISION: Final = "0e19e94150f5d3c7faedb87ffd53b7b3ac5ec619"
REPRESENTATION_SOURCES: Final = {
    **SESSION_SOURCES,
    "tools/toolchain/cli/holdfast_parser.py": "f48525326e7651fcbc10b07efbd0c9488d8a337e41561420a70243210af6c52e",
    "tools/toolchain/packet_clight_nodes.py": "aed8d9ad9fa275e5df815fabe09ef94aec897ec9ac1519f3dafa544f46b0ed13",
    "tools/toolchain/packet_clight_observer.py": "6c0bf8a8e84cfa799446813e4895c060ee68670888e36d27ef8475fb1f0140cb",
    "tools/toolchain/packet_clight_representation.py": "acbbe36940983ae68b90231a7db434d2a649ca96a55c7fd954f17f69e743f448",
    "tools/toolchain/PacketObserver.ml": "a3c8e3ac641ce080b84bfbbac1de5f6a2387fc4f53dfafe2adf211bdbf3c85ce",
    "tools/toolchain/PacketClightMemory.v": "b68f4204df5644dace1a522f1a7bd0a3c0dd3e4d5137f50292327e0d3e476c23",
}

# The schema 2 exporter uses the elaborator's unsigned widths for constants
# and conversion payload slots. The CLI keeps the original qualification
# report and selects the extended client export separately.
NATIVE_V2_SOURCES: Final = {
    **REPRESENTATION_SOURCES,
    "tools/toolchain/cli/holdfast_parser.py": "29bd9b647e41878f1674a69eec2f191e88eacbfc4de868914765c8320f52a2f3",
    "tools/toolchain/elaborate.py": "705e34a3776077a157df69dce6f66713af0e53b61dd09c2dad157757dc0df0f5",
    "tools/toolchain/elaborate_types.py": "bad99c4b2e0e25182f5e0aa981708d71cc812911ea9c36d1d11c83611a7c80f1",
    "tools/toolchain/native_stage0_ir.py": "79dbe3c0b59b0ccdd7eeb786b2dead6b4374d683d1f1a9c43e2cfbbb6dc36af6",
    "tools/toolchain/packet_clight_representation.py": "2b605c7863e5d82f4bda63c23bb15e3483014d678a4cd9a11da54ac0928a83d2",
}


NATIVE_V2_REVISION: Final = "a7980fcfa2b7b06a6508341a07cd735549745c27"
SLOT_SOURCES: Final = {
    **NATIVE_V2_SOURCES,
    "tools/rocq/native_stage0_ir.v": "690972fe70cfb6eab4a30a5764d536da2a878fd664b6f3380ec62315967aedad",
    "tools/rocq/native_slot_check.v": "42f80249c9212cb9e6dd90ebb7e7613a8c4815ed8783fd2780430c364359b10b",
    "tools/toolchain/cli/holdfast_parser.py": "64219242840d7359d4b6443bc4ee5e0cf8acf4fcb800532ecd0ba0037fe6546f",
    "tools/toolchain/elaborate_protocol.py": "dfd687f94bf798aff41b14947c268aba841367658eb45c6265e5c6dd43bd22a0",
    "tools/toolchain/first_slice.py": "51c15f9031ee9695dd026c53e9cf443a8481b9b470484a414bf1df74345980b9",
    "tools/toolchain/native_slot_replay.py": "5b01f6611c2271b9d98972a72c3a4c38ddb4ed7455d6eaa575f52b2f3db7a5ec",
    "tools/toolchain/native_stage0_ir.py": "a89a17a43cda494ae6415b1bb1f11999dd9fb7767fd5e3584f0c13c3294317be",
    "tools/toolchain/packet_clight.py": "895d5ca94d8c251cf457181113cbe487daabb70d7072cdb6c1dc4d71210f5816",
    "tools/toolchain/packet_clight_representation.py": "ceaaf43dc3a5fa58980eec6d410bd94e52bd5394c53762e7aa991de70501ec12",
    "tools/toolchain/parser/lexer.mll": "7107f08bd8fd6822fe2c8f4973dad81c3e46a3b3d7ddcc81d5b0fb1c6d35acb6",
    "tools/toolchain/parser/parser.mly": "8c48d130ded5a8f4cb3ad446a49d7b95ce9a028d3a10e8f02ba90d9096e4476e",
    "tools/toolchain/sync_lowering.py": "3697d3600c5af3f6d1ba3e76fbe453957a7cc5ae28fd4de17919675fd403fd9a",
}


SLOT_REVISION: Final = "1c6dced1f88e725ab3e1389e862a0d96f5ed0b15"
DECISION_SOURCES: Final = {
    **SLOT_SOURCES,
    "tools/rocq/native_stage0_ir.v": "b40d46275a5bf7905814795dff9bcaba63c92d3aaf4f008091bd48eb29e18570",
    "tools/rocq/native_slot_check.v": "5f12cb908a5b08d3d5dd2b6acd3b91944fe73bdfaa73bc5b9678380362339973",
    "tools/toolchain/cli/holdfast_parser.py": "1821b19c2503754e5d3617d49c9609c185bee0a0689dd3e8c7958a1b63055fca",
    "tools/toolchain/freehold_pilot.py": "f3c4ed37a6cd1c9c5429302bf6490538876d3950143770a3e2e7dc01fb6eaf55",
    "tools/toolchain/lowering_inspection.py": "efe617b4be7f8833dd2f212b32771e32afb46d3e9a40d4a4dda09eb989b00c1b",
    "tools/toolchain/native_slot_replay.py": "766b6535a0842addca31d7810d9ab99ab5bdae00d0970c33d8aac3636eb2439d",
    "tools/toolchain/packet_clight_representation.py": "644ab1ecfc8eca5c866222424ac973fe48390424a3e6c3a3c39167d4a6c4633a",
    "tools/toolchain/packet_clight_decision.py": "4c5b1cf5aad38d9f6b20a174348582d946bcc39f3f97f6d8d39facaff7edbd9e",
    "tools/toolchain/PacketDecision.ml": "5fbf4cfd85310e4420229f88b436cd9e32d3d3f9844dc1dd06c57193295d90d8",
    "tools/toolchain/PacketClightDecision.v": "9d062eda70be6119f794302a003d6e5360bbebd88c0ae6e4b473b2b05d070ced",
    "tools/toolchain/sync_lowering.py": "467b37fe47650a0895cde6d7c9f725d2686415c2474d7154f364feb00cec17df",
}


DECISION_REVISION: Final = "f6581d8794380bc5c711f2f1cc46d173d4abd10a"
HEADER_REVISION: Final = "e81775977d77d8dfe36a05e1ec3507ec1404501e"
# This frontend adds locked interface mappings to the provider identity
# and a stable rule identifier to the overlapping-span refusal.
HEADER_SOURCES: Final = {
    **DECISION_SOURCES,
    "examples/copy_service.cases.toml": "f9ca43233e5972b473356c7d388fe11cd3cc340b5864a203c7482fe6e8e19287",
    "tools/toolchain/cli/holdfast_parser.py": "ba0723be5d548d087397418b480a5e802368f877d4e6a2fcb70c3e749db33d87",
    "tools/toolchain/content_mapping.py": "a65249e360bc275f0fb7c3f6df519767d6ecd9cb2e6524e5d69579045ec48b88",
    "tools/toolchain/elaborate.py": "476c51dfa0b1dd3818ab24129b0881e33a031f498267d35b5dfbfb67b04f9bdc",
    "tools/toolchain/elaborate_protocol.py": "13e940b07ddf908f5e2900ad1adae1b0c60ac434a4eb4873468c5b928ee65989",
    "tools/toolchain/elaborate_types.py": "9448a497626a9a1041fe5072adddc68bb336f3efbc23316349c67647e0f5fd28",
    "tools/toolchain/freehold_inputs.py": "67e6426185310135c48a8b3a996a925d69d83084d96a77c4a935909d51f6c8fd",
    "tools/toolchain/freehold_pilot.py": "ce2386ee4a87be05327b181b21f21b8829bc7f59a9f63f54ed20029506183002",
    "tools/toolchain/lowering_inspection.py": "b3b7fbfcfa1140ec45631654a7d810e9b2312d3eb3617f05639c90ccb96b87c7",
    "tools/toolchain/package_cases.py": "945b03aacac7dedfb3ced3455e03f916b1741c07b195b624e1ceb1553204d352",
    "tools/toolchain/packages.py": "a0bdd949963ffeff8a511f47fc68e789b8721d556d5ff82a0eadbd4c11fe481f",
    "tools/toolchain/packet_clight_representation.py": "730cdeccf1b41144ba14c030cb804eee7b4701800d2fd03f603590a1f5fe9409",
    "tools/toolchain/PacketClightHeader.v": "c3c80ca48e748fab2ebae233b9e59fac4ba5b581e5aefd4f63805eed9f58a416",
    "tools/toolchain/PacketHeader.ml": "7ee0ffb65b20cee87f1225f452aaf14599a926c593d073db7c38e9b6c133ae1c",
    "tools/toolchain/packet_clight_header.py": "15bc7665314d8162d371c7aa531c3e1b02ba2e7e0c630ab4ba79ef7eaad91195",
    "tools/toolchain/parser/parser.mly": "a9c5669f51c472b7a9ab9a5de49a89ee1f65814eabfae57a7d47fc95af64a5d9",
    "tools/toolchain/sync_lowering.py": "0099d8fa912e080569fc02850dc7cbe580627ea993b829a00c6af38c2b5b8b42",
}


REJECTION_REVISION: Final = "6827a59de6c295dd482bc2d6aa88491483f04b48"
# The framing and rejection observers, protected result stores and native
# projections share the same two authored clients and proof inputs.
REJECTION_SOURCES: Final = {
    **HEADER_SOURCES,
    "tools/rocq/native_packet.v": "cecda409567d9d67128e1db1363fb65ce42b0e4a83bf277d9f268ed99d73c380",
    "tools/rocq/native_payload.v": "bcb9f2571117f5a3bc795fb29b2a127673f1f2e8e4f66c195de966ca2bc60592",
    "tools/rocq/packet_guarded_resources.v": "18952e7adb509c03020194101cb0a8d29bae4e1dd39241643e9c40b9e611647b",
    "tools/rocq/packet_result_storage.v": "7c0a820948092e7c58d8420f07a6ba38e02160a8da6987ee19eb6be919ff9a32",
    "tools/toolchain/PacketClightDisjoint.v": "0cff4d4a87e5b0ffa8d472e3b8748f57d0d50045b9cbd82e03e08fcbb0716e0d",
    "tools/toolchain/PacketClightFill.v": "8550ce674c416719802c2855cd51075df9f12adb2fd43748755a7085deed633a",
    "tools/toolchain/PacketClightGuards.v": "c902a8174b791553f71cca2d6f88bc8789a957499deff6c1f94b16215ad98765",
    "tools/toolchain/PacketClightHeader.v": "d325c9bfe72ee70e325f78b18257160719c3ef9d9e49ec1d05176b2b763ac768",
    "tools/toolchain/PacketClightLink.v": "5bed32a97e57081d37c450d1f1e46c56f0742f1adb3dcd9eb24a3ee63b65b707",
    "tools/toolchain/PacketClightReject.v": "2de2fe33fdbf4f588602c0569fa2c603001780dfb7a68b371eb408d701dbd860",
    "tools/toolchain/PacketDisjoint.ml": "ca9db2f33f611dee37a465098667887decf29510ad419526a1abeb27723a9fcf",
    "tools/toolchain/PacketFill.ml": "8923b5d6754e9833d546a0ec7ad6e08a2489c2d4420536297413c07001367351",
    "tools/toolchain/PacketHeader.ml": "12d10ff5644acaba182723fb20b4d807d52e9c7d33f79029dc86dcf171fba922",
    "tools/toolchain/PacketReject.ml": "682383d3c500621300ffe1c4c2bfc3ed6f40c1133db4707a73f5f1df78db9fdc",
    "tools/toolchain/cli/holdfast_parser.py": "265ff1994bba0d3055e8a2e94524c7f6e2952169464868a0efc0b469e53846df",
    "tools/toolchain/elaborate.py": "11c15ec097629724fbaacc94d06395363c42f6bd284d9934c09e7e7f878d5ddd",
    "tools/toolchain/freehold_handoff.py": "4cb8f271d26bbca4fc1ff5a51a238e09a0e36fe003e306943661a03d84f0e8bf",
    "tools/toolchain/native_packet_replay.py": "d1a1d68575ae06fadb0c4ae67f342a049278d5ea68bc9201730d5a77b7494000",
    "tools/toolchain/native_payload_replay.py": "1d78bd9c35121cba206ba52f04e026fc56335e558dee3aeaea96d6dd32d34041",
    "tools/toolchain/packet_clight_binding.py": "af8ce9bfb4b73cb9f645c90917e10f12c963e36bbc03f1c47bad84bba5fbb1bb",
    "tools/toolchain/packet_clight_disjoint.py": "f81e30b288e9148a58ebb0d4b52611a4738b3da4399a99cfc396e04e554e21cd",
    "tools/toolchain/packet_clight_fill.py": "e028015b7be548a6c6fe7edfe7a772b0e79b5f0b22d49a8164eed2450cdb230a",
    "tools/toolchain/packet_clight_guards.py": "97b10f652fad577affc8efb9549570d8dff1966ccf8db3704ea70253df5f9e88",
    "tools/toolchain/packet_clight_reject.py": "d84773f64dea53ef7aefaee2076b0b152c69a7a8e6755f9c2424fd2aab649237",
    "tools/toolchain/packet_clight_representation.py": "c7dab62df81b760e35a24526bb2dec400545c4f13e014ac9fe3163b98d913d50",
    "tools/toolchain/packet_entry.py": "efc49c6b3ce6c8f1449ea821a872a6b84e0032073b149002a1f969cd67f8549b",
    "tools/toolchain/packet_entry_audit.py": "c9276c6d334dd297100e83bd510eb3afac6c25ea311b055338be9649a6620311",
    "tools/toolchain/packet_protected.py": "369cd0abaf28fb3b6a948c8d9d6a43e0aa99dfa2e35ac5a0e76bc5bb84bc87bb",
    "tools/toolchain/packet_source_core.py": "1697e872b26e012e739d4d35a5e15715f76c354e6300ff7e7765b6e7f7803bae",
    "tools/toolchain/sync_lowering.py": "d74e68ed87820e322cbbcf95b21a8fa271e83b9f758255d398a109267602e761",
}


COVERAGE_REVISION: Final = "5a307810fc61671992de7f0224fe676b34da3f98"
# The typed operation inventory depends on the observer and the instruction
# selector. Review the indexed lending and package import inputs together.
COVERAGE_SOURCES: Final = {
    **REJECTION_SOURCES,
    "examples/pool_links.hf": "5d064e68da7fdc56d1d72bb7adcacb089fb3537cec99a3905b7ab381070f3b0d",
    "tools/rocq/bounded_pool.v": "90bf0647787e17c050d77f8c3bd2516bdb90ab223baea07a946c6ba39242ac1a",
    "tools/rocq/pool_links.v": "4867348fbbf3651f31529dd80ab0fb41c278188502a0a5746a8e943319f431c4",
    "tools/toolchain/PacketClightCoverage.v": "7f8bc49864a585c5ebf2716fdee0ea5a0f9ad7f2bfed449387eb9e9741c0178c",
    "tools/toolchain/bounded_pool.py": "95ffa54f04a91fdd30cd6372318363d3b77086a5a9db0566572600794cb5854b",
    "tools/toolchain/c11_oracle.py": "5483cc10b19c565d506c0f3b2c027f8d51c09413d349f35268259b73a1c5c769",
    "tools/toolchain/cli/holdfast_parser.py": "089595a1171e825826995563575ea021e4441ad63b7376adbef8e8c8d43ae7a5",
    "tools/toolchain/copy_service_trial.py": "eaf741c756c5e24b457e6dd5711978a03797408be7e39661da4fc923ae27e084",
    "tools/toolchain/elaborate.py": "8bf9f98b48697d91b1f10782d5a02086ae41e7655188488d6700d431c3e2b0d6",
    "tools/toolchain/elaborate_borrows.py": "19d6b43a1fccae57e594fa6a4b9a948374cdba65edb5bbbbec835a049cf498a1",
    "tools/toolchain/elaborate_intrinsics.py": "e786e1d98274d1136fad4d1c1b49ff4722081504fe1e20f3b0dcdcbbc5523539",
    "tools/toolchain/elaborate_proofs.py": "6920ef2ba034348dfe14d8ae6953ae0ddecee94ffc5d8232e20d789858328508",
    "tools/toolchain/elaborate_protocol.py": "719ee13e800d0ff827b40b3800a26bbb50773eb25ea6b9dbab87cf31c5278bbb",
    "tools/toolchain/elaborate_statements.py": "a7135a6927d10f184ea765294d93c0cad49db8dad82ce220f88eee0eef715566",
    "tools/toolchain/elaborate_types.py": "7691d63acbb48b513a99ef14287a760166719c463a304649a8b2eb0f7b8c85ea",
    "tools/toolchain/elaborate_whnf.py": "10476120ff910db91575e3f76f33bfa2684acca8282eda4f8eef26e62a90bd4e",
    "tools/toolchain/import_reads.py": "88aaa316ea2b42c925e4dac3665f97150eab929e234dde4808290bc9d2cdb9a2",
    "tools/toolchain/loans.py": "b46e9e7689b5592494acdaf16fe97a5d0a20d266688b9f1e32483c5cfb91267e",
    "tools/toolchain/packet_clight_coverage.py": "552e502faecb0121dc79b8560b7ac9f278108d5317686ebb90d57d68ecb9767b",
    "tools/toolchain/packet_clight_representation.py": "a89687411c40af6097c23187fbdcdfc236bd820e3285c99263d6af680434b25f",
    "tools/toolchain/packet_clight_sites.py": "6a8d2de1b6b2b3a0460ed543ca24c4d106c9059c08a28c96560c7e04853369fb",
    "tools/toolchain/parser/parser.mly": "c5c44a1b0a1f702bb7fb141b98ab891b9c97d692254030e965fb90303632e7d0",
    "tools/toolchain/sync_lowering.py": "6856c949e6151eb1343b57ae3183dd0b614b05620b804f796c434eaba0766b38",
}


PACKET_SUCCESS_REVISION: Final = "aa48543fece6fe04ce1ec7507e23d0523fdef050"
# The success path extends the packet proof to byte writes, payload copy and
# result publication. Keep its proof and observation sources with the same
# checked frontend, native export and handoff producers.
PACKET_SUCCESS_SOURCES: Final = {
    **COVERAGE_SOURCES,
    "tools/rocq/native_stage0_ir.v": "9f3ae9416d8f42037dd9603b218b880546a6d0e9e7daa6efc4a079b391b9919b",
    "tools/rocq/packet_span_layout.v": "aeaec5d123ca750759cddfea2206a814f89d1834e10411a0146230e3914b7512",
    "tools/toolchain/PacketClightCopy.v": "1ab80d31c58b1a5e489df04cea208019dcc568df1796437717acb2f0d9805c02",
    "tools/toolchain/PacketClightCoverage.v": "a0350792b23ffd6a461a20d3cd28906788ab3db0b1a18cb3481a260cd6f42cc4",
    "tools/toolchain/PacketClightFill.v": "eb8bb8ed93657c7d6605640b78fcca97c41f20b3ddb4743cdf6aba4711379766",
    "tools/toolchain/PacketClightGuards.v": "20d595f559943860dca87dfe4d1321c38032e33c177fd2e19c8d817db798a441",
    "tools/toolchain/PacketClightHeader.v": "30224f329f2adf94c5e31dd6ee40c6e0642fcbe93a6e45f2bc86cc1b4ffe6aca",
    "tools/toolchain/PacketClightPublish.v": "16733be280814b19c0ec89a1ed1b8c5a36ae4cf9748b68d577d7eb1e6eaf898b",
    "tools/toolchain/PacketClightWrite.v": "c49d0a3f17cff75f8428e452f2fb33682d42403b81f4659954d257cbbebc0559",
    "tools/toolchain/PacketFill.ml": "4af814f775156e97037e0da23d349f7acbd564f66910af9f6efbcc352f9423d8",
    "tools/toolchain/PacketReject.ml": "67c0966d946d7009ea41c644158e893909945422a265480bb248ad2bb5e48085",
    "tools/toolchain/__init__.py": "f14fef61105551cc33ea75571d218b3e1e621fcb8295e39fb6832b4c3cfa9668",
    "tools/toolchain/arena_systems_trial.py": "9bf10cdf45cacf829e260258c876bd2fad18cda6402e4049487888176fb38e7c",
    "tools/toolchain/assurance_presets.py": "b46f5deb30b61e99a4482068927664789d9f4158bae615d874d7cc1c4dcf3847",
    "tools/toolchain/bounded_pool.py": "cf5c5c8f6f24a6498bea54505eb5a832d897f77f07ecfb2417897155cdb71461",
    "tools/toolchain/cli/holdfast_parser.py": "0fb67f4a481c00c386c69647f86817d03816329e71c48b0c6c2eeaa9a8dd7b1c",
    "tools/toolchain/copy_service_trial.py": "e45ddfdfba040ca6de08bb4264fc83705134ea7df39c3904be8c81128033fc58",
    "tools/toolchain/core_soundness.py": "46ef4bd7d1d41ba0fb0d8ba9063dbd8855a8205534582fac5c35d23e0f122d60",
    "tools/toolchain/elaborate.py": "2d184cb1656520e8559edb377c3cb3da294c89ff638397970d578b78a36824e6",
    "tools/toolchain/elaborate_borrows.py": "17aa1fd51ddc9a7a979c9030c2e7a997899ec9cc81333f8cec0cfd8eff018bfc",
    "tools/toolchain/elaborate_declarations.py": "a92065a8c2f4833a79fb91fa309f09102fc03bb537035db92027a4125202e2d8",
    "tools/toolchain/elaborate_flow_lints.py": "5f2cc88d99439f8f14bd42401eefdd450c056bc6f975f500311322035e3c4632",
    "tools/toolchain/elaborate_intrinsics.py": "f05c7228345b8a50766cd09c79a365beac22d133b45edb7f6dd497555b79f890",
    "tools/toolchain/elaborate_pairs.py": "89f1e76347b069ea5e4f13367995cc0a8c5f171458281763d3a1adac3dca461f",
    "tools/toolchain/elaborate_patterns.py": "7071cb79d82e1066268300930b7ef31f523d67a96b8c38aaf4345b555d3c75f2",
    "tools/toolchain/elaborate_proofs.py": "7de73cf70970b4d5e3a230a9fcbd505bf32d3a0c48d1b5a9e76d83cf71a818dc",
    "tools/toolchain/elaborate_ranges.py": "1d866df420cc39178f6dca699e0ddafa615325b83866f157affc7798398ce888",
    "tools/toolchain/elaborate_solver.py": "21f793e672b5cedbc7202e7483ed8a2273651d4f715dcb0f0fe8282f3892991a",
    "tools/toolchain/elaborate_statements.py": "e7735bac073d93d7620febad5a78a926bff606d2aeee5ed00b447487c2aea557",
    "tools/toolchain/elaborate_strings.py": "43ae859bde3b578fde3e9de30bbc3c8c016dcc6218ba5474dbb20bc31c2fb56a",
    "tools/toolchain/elaborate_types.py": "3d13f1c100449d30980abb83ed2b9c04350ee9dac73a968eb63a9a3313394298",
    "tools/toolchain/elaborate_whnf.py": "99fa5575bc433cd28df9e5c99d22fd591d833d23529963c11abcd3c66eea8a52",
    "tools/toolchain/extension_clients.py": "e970dd99a6a46b632d60c999b8474ca6a673422ed087edff6686e5fcacc60e0f",
    "tools/toolchain/first_slice.py": "dd4fb3b79d7d062204d801fadcb8b98e4e1bd6d18ad5cd189717b7455c67d943",
    "tools/toolchain/handler_laws.py": "1ae69c23ddd43fb707528e7b09d35ff6c6d970fe0f3e7026798edde238b038d7",
    "tools/toolchain/hashing.py": "2dfd8149abc8dae56dc5c51f4ac1be0951862e09b49f1ada28b6320dfbbb11cc",
    "tools/toolchain/loans.py": "28056a986646a9000757e58f9cd38118e50db1b618721ca9460aadec4655d85f",
    "tools/toolchain/mutation_laws.py": "e50112c90e80beba217f9e6206ea1355f56fc9ce2b743ede3c48dc1b910e4071",
    "tools/toolchain/native_packet_replay.py": "3919dcca785061f1537d04ab4a421903acadde26ea22ef92dafbbfa57986464e",
    "tools/toolchain/native_payload_replay.py": "4f801b2b411b2dc5982677614c6895962a74c107c96d6e472ff065e1634094b0",
    "tools/toolchain/native_slot_replay.py": "f12b30957c61c496a77a4984d813979fcccb10fef3eae00375f46cbc8d7e948c",
    "tools/toolchain/native_stage0_ir.py": "df497f0cae90c4b9775439ed7e42e700c2eb3f6e6bd132a88577f0e75df56dd2",
    "tools/toolchain/opaque_loan_trial.py": "7268e023399d14de52edc52ef225c9bd37ee5f37a886ef072b57b1b12c38cfb4",
    "tools/toolchain/package_evidence.py": "bb073829184cabca8418aa438bacf7fed3c7be5a485a4960aed6d3b45d938dd6",
    "tools/toolchain/packet_clight_binding.py": "f2f31bd92b2af86fae513400a5ef5e05936566707495372ddfa252010be9e34e",
    "tools/toolchain/packet_clight_copy.py": "bd6318ab4f6dfbda14293e35729190d574c620a6b950048e83efdaeeb4c0090f",
    "tools/toolchain/packet_clight_coverage.py": "d2623be5058b238d32179cea2d1a42a86496ae6a75ea909eb583d57b359a4d86",
    "tools/toolchain/packet_clight_fill.py": "60afc33946b9c531b8f548a86143177cabca0d2bda2884c68678a8acacfb8023",
    "tools/toolchain/packet_clight_publish.py": "7a7047aa6c8224633bbb30fa53f378529e4ccd879936d06bccac3248cc77b053",
    "tools/toolchain/packet_clight_representation.py": "d4c8a936d32df2e3f4d8e810358ee0075d11a911ca235683cc197250cbf6c6cb",
    "tools/toolchain/packet_clight_write.py": "bf87174ba52476baefdd3ec48c303a6dd2433a5551f0ed87bc30542faa24b6e1",
    "tools/toolchain/packet_entry_audit.py": "7886a37f9aeab30927fd809595e6437f11f20fb37f26cebbfafc0b29e215db37",
    "tools/toolchain/proof_harness.py": "4c44068fbee27f6a7e54141260f76521d9cf4e46f270bf56e8c13385c759208e",
    "tools/toolchain/relational_ifc.py": "8e7e7b63873fc74ca6b07f974f17af07efe84e80b140c5c5662df993ccddf35b",
    "tools/toolchain/release_closure.py": "7730555413bbc5d0217d0598ed115fdcd3cca3634b86d15e36ba07cf64a0e327",
    "tools/toolchain/release_effects.py": "81cecb8e3d8d1925f6f927e5bdb6544b3c95fce48d78fdb698e7660bcf46580d",
    "tools/toolchain/runtime_ownership.py": "f5d571b1ab82551d2d0ac0b74af6412dbf6f6816e024f85c39444a89b8eeac15",
    "tools/toolchain/runtime_primitives.py": "e4979f866b7bf8718ec81feddefa6be5f08ed4bbd6ef60262db92dc6dc3272bf",
    "tools/toolchain/secret_tag_trial.py": "8a81650b81a90e48d1b61e0ce599e5ed5a84b0557fd2c923429abe2a3a621246",
    "tools/toolchain/smt_trial.py": "0a29edf653790d77d839cb434380042462ccd68b147fe47bf374ae7aa6a29cc1",
    "tools/toolchain/source.py": "edc931c73be8eb01de555c88e6be659a7293602ef9c155f5f7410e1e43210db2",
    "tools/toolchain/sync_lowering.py": "920805896bc64f6cc5c100a55d774ca64d3e5cac78f0ada505626de6a9e5cd5c",
    "tools/toolchain/two_phase_lowering.py": "97bd4d52b0505eb1d15345c1ae8b7701f7a7430db774c9695163502254724593",
}


PACKET_INSTANCE_REVISION: Final = "36bfa917324e3dab62120d51f4c0c2745f001fac"

# Bind the protected histories, specialized Clight semantics and service
# proof to the same producer closure as the handoff and native exports.
PACKET_INSTANCE_SOURCES: Final = {
    **PACKET_SUCCESS_SOURCES,
    "tools/rocq/native_service.v": "6d176c6e70de522847ced67e8e2e59d97bc67e9b2d7cad5fc1098883962a60e1",
    "tools/rocq/native_service_copy.v": "1b2e345cffdfe06b5a16b084061539803e6466be1cc81bca60c8b26a81b6ae3a",
    "tools/rocq/native_service_execution.v": "5a8d460cc63620893db5b1fd7691108549f458863ef0f82d757b42144bb1132b",
    "tools/rocq/native_service_guards.v": "5e8dda7c9685d6322b9122a96160b8ab8031268c37f9ef88eb42f2ae48ee0b30",
    "tools/rocq/native_service_queue.v": "a2060da87b54364966c932dd988d8f2eb521e926dd89bbde3c81592c75ff221b",
    "tools/rocq/native_stage0_opt.v": "d4601da63055a36bb1b6733012789c64d269de68ddb2fe8d60d3bf79935586a3",
    "tools/rocq/native_stage0_opt_clients.v": "a24e844c804f19f82c88008e379d9e8c1fbe3e3c9bef8eee12271d329434daf9",
    "tools/rocq/packet_history.v": "db7047616c25cc805b4e931f468f8cc5f923e839ff4faf441e92b415d3d813fc",
    "tools/rocq/packet_history_claim.v": "184c42df6feb7369018e26723c27a482abe8eb019cc88bdcafab66b24d924d29",
    "tools/rocq/packet_history_review.v": "cb8a16e69a9bf9d90f89a8789c92d583049c139013a8ee192db8dfd57757ce95",
    "tools/toolchain/PacketClightCoverage.v": "24d0bb33a45769763c286e7e6510515c64807900647818c97ddf0a4ea0dd8c3d",
    "tools/toolchain/PacketClightEntry.v": "5adc80405cebf86b8ebf781b19fe312dd1d753429483499810ed635bdd8d6c23",
    "tools/toolchain/PacketClightInstance.v": "cb5798cff5376696deb0905cd96652f66d4fc76255c190da000157aea58c1c2f",
    "tools/toolchain/PacketClightOperations.v": "da9629ef84c1c7ab1b0141fd143604d67fcf01b20fa37855d319c23be84884ad",
    "tools/toolchain/PacketClightProgram.v": "3ded977c1782c24945367f15ff629a1a4e01be0ef7997a4e8bf4c9a27f353f79",
    "tools/toolchain/PacketClightRealization.v": "90c4a2d46277fa74ee90e817d07d79bbceb022edb6ef15efc6b7ab20f94041f0",
    "tools/toolchain/PacketProgram.ml": "eed9365e19a2dc4730865d3a1694480e31fc664d7db4640965a763dfa82104cf",
    "tools/toolchain/arena_systems_trial.py": "c2bb204b4a04d7170b2515297b6f1539ae3acd1ca3dd9634edae1bb55674649f",
    "tools/toolchain/bounded_pool.py": "cb90e00c2cc98240b455941b3e4fe4e2fe55dfff32a52705e6099cc3c7117dc0",
    "tools/toolchain/cli/holdfast_parser.py": "44a03ddbcbb2a15e1f8fe608ff1a53181a26d6b4d1e98fd044fe6ffd57316bcd",
    "tools/toolchain/copy_live_id_binding.py": "09e80468a8ac5e750bb29d1f70567ee1a2f521bf6c69c1f6c5283a743853caa5",
    "tools/toolchain/elaborate.py": "a8c08e1588b7c0a9f7fb14e2da837065bad239528a8ad5abc486a7af6e18680c",
    "tools/toolchain/elaborate_declarations.py": "d7c1b3d040e34f96435a2303bbf64bbb0cb8b3ae1370f0ec7377086a9e3c1e08",
    "tools/toolchain/elaborate_patterns.py": "d358a83671302309a4f6dd12e4c3aa715c9095daff5107dbae0e5be121ce3a5c",
    "tools/toolchain/elaborate_proofs.py": "5e8f48458b12916f8dd3737e0a7a4485bb963a928ee07d161767ec27fcf7fdce",
    "tools/toolchain/elaborate_solver.py": "58388aa5f7ef2f43f55e592b972cfc384b1c3a5e0b1ab5fe98a715ab3566bc29",
    "tools/toolchain/elaborate_statements.py": "40f9375f88165dcca6fc6221930635e24d79aaa8ca6ef16f9a85e36020c5fb2f",
    "tools/toolchain/elaborate_whnf.py": "dc198dae13a35579bb1d93aec0808a937fa1837c4857c6ce27c98bb4b77c9fee",
    "tools/toolchain/extension_clients.py": "41b9b483128df5dc894a734822b7e002c0f8831c12bc76413b10149824ef7f47",
    "tools/toolchain/loan_pair_routes.py": "0b24b7a57d8b32c73216c42e69c9f60d317c63cd1a44a27c1c03edfab9fb9145",
    "tools/toolchain/lowering_inspection.py": "5f1fbdc9aefffed32aee0e8659e46b6382964a2f746d97543851739a0a96d198",
    "tools/toolchain/mutation_laws.py": "7cb257ba422d5af61c06fef28eee720d9989b3118b32d6c4912d3444c9d4968f",
    "tools/toolchain/native_packet_replay.py": "b76e9ffbdc36762e0939dd76a014388a0ec160b4fb15b85fa22ed3b528d5b7ad",
    "tools/toolchain/native_service_replay.py": "6f6fe72dd0876faa7c6f64c65f25414f83072fbf80b231d00f2cc693f381234a",
    "tools/toolchain/native_stage0_ir.py": "e6051aaa4d4d07990921566d77fd528b6118be2205878670e18822b1ed16466e",
    "tools/toolchain/native_stage0_opt.py": "6633bc2fc4243d4085d2c450142ed3054a018b22c9d345f270c45249165b0240",
    "tools/toolchain/native_stage0_opt_replay.py": "cef12921f56bde0193955dfe0bb9c69d9416d700c36b7f09940f8125b3e881bd",
    "tools/toolchain/opaque_loan_trial.py": "d37265d10b2c0d22ee780bc8651c85104c66a7c2e4d248e12694ca55b33eeb38",
    "tools/toolchain/packet_clight.py": "b2421493455912432d11d3f56fbd3f25d15f9d04344fc8c02eb4477712bb0978",
    "tools/toolchain/packet_clight_fill.py": "7d92741d45f207a4e2eeaad622d160d1d1002771ace1290f160ef63aa82469ac",
    "tools/toolchain/packet_clight_guards.py": "d4e6a5a7f5e89d26f2a4f4adbecf979f1cbd4097d540444102e55454997b9f44",
    "tools/toolchain/packet_clight_instance.py": "e4b815222b249af5ce21c1d7e4dd213bdf7079d6c6defbab8556b08c6eb123c2",
    "tools/toolchain/packet_clight_program.py": "1583b7de49c8a24ca3e4b53eb716fe53d4936233a5ef2498ad3abbd2d0af051d",
    "tools/toolchain/packet_clight_representation.py": "accf44005aa2709c8dc54ef702354cb4ae530554aa3656e5f56ba038b4e9b270",
    "tools/toolchain/packet_entry_audit.py": "df5524f26222c3c6a380acb2d5bd275a26c990c2cebcc2353672ad0222163df6",
    "tools/toolchain/packet_history.py": "ca5dcd4b4e28b93de846aa13c931304acbc7b100ae5a0770cbaae5f5238df000",
    "tools/toolchain/packet_machine.py": "6bc79d71672fbf764b41f80a52915623b5081ac58d7fa3188bfb2d376f3f3bed",
    "tools/toolchain/packet_protected.py": "56f8e26d1cd1ebb0348418146488eb4223c4ab703046c2c762fe89c971b8b323",
    "tools/toolchain/proof_harness.py": "b106d87e527b9ab599207fe0868e8f0903308319e8f948305f3ae1a7d0fd0dfd",
    "tools/toolchain/proofenv.py": "e8acc3abeb8f34984e57c71565c6cbddcfe934b4921c74fa5e69841297b26ef1",
    "tools/toolchain/release_closure.py": "e301afb5bac87abdead4b7aeb81bd7687109aa8020fac8ff1f73846378b07925",
    "tools/toolchain/release_effects.py": "eb1678e5b8494ae803051484f52722d1b97bfc4aeaa6dcee0355c8359c26d491",
    "tools/toolchain/smt_trial.py": "0d8339cd60300f3e4571d7c816604afd6700fb411f87c44641c7ed5c1cbd15e2",
    "tools/toolchain/solver_ledger.py": "1347eba422255cdacfc97353bd1020007cccd2911e2193787bd55aa9a8f96b03",
    "tools/toolchain/sync_lowering.py": "ef5a5b45669b85a686df0a8c09d21490034a5cd35817bd2e738aa1f82e597bb3",
    "tools/toolchain/two_phase_lowering.py": "fab018049f589096ac8260b2e41bea6d5f3f8d54d5be66ac6f066f188068511c",
}


PACKET_EXECUTION_REVISION: Final = "c010e0bda406c413f9c37d86075900be1d0b8254"

# Review the instruction, frame and reader laws together with the native
# parser, both Stage 0 projections and the service observation driver.
PACKET_EXECUTION_SOURCES: Final = {
    **PACKET_INSTANCE_SOURCES,
    "examples/pool_links.hf": "88ce54fa5ed7d26fc434dfdbf8f763868e4e0a9ea8255142f83e513404845a64",
    "tools/pyproject.toml": "931b671816fba1f28c1dc5fc06726bb33a95322f9418586559803413c640331c",
    "tools/rocq/mutation_cell_laws.v": "114a922f8468707ed16828a0f245e99fd19039b563dd46c1bc8394dc79e9f9b5",
    "tools/rocq/native_service_history.v": "4a976140aea39a1090ee1e7a19d26b79a7e81e738547bb320ec9ce815a07c73d",
    "tools/rocq/native_stage0_authority.v": "90b8312fb519a3bfaac0b35ff00778ca1f88a78294de2b65cc3916ed3974fdd9",
    "tools/rocq/native_stage0_export.v": "c02c371de6d40130e3d2869ac267703cc70190fc4aa93ad190e3cb03764a5f4e",
    "tools/rocq/native_stage0_frames.v": "d98782ab0670dfa343a98df44a60550020450cb6a86f8594222802f75abd104f",
    "tools/rocq/native_stage0_opt_trace.v": "2ca47199b7f6c128caaa25a457d5605b2e0721bc4e339951949cbd907c3d0cf3",
    "tools/rocq/native_stage0_packet_helpers.v": "9cc95caf2f7471b428418daa11604e979914d217fefa43a5252e6e1a77939281",
    "tools/rocq/native_stage0_projection.v": "0ced7027184693057bfbbd5e6208929309b505de2763cb98c6d39e2dac62f801",
    "tools/rocq/native_stage0_trace.v": "31e85e138c35f042c83a488adaf415a19e7147b056d73457d58f630a3ba2e058",
    "tools/rocq/packet_caller_projection.v": "49624a9e507127d41203c0c194ecc377ef6f514fcd28ccaed45ded4e650581cc",
    "tools/rocq/packet_caller_switch.v": "c788b6d13aeea4c7b9256c35f71116fb086482fb5da93241bc92ed32b0ea7124",
    "tools/rocq/packet_caller_words.v": "9983239cd191eac0da1212e5b96ce683adeb2f9e4141c413a6ccd1a5685c2b9d",
    "tools/rocq/packet_consumer.v": "c0b1e5151e4b208d1ee24d30ea608752baf687ee15ac467552d09a4026c90dc5",
    "tools/rocq/packet_context.v": "230a728f5afca81b0d2f5c9492bfcd6492b59e0d02dda8c595dca25e85ebd6d2",
    "tools/rocq/packet_context_review.v": "21b7e83604ba69e8aab82d7b4fbc9dd500a259174a1fdf13ce0444199cf71cec",
    "tools/rocq/packet_context_roots.v": "6b81e44239bd0a1c2e89d56f398fe5f4fa2ab82ffc9ea70df48e99e8f87a4aa5",
    "tools/rocq/packet_dispatch.v": "e5cfb81ab46d3d004642a189a48c402c0cf93dc2c7f724473aa2beab28f759e9",
    "tools/rocq/packet_execution.v": "cfaa85cb37f412b98ca391a776cb0f342605c2d0f867c849a3754dc17b4969db",
    "tools/rocq/packet_footprint.v": "d00b54000049813f1b7498f85ac1e80c747e182a482a433c2f50ef0df71a320d",
    "tools/rocq/packet_frame_alias.v": "d66d8078af874e80045b5262c2082c3ea9f795a3b5f48cad474f47f0ee632f90",
    "tools/rocq/packet_frame_bound.v": "47d26ba05194d55a8a76db71fc6fdc5fa2ca2d66176ee35c9ccd009288a59357",
    "tools/rocq/packet_frame_entry.v": "2791c3ce7237ee59e413fb51fdb93bcdf8b16f64b1962b2cc3af4c831ca419a4",
    "tools/rocq/packet_frame_integrity.v": "7fe43e82831665c0998b4eb31804b46052dd837e508ddac5ca6b94d5f0a9d73f",
    "tools/rocq/packet_frame_paths.v": "17cccfa397d0b4901b9d8d6ec5d7f028d19c13cfbea92f40ed11e80fa6133317",
    "tools/rocq/packet_guard_words.v": "c9204682e44de3530fa7804b9781a269812c6ef18144ab1ac005129b2e96f4d0",
    "tools/rocq/packet_history.v": "96703e43e17606f7e3010a4a04aca482e194d1a070af7566384be9e9fbb1a2d1",
    "tools/rocq/packet_history_claim.v": "a722e237355d2ece7144ceb7bf533d9dc39acd9423026eb6494b01c5db811f38",
    "tools/rocq/packet_image_flow.v": "710635d170d365cc3d33e35a9421687c6a1455d1385a0841877aa61ccbf2fe4d",
    "tools/rocq/packet_interruption.v": "db909b781d30cb3112776eab17baac77a4bc4dcde5dfa62c8a06544705371d5c",
    "tools/rocq/packet_owner.v": "1f929621753401d0cf9c13187a46cddd1cbcdea970dee5feb12f6d5a9864088d",
    "tools/rocq/packet_privacy.v": "c5355bf17b796a4fb1a9fef1351c2a9961c7f895bb823e24d80d3fa98fcbe0a3",
    "tools/rocq/packet_publication.v": "a6920329dd2cfcdac635e6a9358af15b7e011e6edf4e841aef8d68e16ce9b8f4",
    "tools/rocq/packet_publication_review.v": "c23bbf94194fa4a711360ba6b4b3ac8528e38427484f6c13af989c8f3e706f82",
    "tools/rocq/packet_readers.v": "6feca266b80fedca965edd39e1c14fd5515e864c29df9f96c39507e5aeda1b5a",
    "tools/rocq/packet_reentry.v": "de948efa1e75ade8fd9c17e8bdb4902a630a6bd0e026c31687e628ceea38dacf",
    "tools/rocq/packet_registers.v": "11f30602ed8c418b16efd49dfdc086e95fce418a9d0f0b4ca2e192d9afcf8bbc",
    "tools/rocq/packet_residue.v": "0a87a8bf57479da3c14407ec467a69c8c462e924fa710687a5f16135be269e66",
    "tools/rocq/packet_revocation.v": "ddc905eb3ec01ff7ec82fa030e1a09ee87eed15606f029ee7691bd9f3f9abc32",
    "tools/rocq/packet_scratch.v": "b7e8719befd101e0e7c0b891908c715e7e3256f3d62a7fcf745258c3c797e86b",
    "tools/rocq/packet_scrub.v": "6a3d6914739199b9a66fe93fdaac68422872b22e1d46652861122d864caf3ead",
    "tools/rocq/packet_session.v": "fb42c4c38e8be4adf9bf8dbce53cd84d897ce7d223f378113529545d66d577fc",
    "tools/rocq/packet_steps.v": "7771d2c0aca3a476e5cb7c9333fe703e4bac303f58e7e17e4fc7749863f8575a",
    "tools/rocq/packet_switcher.v": "b2fe60243a57a0ba5d379f5ad6a75f2ba78e4b71b8899b64cce2f25b579c2e76",
    "tools/rocq/packet_switcher_review.v": "6cc4d567d45fe7519d233e24a6ad3b63dfdc15516ef0407bdef4197b016ad94e",
    "tools/rocq/packet_view.v": "4c1206332920590f5554af9468b126060009820e52719fced63ccc50488c7d2e",
    "tools/rocq/pool_lifetime.v": "a7300f94549509465c14a6fdcdd5b92a9aad226c2627cfa3dcdf572164dce612",
    "tools/run.py": "383ed63d5d4fc366f002a0490017a80f3b53df59d7a89856507e7d20c970f653",
    "tools/toolchain/GradedByte.v": "1f6dced0237390f9756bb28837b0cd929c455d67b15fc95208b68a187311ad0b",
    "tools/toolchain/PoolBinding.v": "4c7035974c2840ead82a623fff268ce3ce8eb1dfe28da2a2b777848013928178",
    "tools/toolchain/arena_systems_trial.py": "4f9570469cfeee3c7b20d2f81e5b1b97cf85838076fc4436b8922edbc851f62a",
    "tools/toolchain/bounded_pool.py": "10d539351c3fabc45d2e54033ca93008e069c15ec43c3ae82945d36b38b6085b",
    "tools/toolchain/cli/holdfast_parser.py": "8840b73d46fc02fbc75fa7b9a89f71387631bf4fe0c983ee549ea8aeaeaf8d82",
    "tools/toolchain/commands.py": "4fb31c7547279fdf0f13b1ab818aa33604960c0f07f416faf2695e0d07494eec",
    "tools/toolchain/elaborate_proofs.py": "e236caa94f84ce14962bec5ea00b00b732d6eea954df23939fe8c07fe4743f9e",
    "tools/toolchain/first_slice.py": "cb4dfed7e6e5255c3ca97e5bfdcb0f9871c41211c7b3f4469aadf0e3a6c558a1",
    "tools/toolchain/freehold_handoff.py": "0c1282d8a5d51ca7590336ae0f0a676d32d739d378528d0a886ca26328f5e4d7",
    "tools/toolchain/freehold_pilot.py": "b7e525966014c65c0faeb6f62877e023324746f5d73f11f9adbeb9f1ed3582de",
    "tools/toolchain/graded_core_closure.py": "b58c3ab6e762205436f8def71c404b14064ff5f48c62ac199199ad4fc335d82e",
    "tools/toolchain/math_inspection.py": "ed637864a63eb789605c11870c9424c5a057828e1815183de096d547abbc2339",
    "tools/toolchain/mutation_laws.py": "8f3aa38fb0a865ee68b15f20ebc19ad98a1815fbb4662958869091185c8eb7da",
    "tools/toolchain/native_packet_replay.py": "1b4ac13171ff61d960e474636e5d3952f3e2768b31755c52b018fabe4795f10e",
    "tools/toolchain/native_runtime.py": "27fb07a6897fcf87a20d8228a2eb291230141ddd0f680d8bd831e562f541967c",
    "tools/toolchain/native_service_driver.ml": "85d8420e0590d016cd79c9c56debecec9fdd3e4e1d907f5fa0269c2265758ad8",
    "tools/toolchain/native_service_observations.py": "0a91d8062ef6ad78d12b40dfbe6cd723af403c988e744f023cf6d394bb1cd839",
    "tools/toolchain/native_service_replay.py": "2cb78a3386a8ec28a9af404991a4d718cc81c451b9cec8a011580cc5c45a9c73",
    "tools/toolchain/native_stage0_frames.py": "a70b05d0ce050d52f26eaef7d4fcaa95fef9c583f7af1c510475623a49b74e69",
    "tools/toolchain/native_stage0_opt.py": "ba85100d44277eeb8c5fc3c4ce8f0b93fab65780d9c6475492259250f81e800d",
    "tools/toolchain/native_stage0_opt_replay.py": "3b31c221ca5da5e4a5a9e880dba3a1fc876239b8dd38fcb730f93d7740077c34",
    "tools/toolchain/native_stage0_projection.py": "fd48657038e6fa9533d187cd23f22f3e5c001079369b94c98fd132e5a38410ab",
    "tools/toolchain/packages.py": "342097ec36f0a058a2e3d2b841525112f2ad373a3113ffb7eb3f11d4ce6a071b",
    "tools/toolchain/packet_bundle.py": "21252b70d33cf07049bc29f1ccf95432899823e5549460826fefea0d889d7d5b",
    "tools/toolchain/packet_caller_words.py": "84d21961681f8e7b4a3fc946db19658f95e2fee838656bb7c6d2e54a3987ebd1",
    "tools/toolchain/packet_clight_caller.py": "c62e548a125b3128ff9cbe5ac4a9b8f6ddd73a220b7af2d99c715f5d6b1d4e8d",
    "tools/toolchain/packet_clight_loop.py": "857810c7a16d2f7ff813d53aa1c88f4811f5d54f248ccd648f1bc956a0151366",
    "tools/toolchain/packet_clight_reader.py": "468808ec1639014d1b1c3c548b02415937f908c230d896982a62fa190d54a4c9",
    "tools/toolchain/packet_costs.py": "b49bf9fee5b94cabcd575ebc9e5d74bfdc6d9646ab44f929ebc3d6421f69199d",
    "tools/toolchain/packet_entry_audit.py": "68bacff12fa951c8e88a3f9c277871d8e07c1bb4fa79d97b4ada35de54cbe27c",
    "tools/toolchain/packet_execution.py": "9f91bcc437526d4b5c3e9ea56d3ed8e2212c537d94e7f466732ba25c0aca6514",
    "tools/toolchain/packet_flow.py": "6e30c4b73141bfb2e8f21c267b1b92849fb25c130b9b8b69b4663035d9ea0be1",
    "tools/toolchain/packet_history.py": "7214264660b5534ee3352cd2423f1642983599e5b231e60276b1e40803d3d27a",
    "tools/toolchain/packet_machine.py": "a3ace8f9eca74dd70a5c3e4d9bea38dee422b44d3a121fb2cef7ecda3dc8fa4e",
    "tools/toolchain/packet_protected.py": "514bbfe97f4625073abe0e029c463ef373949295bbc82a80534808d7ca95e328",
    "tools/toolchain/packet_runtime.py": "a4399d99121a660118891f4c5658c4fb5f8281afb549eeae8734590756af1be8",
    "tools/toolchain/packet_trace.py": "06279dd3361fd9fe42da62897a121badb266031e9ba3db0815bed5b74281644a",
    "tools/toolchain/packet_trace_reader.py": "879e98008c708104ba2322b127e38d98db147f7c19167cbf6f016a99d4f1f7d8",
    "tools/toolchain/parser.py": "542a68009ea82150f11be33d4369b5838c7f22f3976a6dcda8e1c82c3c080016",
    "tools/toolchain/solver_ledger.py": "5c1ddba4fe01b0f167a0a44b87e8767fe56afe28aaa1ff38e12bd0280bde0be8",
    "tools/toolchain/toolenv.py": "dca05e994d8f2733e1f0ab3f70e17ce106b052ee6dd37c583d542938523e98f4",
    "tools/uv.lock": "99a8f802a947f8e151d8e520ef7af7d201fc2f6f0d91c793a07379f580e9f58b",
}


SENTRY_REVISION: Final = "b8b4875e126526e77fb014498e35766cf37b828e"

# Review the guard and switch together with the assembler pin, the annotated
# Stage 0 clients, the extracted service evaluator and their proof drivers.
SENTRY_SOURCES: Final = {
    **PACKET_EXECUTION_SOURCES,
    "tools/cheriasm-pin.json": "5de3b7cd5f886a3f308b69fc43bf4be7b1c63732e60ba62bc30f8363e7342e2e",
    "tools/cheriasm/__init__.py": "f9602aa0c2e34f336a039c51a424b9a1b0b3be1bb7a873ca902bdca6369af7b8",
    "tools/cheriasm/__main__.py": "91ac115543cee5654f42b69fee90b4d69db2ba88533f3531447e48723f77762f",
    "tools/cheriasm/asm.py": "8f90288057652c67d66ccc083c21996561cc3d91c54c5f8f1bea4fe8dc5cede9",
    "tools/cheriasm/dialect.py": "6d3cf66c95eeed337bddfb300cdaee879445a6df020f1e90d731116977287b09",
    "tools/cheriasm/image.py": "7fd426852a6efb8adfe06a20f6a67970c10a6381eef5ee8df8c05e0205eaef12",
    "tools/cheriasm/pin.py": "45590fb0f28516645462bf5b6e55f1f6b8afc50eab3822733a21654aa42fbac4",
    "tools/rocq/counter_history.v": "b630d831ad9f492324b690cfb50e49b11b59ed323954eac41438b08ec1b24b72",
    "tools/rocq/counter_publication.v": "a6076f132ee4b8aa1133656a862991faacb429d17c43766a8319b45dee10b020",
    "tools/rocq/counter_word.v": "aa8ac7c43ce39c84e67ade858e1e47eb1d7043f5e39f722bff7fd401df0186fb",
    "tools/rocq/handler_async_laws.v": "1912de1602fbf85dee823cc0c0eb2a3c9ad433ec680c4f1d9341047f41101485",
    "tools/rocq/handler_choice.v": "8f705a90eefbe648c768fa72a30c8c3ae5d4d3cd5b2b24c5aa76fb0d3db67038",
    "tools/rocq/handler_machine.v": "da3fc1b6c81b64287d1ff27618710d45d14fd7a11cf61cf1c295c027632bca24",
    "tools/rocq/handler_progress.v": "450925fc4fd26564bdd33dda0cb4ef4447ace59ec4efbd414302405b5a689216",
    "tools/rocq/native_stage0_authority.v": "823570ce4536b3196f8602de30c5c66661cf57c59ffceedd6bdc84e5e94f2704",
    "tools/rocq/native_stage0_control.v": "ad97d48257859b7ec7453392b0137ff6f22314a44f1c0cf1af041f2ddd29f029",
    "tools/rocq/native_stage0_depth.v": "6adb993227989b0e92576a3fa9919d908ee81062f49ed234cfab2e029c5a9ccc",
    "tools/rocq/native_stage0_entry.v": "23dff0beb9a4b7b627a2d548d1a400455bc9a0db686e9d8dd22bcc2acf25bee5",
    "tools/rocq/native_stage0_erasure.v": "0b3be28276c803eb81008e36d826cd800cd9cb1b8f25b366b2f82bc5c29773f9",
    "tools/rocq/native_stage0_export.v": "0c80df4d4538041281ce529bfbcc3372bc61b66cedf45a2e054054a129a78b13",
    "tools/rocq/native_stage0_guard.v": "1e2f8003f802a265a6ac4f6b8c4b521efdf86f6355cdd5df48b7968b58048315",
    "tools/rocq/packet_consumer.v": "63fa70c63cfe80ae1003dd28bb53b5cf5b185335d65b4421ca691320916fe36c",
    "tools/rocq/packet_guard_execution.v": "380f1880984d618cddd61c8efb6962475bdc5b1934fb592c383891c62905874d",
    "tools/rocq/packet_sentry.v": "a5ec37a55af9227c1d4f63e5515b2573d2de0c380eb5d286a826288bfe475b21",
    "tools/rocq/packet_sentry_switch.v": "123b8cc83d55f4b2fa96bedd6f2dee2ccf51c924fa823c65ead4b2f590f4e50f",
    "tools/rocq/packet_steps.v": "3728ffbd4e1e49265fcab1238188edfdd48d99c2c9d540f630d581a621675de5",
    "tools/rocq/publication_order.v": "4860a239f960ee151c07ed1d0659db5c846932c0bfac09cd023d18e706cdba26",
    "tools/toolchain/asm.py": "aba51db8c254a6aa51b795bba148cd2016b50a7a57ca22a8f2accf07cf675935",
    "tools/toolchain/cli/holdfast_parser.py": "236a57e69a08ac59689c6d7c03d3f6b8163cc720890935651e5f0da18f53db5e",
    "tools/toolchain/compiler_diff.py": "b5fa1e8654964c67d819ca33d6792141504951cf82f9056bc48a859c9ba76dd5",
    "tools/toolchain/counter_probe.py": "f14f8deb08506a433574a7a3cc65c7764b039a8d2a5d1781d432032807e34c41",
    "tools/toolchain/dialect.py": "b9c75816ab0763465e62e4227fbdecf1bed94dbdf329e34201217b0e1b8393a4",
    "tools/toolchain/extension_clients.py": "08098cb04220db5355c2901c05610d8b480bdbe2f55e56fc5959941882099df3",
    "tools/toolchain/first_slice.py": "7e45bf91f3b9dd1c17dc565ce6e4e67b766f22016d9c00506888d457dbacb083",
    "tools/toolchain/handler_certificate.py": "093a0210851f2afa0f67dce4197123f9568f1a9c43214b65498985aad7c1523f",
    "tools/toolchain/handler_choice.py": "8a590c6c2c9a579ecf5acea35c6926447d139e1b47036b4cd1c885949b99764d",
    "tools/toolchain/handler_laws.py": "7188dbced5e5ec9be2e215457a0cfbe85b76ee46c34573d7d3afca536a65affb",
    "tools/toolchain/handler_machine.c": "5d86827411396ef70295510d7a4ad704117194f3a1d5498cb36e362bb87c4a4e",
    "tools/toolchain/handler_native.py": "29a4ae0afc29b2e1b804b44afc26eec774a4db4239e44b082ac0aed86123c852",
    "tools/toolchain/handler_progress.py": "75b017ad7d08053efc49b2c73b6512fd7692a870e687c4a44256fffcea21bf12",
    "tools/toolchain/handler_source.py": "23703a2580393b543832313856b0bb4923095bda0c8719bc182e914ccf29cfc1",
    "tools/toolchain/mutation_laws.py": "3376ecfec7d02b91590f08d68e6d7611f5e05b955d085e0bc3ec308442d0882f",
    "tools/toolchain/native_packet_replay.py": "f7b70d1448b5b8fc154294ad5919136e187cdea2f7e6457f0cabc2a342cab0b3",
    "tools/toolchain/native_service_observations.py": "9458248d3a09f89b25181ac92dedb0d006cdb251e175ee12cbadfa209233340e",
    "tools/toolchain/native_service_replay.py": "96ac913e65b45e8f79b51aadacd97c11dd7a49be632f250c241ee2850201cf32",
    "tools/toolchain/native_stage0_frames.py": "4e4ec872d0e94ffdc6a9c49b1bf1be4cde2ca5d0bbf5e5af2fc85dac863ced12",
    "tools/toolchain/native_stage0_opt.py": "768e26d296e250d8db220eb6304a55bca3a3263107ac59bfc77bbbbb6af2cdf1",
    "tools/toolchain/native_stage0_opt_replay.py": "bfb0d83f2a2215dfb1307c9f6654bcddf5f171267a18838be3fd48e9670e6b69",
    "tools/toolchain/native_stage0_projection.py": "9354fabd644916d2aeae548314faa757bab3816289df8730360c5a2010eceac3",
    "tools/toolchain/packet_entry_audit.py": "86a051f7da74c05cacc6973c3496232645a3f378fd1ab2d125f3ed16d206cf7f",
    "tools/toolchain/packet_execution.py": "2527e42ec2bbffe9c7566e95b29a7d7cce970fd9403391784f5e5f8dd5ceda64",
    "tools/toolchain/packet_flow.py": "61feb9582ca490ce7f00b95a3be5142c14c5875b837d820befd2a0894af5afbf",
    "tools/toolchain/packet_machine.py": "5abdf8324e19b92d70acee6d0b4a0e0d1a7f7130247ffcdd9a956e2f1d718c49",
    "tools/toolchain/release_closure.py": "2c78555818a89110257fef7c111af8296d1cac554bec7e216fd5c14a819bf0a7",
}


ROUNDTRIP_REVISION: Final = "64253b0ca177639fab60051a8e3f04486b571e96"

# The reviewed producer closure includes the loader and its pin. The
# [packet input check](holdfast_q25ba.py#validate_packet_inputs) binds the
# external assembler files separately. Bind the resumed caller, compiler
# passes and every live producer and sibling to the same review.
ROUNDTRIP_SOURCES: Final = {
    **{path: digest for path, digest in SENTRY_SOURCES.items() if not path.startswith("tools/cheriasm/")},
    "tools/cheriasm-pin.json": "56defa9692371f455726a9495eddb050034dd2596566274e4ef9bb5329b2ec18",
    "tools/rocq/counter_checkpoint.v": "0bff33eb78451e20ef8610822d45e6ed660355c118e05e09ed356aa0d1532fa5",
    "tools/rocq/counter_collection.v": "7bb55f2fc3214f7a596de1fb73bd28cb68f051f5220b61a5c8867e92becbd78a",
    "tools/rocq/counter_footprint.v": "62d663e0a0de7b4fbcb5b2690c6680180f44985d0cc0df8b392fd81d1c7cdf5f",
    "tools/rocq/counter_instructions.v": "0a17ea94347d173017adbbce80d4cc12603643c121d9c50290d388ac04e3fdec",
    "tools/rocq/counter_pending.v": "3ec94f8c5d81dafa586f556e996869a977895a9c4e39b4db048eca545e988fac",
    "tools/rocq/counter_receipt.v": "343610b692775c17e52a55a8c8e2cc6230cf0b227cc1aee8ef6927433db6ea02",
    "tools/rocq/handler_delivery.v": "16aabde4e14ebfcd59fa03b713ba3e7585a9078753ce6871e323fada2a9d353e",
    "tools/rocq/handler_reactions.v": "858e98288e5bdb8e15fd5a6146c08d1a84ee41c912af4f0b7191e586e8c66aa9",
    "tools/rocq/handler_request.v": "cd6abeec5b1dcc071940423508963a690878e6e50ddd529771d28de38a3f29ce",
    "tools/rocq/handler_rotation.v": "dcce74e788ccd92a76042d5bf8ea01b14f4d91d5db8fc0e20b3baf36dd659b84",
    "tools/rocq/handler_rounds.v": "0b308f40d955ce4efc8dff6383b215821f01b0e3f1c5f9e0ca70cc90f7551cf2",
    "tools/rocq/handler_scope.v": "c86c72df4081cdd97f02998c6c1819ab327b326340edbda27ebc400038cbccae",
    "tools/rocq/handler_storage.v": "d81030c5549a317a802f18f16cb72eea7e9793947cc8b7f6c35289658030b7be",
    "tools/rocq/native_stage0_inline.v": "73aeaadb178b544f20cee7876af43c06f855848d124ef2449d43de3b8b69abc7",
    "tools/rocq/native_stage0_loops.v": "c4152a36962abc152158b1fb865a83bab0355dfbcd261347865e19192cc4668a",
    "tools/rocq/native_stage0_pipeline.v": "b7965d11af5064aa7d05b3ac650c5f3fe0e98c9ffdd494f61bf28a2d8989264e",
    "tools/rocq/native_stage0_specialize.v": "ba6a6d004ebe00d77e8226224ea829d589c487b363789421f66364136de7213b",
    "tools/rocq/packet_roundtrip.v": "787307a1614346d45504c45462fb93746055d9d82e336bef53afbdfc93f4ffd8",
    "tools/rocq/packet_startup.v": "d990658be33b762d14bad28fc1e86415ed2d2a7361f0dc4cf6ed490575eb5105",
    "tools/run.py": "ecf3f4cd9dda2b16f423a6b0574702d0c4cd2e39343c644392ecef324a65ed42",
    "tools/toolchain/asm.py": "375ad1a563b042894167ea36dd3f304798ea00f51c22fdf4e5743393610ed5c1",
    "tools/toolchain/bounded_pool.py": "2571c034f2d62ff46e44cdd9bb4786963445c58575d8878db96c8b90f3a47b65",
    "tools/toolchain/cheriasm_pin.py": "3ac6b4e966de3ac1d9f2df98affc4b147ac6d9bf3536db4e682a6c132090a4bb",
    "tools/toolchain/cli/holdfast_parser.py": "6922e4c66ea360906e915ff133c9b46676f11c5b991a26f02390c6185fae73a9",
    "tools/toolchain/commands.py": "53f4d4a362a077f1797584b4d17d53fdc7574fc5a57f4a8234c284d8352f9d8e",
    "tools/toolchain/compiler_diff.py": "f8c26d934348780f36afe457b05df33618389c82cf31d2557f00e22aeac6512e",
    "tools/toolchain/core_repair_trial.py": "0f896a0e1094ea4f40fde6349c81ddfc64b4af2cde992d2de062758a14752846",
    "tools/toolchain/core_soundness.py": "ad6d5bd22eac7be3d31d1b7225ea8bd53263aa03fefaac6a20cbdbbd7d04ab2d",
    "tools/toolchain/counter_probe.py": "12adbc24660cad9a36eeb8b68ef72466d756df8866c10b3d6ce60e1136b2fc8a",
    "tools/toolchain/diagnostic_session.py": "3c026abaafa66cd7a739bb9094dcf88a1aefe0bbe194920c46e1202549057ac0",
    "tools/toolchain/dialect.py": "a683c2f55de203d76546155ea0aa3a56c7fb847cc5d500453c8431c27db0ef34",
    "tools/toolchain/first_slice.py": "063a009fb47a104aaeff6f8f6f52d12382830a875057623391faf99f79038a2e",
    "tools/toolchain/freehold_handoff.py": "cf124ba2d6c47d7e4119392290b0002852b80787254f82e7dbaf2cb41e4c87f5",
    "tools/toolchain/graded_lowering_erasure.py": "2043eab2495724b095b9af16b100ecfae254c92d97ce928339f817cb9603ee4b",
    "tools/toolchain/graded_source.py": "1c0838aa2772c9841270bd04e78f3ce0403a287122a8e8d9be22eb9777a9a673",
    "tools/toolchain/handler_laws.py": "6a60e9949686c0181df633394a11c87abce5901e4a700e8e2f1e9b5be422764a",
    "tools/toolchain/handler_request.c": "a57c1f8337d74acf6a6ff3fa1882d228e27c3a74e41da74e8ca94a45bf6538a0",
    "tools/toolchain/handler_request.py": "0a714d5afdf5aa847d4c7306aa4de54d0aa966e6dc621ef83dc9220e0c553734",
    "tools/toolchain/handler_request_native.py": "d1383a84dd0a040c334bf26cacb97dc1f9c0d41ea3e39097c60bb0b1e0cb9442",
    "tools/toolchain/handler_source.py": "dfae415d5a613643d63433538638fc0fd361b7bd967f152b59ddcf0ed498d1c2",
    "tools/toolchain/interface_review.py": "2c235b1a75dd47559d12f180b981d5ca5dce1f73b363c2b0c32a0f62a21ba91d",
    "tools/toolchain/lending_loop_lowering.py": "a238e9d701a0575e7fc86f46609d2c30d0daf313dcec3700577de81d9b6a1106",
    "tools/toolchain/maintenance_rehearsal.py": "533d033dd853016909583a792af8990b8820a581767d88e6c69d2a2814e9dcbf",
    "tools/toolchain/meta_construction.py": "d7bd3db1babb2fed917af3700aecd232c440c304b58f8a9b80b3dc4587f7bd0c",
    "tools/toolchain/meta_descriptors.py": "c797a99f6aa5313a102114617187a338cd58d12e227ca3b312dd0963850c8c1c",
    "tools/toolchain/mutation_laws.py": "e7b9a903653e3b360fd56a78868636f3f1aa3eb6ebd9d368d1219cf597de88ce",
    "tools/toolchain/native_packet_replay.py": "7e595ecc5e765af8939f6439c00392367bd97c89b4a72e1ba8ae54fc74e2f6cf",
    "tools/toolchain/native_payload_replay.py": "7e0f1e1604460aed5b41a7d86badc5eed333375303d1b1f314d1866af9c70ec2",
    "tools/toolchain/native_slot_replay.py": "f07223e027ca81120b895e8506980599ad858ab5ae91d4e9f58df748f240fc73",
    "tools/toolchain/native_stage0_opt.py": "7ecf90f19cbd37d5c0363d9db33d2ddb6c7809d40ad312ae561cf8acef59748a",
    "tools/toolchain/native_stage0_opt_replay.py": "59abb3032c2b420328ed2ef30b2671f2053c0043c74aa3e3b1041b254ca6c967",
    "tools/toolchain/native_stage0_pipeline.py": "c591130cae55c74c38d9771d7e0758012fc57313f20df09d1617449932e980db",
    "tools/toolchain/native_stage0_projection.py": "a336c8442c5e96919db744380de2c026f4c6de9f12946610c63827f57e73526c",
    "tools/toolchain/packet_clight.py": "5633de18640fd0c4dfb1c34fdeae3aa83471f8806e660bbdd7f6b954ab539029",
    "tools/toolchain/packet_clight_representation.py": "f4b0b917024a3981754539216f37172f71d3802892ff1a16e069d59d1c7a11fd",
    "tools/toolchain/packet_entry_audit.py": "99668383480c17655e572909d72fb6cc05c89143b183d14052d450305f83f017",
    "tools/toolchain/packet_execution.py": "e3f71559b4c131e63197a361ec5fb785ef2c321040da31a345bb7ea3734c8605",
    "tools/toolchain/proof_harness.py": "6acee4bcccdf70f20b143071a113904d1efeafb7bc41fc577d3a6bdf7ee4bc17",
    "tools/toolchain/proof_transfer_trial.py": "4cb2420f02477b27b4a94d82470a506a0ec0764a8babdc4902444f2944d39450",
    "tools/toolchain/quotient_transfer.py": "ebc73397f231eaa8f69d2f9b175584cdc0f70d75ffd9c5c555aa43bd702b8568",
    "tools/toolchain/relational_ifc.py": "e0b031006a90c8bb2d453a795dcbf54737331c1573fc33b64625e774367f3ee7",
    "tools/toolchain/release_closure.py": "b0f63f6aa107c61f95e72b2296c4d216613b45e6dd2e141e0decdee6e220bccb",
    "tools/toolchain/smt_trial.py": "2692dc47e71f5daf7d315b75626a47b94c26c7da1d1b42ce7f632d98b31bd041",
    "tools/toolchain/sync_dwarf.py": "c4060399056cd2088bf2782778a2b28fbb4ec5335785b45240199a04996bf453",
    "tools/toolchain/sync_lowering.py": "5ef2363d78a81ab5e183965341e57b7690d61dad3f1cd5dd33308c223bcf4268",
    "tools/toolchain/verification_site.py": "80322a3e98415fdb7a3754c03cef235fff6be91c35fb87c7e66666a2389f91da",
}


HANDOFF_REVISION: Final = "fd5e1735f4cf0bdedf55702de460873c8f197775"

# Reviewed packet callbacks, Stage 0 placement and changed producer dependencies.
HANDOFF_SOURCES: Final = {
    **ROUNDTRIP_SOURCES,
    "tools/cheriasm-pin.json": "714f5d6245b7b8fafaf96ba2b904d6780f351a56280d3820af0d34cad122eae3",
    "tools/rocq/counter_dma.v": "d268826ec28497dc3b427bd302fcf376ddd408fa3006fa546e922faa98d25e5c",
    "tools/rocq/counter_interference.v": "dcdc1e3ee781fa9acfa87cf6145fa224185c531e99f5f28647773ae59117ddd8",
    "tools/rocq/counter_inventory.v": "16ecc095358ed334717cc2760f1680101517b12fdda3bc1336d579360e76b59e",
    "tools/rocq/counter_observation.v": "8e4153675707b8cb2476c05cc1af5587a209da43ede7572a069ed515c17ba70a",
    "tools/rocq/counter_pending.v": "29de7a9e26e04e975a49b2614d2cc52af85a92deb9a94ce34dc93190beceeb4d",
    "tools/rocq/find_byte.v": "072f7151411fb0d87a71eeba2786cbfab4bc7e6279ab08cc9bd09aaaf94a0f4a",
    "tools/rocq/find_byte_blocks.v": "03b48ecd090738dae97d349f53b67ce3538cea112ef96387f8da8b456b069174",
    "tools/rocq/find_byte_device.v": "fe4ec634d336748aa467f0fa6c4c1eb50bc8887432463e0ff49ccc48227d3ef0",
    "tools/rocq/handler_budget.v": "d00d702ffd8c03a4c2eee08c3771a755a4ad3bad4b4e57eddf65bfbc9f12626e",
    "tools/rocq/handler_cadence.v": "615ee1cf2737e31b0bea1c914ffdefedf51a996fa9d5dd620785d46e4bfc046b",
    "tools/rocq/handler_dispatch.v": "2a4598f0b03094facc830f8092b49cd0f2aaa6a2a7eda9e1dc89a35f26e0c2c6",
    "tools/rocq/handler_lease.v": "efcae6862440ebf7e142c533a8670fccbf3a8a5dd5bab4da433b974e3cbaacb3",
    "tools/rocq/handler_restart.v": "38cfa0d74aad6042db2644c3089531596b688953713aa850a00706e1428c473b",
    "tools/rocq/handler_service.v": "09db8b38872658537a3d91c274ab959663d900e81611f1816bc989ac0f4a2b43",
    "tools/rocq/handler_visitor.v": "30d203c95ee58ee13459a9c684617fdf234578505ec7ef734e1601a5b536ef5c",
    "tools/rocq/native_stage0_bank.v": "3fda5d2aaa91069839480a32aa7a9825adf036223081e9a772a66114099d56e7",
    "tools/rocq/native_stage0_certificate.v": "8299fcc4c532cdcffa803c308dced9625cb1a7ec2cf2c9b2822a1627cd04d8ac",
    "tools/rocq/native_stage0_delivery.v": "dfcf0012cd01008e3ea76fa950816b272c1d6d422ad450b7a4a288c03decdf33",
    "tools/rocq/native_stage0_fault.v": "8269136fc067e8fd838b89ceb3d8a579665fe0ef763e8bc88578ed2d2ffc6f57",
    "tools/rocq/native_stage0_layout.v": "ed26ecff67ea874b064113e00b53552c0fb3684bc8189468d79216f6c6af8511",
    "tools/rocq/native_stage0_machine.v": "ca4b9021905d2b7a5ccf37cd75d0f0b5244e2b10c97f4cb63595c4e2893ef99e",
    "tools/rocq/native_stage0_placement.v": "4745f972e11a18f626995bad398d1985fbe779b0156b23b2d196dc608530a36b",
    "tools/rocq/native_stage0_realization.v": "29ea6bdfd4142476b214bec5edada41270c0febf9643ffe9afca353bc1809282",
    "tools/rocq/native_stage0_stack.v": "d650f1f96db10fcd500f9c08d3990eba7b3ce7be26b9380d9f0dccedc58435e3",
    "tools/rocq/native_stage0_work.v": "92af0a3a88183cc2978c917a22a1b2d9fe929a9b5695e90aa0db89f0f9a0ab1f",
    "tools/rocq/packet_abi.v": "8fc00e21a25091e232e73620a28da2d258ba3a9402a759ec59a6b35e3fb2cd39",
    "tools/rocq/packet_callback.v": "f02317bbc5e76c2e6023b1f94afe45892baaeddad6390ea7c13d2a2a94170e66",
    "tools/rocq/packet_callback_context.v": "22c0db11e7e704014454b2de30ac808e31497b85fb1eff5aaab824207511e1e9",
    "tools/rocq/packet_callback_order.v": "55b59c6da019a66b47e2dff21ba5cd0b96bbaec4915c5d33f7bbcd501ac3e9de",
    "tools/rocq/packet_callback_privacy.v": "d016cb3495f0ce9ad4274e9afb626fd9fd75f5f4d535ad3910200d01fd755bd3",
    "tools/rocq/packet_dispatch.v": "a1f1146ce537929eec92480b1a7f44571c63b313e8de5c3edcab095b59980380",
    "tools/rocq/packet_handoff.v": "d5c007ab6955dff72104b3e6b6516bee69723e13e2796357c5468414d438336f",
    "tools/rocq/packet_interruption.v": "5e4623564c633841a645566a527a3229de3bd1d1aa2b7ac2193cac8da6739b61",
    "tools/rocq/packet_restart.v": "ef7427e7e0ae989cfe1d44f073e9526dc76150c3c65e3987670750ca347fc7c2",
    "tools/rocq/packet_roundtrip.v": "8ab4f2ce12cb2f938dde724100274b93fb81c1feb7d0befbb49d2b5f3979abeb",
    "tools/rocq/packet_scratch.v": "78c947b2792efb61ad197e19383f69a408c000fcd37b7ada23f752e86cd48ccd",
    "tools/rocq/packet_session.v": "e6c1d44efd507615a6eae78a7187c50a00510bb9fdb52539063ef9baf5ca719f",
    "tools/rocq/packet_startup.v": "75a061f7f25219ede151439f3ebe4c7f89db15626527ca0e7868a3e91c645736",
    "tools/rocq/packet_steps.v": "d9b3640998f339ce28f601ef730d85bedea190a123a37f718b14c1fd480184b3",
    "tools/rocq/packet_view.v": "28f893d7baafd2b5db402cc41d47b74c1eee1c358208df04df2f43799c50bcc3",
    "tools/rocq/streaming_checksum.v": "a3584ffe25fa07d8723adf52f54bb5145725c85c1043643452959b0ca43d2393",
    "tools/run.py": "a8827f9c4b35e65d7b94d4d3223dc501d454e0232263bd736a25f096e1821c48",
    "tools/toolchain/cli/holdfast_parser.py": "47dfaa6604b816d144a0158800dfcf5f8b294ee970ad0f84c820e029e623b099",
    "tools/toolchain/cli/validate.py": "aeebd12e91482d3cfbec4ba858516c338409eb8e9f2bfb6ac32abb1045164943",
    "tools/toolchain/commands.py": "defb7dab756159df736b3f5ba6dab21fe9cd5b2154a13793bed23fcd2331e3e1",
    "tools/toolchain/counter_probe.py": "3cdfa413d2a97bfbae7c6214994afa65fc1c47c7a74126b0fdee86f523573ce1",
    "tools/toolchain/fanout_api.py": "dc3323b98aeee651bd3603d1e09e7a4d94f96cda68871d112fbff471dea0bf0e",
    "tools/toolchain/find_byte.S": "3b40905d2e326c50111871dec5d1bb33eec529cb2a9ce9b15f13957c9b875601",
    "tools/toolchain/find_byte.py": "de56c8e80284cf9e23c11e5ece04cb2eec989f13b1efc80668523801a72c1fcd",
    "tools/toolchain/find_byte_driver.c": "d92aeeb0a698ca24156361326e9ce9ff1339879c8836eef8946cc96aa095de30",
    "tools/toolchain/find_byte_image.py": "1f66bc9336d4a1d946c5d1d3bb43823cb15737f0185d1091511e9558fd789f8f",
    "tools/toolchain/git_source.py": "b010d9d7f38c0091da5d06f01ce0b78b41c1c6676703b5419db8193e8f356769",
    "tools/toolchain/handler_dispatch.c": "95cecf25f392b04e776cc4073be2be1d4fed6463b4488174deed648fedb8ea24",
    "tools/toolchain/handler_dispatch_oracle.c": "4d0aa79c289bc5995fc58b450477ec6365bb1263eb5eeb60d9f7a39a942fac3f",
    "tools/toolchain/handler_request.c": "43110f28a3f9bc09567d6fb732d8b217b8d87764152f49559d9a4b767d29ede9",
    "tools/toolchain/handler_request.py": "4d3159ffc6b5e608f3dfbc861bc899a4147db04f072120af6503485dc75e7539",
    "tools/toolchain/handler_request_native.py": "fe755f62912b8d3dc97afccde0cdfb331cd941d106dea1f9e98b1e208c31080a",
    "tools/toolchain/lsp.py": "cbbf652e844eef79b020f22134f5e68ef0ad50530e771656fd20cfa3492a4ce2",
    "tools/toolchain/lsp_discovery.py": "a2787f07617cfca01928a07dcaadde3e12972ff69e0309a50abb4960e99dec4d",
    "tools/toolchain/lsp_workspace.py": "4e72849b78314094cfda5b15ccd5d926211b069a5f3854e2ca6af793ad00b1d7",
    "tools/toolchain/markguard_pin.py": "aa9273747ea260789c7f9b3730d88cfd9a4b4ebcb016f7815de50f0135e40db7",
    "tools/toolchain/model_check.py": "fa39fba8aa5b1e473afda2173d6c225d07669011f8b64022617a82e7253b7cf2",
    "tools/toolchain/native_stage0_pipeline.py": "a23a0d704335670e4e66212a2f2056d4cfc6adc6b7f72847d8037c5287ca9e67",
    "tools/toolchain/packages.py": "9bf12eadf29759269f9ebf4e966c9f6f73ba9aab63fdf88a22fd837bd3786858",
    "tools/toolchain/packet_execution.py": "cc40c87a89a88985615b46a59dd39170e39a6af9fe400533cbd2427e02893bc8",
    "tools/toolchain/rocq_cache.py": "66fd4ca87b340faba2f09c676a5480a8d334cf38f9cef30e458915d64ed5b7ff",
}


SCHEDULE_REVISION: Final = "76297bf66ea3541a1bb8bb6926b9c83d7d69427c"

# Reviewed packet schedules, native caller saves and copy postconditions.
SCHEDULE_SOURCES: Final = {
    **HANDOFF_SOURCES,
    "examples/copy_service.cases.toml": "3bde97dfae8ff1d2dffd59deb2d8ce8d96f8a68a4a2230677eef664bf211f426",
    "examples/copy_service.hf": "1f89990759f24146a54f180fa31cd7b5b0ddd8f76e5af8ea7451953c51b6f620",
    "examples/copy_service_cases/observations.c": "e14732dac5a73b319a3e319bee54bb94ee013191df73aed6972cb11d453768ed",
    "examples/copy_service_cases/overlapping.hf": "a5e2c1eda21f489445860a1ca2e3d81d90e9b72edb3df7e31acf8aa018b7e48c",
    "tools/cheriasm-pin.json": "6d2cf1efa32dbfcabe48452fa2c267485a38fde1c35a775e71c413bb3b95e090",
    "tools/opam/menhir.lock": "58972a05a73c5749909170600bc1b90d833641d22ad91d60efe29d3102a31f2b",
    "tools/rocq/copy_service_laws.v": "4398bf03392aed6387207cece74fd481ec38cac52aea7ae6014cbf1b92d81c8c",
    "tools/rocq/find_byte_mmio.v": "9320bb34589a899f248c8239495af6512bd254a18c1db3b8eeb640473494efc3",
    "tools/rocq/find_rv64.v": "a4a8ccda1651b86e244ba2064a097799c1f509c21772ae6bc29776335518e479",
    "tools/rocq/frontend_correspondence.v": "fc6edc30e428ab5127cb9ec4f53d716f7e63a8a756be1761cbe58ed2013c12ec",
    "tools/rocq/handler_async_laws.v": "4c7b88c1b5cc4549d1a6ca53ce334b9564e90448840ae663c13a2e55bd295fa3",
    "tools/rocq/handler_batch.v": "e92b7d65f1957f8882b0069268b9ce6efd9d814ede860d43fb3e2f43ea330901",
    "tools/rocq/handler_campaign.v": "edd8fef5019c3f644711c669cecd854d593dbe1a1184bf434d41d3ab01ce7d15",
    "tools/rocq/native_stage0_ir.v": "e07a66efdc4190ce1e9f6dd25ec50780f52e156e5011d311195d14b702022a22",
    "tools/rocq/native_stage0_opt.v": "f54e28f6fe4762777f1c20fede3e765f5937f467fc51a1acbed6bdec3770362b",
    "tools/rocq/native_stage0_pipeline.v": "2d27e8033be67fcfb96a60bf2f04d9cd51ede9231b9c68657994acf100205b42",
    "tools/rocq/native_stage0_return.v": "2c05becf865d8953e604d451d2f99109d523aa38c36ab1f44dc9e6ee0449b52a",
    "tools/rocq/native_stage0_reuse.v": "ec3b796589debd8dae63db0a507c01ae0917d91784a0235da3e064819f66d849",
    "tools/rocq/native_stage0_window.v": "8eed747debb26da478f46ad97b90cb5be12b80314e95003f12c199fd931acfda",
    "tools/rocq/packet_caller_projection.v": "111ff3db6633741c783fc8d578f9907bac117eae96f1ca647de57f415030b60e",
    "tools/rocq/packet_caller_words.v": "18ab7c32af39e2becb57c16f2794bd2d319f14e3a635d3f612953362173c52c2",
    "tools/rocq/packet_footprint.v": "20a7603645ac179607a07fd3fe9c951bf006fbc088ab0002f31c01603912a80b",
    "tools/rocq/packet_laws.v": "2b3bd9f48e26173bbf6fb81b1c813038649b04c1058793998da2c40cd1c2b78d",
    "tools/rocq/packet_registers.v": "2c70d484f1d3a7061ae3da93e5e309a3610deb65c5abe13a4899721c5ca5df94",
    "tools/rocq/packet_residue.v": "d082dd81bf37056e7600e227aa6341ecc52102d01e06fe7743a68c131dc2b905",
    "tools/rocq/packet_resources.v": "ec7595ece7396ab0a7f25fc6b5ab2e1a2795a264cf5590ee45437d4bb42a5298",
    "tools/rocq/packet_schedule.v": "08c067f256ea2e67539e3257cc0a281291e55c31b2abde45b4b043aa5c36ec03",
    "tools/rocq/packet_steps.v": "3c0a93fc1f1213bcced4a3a649b73fa2da71c6a6edaf20a52b50f5af1f284caa",
    "tools/rocq/streaming_columns.v": "ee05fb8059818a0b705e1044ed7437cf0e8a06d8fe7f92549dec3ac4db013ad1",
    "tools/rocq/streaming_schedule.v": "13c9e02c3d4d7129f0312fabd6220c69088628193dddd79b5494324826a199a7",
    "tools/toolchain/__init__.py": "b03a2e0e4898256c9843dc005ed0e6993a23173d6ae0d5a8a3cd0b797e2b324a",
    "tools/toolchain/_isolated_worker.py": "1fef93558a2dd33770533b812a065daa67796952a098c6fd6178707f4c2caaf3",
    "tools/toolchain/arena_systems_trial.py": "6ca7e478833a47540e7e0c58eab9ff1de345b4bbcf0e3e8eb025d77c596c2e38",
    "tools/toolchain/assurance_presets.py": "a712e7e33c4c8471f511e6e64fd1d2614f7c24776c33b8c918b934ec9e57d4f0",
    "tools/toolchain/atomic.py": "0a2adb0c97fa01fc343699b430c1bd35c6b51a1fb4cfebbef053d9b56abe7d5b",
    "tools/toolchain/bounded_pool.py": "ee4bbfc534777c0259f6eb94ea70b029d7debdbbd6d9545e2dc63c80e2c623b4",
    "tools/toolchain/cli/holdfast_parser.py": "056fe2369558f558f96b74b7b2badf5be661987926436b06babe8c8dca31af3b",
    "tools/toolchain/commit_trace.py": "a312c97d38dcad1dacb8fd8a04912a55b98afccd0b3624ea0bda66d3b05e6c73",
    "tools/toolchain/copy_service_trial.py": "c50fc748509f9bc4db42c08f86efa20bb1457ce56204fc47e61814feed5524d6",
    "tools/toolchain/core_repair_trial.py": "cf43701a43b3351789dda981120ee98fdcc6f91be220e0730f357f6ed46cc595",
    "tools/toolchain/core_soundness.py": "fb0f76567417e5d1f5636c16caf39e68b60bfe7653f3c09ff385978e4a70ac63",
    "tools/toolchain/counter_probe.py": "7c9d04fa4e8eb52af1752dab9428de5335d01597f28c1a46a89140ab9b2b3206",
    "tools/toolchain/diagnostic_session.py": "59f496425bb0b6e6960d92c400572854b1397cea8aa07f042e5f388b3ef7807a",
    "tools/toolchain/elaborate.py": "2096414bfd75c74992e5cc37e5909414b3cc8cf175ffbf09cffe7c4e1b8c6452",
    "tools/toolchain/elaborate_borrows.py": "9f3bb6500cf692f1f7f0df61205e9e2cb3d5b25723d714e8eab056d98c007566",
    "tools/toolchain/elaborate_declarations.py": "c1421721058caf0cabc9c54548e33cd901e7b2d91d389532d4098d503b9b2f55",
    "tools/toolchain/elaborate_intrinsics.py": "8cf06e91a1023437e3d2619f5094055bb478a2441acc12fd6cf6b32959be2cf7",
    "tools/toolchain/elaborate_patterns.py": "a60c4d13bb635ad009ac6c5ceed3f7dcb79406321a0f7158a9d646e4b21aa47a",
    "tools/toolchain/elaborate_proofs.py": "5e697da9c96f815f5cf027c83b72a280762c7920ce9b577587c43b1e67f685bf",
    "tools/toolchain/elaborate_solver.py": "180c866574030201818207fccbc7a3009628987004549e0fa559100a25ec24a8",
    "tools/toolchain/elaborate_types.py": "df676021309e753b6a5a03dd295cbdd6ca873c1bca7d1a29dc214118a3a50b7c",
    "tools/toolchain/extension_clients.py": "43a3d70d7a14d631c508ca9e9a257f7006b13aaf2974f0f5a6c7d65152ea2d2d",
    "tools/toolchain/find_byte.py": "760ac284cab86a71d1896a781da3b3ca0b05c3c99402573a5bcf63a6719eb2d9",
    "tools/toolchain/find_byte_driver.c": "783e3526d5fd7bc255c5376b8aac6c8ad5f5b1e7e8f22bdb6605bd693a249b2a",
    "tools/toolchain/find_byte_image.py": "9c2b0442a2d57a7e85a42a60da81e9d767f599c877f96c1bfbe82e0212775b6a",
    "tools/toolchain/find_byte_mmio.S": "d6a3d066d26756a7e52746dec49dae5cf7d3e1223cbead74caf915d1afe2a8b3",
    "tools/toolchain/find_rv64.py": "0478b8fdcde3c241b6ed831a915ace3d0b67e90b7b8da8a2d0286376f66908ba",
    "tools/toolchain/first_slice.py": "115c459fe063d3bb2bbdbc1f5f17a3dc153ccc98a9b48f81192f63eb5653e72d",
    "tools/toolchain/freehold_handoff.py": "a34041803281ea01c94a5650dce7c100345a87b21ae2afe990ee26e9091f1dc3",
    "tools/toolchain/frontend_correspondence.py": "64a9674588e348953cb47d481a4e67b241093b3b93b4092f906244d8c2e7bbf2",
    "tools/toolchain/graded_core_closure.py": "c46957d00b30c7cedb38ca9d7a889f74fab58fc7f8c746eacec428f3b5924be7",
    "tools/toolchain/graded_lowering_erasure.py": "83a804d7b2187a9dbc2383ca319fd224d142aaa6c339d5f35294bf0723135a41",
    "tools/toolchain/graded_source.py": "6816d65b857f52fdccea9c054ae2e14472500c625b91427f8b8c31ce2db88c41",
    "tools/toolchain/handler_certificate.py": "2ae5b2ab0033b82e95bc3c11be0ac2f38e1c5ce29d344eeeb3ed27d40c774915",
    "tools/toolchain/handler_dispatch.c": "718abde0292ebf8b4d6a7ee6586f167fe83f9ebe4e0b846f26ea18c6e19e6058",
    "tools/toolchain/handler_dispatch_oracle.c": "543f7650e464b1ecedf748779def7a707a85b7bbd0537a10889bf2beea9c4ad0",
    "tools/toolchain/handler_laws.py": "3eb201262f3a01166554b12e628649a4251247fe3af34b11bd57f9f9ad496240",
    "tools/toolchain/handler_native.py": "91c0a43f2e7f4e75cb7af52974d98dc4721cc1234e7f62c2052caaf468c953de",
    "tools/toolchain/handler_request.py": "2652d5a507d2d0e1ac2db1b530faee326f9c76839a96a7c66315f0a80cd8d362",
    "tools/toolchain/handler_request_native.py": "5ca9da5dc8879f548099970d5a37c423fe2a1fe3eaa9c0121cd91782b9a4e2dd",
    "tools/toolchain/hosted.py": "fa5858070df11afc4621d752ac1815cf71268f26559eea8cd5fc42aef4105e71",
    "tools/toolchain/jsonutil.py": "8fb652198473cccdae76045d45f2511f426f161e9ed4641696783f730414f681",
    "tools/toolchain/lending_loop_lowering.py": "abb21b6e081a5a6621128b093c78a2a265b91c8722aa66bd615e5cc2309d29a2",
    "tools/toolchain/loans.py": "78c33664da7257297b5dff3478e76b6bc68f9708ec0ac8459fa6b1ca6e2370e2",
    "tools/toolchain/lowering_inspection.py": "527ac0cbbcddcd584def0dccd47a573cec000b8b8fa731b0010730c797415586",
    "tools/toolchain/lsp.py": "4976b951dc52fdc7607ccff2c8e93038f706d53e78d8fe15a20640f02ed7e184",
    "tools/toolchain/lsp_workspace.py": "61cec178463e024e279d06506c44442f3b27508de616aef2ca0405f5a0f8b690",
    "tools/toolchain/maintenance_rehearsal.py": "5610a5e2b4072a4756bdea64ad210cb953aa00c792a503572a7a35b232589de5",
    "tools/toolchain/menhir_fork.py": "2bbaa7b7b8ad0469d10df3d8b5529501ea676f803d156be4d732db8182bf5b6b",
    "tools/toolchain/meta_construction.py": "b1b749deea3a75f8194f85bd722d88ddb5321a07a906a4174a993d619bb16efb",
    "tools/toolchain/model_check.py": "598aed5ce2b718e5464ffc85704fae3cc4c60d17c16c60b2aa0a340f2af26355",
    "tools/toolchain/model_history.py": "f9e3ff76ec6d2ed098e1a10bc4dfd5f1fc9216ae7a77ad816979fbc902657031",
    "tools/toolchain/mutation_laws.py": "34aca9cc003ce7ce4be87f261624f0e03e962b3e44fe2263163ee0df3ff74bcf",
    "tools/toolchain/native_packet_replay.py": "46d2332a518689f88c7ddc7f68b2ad1eda4478819a9176eb912245eec74840c4",
    "tools/toolchain/native_payload_replay.py": "0f531c0f547913f782a2947074b685780d00c86fb0e48870aecdefe24ca880df",
    "tools/toolchain/native_service_observations.py": "ff2c1ce68243646d98395948b265e77b264b5dcc91d8ff899d26670a9c8aa181",
    "tools/toolchain/native_service_replay.py": "e88f70ff7b6de6dc7b938d3142dd1551a1eda8e5d2f433cafd5c0a98678e14a7",
    "tools/toolchain/native_slot_replay.py": "fc0c2f0f960a12782febaf35784754bd853e4f5421317e62936d43f72c9c4d35",
    "tools/toolchain/native_stage0_ir.py": "0d1aa06ce07f3912ef0ddfa581b50d48f51885ec53258d883364722d36294969",
    "tools/toolchain/native_stage0_opt.py": "0f3fc9922c8721c2608b534bcd7eb32aeeb15967fe5a2b5885d24bccd057a956",
    "tools/toolchain/native_stage0_opt_replay.py": "c00c9262fc720a840d69f67b876029decaff2a5d523354fcd2afd88d86b69232",
    "tools/toolchain/native_stage0_pipeline.py": "e335cfbfc4aa28b3cc9775989b5c6c4c0ea095b247359c588e945061a0008329",
    "tools/toolchain/opaque_loan_trial.py": "9aee239653dd2177edd447cbef6cdfc414dbdcded1f1d0537cb91c5d812771f5",
    "tools/toolchain/package_cases.py": "69beb56bc02d967167508cf038847ec5846e2f3a8353da1b9320b5a8897663df",
    "tools/toolchain/package_evidence.py": "0b08503232eccc62d6e9bd65b6abc084a7d41a821537435505abb212ab2a09a8",
    "tools/toolchain/packages.py": "470bb2299d2ebccc42b032691eaaefbfbfadf43188cdc6fb2196c1295dc95ef6",
    "tools/toolchain/packet_caller_words.py": "22efcd4ddcbdc536d0795099d662d1e428ff23669c5978120b9f062a0f34df82",
    "tools/toolchain/packet_clight.py": "fd9482426ec6c20eb4490b65c0e669c6312cc0c5877b07adef8d9d441aa7d973",
    "tools/toolchain/packet_clight_instance.py": "375992ccf2ca9645df4a1273d88052e640c96f836acc8e1fafa04bd3a613b531",
    "tools/toolchain/packet_costs.py": "092e0cee1fc610d523bfd79c112fb16a3562c06ba4a8dc8be58dd601b583ccc4",
    "tools/toolchain/packet_entry_audit.py": "553423ff05e2b5789bc9ade0249ac50a60b1a112847d2419d1f613392930c4fb",
    "tools/toolchain/packet_execution.py": "8ea3f504eebaf8903d98543a5d6d7f7c99c357c08dc0c88107695d423d826ded",
    "tools/toolchain/packet_flow.py": "b9584178597129db08d94b983da22e4c61482930bb7983200aa1290ae807b623",
    "tools/toolchain/packet_history.py": "28761d034ff6cbf01e591d768f83674cc162f8894a2d3cdca3b59ccfb8889c39",
    "tools/toolchain/packet_machine.py": "3d4683bb5cf1beabb2ee5d19d53fdd414dfc4c63dbba31349eb0eed3507dd85c",
    "tools/toolchain/packet_protected.py": "648273c7178a3b3984d29ea2bbcaf93e8f022088c7d29255bfd7221bb4bbed47",
    "tools/toolchain/packet_source_core.py": "9a22721a862d3677ff9c66e42d09157a40f1b2b1949e1163f6974e5c3ecd1f5b",
    "tools/toolchain/parser/ast.ml": "e8e0c431d3bed671080b63ac00ee3681ef94661a3e06e6d40ad82ec5fd809a40",
    "tools/toolchain/parser/lexer.mll": "35acf131d0de10487b113099ac9efcf18c1d37361afd0b34fc85f08e85100dfb",
    "tools/toolchain/parser/main.ml": "7550cb943c807bedfa2451407ad111ca6c137376fde7643c27368bf9e1b91454",
    "tools/toolchain/proof_harness.py": "dc12492eff74e7f312a840790ba65be496268ef43f4d70e31d66a297f63ee87a",
    "tools/toolchain/proof_transfer_trial.py": "f1cc82eed6d703cd5834d3146bfb02370217c8ea3a72cdb64decfd2d5273bbb8",
    "tools/toolchain/pure_host.py": "8a0a3454b980e9c8fb53fba28f49c49c05b5f20db0888949a271c90d7474c00c",
    "tools/toolchain/quotient_transfer.py": "3808a885837bd6a334ce1cbd822df9b595d67753e6331c8af2d6d6a5d5bca5ba",
    "tools/toolchain/relational_ifc.py": "fcc1956c749a7b0d06d333f71682d67329a28f7da2b733f8a6f06aaebe39c780",
    "tools/toolchain/release_closure.py": "b5e34e0ab2059cafbf0541ce0349d8864c0c08af29f912eceb4b903d54337461",
    "tools/toolchain/release_effects.py": "9eb27df8b77fc1cc2177c4b01c6c643d4113c6ac564876859efd13e66b644df2",
    "tools/toolchain/rocq_cache.py": "d512163102d7a5f44f8c3cec3da876e72019295668eaf8cdfee9c5e14bc4dd26",
    "tools/toolchain/runtime_ownership.py": "386c619ee289b6abb2fdd7d6b2e471940a11e2c6b82996a143f10704597500da",
    "tools/toolchain/runtime_primitives.py": "d31055745f5389b05b260fc6b847d7dce09ec3833137778cdd79b7122cf85552",
    "tools/toolchain/secret_tag_trial.py": "440f5e897b2d1c4a3b9a84c0e69cca425eef37c7701bd4c3091513219e578e60",
    "tools/toolchain/signature_fields.py": "7752b7c3df466a63bc3ac570633a9991065b1b92c273b465727c43c1fb4a91d7",
    "tools/toolchain/smt_trial.py": "7e5288635cb79572985c383c7f34c848fbdbfd370864193d13c6b6e85b1df652",
    "tools/toolchain/solver_ledger.py": "6fcacb5831dfbe90d7e061daa4fb9b264d88ecab6e58a023420166856f0bdde2",
    "tools/toolchain/source_file.py": "c9c4a01adf528cf0fc6c751b63392416b1386fcceedeb263373a40aeddf8d474",
    "tools/toolchain/streaming_peer.cpp": "375099f0487c165c620837e71aca9c3cc7cb04c660f1aba4fecd2dfcbbbf4e6c",
    "tools/toolchain/streaming_schedule.c": "a3d25abcb575ef0d452b2956b79b7dc653e64dd6643e5ed616c6e827712418aa",
    "tools/toolchain/streaming_schedule.py": "6fd19c89c05027ab92e81a0d3b17896228a2bff0bce2ae606ae0faf74716d026",
    "tools/toolchain/sync_dwarf.py": "e47d1a6b05daf70fe4f0e92fb48c89b066b745feb7b9b46944d2f69f53932d0f",
    "tools/toolchain/sync_lowering.py": "cef0977a610075862515d3348a756f2a4488663990ba1a34d45898b7a9637c6f",
    "tools/toolchain/two_phase_lowering.py": "345132576e0abfd690de73e0ab27a951eb81136ee17450e35a7a23fc7e9912c5",
    "tools/toolchain/utf8_scan.c": "44209b39acc1a8ec6395f778fbb638703bf673735d0f5742818c7b733304052f",
    "tools/toolchain/utf8_scan.py": "c4052bb2599f13bc293bf81ac31c7d95331c135bd683cb62afdc0eb8966c9e4d",
    "tools/toolchain/verification_site.py": "c5de4c2be59d029754d3ceeb56b484bb6af76422ae798786521e4492412f13b6",
}

VERDICT_REVISION: Final = "5827a8ad6316ac664ce3914f09631a470ecb8733"

# Protected verdicts, native call routes and their reviewed producer inputs.
VERDICT_SOURCES: Final = {
    **SCHEDULE_SOURCES,
    "tools/cheriasm-pin.json": "70f7f1a49837cb82263da08f43cb1cfcb0eaeb713752fe51267e37f29e4397d5",
    "tools/rocq/graded_core_source.v": "706dc07fbf12384876207796d8b1b4bc023cde39775f53ea5582482076abe3f1",
    "tools/rocq/native_stage0_activation.v": "e394d6e1ebedfdd946cd71e037443b423aaba65ed1eee890715f20fecbeb9773",
    "tools/rocq/native_stage0_arguments.v": "204b1070e26f2bb45d0651a3f3a8b05378794c6a3fd6e266b13d963b1d4158eb",
    "tools/rocq/native_stage0_destination.v": "efd21f1513c95df607f47ec32f068d306548da47f94d8a9c63215a83bdbcade9",
    "tools/rocq/native_stage0_overflow.v": "1b971512da84739fd36b8a9b4c7547372f7a00471bc96217985ffd0eff08612d",
    "tools/rocq/native_stage0_path.v": "c4d2d6b1dba6bb371bfa74f0c06949a29a50026f1890a41f59c78cfa9be4b810",
    "tools/rocq/native_stage0_pipeline.v": "e89a0fb4970c178cec9f3429f1f1fb58400fd7f82daf227c434556e5efc405c1",
    "tools/rocq/native_stage0_reuse.v": "5bdf8934fed6cee392c4a8005cebf3b8ac65d934db50e358b73ed600a0b3dd71",
    "tools/rocq/native_stage0_route.v": "c96c695033750bd6733d52870d4e113d556e4fd5d1b97791cc357db7089a5e8e",
    "tools/rocq/native_stage0_specialize.v": "3d082c01c09171b089e901dd9c86cde473f451812521e7828c866b8ac8d3bee9",
    "tools/rocq/native_stage0_unwind.v": "69bbf0f95b94dbd68b123626066e052864d4162678c12e9041acbbb4289e3ad8",
    "tools/rocq/native_stage0_window.v": "2a682e0e898d6802ffb8190ff981779188260839cc6fdaf19e779da743571695",
    "tools/rocq/packet_control.v": "a930697257e8a3754a2b0e3c2593c7eaf3d7b16101b3e64298af68e33c16945f",
    "tools/rocq/packet_physical_stack.v": "60fb787c2c70ceca8beb1aea78c50ef9b8a04d25e97ba8aba7bb100a4e5aa0a7",
    "tools/rocq/packet_progress.v": "324331ae9bfb7647d718f9f31b388ed0f0b9f190a88981074d6628669ea0fd0f",
    "tools/rocq/packet_resumed_control.v": "5431b82941e97144fbf3ce17ce791effd0e6856f03dae082ac18c5f097c9204f",
    "tools/rocq/packet_scrub.v": "b7c802038f44df9c78d4a17b9f2e91867417654463ac1a446aad2fcb88b02073",
    "tools/rocq/packet_transport.v": "1ee1032f6d18a332bd72f2bdf2cecb94dcb628ed43553f133b1e94211d7dc9b7",
    "tools/rocq/packet_verdict.v": "5bde22cc0de44e895ed5f9b8a4a471d52a3c73b7f711161f8892b714499dec3a",
    "tools/toolchain/MapCore.v": "fa4ddac90b834d52fc96ca104471ee19a4b542ecfa968b04467bb9f0d0581574",
    "tools/toolchain/arena_lifetimes.py": "0408a2442f21ba7ec18776244956ffa4e1fa5b63d766b9bb68a2a4cb6ed3dc39",
    "tools/toolchain/clause_models.py": "97a75c80a7532d19db7ad474774b99f552d61b91eb2360022bf9358522affd03",
    "tools/toolchain/cli/holdfast_parser.py": "bc6060bb549b8c3a0b0becd95a630c20c3e3af1fb86a45b579069571f39a436d",
    "tools/toolchain/commands.py": "862d47287b10e3de0022302af63d0359c21a48d2e9a5be7eb271bf47f00271eb",
    "tools/toolchain/elaborate_holes.py": "bf8658f22296a72e593fc78f9acffc6135f2949ac6a0d0ab9ccde20ba78ee61b",
    "tools/toolchain/elaborate_intrinsics.py": "42f13ef82d409a06b9eeb49ad3857fae4ad6ddee99779e43baff8282ff5f520b",
    "tools/toolchain/finite_contracts.py": "a4dac32d6d67e07c6a4f5011ea506b8406176876367f7610711af8c7f8574f3d",
    "tools/toolchain/graded_lowerer.py": "b91498218d42e491b82990c041d1eb33a86296101a395afe1995da4c654773c6",
    "tools/toolchain/graded_replay.py": "3927fafe9f4ef847f30574449c641d5b188db24f105ad97c11b9004bcfc17bed",
    "tools/toolchain/graded_source.py": "1098a08f6745498d1921878e786dbe3af4a93b694cebceb850a10903a187ec9e",
    "tools/toolchain/hosted.py": "1611227791ede28be3ce870997b64aaa4d5159f3f7055f021ab1a24aa64d8be0",
    "tools/toolchain/hosted_collections.py": "55693f477d47c7a90f68506a3184d774a34e21eaa0f283c7b9076b1a1c8b8344",
    "tools/toolchain/hosted_scan.py": "8a6128764780df6388f0f61f402f9fc24f2be316fdb37c9f437875b2e068e84a",
    "tools/toolchain/kernel_verdict.py": "f8b5c81629d23425d02c2e7502effd4ce5eebbc082afa3f9ef48524062e4023e",
    "tools/toolchain/loan_saturation.py": "fb0134e780ac783b9a615e261f398e23b7b958ae7692c759cbcc8fb02a7fddbe",
    "tools/toolchain/map_replay.py": "23c4bcb9333327b58718879525fd553100635d28ed81e31ee22d2291d5d1bbb0",
    "tools/toolchain/minicic_checker.py": "e1170ad11aac2c7a14b974004d3fa0be97bd5262f06ac5a5b86d80b418769bdf",
    "tools/toolchain/minicic_core.py": "1ff5703f2ed7d4c15402807dd8c22e1ed4e7fc1116fcb6ebb8698064f89a287a",
    "tools/toolchain/minicic_witness.py": "21eb9925c13a6fbde7a49a61f0a05c1059fe4bd6edb463c8f13c674f2f9be43c",
    "tools/toolchain/model_check.py": "e81408bbf9ea3a7fb4b2d9696edfedaabcb0d3bb15683ba1e10ddf1c2145ac41",
    "tools/toolchain/model_replay.py": "7691b77ebe8958fad79c7ff448e842d38b5c96527fc4409b6e1b968a14430931",
    "tools/toolchain/native_parser.py": "73b40aaf53f21f9c3f8279ed8a7821ffc84a1a2bfc63cf9b9a749546653f4cfb",
    "tools/toolchain/native_service_replay.py": "b0cd4687bc1fbcae8e871755c178748a04ec2c71328e5207b2765cd23779ded4",
    "tools/toolchain/native_stage0_ir.py": "634c42e9cc85200245206c0daec13d61fbd9c1569bab320dc64757160aba895d",
    "tools/toolchain/native_stage0_opt.py": "333096ac57dbdcef49467705adeb937d03cad032c2e50c053b56f790627fbaf6",
    "tools/toolchain/native_stage0_pipeline.py": "cd6f1c338f17bb4d7f1976c115db2e47b1f4e4c6aaa0c0aa5e6b4f095e386a0e",
    "tools/toolchain/native_stage0_rewrite.py": "e5b65fe6f7acf257f3a99d1f688e94e281dcb03bb921e933cf90c0292d3e8108",
    "tools/toolchain/packet_execution.py": "6e8df85c8240f5826e6f469b3b62e097d9f039cd3947d19b28d5fad7248cd97c",
    "tools/toolchain/parser/Pure.hf": "e34bafadef8a2b6e50e325993863cd54b974d79fbd38cc063627dbd0064ae179",
    "tools/toolchain/parser/pure_driver.c": "65dbadbf28a840c32f34d0a35db8ca32fc9c9207ef477e13b2ede20d83d4ec0c",
    "tools/toolchain/relational_ifc.py": "81b51688b131c76729727aee9dc989476e1a3428b3112f6f7f74a013452122d9",
    "tools/toolchain/source_refinement.py": "ee5da52500c010f8a5003a9ac9fb2db424f85e573806bddd45995b92aab58bfd",
    "tools/toolchain/source_theory.py": "916c506ac6fb861c5db425467f2e9015785cd8b081cdef57c72156568b06afe1",
    "tools/toolchain/source_typing.py": "a20878170e7d652db388838ebb079adaa643f2ffb16be272aa10c37f30b142a8",
    "tools/toolchain/verification_site.py": "11e41ecc9eda81f3c388335d927e833d8e163a74847659e53d33fc3df6d86ab3",
}


STORAGE_REVISION: Final = "d1c0ddacc2057ce7b7300ac8ae6684fb57e77412"

# Packet storage and observation, relocated calls and the checked frontend.
STORAGE_SOURCES: Final = {
    **VERDICT_SOURCES,
    "tools/cheriasm-pin.json": "0e16cf6e022ecab5c58a80bc4c5da3f6c68615215e1009419030d3cd97a17e64",
    "tools/rocq/native_stage0_activation.v": "2898ba21c081d626605b1b9152c77955c254fb81f8905c13a796df64e0ad80ac",
    "tools/rocq/native_stage0_arguments.v": "d3a7cc1b3071d338ff86c59a0c95d1b5134241ee818d3cd70aa95ed85ec5da1e",
    "tools/rocq/native_stage0_branches.v": "6dc46a419031a3c9488ec66363c14e977964d91915fd4e7252f5c0498bd8db3e",
    "tools/rocq/native_stage0_cursors.v": "ad08acbcb01f9e49f56163e130ee0ede32d074397f8521c62dec046baa79b930",
    "tools/rocq/native_stage0_destination.v": "d7641de6ef67fbbe9574a720627ec44dfc8a3a0bd99d2b8be7b78b05da5c45dd",
    "tools/rocq/native_stage0_dispatch.v": "c2c090c1fcfb99e5fc56725d5b68ce99f4c7b4328517bf69201c46dbfac58990",
    "tools/rocq/native_stage0_envelope.v": "ce621a5e55c4aaf274dfd6aad24424b15f4cd4c34b4634efe15b25343e4e176e",
    "tools/rocq/native_stage0_export.v": "d17b916c141dc53b515c81995364788383e90859ece7836a1c86dace15e809b8",
    "tools/rocq/native_stage0_invoke.v": "4fcbfb848364829dfedce7f4526b0a34a3538ff5994a76eb68639085ce179f26",
    "tools/rocq/native_stage0_link.v": "25efca7029b8b233998a3238e9abca9f9078698cd24c1e8fec7ae0f2067a008f",
    "tools/rocq/native_stage0_link_words.v": "02fc6168816b5d024b1c38b3fe3be61903107ab1e577e0ed74a4fc7a0bbbed32",
    "tools/rocq/native_stage0_low_byte.v": "4bbe756855974751c8ec7ad0a59f87131cc981a150cad4cd616fd3f0449a673b",
    "tools/rocq/native_stage0_low_call.v": "88801c40dbf53b775743ed4e5ea67c3c20b7709c73e043b2e21bf8c93e830566",
    "tools/rocq/native_stage0_overflow.v": "daa74ac0e740de0a945ee72196a4c436a6a6381e6e38802549f119043db8dd7f",
    "tools/rocq/native_stage0_projection.v": "4e1480e8ed1ae2e21386b3f2613a4ea7313383738bfb7b3dcc42602b1aa3288d",
    "tools/rocq/native_stage0_relocations.v": "4addd16991a920c8e5a3c33eab653d57dd2db9812274f3782bb9de362a8b66da",
    "tools/rocq/native_stage0_representation.v": "b4a365d0b9142a8622c2ef5ddc449175e6479adb86c918fd613665c6dd0edce8",
    "tools/rocq/native_stage0_word.v": "e6a672969966b91be07de4fdc40ef8d182d8f5a4847037d07612bb6668c011c3",
    "tools/rocq/native_stage0_word_call.v": "8a3cc18ebb72ee6323b2858fbbf1fb60bb899becd16484c939bac7152fe0e8ad",
    "tools/rocq/native_stage0_word_image.v": "70b794231564a008e2e159bbfd2961b7aad61bdffc00796853ded127b6eb7b15",
    "tools/rocq/packet_capability_bits.v": "5a402150bfc425a632583805da327cc0280564a50dc780b14b36fc545cb64bca",
    "tools/rocq/packet_guard_execution.v": "e881dcfc25a4a18a870dbab707db7f7cdc9e1662423aa1f7aeb34246c8e7d660",
    "tools/rocq/packet_guard_matrix.v": "b74b09f53724cd5fad7a8eea913dc6b431d1b6a0a2cd7357d5679fdf944b71e0",
    "tools/rocq/packet_observation.v": "0f5a8efb2e900fe091d31928d5b3aae02de288336eb96a2b7d89cc064f250496",
    "tools/rocq/packet_storage.v": "df67bb484a8cf2e7bcb637aea561a0176836614ba49554a3ac2572b9e9b9eb91",
    "tools/rocq/packet_storage_replay.v": "74ff967b2541865aa5a6cc175be2bea65265ce061ce541c548af0eaa9334726a",
    "tools/rocq/source_contracts_finite_review.v": "ca1f63e546dfdbab89d90b1ecfa09fabd20c70b9c9dfd55c4a4fd5fe6fc59f9e",
    "tools/rocq/source_contracts_language.v": "d3bafd10b2c6d953a7bccc1fdfc332a6946af7f0acab379d340f5c0a56a489bf",
    "tools/rocq/source_contracts_locals.v": "b9a3f012703b920099cc87f4db9e919fa46a0dfcfd875a653e896f0a30fba2c5",
    "tools/rocq/source_contracts_rank.v": "3139dc5fe4a36694be7e542b12093c1bf64b9ca384b7be7e7e5906bae58b4832",
    "tools/rocq/source_contracts_rank_review.v": "dde48a137be99569e2aeb68e6fa6d633b71b9149df070295505d5609c6bad9d1",
    "tools/rocq/source_machine_refinement.v": "a59ebbd20272ac0721f0505f766391b4b071438e9d0889baad3bdf87ab755f4d",
    "tools/rocq/source_machine_refinement_review.v": "f30bf6f2d809a70b5ab4633339b6f7d90afbfaa08c25ba75ef583d1aea8a4449",
    "tools/rocq/source_typing_calls.v": "67c458fa677f501fb64baddbf0441b6077506cdbc2f6506232bd102593ecd16c",
    "tools/rocq/source_typing_instantiation.v": "405d014171e24e14d6e19137f185c2aaef712f1fbcb9ba6c960261438422f837",
    "tools/rocq/source_typing_review.v": "6e341c933a58710f83569f396394ea0270e667004418ff10a5e26ed9134c1849",
    "tools/rocq/source_typing_substitution.v": "550a88bd40cc1385d5baccdc33946e48ceb49280896151507a8d3824f6e6b19f",
    "tools/rocq/source_typing_transport.v": "9884149be856eb72228579cfd81573af94b20245106a5fd2cd08f01a397ef785",
    "tools/toolchain/cli/holdfast_parser.py": "2dd1a09afd40e1f2017505b61a626753b58b4fb7391966e08854547adf3bec37",
    "tools/toolchain/elaborate.py": "5c59c6213406af2f165c4016255dc279512f072b997e48189fd5c6834bfcceda",
    "tools/toolchain/elaborate_intrinsics.py": "8e66192e7af33877bcec695bafdaae22dda7bf1d1af452aef1e8eac00ad65048",
    "tools/toolchain/elaborate_statements.py": "3e8780ac58a19063cee4416bb6f05d794671c53e8fa4423b739655096e2c0f28",
    "tools/toolchain/model_check.py": "b5df6cc20cc2cc32481498fd90e65085bfedda16f531845a4c42981f43c04d1e",
    "tools/toolchain/model_refinement.py": "4e97d962265c8f7a1104bfea162bfa1eb011ee625d98d9fa9e72275193ccd263",
    "tools/toolchain/model_replay.py": "7a7caa0842bc5f2f5385692d620c1c516db4dccb7583ed53f4503d2d67967490",
    "tools/toolchain/native_parser.py": "b95e4858a4219e1a57f8a7d649e92a3ba5328960292708e4c03e27816e82972b",
    "tools/toolchain/native_stage0_opt_replay.py": "3f46526a29d28c04986c55ea8530cf9d8e8abf4b14bc2234af8a4da677eb83dc",
    "tools/toolchain/native_stage0_pipeline.py": "6f7a87a369247dfcf1fcc27f1e8d39bf41649f7a9528259e7ba65299a249867e",
    "tools/toolchain/packet_entry_audit.py": "3b52909b8a4851cfcaeb941231a760405750eae6fbb282f1f3f93d8e0379e947",
    "tools/toolchain/packet_execution.py": "23c4b62dc12344cfd8627ee11a0a40566c72b04befa47e8a5a5f15742001b68a",
    "tools/toolchain/packet_guard_matrix.py": "f4c67ed0d017161002438001b76fe9516bd975f1e8c115fa32256242aeb0a2df",
    "tools/toolchain/packet_machine.py": "7f11bf1402db620d943662c873f0db7e251a76f4c029a1b0a09ede585a5635ff",
    "tools/toolchain/packet_protected.py": "d0436d337712a54cc04cfc9c971c8b6406f86bee020e480e41694f25e7cd3549",
    "tools/toolchain/parser/Declarations.hf": "af539450a031ed9e52574ed9995485d210f0f6fb53504a4143006f6b10fd89fd",
    "tools/toolchain/parser/Pure.hf": "4bf56cd0d1d3a2c7bfd3b391280288db21eb7148e1d9813ade33f72a29ce7e00",
    "tools/toolchain/parser/Types.hf": "b14e6ab7fcb70421ffcd703682d2f6f3f9cb37b63698253ed31cbafb794dea01",
    "tools/toolchain/parser/declarations_driver.c": "0cae900291b4cc9034eede22e5c4be51258ac74899e5974f295b528057e662a2",
    "tools/toolchain/parser/pure_driver.c": "ff54165cd427b45ef693a98d299797b0038176e987c80b774ed561a0a37a602f",
    "tools/toolchain/parser/types_driver.c": "4a895875763f055ac396d7b25100cf645afee9a9ba4619a181882b1e860c6de8",
    "tools/toolchain/source_contracts.py": "7456507112a62b5ce8a69f66269f9a439aafd9d0d5b1d810856d06ebf70f0da4",
    "tools/toolchain/source_refinement.py": "a2092db291e80824c9af26a58126085af9c875d657f14c9c584617990026ff40",
    "tools/toolchain/source_theory.py": "5d90a952754b23ff225a500b55f020f7f7570fe225898828958bfb308862ec03",
    "tools/toolchain/source_typing.py": "8b7411fce3cf8ad19c1a3cac2350ca91329a2a73ea3b120ee80236fd8b7c200a",
    "tools/toolchain/source_typing_replay.py": "16c52c24c5c3c00d20aeda6080113aa165d524b06bd3422147bd357671b31f26",
    "tools/toolchain/surface_host.py": "954f5a9a7db414639b9792b5c5b5ef9cd06448cd63053b861c64e5b6552c2b0d",
}


OWNER_REVISION: Final = "a756d08a58d04b60e839158827aafd24e3a46233"

# Packed descriptor access, consumer cleanup, mixed loans and the native surface index.
OWNER_SOURCES: Final = {
    **STORAGE_SOURCES,
    "tools/rocq/append_ledger.v": "bbf5ea5c87ef319a5742be588ef432c052b844806d2fe944695c1dca2c35b9c5",
    "tools/rocq/packet_storage_call.v": "29ab270c23022f3db0e7626eba876ebefc2c5c742c67ed6361f723de6abeb801",
    "tools/rocq/packet_storage_owner.v": "b1763118d7bf80b2626dc06eea1f76689964eca9e58c0903fb9321522c623344",
    "tools/rocq/packet_storage_reader.v": "5d3a98b56b5cfdde187d35e438858f6b121d8df78758176c3093eebc61d705d0",
    "tools/rocq/session_relay.v": "5e48669d61811e2f959e6a802c418cd9ddddcad9d91891d59d74557d43d10028",
    "tools/rocq/source_machine_observation_review.v": "e103e07a3c81c20db2380e2ddf55dfa866982acf3be5c26fc631dbe30eec7089",
    "tools/rocq/source_safety_protected.v": "247faa39ca30dbb731ed33e21ea9580d07a634178f4b4e563c73b0000d7b8715",
    "tools/rocq/source_safety_range_call.v": "aef844e2a0e53ee10666e71ba344eeea1d81e3d75102ed2706f6acdc6ca429d3",
    "tools/rocq/source_safety_ranges.v": "fe20429c3abab04feae0b1353087fefcdf62e65c854dcea02501f70439a1cf52",
    "tools/rocq/source_safety_ranges_review.v": "6d48397656220dd05de7ba49c27e9e80667b2a924f703027542a38a0babdd778",
    "tools/toolchain/cli/holdfast_parser.py": "bb3cd55fecf6f4d394c8e1d5d0ee453c0771d2accf80a0d3dad2c656d304bbb5",
    "tools/toolchain/model_check.py": "fcb63ef4d24b6d920de8326c4d2cadfda412226c9e9c0209b478049070e5c9a0",
    "tools/toolchain/model_replay.py": "74bdc4ad55f200c9423415c1e2f6f8579b7768a46894094df3159fe18da9ad5e",
    "tools/toolchain/native_parser.py": "f5bfa55604b1a8b4cedf4d359186a634d6e02f589ba0b237695b8d6145715336",
    "tools/toolchain/packet_execution.py": "939d1255b1f5ad37bd86cc612c2f448972ac1875691acaeadf6b0ff830140c63",
    "tools/toolchain/packet_protected.py": "9b4d9391be052e5faade966169a389da1b3913cbc08e6151a4d2e697fc22c3a0",
    "tools/toolchain/parser/Declarations.hf": "edc418be064c912a46175544bf8a070cd1dfae32fb6c6ba5feda90f6247d56d1",
    "tools/toolchain/parser/Pure.hf": "635cec5aeaff3c3d040aa34c9f5f1162fcd0aa7059915de44492998ad18d55ad",
    "tools/toolchain/parser/Types.hf": "a2b6224002e992e0084f82939a441b9e4444361bd13908db1c8704e071585128",
    "tools/toolchain/session_relay.py": "e12ce948117de257dfb5e5e0d1fbd79f51367d55b3622a2baa3a2bdbe80474e1",
    "tools/toolchain/source_theory.py": "d7dd365d98f4a4961a067883e1e17556a66c8568dd59240623fa66435b51d1f5",
}


INSPECTION_REVISION: Final = "4004a2db1b62cf91a9bc4ffb67f2a288636a03b5"

# Separate parser inspection dependencies and the command environment registry.
INSPECTION_SOURCES: Final = {
    **OWNER_SOURCES,
    "tools/pyproject.toml": "e44592dfcd8a2be49db0ca91a95620ada9576200a216118a11705fdb2abaf34f",
    "tools/run.py": "e212133dc5490cfe4cf21049716726a518fc8b8681370c006c6f57e491539be2",
    "tools/toolchain/__init__.py": "d038a4c8c8a9ce3bcd2a3e98ad0fa4cd5ff1b4cb7a8a639389a440e0aa1e960a",
    "tools/toolchain/_isolated_worker.py": "9600aca0bd111cef9f432ac044a4b94718fab3d3a264759460f9a3aa4ada5608",
    "tools/toolchain/cli/holdfast_parser.py": "79131be486d1562fecc95cf69dd5ce83835059ec4dca32aa0360b11df85cf1a0",
    "tools/toolchain/commands.py": "6364ce8d2d0d7cba0c0bf7acd1d40a1b427835b64ac21a823164d755ab6d4994",
    "tools/toolchain/elaborate.py": "7e5edeb4a74e42ab807f4c0f69703c5a2f53778f44fddd5ea102ed903485636c",
    "tools/toolchain/graded_lowerer.py": "6e6654b52bf4b4446e912ca0dc6e53267ba7baaf541bb5588686e5bfecdcbce8",
    "tools/toolchain/graded_source.py": "75979e476873ab4ec2ff3d4bff69d416b0262715103f91535182f30171493087",
    "tools/toolchain/hashing.py": "34f079f24f19bf886535b488285ffb6a16dc6bd0ad4738b2869726c53ab56f62",
    "tools/toolchain/loans.py": "63ce5423e6a2642eef8a754836e950c2ab94019f195a340c02396ee87cb28f7a",
    "tools/toolchain/lsp_workspace.py": "3252a11b265f60316f25cd7eefc0ea2025d36e1fb8851ba4eed8c642101b593b",
    "tools/toolchain/meta_descriptors.py": "1e8f33ddf82ecc1859a7c7950b72ff1e9661a674304df0f81bfc0ceb90787bca",
    "tools/toolchain/model_check.py": "f07e7930be06b39e50882072015050704d3c1b077f23e12fe7a34914bfd0a991",
    "tools/toolchain/parser.py": "a89c06d4170fa6e93ac80d3042bfd8a5fcfde05106c1b8190fee1bf746e60b36",
    "tools/toolchain/proof_harness.py": "407edf4e6b617b40ba577e59e3c8851676db77243e4a34ebb9488bc61d55983e",
    "tools/toolchain/source.py": "cf50f5271303dc1ef3e17eeb51ec38ff0318f69668d314f03ccb19a2542a747e",
    "tools/toolchain/toolenv.py": "285469fb60c0603b4989c345d13030d7212a544e37288d19d264e8d28b10d097",
    "tools/uv.lock": "f4661e8a7c5c8e8fdf2311d54a3061869d314e6bb2c9eb1e0ce829950b6b65ce",
}


BUNDLE_REVISION: Final = "4396493280e7a85b9b16ce11cc636bf7fb37e1dd"

# The combined pilot adds a package input for region replay and a separate expression parser.
BUNDLE_SOURCES: Final = {
    **INSPECTION_SOURCES,
    "tools/pyproject.toml": "a86db73504357a99693f275cc0467ffb6b45d6e8488c6ade984f708cc2a538a6",
    "tools/rocq/handler_campaign.v": "1fa985d292a4ccacde1f7ea924a4d28f7c0db326fc882a048928b93fd2aed90d",
    "tools/rocq/handler_drain.v": "519d059108dc474e3b3a04322936c8816245720fbe054baca17bb4c011b67edd",
    "tools/rocq/handler_turnover.v": "9e11678a57f5339871abb8d40ebddc731462d2302f3d2dfcbdb3eb3a664e36c9",
    "tools/rocq/loan_region_review.v": "d25c8baa5c26998cee646aa7d644772214a0e60d58e9a2ab728a0f6e1a75a534",
    "tools/toolchain/cli/holdfast_parser.py": "aa788974b2bfae7614cc967a59b3003a2be230e2194b33ea7c05e00e2e8f8814",
    "tools/toolchain/cli/holdfast_test.py": "e48ba1cf5c6140d5acf2a2d89a617594befeb2728e4a821d8129f7d258d02b4d",
    "tools/toolchain/commands.py": "88dee698369ae93ce17f425675da3433fe5230a573dd467f757abbd141728c05",
    "tools/toolchain/elaborate.py": "225adb99d4e2c61e2d4e23a3dcf480f4ca4a709426be3cf02ed5c6c33bdd3016",
    "tools/toolchain/freehold_pilot.py": "0f1e72113f1d0bc78930d5187a66317db7c0e407c8119e2b5d33cd2fd26a7be4",
    "tools/toolchain/handler_dispatch.c": "dad552e1d5ecdbe8cc4175243ce3daaa7195f673f6772a365875da69c75a3813",
    "tools/toolchain/handler_dispatch_oracle.c": "c0f0cea5602e042362aea49d11dc8245cbc7429968a83e957800021af17eadb2",
    "tools/toolchain/handler_request.py": "57621a6bbc24c033dbb87529e6b599b6466354f2f6b272341a68654c36c5499b",
    "tools/toolchain/handler_request_native.py": "417378f07d4e19b11e517557b1fca3c4953d05a2e10f49796ff9445bd0a111da",
    "tools/toolchain/loan_saturation.py": "3976ca2f0a30bce0e78671010cd7dba99f3dbec98e1b793381d0e1c8f2db1847",
    "tools/toolchain/loans.py": "feb108b99c7ef741df769139f7db6d42df3667d3070c04388001ae65bfd2eef7",
    "tools/toolchain/native_parser.py": "d80edb6e41758d23cd01db5bfd42e650606fdc330b6f1a460d18e16f431bb3db",
    "tools/toolchain/package_cases.py": "0eb535f7e4ccd61d87ccf06024b35957eae3f3aa8f080302e580553e319924a7",
    "tools/toolchain/package_selection.py": "d41becfdd35e32222a794a3426e6f3b3f71ef7855895c23bd5aa7228caae6cd3",
    "tools/toolchain/parser/Declarations.hf": "89c86a3dc43255b514fcb3a0a60be4192980e192f55c0d3ae4cc0cbffde8d90f",
    "tools/toolchain/parser/Expressions.hf": "26d82c85a9ae00ff3a927e0387c816a64817fc82d95bf3426ced66fab3f120e5",
    "tools/toolchain/parser/Types.hf": "dc4a4fbe4d98cc963db6b2927be0a008316007a886f4fd8b4565ec9677a15606",
    "tools/toolchain/parser/expressions_driver.c": "5daaa53ca2188d2bfea006ed2eec1dea7723ed894380eda0cda0274c9413cd69",
    "tools/toolchain/parser/pure_driver.c": "1e862adb74b090c6383e304828852dbb987b4fa7a5c7ee2b9af2fcbe35ae1771",
    "tools/toolchain/regions.py": "c5abd3fcf791f5ecdcea813f0a3a20c283de742a5a5be3a2099c4de5da63e59e",
    "tools/toolchain/release_closure.py": "189e4f9c59444c64e669576496608ecaf39c9b2d824dc7769731ca0f588ba5b9",
    "tools/toolchain/source_theory.py": "47960b97247e302be32ba958cd893b13e4121e355a7f782854ddefe682e03250",
    "tools/toolchain/suite_mutation.py": "5a44006f65130e530837a82035cdac2a77ab3c6f5d5240ac05fa6483545c3e4d",
    "tools/toolchain/suite_properties.py": "7fa68315781fa26ea1dfbd7065dc4c04eac4122d5de0c08a4d15641cc343d1e6",
    "tools/toolchain/sync_lowering.py": "8304014b3e23579e6a897be935c60854667b401199d0cfe98aba1497eadb4a8b",
    "tools/toolchain/testing.py": "86c75b4c214463bfe155925dd08ee9ff7eabc8c67262277180300c0ebda7e6a4",
    "tools/uv.lock": "b269dd85b2f14b56bfc27441e55c0ac3e8ae251cae334ae95fbac3e33b8786dc",
}


def reviewed_sources(revision: str) -> Mapping[str, str]:
    """Use the latest reviewed inventory unless a historical replay names its own."""
    return {
        PRIOR_REVIEWED_REVISION: _PRIOR_REVIEWED_SOURCES,
        BODY_REVISION: _BODY_SOURCES,
        CONTRACT_REVISION: _CONTRACT_SOURCES,
        REVIEWED_REVISION: _REVIEWED_SOURCES,
        RECONSTRUCTION_REVISION: RECONSTRUCTION_SOURCES,
        CLIGHT_REVISION: CLIGHT_SOURCES,
        SESSION_REVISION: SESSION_SOURCES,
        REPRESENTATION_REVISION: REPRESENTATION_SOURCES,
        NATIVE_V2_REVISION: NATIVE_V2_SOURCES,
        SLOT_REVISION: SLOT_SOURCES,
        DECISION_REVISION: DECISION_SOURCES,
        HEADER_REVISION: HEADER_SOURCES,
        REJECTION_REVISION: REJECTION_SOURCES,
        COVERAGE_REVISION: COVERAGE_SOURCES,
        PACKET_SUCCESS_REVISION: PACKET_SUCCESS_SOURCES,
        PACKET_INSTANCE_REVISION: PACKET_INSTANCE_SOURCES,
        PACKET_EXECUTION_REVISION: PACKET_EXECUTION_SOURCES,
        SENTRY_REVISION: SENTRY_SOURCES,
        ROUNDTRIP_REVISION: ROUNDTRIP_SOURCES,
        HANDOFF_REVISION: HANDOFF_SOURCES,
        SCHEDULE_REVISION: SCHEDULE_SOURCES,
        VERDICT_REVISION: VERDICT_SOURCES,
        STORAGE_REVISION: STORAGE_SOURCES,
        OWNER_REVISION: OWNER_SOURCES,
        INSPECTION_REVISION: INSPECTION_SOURCES,
    }.get(revision, BUNDLE_SOURCES)


def requires_clight(revision: str) -> bool:
    """New packet handoffs bind erased span resources and the Q39 replay together."""
    return requires_packet_reconstruction(revision) and revision != RECONSTRUCTION_REVISION


def requires_representation(revision: str) -> bool:
    """Only historical expression replays predate the internal nodes and memory laws."""
    return requires_clight(revision) and revision not in (CLIGHT_REVISION, SESSION_REVISION)


def requires_packet_read(revision: str) -> bool:
    """The first representation replay predates the checksum call proof."""
    return requires_representation(revision) and revision != REPRESENTATION_REVISION


def requires_native_v2(revision: str) -> bool:
    """Require executable constructor arms and module constants on new client exports."""
    return requires_representation(revision) and revision != REPRESENTATION_REVISION


def requires_slots(revision: str) -> bool:
    """The first schema 2 delivery predates the slot replay."""
    return requires_native_v2(revision) and revision != NATIVE_V2_REVISION


def requires_packet_loop(revision: str) -> bool:
    """Require the caller and full loop after the original reader delivery."""
    return requires_packet_read(revision) and revision != NATIVE_V2_REVISION


def requires_packet_decision(revision: str) -> bool:
    """Require the validator decision and full lowering after the first loop replay."""
    return requires_packet_loop(revision) and revision != SLOT_REVISION


def requires_packet_header(revision: str) -> bool:
    """The first validator decision replay predates the header reads."""
    return requires_packet_decision(revision) and revision != DECISION_REVISION


def requires_rejections(revision: str) -> bool:
    """The original header replay stopped before guard execution and either exit."""
    return requires_packet_header(revision) and revision != HEADER_REVISION


def requires_operation_coverage(revision: str) -> bool:
    """Require each observed builtin's typed premise after the original rejection replay."""
    return requires_rejections(revision) and revision != REJECTION_REVISION


def requires_packet_success(revision: str) -> bool:
    """Require writer, copy and publication evidence beyond the rejection-only inventory."""
    return requires_operation_coverage(revision) and revision != COVERAGE_REVISION


def requires_packet_instance(revision: str) -> bool:
    """Require the specialized Clight instance and all-exit histories on later pins."""
    return requires_packet_success(revision) and revision != PACKET_SUCCESS_REVISION


def requires_packet_execution(revision: str) -> bool:
    """Require the native parser, checked caller and executed byte histories on subsequent pins."""
    return requires_packet_instance(revision) and revision != PACKET_INSTANCE_REVISION


def requires_packet_sentry(revision: str) -> bool:
    """The guarded entry and the annotated native proof inputs arrived together."""
    return requires_packet_execution(revision) and revision != PACKET_EXECUTION_REVISION


def requires_packet_roundtrip(revision: str) -> bool:
    """Require resumed caller proofs and external assembler bindings on later pins."""
    return requires_packet_sentry(revision) and revision != SENTRY_REVISION


def requires_packet_handoff(revision: str) -> bool:
    """Require callback and restart proofs and the native placement certificates together."""
    return requires_packet_roundtrip(revision) and revision != ROUNDTRIP_REVISION


def requires_packet_schedule(revision: str) -> bool:
    """Require the ordered callback schedule and corresponding native and copy proofs."""
    return requires_packet_handoff(revision) and revision != HANDOFF_REVISION


def requires_packet_verdict(revision: str) -> bool:
    """Bind the protected verdict and native route proofs for subsequent handoffs."""
    return requires_packet_schedule(revision) and revision != SCHEDULE_REVISION


def requires_packet_storage(revision: str) -> bool:
    """Require the storage, observation and guard-branch witnesses at this join and beyond."""
    return requires_packet_verdict(revision) and revision != VERDICT_REVISION


def requires_packet_owner(revision: str) -> bool:
    """Require the packed call, reader and owner proofs after the initial storage replay."""
    return requires_packet_storage(revision) and revision != STORAGE_REVISION


def requires_control_expressions(revision: str) -> bool:
    """The combined pilot adds native expression nodes to each control operand."""
    return requires_packet_owner(revision) and revision not in (OWNER_REVISION, INSPECTION_REVISION)


def uses_loan_saturation(revision: str) -> bool:
    """Include the region replay module in package fingerprints from the combined pilot onward."""
    return requires_packet_owner(revision) and revision not in (OWNER_REVISION, INSPECTION_REVISION)


def uses_mapped_frontend(revision: str) -> bool:
    """The first package frontend with mappings also names the disjointness diagnostic."""
    return requires_packet_decision(revision) and revision != DECISION_REVISION


_QUALIFIED: Final = "local-qualified-pending-external"
_PARTIAL: Final = "local-partial-pending-external"
_CLOSED: Final = "closed"

# Item -> (module stem, CLI arguments, status, present optional sibling stems).
# The sibling loop_borrowing.py is listed by the producer but is absent from the
# reviewed revision; lending_loop_lowering.py is the present Q25cf sibling.
_SPECS: Final[dict[str, tuple[str, str, str, tuple[str, ...]]]] = {
    "Q25ap": ("packet_entry_audit", "holdfast-parser audit-packet-entry", _QUALIFIED, ()),
    "Q25as": ("core_soundness", "holdfast-parser check-core-soundness --packet-validator", _QUALIFIED, ()),
    "Q25at": ("frontend_correspondence", "holdfast-parser check-frontend-correspondence", _PARTIAL,
              ("elaborate", "packet_source_core")),
    "Q25au": ("diagnostic_session", "holdfast-parser diagnose-session --qualify", _CLOSED, ()),
    "Q25av": ("core_repair_trial", "holdfast-parser run-repair-trial", _QUALIFIED, ()),
    "Q25aw": ("runtime_primitives", "holdfast-parser check-primitives", _QUALIFIED, ()),
    "Q25ay": ("runtime_ownership", "holdfast-parser check-ownership", _QUALIFIED, ()),
    "Q25az": ("sync_lowering", "holdfast-parser lower-sync", _QUALIFIED, ()),
    "Q25ba": ("first_slice", "holdfast-parser first-slice", _QUALIFIED, ()),
    "Q25bb": ("copy_service_trial", "holdfast-parser qualify-copy-service", _QUALIFIED, ()),
    "Q25bc": ("release_closure", "holdfast-parser qualify-release-closure", _QUALIFIED, ()),
    "Q25bd": ("maintenance_rehearsal", "holdfast-parser rehearse-maintenance", _QUALIFIED, ()),
    "Q25be": ("graded_source", "holdfast-parser check-grades", _PARTIAL, ("graded_lowering_erasure",)),
    "Q25bf": ("handler_laws", "holdfast-parser check-handlers", _QUALIFIED, ()),
    "Q25bg": ("extension_clients", "holdfast-parser check-extension-clients", _QUALIFIED, ()),
    "Q25bh": ("mutation_laws", "holdfast-parser check-cells", _QUALIFIED, ()),
    "Q25bi": ("extension_clients", "holdfast-parser check-extension-clients", _QUALIFIED, ()),
    "Q25bj": ("graded_source", "holdfast-parser check-grades", _CLOSED, ()),
    "Q25bl": ("extension_clients", "holdfast-parser check-extension-clients", _QUALIFIED, ()),
    "Q25bp": ("assurance_presets", "holdfast-parser check-assurance", _QUALIFIED, ()),
    "Q25bs": ("arena_systems_trial", "holdfast-parser check-arena-trial", _QUALIFIED, ()),
    "Q25bx": ("bounded_pool", "holdfast-parser check-pool", _QUALIFIED, ()),
    "Q25cd": ("two_phase_lowering", "holdfast-parser check-two-phase-lowering", _QUALIFIED, ()),
    "Q25cf": ("loans", "holdfast-borrow-compare", _PARTIAL, ("lending_loop_lowering",)),
    "Q25cg": ("proof_transfer_trial", "holdfast-parser run-proof-transfer-trial", _CLOSED, ()),
    "Q25cq": ("sync_dwarf", "holdfast-parser emit-sync-dwarf", _QUALIFIED, ()),
    "Q25cx": ("meta_descriptors", "holdfast-parser derive-codec --qualify", _CLOSED, ("meta_construction",)),
    "Q25cy": ("meta_construction", "holdfast-parser check-hygiene", _CLOSED, ()),
    "Q25dd": ("native_stage0_ir", "holdfast-parser check-native-ir", _QUALIFIED, ()),
    "Q25dt": ("lowering_inspection", "holdfast-parser inspect-lowering", _QUALIFIED, ()),
    "Q25eg": ("package_evidence", "holdfast-parser compare-package-evidence", _QUALIFIED, ()),
    "Q25ek": ("secret_tag_trial", "holdfast-parser check-secret-tag", _QUALIFIED, ()),
    "Q25em": ("release_effects", "holdfast-parser check-release-effects", _QUALIFIED, ()),
    "Q25ep": ("quotient_transfer", "holdfast-parser check-quotient", _CLOSED, ()),
    "Q25eq": ("relational_ifc", "holdfast-parser check-ifc", _QUALIFIED, ()),
    "Q25fd": ("elaboration_conversion_trial", "holdfast-parser check-graded-core", _CLOSED, ("graded_core_closure",)),
    "Q25fe": ("smt_trial", "holdfast-parser smt-trial --qualify", _CLOSED, ()),
    "Q25fg": ("opaque_loan_trial", "holdfast-parser check-opaque-loans", _QUALIFIED, ()),
    "Q25fp": ("proof_harness", "holdfast-parser proof-harness --qualify", _CLOSED, ()),
}

_PACKET_OUTCOMES: Final = {
    "framing_short": "FramingShort",
    "bad_magic_or_flags": "BadMagicOrFlags",
    "length_out_of_bounds": "LengthOutOfBounds",
    "protocol_error": "ChecksumRejected",
    "success_returned_view": "ValidatedPacket",
    "success_with_inline_proof": "ValidatedPacket",
}
_CORE_NEGATIVE_CONTROLS: Final = {
    "write_shared_pkt": "without exclusive access",
    "dropped_error_loan_restore": "leaked local loan",
    "proof_only_result_init": "Uninit",
}
_CORE_ROCQ_UNITS: Final = (
    "sync_core", "sync_core_prog_1", "sync_core_prog_2", "sync_core_prog_3",
    "sync_core_prog_4", "sync_core_prog_5", "sync_core_prog_6",
)
COPY_SERVICE_LAWS: Final = (
    "occupancy_wrap_exact",
    "occupancy_empty_vs_full_distinct",
    "represented_live_id_scan_exact",
    "represented_live_id_scan_membership",
    "wrapped_live_id_scan_witness",
    "reclaim_refused_while_readers_active",
    "fifo_submit_take_order",
    "staged_snapshot_immune_to_source_mutation",
    "take_initializes_prefix_preserves_suffix",
    "refusals_preserve_ring_and_outputs",
    "disjoint_views_preserved",
    "overlapping_views_refused",
    "opaque_caller_survives_rep_change",
    "weakened_law_refuses_caller",
    "tightened_limit_excludes_frozen_caller",
)
COPY_LIVE_ID_THEOREMS: Final = (
    "CopyLiveIdBinding.authored_live_id_scan_exact",
    "CopyLiveIdBinding.authored_live_id_scan_membership",
)
_COPY_SOURCE_LAW_FIELDS: Final = (
    "accepted", "rocq_laws_verified", "rocq_laws_axioms", "rocq_laws_theorems",
)
_COPY_SOURCE_FIELDS: Final = (
    "source_sha256", "gallina_sha256", "solver_ledger", "rocq_replayed", "rocq_axioms", "live_id_binding",
)
_SHA256: Final = re.compile(r"[0-9a-f]{64}")
_REVISION: Final = re.compile(r"[0-9a-f]{40}")


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(f"HoldFast handoff census: {message}")


def _mapping(value: object, label: str) -> Mapping[str, object]:
    _require(isinstance(value, Mapping), f"{label} must be an object")
    mapped = cast(Mapping[object, object], value)
    result: dict[str, object] = {}
    for key, item in mapped.items():
        if isinstance(key, str):
            result[key] = item
        else:
            _require(False, f"{label} must have string keys")
    return result


def _module_path(stem: str) -> str:
    return f"tools/toolchain/{stem}.py"


def _closure_digest(closure: Mapping[str, object], path: str) -> str:
    digest = closure.get(path)
    if not isinstance(digest, str) or _SHA256.fullmatch(digest) is None:
        raise ValueError(f"HoldFast handoff census: source_closure lacks a valid SHA-256 for {path}")
    return digest


def _check_exact_fields(report: Mapping[str, object], expected: Mapping[str, object], label: str) -> None:
    _require(report.keys() == expected.keys(), f"{label} report inventory differs from reviewed scope")
    for field, value in expected.items():
        observed = report[field]
        if isinstance(value, Mapping):
            _check_exact_fields(_mapping(observed, f"{label} {field}"), _mapping(value, field), f"{label} {field}")
        else:
            # JSON booleans must not silently compare equal to integers.
            _require(type(observed) is type(value) and observed == value,
                     f"{label} {field} differs from reviewed scope")


def has_copy_source_law_coverage(revision: str) -> bool:
    """The strengthened census requires full Q25bb source-law coverage."""
    return revision not in LEGACY_REVISIONS and revision != PRIOR_REVIEWED_REVISION


def copy_source_law_coverage(qualification: Mapping[str, object]) -> dict[str, object]:
    """Project the retained Q25bb qualification onto the live handoff coverage."""
    source = _mapping(qualification.get("source_example"), "Q25bb qualification source_example")
    return {
        "ran": True,
        "check": "copy-service-source-laws",
        **{field: qualification.get(field) for field in _COPY_SOURCE_LAW_FIELDS},
        "source_example": {field: source.get(field) for field in _COPY_SOURCE_FIELDS},
    }


# The renamed example changes provenance in its elaboration. The generated
# live-ID comparison still has the same byte identity.
COPY_GALLINA_TRANSITION: Final = (
    "9f42ac7acf2a2b9235f61ec06c50827743edbb3f197c8172642a1e3dd589c575",
    "1180f6527c999dbeee8424710c645904eb4322625c12a5ca28437eee7d7c8f2d",
)
COPY_POSTCONDITIONS_GALLINA: Final = "bbe9f25fae38dff30487f0162374d116c51ba041824444e3e4cb6d8abfb5bdb6"


def _check_copy_report(report: Mapping[str, object], closure: Mapping[str, object], *, revision: str) -> None:
    gallina = COPY_GALLINA_TRANSITION[1 if handoff_project(revision) == "freehold" else 0]
    if requires_packet_schedule(revision):
        gallina = COPY_POSTCONDITIONS_GALLINA
    expected: dict[str, object] = {
        "ran": True,
        "check": "copy-service-source-laws",
        "accepted": True,
        "rocq_laws_verified": True,
        "rocq_laws_axioms": [],
        "rocq_laws_theorems": list(COPY_SERVICE_LAWS),
        "source_example": {
            "source_sha256": _closure_digest(closure, "examples/copy_service.hf"),
            "gallina_sha256": gallina,
            "solver_ledger": [],
            "rocq_replayed": True,
            "rocq_axioms": [],
            "live_id_binding": {
                "binding_sha256": "0729a4a88e92e310d2bc622fa51b7842f7524a0b3a46885cd669851bcddb2f4b",
                "laws_sha256": _closure_digest(closure, "tools/rocq/copy_service_laws.v"),
                "theorems": list(COPY_LIVE_ID_THEOREMS),
                "rocq_replayed": True,
            },
        },
    }
    _check_exact_fields(report, expected, "Q25bb")


def requires_packet_file(revision: str) -> bool:
    """Require the complete packet file, outcome comparison and caller law together."""
    return has_copy_source_law_coverage(revision) and revision not in {BODY_REVISION, CONTRACT_REVISION}


def requires_packet_reconstruction(revision: str) -> bool:
    """Require the module erasure and reconstructed packet proof subjects together."""
    return requires_packet_file(revision) and revision != REVIEWED_REVISION


def _check_core_report(report: Mapping[str, object], *, live: bool, revision: str) -> None:
    units = list(_CORE_ROCQ_UNITS)
    if requires_packet_file(revision):
        units.extend(("packet_span_layout", "packet_authored_core", "packet_caller"))
    if has_copy_source_law_coverage(revision):
        units.append("packet_core_erasure")
    expected: dict[str, object] = {
        "accepted": True,
        "positive_cases": list(_PACKET_OUTCOMES),
        "packet_outcomes": _PACKET_OUTCOMES,
        "negative_controls": _CORE_NEGATIVE_CONTROLS,
        "proof_erasure_verified": True,
        "rocq_verified": True,
        "rocq_units": units,
    }
    if live:
        expected.update({"ran": True, "check": "packet-core-model"})
    _check_exact_fields(report, expected, "Q25as")


def validate_handoff_census(
    handoff: Mapping[str, object], *, core_report: Mapping[str, object] | None = None,
) -> None:
    """Check producer identities and the core report against the reviewed scope.

    The caller binds the manifest and (if supplied) the separately retained
    core report to their authenticated byte identities before calling. This is
    an offline consistency check; it does not replay proof or target artifacts.
    """
    revision = handoff.get("git_revision")
    if not isinstance(revision, str) or _REVISION.fullmatch(revision) is None:
        raise ValueError("HoldFast handoff census: malformed git_revision")
    if revision in LEGACY_REVISIONS:
        return
    _require(type(handoff.get("schema")) is int and handoff["schema"] == 1,
             "unsupported producer schema")
    _require(handoff.get("run_live_checks") is True and handoff.get("replay_rocq") is True,
             "reviewed handoff requires live checks and producer Rocq replay")
    closure = _mapping(handoff.get("source_closure"), "source_closure")
    strengthened = has_copy_source_law_coverage(revision)
    reconstruction = requires_packet_reconstruction(revision)
    if requires_packet_roundtrip(revision):
        _require(not any(path == "tools/cheriasm" or path.startswith("tools/cheriasm/") for path in closure),
                 "source_closure contains tracked CheriAsm files")
    for path, digest in reviewed_sources(revision).items():
        _require(_closure_digest(closure, path) == digest, f"unreviewed source_closure input {path}")
    _require(_module_path("loop_borrowing") not in closure, "unreviewed Q25cf optional sibling")

    producers = _mapping(handoff.get("local_producers"), "local_producers")
    _require(producers.keys() == _SPECS.keys(), "local_producers item inventory differs from reviewed census")
    core_live: Mapping[str, object] | None = None
    for item, spec in _SPECS.items():
        stem, command, status, siblings = spec
        if item == "Q25fg" and requires_clight(revision):
            status, siblings = _CLOSED, ("loan_pair_routes",)
        if item == "Q25fd" and requires_packet_execution(revision):
            stem, siblings = "graded_core_closure", ()
        sibling_paths = [_module_path(sibling) for sibling in siblings]
        if item == "Q25aw" and requires_packet_schedule(revision):
            sibling_paths.extend(("tools/toolchain/utf8_scan.py", "tools/toolchain/utf8_scan.c"))
        entry = _mapping(producers[item], item)
        path = _module_path(stem)
        expected: dict[str, object] = {
            "item": item,
            "module_path": path,
            "module_sha256": _closure_digest(closure, path),
            "present": True,
            "cli_command": f"python3 tools/run.py {command}",
            "local_status": status,
            "optional_sibling_modules": {
                sibling: _closure_digest(closure, sibling) for sibling in sibling_paths
            },
        }
        _require(entry.keys() == expected.keys() | {"live_check"}, f"{item} entry fields differ from census")
        for field, value in expected.items():
            observed = entry[field]
            _require(type(observed) is type(value) and observed == value,
                     f"{item} {field} differs from source_closure or reviewed census")
        live = _mapping(entry["live_check"], f"{item}.live_check")
        _require(live.get("ran") is True and type(live.get("accepted")) is bool,
                 f"{item} live_check lacks a Boolean result from an executed check")
        if reconstruction:
            if item == "Q25ba":
                _check_exact_fields(live, {
                    "ran": True, "accepted": False, "check": "foundation-inventory",
                    "carrier_laws_count": 12,
                    "missing_deployed_claims": [
                        "entry_descriptor_validity", "packet_functional_result", "returned_view_authority",
                    ],
                }, item)
            else:
                _require(live["accepted"] is True, f"{item} local producer did not accept")
        if item == "Q25fd" and requires_packet_execution(revision):
            _check_exact_fields(live, {"ran": True, "accepted": True, "rocq_replayed": True}, item)
        if item == "Q25as":
            _check_core_report(live, live=True, revision=revision)
            core_live = live
        if item == "Q25bb" and strengthened:
            _check_copy_report(live, closure, revision=revision)
        if item == "Q25bx" and requires_operation_coverage(revision):
            _check_exact_fields(live, {
                "ran": True, "accepted": True, "case_count": 5, "rocq_replayed": True, "siblings": {},
            }, item)
        if item == "Q25fg" and revision not in {PRIOR_REVIEWED_REVISION, BODY_REVISION}:
            _require(live.get("accepted") is True and live.get("rocq_replayed") is True,
                     "Q25fg requires both trial and package proof replay")
            if requires_clight(revision):
                _check_exact_fields(live, {
                    "ran": True, "accepted": True, "rocq_replayed": True,
                    "siblings": {_module_path("loan_pair_routes"): {
                        "accepted": True, "entrypoint": None, "module": "toolchain.loan_pair_routes",
                    }},
                }, item)
    if core_report is not None:
        _check_core_report(core_report, live=False, revision=revision)
        _require(core_live is not None and dict(core_report) == {
            field: value for field, value in core_live.items() if field not in {"ran", "check"}
        }, "retained core report differs from handoff Q25as live_check")
