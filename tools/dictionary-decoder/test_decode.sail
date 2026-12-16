// SPDX-License-Identifier: Apache-2.0

val check_dictionary_vector : (bits(128), bits(3), bool, bits(32), bits(2)) -> bool

function check_dictionary_vector(bundle, entry, expected_trap, expected_word, expected_slots) = {
  let dictionary = [0x78900193, 0x45600113, 0x12300093, 0x00000013];
  let (trap, word, slots) = decode_dictionary_bundle(bundle, entry, dictionary);
  trap == expected_trap & word == expected_word & slots == expected_slots
}

// The C target emits its model entry even when the replay driver supplies main.
function main() -> unit = ()
