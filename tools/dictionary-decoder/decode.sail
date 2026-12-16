// SPDX-License-Identifier: Apache-2.0

default Order dec
$include <prelude.sail>

val decode_dictionary_bundle : forall 'n, 1 <= 'n <= 65536.
  (bits(128), bits(3), vector('n, bits(32))) -> (bool, bits(32), bits(2))

function decode_dictionary_bundle(bundle, entry, dictionary) = {
  let slot = unsigned(entry);
  let header = bundle[15 .. 0];
  let starts = header[6 .. 0];
  let continuations = starts[5 .. 0] @ 0b0;
  if slot == 7 | header[15 .. 6] != 0b0000000000 | (starts & continuations) != 0b0000000 then
    (true, 0x00000000, 0b00)
  else if continuations[slot] == 0b1 then
    (true, 0x00000000, 0b00)
  else {
    let slots = [bundle[127 .. 112], bundle[111 .. 96], bundle[95 .. 80],
                 bundle[79 .. 64], bundle[63 .. 48], bundle[47 .. 32], bundle[31 .. 16]];
    let low = slots[slot];
    if starts[slot] == 0b1 & slot < 6 then
      (false, slots[slot + 1] @ low, 0b10)
    else {
      let index = unsigned(low);
      if index < length(dictionary) then
        (false, dictionary[index], 0b01)
      else
        (true, 0x00000000, 0b00)
    }
  }
}
