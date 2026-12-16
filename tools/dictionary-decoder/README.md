# Standalone dictionary decode

The [reference geometry](../../docs/hardware/isa-profile.md#11-the-instruction-encoding)
has a 16-bit little-endian header followed by seven 16-bit slots. The fixture
ROM contains four canonical words including `addi x0, x0, 0` at index zero.
The replay checks logical entries 0 through 6 and uses entry 7 for an attempted
entry outside the slot range, including the header. A format trap has zero
word and occupied-slot outputs.

Use the locked Python, Sail and Verilator versions in WSL. Set `replay_dir`
to a directory inside the current checkout's native build lane. Generate the
independently packed fixtures once and pass the same file to both runners.

```sh
mkdir -p "$replay_dir"
python3 tools/dictionary-decoder/vectors.py --full > "$replay_dir/vectors.txt"
bash tools/dictionary-decoder/replay_sail.sh "$replay_dir/sail" < "$replay_dir/vectors.txt"
verilator --binary -Wall --timing --top-module vos_dictionary_decode_tb \
  --Mdir "$replay_dir/rtl" rtl/vos_dictionary_decode.sv \
  tools/dictionary-decoder/vos_dictionary_decode_tb.sv
"$replay_dir/rtl/Vvos_dictionary_decode_tb" "+vectors=$replay_dir/vectors.txt"
```

The comparison covers every reference header and payload position and exercises
allocated and unallocated ROM indices, escape half order, continuation entry
and padding. [R1d-ii](../../PLAN.md#dictionary-decoder) requires another replay
after M1.8b selects the frozen geometry and ROM.
