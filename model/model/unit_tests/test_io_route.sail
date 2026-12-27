// SPDX-License-Identifier: BSD-2-Clause
// [Platform device contracts](../../../docs/hardware/platform-device-contracts.md)

$[test]
function test_unclaimed_io_and_rom() -> unit = {
  let hole = Physaddr(plat_uart_base + plat_uart_size);
  let saved = htif_tohost_base;
  htif_tohost_base = Some(bits_of(hole));
  assert(not(fast_ram_access_ok(bits_of(hole), 8, 1)));
  assert(not(fast_pma_access_ok(bits_of(hole), 8, 2)));
  match mem_read(Load(Data), hole, 8, false, false) {
    Err(p, E_Load_Access_Fault()) => assert(p == hole),
    _ => assert(false, "unclaimed IO read reached storage or HTIF"),
  };
  match mem_write_ea(hole, 8, Store(Data), false, false) {
    Err(p, E_SAMO_Access_Fault()) => assert(p == hole),
    _ => assert(false, "unclaimed IO store address accepted"),
  };
  match mem_write_value(hole, 8, zeros(), Store(Data), false, false) {
    Err(p, E_SAMO_Access_Fault()) => assert(p == hole),
    _ => assert(false, "unclaimed IO store reached storage or HTIF"),
  };
  htif_tohost_base = saved;

  let first = config memory.dtb_address : bits(64);
  let last = plat_boot_rom_base - 8;
  assert(not(within_platform_rom(Physaddr(first - 1), 1)));
  assert(not(within_platform_rom(Physaddr(last + 1), 8)));
  assert(not(within_platform_rom(Physaddr(plat_boot_rom_base + plat_boot_rom_size - 1), 2)));
  foreach (i from 0 to 2) {
    let addr = Physaddr(if i == 0 then first else if i == 1 then last else plat_boot_rom_base);
    assert(not(fast_ram_access_ok(bits_of(addr), 8, 1)));
    match mem_read_meta(Load(Data), addr, 8, false, false, true) {
      Ok(_, tag) => assert(not(tag)),
      _ => assert(false, "complete ROM read refused"),
    };
    match mem_read(InstructionFetch(), addr, 4, false, false) {
      Err(_, E_Fetch_Access_Fault()) => (),
      _ => assert(false, "ROM accepted instruction fetch"),
    };
    match mem_write_value(addr, 8, zeros(), Store(Data), false, false) {
      Err(_, E_SAMO_Access_Fault()) => (),
      _ => assert(false, "ROM accepted store"),
    };
  };
}

$[test]
function test_polled_uart_bus() -> unit = {
  uart_reset();
  let status = Physaddr(plat_uart_base + UART_STATUS);
  let rx = Physaddr(plat_uart_base + UART_RDATA);
  let tx = Physaddr(plat_uart_base + UART_WDATA);
  assert(not(fast_ram_access_ok(bits_of(status), 4, 1)));
  assert(not(fast_ram_access_ok(bits_of(tx), 4, 2)));
  match mem_read_meta(Load(Data), status, 4, false, false, true) {
    Ok(word, tag) => assert(word == 0x0000003c & not(tag)),
    _ => assert(false, "UART reset status"),
  };
  match mem_write_value(tx, 4, 0xabcdef5a, Store(Data), false, false) {
    Ok(true) => assert(uart_tx == Some(0x5a)),
    _ => assert(false, "UART byte was not staged"),
  };
  match mem_write_value(tx, 4, zeros(), Store(Data), false, false) {
    Err(_, E_SAMO_Access_Fault()) => assert(uart_tx == Some(0x5a)),
    _ => assert(false, "UART overwrote a pending byte"),
  };
  match mem_read(Load(Data), rx, 4, false, false) {
    Err(_, E_Load_Access_Fault()) => (),
    _ => assert(false, "UART accepted an empty read"),
  };
  let _ = uart_edge(None(), Some(0xa5), false);
  match mem_read(Load(Data), rx, 8, false, false) {
    Err(_, E_Load_Access_Fault()) => assert(uart_rx == Some(0xa5)),
    _ => assert(false, "UART accepted a wide read"),
  };
  match mem_read(Load(Data), status, 4, false, false) {
    Ok(word) => assert(word == 0x00000013),
    _ => assert(false, "UART full status"),
  };
  match mem_read(Load(Data), rx, 4, false, false) {
    Ok(word) => assert(word == 0x000000a5 & uart_rx == None()),
    _ => assert(false, "UART failed to deliver the buffered byte"),
  };
  match mem_write_value(status, 4, zeros(), Store(Data), false, false) {
    Err(_, E_SAMO_Access_Fault()) => (),
    _ => assert(false, "status must be read-only"),
  };
  match mem_read(Load(Data), tx, 4, false, false) {
    Err(_, E_Load_Access_Fault()) => (),
    _ => assert(false, "transmit must be write-only"),
  };
  match mem_read(Load(Data), Physaddr(plat_uart_base), 4, false, false) {
    Err(_, E_Load_Access_Fault()) => (),
    _ => assert(false, "reserved register"),
  };
  assert(uart_tx == Some(0x5a));
  uart_reset();
}

$[test]
function test_uart_simultaneous_edges() -> unit = {
  uart_reset();
  let read_request = Some((false, UART_RDATA, 0x00000000));
  let write_request = Some((true, UART_WDATA, 0x000000cd));
  assert(uart_edge(read_request, Some(0x01), false) == None());
  assert(uart_edge(read_request, Some(0x02), false) == Some(0x00000001));
  assert(uart_rx == None());
  assert(uart_edge(write_request, None(), true) == Some(0x00000000));
  assert(uart_tx == Some(0xcd));
  assert(uart_edge(write_request, None(), true) == None());
  assert(uart_tx == None());
  assert(uart_edge(Some((false, UART_STATUS, 0x00000000)), Some(0xaa), false) == Some(0x0000002c));
  assert(uart_edge(write_request, None(), false) == Some(0x00000000));
  assert(uart_rx == Some(0xaa) & uart_tx == Some(0xcd));
  uart_reset();
  assert(uart_rx == None() & uart_tx == None());
}
