// SPDX-License-Identifier: BSD-2-Clause
// [Polled character interface](../../../docs/hardware/platform-device-contracts.md#uart-character-wrapper)

type uart_byte = bits(8)

register uart_rx : option(uart_byte) = None()
register uart_tx : option(uart_byte) = None()

function uart_reset() -> unit = {
  uart_rx = None();
  uart_tx = None();
}

function within_uart forall 'n, 0 < 'n <= max_mem_access .
    (Physaddr(addr) : physaddr, width : int('n)) -> bool =
  plat_have_uart & vos_within_window64(addr, width, plat_uart_base, plat_uart_size)

// One edge. The bus and the external transport both see the old queue state.
// None in the result denotes an absent or refused bus request. A successful
// write returns zero. A simultaneous backend transfer remains independent.
function uart_edge(request : option((bool, int, bits(32))), offer : option(uart_byte),
                   ready : bool) -> option(bits(32)) = {
  let rx = uart_rx;
  let tx = uart_tx;
  let rx_full : bool = match rx { Some(_) => true, None() => false };
  let tx_full : bool = match tx { Some(_) => true, None() => false };
  if not(rx_full) then uart_rx = offer;
  if ready then uart_tx = None();
  match request {
    None() => None(),
    Some((write, offset, value)) => {
      if write then {
        if offset != UART_WDATA | tx_full then return None();
        uart_tx = Some(value[7..0]);
        return Some(zeros());
      };
      if offset == UART_STATUS then {
        var status : bits(32) = zeros();
        status[UART_TXFULL_BIT] = if tx_full then 0b1 else 0b0;
        status[UART_RXFULL_BIT] = if rx_full then 0b1 else 0b0;
        status[UART_TXEMPTY_BIT] = if tx_full then 0b0 else 0b1;
        status[UART_TXIDLE_BIT] = if tx_full then 0b0 else 0b1;
        status[UART_RXIDLE_BIT] = match offer { Some(_) => 0b0, None() => 0b1 };
        status[UART_RXEMPTY_BIT] = if rx_full then 0b0 else 0b1;
        return Some(status);
      };
      if offset != UART_RDATA then return None();
      match rx {
        None() => None(),
        Some(byte) => { uart_rx = None(); Some(zero_extend(32, byte)) },
      }
    },
  }
}

function uart_load forall 'n, 0 < 'n <= max_mem_access .
    (access : MemoryAccessType(mem_payload), addr : physaddr, width : int('n)) -> MemoryOpResult(bits(8 * 'n)) = {
  let ordinary : bool = match access { Load(Data) => true, _ => false };
  if ordinary & width == 4 & vos_is_aligned64(bits_of(addr), width) then {
    let offset = unsigned(bits_of(addr)) - unsigned(plat_uart_base);
    match uart_edge(Some((false, offset, zeros())), None(), false) {
      Some(value) => return Ok(value),
      None() => (),
    };
  };
  Err(addr, accessFaultFromAccessType(access))
}

function uart_store forall 'n, 0 < 'n <= max_mem_access .
    (addr : physaddr, width : int('n), data : bits(8 * 'n)) -> MemoryOpResult(bool) = {
  if width == 4 & vos_is_aligned64(bits_of(addr), width) then {
    let offset = unsigned(bits_of(addr)) - unsigned(plat_uart_base);
    match uart_edge(Some((true, offset, data)), None(), false) {
      Some(_) => return Ok(true),
      None() => (),
    };
  };
  Err(addr, E_SAMO_Access_Fault())
}
