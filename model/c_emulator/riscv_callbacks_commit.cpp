#include "riscv_callbacks_commit.h"
#include "riscv_model_impl.h"

#include <cstdio>
#include <cstring>
#include <gmp.h>

namespace {

inline char *append_dec_u64(char *p, uint64_t val) {
  char tmp[24];
  int n = 0;
  do {
    tmp[n++] = static_cast<char>('0' + (val % UINT64_C(10)));
    val /= UINT64_C(10);
  } while (val != 0);
  while (n > 0) {
    *p++ = tmp[--n];
  }
  return p;
}

inline char *append_dec_i64(char *p, int64_t val) {
  if (val < 0) {
    *p++ = '-';
    return append_dec_u64(p, UINT64_C(0) - static_cast<uint64_t>(val));
  }
  return append_dec_u64(p, static_cast<uint64_t>(val));
}

inline char *append_hex_upper(char *p, uint64_t val, int min_digits) {
  static constexpr char kHex[] = "0123456789ABCDEF";
  char tmp[16];
  int n = 0;
  do {
    tmp[n++] = kHex[val & UINT64_C(0xF)];
    val >>= 4U;
  } while (val != 0 || n < min_digits);
  while (n > 0) {
    *p++ = tmp[--n];
  }
  return p;
}

inline char *append_mem_prefix(char *p, char kind, int addr_digits, uint64_t paddr, int64_t width, bool tag) {
  *p++ = kind;
  *p++ = ' ';
  p = append_hex_upper(p, paddr, addr_digits);
  *p++ = ' ';
  p = append_dec_i64(p, width);
  *p++ = ' ';
  *p++ = tag ? '1' : '0';
  *p++ = ' ';
  return p;
}

} // namespace

commit_callbacks::commit_callbacks(FILE *trace_log) : trace_log(trace_log) {
  effects.reserve(512);
  if (trace_log != nullptr) {
    setvbuf(trace_log, nullptr, _IOFBF, 1 << 20);
  }
}

// A step's records are buffered and emitted together, so the instruction record
// leads the effects it caused rather than trailing them: an effect belongs to
// the instruction above it, which is what makes the stream a *commit* trace and
// not an event log.
void commit_callbacks::pre_step_callback(ModelImpl &model, bool is_waiting) {
  if (is_waiting) {
    // The pending instruction will complete without a second fetch.
    return;
  }
  pc = model.pc();
  insn = 0;
  effects.clear();
}

void commit_callbacks::post_step_callback(ModelImpl &, bool is_waiting) {
  if (trace_log == nullptr || is_waiting) {
    return;
  }
  char header[320];
  char *p = header;
  *p++ = 'I';
  *p++ = ' ';
  p = append_dec_u64(p, order);
  *p++ = ' ';
  p = append_hex_upper(p, pc, 16);
  *p++ = ' ';
  p = append_hex_upper(p, insn, 8);
  *p++ = '\n';
  const size_t hlen = static_cast<size_t>(p - header);
  if (!effects.empty() && effects.size() <= (sizeof(header) - hlen)) {
    std::memcpy(p, effects.data(), effects.size());
    fwrite(header, 1, hlen + effects.size(), trace_log);
  } else {
    fwrite(header, 1, hlen, trace_log);
    if (!effects.empty()) {
      fwrite(effects.data(), 1, effects.size(), trace_log);
    }
  }
  effects.clear();
  ++order;
}

void commit_callbacks::fetch_callback(ModelImpl &, sbits opcode) {
  insn = opcode.bits;
}

void commit_callbacks::access(ModelImpl &model, char kind, uint64_t paddr, int64_t width, lbits value, bool tag) {
  const int addr_digits = static_cast<int>((model.physaddrbits_len() + 3) / 4);
  const int val_digits = static_cast<int>((value.len + 3) / 4);
  if (val_digits <= 16 && mpz_sgn(*value.bits) >= 0 && mpz_fits_ulong_p(*value.bits)) {
    const unsigned long v = mpz_get_ui(*value.bits);
    char buf[96];
    char *p = append_mem_prefix(buf, kind, addr_digits, paddr, width, tag);
    p = append_hex_upper(p, static_cast<uint64_t>(v), val_digits);
    *p++ = '\n';
    effects.append(buf, static_cast<size_t>(p - buf));
    return;
  }
  char *raw = mpz_get_str(nullptr, -16, *value.bits);
  const size_t raw_len = std::strlen(raw);
  char buf[80];
  char *p = append_mem_prefix(buf, kind, addr_digits, paddr, width, tag);
  effects.append(buf, static_cast<size_t>(p - buf));
  if (raw_len < static_cast<size_t>(val_digits)) {
    effects.append(static_cast<size_t>(val_digits) - raw_len, '0');
  }
  effects.append(raw, raw_len);
  effects.push_back('\n');
  void (*release)(void *, size_t) = nullptr;
  mp_get_memory_functions(nullptr, nullptr, &release);
  release(raw, raw_len + 1);
}

void commit_callbacks::access_u64(
  ModelImpl &model,
  char kind,
  uint64_t paddr,
  int64_t width,
  uint64_t value,
  bool tag
) {
  const int addr_digits = static_cast<int>((model.physaddrbits_len() + 3) / 4);
  const int val_digits = static_cast<int>(width * 2);
  const uint64_t mask =
    (width >= 8) ? ~UINT64_C(0) : ((UINT64_C(1) << (static_cast<unsigned>(width) * 8U)) - UINT64_C(1));
  char buf[96];
  char *p = append_mem_prefix(buf, kind, addr_digits, paddr, width, tag);
  p = append_hex_upper(p, value & mask, val_digits);
  *p++ = '\n';
  effects.append(buf, static_cast<size_t>(p - buf));
}

void commit_callbacks::mem_write_callback(
  ModelImpl &model,
  const char *,
  uint64_t paddr,
  int64_t width,
  lbits value,
  bool tag
) {
  access(model, 'W', paddr, width, value, tag);
}

void commit_callbacks::mem_read_callback(
  ModelImpl &model,
  const char *type,
  uint64_t paddr,
  int64_t width,
  lbits value,
  bool tag
) {
  // Instruction fetches are dropped rather than reported. They carry nothing
  // the instruction record above them does not, they arrive in 16-bit granules
  // so there are two of them per instruction, and no `rvfi` port reports them,
  // so an executor that fetched differently could not be compared on them
  // anyway.
  if (type != nullptr && std::strcmp(type, "X") == 0) {
    return;
  }
  access(model, 'R', paddr, width, value, tag);
}

void commit_callbacks::mem_write_u64_callback(
  ModelImpl &model,
  const char *,
  uint64_t paddr,
  int64_t width,
  uint64_t value,
  bool tag
) {
  access_u64(model, 'W', paddr, width, value, tag);
}

void commit_callbacks::mem_read_u64_callback(
  ModelImpl &model,
  const char *type,
  uint64_t paddr,
  int64_t width,
  uint64_t value,
  bool tag
) {
  if (type != nullptr && std::strcmp(type, "X") == 0) {
    return;
  }
  access_u64(model, 'R', paddr, width, value, tag);
}

void commit_callbacks::xreg_full_write_callback(ModelImpl &, const_sail_string, sbits reg, uint64_t value, bool tag) {
  char buf[64];
  char *p = buf;
  *p++ = 'X';
  *p++ = ' ';
  p = append_dec_u64(p, reg.bits);
  *p++ = ' ';
  *p++ = tag ? '1' : '0';
  *p++ = ' ';
  p = append_hex_upper(p, value, 16);
  *p++ = '\n';
  effects.append(buf, static_cast<size_t>(p - buf));
}

void commit_callbacks::scr_full_write_callback(ModelImpl &, const_sail_string, fbits scr, uint64_t value, bool tag) {
  char buf[64];
  char *p = buf;
  *p++ = 'S';
  *p++ = ' ';
  p = append_dec_u64(p, scr);
  *p++ = ' ';
  *p++ = tag ? '1' : '0';
  *p++ = ' ';
  p = append_hex_upper(p, value, 16);
  *p++ = '\n';
  effects.append(buf, static_cast<size_t>(p - buf));
}

void commit_callbacks::csr_full_write_callback(ModelImpl &, const_sail_string, unsigned reg, uint64_t value) {
  char buf[48];
  char *p = buf;
  *p++ = 'C';
  *p++ = ' ';
  p = append_hex_upper(p, static_cast<uint64_t>(reg), 3);
  *p++ = ' ';
  p = append_hex_upper(p, value, 16);
  *p++ = '\n';
  effects.append(buf, static_cast<size_t>(p - buf));
}

void commit_callbacks::trap_callback(ModelImpl &, bool is_interrupt, fbits cause) {
  char buf[36];
  char *p = buf;
  *p++ = 'T';
  *p++ = ' ';
  *p++ = is_interrupt ? '1' : '0';
  *p++ = ' ';
  p = append_dec_u64(p, cause);
  *p++ = '\n';
  effects.append(buf, static_cast<size_t>(p - buf));
}
