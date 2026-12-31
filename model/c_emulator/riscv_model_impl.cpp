#include "riscv_model_impl.h"
#include <algorithm>
#include <cassert>
#include <cinttypes>
#include <cstring>
#include <stdexcept>
#include <unistd.h>

#include "config_utils.h"
#include "riscv_callbacks_if.h"
#include "symbol_table.h"

extern "C" {
struct block {
  uint64_t block_id;
  uint8_t *mem;
  struct block *next;
};

struct tag_block {
  uint64_t block_id;
  bool *mem;
  struct tag_block *next;
};

extern struct block *sail_memory;
extern struct tag_block *sail_tags;
extern uint64_t MASK;
}

namespace {

inline struct block *lookup_ram_block(uint64_t mask, const void *&cache_head, uint64_t &cache_id, void *&cache_blk) {
  struct block *const head = sail_memory;
  if (cache_head == head && cache_blk != nullptr && cache_id == mask) {
    return static_cast<struct block *>(cache_blk);
  }
  for (struct block *cur = head; cur != nullptr; cur = cur->next) {
    if (cur->block_id == mask) {
      cache_head = head;
      cache_id = mask;
      cache_blk = cur;
      return cur;
    }
  }
  return nullptr;
}

inline struct tag_block *lookup_tag_block(
  uint64_t mask,
  const void *&cache_head,
  uint64_t &cache_id,
  void *&cache_blk
) {
  struct tag_block *const head = sail_tags;
  if (cache_head == head && cache_blk != nullptr && cache_id == mask) {
    return static_cast<struct tag_block *>(cache_blk);
  }
  for (struct tag_block *cur = head; cur != nullptr; cur = cur->next) {
    if (cur->block_id == mask) {
      cache_head = head;
      cache_id = mask;
      cache_blk = cur;
      return cur;
    }
  }
  return nullptr;
}

inline uint64_t read_le_bytes(const uint8_t *p, int64_t width) {
#if defined(__BYTE_ORDER__) && (__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__)
  if (width == 4) {
    uint32_t v = 0;
    std::memcpy(&v, p, sizeof(v));
    return v;
  }
  if (width == 8) {
    uint64_t v = 0;
    std::memcpy(&v, p, sizeof(v));
    return v;
  }
  if (width == 2) {
    uint16_t v = 0;
    std::memcpy(&v, p, sizeof(v));
    return v;
  }
  if (width == 1) {
    return p[0];
  }
#endif
  uint64_t out = 0;
  for (int64_t i = 0; i < width; ++i) {
    out |= static_cast<uint64_t>(p[i]) << (static_cast<unsigned>(i) * 8U);
  }
  return out;
}

inline void write_le_bytes(uint8_t *p, int64_t width, uint64_t value) {
#if defined(__BYTE_ORDER__) && (__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__)
  if (width == 4) {
    const uint32_t v = static_cast<uint32_t>(value);
    std::memcpy(p, &v, sizeof(v));
    return;
  }
  if (width == 8) {
    std::memcpy(p, &value, sizeof(value));
    return;
  }
  if (width == 2) {
    const uint16_t v = static_cast<uint16_t>(value);
    std::memcpy(p, &v, sizeof(v));
    return;
  }
  if (width == 1) {
    p[0] = static_cast<uint8_t>(value);
    return;
  }
#endif
  for (int64_t i = 0; i < width; ++i) {
    p[i] = static_cast<uint8_t>((value >> (static_cast<unsigned>(i) * 8U)) & UINT64_C(0xFF));
  }
}

} // namespace

void ModelImpl::recompute_callback_masks() {
  bool mem_reads = false;
  bool fetch_reads = false;
  bool mem_writes = false;
  bool mem_write_types = false;
  bool xreg_writes = false;
  bool xreg_write_names = false;
  for (const auto &c : m_callbacks) {
    mem_reads = mem_reads || c->observes_mem_reads();
    fetch_reads = fetch_reads || c->observes_fetch_mem_reads();
    mem_writes = mem_writes || c->observes_mem_writes();
    mem_write_types = mem_write_types || c->observes_mem_write_type();
    xreg_writes = xreg_writes || c->observes_xreg_writes();
    xreg_write_names = xreg_write_names || c->observes_xreg_write_names();
  }
  m_has_mem_read_callbacks = mem_reads;
  m_has_fetch_mem_read_callbacks = fetch_reads;
  m_has_mem_write_callbacks = mem_writes;
  m_has_mem_write_type_callbacks = mem_write_types;
  m_has_xreg_write_callbacks = xreg_writes;
  m_has_xreg_write_name_callbacks = xreg_write_names;
}

bool ModelImpl::has_mem_read_callbacks(unit) {
  return m_has_mem_read_callbacks;
}

bool ModelImpl::has_fetch_mem_read_callbacks(unit) {
  return m_has_fetch_mem_read_callbacks;
}

bool ModelImpl::has_mem_write_callbacks(unit) {
  return m_has_mem_write_callbacks;
}

bool ModelImpl::has_mem_write_type_callbacks(unit) {
  return m_has_mem_write_type_callbacks;
}

bool ModelImpl::has_xreg_write_callbacks(unit) {
  return m_has_xreg_write_callbacks;
}

bool ModelImpl::has_xreg_write_name_callbacks(unit) {
  return m_has_xreg_write_name_callbacks;
}

bool ModelImpl::has_fast_ram_fetch(unit) {
  return true;
}

bool ModelImpl::fast_pma_access_ok(uint64_t addr, int64_t width, int64_t kind) {
  // IO routing depends on the complete request. Only the main-memory
  // fast path can decide it without the Sail device and ROM checks.
  return fast_ram_access_ok(addr, width, kind);
}

bool ModelImpl::fast_ram_access_ok(uint64_t addr, int64_t width, int64_t kind) {
  if (m_config_rvfi || zphysaddrbits_len != 64 || zlog2_cap_sizze != 3) {
    return false;
  }
  if (width <= 0 || !vos_is_aligned64(addr, width)) {
    return false;
  }
  const auto *head = zpma_regions;
  const bool has_pma0 = head != nullptr;
  const bool pma0_changed =
    (has_pma0 != m_fast_ram_has_pma0) ||
    (has_pma0 && (m_fast_ram_pma0.base != head->hd.zbase || m_fast_ram_pma0.size != head->hd.zsizze ||
                  m_fast_ram_pma0.executable != head->hd.zattributes.zexecutable ||
                  m_fast_ram_pma0.readable != head->hd.zattributes.zreadable ||
                  m_fast_ram_pma0.writable != head->hd.zattributes.zwritable ||
                  m_fast_ram_pma0.main_memory != (head->hd.zattributes.zmem_type == hart::zMainMemory)));
  const bool htif_enabled = (zhtif_tohost_base.kind == hart::Kind_zSomezIbzK);
  const uint64_t htif_base = htif_enabled ? CONVERT_OF(fbits, lbits)(zhtif_tohost_base.variants.zSomezIbzK, true) : 0;
  if (
    m_fast_ram_epoch != m_state_epoch || m_fast_ram_pma_head != head || pma0_changed ||
    m_fast_ram_htif_enabled != htif_enabled || (htif_enabled && m_fast_ram_htif_base != htif_base)
  ) {
    m_fast_ram.clear();
    for (const auto *node = head; node != nullptr; node = node->tl) {
      if (node->hd.zattributes.zmem_type != hart::zMainMemory) {
        continue;
      }
      vos_append_pma_ram_region(
        m_fast_ram,
        node->hd.zbase,
        node->hd.zsizze,
        node->hd.zattributes.zexecutable,
        node->hd.zattributes.zreadable,
        node->hd.zattributes.zwritable
      );
    }
    if (zplat_have_blkdev) {
      vos_subtract_ram_window(m_fast_ram, zplat_blkdev_base, zplat_blkdev_sizze);
    }
    if (zplat_have_clint) {
      vos_subtract_ram_window(m_fast_ram, zplat_clint_base, zplat_clint_sizze);
    }
    if (zplat_have_imsic) {
      vos_subtract_ram_window(m_fast_ram, zplat_imsic_base, zplat_imsic_sizze);
    }
    if (zplat_have_revocation) {
      vos_subtract_ram_window(m_fast_ram, zplat_revocation_base, zREVOCATION_BITMAP_BYTES_64);
    }
    if (zplat_have_memory_sequencer) {
      vos_subtract_ram_window(m_fast_ram, zplat_memory_sequencer_base, zplat_memory_sequencer_sizze);
    }
    if (zplat_have_otp) {
      vos_subtract_ram_window(m_fast_ram, zplat_otp_base, zplat_otp_sizze);
    }
    if (zplat_have_trng) {
      vos_subtract_ram_window(m_fast_ram, zplat_trng_base, zplat_trng_sizze);
    }
    if (zplat_have_monotonic) {
      vos_subtract_ram_window(m_fast_ram, zplat_monotonic_base, zplat_monotonic_sizze);
    }
    if (zplat_have_watchdog) {
      vos_subtract_ram_window(m_fast_ram, zplat_watchdog_base, zplat_watchdog_sizze);
    }
    if (zplat_have_boot_control) {
      vos_subtract_ram_window(m_fast_ram, zplat_boot_control_base, zplat_boot_control_sizze);
    }
    if (htif_enabled) {
      vos_subtract_ram_window(m_fast_ram, htif_base, UINT64_C(8));
    }
    m_fast_ram_pma_head = head;
    m_fast_ram_has_pma0 = has_pma0;
    if (has_pma0) {
      m_fast_ram_pma0 = {
        head->hd.zbase,
        head->hd.zsizze,
        head->hd.zattributes.zexecutable,
        head->hd.zattributes.zreadable,
        head->hd.zattributes.zwritable,
        head->hd.zattributes.zmem_type == hart::zMainMemory,
      };
    }
    m_fast_ram_htif_enabled = htif_enabled;
    m_fast_ram_htif_base = htif_base;
    m_fast_ram_epoch = m_state_epoch;
  }
  return vos_safe_ram_ok(m_fast_ram, addr, width, kind);
}

uint64_t ModelImpl::vos_read_ram_u32(uint64_t addr) {
  return vos_read_ram_u64(addr, 4);
}

uint64_t ModelImpl::vos_read_ram_u64(uint64_t addr, int64_t width) {
  const uint64_t offset = addr & MASK;
  if (width <= 0 || width > 8 || (offset + static_cast<uint64_t>(width)) > (MASK + UINT64_C(1))) {
    return PlatformInterface::vos_read_ram_u64(addr, width);
  }
  struct block *const blk = lookup_ram_block(addr & ~MASK, m_ram_cache_head, m_ram_cache_id, m_ram_cache_blk);
  if (blk == nullptr) {
    return 0;
  }
  return read_le_bytes(blk->mem + offset, width);
}

unit ModelImpl::vos_write_ram_u64(uint64_t addr, int64_t width, uint64_t value) {
  const uint64_t offset = addr & MASK;
  if (width <= 0 || width > 8 || (offset + static_cast<uint64_t>(width)) > (MASK + UINT64_C(1))) {
    return PlatformInterface::vos_write_ram_u64(addr, width, value);
  }
  struct block *const blk = lookup_ram_block(addr & ~MASK, m_ram_cache_head, m_ram_cache_id, m_ram_cache_blk);
  if (blk == nullptr) {
    return PlatformInterface::vos_write_ram_u64(addr, width, value);
  }
  write_le_bytes(blk->mem + offset, width, value);
  return UNIT;
}

bool ModelImpl::vos_read_tag_for_paddr(uint64_t paddr) {
  const uint64_t tag_addr = paddr >> 3U;
  struct tag_block *const tb = lookup_tag_block(tag_addr & ~MASK, m_tag_cache_head, m_tag_cache_id, m_tag_cache_blk);
  if (tb == nullptr) {
    return false;
  }
  return tb->mem[tag_addr & MASK];
}

unit ModelImpl::vos_write_tag_for_paddr(uint64_t paddr, bool tag) {
  const uint64_t tag_addr = paddr >> 3U;
  struct tag_block *const tb = lookup_tag_block(tag_addr & ~MASK, m_tag_cache_head, m_tag_cache_id, m_tag_cache_blk);
  if (tb != nullptr) {
    tb->mem[tag_addr & MASK] = tag;
    return UNIT;
  }
  if (!tag) {
    return UNIT;
  }
  write_tag_bool(tag_addr, true);
  return UNIT;
}

void ModelImpl::decode_instruction_uncached(void *rop, uint64_t word) {
  zencdec_backwards(static_cast<hart::zinstruction *>(rop), word);
}

void ModelImpl::register_callback(std::shared_ptr<callbacks_if> cb) {
  if (std::find(m_callbacks.begin(), m_callbacks.end(), cb) == m_callbacks.end()) {
    m_callbacks.push_back(cb);
    recompute_callback_masks();
  }
}

void ModelImpl::remove_callback(std::shared_ptr<callbacks_if> cb) {
  m_callbacks.erase(std::remove(m_callbacks.begin(), m_callbacks.end(), cb), m_callbacks.end());
  recompute_callback_masks();
}

void ModelImpl::call_pre_step_callbacks(bool is_waiting) {
  for (const auto &c : m_callbacks) {
    c->pre_step_callback(*this, is_waiting);
  }
}

void ModelImpl::call_post_step_callbacks(bool is_waiting) {
  for (const auto &c : m_callbacks) {
    c->post_step_callback(*this, is_waiting);
  }
}

void ModelImpl::set_enable_experimental_extensions(bool en) {
  m_enable_experimental_extensions = en;
}

unit ModelImpl::fetch_callback(sbits opcode) {
  for (const auto &c : m_callbacks) {
    c->fetch_callback(*this, opcode);
  }
  return UNIT;
}

unit ModelImpl::entropy_draw_callback(bool available, uint64_t value) {
  for (const auto &c : m_callbacks) {
    c->entropy_draw_callback(*this, available, value);
  }
  return UNIT;
}

unit ModelImpl::mem_write_callback(const char *type, uint64_t paddr, int64_t width, lbits value, bool tag) {
  for (const auto &c : m_callbacks) {
    c->mem_write_callback(*this, type, paddr, width, value, tag);
  }
  return UNIT;
}
unit ModelImpl::mem_read_callback(const char *type, uint64_t paddr, int64_t width, lbits value, bool tag) {
  for (const auto &c : m_callbacks) {
    c->mem_read_callback(*this, type, paddr, width, value, tag);
  }
  return UNIT;
}

unit ModelImpl::mem_write_u64_callback(const char *type, uint64_t paddr, int64_t width, uint64_t value, bool tag) {
  for (const auto &c : m_callbacks) {
    c->mem_write_u64_callback(*this, type, paddr, width, value, tag);
  }
  return UNIT;
}

unit ModelImpl::mem_read_u64_callback(const char *type, uint64_t paddr, int64_t width, uint64_t value, bool tag) {
  for (const auto &c : m_callbacks) {
    c->mem_read_u64_callback(*this, type, paddr, width, value, tag);
  }
  return UNIT;
}

unit ModelImpl::mem_exception_callback(uint64_t paddr, uint64_t num_of_exception) {
  for (const auto &c : m_callbacks) {
    c->mem_exception_callback(*this, paddr, num_of_exception);
  }
  return UNIT;
}

unit ModelImpl::xreg_full_write_callback(const_sail_string abi_name, sbits reg, uint64_t value, bool tag) {
  for (const auto &c : m_callbacks) {
    c->xreg_full_write_callback(*this, abi_name, reg, value, tag);
  }
  return UNIT;
}

unit ModelImpl::scr_full_write_callback(const_sail_string name, fbits scr, uint64_t value, bool tag) {
  for (const auto &c : m_callbacks) {
    c->scr_full_write_callback(*this, name, scr, value, tag);
  }
  return UNIT;
}

unit ModelImpl::csr_full_write_callback(const_sail_string csr_name, unsigned reg, uint64_t value) {
  for (const auto &c : m_callbacks) {
    c->csr_full_write_callback(*this, csr_name, reg, value);
  }
  return UNIT;
}

unit ModelImpl::csr_full_read_callback(const_sail_string csr_name, unsigned reg, uint64_t value) {
  for (const auto &c : m_callbacks) {
    c->csr_full_read_callback(*this, csr_name, reg, value);
  }
  return UNIT;
}

unit ModelImpl::vreg_write_callback(unsigned reg, lbits value) {
  for (const auto &c : m_callbacks) {
    c->vreg_write_callback(*this, reg, value);
  }
  return UNIT;
}

unit ModelImpl::pc_write_callback(uint64_t new_pc) {
  for (const auto &c : m_callbacks) {
    c->pc_write_callback(*this, new_pc);
  }
  return UNIT;
}

unit ModelImpl::redirect_callback(uint64_t new_pc) {
  for (const auto &c : m_callbacks) {
    c->redirect_callback(*this, new_pc);
  }
  return UNIT;
}

unit ModelImpl::trap_callback(bool is_interrupt, fbits cause) {
  for (const auto &c : m_callbacks) {
    c->trap_callback(*this, is_interrupt, cause);
  }
  return UNIT;
}

unit ModelImpl::xret_callback(bool is_mret) {
  for (const auto &c : m_callbacks) {
    c->xret_callback(*this, is_mret);
  }
  return UNIT;
}

unit ModelImpl::instret_callback(unit) {
  for (const auto &c : m_callbacks) {
    c->instret_callback(*this);
  }
  return UNIT;
}

unit ModelImpl::plat_term_write(mach_bits s) {
  char c = static_cast<char>(s);
  if (write(m_term_fd, &c, sizeof(c)) < 0) {
    fprintf(stderr, "Unable to write to terminal!\n");
  }
  return UNIT;
}

bool ModelImpl::blkdev_host_persist(uint64_t kind, uint64_t offset, uint64_t length) {
  if (!m_blkdev_image) {
    return true;
  }
  return m_blkdev_image->persist(kind, offset, length, zblkdev_medium.data, zblkdev_medium.len);
}

bool ModelImpl::sys_enable_experimental_extensions(unit) {
  return m_enable_experimental_extensions;
}

bool ModelImpl::blkdev_host_trace_enabled(unit) {
  return m_blkdev_image && m_blkdev_image->tracing();
}

unit ModelImpl::blkdev_host_input(const_sail_string kind, const_sail_string fields) {
  if (m_blkdev_image) {
    m_blkdev_image->input(kind, fields);
  }
  return UNIT;
}

unit ModelImpl::print_string(const_sail_string prefix, const_sail_string msg) {
  printf("%s%s\n", prefix, msg);
  return UNIT;
}

unit ModelImpl::print_log(const_sail_string s) {
  fprintf(m_trace_log, "%s\n", s);
  return UNIT;
}

unit ModelImpl::print_log_instr(const_sail_string s, uint64_t pc) {
  auto maybe_symbol = symbolize_address(m_symbols, pc);
  if (maybe_symbol.has_value()) {
    fprintf(m_trace_log, "%-80s    %s+%" PRIu64 "\n", s, maybe_symbol->second.c_str(), pc - maybe_symbol->first);
  } else {
    fprintf(m_trace_log, "%s\n", s);
  }
  return UNIT;
}

unit ModelImpl::print_step(unit) {
  if (m_config_print_step) {
    fprintf(m_trace_log, "\n");
  }
  return UNIT;
}

bool ModelImpl::get_config_print_instr(unit) {
  return m_config_print_instr;
}

bool ModelImpl::get_config_print_clint(unit) {
  return m_config_print_clint;
}

bool ModelImpl::get_config_print_exception(unit) {
  return m_config_print_exception;
}

bool ModelImpl::get_config_print_interrupt(unit) {
  return m_config_print_interrupt;
}

bool ModelImpl::get_config_print_htif(unit) {
  return m_config_print_htif;
}

bool ModelImpl::get_config_print_pma(unit) {
  return m_config_print_pma;
}

bool ModelImpl::get_config_rvfi(unit) {
  return m_config_rvfi;
}

bool ModelImpl::get_config_use_abi_names(unit) {
  return m_config_use_abi_names;
}

void ModelImpl::set_config_print_instr(bool on) {
  m_config_print_instr = on;
}

void ModelImpl::set_config_print_clint(bool on) {
  m_config_print_clint = on;
}

void ModelImpl::set_config_print_exception(bool on) {
  m_config_print_exception = on;
}

void ModelImpl::set_config_print_interrupt(bool on) {
  m_config_print_interrupt = on;
}

void ModelImpl::set_config_print_htif(bool on) {
  m_config_print_htif = on;
}

void ModelImpl::set_config_print_pma(bool on) {
  m_config_print_pma = on;
}

void ModelImpl::set_config_rvfi(bool on) {
  m_config_rvfi = on;
  ++m_state_epoch;
}

void ModelImpl::set_config_use_abi_names(bool on) {
  m_config_use_abi_names = on;
}

void ModelImpl::set_config_print_step(bool on) {
  m_config_print_step = on;
}

void ModelImpl::set_elf_symbols(std::map<uint64_t, std::string> symbols) {
  m_symbols = std::move(symbols);
}

void ModelImpl::set_term_fd(int fd) {
  m_term_fd = fd;
}

void ModelImpl::set_trace_log(FILE *log) {
  assert(log != nullptr);
  setvbuf(log, nullptr, _IOFBF, 1 << 20);
  m_trace_log = log;
}

void ModelImpl::init_platform_constants() {
  // Nothing to set: the reservation state this configured is gone with
  // `Zalrsc` (R-15-025).
}

void ModelImpl::bind_blkdev_image(const std::string &path, bool create, const std::string &receipt) {
  if (!zplat_have_blkdev) {
    throw blkdev::refusal("the composition declares no enabled block device (platform.blkdev.supported)");
  }
  if (m_config_rvfi) {
    throw blkdev::refusal("an RVFI run bypasses block-device dispatch");
  }
  if (m_blkdev_image) {
    throw blkdev::refusal("a block-device image is already bound");
  }
  auto quantity = [](const sail_int value) -> uint64_t {
    if (mpz_sgn(value) < 0 || !mpz_fits_ulong_p(value)) {
      throw blkdev::refusal("the composition's block geometry does not fit the host");
    }
    return mpz_get_ui(value);
  };
  const blkdev::geometry shape{quantity(zplat_blkdev_block_bytes), quantity(zplat_blkdev_block_count)};
  std::vector<uint8_t> fixture;
  if (create) {
    // The model's own startup copy of the configured fixture is what a new
    // image holds. `init_model` repeats this startup, then the image replaces
    // the copy.
    zblkdev_initializze(UNIT);
    const uint64_t bytes = shape.block_bytes * shape.block_count;
    if (bytes > zblkdev_medium.len) {
      throw blkdev::refusal("the composition's geometry exceeds the model's medium register");
    }
    for (uint64_t i = 0; i < bytes; ++i) {
      fixture.push_back(static_cast<uint8_t>(zblkdev_medium.data[i]));
    }
  }
  m_blkdev_image = std::make_unique<blkdev::image>(
    path,
    create ? blkdev::image::mode::create : blkdev::image::mode::open,
    shape,
    fixture,
    receipt
  );
}

bool ModelImpl::close_blkdev_image() {
  return !m_blkdev_image || m_blkdev_image->close();
}

void ModelImpl::init_sail(
  uint64_t elf_entry,
  const char *config_file,
  const std::optional<uint64_t> &htif_tohost_address
) {
  m_elf_entry = elf_entry;
  m_config_file = config_file != nullptr ? config_file : "";
  m_htif_tohost_address = htif_tohost_address;

  init_sail_impl();
}

void ModelImpl::init_sail_impl() {
  // zset_pc_reset_address must be called before zinit_model
  // because reset happens inside init_model().
  zset_pc_reset_address(m_elf_entry);
  if (m_htif_tohost_address.has_value()) {
    zenable_htif(m_htif_tohost_address.value());
  }
  zinit_model(m_config_file.c_str());
  // A bound image is the persistent medium a fresh run opens: its bytes
  // replace the fixture copy `init_model` made, before any instruction.
  if (m_blkdev_image) {
    m_blkdev_image->load(zblkdev_medium.data, zblkdev_medium.len);
  }
  zinit_boot_requirements(UNIT);
  enable_decode_cache();
  sync_decode_cache_state();
}

void ModelImpl::reset_fast_caches() {
  m_ram_cache_head = nullptr;
  m_ram_cache_blk = nullptr;
  m_tag_cache_head = nullptr;
  m_tag_cache_blk = nullptr;
  m_fast_ram_pma_head = nullptr;
  ++m_state_epoch;
  invalidate_decode_cache();
}

void ModelImpl::sync_decode_cache_state() {
  m_dc_misa = zmisa.zbits;
  m_dc_mstatus = zmstatus.zbits;
  m_dc_vtype = zvtype.zbits;
  m_dc_vl = zvl;
  invalidate_decode_cache();
}

void ModelImpl::reinit_sail() {
  model_fini();
  model_init();
  init_sail_impl();
}

void ModelImpl::model_init() {
  reset_fast_caches();
  hart::Model::model_init();
  enable_decode_cache();
}

void ModelImpl::model_fini() {
  reset_fast_caches();
  hart::Model::model_fini();
}

bool ModelImpl::config_is_valid() {
  return zconfig_is_valid(UNIT);
}

bool ModelImpl::dtb_within_configured_pma_memory(uint64_t addr, uint64_t size) {
  return zdtb_within_configured_pma_memory(addr, size);
}

std::vector<MemoryRegion> ModelImpl::memory_regions() const {
  std::vector<MemoryRegion> regions;
  for (const auto *region = zpma_regions; region != nullptr; region = region->tl) {
    regions.push_back({region->hd.zbase, region->hd.zsizze});
  }
  return regions;
}

std::vector<MemoryRegion> ModelImpl::main_memory_regions() const {
  std::vector<MemoryRegion> regions;
  for (const auto *region = zpma_regions; region != nullptr; region = region->tl) {
    if (region->hd.zattributes.zmem_type == hart::zMainMemory) {
      regions.push_back({region->hd.zbase, region->hd.zsizze});
    }
  }
  return regions;
}

std::string ModelImpl::generate_dts() {
  char *c_dts = nullptr;
  zgenerate_dts(&c_dts, UNIT);
  std::string dts(c_dts);
  KILL(sail_string)(&c_dts);
  return dts;
}

std::string ModelImpl::generate_isa_string() {
  char *c_isa = nullptr;
  zgenerate_canonical_isa_string(&c_isa, UNIT);
  std::string isa(c_isa);
  KILL(sail_string)(&c_isa);
  return isa;
}

std::optional<std::string> ModelImpl::string_of_current_exception() {
  // `current_exception` is initialized to a non-NULL value in `model_init()`.
  // So `have_exception` needs to be checked first to see if `current_exception` has
  // a valid value.
  if (!have_exception) {
    return std::nullopt;
  }
  sail_string str = nullptr;
  CREATE(sail_string)(&str);
  zstring_of_exception(&str, *current_exception);
  std::string exception_str(str);
  KILL(sail_string)(&str);
  return exception_str;
}

std::string ModelImpl::memory_access_type_to_string(MemoryAccessType access_type) {
  sail_string sstr = nullptr;
  CREATE(sail_string)(&sstr);
  zaccessType_to_str(&sstr, access_type);
  std::string str(sstr);
  KILL(sail_string)(&sstr);
  return str;
}

void ModelImpl::tick_clock() {
  ztick_clock(UNIT);
}

bool ModelImpl::try_step(int64_t step_no, bool exit_wait) {
  // Element-group instructions depend on vl even when vtype and VS are unchanged.
  if (
    m_dc_enabled &&
    (m_dc_misa != zmisa.zbits || m_dc_mstatus != zmstatus.zbits || m_dc_vtype != zvtype.zbits || m_dc_vl != zvl)
  ) {
    sync_decode_cache_state();
  }
  sail_int sail_step;
  CREATE(sail_int)(&sail_step);
  CONVERT_OF(sail_int, mach_int)(&sail_step, static_cast<mach_int>(step_no));
  bool is_waiting = ztry_step(sail_step, exit_wait);
  KILL(sail_int)(&sail_step);
  return is_waiting;
}

bool ModelImpl::core_fail_stopped() const {
  return ztrap_fail_stop;
}

int64_t ModelImpl::xlen() const {
  return zxlen;
}

int64_t ModelImpl::physaddrbits_len() const {
  return zphysaddrbits_len;
}

// XLEN is fixed at 64 (model/core/xlen.sail), so the model's `bits(xlen)`
// values are generated as native `uint64_t` rather than as length-carrying
// `sbits`, and these accessors hand them back unchanged.
uint64_t ModelImpl::pc() const {
  return zPC;
}

// [Stopped scalar
// state](../../docs/assurance/proof-reuse/hardware.md#stopped-scalar-authority-on-the-signed-development-image).
// Inspect the RAM backing store directly without issuing a modeled load or
// applying the load-time revocation filter to the stored tag.
void ModelImpl::capture_authority(const std::string &prefix, uint64_t order) {
  const std::string path = prefix + "." + std::to_string(order);
  FILE *out = fopen(path.c_str(), "wx");
  if (!out) {
    throw std::runtime_error("Cannot create authority snapshot " + path);
  }
  fprintf(out, "H %" PRIu64 " %" PRIu64 "\n", order, pc());
  auto reg = [&](int index, const hart::zCapability &cap) {
    fprintf(out, "C %d %d %" PRIu64 "\n", index, int(cap.ztag), zcapToMemBits(cap));
  };
  for (int i = 0; i < 32; ++i) {
    reg(i, zrC(i));
  }
  reg(32, zPCC);
  reg(33, znextPCC);
  reg(34, zMTCC);
  reg(35, zMTDC);
  reg(36, zMEPCC);
  for (int64_t i = 0; i < zrevocation_words; ++i) {
    fprintf(out, "B %" PRId64 " %" PRIu64 "\n", i, zrevocation_read_word(i));
  }
  uint64_t count = 0;
  for (const auto *block = sail_tags; block != nullptr; block = block->next) {
    for (uint64_t i = 0; i <= MASK; ++i) {
      if (block->mem[i]) {
        const uint64_t addr = (block->block_id + i) << 3U;
        fprintf(out, "M %" PRIu64 " %" PRIu64 "\n", addr, vos_read_ram_u64(addr, 8));
        ++count;
      }
    }
  }
  fprintf(out, "E %" PRIu64 "\n", count);
  const bool failed = ferror(out);
  if (fclose(out) != 0 || failed) {
    throw std::runtime_error("Cannot write authority snapshot " + path);
  }
}

// The saved program counter is the address field of `MEPCC`: a trap saves the
// interrupted authority, not just its address (model/core/cap_regs.sail).
uint64_t ModelImpl::mepc() const {
  return zMEPCC.zaddress;
}

uint64_t ModelImpl::htif_exit_code() const {
  return zhtif_exit_code;
}

bool ModelImpl::htif_done() const {
  return zhtif_done;
}

bool ModelImpl::rot_released() const {
  return zrot_released;
}

bool ModelImpl::had_exception() const {
  return have_exception;
}

uint64_t ModelImpl::xreg(int64_t reg) {
  // For the E base ISA, this assert should use 16.
  assert(0 <= reg && reg < 32);
  return zrX(reg);
}

void ModelImpl::set_xreg(int64_t reg, uint64_t val) {
  // For the E base ISA, this assert should use 16.
  assert(0 <= reg && reg < 32);
  (void)zwX(reg, val);
}

void ModelImpl::set_pc(uint64_t val) {
  (void)zset_next_pc(val);
}
