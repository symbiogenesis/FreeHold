#pragma once

#include <cstdint>
#include <cstdio>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "blkdev_image.h"
#include "rot_slow_clock.h"
#include "sail.h"
#include "sail_riscv_model.h"

struct MemoryRegion {
  uint64_t base = 0;
  uint64_t size = 0;
};

// Model wrapped with an implementation of its platform callbacks.
class ModelImpl final : private hart::Model {
public:
  // types

  using MemoryAccessType = hart::zMemoryAccessTypezIEmem_payloadz5zK;

  // callbacks

  void register_callback(std::shared_ptr<callbacks_if> cb);
  void remove_callback(std::shared_ptr<callbacks_if> cb);

  void call_pre_step_callbacks(bool is_waiting);
  void call_post_step_callbacks(bool is_waiting);

  // configuration

  void set_enable_experimental_extensions(bool en);

  void set_config_print_instr(bool on);
  void set_config_print_clint(bool on);
  void set_config_print_exception(bool on);
  void set_config_print_interrupt(bool on);
  void set_config_print_htif(bool on);
  void set_config_print_pma(bool on);
  void set_config_print_step(bool on);

  void set_config_rvfi(bool on);
  void set_config_use_abi_names(bool on);

  void set_elf_symbols(std::map<uint64_t, std::string> symbols);
  void set_term_fd(int fd);
  void set_trace_log(FILE *log);

  // initialization

  void init_platform_constants();

  // Binds the block device's persistent medium to a host image
  // (blkdev_image.h) after the configuration is validated and before
  // `init_sail`, which loads the image's bytes in place of the configured
  // fixture. `create` makes the image from that fixture first. Throws
  // blkdev::refusal, including for a composition with no enabled device or a
  // run whose RVFI mode bypasses device dispatch.
  void bind_blkdev_image(const std::string &path, bool create, const std::string &receipt);
  // Records the bound image's final identity in its receipt and releases it;
  // later persistence answers are false.
  bool close_blkdev_image();

  void init_sail(uint64_t entry, const char *config_file, const std::optional<uint64_t> &htif_tohost_address);
  void reinit_sail();
  void model_init();
  void model_fini();

  // string conversions

  std::string memory_access_type_to_string(MemoryAccessType access_type);

  // access to model configuration

  bool config_is_valid();
  bool dtb_within_configured_pma_memory(uint64_t addr, uint64_t size);
  std::vector<MemoryRegion> memory_regions() const;
  std::vector<MemoryRegion> main_memory_regions() const;
  std::string generate_dts();
  std::string generate_isa_string();

  // read access to model state

  void tick_clock();
  bool try_step(int64_t step_no, bool exit_wait);
  bool core_fail_stopped() const;

  // The RoT watchdog and the die reset its bite asserts. The external slow
  // clock that drives it is the host's (rot_slow_clock.h) and joins here
  // rather than anywhere downstream of a retired instruction.
  rot::watchdog_device &rot_watchdog() {
    return m_rot_watchdog;
  }

  int64_t xlen() const;
  int64_t physaddrbits_len() const;
  uint64_t mepc() const;
  uint64_t htif_exit_code() const;
  bool htif_done() const;
  // The RoT's release latch (sys/rot.sail's `rot_released`): set by the store
  // that wrote the boot-control window's release door, and cleared by nothing.
  bool rot_released() const;
  bool had_exception() const;
  uint64_t pc() const;
  void capture_authority(const std::string &prefix, uint64_t order);

  // These state accessors are not const due to the generated read
  // accessors not being marked const in hart::Model.
  uint64_t xreg(int64_t reg);
  // returns std::nullopt if the model has not thrown an exception.
  std::optional<std::string> string_of_current_exception();

  // write access to model state

  void set_xreg(int64_t reg, uint64_t val);
  void set_pc(uint64_t val);

  // RVFI support

  friend class rvfi_handler;
  friend class rvfi_callbacks;

private:
  // Internal functions.
  void init_sail_impl();

  // These functions are called by the Sail code.

  unit fetch_callback(sbits opcode) override;
  bool has_mem_read_callbacks(unit) override;
  bool has_fetch_mem_read_callbacks(unit) override;
  bool has_mem_write_callbacks(unit) override;
  bool has_mem_write_type_callbacks(unit) override;
  bool has_xreg_write_callbacks(unit) override;
  bool has_xreg_write_name_callbacks(unit) override;
  bool has_fast_ram_fetch(unit) override;
  bool fast_pma_access_ok(uint64_t addr, int64_t width, int64_t kind) override;
  bool fast_ram_access_ok(uint64_t addr, int64_t width, int64_t kind) override;
  uint64_t vos_read_ram_u32(uint64_t addr) override;
  uint64_t vos_read_ram_u64(uint64_t addr, int64_t width) override;
  unit vos_write_ram_u64(uint64_t addr, int64_t width, uint64_t value) override;
  bool vos_read_tag_for_paddr(uint64_t paddr) override;
  unit vos_write_tag_for_paddr(uint64_t paddr, bool tag) override;
  void decode_instruction_uncached(void *rop, uint64_t word) override;
  unit entropy_draw_callback(bool available, uint64_t value) override;
  unit mem_write_callback(const char *type, uint64_t paddr, int64_t width, lbits value, bool tag) override;
  unit mem_read_callback(const char *type, uint64_t paddr, int64_t width, lbits value, bool tag) override;
  unit mem_write_u64_callback(const char *type, uint64_t paddr, int64_t width, uint64_t value, bool tag) override;
  unit mem_read_u64_callback(const char *type, uint64_t paddr, int64_t width, uint64_t value, bool tag) override;
  unit mem_exception_callback(uint64_t paddr, uint64_t num_of_exception) override;
  unit xreg_full_write_callback(const_sail_string abi_name, sbits reg, uint64_t value, bool tag) override;
  unit scr_full_write_callback(const_sail_string name, fbits scr, uint64_t value, bool tag) override;
  // `full` indicates that the name and index of the CSR are provided.
  // 64 bit CSRs use a long_csr_write_callback Sail function that automatically
  unit csr_full_write_callback(const_sail_string csr_name, unsigned reg, uint64_t value) override;
  unit csr_full_read_callback(const_sail_string csr_name, unsigned reg, uint64_t value) override;
  unit vreg_write_callback(unsigned reg, lbits value) override;
  unit pc_write_callback(uint64_t new_pc) override;
  unit redirect_callback(uint64_t new_pc) override;
  unit trap_callback(bool is_interrupt, fbits cause) override;
  unit xret_callback(bool is_mret) override;
  unit instret_callback(unit) override;

  unit plat_term_write(mach_bits) override;

  bool blkdev_host_persist(uint64_t kind, uint64_t offset, uint64_t length) override;
  bool blkdev_host_trace_enabled(unit) override;
  unit blkdev_host_input(const_sail_string kind, const_sail_string fields) override;

  bool sys_enable_experimental_extensions(unit) override;

  unit print_string(const_sail_string prefix, const_sail_string msg) override;

  unit print_log(const_sail_string s) override;
  unit print_log_instr(const_sail_string s, uint64_t pc) override;
  unit print_step(unit) override;

  bool get_config_print_instr(unit) override;
  bool get_config_print_clint(unit) override;
  bool get_config_print_exception(unit) override;
  bool get_config_print_interrupt(unit) override;
  bool get_config_print_htif(unit) override;
  bool get_config_print_pma(unit) override;
  bool get_config_rvfi(unit) override;
  bool get_config_use_abi_names(unit) override;

  bool m_config_print_instr = false;
  bool m_config_print_clint = false;
  bool m_config_print_exception = false;
  bool m_config_print_interrupt = false;
  bool m_config_print_htif = false;
  bool m_config_print_pma = false;
  bool m_config_rvfi = false;
  bool m_config_use_abi_names = false;

  bool m_config_print_step = false;

  // Initialization.
  uint64_t m_elf_entry = 0;
  std::string m_config_file = {};
  std::optional<uint64_t> m_htif_tohost_address = {};

  std::map<uint64_t, std::string> m_symbols;
  int m_term_fd = 1;

  std::vector<std::shared_ptr<callbacks_if>> m_callbacks;
  bool m_has_mem_read_callbacks = false;
  bool m_has_fetch_mem_read_callbacks = false;
  bool m_has_mem_write_callbacks = false;
  bool m_has_mem_write_type_callbacks = false;
  bool m_has_xreg_write_callbacks = false;
  bool m_has_xreg_write_name_callbacks = false;
  void recompute_callback_masks();

  struct FastPmaEntry {
    uint64_t base;
    uint64_t size;
    bool executable;
    bool readable;
    bool writable;
    bool main_memory;
  };

  std::vector<SafeRamRegion> m_fast_ram;
  const void *m_fast_ram_pma_head = nullptr;
  FastPmaEntry m_fast_ram_pma0 = {};
  bool m_fast_ram_has_pma0 = false;
  bool m_fast_ram_htif_enabled = false;
  uint64_t m_fast_ram_htif_base = 0;
  uint64_t m_fast_ram_epoch = UINT64_MAX;
  uint64_t m_state_epoch = 1;

  uint64_t m_dc_misa = UINT64_MAX;
  uint64_t m_dc_mstatus = UINT64_MAX;
  uint64_t m_dc_vtype = UINT64_MAX;
  uint64_t m_dc_vl = UINT64_MAX;

  const void *m_ram_cache_head = nullptr;
  uint64_t m_ram_cache_id = 0;
  void *m_ram_cache_blk = nullptr;
  const void *m_tag_cache_head = nullptr;
  uint64_t m_tag_cache_id = 0;
  void *m_tag_cache_blk = nullptr;

  void reset_fast_caches();
  void sync_decode_cache_state();

  // The block device's host image, when the run binds one.
  std::unique_ptr<blkdev::image> m_blkdev_image;

  bool m_enable_experimental_extensions = false;

  // The generated class this wraps, behind the platform layer's watchdog
  // interface. The derivation is private, so the adapter is constructed here
  // where the conversion is in scope.
  rot::model_watchdog m_rot_watchdog{*this};

  // Trace log file
  FILE *m_trace_log = stdout;
};
