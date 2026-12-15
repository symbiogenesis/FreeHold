// SPDX-License-Identifier: BSD-2-Clause
// Exercise the emulator's eager ELF reader independently of Sail generation.
#include "elf_loader.h"
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <stdexcept>
#include <unistd.h>
#include <vector>

namespace {
void require(bool condition, const char *message) {
  if (!condition) {
    throw std::runtime_error(message);
  }
}

void write_image(const std::string &path, ELFIO::Elf_Half machine) {
  using namespace ELFIO;
  elfio image;
  image.create(ELFCLASS64, ELFDATA2LSB);
  image.set_type(ET_EXEC);
  image.set_machine(machine);
  image.set_entry(0x100002000);

  auto *text = image.sections.add(".text");
  text->set_type(SHT_PROGBITS);
  text->set_flags(SHF_ALLOC | SHF_EXECINSTR);
  text->set_data("\x13\0\0\0", 4);
  auto *load = image.segments.add();
  load->set_type(PT_LOAD);
  load->set_flags(PF_R | PF_X);
  load->set_virtual_address(image.get_entry());
  load->set_physical_address(0x3000);
  load->set_memory_size(6);
  load->add_section(text, 4);

  auto *names = image.sections.add(".strtab");
  names->set_type(SHT_STRTAB);
  string_section_accessor strings(names);
  auto *table = image.sections.add(".symtab");
  table->set_type(SHT_SYMTAB);
  table->set_entry_size(image.get_default_entry_size(SHT_SYMTAB));
  table->set_link(names->get_index());
  symbol_section_accessor symbols(image, table);
  symbols.add_symbol(strings, "start", image.get_entry(), 4, STB_GLOBAL, STT_FUNC, 0, text->get_index());
  symbols.add_symbol(strings, "missing", 0, 0, STB_GLOBAL, STT_NOTYPE, 0, SHN_UNDEF);
  require(image.save(path), "could not save test image");
}

void expect_refusal(const std::string &path, const std::string &reason) {
  try {
    ELF::open(path);
  } catch (const std::runtime_error &error) {
    require(error.what() == "File '" + path + "' " + reason, "unexpected refusal");
    return;
  }
  throw std::runtime_error("invalid input accepted");
}

void check_image(const ELF &image) {
  require(image.architecture() == Architecture::RV64 && image.entry() == 0x100002000, "wrong ELF header");
  std::vector<uint8_t> bytes;
  image.load([&bytes](uint64_t address, const uint8_t *data, uint64_t length) {
    require(address == 0x3000 + bytes.size() && data != nullptr, "wrong physical load");
    bytes.insert(bytes.end(), data, data + length);
  });
  require(bytes == std::vector<uint8_t>{0x13, 0, 0, 0, 0, 0}, "wrong payload or zero fill");
  const auto symbols = image.symbols();
  require(symbols.size() == 1 && symbols.at("start") == image.entry(), "wrong symbol table");
}

// Returning a parameter exercises the move constructor even in C++17.
ELF forward_image(ELF image) {
  return image;
}
} // namespace

int main() {
  char path[] = "elf_loader.XXXXXX";
  const int file = mkstemp(path);
  if (file < 0) {
    std::perror("elf_loader: mkstemp");
    return 1;
  }
  close(file);
  try {
    write_image(path, ELFIO::EM_X86_64);
    expect_refusal(path, "is not a RISC-V ELF file");
    write_image(path, ELFIO::EM_RISCV);
    const ELF image = ELF::open(path);
    const ELF moved = forward_image(ELF::open(path));
    // Truncating the file must leave both in-memory images intact.
    require(std::ofstream(path).good(), "could not truncate test image");
    expect_refusal(path, "is not found or it is not an ELF file");
    check_image(image);
    check_image(moved);
  } catch (const std::exception &error) {
    std::fprintf(stderr, "ELF loader: FAIL %s\n", error.what());
    std::remove(path);
    return 1;
  }
  return std::remove(path) == 0 ? 0 : 1;
}
