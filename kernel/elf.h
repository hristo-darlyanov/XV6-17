// Format of an ELF executable file

#define ELF_MAGIC 0x464C457FU // "\x7FELF" in little endian
#define ELF_TYPE_EXEC 2
#define ELF_TYPE_DYN  3

// File header
struct elfhdr {
  uint magic; // must equal ELF_MAGIC
  uchar elf[12];
  ushort type;
  ushort machine;
  uint version;
  uint64 entry;
  uint64 phoff;
  uint64 shoff;
  uint flags;
  ushort ehsize;
  ushort phentsize;
  ushort phnum;
  ushort shentsize;
  ushort shnum;
  ushort shstrndx;
};

// Program section header
struct proghdr {
  uint32 type;
  uint32 flags;
  uint64 off;
  uint64 vaddr;
  uint64 paddr;
  uint64 filesz;
  uint64 memsz;
  uint64 align;
};

// Values for Proghdr type
#define ELF_PROG_LOAD    1
#define ELF_PROG_DYNAMIC 2
#define ELF_PROG_INTERP  3

// Flag bits for Proghdr flags
#define ELF_PROG_FLAG_EXEC  1
#define ELF_PROG_FLAG_WRITE 2
#define ELF_PROG_FLAG_READ  4

struct elfdyn {
  uint64 tag;
  uint64 val;
};

#define ELF_DT_NULL    0
#define ELF_DT_NEEDED  1
#define ELF_DT_RELA    7
#define ELF_DT_RELASZ  8
#define ELF_DT_RELAENT 9
#define ELF_DT_REL     17
#define ELF_DT_JMPREL  23
#define ELF_DT_RELR    36

struct elfrela {
  uint64 offset;
  uint64 info;
  uint64 addend;
};

#define R_RISCV_RELATIVE 3
