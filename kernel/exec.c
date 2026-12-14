#include "types.h"
#include "param.h"
#include "memlayout.h"
#include "riscv.h"
#include "spinlock.h"
#include "sleeplock.h"
#include "proc.h"
#include "defs.h"
#include "elf.h"
#include "fs.h"
#include "file.h"

static int loadseg(pde_t *, uint64, struct inode *, uint, uint);
static int relocate(pagetable_t, uint64, uint64, struct inode *, struct proghdr *);

#define ASLR_SLOTS 256

// Mix the timer with an atomic exec counter.
static uint64
aslr_random(void)
{
  static uint64 sequence;
  uint64 x = r_time() + __atomic_add_fetch(&sequence, 1, __ATOMIC_RELAXED) *
                          0x9e3779b97f4a7c15UL;
  x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9UL;
  x = (x ^ (x >> 27)) * 0x94d049bb133111ebUL;
  return x ^ (x >> 31);
}

// map ELF permissions to PTE permission bits.
int
flags2perm(int flags)
{
  int perm = 0;
  if (flags & 0x1)
    perm = PTE_X;
  if (flags & 0x2)
    perm |= PTE_W;
  return perm;
}

//
// the implementation of the exec() system call
//
int
kexec(char *path, char **argv)
{
  char *s, *last;
  int i;
  uint64 argc, sz = 0, sp, ustack[MAXARG], stackbase;
  uint64 off;
  struct elfhdr elf;
  struct inode *ip;
  struct proghdr ph, dynamic = {0};
  pagetable_t pagetable = 0, oldpagetable;
  struct proc *p = myproc();

  begin_op();

  // Open the executable file.
  if ((ip = namei(path)) == 0) {
    end_op();
    return -1;
  }
  ilock(ip);

  // Read the ELF header.
  if (readi(ip, 0, (uint64)&elf, 0, sizeof(elf)) != sizeof(elf))
    goto bad;

  // Is this really an ELF file?
  if (elf.magic != ELF_MAGIC || (elf.type != ELF_TYPE_EXEC && elf.type != ELF_TYPE_DYN) ||
      elf.phentsize != sizeof(ph) || elf.phoff > ip->size ||
      elf.phnum > (ip->size - elf.phoff) / sizeof(ph))
    goto bad;

  if ((pagetable = proc_pagetable(p)) == 0)
    goto bad;

  uint64 layout = aslr_random();
  uint64 base = elf.type == ELF_TYPE_DYN ? (1 + layout % ASLR_SLOTS) * PGSIZE : 0;
  sz = base;

  // Load program into memory.
  for (i = 0, off = elf.phoff; i < elf.phnum; i++, off += sizeof(ph)) {
    if (readi(ip, 0, (uint64)&ph, off, sizeof(ph)) != sizeof(ph))
      goto bad;
    if (ph.type == ELF_PROG_INTERP)
      goto bad;
    if (ph.type == ELF_PROG_DYNAMIC) {
      if (dynamic.type || ph.off > ip->size || ph.filesz > ip->size - ph.off)
        goto bad;
      dynamic = ph;
    }
    if (ph.type != ELF_PROG_LOAD)
      continue;
    if (ph.memsz < ph.filesz || ph.off > ip->size || ph.filesz > ip->size - ph.off)
      goto bad;
    if (ph.vaddr >= TRAPFRAME - base || ph.memsz > TRAPFRAME - base - ph.vaddr)
      goto bad;
    if (ph.memsz == 0)
      continue;
    uint64 va = base + ph.vaddr;
    if (va % PGSIZE != 0 || va < PGROUNDUP(sz))
      goto bad;
    uint64 sz1;
    if ((sz1 = uvmalloc(pagetable, va, va + ph.memsz, flags2perm(ph.flags))) == 0)
      goto bad;
    sz = sz1;
    if (loadseg(pagetable, va, ip, ph.off, ph.filesz) < 0)
      goto bad;
  }
  if (elf.entry >= sz - base)
    goto bad;
  uint64 entry = base + elf.entry;
  pte_t *entrypte = walk(pagetable, entry, 0);
  if (entrypte == 0 || (*entrypte & (PTE_V | PTE_U | PTE_X)) !=
                         (PTE_V | PTE_U | PTE_X))
    goto bad;
  if (elf.type == ELF_TYPE_DYN && relocate(pagetable, base, sz, ip, &dynamic) < 0)
    goto bad;
  iunlockput(ip);
  end_op();
  ip = 0;

  uint64 oldsz = p->sz;

  // Leave an unmapped gap, then allocate one guard page and the user stack.
  uint64 stackguard = PGROUNDUP(sz) + ((layout / ASLR_SLOTS) % ASLR_SLOTS) * PGSIZE;
  uint64 stacktop = stackguard + (USERSTACK + 1) * PGSIZE;
  if (stacktop > TRAPFRAME)
    goto bad;
  uint64 sz1;
  if ((sz1 = uvmalloc(pagetable, stackguard, stacktop, PTE_W)) == 0)
    goto bad;
  sz = sz1;
  uvmclear(pagetable, stackguard);
  sp = sz;
  stackbase = sp - USERSTACK * PGSIZE;

  // Copy argument strings into new stack, remember their
  // addresses in ustack[].
  for (argc = 0; argv[argc]; argc++) {
    sp -= strlen(argv[argc]) + 1;
    sp -= sp % 16; // riscv sp must be 16-byte aligned
    if (sp < stackbase)
      goto bad;
    if (copyout(pagetable, sz, sp, argv[argc], strlen(argv[argc]) + 1) < 0)
      goto bad;
    ustack[argc] = sp;
  }
  ustack[argc] = 0;

  // push a copy of ustack[], the array of argv[] pointers.
  sp -= (argc + 1) * sizeof(uint64);
  sp -= sp % 16;
  if (sp < stackbase)
    goto bad;
  if (copyout(pagetable, sz, sp, (char *)ustack, (argc + 1) * sizeof(uint64)) <
      0)
    goto bad;

  // a0 and a1 contain arguments to user main(argc, argv)
  // argc is returned via the system call return
  // value, which goes in a0.
  p->trapframe->a1 = sp;

  // Save program name for debugging.
  for (last = s = path; *s; s++)
    if (*s == '/')
      last = s + 1;
  safestrcpy(p->name, last, sizeof(p->name));

  // Commit to the user image.
  oldpagetable = p->pagetable;
  p->pagetable = pagetable;
  p->sz = sz;
  p->heapbase = sz;
  p->trapframe->epc = entry;
  p->trapframe->sp = sp;
  proc_freepagetable(oldpagetable, oldsz);

  return argc; // this ends up in a0, the first argument to main(argc, argv)

bad:
  if (pagetable)
    proc_freepagetable(pagetable, sz);
  if (ip) {
    iunlockput(ip);
    end_op();
  }
  return -1;
}

// A static PIE only needs relative relocations: *(base + offset) = base + addend.
static int
relocate(pagetable_t pagetable, uint64 base, uint64 sz, struct inode *ip,
         struct proghdr *dynamic)
{
  uint64 rela = 0, bytes = 0, entsize = 0;
  struct elfdyn tag;
  struct elfrela rel;
  uint64 off;

  for (off = 0; off + sizeof(tag) <= dynamic->filesz; off += sizeof(tag)) {
    if (readi(ip, 0, (uint64)&tag, dynamic->off + off, sizeof(tag)) != sizeof(tag))
      return -1;
    if (tag.tag == ELF_DT_NULL)
      break;
    if (tag.tag == ELF_DT_NEEDED || tag.tag == ELF_DT_REL ||
        tag.tag == ELF_DT_JMPREL || tag.tag == ELF_DT_RELR)
      return -1;
    if (tag.tag == ELF_DT_RELA)
      rela = tag.val;
    else if (tag.tag == ELF_DT_RELASZ)
      bytes = tag.val;
    else if (tag.tag == ELF_DT_RELAENT)
      entsize = tag.val;
  }
  if (off + sizeof(tag) > dynamic->filesz)
    return -1;
  if (bytes == 0)
    return 0;
  uint64 imagebytes = sz - base;
  if (entsize != sizeof(rel) || bytes % sizeof(rel) || rela > imagebytes ||
      bytes > imagebytes - rela)
    return -1;

  for (off = 0; off < bytes; off += sizeof(rel)) {
    if (copyin(pagetable, sz, (char *)&rel, base + rela + off, sizeof(rel)) < 0 ||
        rel.info != R_RISCV_RELATIVE || rel.offset > imagebytes ||
        sizeof(uint64) > imagebytes - rel.offset)
      return -1;
    uint64 value = base + rel.addend;
    if (copyout(pagetable, sz, base + rel.offset, (char *)&value, sizeof(value)) < 0)
      return -1;
  }
  return 0;
}

// Load an ELF program segment into pagetable at virtual address va.
// va must be page-aligned
// and the pages from va to va+sz must already be mapped.
// Returns 0 on success, -1 on failure.
static int
loadseg(pagetable_t pagetable, uint64 va, struct inode *ip, uint offset,
        uint sz)
{
  uint i, n;
  uint64 pa;

  for (i = 0; i < sz; i += PGSIZE) {
    pa = walkaddr(pagetable, va + i);
    if (pa == 0)
      panic("loadseg: address should exist");
    if (sz - i < PGSIZE)
      n = sz - i;
    else
      n = PGSIZE;
    if (readi(ip, 0, (uint64)pa, offset + i, n) != n)
      return -1;
  }

  return 0;
}
