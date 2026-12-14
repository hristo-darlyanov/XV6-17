#include "kernel/types.h"
#include "user/user.h"

static volatile int data = 42;
static volatile int *volatile saved = &data;

struct layout {
  void *code;
  void *data;
  void *stack;
  void *heap;
};

static struct layout
addresses(void *code, void *local)
{
  return (struct layout){code, (void *)&data, local, sbrk(0)};
}

static void
show(const char *label, struct layout a)
{
  printf("%s (pid %d)\n", label, getpid());
  printf("  code=%p  data=%p\n", a.code, a.data);
  printf("  stack=%p  heap=%p\n", a.stack, a.heap);
}

static void
fail(const char *reason)
{
  fprintf(2, "aslrtest: %s\n", reason);
  exit(1);
}

int
main(void)
{
  int local;
  int status;

  volatile int *ptr = saved;
  if (ptr != &data)
    fail("saved pointer does not match data");

  volatile struct layout parent = addresses((void *)main, &local);
  show("exec", parent);
  int value = *ptr;
  printf("relocation: saved=%p  *saved=%d\n", (void *)ptr, value);
  if (value != 42)
    fail("saved pointer did not read 42");

  int pid = fork();
  if (pid < 0)
    fail("fork failed");
  if (pid == 0) {
    struct layout child = addresses((void *)main, &local);
    show("fork", child);
    if (parent.code != child.code || parent.data != child.data ||
        parent.stack != child.stack || parent.heap != child.heap)
      fail("parent and child addresses differ");
    exit(0);
  }

  if (wait(&status) != pid || status != 0)
    fail("fork check failed");

  printf("fork check: all four virtual addresses match\n");
  printf("aslrtest: OK\n");
  exit(0);
}
