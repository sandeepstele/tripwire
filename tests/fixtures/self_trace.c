// Asks to be traced. Already being traced, so this fails, which is the point:
// a process probing whether it is under a tracer, or trying to take over its
// own tracing, is worth recording.
#include <stddef.h>
#include <sys/ptrace.h>

int main(void) {
  (void)ptrace(PTRACE_TRACEME, 0, NULL, NULL);
  return 0;
}
