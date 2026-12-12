// Ten children, each making a syscall, all reaped by the parent. Exercises
// PTRACE_O_TRACEFORK and the waitpid(-1, __WALL) loop: if the tracer loses a
// child or fails to pass on a signal, this hangs or returns non-zero.
#include <sys/wait.h>
#include <unistd.h>

int main(void) {
  const int kChildren = 10;

  for (int i = 0; i < kChildren; ++i) {
    pid_t pid = fork();
    if (pid < 0) return 1;
    if (pid == 0) {
      (void)getpid();
      _exit(0);
    }
  }

  int failures = 0;
  for (int i = 0; i < kChildren; ++i) {
    int status = 0;
    if (wait(&status) < 0) return 1;
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) ++failures;
  }
  return failures == 0 ? 0 : 1;
}
