// The ptrace loop: fork, exec, and watch every syscall the child and its
// descendants make.
//
// A process stops twice per syscall, and the two stops are indistinguishable
// without a per-thread flag or PTRACE_GET_SYSCALL_INFO. Arguments are read at
// entry -- on ARM64 x0 is argument one going in and the return value coming
// out, so there is no second chance -- and the event is written at exit.
//
// PTRACE_O_TRACEFORK attaches to children as they are born, so one
// waitpid(-1, __WALL) covers every thread of every descendant.
#pragma once

#include <sys/types.h>

#include <string>
#include <unordered_map>
#include <vector>

#include "arch.h"
#include "event.h"
#include "event_log.h"
#include "policy.h"

namespace tripwire {

class Tracer {
 public:
  Tracer(const Policy& policy, EventLog& log) : policy_(policy), log_(log) {}

  // Returns the child's exit code, or 128+signal if a signal killed it.
  // Returns -1 and fills *error if it could not be started.
  int Run(const std::vector<std::string>& argv, std::string* error);

 private:
  // Per-thread: each thread has its own syscall in flight, so entry/exit
  // pairing is tracked by tid.
  struct ThreadState {
    bool in_syscall = false;  // an entry stop has been seen, exit pending
    long nr = -1;             // the syscall number saved at entry
    bool has_event = false;   // the pending syscall is one we record
    Event event;              // built at entry, written at exit
    pid_t parent = 0;
    // An exec event already closed out the execve, so the syscall-exit stop
    // that may follow is not a new call. Only needed on kernels without
    // PTRACE_GET_SYSCALL_INFO.
    bool skip_stray_exit = false;
  };

  void HandleSyscallStop(pid_t pid, ThreadState& st);
  void HandleEntry(pid_t pid, ThreadState& st, const SyscallStop& stop);
  void HandleExit(pid_t pid, ThreadState& st, const SyscallStop& stop);
  void HandlePtraceEvent(pid_t pid, int event, ThreadState& st);

  // Fills in the parts that live in the tracee's memory: paths, argv,
  // socket addresses.
  static void Describe(pid_t pid, Event& ev, const uint64_t args[6]);

  static void Resume(pid_t pid, int signal);

  const Policy& policy_;
  EventLog& log_;
  std::unordered_map<pid_t, ThreadState> threads_;
  pid_t root_ = 0;
};

}  // namespace tripwire
