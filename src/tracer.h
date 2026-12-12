// The ptrace loop: fork, exec, and watch every syscall the child and its
// descendants make.
//
// The shape of the thing. A traced process stops twice per syscall, once on
// the way in and once on the way out, and the two stops are indistinguishable
// to the tracer unless it either keeps a per-thread flag or asks the kernel
// with PTRACE_GET_SYSCALL_INFO. Arguments are read at the entry stop (on ARM64
// x0 is argument one going in and the return value coming out, so there is no
// second chance) and the event is written at the exit stop, when the return
// value is known.
//
// Why one loop for the whole tree: PTRACE_O_TRACEFORK and friends make the
// kernel attach to children as they are born, so a single waitpid(-1, __WALL)
// sees every thread of every descendant. An agent that shells out to make,
// which shells out to cc, is still fully covered.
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

  // Runs argv to completion under the tracer and returns the exit code to
  // report as Tripwire's own: the command's own code, or 128+signal if a
  // signal killed it. Returns -1 and fills *error if the command could not be
  // started at all.
  int Run(const std::vector<std::string>& argv, std::string* error);

 private:
  // Per-thread, not per-process: threads share an address space but each has
  // its own syscall in flight, so the entry/exit pairing has to be tracked by
  // tid.
  struct ThreadState {
    bool in_syscall = false;  // an entry stop has been seen, exit pending
    long nr = -1;             // the syscall number saved at entry
    bool has_event = false;   // the pending syscall is one we record
    Event event;              // built at entry, written at exit
    pid_t parent = 0;
    // Set when an exec event has already closed out the execve we were
    // tracking, so the syscall-exit stop that may still follow is not mistaken
    // for the start of a new call. Only used on kernels without
    // PTRACE_GET_SYSCALL_INFO, which answers the question directly.
    bool skip_stray_exit = false;
  };

  void HandleSyscallStop(pid_t pid, ThreadState& st);
  void HandleEntry(pid_t pid, ThreadState& st, const SyscallStop& stop);
  void HandleExit(pid_t pid, ThreadState& st, const SyscallStop& stop);
  void HandlePtraceEvent(pid_t pid, int event, ThreadState& st);

  // Fills in the parts of an event that live in the traced process's memory:
  // path strings, argv, socket addresses. Static: it reads the tracee, not the
  // tracer's own state.
  static void Describe(pid_t pid, Event& ev, const uint64_t args[6]);

  static void Resume(pid_t pid, int signal);

  const Policy& policy_;
  EventLog& log_;
  std::unordered_map<pid_t, ThreadState> threads_;
  pid_t root_ = 0;
};

}  // namespace tripwire
