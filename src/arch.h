// Per-CPU access to a traced process's syscall registers.
//
// Everything above this header is architecture-neutral: the tracer asks for
// "the syscall number" and "argument 3" and does not care that x86-64 keeps
// them in orig_rax/rdx and ARM64 in regs[8]/regs[2].
#pragma once

#include <sys/types.h>

#include <cstdint>

namespace tripwire {

// Which half of a syscall a ptrace stop represents. The kernel reports entry
// and exit as two identical-looking SIGTRAP|0x80 stops, so this has to be
// recovered either from PTRACE_GET_SYSCALL_INFO (Linux 5.3+) or from a
// per-thread alternating flag.
enum class StopKind { kEntry, kExit, kUnknown };

struct SyscallStop {
  StopKind kind = StopKind::kUnknown;
  long nr = -1;
  uint64_t args[6] = {};
  int64_t ret = 0;  // meaningful at exit only
};

// Asks the kernel directly what this stop is. Authoritative when it works, and
// it is the only way to tell entry from exit without bookkeeping that an
// execve can desynchronise. Returns false when the kernel is too old or the
// request is unsupported, in which case the caller falls back to ReadRegs.
bool GetSyscallInfo(pid_t pid, SyscallStop& out);

// Reads the general-purpose registers via PTRACE_GETREGSET/NT_PRSTATUS and
// unpacks the syscall number, the six arguments and the return value. Cannot
// say whether the stop is entry or exit; leaves kind as kUnknown.
bool ReadRegs(pid_t pid, SyscallStop& out);

// Cancels the syscall about to run by writing -1 over its number. Valid only
// at a syscall-entry stop. On ARM64 the number lives in its own regset
// (NT_ARM_SYSTEM_CALL) rather than in the general-purpose registers.
bool SetSyscallNumber(pid_t pid, long nr);

// Overwrites the value the syscall will appear to have returned. Valid only at
// a syscall-exit stop. Pass a negative errno, e.g. -EPERM.
bool SetReturnValue(pid_t pid, int64_t value);

// "x86_64" or "aarch64"; recorded in the log so a trace says which ABI the
// syscall numbers belong to.
const char* ArchName();

}  // namespace tripwire
