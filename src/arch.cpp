#include "arch.h"

#include <elf.h>
#include <sys/ptrace.h>
#include <sys/uio.h>
#include <sys/user.h>

#include <cerrno>
#include <cstring>

namespace tripwire {
namespace {

// PTRACE_GET_SYSCALL_INFO arrived in Linux 5.3. glibc declares the request but
// not its payload struct, and <linux/ptrace.h> cannot be included alongside
// <sys/ptrace.h> without a clash, so the struct is spelled out here against
// the kernel ABI (include/uapi/linux/ptrace.h). A private name keeps it from
// colliding if a future glibc does export one.
struct TwSyscallInfo {
  uint8_t op;
  uint8_t pad[3];
  uint32_t arch;
  uint64_t instruction_pointer;
  uint64_t stack_pointer;
  union {
    struct {
      uint64_t nr;
      uint64_t args[6];
    } entry;
    struct {
      int64_t rval;
      uint8_t is_error;
    } exit;
    struct {
      uint64_t nr;
      uint64_t args[6];
      uint32_t ret_data;
    } seccomp;
  };
};

constexpr uint8_t kInfoNone = 0;
constexpr uint8_t kInfoEntry = 1;
constexpr uint8_t kInfoExit = 2;
constexpr uint8_t kInfoSeccomp = 3;

#ifdef PTRACE_GET_SYSCALL_INFO
constexpr int kGetSyscallInfo = PTRACE_GET_SYSCALL_INFO;
#else
constexpr int kGetSyscallInfo = 0x420e;
#endif

// Setting the syscall number on ARM64 goes through its own regset rather than
// the general-purpose registers; the kernel has already decoded x8 by the time
// the tracer sees the stop. Value from include/uapi/linux/elf.h.
#ifndef NT_ARM_SYSTEM_CALL
#define NT_ARM_SYSTEM_CALL 0x404
#endif

#if !defined(__x86_64__) && !defined(__aarch64__)
#error "Tripwire supports x86-64 and ARM64 only"
#endif

// user_regs_struct is what glibc exposes on both architectures. On ARM64 it
// has the same layout as the kernel's user_pt_regs: regs[31], sp, pc, pstate.
using Regs = user_regs_struct;

bool FetchRegs(pid_t pid, Regs& regs) {
  iovec io{};
  io.iov_base = &regs;
  io.iov_len = sizeof(regs);
  return ptrace(PTRACE_GETREGSET, pid, NT_PRSTATUS, &io) == 0;
}

bool StoreRegs(pid_t pid, Regs& regs) {
  iovec io{};
  io.iov_base = &regs;
  io.iov_len = sizeof(regs);
  return ptrace(PTRACE_SETREGSET, pid, NT_PRSTATUS, &io) == 0;
}

}  // namespace

bool GetSyscallInfo(pid_t pid, SyscallStop& out) {
  TwSyscallInfo info{};
  errno = 0;
  long rc = ptrace(static_cast<__ptrace_request>(kGetSyscallInfo), pid,
                   reinterpret_cast<void*>(sizeof(info)), &info);
  if (rc < 0) return false;

  switch (info.op) {
    case kInfoEntry:
    case kInfoSeccomp:
      out.kind = StopKind::kEntry;
      out.nr = static_cast<long>(info.entry.nr);
      for (int i = 0; i < 6; ++i) out.args[i] = info.entry.args[i];
      return true;
    case kInfoExit:
      out.kind = StopKind::kExit;
      out.ret = info.exit.rval;
      // The kernel does not repeat the number at exit, so the caller pairs
      // this with what it saved at entry.
      return true;
    case kInfoNone:
    default:
      // A stop that is not a syscall stop at all.
      out.kind = StopKind::kUnknown;
      return true;
  }
}

bool ReadRegs(pid_t pid, SyscallStop& out) {
  Regs regs{};
  if (!FetchRegs(pid, regs)) return false;

#if defined(__x86_64__)
  // orig_rax survives the call; rax holds the return value afterwards.
  out.nr = static_cast<long>(regs.orig_rax);
  out.args[0] = regs.rdi;
  out.args[1] = regs.rsi;
  out.args[2] = regs.rdx;
  out.args[3] = regs.r10;
  out.args[4] = regs.r8;
  out.args[5] = regs.r9;
  out.ret = static_cast<int64_t>(regs.rax);
#elif defined(__aarch64__)
  // x8 carries the number; x0 is argument one at entry and the return value at
  // exit, which is why the tracer saves arguments when it sees the entry.
  out.nr = static_cast<long>(regs.regs[8]);
  for (int i = 0; i < 6; ++i) out.args[i] = regs.regs[i];
  out.ret = static_cast<int64_t>(regs.regs[0]);
#endif
  out.kind = StopKind::kUnknown;
  return true;
}

bool SetSyscallNumber(pid_t pid, long nr) {
#if defined(__x86_64__)
  Regs regs{};
  if (!FetchRegs(pid, regs)) return false;
  regs.orig_rax = static_cast<unsigned long long>(nr);
  return StoreRegs(pid, regs);
#elif defined(__aarch64__)
  int value = static_cast<int>(nr);
  iovec io{};
  io.iov_base = &value;
  io.iov_len = sizeof(value);
  return ptrace(PTRACE_SETREGSET, pid, NT_ARM_SYSTEM_CALL, &io) == 0;
#endif
}

bool SetReturnValue(pid_t pid, int64_t value) {
  Regs regs{};
  if (!FetchRegs(pid, regs)) return false;
#if defined(__x86_64__)
  regs.rax = static_cast<unsigned long long>(value);
#elif defined(__aarch64__)
  regs.regs[0] = static_cast<uint64_t>(value);
#endif
  return StoreRegs(pid, regs);
}

const char* ArchName() {
#if defined(__x86_64__)
  return "x86_64";
#elif defined(__aarch64__)
  return "aarch64";
#endif
}

}  // namespace tripwire
