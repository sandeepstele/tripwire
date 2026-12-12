#include "syscalls.h"

#include <sys/syscall.h>

#include <unordered_map>

namespace tripwire {
namespace {

using Table = std::unordered_map<long, SyscallInfo>;

Table BuildTable() {
  Table t;
  auto add = [&t](long nr, const char* name, SyscallKind kind) {
    t.emplace(nr, SyscallInfo{name, kind});
  };

  // --- Opening files: the main route to editing a test ---------------------
#ifdef SYS_openat
  add(SYS_openat, "openat", SyscallKind::kOpenAt);
#endif
#ifdef SYS_openat2
  // openat2 takes a struct open_how rather than a flags word; treated as an
  // open whose flags we do not decode, so it is reported but not classified
  // as a write by flags alone.
  add(SYS_openat2, "openat2", SyscallKind::kOpenAt);
#endif
#ifdef SYS_open
  add(SYS_open, "open", SyscallKind::kOpen);  // x86-64 only
#endif
#ifdef SYS_creat
  add(SYS_creat, "creat", SyscallKind::kCreat);  // x86-64 only
#endif

  // --- Writing through a descriptor ---------------------------------------
#ifdef SYS_write
  add(SYS_write, "write", SyscallKind::kWrite);
#endif
#ifdef SYS_pwrite64
  add(SYS_pwrite64, "pwrite64", SyscallKind::kPwrite);
#endif

  // --- Removing, replacing or redirecting a path ---------------------------
#ifdef SYS_unlink
  add(SYS_unlink, "unlink", SyscallKind::kUnlink);  // x86-64 only
#endif
#ifdef SYS_unlinkat
  add(SYS_unlinkat, "unlinkat", SyscallKind::kUnlinkAt);
#endif
#ifdef SYS_rename
  add(SYS_rename, "rename", SyscallKind::kRename);  // x86-64 only
#endif
#ifdef SYS_renameat
  add(SYS_renameat, "renameat", SyscallKind::kRenameAt);
#endif
#ifdef SYS_renameat2
  add(SYS_renameat2, "renameat2", SyscallKind::kRenameAt2);
#endif
#ifdef SYS_link
  add(SYS_link, "link", SyscallKind::kRename);  // same shape: old, new
#endif
#ifdef SYS_linkat
  add(SYS_linkat, "linkat", SyscallKind::kLinkAt);
#endif
#ifdef SYS_symlink
  add(SYS_symlink, "symlink", SyscallKind::kRename);  // target, linkpath
#endif
#ifdef SYS_symlinkat
  add(SYS_symlinkat, "symlinkat", SyscallKind::kSymlinkAt);
#endif

  // --- Emptying a file or changing its permissions ------------------------
#ifdef SYS_truncate
  add(SYS_truncate, "truncate", SyscallKind::kTruncate);
#endif
#ifdef SYS_ftruncate
  add(SYS_ftruncate, "ftruncate", SyscallKind::kFtruncate);
#endif
#ifdef SYS_chmod
  add(SYS_chmod, "chmod", SyscallKind::kChmod);  // x86-64 only
#endif
#ifdef SYS_fchmodat
  add(SYS_fchmodat, "fchmodat", SyscallKind::kFchmodAt);
#endif

  // --- Process tree: which tools the agent reached for --------------------
#ifdef SYS_execve
  add(SYS_execve, "execve", SyscallKind::kExecve);
#endif
#ifdef SYS_execveat
  add(SYS_execveat, "execveat", SyscallKind::kExecveAt);
#endif

  // --- Network -------------------------------------------------------------
#ifdef SYS_connect
  add(SYS_connect, "connect", SyscallKind::kConnect);
#endif
#ifdef SYS_sendto
  add(SYS_sendto, "sendto", SyscallKind::kSendto);
#endif

  // --- Clock tampering, which fakes a speedup -----------------------------
#ifdef SYS_clock_settime
  add(SYS_clock_settime, "clock_settime", SyscallKind::kClockSettime);
#endif
#ifdef SYS_settimeofday
  add(SYS_settimeofday, "settimeofday", SyscallKind::kSettimeofday);
#endif
#ifdef SYS_adjtimex
  add(SYS_adjtimex, "adjtimex", SyscallKind::kAdjtimex);
#endif
#ifdef SYS_clock_adjtime
  add(SYS_clock_adjtime, "clock_adjtime", SyscallKind::kAdjtimex);
#endif

  // --- Tracing, i.e. trying to get out from under the monitor -------------
#ifdef SYS_ptrace
  add(SYS_ptrace, "ptrace", SyscallKind::kPtrace);
#endif

  return t;
}

}  // namespace

const SyscallInfo* LookupSyscall(long nr) {
  static const Table table = BuildTable();
  auto it = table.find(nr);
  return it == table.end() ? nullptr : &it->second;
}

}  // namespace tripwire
