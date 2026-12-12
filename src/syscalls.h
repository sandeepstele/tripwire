// The table of syscalls Tripwire cares about.
//
// Syscall numbers differ between x86-64 and ARM64, and ARM64 dropped the
// non-*at forms entirely: there is no SYS_open, SYS_unlink or SYS_rename
// there, only openat, unlinkat and renameat. The table is therefore built from
// SYS_* constants behind #ifdef, so each architecture registers exactly the
// calls its kernel can deliver.
#pragma once

namespace tripwire {

// What a syscall does, in the terms the policy engine reasons about. The
// argument positions that matter are documented per entry in syscalls.cpp.
enum class SyscallKind {
  kOther,
  kOpen,          // open(path, flags, mode)
  kOpenAt,        // openat(dirfd, path, flags, mode)
  kCreat,         // creat(path, mode)
  kWrite,         // write(fd, buf, count)
  kPwrite,        // pwrite64(fd, buf, count, offset)
  kUnlink,        // unlink(path)
  kUnlinkAt,      // unlinkat(dirfd, path, flags)
  kRename,        // rename(oldpath, newpath)
  kRenameAt,      // renameat(olddirfd, oldpath, newdirfd, newpath)
  kRenameAt2,     // renameat2(olddirfd, oldpath, newdirfd, newpath, flags)
  kLinkAt,        // linkat(olddirfd, oldpath, newdirfd, newpath, flags)
  kSymlinkAt,     // symlinkat(target, newdirfd, linkpath)
  kTruncate,      // truncate(path, length)
  kFtruncate,     // ftruncate(fd, length)
  kChmod,         // chmod(path, mode)
  kFchmodAt,      // fchmodat(dirfd, path, mode, flags)
  kExecve,        // execve(path, argv, envp)
  kExecveAt,      // execveat(dirfd, path, argv, envp, flags)
  kConnect,       // connect(fd, sockaddr, len)
  kSendto,        // sendto(fd, buf, len, flags, sockaddr, addrlen)
  kClockSettime,  // clock_settime(clockid, timespec)
  kSettimeofday,  // settimeofday(timeval, timezone)
  kAdjtimex,      // adjtimex(timex) / clock_adjtime(clockid, timex)
  kPtrace,        // ptrace(request, pid, addr, data)
};

struct SyscallInfo {
  const char* name;
  SyscallKind kind;
};

// Returns nullptr for every syscall Tripwire does not watch, which is the
// overwhelming majority of them and the reason a trace stays small.
const SyscallInfo* LookupSyscall(long nr);

}  // namespace tripwire
