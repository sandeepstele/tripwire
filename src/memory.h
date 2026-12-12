// Reading the traced process's memory, and turning what it passed into an
// absolute path.
//
// A syscall argument is only a pointer into another address space. To know
// which file openat() is about, Tripwire has to reach into that process and
// pull the string out, then resolve it the way the kernel will: relative to
// the process's cwd for AT_FDCWD, or to whatever a directory descriptor
// points at.
#pragma once

#include <sys/types.h>

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace tripwire {

// Pulls a NUL-terminated string out of the traced process. Uses
// process_vm_readv, which copies in one call, and falls back to word-at-a-time
// PTRACE_PEEKDATA when that is refused. A read that runs past max_len without
// finding a NUL byte returns what it has, truncated.
std::optional<std::string> ReadString(pid_t pid, uint64_t addr,
                                      size_t max_len = 4096);

// Reads a NULL-terminated array of string pointers, as argv and envp are
// passed to execve. Stops at max_items so a malformed array cannot hang us.
std::vector<std::string> ReadStringArray(pid_t pid, uint64_t addr,
                                         size_t max_items = 256);

// readlink("/proc/<pid>/fd/<fd>"), i.e. what file that descriptor is open on.
// This is how a bare write(fd, ...) is attributed to a path.
std::optional<std::string> ReadFdPath(pid_t pid, int fd);

// readlink("/proc/<pid>/cwd").
std::optional<std::string> ReadCwd(pid_t pid);

// Collapses "." and ".." lexically and squeezes repeated slashes, so that
// /work/tests/../tests/test_a.py cannot slip past a /work/tests/** rule.
// Purely textual: it never touches the filesystem and so cannot be fooled into
// following a symlink, and equally cannot resolve one.
std::string NormalizePath(const std::string& path);

// Resolves a path argument the way the kernel would, given the directory
// descriptor that accompanied it (AT_FDCWD for the plain forms). Returns the
// normalised absolute path, or the input unchanged when the process's /proc
// entries cannot be read, which happens if it exits mid-syscall.
std::string ResolveAt(pid_t pid, int dirfd, const std::string& path);

}  // namespace tripwire
