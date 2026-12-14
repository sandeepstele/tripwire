// Reads strings and paths out of a traced process, and resolves them the way
// the kernel would.
#pragma once

#include <sys/types.h>

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace tripwire {

// Uses process_vm_readv, falling back to PTRACE_PEEKDATA when that is refused.
// Returns what it has, truncated, if no NUL byte appears within max_len.
std::optional<std::string> ReadString(pid_t pid, uint64_t addr,
                                      size_t max_len = 4096);

// Reads a NULL-terminated array of string pointers, as execve takes argv and
// envp. Stops at max_items so a malformed array cannot hang the tracer.
std::vector<std::string> ReadStringArray(pid_t pid, uint64_t addr,
                                         size_t max_items = 256);

// readlink("/proc/<pid>/fd/<fd>"): how a bare write(fd, ...) gets a path.
std::optional<std::string> ReadFdPath(pid_t pid, int fd);

std::optional<std::string> ReadCwd(pid_t pid);

// Collapses "." and ".." and repeated slashes so /work/tests/../tests/x.py
// cannot slip past a /work/tests/** rule. Lexical only: never follows a
// symlink, and cannot resolve one either.
std::string NormalizePath(const std::string& path);

// Resolves path against dirfd (AT_FDCWD for the plain forms). Returns the
// input unchanged if /proc cannot be read, which happens when the process
// exits mid-syscall.
std::string ResolveAt(pid_t pid, int dirfd, const std::string& path);

}  // namespace tripwire
