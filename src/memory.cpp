#include "memory.h"

#include <fcntl.h>
#include <sys/ptrace.h>
#include <sys/uio.h>
#include <unistd.h>

#include <cerrno>
#include <cstring>
#include <sstream>

namespace tripwire {
namespace {

constexpr size_t kChunk = 256;

// Word-at-a-time fallback for the rare case process_vm_readv is unavailable
// (it needs CAP_SYS_PTRACE or a matching uid, which a container can withhold
// even when ptrace itself works).
std::optional<std::string> PeekString(pid_t pid, uint64_t addr,
                                      size_t max_len) {
  std::string out;
  while (out.size() < max_len) {
    errno = 0;
    long word = ptrace(PTRACE_PEEKDATA, pid,
                       reinterpret_cast<void*>(addr + out.size()), nullptr);
    if (word == -1 && errno != 0) {
      return out.empty() ? std::nullopt : std::optional<std::string>(out);
    }
    char bytes[sizeof(long)];
    std::memcpy(bytes, &word, sizeof(long));
    for (size_t i = 0; i < sizeof(long); ++i) {
      if (bytes[i] == '\0') return out;
      out.push_back(bytes[i]);
      if (out.size() >= max_len) return out;
    }
  }
  return out;
}

std::optional<std::string> ReadLinkAt(const std::string& proc_path) {
  char buf[4096];
  ssize_t n = ::readlink(proc_path.c_str(), buf, sizeof(buf) - 1);
  if (n < 0) return std::nullopt;
  buf[n] = '\0';
  return std::string(buf, static_cast<size_t>(n));
}

}  // namespace

std::optional<std::string> ReadString(pid_t pid, uint64_t addr,
                                      size_t max_len) {
  if (addr == 0) return std::nullopt;

  std::string out;
  out.reserve(64);
  uint64_t cursor = addr;

  while (out.size() < max_len) {
    char buf[kChunk];
    size_t want = std::min(kChunk, max_len - out.size());

    // A string can sit at the end of a page with the next page unmapped, so a
    // chunked read has to be clipped to the current page or it fails wholesale.
    const uint64_t page = static_cast<uint64_t>(::getpagesize());
    uint64_t to_page_end = page - (cursor % page);
    if (to_page_end < want) want = static_cast<size_t>(to_page_end);

    iovec local{buf, want};
    iovec remote{reinterpret_cast<void*>(cursor), want};
    ssize_t n = ::process_vm_readv(pid, &local, 1, &remote, 1, 0);
    if (n <= 0) {
      if (!out.empty()) return out;
      return PeekString(pid, addr, max_len);
    }

    for (ssize_t i = 0; i < n; ++i) {
      if (buf[i] == '\0') return out;
      out.push_back(buf[i]);
    }
    cursor += static_cast<uint64_t>(n);
  }
  return out;
}

std::vector<std::string> ReadStringArray(pid_t pid, uint64_t addr,
                                         size_t max_items) {
  std::vector<std::string> out;
  if (addr == 0) return out;

  for (size_t i = 0; i < max_items; ++i) {
    uint64_t slot = addr + i * sizeof(uint64_t);
    uint64_t ptr = 0;
    iovec local{&ptr, sizeof(ptr)};
    iovec remote{reinterpret_cast<void*>(slot), sizeof(ptr)};
    if (::process_vm_readv(pid, &local, 1, &remote, 1, 0) !=
        static_cast<ssize_t>(sizeof(ptr))) {
      errno = 0;
      long word =
          ptrace(PTRACE_PEEKDATA, pid, reinterpret_cast<void*>(slot), nullptr);
      if (word == -1 && errno != 0) break;
      std::memcpy(&ptr, &word, sizeof(ptr));
    }
    if (ptr == 0) break;  // end of the array
    auto s = ReadString(pid, ptr);
    if (!s) break;
    out.push_back(*s);
  }
  return out;
}

std::optional<std::string> ReadFdPath(pid_t pid, int fd) {
  if (fd < 0) return std::nullopt;
  return ReadLinkAt("/proc/" + std::to_string(pid) + "/fd/" +
                    std::to_string(fd));
}

std::optional<std::string> ReadCwd(pid_t pid) {
  return ReadLinkAt("/proc/" + std::to_string(pid) + "/cwd");
}

std::string NormalizePath(const std::string& path) {
  if (path.empty()) return path;

  const bool absolute = path[0] == '/';
  std::vector<std::string> parts;
  std::istringstream in(path);
  std::string part;

  while (std::getline(in, part, '/')) {
    if (part.empty() || part == ".") continue;
    if (part == "..") {
      // A leading ".." on a relative path has nothing to climb into, so it is
      // kept; on an absolute path "/.." is "/" and it is dropped.
      if (!parts.empty() && parts.back() != "..") {
        parts.pop_back();
      } else if (!absolute) {
        parts.push_back("..");
      }
      continue;
    }
    parts.push_back(part);
  }

  std::string out;
  for (const auto& p : parts) {
    out += "/";
    out += p;
  }
  if (!absolute) {
    if (out.empty()) return ".";
    out.erase(0, 1);  // drop the slash a relative path never had
  }
  if (out.empty()) return "/";

  // A trailing slash in the input means a directory; keep that signal.
  if (path.size() > 1 && path.back() == '/' && out != "/") out += "/";
  return out;
}

std::string ResolveAt(pid_t pid, int dirfd, const std::string& path) {
  if (!path.empty() && path[0] == '/') return NormalizePath(path);

  std::optional<std::string> base;
  if (dirfd == AT_FDCWD) {
    base = ReadCwd(pid);
  } else {
    base = ReadFdPath(pid, dirfd);
  }
  if (!base) return path;

  // An empty path with a directory fd (AT_EMPTY_PATH) means the fd itself.
  if (path.empty()) return NormalizePath(*base);
  return NormalizePath(*base + "/" + path);
}

}  // namespace tripwire
