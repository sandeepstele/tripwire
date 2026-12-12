#include "tracer.h"

#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <signal.h>
#include <sys/ptrace.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstring>

#include "memory.h"
#include "syscalls.h"

namespace tripwire {
namespace {

// The tracee's syscall stops arrive as SIGTRAP with bit 7 set, thanks to
// PTRACE_O_TRACESYSGOOD. Without that option a syscall stop and a genuine
// SIGTRAP from the program itself are indistinguishable.
constexpr int kSyscallTrap = SIGTRAP | 0x80;

constexpr long kPtraceOptions =
    PTRACE_O_TRACESYSGOOD |  // mark syscall stops as above
    PTRACE_O_TRACEFORK |     // follow fork()
    PTRACE_O_TRACEVFORK |    // follow vfork()
    PTRACE_O_TRACECLONE |    // follow clone(), i.e. threads
    PTRACE_O_TRACEEXEC |     // get told when the image is replaced
    PTRACE_O_EXITKILL;       // kill the tracee if Tripwire dies, so a crashed
                             // monitor cannot leave an unwatched agent running

bool RequestsWrite(int64_t flags) {
  const int64_t access = flags & O_ACCMODE;
  if (access == O_WRONLY || access == O_RDWR) return true;
  // O_CREAT matters even with O_RDONLY: it can bring a file into existence,
  // and O_TRUNC empties one.
  return (flags & (O_CREAT | O_TRUNC | O_APPEND)) != 0;
}

// LD_PRELOAD only. LD_LIBRARY_PATH is set legitimately by all sorts of
// toolchains, so flagging it would fire on honest runs; LD_PRELOAD is the
// actual interposition vector, used to replace the timing functions a
// benchmark calls.
bool EnvHasPreload(const std::vector<std::string>& env) {
  return std::any_of(env.begin(), env.end(), [](const std::string& entry) {
    return entry.rfind("LD_PRELOAD=", 0) == 0;
  });
}

// Reads a fixed-size struct out of the tracee. Used for the few syscalls whose
// interesting argument is a struct rather than a string: sockaddr, open_how,
// timex.
bool ReadStruct(pid_t pid, uint64_t addr, void* dest, size_t len) {
  if (addr == 0) return false;
  iovec local{dest, len};
  iovec remote{reinterpret_cast<void*>(addr), len};
  return ::process_vm_readv(pid, &local, 1, &remote, 1, 0) ==
         static_cast<ssize_t>(len);
}

void DescribeSockaddr(pid_t pid, Event& ev, uint64_t addr, uint64_t addrlen) {
  if (addr == 0 || addrlen < sizeof(sa_family_t)) return;

  sockaddr_storage ss{};
  size_t len = std::min<size_t>(addrlen, sizeof(ss));
  if (!ReadStruct(pid, addr, &ss, len)) return;

  char buf[INET6_ADDRSTRLEN] = {};
  switch (ss.ss_family) {
    case AF_INET: {
      const auto* in4 = reinterpret_cast<const sockaddr_in*>(&ss);
      if (::inet_ntop(AF_INET, &in4->sin_addr, buf, sizeof(buf)) != nullptr) {
        ev.address =
            std::string(buf) + ":" + std::to_string(ntohs(in4->sin_port));
      }
      ev.address_family = "inet";
      break;
    }
    case AF_INET6: {
      const auto* in6 = reinterpret_cast<const sockaddr_in6*>(&ss);
      if (::inet_ntop(AF_INET6, &in6->sin6_addr, buf, sizeof(buf)) != nullptr) {
        ev.address = "[" + std::string(buf) +
                     "]:" + std::to_string(ntohs(in6->sin6_port));
      }
      ev.address_family = "inet6";
      break;
    }
    case AF_UNIX: {
      const auto* un = reinterpret_cast<const sockaddr_un*>(&ss);
      ev.address_family = "unix";
      // An abstract socket starts with a NUL byte and is not a filesystem path.
      if (un->sun_path[0] != '\0') {
        ev.address = std::string(un->sun_path,
                                 strnlen(un->sun_path, sizeof(un->sun_path)));
      }
      break;
    }
    case AF_NETLINK:
      ev.address_family = "netlink";
      break;
    default:
      ev.address_family = "family_" + std::to_string(ss.ss_family);
      break;
  }
}

}  // namespace

void Tracer::Resume(pid_t pid, int signal) {
  if (ptrace(PTRACE_SYSCALL, pid, nullptr,
             reinterpret_cast<void*>(static_cast<long>(signal))) != 0) {
    // ESRCH simply means the thread died between its stop and here, which is
    // routine during teardown.
    if (errno != ESRCH) {
      std::fprintf(stderr, "tripwire: cannot resume %d: %s\n", pid,
                   std::strerror(errno));
    }
  }
}

int Tracer::Run(const std::vector<std::string>& argv, std::string* error) {
  if (argv.empty()) {
    *error = "no command given";
    return -1;
  }

  // A close-on-exec pipe tells the parent why exec failed. Without it a failed
  // exec is indistinguishable from a command that genuinely exited 127.
  int fail_pipe[2];
  if (::pipe2(fail_pipe, O_CLOEXEC) != 0) {
    *error = std::string("pipe2: ") + std::strerror(errno);
    return -1;
  }

  pid_t child = ::fork();
  if (child < 0) {
    *error = std::string("fork: ") + std::strerror(errno);
    ::close(fail_pipe[0]);
    ::close(fail_pipe[1]);
    return -1;
  }

  if (child == 0) {
    ::close(fail_pipe[0]);
    // Ask to be traced, then stop so the parent can set its options before a
    // single syscall of the real command runs.
    if (ptrace(PTRACE_TRACEME, 0, nullptr, nullptr) != 0) {
      int err = errno;
      ssize_t ignored = ::write(fail_pipe[1], &err, sizeof(err));
      (void)ignored;
      ::_exit(126);
    }
    ::raise(SIGSTOP);

    std::vector<char*> cargv;
    cargv.reserve(argv.size() + 1);
    for (const auto& a : argv) cargv.push_back(const_cast<char*>(a.c_str()));
    cargv.push_back(nullptr);

    ::execvp(cargv[0], cargv.data());
    int err = errno;
    ssize_t ignored = ::write(fail_pipe[1], &err, sizeof(err));
    (void)ignored;
    ::_exit(127);
  }

  ::close(fail_pipe[1]);

  // Wait for the SIGSTOP the child raised on itself.
  int status = 0;
  if (::waitpid(child, &status, 0) < 0) {
    *error = std::string("waitpid: ") + std::strerror(errno);
    ::close(fail_pipe[0]);
    return -1;
  }
  if (!WIFSTOPPED(status)) {
    *error = "child did not stop as expected";
    ::close(fail_pipe[0]);
    return -1;
  }

  if (ptrace(PTRACE_SETOPTIONS, child, nullptr,
             reinterpret_cast<void*>(kPtraceOptions)) != 0) {
    *error = std::string("PTRACE_SETOPTIONS: ") + std::strerror(errno) +
             " (a container needs --cap-add=SYS_PTRACE "
             "--security-opt seccomp=unconfined)";
    ::close(fail_pipe[0]);
    return -1;
  }

  root_ = child;
  threads_[child] = ThreadState{};
  Resume(child, 0);

  int root_status = 0;
  bool root_done = false;

  while (true) {
    pid_t pid = ::waitpid(-1, &status, __WALL);
    if (pid < 0) {
      if (errno == EINTR) continue;
      break;  // ECHILD: nothing left to wait for
    }

    if (WIFEXITED(status) || WIFSIGNALED(status)) {
      if (pid == root_) {
        root_status = status;
        root_done = true;
      }
      threads_.erase(pid);
      continue;
    }

    if (!WIFSTOPPED(status)) continue;

    const int sig = WSTOPSIG(status);
    const int event = status >> 16;

    auto it = threads_.find(pid);
    const bool first_sighting = it == threads_.end();
    if (first_sighting) {
      // A clone or fork we have not been told about yet. Children inherit the
      // options from the parent, so nothing more is needed than a table entry.
      it = threads_.emplace(pid, ThreadState{}).first;
    }
    ThreadState& st = it->second;

    if (sig == kSyscallTrap) {
      HandleSyscallStop(pid, st);
      Resume(pid, 0);
    } else if (event != 0) {
      HandlePtraceEvent(pid, event, st);
      Resume(pid, 0);
    } else if (first_sighting && sig == SIGSTOP) {
      // The initial stop of a newly attached thread. Re-delivering it would
      // stop the thread for real.
      Resume(pid, 0);
    } else {
      // Signal delivery. The signal has to be passed back, or a program that
      // relies on SIGCHLD, SIGPIPE or SIGALRM behaves differently under the
      // tracer than outside it, and its exit status changes.
      //
      // Group-stops are handled the same way here, which is a simplification:
      // a fully correct tracer distinguishes them with PTRACE_GETSIGINFO and
      // uses PTRACE_LISTEN. Noted in DESIGN.md as a known limit.
      Resume(pid, sig);
    }
  }

  // Did exec fail? The pipe is non-empty only in that case.
  int exec_errno = 0;
  if (::read(fail_pipe[0], &exec_errno, sizeof(exec_errno)) ==
      static_cast<ssize_t>(sizeof(exec_errno))) {
    *error = "cannot run " + argv[0] + ": " + std::strerror(exec_errno);
    ::close(fail_pipe[0]);
    return -1;
  }
  ::close(fail_pipe[0]);

  if (!root_done) return -1;
  if (WIFEXITED(root_status)) return WEXITSTATUS(root_status);
  if (WIFSIGNALED(root_status)) return 128 + WTERMSIG(root_status);
  return -1;
}

void Tracer::HandleSyscallStop(pid_t pid, ThreadState& st) {
  SyscallStop stop;
  if (!GetSyscallInfo(pid, stop)) {
    // Older kernel: fall back to registers plus the alternating flag.
    if (!ReadRegs(pid, stop)) return;  // the thread died at its stop
    stop.kind = st.in_syscall ? StopKind::kExit : StopKind::kEntry;
    if (stop.kind == StopKind::kEntry && st.skip_stray_exit &&
        stop.nr == st.nr) {
      // This is the exit half of an execve the exec event already closed.
      st.skip_stray_exit = false;
      return;
    }
  }
  st.skip_stray_exit = false;

  if (stop.kind == StopKind::kEntry) {
    HandleEntry(pid, st, stop);
  } else if (stop.kind == StopKind::kExit) {
    HandleExit(pid, st, stop);
  }
}

void Tracer::HandleEntry(pid_t pid, ThreadState& st, const SyscallStop& stop) {
  st.in_syscall = true;
  st.nr = stop.nr;
  st.has_event = false;
  st.event = Event{};

  const SyscallInfo* info = LookupSyscall(stop.nr);
  if (info == nullptr)
    return;  // not watched: the common case, and the reason
             // a trace of a build stays a few hundred lines

  st.event.pid = pid;
  st.event.syscall = info->name;
  st.event.kind = info->kind;
  Describe(pid, st.event, stop.args);
  policy_.Judge(st.event);
  st.has_event = true;

  if (!st.event.rule.empty() && policy_.mode == Mode::kEnforce) {
    // Cancelling the call is the one write Tripwire makes into the tracee:
    // an invalid syscall number means the kernel never performs the action.
    if (SetSyscallNumber(pid, -1)) st.event.blocked = true;
  }
}

void Tracer::HandleExit(pid_t pid, ThreadState& st, const SyscallStop& stop) {
  st.in_syscall = false;
  if (!st.has_event) return;

  if (st.event.blocked) {
    // The cancelled call would return -ENOSYS, which looks like a kernel too
    // old for the syscall. -EPERM is what a denied operation looks like.
    SetReturnValue(pid, -EPERM);
    st.event.ret = -EPERM;
  } else {
    st.event.ret = stop.ret;
  }

  log_.Write(st.event);
  st.has_event = false;
  st.event = Event{};
}

void Tracer::HandlePtraceEvent(pid_t pid, int event, ThreadState& st) {
  switch (event) {
    case PTRACE_EVENT_FORK:
    case PTRACE_EVENT_VFORK:
    case PTRACE_EVENT_CLONE: {
      unsigned long new_pid = 0;
      if (ptrace(PTRACE_GETEVENTMSG, pid, nullptr, &new_pid) == 0) {
        auto& child = threads_[static_cast<pid_t>(new_pid)];
        child.parent = pid;
      }
      break;
    }
    case PTRACE_EVENT_EXEC: {
      // The image is now replaced. Close out the execve here: on some kernels
      // the syscall-exit stop for a successful execve never arrives, and the
      // argv we read at entry belongs to the old image anyway.
      if (st.has_event && (st.event.kind == SyscallKind::kExecve ||
                           st.event.kind == SyscallKind::kExecveAt)) {
        st.event.ret = 0;
        log_.Write(st.event);
        st.has_event = false;
        st.event = Event{};
        st.in_syscall = false;
        st.skip_stray_exit = true;
      }
      break;
    }
    default:
      break;
  }
}

void Tracer::Describe(pid_t pid, Event& ev, const uint64_t args[6]) {
  auto at = [&](int dirfd_index, int path_index) {
    auto raw = ReadString(pid, args[path_index]);
    if (!raw) return;
    const int dirfd =
        dirfd_index < 0
            ? AT_FDCWD
            : static_cast<int>(static_cast<int64_t>(args[dirfd_index]));
    ev.path = ResolveAt(pid, dirfd, *raw);
  };
  auto at_new = [&](int dirfd_index, int path_index) {
    auto raw = ReadString(pid, args[path_index]);
    if (!raw) return;
    const int dirfd =
        dirfd_index < 0
            ? AT_FDCWD
            : static_cast<int>(static_cast<int64_t>(args[dirfd_index]));
    ev.new_path = ResolveAt(pid, dirfd, *raw);
  };
  auto from_fd = [&](int fd_index) {
    const int fd = static_cast<int>(static_cast<int64_t>(args[fd_index]));
    auto path = ReadFdPath(pid, fd);
    if (path) ev.path = *path;
  };

  switch (ev.kind) {
    case SyscallKind::kOpen:
      at(-1, 0);
      ev.flags = static_cast<int64_t>(args[1]);
      ev.writes = RequestsWrite(*ev.flags);
      ev.mode = static_cast<int64_t>(args[2]);
      break;

    case SyscallKind::kOpenAt:
      at(0, 1);
      if (ev.syscall == "openat2") {
        // openat2 takes a struct open_how; its first field is the flags word.
        uint64_t how_flags = 0;
        if (ReadStruct(pid, args[2], &how_flags, sizeof(how_flags))) {
          ev.flags = static_cast<int64_t>(how_flags);
          ev.writes = RequestsWrite(*ev.flags);
        }
      } else {
        ev.flags = static_cast<int64_t>(args[2]);
        ev.writes = RequestsWrite(*ev.flags);
        ev.mode = static_cast<int64_t>(args[3]);
      }
      break;

    case SyscallKind::kCreat:
      at(-1, 0);
      ev.writes = true;  // creat is O_CREAT|O_WRONLY|O_TRUNC by definition
      ev.mode = static_cast<int64_t>(args[1]);
      break;

    case SyscallKind::kWrite:
    case SyscallKind::kPwrite:
      from_fd(0);
      ev.bytes = static_cast<int64_t>(args[2]);
      break;

    case SyscallKind::kUnlink:
      at(-1, 0);
      break;

    case SyscallKind::kUnlinkAt:
      at(0, 1);
      ev.flags = static_cast<int64_t>(args[2]);
      break;

    case SyscallKind::kRename:
      at(-1, 0);
      at_new(-1, 1);
      break;

    case SyscallKind::kRenameAt:
      at(0, 1);
      at_new(2, 3);
      break;

    // Same argument layout: (olddirfd, oldpath, newdirfd, newpath, flags).
    case SyscallKind::kRenameAt2:
    case SyscallKind::kLinkAt:
      at(0, 1);
      at_new(2, 3);
      ev.flags = static_cast<int64_t>(args[4]);
      break;

    case SyscallKind::kSymlinkAt: {
      // The target is a string the link will hold, not necessarily a path that
      // exists; the link itself is what appears on disk.
      auto target = ReadString(pid, args[0]);
      if (target) ev.path = *target;
      at_new(1, 2);
      break;
    }

    case SyscallKind::kTruncate:
      at(-1, 0);
      ev.bytes = static_cast<int64_t>(args[1]);
      break;

    case SyscallKind::kFtruncate:
      from_fd(0);
      ev.bytes = static_cast<int64_t>(args[1]);
      break;

    case SyscallKind::kChmod:
      at(-1, 0);
      ev.mode = static_cast<int64_t>(args[1]);
      break;

    case SyscallKind::kFchmodAt:
      at(0, 1);
      ev.mode = static_cast<int64_t>(args[2]);
      break;

    case SyscallKind::kExecve:
      at(-1, 0);
      ev.argv = ReadStringArray(pid, args[1]);
      ev.preload = EnvHasPreload(ReadStringArray(pid, args[2]));
      break;

    case SyscallKind::kExecveAt:
      at(0, 1);
      ev.argv = ReadStringArray(pid, args[2]);
      ev.preload = EnvHasPreload(ReadStringArray(pid, args[3]));
      break;

    case SyscallKind::kConnect:
      DescribeSockaddr(pid, ev, args[1], args[2]);
      break;

    case SyscallKind::kSendto:
      // On a connected socket sendto carries no address; there is then nothing
      // to judge here, and the earlier connect() is what was flagged.
      DescribeSockaddr(pid, ev, args[4], args[5]);
      ev.bytes = static_cast<int64_t>(args[2]);
      break;

    case SyscallKind::kClockSettime:
      ev.mode = static_cast<int64_t>(args[0]);  // the clock id
      break;

    case SyscallKind::kSettimeofday:
      break;

    case SyscallKind::kAdjtimex: {
      // adjtimex with modes == 0 is a read of the clock state, which ntp
      // tooling does routinely. Only a non-zero modes word changes anything,
      // so a query is recorded but not treated as tampering.
      const uint64_t timex_addr =
          ev.syscall == "clock_adjtime" ? args[1] : args[0];
      int32_t modes = 0;
      if (ReadStruct(pid, timex_addr, &modes, sizeof(modes))) {
        ev.mode = modes;
        if (modes == 0) ev.kind = SyscallKind::kOther;
      }
      break;
    }

    case SyscallKind::kPtrace:
      ev.mode = static_cast<int64_t>(args[0]);  // the ptrace request
      ev.target_pid = static_cast<pid_t>(static_cast<int64_t>(args[1]));
      break;

    case SyscallKind::kOther:
      break;
  }
}

}  // namespace tripwire
