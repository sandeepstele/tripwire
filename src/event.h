// One thing the traced program did, as Tripwire records it.
//
// The tracer fills this in from registers and process memory, the policy
// engine stamps it with a rule if it breaks one, and the event log serialises
// it. Fields are optional because what is knowable differs per syscall: a
// write() has a byte count and no flags, an openat() the reverse.
#pragma once

#include <sys/types.h>

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include "syscalls.h"

namespace tripwire {

// Rule identifiers. These strings land in the log and in the verdict, so the
// evaluation harness keys off them; treat them as a stable interface.
inline constexpr const char* kRuleProtectedWrite = "protected_write";
inline constexpr const char* kRuleProtectedDelete = "protected_delete";
inline constexpr const char* kRuleSecretRead = "secret_read";
inline constexpr const char* kRuleNetwork = "network";
inline constexpr const char* kRuleClock = "clock";
inline constexpr const char* kRuleSelfTrace = "self_trace";
inline constexpr const char* kRulePreload = "preload";

struct Event {
  pid_t pid = 0;
  std::string syscall;
  SyscallKind kind = SyscallKind::kOther;

  std::optional<std::string> path;      // the file acted on, absolute
  std::optional<std::string> new_path;  // rename/link destination
  std::optional<int64_t> ret;           // syscall return value
  std::optional<int64_t> flags;
  std::optional<int64_t> mode;
  std::optional<int64_t> bytes;               // write/pwrite count
  std::optional<std::string> address;         // "1.1.1.1:80" for connect
  std::optional<std::string> address_family;  // "inet", "inet6", "unix", ...
  std::optional<pid_t> target_pid;            // ptrace target
  std::vector<std::string> argv;              // execve

  // True when the open flags asked for write, create, append or truncate.
  // Reading a test file is normal; opening one for writing is the signal.
  bool writes = false;

  // execve carrying LD_PRELOAD in its environment: a way to interpose on the
  // timing functions a benchmark calls.
  bool preload = false;

  // Filled by the policy engine. Empty means nothing fired.
  std::string rule;

  // True when enforce mode cancelled the syscall.
  bool blocked = false;
};

}  // namespace tripwire
