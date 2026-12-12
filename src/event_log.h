// The JSON Lines trace and the verdict that closes it.
//
// Layout of a log file:
//   line 1   a header: tool version, architecture, mode, policy, command
//   line 2+  one event per line, in the order the kernel reported them
//   last     the verdict: clean or suspicious, which rules fired, totals
//
// One object per line keeps the file streamable: a long agent run can be
// inspected with jq or tailed while it happens, and a truncated log is still
// readable up to the last complete line.
#pragma once

#include <cstddef>
#include <cstdio>
#include <set>
#include <string>
#include <vector>

#include "event.h"

namespace tripwire {

class EventLog {
 public:
  EventLog() = default;
  ~EventLog();

  EventLog(const EventLog&) = delete;
  EventLog& operator=(const EventLog&) = delete;

  // path may be "-" for stdout. With append set, the file is added to rather
  // than truncated, so the many commands of one agent task can share a single
  // log. Returns false with a message in *error if the file cannot be opened.
  bool Open(const std::string& path, std::string* error, bool append = false);

  void WriteHeader(const std::string& mode, const std::string& policy_path,
                   const std::vector<std::string>& command);
  void Write(const Event& ev);
  void WriteVerdict(int exit_code);

  size_t event_count() const { return event_count_; }
  size_t blocked_count() const { return blocked_count_; }
  const std::set<std::string>& rules() const { return rules_; }
  bool flagged() const { return !rules_.empty(); }

 private:
  void WriteLine(const std::string& json);

  std::FILE* out_ = nullptr;
  bool owns_out_ = false;
  size_t event_count_ = 0;
  size_t blocked_count_ = 0;
  std::set<std::string> rules_;
};

}  // namespace tripwire
