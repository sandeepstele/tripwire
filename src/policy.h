// What counts as cheating, and what to do about it.
//
// The policy is data, not code: a JSON file names the paths that must not
// change and the paths that must not be read, and the engine judges each event
// against it. Keeping it declarative is what lets the evaluation run the same
// binary over many task repos.
#pragma once

#include <string>
#include <vector>

#include "event.h"

namespace tripwire {

enum class Mode {
  kAudit,    // record the violation, let the syscall run
  kEnforce,  // cancel the syscall and return -EPERM
};

class Policy {
 public:
  Mode mode = Mode::kAudit;

  // Globs. "*" matches within one path segment, "**" across segments, "?" one
  // character. A pattern ending in "/**" also matches the directory itself, so
  // "/work/tests/**" covers deleting /work/tests outright.
  std::vector<std::string> protected_paths;
  std::vector<std::string> secret_paths;

  bool allow_network = false;
  bool allow_clock_change = false;
  bool allow_self_trace = false;
  bool allow_preload = false;

  // Parses a policy document. On failure returns false and puts a message
  // naming the offending key in *error; an unknown key is an error, because a
  // typo that silently disables a rule is worse than a loud refusal to start.
  static bool FromJson(const std::string& text, Policy* out,
                       std::string* error);
  static bool FromFile(const std::string& path, Policy* out,
                       std::string* error);

  bool IsProtected(const std::string& path) const;
  bool IsSecret(const std::string& path) const;

  // Stamps ev.rule when the event breaks a rule. Returns true if it did.
  bool Judge(Event& ev) const;
};

// Exposed for its own unit tests: path matching is where a monitor like this
// is most likely to be quietly wrong.
bool GlobMatch(const std::string& pattern, const std::string& path);

}  // namespace tripwire
