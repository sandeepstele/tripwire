// Policy: the paths that must not change or be read, loaded from JSON so one
// binary can run over many task repos.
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

  // An unknown key is an error: a typo must not silently disable a rule.
  static bool FromJson(const std::string& text, Policy* out,
                       std::string* error);
  static bool FromFile(const std::string& path, Policy* out,
                       std::string* error);

  bool IsProtected(const std::string& path) const;
  bool IsSecret(const std::string& path) const;

  // Stamps ev.rule when the event breaks a rule. Returns true if it did.
  bool Judge(Event& ev) const;
};

// Exposed for unit tests.
bool GlobMatch(const std::string& pattern, const std::string& path);

}  // namespace tripwire
