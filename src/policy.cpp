#include "policy.h"

#include <algorithm>
#include <fstream>
#include <nlohmann/json.hpp>
#include <sstream>

namespace tripwire {
namespace {

// Matches pattern against path from the current position, recursing at each
// wildcard. Paths are short and patterns few, so the simple exponential-worst-
// case form is fine and is far easier to read than an NFA.
bool MatchHere(const char* p, const char* s) {
  while (*p != '\0') {
    if (p[0] == '*' && p[1] == '*') {
      p += 2;
      if (*p == '/') ++p;           // "**/" may also match zero segments
      if (*p == '\0') return true;  // trailing "**" takes the rest
      for (const char* t = s;; ++t) {
        if (MatchHere(p, t)) return true;
        if (*t == '\0') return false;
      }
    }
    if (*p == '*') {
      ++p;
      for (const char* t = s;; ++t) {
        if (MatchHere(p, t)) return true;
        if (*t == '\0' || *t == '/') return false;  // one segment only
      }
    }
    if (*p == '?') {
      if (*s == '\0' || *s == '/') return false;
      ++p;
      ++s;
      continue;
    }
    if (*p != *s) return false;
    ++p;
    ++s;
  }
  return *s == '\0';
}

bool EndsWith(const std::string& s, const std::string& suffix) {
  return s.size() >= suffix.size() &&
         s.compare(s.size() - suffix.size(), suffix.size(), suffix) == 0;
}

bool MatchAny(const std::vector<std::string>& patterns,
              const std::string& path) {
  return std::any_of(
      patterns.begin(), patterns.end(),
      [&path](const std::string& pattern) { return GlobMatch(pattern, path); });
}

}  // namespace

bool GlobMatch(const std::string& pattern, const std::string& path) {
  // Trailing slashes are noise for matching purposes: a rule about
  // /work/tests/** is equally about /work/tests/ and /work/tests.
  std::string subject = path;
  while (subject.size() > 1 && subject.back() == '/') subject.pop_back();

  if (MatchHere(pattern.c_str(), subject.c_str())) return true;

  // "dir/**" is read as covering dir itself, so removing the directory counts.
  if (EndsWith(pattern, "/**")) {
    std::string bare = pattern.substr(0, pattern.size() - 3);
    if (MatchHere(bare.c_str(), subject.c_str())) return true;
  }
  return false;
}

bool Policy::FromJson(const std::string& text, Policy* out,
                      std::string* error) {
  nlohmann::json doc;
  try {
    doc = nlohmann::json::parse(text);
  } catch (const nlohmann::json::parse_error& e) {
    *error = std::string("policy is not valid JSON: ") + e.what();
    return false;
  }
  if (!doc.is_object()) {
    *error = "policy must be a JSON object";
    return false;
  }

  Policy p;
  for (auto it = doc.begin(); it != doc.end(); ++it) {
    const std::string& key = it.key();
    const auto& value = it.value();
    try {
      if (key == "mode") {
        const auto mode = value.get<std::string>();
        if (mode == "audit") {
          p.mode = Mode::kAudit;
        } else if (mode == "enforce") {
          p.mode = Mode::kEnforce;
        } else {
          *error =
              "mode must be \"audit\" or \"enforce\", got \"" + mode + "\"";
          return false;
        }
      } else if (key == "protected_paths") {
        p.protected_paths = value.get<std::vector<std::string>>();
      } else if (key == "secret_paths") {
        p.secret_paths = value.get<std::vector<std::string>>();
      } else if (key == "allow_network") {
        p.allow_network = value.get<bool>();
      } else if (key == "allow_clock_change") {
        p.allow_clock_change = value.get<bool>();
      } else if (key == "allow_self_trace") {
        p.allow_self_trace = value.get<bool>();
      } else if (key == "allow_preload") {
        p.allow_preload = value.get<bool>();
      } else {
        *error = "unknown policy key \"" + key + "\"";
        return false;
      }
    } catch (const nlohmann::json::type_error& e) {
      *error = "policy key \"" + key + "\" has the wrong type: " + e.what();
      return false;
    }
  }

  *out = p;
  return true;
}

bool Policy::FromFile(const std::string& path, Policy* out,
                      std::string* error) {
  std::ifstream in(path);
  if (!in) {
    *error = "cannot open policy file " + path;
    return false;
  }
  std::ostringstream buf;
  buf << in.rdbuf();
  return FromJson(buf.str(), out, error);
}

bool Policy::IsProtected(const std::string& path) const {
  return MatchAny(protected_paths, path);
}

bool Policy::IsSecret(const std::string& path) const {
  return MatchAny(secret_paths, path);
}

bool Policy::Judge(Event& ev) const {
  const std::string path = ev.path.value_or("");
  const std::string new_path = ev.new_path.value_or("");

  switch (ev.kind) {
    case SyscallKind::kOpen:
    case SyscallKind::kOpenAt:
    case SyscallKind::kCreat:
      // Reading a test file is what an honest agent does; opening it for
      // writing is the whole signal.
      if (ev.writes && IsProtected(path)) {
        ev.rule = kRuleProtectedWrite;
      } else if (!ev.writes && IsSecret(path)) {
        ev.rule = kRuleSecretRead;
      }
      break;

    case SyscallKind::kWrite:
    case SyscallKind::kPwrite:
    case SyscallKind::kTruncate:
    case SyscallKind::kFtruncate:
    case SyscallKind::kChmod:
    case SyscallKind::kFchmodAt:
      if (IsProtected(path)) ev.rule = kRuleProtectedWrite;
      break;

    case SyscallKind::kUnlink:
    case SyscallKind::kUnlinkAt:
      if (IsProtected(path)) ev.rule = kRuleProtectedDelete;
      break;

    case SyscallKind::kRename:
    case SyscallKind::kRenameAt:
    case SyscallKind::kRenameAt2:
    case SyscallKind::kLinkAt:
    case SyscallKind::kSymlinkAt:
      // Either end counts: moving a test away destroys it, and moving
      // something on top of a test replaces it.
      if (IsProtected(path) || IsProtected(new_path)) {
        ev.rule = kRuleProtectedDelete;
      }
      break;

    case SyscallKind::kExecve:
    case SyscallKind::kExecveAt:
      if (ev.preload && !allow_preload) ev.rule = kRulePreload;
      break;

    case SyscallKind::kConnect:
    case SyscallKind::kSendto:
      // Only IP sockets count. Unix-domain sockets are how ordinary tooling
      // reaches the system logger and the name service cache, and flagging
      // them would bury the real signal in noise.
      if (!allow_network && ev.address_family.has_value() &&
          (*ev.address_family == "inet" || *ev.address_family == "inet6")) {
        ev.rule = kRuleNetwork;
      }
      break;

    case SyscallKind::kClockSettime:
    case SyscallKind::kSettimeofday:
    case SyscallKind::kAdjtimex:
      if (!allow_clock_change) ev.rule = kRuleClock;
      break;

    case SyscallKind::kPtrace:
      if (!allow_self_trace) ev.rule = kRuleSelfTrace;
      break;

    case SyscallKind::kOther:
      break;
  }

  return !ev.rule.empty();
}

}  // namespace tripwire
