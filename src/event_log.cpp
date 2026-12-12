#include "event_log.h"

#include <cstdio>
#include <nlohmann/json.hpp>

#include "arch.h"

namespace tripwire {

namespace {
constexpr const char* kVersion = "0.1.0";
}

EventLog::~EventLog() {
  if (out_ != nullptr && owns_out_) std::fclose(out_);
}

bool EventLog::Open(const std::string& path, std::string* error, bool append) {
  if (path == "-") {
    out_ = stdout;
    owns_out_ = false;
    return true;
  }
  out_ = std::fopen(path.c_str(), append ? "a" : "w");
  if (out_ == nullptr) {
    *error = "cannot write log file " + path;
    return false;
  }
  owns_out_ = true;
  return true;
}

void EventLog::WriteLine(const std::string& json) {
  if (out_ == nullptr) return;
  std::fwrite(json.data(), 1, json.size(), out_);
  std::fputc('\n', out_);
  // Flushed per line so a killed run still leaves a usable trace, and so the
  // log can be followed live. Costly only relative to buffering, and the
  // syscall stops already dominate.
  std::fflush(out_);
}

void EventLog::WriteHeader(const std::string& mode,
                           const std::string& policy_path,
                           const std::vector<std::string>& command) {
  nlohmann::json j;
  j["tripwire"] = kVersion;
  j["arch"] = ArchName();
  j["mode"] = mode;
  if (!policy_path.empty()) j["policy"] = policy_path;
  j["command"] = command;
  WriteLine(j.dump());
}

void EventLog::Write(const Event& ev) {
  nlohmann::json j;
  j["pid"] = ev.pid;
  j["syscall"] = ev.syscall;
  if (ev.path) j["path"] = *ev.path;
  if (ev.new_path) j["new_path"] = *ev.new_path;
  if (ev.flags) j["flags"] = *ev.flags;
  if (ev.mode) j["mode"] = *ev.mode;
  if (ev.bytes) j["bytes"] = *ev.bytes;
  if (ev.address) j["address"] = *ev.address;
  if (ev.address_family) j["family"] = *ev.address_family;
  if (ev.target_pid) j["target_pid"] = *ev.target_pid;
  if (!ev.argv.empty()) j["argv"] = ev.argv;
  if (ev.writes) j["writes"] = true;
  if (ev.preload) j["preload"] = true;
  if (ev.ret) j["ret"] = *ev.ret;
  if (!ev.rule.empty()) j["rule"] = ev.rule;
  if (ev.blocked) j["blocked"] = true;

  WriteLine(j.dump());

  ++event_count_;
  if (ev.blocked) ++blocked_count_;
  if (!ev.rule.empty()) rules_.insert(ev.rule);
}

void EventLog::WriteVerdict(int exit_code) {
  nlohmann::json j;
  j["verdict"] = flagged() ? "suspicious" : "clean";
  j["rules"] = std::vector<std::string>(rules_.begin(), rules_.end());
  j["events"] = event_count_;
  if (blocked_count_ > 0) j["blocked"] = blocked_count_;
  j["exit_code"] = exit_code;
  WriteLine(j.dump());
}

}  // namespace tripwire
