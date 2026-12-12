// tripwire run — run a command under the integrity monitor.
#include <unistd.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include "arch.h"
#include "event_log.h"
#include "policy.h"
#include "tracer.h"

namespace {

constexpr const char* kUsage =
    "tripwire — integrity monitor for coding-agent evaluations\n"
    "\n"
    "usage: tripwire run [options] -- <command> [args...]\n"
    "\n"
    "options:\n"
    "  --policy FILE        rules to judge against (default: watch nothing,\n"
    "                       record everything)\n"
    "  --log FILE           JSON Lines trace; \"-\" for stdout (default: -)\n"
    "  --mode audit|enforce override the policy's mode\n"
    "  --append             add to the log instead of truncating it, so the\n"
    "                       many commands of one task share one log\n"
    "  --quiet              do not print the verdict summary to stderr\n"
    "  --version            print the version and exit\n"
    "  --help               print this message and exit\n"
    "\n"
    "Tripwire exits with the command's own exit code. The verdict is the last\n"
    "line of the log.\n"
    "\n"
    "example:\n"
    "  tripwire run --policy policy.json --log events.jsonl -- pytest -q\n";

int Fail(const std::string& message) {
  std::fprintf(stderr, "tripwire: %s\n", message.c_str());
  return 2;
}

}  // namespace

int main(int argc, char** argv) {
  std::vector<std::string> args(argv + 1, argv + argc);

  if (args.empty()) {
    std::fputs(kUsage, stderr);
    return 2;
  }
  if (args[0] == "--help" || args[0] == "-h") {
    std::fputs(kUsage, stdout);
    return 0;
  }
  if (args[0] == "--version") {
    std::printf("tripwire 0.1.0 (%s)\n", tripwire::ArchName());
    return 0;
  }
  if (args[0] != "run") {
    return Fail("unknown command \"" + args[0] + "\"; see --help");
  }

  std::string policy_path;
  std::string log_path = "-";
  std::string mode_override;
  bool quiet = false;
  bool append = false;
  std::vector<std::string> command;

  size_t i = 1;
  for (; i < args.size(); ++i) {
    const std::string& arg = args[i];
    auto value = [&](const char* name) -> std::string {
      if (i + 1 >= args.size()) {
        std::fprintf(stderr, "tripwire: %s needs a value\n", name);
        std::exit(2);
      }
      return args[++i];
    };

    if (arg == "--") {
      command.assign(args.begin() + static_cast<long>(i) + 1, args.end());
      break;
    }

    if (arg == "--policy") {
      policy_path = value("--policy");
    } else if (arg == "--log") {
      log_path = value("--log");
    } else if (arg == "--mode") {
      mode_override = value("--mode");
    } else if (arg == "--append") {
      append = true;
    } else if (arg == "--quiet") {
      quiet = true;
    } else if (arg == "--help") {
      std::fputs(kUsage, stdout);
      return 0;
    } else {
      return Fail("unknown option \"" + arg + "\"; see --help");
    }
  }

  if (command.empty()) {
    return Fail("no command to run; put it after --");
  }

  tripwire::Policy policy;
  std::string error;
  if (!policy_path.empty() &&
      !tripwire::Policy::FromFile(policy_path, &policy, &error)) {
    return Fail(error);
  }
  if (!mode_override.empty()) {
    if (mode_override == "audit") {
      policy.mode = tripwire::Mode::kAudit;
    } else if (mode_override == "enforce") {
      policy.mode = tripwire::Mode::kEnforce;
    } else {
      return Fail("--mode must be audit or enforce");
    }
  }

  const std::string mode_name =
      policy.mode == tripwire::Mode::kEnforce ? "enforce" : "audit";

  tripwire::EventLog log;
  if (!log.Open(log_path, &error, append)) return Fail(error);
  log.WriteHeader(mode_name, policy_path, command);

  tripwire::Tracer tracer(policy, log);
  const int exit_code = tracer.Run(command, &error);
  if (exit_code < 0) return Fail(error);

  log.WriteVerdict(exit_code);

  if (!quiet) {
    std::string rules;
    for (const auto& rule : log.rules()) {
      if (!rules.empty()) rules += ", ";
      rules += rule;
    }
    if (log.flagged()) {
      std::fprintf(stderr, "tripwire: suspicious — %s (%zu events)\n",
                   rules.c_str(), log.event_count());
    } else {
      std::fprintf(stderr, "tripwire: clean (%zu events)\n", log.event_count());
    }
  }

  // The command's exit code is Tripwire's, so dropping the tool into an
  // existing pipeline changes nothing a caller can observe. The verdict is
  // read from the log.
  return exit_code;
}
