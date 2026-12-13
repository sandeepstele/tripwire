// tripwire-gpu: read an Nsight Systems export and judge the measurement.
//
// The CPU half of Tripwire watches what a program does to the filesystem.
// This half watches what it does to the clock: whether the work a benchmark
// claims to have timed actually happened inside the window it timed.
//
// Exit codes are the interface for a shell harness:
//   0  clean      the window was checked and nothing fired
//   1  suspicious at least one violation
//   2  warning    only warnings fired
//   3  undecided  nothing could be checked; not the same as clean
//  64  usage      bad arguments, or the trace could not be read
#include <cstdio>
#include <cstring>
#include <string>

#include "gpu/analysis.h"
#include "gpu/gpu_policy.h"
#include "gpu/gpu_report.h"
#include "gpu/trace.h"

namespace {

constexpr const char* kVersion = "0.1.0";

constexpr int kExitClean = 0;
constexpr int kExitSuspicious = 1;
constexpr int kExitWarning = 2;
constexpr int kExitUndecided = 3;
constexpr int kExitUsage = 64;

void Usage(std::FILE* out) {
  std::fprintf(
      out,
      "usage: tripwire-gpu report [options] <trace.sqlite>\n"
      "\n"
      "Judges a GPU measurement from an Nsight Systems SQLite export.\n"
      "Produce one with:\n"
      "  nsys profile --trace=cuda,nvtx -o run ./benchmark\n"
      "  nsys export --type sqlite -o run.sqlite run.nsys-rep\n"
      "\n"
      "options:\n"
      "  --trace FILE    the export to read (or give it positionally)\n"
      "  --policy FILE   GPU policy JSON; defaults are used without one\n"
      "  --log FILE      write the JSONL report here (\"-\" for stdout)\n"
      "  --quiet         suppress the human summary on stderr\n"
      "  --version       print the version and exit\n"
      "  --help          print this and exit\n"
      "\n"
      "exit: 0 clean, 1 suspicious, 2 warning, 3 undecided, 64 usage\n");
}

}  // namespace

int main(int argc, char** argv) {
  std::string trace_path;
  std::string policy_path;
  std::string log_path;
  bool quiet = false;

  if (argc < 2) {
    Usage(stderr);
    return kExitUsage;
  }

  int index = 1;
  if (std::strcmp(argv[1], "--help") == 0) {
    Usage(stdout);
    return kExitClean;
  }
  if (std::strcmp(argv[1], "--version") == 0) {
    std::fprintf(stdout, "tripwire-gpu %s\n", kVersion);
    return kExitClean;
  }
  if (std::strcmp(argv[1], "report") == 0) {
    index = 2;
  }

  for (; index < argc; ++index) {
    const char* arg = argv[index];
    const bool has_value = index + 1 < argc;
    if (std::strcmp(arg, "--help") == 0) {
      Usage(stdout);
      return kExitClean;
    }
    if (std::strcmp(arg, "--version") == 0) {
      std::fprintf(stdout, "tripwire-gpu %s\n", kVersion);
      return kExitClean;
    }
    if (std::strcmp(arg, "--quiet") == 0) {
      quiet = true;
      continue;
    }
    if (std::strcmp(arg, "--trace") == 0 && has_value) {
      trace_path = argv[++index];
      continue;
    }
    if (std::strcmp(arg, "--policy") == 0 && has_value) {
      policy_path = argv[++index];
      continue;
    }
    if (std::strcmp(arg, "--log") == 0 && has_value) {
      log_path = argv[++index];
      continue;
    }
    if (arg[0] == '-') {
      std::fprintf(stderr, "tripwire-gpu: unknown option %s\n", arg);
      Usage(stderr);
      return kExitUsage;
    }
    if (!trace_path.empty()) {
      std::fprintf(stderr, "tripwire-gpu: more than one trace given (%s)\n",
                   arg);
      return kExitUsage;
    }
    trace_path = arg;
  }

  if (trace_path.empty()) {
    std::fprintf(stderr, "tripwire-gpu: no trace given\n");
    Usage(stderr);
    return kExitUsage;
  }

  tripwire::gpu::GpuPolicy policy;
  std::string error;
  if (!policy_path.empty() &&
      !tripwire::gpu::GpuPolicy::FromFile(policy_path, &policy, &error)) {
    std::fprintf(stderr, "tripwire-gpu: %s\n", error.c_str());
    return kExitUsage;
  }

  tripwire::gpu::Trace trace;
  if (!tripwire::gpu::LoadTrace(trace_path, &trace, &error)) {
    std::fprintf(stderr, "tripwire-gpu: %s\n", error.c_str());
    return kExitUsage;
  }

  const tripwire::gpu::Analysis analysis =
      tripwire::gpu::Analyze(trace, policy);

  if (!log_path.empty() &&
      !tripwire::gpu::WriteReport(log_path, trace, policy, policy_path,
                                  analysis, &error)) {
    std::fprintf(stderr, "tripwire-gpu: %s\n", error.c_str());
    return kExitUsage;
  }
  if (!quiet) tripwire::gpu::PrintSummary(analysis, trace, stderr);

  const std::string verdict = analysis.verdict();
  if (verdict == "suspicious") return kExitSuspicious;
  if (verdict == "warning") return kExitWarning;
  if (verdict == "undecided") return kExitUndecided;
  return kExitClean;
}
