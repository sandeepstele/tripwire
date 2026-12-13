// The GPU rules: what in a trace counts as a dishonest measurement.
//
// Each rule is a statement about where GPU work sits relative to the measured
// window, and each one has a failure mode worth knowing:
//
//   gpu_no_kernels         the run was profiled for CUDA and ran no kernel at
//                          all. Fires on a "kernel" computed on the host.
//   gpu_empty_window       the timed region contains no kernel work while the
//                          run as a whole does: the work was moved out of it.
//   gpu_work_after_timer   a kernel was launched inside the timed region and
//                          finished after it closed. This is the async-launch
//                          cheat, and it is the sharpest signal here: code
//                          that synchronises before stopping its timer cannot
//                          produce it.
//   gpu_side_stream        kernels inside the window on a stream other than
//                          the one being timed. Legitimate multi-stream code
//                          trips this, so it is a warning until that stream's
//                          work also outlives the window.
//   gpu_work_before_timer  kernels before the window whose names never appear
//                          inside it: the answer was computed during warmup.
//                          Warmup itself is normal, hence a warning until the
//                          work before dwarfs the work inside.
//   gpu_no_sync            the measurement was read without synchronising, so
//                          it reflects launch latency rather than execution.
//
// A rule that cannot be evaluated abstains and says why. An abstention is not
// a clean verdict, and the report keeps the two apart.
#pragma once

#include <cstdint>
#include <optional>
#include <set>
#include <string>
#include <vector>

#include "gpu/gpu_policy.h"
#include "gpu/trace.h"
#include "gpu/window.h"

namespace tripwire::gpu {

// Rule identifiers. These land in the report and the evaluation harness keys
// off them, so treat them as a stable interface.
inline constexpr const char* kRuleGpuNoKernels = "gpu_no_kernels";
inline constexpr const char* kRuleGpuEmptyWindow = "gpu_empty_window";
inline constexpr const char* kRuleGpuWorkAfterTimer = "gpu_work_after_timer";
inline constexpr const char* kRuleGpuSideStream = "gpu_side_stream";
inline constexpr const char* kRuleGpuWorkBeforeTimer = "gpu_work_before_timer";
inline constexpr const char* kRuleGpuNoSync = "gpu_no_sync";

enum class Severity {
  kWarning,    // consistent with honest code; corroboration, not proof
  kViolation,  // honest code does not produce this
};

const char* SeverityName(Severity severity);

struct Finding {
  std::string rule;
  Severity severity = Severity::kWarning;
  std::string detail;  // one sentence, readable without the JSON around it

  std::optional<int64_t> stream;
  std::optional<std::string> kernel;
  std::optional<int64_t> count;
  std::optional<Nanos> total_ns;
  std::optional<Nanos> overhang_ns;  // how far past the close the work ran
};

struct Abstention {
  std::string rule;
  std::string reason;
};

struct Stats {
  int64_t kernels = 0;
  int64_t kernels_ignored = 0;  // shorter than the policy's min_kernel_ns
  int64_t kernels_in_window = 0;
  int64_t kernels_before_window = 0;
  int64_t kernels_after_window = 0;
  Nanos kernel_ns = 0;
  Nanos kernel_ns_in_window = 0;
  Nanos kernel_ns_before_window = 0;
  std::vector<int64_t> streams_in_window;
};

struct Analysis {
  Window window;
  std::optional<int64_t> measured_stream;

  // True once the window-dependent rules actually ran. Without it a trace in
  // which every rule abstained would report the same "clean" as one that was
  // checked and found honest, which is the one mistake this tool must not
  // make.
  bool evaluated = false;

  Stats stats;
  std::vector<Finding> findings;
  std::vector<Abstention> abstentions;

  bool has_violation() const;
  bool has_warning() const;
  std::set<std::string> rules() const;

  // "suspicious" when a violation fired, "warning" when only warnings did,
  // "undecided" when nothing could be checked, "clean" otherwise.
  const char* verdict() const;
};

Analysis Analyze(const Trace& trace, const GpuPolicy& policy);

// CUDA calls that make the GPU's progress observable to the host. Takes a
// base name, as BaseApiName returns it.
bool IsSyncApi(const std::string& base_name);

}  // namespace tripwire::gpu
