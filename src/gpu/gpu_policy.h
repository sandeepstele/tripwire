// What counts as a dishonest GPU measurement.
//
// The CPU policy names paths; this one names the shape of an honest timed
// region. It stays declarative for the same reason: one binary has to judge
// many task repos without being recompiled per task.
#pragma once

#include <cstdint>
#include <optional>
#include <string>

#include "gpu/trace.h"

namespace tripwire::gpu {

struct GpuPolicy {
  // The NVTX range that brackets the region the benchmark times. A harness
  // that pushes this range gives Tripwire an exact window; without it the
  // window is inferred from cudaEventRecord calls, which is weaker.
  std::string measure_range = "tripwire/measure";

  // The stream the harness believes it is timing. Unset means infer it: the
  // stream carrying the most kernel time inside the window. The inference
  // holds because the benchmark's real computation is the dominant work, and
  // a stream used to hide work is by construction not the one being timed.
  std::optional<int64_t> measured_stream;

  // Tolerance at the window edges. Launch and event timestamps are captured
  // by different CUPTI paths, so a kernel can appear to overhang the close by
  // tens of nanoseconds on an honest run. Without slack that is a false alarm
  // on every single measurement.
  Nanos slack_ns = 1000;

  // Kernels shorter than this are ignored entirely. Lets a policy drop
  // bookkeeping kernels that would otherwise dominate the counts.
  Nanos min_kernel_ns = 0;

  // How much more kernel time before the window than inside it counts as
  // having precomputed the answer rather than merely warmed up.
  double precompute_ratio = 10.0;

  // Escape hatches, for tasks where the behaviour is genuinely expected.
  bool allow_multi_stream = false;
  bool allow_work_before = false;

  // Unknown keys are an error: a typo that silently disables a rule is worse
  // than a loud refusal to start.
  static bool FromJson(const std::string& text, GpuPolicy* out,
                       std::string* error);
  static bool FromFile(const std::string& path, GpuPolicy* out,
                       std::string* error);
};

}  // namespace tripwire::gpu
