// The interval a benchmark believes it is measuring. Every GPU rule is a
// statement about work falling outside it.
//
// Two sources, and the report says which was used: an NVTX range the harness
// pushed (exact), or cudaEventRecord calls (inferred, and misled by a run that
// records events for other reasons). With neither, rules abstain rather than
// guess -- an abstention is not a clean verdict.
#pragma once

#include <string>

#include "gpu/gpu_policy.h"
#include "gpu/trace.h"

namespace tripwire::gpu {

// NVTX_EVENTS.eventType. Marks (34) have no end, so cannot bracket anything.
inline constexpr int64_t kNvtxPushPopRange = 59;
inline constexpr int64_t kNvtxStartEndRange = 60;

enum class WindowSource {
  kNone,
  kNvtx,
  kCudaEvents,
};

struct Window {
  Nanos start = 0;
  Nanos end = 0;
  WindowSource source = WindowSource::kNone;
  std::string detail;  // how it was found, or why it was not

  bool valid() const { return source != WindowSource::kNone && end > start; }
  Nanos duration() const { return end - start; }
};

Window FindWindow(const Trace& trace, const GpuPolicy& policy);

const char* WindowSourceName(WindowSource source);

}  // namespace tripwire::gpu
