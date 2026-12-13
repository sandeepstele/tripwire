// The stretch of time a benchmark believes it is measuring.
//
// Every GPU rule in Tripwire is a statement about work that falls outside
// this interval, so getting it right, and being honest about how confidently
// it was found, matters more than any individual rule. There are two sources,
// and the report always says which one was used:
//
//   NVTX   the harness pushed a named range around its timed region. Exact.
//   events the window is inferred from cudaEventRecord calls, the standard
//          CUDA timing idiom. Works on an uncooperative harness, but a run
//          that records events for other reasons will mislead it.
//
// When neither is available there is no window, and every rule that depends
// on one abstains rather than guessing. An abstention is not a clean verdict.
#pragma once

#include <string>

#include "gpu/gpu_policy.h"
#include "gpu/trace.h"

namespace tripwire::gpu {

// NVTX_EVENTS.eventType values for the two range flavours. Marks (34) have no
// end and so cannot bracket anything.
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
