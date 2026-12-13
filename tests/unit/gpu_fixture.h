// Builders for hand-made GPU traces, so a rule test reads as a timeline
// rather than as struct initialisation.
//
// These construct the in-memory Trace directly, bypassing SQLite: the rules
// are pure functions of a trace, and testing them without a database keeps a
// failure pointing at the rule rather than at the reader. The reader has its
// own tests, over real SQLite files, in tests/integration.
#pragma once

#include <string>

#include "gpu/trace.h"

namespace tripwire::gpu::test {

// The stream id a single-stream CUDA program reports in an nsys trace.
inline constexpr int64_t kDefaultStream = 7;

inline Kernel Kern(const std::string& name, Nanos start, Nanos end,
                   int64_t stream = kDefaultStream) {
  Kernel kernel;
  kernel.name = name;
  kernel.start = start;
  kernel.end = end;
  kernel.stream = stream;
  return kernel;
}

inline ApiCall Api(const std::string& name, Nanos start, Nanos end) {
  ApiCall call;
  call.name = name;
  call.start = start;
  call.end = end;
  return call;
}

inline NvtxRange Range(const std::string& label, Nanos start, Nanos end) {
  NvtxRange range;
  range.label = label;
  range.start = start;
  range.end = end;
  range.event_type = kNvtxPushPopRange;
  return range;
}

inline Memcpy Copy(Nanos start, Nanos end, int64_t bytes = 4096,
                   int64_t stream = kDefaultStream) {
  Memcpy copy;
  copy.start = start;
  copy.end = end;
  copy.bytes = bytes;
  copy.stream = stream;
  return copy;
}

}  // namespace tripwire::gpu::test
