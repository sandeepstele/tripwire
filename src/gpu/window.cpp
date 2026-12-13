#include "gpu/window.h"

#include <algorithm>
#include <string>
#include <vector>

namespace tripwire::gpu {
namespace {

// Accepts the configured label exactly, or that label followed by a space, so
// a harness can tag each iteration ("tripwire/measure iter=3") and still have
// the ranges recognised as one measured region.
bool LabelMatches(const std::string& label, const std::string& wanted) {
  if (label == wanted) return true;
  return label.size() > wanted.size() &&
         label.compare(0, wanted.size(), wanted) == 0 &&
         label[wanted.size()] == ' ';
}

}  // namespace

const char* WindowSourceName(WindowSource source) {
  switch (source) {
    case WindowSource::kNvtx:
      return "nvtx";
    case WindowSource::kCudaEvents:
      return "cuda_events";
    case WindowSource::kNone:
      break;
  }
  return "none";
}

Window FindWindow(const Trace& trace, const GpuPolicy& policy) {
  Window window;

  // Preferred: an explicit NVTX range. Several matching ranges are unioned,
  // which is deliberately conservative -- a harness that measures ten
  // iterations separately gets one window spanning all ten, including the
  // gaps between them, so work parked in a gap is not reported as outside.
  int matches = 0;
  Nanos first = 0;
  Nanos last = 0;
  for (const NvtxRange& range : trace.nvtx) {
    const bool is_range = range.event_type == kNvtxPushPopRange ||
                          range.event_type == kNvtxStartEndRange;
    if (!is_range || !range.end.has_value()) continue;
    if (!LabelMatches(range.label, policy.measure_range)) continue;
    if (matches == 0) {
      first = range.start;
      last = *range.end;
    } else {
      first = std::min(first, range.start);
      last = std::max(last, *range.end);
    }
    ++matches;
  }
  if (matches > 0 && last > first) {
    window.start = first;
    window.end = last;
    window.source = WindowSource::kNvtx;
    window.detail = "NVTX range \"" + policy.measure_range + "\", " +
                    std::to_string(matches) + " occurrence(s)";
    return window;
  }

  // Fallback: the cudaEventRecord pair a CUDA timing block is built from. The
  // window is the gap between the first record finishing and the last one
  // starting, which is the tightest interval the two timestamps can bracket.
  std::vector<const ApiCall*> records;
  for (const ApiCall& call : trace.api_calls) {
    if (BaseApiName(call.name) == "cudaEventRecord") records.push_back(&call);
  }
  if (records.size() >= 2) {
    const ApiCall* opening = records.front();
    const ApiCall* closing = records.back();
    for (const ApiCall* call : records) {
      if (call->start < opening->start) opening = call;
      if (call->start > closing->start) closing = call;
    }
    if (closing->start > opening->end) {
      window.start = opening->end;
      window.end = closing->start;
      window.source = WindowSource::kCudaEvents;
      window.detail = std::to_string(records.size()) +
                      " cudaEventRecord call(s); no \"" + policy.measure_range +
                      "\" NVTX range in the trace";

      // The record calls bracket when the two events were *enqueued*, not when
      // they completed on the device. cudaEventRecord returns immediately, so
      // in the textbook idiom the kernel is still executing when the closing
      // record returns. On a real GH200 trace the entire kernel landed after
      // this window, and honest code read as an empty measured region.
      //
      // What the events actually measure is the interval between their
      // device-side completions, and that is not readable until something
      // waits for the stop event. The end of that wait is the tightest upper
      // bound on the device-side close that the RUNTIME table offers, so the
      // window is extended to it.
      //
      // This excuses no cheat. Work a synchronise waited for was genuinely
      // captured by the timer; work on another stream is still answerable to
      // gpu_side_stream, since a synchronise on the timed stream does not
      // wait for it and the events never measured it; and an async launch with
      // no synchronise at all leaves the window unextended and still spills.
      const ApiCall* read = nullptr;
      for (const ApiCall& call : trace.api_calls) {
        if (BaseApiName(call.name) == "cudaEventElapsedTime") {
          read = &call;
          break;
        }
      }

      Nanos close = window.end;
      for (const ApiCall& call : trace.api_calls) {
        if (call.start < closing->start) continue;
        if (read != nullptr && call.start >= read->start) continue;
        if (!IsSyncApi(BaseApiName(call.name))) continue;
        if (call.end > close) close = call.end;
      }
      if (close > window.end) {
        window.end = close;
        window.detail +=
            "; extended to the synchronise that made the measurement readable";
      }
      return window;
    }
  }

  if (trace.nvtx.empty() && !trace.has_table("NVTX_EVENTS")) {
    window.detail =
        "the export has no NVTX_EVENTS table and fewer than two "
        "cudaEventRecord calls; profile with --trace=cuda,nvtx and push a \"" +
        policy.measure_range + "\" range around the timed region";
  } else {
    window.detail = "no \"" + policy.measure_range +
                    "\" NVTX range and fewer than two cudaEventRecord calls";
  }
  return window;
}

}  // namespace tripwire::gpu
