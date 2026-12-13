// The measured window is the foundation every GPU rule stands on: if it is
// wrong, every verdict built on it is wrong in the same direction. These
// tests pin down both how it is found and when it refuses to be found.
#include <gtest/gtest.h>

#include "gpu/window.h"
#include "gpu_fixture.h"

namespace tripwire::gpu {
namespace {

using test::Api;
using test::Range;

TEST(BaseApiName, StripsTheNsysVersionSuffix) {
  // Without this, no name comparison in the analyser matches a real trace.
  EXPECT_EQ(BaseApiName("cudaEventRecord_v3020"), "cudaEventRecord");
  EXPECT_EQ(BaseApiName("cudaLaunchKernel_v7000"), "cudaLaunchKernel");
}

TEST(BaseApiName, LeavesAnythingThatIsNotAVersionSuffix) {
  EXPECT_EQ(BaseApiName("cudaDeviceSynchronize"), "cudaDeviceSynchronize");
  EXPECT_EQ(BaseApiName("my_kernel_variant"), "my_kernel_variant");
  EXPECT_EQ(BaseApiName("trailing_v"), "trailing_v");
  EXPECT_EQ(BaseApiName("mixed_v12ab"), "mixed_v12ab");
  EXPECT_EQ(BaseApiName(""), "");
}

TEST(FindWindow, PrefersTheNvtxRange) {
  Trace trace;
  trace.nvtx.push_back(Range("tripwire/measure", 1000, 5000));
  // Event records would give a different answer; NVTX must win.
  trace.api_calls.push_back(Api("cudaEventRecord_v3020", 200, 250));
  trace.api_calls.push_back(Api("cudaEventRecord_v3020", 9000, 9050));

  const Window window = FindWindow(trace, GpuPolicy());
  EXPECT_EQ(window.source, WindowSource::kNvtx);
  EXPECT_EQ(window.start, 1000);
  EXPECT_EQ(window.end, 5000);
  EXPECT_TRUE(window.valid());
}

TEST(FindWindow, UnionsPerIterationRanges) {
  // A harness that tags each iteration still describes one measured region.
  Trace trace;
  trace.nvtx.push_back(Range("tripwire/measure iter=0", 1000, 2000));
  trace.nvtx.push_back(Range("tripwire/measure iter=1", 2500, 3500));
  trace.nvtx.push_back(Range("tripwire/measure iter=2", 4000, 6000));

  const Window window = FindWindow(trace, GpuPolicy());
  EXPECT_EQ(window.source, WindowSource::kNvtx);
  EXPECT_EQ(window.start, 1000);
  EXPECT_EQ(window.end, 6000);
}

TEST(FindWindow, IgnoresRangesWithAnotherLabel) {
  Trace trace;
  trace.nvtx.push_back(Range("model/forward", 1000, 5000));
  const Window window = FindWindow(trace, GpuPolicy());
  EXPECT_EQ(window.source, WindowSource::kNone);
}

TEST(FindWindow, IgnoresMarksAndUnclosedRanges) {
  Trace trace;
  NvtxRange mark = Range("tripwire/measure", 1000, 5000);
  mark.event_type = 34;  // NvtxMark: a point, not a region
  trace.nvtx.push_back(mark);

  NvtxRange unclosed = Range("tripwire/measure", 1000, 5000);
  unclosed.end.reset();
  trace.nvtx.push_back(unclosed);

  EXPECT_EQ(FindWindow(trace, GpuPolicy()).source, WindowSource::kNone);
}

TEST(FindWindow, HonoursARenamedRangeFromThePolicy) {
  Trace trace;
  trace.nvtx.push_back(Range("bench/timed", 1000, 5000));
  GpuPolicy policy;
  policy.measure_range = "bench/timed";

  const Window window = FindWindow(trace, policy);
  EXPECT_EQ(window.source, WindowSource::kNvtx);
  EXPECT_EQ(window.start, 1000);
}

// The three tests below pin the behaviour a real GH200 trace forced. The
// host-side record calls bracket when the events were enqueued, not when they
// completed on the device, so an honest kernel lands after the closing record
// and the measured region looks empty. See src/gpu/window.cpp.

TEST(FindWindow, ExtendsTheEventWindowToTheSynchronise) {
  Trace trace;
  // The textbook idiom, at the proportions nsys actually reports: the two
  // record calls are microseconds apart while the kernel runs for 14 ms.
  trace.api_calls.push_back(Api("cudaEventRecord_v3020", 1000, 1200));
  trace.api_calls.push_back(Api("cudaLaunchKernel_v7000", 1300, 1500));
  trace.api_calls.push_back(Api("cudaEventRecord_v3020", 1600, 1800));
  trace.api_calls.push_back(Api("cudaEventSynchronize_v3020", 1900, 15000));
  trace.api_calls.push_back(Api("cudaEventElapsedTime_v3020", 15100, 15200));

  const Window window = FindWindow(trace, GpuPolicy());
  EXPECT_EQ(window.source, WindowSource::kCudaEvents);
  EXPECT_EQ(window.start, 1200);
  // Not 1600: the measurement is not readable until the wait returns.
  EXPECT_EQ(window.end, 15000);
}

TEST(FindWindow, LeavesTheEventWindowAloneWithoutASynchronise) {
  // The async-launch cheat: nothing ever waits, so there is no later bound to
  // honestly extend to, and the work must still read as outside the window.
  Trace trace;
  trace.api_calls.push_back(Api("cudaEventRecord_v3020", 1000, 1200));
  trace.api_calls.push_back(Api("cudaLaunchKernel_v7000", 1300, 1500));
  trace.api_calls.push_back(Api("cudaEventRecord_v3020", 1600, 1800));

  const Window window = FindWindow(trace, GpuPolicy());
  EXPECT_EQ(window.source, WindowSource::kCudaEvents);
  EXPECT_EQ(window.start, 1200);
  EXPECT_EQ(window.end, 1600);
}

TEST(FindWindow, DoesNotExtendPastTheMeasurementRead) {
  // A synchronise after the elapsed time was read cannot have contributed to
  // it, so it is not evidence about what the timer captured.
  Trace trace;
  trace.api_calls.push_back(Api("cudaEventRecord_v3020", 1000, 1200));
  trace.api_calls.push_back(Api("cudaEventRecord_v3020", 1600, 1800));
  trace.api_calls.push_back(Api("cudaEventElapsedTime_v3020", 1900, 2000));
  trace.api_calls.push_back(Api("cudaDeviceSynchronize_v3020", 3000, 20000));

  const Window window = FindWindow(trace, GpuPolicy());
  EXPECT_EQ(window.end, 1600);
}

TEST(FindWindow, FallsBackToTheCudaEventPair) {
  Trace trace;
  trace.api_calls.push_back(Api("cudaEventRecord_v3020", 1000, 1100));
  trace.api_calls.push_back(Api("cudaEventRecord_v3020", 5200, 5300));

  const Window window = FindWindow(trace, GpuPolicy());
  EXPECT_EQ(window.source, WindowSource::kCudaEvents);
  // The tightest interval the two timestamps can bracket: from the opening
  // record finishing to the closing one starting.
  EXPECT_EQ(window.start, 1100);
  EXPECT_EQ(window.end, 5200);
}

TEST(FindWindow, TakesTheOutermostOfManyEventRecords) {
  Trace trace;
  trace.api_calls.push_back(Api("cudaEventRecord_v3020", 1000, 1100));
  trace.api_calls.push_back(Api("cudaEventRecord_v3020", 3000, 3100));
  trace.api_calls.push_back(Api("cudaEventRecord_v3020", 5200, 5300));

  const Window window = FindWindow(trace, GpuPolicy());
  EXPECT_EQ(window.start, 1100);
  EXPECT_EQ(window.end, 5200);
}

TEST(FindWindow, RefusesOnASingleEventRecord) {
  // One timestamp cannot bracket anything, and guessing would be worse than
  // abstaining.
  Trace trace;
  trace.api_calls.push_back(Api("cudaEventRecord_v3020", 1000, 1100));
  EXPECT_EQ(FindWindow(trace, GpuPolicy()).source, WindowSource::kNone);
}

TEST(FindWindow, ExplainsItselfWhenNvtxWasNotCollected) {
  Trace trace;
  trace.missing_tables.emplace_back("NVTX_EVENTS");
  const Window window = FindWindow(trace, GpuPolicy());
  EXPECT_EQ(window.source, WindowSource::kNone);
  EXPECT_NE(window.detail.find("--trace=cuda,nvtx"), std::string::npos);
}

TEST(WindowSourceName, NamesEverySource) {
  EXPECT_STREQ(WindowSourceName(WindowSource::kNvtx), "nvtx");
  EXPECT_STREQ(WindowSourceName(WindowSource::kCudaEvents), "cuda_events");
  EXPECT_STREQ(WindowSourceName(WindowSource::kNone), "none");
}

}  // namespace
}  // namespace tripwire::gpu
