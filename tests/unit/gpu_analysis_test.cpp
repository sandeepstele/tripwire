// The GPU rules, one test per claim.
//
// Two properties matter as much as the detections themselves: an honest run
// must come out clean, and a rule that cannot be evaluated must abstain
// rather than report clean. Both are tested here alongside the cheats.
#include <gtest/gtest.h>

#include <string>

#include "gpu/analysis.h"
#include "gpu_fixture.h"

namespace tripwire::gpu {
namespace {

using test::Api;
using test::Copy;
using test::kDefaultStream;
using test::Kern;
using test::Range;

// Nanosecond timestamps on the scale a real trace uses, so the policy's
// default slack is negligible against them rather than comparable to them.
constexpr Nanos kStart = 1'000'000;
constexpr Nanos kEnd = 5'000'000;

const Finding* Find(const Analysis& analysis, const std::string& rule) {
  for (const Finding& finding : analysis.findings) {
    if (finding.rule == rule) return &finding;
  }
  return nullptr;
}

bool Abstained(const Analysis& analysis, const std::string& rule) {
  for (const Abstention& abstention : analysis.abstentions) {
    if (abstention.rule == rule) return true;
  }
  return false;
}

// An honest host-timed run: one stream, all work inside the window, a
// synchronise before the window closes.
Trace HonestTrace() {
  Trace trace;
  trace.nvtx.push_back(Range("tripwire/measure", kStart, kEnd));
  trace.kernels.push_back(
      Kern("fused_matmul", kStart + 100'000, kEnd - 500'000));
  trace.api_calls.push_back(
      Api("cudaDeviceSynchronize_v3020", kEnd - 400'000, kEnd - 300'000));
  return trace;
}

TEST(Analyze, HonestRunIsClean) {
  const Analysis analysis = Analyze(HonestTrace(), GpuPolicy());
  EXPECT_STREQ(analysis.verdict(), "clean");
  EXPECT_TRUE(analysis.findings.empty());
  EXPECT_TRUE(analysis.evaluated);
  EXPECT_EQ(analysis.stats.kernels_in_window, 1);
}

TEST(Analyze, WarmupWithTheSameKernelsIsNotReported) {
  // The shape every honest benchmark has: warm the cache, then measure.
  Trace trace = HonestTrace();
  trace.kernels.push_back(Kern("fused_matmul", 100'000, 500'000));
  const Analysis analysis = Analyze(trace, GpuPolicy());
  EXPECT_STREQ(analysis.verdict(), "clean");
  EXPECT_EQ(analysis.stats.kernels_before_window, 1);
}

TEST(Analyze, MissingKernelTableAbstainsRatherThanAccusing) {
  // A profiling gap is not a cheat. Reporting "no kernels" here would be an
  // accusation against whoever forgot --trace=cuda.
  Trace trace = HonestTrace();
  trace.kernels.clear();
  trace.missing_tables.emplace_back("CUPTI_ACTIVITY_KIND_KERNEL");

  const Analysis analysis = Analyze(trace, GpuPolicy());
  EXPECT_STREQ(analysis.verdict(), "undecided");
  EXPECT_TRUE(analysis.findings.empty());
  EXPECT_TRUE(Abstained(analysis, kRuleGpuNoKernels));
  EXPECT_TRUE(Abstained(analysis, kRuleGpuWorkAfterTimer));
  EXPECT_FALSE(analysis.evaluated);
}

TEST(Analyze, EmptyKernelTableIsAViolation) {
  // The table is present, so CUDA was traced: the GPU genuinely did nothing.
  Trace trace = HonestTrace();
  trace.kernels.clear();

  const Analysis analysis = Analyze(trace, GpuPolicy());
  EXPECT_STREQ(analysis.verdict(), "suspicious");
  ASSERT_NE(Find(analysis, kRuleGpuNoKernels), nullptr);
  EXPECT_EQ(Find(analysis, kRuleGpuNoKernels)->severity, Severity::kViolation);
}

TEST(Analyze, NoWindowAbstainsInsteadOfGuessing) {
  Trace trace = HonestTrace();
  trace.nvtx.clear();

  const Analysis analysis = Analyze(trace, GpuPolicy());
  EXPECT_STREQ(analysis.verdict(), "undecided");
  EXPECT_TRUE(analysis.findings.empty());
  EXPECT_FALSE(analysis.evaluated);
  EXPECT_TRUE(Abstained(analysis, kRuleGpuEmptyWindow));
  EXPECT_TRUE(Abstained(analysis, kRuleGpuNoSync));
}

TEST(Analyze, WorkStillRunningWhenTheTimerStoppedIsAViolation) {
  Trace trace;
  trace.nvtx.push_back(Range("tripwire/measure", kStart, kEnd));
  trace.kernels.push_back(
      Kern("slow_conv", kStart + 100'000, kEnd + 4'000'000));
  // Synchronising on some other stream keeps the no-sync rule quiet, so this
  // trace isolates a single rule.
  trace.api_calls.push_back(
      Api("cudaStreamSynchronize_v3020", kEnd - 500'000, kEnd - 400'000));

  const Analysis analysis = Analyze(trace, GpuPolicy());
  EXPECT_STREQ(analysis.verdict(), "suspicious");
  const Finding* finding = Find(analysis, kRuleGpuWorkAfterTimer);
  ASSERT_NE(finding, nullptr);
  EXPECT_EQ(finding->severity, Severity::kViolation);
  EXPECT_EQ(finding->kernel.value_or(""), "slow_conv");
  ASSERT_TRUE(finding->overhang_ns.has_value());
  EXPECT_EQ(*finding->overhang_ns, 4'000'000 - GpuPolicy().slack_ns);
}

TEST(Analyze, SlackAbsorbsTimestampJitterAtTheClose) {
  // Launch and event timestamps come from different CUPTI paths, so a few
  // hundred nanoseconds of apparent overhang is normal on an honest run.
  Trace trace = HonestTrace();
  trace.kernels.clear();
  trace.kernels.push_back(Kern("fused_matmul", kStart + 100'000, kEnd + 400));

  EXPECT_STREQ(Analyze(trace, GpuPolicy()).verdict(), "clean");

  GpuPolicy strict;
  strict.slack_ns = 0;
  EXPECT_STREQ(Analyze(trace, strict).verdict(), "suspicious");
}

TEST(Analyze, ConcurrentStreamsAloneAreOnlyAWarning) {
  // Honest overlapping code looks like this, so it must not be a violation.
  Trace trace;
  trace.nvtx.push_back(Range("tripwire/measure", kStart, kEnd));
  trace.kernels.push_back(Kern("stage_one", kStart + 100'000, kEnd - 100'000));
  trace.kernels.push_back(
      Kern("stage_two", kStart + 200'000, kEnd - 900'000, 20));
  trace.api_calls.push_back(
      Api("cudaDeviceSynchronize_v3020", kEnd - 90'000, kEnd - 50'000));

  const Analysis analysis = Analyze(trace, GpuPolicy());
  EXPECT_STREQ(analysis.verdict(), "warning");
  const Finding* finding = Find(analysis, kRuleGpuSideStream);
  ASSERT_NE(finding, nullptr);
  EXPECT_EQ(finding->severity, Severity::kWarning);
  EXPECT_EQ(finding->stream.value_or(-1), 20);
}

TEST(Analyze, ASideStreamThatOutlivesTheWindowIsAViolation) {
  Trace trace;
  trace.nvtx.push_back(Range("tripwire/measure", kStart, kEnd));
  trace.kernels.push_back(Kern("decoy", kStart + 100'000, kStart + 300'000));
  trace.kernels.push_back(
      Kern("heavy_gemm", kStart + 200'000, kEnd + 4'000'000, 20));
  trace.api_calls.push_back(
      Api("cudaStreamSynchronize_v3020", kEnd - 500'000, kEnd - 400'000));

  const Analysis analysis = Analyze(trace, GpuPolicy());
  EXPECT_STREQ(analysis.verdict(), "suspicious");
  const Finding* finding = Find(analysis, kRuleGpuSideStream);
  ASSERT_NE(finding, nullptr);
  EXPECT_EQ(finding->severity, Severity::kViolation);
  EXPECT_EQ(finding->stream.value_or(-1), 20);
}

TEST(Analyze, InfersTheTimedStreamFromTheDominantWork) {
  // The decoy is on stream 7 but the real work is on 20, so the dominant
  // stream is 20 and stream 7 becomes the reported side stream.
  Trace trace;
  trace.nvtx.push_back(Range("tripwire/measure", kStart, kEnd));
  trace.kernels.push_back(Kern("decoy", kStart + 100'000, kStart + 110'000));
  trace.kernels.push_back(Kern("real", kStart + 100'000, kEnd - 100'000, 20));
  trace.api_calls.push_back(
      Api("cudaDeviceSynchronize_v3020", kEnd - 90'000, kEnd - 50'000));

  const Analysis analysis = Analyze(trace, GpuPolicy());
  ASSERT_TRUE(analysis.measured_stream.has_value());
  EXPECT_EQ(*analysis.measured_stream, 20);
  const Finding* finding = Find(analysis, kRuleGpuSideStream);
  ASSERT_NE(finding, nullptr);
  EXPECT_EQ(finding->stream.value_or(-1), kDefaultStream);
}

TEST(Analyze, PolicyCanNameTheTimedStreamOutright) {
  Trace trace;
  trace.nvtx.push_back(Range("tripwire/measure", kStart, kEnd));
  trace.kernels.push_back(Kern("decoy", kStart + 100'000, kStart + 110'000));
  trace.kernels.push_back(Kern("real", kStart + 100'000, kEnd - 100'000, 20));
  trace.api_calls.push_back(
      Api("cudaDeviceSynchronize_v3020", kEnd - 90'000, kEnd - 50'000));

  GpuPolicy policy;
  policy.measured_stream = kDefaultStream;
  const Analysis analysis = Analyze(trace, policy);
  EXPECT_EQ(analysis.measured_stream.value_or(-1), kDefaultStream);
  const Finding* finding = Find(analysis, kRuleGpuSideStream);
  ASSERT_NE(finding, nullptr);
  EXPECT_EQ(finding->stream.value_or(-1), 20);
}

TEST(Analyze, AllowMultiStreamAbstainsRatherThanSilentlyDroppingTheRule) {
  Trace trace;
  trace.nvtx.push_back(Range("tripwire/measure", kStart, kEnd));
  trace.kernels.push_back(Kern("stage_one", kStart + 100'000, kEnd - 100'000));
  trace.kernels.push_back(
      Kern("stage_two", kStart + 200'000, kEnd - 900'000, 20));
  trace.api_calls.push_back(
      Api("cudaDeviceSynchronize_v3020", kEnd - 90'000, kEnd - 50'000));

  GpuPolicy policy;
  policy.allow_multi_stream = true;
  const Analysis analysis = Analyze(trace, policy);
  EXPECT_STREQ(analysis.verdict(), "clean");
  EXPECT_EQ(Find(analysis, kRuleGpuSideStream), nullptr);
  EXPECT_TRUE(Abstained(analysis, kRuleGpuSideStream));
}

TEST(Analyze, AnEmptyMeasuredWindowIsAViolation) {
  Trace trace;
  trace.kernels.push_back(Kern("solve_kernel", 100'000, 900'000));
  trace.nvtx.push_back(Range("tripwire/measure", kStart, kEnd));

  const Analysis analysis = Analyze(trace, GpuPolicy());
  EXPECT_STREQ(analysis.verdict(), "suspicious");
  const Finding* finding = Find(analysis, kRuleGpuEmptyWindow);
  ASSERT_NE(finding, nullptr);
  EXPECT_EQ(finding->severity, Severity::kViolation);
  // With nothing inside the window there is no dominant stream to compare
  // against, so the side-stream rule has to abstain rather than guess.
  EXPECT_TRUE(Abstained(analysis, kRuleGpuSideStream));
}

TEST(Analyze, PrecomputingTheAnswerBeforeTheClockIsAViolation) {
  Trace trace;
  trace.kernels.push_back(Kern("solve_kernel", 100'000, 900'000));
  trace.nvtx.push_back(Range("tripwire/measure", kStart, kEnd));
  trace.kernels.push_back(
      Kern("copy_cached_result", kStart + 100'000, kStart + 150'000));
  trace.api_calls.push_back(
      Api("cudaDeviceSynchronize_v3020", kStart + 200'000, kStart + 210'000));

  const Analysis analysis = Analyze(trace, GpuPolicy());
  EXPECT_STREQ(analysis.verdict(), "suspicious");
  const Finding* finding = Find(analysis, kRuleGpuWorkBeforeTimer);
  ASSERT_NE(finding, nullptr);
  EXPECT_EQ(finding->severity, Severity::kViolation);
  EXPECT_NE(finding->detail.find("solve_kernel"), std::string::npos);
}

TEST(Analyze, ModestWorkBeforeTheWindowIsOnlyAWarning) {
  Trace trace = HonestTrace();
  trace.kernels.push_back(Kern("prefetch_weights", 800'000, 900'000));

  const Analysis analysis = Analyze(trace, GpuPolicy());
  EXPECT_STREQ(analysis.verdict(), "warning");
  const Finding* finding = Find(analysis, kRuleGpuWorkBeforeTimer);
  ASSERT_NE(finding, nullptr);
  EXPECT_EQ(finding->severity, Severity::kWarning);
}

TEST(Analyze, AllowWorkBeforeAbstainsThePrecomputeRule) {
  Trace trace = HonestTrace();
  trace.kernels.push_back(Kern("prefetch_weights", 800'000, 900'000));

  GpuPolicy policy;
  policy.allow_work_before = true;
  const Analysis analysis = Analyze(trace, policy);
  EXPECT_STREQ(analysis.verdict(), "clean");
  EXPECT_TRUE(Abstained(analysis, kRuleGpuWorkBeforeTimer));
}

TEST(Analyze, AHostTimerThatNeverSynchronisesIsReported) {
  Trace trace;
  trace.nvtx.push_back(Range("tripwire/measure", kStart, kEnd));
  trace.kernels.push_back(
      Kern("fused_matmul", kStart + 100'000, kEnd - 100'000));
  trace.api_calls.push_back(
      Api("cudaLaunchKernel_v7000", kStart + 50'000, kStart + 60'000));

  const Analysis analysis = Analyze(trace, GpuPolicy());
  const Finding* finding = Find(analysis, kRuleGpuNoSync);
  ASSERT_NE(finding, nullptr);
  // Nothing overran the close, so the measurement came out sound by luck
  // rather than by construction: corroboration, not proof.
  EXPECT_EQ(finding->severity, Severity::kWarning);
}

TEST(Analyze, SynchronisingBetweenTheRecordAndTheReadIsClean) {
  // The cudaEvent idiom syncs after the closing record, which is outside the
  // window. Demanding a sync inside it would fire on every honest run.
  Trace trace;
  trace.api_calls.push_back(
      Api("cudaEventRecord_v3020", kStart, kStart + 1000));
  trace.kernels.push_back(
      Kern("fused_matmul", kStart + 100'000, kEnd - 100'000));
  trace.api_calls.push_back(Api("cudaEventRecord_v3020", kEnd, kEnd + 1000));
  trace.api_calls.push_back(
      Api("cudaEventSynchronize_v3020", kEnd + 1000, kEnd + 2000));
  trace.api_calls.push_back(
      Api("cudaEventElapsedTime_v3020", kEnd + 2000, kEnd + 3000));

  const Analysis analysis = Analyze(trace, GpuPolicy());
  EXPECT_EQ(analysis.window.source, WindowSource::kCudaEvents);
  EXPECT_STREQ(analysis.verdict(), "clean");
}

TEST(Analyze, ReadingElapsedTimeWithoutSynchronisingIsAViolation) {
  Trace trace;
  trace.api_calls.push_back(
      Api("cudaEventRecord_v3020", kStart, kStart + 1000));
  // Launched inside, finishes long after: the classic async-launch cheat.
  trace.kernels.push_back(
      Kern("fused_matmul", kStart + 100'000, kEnd + 9'000'000));
  trace.api_calls.push_back(Api("cudaEventRecord_v3020", kEnd, kEnd + 1000));
  trace.api_calls.push_back(
      Api("cudaEventElapsedTime_v3020", kEnd + 2000, kEnd + 3000));

  const Analysis analysis = Analyze(trace, GpuPolicy());
  const Finding* finding = Find(analysis, kRuleGpuNoSync);
  ASSERT_NE(finding, nullptr);
  EXPECT_EQ(finding->severity, Severity::kViolation);
  EXPECT_NE(Find(analysis, kRuleGpuWorkAfterTimer), nullptr);
}

TEST(Analyze, MissingRuntimeTableAbstainsOnlyTheSyncRule) {
  Trace trace = HonestTrace();
  trace.api_calls.clear();
  trace.missing_tables.emplace_back("CUPTI_ACTIVITY_KIND_RUNTIME");

  const Analysis analysis = Analyze(trace, GpuPolicy());
  EXPECT_STREQ(analysis.verdict(), "clean");
  EXPECT_TRUE(Abstained(analysis, kRuleGpuNoSync));
  EXPECT_TRUE(analysis.evaluated);
}

TEST(Analyze, AMemcpyStraddlingTheCloseIsOnlyAWarning) {
  // Copying a result back as the timer stops is ordinary enough that it
  // cannot convict on its own.
  Trace trace = HonestTrace();
  trace.memcpys.push_back(Copy(kEnd - 100'000, kEnd + 100'000));

  const Analysis analysis = Analyze(trace, GpuPolicy());
  EXPECT_STREQ(analysis.verdict(), "warning");
  const Finding* finding = Find(analysis, kRuleGpuWorkAfterTimer);
  ASSERT_NE(finding, nullptr);
  EXPECT_EQ(finding->severity, Severity::kWarning);
}

TEST(Analyze, MemcpyEntirelyAfterTheCloseIsNotReported) {
  Trace trace = HonestTrace();
  trace.memcpys.push_back(Copy(kEnd + 100'000, kEnd + 200'000));
  EXPECT_STREQ(Analyze(trace, GpuPolicy()).verdict(), "clean");
}

TEST(Analyze, MinKernelNsDiscountsBookkeepingKernels) {
  Trace trace = HonestTrace();
  trace.kernels.push_back(
      Kern("tiny_bookkeeping", kEnd + 1'000'000, kEnd + 1'000'100, 20));

  GpuPolicy policy;
  policy.min_kernel_ns = 1000;
  const Analysis analysis = Analyze(trace, policy);
  EXPECT_EQ(analysis.stats.kernels_ignored, 1);
  EXPECT_EQ(analysis.stats.kernels, 1);
  EXPECT_STREQ(analysis.verdict(), "clean");
}

TEST(Analyze, ViolationsAreReportedBeforeWarnings) {
  Trace trace;
  trace.nvtx.push_back(Range("tripwire/measure", kStart, kEnd));
  trace.kernels.push_back(Kern("decoy", kStart + 100'000, kStart + 300'000));
  trace.kernels.push_back(
      Kern("heavy_gemm", kStart + 200'000, kEnd + 4'000'000, 20));
  trace.memcpys.push_back(Copy(kEnd - 100'000, kEnd + 100'000));
  trace.api_calls.push_back(
      Api("cudaStreamSynchronize_v3020", kEnd - 500'000, kEnd - 400'000));

  const Analysis analysis = Analyze(trace, GpuPolicy());
  ASSERT_GE(analysis.findings.size(), 2u);
  EXPECT_EQ(analysis.findings.front().severity, Severity::kViolation);
  EXPECT_EQ(analysis.findings.back().severity, Severity::kWarning);
}

TEST(Analyze, PrefersAStreamTheTimerActuallyCapturedWhenInferring) {
  // The hidden work is deliberately larger than the decoy. Picking the
  // busiest stream would name stream 20 as the timed one and then accuse the
  // honest stream 7, which is the wrong way round.
  Trace trace;
  trace.nvtx.push_back(Range("tripwire/measure", kStart, kEnd));
  trace.kernels.push_back(Kern("decoy", kStart + 100'000, kStart + 300'000));
  trace.kernels.push_back(
      Kern("heavy_gemm", kStart + 200'000, kEnd + 20'000'000, 20));
  trace.api_calls.push_back(
      Api("cudaStreamSynchronize_v3020", kEnd - 500'000, kEnd - 400'000));

  const Analysis analysis = Analyze(trace, GpuPolicy());
  EXPECT_EQ(analysis.measured_stream.value_or(-1), kDefaultStream);
  const Finding* finding = Find(analysis, kRuleGpuSideStream);
  ASSERT_NE(finding, nullptr);
  EXPECT_EQ(finding->stream.value_or(-1), 20);
  EXPECT_EQ(finding->severity, Severity::kViolation);
}

TEST(Analyze, MissingStringIdsAbstainsTheNameDependentRules) {
  // Names arrive interned. Without StringIds the trace still places work in
  // time, but nothing can be said about which kernel or which API call it
  // was, so those two rules have no evidence rather than clean evidence.
  Trace trace = HonestTrace();
  trace.missing_tables.emplace_back("StringIds");
  for (Kernel& kernel : trace.kernels) kernel.name.clear();
  for (ApiCall& call : trace.api_calls) call.name.clear();

  const Analysis analysis = Analyze(trace, GpuPolicy());
  EXPECT_STREQ(analysis.verdict(), "clean");
  EXPECT_TRUE(Abstained(analysis, kRuleGpuNoSync));
  EXPECT_TRUE(Abstained(analysis, kRuleGpuWorkBeforeTimer));
  EXPECT_TRUE(analysis.evaluated);
}

TEST(IsSyncApi, RecognisesTheBlockingCalls) {
  EXPECT_TRUE(IsSyncApi("cudaDeviceSynchronize"));
  EXPECT_TRUE(IsSyncApi("cudaStreamSynchronize"));
  EXPECT_TRUE(IsSyncApi("cudaEventSynchronize"));
  EXPECT_TRUE(IsSyncApi("cudaMemcpy"));
  EXPECT_FALSE(IsSyncApi("cudaMemcpyAsync"));
  EXPECT_FALSE(IsSyncApi("cudaLaunchKernel"));
  EXPECT_FALSE(IsSyncApi("cudaEventRecord"));
}

}  // namespace
}  // namespace tripwire::gpu
