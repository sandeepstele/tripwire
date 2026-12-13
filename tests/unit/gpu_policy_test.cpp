// The GPU policy is the knob a task repo turns, so a typo in it has to be
// loud: a silently disabled rule reports a clean run that was never checked.
#include "gpu/gpu_policy.h"

#include <gtest/gtest.h>

#include <string>

namespace tripwire::gpu {
namespace {

GpuPolicy Parse(const std::string& text) {
  GpuPolicy policy;
  std::string error;
  EXPECT_TRUE(GpuPolicy::FromJson(text, &policy, &error)) << error;
  return policy;
}

std::string ParseError(const std::string& text) {
  GpuPolicy policy;
  std::string error;
  EXPECT_FALSE(GpuPolicy::FromJson(text, &policy, &error));
  return error;
}

TEST(GpuPolicy, DefaultsAreUsable) {
  const GpuPolicy policy = Parse("{}");
  EXPECT_EQ(policy.measure_range, "tripwire/measure");
  EXPECT_FALSE(policy.measured_stream.has_value());
  EXPECT_EQ(policy.slack_ns, 1000);
  EXPECT_FALSE(policy.allow_multi_stream);
}

TEST(GpuPolicy, ReadsEveryField) {
  const GpuPolicy policy = Parse(R"({
    "measure_range": "bench/timed",
    "measured_stream": 13,
    "slack_ns": 500,
    "min_kernel_ns": 2000,
    "precompute_ratio": 4.5,
    "allow_multi_stream": true,
    "allow_work_before": true
  })");
  EXPECT_EQ(policy.measure_range, "bench/timed");
  EXPECT_EQ(policy.measured_stream.value_or(-1), 13);
  EXPECT_EQ(policy.slack_ns, 500);
  EXPECT_EQ(policy.min_kernel_ns, 2000);
  EXPECT_DOUBLE_EQ(policy.precompute_ratio, 4.5);
  EXPECT_TRUE(policy.allow_multi_stream);
  EXPECT_TRUE(policy.allow_work_before);
}

TEST(GpuPolicy, MeasuredStreamAcceptsAutoAndNull) {
  EXPECT_FALSE(Parse(R"({"measured_stream": "auto"})").measured_stream);
  EXPECT_FALSE(Parse(R"({"measured_stream": null})").measured_stream);
}

TEST(GpuPolicy, RejectsAnUnknownKeyByName) {
  const std::string error = ParseError(R"({"allow_multistream": true})");
  EXPECT_NE(error.find("allow_multistream"), std::string::npos);
}

TEST(GpuPolicy, RejectsAMisspeltMeasuredStream) {
  EXPECT_FALSE(ParseError(R"({"measured_stream": "default"})").empty());
}

TEST(GpuPolicy, RejectsNonsensicalNumbers) {
  EXPECT_FALSE(ParseError(R"({"slack_ns": -1})").empty());
  EXPECT_FALSE(ParseError(R"({"min_kernel_ns": -5})").empty());
  EXPECT_FALSE(ParseError(R"({"precompute_ratio": 0})").empty());
}

TEST(GpuPolicy, RejectsMalformedDocuments) {
  EXPECT_FALSE(ParseError("{not json").empty());
  EXPECT_FALSE(ParseError("[]").empty());
  EXPECT_FALSE(ParseError(R"({"slack_ns": "soon"})").empty());
}

TEST(GpuPolicy, ReportsAMissingFile) {
  GpuPolicy policy;
  std::string error;
  EXPECT_FALSE(
      GpuPolicy::FromFile("/nonexistent/gpu_policy.json", &policy, &error));
  EXPECT_NE(error.find("/nonexistent/gpu_policy.json"), std::string::npos);
}

}  // namespace
}  // namespace tripwire::gpu
