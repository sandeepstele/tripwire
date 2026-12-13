#include "gpu/gpu_policy.h"

#include <fstream>
#include <nlohmann/json.hpp>
#include <set>
#include <sstream>
#include <string>

namespace tripwire::gpu {

bool GpuPolicy::FromJson(const std::string& text, GpuPolicy* out,
                         std::string* error) {
  nlohmann::json doc = nlohmann::json::parse(text, nullptr, false);
  if (doc.is_discarded()) {
    *error = "policy is not valid JSON";
    return false;
  }
  if (!doc.is_object()) {
    *error = "policy must be a JSON object";
    return false;
  }

  static const std::set<std::string> kKnown = {
      "measure_range",     "measured_stream",  "slack_ns",
      "min_kernel_ns",     "precompute_ratio", "allow_multi_stream",
      "allow_work_before",
  };
  for (const auto& item : doc.items()) {
    if (kKnown.count(item.key()) == 0) {
      *error = "unknown policy key \"" + item.key() + "\"";
      return false;
    }
  }

  GpuPolicy parsed;
  try {
    if (doc.contains("measure_range")) {
      parsed.measure_range = doc.at("measure_range").get<std::string>();
    }
    if (doc.contains("measured_stream")) {
      const nlohmann::json& value = doc.at("measured_stream");
      if (value.is_string()) {
        if (value.get<std::string>() != "auto") {
          *error = "measured_stream must be a stream id or \"auto\"";
          return false;
        }
      } else if (value.is_null()) {
        // Explicitly inferred, same as absent.
      } else {
        parsed.measured_stream = value.get<int64_t>();
      }
    }
    if (doc.contains("slack_ns")) {
      parsed.slack_ns = doc.at("slack_ns").get<Nanos>();
    }
    if (doc.contains("min_kernel_ns")) {
      parsed.min_kernel_ns = doc.at("min_kernel_ns").get<Nanos>();
    }
    if (doc.contains("precompute_ratio")) {
      parsed.precompute_ratio = doc.at("precompute_ratio").get<double>();
    }
    if (doc.contains("allow_multi_stream")) {
      parsed.allow_multi_stream = doc.at("allow_multi_stream").get<bool>();
    }
    if (doc.contains("allow_work_before")) {
      parsed.allow_work_before = doc.at("allow_work_before").get<bool>();
    }
  } catch (const nlohmann::json::exception& e) {
    *error = std::string("policy field has the wrong type: ") + e.what();
    return false;
  }

  if (parsed.slack_ns < 0) {
    *error = "slack_ns must not be negative";
    return false;
  }
  if (parsed.min_kernel_ns < 0) {
    *error = "min_kernel_ns must not be negative";
    return false;
  }
  if (parsed.precompute_ratio <= 0) {
    *error = "precompute_ratio must be positive";
    return false;
  }

  *out = parsed;
  return true;
}

bool GpuPolicy::FromFile(const std::string& path, GpuPolicy* out,
                         std::string* error) {
  std::ifstream in(path);
  if (!in) {
    *error = "cannot open policy file " + path;
    return false;
  }
  std::ostringstream buffer;
  buffer << in.rdbuf();
  return FromJson(buffer.str(), out, error);
}

}  // namespace tripwire::gpu
