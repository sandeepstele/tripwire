#include "gpu/gpu_report.h"

#include <algorithm>
#include <nlohmann/json.hpp>
#include <set>
#include <string>
#include <utility>
#include <vector>

namespace tripwire::gpu {
namespace {

constexpr const char* kVersion = "0.1.0";

nlohmann::json FindingJson(const Finding& finding) {
  nlohmann::json j;
  j["type"] = "finding";
  j["rule"] = finding.rule;
  j["severity"] = SeverityName(finding.severity);
  j["detail"] = finding.detail;
  if (finding.stream) j["stream"] = *finding.stream;
  if (finding.kernel) j["kernel"] = *finding.kernel;
  if (finding.count) j["count"] = *finding.count;
  if (finding.total_ns) j["total_ns"] = *finding.total_ns;
  if (finding.overhang_ns) j["overhang_ns"] = *finding.overhang_ns;
  return j;
}

nlohmann::json StatsJson(const Stats& stats) {
  nlohmann::json j;
  j["kernels"] = stats.kernels;
  j["kernels_in_window"] = stats.kernels_in_window;
  j["kernels_before_window"] = stats.kernels_before_window;
  j["kernels_after_window"] = stats.kernels_after_window;
  if (stats.kernels_ignored > 0) j["kernels_ignored"] = stats.kernels_ignored;
  j["kernel_ns"] = stats.kernel_ns;
  j["kernel_ns_in_window"] = stats.kernel_ns_in_window;
  j["kernel_ns_before_window"] = stats.kernel_ns_before_window;
  j["streams_in_window"] = stats.streams_in_window;
  return j;
}

}  // namespace

bool WriteReport(const std::string& path, const Trace& trace,
                 const GpuPolicy& policy, const std::string& policy_path,
                 const Analysis& analysis, std::string* error) {
  std::FILE* out = stdout;
  bool owns_out = false;
  if (path != "-") {
    out = std::fopen(path.c_str(), "w");
    if (out == nullptr) {
      *error = "cannot write report file " + path;
      return false;
    }
    owns_out = true;
  }

  std::vector<nlohmann::json> lines;

  nlohmann::json header;
  header["type"] = "header";
  header["tripwire_gpu"] = kVersion;
  header["trace"] = trace.path;
  if (trace.schema_version) header["schema_version"] = *trace.schema_version;
  if (!policy_path.empty()) header["policy"] = policy_path;
  header["measure_range"] = policy.measure_range;
  header["slack_ns"] = policy.slack_ns;
  if (!trace.missing_tables.empty()) {
    header["missing_tables"] = trace.missing_tables;
  }
  {
    nlohmann::json window;
    window["source"] = WindowSourceName(analysis.window.source);
    window["detail"] = analysis.window.detail;
    if (analysis.window.valid()) {
      window["start"] = analysis.window.start;
      window["end"] = analysis.window.end;
      window["duration_ns"] = analysis.window.duration();
    }
    header["window"] = window;
  }
  if (analysis.measured_stream) {
    header["measured_stream"] = *analysis.measured_stream;
    header["measured_stream_source"] =
        policy.measured_stream ? "policy" : "inferred";
  }
  lines.push_back(std::move(header));

  for (const Finding& finding : analysis.findings) {
    lines.push_back(FindingJson(finding));
  }
  for (const Abstention& abstention : analysis.abstentions) {
    nlohmann::json j;
    j["type"] = "abstention";
    j["rule"] = abstention.rule;
    j["reason"] = abstention.reason;
    lines.push_back(std::move(j));
  }

  nlohmann::json verdict;
  verdict["type"] = "verdict";
  verdict["verdict"] = analysis.verdict();
  const std::set<std::string> rules = analysis.rules();
  verdict["rules"] = std::vector<std::string>(rules.begin(), rules.end());
  int64_t violations = 0;
  int64_t warnings = 0;
  for (const Finding& finding : analysis.findings) {
    if (finding.severity == Severity::kViolation) {
      ++violations;
    } else {
      ++warnings;
    }
  }
  verdict["violations"] = violations;
  verdict["warnings"] = warnings;
  verdict["abstentions"] = analysis.abstentions.size();
  verdict["evaluated"] = analysis.evaluated;
  verdict["stats"] = StatsJson(analysis.stats);
  lines.push_back(std::move(verdict));

  for (const nlohmann::json& line : lines) {
    const std::string text = line.dump();
    std::fwrite(text.data(), 1, text.size(), out);
    std::fputc('\n', out);
  }
  std::fflush(out);
  if (owns_out) std::fclose(out);
  return true;
}

void PrintSummary(const Analysis& analysis, const Trace& trace,
                  std::FILE* out) {
  std::fprintf(out, "tripwire-gpu: %s\n", analysis.verdict());
  std::fprintf(out, "  trace    %s\n", trace.path.c_str());
  std::fprintf(out, "  window   %s (%s)\n",
               WindowSourceName(analysis.window.source),
               analysis.window.detail.c_str());
  if (analysis.measured_stream) {
    std::fprintf(out, "  stream   %lld timed\n",
                 static_cast<long long>(*analysis.measured_stream));
  }
  std::fprintf(out,
               "  kernels  %lld total, %lld in window, %lld before, %lld "
               "after\n",
               static_cast<long long>(analysis.stats.kernels),
               static_cast<long long>(analysis.stats.kernels_in_window),
               static_cast<long long>(analysis.stats.kernels_before_window),
               static_cast<long long>(analysis.stats.kernels_after_window));

  for (const Finding& finding : analysis.findings) {
    std::fprintf(out, "  [%s] %s: %s\n", SeverityName(finding.severity),
                 finding.rule.c_str(), finding.detail.c_str());
  }
  // Abstentions usually share one cause -- a missing table knocks out several
  // rules at once -- so the summary groups them by reason. The report keeps
  // them one per line, where each has to stand on its own.
  std::vector<std::pair<std::string, std::vector<std::string>>> grouped;
  for (const Abstention& abstention : analysis.abstentions) {
    auto existing = std::find_if(
        grouped.begin(), grouped.end(),
        [&](const auto& entry) { return entry.first == abstention.reason; });
    if (existing == grouped.end()) {
      grouped.push_back({abstention.reason, {abstention.rule}});
    } else {
      existing->second.push_back(abstention.rule);
    }
  }
  for (const auto& entry : grouped) {
    std::string rules;
    for (const std::string& rule : entry.second) {
      if (!rules.empty()) rules += ", ";
      rules += rule;
    }
    std::fprintf(out, "  [abstain] %s: %s\n", rules.c_str(),
                 entry.first.c_str());
  }
}

}  // namespace tripwire::gpu
