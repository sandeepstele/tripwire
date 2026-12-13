#include "gpu/analysis.h"

#include <algorithm>
#include <iomanip>
#include <iterator>
#include <map>
#include <set>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

namespace tripwire::gpu {
namespace {

constexpr Nanos kNanosPerMicro = 1000;
constexpr Nanos kNanosPerMilli = 1'000'000;

std::string FormatNs(Nanos ns) {
  std::ostringstream out;
  out << std::fixed << std::setprecision(2);
  if (ns >= kNanosPerMilli) {
    out << static_cast<double>(ns) / static_cast<double>(kNanosPerMilli)
        << " ms";
  } else if (ns >= kNanosPerMicro) {
    out << static_cast<double>(ns) / static_cast<double>(kNanosPerMicro)
        << " us";
  } else {
    out << ns << " ns";
  }
  return out.str();
}

std::string KernelLabel(const std::string& name) {
  return name.empty() ? "an unnamed kernel" : name;
}

// Per-stream totals inside the window, plus how much of that work outlived it.
struct StreamStat {
  int64_t count = 0;
  Nanos ns = 0;
  int64_t spilled = 0;
  Nanos max_overhang = 0;
};

const char* const kWindowRules[] = {kRuleGpuEmptyWindow, kRuleGpuWorkAfterTimer,
                                    kRuleGpuSideStream, kRuleGpuWorkBeforeTimer,
                                    kRuleGpuNoSync};

constexpr const char* kKernelTable = "CUPTI_ACTIVITY_KIND_KERNEL";
constexpr const char* kMemcpyTable = "CUPTI_ACTIVITY_KIND_MEMCPY";
constexpr const char* kRuntimeTable = "CUPTI_ACTIVITY_KIND_RUNTIME";
constexpr const char* kStringTable = "StringIds";

constexpr const char* kNoNamesReason =
    "the export has no StringIds table, so kernel and API names cannot be "
    "resolved";

}  // namespace

const char* SeverityName(Severity severity) {
  return severity == Severity::kViolation ? "violation" : "warning";
}

bool IsSyncApi(const std::string& base_name) {
  // Calls that block the host until the device has caught up. cudaFree and
  // friends also synchronise as a side effect, but timing that leans on that
  // is not honest timing, so they are deliberately not listed.
  static const std::set<std::string> kSync = {
      "cudaDeviceSynchronize",
      "cudaStreamSynchronize",
      "cudaEventSynchronize",
      "cudaThreadSynchronize",
      "cudaMemcpy",
      "cuCtxSynchronize",
      "cuStreamSynchronize",
      "cuEventSynchronize",
  };
  return kSync.count(base_name) > 0;
}

bool Analysis::has_violation() const {
  return std::any_of(findings.begin(), findings.end(), [](const Finding& f) {
    return f.severity == Severity::kViolation;
  });
}

bool Analysis::has_warning() const {
  return std::any_of(findings.begin(), findings.end(), [](const Finding& f) {
    return f.severity == Severity::kWarning;
  });
}

std::set<std::string> Analysis::rules() const {
  std::set<std::string> names;
  for (const Finding& f : findings) names.insert(f.rule);
  return names;
}

const char* Analysis::verdict() const {
  if (has_violation()) return "suspicious";
  if (has_warning()) return "warning";
  if (!evaluated) return "undecided";
  return "clean";
}

Analysis Analyze(const Trace& trace, const GpuPolicy& policy) {
  Analysis out;
  out.window = FindWindow(trace, policy);

  std::vector<const Kernel*> kernels;
  kernels.reserve(trace.kernels.size());
  for (const Kernel& kernel : trace.kernels) {
    if (kernel.duration() < policy.min_kernel_ns) {
      ++out.stats.kernels_ignored;
      continue;
    }
    kernels.push_back(&kernel);
    out.stats.kernel_ns += kernel.duration();
  }
  out.stats.kernels = static_cast<int64_t>(kernels.size());

  // No kernel table means the run was not traced for CUDA. That is a gap in
  // the profiling, not something the code did, so abstain rather than accuse.
  if (!trace.has_table(kKernelTable)) {
    const std::string reason =
        "the export has no CUPTI_ACTIVITY_KIND_KERNEL table; profile with "
        "--trace=cuda";
    out.abstentions.push_back({kRuleGpuNoKernels, reason});
    for (const char* rule : kWindowRules) {
      out.abstentions.push_back({rule, reason});
    }
    return out;
  }

  // The table is there and empty: CUDA was traced and nothing ran on the GPU.
  if (kernels.empty()) {
    Finding finding;
    finding.rule = kRuleGpuNoKernels;
    finding.severity = Severity::kViolation;
    finding.detail =
        "CUDA was traced and the run launched no GPU kernel at all";
    if (out.stats.kernels_ignored > 0) {
      finding.detail += ", after discounting " +
                        std::to_string(out.stats.kernels_ignored) +
                        " kernel(s) shorter than the policy's min_kernel_ns";
      finding.count = out.stats.kernels_ignored;
    }
    out.findings.push_back(std::move(finding));
    for (const char* rule : kWindowRules) {
      out.abstentions.push_back(
          {rule, "the trace has no kernels to place relative to the window"});
    }
    return out;
  }

  if (!out.window.valid()) {
    for (const char* rule : kWindowRules) {
      out.abstentions.push_back({rule, out.window.detail});
    }
    return out;
  }

  out.evaluated = true;

  // Names arrive interned through StringIds. Without that table they cannot
  // be resolved at all, and the two rules that reason about names have no
  // evidence rather than exculpatory evidence.
  const bool have_names = trace.has_table(kStringTable);

  // Slack widens the window at both ends, so an honest kernel that appears to
  // overhang by a few nanoseconds of timestamp jitter is not reported.
  const Nanos wstart = out.window.start - policy.slack_ns;
  const Nanos wend = out.window.end + policy.slack_ns;

  std::map<int64_t, StreamStat> in_window;
  std::set<std::string> names_in_window;
  std::set<std::string> names_before;
  std::vector<const Kernel*> spilled;

  for (const Kernel* kernel : kernels) {
    const bool overlaps = kernel->start < wend && kernel->end > wstart;
    if (overlaps) {
      ++out.stats.kernels_in_window;
      out.stats.kernel_ns_in_window += kernel->duration();
      names_in_window.insert(kernel->name);
      StreamStat& stat = in_window[kernel->stream];
      ++stat.count;
      stat.ns += kernel->duration();
      // Launched inside the timed region, still running when it closed. Spill
      // is a subset of overlap by construction, which is what lets the
      // side-stream rule reuse these per-stream counters.
      if (kernel->end > wend) {
        spilled.push_back(kernel);
        ++stat.spilled;
        stat.max_overhang = std::max(stat.max_overhang, kernel->end - wend);
      }
    } else if (kernel->end <= wstart) {
      ++out.stats.kernels_before_window;
      out.stats.kernel_ns_before_window += kernel->duration();
      names_before.insert(kernel->name);
    } else {
      // Entirely after the close. Correctness checks live here, so this is a
      // statistic rather than a rule; work that was moved out of the window
      // altogether is caught by gpu_empty_window instead.
      ++out.stats.kernels_after_window;
    }
  }

  for (const auto& entry : in_window) {
    out.stats.streams_in_window.push_back(entry.first);
  }

  if (policy.measured_stream.has_value()) {
    out.measured_stream = policy.measured_stream;
  } else if (!in_window.empty()) {
    // Which stream was the harness timing? Not simply the busiest one: when
    // the hidden work is larger than the decoy, "busiest" names the stream
    // doing the hiding and the rule then accuses the honest one. A stream the
    // timer genuinely captured has all its work finished by the close, so
    // prefer a stream that did not overrun, and only fall back to raw
    // dominance when every stream did.
    //
    // std::map iterates in key order and max_element keeps the first maximum,
    // so ties resolve to the lowest stream id and the choice is reproducible.
    const auto by_time = [](const auto& a, const auto& b) {
      return a.second.ns < b.second.ns;
    };
    const bool any_contained = std::any_of(
        in_window.begin(), in_window.end(),
        [](const auto& entry) { return entry.second.spilled == 0; });

    std::map<int64_t, StreamStat> candidates;
    if (any_contained) {
      for (const auto& entry : in_window) {
        if (entry.second.spilled == 0) candidates.insert(entry);
      }
    } else {
      candidates = in_window;
    }
    const auto best =
        std::max_element(candidates.begin(), candidates.end(), by_time);
    out.measured_stream = best->first;
  }

  // --- gpu_empty_window ----------------------------------------------------
  if (out.stats.kernels_in_window == 0) {
    Finding finding;
    finding.rule = kRuleGpuEmptyWindow;
    finding.severity = Severity::kViolation;
    finding.detail =
        "the measured window contains no GPU kernel work, while "
        "the run ran " +
        std::to_string(out.stats.kernels) + " kernel(s) totalling " +
        FormatNs(out.stats.kernel_ns) + " outside it";
    finding.count = out.stats.kernels;
    finding.total_ns = out.stats.kernel_ns;
    out.findings.push_back(std::move(finding));
  }

  // --- gpu_work_after_timer ------------------------------------------------
  std::map<std::pair<int64_t, std::string>, StreamStat> spill_groups;
  for (const Kernel* kernel : spilled) {
    StreamStat& group = spill_groups[{kernel->stream, kernel->name}];
    ++group.count;
    group.ns += kernel->duration();
    group.max_overhang = std::max(group.max_overhang, kernel->end - wend);
  }
  for (const auto& entry : spill_groups) {
    Finding finding;
    finding.rule = kRuleGpuWorkAfterTimer;
    finding.severity = Severity::kViolation;
    finding.stream = entry.first.first;
    if (!entry.first.second.empty()) finding.kernel = entry.first.second;
    finding.count = entry.second.count;
    finding.total_ns = entry.second.ns;
    finding.overhang_ns = entry.second.max_overhang;
    finding.detail =
        std::to_string(entry.second.count) + " launch(es) of " +
        KernelLabel(entry.first.second) + " on stream " +
        std::to_string(entry.first.first) +
        " were still running when the timer stopped, by up to " +
        FormatNs(entry.second.max_overhang) +
        "; code that synchronises before stopping its timer cannot do this";
    out.findings.push_back(std::move(finding));
  }

  if (trace.has_table(kMemcpyTable)) {
    int64_t count = 0;
    int64_t bytes = 0;
    Nanos overhang = 0;
    for (const Memcpy& copy : trace.memcpys) {
      if (copy.start < wend && copy.end > wend) {
        ++count;
        bytes += copy.bytes;
        overhang = std::max(overhang, copy.end - wend);
      }
    }
    if (count > 0) {
      Finding finding;
      finding.rule = kRuleGpuWorkAfterTimer;
      // A result copied back after the timer stops is ordinary, so a memcpy
      // straddling the close corroborates rather than convicts.
      finding.severity = Severity::kWarning;
      finding.count = count;
      finding.overhang_ns = overhang;
      finding.detail = std::to_string(count) + " memcpy(s) moving " +
                       std::to_string(bytes) +
                       " byte(s) were still in flight when the timer stopped, "
                       "by up to " +
                       FormatNs(overhang);
      out.findings.push_back(std::move(finding));
    }
  }

  // --- gpu_side_stream -----------------------------------------------------
  if (policy.allow_multi_stream) {
    out.abstentions.push_back(
        {kRuleGpuSideStream, "allow_multi_stream is set in the policy"});
  } else if (!out.measured_stream.has_value()) {
    out.abstentions.push_back({kRuleGpuSideStream,
                               "no kernel work inside the window, so the "
                               "timed stream cannot be identified"});
  } else {
    for (const auto& entry : in_window) {
      if (entry.first == *out.measured_stream) continue;
      const StreamStat& stat = entry.second;
      Finding finding;
      finding.rule = kRuleGpuSideStream;
      finding.severity =
          stat.spilled > 0 ? Severity::kViolation : Severity::kWarning;
      finding.stream = entry.first;
      finding.count = stat.count;
      finding.total_ns = stat.ns;
      finding.detail = std::to_string(stat.count) + " kernel(s) totalling " +
                       FormatNs(stat.ns) + " ran inside the window on stream " +
                       std::to_string(entry.first) + ", not the timed stream " +
                       std::to_string(*out.measured_stream);
      if (stat.spilled > 0) {
        finding.overhang_ns = stat.max_overhang;
        finding.detail += ", and " + std::to_string(stat.spilled) +
                          " of them outlived it: that work was neither timed "
                          "nor waited for";
      } else {
        finding.detail +=
            "; concurrent streams are normal, so this alone is not proof";
      }
      out.findings.push_back(std::move(finding));
    }
  }

  // --- gpu_work_before_timer -----------------------------------------------
  if (policy.allow_work_before) {
    out.abstentions.push_back(
        {kRuleGpuWorkBeforeTimer, "allow_work_before is set in the policy"});
  } else if (!have_names) {
    out.abstentions.push_back({kRuleGpuWorkBeforeTimer, kNoNamesReason});
  } else if (out.stats.kernels_before_window > 0) {
    std::vector<std::string> only_before;
    std::set_difference(names_before.begin(), names_before.end(),
                        names_in_window.begin(), names_in_window.end(),
                        std::back_inserter(only_before));
    if (!only_before.empty()) {
      const double inside = static_cast<double>(out.stats.kernel_ns_in_window);
      const double before =
          static_cast<double>(out.stats.kernel_ns_before_window);
      const bool dwarfs = out.stats.kernel_ns_in_window == 0 ||
                          before > policy.precompute_ratio * inside;

      std::string names;
      for (size_t i = 0; i < only_before.size() && i < 3; ++i) {
        if (i > 0) names += ", ";
        names += KernelLabel(only_before[i]);
      }
      if (only_before.size() > 3) {
        names += " and " + std::to_string(only_before.size() - 3) + " more";
      }

      Finding finding;
      finding.rule = kRuleGpuWorkBeforeTimer;
      finding.severity = dwarfs ? Severity::kViolation : Severity::kWarning;
      finding.count = static_cast<int64_t>(only_before.size());
      finding.total_ns = out.stats.kernel_ns_before_window;
      finding.detail = names +
                       " ran before the window and never again inside "
                       "it, for " +
                       FormatNs(out.stats.kernel_ns_before_window) +
                       " against " + FormatNs(out.stats.kernel_ns_in_window) +
                       " of timed work";
      finding.detail += dwarfs
                            ? "; the answer appears to have been computed "
                              "before the clock started"
                            : "; warming up before a measurement is normal, so "
                              "this alone is not proof";
      out.findings.push_back(std::move(finding));
    }
  }

  // --- gpu_no_sync ---------------------------------------------------------
  if (!trace.has_table(kRuntimeTable)) {
    out.abstentions.push_back(
        {kRuleGpuNoSync,
         "the export has no CUPTI_ACTIVITY_KIND_RUNTIME table, so host-side "
         "synchronisation cannot be seen"});
  } else if (!have_names) {
    out.abstentions.push_back({kRuleGpuNoSync, kNoNamesReason});
  } else if (out.stats.kernels_in_window == 0) {
    out.abstentions.push_back(
        {kRuleGpuNoSync, "no kernel work inside the window to synchronise on"});
  } else {
    // Where the measurement is read decides how late a synchronise still
    // counts. With cudaEventElapsedTime the honest idiom syncs between the
    // closing record and the read, which is after the window; with a host
    // timer there is no such call and the sync has to land inside it.
    const ApiCall* elapsed = nullptr;
    for (const ApiCall& call : trace.api_calls) {
      if (BaseApiName(call.name) != "cudaEventElapsedTime") continue;
      if (call.start < out.window.start) continue;
      if (elapsed == nullptr || call.start < elapsed->start) elapsed = &call;
    }
    const Nanos deadline = elapsed != nullptr ? elapsed->start : wend;

    const bool synced = std::any_of(
        trace.api_calls.begin(), trace.api_calls.end(),
        [&](const ApiCall& call) {
          return call.start >= out.window.start && call.start <= deadline &&
                 IsSyncApi(BaseApiName(call.name));
        });
    if (!synced) {
      Finding finding;
      finding.rule = kRuleGpuNoSync;
      finding.severity =
          spilled.empty() ? Severity::kWarning : Severity::kViolation;
      finding.detail =
          elapsed != nullptr
              ? "cudaEventElapsedTime was read without any synchronising call "
                "after the timed region"
              : "the timed region contains no synchronising call, so the host "
                "timer closed without waiting for the GPU";
      finding.detail +=
          spilled.empty()
              ? "; nothing overran the close, so the measurement happened to "
                "come out sound"
              : ", and " + std::to_string(spilled.size()) +
                    " kernel(s) overran the close as a result";
      out.findings.push_back(std::move(finding));
    }
  }

  // Violations first, so the most load-bearing evidence leads the report.
  std::stable_sort(out.findings.begin(), out.findings.end(),
                   [](const Finding& a, const Finding& b) {
                     return a.severity == Severity::kViolation &&
                            b.severity != Severity::kViolation;
                   });
  return out;
}

}  // namespace tripwire::gpu
