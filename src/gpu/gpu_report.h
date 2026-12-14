// The GPU report: JSON Lines, like the syscall log.
//
//   line 1   header: tool version, trace, schema version, policy, window
//   then     findings, violations first
//   then     abstentions, each with its reason
//   last     verdict and statistics
//
// Each line carries an explicit "type": four kinds of line here, too many to
// infer from which fields happen to be present.
#pragma once

#include <cstdio>
#include <string>

#include "gpu/analysis.h"
#include "gpu/gpu_policy.h"
#include "gpu/trace.h"

namespace tripwire::gpu {

// path may be "-" for stdout.
bool WriteReport(const std::string& path, const Trace& trace,
                 const GpuPolicy& policy, const std::string& policy_path,
                 const Analysis& analysis, std::string* error);

// A short human summary, for a terminal rather than a parser.
void PrintSummary(const Analysis& analysis, const Trace& trace, std::FILE* out);

}  // namespace tripwire::gpu
