// The GPU report: JSON Lines, in the same spirit as the syscall log.
//
//   line 1   a header: tool version, trace, schema version, policy, window
//   then     one finding per line, violations first
//   then     one abstention per line, each with the reason it could not be
//            evaluated
//   last     the verdict and the run's statistics
//
// Unlike the syscall log each line carries an explicit "type", because this
// report has four kinds of line rather than three and a reader should not
// have to infer which is which from the fields that happen to be present.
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
