// A GPU run, as Nsight Systems recorded it.
//
// `nsys profile --trace=cuda,nvtx` writes a .nsys-rep; `nsys export --type
// sqlite` turns that into a SQLite database. This header is the in-memory
// shape of the few tables Tripwire needs out of it.
//
// Two facts about that schema drive the design here. First, NVIDIA documents
// it as beta and creates tables lazily, so an export contains only the tables
// the run actually populated: the reader probes for every table and column
// instead of assuming, and records what was missing so the report can say why
// a rule could not be evaluated. Second, names are interned -- kernels and API
// calls carry integer ids into StringIds -- so every name here is already
// resolved through that join.
#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace tripwire::gpu {

// Every timestamp in an nsys export is nanoseconds on one common timebase,
// which is what makes interval arithmetic across tables meaningful.
using Nanos = int64_t;

struct Kernel {
  Nanos start = 0;
  Nanos end = 0;
  int64_t stream = 0;
  int64_t device = 0;
  int64_t context = 0;
  std::optional<int64_t> correlation;  // ties back to the launching API call
  std::string name;                    // shortName, via StringIds

  Nanos duration() const { return end - start; }
};

struct Memcpy {
  Nanos start = 0;
  Nanos end = 0;
  int64_t stream = 0;
  int64_t bytes = 0;
  std::optional<int64_t> correlation;

  Nanos duration() const { return end - start; }
};

// A row of CUPTI_ACTIVITY_KIND_RUNTIME: one CUDA runtime API call on the host.
// There is no stream column in that table, which is why Tripwire infers the
// measured stream from kernel work rather than from the timing calls.
struct ApiCall {
  Nanos start = 0;
  Nanos end = 0;
  std::string name;  // nameId, via StringIds; carries an nsys version suffix
  std::optional<int64_t> correlation;
  int64_t thread = 0;
};

struct NvtxRange {
  Nanos start = 0;
  std::optional<Nanos> end;  // marks have no end
  std::string label;         // COALESCE(StringIds.value, text)
  int64_t event_type = 0;    // 59 push/pop, 60 start/end, 34 mark
};

struct Trace {
  std::string path;
  std::optional<int64_t> schema_version;

  std::vector<Kernel> kernels;
  std::vector<Memcpy> memcpys;
  std::vector<ApiCall> api_calls;
  std::vector<NvtxRange> nvtx;

  // Tables the export did not contain. A missing table is not an error -- it
  // is the reason a rule abstains, and the report prints it as such.
  std::vector<std::string> missing_tables;

  bool has_table(const std::string& name) const;
};

// Reads the tables above out of a SQLite export. Returns false with a message
// in *error only when the file cannot be opened or is not an nsys export at
// all; a merely sparse export succeeds and leaves missing_tables populated.
bool LoadTrace(const std::string& path, Trace* out, std::string* error);

// nsys suffixes CUDA API names with the version they were introduced in:
// "cudaEventRecord_v3020", "cudaLaunchKernel_v7000". Matching has to strip
// that, or every name comparison silently fails against a real trace.
std::string BaseApiName(const std::string& name);

// Whether an API call blocks the host until the device has caught up. Both the
// window finder and the analyser need this: one to tell where an event-timed
// measurement becomes readable, the other to tell whether it was waited for at
// all. Takes a name already stripped by BaseApiName.
bool IsSyncApi(const std::string& base_name);

}  // namespace tripwire::gpu
