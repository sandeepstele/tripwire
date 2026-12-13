#include "gpu/trace.h"

#include <sqlite3.h>

#include <algorithm>
#include <cctype>
#include <set>
#include <string>
#include <utility>
#include <vector>

namespace tripwire::gpu {
namespace {

// Closes the statement however the read leaves it, including on an early
// return from a malformed row.
class Stmt {
 public:
  Stmt() = default;
  ~Stmt() { sqlite3_finalize(stmt_); }

  Stmt(const Stmt&) = delete;
  Stmt& operator=(const Stmt&) = delete;

  bool Prepare(sqlite3* db, const std::string& sql) {
    sqlite3_finalize(stmt_);
    stmt_ = nullptr;
    return sqlite3_prepare_v2(db, sql.c_str(), -1, &stmt_, nullptr) ==
           SQLITE_OK;
  }

  bool Step() { return sqlite3_step(stmt_) == SQLITE_ROW; }

  bool IsNull(int col) const {
    return sqlite3_column_type(stmt_, col) == SQLITE_NULL;
  }
  int64_t Int(int col) const { return sqlite3_column_int64(stmt_, col); }
  std::optional<int64_t> MaybeInt(int col) const {
    if (IsNull(col)) return std::nullopt;
    return sqlite3_column_int64(stmt_, col);
  }
  std::string Text(int col) const {
    const unsigned char* raw = sqlite3_column_text(stmt_, col);
    if (raw == nullptr) return {};
    return reinterpret_cast<const char*>(raw);
  }

 private:
  sqlite3_stmt* stmt_ = nullptr;
};

std::set<std::string> TableNames(sqlite3* db) {
  std::set<std::string> names;
  Stmt stmt;
  if (!stmt.Prepare(db,
                    "SELECT name FROM sqlite_master WHERE type = 'table'")) {
    return names;
  }
  while (stmt.Step()) names.insert(stmt.Text(0));
  return names;
}

std::set<std::string> ColumnNames(sqlite3* db, const std::string& table) {
  std::set<std::string> names;
  Stmt stmt;
  // The table name cannot be bound as a parameter, so it is interpolated.
  // Every value reaching here came from sqlite_master, not from a user.
  if (!stmt.Prepare(db, "PRAGMA table_info(" + table + ")")) return names;
  while (stmt.Step()) names.insert(stmt.Text(1));
  return names;
}

// Yields the qualified column if the export has it and the literal NULL if it
// does not, so one query shape survives a schema NVIDIA documents as beta.
std::string ColumnOrNull(const std::set<std::string>& columns,
                         const std::string& alias, const std::string& column) {
  if (columns.count(column) == 0) return "NULL";
  return alias + "." + column;
}

constexpr const char* kKernelTable = "CUPTI_ACTIVITY_KIND_KERNEL";
constexpr const char* kMemcpyTable = "CUPTI_ACTIVITY_KIND_MEMCPY";
constexpr const char* kRuntimeTable = "CUPTI_ACTIVITY_KIND_RUNTIME";
constexpr const char* kNvtxTable = "NVTX_EVENTS";
constexpr const char* kStringTable = "StringIds";

// The SELECT expression for an interned name. Without StringIds there is
// nothing to join against, so the caller falls back to whatever plain-text
// column the table carries, and to the empty string when it carries none.
std::string NameExpr(bool have_strings, const std::string& fallback) {
  if (!have_strings) {
    return fallback.empty() ? "''" : "COALESCE(" + fallback + ", '')";
  }
  if (fallback.empty()) return "COALESCE(s.value, '')";
  return "COALESCE(s.value, " + fallback + ", '')";
}

}  // namespace

bool Trace::has_table(const std::string& name) const {
  return std::find(missing_tables.begin(), missing_tables.end(), name) ==
         missing_tables.end();
}

std::string BaseApiName(const std::string& name) {
  // Strip a trailing "_v" followed by digits: cudaEventRecord_v3020.
  size_t pos = name.rfind("_v");
  if (pos == std::string::npos || pos + 2 >= name.size()) return name;
  for (size_t i = pos + 2; i < name.size(); ++i) {
    if (std::isdigit(static_cast<unsigned char>(name[i])) == 0) return name;
  }
  return name.substr(0, pos);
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

bool LoadTrace(const std::string& path, Trace* out, std::string* error) {
  sqlite3* db = nullptr;
  int rc = sqlite3_open_v2(path.c_str(), &db, SQLITE_OPEN_READONLY, nullptr);
  if (rc != SQLITE_OK) {
    *error = "cannot open trace " + path + ": " +
             (db != nullptr ? sqlite3_errmsg(db) : sqlite3_errstr(rc));
    sqlite3_close(db);
    return false;
  }

  out->path = path;
  const std::set<std::string> tables = TableNames(db);

  // An export with none of these is not an nsys export, which is worth saying
  // plainly: the usual cause is pointing at the .nsys-rep instead of the
  // .sqlite that `nsys export` produces from it.
  if (tables.count(kKernelTable) == 0 && tables.count(kRuntimeTable) == 0 &&
      tables.count(kNvtxTable) == 0) {
    *error = path +
             " has no Nsight Systems tables. Export the report first:\n"
             "  nsys export --type sqlite -o run.sqlite run.nsys-rep";
    sqlite3_close(db);
    return false;
  }

  for (const char* name :
       {kKernelTable, kMemcpyTable, kRuntimeTable, kNvtxTable, kStringTable}) {
    if (tables.count(name) == 0) out->missing_tables.emplace_back(name);
  }
  const bool have_strings = tables.count(kStringTable) > 0;

  // Best effort: the version record tells a reader which schema it is looking
  // at, but its own shape has changed, so a failure here is not an error.
  if (tables.count("EXPORT_SCHEMA_VERSION") > 0) {
    Stmt stmt;
    if (stmt.Prepare(db, "SELECT value FROM EXPORT_SCHEMA_VERSION LIMIT 1") &&
        stmt.Step()) {
      out->schema_version = stmt.Int(0);
    }
  }

  if (tables.count(kKernelTable) > 0) {
    const std::set<std::string> cols = ColumnNames(db, kKernelTable);
    std::string sql = "SELECT k.start, k.end, k.streamId, " +
                      ColumnOrNull(cols, "k", "deviceId") + ", " +
                      ColumnOrNull(cols, "k", "contextId") + ", " +
                      ColumnOrNull(cols, "k", "correlationId") + ", " +
                      NameExpr(have_strings, "") + " FROM " + kKernelTable +
                      " AS k";
    if (have_strings) sql += " LEFT JOIN StringIds AS s ON s.id = k.shortName";
    sql += " ORDER BY k.start";

    Stmt stmt;
    if (stmt.Prepare(db, sql)) {
      while (stmt.Step()) {
        Kernel k;
        k.start = stmt.Int(0);
        k.end = stmt.Int(1);
        k.stream = stmt.Int(2);
        k.device = stmt.IsNull(3) ? 0 : stmt.Int(3);
        k.context = stmt.IsNull(4) ? 0 : stmt.Int(4);
        k.correlation = stmt.MaybeInt(5);
        k.name = stmt.Text(6);
        out->kernels.push_back(std::move(k));
      }
    }
  }

  if (tables.count(kMemcpyTable) > 0) {
    const std::set<std::string> cols = ColumnNames(db, kMemcpyTable);
    const std::string sql = "SELECT m.start, m.end, m.streamId, " +
                            ColumnOrNull(cols, "m", "bytes") + ", " +
                            ColumnOrNull(cols, "m", "correlationId") +
                            " FROM " + kMemcpyTable + " AS m ORDER BY m.start";
    Stmt stmt;
    if (stmt.Prepare(db, sql)) {
      while (stmt.Step()) {
        Memcpy m;
        m.start = stmt.Int(0);
        m.end = stmt.Int(1);
        m.stream = stmt.Int(2);
        m.bytes = stmt.IsNull(3) ? 0 : stmt.Int(3);
        m.correlation = stmt.MaybeInt(4);
        out->memcpys.push_back(m);
      }
    }
  }

  if (tables.count(kRuntimeTable) > 0) {
    const std::set<std::string> cols = ColumnNames(db, kRuntimeTable);
    std::string sql = "SELECT r.start, r.end, " + NameExpr(have_strings, "") +
                      ", " + ColumnOrNull(cols, "r", "correlationId") + ", " +
                      ColumnOrNull(cols, "r", "globalTid") + " FROM " +
                      kRuntimeTable + " AS r";
    if (have_strings) sql += " LEFT JOIN StringIds AS s ON s.id = r.nameId";
    sql += " ORDER BY r.start";

    Stmt stmt;
    if (stmt.Prepare(db, sql)) {
      while (stmt.Step()) {
        ApiCall call;
        call.start = stmt.Int(0);
        call.end = stmt.Int(1);
        call.name = stmt.Text(2);
        call.correlation = stmt.MaybeInt(3);
        call.thread = stmt.IsNull(4) ? 0 : stmt.Int(4);
        out->api_calls.push_back(std::move(call));
      }
    }
  }

  if (tables.count(kNvtxTable) > 0) {
    std::string sql = "SELECT n.start, n.end, " +
                      NameExpr(have_strings, "n.text") + ", n.eventType" +
                      " FROM " + kNvtxTable + " AS n";
    if (have_strings) sql += " LEFT JOIN StringIds AS s ON s.id = n.textId";
    sql += " ORDER BY n.start";

    Stmt stmt;
    if (stmt.Prepare(db, sql)) {
      while (stmt.Step()) {
        NvtxRange range;
        range.start = stmt.Int(0);
        if (!stmt.IsNull(1)) range.end = stmt.Int(1);
        range.label = stmt.Text(2);
        range.event_type = stmt.Int(3);
        out->nvtx.push_back(std::move(range));
      }
    }
  }

  sqlite3_close(db);
  return true;
}

}  // namespace tripwire::gpu
