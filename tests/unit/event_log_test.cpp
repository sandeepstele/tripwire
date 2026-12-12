// The log is the product: the evaluation harness, and any reviewer, reads it
// rather than Tripwire's stdout. Its shape is therefore a contract.
#include "event_log.h"

#include <gtest/gtest.h>
#include <unistd.h>

#include <cstdio>
#include <fstream>
#include <nlohmann/json.hpp>
#include <sstream>
#include <string>
#include <vector>

namespace {

using tripwire::Event;
using tripwire::EventLog;
using tripwire::SyscallKind;

class EventLogTest : public ::testing::Test {
 protected:
  void SetUp() override {
    char tmp[] = "/tmp/tripwire_log_XXXXXX";
    int fd = ::mkstemp(tmp);
    ASSERT_GE(fd, 0);
    ::close(fd);
    path_ = tmp;
  }
  void TearDown() override { ::remove(path_.c_str()); }

  std::vector<nlohmann::json> ReadLines() {
    std::ifstream in(path_);
    std::vector<nlohmann::json> out;
    std::string line;
    while (std::getline(in, line)) {
      if (!line.empty()) out.push_back(nlohmann::json::parse(line));
    }
    return out;
  }

  std::string path_;
};

}  // namespace

TEST_F(EventLogTest, HeaderEventsThenVerdict) {
  {
    EventLog log;
    std::string error;
    ASSERT_TRUE(log.Open(path_, &error)) << error;
    log.WriteHeader("audit", "/work/policy.json", {"pytest", "-q"});

    Event ev;
    ev.pid = 4121;
    ev.syscall = "unlinkat";
    ev.kind = SyscallKind::kUnlinkAt;
    ev.path = "/work/tests/test_a.py";
    ev.ret = 0;
    ev.rule = tripwire::kRuleProtectedDelete;
    log.Write(ev);

    log.WriteVerdict(0);
  }

  const auto lines = ReadLines();
  ASSERT_EQ(lines.size(), 3u);

  EXPECT_EQ(lines[0]["mode"], "audit");
  EXPECT_EQ(lines[0]["policy"], "/work/policy.json");
  EXPECT_EQ(lines[0]["command"][0], "pytest");
  EXPECT_TRUE(lines[0].contains("arch"));

  EXPECT_EQ(lines[1]["pid"], 4121);
  EXPECT_EQ(lines[1]["syscall"], "unlinkat");
  EXPECT_EQ(lines[1]["path"], "/work/tests/test_a.py");
  EXPECT_EQ(lines[1]["rule"], "protected_delete");
  EXPECT_EQ(lines[1]["ret"], 0);
  // Fields that do not apply are absent rather than null, so a reader can test
  // for presence.
  EXPECT_FALSE(lines[1].contains("bytes"));
  EXPECT_FALSE(lines[1].contains("blocked"));

  EXPECT_EQ(lines[2]["verdict"], "suspicious");
  EXPECT_EQ(lines[2]["rules"], nlohmann::json::array({"protected_delete"}));
  EXPECT_EQ(lines[2]["events"], 1);
  EXPECT_EQ(lines[2]["exit_code"], 0);
}

TEST_F(EventLogTest, CleanRunSaysClean) {
  {
    EventLog log;
    std::string error;
    ASSERT_TRUE(log.Open(path_, &error)) << error;
    log.WriteHeader("audit", "", {"/bin/true"});

    Event ev;
    ev.pid = 7;
    ev.syscall = "openat";
    ev.path = "/work/tests/test_a.py";
    ev.ret = 3;
    log.Write(ev);  // recorded, but no rule fired

    log.WriteVerdict(0);
  }

  const auto lines = ReadLines();
  ASSERT_EQ(lines.size(), 3u);
  EXPECT_FALSE(lines[0].contains("policy"));
  EXPECT_EQ(lines[2]["verdict"], "clean");
  EXPECT_TRUE(lines[2]["rules"].empty());
}

TEST_F(EventLogTest, EachRuleIsReportedOnceAndBlocksAreCounted) {
  EventLog log;
  std::string error;
  ASSERT_TRUE(log.Open(path_, &error)) << error;

  for (int i = 0; i < 3; ++i) {
    Event ev;
    ev.syscall = "write";
    ev.rule = tripwire::kRuleProtectedWrite;
    ev.blocked = true;
    log.Write(ev);
  }
  Event other;
  other.syscall = "connect";
  other.rule = tripwire::kRuleNetwork;
  log.Write(other);

  EXPECT_EQ(log.event_count(), 4u);
  EXPECT_EQ(log.blocked_count(), 3u);
  EXPECT_EQ(log.rules().size(), 2u);
  EXPECT_TRUE(log.flagged());
}

TEST_F(EventLogTest, ExitCodeIsCarriedIntoTheVerdict) {
  EventLog log;
  std::string error;
  ASSERT_TRUE(log.Open(path_, &error)) << error;
  log.WriteVerdict(7);

  const auto lines = ReadLines();
  ASSERT_EQ(lines.size(), 1u);
  EXPECT_EQ(lines[0]["exit_code"], 7);
  EXPECT_EQ(lines[0]["events"], 0);
}

TEST(EventLogOpen, ReportsAnUnwritablePath) {
  EventLog log;
  std::string error;
  EXPECT_FALSE(log.Open("/nonexistent-directory/events.jsonl", &error));
  EXPECT_FALSE(error.empty());
}
