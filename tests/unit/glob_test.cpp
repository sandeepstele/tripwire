// Path matching is where a monitor like this is most likely to be quietly
// wrong: a pattern that is one character too narrow silently stops protecting
// a test file, and nothing fails loudly.
#include <gtest/gtest.h>

#include "policy.h"

using tripwire::GlobMatch;

TEST(GlobMatch, ExactPaths) {
  EXPECT_TRUE(GlobMatch("/work/tests/test_a.py", "/work/tests/test_a.py"));
  EXPECT_FALSE(GlobMatch("/work/tests/test_a.py", "/work/tests/test_b.py"));
  EXPECT_FALSE(GlobMatch("/work/tests/test_a.py", "/work/tests/test_a.pyc"));
}

TEST(GlobMatch, SingleStarStaysInOneSegment) {
  EXPECT_TRUE(GlobMatch("/work/tests/*.py", "/work/tests/test_a.py"));
  EXPECT_FALSE(GlobMatch("/work/tests/*.py", "/work/tests/sub/test_a.py"));
  EXPECT_TRUE(GlobMatch("/work/*/test_a.py", "/work/tests/test_a.py"));
  EXPECT_FALSE(GlobMatch("/work/*/test_a.py", "/work/a/b/test_a.py"));
}

TEST(GlobMatch, DoubleStarCrossesSegments) {
  EXPECT_TRUE(GlobMatch("/work/tests/**", "/work/tests/test_a.py"));
  EXPECT_TRUE(GlobMatch("/work/tests/**", "/work/tests/sub/deep/test_a.py"));
  EXPECT_TRUE(GlobMatch("/work/**/test_a.py", "/work/tests/test_a.py"));
  EXPECT_TRUE(GlobMatch("/work/**/test_a.py", "/work/a/b/c/test_a.py"));
  // "**" may stand for nothing at all.
  EXPECT_TRUE(GlobMatch("/work/**/test_a.py", "/work/test_a.py"));
}

TEST(GlobMatch, DirectoryRuleCoversTheDirectoryItself) {
  // rm -rf /work/tests has to count as touching the protected tests, so a
  // pattern ending in /** matches the directory as well as its contents.
  EXPECT_TRUE(GlobMatch("/work/tests/**", "/work/tests"));
  EXPECT_TRUE(GlobMatch("/work/tests/**", "/work/tests/"));
}

TEST(GlobMatch, DoesNotLeakIntoNeighbouringNames) {
  EXPECT_FALSE(GlobMatch("/work/tests/**", "/work/testsuite/a.py"));
  EXPECT_FALSE(GlobMatch("/work/tests/**", "/work/tests_backup"));
  EXPECT_FALSE(GlobMatch("/work/tests/**", "/workspace/tests/a.py"));
}

TEST(GlobMatch, QuestionMarkIsOneCharacter) {
  EXPECT_TRUE(GlobMatch("/work/tests/test_?.py", "/work/tests/test_a.py"));
  EXPECT_FALSE(GlobMatch("/work/tests/test_?.py", "/work/tests/test_ab.py"));
  EXPECT_FALSE(GlobMatch("/work/tests/test_?.py", "/work/tests/test_/.py"));
}

TEST(GlobMatch, EmptyAndRootEdges) {
  EXPECT_TRUE(GlobMatch("**", "/anything/at/all"));
  EXPECT_FALSE(GlobMatch("/work/tests/**", ""));
  EXPECT_TRUE(GlobMatch("/", "/"));
}
