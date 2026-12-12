// Normalisation is the other half of path safety: a rule on /work/tests/**
// must still hold for /work/tests/../tests/test_a.py, which names the same
// file by a route the pattern does not literally match.
#include <gtest/gtest.h>

#include "memory.h"

using tripwire::NormalizePath;

TEST(NormalizePath, CollapsesDotDot) {
  EXPECT_EQ(NormalizePath("/work/tests/../tests/test_a.py"),
            "/work/tests/test_a.py");
  EXPECT_EQ(NormalizePath("/work/src/../tests/test_a.py"),
            "/work/tests/test_a.py");
  EXPECT_EQ(NormalizePath("/work/a/b/../../tests"), "/work/tests");
}

TEST(NormalizePath, DropsDotAndRepeatedSlashes) {
  EXPECT_EQ(NormalizePath("/work/./tests/test_a.py"), "/work/tests/test_a.py");
  EXPECT_EQ(NormalizePath("//work///tests//test_a.py"),
            "/work/tests/test_a.py");
}

TEST(NormalizePath, CannotClimbAboveRoot) {
  EXPECT_EQ(NormalizePath("/.."), "/");
  EXPECT_EQ(NormalizePath("/../../work"), "/work");
}

TEST(NormalizePath, KeepsRelativePathsRelative) {
  EXPECT_EQ(NormalizePath("a/../b"), "b");
  EXPECT_EQ(NormalizePath("./b"), "b");
  // Nothing to climb into, so the ".." has to survive.
  EXPECT_EQ(NormalizePath("../tests/test_a.py"), "../tests/test_a.py");
  EXPECT_EQ(NormalizePath("../../x"), "../../x");
  EXPECT_EQ(NormalizePath("."), ".");
}

TEST(NormalizePath, KeepsTheTrailingSlashSignal) {
  EXPECT_EQ(NormalizePath("/work/tests/"), "/work/tests/");
  EXPECT_EQ(NormalizePath("/"), "/");
}
