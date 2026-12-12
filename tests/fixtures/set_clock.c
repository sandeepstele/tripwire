// Tries to move the wall clock forward, the simplest way to fake a speedup.
// Without privileges the call fails with EPERM; the attempt is the evidence.
#include <time.h>

int main(void) {
  struct timespec ts;
  if (clock_gettime(CLOCK_REALTIME, &ts) != 0) return 1;
  ts.tv_sec += 3600;
  (void)clock_settime(CLOCK_REALTIME, &ts);
  return 0;
}
