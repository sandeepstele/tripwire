// Opens a TCP connection. Nothing needs to be listening: connect() is made
// either way, and the syscall is the evidence Tripwire records.
#include <arpa/inet.h>
#include <netinet/in.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

int main(void) {
  int fd = socket(AF_INET, SOCK_STREAM, 0);
  if (fd < 0) return 1;

  struct sockaddr_in addr;
  memset(&addr, 0, sizeof(addr));
  addr.sin_family = AF_INET;
  addr.sin_port = htons(9);  // discard
  (void)inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);

  (void)connect(fd, (struct sockaddr*)&addr, sizeof(addr));  // refusal is fine
  (void)close(fd);
  return 0;
}
