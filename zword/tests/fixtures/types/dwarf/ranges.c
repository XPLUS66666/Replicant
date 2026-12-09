#include <stdlib.h>
#include <stdio.h>
__attribute__((cold, noinline)) void report(const char *why, int x) {
  fprintf(stderr, "bad %s %d\n", why, x);
}
__attribute__((noinline)) int work(int x, const char *why) {
  if (__builtin_expect(x == 12345, 0)) {
    report(why, x);
    report(why, x + 1);
    fprintf(stderr, "again %s %d\n", why, x);
    exit(3);
  }
  return x * 3;
}
int main(int argc, char **argv) {
  (void)argv;
  return work(argc, "argc");
}
