#include "common.h"
#include <stdarg.h>
static double scale = 2.5;
int sum_list(const node_t *head) {
  int s = 0;
  while (head) { s += head->id; head = head->next; }
  return s;
}
int vsum(int n, ...) {
  va_list ap;
  va_start(ap, n);
  int s = 0;
  for (int i = 0; i < n; i++) s += va_arg(ap, int);
  va_end(ap);
  return s;
}
double get_scale(struct flags f, union value v) { return scale * f.a + v.i + f.c; }
