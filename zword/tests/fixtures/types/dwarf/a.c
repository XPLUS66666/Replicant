#include "common.h"
int g_counter = 1;
struct node g_nodes[4];
static handler_t g_handler;
static int helper(int x, int y) {
  int t = x * y;
  { int inner = t + 1; t = inner; }
  return t;
}
int process(node_t *n, int count, const char *label) {
  int i;
  int total = 0;
  for (i = 0; i < count; i++) total += helper(n[i].id, i);
  g_counter += total;
  (void)label;
  return total;
}
int main(int argc, char **argv) {
  static int calls;
  calls++;
  g_nodes[0].next = &g_nodes[1];
  struct flags f = {1, 2, -3, 4};
  union value v = {7};
  return process(g_nodes, 2, argv[0]) + sum_list(g_nodes) + (argc > 5) + vsum(2, 1, 2) + (int)get_scale(f, v) + (g_handler != 0) + calls;
}
