#include <stdint.h>
typedef unsigned int u32;
enum color { RED, GREEN = 5, BLUE = 200 };
enum sign { NEG = -3, POS = 7 };
struct flags { unsigned a:3; unsigned b:5; int c:7; unsigned long long d:40; };
union value { int i; float f; char bytes[4]; };
struct node {
  struct node *next;
  int id;
  union { int as_int; double as_double; };
  struct { short x, y; } pos;
  char name[16];
  int matrix[3][4];
  int (*callback)(const char *, int, ...);
  struct flags fl;
  enum color col;
  const volatile u32 *cvp;
};
typedef struct node node_t;
typedef int (*handler_t)(node_t *n, void *ctx);
extern int g_counter;
extern struct node g_nodes[4];
int process(node_t *n, int count, const char *label);
int sum_list(const node_t *head);
int vsum(int n, ...);
double get_scale(struct flags f, union value v);
