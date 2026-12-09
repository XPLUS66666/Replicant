extern int puts(const char *);
static int add(int a, int b) { return a + b; }
int (*table[])(int, int) = { add };
const char *msg = "hi";
int call(int x) { puts(msg); return table[0](x, 1); }
