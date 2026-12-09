/* zword PDB fixture: freestanding C, no headers. */
typedef unsigned int u32;
typedef unsigned long long u64;
typedef unsigned short wchar16;

enum Color { RED = 0, GREEN = 5, BLUE = -3 };

struct Flags {
    unsigned a : 3;
    unsigned b : 5;
    unsigned c : 24;
    int tail;
};

union Value {
    int i;
    float f;
    double d;
    char bytes[8];
};

struct Node {
    struct Node *next;
    const char *name;
    int counts[4];
    union Value value;
    enum Color color;
    struct Flags flags;
    struct {
        short x;
        short y;
    } pos;
    union {
        long l;
        unsigned long ul;
    };
    int (*callback)(int, struct Node *);
    volatile u64 stamp;
    wchar16 label[3];
};

typedef struct Node Node;
typedef struct Pair { int a; int b; } PairT;

struct Opaque;

int _fltused = 0;
int g_counter = 7;
struct Node g_root;
static double s_scale = 1.5;
struct Opaque *g_opaque;
PairT g_pair;
unsigned char g_matrix[3][5];

static int helper(int x, struct Node *n) {
    int local = x * 2;
    if (n) {
        int inner = local + n->counts[0];
        local = inner;
    }
    return local;
}

int add(int a, int b) {
    int sum = a + b;
    return sum;
}

double scale(double v, u32 times, struct Node *node) {
    double acc = v;
    u32 i;
    for (i = 0; i < times; i++) {
        acc = acc * s_scale;
    }
    if (node) node->stamp = (u64)acc;
    return acc;
}

int main(void) {
    struct Flags f;
    union Value v;
    int arr[3];
    f.a = 1; f.b = 2; f.c = 3; f.tail = 4;
    v.i = 1;
    arr[0] = 1; arr[1] = 2; arr[2] = 3;
    g_root.callback = helper;
    g_root.color = GREEN;
    g_pair.a = (int)f.a;
    g_matrix[1][2] = 9;
    return add(arr[0], helper(v.i, &g_root)) + (int)scale(2.0, 3, &g_root) + g_counter;
}
