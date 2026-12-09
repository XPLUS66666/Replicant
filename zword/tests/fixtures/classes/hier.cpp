// Known C++ hierarchies for zword's class recovery proof (batch 10, cpp).
// Freestanding: no standard library headers, so the same source builds as
// ELF (g++, clang++), PE with MSVC RTTI (clang-cl ABI, lld-link) and PE
// with Itanium RTTI (MinGW g++), and Mach-O (clang, ld64.lld).
//
// Hierarchy (expected):
//   Shape (abstract: area = 0, name, ~Shape)
//     Circle : Shape                     single
//     Square : Shape                     single
//     Box<int> : Shape, Box<double> : Shape   templates
//   Named, Printable; Widget : Named, Printable   multiple
//   Base; Left : virtual Base; Right : virtual Base; Diamond : Left, Right  virtual
//   Animal (6 virtuals); Dog : Animal (overrides speak, describe)

#define NOINLINE __attribute__((noinline))

#if defined(ZW_FREESTANDING)
typedef decltype(sizeof(0)) zw_size;
static unsigned char zw_heap[1 << 16];
static zw_size zw_used;
void *operator new(zw_size n) {
    void *p = zw_heap + zw_used;
    zw_used += (n + 15) & ~(zw_size)15;
    return p;
}
void operator delete(void *) noexcept {}
void operator delete(void *, zw_size) noexcept {}
#if defined(_MSC_VER) || defined(_WIN32)
extern "C" int _purecall() { return 0; }
#else
extern "C" void __cxa_pure_virtual() {}
#endif
#endif

struct Shape {
    virtual ~Shape() {}
    virtual int area() const = 0;
    virtual const char *name() const { return "shape"; }
};

struct Circle : Shape {
    int r;
    explicit Circle(int r) : r(r) {}
    int area() const override { return 3 * r * r; }
    const char *name() const override { return "circle"; }
};

struct Square : Shape {
    int s;
    explicit Square(int s) : s(s) {}
    int area() const override { return s * s; }
};

template <typename T> struct Box : Shape {
    T v;
    explicit Box(T v) : v(v) {}
    int area() const override { return (int)(v * 2); }
    const char *name() const override { return "box"; }
};

struct Named {
    virtual const char *label() const { return "named"; }
    int id = 1;
};

struct Printable {
    virtual int print() const { return 7; }
    int width = 2;
};

struct Widget : Named, Printable {
    const char *label() const override { return "widget"; }
    int print() const override { return 9; }
};

struct Base {
    virtual int f() const { return 1; }
    int x = 3;
};
struct Left : virtual Base {
    int f() const override { return 2; }
    int l = 4;
};
struct Right : virtual Base {
    int r = 5;
};
struct Diamond : Left, Right {
    int f() const override { return 6; }
    int d = 7;
};

struct Animal {
    virtual int speak() const { return 1; }
    virtual int eat(int n) const { return n; }
    virtual int sleep() const { return 3; }
    virtual int move(int d) const { return d * 2; }
    virtual int size() const { return 5; }
    virtual int describe(int k) const { return k + 6; }
    virtual ~Animal() {}
};
struct Dog : Animal {
    int speak() const override { return 11; }
    int describe(int k) const override { return k + 66; }
};

NOINLINE int use_shape(const Shape *s) { return s->area() + s->name()[0]; }
NOINLINE int use_named(const Named *n) { return n->label()[0]; }
NOINLINE int use_printable(const Printable *p) { return p->print(); }
NOINLINE int use_base(const Base *b) { return b->f(); }
NOINLINE int use_animal(const Animal *a) { return a->describe(4) + a->speak(); }
NOINLINE void drop(Shape *s) { delete s; }

NOINLINE int make_and_use_dog(int k) {
    Dog *d = new Dog();
    int v = d->describe(k);
    return v + d->size();
}

int run_all(int seed) {
    Shape *shapes[4] = {new Circle(seed), new Square(seed + 1), new Box<int>(seed + 2),
                        new Box<double>(seed + 3.5)};
    int total = 0;
    for (int i = 0; i < 4; i++) total += use_shape(shapes[i]);
    Widget *w = new Widget();
    total += use_named(w) + use_printable(w);
    Diamond *d = new Diamond();
    total += use_base(d) + use_base(new Left()) + use_base(new Right());
    Animal *a = new Animal();
    total += use_animal(a) + use_animal(new Dog());
    total += make_and_use_dog(seed);
    for (int i = 0; i < 4; i++) drop(shapes[i]);
    return total;
}

#if defined(ZW_FREESTANDING)
extern "C" int zw_entry() { return run_all(3); }
#else
int main(int argc, char **) { return run_all(argc) & 0xff; }
#endif
