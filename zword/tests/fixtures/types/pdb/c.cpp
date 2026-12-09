// zword PDB fixture: freestanding C++, no headers.
struct Base {
    int id;
    virtual int get() { return id; }
};

struct Other {
    double weight;
};

class Derived : public Base, public Other {
public:
    int extra;
    static int instances;
    char tag[4];
    int get() override { return id + extra; }
    int twice(int k) const { return extra * k; }
    struct Inner { short s; } inner;
    enum class Mode : unsigned char { Off = 0, On = 1 } mode;
};

int Derived::instances = 0;

namespace ns {
    struct Point { float x, y; };
    Point g_origin = {1.0f, 2.0f};
    int length(const Point &p, Point *&out, Point &&tmp) {
        out = 0;
        return (int)(p.x + tmp.y);
    }
}

Derived g_derived;
extern "C" int _fltused = 0;

int use(Derived *d, int n) {
    int r = d->twice(n);
    ns::Point q = {3.0f, 4.0f};
    ns::Point *o;
    return r + ns::length(q, o, ns::Point{5.0f, 6.0f}) + d->get();
}

extern "C" int main() {
    Derived d;
    d.id = 1;
    d.extra = 2;
    return use(&d, 3) + Derived::instances;
}
