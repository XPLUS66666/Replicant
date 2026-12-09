namespace geo {
  struct Point { int x, y; };
  class Shape { public: virtual ~Shape() {} virtual double area() const = 0; int id; static int count; };
  class Rect : public Shape { public: Point tl, br; double area() const override; };
  enum class Kind : unsigned char { A = 1, B = 250 };
  namespace detail { int helper(int v) { return v * 2; } }
}
namespace { struct Hidden { long h; }; Hidden hidden_obj; }
int geo::Shape::count = 0;
double geo::Rect::area() const { return double(br.x - tl.x) * (br.y - tl.y); }
struct Bits { bool flag : 1; unsigned mode : 3; long long big : 33; };
template <typename T> T maxof(T a, T b) { return a > b ? a : b; }
geo::Rect g_rect;
Bits g_bits;
int &ref_counter = geo::Shape::count;
decltype(nullptr) g_null = nullptr;
int geo::Point::*g_pm = &geo::Point::y;
int main() {
  geo::Rect r;
  r.tl = {1, 2};
  r.br = {5, 7};
  int &rr = r.tl.x;
  return (int)r.area() + maxof(3, 4) + (int)maxof(1.5, 2.5) + geo::detail::helper(1) + (int)geo::Kind::B + r.tl.*g_pm + rr + (int)hidden_obj.h + g_bits.mode;
}
