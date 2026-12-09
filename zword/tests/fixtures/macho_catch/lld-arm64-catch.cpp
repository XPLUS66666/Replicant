// A catch handler and a cleanup that each make one call nothing else makes.
// Built without headers or a standard library; see README.md.
volatile int sink;

extern "C" {
__attribute__((noinline)) int may_throw(int x) {
  if (x > 3) throw x;
  return x;
}
// Called only from the catch handlers of `guarded` and `both`.
__attribute__((noinline)) void only_from_catch(int value) { sink = value; }
// Called only from the destructor that the cleanups run.
__attribute__((noinline)) void only_from_cleanup(int value) { sink = value; }
}

struct Guard {
  int value;
  __attribute__((noinline)) ~Guard() { only_from_cleanup(value); }
};

extern "C" {
int guarded(int x) {
  try {
    return may_throw(x);
  } catch (int caught) {
    only_from_catch(caught);
    return -1;
  }
}

int cleaned(int x) {
  Guard guard{x};
  return may_throw(x) + 1;
}

int both(int x) {
  Guard guard{x};
  try {
    return may_throw(x) + 2;
  } catch (int caught) {
    only_from_catch(caught + 1);
    return -2;
  }
}
}

int main(int argc, char **) { return guarded(argc) + cleaned(argc) + both(argc); }
