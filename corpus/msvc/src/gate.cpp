// A small desktop-style program with what MSVC-built C++ programs carry: classes with virtual
// methods and RTTI, C++ exceptions, structured exception handling, stack cookies (/GS), Control
// Flow Guard (/guard:cf) and base relocations (/DYNAMICBASE). Every line it prints is
// deterministic, and most come from a function in gate_checks.cpp a patch can change.
#include <stdio.h>
#include <string.h>
#include <windows.h>
#include <typeinfo>

extern "C" {
int check_license(const char *key);
int item_limit(void);
int level(void);
int bonus(void);
int days_left(void);
void report_expiry(int days);
void startup(void);
const char *mode_text(void);
const char *build_text(void);
}

namespace shapes {

class Shape {
public:
  virtual ~Shape() {}
  virtual int area() const = 0;
  virtual const char *name() const = 0;
};

class Square : public Shape {
public:
  explicit Square(int side) : side_(side) {}
  int area() const override { return side_ * side_; }
  const char *name() const override { return "square"; }

private:
  int side_;
};

class Rect : public Shape {
public:
  Rect(int w, int h) : w_(w), h_(h) {}
  int area() const override { return w_ * h_; }
  const char *name() const override { return "rect"; }

private:
  int w_, h_;
};

} // namespace shapes

struct GateError {
  int code;
};

__declspec(noinline) static int may_throw(int v) {
  if (v > 5)
    throw GateError{v};
  return v;
}

__declspec(noinline) static void poke(volatile int *p) { *p = 1; }

// SEH: a write through a null pointer, caught by __except.
__declspec(noinline) static int seh_probe(volatile int *p) {
  __try {
    poke(p);
    return 0;
  } __except (GetExceptionCode() == EXCEPTION_ACCESS_VIOLATION ? EXCEPTION_EXECUTE_HANDLER
                                                                : EXCEPTION_CONTINUE_SEARCH) {
    return 1;
  }
}

// A stack buffer, so /GS puts a cookie in this frame.
__declspec(noinline) static int copy_len(const char *s) {
  char buf[64];
  strncpy(buf, s, sizeof buf - 1);
  buf[sizeof buf - 1] = 0;
  return (int)strlen(buf);
}

static shapes::Shape *make_shape(int kind) {
  if (kind == 0)
    return new shapes::Square(4);
  return new shapes::Rect(2, 5);
}

int main(int argc, char **argv) {
  const char *key = argc > 1 ? argv[1] : "TRIAL-0000";
  puts(check_license(key) ? "license: ok" : "license: denied");
  puts(mode_text());
  printf("limit: %d\n", item_limit());
  printf("level: %d\n", level());
  printf("bonus: %d\n", bonus());
  report_expiry(days_left());
  startup();
  puts(build_text());

  int total = 0;
  for (int k = 0; k < 2; ++k) {
    shapes::Shape *s = make_shape(argc > 5 ? 1 - k : k);
    const char *kind = dynamic_cast<shapes::Square *>(s) ? "square" : typeid(*s).name();
    (void)kind;
    total += s->area();
    delete s;
  }
  printf("shapes: %d\n", total);

  try {
    may_throw(argc + 6);
    puts("caught: none");
  } catch (const GateError &e) {
    printf("caught: %d\n", e.code - argc);
  }
  printf("seh: %d\n", seh_probe((volatile int *)(argc > 7 ? &total : nullptr)));
  printf("gs: %d\n", copy_len("stack cookie"));
  return 0;
}
