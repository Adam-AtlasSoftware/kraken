// Loads gatelib.dll through its import library and prints what its exports return.
#include <stdio.h>

extern "C" {
__declspec(dllimport) int gl_flag(void);
__declspec(dllimport) const char *gl_tier(int i);
__declspec(dllimport) int gl_count(void);
__declspec(dllimport) int gl_check(const char *key);
__declspec(dllimport) int __stdcall gl_sum(int a, int b);
__declspec(dllimport) int gl_tick(void);
}

int main(int argc, char **argv) {
  const char *key = argc > 1 ? argv[1] : "TRIAL-0000";
  printf("flag: %d\n", gl_flag());
  puts(gl_tier(0));
  printf("count: %d\n", gl_count());
  puts(gl_check(key) ? "check: ok" : "check: denied");
  printf("sum: %d\n", gl_sum(2, 3));
  int t = gl_tick();
  t = gl_tick();
  printf("tick: %d\n", t);
  return 0;
}
