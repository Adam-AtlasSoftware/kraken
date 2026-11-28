// The functions gate.cpp calls, in their own translation unit so the compiler cannot fold their
// results into main: every line main prints can be changed by patching one of these.
#include <stdio.h>

extern "C" {

// A license-style check: FNV-1a of the key compared with a value no short key reaches.
__declspec(noinline) int check_license(const char *key) {
  unsigned h = 2166136261u;
  for (; *key; ++key)
    h = (h ^ (unsigned char)*key) * 16777619u;
  return h == 0x1234abcdu;
}

// A constant to change in place (patch_constant).
__declspec(noinline) int item_limit(void) { return 3; }

// A function to replace with longer code than it holds (patch_cave).
__declspec(noinline) int level(void) { return 4; }

// A function to rewrite with assembly (patch_asm).
__declspec(noinline) int bonus(void) { return 7; }

// The days left on a trial: negative, so report_expiry takes the "expired" branch.
__declspec(noinline) int days_left(void) { return -1; }

// A branch to force (patch_branch). The two sides call different functions so the compiler
// keeps a conditional jump rather than a conditional move.
__declspec(noinline) void report_expiry(int days) {
  if (days > 0)
    puts("expiry: active");
  else
    printf("expiry: expired (%d)\n", days);
}

__declspec(noinline) void show_nag(void) { puts("nag: please register"); }

// A call to remove (patch_nop on the call to show_nag).
__declspec(noinline) void startup(void) {
  show_nag();
  puts("startup: done");
}

// A string to rewrite (patch_string).
__declspec(noinline) const char *mode_text(void) { return "mode: trial"; }

// A string patched by file offset (patch_set with offset).
__declspec(noinline) const char *build_text(void) { return "build: A"; }

} // extern "C"
