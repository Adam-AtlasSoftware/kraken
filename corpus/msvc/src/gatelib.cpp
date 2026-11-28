// A DLL with exports, linked at the same preferred base as the programs that load it, so the
// Windows loader always relocates it: its base relocations are applied on every run, which makes
// a patch over a relocated slot (or a patch that needs a new one) show its effect.
#include <windows.h>

static int g_flag; // set when the DLL is loaded
static volatile int g_seven = 7;
static const char *const kTiers[] = {"tier: basic", "tier: pro"};

class Counter {
public:
  virtual ~Counter() {}
  virtual int next() { return ++n_; }

private:
  int n_ = 0;
};

static Counter *g_counter;

extern "C" {

// Reads a global: on x86 through an absolute, relocated address (`mov eax, [g_flag]`).
__declspec(dllexport) __declspec(noinline) int gl_flag(void) { return g_flag; }

// Picks a string from a table of absolute pointers (relocated on both architectures).
__declspec(dllexport) __declspec(noinline) const char *gl_tier(int i) { return kTiers[i & 1]; }

// A constant to replace with a read of g_seven through an absolute address on x86.
__declspec(dllexport) __declspec(noinline) int gl_count(void) { return 3; }

// The same license-style check as gate.exe.
__declspec(dllexport) __declspec(noinline) int gl_check(const char *key) {
  unsigned h = 2166136261u;
  for (; *key; ++key)
    h = (h ^ (unsigned char)*key) * 16777619u;
  return h == 0x1234abcdu;
}

// stdcall on x86: the callee pops its arguments (`ret 8`).
__declspec(dllexport) __declspec(noinline) int __stdcall gl_sum(int a, int b) {
  return a + b + g_seven - 7;
}

// A virtual call through an object made in DllMain.
__declspec(dllexport) __declspec(noinline) int gl_tick(void) {
  return g_counter ? g_counter->next() : -1;
}

} // extern "C"

BOOL WINAPI DllMain(HINSTANCE, DWORD reason, LPVOID) {
  if (reason == DLL_PROCESS_ATTACH) {
    g_flag = 1;
    g_counter = new Counter();
  }
  return TRUE;
}
