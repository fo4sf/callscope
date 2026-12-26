// Clean-room Win64 PE32+ evolved test fixture v2 (for cross-build relocator testing).
// Changes relative to fixture_v1.cpp:
//   1. Adds padding functions at the top & reorders definitions so EVERY RVA shifts.
//   2. Inserts `virtual int telemetry(int x)` into BaseA BEFORE `compute`, shifting
//      `compute` from vtable slot 2 -> slot 3 (+1) on BaseA, Derived, and LeafDerived.
//   3. Inlines `mid_beta` into `entry_alpha` (removing `mid_beta` as a standalone
//      function) to test INLINED_INTO_CALLERS.
//   4. Keeps `leaf_gamma`, `tail_target`, `callback_add`, `callback_mul`, `Derived`,
//      and `LeafDerived` structurally matchable!

#include <stddef.h>
#include <stdint.h>

extern "C" {
__declspec(dllimport) int host_trace_sink(int code);
__declspec(dllimport) void* host_alloc(unsigned long long bytes);
}

inline void* operator new(size_t, void* p) noexcept { return p; }

// Distinct read-only string anchors (same strings as v1 for Wave-1 anchor matching).
static const char kV2Banner[] = "CALLSCOPE_V2_PADDING_BANNER";
static const char kAnchorAlpha[] = "CALLSCOPE_ANCHOR_ALPHA";
static const char16_t kWideBeta[] = u"CALLSCOPE_WIDE_BETA";

extern "C" {
volatile const char* g_str_sink = nullptr;
volatile const char16_t* g_wstr_sink = nullptr;
volatile int g_side_effect = 0;
}

// ---------------------------------------------------------------------------
// Padding dummy functions placed first in .text so every single RVA shifts.
// ---------------------------------------------------------------------------
extern "C" {

__declspec(noinline) int v2_padding_alpha(int a, int b) {
    g_str_sink = kV2Banner;
    volatile int acc = (a * 17) ^ (b * 31) ^ 0x77771111;
    for (int i = 0; i < 4; ++i) {
        acc = (acc * 3) + (a ^ i) + 0x1010;
    }
    return acc + host_trace_sink(acc);
}

__declspec(noinline) int v2_padding_beta(int x) {
    volatile int acc = x ^ 0x88882222;
    acc = (acc + 0x55) * 9;
    return acc ^ (x << 3);
}

__declspec(noinline) int v2_padding_gamma(int x, int y) {
    volatile int acc = (x + y) ^ 0x99993333;
    return acc * 7 - y;
}

}  // extern "C"

// ---------------------------------------------------------------------------
// MSVC x64 RTTI & Multiple Inheritance Hierarchy (with +1 vtable slot shift!)
// ---------------------------------------------------------------------------

class BaseA {
public:
    int m_a;

    __declspec(noinline) BaseA() : m_a(0x1111) {}

    // Slot 0
    __declspec(noinline) virtual int tick(int x);
    // Slot 1
    __declspec(noinline) virtual const char* tag();
    // Slot 2: NEW in v2 -> shifts compute/render/pure_step/pure_aux by +1!
    __declspec(noinline) virtual int telemetry(int x);
    // Slot 3 (was Slot 2 in v1!)
    __declspec(noinline) virtual int compute(int x, int y);
    // Slot 4 (was Slot 3 in v1!)
    __declspec(noinline) virtual int render(int mode);
    // Slot 5 & Slot 6 (were Slots 4 & 5 in v1!)
    virtual int pure_step(int x) = 0;
    virtual int pure_aux(int x) = 0;
};

__declspec(noinline) int BaseA::tick(int x) {
    return m_a + x * 2 + 1;
}

__declspec(noinline) const char* BaseA::tag() {
    return "BaseA_Tag";
}

__declspec(noinline) int BaseA::telemetry(int x) {
    return (m_a * 19) ^ (x + 0x707);
}

__declspec(noinline) int BaseA::compute(int x, int y) {
    return (m_a + x * 3) ^ (y + 0x101);
}

__declspec(noinline) int BaseA::render(int mode) {
    return (m_a ^ mode) + 0x202;
}

class BaseB {
public:
    int m_b;

    __declspec(noinline) BaseB() : m_b(0x2222) {}

    // Slot 0 (secondary vtable slot 0 -> WBA adjustor thunk)
    __declspec(noinline) virtual int render(int mode);
    // Slot 1
    __declspec(noinline) virtual int aux(int k);
};

__declspec(noinline) int BaseB::render(int mode) {
    return (m_b ^ mode) + 0x303;
}

__declspec(noinline) int BaseB::aux(int k) {
    return m_b + k * 5 + 0x404;
}

class Derived : public BaseA, public BaseB {
public:
    int m_d;

    Derived() : BaseA(), BaseB(), m_d(0x3333) {}

    __declspec(noinline) int tick(int x) override {
        volatile int s = m_a + m_b + m_d;
        return s + x * 4 + 0x515;
    }

    __declspec(noinline) const char* tag() override {
        return "Derived_Tag";
    }

    __declspec(noinline) int telemetry(int x) override {
        volatile int s = m_a + m_d;
        return (s ^ 0x717) + x * 23;
    }

    __declspec(noinline) int compute(int x, int y) override {
        volatile int s = m_a ^ m_d;
        return (s + x * 7) + (y * 13) + 0x626;
    }

    __declspec(noinline) int render(int mode) override {
        volatile int acc = m_a + m_b + m_d;
        return (acc * 3) ^ (mode + 0x737);
    }

    __declspec(noinline) int pure_step(int x) override {
        volatile int s = m_d + x;
        return s * 3 + 0x848;
    }

    __declspec(noinline) int pure_aux(int x) override {
        volatile int s = m_a ^ x;
        return s + m_b + 0x959;
    }

    __declspec(noinline) int aux(int k) override {
        volatile int acc = m_d - m_a;
        return acc + m_b + k * 9 + 0xA6A;
    }
};

class LeafDerived : public Derived {
public:
    int m_leaf;

    LeafDerived() : Derived(), m_leaf(0x4444) {}

    __declspec(noinline) int compute(int x, int y) override {
        volatile int s = m_leaf + m_d + m_a;
        return (s * 5) + (x * 11) - y + 0xB7B;
    }

    __declspec(noinline) int render(int mode) override {
        volatile int s = m_leaf ^ m_a;
        return s + m_b + mode * 17 + 0xC8C;
    }
};

// ---------------------------------------------------------------------------
// Reordered exported C API functions + mid_beta INLINED into entry_alpha
// ---------------------------------------------------------------------------

typedef int (*CallbackFn)(int, int);

// mid_beta is force-inlined into entry_alpha in v2 (absent as standalone fn!).
__declspec(noinline) extern "C" int leaf_gamma(int x);

static __forceinline int mid_beta_inlined(int x) {
    g_wstr_sink = kWideBeta;
    int saved = (x * 7) ^ 0x2468ACE0;
    int sub = leaf_gamma(x * 3 + 5);
    return sub + saved + 19;
}

extern "C" {

int __stdcall DllMain(void*, unsigned int, void*) {
    return 1;
}

// Reordered relative to v1!
__declspec(noinline) int callback_mul(int a, int b) {
    volatile int acc = (a * b) + 0x50607080;
    return acc ^ 0x22;
}

__declspec(noinline) int callback_add(int a, int b) {
    volatile int acc = (a + b) ^ 0x10203040;
    return acc + 0x11;
}

unsigned long long g_v2_data_pad[8] = {
    0x1010101010101010ULL,
    0x2020202020202020ULL,
    0x3030303030303030ULL,
    0x4040404040404040ULL,
    0x5050505050505050ULL,
    0x6060606060606060ULL,
    0x7070707070707070ULL,
    0x8080808080808080ULL,
};

CallbackFn g_callback_table[4] = {
    &callback_add,
    &callback_mul,
    nullptr,
    nullptr,
};

__declspec(noinline) int invoke_callback(int slot, int a, int b) {
    CallbackFn fn = g_callback_table[slot & 3];
    if (!fn) {
        return -1;
    }
    int r = fn(a, b);
    return r + 0x19;
}

__declspec(noinline) void register_callback(int slot, int mode) {
    int idx = slot & 3;
    CallbackFn fn = (mode & 1) ? &callback_mul : &callback_add;
    g_callback_table[idx] = fn;
}

__declspec(noinline) int call_host_bridge(int x) {
    void* p = host_alloc(64);
    int h = host_trace_sink(x + (p ? 1 : 0));
    return h ^ 0x4242;
}

__declspec(noinline) int tail_target(int x, int y) {
    volatile int acc = (x ^ 0x31415927) + (y * 13);
    return acc ^ 0x9E3779B9;
}

__declspec(noinline) int tail_caller(int x, int y) {
    __attribute__((musttail)) return tail_target(x + 2, y ^ 0x13);
}

// leaf_gamma stays structurally identical to v1 (same constant, same IAT call,
// same frame structure), only shifted in RVA!
__declspec(noinline) int leaf_gamma(int x) {
    int saved = (x * 3) + 0x27182818;
    int sink = host_trace_sink(x ^ 0x13579BDF);
    g_side_effect = saved ^ sink;
    return saved + sink + 0x37;
}

// entry_alpha now directly embeds mid_beta_inlined (references kWideBeta +
// calls leaf_gamma directly, with no standalone mid_beta!).
__declspec(noinline) int entry_alpha(int x) {
    g_str_sink = kAnchorAlpha;
    int saved = (x * 5) + 0x11223344;
    int sub = mid_beta_inlined(x + 1);
    return (sub ^ 0x5A5A) + saved;
}

__declspec(noinline) LeafDerived* make_leaf(void* buf) {
    return new (buf) LeafDerived();
}

__declspec(noinline) Derived* make_derived(void* buf) {
    return new (buf) Derived();
}

__declspec(noinline) int v2_call_telemetry(BaseA* a, int x) {
    return a->telemetry(x);
}

__declspec(noinline) int dispatch_all(BaseA* a, BaseB* b, int x) {
    int r = a->tick(x);
    const char* t = a->tag();
    r += static_cast<unsigned char>(t[0]);
    r += a->compute(x, 7);
    r += b->render(x);
    r += b->aux(x);
    return r + host_trace_sink(r);
}

__declspec(noinline) int dispatch_local_leaf(void* buf, int x) {
    LeafDerived* obj = make_leaf(buf);
    BaseA* volatile opaque_a = obj;
    BaseA* a = opaque_a;
    return a->compute(x, 5) + a->tick(x);
}

}  // extern "C"
