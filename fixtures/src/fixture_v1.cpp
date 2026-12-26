// Clean-room Win64 PE32+ test fixture v1 (zero external/CRT dependencies).
// Exercises MSVC x64 RTTI (signature=1), multiple inheritance with primary &
// secondary vtables, secondary-base `this`-adjusting thunks, pure-virtual
// (_purecall) slots, non-inlined constructors writing vtables via RIP-rel lea,
// virtual dispatch calls, direct call chains, musttail jumps, global callback
// table + address-taken callback registration + indirect call reg, IAT calls,
// and ASCII + UTF-16LE string xrefs.

#include <stddef.h>
#include <stdint.h>

extern "C" {
__declspec(dllimport) int host_trace_sink(int code);
__declspec(dllimport) void* host_alloc(unsigned long long bytes);
}

inline void* operator new(size_t, void* p) noexcept { return p; }

// Distinct read-only string anchors (ASCII and UTF-16LE).
static const char kAnchorAlpha[] = "CALLSCOPE_ANCHOR_ALPHA";
static const char16_t kWideBeta[] = u"CALLSCOPE_WIDE_BETA";

// Volatile sinks prevent dead-store elimination of string/data references.
extern "C" {
volatile const char* g_str_sink = nullptr;
volatile const char16_t* g_wstr_sink = nullptr;
volatile int g_side_effect = 0;
}

// ---------------------------------------------------------------------------
// MSVC x64 RTTI & Multiple Inheritance Hierarchy
// ---------------------------------------------------------------------------

class BaseA {
public:
    int m_a;

    __declspec(noinline) BaseA() : m_a(0x1111) {}

    // Slot 0
    __declspec(noinline) virtual int tick(int x);
    // Slot 1
    __declspec(noinline) virtual const char* tag();
    // Slot 2 (shifts to Slot 3 in fixture_v2!)
    __declspec(noinline) virtual int compute(int x, int y);
    // Slot 3 (shared with BaseB::render -> produces real WBA adjustor thunk!)
    __declspec(noinline) virtual int render(int mode);
    // Slot 4 & Slot 5: pure virtuals -> emit shared _purecall entries in BaseA vtable
    virtual int pure_step(int x) = 0;
    virtual int pure_aux(int x) = 0;
};

__declspec(noinline) int BaseA::tick(int x) {
    return m_a + x * 2 + 1;
}

__declspec(noinline) const char* BaseA::tag() {
    return "BaseA_Tag";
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

    // Slot 0 (secondary vtable slot 0 in Derived & LeafDerived -> WBA adjustor thunk!)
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

    // Inline into make_derived so make_derived directly emits `lea reg, [rip+vtable]`
    // stores for both primary (BaseA) and secondary (BaseB) vtables.
    Derived() : BaseA(), BaseB(), m_d(0x3333) {}

    __declspec(noinline) int tick(int x) override {
        volatile int s = m_a + m_b + m_d;
        return s + x * 4 + 0x515;
    }

    __declspec(noinline) const char* tag() override {
        return "Derived_Tag";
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

    // Inline into make_leaf so make_leaf directly emits `lea reg, [rip+vtable]`
    // stores for LeafDerived's primary and secondary vtables.
    LeafDerived() : Derived(), m_leaf(0x4444) {}

    // Overrides compute and render; inherits tick, tag, pure_step, pure_aux, aux.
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
// Exported C API: Constructors, Virtual Dispatch, Call Chain, Tail Call,
// Callbacks, IAT Bridge
// ---------------------------------------------------------------------------

typedef int (*CallbackFn)(int, int);

extern "C" {

int __stdcall DllMain(void*, unsigned int, void*) {
    return 1;
}

__declspec(noinline) Derived* make_derived(void* buf) {
    return new (buf) Derived();
}

__declspec(noinline) LeafDerived* make_leaf(void* buf) {
    return new (buf) LeafDerived();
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

// Local ctor -> BaseA* virtual call propagation target for vcall-map.
__declspec(noinline) int dispatch_local_leaf(void* buf, int x) {
    LeafDerived* obj = make_leaf(buf);
    BaseA* volatile opaque_a = obj;
    BaseA* a = opaque_a;
    return a->compute(x, 5) + a->tick(x);
}

// Direct call chain: entry_alpha -> mid_beta -> leaf_gamma
// All three functions keep state across their calls so they emit real
// non-leaf Win64 prologues (.pdata/.xdata) and direct `call rel32` edges.

__declspec(noinline) int leaf_gamma(int x) {
    int saved = (x * 3) + 0x27182818;
    int sink = host_trace_sink(x ^ 0x13579BDF);
    g_side_effect = saved ^ sink;
    return saved + sink + 0x37;
}

__declspec(noinline) int mid_beta(int x) {
    g_wstr_sink = kWideBeta;
    int saved = (x * 7) ^ 0x2468ACE0;
    int sub = leaf_gamma(x * 3 + 5);
    return sub + saved + 19;
}

__declspec(noinline) int entry_alpha(int x) {
    g_str_sink = kAnchorAlpha;
    int saved = (x * 5) + 0x11223344;
    int sub = mid_beta(x + 1);
    return (sub ^ 0x5A5A) + saved;
}

// Real tail call: tail_caller -> tail_target via sibling `jmp rel32`.

__declspec(noinline) int tail_target(int x, int y) {
    volatile int acc = (x ^ 0x31415927) + (y * 13);
    return acc ^ 0x9E3779B9;
}

__declspec(noinline) int tail_caller(int x, int y) {
    __attribute__((musttail)) return tail_target(x + 2, y ^ 0x13);
}

// Global callback table (DIR64 relocs), address-taken registration (lea [rip+fn]),
// and indirect call (call reg).

__declspec(noinline) int callback_add(int a, int b) {
    volatile int acc = (a + b) ^ 0x10203040;
    return acc + 0x11;
}

__declspec(noinline) int callback_mul(int a, int b) {
    volatile int acc = (a * b) + 0x50607080;
    return acc ^ 0x22;
}

CallbackFn g_callback_table[4] = {
    &callback_add,
    &callback_mul,
    nullptr,
    nullptr,
};

__declspec(noinline) void register_callback(int slot, int mode) {
    int idx = slot & 3;
    CallbackFn fn = (mode & 1) ? &callback_mul : &callback_add;
    g_callback_table[idx] = fn;
}

__declspec(noinline) int invoke_callback(int slot, int a, int b) {
    CallbackFn fn = g_callback_table[slot & 3];
    if (!fn) {
        return -1;
    }
    int r = fn(a, b);
    return r + 0x19;
}

// IAT bridge calling both imported functions from synthetic_host.dll.
__declspec(noinline) int call_host_bridge(int x) {
    void* p = host_alloc(64);
    int h = host_trace_sink(x + (p ? 1 : 0));
    return h ^ 0x4242;
}

}  // extern "C"
