// Clean-room synthetic host DLL used solely to generate a genuine Win64 PE32+
// Import Address Table (IAT) in fixture_v1.dll and fixture_v2.dll.

extern "C" {

int __stdcall DllMain(void*, unsigned int, void*) {
    return 1;
}

int host_trace_sink(int code) {
    return (code * 33) ^ 0x12345678;
}

void* host_alloc(unsigned long long bytes) {
    static unsigned char s_pool[256];
    return bytes <= sizeof(s_pool) ? static_cast<void*>(s_pool) : nullptr;
}

}  // extern "C"
