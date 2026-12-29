#include "arch.hpp"
#include "json_mini.hpp"

#include <chrono>
#include <cstdint>
#include <fstream>
#include <iostream>
#include <memory>
#include <sstream>
#include <string>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <psapi.h>
#else
#include <unistd.h>
#endif

namespace {

constexpr const char *kProtocolVersion = "callscope.decomp.v1";
constexpr const char *kVersionBanner = "callscope-decomp 0.1.10 (ghidra 12.2 / 8ca9077040cc)";

uint64_t current_pid() {
#ifdef _WIN32
    return static_cast<uint64_t>(GetCurrentProcessId());
#else
    return static_cast<uint64_t>(getpid());
#endif
}

uint64_t current_rss_bytes() {
#ifdef _WIN32
    PROCESS_MEMORY_COUNTERS pmc {};
    if (GetProcessMemoryInfo(GetCurrentProcess(), &pmc, sizeof(pmc))) {
        return static_cast<uint64_t>(pmc.WorkingSetSize);
    }
    return 0;
#else
    std::ifstream in("/proc/self/statm");
    uint64_t size = 0;
    uint64_t resident = 0;
    if (in >> size >> resident) {
        long page = sysconf(_SC_PAGESIZE);
        if (page > 0) {
            return resident * static_cast<uint64_t>(page);
        }
    }
    return 0;
#endif
}

void write_line(const std::string &json_line) {
    std::cout << json_line << '\n';
    std::cout.flush();
}

void write_error(uint64_t id, const std::string &msg) {
    std::ostringstream oss;
    oss << "{\"id\":" << id
        << ",\"ok\":false"
        << ",\"pid\":" << current_pid()
        << ",\"rss_bytes\":" << current_rss_bytes()
        << ",\"error\":" << callscope::json::quote(msg)
        << "}";
    write_line(oss.str());
}

void write_string_array(std::ostringstream &oss, const std::vector<std::string> &items) {
    oss << '[';
    for (size_t i = 0; i < items.size(); ++i) {
        if (i > 0) oss << ',';
        oss << callscope::json::quote(items[i]);
    }
    oss << ']';
}

void write_u32_array(std::ostringstream &oss, const std::vector<uint32_t> &items) {
    oss << '[';
    for (size_t i = 0; i < items.size(); ++i) {
        if (i > 0) oss << ',';
        oss << items[i];
    }
    oss << ']';
}

} // namespace

int main(int argc, char **argv) {
    std::string sleigh_dir;
    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        if (arg == "--version" || arg == "-V") {
            std::cout << kVersionBanner << '\n';
            return 0;
        }
        if (arg == "--sleigh-dir" && i + 1 < argc) {
            sleigh_dir = argv[++i];
            continue;
        }
        if (arg == "--help" || arg == "-h") {
            std::cout << "usage: callscope-decomp [--sleigh-dir <dir>] [--version]\n";
            return 0;
        }
        std::cerr << "unknown argument: " << arg << '\n';
        return 2;
    }

    ghidra::AttributeId::initialize();
    ghidra::ElementId::initialize();
    ghidra::CapabilityPoint::initializeAll();
    ghidra::ArchitectureCapability::sortCapabilities();

    if (!sleigh_dir.empty()) {
        ghidra::SleighArchitecture::specpaths.addDir2Path(sleigh_dir);
    }

    std::ostringstream arch_errs;
    std::unique_ptr<callscope::CallscopeArchitecture> arch;
    std::string line;

    while (std::getline(std::cin, line)) {
        if (line.empty()) {
            continue;
        }
        callscope::json::Value req;
        try {
            req = callscope::json::parse(line);
        } catch (const std::exception &e) {
            write_error(0, std::string("invalid JSON request: ") + e.what());
            continue;
        }

        uint64_t id = req.get_u64("id", 0);
        std::string cmd = req.get_string("cmd");

        try {
            if (cmd == "ping") {
                std::ostringstream oss;
                oss << "{\"id\":" << id
                    << ",\"ok\":true"
                    << ",\"protocol\":" << callscope::json::quote(kProtocolVersion)
                    << ",\"version\":" << callscope::json::quote(kVersionBanner)
                    << ",\"pid\":" << current_pid()
                    << ",\"rss_bytes\":" << current_rss_bytes()
                    << "}";
                write_line(oss.str());
            } else if (cmd == "init") {
                std::string pe_path = req.get_string("pe_path");
                std::string req_sleigh = req.get_string("sleigh_dir");
                if (!req_sleigh.empty()) {
                    ghidra::SleighArchitecture::specpaths.addDir2Path(req_sleigh);
                }
                if (pe_path.empty()) {
                    write_error(id, "init requires pe_path");
                    continue;
                }
                arch_errs.str("");
                arch_errs.clear();
                auto next_arch = std::make_unique<callscope::CallscopeArchitecture>(pe_path, &arch_errs);
                next_arch->initialize();
                arch = std::move(next_arch);

                std::ostringstream oss;
                oss << "{\"id\":" << id
                    << ",\"ok\":true"
                    << ",\"protocol\":" << callscope::json::quote(kProtocolVersion)
                    << ",\"image_base\":" << arch->imageBase()
                    << ",\"size_of_image\":" << arch->sizeOfImage()
                    << ",\"pid\":" << current_pid()
                    << ",\"rss_bytes\":" << current_rss_bytes()
                    << "}";
                write_line(oss.str());
            } else if (cmd == "register_symbols") {
                if (!arch) {
                    write_error(id, "worker not initialized");
                    continue;
                }
                uint64_t funcs_added = 0;
                uint64_t imports_added = 0;
                uint64_t data_added = 0;

                if (const auto *funcs = req.get("funcs"); funcs && funcs->kind == callscope::json::Value::Kind::Array) {
                    for (const auto &f : funcs->arr_val) {
                        uint64_t va = f.get_u64("va");
                        std::string name = f.get_string("name");
                        bool noreturn = f.get_bool("noreturn", false);
                        if (va != 0 && !name.empty()) {
                            arch->registerFunction(va, name, noreturn);
                            ++funcs_added;
                        }
                    }
                    arch->finishFunctionBatch();
                }
                if (const auto *imports = req.get("imports"); imports && imports->kind == callscope::json::Value::Kind::Array) {
                    for (const auto &imp : imports->arr_val) {
                        uint64_t iat_va = imp.get_u64("iat_va");
                        uint64_t ref_va = imp.get_u64("ref_va");
                        std::string name = imp.get_string("name");
                        if (iat_va != 0 && ref_va != 0 && !name.empty()) {
                            const bool noreturn = imp.get_bool("noreturn", false);
                            arch->registerImport(iat_va, ref_va, name, noreturn);
                            const auto *sites = imp.get("sites");
                            if (noreturn && sites && sites->kind == callscope::json::Value::Kind::Array) {
                                for (const auto &site : sites->arr_val) {
                                    arch->registerImportSite(site.get_u64("caller_va"),
                                                             site.get_u64("site_va"), ref_va);
                                }
                            }
                            ++imports_added;
                        }
                    }
                }
                if (const auto *data = req.get("data"); data && data->kind == callscope::json::Value::Kind::Array) {
                    for (const auto &d : data->arr_val) {
                        uint64_t va = d.get_u64("va");
                        std::string name = d.get_string("name");
                        uint32_t size = static_cast<uint32_t>(d.get_u64("size", 8));
                        bool readonly = d.get_bool("readonly", true);
                        if (va != 0 && !name.empty()) {
                            arch->registerDataSymbol(va, name, size, readonly);
                            ++data_added;
                        }
                    }
                }

                std::ostringstream oss;
                oss << "{\"id\":" << id
                    << ",\"ok\":true"
                    << ",\"funcs\":" << funcs_added
                    << ",\"imports\":" << imports_added
                    << ",\"data\":" << data_added
                    << ",\"pid\":" << current_pid()
                    << ",\"rss_bytes\":" << current_rss_bytes()
                    << "}";
                write_line(oss.str());
            } else if (cmd == "register_types") {
                if (!arch) {
                    write_error(id, "worker not initialized");
                    continue;
                }
                std::vector<std::string> warnings;
                arch->registerCDeclarations(req.get_string("c_decls"), warnings);
                std::ostringstream oss;
                oss << "{\"id\":" << id
                    << ",\"ok\":true"
                    << ",\"warnings\":";
                write_string_array(oss, warnings);
                oss << ",\"pid\":" << current_pid()
                    << ",\"rss_bytes\":" << current_rss_bytes()
                    << "}";
                write_line(oss.str());
            } else if (cmd == "decompile") {
                if (!arch) {
                    write_error(id, "worker not initialized");
                    continue;
                }
                uint64_t va = req.get_u64("va");
                std::string name = req.get_string("name");
                std::string c_decls = req.get_string("c_decls");
                std::string proto = req.get_string("proto");

                auto t0 = std::chrono::steady_clock::now();
                callscope::DecompileResult dr = arch->decompileFunction(va, name, c_decls, proto);
                auto elapsed_ms = static_cast<uint64_t>(
                    std::chrono::duration_cast<std::chrono::milliseconds>(
                        std::chrono::steady_clock::now() - t0)
                        .count());

                std::ostringstream oss;
                oss << "{\"id\":" << id
                    << ",\"ok\":" << (dr.ok ? "true" : "false")
                    << ",\"elapsed_ms\":" << elapsed_ms
                    << ",\"pid\":" << current_pid()
                    << ",\"rss_bytes\":" << current_rss_bytes();
                if (dr.ok) {
                    oss << ",\"c_code\":" << callscope::json::quote(dr.c_code)
                        << ",\"signature\":" << callscope::json::quote(dr.signature)
                        << ",\"param_count\":" << dr.param_count
                        << ",\"discovered_callees\":";
                    write_u32_array(oss, dr.discovered_callees);
                    oss << ",\"c_ranges\":[";
                    for (size_t i = 0; i < dr.c_ranges.size(); ++i) {
                        if (i > 0) oss << ',';
                        oss << "{\"start_rva\":" << dr.c_ranges[i].start_rva
                            << ",\"end_rva\":" << dr.c_ranges[i].end_rva << '}';
                    }
                    oss << ']';
                    oss << ",\"switch_tables\":[";
                    for (size_t i = 0; i < dr.switch_tables.size(); ++i) {
                        if (i > 0) oss << ',';
                        oss << "{\"site_rva\":" << dr.switch_tables[i].site_rva
                            << ",\"targets\":";
                        write_u32_array(oss, dr.switch_tables[i].targets);
                        oss << '}';
                    }
                    oss << ']';
                } else {
                    oss << ",\"error\":" << callscope::json::quote(dr.error);
                }
                oss << ",\"warnings\":";
                write_string_array(oss, dr.warnings);
                oss << '}';
                write_line(oss.str());
            } else if (cmd == "shutdown") {
                std::ostringstream oss;
                oss << "{\"id\":" << id
                    << ",\"ok\":true"
                    << ",\"pid\":" << current_pid()
                    << ",\"rss_bytes\":" << current_rss_bytes()
                    << "}";
                write_line(oss.str());
                break;
            } else {
                write_error(id, "unknown command: " + cmd);
            }
        } catch (const ghidra::LowlevelError &e) {
            write_error(id, e.explain);
        } catch (const std::exception &e) {
            write_error(id, e.what());
        }
    }

    return 0;
}
