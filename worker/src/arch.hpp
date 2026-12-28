#pragma once

#include "pe_loadimage.hpp"
#include "sleigh_arch.hh"

#include <cstdint>
#include <map>
#include <ostream>
#include <string>
#include <vector>

namespace callscope {

struct SwitchTableResult {
    uint32_t site_rva = 0;
    std::vector<uint32_t> targets;
};

struct CodeRange {
    uint32_t start_rva;
    uint32_t end_rva; // exclusive
};

struct DecompileResult {
    bool ok = false;
    std::string c_code;
    std::string signature;
    int param_count = 0;
    std::vector<uint32_t> discovered_callees;
    std::vector<CodeRange> c_ranges;
    std::vector<SwitchTableResult> switch_tables;
    std::vector<std::string> warnings;
    std::string error;
};

/// Minimal Win64 SleighArchitecture backed by PeMemoryLoadImage (zero Java, zero BFD).
class CallscopeArchitecture : public ghidra::SleighArchitecture {
public:
    CallscopeArchitecture(const std::string &pe_path, std::ostream *estream);
    ~CallscopeArchitecture() override = default;

    void initialize();

    uint64_t imageBase() const;
    uint64_t sizeOfImage() const;

    void registerFunction(uint64_t va, const std::string &name, bool is_noreturn);
    void finishFunctionBatch();
    void registerImport(uint64_t iat_va, uint64_t synthetic_ref_va, const std::string &name,
                        bool is_noreturn);
    void registerImportSite(uint64_t caller, uint64_t site, uint64_t ref);
    void registerDataSymbol(uint64_t va, const std::string &name, uint32_t size, bool is_readonly);
    void registerCDeclarations(const std::string &c_decls, std::vector<std::string> &warnings);

    DecompileResult decompileFunction(
        uint64_t va,
        const std::string &name,
        const std::string &c_decls,
        const std::string &proto_str);

    void printWarning(const std::string &message) const override;

protected:
    ghidra::Scope *buildDatabase(ghidra::DocumentStorage &store) override;
    void buildLoader(ghidra::DocumentStorage &store) override;
    void resolveArchitecture() override;
    void postSpecFile() override;

private:
    std::map<ghidra::Scope *, ghidra::RangeList> pending_ranges_;
    std::map<uint64_t, std::map<uint64_t, uint64_t>> import_sites_;
    PeMemoryLoadImage *pe_loader_ = nullptr; // owned by Architecture::loader
    mutable std::vector<std::string> warnings_;
};

} // namespace callscope
