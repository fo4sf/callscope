#include "arch.hpp"

#include "comment.hh"
#include "grammar.hh"
#include "jumptable.hh"
#include "printc.hh"

#include <algorithm>
#include <cctype>
#include <memory>
#include <set>
#include <sstream>
#include <stdexcept>
#include <typeinfo>

namespace callscope {
namespace {

std::string sanitize_symbol_name(const std::string &raw, const std::string &fallback) {
    std::string out;
    out.reserve(raw.size());
    for (size_t i = 0; i < raw.size(); ++i) {
        unsigned char ch = static_cast<unsigned char>(raw[i]);
        if (std::isalnum(ch) || ch == '_' || ch == '$') {
            out.push_back(static_cast<char>(ch));
        } else if (ch == ':' && i + 1 < raw.size() && raw[i + 1] == ':') {
            out.append("::");
            ++i;
        } else if (!out.empty() && out.back() != '_') {
            out.push_back('_');
        }
    }
    // Strip leading/trailing colons or underscores if degenerate.
    while (!out.empty() && (out.front() == ':' || out.front() == ' ')) {
        out.erase(out.begin());
    }
    while (!out.empty() && out.back() == ':') {
        out.pop_back();
    }
    if (out.empty()) {
        return fallback;
    }
    return out;
}

std::string hex_default_name(uint64_t va) {
    std::ostringstream oss;
    oss << "FUN_" << std::hex << va;
    return oss.str();
}

// Scope::clearUnlocked would discard explicitly registered, name-locked data.
// Journal just the plain data symbols added by analysis, including those in
// child namespaces. No per-request walk over the registered function table.
class WorkerScope final : public ghidra::ScopeInternal {
    WorkerScope &root_;
    // Ghidra uses a function symbol's ID as its local scope's database key.
    // Its default packs only 16 bits of the namespace ID above a per-scope
    // 40-bit counter. Allocate functions from one sequence on the root, high
    // in the counter field and still in Ghidra's internal symbol ID range.
    ghidra::uint8 nextFunctionId_ = ghidra::Symbol::ID_BASE + (ghidra::uint8{1} << 39);
    bool recording_ = false;
    std::set<ghidra::Symbol *> added_;

    ghidra::Scope *buildSubScope(ghidra::uint8 id, const std::string &name) override {
        return new WorkerScope(id, name, glb, &root_);
    }

    void addSymbolInternal(ghidra::Symbol *sym) override {
        if (sym->getId() == 0 && dynamic_cast<ghidra::FunctionSymbol *>(sym)) {
            // Includes imports and temporary targets. Namespace scopes share
            // the same database, so skip any key they already occupy.
            auto &id = root_.nextFunctionId_;
            while (glb->symboltab->resolveScope(id) != nullptr) ++id;
            setSymbolId(sym, id++);
        }
        ScopeInternal::addSymbolInternal(sym);
        if (root_.recording_ && typeid(*sym) == typeid(ghidra::Symbol)) {
            root_.added_.insert(sym);
        }
    }

    void removeSymbol(ghidra::Symbol *sym) override {
        root_.added_.erase(sym);
        ScopeInternal::removeSymbol(sym);
    }

public:
    WorkerScope(ghidra::uint8 id, const std::string &name, ghidra::Architecture *arch,
                WorkerScope *root = nullptr)
        : ScopeInternal(id, name, arch), root_(root ? *root : *this) {}

    using Scope::getRangeTree;
    void startAnalysis() { recording_ = true; }
    void restore() {
        recording_ = false;
        while (!added_.empty()) {
            auto *sym = *added_.begin();
            sym->getScope()->removeSymbol(sym);
        }
    }
};

// A target missing from register_symbols gets a temporary function. Keeping
// it would make later callers depend on which targets ran on this worker.
struct RequestEntry {
    ghidra::Database *db;
    ghidra::Address addr;
    ghidra::FunctionSymbol *created = nullptr;
    bool added_range = false;

    ~RequestEntry() {
        if (!created) return;
        auto *scope = created->getScope();
        scope->removeSymbol(created); // also releases this target's Funcdata
        if (added_range) db->removeRange(scope, addr.getSpace(), addr.getOffset(), addr.getOffset());
    }
};

// Database::findCreateScope accepts an occupied ID without checking its
// owner. Resolve each sanitized component separately so we cannot even
// create a child under a function-local scope. Keep Ghidra's hash routine.
ghidra::Scope *symbolNamespace(ghidra::Database *db, const std::string &name,
                               std::string &basename) {
    auto *scope = db->getGlobalScope();
    const std::string delim = scope->getArch()->getScopeDelimiter();
    size_t start = 0;
    while (!delim.empty()) {
        const size_t end = name.find(delim, start);
        if (end == std::string::npos) break;
        const auto part = name.substr(start, end - start);
        auto *child = db->findCreateScopeFromSymbolName(part + delim, basename, scope);
        if (!child || child->getFunction() || child->getParent() != scope || child->getName() != part) {
            // LowlevelError is recoverable in the bulk registration paths.
            // An identity mismatch must instead reject the entire request.
            throw std::runtime_error("namespace ID already owned by a different scope: " + part);
        }
        scope = child;
        start = end + delim.size();
    }
    basename = name.substr(start);
    return scope;
}

// Database::addRange rebuilds the scope's entire resolver map. Batch the
// entry points per namespace when registering a large symbol overlay.
ghidra::Funcdata *findOrAddFunction(ghidra::Database *symbols, const ghidra::Address &addr,
                                    const std::string &name,
                                    std::map<ghidra::Scope *, ghidra::RangeList> *batch,
                                    RequestEntry *request = nullptr) {
    ghidra::Scope *glob = symbols->getGlobalScope();
    if (auto *fd = glob->queryFunction(addr)) {
        return fd;
    }
    std::string basename;
    ghidra::Scope *scope = symbolNamespace(symbols, name, basename);
    if (scope == nullptr || basename.empty()) {
        scope = glob;
        basename = name;
    }
    if (auto *fd = scope->findFunction(addr)) {
        return fd;
    }
    auto *symbol = scope->addFunction(addr, basename);
    if (request) request->created = symbol;
    if (symbol && scope != glob) {
        const auto va = addr.getOffset();
        auto *ns = dynamic_cast<WorkerScope *>(scope);
        if (batch && ns) {
            // A later registration must retain earlier functions and data.
            auto it = batch->try_emplace(scope, ns->getRangeTree()).first;
            it->second.insertRange(addr.getSpace(), va, va);
        } else if (!scope->inScope(addr, 1, ghidra::Address())) {
            symbols->addRange(scope, addr.getSpace(), va, va);
            if (request) request->added_range = true;
        }
    }
    return symbol ? symbol->getFunction() : nullptr;
}

// BlockBasic::getStart/getStop span holes when Ghidra merges a tail jump
// with its destination. The public encoding exposes every original interval.
std::vector<CodeRange> analyzedRanges(ghidra::Funcdata *fd, CallscopeArchitecture &arch) {
    const auto &blocks = fd->getBasicBlocks();
    if (blocks.getSize() == 0) return {};
    std::stringstream packed;
    ghidra::PackedEncode encoder(packed);
    for (ghidra::int4 i = 0; i < blocks.getSize(); ++i) {
        static_cast<const ghidra::BlockBasic *>(blocks.getBlock(i))->encodeBody(encoder);
    }
    ghidra::PackedDecode decoder(&arch);
    decoder.ingestStream(packed);
    const uint64_t base = arch.imageBase();
    const uint64_t limit = base + arch.sizeOfImage();
    ghidra::RangeList bytes;
    while (decoder.peekElement()) {
        ghidra::RangeList cover;
        cover.decode(decoder);
        for (const auto &range : cover) {
            if (range.getSpace() != arch.getDefaultCodeSpace() ||
                range.getFirst() < base || range.getLast() >= limit) {
                arch.printWarning("partial block coverage: range outside code image");
                continue;
            }
            // FlowInfo::splitBasic records the last instruction's start.
            const auto len = arch.translate->instructionLength(range.getLastAddr());
            if (len <= 0 || static_cast<uint64_t>(len) > limit - range.getLast()) {
                arch.printWarning("partial block coverage: invalid final instruction");
                continue;
            }
            bytes.insertRange(range.getSpace(), range.getFirst(), range.getLast() + len - 1);
        }
    }
    std::vector<CodeRange> result;
    for (const auto &range : bytes) {
        result.push_back({static_cast<uint32_t>(range.getFirst() - base),
                          static_cast<uint32_t>(range.getLast() - base + 1)});
    }
    return result;
}

} // namespace

CallscopeArchitecture::CallscopeArchitecture(const std::string &pe_path, std::ostream *estream)
    : ghidra::SleighArchitecture(pe_path, "x86:LE:64:default:windows", estream) {}

void CallscopeArchitecture::initialize() {
    ghidra::DocumentStorage store;
    init(store);
}

ghidra::Scope *CallscopeArchitecture::buildDatabase(ghidra::DocumentStorage &) {
    symboltab = new ghidra::Database(this, true);
    auto *global = new WorkerScope(0, "", this);
    symboltab->attachScope(global, nullptr);
    return global;
}

uint64_t CallscopeArchitecture::imageBase() const {
    return pe_loader_ ? pe_loader_->imageBase() : 0;
}

uint64_t CallscopeArchitecture::sizeOfImage() const {
    return pe_loader_ ? pe_loader_->sizeOfImage() : 0;
}

void CallscopeArchitecture::printWarning(const std::string &message) const {
    warnings_.push_back(message);
}

void CallscopeArchitecture::buildLoader(ghidra::DocumentStorage & /*store*/) {
    collectSpecFiles(*errorstream);
    std::unique_ptr<PeMemoryLoadImage> ldr(new PeMemoryLoadImage(getFilename()));
    ldr->open();
    pe_loader_ = ldr.get();
    loader = ldr.release();
}

void CallscopeArchitecture::resolveArchitecture() {
    archid = "x86:LE:64:default:windows";
    ghidra::SleighArchitecture::resolveArchitecture();
}

void CallscopeArchitecture::postSpecFile() {
    ghidra::SleighArchitecture::postSpecFile();
    if (pe_loader_ != nullptr) {
        pe_loader_->attachToSpace(getDefaultCodeSpace());
    }
    if (auto *pc = dynamic_cast<ghidra::PrintC *>(print)) {
        pc->setCStyleComments();
        pc->setFlat(false);
    }
    allacts.setCurrent("decompile");
}

void CallscopeArchitecture::registerFunction(uint64_t va, const std::string &name, bool is_noreturn) {
    ghidra::AddrSpace *spc = getDefaultCodeSpace();
    ghidra::Address addr(spc, va);
    std::string clean_name = sanitize_symbol_name(name, hex_default_name(va));
    ghidra::Funcdata *fd;
    try {
        fd = findOrAddFunction(symboltab, addr, clean_name, &pending_ranges_);
    } catch (const ghidra::LowlevelError &e) {
        warnings_.push_back(std::string("registerFunction failed for ") + clean_name + ": " + e.explain);
        return;
    }
    if (fd != nullptr && is_noreturn) {
        fd->getFuncProto().setNoReturn(true);
    }
}

void CallscopeArchitecture::finishFunctionBatch() {
    for (const auto &item : pending_ranges_) {
        symboltab->setRange(item.first, item.second);
    }
    pending_ranges_.clear();
}

void CallscopeArchitecture::registerImport(
    uint64_t iat_va,
    uint64_t synthetic_ref_va,
    const std::string &name,
    bool is_noreturn) {
    ghidra::AddrSpace *spc = getDefaultCodeSpace();
    ghidra::Address iat_addr(spc, iat_va);
    ghidra::Address ref_addr(spc, synthetic_ref_va);
    ghidra::Scope *glob = symboltab->getGlobalScope();
    std::string clean_name = sanitize_symbol_name(name, hex_default_name(iat_va));
    try {
        if (glob->queryFunction(ref_addr) == nullptr) {
            ghidra::FunctionSymbol *fs = glob->addFunction(ref_addr, clean_name);
            if (fs != nullptr && fs->getFunction() != nullptr) {
                fs->getFunction()->setNoCode(true);
                if (is_noreturn) fs->getFunction()->getFuncProto().setNoReturn(true);
            }
        }
        glob->addExternalRef(iat_addr, ref_addr, "__imp_" + clean_name);
    } catch (const ghidra::LowlevelError &e) {
        warnings_.push_back(std::string("registerImport failed for ") + clean_name + ": " + e.explain);
    }
}

void CallscopeArchitecture::registerImportSite(uint64_t caller, uint64_t site, uint64_t ref) {
    if (caller && site && ref) import_sites_[caller][site] = ref;
}

void CallscopeArchitecture::registerDataSymbol(
    uint64_t va,
    const std::string &name,
    uint32_t size,
    bool is_readonly) {
    ghidra::AddrSpace *spc = getDefaultCodeSpace();
    ghidra::Address addr(spc, va);
    ghidra::Scope *glob = symboltab->getGlobalScope();
    if (glob->queryContainer(addr, 1, ghidra::Address()) != nullptr) {
        return;
    }
    std::string clean_name = sanitize_symbol_name(name, "DAT_" + std::to_string(va));
    ghidra::int4 clamped =
        static_cast<ghidra::int4>(std::max<uint32_t>(1, std::min<uint32_t>(size, 8)));
    try {
        ghidra::Datatype *dt = types->getBase(clamped, ghidra::TYPE_UNKNOWN);
        std::string basename;
        ghidra::Scope *scope = symbolNamespace(symboltab, clean_name, basename);
        if (scope == nullptr || basename.empty()) {
            scope = glob;
            basename = clean_name;
        }
        ghidra::MapEntry *entry = scope->addSymbol(basename, dt, addr, ghidra::Address());
        if (entry != nullptr && entry->getSymbol() != nullptr) {
            ghidra::Symbol *sym = entry->getSymbol();
            ghidra::uint4 flags = ghidra::Varnode::namelock;
            if (is_readonly) {
                flags |= ghidra::Varnode::readonly;
            }
            sym->getScope()->setAttribute(sym, flags);
            if (scope->getParent() != nullptr) {
                symboltab->addRange(scope, entry->getAddr().getSpace(), entry->getFirst(), entry->getLast());
            }
        }
    } catch (const ghidra::LowlevelError &e) {
        warnings_.push_back(std::string("registerDataSymbol failed for ") + clean_name + ": " + e.explain);
    }
}

void CallscopeArchitecture::registerCDeclarations(
    const std::string &c_decls,
    std::vector<std::string> &warnings) {
    if (c_decls.empty()) {
        return;
    }
    try {
        std::istringstream ss(c_decls);
        ghidra::parse_C(this, ss);
    } catch (const ghidra::LowlevelError &e) {
        warnings.push_back(std::string("parse_C warning: ") + e.explain);
    }
}

DecompileResult CallscopeArchitecture::decompileFunction(
    uint64_t va,
    const std::string &name,
    const std::string &c_decls,
    const std::string &proto_str) {
    DecompileResult res;
    warnings_.clear();

    if (!c_decls.empty()) {
        registerCDeclarations(c_decls, warnings_);
    }

    ghidra::AddrSpace *spc = getDefaultCodeSpace();
    ghidra::Address addr(spc, va);
    std::string clean_name = sanitize_symbol_name(name, hex_default_name(va));
    ghidra::Funcdata *fd;
    RequestEntry request{symboltab, addr};
    try {
        fd = findOrAddFunction(symboltab, addr, clean_name, nullptr, &request);
    } catch (const ghidra::LowlevelError &e) {
        res.error = e.explain;
        res.warnings = warnings_;
        return res;
    }
    if (fd == nullptr) {
        res.error = "failed to register function at target address";
        res.warnings = warnings_;
        return res;
    }

    if (fd->hasNoCode()) {
        res.error = "target function is marked nocode";
        res.warnings = warnings_;
        return res;
    }

    if (!proto_str.empty()) {
        try {
            std::istringstream pss(proto_str);
            ghidra::PrototypePieces pieces;
            ghidra::parse_protopieces(pieces, pss, this);
            fd->getFuncProto().setPieces(pieces);
        } catch (const ghidra::LowlevelError &e) {
            warnings_.push_back(std::string("prototype warning: ") + e.explain);
        }
    }

    auto *global = static_cast<WorkerScope *>(symboltab->getGlobalScope());
    global->startAnalysis();
    try {
        if (fd->isProcStarted()) {
            clearAnalysis(fd);
        }
        // Immutable PE import bindings are local to the owning function.
        if (auto sites = import_sites_.find(va); sites != import_sites_.end()) {
            for (const auto &[site, ref] : sites->second) {
                fd->getOverride().insertDeindirect(ghidra::Address(spc, site), ghidra::Address(spc, ref));
            }
        }
        allacts.setCurrent("decompile");
        ghidra::Action *root = allacts.getCurrent();
        root->reset(*fd);
        root->perform(*fd);

        std::ostringstream c_out;
        print->setOutputStream(&c_out);
        print->docFunction(fd);
        res.c_code = c_out.str();

        // Ghidra stores analysis warnings (including overlapping globals) as
        // function comments. clearAnalysis removes them after this request.
        const auto end = commentdb->endComment(fd->getAddress());
        for (auto it = commentdb->beginComment(fd->getAddress()); it != end; ++it) {
            const auto *comment = *it;
            if (comment->getType() & (ghidra::Comment::warning | ghidra::Comment::warningheader)) {
                warnings_.push_back(comment->getText());
            }
        }

        std::ostringstream sig_out;
        fd->getFuncProto().printRaw(fd->getName(), sig_out);
        res.signature = sig_out.str();
        res.param_count = fd->getFuncProto().numParams();

        const uint64_t base = imageBase();
        const uint64_t limit = base + sizeOfImage();

        std::set<uint32_t> callee_set;
        for (ghidra::int4 i = 0; i < fd->numCalls(); ++i) {
            const ghidra::FuncCallSpecs *fc = fd->getCallSpecs(i);
            if (fc == nullptr) {
                continue;
            }
            const ghidra::Address &entry = fc->getEntryAddress();
            if (entry.getSpace() == spc) {
                uint64_t target_va = entry.getOffset();
                if (target_va >= base && target_va < limit) {
                    callee_set.insert(static_cast<uint32_t>(target_va - base));
                }
            }
        }
        res.discovered_callees.assign(callee_set.begin(), callee_set.end());

        for (ghidra::int4 i = 0; i < fd->numJumpTables(); ++i) {
            ghidra::JumpTable *jt = fd->getJumpTable(i);
            if (jt == nullptr) {
                continue;
            }
            SwitchTableResult sw;
            const ghidra::Address op_addr = jt->getOpAddress();
            if (op_addr.getSpace() == spc && op_addr.getOffset() >= base && op_addr.getOffset() < limit) {
                sw.site_rva = static_cast<uint32_t>(op_addr.getOffset() - base);
            }
            std::set<uint32_t> tgt_set;
            for (ghidra::int4 j = 0; j < jt->numEntries(); ++j) {
                ghidra::Address taddr = jt->getAddressByIndex(j);
                if (taddr.getSpace() == spc && taddr.getOffset() >= base && taddr.getOffset() < limit) {
                    tgt_set.insert(static_cast<uint32_t>(taddr.getOffset() - base));
                }
            }
            sw.targets.assign(tgt_set.begin(), tgt_set.end());
            if (!sw.targets.empty()) {
                res.switch_tables.push_back(std::move(sw));
            }
        }

        try {
            res.c_ranges = analyzedRanges(fd, *this);
        } catch (const ghidra::DecoderError &e) {
            warnings_.push_back("block coverage unavailable: " + e.explain);
        } catch (const ghidra::LowlevelError &e) {
            warnings_.push_back("block coverage unavailable: " + e.explain);
        }
        res.ok = true;
    } catch (const ghidra::LowlevelError &e) {
        res.ok = false;
        res.error = e.explain;
    } catch (const std::exception &e) {
        res.ok = false;
        res.error = e.what();
    } catch (...) {
        res.error = "unknown error during analysis";
    }

    // Immediately release per-function SSA/P-code/block heap allocations.
    try {
        clearAnalysis(fd);
    } catch (...) {
        res.ok = false;
        res.error = "failed to clear function analysis";
    }
    global->restore();
    res.warnings = warnings_;
    return res;
}

} // namespace callscope
