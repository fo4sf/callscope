#include "pe_loadimage.hpp"

#include <algorithm>
#include <cstring>
#include <stdexcept>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#ifdef LoadImage
#undef LoadImage
#endif
#else
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace callscope {
namespace {

uint16_t read_u16(const uint8_t *p, size_t len, size_t off) {
    if (off + 2 > len) {
        throw ghidra::LowlevelError("PE header truncated reading u16");
    }
    uint16_t v = 0;
    std::memcpy(&v, p + off, 2);
    return v;
}

uint32_t read_u32(const uint8_t *p, size_t len, size_t off) {
    if (off + 4 > len) {
        throw ghidra::LowlevelError("PE header truncated reading u32");
    }
    uint32_t v = 0;
    std::memcpy(&v, p + off, 4);
    return v;
}

uint64_t read_u64(const uint8_t *p, size_t len, size_t off) {
    if (off + 8 > len) {
        throw ghidra::LowlevelError("PE header truncated reading u64");
    }
    uint64_t v = 0;
    std::memcpy(&v, p + off, 8);
    return v;
}

constexpr uint32_t kImageScnCntCode = 0x00000020u;
constexpr uint32_t kImageScnCntInitData = 0x00000040u;
constexpr uint32_t kImageScnCntUninitData = 0x00000080u;
constexpr uint32_t kImageScnMemExecute = 0x20000000u;
constexpr uint32_t kImageScnMemWrite = 0x80000000u;

} // namespace

PeMemoryLoadImage::PeMemoryLoadImage(const std::string &path)
    : ghidra::LoadImage(path), path_(path) {}

PeMemoryLoadImage::~PeMemoryLoadImage() {
    closeMapping();
}

void PeMemoryLoadImage::closeMapping() {
#ifdef _WIN32
    if (base_ptr_ != nullptr) {
        UnmapViewOfFile(base_ptr_);
        base_ptr_ = nullptr;
    }
    if (mapping_handle_ != nullptr) {
        CloseHandle(static_cast<HANDLE>(mapping_handle_));
        mapping_handle_ = nullptr;
    }
    if (file_handle_ != nullptr) {
        CloseHandle(static_cast<HANDLE>(file_handle_));
        file_handle_ = nullptr;
    }
#else
    if (base_ptr_ != nullptr && file_size_ > 0) {
        munmap(const_cast<uint8_t *>(base_ptr_), file_size_);
        base_ptr_ = nullptr;
    }
    if (fd_ >= 0) {
        close(fd_);
        fd_ = -1;
    }
#endif
    file_size_ = 0;
}

void PeMemoryLoadImage::open() {
    closeMapping();
#ifdef _WIN32
    HANDLE fh = CreateFileA(
        path_.c_str(),
        GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        nullptr);
    if (fh == INVALID_HANDLE_VALUE) {
        throw ghidra::LowlevelError("Failed to open PE file: " + path_);
    }
    LARGE_INTEGER sz;
    if (!GetFileSizeEx(fh, &sz) || sz.QuadPart <= 0) {
        CloseHandle(fh);
        throw ghidra::LowlevelError("Failed to stat PE file: " + path_);
    }
    HANDLE mh = CreateFileMappingA(fh, nullptr, PAGE_READONLY, 0, 0, nullptr);
    if (mh == nullptr) {
        CloseHandle(fh);
        throw ghidra::LowlevelError("CreateFileMapping failed for: " + path_);
    }
    void *view = MapViewOfFile(mh, FILE_MAP_READ, 0, 0, 0);
    if (view == nullptr) {
        CloseHandle(mh);
        CloseHandle(fh);
        throw ghidra::LowlevelError("MapViewOfFile failed for: " + path_);
    }
    file_handle_ = fh;
    mapping_handle_ = mh;
    base_ptr_ = static_cast<const uint8_t *>(view);
    file_size_ = static_cast<size_t>(sz.QuadPart);
#else
    int fd = ::open(path_.c_str(), O_RDONLY);
    if (fd < 0) {
        throw ghidra::LowlevelError("Failed to open PE file: " + path_);
    }
    struct stat st {};
    if (fstat(fd, &st) != 0 || st.st_size <= 0) {
        ::close(fd);
        throw ghidra::LowlevelError("Failed to stat PE file: " + path_);
    }
    void *view = mmap(nullptr, static_cast<size_t>(st.st_size), PROT_READ, MAP_PRIVATE, fd, 0);
    if (view == MAP_FAILED) {
        ::close(fd);
        throw ghidra::LowlevelError("mmap failed for: " + path_);
    }
    fd_ = fd;
    base_ptr_ = static_cast<const uint8_t *>(view);
    file_size_ = static_cast<size_t>(st.st_size);
#endif
    parsePeHeaders();
}

void PeMemoryLoadImage::parsePeHeaders() {
    if (file_size_ < 0x40 || base_ptr_[0] != 'M' || base_ptr_[1] != 'Z') {
        throw ghidra::LowlevelError("Input is not a valid PE (missing MZ signature): " + path_);
    }
    uint32_t e_lfanew = read_u32(base_ptr_, file_size_, 0x3c);
    if (static_cast<size_t>(e_lfanew) + 24 > file_size_) {
        throw ghidra::LowlevelError("PE header truncated at e_lfanew");
    }
    if (std::memcmp(base_ptr_ + e_lfanew, "PE\0\0", 4) != 0) {
        throw ghidra::LowlevelError("Missing PE\\0\\0 signature");
    }
    size_t coff = static_cast<size_t>(e_lfanew) + 4;
    uint16_t num_sections = read_u16(base_ptr_, file_size_, coff + 2);
    uint16_t opt_size = read_u16(base_ptr_, file_size_, coff + 16);
    size_t opt = coff + 20;
    if (opt + opt_size > file_size_ || opt_size < 0x70) {
        throw ghidra::LowlevelError("PE optional header truncated");
    }
    uint16_t magic = read_u16(base_ptr_, file_size_, opt);
    if (magic != 0x20b) {
        throw ghidra::LowlevelError("Only PE32+ (64-bit) images are supported");
    }
    image_base_ = read_u64(base_ptr_, file_size_, opt + 24);
    size_of_image_ = read_u32(base_ptr_, file_size_, opt + 56);

    sections_.clear();
    sections_.reserve(num_sections);
    size_t sec_table = opt + opt_size;
    for (uint16_t i = 0; i < num_sections; ++i) {
        size_t off = sec_table + static_cast<size_t>(i) * 40;
        if (off + 40 > file_size_) {
            throw ghidra::LowlevelError("PE section table truncated");
        }
        char raw_name[9] = {};
        std::memcpy(raw_name, base_ptr_ + off, 8);
        PeSection sec;
        sec.name = raw_name;
        sec.virtual_size = read_u32(base_ptr_, file_size_, off + 8);
        sec.virtual_address = read_u32(base_ptr_, file_size_, off + 12);
        sec.raw_size = read_u32(base_ptr_, file_size_, off + 16);
        sec.raw_offset = read_u32(base_ptr_, file_size_, off + 20);
        sec.characteristics = read_u32(base_ptr_, file_size_, off + 36);
        sections_.push_back(std::move(sec));
    }
}

void PeMemoryLoadImage::loadFill(ghidra::uint1 *ptr, ghidra::int4 size, const ghidra::Address &addr) {
    if (size <= 0) {
        return;
    }
    std::memset(ptr, 0, static_cast<size_t>(size));
    uint64_t start_va = addr.getOffset();
    uint64_t end_va = start_va + static_cast<uint64_t>(size);
    uint64_t effective_base = static_cast<uint64_t>(static_cast<int64_t>(image_base_) + vma_adjust_);

    for (const auto &sec : sections_) {
        uint64_t sec_start = effective_base + sec.virtual_address;
        uint64_t span = std::max(sec.virtual_size, sec.raw_size);
        if (span == 0 || sec.raw_size == 0 || sec.raw_offset >= file_size_) {
            continue;
        }
        uint64_t sec_file_end = sec_start + std::min<uint64_t>(sec.raw_size, file_size_ - sec.raw_offset);
        uint64_t ov_start = std::max(start_va, sec_start);
        uint64_t ov_end = std::min(end_va, sec_file_end);
        if (ov_start < ov_end) {
            size_t dst_off = static_cast<size_t>(ov_start - start_va);
            size_t src_off = static_cast<size_t>(sec.raw_offset + (ov_start - sec_start));
            size_t count = static_cast<size_t>(ov_end - ov_start);
            std::memcpy(ptr + dst_off, base_ptr_ + src_off, count);
        }
    }
}

void PeMemoryLoadImage::openSectionInfo() const {
    sec_iter_ = 0;
}

void PeMemoryLoadImage::closeSectionInfo() const {
    sec_iter_ = sections_.size();
}

bool PeMemoryLoadImage::getNextSection(ghidra::LoadImageSection &sec) const {
    if (space_ == nullptr || sec_iter_ >= sections_.size()) {
        return false;
    }
    const PeSection &src = sections_[sec_iter_++];
    uint64_t effective_base = static_cast<uint64_t>(static_cast<int64_t>(image_base_) + vma_adjust_);
    sec.address = ghidra::Address(space_, effective_base + src.virtual_address);
    sec.size = std::max(src.virtual_size, src.raw_size);
    sec.flags = 0;
    if ((src.characteristics & (kImageScnCntCode | kImageScnMemExecute)) != 0) {
        sec.flags |= ghidra::LoadImageSection::code;
    }
    if ((src.characteristics & kImageScnCntInitData) != 0) {
        sec.flags |= ghidra::LoadImageSection::data;
    }
    if ((src.characteristics & kImageScnCntUninitData) != 0 && src.raw_size == 0) {
        sec.flags |= ghidra::LoadImageSection::noload;
    }
    if ((src.characteristics & kImageScnMemWrite) == 0) {
        sec.flags |= ghidra::LoadImageSection::readonly;
    }
    return true;
}

void PeMemoryLoadImage::getReadonly(ghidra::RangeList &list) const {
    if (space_ == nullptr) {
        return;
    }
    uint64_t effective_base = static_cast<uint64_t>(static_cast<int64_t>(image_base_) + vma_adjust_);
    for (const auto &sec : sections_) {
        if ((sec.characteristics & kImageScnMemWrite) != 0) {
            continue;
        }
        uint64_t span = std::max(sec.virtual_size, sec.raw_size);
        if (span == 0) {
            continue;
        }
        uint64_t first = effective_base + sec.virtual_address;
        uint64_t last = first + span - 1;
        list.insertRange(space_, first, last);
    }
}

std::string PeMemoryLoadImage::getArchType() const {
    return "x86:LE:64:default:windows";
}

void PeMemoryLoadImage::adjustVma(long adjust) {
    vma_adjust_ += adjust;
}

} // namespace callscope
