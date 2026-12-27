#pragma once

#include "loadimage.hh"

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace callscope {

struct PeSection {
    std::string name;
    uint64_t virtual_address = 0; // Relative to image_base (RVA)
    uint64_t virtual_size = 0;
    uint64_t raw_offset = 0;
    uint64_t raw_size = 0;
    uint32_t characteristics = 0;
};

/// Zero-dependency read-only memory-mapped Win64 PE32+ LoadImage for Ghidra.
class PeMemoryLoadImage : public ghidra::LoadImage {
public:
    explicit PeMemoryLoadImage(const std::string &path);
    ~PeMemoryLoadImage() override;

    PeMemoryLoadImage(const PeMemoryLoadImage &) = delete;
    PeMemoryLoadImage &operator=(const PeMemoryLoadImage &) = delete;

    void open();
    void attachToSpace(ghidra::AddrSpace *spc) { space_ = spc; }

    uint64_t imageBase() const { return image_base_; }
    uint64_t sizeOfImage() const { return size_of_image_; }
    const std::vector<PeSection> &sections() const { return sections_; }

    void loadFill(ghidra::uint1 *ptr, ghidra::int4 size, const ghidra::Address &addr) override;
    void openSectionInfo() const override;
    void closeSectionInfo() const override;
    bool getNextSection(ghidra::LoadImageSection &sec) const override;
    void getReadonly(ghidra::RangeList &list) const override;
    std::string getArchType() const override;
    void adjustVma(long adjust) override;

private:
    void closeMapping();
    void parsePeHeaders();

    std::string path_;
    const uint8_t *base_ptr_ = nullptr;
    size_t file_size_ = 0;
#ifdef _WIN32
    void *file_handle_ = nullptr;
    void *mapping_handle_ = nullptr;
#else
    int fd_ = -1;
#endif
    uint64_t image_base_ = 0;
    uint64_t size_of_image_ = 0;
    long vma_adjust_ = 0;
    std::vector<PeSection> sections_;
    ghidra::AddrSpace *space_ = nullptr;
    mutable size_t sec_iter_ = 0;
};

} // namespace callscope
