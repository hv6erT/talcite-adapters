#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "talcite/bytes.hpp"
#include "talcite/meta.hpp"
#include "talcite/seam.hpp"
#include "talcite/unpack.hpp"

namespace talcite::adapters::tags {

inline constexpr std::size_t most_text = std::size_t{1} << 20;
inline constexpr std::size_t most_block = std::size_t{16} << 20;
inline constexpr std::size_t most_packet = std::size_t{64} << 20;
inline constexpr std::size_t most_picture = std::size_t{64} << 20;

class Walk {
public:
    Walk(meta::Reader& from, std::uintmax_t at, std::uintmax_t end);

    explicit Walk(meta::Reader& from);

    [[nodiscard]] std::uintmax_t at() const { return at_; }

    [[nodiscard]] std::uintmax_t end() const { return end_; }

    [[nodiscard]] std::uintmax_t left() const { return at_ < end_ ? end_ - at_ : 0; }

    [[nodiscard]] bool spoiled() const { return spoiled_; }

    void spoil() { spoiled_ = true; }

    [[nodiscard]] meta::Reader& reader() const { return *from_; }

    [[nodiscard]] std::uint8_t u8();

    [[nodiscard]] std::uint16_t be16();

    [[nodiscard]] std::uint32_t be24();

    [[nodiscard]] std::uint32_t be32();

    [[nodiscard]] std::uint64_t be64();

    [[nodiscard]] std::uint16_t le16();

    [[nodiscard]] std::uint32_t le32();

    [[nodiscard]] std::uint64_t le64();

    [[nodiscard]] Bytes take(std::size_t much);

    [[nodiscard]] std::string chars(std::size_t much);

    [[nodiscard]] bool ahead(std::string_view magic);

    void skip(std::uintmax_t much);

    void seek(std::uintmax_t to);

    [[nodiscard]] Walk part(std::uintmax_t much);

private:
    [[nodiscard]] const std::byte* near(std::size_t much);

    meta::Reader* from_;
    std::uintmax_t at_;
    std::uintmax_t end_;
    bool spoiled_ = false;
    Bytes window_;
    std::uintmax_t window_at_ = 0;
};

class Held final : public meta::Reader {
public:
    explicit Held(Bytes given) : bytes_(std::move(given)) {}

    [[nodiscard]] std::uintmax_t size() const override { return bytes_.size(); }

    [[nodiscard]] Bytes read(std::uintmax_t at, std::size_t much) override;

private:
    Bytes bytes_;
};

struct Gathered {
    explicit Gathered(meta::Description& given, std::optional<std::size_t> picked = std::nullopt, Bytes* taken = nullptr)
        : into(given), wanted(picked), bytes(taken) {}

    meta::Description& into;
    std::optional<std::size_t> wanted;
    Bytes* bytes = nullptr;
    bool found = false;
    std::string refused;
    std::string codec;

    void field(meta::Scheme scheme, std::string key, meta::Value value);

    [[nodiscard]] bool pictured(meta::Picture one);

    void took(Bytes data);

    [[nodiscard]] bool done() const { return found || !refused.empty(); }

    void damaged() { into.damaged = true; }
};

[[nodiscard]] std::string latin1(std::span<const std::byte> given);

[[nodiscard]] std::string utf8(std::span<const std::byte> given);

[[nodiscard]] std::string utf16(std::span<const std::byte> given, bool big);

[[nodiscard]] std::string utf16(std::span<const std::byte> given);

[[nodiscard]] std::string upper(std::string ascii);

[[nodiscard]] std::uint32_t be32_of(std::span<const std::byte> given, std::size_t at);

[[nodiscard]] meta::Role role_of(std::uint32_t kind);

[[nodiscard]] std::string image_type(std::span<const std::byte> head);

[[nodiscard]] std::string image_named(std::string_view said);

[[nodiscard]] std::optional<std::uint16_t> depth_in(std::string_view codec, std::span<const std::byte> data);

[[nodiscard]] meta::Transfer transfer_of(std::uint64_t code);

[[nodiscard]] std::string vfw_codec(std::string fourcc);

[[nodiscard]] std::string acm_codec(std::uint16_t tag);

[[nodiscard]] std::uintmax_t id3v2(Walk& walk, Gathered& out);

[[nodiscard]] bool id3v2_at(Walk& walk);

[[nodiscard]] std::uintmax_t id3v1(meta::Reader& from, std::uintmax_t end, Gathered& out);

[[nodiscard]] std::uintmax_t ape(meta::Reader& from, std::uintmax_t end, Gathered& out);

[[nodiscard]] std::uintmax_t ape_ahead(Walk& walk, Gathered& out);

[[nodiscard]] bool mpeg(Walk& walk, Gathered& out);

void flac(Walk& walk, Gathered& out);

void streaminfo(Walk& block, Gathered& out);

void vorbis(Walk& block, Gathered& out);

void picture_block(Walk& block, Gathered& out);

void ogg(meta::Reader& from, Gathered& out);

void mp4(meta::Reader& from, Gathered& out);

void wavpack(Walk& walk, Gathered& out);

void matroska(meta::Reader& from, Gathered& out);

void avi(meta::Reader& from, Gathered& out);

[[nodiscard]] bool pdf_ahead(meta::Reader& from);

void pdf_document(meta::Reader& from, Gathered& out, const Seam<UnpackProvider>& unpacking);

}
