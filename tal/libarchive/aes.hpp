#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

namespace tal::adapters::libarchive::aes {

constexpr std::size_t block = 16;

using Block = std::array<std::byte, block>;

class Aes256 {
public:
    explicit Aes256(std::span<const std::byte, 32> key);

    ~Aes256();

    Aes256(const Aes256&) = delete;
    Aes256& operator=(const Aes256&) = delete;

    [[nodiscard]] Block encrypted(const Block& plain) const;

    [[nodiscard]] Block decrypted(const Block& locked) const;

private:
    static constexpr std::size_t words = 60;

    std::array<std::uint32_t, words> forward_{};
    std::array<std::uint32_t, words> backward_{};
};

void encrypt_chain(const Aes256& key, Block& before, std::span<std::byte> blocks);

void decrypt_chain(const Aes256& key, Block& before, std::span<std::byte> blocks);

}
