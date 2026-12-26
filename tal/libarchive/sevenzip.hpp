#pragma once

#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <vector>

#include "tal/archive.hpp"
#include "tal/bytes.hpp"
#include "tal/executor.hpp"
#include "tal/fs.hpp"
#include "tal/path.hpp"

#include "aes.hpp"

namespace tal::adapters::libarchive::sevenzip {

class Keys;

struct Unsealed {
    fs::File file;
    bool encrypted = false;
    bool names_hidden = false;
};

[[nodiscard]] std::shared_ptr<Keys> keys_of(const std::optional<std::string>& password);

[[nodiscard]] Unsealed unsealed(Loop& on, fs::File file, std::shared_ptr<Keys> keys, const Path& where);

class Unwrapping {
public:
    [[nodiscard]] Bytes feed(std::span<const std::byte> given);

    [[nodiscard]] std::byte window() const { return window_; }

private:
    enum class Stage { opening, block, chunk, body, closing, ended };

    [[nodiscard]] std::size_t wanted() const;

    void take(Bytes& into);

    Stage stage_ = Stage::opening;
    Bytes held_;
    std::size_t left_ = 0;
    std::size_t check_ = 0;
    std::uint64_t block_at_ = 0;
    std::byte window_{0};
};

class Composing {
public:
    using Packer = std::function<Bytes(const Bytes&)>;

    Composing(fs::File into, std::optional<archive::Lock> lock, Packer packer);

    void begin(const archive::Member& member, const std::string& name);

    void count(std::span<const std::byte> plain);

    void feed(Loop& on, std::span<const std::byte> packed);

    void finish(Loop& on);

private:
    struct Stored {
        std::string name;
        bool folder = false;
        std::uint64_t size = 0;
        std::uint32_t sum = 0;
        std::optional<std::uint64_t> modified;
        std::uint32_t attributes = 0;
    };

    void add(Loop& on, Bytes some, bool last);

    void put(Loop& on, Bytes some);

    [[nodiscard]] Bytes header() const;

    [[nodiscard]] Bytes packed(Loop& on, Bytes whole);

    [[nodiscard]] Bytes hidden(Loop& on, Bytes whole);

    fs::File into_;
    Packer packer_;
    bool names_ = false;
    Bytes salt_;
    std::unique_ptr<aes::Aes256> key_;
    Bytes start_;
    aes::Block before_{};
    Unwrapping unwrapping_;
    Bytes waiting_;
    std::vector<Stored> stored_;
    std::uint64_t compressed_ = 0;
    std::uint64_t at_ = 0;
};

}
