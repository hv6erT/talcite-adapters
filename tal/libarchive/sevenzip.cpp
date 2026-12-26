#include "sevenzip.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <map>
#include <mutex>
#include <string_view>
#include <utility>

#include "tal/crypto.hpp"
#include "tal/text.hpp"
#include "tal/trouble.hpp"

#include "lzma.hpp"

// 7z archives: encrypted ones read, which libarchive cannot do, and all of them written, for its
// own writer knows no encryption and leaves the packed files in a temporary file of the system
// until the last of them, needing as much room again. The format keeps, after a start of 32 bytes,
// the packed streams, then a header that tells of them and names the files; the header may itself
// be packed and encrypted, and stand as one more stream told of by a small header.
//
// Read, an encrypted archive is shown to libarchive as the plain one it was made from (`unsealed`):
// its header, decrypted and unpacked here, with the encryption taken out of the ways its folders
// were packed, before its streams, decrypted as they are read. Nothing decrypted is written down.
// An archive without encryption, or one this file cannot make out, goes to libarchive untouched.
//
// Written, libarchive packs the files into one stream (LZMA2 in an .xz, whose wrapping goes here,
// `Unwrapping`), and the archive around it is made here (`Composing`), its bytes going into the
// file as they come, encrypted or plain.
//
// The key comes from the password by SHA-256 repeated 2^19 times, as 7-Zip makes it, and the
// encryption is AES-256 in a chain of blocks (`aes.hpp`). Nothing checks the password itself: a
// wrong one shows by a header, or a file, that comes out as nonsense or with a wrong sum.
namespace tal::adapters::libarchive::sevenzip {

namespace {

// The bytes of the start of an archive, and the marks of the parts of its header.
constexpr std::size_t start_size = 32;
constexpr std::array<std::uint8_t, 6> signature{'7', 'z', 0xBC, 0xAF, 0x27, 0x1C};

enum Mark : std::uint8_t {
    ending = 0x00,
    header_mark = 0x01,
    properties_mark = 0x02,
    main_streams = 0x04,
    files_mark = 0x05,
    pack_info = 0x06,
    unpack_info = 0x07,
    substreams = 0x08,
    sizes_mark = 0x09,
    sums_mark = 0x0A,
    folders_mark = 0x0B,
    unpack_sizes = 0x0C,
    counts_mark = 0x0D,
    empty_streams = 0x0E,
    empty_files = 0x0F,
    names_mark = 0x11,
    modified_mark = 0x14,
    attributes_mark = 0x15,
    packed_header = 0x17,
};

// The ways of packing told of here by their numbers.
constexpr std::array<std::uint8_t, 4> way_aes{0x06, 0xF1, 0x07, 0x01};
constexpr std::array<std::uint8_t, 3> way_lzma{0x03, 0x01, 0x01};
constexpr std::array<std::uint8_t, 1> way_lzma2{0x21};
constexpr std::array<std::uint8_t, 1> way_copy{0x00};

// The largest header taken, packed or unpacked, and the most of each thing a folder may hold.
constexpr std::uint64_t header_most = 256 * 1024 * 1024;
constexpr std::uint64_t coders_most = 32;

// How often a key is summed when an archive is written (as a power of two), the most taken when one
// is read, and the value that means no summing at all.
constexpr unsigned cycles_written = 19;
constexpr unsigned cycles_most = 24;
constexpr unsigned cycles_none = 0x3F;

// The trouble of a header that does not hold together.
[[noreturn]] void refuse() { throw Trouble{Kind::malformed, "The header of the archive is damaged."}; }

// The table of CRC-32.
constexpr std::array<std::uint32_t, 256> summing_table() {
    std::array<std::uint32_t, 256> made{};

    for (std::uint32_t at = 0; at < 256; ++at) {
        std::uint32_t one = at;

        for (int bit = 0; bit < 8; ++bit) one = (one >> 1) ^ ((one & 1) != 0 ? 0xEDB88320U : 0);

        made[at] = one;
    }

    return made;
}

constexpr std::array<std::uint32_t, 256> sums = summing_table();

// The CRC-32 of what was summed as `before` and `more` after it.
[[nodiscard]] std::uint32_t crc32(std::uint32_t before, std::span<const std::byte> more) {
    std::uint32_t made = ~before;

    for (const std::byte one : more) made = (made >> 8) ^ sums[(made ^ std::to_integer<std::uint32_t>(one)) & 0xFF];

    return ~made;
}

// The bytes of a header read one after another; reading past their end is damage.
class Cursor {
public:
    explicit Cursor(std::span<const std::byte> bytes) : bytes_(bytes) {}

    // What is left.
    [[nodiscard]] std::span<const std::byte> rest() const { return bytes_.subspan(at_); }

    // The next byte.
    [[nodiscard]] std::uint8_t byte() { return std::to_integer<std::uint8_t>(take(1)[0]); }

    // The next `much` bytes.
    std::span<const std::byte> take(std::uint64_t much) {
        if (much > bytes_.size() - at_) refuse();

        const std::span<const std::byte> made = bytes_.subspan(at_, static_cast<std::size_t>(much));

        at_ += static_cast<std::size_t>(much);

        return made;
    }

    // The next number of `width` bytes, the lowest first.
    [[nodiscard]] std::uint64_t little(std::size_t width) {
        const std::span<const std::byte> from = take(width);
        std::uint64_t made = 0;

        for (std::size_t one = width; one-- > 0;) made = made << 8 | std::to_integer<std::uint64_t>(from[one]);

        return made;
    }

    // The next number as the format packs it: as many ones as the first byte starts with are the
    // whole bytes that follow, the lowest first, and the rest of that byte lies above them.
    [[nodiscard]] std::uint64_t number() {
        const std::uint8_t first = byte();
        std::uint64_t made = 0;
        std::uint8_t mask = 0x80;

        for (int one = 0; one < 8; ++one, mask = static_cast<std::uint8_t>(mask >> 1)) {
            if ((first & mask) == 0) return made + (static_cast<std::uint64_t>(first & (mask - 1)) << (8 * one));

            made |= static_cast<std::uint64_t>(byte()) << (8 * one);
        }

        return made;
    }

    // The next number, of things that each take a byte or more of what is left.
    [[nodiscard]] std::uint64_t counted() {
        const std::uint64_t made = number();

        if (made > bytes_.size() - at_) refuse();

        return made;
    }

private:
    std::span<const std::byte> bytes_;
    std::size_t at_ = 0;
};

// A header written.
class Writing {
public:
    // One byte.
    void byte(std::uint8_t one) { made_.push_back(static_cast<std::byte>(one)); }

    // `value` in `width` bytes, the lowest first.
    void little(std::uint64_t value, std::size_t width) {
        for (std::size_t one = 0; one < width; ++one) byte(static_cast<std::uint8_t>(value >> (8 * one)));
    }

    // `value` as `Cursor::number` reads it.
    void number(std::uint64_t value) {
        std::uint8_t first = 0;
        std::uint8_t mask = 0x80;
        std::size_t more = 0;

        for (; more < 8; ++more, mask = static_cast<std::uint8_t>(mask >> 1)) {
            if (value < (std::uint64_t{1} << (7 * (more + 1)))) {
                first = static_cast<std::uint8_t>(first | (value >> (8 * more)));

                break;
            }

            first = static_cast<std::uint8_t>(first | mask);
        }

        byte(first);
        little(value, more);
    }

    // `some` as they are.
    void bytes(std::span<const std::byte> some) { made_.insert(made_.end(), some.begin(), some.end()); }

    // `set` as bits, the first the highest.
    void bits(const std::vector<bool>& set) {
        for (std::size_t at = 0; at < set.size(); at += 8) {
            unsigned one = 0;

            for (std::size_t bit = 0; bit < 8; ++bit) one |= at + bit < set.size() && set[at + bit] ? 0x80U >> bit : 0;

            byte(static_cast<std::uint8_t>(one));
        }
    }

    // A property of the files: its mark, its size and what it holds.
    void property(Mark mark, const Writing& held) {
        byte(mark);
        number(held.made_.size());
        bytes(held.made_);
    }

    // What was written.
    [[nodiscard]] const Bytes& made() const { return made_; }

private:
    Bytes made_;
};

// A step of packing: its number, its streams in and out as it unpacks, and its parameters.
struct Coder {
    Bytes way;
    std::uint64_t ins = 1;
    std::uint64_t outs = 1;
    Bytes properties;
};

// The stream out of one step that is the stream into another.
struct Bond {
    std::uint64_t in = 0;
    std::uint64_t out = 0;
};

// Files packed together: the steps, how they are joined, which of their streams come from the
// archive, and how much comes out of each.
struct Folder {
    std::vector<Coder> coders;
    std::vector<Bond> bonds;
    std::vector<std::uint64_t> packed;
    std::vector<std::uint64_t> sizes;
    std::optional<std::uint32_t> sum;
};

// The streams of an archive, from `at` after its start, and the folders packed in them.
struct Streams {
    std::uint64_t at = 0;
    std::vector<std::uint64_t> packed;
    std::vector<Folder> folders;
};

// Whether the bytes `one` are those of `way`.
template <std::size_t much>
[[nodiscard]] bool same_way(const Bytes& one, const std::array<std::uint8_t, much>& way) {
    return std::equal(one.begin(), one.end(), way.begin(), way.end(), [](std::byte given, std::uint8_t wanted) { return given == static_cast<std::byte>(wanted); });
}

// The bytes of `way`.
template <std::size_t much>
[[nodiscard]] Bytes bytes_of(const std::array<std::uint8_t, much>& way) {
    Bytes made;

    for (const std::uint8_t one : way) made.push_back(static_cast<std::byte>(one));

    return made;
}

// Sums for `much` streams, those that have one.
[[nodiscard]] std::vector<std::optional<std::uint32_t>> read_sums(Cursor& from, std::size_t much) {
    std::vector<std::optional<std::uint32_t>> made(much);
    std::vector<bool> set(much, true);

    if (from.byte() == 0) {
        const std::span<const std::byte> bits = from.take((much + 7) / 8);

        for (std::size_t at = 0; at < much; ++at) set[at] = (std::to_integer<unsigned>(bits[at / 8]) & (0x80U >> (at % 8))) != 0;
    }

    for (std::size_t at = 0; at < much; ++at)
        if (set[at]) made[at] = static_cast<std::uint32_t>(from.little(4));

    return made;
}

// One folder: its steps, bonds and streams.
[[nodiscard]] Folder read_folder(Cursor& from) {
    Folder made;
    const std::uint64_t many = from.number();
    std::uint64_t ins = 0;
    std::uint64_t outs = 0;

    if (many == 0 || many > coders_most) refuse();

    for (std::uint64_t one = 0; one < many; ++one) {
        Coder coder;
        const std::uint8_t how = from.byte();

        if ((how & 0xC0) != 0 || (how & 0x0F) > 8) refuse();

        const std::span<const std::byte> way = from.take(how & 0x0F);

        coder.way.assign(way.begin(), way.end());

        if ((how & 0x10) != 0) {
            coder.ins = from.number();
            coder.outs = from.number();
        }

        if (coder.ins > coders_most || coder.outs > coders_most) refuse();

        if ((how & 0x20) != 0) {
            const std::span<const std::byte> properties = from.take(from.number());

            coder.properties.assign(properties.begin(), properties.end());
        }

        ins += coder.ins;
        outs += coder.outs;
        made.coders.push_back(std::move(coder));
    }

    if (outs == 0 || ins < outs - 1 || ins > coders_most) refuse();

    for (std::uint64_t one = 0; one + 1 < outs; ++one) {
        const std::uint64_t in = from.number();
        const std::uint64_t out = from.number();

        if (in >= ins || out >= outs) refuse();

        made.bonds.push_back(Bond{in, out});
    }

    const std::uint64_t packed = ins - (outs - 1);

    if (packed == 1) {
        for (std::uint64_t in = 0; in < ins; ++in)
            if (std::none_of(made.bonds.begin(), made.bonds.end(), [in](const Bond& bond) { return bond.in == in; })) made.packed.push_back(in);

        if (made.packed.size() != 1) refuse();
    } else {
        for (std::uint64_t one = 0; one < packed; ++one) made.packed.push_back(from.number());
    }

    made.sizes.resize(static_cast<std::size_t>(outs));

    return made;
}

// The streams and folders told of from here, up to what splits the folders into files
// (`substreams`) or the end, which stays unread. Folders told of elsewhere than in place are not
// taken.
[[nodiscard]] Streams read_streams(Cursor& from) {
    Streams made;
    std::uint8_t mark = from.byte();

    if (mark == pack_info) {
        made.at = from.number();

        const std::uint64_t many = from.counted();

        for (mark = from.byte(); mark != ending; mark = from.byte()) {
            if (mark == sizes_mark) {
                for (std::uint64_t one = 0; one < many; ++one) made.packed.push_back(from.number());
            } else if (mark == sums_mark) {
                (void)read_sums(from, static_cast<std::size_t>(many));
            } else {
                refuse();
            }
        }

        if (made.packed.size() != many) refuse();

        mark = from.byte();
    }

    if (mark != unpack_info || from.byte() != folders_mark) refuse();

    const std::uint64_t many = from.counted();

    if (from.byte() != 0) refuse();

    for (std::uint64_t one = 0; one < many; ++one) made.folders.push_back(read_folder(from));

    if (from.byte() != unpack_sizes) refuse();

    for (Folder& one : made.folders)
        for (std::uint64_t& size : one.sizes) size = from.number();

    for (mark = from.byte(); mark != ending; mark = from.byte()) {
        if (mark != sums_mark) refuse();

        const std::vector<std::optional<std::uint32_t>> told = read_sums(from, made.folders.size());

        for (std::size_t at = 0; at < made.folders.size(); ++at) made.folders[at].sum = told[at];
    }

    std::uint64_t streams = 0;

    for (const Folder& one : made.folders) streams += one.packed.size();

    if (streams > made.packed.size()) refuse();

    return made;
}

// The streams and folders of `one` told of as `read_streams` reads them.
void write_streams(Writing& into, const Streams& one) {
    into.byte(pack_info);
    into.number(one.at);
    into.number(one.packed.size());
    into.byte(sizes_mark);

    for (const std::uint64_t size : one.packed) into.number(size);

    into.byte(ending);
    into.byte(unpack_info);
    into.byte(folders_mark);
    into.number(one.folders.size());
    into.byte(0);

    for (const Folder& folder : one.folders) {
        into.number(folder.coders.size());

        for (const Coder& coder : folder.coders) {
            const bool joined = coder.ins != 1 || coder.outs != 1;

            into.byte(static_cast<std::uint8_t>(coder.way.size() | (joined ? 0x10U : 0) | (coder.properties.empty() ? 0 : 0x20U)));
            into.bytes(coder.way);

            if (joined) {
                into.number(coder.ins);
                into.number(coder.outs);
            }

            if (coder.properties.empty()) continue;

            into.number(coder.properties.size());
            into.bytes(coder.properties);
        }

        for (const Bond& bond : folder.bonds) {
            into.number(bond.in);
            into.number(bond.out);
        }

        if (folder.packed.size() == 1) continue;

        for (const std::uint64_t in : folder.packed) into.number(in);
    }

    into.byte(unpack_sizes);

    for (const Folder& folder : one.folders)
        for (const std::uint64_t size : folder.sizes) into.number(size);

    if (std::any_of(one.folders.begin(), one.folders.end(), [](const Folder& folder) { return folder.sum.has_value(); })) {
        std::vector<bool> set;

        for (const Folder& folder : one.folders) set.push_back(folder.sum.has_value());

        into.byte(sums_mark);
        into.byte(0);
        into.bits(set);

        for (const Folder& folder : one.folders)
            if (folder.sum) into.little(*folder.sum, 4);
    }

    into.byte(ending);
}

// What an encryption says of its key: how often it is summed, the salt before the password, and
// the block the chain starts from.
struct Sealed {
    unsigned cycles = 0;
    Bytes salt;
    aes::Block start{};
};

// The parameters of an encryption read.
[[nodiscard]] Sealed sealed_by(const Bytes& properties) {
    Cursor from{properties};
    Sealed made;
    const std::uint8_t first = from.byte();

    made.cycles = first & 0x3F;

    if (made.cycles > cycles_most && made.cycles != cycles_none) throw Trouble{Kind::unsupported, "The encryption of the archive is of a kind not read here."};

    if ((first & 0xC0) == 0) return made;

    const std::uint8_t second = from.byte();
    const std::span<const std::byte> salt = from.take(((first >> 7) & 1U) + (second >> 4));

    made.salt.assign(salt.begin(), salt.end());

    const std::span<const std::byte> start = from.take(((first >> 6) & 1U) + (second & 0x0FU));

    std::copy(start.begin(), start.end(), made.start.begin());

    return made;
}

// The parameters of an encryption written: `cycles_written`, the salt and the start of the chain.
[[nodiscard]] Bytes sealed_as(const Bytes& salt, const Bytes& start) {
    Writing made;

    made.byte(cycles_written | 0xC0);
    made.byte(static_cast<std::uint8_t>((salt.size() - 1) << 4 | (start.size() - 1)));
    made.bytes(salt);
    made.bytes(start);

    return made.made();
}

// `utf8` in UTF-16, each unit its lowest byte first; a byte that is no UTF-8 as the letter that
// stands for one.
[[nodiscard]] Bytes utf16(std::string_view utf8) {
    Bytes made;
    const auto put = [&made](std::uint32_t unit) {
        made.push_back(static_cast<std::byte>(unit & 0xFF));
        made.push_back(static_cast<std::byte>(unit >> 8 & 0xFF));
    };

    made.reserve(2 * utf8.size());

    for (std::size_t at = 0; at < utf8.size();) {
        const std::size_t from = at;
        const char32_t letter = text::decoded(utf8, at).value_or(0xFFFD);

        if (at == from) ++at;

        if (letter < 0x10000) {
            put(letter);
        } else {
            put(0xD800 + ((letter - 0x10000) >> 10));
            put(0xDC00 + ((letter - 0x10000) & 0x3FF));
        }
    }

    return made;
}

// The key of `password` with `salt`: SHA-256 of the salt, the password in UTF-16 and a count, over
// and over, 2^`cycles` times in one sum; or, for `cycles_none`, the salt and the password as they
// are.
[[nodiscard]] std::unique_ptr<aes::Aes256> key_of(const std::string& password, const Bytes& salt, unsigned cycles) {
    Bytes one = salt;

    Bytes letters = utf16(password);

    one.insert(one.end(), letters.begin(), letters.end());
    crypto::wipe(letters);

    Bytes made;

    if (cycles == cycles_none) {
        made = one;
        made.resize(32);
    } else {
        constexpr std::uint64_t at_once = 1024;

        const std::uint64_t many = std::uint64_t{1} << cycles;
        const std::size_t length = one.size() + 8;
        crypto::Summing summing{crypto::Sum::sha256};
        Bytes some;

        for (std::uint64_t from = 0; from < many; from += at_once) {
            const std::uint64_t now = std::min(at_once, many - from);

            some.resize(length * static_cast<std::size_t>(now));

            for (std::uint64_t at = 0; at < now; ++at) {
                std::byte* const place = some.data() + length * static_cast<std::size_t>(at);

                std::copy(one.begin(), one.end(), place);

                for (std::size_t byte = 0; byte < 8; ++byte) place[one.size() + byte] = static_cast<std::byte>((from + at) >> (8 * byte) & 0xFF);
            }

            summing.feed(some);
        }

        made = summing.done();
        crypto::wipe(some);
    }

    auto key = std::make_unique<aes::Aes256>(std::span<const std::byte, 32>{made.data(), 32});

    crypto::wipe(made);
    crypto::wipe(one);

    return key;
}

}

// The keys of one password, each worked out when it is first needed, for the readers of one archive
// on their threads.
class Keys {
public:
    // For `password`.
    explicit Keys(std::string password) : password_(std::move(password)) {}

    // The password wiped.
    ~Keys() { crypto::wipe(password_); }

    Keys(const Keys&) = delete;
    Keys& operator=(const Keys&) = delete;

    // The key for `salt` summed 2^`cycles` times.
    [[nodiscard]] const aes::Aes256& key(const Bytes& salt, unsigned cycles) {
        const std::lock_guard<std::mutex> kept{guard_};
        std::unique_ptr<aes::Aes256>& made = keys_[std::pair{cycles, salt}];

        if (made == nullptr) made = key_of(password_, salt, cycles);

        return *made;
    }

private:
    std::mutex guard_;
    std::string password_;
    std::map<std::pair<unsigned, Bytes>, std::unique_ptr<aes::Aes256>> keys_;
};

namespace {

// The `much` bytes of `file` at `at`, all of them, or the trouble of a file cut short.
[[nodiscard]] Task<Bytes> read_whole(fs::File file, std::uint64_t at, std::size_t much) {
    Bytes made;

    while (made.size() < much) {
        const Bytes some = co_await file.read(at + made.size(), much - made.size());

        if (some.empty()) throw Trouble{Kind::malformed, "The archive is cut short."};

        made.insert(made.end(), some.begin(), some.end());
    }

    co_return made;
}

// A stream of the archive as it shows plain: where it stands there, and what of the file it is,
// decrypted by `sealed` when it is encrypted.
struct Stretch {
    std::uint64_t at = 0;
    std::uint64_t size = 0;
    std::uint64_t from = 0;
    std::optional<Sealed> sealed;
};

// The archive as it would stand without its encryption: a start, its streams, decrypted as they are
// read, and its header.
class Plain final : public fs::Opened {
public:
    // Over `file`: `start`, then the streams `stretches` in their order, decrypted by `keys`, then
    // `header`.
    Plain(fs::File file, std::shared_ptr<Keys> keys, Bytes start, std::vector<Stretch> stretches, Bytes header)
        : file_(std::move(file)), keys_(std::move(keys)), start_(std::move(start)), stretches_(std::move(stretches)), header_(std::move(header)) {
        header_at_ = stretches_.empty() ? start_.size() : stretches_.back().at + stretches_.back().size;
    }

    // Bytes from `at` on, as many as lie in the part it falls into, `most` of them at most.
    Task<Bytes> read(std::uint64_t at, std::size_t most) override {
        if (at < start_.size()) co_return within(start_, at, most);

        if (at >= header_at_) co_return within(header_, at - header_at_, most);

        const auto after = std::upper_bound(stretches_.begin(), stretches_.end(), at, [](std::uint64_t place, const Stretch& one) { return place < one.at; });
        const Stretch& one = *(after - 1);
        const std::uint64_t inside = at - one.at;
        const auto much = static_cast<std::size_t>(std::min<std::uint64_t>(most, one.size - inside));

        if (!one.sealed) co_return co_await read_whole(file_, one.from + inside, much);

        const std::uint64_t first = inside / aes::block * aes::block;
        const std::uint64_t last = (inside + much + aes::block - 1) / aes::block * aes::block;
        aes::Block before = one.sealed->start;

        if (first > 0) {
            const Bytes held = co_await read_whole(file_, one.from + first - aes::block, aes::block);

            std::copy(held.begin(), held.end(), before.begin());
        }

        Bytes made = co_await read_whole(file_, one.from + first, static_cast<std::size_t>(last - first));

        aes::decrypt_chain(keys_->key(one.sealed->salt, one.sealed->cycles), before, made);
        made.erase(made.begin(), made.begin() + static_cast<std::ptrdiff_t>(inside - first));
        made.resize(much);

        co_return made;
    }

    // Nothing is written here.
    Task<void> write(std::uint64_t at, Bytes what) override {
        (void)at;
        (void)what;

        throw Trouble{Kind::unsupported, "The archive is only read."};

        co_return;
    }

    // Up to the end of the header.
    Task<std::uint64_t> size() override { co_return header_at_ + header_.size(); }

    // Nothing waits.
    Task<void> flush() override { co_return; }

private:
    // Up to `most` bytes of `held` from `at` on.
    [[nodiscard]] static Bytes within(const Bytes& held, std::uint64_t at, std::size_t most) {
        if (at >= held.size()) return Bytes{};

        const auto from = static_cast<std::ptrdiff_t>(at);
        const std::size_t much = std::min(most, held.size() - static_cast<std::size_t>(at));

        return Bytes(held.begin() + from, held.begin() + from + static_cast<std::ptrdiff_t>(much));
    }

    fs::File file_;
    std::shared_ptr<Keys> keys_;
    Bytes start_;
    std::vector<Stretch> stretches_;
    Bytes header_;
    std::uint64_t header_at_ = 0;
};

// The start of an archive whose header `header` stands `offset` bytes after it.
[[nodiscard]] Bytes started(std::uint64_t offset, const Bytes& header) {
    Writing told;

    told.little(offset, 8);
    told.little(header.size(), 8);
    told.little(crc32(0, header), 4);

    Writing made;

    for (const std::uint8_t one : signature) made.byte(one);

    made.byte(0);
    made.byte(4);
    made.little(crc32(0, told.made()), 4);
    made.bytes(told.made());

    return made.made();
}

// Whether a folder of `one` is encrypted.
[[nodiscard]] bool encrypted(const Streams& one) {
    return std::any_of(one.folders.begin(), one.folders.end(), [](const Folder& folder) {
        return std::any_of(folder.coders.begin(), folder.coders.end(), [](const Coder& coder) { return same_way(coder.way, way_aes); });
    });
}

// How each stream of `folder`, the first of them `first` among those of `streams`, is encrypted,
// noted in `sealed`, and the encryption taken out of the folder: the step that decrypts goes, what
// came out of it coming from the archive then, `streams` telling how much; one with nothing after
// it becomes a copy.
void unseal(Folder& folder, std::size_t first, Streams& streams, std::vector<std::optional<Sealed>>& sealed) {
    for (;;) {
        std::uint64_t in = 0;
        std::uint64_t out = 0;
        std::size_t which = 0;

        for (; which < folder.coders.size() && !same_way(folder.coders[which].way, way_aes); ++which) {
            in += folder.coders[which].ins;
            out += folder.coders[which].outs;
        }

        if (which == folder.coders.size()) return;

        Coder& coder = folder.coders[which];
        const auto packed = std::find(folder.packed.begin(), folder.packed.end(), in);

        if (coder.ins != 1 || coder.outs != 1) refuse();

        if (packed == folder.packed.end()) throw Trouble{Kind::unsupported, "The archive is encrypted in a way not read here."};

        const std::size_t stream = first + static_cast<std::size_t>(packed - folder.packed.begin());
        const std::uint64_t size = folder.sizes[static_cast<std::size_t>(out)];

        if (streams.packed[stream] % aes::block != 0 || size > streams.packed[stream]) refuse();

        sealed[stream] = sealed_by(coder.properties);
        streams.packed[stream] = size;

        const auto bond = std::find_if(folder.bonds.begin(), folder.bonds.end(), [out](const Bond& one) { return one.out == out; });

        if (bond == folder.bonds.end()) {
            coder.way = bytes_of(way_copy);
            coder.properties.clear();

            continue;
        }

        *packed = bond->in;
        folder.bonds.erase(bond);
        folder.sizes.erase(folder.sizes.begin() + static_cast<std::ptrdiff_t>(out));
        folder.coders.erase(folder.coders.begin() + static_cast<std::ptrdiff_t>(which));

        for (std::uint64_t& one : folder.packed)
            if (one > in) --one;

        for (Bond& one : folder.bonds) {
            if (one.in > in) --one.in;

            if (one.out > out) --one.out;
        }
    }
}

// The bytes the folder `folder` of a packed header unpacks to: its one stream `packed`, decrypted
// by `keys` and unpacked by its steps, one after another; none for steps not known here.
[[nodiscard]] std::optional<Bytes> unpacked_header(const Folder& folder, Bytes packed, Keys* keys) {
    std::uint64_t in = folder.packed.front();

    for (std::size_t taken = 0; taken < folder.coders.size(); ++taken) {
        if (in >= folder.coders.size()) return std::nullopt;

        const Coder& coder = folder.coders[static_cast<std::size_t>(in)];
        const std::uint64_t size = folder.sizes[static_cast<std::size_t>(in)];

        if (coder.ins != 1 || coder.outs != 1) return std::nullopt;

        if (size > header_most) refuse();

        if (same_way(coder.way, way_aes)) {
            Sealed sealed = sealed_by(coder.properties);

            if (packed.size() % aes::block != 0 || size > packed.size()) refuse();

            aes::decrypt_chain(keys->key(sealed.salt, sealed.cycles), sealed.start, packed);
            packed.resize(static_cast<std::size_t>(size));
        } else if (same_way(coder.way, way_lzma)) {
            packed = lzma::decoded(coder.properties, packed, static_cast<std::size_t>(size));
        } else if (!same_way(coder.way, way_copy) || size != packed.size()) {
            return std::nullopt;
        }

        const auto bond = std::find_if(folder.bonds.begin(), folder.bonds.end(), [in](const Bond& one) { return one.out == in; });

        if (bond == folder.bonds.end()) return packed;

        in = bond->in;
    }

    return std::nullopt;
}

// `unsealed`, told by its troubles: malformed for what is no 7z this file makes out.
[[nodiscard]] Task<Unsealed> unsealing(fs::File file, std::shared_ptr<Keys> keys, Path where) {
    Unsealed made{file};
    const std::uint64_t size = co_await file.size();

    if (size < start_size) co_return made;

    const Bytes start = co_await read_whole(file, 0, start_size);

    if (!std::equal(signature.begin(), signature.end(), start.begin(), [](std::uint8_t wanted, std::byte given) { return given == static_cast<std::byte>(wanted); })) co_return made;

    Cursor told{start};

    (void)told.take(12);

    const std::uint64_t offset = told.little(8);
    const std::uint64_t length = told.little(8);
    const std::uint64_t room = size - start_size;

    if (length == 0) co_return made;

    if (offset > room || length > room - offset || length > header_most) refuse();

    Bytes header = co_await read_whole(file, start_size + offset, static_cast<std::size_t>(length));

    if (crc32(0, header) != told.little(4)) refuse();

    // A packed header may hold another; four within one another are more than any packer makes.
    for (int deep = 0; !header.empty() && header.front() == static_cast<std::byte>(packed_header); ++deep) {
        Cursor from{header};

        (void)from.take(1);

        const Streams streams = read_streams(from);

        if (deep == 4 || streams.folders.size() != 1 || streams.folders.front().packed.size() != 1) refuse();

        const Folder& folder = streams.folders.front();
        const bool locked = encrypted(streams);

        if (locked) made.encrypted = made.names_hidden = true;

        if (locked && keys == nullptr) throw Trouble{Kind::denied, "The archive is locked with a password.", where.text()};

        if (streams.at > room || streams.packed.front() > room - streams.at || streams.packed.front() > header_most) refuse();

        Bytes packed = co_await read_whole(file, start_size + streams.at, static_cast<std::size_t>(streams.packed.front()));
        std::optional<Bytes> unpacked;

        try {
            unpacked = unpacked_header(folder, std::move(packed), keys.get());

            if (unpacked && folder.sum && crc32(0, *unpacked) != *folder.sum) refuse();
        } catch (const Trouble& why) {
            if (!locked || why.kind() != Kind::malformed) throw;

            unpacked.reset();
        }

        if (!unpacked && locked) throw Trouble{Kind::denied, "The password does not fit the archive.", where.text()};

        if (!unpacked) co_return made;

        header = std::move(*unpacked);
    }

    Cursor from{header};

    if (from.byte() != header_mark) refuse();

    std::uint8_t mark = from.byte();

    if (mark == properties_mark) {
        while (from.byte() != ending) (void)from.take(from.number());

        mark = from.byte();
    }

    Streams streams;
    std::vector<Stretch> stretches;
    Bytes shown = header;

    if (mark == main_streams) {
        streams = read_streams(from);

        if (encrypted(streams)) made.encrypted = true;
    }

    if (!made.encrypted || keys == nullptr) co_return made;

    std::uint64_t place = start_size;

    if (mark == main_streams) {
        std::vector<std::optional<Sealed>> sealed(streams.packed.size());
        const std::vector<std::uint64_t> stored = streams.packed;
        std::size_t first = 0;
        std::uint64_t at = streams.at;

        for (Folder& one : streams.folders) {
            const std::size_t many = one.packed.size();

            unseal(one, first, streams, sealed);
            first += many;
        }

        for (std::size_t one = 0; one < stored.size(); ++one) {
            if (at > room || stored[one] > room - at) refuse();

            if (streams.packed[one] > 0) stretches.push_back(Stretch{place, streams.packed[one], start_size + at, sealed[one]});

            place += streams.packed[one];
            at += stored[one];
        }

        streams.at = 0;

        Writing written;

        written.byte(header_mark);
        written.byte(main_streams);
        write_streams(written, streams);
        written.bytes(from.rest());
        shown = written.made();
    }

    Bytes opening = started(place - start_size, shown);

    made.file = fs::File{std::make_shared<Plain>(file, keys, std::move(opening), std::move(stretches), std::move(shown))};

    co_return made;
}

// The header that tells of `streams`, which hold a header packed or encrypted.
[[nodiscard]] Bytes telling(const Streams& streams) {
    Writing made;

    made.byte(packed_header);
    write_streams(made, streams);
    made.byte(ending);

    return made.made();
}

// The attributes of a file or folder with the rights `rights`: Windows' own, and those of Unix
// above them, as 7-Zip keeps both.
[[nodiscard]] std::uint32_t attributes_of(bool folder, std::uint16_t rights) { return (folder ? 0x10U : 0x20U) | 0x8000U | ((folder ? 0040000U : 0100000U) | rights) << 16; }

}

// The keys made from `password`, or none without one.
std::shared_ptr<Keys> keys_of(const std::optional<std::string>& password) { return password ? std::make_shared<Keys>(*password) : nullptr; }

// `file`, a 7z at `where`, as libarchive can read it, whether it is encrypted, and whether its
// names are hidden too: without encryption, or with its names open and no `password`, the file
// itself; else the archive it was made from (`Plain`). One that makes no sense here goes to
// libarchive as it is, to be refused or read there. Throws `Trouble`: denied when the names are
// hidden and there is no password or a wrong one, unsupported for an encryption of a kind unknown
// here.
Unsealed unsealed(Loop& on, fs::File file, std::shared_ptr<Keys> keys, const Path& where) {
    try {
        return tal::wait(on, unsealing(file, std::move(keys), where));
    } catch (const Trouble& why) {
        if (why.kind() != Kind::malformed) throw;

        return Unsealed{std::move(file)};
    }
}

// The LZMA2 in `given`, the next bytes of an .xz: its headers, sums and index left out, and the
// mark at the end of each block, so that the blocks make one stream (whose end the caller marks).
// The largest window its blocks need is `window`.
Bytes Unwrapping::feed(std::span<const std::byte> given) {
    Bytes made;

    while (!given.empty() && stage_ != Stage::ended) {
        if (stage_ == Stage::body) {
            const std::size_t much = std::min(left_, given.size());

            made.insert(made.end(), given.begin(), given.begin() + static_cast<std::ptrdiff_t>(much));
            given = given.subspan(much);
            left_ -= much;
            block_at_ += much;

            if (left_ == 0) stage_ = Stage::chunk;

            continue;
        }

        held_.push_back(given.front());
        given = given.subspan(1);

        if (held_.size() >= wanted()) take(made);
    }

    return made;
}

// How many bytes the part being read takes, as far as is known from those held.
std::size_t Unwrapping::wanted() const {
    const std::size_t first = held_.empty() ? 0 : std::to_integer<std::size_t>(held_.front());

    switch (stage_) {
        case Stage::opening: return 12;
        case Stage::block: return first == 0 ? 1 : (first + 1) * 4;
        case Stage::chunk: return first == 0 ? 1 : first < 0x80 ? 3 : first < 0xC0 ? 5 : 6;
        case Stage::closing: return left_;
        case Stage::body:
        case Stage::ended: return 0;
    }

    return 0;
}

// The part held whole taken: what of it is LZMA2 goes into `into`, and the next part follows.
void Unwrapping::take(Bytes& into) {
    const Bytes part = std::exchange(held_, Bytes{});
    const auto first = std::to_integer<std::size_t>(part.front());
    Cursor from{part};

    if (stage_ == Stage::opening) {
        constexpr std::array<std::uint8_t, 6> mark{0xFD, '7', 'z', 'X', 'Z', 0x00};
        constexpr std::array<std::size_t, 16> checks{0, 4, 4, 4, 8, 8, 8, 16, 16, 16, 32, 32, 32, 64, 64, 64};

        for (const std::uint8_t one : mark)
            if (from.byte() != one) refuse();

        (void)from.take(1);
        check_ = checks[from.byte() & 0x0F];
        stage_ = Stage::block;
    } else if (stage_ == Stage::block && first == 0) {
        stage_ = Stage::ended;
    } else if (stage_ == Stage::block) {
        (void)from.take(1);

        const std::uint8_t flags = from.byte();
        const auto skip = [&from] {
            while ((from.byte() & 0x80) != 0) {
            }
        };

        if ((flags & 0x03) != 0) refuse();

        if ((flags & 0x40) != 0) skip();

        if ((flags & 0x80) != 0) skip();

        if (from.byte() != 0x21 || from.byte() != 1) refuse();

        window_ = std::max(window_, static_cast<std::byte>(from.byte()));
        block_at_ = part.size();
        stage_ = Stage::chunk;
    } else if (stage_ == Stage::chunk && first == 0) {
        block_at_ += 1;
        left_ = static_cast<std::size_t>((4 - block_at_ % 4) % 4) + check_;
        stage_ = left_ == 0 ? Stage::block : Stage::closing;
    } else if (stage_ == Stage::chunk) {
        const std::size_t at = first < 0x80 ? 1 : 3;

        left_ = (std::to_integer<std::size_t>(part[at]) << 8 | std::to_integer<std::size_t>(part[at + 1])) + 1;
        block_at_ += part.size();
        into.insert(into.end(), part.begin(), part.end());
        stage_ = Stage::body;
    } else {
        stage_ = Stage::block;
    }
}

// A new 7z written into `into`; with a `lock` encrypted by a key made from its password with a salt
// of its own, the password wiped. `packer` packs a header whole into an .xz.
Composing::Composing(fs::File into, std::optional<archive::Lock> lock, Packer packer) : into_(std::move(into)), packer_(std::move(packer)) {
    if (!lock) return;

    names_ = lock->names;
    salt_ = crypto::random(aes::block);
    key_ = key_of(lock->password, salt_, cycles_written);
    start_ = crypto::random(aes::block);
    crypto::wipe(lock->password);
    std::copy(start_.begin(), start_.end(), before_.begin());
}

// The next file or folder, `member` under `name`; what a file holds follows (`count`).
void Composing::begin(const archive::Member& member, const std::string& name) {
    Stored one;

    one.name = name;
    one.folder = member.type == fs::Type::folder;
    one.attributes = attributes_of(one.folder, member.rights.value_or(one.folder ? 0755 : 0644));

    if (member.modified.time_since_epoch().count() != 0) {
        // Hundreds of nanoseconds since 1601.
        const auto since = std::chrono::duration_cast<std::chrono::nanoseconds>(member.modified.time_since_epoch()).count() / 100 + std::int64_t{116444736000000000};

        if (since > 0) one.modified = static_cast<std::uint64_t>(since);
    }

    stored_.push_back(std::move(one));
}

// The bytes `plain` of the file begun last, which go to be packed: counted and summed.
void Composing::count(std::span<const std::byte> plain) {
    stored_.back().size += plain.size();
    stored_.back().sum = crc32(stored_.back().sum, plain);
}

// `packed`, the next bytes of the .xz the files are packed into, added to the archive.
void Composing::feed(Loop& on, std::span<const std::byte> packed) { add(on, unwrapping_.feed(packed), false); }

// The archive ended: the stream of the files closed, the header after it (`hidden` when the names
// are, `packed` in an archive without encryption), and the start, which stood empty until now. An
// archive of nothing is its start alone.
void Composing::finish(Loop& on) {
    Bytes start = started(0, Bytes{});

    if (!stored_.empty()) {
        if (compressed_ > 0) add(on, Bytes(1), true);

        Bytes last = header();

        if (names_) last = hidden(on, std::move(last));
        else if (key_ == nullptr) last = packed(on, std::move(last));

        start = started(at_ == 0 ? 0 : at_ - start_size, last);
        put(on, std::move(last));
    }

    tal::wait(on, into_.write(0, std::move(start)));
    tal::wait(on, into_.flush());
}

// The header `whole` packed into one more stream of the archive, and the small header that tells of
// it, as 7-Zip does: a header of many files is long. One that packing does not make shorter stays.
Bytes Composing::packed(Loop& on, Bytes whole) {
    Unwrapping unwrapping;
    Bytes stream = unwrapping.feed(packer_(whole));

    stream.push_back(std::byte{0});

    Streams streams;
    Folder folder;
    Coder coder;

    coder.way = bytes_of(way_lzma2);
    coder.properties.push_back(unwrapping.window());
    folder.coders.push_back(std::move(coder));
    folder.packed.push_back(0);
    folder.sizes.push_back(whole.size());
    folder.sum = crc32(0, whole);
    streams.at = at_ == 0 ? 0 : at_ - start_size;
    streams.packed.push_back(stream.size());
    streams.folders.push_back(std::move(folder));

    Bytes told = telling(streams);

    if (stream.size() + told.size() >= whole.size()) return whole;

    put(on, std::move(stream));

    return told;
}

// The header `whole` encrypted into one more stream of the archive, and the small header that tells
// of it.
Bytes Composing::hidden(Loop& on, Bytes whole) {
    Streams streams;
    Folder folder;
    Coder coder;
    Bytes start = crypto::random(aes::block);
    aes::Block before{};

    coder.way = bytes_of(way_aes);
    coder.properties = sealed_as(salt_, start);
    folder.coders.push_back(std::move(coder));
    folder.packed.push_back(0);
    folder.sizes.push_back(whole.size());
    folder.sum = crc32(0, whole);
    std::copy(start.begin(), start.end(), before.begin());
    whole.resize((whole.size() + aes::block - 1) / aes::block * aes::block);
    aes::encrypt_chain(*key_, before, whole);
    streams.at = at_ == 0 ? 0 : at_ - start_size;
    streams.packed.push_back(whole.size());
    streams.folders.push_back(std::move(folder));
    put(on, std::move(whole));

    return telling(streams);
}

// `some` of the stream of the files put into the archive; with a key encrypted by whole blocks,
// what is left over waiting for more, or, at the end (`last`), filled up with zeros.
void Composing::add(Loop& on, Bytes some, bool last) {
    compressed_ += some.size();

    if (key_ == nullptr) {
        if (!some.empty()) put(on, std::move(some));

        return;
    }

    waiting_.insert(waiting_.end(), some.begin(), some.end());

    if (last) waiting_.resize((waiting_.size() + aes::block - 1) / aes::block * aes::block);

    const std::size_t whole = waiting_.size() / aes::block * aes::block;

    if (whole == 0) return;

    Bytes ready(waiting_.begin(), waiting_.begin() + static_cast<std::ptrdiff_t>(whole));

    waiting_.erase(waiting_.begin(), waiting_.begin() + static_cast<std::ptrdiff_t>(whole));
    aes::encrypt_chain(*key_, before_, ready);
    put(on, std::move(ready));
}

// `some` written after what the archive holds, room for its start left before the first of it.
void Composing::put(Loop& on, Bytes some) {
    if (at_ == 0) {
        tal::wait(on, into_.write(0, Bytes(start_size)));
        at_ = start_size;
    }

    const std::size_t much = some.size();

    tal::wait(on, into_.write(at_, std::move(some)));
    at_ += much;
}

// The header of the archive: the one stream of the files that hold anything, packed by LZMA2 and,
// with a key, encrypted, how it splits into them with their sums, and every file and folder by its
// name, its time and its attributes.
Bytes Composing::header() const {
    Writing made;
    std::vector<const Stored*> held;

    for (const Stored& one : stored_)
        if (one.size > 0) held.push_back(&one);

    made.byte(header_mark);

    if (!held.empty()) {
        Streams streams;
        Folder folder;
        Coder unpacking;
        std::uint64_t whole = 0;

        for (const Stored* one : held) whole += one->size;

        unpacking.way = bytes_of(way_lzma2);
        unpacking.properties.push_back(unwrapping_.window());
        folder.coders.push_back(std::move(unpacking));
        folder.sizes.push_back(whole);

        if (key_ == nullptr) {
            folder.packed.push_back(0);
            streams.packed.push_back(compressed_);
        } else {
            Coder decrypting;

            decrypting.way = bytes_of(way_aes);
            decrypting.properties = sealed_as(salt_, start_);
            folder.coders.push_back(std::move(decrypting));
            folder.bonds.push_back(Bond{0, 1});
            folder.packed.push_back(1);
            folder.sizes.push_back(compressed_);
            streams.packed.push_back((compressed_ + aes::block - 1) / aes::block * aes::block);
        }

        streams.folders.push_back(std::move(folder));
        made.byte(main_streams);
        write_streams(made, streams);
        made.byte(substreams);

        if (held.size() > 1) {
            made.byte(counts_mark);
            made.number(held.size());
            made.byte(sizes_mark);

            for (std::size_t at = 0; at + 1 < held.size(); ++at) made.number(held[at]->size);
        }

        made.byte(sums_mark);
        made.byte(1);

        for (const Stored* one : held) made.little(one->sum, 4);

        made.byte(ending);
        made.byte(ending);
    }

    made.byte(files_mark);
    made.number(stored_.size());

    std::vector<bool> empty;
    std::vector<bool> files;
    std::vector<bool> timed;
    Writing names;
    Writing times;
    Writing attributes;

    names.byte(0);

    for (const Stored& one : stored_) {
        empty.push_back(one.size == 0);

        if (one.size == 0) files.push_back(!one.folder);

        timed.push_back(one.modified.has_value());

        names.bytes(utf16(one.name));
        names.little(0, 2);
    }

    if (held.size() < stored_.size()) {
        Writing which;

        which.bits(empty);
        made.property(empty_streams, which);

        if (std::find(files.begin(), files.end(), true) != files.end()) {
            Writing those;

            those.bits(files);
            made.property(empty_files, those);
        }
    }

    made.property(names_mark, names);

    if (std::find(timed.begin(), timed.end(), true) != timed.end()) {
        times.byte(0);
        times.bits(timed);
        times.byte(0);

        for (const Stored& one : stored_)
            if (one.modified) times.little(*one.modified, 8);

        made.property(modified_mark, times);
    }

    attributes.byte(1);
    attributes.byte(0);

    for (const Stored& one : stored_) attributes.little(one.attributes, 4);

    made.property(attributes_mark, attributes);
    made.byte(ending);
    made.byte(ending);

    return made.made();
}

}
