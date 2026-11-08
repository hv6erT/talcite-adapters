#include "tal/testing.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>
#include <string>
#include <string_view>

#include "talcite/seam.hpp"
#include "talcite/unpack.hpp"

#include "unpack.hpp"

using namespace talcite;

// The miniz adapter on gzip and raw DEFLATE: samples made by Python's gzip and zlib modules (written
// out as hex), a long stream built here from stored blocks, fed whole and in small pieces, and
// damaged data, which must be refused rather than give a shorter output.

namespace {

// Bytes from a string of lower-case hexadecimal digits.
Bytes unhexed(std::string_view hex) {
    Bytes made;

    const auto value = [](char one) { return one <= '9' ? one - '0' : one - 'a' + 10; };

    for (std::size_t at = 0; at + 1 < hex.size(); at += 2) made.push_back(static_cast<std::byte>(value(hex[at]) * 16 + value(hex[at + 1])));

    return made;
}

// A gzip member with the file name "ala.txt" in its header.
constexpr std::string_view named =
    "1f8b08080000000002ff616c612e7478740073cc4954c84d54c8ce2f49d45100d320ae634eaa1e170089f932421b000000";

// Two gzip members, one after the other: "pierwszy " and "drugi".
constexpr std::string_view two =
    "1f8b08000000000002ff2bc84c2d2a2faeaa5400003f9fe7e8090000001f8b08000000000002ff4b292a4dcf0400a0c04e2705000000";

// Raw DEFLATE of "surowy DEFLATE " twenty times.
constexpr std::string_view raw = "2b2e2dca2faf54707175f3710c7155281ee5e2e60200";

// The zlib stream (RFC 1950) of "zlib jak w PDF " twenty times.
constexpr std::string_view framed = "789cabcac94c52c84acc56285708707153a81ae5e2e60200d9fd5e61";

// The CRC-32 of the bytes (the gzip polynomial), computed here bit by bit.
std::uint32_t crc_of(const Bytes& given) {
    std::uint32_t made = 0xFFFFFFFFu;

    for (const std::byte one : given) {
        made ^= std::to_integer<std::uint32_t>(one);

        for (int bit = 0; bit < 8; ++bit) made = (made >> 1) ^ (0xEDB88320u & (0u - (made & 1u)));
    }

    return ~made;
}

// Appends a 32-bit number, little-endian.
void put_long(Bytes& into, std::uint32_t value) {
    for (int at = 0; at < 4; ++at) into.push_back(static_cast<std::byte>((value >> (8 * at)) & 0xFF));
}

// A gzip member of the bytes in stored (uncompressed) DEFLATE blocks of at most 65535 bytes, with
// a correct trailer.
Bytes stored(const Bytes& given) {
    Bytes made = unhexed("1f8b08000000000000ff");

    std::size_t at = 0;

    do {
        const std::size_t much = std::min<std::size_t>(65535, given.size() - at);
        const bool last = at + much == given.size();

        made.push_back(static_cast<std::byte>(last ? 1 : 0));
        made.push_back(static_cast<std::byte>(much & 0xFF));
        made.push_back(static_cast<std::byte>(much >> 8));
        made.push_back(static_cast<std::byte>(~much & 0xFF));
        made.push_back(static_cast<std::byte>((~much >> 8) & 0xFF));
        made.insert(made.end(), given.begin() + static_cast<std::ptrdiff_t>(at), given.begin() + static_cast<std::ptrdiff_t>(at + much));

        at += much;
    } while (at < given.size());

    put_long(made, crc_of(given));
    put_long(made, static_cast<std::uint32_t>(given.size()));

    return made;
}

// Unpacks the bytes fed in pieces of `piece` bytes and says whether the stream ended; the text of the
// output goes to `into`.
bool unpacked(Packing which, const Bytes& given, std::size_t piece, std::string& into) {
    const Seam<UnpackProvider> seam{adapters::miniz::provider()};
    const std::unique_ptr<Unpacking> one = seam.provider().started(which);

    for (std::size_t at = 0; at < given.size(); at += piece) {
        const std::size_t much = std::min(piece, given.size() - at);
        const Bytes out = one->fed(std::span<const std::byte>{given.data() + at, much});

        into += text(out);
    }

    return one->ended();
}

// Whether unpacking the bytes is refused (`Refused`).
bool refused(Packing which, const Bytes& given) {
    try {
        std::string ignored;

        (void)unpacked(which, given, given.size(), ignored);
    } catch (const Refused&) {
        return true;
    }

    return false;
}

}

// A gzip member with a file name in its header unpacks whole and in pieces of one and seven bytes;
// two members follow each other; raw DEFLATE and a zlib stream unpack too. The stream has ended
// only once a member's trailer is in.
TRIAL("miniz: gzip with a name, two members, raw DEFLATE and zlib, whole and in pieces") {
    for (const std::size_t piece : {std::size_t{1000}, std::size_t{1}, std::size_t{7}}) {
        std::string made;

        OUGHT(unpacked(Packing::gzip, unhexed(named), piece, made));
        SAME(made, std::string{"Ala ma kota, a kot ma Ale.\n"});

        made.clear();

        OUGHT(unpacked(Packing::gzip, unhexed(two), piece, made));
        SAME(made, std::string{"pierwszy drugi"});

        made.clear();

        OUGHT(unpacked(Packing::deflate, unhexed(raw), piece, made));

        std::string wanted;

        for (int at = 0; at < 20; ++at) wanted += "surowy DEFLATE ";

        SAME(made, wanted);

        made.clear();

        OUGHT(unpacked(Packing::zlib, unhexed(framed), piece, made));

        wanted.clear();

        for (int at = 0; at < 20; ++at) wanted += "zlib jak w PDF ";

        SAME(made, wanted);
    }

    const Bytes cut = unhexed(named.substr(0, named.size() - 4));
    std::string partial;

    OUGHT(!unpacked(Packing::gzip, cut, cut.size(), partial));
}

// A long stream, over a few strides of output and over one stored block, comes out whole whether it
// is fed at once or in uneven pieces.
TRIAL("miniz: a long stream unpacks whole, fed at once or in pieces") {
    Bytes data;

    for (std::size_t at = 0; at < 200'000; ++at) data.push_back(static_cast<std::byte>((at * 31 + at / 7) & 0xFF));

    const Bytes packed = stored(data);

    for (const std::size_t piece : {packed.size(), std::size_t{4093}, std::size_t{3}}) {
        std::string made;

        OUGHT(unpacked(Packing::gzip, packed, piece, made));
        SAME(made.size(), data.size());
        OUGHT(made == text(data));
    }
}

// Damage is refused: not gzip at all, another method, reserved flags, a wrong checksum, a wrong
// length, damaged DEFLATE, and bytes after the end of a raw stream; for zlib a wrong Adler-32, a
// header whose check fails, one that wants a preset dictionary, and bytes after the trailer. A zlib
// stream cut before its checksum has not ended. Nine bytes the fuzzer found make miniz give output
// forever without taking input (a code table with no end of block); they are refused, in zlib and
// in raw DEFLATE, instead of filling the memory.
TRIAL("miniz: damaged data is refused, not shortened") {
    OUGHT(refused(Packing::gzip, unhexed("00112233445566778899")));
    OUGHT(refused(Packing::gzip, unhexed("1f8b07000000000000ff")));
    OUGHT(refused(Packing::gzip, unhexed("1f8b08200000000000ff")));

    Bytes checksum = unhexed(named);

    checksum[checksum.size() - 8] ^= std::byte{0x01};

    OUGHT(refused(Packing::gzip, checksum));

    Bytes length = unhexed(named);

    length[length.size() - 1] ^= std::byte{0x01};

    OUGHT(refused(Packing::gzip, length));

    OUGHT(refused(Packing::deflate, unhexed("ffffffffffff")));

    Bytes trailing = unhexed(raw);

    trailing.push_back(std::byte{0x00});

    OUGHT(refused(Packing::deflate, trailing));

    Bytes adler = unhexed(framed);

    adler.back() ^= std::byte{0x01};

    OUGHT(refused(Packing::zlib, adler));
    OUGHT(refused(Packing::zlib, unhexed("7802")));
    OUGHT(refused(Packing::zlib, unhexed("78bb")));

    Bytes after = unhexed(framed);

    after.push_back(std::byte{0x0A});

    OUGHT(refused(Packing::zlib, after));

    OUGHT(refused(Packing::zlib, unhexed("78daad560000000000")));
    OUGHT(refused(Packing::deflate, unhexed("ad560000000000")));

    std::string short_one;

    OUGHT(!unpacked(Packing::zlib, unhexed(framed.substr(0, framed.size() - 2)), 1000, short_one));

    const Seam<UnpackProvider> seam{adapters::miniz::provider()};

    SAME(seam.provider().name(), std::string_view{"miniz"});
}
