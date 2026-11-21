#include "tal/testing.hpp"

#include <algorithm>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <string>
#include <string_view>
#include <system_error>
#include <vector>

#include "talcite/archive.hpp"
#include "talcite/bytes.hpp"
#include "talcite/fs.hpp"
#include "talcite/seam.hpp"
#include "talcite/unpack.hpp"

#include "unpack.hpp"

using namespace talcite;

// Archives with real compression, through miniz: a ZIP and a .tar.gz made by Python's zipfile,
// tarfile and gzip modules (written out as hex), with a deflated member larger than one piece of
// the reader, a stored one with a UTF-8 name, a folder, a pax name and a long one. A deflated
// member with one byte changed must be refused, and leave nothing behind.

namespace {

namespace stood = std::filesystem;

constexpr std::string_view zip_hex =
    "504b03041400000008008f526c582fb83aff3a000000800700001400000048656174202831393935292f486561742e73"
    "727433e43230b00221431d030303055d5d3b05a880114880cb2fb120b3b85221255fc12335b1848bcb7054fda8fa51f5"
    "a3ea47d58faa1f554fb17a00504b03041400000008008f526c58b1a33a6fdf0000005034030014000000486561742028"
    "31393935292f64757a792e62696eedc2010d00000c02a0ac6aff0e0f7218e9a2aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaeabf07504b03"
    "041400000800008f526c58de85839f07000000070000000b000000c5bbc3b3c582772e747874c5bcc3b3c58277504b01"
    "0214031400000008008f526c582fb83aff3a000000800700001400000000000000000000008001000000004865617420"
    "2831393935292f486561742e737274504b010214031400000008008f526c58b1a33a6fdf000000503403001400000000"
    "0000000000000080016c00000048656174202831393935292f64757a792e62696e504b010214031400000800008f526c"
    "58de85839f07000000070000000b000000000000000000000080017d010000c5bbc3b3c582772e747874504b05060000"
    "000003000300bd000000ad0100000000";

constexpr std::string_view tgz_hex =
    "1f8b08000000000002ffeddab14ec24018c0f19b798a1b7529bdde1d2783d1d1c918dee09212c410205022321a8dcf60"
    "7c0c37e3267d2fdbc6881070b245d2ff6f39fe5d18be941bf83aa3617f288f54bb7d72dc14e50833cedae2cc6c9ec567"
    "a55de48cfa7aeeac73425a5181d934f193ec2b453d757ecebf88603a49fe7efe2d6376cc5f399bcfdfd8c838179afcb9"
    "5246474286ccbf74977edc9fdec978248be137689aa6699aa6699aa6699aa6699aa6699aa6699aa669ba8e7de8ffff07"
    "cda0797ee5e7175d1f7727e5edff6cd9fbf9deff8922bdb60b14aa3052919073f63f4aa78c93639f5c9fae2d02c57b12"
    "24f3a421b0a7fdaf92a6fafbfe57be02a6d7f7bf74d8ca0ef6bf2a100f663d2f877e71eb79196ae83fdcffe1eab76175"
    "ff6beeff2ae8d696eb7fe1d3f78fd7f47ef9c4855ca7fb7fe1cf32f9cc2bdcff2e56c037f7bfb5b5dcff55e82d9fd397"
    "c1f251def8f42d7de085000000000000000000008003f509094acc3e00500000";

// Bytes from a string of lower-case hexadecimal digits.
Bytes unhexed(std::string_view hex) {
    Bytes made;

    const auto value = [](char one) { return one <= '9' ? one - '0' : one - 'a' + 10; };

    for (std::size_t at = 0; at + 1 < hex.size(); at += 2) made.push_back(static_cast<std::byte>(value(hex[at]) * 16 + value(hex[at + 1])));

    return made;
}

// A fresh empty directory, removed with what it holds.
class Nook {
public:
    // Creates the directory under a name unique to this process and object.
    Nook() {
        static std::atomic<int> counted{0};

        where_ = stood::temp_directory_path() /
                 stood::path{"talcite-adapters-archive-" + std::to_string(++counted) + "-" + std::to_string(reinterpret_cast<std::uintptr_t>(this))};

        std::error_code ignored;

        stood::remove_all(where_, ignored);
        stood::create_directories(where_, ignored);
    }

    // Removes the directory, ignoring errors.
    ~Nook() {
        std::error_code ignored;

        stood::remove_all(where_, ignored);
    }

    Nook(const Nook&) = delete;
    Nook& operator=(const Nook&) = delete;

    // The directory.
    [[nodiscard]] const stood::path& where() const { return where_; }

private:
    stood::path where_;
};

// Writes the bytes to the file.
void put(const stood::path& where, const Bytes& what) {
    std::ofstream out{where, std::ios::binary};

    out.write(reinterpret_cast<const char*>(what.data()), static_cast<std::streamsize>(what.size()));
}

// The text of the file, empty when it cannot be read.
std::string read(const stood::path& where) {
    std::ifstream in{where, std::ios::binary};

    return {std::istreambuf_iterator<char>{in}, std::istreambuf_iterator<char>{}};
}

// The miniz unpacker.
Seam<UnpackProvider> miniz() { return Seam<UnpackProvider>{adapters::miniz::provider()}; }

}

// The deflated members come out whole, the large one in many pieces, and the stored one with its
// UTF-8 name.
TRIAL("Archive: a ZIP with deflated members extracts through miniz") {
    const Nook nook;
    const stood::path where = nook.where() / "napisy.zip";

    put(where, unhexed(zip_hex));

    const archive::Archive got = archive::opened(where, miniz()).get();

    SAME(got.members().size(), std::size_t{4});

    const stood::path to = nook.where() / "wynik";

    SAME(got.extracted({archive::Pick{{}, to}}).get().size(), std::size_t{0});

    std::string subtitles;

    for (int at = 0; at < 40; ++at) subtitles += "1\n00:00:01,000 --> 00:00:02,000\nNapisy do Heat\n\n";

    std::string big;

    for (int at = 0; at < 70000; ++at) big += "abc";

    SAME(read(to / "Heat (1995)" / "Heat.srt"), subtitles);
    OUGHT(read(to / "Heat (1995)" / "duzy.bin") == big);
    SAME(read(to / fs::from_string("\xC5\xBB\xC3\xB3\xC5\x82w.txt")), std::string{"\xC5\xBC\xC3\xB3\xC5\x82w"});
}

// One byte changed in the deflated data: the inflater or the CRC-32 refuses the member, and no file
// of it stays.
TRIAL("Archive: a damaged deflated member is refused and leaves nothing") {
    const Nook nook;
    const stood::path where = nook.where() / "zly.zip";

    Bytes bent = unhexed(zip_hex);

    bent[158 + 100] ^= std::byte{0x5A};

    put(where, bent);

    const archive::Archive got = archive::opened(where, miniz()).get();

    bool refused = false;

    try {
        static_cast<void>(got.extracted({archive::Pick{"Heat (1995)/duzy.bin", nook.where() / "duzy.bin"}}).get());
    } catch (const std::exception&) {
        refused = true;
    }

    OUGHT(refused);
    OUGHT(!stood::exists(nook.where() / "duzy.bin"));
}

// A .tar.gz from Python: the folder with its time, a pax name with Polish letters, a name past
// ustar's hundred bytes, and the files whole.
TRIAL("Archive: a tar.gz extracts through miniz") {
    const Nook nook;
    const stood::path where = nook.where() / "kopia.tar.gz";

    put(where, unhexed(tgz_hex));

    const archive::Archive got = archive::opened(where, miniz()).get();

    SAME(got.members().size(), std::size_t{4});

    const stood::path to = nook.where() / "wynik";

    SAME(got.extracted({archive::Pick{"Ronin (1998)", to}}).get().size(), std::size_t{0});

    std::string subtitles;

    for (int at = 0; at < 500; ++at) subtitles += "Napisy do Ronin\n";

    SAME(read(to / "Ronin.srt"), subtitles);
    SAME(read(to / (std::string(120, 'd') + ".txt")), std::string{"dluga nazwa"});
    SAME(read(to / fs::from_string("za\xC5\xBC\xC3\xB3\xC5\x82\xC4\x87.txt")), std::string{"g\xC4\x99\xC5\x9Bl\xC4\x85 ja\xC5\xBA\xC5\x84"});
    SAME(fs::modified(to).get().time_since_epoch().count(), std::int64_t{1'600'000'000});
}

// A .tar.gz cut in the middle of its gzip stream is refused, not read as a shorter archive.
TRIAL("Archive: a tar.gz cut short is refused") {
    const Nook nook;
    const stood::path where = nook.where() / "uciete.tar.gz";

    Bytes cut = unhexed(tgz_hex);

    cut.resize(cut.size() / 2);

    put(where, cut);

    bool refused = false;

    try {
        static_cast<void>(archive::opened(where, miniz()).get());
    } catch (const std::exception&) {
        refused = true;
    }

    OUGHT(refused);
}

// A .tar.gz whose tar ends right after its last member, without the closing zeros, and whose gzip
// lacks its trailer (CRC-32 and length): the end of the stream is reached, and the gzip stream that
// did not end there is refused.
TRIAL("Archive: a tar.gz whose gzip ends without its trailer is refused") {
    const Nook nook;
    const stood::path where = nook.where() / "bez.tar.gz";

    put(where, unhexed("1f8b08000000000002ff4bd42ba92861a02d300002331313300d04e8b48181a12183a189a99189b9b9810958dcccdccc8041c180810ea0b4b8"
                       "24b1086825c3c80449a9550ad9f979c9890ca360240200"));

    bool refused = false;

    try {
        static_cast<void>(archive::opened(where, miniz()).get());
    } catch (const std::exception&) {
        refused = true;
    }

    OUGHT(refused);
}
