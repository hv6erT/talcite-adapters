#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "tal/archive.hpp"
#include "tal/bytes.hpp"
#include "tal/executor.hpp"
#include "tal/fs.hpp"
#include "tal/text.hpp"
#include "tal/trouble.hpp"

#include "tal/testing.hpp"

#include "aes.hpp"
#include "libarchive.hpp"
#include "lzma.hpp"

// Encrypted 7z archives through the adapter of libarchive: AES-256 and bare LZMA by themselves; the
// archives of 7-Zip 23.01 read, with their names open and hidden, packed or only stored, and by
// branches of several streams; archives written and read back, and written anew with their password;
// and damage at every byte, which ends in a trouble or in what was packed, never in anything else.
// Where nothing sums by SHA-256 (a system without digests, and tal told to make none), the adapter knows
// no passwords for 7z, and the trials of whole archives pass by.

namespace {

using tal::Bytes;
using tal::Kind;
using tal::Path;
using tal::archive::Archive;
using tal::archive::Encryption;
using tal::archive::Format;
using tal::archive::Lock;
using tal::archive::Member;
using tal::archive::Refusal;

namespace aes = tal::adapters::libarchive::aes;
namespace lzma = tal::adapters::libarchive::lzma;

constexpr std::string_view packed_bare =
    "0024184adab9a4486020b5da00e8c98ca61d7f2fe60e1c6cdd603627626481d69c7c00bbbf3c5eb8cb373d7fd10d9ad5"
    "a2c601aeab0485a8c4d747f62fdf126b07519e97e59d23063b33a8b50f1ebf0f25d5690dccc43a15c1318f9812bc756e"
    "597e814cc5b4929c99c7ccc12663a1cd6b53717a97c510acc78626fb614142d11ee6df9fee3977a69651182cc63f1610"
    "32e08008209064d20e1e71831be21dee2ac74f49d4c0de6036373711689f7880e4f710079779536d0070a541ff846650"
    "554a0a796009e974db676862610f22f99004a0698e6c3a586a3e219283bfd6cd7e80ad9f4ad612dfbed1f14106493a99"
    "5a3e8366df7603118097c70caadcf2782f22b983f1cd7d708aff98e33d60157b8fb2bf3fd85c31a0f8f802ded1b00361"
    "02b856b8a1bc2173e3feed99d34106ac613db74c5ffedf6840";

constexpr std::string_view locked_open =
    "377abcaf271c0004f69bc188f100000000000000220000000000000091190ff7dafe98daae454ceed3911ebf4b75ca23"
    "8c300a758aa86b44168e5ab3b62de59b839e5645e8fa376a8665e9e1095c998769960c532c7ba0a503ed509189d6ee18"
    "15187581c0bd5f8025b63b04e409c746be37363f9ba80866ababd07b5dbb45070000813307ae0fd38fe3fd40bb94643b"
    "39a47ae76a20fbb751d229e23dcb31e8c67cb4acbe36f27d439a945ccaf0a0c63279960759532a8a8abb72d6576216f4"
    "fde16be8c650f9b5f198a5184bed2cae4ce7929e16ffc108a1bc10d6cfc219dfa9494cd519313b58c9ee497ffca38aba"
    "b87bce94bfc5b4eb98d9f461f495939319d140c290bae7e7325fa92c15a40000001706600109809100070b0100012303"
    "0101055d001000000c80ba0a015e860ae70000";

constexpr std::string_view locked_hidden =
    "377abcaf271c000468fa0e6cf0000000000000003e000000000000004879b8184b509ba9aa207e0923bfe34d43d7016d"
    "37fc1617cc0db4525a6931e86c341e4e1d3dc265cacae2d891097824fe5dea3559b5c058af23c922c12f4870d1fd2a1b"
    "dfba4c373800ee512566d60c35b07b24381a8fd9db8a57649626cbe66b890f149063253a9430a23cfb1d03ceb3e5b1d5"
    "a44468d62f628a5fd68297ff8653b05086c468a4556dec106b0b4ead83037be4721824f06ca0af79a35517e4d59c4d60"
    "5ab921c18ce374679a987c9928bf92eca588bbfa1706c60f87f8336a2f2d4ad03ef0ab995e65723421130a52ed7313bc"
    "7dd05d3ebeba6fe1ad26f9788988fe85db15ba9eb0ff69e91c941c7838edc3701706600109809000070b0100022406f1"
    "070112530f63684dc217eebfd24930384c883be2e723030101055d0010000001000c809080ba0a011f0495bf0000";

constexpr std::string_view locked_copied =
    "377abcaf271c0004c531efb3a0000000000000002f00000000000000e2b53a650d66d758ae0fb0ff9c95fe13a7200e64"
    "f93e6165f0233608b2e542752ea5248b19e6574051442de655645cd8f2826cda1bc718def051445ab27654afb67d23e8"
    "9d8aad1515a7811e460d00e227cba1423f243cca0eb0e3a9e4e3feb57a7925f0467b32ac197196cbd5353f139f5b55a3"
    "2b8650cc86634fce545c18cf12dde6860897126760fafb52dd8408a040468b37c26f1665ed4fe1b5fd426b282fc65b25"
    "1706200109808000070b0100012406f1070112530f3b72b848ba305b89dcbe217e94f44a510c720a01ed67569d0000";

constexpr std::string_view locked_branched =
    "377abcaf271c000434681b115f010000000000002300000000000000a0f6761b441dfa731e2640c2df094c4d8f43abdf"
    "02f93d16e3f0e096034abcacda435b60adf749f63e103e5e9c8d1c5c76d3473a65aa9a0083badf3726e749744e0eaa3a"
    "5c35b5c779c1dab8c6e921e368a3c060552462c9a296fe821418ea3f20e128daa525c2f6bc0333f317f1949d8828f28c"
    "5cf9fb2afd4153ad281b3ca3daa7acd90000813307ae6dc317f44ce3aa45835b396772cd3878184bc8ebc580a9b8944d"
    "67ec493a5f5ee367d8a8023f06fe6f20c3c4531fd81c9c72fbb76ac73449e1be066323cd9b0b9f03167f34bb3ff4e791"
    "2fc1c2445b2b39273e638a0f86aa75afeb64a0a9ec7690850bc12712583d7db1c7482f96bf054a3db5b17f9a86867ccb"
    "f72a6732b40bdabd2bf373b037cb17be7dc64107fae83343890e1b9dfe4d9fe6bbbf3f902bcfd2be168d5422913f744e"
    "2df46740ddd86fded3a5ec260a96e29d817490cb730e191d9b1235b492a693f090d4cafa06c2fa18de74a48000000017"
    "068080010980df00070b01000123030101055d001000000c811e0a0173b29b9e0000";


// Archives of this adapter whose key is summed 2^4 times instead of 2^19, so that many trials of
// them take no time.
constexpr std::string_view quick_open =
    "377abcaf271c000468b19a926000000000000000c700000000000000940e14959a7368ffa079abce27785a9b6726ea68"
    "1f64da70933c4c00c56bd240a5db94b6ee7f9ab41f200e0e140dfd63c55deac711ebb9259282acb0e9872f6a493ca278"
    "8a7e141fb7b4ff16439706ab0a60847a5f3c59611aefe8affa80a652bd7f28a30104060001096000070b010002212101"
    "162406f1070122c4ffb71d7d1b5da90571df45a553d762ac50643d3b874db87b5d90e81ccdc1ebe97900010c81315200"
    "080d02091d0a019d59b288ee15d9ce000005030e01200f0180113d007300650063007200650074002e00740078007400"
    "00007c01f300420177002e00740078007400000065006d007000740079002e007400780074000000141b00e0000060ba"
    "17bf9bda010060ba17bf9bda010060ba17bf9bda01150e01002080a4812080a4812080a4810000";

constexpr std::string_view quick_hidden =
    "377abcaf271c00046d062750300100000000000041000000000000004f527344ed5ce2b04b700c05162c6b228fbc83c0"
    "99ad3aefc97927035ceda0a947fea708b63a6c11f23ff02ff0e02dfe43a4b3fc6300d2ac60761f3b15aa8ea2089177eb"
    "2bf77bc75f72e7ef036395cfd271bbc6d0feffa16d397b856177872b33281d514fc17f3e16bdbf65f227a9374075e1b0"
    "815f32a047e5a3bf0e3a08e024a46730d2e976c9994abb85a9732dbcdd476f97de78024200700d428483a658cc55e615"
    "34c177f69f8c3c40e191ba906d4168fce196599a09f38bbd1ebcacd868afde6fdfbebd5c4be17d4736c7d57953a903e8"
    "c07de18c70ebb85cd4e7eda157d28d5c9b11e1b74cddcd1f1f08810eb573b862fb5c8fab800b239d6d0fafa10f622316"
    "a5cfd4b49a1a7ce61905f2d7649c81991f9c0bfab990aef054af2ff3a2fd7f40094aa2254ff385a0773f62f4a50f0674"
    "170660010980d000070b0100012406f1070122c4fffde770ebc8db5edc75a1c5a4d124694599c205d47ef5db63f611ee"
    "208a6e02c50c80c70a0080495d4b9d0000";

// Bytes from a string of lower-case hexadecimal digits.
Bytes lump(std::string_view hex) {
    Bytes made;
    const auto value = [](char one) { return one >= '0' && one <= '9' ? one - '0' : one - 'a' + 10; };

    for (std::size_t at = 0; at + 1 < hex.size(); at += 2) made.push_back(static_cast<std::byte>(value(hex[at]) * 16 + value(hex[at + 1])));

    return made;
}

// The block `hex` tells.
aes::Block block(std::string_view hex) {
    const Bytes from = lump(hex);
    aes::Block made{};

    std::copy(from.begin(), from.end(), made.begin());

    return made;
}

// The kind of the trouble `work` ends in, or nothing when it ends well.
template <typename T>
std::optional<Kind> trouble_of(tal::Loop& loop, tal::Task<T> work) {
    try {
        (void)tal::wait(loop, std::move(work));
    } catch (const tal::Trouble& trouble) {
        return trouble.kind();
    }

    return std::nullopt;
}

// Bytes no packer makes smaller, always the same.
Bytes noise(std::size_t much) {
    Bytes made(much);
    std::uint32_t state = 1;

    for (std::byte& one : made) {
        state = state * 1664525 + 1013904223;
        one = static_cast<std::byte>(state >> 24);
    }

    return made;
}

// The adapter over files in memory.
struct Desk {
    // A home with nothing in it.
    Desk() { tal::wait(loop, memory->make(Path{"/home"})); }

    // Writes `bytes` as the archive `name`.
    Path put(const std::string& name, const Bytes& bytes) {
        const Path at = Path{"/home"} / name;

        tal::wait(loop, memory->write(at, bytes));

        return at;
    }

    // The archive at `where`, opened with `password`.
    Archive open(const Path& where, std::optional<std::string> password = std::nullopt) { return tal::wait(loop, tal::archive::opened(where, files, adapter, std::move(password))); }

    // What the member `name` of `archive` holds.
    std::string text(const Archive& archive, const char* name) {
        const std::optional<std::size_t> at = archive.found(Path{name});

        return at ? tal::text::of(tal::wait(loop, archive.read(*at))) : std::string{"none"};
    }

    tal::Loop loop;
    std::shared_ptr<tal::fs::Memory> memory = std::make_shared<tal::fs::Memory>();
    std::shared_ptr<tal::archive::Archiving> archiving = tal::adapters::libarchive::archiving();
    tal::Port<tal::fs::Files> files{memory};
    tal::Port<tal::archive::Archiving> adapter{archiving};
};

const std::string cells = "Hastings, mon ami, use the little grey cells! ";

// `cells` over and over, `times` times.
std::string repeated(int times) {
    std::string made;

    for (int one = 0; one < times; ++one) made += cells;

    return made;
}

}

// AES-256 by the example of FIPS 197 (C.3), and a chain of blocks by that of NIST SP 800-38A
// (F.2.5 and F.2.6), the chain kept from one piece to the next.
TRIAL("Sealing: AES-256 and its chain by the published vectors") {
    const Bytes counted = lump("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    const aes::Aes256 one{std::span<const std::byte, 32>{counted.data(), 32}};
    const aes::Block plain = block("00112233445566778899aabbccddeeff");
    const aes::Block locked = block("8ea2b7ca516745bfeafc49904b496089");

    OUGHT(one.encrypted(plain) == locked);
    OUGHT(one.decrypted(locked) == plain);

    const Bytes secret = lump("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4");
    const Bytes text = lump("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e5130c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710");
    const Bytes chained = lump("f58c4c04d6e5f1ba779eabfb5f7bfbd69cfc4e967edb808d679f777bc6702c7d39f23369a9d9bacfa530e26304231461b2eb05e2c39be9fcda6c19078c6a9d1b");
    const aes::Aes256 other{std::span<const std::byte, 32>{secret.data(), 32}};
    Bytes blocks = text;
    aes::Block before = block("000102030405060708090a0b0c0d0e0f");

    aes::encrypt_chain(other, before, std::span{blocks}.first(16));
    aes::encrypt_chain(other, before, std::span{blocks}.subspan(16));

    OUGHT(blocks == chained);

    before = block("000102030405060708090a0b0c0d0e0f");
    aes::decrypt_chain(other, before, std::span{blocks}.first(48));
    aes::decrypt_chain(other, before, std::span{blocks}.subspan(48));

    OUGHT(blocks == text);
}

// Bare LZMA as liblzma packed it, with parameters unlike the usual ones, unpacked whole; cut
// short, or changed at any byte, it ends in a trouble or in as many bytes as asked for.
TRIAL("Sealing: bare LZMA unpacked, and refused when damaged") {
    const Bytes packed = lump(packed_bare);
    const Bytes properties = lump("4000000100");
    std::string whole = repeated(8);

    for (int one = 0; one < 256; ++one) whole.push_back(static_cast<char>(one));

    whole.append(300, '\0');

    SAME(tal::text::of(lzma::decoded(properties, packed, whole.size())), whole);
    OUGHT(lzma::decoded(properties, packed, 0).empty());

    const auto ends_well = [&properties, &whole](const Bytes& given) {
        try {
            return lzma::decoded(properties, given, whole.size()).size() == whole.size();
        } catch (const tal::Trouble& trouble) {
            return trouble.kind() == Kind::malformed;
        }
    };

    for (std::size_t at = 0; at < packed.size(); ++at) {
        Bytes changed = packed;

        changed[at] ^= std::byte{0x55};

        OUGHT(ends_well(changed));
        OUGHT(ends_well(Bytes(packed.begin(), packed.begin() + static_cast<std::ptrdiff_t>(at))));
    }

    bool refused = false;

    try {
        (void)lzma::decoded(lump("ff00000100"), packed, whole.size());
    } catch (const tal::Trouble&) {
        refused = true;
    }

    OUGHT(refused);
}

// The archives of 7-Zip read with their password: names open (listed without it, the members
// refused), names hidden (not listed without it, nor with a wrong one), stored unpacked under a
// header not packed, and an archive of four encrypted streams joined by a branch.
TRIAL("Sealing: encrypted archives of 7-Zip read") {
    Desk desk;

    if (!desk.archiving->decrypts(Format::sevenzip)) return;

    const Path open = desk.put("open.7z", lump(locked_open));
    const Path hidden = desk.put("hidden.7z", lump(locked_hidden));
    const Path copied = desk.put("copied.7z", lump(locked_copied));
    const Path branched = desk.put("branched.7z", lump(locked_branched));
    const Archive closed = desk.open(open);

    OUGHT(closed.members()[*closed.found(Path{"secret.txt"})].refusal == Refusal::encrypted);

    for (const Path& one : {hidden, copied}) {
        OUGHT(trouble_of(desk.loop, tal::archive::opened(one, desk.files, desk.adapter)) == Kind::denied);
        OUGHT(trouble_of(desk.loop, tal::archive::opened(one, desk.files, desk.adapter, std::string{"Japp"})) == Kind::denied);
    }

    for (const Path& one : {open, hidden, branched}) {
        const Archive unlocked = desk.open(one, "Hastings");

        SAME(desk.text(unlocked, "secret.txt"), std::string{"The murderer is the narrator."});
        SAME(desk.text(unlocked, "żółw.txt"), repeated(6));
    }

    SAME(desk.text(desk.open(copied, "Hastings"), "secret.txt"), std::string{"The murderer is the narrator."});

    const auto told = [&desk](const Path& one) {
        const tal::fs::File file = tal::wait(desk.loop, desk.memory->open(one));

        return tal::wait(desk.loop, desk.archiving->listed(file, one, Format::sevenzip, std::string{"Hastings"}));
    };

    OUGHT(told(open)->encryption == Encryption::aes256 && !told(open)->names_hidden);
    OUGHT(told(hidden)->encryption == Encryption::aes256 && told(hidden)->names_hidden);
}

// Unlocked through the overlay of archives: a wrong password is denied at once whether the names are
// hidden or not, the right one gives a key under which the members read, until it goes.
TRIAL("Sealing: a 7z unlocked through the overlay while a key lives") {
    Desk desk;

    if (!desk.archiving->decrypts(Format::sevenzip)) return;

    tal::fs::Archives overlay{desk.files, desk.adapter};

    for (const std::string_view one : {quick_open, quick_hidden, locked_copied}) {
        const Path at = desk.put("one.7z", lump(one));
        const Path secret = at / "secret.txt";

        OUGHT(trouble_of(desk.loop, overlay.unlock(at, "Japp")) == Kind::denied);

        std::optional<tal::fs::Archives::Key> key = tal::wait(desk.loop, overlay.unlock(at, "Hastings"));

        SAME(tal::text::of(tal::wait(desk.loop, overlay.read(secret)).value()), std::string{"The murderer is the narrator."});

        key.reset();

        OUGHT(trouble_of(desk.loop, overlay.read(secret)).has_value());
    }
}

// Archives written with a password, their names open and hidden: files longer than a piece, an empty
// one and a folder, names, times, rights and a password beyond ASCII read back; the packed bytes
// hold nothing of the names when they are hidden. Written anew by changes, the archive keeps its
// password and its hidden names. One of nothing but empty files is written and read too.
TRIAL("Sealing: a 7z written with a password, read back and written anew") {
    Desk desk;

    if (!desk.archiving->hides_names(Format::sevenzip)) return;

    const std::string secret = "Zażółć 🐢";
    const Bytes long_one = noise(200 * 1024 + 7);

    SAME(desk.archiving->encrypts(Format::sevenzip), (std::vector<Encryption>{Encryption::aes256}));

    tal::wait(desk.loop, desk.memory->make(Path{"/home/Morze"}));
    tal::wait(desk.loop, desk.memory->write(Path{"/home/Morze/żółw.bin"}, long_one));
    tal::wait(desk.loop, desk.memory->write(Path{"/home/Morze/pusty.txt"}, Bytes{}));
    tal::wait(desk.loop, desk.memory->write(Path{"/home/cells.txt"}, tal::bytes(repeated(3000))));

    const tal::fs::Entry real = *tal::wait(desk.loop, desk.memory->look(Path{"/home/cells.txt"}));

    for (const bool names : {false, true}) {
        const Path at = Path{"/home"} / (names ? "hidden.7z" : "open.7z");
        const Path next = Path{"/home"} / (names ? "hidden-next.7z" : "open-next.7z");

        (void)tal::wait(desk.loop, tal::archive::packed(at, Format::sevenzip, {{Path{"/home/Morze"}, Path{"Morze"}}, {Path{"/home/cells.txt"}, Path{"cells.txt"}}}, desk.files, desk.adapter, nullptr,
                                                        Lock{secret, Encryption::aes256, names}));

        const std::string raw = tal::text::of(tal::wait(desk.loop, desk.memory->read(at)).value());

        SAME(raw.find(std::string{"c\0e\0l\0l\0s\0", 10}) == std::string::npos, names);
        OUGHT(raw.size() < long_one.size() + 8 * 1024);

        if (names) {
            OUGHT(trouble_of(desk.loop, tal::archive::opened(at, desk.files, desk.adapter)) == Kind::denied);
        } else {
            const Archive closed = desk.open(at);

            OUGHT(closed.members()[*closed.found(Path{"cells.txt"})].refusal == Refusal::encrypted);
        }

        const Archive open = desk.open(at, secret);

        SAME(desk.text(open, "cells.txt"), repeated(3000));
        OUGHT(tal::wait(desk.loop, open.read(*open.found(Path{"Morze/żółw.bin"}))) == long_one);
        OUGHT(desk.text(open, "Morze/pusty.txt").empty());
        OUGHT(open.members()[*open.found(Path{"Morze"})].type == tal::fs::Type::folder);
        OUGHT(std::chrono::abs(open.members()[*open.found(Path{"cells.txt"})].modified - real.modified) < std::chrono::milliseconds{1});

        (void)tal::wait(desk.loop, open.rewritten({tal::archive::Change{tal::archive::Change::Kind::remove, Path{"Morze/pusty.txt"}, {}, {}},
                                                   tal::archive::Change{tal::archive::Change::Kind::rename, Path{"cells.txt"}, {}, Path{"grey.txt"}}},
                                                  next, desk.files));

        SAME(trouble_of(desk.loop, tal::archive::opened(next, desk.files, desk.adapter)) == Kind::denied, names);

        const Archive again = desk.open(next, secret);

        SAME(desk.text(again, "grey.txt"), repeated(3000));
        OUGHT(!again.found(Path{"Morze/pusty.txt"}).has_value());
        OUGHT(tal::wait(desk.loop, again.read(*again.found(Path{"Morze/żółw.bin"}))) == long_one);

        const Path bare = Path{"/home"} / (names ? "hidden-bare.7z" : "open-bare.7z");

        (void)tal::wait(desk.loop, tal::archive::packed(bare, Format::sevenzip, {{Path{"/home/Morze/pusty.txt"}, Path{"pusty.txt"}}}, desk.files, desk.adapter, nullptr, Lock{secret, Encryption::aes256, names}));

        SAME(desk.open(bare, secret).members().size(), std::size_t{1});
    }
}

// An encrypted archive changed at any one byte: opening and reading it ends in a trouble, or gives
// what was packed, or a member of another name or time.
TRIAL("Sealing: a damaged 7z ends in a trouble") {
    Desk desk;

    if (!desk.archiving->decrypts(Format::sevenzip)) return;

    for (const std::string_view one : {quick_open, quick_hidden}) {
        const Bytes whole = lump(one);

        for (std::size_t at = 0; at < whole.size(); ++at) {
            Bytes changed = whole;

            changed[at] ^= std::byte{0x41};

            const Path place = desk.put("changed.7z", changed);

            try {
                const Archive archive = desk.open(place, "Hastings");

                for (std::size_t member = 0; member < archive.members().size(); ++member)
                    if (archive.members()[member].type == tal::fs::Type::file && archive.members()[member].refusal == Refusal::none) (void)tal::wait(desk.loop, archive.read(member));
            } catch (const tal::Trouble&) {
            }
        }
    }
}
