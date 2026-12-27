#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <exception>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

#include "tal/archive.hpp"
#include "tal/bytes.hpp"
#include "tal/executor.hpp"
#include "tal/fs.hpp"
#include "tal/text.hpp"
#include "tal/trouble.hpp"

#include "tal/testing.hpp"

#include "libarchive.hpp"



// The adapter of libarchive for tal's port of archives: every format it writes written and read
// back through it, names in UTF-8, times, rights, folders and a member longer than one piece, a
// zip's packed sizes; tar through bzip2 and zstd, written by libarchive itself; zips locked by a
// password the traditional way and with AES, read alone and unlocked through tal's overlay; and
// hostile archives — names climbing out or starting at the root, links, a device, a zip whose table
// lies about a member's size, damage and garbage.

namespace {

using tal::Bytes;
using tal::Kind;
using tal::Path;
using tal::archive::Archive;
using tal::archive::Encryption;
using tal::archive::Format;
using tal::archive::Lock;
using tal::archive::Member;
using tal::archive::Pick;
using tal::archive::Refusal;

constexpr std::string_view bzipped =
    "425a6839314159265359161a307700003a5f90d2004001f784004048007a24de500400080820007422644d190d19a801"
    "a335064a7a693400003401f146f8857004511601410f2250c8156bd61e3a080bd08821124855aaec32012844c5cdc566"
    "c265c4b7d5e410494f7f42bd51a1dcf9a05a8e04f92b14352bf177245385090161a30770";

constexpr std::string_view zstded =
    "28b52ffd00581d030012840e1680c5e9197eeb8751134865a8a7e4171b23b836a1533b4657a28a7e4c655bee1df431f7"
    "f194f010683a98ff2b22fa2f0119ac43610a11b205020e0098811f400d00102020840a202048c028a4c39a1cfc06c900"
    "0107c44cb382165c874ca00e";

constexpr std::string_view hostile =
    "1f8b0800000000000203ed974d0ec2201085390a2728c3ff79d0d6d8689aa6d0a8b797ba30914d3511d286f936b36031"
    "9097f766681a368f4db807920f00304ad1a546d2ba2028575a286b41c503e060b825144801661fdc14aff287477e3c6e"
    "27cc23412a8675e1c8dcc1e78c8075ffcbc4ff5c1a40ff97204a8f26a8986b3f5c72f758f73f24fe175c4b42c52b9c46"
    "e7fdad45ffe7e1d40f5de6f5ef0bfd55baff599098ffa5f4c714ac97b39bdadc3d7ecfff18fff1ffc74b8453e5fe0fe1"
    "4136a73f586b34a17277f9cfe9bbee65ff733e6c71fe0b8df3bf94fe3805110441eae309cf14dd71001a0000";

constexpr std::string_view locked_traditional =
    "504b0304140009000800aab16e5700000000000000001d0000000a0018007365637265742e747874555405000100f153"
    "6575780b000104000000000400000000a4f181fc10e193d26463cdb55f7c7102d392aeecb57221cb5c64dd15441cf369"
    "5401ce6df518b61b5f95c8504b07089d59b2882b0000001d000000504b01021403140009000800aab16e579d59b2882b"
    "0000001d0000000a0018000000000000000000a481000000007365637265742e747874555405000100f1536575780b00"
    "0104000000000400000000504b05060000000001000100500000007b0000000000";

constexpr std::string_view locked_aes =
    "504b0304140009006300aab16e5700000000000000001d0000000a0023007365637265742e747874555405000100f153"
    "6575780b0001040000000004000000000199070001004145030800b3f9a1448624064cac48f309fcf6a257520bbc75b3"
    "80d82a47ab493a4d0da6d0a20eca4213f387f29bed35c6722eb6151d0489f973d3ca9768f10e504b07089d59b2883b00"
    "00001d000000504b01021403140009006300aab16e579d59b2883b0000001d0000000a0023000000000000000000a481"
    "000000007365637265742e747874555405000100f1536575780b00010400000000040000000001990700010041450308"
    "00504b050600000000010001005b000000960000000000";

constexpr std::string_view lying =
    "504b0304140000000800346b935dd79f8a05730000000a00000008000000626f6d622e747874edc13101000000c2a06c"
    "eb5fca1a1e40010000000000000000000000000000000000000000000000000000000000000000000000000000000000"
    "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
    "00000000000000af06504b01021403140000000800346b935dd79f8a05730000000a0000000800000000000000000000"
    "00800100000000626f6d622e747874504b0506000000000100010036000000990000000000";

// Bytes from a string of lower-case hexadecimal digits.
Bytes lump(std::string_view hex) {
    Bytes made;

    made.reserve(hex.size() / 2);

    const auto value = [](char one) { return one >= '0' && one <= '9' ? one - '0' : one - 'a' + 10; };

    for (std::size_t at = 0; at + 1 < hex.size(); at += 2) made.push_back(static_cast<std::byte>(value(hex[at]) * 16 + value(hex[at + 1])));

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

// One member to pack and its bytes, given in pieces of the sizes `pieces` (the rest at once).
struct Given {
    Member member;
    Bytes bytes;
    std::vector<std::size_t> pieces;
};

// What a packer would give: the members in order, each file's bytes in its pieces.
class Giving final : public tal::archive::Packing {
public:
    explicit Giving(std::vector<Given> given) : given_(std::move(given)) {}

    // The next member, or nothing after the last.
    tal::Task<std::optional<Member>> next() override {
        if (next_ >= given_.size()) co_return std::nullopt;

        current_ = next_++;
        at_ = 0;
        piece_ = 0;

        co_return given_[current_].member;
    }

    // The next piece of the current member, or nothing at its end.
    tal::Task<std::optional<Bytes>> more() override {
        const Given& one = given_[current_];

        if (at_ >= one.bytes.size()) co_return std::nullopt;

        const std::size_t much = piece_ < one.pieces.size() ? one.pieces[piece_++] : one.bytes.size() - at_;
        const std::size_t to = std::min(one.bytes.size(), at_ + much);
        Bytes made(one.bytes.begin() + static_cast<std::ptrdiff_t>(at_), one.bytes.begin() + static_cast<std::ptrdiff_t>(to));

        at_ = to;

        co_return made;
    }

private:
    std::vector<Given> given_;
    std::size_t next_ = 0;
    std::size_t current_ = 0;
    std::size_t at_ = 0;
    std::size_t piece_ = 0;
};

// A file of `size` bytes named `name`, changed at `seconds` after the epoch, with `rights`.
Member file_named(std::string name, std::uint64_t size, std::int64_t seconds = 1700000000, std::uint16_t rights = 0600) {
    Member made;

    made.name = Path{name};
    made.stored = std::move(name);
    made.size = size;
    made.modified = std::chrono::system_clock::time_point{std::chrono::seconds{seconds}};
    made.rights = rights;

    return made;
}

// A folder named `name`.
Member folder_named(std::string name) {
    Member made = file_named(std::move(name), 0, 1700000000, 0750);

    made.type = tal::fs::Type::folder;

    return made;
}

// `given` packed into `where` on `memory` by the adapter as `format`.
void pack(tal::Loop& loop, const std::shared_ptr<tal::fs::Memory>& memory, const Path& where, Format format, std::vector<Given> given) {
    Giving giving{std::move(given)};
    const tal::fs::File into = tal::wait(loop, memory->open(where, tal::fs::Mode::exclusive));

    tal::wait(loop, tal::adapters::libarchive::archiving()->packed(into, format, giving, std::nullopt));
}

// The archive at `where` on `memory`, read by the adapter, with `password` if given.
Archive opened(tal::Loop& loop, const std::shared_ptr<tal::fs::Memory>& memory, const Path& where, std::optional<std::string> password = std::nullopt) {
    return tal::wait(loop, tal::archive::opened(where, tal::Port<tal::fs::Files>{memory}, tal::Port<tal::archive::Archiving>{tal::adapters::libarchive::archiving()}, std::move(password)));
}

// The member of `archive` named `inner`.
const Member& member_of(const Archive& archive, const char* inner) { return archive.members().at(archive.found(Path{inner}).value()); }

// The text of the member of `archive` named `inner`.
std::string text_of(tal::Loop& loop, const Archive& archive, const char* inner) { return tal::text::of(tal::wait(loop, archive.read(archive.found(Path{inner}).value()))); }


// `size` bytes that do not compress, the same each time.
Bytes noise(std::size_t size) {
    Bytes made(size);
    std::uint32_t state = 2463534242U;

    for (std::byte& one : made) {
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        one = static_cast<std::byte>(state);
    }

    return made;
}

// The gate of a file that stopped answering, opened by a thread of its own after two seconds, or at
// once when the trial asks: a trial whose loop would wait for the gate fails then, rather than hang.
class Gate {
public:
    Gate() : thread_([this] { keep(); }) {}

    // Opened, and its thread ended.
    ~Gate() {
        open_now();
        thread_.join();
    }

    Gate(const Gate&) = delete;
    Gate& operator=(const Gate&) = delete;

    // The gate asked to open at once.
    void open_now() {
        {
            const std::lock_guard<std::mutex> kept{guard_};

            asked_ = true;
        }

        stirred_.notify_one();
    }

    // Whether the gate is open.
    [[nodiscard]] bool open() const { return open_.load(); }

    // Passed through, once the gate is open.
    tal::Task<void> passed() const {
        if (!open_.load()) co_await opened_.task();
    }

private:
    // The thread: the gate kept shut until asked, or two seconds, then opened.
    void keep() {
        {
            std::unique_lock<std::mutex> kept{guard_};

            stirred_.wait_for(kept, std::chrono::seconds{2}, [this] { return asked_; });
        }

        open_.store(true);
        opened_.settle();
    }

    std::mutex guard_;
    std::condition_variable stirred_;
    bool asked_ = false;
    std::atomic<bool> open_{false};
    tal::Pending<void> opened_;
    std::thread thread_;
};

// A file of `bytes` that stopped answering: each read and write waits for `gate`. It counts the
// reads and writes begun (`begun`) and tells when it is let go (`gone`).
class Stalled final : public tal::fs::Opened {
public:
    Stalled(Bytes bytes, std::shared_ptr<Gate> gate, std::shared_ptr<std::atomic<int>> begun, std::shared_ptr<std::atomic<bool>> gone)
        : bytes_(std::move(bytes)), gate_(std::move(gate)), begun_(std::move(begun)), gone_(std::move(gone)) {}

    // Told as let go.
    ~Stalled() override { gone_->store(true); }

    // `most` bytes from `at`, once the gate is open.
    tal::Task<Bytes> read(std::uint64_t at, std::size_t most) override {
        begun_->fetch_add(1);
        co_await gate_->passed();

        const std::size_t from = static_cast<std::size_t>(std::min<std::uint64_t>(at, bytes_.size()));
        const std::size_t to = std::min(bytes_.size(), from + most);

        co_return Bytes(bytes_.begin() + static_cast<std::ptrdiff_t>(from), bytes_.begin() + static_cast<std::ptrdiff_t>(to));
    }

    // Nothing kept of `what`, once the gate is open.
    tal::Task<void> write(std::uint64_t at, Bytes what) override {
        (void)at;
        (void)what;
        begun_->fetch_add(1);
        co_await gate_->passed();
    }

    // The size of the bytes.
    tal::Task<std::uint64_t> size() override { co_return bytes_.size(); }

    // Nothing to flush.
    tal::Task<void> flush() override { co_return; }

private:
    Bytes bytes_;
    std::shared_ptr<Gate> gate_;
    std::shared_ptr<std::atomic<int>> begun_;
    std::shared_ptr<std::atomic<bool>> gone_;
};

// Whether `work` was given up after 50 ms, the loop going on.
template <typename T>
bool given_up(tal::Loop& loop, tal::Task<T> work) {
    try {
        (void)tal::wait(loop, tal::within(std::chrono::milliseconds{50}, std::move(work)));
    } catch (const tal::Overdue&) {
        return true;
    }

    return false;
}

// Ten milliseconds passed.
tal::Task<void> paused() { co_await tal::after(std::chrono::milliseconds{10}); }

// Whether `flag` is set within five seconds, the loop going on meanwhile.
bool set_soon(tal::Loop& loop, const std::atomic<bool>& flag) {
    for (int tried = 0; tried < 500 && !flag.load(); ++tried) tal::wait(loop, paused());

    return flag.load();
}
}

// Every format the adapter writes, written from what a packer gives and read back through the
// adapter: a folder, a file under it with a name beyond ASCII, an empty file, a file in a folder no
// member names, and one of 200 000 bytes in uneven pieces; names, kinds, sizes, bytes, times and
// rights as given, and the folder extracted. Formats the adapter reads besides are told too.
TRIAL("libarchive: zip, 7z, tar, tar.gz and tar.xz written and read back") {
    tal::Loop loop;
    auto memory = std::make_shared<tal::fs::Memory>();
    const auto adapter = tal::adapters::libarchive::archiving();
    Bytes big(200000);

    for (std::size_t at = 0; at < big.size(); ++at) big[at] = static_cast<std::byte>(at * 31 % 251);

    for (const Format format : {Format::zip, Format::tar_bzip2, Format::tar_zstd, Format::rar, Format::tar, Format::tar_gzip, Format::tar_xz, Format::sevenzip}) OUGHT(adapter->reads(format));

    OUGHT(!adapter->writes(Format::rar));
    OUGHT(!adapter->writes(Format::tar_bzip2));
    OUGHT(!adapter->writes(Format::tar_zstd));

    tal::wait(loop, memory->make(Path{"/home"}));

    const std::vector<std::pair<Format, const char*>> formats{
        {Format::zip, "/home/a.zip"}, {Format::sevenzip, "/home/a.7z"}, {Format::tar, "/home/a.tar"}, {Format::tar_gzip, "/home/a.tar.gz"}, {Format::tar_xz, "/home/a.tar.xz"}};

    for (const auto& [format, name] : formats) {
        OUGHT(adapter->writes(format));

        pack(loop, memory, Path{name}, format,
             {Given{folder_named("Zażółć"), {}, {}}, Given{file_named("Zażółć/gęślą jaźń.txt", 6), tal::bytes("Poirot"), {2, 1}}, Given{file_named("empty.txt", 0), {}, {}},
              Given{file_named("deep/one/two.txt", 4, 1600000000, 0644), tal::bytes("Japp"), {}}, Given{file_named("big.bin", big.size()), big, {1, 70000, 65536, 3}}});

        const Archive archive = opened(loop, memory, Path{name});

        SAME(archive.format(), format);
        OUGHT(member_of(archive, "Zażółć").type == tal::fs::Type::folder);
        OUGHT(member_of(archive, "deep/one").type == tal::fs::Type::folder);
        SAME(text_of(loop, archive, "Zażółć/gęślą jaźń.txt"), std::string{"Poirot"});
        SAME(text_of(loop, archive, "deep/one/two.txt"), std::string{"Japp"});
        SAME(text_of(loop, archive, "empty.txt"), std::string{});
        SAME(member_of(archive, "big.bin").size, std::uint64_t{200000});

        // Only a zip tells a member's packed size, from its central directory; for the rest
        // libarchive does not.
        if (format == Format::zip) OUGHT(member_of(archive, "big.bin").packed > 0 && member_of(archive, "big.bin").packed < 20000);
        else SAME(member_of(archive, "big.bin").packed, std::uint64_t{0});

        OUGHT(tal::wait(loop, archive.read(archive.found(Path{"big.bin"}).value())) == big);

        const Member& poirot = member_of(archive, "Zażółć/gęślą jaźń.txt");

        SAME(poirot.size, std::uint64_t{6});
        SAME(poirot.refusal, Refusal::none);
        OUGHT(poirot.modified == std::chrono::system_clock::time_point{std::chrono::seconds{1700000000}});
        OUGHT(member_of(archive, "deep/one/two.txt").modified == std::chrono::system_clock::time_point{std::chrono::seconds{1600000000}});
        SAME(poirot.rights.value_or(0), std::uint16_t{0600});

        const Path out = Path{"/out"} / std::string{Path{name}.name()};

        (void)tal::wait(loop, archive.extracted({Pick{Path{"Zażółć"}, out}}));

        SAME(tal::text::of(tal::wait(loop, memory->read(out / "gęślą jaźń.txt")).value()), std::string{"Poirot"});
    }
}

// Pictures that are packed by their own format go into a zip as they are, whatever the case of their
// ending, the rest through DEFLATE; all read back whole, by libarchive and by tal's own reader.
TRIAL("libarchive: pictures stored in a zip, the rest packed") {
    tal::Loop loop;
    const auto memory = std::make_shared<tal::fs::Memory>();
    const Bytes picture = noise(5000);
    const std::string text(5000, 'a');

    pack(loop, memory, Path{"/a.zip"}, Format::zip,
         {Given{file_named("a.txt", text.size()), tal::bytes(text), {}}, Given{file_named("strony/1.JPG", picture.size()), picture, {100}}, Given{file_named("b.txt", text.size()), tal::bytes(text), {}},
          Given{file_named("2.webp", picture.size()), picture, {}}, Given{file_named("jpg", text.size()), tal::bytes(text), {}}});

    const Archive own = tal::wait(loop, tal::archive::opened(Path{"/a.zip"}, tal::Port<tal::fs::Files>{memory}, tal::Port<tal::archive::Archiving>{tal::archive::Archiving::builtin()}));
    std::string methods;

    for (const Member& one : own.members())
        if (one.type == tal::fs::Type::file) methods += one.stored + " " + one.method + "\n";

    SAME(methods, std::string{"a.txt Deflate\nstrony/1.JPG Store\nb.txt Deflate\n2.webp Store\njpg Deflate\n"});
    SAME(tal::wait(loop, own.read(1)), picture);

    const Archive archive = opened(loop, memory, Path{"/a.zip"});

    SAME(tal::wait(loop, archive.read(archive.found(Path{"2.webp"}).value())), picture);
    SAME(text_of(loop, archive, "b.txt"), text);
}

// The packer held to what it said: a member longer or shorter than its size, a link, a member
// without a name, and a format the adapter does not write, all refused.
TRIAL("libarchive: packing refuses members that are not what they said, links, formats it does not write") {
    tal::Loop loop;
    auto memory = std::make_shared<tal::fs::Memory>();
    const auto attempt = [&loop, &memory](const char* name, Format format, std::vector<Given> given) -> std::optional<Kind> {
        Giving giving{std::move(given)};
        const tal::fs::File into = tal::wait(loop, memory->open(Path{name}, tal::fs::Mode::exclusive));

        return trouble_of(loop, tal::adapters::libarchive::archiving()->packed(into, format, giving, std::nullopt));
    };

    Member link = file_named("link", 0);

    link.type = tal::fs::Type::link;

    tal::wait(loop, memory->make(Path{"/home"}));

    OUGHT(attempt("/home/longer.zip", Format::zip, {Given{file_named("a.txt", 3), tal::bytes("Lemon"), {}}}) == Kind::malformed);
    OUGHT(attempt("/home/shorter.tar", Format::tar, {Given{file_named("a.txt", 9), tal::bytes("Lemon"), {}}}) == Kind::malformed);
    OUGHT(attempt("/home/shorter.7z", Format::sevenzip, {Given{file_named("a.txt", 9), tal::bytes("Lemon"), {}}, Given{file_named("b.txt", 0), {}, {}}}) == Kind::malformed);
    OUGHT(attempt("/home/link.tar.gz", Format::tar_gzip, {Given{link, {}, {}}}) == Kind::unsupported);
    OUGHT(attempt("/home/nameless.tar.xz", Format::tar_xz, {Given{file_named("", 0), {}, {}}}) == Kind::malformed);
    OUGHT(attempt("/home/a.rar", Format::rar, {}) == Kind::unsupported);
    OUGHT(attempt("/home/fine.zip", Format::zip, {Given{file_named("a.txt", 5), tal::bytes("Lemon"), {}}}) == std::nullopt);
}

// tar through bzip2 and through zstd, as libarchive writes them.
TRIAL("libarchive: tar.bz2 and tar.zst read") {
    tal::Loop loop;
    auto memory = std::make_shared<tal::fs::Memory>();

    tal::wait(loop, memory->make(Path{"/home"}));
    tal::wait(loop, memory->write(Path{"/home/a.tar.bz2"}, lump(bzipped)));
    tal::wait(loop, memory->write(Path{"/home/a.tbz"}, lump(bzipped)));
    tal::wait(loop, memory->write(Path{"/home/a.tar.zst"}, lump(zstded)));

    SAME(text_of(loop, opened(loop, memory, Path{"/home/a.tar.bz2"}), "bz/poirot.txt"), std::string{"Hercule Poirot"});
    SAME(text_of(loop, opened(loop, memory, Path{"/home/a.tbz"}), "bz/poirot.txt"), std::string{"Hercule Poirot"});
    SAME(text_of(loop, opened(loop, memory, Path{"/home/a.tar.zst"}), "zst/marple.txt"), std::string{"Jane Marple"});
}

// Zips locked by a password, the traditional way and with AES: without a password the member is
// listed and refused as encrypted; with the right one it reads; with a wrong one the reading is
// denied, not taken for damage.
TRIAL("libarchive: zips locked by a password, traditional and AES") {
    tal::Loop loop;
    auto memory = std::make_shared<tal::fs::Memory>();

    tal::wait(loop, memory->make(Path{"/home"}));
    tal::wait(loop, memory->write(Path{"/home/traditional.zip"}, lump(locked_traditional)));
    tal::wait(loop, memory->write(Path{"/home/aes.zip"}, lump(locked_aes)));

    for (const char* name : {"/home/traditional.zip", "/home/aes.zip"}) {
        const Archive closed = opened(loop, memory, Path{name});

        SAME(member_of(closed, "secret.txt").refusal, Refusal::encrypted);
        SAME(member_of(closed, "secret.txt").size, std::uint64_t{29});

        const Archive open = opened(loop, memory, Path{name}, std::string{"Hastings"});

        SAME(member_of(open, "secret.txt").refusal, Refusal::none);
        SAME(text_of(loop, open, "secret.txt"), std::string{"The murderer is the narrator."});

        const Archive wrong = opened(loop, memory, Path{name}, std::string{"Japp"});

        OUGHT(trouble_of(loop, wrong.read(wrong.found(Path{"secret.txt"}).value())) == Kind::denied);
    }
}

// The same zips unlocked through the overlay of archives as folders (no rar is decrypted): a wrong password is denied at once, the right one gives a key, under which the member
// reads, and once the key goes the member is refused again.
TRIAL("libarchive: zips unlocked through the overlay while a key lives") {
    tal::Loop loop;
    auto memory = std::make_shared<tal::fs::Memory>();
    const std::shared_ptr<tal::archive::Archiving> archiving = tal::adapters::libarchive::archiving();
    tal::fs::Archives files{tal::Port<tal::fs::Files>{memory}, tal::Port<tal::archive::Archiving>{archiving}};

    OUGHT(archiving->decrypts(tal::archive::Format::zip));
    OUGHT(!archiving->decrypts(tal::archive::Format::rar));

    tal::wait(loop, memory->make(Path{"/home"}));
    tal::wait(loop, memory->write(Path{"/home/traditional.zip"}, lump(locked_traditional)));
    tal::wait(loop, memory->write(Path{"/home/aes.zip"}, lump(locked_aes)));

    for (const char* name : {"/home/traditional.zip", "/home/aes.zip"}) {
        const auto refusal = [&loop, &files, name] { return member_of(*tal::wait(loop, files.archive_of(Path{name})), "secret.txt").refusal; };

        SAME(refusal(), Refusal::encrypted);
        OUGHT(trouble_of(loop, files.unlock(Path{name}, "Japp")) == Kind::denied);
        OUGHT(!files.key_of(Path{name}).held());

        std::optional<tal::fs::Archives::Key> key = tal::wait(loop, files.unlock(Path{name}, "Hastings"));

        SAME(refusal(), Refusal::none);
        SAME(tal::text::of(tal::wait(loop, files.read(Path{std::string{name} + "/secret.txt"})).value()), std::string{"The murderer is the narrator."});

        key.reset();

        SAME(refusal(), Refusal::encrypted);
    }
}

// Zips written with a password, by AES-256 and the old way: the names stay readable without it and
// the members are refused, the right password reads them whole (an empty file and one longer than a
// piece among them, names and the password beyond ASCII), a wrong one is denied. Written anew by
// changes with the password, the archive stays encrypted in the same way, what was added too;
// without it the change is refused. Locks libarchive cannot make are refused before anything is
// written.
TRIAL("libarchive: zips written with a password and written anew with it") {
    tal::Loop loop;
    auto memory = std::make_shared<tal::fs::Memory>();
    const tal::Port<tal::fs::Files> files{memory};
    const std::shared_ptr<tal::archive::Archiving> archiving = tal::adapters::libarchive::archiving();
    const tal::Port<tal::archive::Archiving> adapter{archiving};
    const std::string secret = "Zażółć gęślą jaźń";
    const Bytes long_one = noise(300 * 1024);

    SAME(archiving->encrypts(Format::zip), (std::vector<Encryption>{Encryption::aes256, Encryption::zipcrypto}));
    OUGHT(archiving->encrypts(Format::tar).empty() && !archiving->hides_names(Format::zip));

    tal::wait(loop, memory->make(Path{"/home/Wakacje"}));
    tal::wait(loop, memory->write(Path{"/home/Wakacje/żółw.bin"}, long_one));
    tal::wait(loop, memory->write(Path{"/home/Wakacje/pusty.txt"}, Bytes{}));
    tal::wait(loop, memory->write(Path{"/home/nile.txt"}, tal::bytes("Death on the Nile")));

    for (const Encryption way : {Encryption::aes256, Encryption::zipcrypto}) {
        const std::string stem = way == Encryption::aes256 ? "/home/aes" : "/home/old";
        const Path at{stem + ".zip"};
        const Path next{stem + "-next.zip"};

        (void)tal::wait(loop, tal::archive::packed(at, Format::zip, {{Path{"/home/Wakacje"}, Path{"Wakacje"}}}, files, adapter, nullptr, Lock{secret, way}));

        const Archive closed = tal::wait(loop, tal::archive::opened(at, files, adapter));

        SAME(member_of(closed, "Wakacje/żółw.bin").refusal, Refusal::encrypted);
        SAME(member_of(closed, "Wakacje/żółw.bin").size, std::uint64_t{long_one.size()});
        OUGHT(trouble_of(loop, closed.rewritten({tal::archive::Change{tal::archive::Change::Kind::add, Path{"nile.txt"}, Path{"/home/nile.txt"}, {}}}, next, files)) == Kind::unsupported);
        OUGHT(!tal::wait(loop, memory->look(next)).has_value());

        const Archive wrong = tal::wait(loop, tal::archive::opened(at, files, adapter, std::string{"Japp"}));

        OUGHT(trouble_of(loop, wrong.read(wrong.found(Path{"Wakacje/żółw.bin"}).value())) == Kind::denied);

        const Archive open = tal::wait(loop, tal::archive::opened(at, files, adapter, secret));

        OUGHT(tal::wait(loop, open.read(open.found(Path{"Wakacje/żółw.bin"}).value())) == long_one);
        OUGHT(tal::wait(loop, open.read(open.found(Path{"Wakacje/pusty.txt"}).value())).empty());

        (void)tal::wait(loop, open.rewritten({tal::archive::Change{tal::archive::Change::Kind::add, Path{"nile.txt"}, Path{"/home/nile.txt"}, {}},
                                              tal::archive::Change{tal::archive::Change::Kind::rename, Path{"Wakacje"}, {}, Path{"Morze"}}},
                                             next, files));

        const tal::fs::File raw = tal::wait(loop, memory->open(next));
        const auto listed = tal::wait(loop, archiving->listed(raw, next, Format::zip, std::nullopt));

        SAME(listed->encryption, way);
        OUGHT(!listed->names_hidden);

        for (const Member& one : listed->members) OUGHT(one.type != tal::fs::Type::file || one.size == 0 || one.refusal == Refusal::encrypted);

        const Archive again = tal::wait(loop, tal::archive::opened(next, files, adapter, secret));

        SAME(text_of(loop, again, "nile.txt"), std::string{"Death on the Nile"});
        OUGHT(tal::wait(loop, again.read(again.found(Path{"Morze/żółw.bin"}).value())) == long_one);
    }

    const auto refused = [&](Format format, Lock lock) { return trouble_of(loop, tal::archive::packed(Path{"/home/no.arc"}, format, {{Path{"/home/nile.txt"}, Path{"nile.txt"}}}, files, adapter, nullptr, std::move(lock))); };

    OUGHT(refused(Format::zip, Lock{secret, Encryption::aes256, true}) == Kind::unsupported);
    OUGHT(refused(Format::zip, Lock{secret, Encryption::none}) == Kind::unsupported);
    OUGHT(refused(Format::zip, Lock{}) == Kind::other);
    OUGHT(refused(Format::tar_gzip, Lock{secret}) == Kind::unsupported);
    OUGHT(!tal::wait(loop, memory->look(Path{"/home/no.arc"})).has_value());
}

// Hostile archives: a tar.gz with names climbing out of it and starting at the root (refused as
// unsafe, laid out inside for showing), a symbolic and a hard link (refused), and a device (left
// out), between two plain files, which alone are extracted; a zip whose table says a member is
// ten bytes while its data inflate to a hundred thousand (the extraction fails, and nothing of it
// stays); an archive cut short; and garbage under an archive's name.
TRIAL("libarchive: hostile archives refused member by member or as a whole") {
    tal::Loop loop;
    auto memory = std::make_shared<tal::fs::Memory>();

    tal::wait(loop, memory->make(Path{"/home"}));
    tal::wait(loop, memory->write(Path{"/home/hostile.tar.gz"}, lump(hostile)));

    const Archive archive = opened(loop, memory, Path{"/home/hostile.tar.gz"});
    std::vector<std::string> names;

    for (const Member& one : archive.members()) names.emplace_back(one.name.stored());

    std::sort(names.begin(), names.end());

    SAME(names, (std::vector<std::string>{"etc/abs.txt", "fine.txt", "hard", "last.txt", "link", "up.txt"}));
    SAME(member_of(archive, "up.txt").refusal, Refusal::unsafe);
    SAME(member_of(archive, "etc/abs.txt").refusal, Refusal::unsafe);
    SAME(member_of(archive, "link").refusal, Refusal::link);
    SAME(member_of(archive, "hard").refusal, Refusal::link);

    const std::vector<Member> refused = tal::wait(loop, archive.extracted({Pick{Path{}, Path{"/out"}}}));
    std::vector<std::string> listed;

    for (const tal::fs::Entry& one : tal::wait(loop, memory->walk(Path{"/out"}))) listed.emplace_back(one.where.name());

    std::sort(listed.begin(), listed.end());

    SAME(refused.size(), std::size_t{4});
    SAME(listed, (std::vector<std::string>{"fine.txt", "last.txt"}));
    SAME(tal::text::of(tal::wait(loop, memory->read(Path{"/out/last.txt"})).value()), std::string{"last"});

    tal::wait(loop, memory->write(Path{"/home/lying.zip"}, lump(lying)));

    const Archive lying_archive = opened(loop, memory, Path{"/home/lying.zip"});

    SAME(member_of(lying_archive, "bomb.txt").size, std::uint64_t{10});
    OUGHT(trouble_of(loop, lying_archive.extracted({Pick{Path{"bomb.txt"}, Path{"/home/bomb.txt"}}})) == Kind::malformed);
    OUGHT(!tal::wait(loop, memory->look(Path{"/home/bomb.txt"})).has_value());

    Bytes cut = lump(zstded);

    cut.resize(cut.size() / 2);
    tal::wait(loop, memory->write(Path{"/home/cut.tar.zst"}, cut));
    tal::wait(loop, memory->write(Path{"/home/garbage.7z"}, tal::bytes("This is no archive at all, only words.")));

    const auto read_all = [&loop, &memory](const char* name) -> tal::Task<void> {
        const Archive one = opened(loop, memory, Path{name});

        for (std::size_t at = 0; at < one.members().size(); ++at) {
            if (one.members()[at].type == tal::fs::Type::file) (void)co_await one.read(at);
        }
    };

    OUGHT(trouble_of(loop, read_all("/home/cut.tar.zst")) == Kind::malformed);
    OUGHT(trouble_of(loop, read_all("/home/garbage.7z")) == Kind::malformed);
}

// Archives as folders through the adapter: a tar.xz packed by it browsed and read by tal's overlay
// with the adapter chained before tal's own readers.
TRIAL("libarchive: a tar.xz browsed as a folder through the overlay of archives") {
    tal::Loop loop;
    auto memory = std::make_shared<tal::fs::Memory>();
    auto chain = std::make_shared<tal::archive::Chain>(std::vector<std::shared_ptr<tal::archive::Archiving>>{tal::adapters::libarchive::archiving(), tal::archive::Archiving::builtin()});
    tal::fs::Archives files{tal::Port<tal::fs::Files>{memory}, tal::Port<tal::archive::Archiving>{chain}};

    tal::wait(loop, memory->make(Path{"/home"}));
    pack(loop, memory, Path{"/home/a.tar.xz"}, Format::tar_xz, {Given{file_named("films/kino.txt", 6), tal::bytes("Poirot"), {}}});

    const std::vector<tal::fs::Entry> listed = tal::wait(loop, files.list(Path{"/home/a.tar.xz/films"}));

    SAME(listed.size(), std::size_t{1});
    SAME(tal::text::of(tal::wait(loop, files.read(Path{"/home/a.tar.xz/films/kino.txt"})).value()), std::string{"Poirot"});
}

// tal and libarchive side by side: an archive libarchive wrote (7z, tar.xz) written anew by tal's
// changes through the adapter (a member removed, a folder renamed, a file added), and the zip, tar
// and tar.gz tal writes itself read by libarchive.
TRIAL("libarchive: 7z and tar.xz written anew through tal, tal's own archives read by libarchive") {
    tal::Loop loop;
    auto memory = std::make_shared<tal::fs::Memory>();
    const tal::Port<tal::fs::Files> files{memory};
    const tal::Port<tal::archive::Archiving> adapter{tal::adapters::libarchive::archiving()};
    const tal::Port<tal::archive::Archiving> builtin{tal::archive::Archiving::builtin()};

    tal::wait(loop, memory->make(Path{"/home"}));
    tal::wait(loop, memory->write(Path{"/home/nile.txt"}, tal::bytes("Death on the Nile")));

    for (const auto& [format, name] : std::vector<std::pair<Format, const char*>>{{Format::sevenzip, "a.7z"}, {Format::tar_xz, "a.tar.xz"}}) {
        const Path at = Path{"/home"} / name;

        pack(loop, memory, at, format, {Given{folder_named("films"), {}, {}}, Given{file_named("films/kino.txt", 6), tal::bytes("Poirot"), {}}, Given{file_named("old.txt", 4), tal::bytes("gone"), {}}});

        const Archive archive = tal::wait(loop, tal::archive::opened(at, files, adapter));
        const Path next = Path{"/home"} / (std::string{"next-"} + name);
        const std::vector<Member> left = tal::wait(loop, archive.rewritten({tal::archive::Change{tal::archive::Change::Kind::remove, Path{"old.txt"}, {}, {}},
                                                                            tal::archive::Change{tal::archive::Change::Kind::rename, Path{"films"}, {}, Path{"kino"}},
                                                                            tal::archive::Change{tal::archive::Change::Kind::add, Path{"kino/nile.txt"}, Path{"/home/nile.txt"}, {}}},
                                                                           next, files));

        OUGHT(left.empty());

        const Archive written = tal::wait(loop, tal::archive::opened(next, files, adapter));

        SAME(written.format(), format);
        OUGHT(!written.found(Path{"old.txt"}).has_value());
        SAME(text_of(loop, written, "kino/kino.txt"), std::string{"Poirot"});
        SAME(text_of(loop, written, "kino/nile.txt"), std::string{"Death on the Nile"});
    }

    for (const auto& [format, name] : std::vector<std::pair<Format, const char*>>{{Format::zip, "/home/t.zip"}, {Format::tar, "/home/t.tar"}, {Format::tar_gzip, "/home/t.tar.gz"}}) {
        (void)tal::wait(loop, tal::archive::packed(Path{name}, format, {{Path{"/home/nile.txt"}, Path{"Zażółć/nile.txt"}}}, files, builtin));

        SAME(text_of(loop, opened(loop, memory, Path{name}), "Zażółć/nile.txt"), std::string{"Death on the Nile"});
    }
}

// A 7z of what takes no stream (nothing at all, a folder, empty files), one whose many names are
// packed with it, and archives long enough to be packed in parts, on as many threads as there are:
// each read back whole.
TRIAL("libarchive: a 7z of nothing, of many names, and long archives packed in parts") {
    tal::Loop loop;
    auto memory = std::make_shared<tal::fs::Memory>();

    tal::wait(loop, memory->make(Path{"/home"}));
    pack(loop, memory, Path{"/home/nothing.7z"}, Format::sevenzip, {});
    pack(loop, memory, Path{"/home/hollow.7z"}, Format::sevenzip, {Given{folder_named("Zażółć"), {}, {}}, Given{file_named("Zażółć/pusty.txt", 0), {}, {}}});

    SAME(tal::wait(loop, memory->look(Path{"/home/nothing.7z"}))->size, std::uint64_t{32});
    OUGHT(opened(loop, memory, Path{"/home/nothing.7z"}).members().empty());
    SAME(opened(loop, memory, Path{"/home/hollow.7z"}).members().size(), std::size_t{2});
    SAME(text_of(loop, opened(loop, memory, Path{"/home/hollow.7z"}), "Zażółć/pusty.txt"), std::string{});

    std::vector<Given> many;

    for (int at = 0; at < 400; ++at) many.push_back(Given{file_named("a folder of a long name/a file of a long name " + std::to_string(at) + ".txt", 1), tal::bytes("x"), {}});

    pack(loop, memory, Path{"/home/many.7z"}, Format::sevenzip, std::move(many));

    // The names alone take two bytes a letter, 60 000 of them.
    OUGHT(tal::wait(loop, memory->look(Path{"/home/many.7z"}))->size < 10000);
    SAME(text_of(loop, opened(loop, memory, Path{"/home/many.7z"}), "a folder of a long name/a file of a long name 399.txt"), std::string{"x"});

    Bytes tide(std::size_t{60} << 20);
    const Bytes wave = noise(1009);

    for (std::size_t at = 0; at < tide.size(); ++at) tide[at] = at % 4096 == 0 ? static_cast<std::byte>(at >> 12) : wave[at % wave.size()];

    for (const auto& [format, name] : std::vector<std::pair<Format, const char*>>{{Format::sevenzip, "/home/tide.7z"}, {Format::tar_xz, "/home/tide.tar.xz"}}) {
        pack(loop, memory, Path{name}, format, {Given{file_named("start.txt", 5), tal::bytes("start"), {}}, Given{file_named("tide.bin", tide.size()), tide, std::vector<std::size_t>(60, std::size_t{1} << 20)}});

        const Archive archive = opened(loop, memory, Path{name});

        OUGHT(tal::wait(loop, archive.read(archive.found(Path{"tide.bin"}).value())) == tide);
        SAME(text_of(loop, archive, "start.txt"), std::string{"start"});
    }
}

// A member of a 7z that starts at a whole multiple of 64 KiB, the bytes before it and its own
// packed into so little that they are read at once: libarchive, told to pass by what is before it,
// takes the archive for one cut short, so the archive is read anew and the members before read
// through. An archive that is damaged stays refused.
TRIAL("libarchive: a member of a 7z behind a large one packed to almost nothing") {
    tal::Loop loop;
    auto memory = std::make_shared<tal::fs::Memory>();
    const Bytes calm(std::size_t{1} << 20);

    tal::wait(loop, memory->make(Path{"/home"}));
    pack(loop, memory, Path{"/home/calm.7z"}, Format::sevenzip,
         {Given{file_named("one.bin", calm.size()), calm, {}}, Given{folder_named("folder"), {}, {}}, Given{file_named("empty.txt", 0), {}, {}}, Given{file_named("two.bin", calm.size()), calm, {}},
          Given{file_named("third.txt", 5), tal::bytes("third"), {}}, Given{file_named("fourth.txt", 6), tal::bytes("fourth"), {}}});

    const Archive archive = opened(loop, memory, Path{"/home/calm.7z"});

    SAME(text_of(loop, archive, "third.txt"), std::string{"third"});
    SAME(text_of(loop, archive, "fourth.txt"), std::string{"fourth"});
    OUGHT(tal::wait(loop, archive.read(archive.found(Path{"two.bin"}).value())) == calm);
    OUGHT(tal::wait(loop, archive.extracted({{Path{"third.txt"}, Path{"/home/third.txt"}}, {Path{"fourth.txt"}, Path{"/home/fourth.txt"}}}, tal::fs::Conflict::fail)).empty());
    SAME(tal::text::of(tal::wait(loop, memory->read(Path{"/home/third.txt"})).value()), std::string{"third"});
    SAME(tal::text::of(tal::wait(loop, memory->read(Path{"/home/fourth.txt"})).value()), std::string{"fourth"});

    Bytes damaged = tal::wait(loop, memory->read(Path{"/home/calm.7z"})).value();

    for (std::size_t at = 60; at < 80; ++at) damaged[at] ^= std::byte{0xFF};

    tal::wait(loop, memory->write(Path{"/home/damaged.7z"}, std::move(damaged)));

    const Archive spoiled = opened(loop, memory, Path{"/home/damaged.7z"});

    SAME(spoiled.members().size(), archive.members().size());
    OUGHT(trouble_of(loop, spoiled.read(spoiled.found(Path{"third.txt"}).value())) == Kind::malformed);
}

#ifndef _WIN32
// A 7z is packed straight into its file: with nowhere for temporary files it is packed all the same.
TRIAL("libarchive: a 7z packed without a temporary file") {
    tal::Loop loop;
    auto memory = std::make_shared<tal::fs::Memory>();
    const char* was = std::getenv("TMPDIR");
    const std::optional<std::string> kept = was != nullptr ? std::optional<std::string>{was} : std::nullopt;

    tal::wait(loop, memory->make(Path{"/home"}));
    (void)setenv("TMPDIR", "/nowhere/at/all", 1);
    pack(loop, memory, Path{"/home/a.7z"}, Format::sevenzip, {Given{file_named("a.txt", 6), tal::bytes("Poirot"), {}}});

    if (kept) (void)setenv("TMPDIR", kept->c_str(), 1);
    else (void)unsetenv("TMPDIR");

    SAME(text_of(loop, opened(loop, memory, Path{"/home/a.7z"}), "a.txt"), std::string{"Poirot"});
}
#endif

// A listing given up (an archive left before it was listed) while its file stopped answering: the
// loop goes on at once, not once the file answers; the listing reads nothing more after that, and
// the file is let go.
TRIAL("libarchive: a listing given up holds up no loop") {
    tal::Loop loop;
    auto memory = std::make_shared<tal::fs::Memory>();
    const std::size_t size = 1024 * 1024;

    tal::wait(loop, memory->make(Path{"/home"}));
    pack(loop, memory, Path{"/home/noise.tar.gz"}, Format::tar_gzip, {Given{file_named("noise.bin", size), noise(size), {}}});

    const auto gate = std::make_shared<Gate>();
    const auto begun = std::make_shared<std::atomic<int>>(0);
    const auto gone = std::make_shared<std::atomic<bool>>(false);
    tal::fs::File file{std::make_shared<Stalled>(tal::wait(loop, memory->read(Path{"/home/noise.tar.gz"})).value(), gate, begun, gone)};

    OUGHT(given_up(loop, tal::adapters::libarchive::archiving()->listed(std::move(file), Path{"/home/noise.tar.gz"}, Format::tar_gzip, std::nullopt)));
    OUGHT(!gate->open());

    gate->open_now();

    OUGHT(set_soon(loop, *gone));
    SAME(begun->load(), 1);
}

// A packing given up while the file it writes into stopped answering: the loop goes on at once,
// libarchive writes nothing more (not even the end it writes when freed), and the file is let go. A
// 7z, whose bytes come late, is given up while it packs, and writes nothing at all.
TRIAL("libarchive: a packing given up holds up no loop") {
    tal::Loop loop;

    for (const Format format : {Format::tar_gzip, Format::sevenzip}) {
        const std::size_t size = std::size_t{format == Format::sevenzip ? 20U : 1U} << 20;
        Giving giving{{Given{file_named("noise.bin", size), noise(size), std::vector<std::size_t>(20, std::size_t{1} << 20)}}};
        const auto gate = std::make_shared<Gate>();
        const auto begun = std::make_shared<std::atomic<int>>(0);
        const auto gone = std::make_shared<std::atomic<bool>>(false);
        tal::fs::File into{std::make_shared<Stalled>(Bytes{}, gate, begun, gone)};

        OUGHT(given_up(loop, tal::adapters::libarchive::archiving()->packed(std::move(into), format, giving, std::nullopt)));
        OUGHT(!gate->open());

        gate->open_now();

        OUGHT(set_soon(loop, *gone));
        OUGHT(begun->load() <= 1);
    }
}
