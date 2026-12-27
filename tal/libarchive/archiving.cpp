#include "libarchive.hpp"

#include <archive.h>
#include <archive_entry.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <deque>
#include <exception>
#include <functional>
#include <locale.h>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <thread>
#include <type_traits>
#include <utility>
#include <vector>

#include "tal/crypto.hpp"
#include "tal/executor.hpp"
#include "tal/text.hpp"
#include "tal/trouble.hpp"

#include "sevenzip.hpp"

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#else
#include <unistd.h>
#endif

// All knowledge of libarchive is in this file: the adapter lists, unpacks and packs archives for
// tal's port `Archiving`, and tal does the rest (names laid out safely, links and unsafe names
// refused, sizes checked against what the table said, the room measured before extracting).
//
// libarchive is synchronous: it pulls the archive's bytes through callbacks and expects them at
// once, while tal's files give them through tasks. So every archive opened here lives on a thread
// of its own (`Worker`) with a private loop, on which a callback waits for its read or write
// (`tal::wait`); the archive's owner sends its requests to that thread and awaits each answer. A
// pool thread never blocks on libarchive, and a slow disk or a share holds up only its own archive.
// Nor does a loop letting an archive go: what its thread was doing for it is given up within a
// piece, and the thread is joined on the pool.
//
// Only the readers and filters of the format asked for are enabled, so a file named .zip is read as
// a zip and nothing else: every other reader would be attack surface for a foreign file. A filter
// that libarchive would run as an outside program (gzip, xz, bzip2 or zstd, when built without the
// library) counts as missing: nothing here starts programs.
//
// A 7z is encrypted and decrypted beside libarchive, which knows no way to do it (`sevenzip.hpp`):
// read, it gets the plain archive an encrypted one was made from; written, it only packs, and the
// archive is made there with a password or without one.
//
// What xz packs (a 7z and a tar.xz) is packed on many threads (`packing_threads`), a part of the
// stream on each.
namespace tal::adapters::libarchive {

namespace {

using archive::Encryption;
using archive::Format;
using archive::Lock;
using archive::Member;
using archive::Refusal;

// What is read from the file, and handed on of a member, at once.
constexpr std::size_t piece = 64 * 1024;

// The most members a table may hold, as for tal's own readers.
constexpr std::size_t members_most = 1000000;

// A thread with a private loop, on which work sent to it runs one piece after another; each piece
// is given the loop, to wait on tasks with. The thread shares the queue it serves, so the worker
// let go never waits for it: the thread ends after the work sent before, and is joined on the pool
// for blocking calls, never on the thread (a loop's) that lets the worker go.
class Worker {
public:
    using Work = std::function<void(Loop&)>;

    Worker() : queue_(std::make_shared<Queue>()), thread_([queue = queue_] { work(*queue); }) {}

    // Ends after the work sent before, joined on the pool for blocking calls.
    ~Worker() {
        {
            const std::lock_guard<std::mutex> kept{queue_->guard};

            queue_->stopping = true;
        }

        queue_->stirred.notify_one();
        io().post([left = Leaving{std::move(thread_)}]() mutable { left.thread.join(); });
    }

    Worker(const Worker&) = delete;
    Worker& operator=(const Worker&) = delete;

    // `what` sent to the thread, its answer (or what it threw) awaited.
    template <typename T>
    [[nodiscard]] Task<T> run(std::function<T(Loop&)> what) {
        Pending<T> pending;

        send([pending, what = std::move(what)](Loop& on) mutable {
            try {
                if constexpr (std::is_void_v<T>) {
                    what(on);
                    pending.settle();
                } else {
                    pending.settle(what(on));
                }
            } catch (...) {
                pending.fail(std::current_exception());
            }
        });

        if constexpr (std::is_void_v<T>) {
            co_await pending.task();
        } else {
            co_return co_await pending.task();
        }
    }

    // `what` sent to the thread, not awaited.
    void send(Work what) {
        {
            const std::lock_guard<std::mutex> kept{queue_->guard};

            queue_->ready.push_back(std::move(what));
        }

        queue_->stirred.notify_one();
    }

private:
    // The thread on its way to the pool; the pool of a program that ends may drop it unjoined, and it
    // is let go then: it holds all it needs, and ends by itself.
    struct Leaving {
        explicit Leaving(std::thread one) : thread(std::move(one)) {}

        // The thread let go, unless it was joined.
        ~Leaving() {
            if (thread.joinable()) thread.detach();
        }

        Leaving(Leaving&&) noexcept = default;
        Leaving& operator=(Leaving&&) = delete;

        std::thread thread;
    };

    // The work sent to the thread, and whether the worker was let go.
    struct Queue {
        std::mutex guard;
        std::condition_variable stirred;
        std::deque<Work> ready;
        bool stopping = false;
    };

    // The thread: its loop, and the work sent to it until the end. Outside Windows the thread
    // reads and writes characters as UTF-8 whatever the program's locale (often "C", which knows
    // ASCII alone): libarchive converts names through the locale (to UTF-16 in a 7z, from the
    // UTF-8 of a pax header), and a name beyond ASCII would be lost. The program's locale stays.
    static void work(Queue& queue) {
#if !defined(_WIN32)
        locale_t utf8 = nullptr;

        for (const char* named : {"C.UTF-8", "en_US.UTF-8", "UTF-8"}) {
            if (utf8 == nullptr) utf8 = newlocale(LC_CTYPE_MASK, named, nullptr);
        }

        if (utf8 != nullptr) uselocale(utf8);
#endif

        serve(queue);

#if !defined(_WIN32)
        if (utf8 != nullptr) {
            uselocale(LC_GLOBAL_LOCALE);
            freelocale(utf8);
        }
#endif
    }

    // The work sent to the thread, one piece after another, on the thread's loop, until the end;
    // each piece is let go on the thread too.
    static void serve(Queue& queue) {
        Loop own;

        for (;;) {
            Work next;

            {
                std::unique_lock<std::mutex> kept{queue.guard};

                queue.stirred.wait(kept, [&queue] { return !queue.ready.empty() || queue.stopping; });

                if (queue.ready.empty()) return;

                next = std::move(queue.ready.front());
                queue.ready.pop_front();
            }

            next(own);
        }
    }

    std::shared_ptr<Queue> queue_;
    std::thread thread_;
};

// A table listed by libarchive: the members, each with its place among the archive's headers
// (`ordinals`; devices and other kinds tal does not hold are left out), and the password it was
// opened with, for unpacking it again (of a 7z with the keys made from it, which are slow to
// make); the password is wiped when the table goes.
struct Read final : archive::Listed {
    // The password wiped.
    ~Read() override {
        if (password) crypto::wipe(*password);
    }

    Path where;
    std::optional<std::string> password;
    std::shared_ptr<sevenzip::Keys> keys;
    std::vector<std::uint64_t> ordinals;
};

// `raw`, the name a header holds, as UTF-8: as it is when it is UTF-8 already (as libarchive gives
// it, converted where the archive says how), else read as Latin-1, so that a name is never lost.
[[nodiscard]] std::string utf8_of(std::string_view raw) {
    if (text::valid(raw)) return std::string{raw};

    std::string made;

    for (const char one : raw) text::append_utf8(made, static_cast<unsigned char>(one));

    return made;
}

// The member a header `entry` tells of, or nothing for a kind tal holds not (a device, a pipe, a
// socket). An encrypted member is refused while it cannot be `decrypted` (no password known, or a
// format libarchive does not decrypt); links are refused by tal.
[[nodiscard]] std::optional<Member> member_of(archive_entry* entry, bool decrypted) {
    const char* named = archive_entry_pathname_utf8(entry);

    if (named == nullptr) named = archive_entry_pathname(entry);

    Member made;

    made.stored = utf8_of(named != nullptr ? named : "");

    const auto kind = archive_entry_filetype(entry);

    if (archive_entry_hardlink(entry) != nullptr || kind == AE_IFLNK) made.type = fs::Type::link;
    else if (kind == AE_IFDIR) made.type = fs::Type::folder;
    else if (kind == AE_IFREG) made.type = fs::Type::file;
    else return std::nullopt;

    if (made.type == fs::Type::file && archive_entry_size_is_set(entry) != 0 && archive_entry_size(entry) > 0) made.size = static_cast<std::uint64_t>(archive_entry_size(entry));

    if (archive_entry_mtime_is_set(entry) != 0) {
        made.modified = std::chrono::system_clock::time_point{std::chrono::duration_cast<std::chrono::system_clock::duration>(
            std::chrono::seconds{archive_entry_mtime(entry)} + std::chrono::nanoseconds{archive_entry_mtime_nsec(entry)})};
    }

    if (const auto rights = archive_entry_perm(entry) & 0777; rights != 0) made.rights = static_cast<std::uint16_t>(rights);

    if (archive_entry_is_encrypted(entry) != 0 && !decrypted) made.refusal = Refusal::encrypted;

    return made;
}

// Whether libarchive reads `format` with what it was built with, in this process: the reader of
// the format, and its filter from a library, not an outside program.
[[nodiscard]] bool readable(Format format) {
    struct archive* probe = archive_read_new();
    int told = ARCHIVE_OK;

    switch (format) {
    case Format::zip: told = archive_read_support_format_zip(probe); break;
    case Format::tar: told = archive_read_support_format_tar(probe); break;
    case Format::tar_gzip: told = archive_read_support_filter_gzip(probe); break;
    case Format::tar_xz: told = archive_read_support_filter_xz(probe); break;
    case Format::tar_bzip2: told = archive_read_support_filter_bzip2(probe); break;
    case Format::tar_zstd: told = archive_read_support_filter_zstd(probe); break;
    case Format::sevenzip: told = archive_read_support_format_7zip(probe); break;
    case Format::rar:
        told = archive_read_support_format_rar(probe);

        if (told == ARCHIVE_OK) told = archive_read_support_format_rar5(probe);

        break;
    }

    archive_read_free(probe);

    return told == ARCHIVE_OK;
}

// Whether the system, or tal in its place, sums by SHA-256, which the key of a 7z is made by.
[[nodiscard]] bool summable() {
    try {
        return !crypto::summed(crypto::Sum::sha256, {}).empty();
    } catch (const Trouble&) {
        return false;
    }
}

// Whether what a 7z holds can be packed in this process: bare, through xz from its library.
[[nodiscard]] bool packable() {
    struct archive* probe = archive_write_new();
    const bool made = archive_write_set_format_raw(probe) == ARCHIVE_OK && archive_write_add_filter_xz(probe) == ARCHIVE_OK;

    archive_write_free(probe);

    return made;
}

// Whether `format` is written in this process: zip, 7z, and tar plain or through gzip or xz from
// their libraries.
[[nodiscard]] bool writable(Format format) {
    struct archive* probe = archive_write_new();
    int told = ARCHIVE_FATAL;

    switch (format) {
    case Format::zip: told = archive_write_set_format_zip(probe); break;
    case Format::tar: told = archive_write_set_format_pax_restricted(probe); break;
    case Format::tar_gzip: told = archive_write_add_filter_gzip(probe); break;
    case Format::tar_xz: told = archive_write_add_filter_xz(probe); break;
    case Format::sevenzip: told = packable() ? ARCHIVE_OK : ARCHIVE_FATAL; break;
    default: break;
    }

    archive_write_free(probe);

    return told == ARCHIVE_OK;
}

// The bytes of memory the computer has, or none when the system does not tell.
[[nodiscard]] std::uint64_t memory_there() {
#ifdef _WIN32
    MEMORYSTATUSEX told{};

    told.dwLength = sizeof told;

    return GlobalMemoryStatusEx(&told) != 0 ? told.ullTotalPhys : 0;
#else
    const long pages = sysconf(_SC_PHYS_PAGES);
    const long size = sysconf(_SC_PAGESIZE);

    return pages > 0 && size > 0 ? static_cast<std::uint64_t>(pages) * static_cast<std::uint64_t>(size) : 0;
#endif
}

// How many threads xz packs on: one for each core, but together in no more than a quarter of the
// memory, a thread taking its window, its tables and the part of the stream it packs.
[[nodiscard]] unsigned packing_threads() {
    constexpr std::uint64_t taken = std::uint64_t{160} << 20;
    static const auto made = static_cast<unsigned>(std::clamp<std::uint64_t>(memory_there() / 4 / taken, 1, std::max(1U, std::thread::hardware_concurrency())));

    return made;
}

// Adds the filter of xz to the writer `archive`, packing on `threads` threads; what libarchive says
// of it.
[[nodiscard]] int pack_by_xz(struct archive* archive, unsigned threads) {
    const int told = archive_write_add_filter_xz(archive);

    return told == ARCHIVE_OK ? archive_write_set_filter_option(archive, "xz", "threads", std::to_string(threads).c_str()) : told;
}

// `whole` packed at once into an .xz, for what is short enough to be held.
[[nodiscard]] Bytes packed_whole(const Bytes& whole) {
    Bytes made;
    struct archive* writer = archive_write_new();
    archive_entry* entry = archive_entry_new();
    const auto keep = [](struct archive*, void* into, const void* from, size_t much) -> la_ssize_t {
        auto& held = *static_cast<Bytes*>(into);
        const std::size_t at = held.size();

        held.resize(at + much);
        std::memcpy(held.data() + at, from, much);

        return static_cast<la_ssize_t>(much);
    };
    bool good = writer != nullptr && entry != nullptr;

    if (good) {
        archive_entry_set_pathname(entry, "stream");
        archive_entry_set_filetype(entry, AE_IFREG);
        good = archive_write_set_format_raw(writer) == ARCHIVE_OK && pack_by_xz(writer, 1) == ARCHIVE_OK && archive_write_set_bytes_in_last_block(writer, 1) == ARCHIVE_OK &&
               archive_write_open2(writer, &made, nullptr, keep, nullptr, nullptr) == ARCHIVE_OK && archive_write_header(writer, entry) == ARCHIVE_OK &&
               archive_write_data(writer, whole.data(), whole.size()) == static_cast<la_ssize_t>(whole.size()) && archive_write_close(writer) == ARCHIVE_OK;
    }

    archive_entry_free(entry);
    archive_write_free(writer);

    if (!good) throw Trouble{Kind::other, "libarchive: the header of the archive cannot be packed."};

    return made;
}

// The names libarchive gives its ways to encrypt a zip.
[[nodiscard]] std::string encryption_option(Encryption one) { return one == Encryption::zipcrypto ? "zipcrypt" : "aes256"; }

// Whether `name` is of a picture whose format packs it already: DEFLATE takes nothing off one, only
// time.
[[nodiscard]] bool packed_picture(std::string_view name) {
    static constexpr std::array<std::string_view, 11> endings{"jpg", "jpeg", "jpe", "jfif", "png", "webp", "gif", "avif", "heic", "jxl", "jp2"};
    const std::size_t dot = name.rfind('.');

    if (dot == std::string_view::npos || name.size() - dot > 5) return false;

    std::string ending{name.substr(dot + 1)};

    for (char& one : ending)
        if (one >= 'A' && one <= 'Z') one = static_cast<char>(one - 'A' + 'a');

    return std::find(endings.begin(), endings.end(), ending) != endings.end();
}

// Whether libarchive writes a zip encrypted by `one` with the cryptography it was built with.
[[nodiscard]] bool encryptable(Encryption one) {
    struct archive* probe = archive_write_new();
    const bool made = archive_write_set_format_zip(probe) == ARCHIVE_OK && archive_write_set_format_option(probe, "zip", "encryption", encryption_option(one).c_str()) == ARCHIVE_OK;

    archive_write_free(probe);

    return made;
}

// A member as a zip's central directory tells of it: where its local header lies, its sizes packed
// and whole, and how it is encrypted.
struct Central {
    std::uint64_t at = 0;
    std::uint64_t packed = 0;
    std::uint64_t size = 0;
    Encryption encryption = Encryption::none;
};

// The most of a central directory read for the packed sizes; a larger one goes without them.
constexpr std::uint64_t central_most = 64 * 1024 * 1024;

// The little-endian number of `width` bytes at `at` in `bytes`, refused as malformed beyond them.
[[nodiscard]] std::uint64_t le(const Bytes& bytes, std::uint64_t at, std::size_t width) {
    if (at > bytes.size() || bytes.size() - at < width) throw Trouble{Kind::malformed, "The zip's directory is cut short."};

    std::uint64_t made = 0;

    for (std::size_t one = width; one-- > 0;) made = made << 8 | std::to_integer<std::uint64_t>(bytes[static_cast<std::size_t>(at) + one]);

    return made;
}

// The members of the zip `file` of `size` bytes as its central directory tells of them, read on
// `loop`, in the order of their local headers, which is the order libarchive gives them in. The
// end record is sought in the last 64 KiB and its 22 bytes; ZIP64 is followed. Throws `Trouble`
// for anything amiss: the packed sizes are only shown, and go unknown then.
[[nodiscard]] std::vector<Central> central_of(Loop& loop, const fs::File& file, std::uint64_t size) {
    const std::uint64_t tail_at = size - std::min<std::uint64_t>(size, 65535 + 22);
    const Bytes tail = tal::wait(loop, file.read(tail_at, static_cast<std::size_t>(size - tail_at)));
    std::optional<std::uint64_t> end;

    for (std::uint64_t at = tail.size() >= 22 ? tail.size() - 21 : 0; at-- > 0;) {
        if (le(tail, at, 4) == 0x06054b50 && at + 22 + le(tail, at + 20, 2) == tail.size()) {
            end = at;

            break;
        }
    }

    if (!end) throw Trouble{Kind::malformed, "The zip has no end record."};

    std::uint64_t count = le(tail, *end + 10, 2);
    std::uint64_t length = le(tail, *end + 12, 4);
    std::uint64_t from = le(tail, *end + 16, 4);

    if ((count == 0xFFFF || length == 0xFFFFFFFF || from == 0xFFFFFFFF) && *end >= 20 && le(tail, *end - 20, 4) == 0x07064b50) {
        const Bytes wide = tal::wait(loop, file.read(le(tail, *end - 12, 8), 56));

        if (le(wide, 0, 4) != 0x06064b50) throw Trouble{Kind::malformed, "The zip's ZIP64 end record is not where it is said to be."};

        count = le(wide, 32, 8);
        length = le(wide, 40, 8);
        from = le(wide, 48, 8);
    }

    if (length > central_most || count > members_most || from > size || size - from < length) throw Trouble{Kind::malformed, "The zip's directory does not fit."};

    const Bytes table = tal::wait(loop, file.read(from, static_cast<std::size_t>(length)));
    std::vector<Central> made;
    std::uint64_t at = 0;

    for (std::uint64_t one = 0; one < count; ++one) {
        if (le(table, at, 4) != 0x02014b50) throw Trouble{Kind::malformed, "The zip's directory is damaged."};

        Central entry{le(table, at + 42, 4), le(table, at + 20, 4), le(table, at + 24, 4)};

        if ((le(table, at + 8, 2) & 1) != 0) entry.encryption = le(table, at + 10, 2) == 99 ? Encryption::aes256 : Encryption::zipcrypto;

        const std::uint64_t named = le(table, at + 28, 2);
        const std::uint64_t extra = le(table, at + 30, 2);
        const std::uint64_t remark = le(table, at + 32, 2);

        // The ZIP64 field holds, in this order, what the fixed fields could not: the size, the
        // packed size, the place of the local header.
        for (std::uint64_t field = at + 46 + named; field + 4 <= at + 46 + named + extra;) {
            const std::uint64_t tag = le(table, field, 2);
            const std::uint64_t much = le(table, field + 2, 2);
            std::uint64_t value = field + 4;

            if (tag == 0x0001) {
                if (entry.size == 0xFFFFFFFF) {
                    entry.size = le(table, value, 8);
                    value += 8;
                }

                if (entry.packed == 0xFFFFFFFF) {
                    entry.packed = le(table, value, 8);
                    value += 8;
                }

                if (entry.at == 0xFFFFFFFF) entry.at = le(table, value, 8);
            }

            field += 4 + much;
        }

        made.push_back(entry);
        at += 46 + named + extra + remark;
    }

    std::stable_sort(made.begin(), made.end(), [](const Central& one, const Central& two) { return one.at < two.at; });

    return made;
}

// libarchive's reader on `file`, the archive at `where` of `format`, and what it reads through. It
// lives on the worker of a `Reading`: everything here runs there, and every piece of work sent for
// it holds it, so it goes on the worker, after the last.
class Reader {
public:
    Reader(fs::File file, Path where, Format format, std::optional<std::string> password, std::shared_ptr<sevenzip::Keys> keys)
        : file_(std::move(file)), where_(std::move(where)), format_(format), password_(std::move(password)), keys_(std::move(keys)) {}

    // libarchive's reader freed and the password wiped.
    ~Reader() {
        if (archive_ != nullptr) archive_read_free(archive_);

        if (password_) crypto::wipe(*password_);
    }

    Reader(const Reader&) = delete;
    Reader& operator=(const Reader&) = delete;

    // Given up: every read of the file from now on fails at once, so that what libarchive was
    // doing for no one (a listing, the way to a member through a solid archive) ends within a
    // piece rather than at its end.
    void abandon() { abandoned_.store(true); }

    // libarchive's reader opened on the file (an encrypted 7z decrypted under it).
    void open_now(Loop& on) {
        loop_ = &on;

        if (format_ == Format::sevenzip) {
            sevenzip::Unsealed made = sevenzip::unsealed(on, file_, keys_, where_);

            encrypted_ = made.encrypted;
            names_hidden_ = made.names_hidden;
            file_ = std::move(made.file);
        }

        size_ = tal::wait(on, file_.size());
        start_now();
    }

    // The table, the archive opened.
    [[nodiscard]] std::shared_ptr<const Read> list_now(Loop& on) {
        open_now(on);

        auto made = std::make_shared<Read>();

        made->format = format_;
        made->where = where_;
        made->password = password_;
        made->keys = keys_;
        made->names_hidden = names_hidden_;

        if (encrypted_) made->encryption = Encryption::aes256;

        for (;;) {
            archive_entry* entry = header_now();

            if (entry == nullptr) break;

            std::optional<Member> one = member_of(entry, password_.has_value() && (format_ == Format::zip || format_ == Format::sevenzip));

            if (archive_entry_is_encrypted(entry) != 0) made->encryption = Encryption::aes256;

            if (!one) continue;

            if (made->members.size() >= members_most) throw Trouble{Kind::malformed, "The archive holds too many members.", where_.text()};

            made->members.push_back(std::move(*one));
            made->ordinals.push_back(read_ - 1);
        }

        if (format_ == Format::zip) note_packed(on, *made);

        return made;
    }

    // The header at `ordinal` reached, the bytes of the members before it read through when they
    // are not to be passed by (`draining_`).
    void reach_now(std::uint64_t ordinal) {
        while (read_ <= ordinal) {
            if (draining_ && read_ > 0) drain_now();

            if (header_now() == nullptr) throw Trouble{Kind::malformed, "The archive changed since it was listed.", where_.text()};
        }
    }

    // The next bytes of the current member. libarchive (3.7.2) takes a sound 7z for one cut short
    // when the members it passed by end at a whole multiple of 64 KiB and all the packed bytes are
    // in by then; it says so at the first bytes of the member after them. The archive is then read
    // anew from its start with nothing passed by.
    [[nodiscard]] std::optional<Bytes> more_now() {
        Bytes made(piece);
        la_ssize_t told = archive_read_data(archive_, made.data(), made.size());

        if (told < 0 && format_ == Format::sevenzip && !given_ && !draining_ && !failed_ && !abandoned_.load()) {
            const std::uint64_t current = read_ - 1;

            archive_read_free(std::exchange(archive_, nullptr));
            at_ = 0;
            read_ = 0;
            draining_ = true;
            start_now();
            reach_now(current);
            told = archive_read_data(archive_, made.data(), made.size());
        }

        if (told < 0) fail_now();

        given_ = true;

        if (told == 0) return std::nullopt;

        made.resize(static_cast<std::size_t>(told));

        return made;
    }

private:
    // libarchive's reader set up for this format alone and opened at the start of the file, through
    // the callbacks below.
    void start_now() {
        archive_ = archive_read_new();

        if (archive_ == nullptr) throw Trouble{Kind::other, "libarchive: no memory for a reader.", where_.text()};

        switch (format_) {
        case Format::zip: archive_read_support_format_zip(archive_); break;
        case Format::sevenzip: archive_read_support_format_7zip(archive_); break;
        case Format::rar:
            archive_read_support_format_rar(archive_);
            archive_read_support_format_rar5(archive_);
            break;
        case Format::tar: archive_read_support_format_tar(archive_); break;
        case Format::tar_gzip:
            archive_read_support_format_tar(archive_);
            archive_read_support_filter_gzip(archive_);
            break;
        case Format::tar_xz:
            archive_read_support_format_tar(archive_);
            archive_read_support_filter_xz(archive_);
            break;
        case Format::tar_bzip2:
            archive_read_support_format_tar(archive_);
            archive_read_support_filter_bzip2(archive_);
            break;
        case Format::tar_zstd:
            archive_read_support_format_tar(archive_);
            archive_read_support_filter_zstd(archive_);
            break;
        }

        if (password_) archive_read_add_passphrase(archive_, password_->c_str());

        archive_read_set_passphrase_callback(archive_, this, &Reader::asked);
        archive_read_set_callback_data(archive_, this);
        archive_read_set_read_callback(archive_, &Reader::read);
        archive_read_set_seek_callback(archive_, &Reader::seek);
        archive_read_set_skip_callback(archive_, &Reader::skip);

        if (archive_read_open1(archive_) != ARCHIVE_OK) fail_now();

        opened_ = true;
    }

    // The bytes left of the current member read through, for no one.
    void drain_now() {
        const void* some = nullptr;
        std::size_t much = 0;
        la_int64_t from = 0;

        for (;;) {
            if (abandoned_.load()) throw Trouble{Kind::other, "The reading was given up.", where_.text()};

            const int told = archive_read_data_block(archive_, &some, &much, &from);

            if (told == ARCHIVE_EOF) return;

            if (told != ARCHIVE_OK && told != ARCHIVE_WARN) fail_now();
        }
    }

    // The packed sizes of a zip's members, which libarchive does not tell, from its central
    // directory: given only when the directory holds as many members as libarchive read, each of
    // the size libarchive found, else left unknown (0) for all. The directory tells how the members
    // are encrypted too: by AES (as it stands while nothing says otherwise) when any is.
    void note_packed(Loop& on, Read& made) const {
        std::vector<Central> told;

        try {
            told = central_of(on, file_, size_);
        } catch (const Trouble&) {
            return;
        }

        if (told.size() != read_) return;

        if (made.encryption != Encryption::none && std::none_of(told.begin(), told.end(), [](const Central& one) { return one.encryption == Encryption::aes256; }))
            made.encryption = Encryption::zipcrypto;

        for (std::size_t at = 0; at < made.members.size(); ++at) {
            const Central& one = told[static_cast<std::size_t>(made.ordinals[at])];

            if (made.members[at].type == fs::Type::file && one.size != made.members[at].size) return;
        }

        for (std::size_t at = 0; at < made.members.size(); ++at) made.members[at].packed = told[static_cast<std::size_t>(made.ordinals[at])].packed;
    }

    // The next header, or nothing after the last.
    [[nodiscard]] archive_entry* header_now() {
        archive_entry* entry = nullptr;
        const int told = archive_read_next_header(archive_, &entry);

        if (told == ARCHIVE_EOF) return nullptr;

        if (told != ARCHIVE_OK && told != ARCHIVE_WARN) fail_now();

        ++read_;
        given_ = false;

        return entry;
    }

    // What made libarchive fail, thrown: what a callback caught, a password missing or wrong, an
    // encryption libarchive does not read (all but zip's, denied as a lock it has no key to; told
    // by the format, not by the words of the error, and asked only once the archive opened, since
    // libarchive's format is not to be asked after its opening failed), or damage in libarchive's
    // words.
    [[noreturn]] void fail_now() {
        if (failed_) std::rethrow_exception(std::exchange(failed_, nullptr));

        if (asked_) throw Trouble{Kind::denied, password_ ? "The password does not fit the archive." : "The archive is locked with a password.", where_.text()};

        if (opened_ && format_ != Format::zip && archive_read_has_encrypted_entries(archive_) > 0) throw Trouble{Kind::denied, "The archive is locked with a password, and libarchive does not read encrypted archives of this format.", where_.text()};

        const char* said = archive_error_string(archive_);

        throw Trouble{Kind::malformed, std::string{"libarchive: "} + (said != nullptr ? said : "the archive cannot be read") + ".", where_.text()};
    }

    // libarchive asking for a password beyond the one given (or for the first, when none was
    // given): noted, and none given.
    static const char* asked(struct archive* held, void* data) {
        (void)held;

        static_cast<Reader*>(data)->asked_ = true;

        return nullptr;
    }

    // The next bytes of the file for libarchive, read on the worker's loop; none once the reading
    // was given up.
    static la_ssize_t read(struct archive* held, void* data, const void** buffer) {
        auto& self = *static_cast<Reader*>(data);

        if (self.abandoned_.load()) {
            archive_set_error(held, ECANCELED, "The reading was given up");

            return -1;
        }

        try {
            self.buffer_ = tal::wait(*self.loop_, self.file_.read(self.at_, piece));
            self.at_ += self.buffer_.size();
            *buffer = self.buffer_.data();

            return static_cast<la_ssize_t>(self.buffer_.size());
        } catch (...) {
            self.failed_ = std::current_exception();
            archive_set_error(held, EIO, "The archive cannot be read");

            return -1;
        }
    }

    // The place in the file moved for libarchive, within the file.
    static la_int64_t seek(struct archive* held, void* data, la_int64_t offset, int whence) {
        (void)held;

        auto& self = *static_cast<Reader*>(data);
        const auto size = static_cast<la_int64_t>(self.size_);
        la_int64_t from = 0;

        if (whence == SEEK_CUR) from = static_cast<la_int64_t>(self.at_);
        else if (whence == SEEK_END) from = size;

        if ((offset < 0 && -offset > from) || (offset > 0 && offset > size - from)) return ARCHIVE_FATAL;

        self.at_ = static_cast<std::uint64_t>(from + offset);

        return static_cast<la_int64_t>(self.at_);
    }

    // `request` bytes of the file passed by for libarchive, no further than its end.
    static la_int64_t skip(struct archive* held, void* data, la_int64_t request) {
        (void)held;

        auto& self = *static_cast<Reader*>(data);

        if (request <= 0) return 0;

        const std::uint64_t skipped = std::min<std::uint64_t>(static_cast<std::uint64_t>(request), self.size_ - std::min(self.at_, self.size_));

        self.at_ += skipped;

        return static_cast<la_int64_t>(skipped);
    }

    fs::File file_;
    Path where_;
    Format format_;
    std::optional<std::string> password_;
    std::shared_ptr<sevenzip::Keys> keys_;
    Loop* loop_ = nullptr;
    struct archive* archive_ = nullptr;
    std::uint64_t size_ = 0;
    std::uint64_t at_ = 0;
    std::uint64_t read_ = 0;
    Bytes buffer_;
    std::exception_ptr failed_;
    bool asked_ = false;
    bool opened_ = false;
    bool given_ = false;
    bool draining_ = false;
    bool encrypted_ = false;
    bool names_hidden_ = false;
    std::atomic<bool> abandoned_{false};
};

// One archive open in libarchive for reading, on a worker of its own. Letting it go gives up what
// the worker was doing and leaves the reader to the worker; nothing waits for it.
class Reading {
public:
    Reading(fs::File file, Path where, Format format, std::optional<std::string> password, std::shared_ptr<sevenzip::Keys> keys)
        : reader_(std::make_shared<Reader>(std::move(file), std::move(where), format, std::move(password), std::move(keys))) {}

    // The reader given up and sent to the worker, to go there after the work sent before.
    ~Reading() {
        reader_->abandon();
        worker_.send([reader = std::move(reader_)](Loop&) mutable { reader.reset(); });
    }

    Reading(const Reading&) = delete;
    Reading& operator=(const Reading&) = delete;

    // The whole table, the archive opened first.
    [[nodiscard]] Task<std::shared_ptr<const Read>> listed() {
        co_return co_await worker_.run<std::shared_ptr<const Read>>([reader = reader_](Loop& on) { return reader->list_now(on); });
    }

    // The archive opened.
    [[nodiscard]] Task<void> opened() {
        co_await worker_.run<void>([reader = reader_](Loop& on) { reader->open_now(on); });
    }

    // The header at the place `ordinal` among the archive's headers reached, the headers before it
    // passed by; they come in order, each once.
    [[nodiscard]] Task<void> reached(std::uint64_t ordinal) {
        co_await worker_.run<void>([reader = reader_, ordinal](Loop&) { reader->reach_now(ordinal); });
    }

    // The next bytes of the member whose header was reached last, or nothing at its end.
    [[nodiscard]] Task<std::optional<Bytes>> more() {
        co_return co_await worker_.run<std::optional<Bytes>>([reader = reader_](Loop&) { return reader->more_now(); });
    }

private:
    std::shared_ptr<Reader> reader_;
    Worker worker_;
};

// The members `wanted` of a table libarchive listed, unpacked in the order of the archive (through
// a compressed tar or a solid 7z no member is reached but through the ones before it).
class Unpacked final : public archive::Unpacking {
public:
    // The members `wanted` of `read`, from the archive open in `reading`, in their order.
    Unpacked(std::shared_ptr<const Read> read, std::unique_ptr<Reading> reading, std::vector<std::size_t> wanted)
        : read_(std::move(read)), reading_(std::move(reading)), wanted_(std::move(wanted)) {
        std::sort(wanted_.begin(), wanted_.end());
        wanted_.erase(std::unique(wanted_.begin(), wanted_.end()), wanted_.end());
    }

    // The next member wanted, its header reached, or nothing after the last.
    Task<std::optional<std::size_t>> next() override {
        if (next_ >= wanted_.size()) co_return std::nullopt;

        const std::size_t which = wanted_[next_++];

        if (which >= read_->members.size()) throw Trouble{Kind::other, "No such member in the archive.", read_->where.text()};

        co_await reading_->reached(read_->ordinals[which]);
        current_ = which;

        co_return which;
    }

    // The next bytes of the current member, or nothing at its end; a folder or a link has none.
    Task<std::optional<Bytes>> more() override {
        if (!current_ || read_->members[*current_].type != fs::Type::file) co_return std::nullopt;

        co_return co_await reading_->more();
    }

private:
    std::shared_ptr<const Read> read_;
    std::unique_ptr<Reading> reading_;
    std::vector<std::size_t> wanted_;
    std::size_t next_ = 0;
    std::optional<std::size_t> current_;
};

// libarchive's writer into `into`, an archive of `format`, and what it writes through. It lives on
// the worker of a `Writing`, as a `Reader` lives on the worker of a `Reading`.
class Writer {
public:
    Writer(fs::File into, Format format, std::optional<Lock> lock) : into_(std::move(into)), format_(format), lock_(std::move(lock)) {}

    // libarchive's writer freed and the password wiped; an archive not finished stays unfinished:
    // told that it failed, the writer does not pack to the end what it holds.
    ~Writer() {
        if (archive_ != nullptr) {
            if (!finished_) (void)archive_write_fail(archive_);

            archive_write_free(archive_);
        }

        if (lock_) crypto::wipe(lock_->password);
    }

    Writer(const Writer&) = delete;
    Writer& operator=(const Writer&) = delete;

    // Given up: every write into the file from now on fails at once, and what is still to be packed
    // is not taken.
    void abandon() { abandoned_.store(true); }

    // libarchive's writer set up for the format (zip deflated and encrypted by the lock, tar as
    // pax) and opened on the file; for a 7z set up to pack alone, into the archive made around it
    // (`sevenzip::Composing`), and opened by the first byte there is.
    void open_now(Loop& on) {
        loop_ = &on;
        archive_ = archive_write_new();

        if (archive_ == nullptr) throw Trouble{Kind::other, "libarchive: no memory for a writer."};

        int told = ARCHIVE_OK;

        if (format_ == Format::sevenzip) {
            composing_ = std::make_unique<sevenzip::Composing>(into_, lock_, packed_whole);
            told = archive_write_set_format_raw(archive_);

            if (told == ARCHIVE_OK) told = pack_by_xz(archive_, packing_threads());

            if (told != ARCHIVE_OK) fail_now();

            return;
        }

        switch (format_) {
        case Format::zip:
            told = archive_write_set_format_zip(archive_);

            if (told == ARCHIVE_OK) told = archive_write_zip_set_compression_deflate(archive_);

            if (told == ARCHIVE_OK && lock_) told = archive_write_set_format_option(archive_, "zip", "encryption", encryption_option(lock_->encryption).c_str());

            if (told == ARCHIVE_OK && lock_) told = archive_write_set_passphrase(archive_, lock_->password.c_str());

            break;
        case Format::tar: told = archive_write_set_format_pax_restricted(archive_); break;
        case Format::tar_gzip:
            told = archive_write_set_format_pax_restricted(archive_);

            if (told == ARCHIVE_OK) told = archive_write_add_filter_gzip(archive_);

            break;
        case Format::tar_xz:
            told = archive_write_set_format_pax_restricted(archive_);

            if (told == ARCHIVE_OK) told = pack_by_xz(archive_, packing_threads());

            break;
        default: throw Trouble{Kind::unsupported, "libarchive writes no archives of this format."};
        }

        if (told != ARCHIVE_OK) fail_now();

        begin_now();
    }

    // The header of `member` written, the member before checked whole; a picture packed already goes
    // into a zip as it is (`packed_picture`). A warning counts as a failure: a writer that cannot
    // store a name warns and writes the member without it.
    void head_now(const Member& member) {
        check_whole();

        if (member.type != fs::Type::file && member.type != fs::Type::folder) throw Trouble{Kind::unsupported, "Only files and folders are packed: " + member.stored + "."};

        const std::string name{member.name.empty() ? member.stored : std::string{member.name.stored()}};

        if (name.empty()) throw Trouble{Kind::malformed, "A member to pack has no name."};

        const bool folder = member.type == fs::Type::folder;

        named_ = name;
        left_ = folder ? 0 : member.size;

        if (composing_ != nullptr) {
            composing_->begin(member, name);

            return;
        }

        if (format_ == Format::zip && (packed_picture(name) ? archive_write_zip_set_compression_store(archive_) : archive_write_zip_set_compression_deflate(archive_)) != ARCHIVE_OK) fail_now();

        archive_entry* entry = archive_entry_new();

        if (entry == nullptr) throw Trouble{Kind::other, "libarchive: no memory for a header."};

        archive_entry_set_pathname_utf8(entry, name.c_str());
        archive_entry_set_filetype(entry, folder ? AE_IFDIR : AE_IFREG);
        archive_entry_set_perm(entry, member.rights.value_or(folder ? 0755 : 0644));
        archive_entry_set_size(entry, folder ? 0 : static_cast<la_int64_t>(member.size));

        if (member.modified.time_since_epoch().count() != 0) {
            const auto since = member.modified.time_since_epoch();
            const auto seconds = std::chrono::floor<std::chrono::seconds>(since);

            archive_entry_set_mtime(entry, static_cast<time_t>(seconds.count()), static_cast<long>(std::chrono::duration_cast<std::chrono::nanoseconds>(since - seconds).count()));
        }

        const int told = archive_write_header(archive_, entry);

        archive_entry_free(entry);

        if (told != ARCHIVE_OK) fail_now();
    }

    // `some` written into the current member, no more than it said it holds; nothing more is packed
    // once the writing was given up.
    void write_now(const Bytes& some) {
        if (abandoned_.load()) throw Trouble{Kind::other, "The writing was given up."};

        if (some.size() > left_) throw Trouble{Kind::malformed, "A member to pack is longer than it said: " + named_ + "."};

        if (composing_ != nullptr) {
            composing_->count(some);

            if (!begun_ && !some.empty()) begin_stream();
        }

        const la_ssize_t told = some.empty() ? 0 : archive_write_data(archive_, some.data(), some.size());

        if (told < 0 || static_cast<std::size_t>(told) != some.size()) fail_now();

        left_ -= some.size();
    }

    // The last member checked whole, the archive ended and the file flushed.
    void finish_now(Loop& on) {
        check_whole();

        if (composing_ != nullptr) {
            if (begun_ && archive_write_close(archive_) != ARCHIVE_OK) fail_now();

            composing_->finish(on);
            finished_ = true;

            return;
        }

        if (archive_write_close(archive_) != ARCHIVE_OK) fail_now();

        tal::wait(on, into_.flush());
        finished_ = true;
    }

private:
    // The writer opened on what it writes into.
    void begin_now() {
        // No padding after the end: the last block as long as what it holds.
        archive_write_set_bytes_in_last_block(archive_, 1);

        if (archive_write_open2(archive_, this, nullptr, &Writer::write, nullptr, nullptr) != ARCHIVE_OK) fail_now();
    }

    // The one stream all the files of a 7z are packed into begun.
    void begin_stream() {
        begin_now();

        archive_entry* entry = archive_entry_new();

        if (entry == nullptr) throw Trouble{Kind::other, "libarchive: no memory for a header."};

        archive_entry_set_pathname(entry, "stream");
        archive_entry_set_filetype(entry, AE_IFREG);

        const int told = archive_write_header(archive_, entry);

        archive_entry_free(entry);

        if (told != ARCHIVE_OK) fail_now();

        begun_ = true;
    }

    // The member before was given whole.
    void check_whole() const {
        if (left_ != 0) throw Trouble{Kind::malformed, "A member to pack is shorter than it said: " + named_ + "."};
    }

    // What made libarchive fail, thrown: what the callback caught, or libarchive's words.
    [[noreturn]] void fail_now() {
        if (failed_) std::rethrow_exception(std::exchange(failed_, nullptr));

        const char* said = archive_error_string(archive_);

        throw Trouble{Kind::other, std::string{"libarchive: "} + (said != nullptr ? said : "the archive cannot be written") + "."};
    }

    // libarchive's bytes written into the file on the worker's loop; none once the writing was
    // given up.
    static la_ssize_t write(struct archive* held, void* data, const void* buffer, size_t length) {
        auto& self = *static_cast<Writer*>(data);

        if (self.abandoned_.load()) {
            archive_set_error(held, ECANCELED, "The writing was given up");

            return -1;
        }

        try {
            const auto* from = static_cast<const std::byte*>(buffer);

            if (self.composing_ != nullptr) {
                self.composing_->feed(*self.loop_, std::span<const std::byte>{from, length});

                return static_cast<la_ssize_t>(length);
            }

            tal::wait(*self.loop_, self.into_.write(self.at_, Bytes(from, from + length)));
            self.at_ += length;

            return static_cast<la_ssize_t>(length);
        } catch (...) {
            self.failed_ = std::current_exception();
            archive_set_error(held, EIO, "The archive cannot be written");

            return -1;
        }
    }

    fs::File into_;
    Format format_;
    std::optional<Lock> lock_;
    Loop* loop_ = nullptr;
    struct archive* archive_ = nullptr;
    std::uint64_t at_ = 0;
    std::uint64_t left_ = 0;
    std::string named_;
    std::unique_ptr<sevenzip::Composing> composing_;
    bool begun_ = false;
    bool finished_ = false;
    std::exception_ptr failed_;
    std::atomic<bool> abandoned_{false};
};

// One archive written by libarchive, on a worker of its own. Letting it go gives up the writing and
// leaves the writer to the worker; nothing waits for it.
class Writing {
public:
    Writing(fs::File into, Format format, std::optional<Lock> lock) : writer_(std::make_shared<Writer>(std::move(into), format, std::move(lock))) {}

    // The writer given up and sent to the worker, to go there after the work sent before.
    ~Writing() {
        writer_->abandon();
        worker_.send([writer = std::move(writer_)](Loop&) mutable { writer.reset(); });
    }

    Writing(const Writing&) = delete;
    Writing& operator=(const Writing&) = delete;

    // The writer set up for the format and opened on the file.
    [[nodiscard]] Task<void> opened() {
        co_await worker_.run<void>([writer = writer_](Loop& on) { writer->open_now(on); });
    }

    // The header of `member` written.
    [[nodiscard]] Task<void> headed(Member member) {
        co_await worker_.run<void>([writer = writer_, member = std::move(member)](Loop&) { writer->head_now(member); });
    }

    // `some` written as the next bytes of the current member.
    [[nodiscard]] Task<void> written(Bytes some) {
        co_await worker_.run<void>([writer = writer_, some = std::move(some)](Loop&) { writer->write_now(some); });
    }

    // The archive ended and the file flushed.
    [[nodiscard]] Task<void> finished() {
        co_await worker_.run<void>([writer = writer_](Loop& on) { writer->finish_now(on); });
    }

private:
    std::shared_ptr<Writer> writer_;
    Worker worker_;
};

// The adapter: the formats libarchive was built to read and write, each by its own reader.
class LibArchive final : public archive::Archiving {
public:
    // The formats told by asking libarchive for each reader, filter and writer.
    LibArchive() : name_(archive_version_string()) {
        for (const Format one : {Format::zip, Format::tar, Format::tar_gzip, Format::tar_xz, Format::tar_bzip2, Format::tar_zstd, Format::sevenzip, Format::rar}) {
            if (readable(one)) reads_.push_back(one);

            if (writable(one)) writes_.push_back(one);
        }

        for (const Encryption one : {Encryption::aes256, Encryption::zipcrypto}) {
            if (writes(Format::zip) && encryptable(one)) encrypts_.push_back(one);
        }

        seals_ = sums_ && writes(Format::sevenzip);
    }

    // libarchive and its version.
    [[nodiscard]] std::string_view name() const override { return name_; }

    // Whether libarchive reads `format` here.
    [[nodiscard]] bool reads(Format format) const override { return std::find(reads_.begin(), reads_.end(), format) != reads_.end(); }

    // Whether libarchive writes `format` here.
    [[nodiscard]] bool writes(Format format) const override { return std::find(writes_.begin(), writes_.end(), format) != writes_.end(); }

    // Whether `format` is read locked by a password: zip, the old way and AES, and 7z.
    [[nodiscard]] bool decrypts(Format format) const override { return (format == Format::zip || (format == Format::sevenzip && sums_)) && reads(format); }

    // The ways `format` is encrypted here: zip by AES-256 and the old way, 7z by AES-256.
    [[nodiscard]] std::vector<Encryption> encrypts(Format format) const override {
        if (format == Format::zip) return encrypts_;

        return hides_names(format) ? std::vector<Encryption>{Encryption::aes256} : std::vector<Encryption>{};
    }

    // Whether the names in `format` can be hidden too: in a 7z.
    [[nodiscard]] bool hides_names(Format format) const override { return format == Format::sevenzip && seals_; }

    // The table of `file`, the archive at `where` of `format`, opened with `password` if given.
    Task<std::shared_ptr<const archive::Listed>> listed(fs::File file, Path where, Format format, std::optional<std::string> password) override {
        if (!reads(format)) {
            if (password) crypto::wipe(*password);

            throw Trouble{Kind::unsupported, "Not an archive libarchive reads here.", where.text()};
        }

        std::shared_ptr<sevenzip::Keys> keys = format == Format::sevenzip ? sevenzip::keys_of(password) : nullptr;
        Reading reading{std::move(file), std::move(where), format, std::move(password), std::move(keys)};

        co_return co_await reading.listed();
    }

    // The members `wanted` of a table listed here, the archive opened again.
    Task<std::unique_ptr<archive::Unpacking>> unpacked(std::shared_ptr<const archive::Listed> listed, fs::File file, std::vector<std::size_t> wanted) override {
        auto read = std::dynamic_pointer_cast<const Read>(listed);

        if (read == nullptr) throw Trouble{Kind::other, "The archive was listed by another reader."};

        auto reading = std::make_unique<Reading>(std::move(file), read->where, read->format, read->password, read->keys);

        co_await reading->opened();

        co_return std::make_unique<Unpacked>(std::move(read), std::move(reading), std::move(wanted));
    }

    // A new archive of `format` written into `into` from what `from` gives: files and folders,
    // each file's bytes as long as it said, encrypted by `lock` when there is one.
    Task<void> packed(fs::File into, Format format, archive::Packing& from, std::optional<Lock> lock) override {
        const std::vector<Encryption> known = encrypts(format);
        const bool refused = lock && ((lock->names && !hides_names(format)) || std::find(known.begin(), known.end(), lock->encryption) == known.end());

        if (!writes(format) || refused) {
            if (lock) crypto::wipe(lock->password);

            throw Trouble{Kind::unsupported, refused ? "libarchive does not encrypt archives of this format so here." : "libarchive writes no archives of this format here."};
        }

        Writing writing{std::move(into), format, std::move(lock)};

        co_await writing.opened();

        for (;;) {
            std::optional<Member> one = co_await from.next();

            if (!one) break;

            const bool file = one->type == fs::Type::file;

            co_await writing.headed(std::move(*one));

            while (file) {
                std::optional<Bytes> some = co_await from.more();

                if (!some) break;

                co_await writing.written(std::move(*some));
            }
        }

        co_await writing.finished();
    }

private:
    std::string name_;
    std::vector<Format> reads_;
    std::vector<Format> writes_;
    std::vector<Encryption> encrypts_;
    bool sums_ = summable();
    bool seals_ = false;
};

}

// The adapter, one for the program.
std::shared_ptr<archive::Archiving> archiving() {
    static const std::shared_ptr<archive::Archiving> made = std::make_shared<LibArchive>();

    return made;
}

}
