#include "unpack.hpp"

#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>

#include "talcite/seam.hpp"

#include "third_party/miniz.h"

// All knowledge of miniz is contained in this file. miniz inflates raw DEFLATE (RFC 1951) through
// its zlib-like stream; the gzip framing around it (RFC 1952) is read here, because miniz does not
// read gzip headers: the header with its optional fields, the deflated body, and the trailer with
// the CRC-32 and the length modulo 2^32, both checked. A gzip file may hold several members one
// after another (`cat a.gz b.gz`), and their contents simply follow each other. The zlib framing
// (RFC 1950), which PDF streams use, is read here too: two header bytes and the Adler-32 at the
// end. Damage, a wrong checksum or bytes that are no member are a refusal (`Refused`), never a
// quietly shorter output.
//
// Unpacking goes in pieces: `fed` takes whatever bytes came and gives back whatever they unpacked
// to, so a file of gigabytes needs no more memory than a piece and miniz's 32 KiB window.
namespace talcite::adapters::miniz {

namespace {

constexpr std::string_view named = "miniz";

// How many unpacked bytes one call of the inflater may produce before the output grows.
constexpr std::size_t stride = 64 * 1024;

// The most DEFLATE gives for one byte it takes: a match of 258 bytes coded in two bits, so 1032
// bytes; and the slack for what the first bytes may give before the ratio settles.
constexpr std::uint64_t most_ratio = 1032;
constexpr std::uint64_t ratio_slack = 64 * 1024;

// The flags of a gzip header (RFC 1952, 2.3.1).
constexpr std::uint8_t with_crc = 0x02;
constexpr std::uint8_t with_extra = 0x04;
constexpr std::uint8_t with_name = 0x08;
constexpr std::uint8_t with_comment = 0x10;
constexpr std::uint8_t reserved = 0xE0;

// A refusal of the unpacking seam with the reason.
Refused damaged(std::string_view said) { return Refused{UnpackProvider::kind(), said}; }

// A raw DEFLATE inflater around miniz's stream; `restarted` begins a new stream for the next gzip
// member.
class Inflater {
public:
    // Starts the stream.
    Inflater() { begun(); }

    // Ends the stream.
    ~Inflater() { (void)mz_inflateEnd(&stream_); }

    Inflater(const Inflater&) = delete;
    Inflater& operator=(const Inflater&) = delete;
    Inflater(Inflater&&) = delete;
    Inflater& operator=(Inflater&&) = delete;

    // Ends the stream and begins a new one.
    void restarted() {
        (void)mz_inflateEnd(&stream_);

        begun();
    }

    // Inflates from the bytes, appending the output to `into`; returns how many input bytes it took
    // and whether the DEFLATE stream has ended (then the rest of the input is not its). Output past
    // what DEFLATE can give for the input taken so far (`most_ratio`) is damage: a code table
    // without an end of block makes miniz give output forever without taking input, and that is
    // a refusal here rather than all the memory there is. The counts are ours, 64-bit, because
    // miniz's totals are 32-bit on Windows.
    std::pair<std::size_t, bool> inflated(std::span<const std::byte> given, Bytes& into) {
        stream_.next_in = reinterpret_cast<const unsigned char*>(given.data());
        stream_.avail_in = static_cast<unsigned int>(given.size());

        for (;;) {
            const std::size_t before = into.size();
            const unsigned int waiting = stream_.avail_in;

            into.resize(before + stride);

            stream_.next_out = reinterpret_cast<unsigned char*>(into.data() + before);
            stream_.avail_out = static_cast<unsigned int>(stride);

            const int status = mz_inflate(&stream_, MZ_NO_FLUSH);

            into.resize(before + stride - stream_.avail_out);

            taken_ += waiting - stream_.avail_in;
            given_ += stride - stream_.avail_out;

            if (given_ > taken_ * most_ratio + ratio_slack) throw damaged("The DEFLATE data is damaged.");

            const std::size_t taken = given.size() - stream_.avail_in;

            if (status == MZ_STREAM_END) return {taken, true};

            // No progress: everything given is taken and the output had room, so more input is
            // needed.
            if (status == MZ_BUF_ERROR || (status == MZ_OK && stream_.avail_in == 0 && stream_.avail_out != 0)) return {taken, false};

            if (status != MZ_OK) throw damaged("The DEFLATE data is damaged.");
        }
    }

private:
    // Begins a raw stream (negative window bits: no zlib wrapper) with the largest window.
    void begun() {
        stream_ = mz_stream{};
        taken_ = 0;
        given_ = 0;

        if (mz_inflateInit2(&stream_, -MZ_DEFAULT_WINDOW_BITS) != MZ_OK) throw damaged("miniz could not start inflating.");
    }

    mz_stream stream_{};
    std::uint64_t taken_ = 0;
    std::uint64_t given_ = 0;
};

// Raw DEFLATE: the stream alone.
class Deflated : public Unpacking {
public:
    // Unpacks the next bytes; bytes after the end of the stream are a refusal.
    [[nodiscard]] Bytes fed(std::span<const std::byte> given) override {
        Bytes made;

        if (given.empty()) return made;

        if (ended_) throw damaged("Bytes follow the end of the DEFLATE stream.");

        const auto [taken, ended] = inflater_.inflated(given, made);

        ended_ = ended;

        if (ended_ && taken < given.size()) throw damaged("Bytes follow the end of the DEFLATE stream.");

        return made;
    }

    // Whether the stream has ended.
    [[nodiscard]] bool ended() const override { return ended_; }

private:
    Inflater inflater_;
    bool ended_ = false;
};

// Gzip: members of a header, a DEFLATE body and a trailer, one after another.
class Gzipped : public Unpacking {
public:
    // Unpacks the next bytes, whichever part of a member they belong to.
    [[nodiscard]] Bytes fed(std::span<const std::byte> given) override {
        Bytes made;

        while (!given.empty()) {
            if (part_ == Part::body) {
                const std::size_t before = made.size();
                const auto [taken, ended] = inflater_.inflated(given, made);

                crc_ = mz_crc32(crc_, reinterpret_cast<const unsigned char*>(made.data() + before), made.size() - before);
                length_ += static_cast<std::uint32_t>(made.size() - before);

                given = given.subspan(taken);

                if (ended) part_ = Part::trailer;

                continue;
            }

            kept_.push_back(given.front());
            given = given.subspan(1);

            if (part_ == Part::header) headed();
            else trailed();
        }

        return made;
    }

    // Whether the input so far ends exactly after a whole member.
    [[nodiscard]] bool ended() const override { return members_ > 0 && part_ == Part::header && kept_.empty(); }

private:
    enum class Part : std::uint8_t { header, body, trailer };

    // The byte of the kept header at `at`.
    [[nodiscard]] std::uint8_t at(std::size_t where) const { return std::to_integer<std::uint8_t>(kept_[where]); }

    // A little-endian 16-bit number in the kept bytes at `where`.
    [[nodiscard]] std::size_t short_at(std::size_t where) const { return at(where) | (static_cast<std::size_t>(at(where + 1)) << 8); }

    // A little-endian 32-bit number in the kept bytes at `where`.
    [[nodiscard]] std::uint32_t long_at(std::size_t where) const {
        return static_cast<std::uint32_t>(at(where)) | (static_cast<std::uint32_t>(at(where + 1)) << 8) |
               (static_cast<std::uint32_t>(at(where + 2)) << 16) | (static_cast<std::uint32_t>(at(where + 3)) << 24);
    }

    // Where a zero-terminated field starting at `from` ends (past its zero), or nothing while the
    // zero has not arrived.
    [[nodiscard]] std::optional<std::size_t> ended_at(std::size_t from) const {
        for (std::size_t one = from; one < kept_.size(); ++one)
            if (at(one) == 0) return one + 1;

        return std::nullopt;
    }

    // Checks the kept header once it may be complete: the magic, the method, the flags and the
    // optional fields. A whole header starts the body.
    void headed() {
        if (kept_.size() == 1 && at(0) != 0x1F) throw damaged("The data is not gzip.");
        if (kept_.size() == 2 && at(1) != 0x8B) throw damaged("The data is not gzip.");
        if (kept_.size() == 3 && at(2) != 8) throw damaged("The gzip member does not use DEFLATE.");
        if (kept_.size() == 4 && (at(3) & reserved) != 0) throw damaged("The gzip header has reserved flags.");

        if (kept_.size() < 10) return;

        const std::uint8_t flags = at(3);

        std::size_t end = 10;

        if ((flags & with_extra) != 0) {
            if (kept_.size() < end + 2) return;

            end += 2 + short_at(end);

            if (kept_.size() < end) return;
        }

        for (const std::uint8_t field : {with_name, with_comment}) {
            if ((flags & field) == 0) continue;

            const std::optional<std::size_t> zero = ended_at(end);

            if (!zero) return;

            end = *zero;
        }

        if ((flags & with_crc) != 0) {
            if (kept_.size() < end + 2) return;

            end += 2;
        }

        if (kept_.size() < end) return;

        kept_.clear();
        crc_ = mz_crc32(0, nullptr, 0);
        length_ = 0;
        part_ = Part::body;

        if (members_ > 0) inflater_.restarted();
    }

    // Checks the trailer once its eight bytes are kept: the CRC-32 and the length of the member.
    void trailed() {
        if (kept_.size() < 8) return;

        if (long_at(0) != static_cast<std::uint32_t>(crc_)) throw damaged("The gzip checksum does not match.");
        if (long_at(4) != length_) throw damaged("The gzip length does not match.");

        kept_.clear();
        part_ = Part::header;
        ++members_;
    }

    Inflater inflater_;
    Part part_ = Part::header;
    Bytes kept_;
    mz_ulong crc_ = 0;
    std::uint32_t length_ = 0;
    std::size_t members_ = 0;
};

// The zlib framing (RFC 1950) around raw DEFLATE, as PDF and PNG use it: a header of two bytes
// whose sum is checked modulo 31, the deflated body, and the Adler-32 of the output, big-endian,
// checked. One stream only: bytes after its trailer are a refusal, and so is a preset dictionary,
// which the framing allows but nothing we read uses.
class Zlibbed : public Unpacking {
public:
    // Unpacks the next bytes, whichever part of the stream they belong to.
    [[nodiscard]] Bytes fed(std::span<const std::byte> given) override {
        Bytes made;

        while (!given.empty()) {
            if (part_ == Part::ended) throw damaged("Bytes follow the end of the zlib stream.");

            if (part_ == Part::body) {
                const std::size_t before = made.size();
                const auto [taken, ended] = inflater_.inflated(given, made);

                adler_ = mz_adler32(adler_, reinterpret_cast<const unsigned char*>(made.data() + before), made.size() - before);

                given = given.subspan(taken);

                if (ended) part_ = Part::trailer;

                continue;
            }

            kept_.push_back(given.front());
            given = given.subspan(1);

            if (part_ == Part::header) headed();
            else trailed();
        }

        return made;
    }

    // Whether the stream has ended with its checksum in.
    [[nodiscard]] bool ended() const override { return part_ == Part::ended; }

private:
    enum class Part : std::uint8_t { header, body, trailer, ended };

    // The kept byte at `where`, as a number.
    [[nodiscard]] std::uint32_t at(std::size_t where) const { return std::to_integer<std::uint32_t>(kept_[where]); }

    // Checks the two header bytes: DEFLATE with a window of at most 32 KiB, the check sum, no
    // preset dictionary.
    void headed() {
        if (kept_.size() < 2) return;

        if ((at(0) & 0x0F) != 8 || (at(0) >> 4) > 7) throw damaged("The zlib stream does not use DEFLATE.");
        if ((at(0) * 256 + at(1)) % 31 != 0) throw damaged("The zlib header is damaged.");
        if ((at(1) & 0x20) != 0) throw damaged("The zlib stream wants a preset dictionary.");

        kept_.clear();
        part_ = Part::body;
    }

    // Checks the Adler-32 once its four bytes are kept.
    void trailed() {
        if (kept_.size() < 4) return;

        const std::uint32_t said = (at(0) << 24) | (at(1) << 16) | (at(2) << 8) | at(3);

        if (said != static_cast<std::uint32_t>(adler_)) throw damaged("The zlib checksum does not match.");

        kept_.clear();
        part_ = Part::ended;
    }

    Inflater inflater_;
    Part part_ = Part::header;
    Bytes kept_;
    mz_ulong adler_ = MZ_ADLER32_INIT;
};

// The unpacking seam on miniz.
class Provider : public UnpackProvider {
public:
    // The adapter's name for diagnostics.
    [[nodiscard]] std::string_view name() const override { return named; }

    // A new unpacking of the given packing.
    [[nodiscard]] std::unique_ptr<Unpacking> started(Packing which) override {
        if (which == Packing::deflate) return std::make_unique<Deflated>();

        if (which == Packing::zlib) return std::make_unique<Zlibbed>();

        return std::make_unique<Gzipped>();
    }
};

}

// The unpacking seam on miniz.
std::shared_ptr<UnpackProvider> provider() { return std::make_shared<Provider>(); }

}
