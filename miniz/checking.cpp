#include <cstddef>
#include <fstream>
#include <iostream>
#include <iterator>
#include <memory>
#include <span>
#include <string>

#include "talcite/seam.hpp"
#include "talcite/unpack.hpp"

#include "unpack.hpp"

using namespace talcite;

// A real pass through miniz: a gzip file from disk, unpacked in pieces of 64 KiB as a download
// would be, with the number of unpacked bytes and whether the stream ended whole. Without an
// argument the check only names the provider.
int main(int argc, char** argv) {
    const Seam<UnpackProvider> seam{adapters::miniz::provider()};

    std::cout << "provider: " << seam.provider().name() << "\n";

    bool fine = true;

    for (int at = 1; at < argc; ++at) {
        std::ifstream input{argv[at], std::ios::binary};

        const std::unique_ptr<Unpacking> one = seam.provider().started(Packing::gzip);

        std::size_t made = 0;

        try {
            std::string piece(64 * 1024, '\0');

            while (input.read(piece.data(), static_cast<std::streamsize>(piece.size())) || input.gcount() > 0) {
                const auto got = static_cast<std::size_t>(input.gcount());

                made += one->fed(std::span<const std::byte>{reinterpret_cast<const std::byte*>(piece.data()), got}).size();
            }

            std::cout << argv[at] << ": " << made << " B, " << (one->ended() ? "whole" : "cut off") << "\n";

            fine = fine && one->ended();
        } catch (const Refused& why) {
            std::cout << argv[at] << ": refused after " << made << " B: " << why.what() << "\n";

            fine = false;
        }
    }

    return fine ? 0 : 1;
}
