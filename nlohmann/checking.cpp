#include <cmath>
#include <cstddef>
#include <iostream>
#include <string>

#include "talcite/json.hpp"
#include "talcite/seam.hpp"

#include "json.hpp"

using namespace talcite;

namespace {

// The bytes of a string, one byte per char.
Bytes spelt(const std::string& what) {
    Bytes made(what.size());

    for (std::size_t at = 0; at < what.size(); ++at) made[at] = static_cast<std::byte>(what[at]);

    return made;
}

// Bytes as a string, one char per byte, for the printout.
std::string spelling(const Bytes& what) {
    std::string made;

    for (const std::byte one : what) made += static_cast<char>(one);

    return made;
}

}

// A real pass through nlohmann: a file with keys out of alphabetical order, an integer, a real
// number, a string with Polish characters, an array and nesting goes to a value, back to bytes and
// to a value once more. Both values must be equal (and so must the key order), the integer must
// come back without a decimal point, and a refusal must carry a message.
int main() {
    const Seam<Codec<json::Value>> codec{adapters::nlohmann::codec()};

    std::cout << "provider: " << codec.provider().name() << "\n";

    const std::string given = "{\n  \"skin\": \"wieczór\",\n  \"panel\": {\"columns\": 2, \"ratio\": 0.5},\n"
                              "  \"shelves\": [{\"root\": \"/a\"}, {\"root\": \"/b\"}],\n  \"big\": 9007199254740993,\n"
                              "  \"active\": true,\n  \"none\": null\n}\n";

    const json::Value first = codec.decoded(spelt(given));
    const Bytes written = codec.encoded(first);
    const json::Value second = codec.decoded(written);

    std::cout << "first key: " << first.object()->front().name << "\n";
    std::cout << "columns: " << *json::member(*json::member(first, "panel"), "columns")->integer() << "\n";
    std::cout << "big: " << *json::member(first, "big")->integer() << "\n";
    std::cout << "shelves: " << json::member(first, "shelves")->array()->size() << "\n";
    std::cout << "round trip matches: " << (first == second ? "yes" : "no") << "\n";
    std::cout << "written:\n" << spelling(written) << "\n";

    bool fine = first == second && spelling(written).find("\"columns\": 2,") != std::string::npos;

    try {
        (void)codec.decoded(spelt("{\"a\": [1, 2}"));

        std::cout << "a malformed file got through — wrong\n";

        fine = false;
    } catch (const Refused& why) {
        std::cout << "refused: " << why.what() << "\n";
    }

    try {
        (void)codec.encoded(json::Value{std::nan("")});

        std::cout << "NaN got through — wrong\n";

        fine = false;
    } catch (const Refused& why) {
        std::cout << "refused: " << why.what() << "\n";
    }

    std::cout << "one line: "
              << spelling(Seam<Codec<json::Value>>{adapters::nlohmann::codec({-1})}.encoded(first)) << "\n";

    return fine ? 0 : 1;
}
