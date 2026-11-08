#include "tal/testing.hpp"

#include <cstddef>
#include <string>

#include "talcite/fs.hpp"
#include "talcite/json.hpp"
#include "talcite/seam.hpp"

#include "json.hpp"

using namespace talcite;

// JSON against foreign text. A file name may contain a quote, a backslash, a newline and anything
// else that means something in JSON; it goes through the seam as data and comes back as data. A
// string that is not UTF-8 does not break writing but is refused with a message; a path passed
// through `fs::stored` is always UTF-8 and goes through. JSON from a stranger has a limit on size
// and nesting.
namespace {

// The bytes of a string, one byte per char.
Bytes spelt(const std::string& what) {
    Bytes made(what.size());

    for (std::size_t at = 0; at < what.size(); ++at) made[at] = static_cast<std::byte>(what[at]);

    return made;
}

// Bytes as a string, one char per byte.
std::string spelling(const Bytes& what) {
    std::string made;

    for (const std::byte one : what) made += static_cast<char>(one);

    return made;
}

}

TRIAL("JSON: a name with syntax characters is data, not syntax") {
    const Seam<Codec<json::Value>> codec{adapters::nlohmann::codec()};

    const std::string hostile = "a\"}, \"evil\": true, \"x\": {\"\\\n\t\x01</script>\xE2\x80\xAE";

    const json::Value one{json::Object{{"name", json::Value{hostile}}}};
    const std::string written = spelling(codec.encoded(one));

    OUGHT(written.find("\"evil\": true") == std::string::npos);

    const json::Value back = codec.decoded(spelt(written));

    OUGHT(back == one);
    SAME(back.object()->size(), std::size_t{1});
    SAME(*json::member(back, "name")->string(), hostile);
}

TRIAL("JSON: a string that is not UTF-8 is refused with a message, a stored path goes through") {
    const Seam<Codec<json::Value>> codec{adapters::nlohmann::codec()};

    const std::string latin = "Am\xE9lie.mkv";

    bool refused = false;

    try {
        (void)codec.encoded(json::Value{json::Object{{"at", json::Value{latin}}}});
    } catch (const Refused&) {
        refused = true;
    }

    OUGHT(refused);

#ifndef _WIN32
    const std::string kept = fs::stored(fs::path{latin});
    const json::Value back = codec.decoded(codec.encoded(json::Value{json::Object{{"at", json::Value{kept}}}}));

    OUGHT(fs::restored(*json::member(back, "at")->string()) == fs::path{latin});
#endif
}

TRIAL("JSON: nesting and size have a limit") {
    const Seam<Codec<json::Value>> codec{adapters::nlohmann::codec({2, 16, 4096})};

    const auto nested = [](std::size_t much) { return std::string(much, '[') + std::string(much, ']'); };

    (void)codec.decoded(spelt(nested(16)));

    // Objects alone count the same as arrays alone.
    const auto objects = [](std::size_t much) {
        std::string made;

        for (std::size_t at = 0; at < much; ++at) made += "{\"a\":";

        made += "1";

        for (std::size_t at = 0; at < much; ++at) made += "}";

        return made;
    };

    (void)codec.decoded(spelt(objects(16)));

    for (const std::string& one : {nested(17), objects(17), std::string(100000, '[') + "1", std::string("{\"a\":") + nested(16) + "}"}) {
        bool refused = false;

        try {
            (void)codec.decoded(spelt(one));
        } catch (const Refused& why) {
            refused = std::string{why.what()}.find("deeper") != std::string::npos ||
                      std::string{why.what()}.find("larger") != std::string::npos;
        }

        OUGHT(refused);
    }

    bool large = false;

    try {
        (void)codec.decoded(spelt("\"" + std::string(5000, 'x') + "\""));
    } catch (const Refused& why) {
        large = std::string{why.what()}.find("larger") != std::string::npos;
    }

    OUGHT(large);

    // The default limit lets ordinary files through, and a hundred thousand brackets are refused
    // instead of overflowing the stack.
    const Seam<Codec<json::Value>> plain{adapters::nlohmann::codec()};

    (void)plain.decoded(spelt(nested(100)));

    bool deep = false;

    try {
        (void)plain.decoded(spelt(nested(100000)));
    } catch (const Refused&) {
        deep = true;
    }

    OUGHT(deep);
}
