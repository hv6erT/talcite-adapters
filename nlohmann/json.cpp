#include "json.hpp"

#include <cmath>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>

#include "third_party/json.hpp"

// All knowledge of nlohmann/json is contained in this file. The adapter translates between
// `::nlohmann::ordered_json` and `talcite::json::Value` in both directions and nothing more. Our
// namespace has the same name as the library, so everything from the library is written with a
// leading `::nlohmann::`; without the leading colons, nlohmann::json inside
// `talcite::adapters::nlohmann` would refer to ourselves.
//
// `ordered_json`, not plain json: our value keeps keys in file order, and the adapter has to carry
// that order in both directions. Plain json sorts its keys in a std::map, and a settings file would
// go back to disk shuffled into alphabetical order.
namespace talcite::adapters::nlohmann {

namespace {

using Foreign = ::nlohmann::ordered_json;

// Numbers: nlohmann distinguishes signed integers, unsigned integers and floating point. Signed and
// unsigned go into `integer`, unless an unsigned one does not fit into int64; then it goes into
// `real`, with a loss, because our value has no type for such a number, and refusing a whole file
// over one number above 9·10^18 would be worse. nlohmann has already made the keys of an object
// unique while parsing (the last one wins), so the `Object` is built directly, without `insert`.
json::Value carried(const Foreign& from) {
    switch (from.type()) {
        case Foreign::value_t::null:
        case Foreign::value_t::discarded:
            return json::Value{};
        case Foreign::value_t::boolean:
            return json::Value{from.get<bool>()};
        case Foreign::value_t::number_integer:
            return json::Value{from.get<std::int64_t>()};
        case Foreign::value_t::number_unsigned: {
            const std::uint64_t one = from.get<std::uint64_t>();

            if (one > static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max()))
                return json::Value{static_cast<double>(one)};

            return json::Value{static_cast<std::int64_t>(one)};
        }
        case Foreign::value_t::number_float:
            return json::Value{from.get<double>()};
        case Foreign::value_t::string:
            return json::Value{from.get<std::string>()};
        case Foreign::value_t::array: {
            json::Array made;

            made.reserve(from.size());

            for (const Foreign& one : from) made.push_back(carried(one));

            return json::Value{std::move(made)};
        }
        case Foreign::value_t::object: {
            json::Object made;

            made.reserve(from.size());

            for (const auto& [name, one] : from.items())
                made.push_back(json::Member{name, carried(one)});

            return json::Value{std::move(made)};
        }
        case Foreign::value_t::binary:
            break;
    }

    return json::Value{};
}

// The other direction. A refusal is a single message alongside an empty result: a `real` without a
// finite value has no notation in JSON; nlohmann would write null without a word, and a number must
// not vanish silently. The message is collected in `said`, because the recursion has no other
// channel.
Foreign planted(const json::Value& from, std::string& said) {
    switch (from.type()) {
        case json::Type::null:
            return nullptr;
        case json::Type::boolean:
            return *from.boolean();
        case json::Type::integer:
            return *from.integer();
        case json::Type::real:
            if (!std::isfinite(*from.real())) said = "a number is not finite";

            return *from.real();
        case json::Type::string:
            return *from.string();
        case json::Type::array: {
            Foreign made = Foreign::array();

            for (const json::Value& one : *from.array()) made.push_back(planted(one, said));

            return made;
        }
        case json::Type::object: {
            Foreign made = Foreign::object();

            for (const json::Member& one : *from.object()) made[one.name] = planted(one.value, said);

            return made;
        }
    }

    return nullptr;
}

class Adapter : public Codec<json::Value> {
public:
    explicit Adapter(Setting setting) : setting_(setting) {}

    // The name of this provider, with the version of the built-in nlohmann/json.
    [[nodiscard]] std::string_view name() const override { return "nlohmann/json 3.12.0"; }

    // Parsing without exceptions (allow_exceptions = false) gives `discarded` instead of a throw,
    // but loses the description of the error; parsing with exceptions gives a message with the
    // position of the error, which the refusal should carry, so the exception is caught here, in
    // the only place where nlohmann is allowed to throw.
    //
    // Limits, before anything is built. JSON also comes from strangers (the network, a file from
    // someone else's disk): a size over `largest` is refused at once, and nesting over `deepest`
    // during parsing, through the parser callback, which sees the depth of every opening. Without
    // this, a hundred thousand brackets "[[[[…" would overflow the stack in the recursive
    // conversion to our value (`carried`) and in everything that later walks it recursively.
    [[nodiscard]] std::string decode(const Bytes& given, json::Value& into) override {
        if (given.size() > setting_.largest) return "the document is larger than allowed";

        Foreign made;

        const auto* from = reinterpret_cast<const char*>(given.data());
        const std::size_t deepest = setting_.deepest;
        bool deep = false;

        const auto guarded = [deepest, &deep](int depth, ::nlohmann::detail::parse_event_t event, Foreign&) {
            if ((event == ::nlohmann::detail::parse_event_t::object_start ||
                 event == ::nlohmann::detail::parse_event_t::array_start) &&
                static_cast<std::size_t>(depth) >= deepest) {
                deep = true;

                throw std::length_error{"too deep"};
            }

            return true;
        };

        try {
            made = Foreign::parse(from, from + given.size(), guarded);
        } catch (const Foreign::exception& why) {
            return why.what();
        } catch (const std::length_error&) {
            if (deep) return "the document is nested deeper than allowed";

            throw;
        }

        into = carried(made);

        return {};
    }

    // Writes the value as UTF-8 JSON text, indented by `indent` spaces from the setting (a negative
    // value writes it all on one line). Refuses with a message a `real` that is not finite and a
    // string that is not valid UTF-8; `into` is left untouched then.
    [[nodiscard]] std::string encode(const json::Value& given, Bytes& into) override {
        std::string said;

        const Foreign made = planted(given, said);

        if (!said.empty()) return said;

        // A string that is not UTF-8 has no notation in JSON. nlohmann throws, and an exception
        // must not leave the seam, so it becomes a refusal with a message, like any other. Paths to
        // be written go through `fs::stored`, which always gives valid UTF-8, so only a caller's
        // mistake ends up here.
        std::string text;

        try {
            text = made.dump(setting_.indent);
        } catch (const Foreign::exception& why) {
            return why.what();
        }

        Bytes bytes(text.size());

        for (std::size_t at = 0; at < text.size(); ++at) bytes[at] = static_cast<std::byte>(text[at]);

        into = std::move(bytes);

        return {};
    }

private:
    Setting setting_;
};

}

// A JSON codec on nlohmann/json, with the indentation and the limits from `setting`.
std::shared_ptr<Codec<json::Value>> codec(Setting setting) { return std::make_shared<Adapter>(setting); }

}
