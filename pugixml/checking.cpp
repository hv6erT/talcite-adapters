#include <cstddef>
#include <iostream>
#include <string>

#include "talcite/seam.hpp"
#include "talcite/xml.hpp"

#include "xml.hpp"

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

// A real pass through pugixml: a file with a declaration, a comment, CDATA, attributes and an
// entity goes to a tree, back to bytes and to a tree once more. Both trees must be equal, and a
// refusal must carry a message.
int main() {
    const Seam<Codec<xml::Document>> codec{adapters::pugixml::codec()};

    std::cout << "provider: " << codec.provider().name() << "\n";

    const std::string given = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!--made by x-->\n<movie>\n"
                              "  <title>Heat &amp; Cold</title>\n  <plot><![CDATA[a<b]]></plot>\n"
                              "  <uniqueid type=\"tmdb\" default=\"true\">949</uniqueid>\n</movie>\n";

    const xml::Document first = codec.decoded(spelt(given));
    const Bytes written = codec.encoded(first);
    const xml::Document second = codec.decoded(written);

    std::cout << "top-level nodes: " << first.nodes.size() << "\n";
    std::cout << "title: " << xml::text(*xml::child(*xml::root(first), "title")) << "\n";
    std::cout << "plot: " << xml::text(*xml::child(*xml::root(first), "plot")) << "\n";
    std::cout << "round trip matches: " << (first == second ? "yes" : "no") << "\n";
    std::cout << "written:\n" << spelling(written);

    try {
        (void)codec.decoded(spelt("<a><b></a>"));

        std::cout << "a malformed file got through — wrong\n";

        return 1;
    } catch (const Refused& why) {
        std::cout << "refused: " << why.what() << "\n";
    }

    return first == second ? 0 : 1;
}
