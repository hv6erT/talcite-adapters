#include "xml.hpp"

#include <cstddef>
#include <string>
#include <string_view>
#include <utility>

#include "third_party/pugixml.hpp"

// All knowledge of pugixml is contained in this file. The adapter translates between the pugixml
// tree and `talcite::xml::Document` in both directions and nothing more: no policy, no merging;
// that belongs to whoever holds the seam. An error comes back as a message, and an empty message
// means success.
namespace talcite::adapters::pugixml {

namespace {

// pugixml gives pcdata and `cdata` separately and takes them the same way; a declaration is a node
// with attributes; a processing instruction has a name and a value; a doctype only a value. The
// document's nodes go flat into `Document::nodes`, an element's children into `Node::children`: the
// shape maps one to one.
//
// The depth is counted on the way: a document from a stranger (a device description from a router,
// a file from someone else's disk) could have a hundred thousand levels of nesting and overflow the
// stack in this recursion. When it is too deep, `deep` is set and an empty node is returned, and
// `decode` refuses with a message.
xml::Node carried(pugi::xml_node from, std::size_t depth, std::size_t deepest, bool& deep) {
    xml::Node made;

    if (depth >= deepest) {
        deep = true;

        return made;
    }

    switch (from.type()) {
        case pugi::node_element:
            made.kind = xml::Kind::element;
            made.name = from.name();

            for (pugi::xml_attribute one = from.first_attribute(); one; one = one.next_attribute())
                made.attributes.push_back(xml::Attribute{one.name(), one.value()});

            for (pugi::xml_node one = from.first_child(); one && !deep; one = one.next_sibling())
                if (one.type() != pugi::node_null) made.children.push_back(carried(one, depth + 1, deepest, deep));

            break;
        case pugi::node_pcdata:
            made.kind = xml::Kind::text;
            made.value = from.value();

            break;
        case pugi::node_cdata:
            made.kind = xml::Kind::cdata;
            made.value = from.value();

            break;
        case pugi::node_comment:
            made.kind = xml::Kind::comment;
            made.value = from.value();

            break;
        case pugi::node_declaration:
            made.kind = xml::Kind::declaration;
            made.name = from.name();

            for (pugi::xml_attribute one = from.first_attribute(); one; one = one.next_attribute())
                made.attributes.push_back(xml::Attribute{one.name(), one.value()});

            break;
        case pugi::node_pi:
            made.kind = xml::Kind::instruction;
            made.name = from.name();
            made.value = from.value();

            break;
        case pugi::node_doctype:
            made.kind = xml::Kind::doctype;
            made.value = from.value();

            break;
        default:
            break;
    }

    return made;
}

// The other direction: appends the node `from`, with its attributes and children, to the pugixml
// node `into`.
void planted(pugi::xml_node into, const xml::Node& from) {
    switch (from.kind) {
        case xml::Kind::element: {
            pugi::xml_node made = into.append_child(from.name.c_str());

            for (const xml::Attribute& one : from.attributes)
                made.append_attribute(one.name.c_str()).set_value(one.value.c_str());

            for (const xml::Node& one : from.children) planted(made, one);

            break;
        }
        case xml::Kind::text:
            into.append_child(pugi::node_pcdata).set_value(from.value.c_str());

            break;
        case xml::Kind::cdata:
            into.append_child(pugi::node_cdata).set_value(from.value.c_str());

            break;
        case xml::Kind::comment:
            into.append_child(pugi::node_comment).set_value(from.value.c_str());

            break;
        case xml::Kind::declaration: {
            pugi::xml_node made = into.append_child(pugi::node_declaration);

            made.set_name(from.name.c_str());

            for (const xml::Attribute& one : from.attributes)
                made.append_attribute(one.name.c_str()).set_value(one.value.c_str());

            break;
        }
        case xml::Kind::instruction: {
            pugi::xml_node made = into.append_child(pugi::node_pi);

            made.set_name(from.name.c_str());
            made.set_value(from.value.c_str());

            break;
        }
        case xml::Kind::doctype:
            into.append_child(pugi::node_doctype).set_value(from.value.c_str());

            break;
    }
}

class Gathering : public pugi::xml_writer {
public:
    explicit Gathering(Bytes& into) : into_(into) {}

    // pugixml hands the written document over in pieces; each is appended to the output bytes.
    void write(const void* data, std::size_t size) override {
        const auto* from = static_cast<const std::byte*>(data);

        into_.insert(into_.end(), from, from + size);
    }

private:
    Bytes& into_;
};

class Adapter : public Codec<xml::Document> {
public:
    explicit Adapter(Setting setting) : setting_(setting) {}

    // The name of this provider, with the version of the built-in pugixml.
    [[nodiscard]] std::string_view name() const override { return "pugixml 1.16"; }

    // `parse_full`: comments, the declaration, processing instructions and the doctype as well,
    // because the tree has to carry the whole file, so that whoever merges it returns it untouched
    // apart from what was changed. Encoding UTF-8: other encodings are refused with a message
    // instead of being silently converted, because a file we do not understand must not go back to
    // disk as something else.
    [[nodiscard]] std::string decode(const Bytes& given, xml::Document& into) override {
        if (given.size() > setting_.largest) return "the document is larger than allowed";

        pugi::xml_document document;

        const pugi::xml_parse_result told =
            document.load_buffer(given.data(), given.size(), pugi::parse_full, pugi::encoding_utf8);

        if (!told) return told.description();

        xml::Document made;

        bool deep = false;

        for (pugi::xml_node one = document.first_child(); one && !deep; one = one.next_sibling())
            made.nodes.push_back(carried(one, 0, setting_.deepest, deep));

        if (deep) return "the document is nested deeper than allowed";

        into = std::move(made);

        return {};
    }

    // Writes the document as UTF-8, with elements indented by two spaces. When the document has no
    // declaration, pugixml adds one. Never refuses.
    [[nodiscard]] std::string encode(const xml::Document& given, Bytes& into) override {
        pugi::xml_document document;

        for (const xml::Node& one : given.nodes) planted(document, one);

        Bytes made;
        Gathering gathering{made};

        document.save(gathering, "  ", pugi::format_default, pugi::encoding_utf8);

        into = std::move(made);

        return {};
    }

private:
    Setting setting_;
};

}

// An XML codec on pugixml, with the limits from `setting`.
std::shared_ptr<Codec<xml::Document>> codec(Setting setting) { return std::make_shared<Adapter>(setting); }

}
