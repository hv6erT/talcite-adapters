#include <cstddef>
#include <iostream>
#include <string>
#include <utility>

#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509v3.h>

#include "talcite/listener.hpp"
#include "talcite/tls.hpp"
#include "talcite/stream.hpp"
#include "talcite/trouble.hpp"

#include "tls.hpp"
#include "speaking.hpp"

using namespace talcite;

namespace {

// The text as bytes, one byte per char.
Bytes spelt(const std::string& what) {
    Bytes made(what.size());

    for (std::size_t at = 0; at < what.size(); ++at) made[at] = static_cast<std::byte>(what[at]);

    return made;
}

// The bytes as text, one char per byte.
std::string spelling(const Bytes& what) {
    std::string made;

    for (const std::byte one : what) made += static_cast<char>(one);

    return made;
}

// The text that `what` writes into a memory BIO; empty when it fails or writes nothing.
std::string written(const std::function<int(BIO*)>& what) {
    BIO* one = BIO_new(BIO_s_mem());

    if (one == nullptr) return {};

    std::string made;

    if (what(one) == 1) {
        char* said = nullptr;

        const long much = BIO_get_mem_data(one, &said);

        if (much > 0 && said != nullptr) made.assign(said, static_cast<std::size_t>(much));
    }

    BIO_free(one);

    return made;
}

// A self-signed certificate for a single run, held only in memory. It leaves no file behind, so
// there is nothing to forget to delete.
bool minted(std::string& certificate, std::string& key, const std::string& named) {
    EVP_PKEY* pkey = EVP_RSA_gen(2048);

    if (pkey == nullptr) return false;

    X509* what = X509_new();

    if (what == nullptr) {
        EVP_PKEY_free(pkey);

        return false;
    }

    ASN1_INTEGER_set(X509_get_serialNumber(what), 1);
    X509_gmtime_adj(X509_getm_notBefore(what), 0);
    X509_gmtime_adj(X509_getm_notAfter(what), 3600);
    X509_set_pubkey(what, pkey);

    X509_NAME* who = X509_get_subject_name(what);

    X509_NAME_add_entry_by_txt(who, "CN", MBSTRING_ASC,
                               reinterpret_cast<const unsigned char*>(named.c_str()), -1, -1, 0);

    X509_set_issuer_name(what, who);

    // Without a subject alternative name, modern host name checking would refuse anyway.
    const std::string alt = "DNS:" + named;

    X509_EXTENSION* one =
        X509V3_EXT_conf_nid(nullptr, nullptr, NID_subject_alt_name, alt.c_str());

    if (one != nullptr) {
        X509_add_ext(what, one, -1);
        X509_EXTENSION_free(one);
    }

    const bool signed_ = X509_sign(what, pkey, EVP_sha256()) > 0;

    if (signed_) {
        certificate = written([what](BIO* into) { return PEM_write_bio_X509(into, what); });

        key = written([pkey](BIO* into) {
            return PEM_write_bio_PrivateKey(into, pkey, nullptr, nullptr, 0, nullptr, nullptr);
        });
    }

    X509_free(what);
    EVP_PKEY_free(pkey);

    return signed_ && !certificate.empty() && !key.empty();
}

}

// Real TLS over loopback, with a certificate issued for the run, and with certificate checking on,
// not turned off. One program, no server on the internet.
int main() {
    // The Windows console is not in UTF-8 by default, and this program writes with plain
    // `std::cout`, without `Term`. Without the guard, non-ASCII characters fall apart into pairs of
    // garbage glyphs. This is the same guard the demo programs use, not a copy, so that two copies
    // of the class cannot drift apart.
    const showing::Speaking speaking;

    const net::Patience soon{15000};

    const std::string named = "talcite.test";

    std::string certificate;
    std::string key;

    if (!minted(certificate, key, named)) {
        std::cout << "cannot issue a certificate\n";

        return 1;
    }

    std::cout << "certificate for " << named << " issued\n";

    try {
        adapters::openssl::Setting theirs;

        theirs.certificate = certificate;
        theirs.key = key;
        theirs.checking = false;

        adapters::openssl::Setting ours;

        ours.trusted = certificate;
        ours.checking = true;

        const talcite::Seam<net::TlsProvider> server = talcite::Seam<net::TlsProvider>{adapters::openssl::provider(theirs)};
        const talcite::Seam<net::TlsProvider> client = talcite::Seam<net::TlsProvider>{adapters::openssl::provider(ours)};

        const net::Listener gate{net::Address::loopback(net::Family::four, 0)};

        auto meeting = gate.accept(soon);
        auto joining = net::Stream::connect(gate.mine(), soon);

        net::Stream one = std::move(meeting).get();
        net::Stream two = std::move(joining).get();

        auto there = net::TlsStream::server(std::move(one), server, soon);
        auto here = net::TlsStream::client(std::move(two), client, named, soon);

        net::TlsStream serving = std::move(there).get();
        net::TlsStream asking = std::move(here).get();

        std::cout << "handshake completed\n";

        asking.write(spelt("witaj przez TLS"), soon).get();

        std::cout << "server heard: " << spelling(serving.read(4096, soon).get()) << "\n";

        const std::string much(200000, 'x');

        auto writing = serving.write(spelt(much), soon);

        std::string made;

        while (made.size() < much.size()) {
            const Bytes came = asking.read(65536, soon).get();

            if (came.empty()) break;

            made += spelling(came);
        }

        std::move(writing).get();

        std::cout << "passed through the cipher: " << made.size() << " bytes, matching: "
                  << (made == much ? "yes" : "NO") << "\n";

        asking.close();

        std::cout << "after closing, the server reads: " << serving.read(64, soon).get().size()
                  << " bytes\n";
    } catch (const std::exception& why) {
        std::cout << "trouble: " << why.what() << "\n";

        return 1;
    }

    return 0;
}
