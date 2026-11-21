#include "tls.hpp"

#include <memory>
#include <mutex>
#include <utility>

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>

// All knowledge of OpenSSL fits in this one file, and the file does not belong to talcite: it lives
// in talcite-adapters, a separate project of adapters that is built only when someone asks for it.
// `talcite` has not a single #include <openssl/...> and holds no third-party code, not even next to
// itself. This is not mere caution: it is the only way to make "we do not write cryptography" a
// fact rather than a promise. A program creates `Seam<net::TlsProvider>{provider(setting)}` and
// passes it to where the connection is made.
namespace talcite::adapters::openssl {

namespace {

// Empties this thread's OpenSSL error queue into one message, the errors joined by "; ". An empty
// queue gives a generic message.
std::string spoken() {
    std::string made;

    while (const unsigned long why = ERR_get_error()) {
        char said[256]{};

        ERR_error_string_n(why, said, sizeof said);

        if (!made.empty()) made += "; ";

        made += said;
    }

    return made.empty() ? std::string{"unknown OpenSSL trouble"} : made;
}

// The reason for a refusal, taken from an OpenSSL error. A certificate that failed verification is
// described by the verification result; a failed exchange by the first error in the queue: a server
// alert handshake_failure or protocol_version means no common ciphers or no common version. The
// queue is read before `spoken` empties it. The error's library is not checked: alert reasons
// belong only to SSL, and a "verify failed" from another library is still settled by the
// verification result, which is then in order.
net::TlsTrouble::Why classified(const SSL* ssl) {
    switch (ERR_GET_REASON(ERR_peek_error())) {
        case SSL_R_SSLV3_ALERT_HANDSHAKE_FAILURE:
        case SSL_R_TLSV1_ALERT_PROTOCOL_VERSION: return net::TlsTrouble::Why::ciphers;
        case SSL_R_CERTIFICATE_VERIFY_FAILED: break;
        default: return net::TlsTrouble::Why::other;
    }

    switch (SSL_get_verify_result(ssl)) {
        case X509_V_ERR_CERT_HAS_EXPIRED:
        case X509_V_ERR_CERT_NOT_YET_VALID: return net::TlsTrouble::Why::expired;
        case X509_V_ERR_HOSTNAME_MISMATCH: return net::TlsTrouble::Why::misnamed;
        case X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY:
        case X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT: return net::TlsTrouble::Why::untrusted;
        default: return net::TlsTrouble::Why::other;
    }
}

// Security for one connection. The library never sees the socket: it gets two memory buffers and
// nothing more. Ciphertext comes in through rbio and goes out through wbio, and talcite does all of
// the input and output.
class Session : public net::TlsSession {
public:
    // Prepares the SSL object over two memory BIOs, as a client or as a server. A client sends
    // `host` as the server name (SNI) and, when the context verifies the peer, also checks that the
    // certificate is issued for that name. When OpenSSL cannot make the objects, the session stays
    // unusable and `error` says why.
    Session(SSL_CTX* held, bool client, std::string host) {
        ssl_ = SSL_new(held);

        if (ssl_ == nullptr) {
            amiss_ = spoken();

            return;
        }

        rbio_ = BIO_new(BIO_s_mem());
        wbio_ = BIO_new(BIO_s_mem());

        // Without both buffers the session is unusable: everything made so far goes, so that no
        // call reaches OpenSSL with a missing buffer and nothing leaks (freeing null is allowed).
        if (rbio_ == nullptr || wbio_ == nullptr) {
            amiss_ = spoken();

            BIO_free(rbio_);
            BIO_free(wbio_);
            SSL_free(ssl_);

            ssl_ = nullptr;
            rbio_ = nullptr;
            wbio_ = nullptr;

            return;
        }

        SSL_set_bio(ssl_, rbio_, wbio_);

        if (client) {
            SSL_set_connect_state(ssl_);

            if (!host.empty()) {
                (void)SSL_set_tlsext_host_name(ssl_, host.c_str());

                if (SSL_get_verify_mode(ssl_) != SSL_VERIFY_NONE)
                    (void)SSL_set1_host(ssl_, host.c_str());
            }
        } else {
            SSL_set_accept_state(ssl_);
        }
    }

    // Frees the SSL object together with its BIOs.
    ~Session() override {
        // The BIOs already belong to the SSL object; freeing them separately would be a double
        // free.
        if (ssl_ != nullptr) SSL_free(ssl_);
    }

    // True once the handshake has finished.
    [[nodiscard]] bool ready() const override {
        return ssl_ != nullptr && SSL_is_init_finished(ssl_) != 0;
    }

    // Hands ciphertext received from the peer to OpenSSL through the read BIO.
    void push(Bytes given) override {
        if (ssl_ == nullptr || given.empty()) return;

        (void)BIO_write(rbio_, given.data(), static_cast<int>(given.size()));
    }

    // Asking for ciphertext drives the handshake. Without this nobody would start it, because
    // talcite knows nothing about TLS states.
    [[nodiscard]] Bytes pull() override {
        if (ssl_ == nullptr) return {};

        if (!ready()) {
            ERR_clear_error();

            const int made = SSL_do_handshake(ssl_);

            if (made <= 0) minded(made);
        }

        Bytes made;

        for (;;) {
            char much[4096];

            const int came = BIO_read(wbio_, much, static_cast<int>(sizeof much));

            if (came <= 0) return made;

            const auto* what = reinterpret_cast<const std::byte*>(much);

            made.insert(made.end(), what, what + came);
        }
    }

    // Encrypts `given` for the peer; the ciphertext waits in the write BIO until `pull` takes it.
    // Before the handshake has finished nothing is written and `error` reports that; an OpenSSL
    // failure is recorded by `minded`.
    void write(Bytes given) override {
        if (ssl_ == nullptr || given.empty()) return;

        if (!ready()) {
            amiss_ = "The handshake has not finished yet.";

            return;
        }

        std::size_t at = 0;

        while (at < given.size()) {
            ERR_clear_error();

            const int made =
                SSL_write(ssl_, given.data() + at, static_cast<int>(given.size() - at));

            if (made <= 0) {
                minded(made);

                return;
            }

            at += static_cast<std::size_t>(made);
        }
    }

    // All the plaintext OpenSSL can decrypt from the ciphertext pushed so far; empty while no whole
    // record has arrived. A failure other than waiting for data or the peer's close is recorded by
    // `minded`.
    [[nodiscard]] Bytes read() override {
        if (ssl_ == nullptr) return {};

        Bytes made;

        for (;;) {
            char much[4096];

            ERR_clear_error();

            const int came = SSL_read(ssl_, much, static_cast<int>(sizeof much));

            if (came <= 0) {
                minded(came);

                return made;
            }

            const auto* what = reinterpret_cast<const std::byte*>(much);

            made.insert(made.end(), what, what + came);
        }
    }

    // Sends the TLS close_notify alert, if the handshake has finished.
    void close() override {
        if (ssl_ != nullptr && ready()) (void)SSL_shutdown(ssl_);
    }

    // Whether the other side has sent its close_notify alert.
    [[nodiscard]] bool closed() const override {
        return ssl_ != nullptr && (SSL_get_shutdown(ssl_) & SSL_RECEIVED_SHUTDOWN) != 0;
    }

    // What went wrong in this session, or empty when nothing has.
    [[nodiscard]] std::string error() const override { return amiss_; }

    // The reason for the recorded failure, as `classified` found it; `other` when there is no finer
    // reason.
    [[nodiscard]] net::TlsTrouble::Why why() const override { return why_; }

private:
    // "I want more data" and "the other side has closed" are not errors; they are the normal flow.
    // Everything else is.
    void minded(int made) {
        const int why = SSL_get_error(ssl_, made);

        if (why == SSL_ERROR_WANT_READ || why == SSL_ERROR_WANT_WRITE ||
            why == SSL_ERROR_ZERO_RETURN || why == SSL_ERROR_NONE)
            return;

        if (!amiss_.empty()) return;

        why_ = classified(ssl_);
        amiss_ = spoken();
    }

    SSL* ssl_ = nullptr;
    BIO* rbio_ = nullptr;
    BIO* wbio_ = nullptr;
    std::string amiss_;
    net::TlsTrouble::Why why_ = net::TlsTrouble::Why::other;
};

class Adapter : public net::TlsProvider {
public:
    // The provider's name: the version text of the OpenSSL headers the adapter was built with.
    [[nodiscard]] std::string_view name() const override { return OPENSSL_VERSION_TEXT; }

    // Makes the context shared by all sessions: TLS 1.2 or newer, our certificate and key when
    // given, the trusted certificates, and peer verification when `checking` is on. Checking
    // without trusted certificates of our own uses the system's default trust store. When OpenSSL
    // cannot make the context, every session made from it fails with an error.
    explicit Adapter(Setting setting) : setting_(std::move(setting)) {
        held_ = SSL_CTX_new(TLS_method());

        if (held_ == nullptr) return;

        SSL_CTX_set_min_proto_version(held_, TLS1_2_VERSION);

        if (!setting_.certificate.empty()) taking(setting_.certificate, setting_.key);

        if (!setting_.trusted.empty()) trusting(setting_.trusted);

        SSL_CTX_set_verify(held_, setting_.checking ? SSL_VERIFY_PEER : SSL_VERIFY_NONE, nullptr);

        if (setting_.checking && setting_.trusted.empty())
            (void)SSL_CTX_set_default_verify_paths(held_);
    }

    // Releases the context; sessions already made hold their own reference to it.
    ~Adapter() override {
        if (held_ != nullptr) SSL_CTX_free(held_);
    }

    // A session for the client side of a connection to the server named `host`.
    [[nodiscard]] std::unique_ptr<net::TlsSession> client(std::string host) override {
        return std::make_unique<Session>(held_, true, std::move(host));
    }

    // A session for the server side, presenting the certificate from the setting.
    [[nodiscard]] std::unique_ptr<net::TlsSession> server() override {
        return std::make_unique<Session>(held_, false, std::string{});
    }

private:
    // Loads our certificate and private key from PEM text into the context. A part that does not
    // parse is skipped without an error; a server without them then fails the handshake.
    void taking(const std::string& certificate, const std::string& key) {
        BIO* one = BIO_new_mem_buf(certificate.data(), static_cast<int>(certificate.size()));

        if (one != nullptr) {
            if (X509* what = PEM_read_bio_X509(one, nullptr, nullptr, nullptr)) {
                (void)SSL_CTX_use_certificate(held_, what);

                X509_free(what);
            }

            BIO_free(one);
        }

        BIO* two = BIO_new_mem_buf(key.data(), static_cast<int>(key.size()));

        if (two != nullptr) {
            if (EVP_PKEY* what = PEM_read_bio_PrivateKey(two, nullptr, nullptr, nullptr)) {
                (void)SSL_CTX_use_PrivateKey(held_, what);

                EVP_PKEY_free(what);
            }

            BIO_free(two);
        }
    }

    // Adds the certificates in the PEM text `trusted` to the context's trust store, reading up to
    // the first one that does not parse.
    void trusting(const std::string& trusted) {
        BIO* one = BIO_new_mem_buf(trusted.data(), static_cast<int>(trusted.size()));

        if (one == nullptr) return;

        X509_STORE* store = SSL_CTX_get_cert_store(held_);

        while (X509* what = PEM_read_bio_X509(one, nullptr, nullptr, nullptr)) {
            (void)X509_STORE_add_cert(store, what);

            X509_free(what);
        }

        BIO_free(one);
    }

    Setting setting_;
    SSL_CTX* held_ = nullptr;
};

}

// The TLS provider backed by OpenSSL, configured by `setting`.
std::shared_ptr<net::TlsProvider> provider(Setting setting) {
    return std::make_shared<Adapter>(std::move(setting));
}

}
