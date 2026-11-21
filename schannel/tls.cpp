#include "tls.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdio>
#include <memory>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#ifndef NOMINMAX
#define NOMINMAX
#endif

#ifndef SECURITY_WIN32
#define SECURITY_WIN32
#endif

// Without this, `CERT_CHAIN_PARA` has no field for the revocation list retrieval timeout.
#ifndef CERT_CHAIN_PARA_HAS_EXTRA_FIELDS
#define CERT_CHAIN_PARA_HAS_EXTRA_FIELDS
#endif

// `SCH_CREDENTIALS` and `TLS_PARAMETERS` sit behind this name in schannel.h, and they need
// UNICODE_STRING from subauth.h.
#ifndef SCHANNEL_USE_BLACKLISTS
#define SCHANNEL_USE_BLACKLISTS
#endif

#include <windows.h>
#include <wincrypt.h>
#include <subauth.h>
#include <schannel.h>
#include <ncrypt.h>
#include <security.h>

// TLS built into Windows. Browsers and the system take the same path, so the user installs nothing
// and points at nothing: root certificates, their revocation and fetching missing roots belong to
// Windows and its updates. As with OpenSSL, the library never sees the socket: it takes bytes in
// memory and gives back bytes in memory, and talcite does all of the input and output.
namespace talcite::adapters::schannel {

namespace {

// SECURITY_FLAG_IGNORE_REVOCATION from wininet.h. It is the only thing needed from there, so the
// whole internet services header is not pulled in.
constexpr DWORD revocation_ignored = 0x00000080;

// The longest wait, in milliseconds, for revocation lists and OCSP responses for certificates from
// the Windows store. A missing answer does not block the handshake, so waiting longer gains
// nothing.
constexpr DWORD revocation_patience = 5000;

// The code as 0x and eight uppercase hexadecimal digits, the form in which Windows documents its
// status codes.
std::string hexed(unsigned long code) {
    char made[16]{};

    (void)std::snprintf(made, sizeof made, "0x%08lX", code);

    return made;
}

// A message for a failed call: `what`, then the status in hexadecimal in parentheses, and a period.
std::string described(std::string_view what, SECURITY_STATUS status) {
    return std::string{what} + " (status " + hexed(static_cast<unsigned long>(status)) + ").";
}

// The reason for a handshake refusal, from a Schannel code. Certificates are checked by us
// (`verified`), so the handshake reports only trouble with the exchange itself. Schannel states a
// missing common version or cipher suite directly (SEC_E_ALGORITHM_MISMATCH,
// SEC_E_UNSUPPORTED_FUNCTION); a server that found none answers with a handshake_failure alert,
// which comes back as SEC_E_ILLEGAL_MESSAGE, or a protocol_version alert, which Windows 11 gives
// as SEC_E_UNSUPPORTED_FUNCTION and older systems as SEC_E_ILLEGAL_MESSAGE. That is how Windows 7
// usually ends up with a server that wants ciphers the system does not have. The same code comes
// from talking to something that does not speak TLS at all; the servers the program asks do speak
// it.
net::TlsTrouble::Why refusal(SECURITY_STATUS status) {
    if (status == SEC_E_ALGORITHM_MISMATCH || status == SEC_E_UNSUPPORTED_FUNCTION || status == SEC_E_ILLEGAL_MESSAGE)
        return net::TlsTrouble::Why::ciphers;

    return net::TlsTrouble::Why::other;
}

// UTF-8 text as UTF-16, for the wide Windows calls; empty text stays empty.
std::wstring widened(const std::string& text) {
    if (text.empty()) return {};

    const int size = MultiByteToWideChar(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), nullptr, 0);

    std::wstring made(static_cast<std::size_t>(size), L'\0');

    (void)MultiByteToWideChar(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), made.data(), size);

    return made;
}

struct Store {
    HCERTSTORE held = nullptr;

    Store() = default;
    explicit Store(HCERTSTORE one) : held(one) {}
    Store(const Store&) = delete;
    Store& operator=(const Store&) = delete;
    Store(Store&&) = delete;
    Store& operator=(Store&&) = delete;

    // Closes the certificate store, if one is held.
    ~Store() {
        if (held != nullptr) (void)CertCloseStore(held, 0);
    }
};

struct Certificate {
    PCCERT_CONTEXT held = nullptr;

    Certificate() = default;
    explicit Certificate(PCCERT_CONTEXT one) : held(one) {}
    Certificate(const Certificate&) = delete;
    Certificate& operator=(const Certificate&) = delete;
    Certificate(Certificate&&) = delete;
    Certificate& operator=(Certificate&&) = delete;

    // Releases the certificate context, if one is held.
    ~Certificate() {
        if (held != nullptr) (void)CertFreeCertificateContext(held);
    }
};

struct Chain {
    PCCERT_CHAIN_CONTEXT held = nullptr;

    Chain() = default;
    Chain(const Chain&) = delete;
    Chain& operator=(const Chain&) = delete;
    Chain(Chain&&) = delete;
    Chain& operator=(Chain&&) = delete;

    // Releases the certificate chain, if one was built.
    ~Chain() {
        if (held != nullptr) CertFreeCertificateChain(held);
    }
};

// Trusted certificates from PEM: each BEGIN/END block on its own, because `CryptStringToBinaryA`
// reads only the first one. Returns the number added; zero for a non-empty text is an error in the
// setting, not "trust everyone" and not "trust the system".
int gathered(HCERTSTORE into, const std::string& text) {
    static constexpr std::string_view opening = "-----BEGIN CERTIFICATE-----";
    static constexpr std::string_view closing = "-----END CERTIFICATE-----";

    int added = 0;
    std::size_t from = 0;

    for (;;) {
        const std::size_t begins = text.find(opening, from);

        if (begins == std::string::npos) return added;

        const std::size_t ends = text.find(closing, begins);

        if (ends == std::string::npos) return added;

        from = ends + closing.size();

        const std::string block = text.substr(begins, from - begins);

        // Base64 is always shorter once decoded, so a buffer the size of the block is enough.
        Bytes der(block.size());
        auto size = static_cast<DWORD>(der.size());

        if (!CryptStringToBinaryA(block.c_str(), static_cast<DWORD>(block.size()), CRYPT_STRING_BASE64HEADER,
                                  reinterpret_cast<BYTE*>(der.data()), &size, nullptr, nullptr))
            continue;

        if (CertAddEncodedCertificateToStore(into, X509_ASN_ENCODING, reinterpret_cast<const BYTE*>(der.data()), size,
                                             CERT_STORE_ADD_ALWAYS, nullptr))
            ++added;
    }
}

// Credentials for one side of a connection. First the new structure (`SCH_CREDENTIALS`, since
// Windows 10 1809), which knows TLS 1.3; when the system does not accept it, the old one
// (`SCHANNEL_CRED`), with TLS 1.2 only. Older protocol versions are disabled by name, not through
// "everything except 1.2 and 1.3", so that a future TLS version comes in by itself with Windows.
//
// On the client side, certificate checking is ours (`SCH_CRED_MANUAL_CRED_VALIDATION`): one path
// for the Windows store and for the given trusted certificates, instead of two, one of them checked
// by Schannel and the other by us.
SECURITY_STATUS acquired(bool client, PCCERT_CONTEXT identity, CredHandle& into) {
    const DWORD flags =
        SCH_USE_STRONG_CRYPTO | (client ? SCH_CRED_MANUAL_CRED_VALIDATION | SCH_CRED_NO_DEFAULT_CREDS : 0);

    const ULONG direction = client ? SECPKG_CRED_OUTBOUND : SECPKG_CRED_INBOUND;

    PCCERT_CONTEXT given[1] = {identity};

    TLS_PARAMETERS limits{};

    limits.grbitDisabledProtocols = SP_PROT_SSL2 | SP_PROT_SSL3 | SP_PROT_TLS1_0 | SP_PROT_TLS1_1;

    SCH_CREDENTIALS fresh{};

    fresh.dwVersion = SCH_CREDENTIALS_VERSION;
    fresh.dwFlags = flags;
    fresh.cTlsParameters = 1;
    fresh.pTlsParameters = &limits;

    if (identity != nullptr) {
        fresh.cCreds = 1;
        fresh.paCred = given;
    }

    SECURITY_STATUS status = AcquireCredentialsHandleW(nullptr, const_cast<LPWSTR>(UNISP_NAME_W), direction, nullptr,
                                                       &fresh, nullptr, nullptr, &into, nullptr);

    if (status == SEC_E_OK) return status;

    SCHANNEL_CRED old{};

    old.dwVersion = SCHANNEL_CRED_VERSION;
    old.dwFlags = flags;
    old.grbitEnabledProtocols = client ? SP_PROT_TLS1_2_CLIENT : SP_PROT_TLS1_2_SERVER;

    if (identity != nullptr) {
        old.cCreds = 1;
        old.paCred = given;
    }

    status = AcquireCredentialsHandleW(nullptr, const_cast<LPWSTR>(UNISP_NAME_W), direction, nullptr, &old, nullptr,
                                       nullptr, &into, nullptr);

    return status;
}

// Whether `one` issued some other certificate in the same bundle, that is, whether it is an
// authority from the chain rather than the identity.
bool issuing(HCERTSTORE from, PCCERT_CONTEXT one) {
    PCCERT_CONTEXT other = nullptr;

    while ((other = CertEnumCertificatesInStore(from, other)) != nullptr) {
        if (CertCompareCertificate(X509_ASN_ENCODING, one->pCertInfo, other->pCertInfo)) continue;

        if (CertCompareCertificateName(X509_ASN_ENCODING, &one->pCertInfo->Subject, &other->pCertInfo->Issuer)) {
            (void)CertFreeCertificateContext(other);

            return true;
        }
    }

    return false;
}

// The identity from a PKCS#12 bundle: a certificate with a private key that is not the issuer of
// another certificate in the bundle. A bundle often carries intermediate authorities next to the
// identity; Windows attaches the key only to the right certificate, but Wine attaches it to every
// one, so "has a key" alone is not enough. The key is found by asking for it, not with
// CERT_FIND_HAS_PRIVATE_KEY, which Wine does not know; it stays in the certificate's cache, so it
// is not freed.
PCCERT_CONTEXT keyed(HCERTSTORE from) {
    PCCERT_CONTEXT one = nullptr;

    while ((one = CertEnumCertificatesInStore(from, one)) != nullptr) {
        if (issuing(from, one)) continue;

        HCRYPTPROV_OR_NCRYPT_KEY_HANDLE key = 0;
        DWORD spec = 0;
        BOOL owned = FALSE;

        if (CryptAcquireCertificatePrivateKey(one,
                                              CRYPT_ACQUIRE_SILENT_FLAG | CRYPT_ACQUIRE_ALLOW_NCRYPT_KEY_FLAG |
                                                  CRYPT_ACQUIRE_CACHE_FLAG,
                                              nullptr, &key, &spec, &owned))
            return one;
    }

    return nullptr;
}

// Removes the key attached to the certificate, if there is one, from the user's key store, through
// CNG or through the old CryptoAPI, depending on where Windows put it when reading the bundle.
void forgotten(PCCERT_CONTEXT one) {
    DWORD size = 0;

    if (!CertGetCertificateContextProperty(one, CERT_KEY_PROV_INFO_PROP_ID, nullptr, &size)) return;

    std::vector<std::byte> held(size);

    auto* info = reinterpret_cast<CRYPT_KEY_PROV_INFO*>(held.data());

    if (!CertGetCertificateContextProperty(one, CERT_KEY_PROV_INFO_PROP_ID, info, &size)) return;

    if (info->dwProvType != 0) {
        HCRYPTPROV gone = 0;

        (void)CryptAcquireContextW(&gone, info->pwszContainerName, info->pwszProvName, info->dwProvType,
                                   CRYPT_DELETEKEYSET | (info->dwFlags & CRYPT_MACHINE_KEYSET));

        return;
    }

    NCRYPT_PROV_HANDLE provider = 0;

    if (NCryptOpenStorageProvider(&provider, info->pwszProvName, 0) != ERROR_SUCCESS) return;

    NCRYPT_KEY_HANDLE key = 0;

    if (NCryptOpenKey(provider, &key, info->pwszContainerName, info->dwKeySpec,
                      info->dwFlags & NCRYPT_MACHINE_KEY_FLAG) == ERROR_SUCCESS)
        (void)NCryptDeleteKey(key, 0);

    (void)NCryptFreeObject(provider);
}

// Everything the connections of one provider share: the credentials of both sides, the trusted
// certificates with their own chain engine, and the server identity. Sessions hold it through
// `shared_ptr`, so the provider may go away before they do.
//
// A problem with the setting does not throw when the provider is created: it is stored for the
// side it concerns, and every session of that side reports it at its first step, the same way as
// any other handshake trouble.
struct Ground {
    // Prepares both sides from the setting: the trusted certificates when checking is on and some
    // are given, the client credentials, and the server identity when one is given. Each failure is
    // stored as the error of the side it concerns instead of being thrown.
    explicit Ground(const Setting& setting) : checking(setting.checking) {
        if (checking && !setting.trusted.empty()) trusting(setting.trusted);

        const SECURITY_STATUS status = acquired(true, nullptr, client);

        if (status == SEC_E_OK) client_held = true;
        else client_amiss = described("The client credentials could not be acquired", status);

        if (setting.identity.empty()) {
            server_amiss = "No identity was given for the server.";

            return;
        }

        identifying(setting.identity, setting.password);
    }

    Ground(const Ground&) = delete;
    Ground& operator=(const Ground&) = delete;
    Ground(Ground&&) = delete;
    Ground& operator=(Ground&&) = delete;

    // Frees the credentials, removes the keys that importing the identity put into the user's key
    // store, and frees the chain engine.
    ~Ground() {
        if (client_held) (void)FreeCredentialsHandle(&client);
        if (server_held) (void)FreeCredentialsHandle(&server);

        if (identities.held != nullptr) {
            PCCERT_CONTEXT one = nullptr;

            while ((one = CertEnumCertificatesInStore(identities.held, one)) != nullptr) forgotten(one);
        }

        if (engine != nullptr) CertFreeCertificateChainEngine(engine);
    }

    bool checking = true;

    CredHandle client{};
    CredHandle server{};
    bool client_held = false;
    bool server_held = false;

    std::string client_amiss;
    std::string server_amiss;

    // A null engine is the default engine, that is, the Windows store.
    Store trusted;
    HCERTCHAINENGINE engine = nullptr;

    Store identities;
    Certificate identity;

private:
    // A chain engine with exclusive roots: the given certificates are trusted and only they are, as
    // with OpenSSL.
    void trusting(const std::string& text) {
        trusted.held = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, nullptr);

        if (trusted.held == nullptr || gathered(trusted.held, text) == 0) {
            client_amiss = "No trusted certificate could be read.";

            return;
        }

        CERT_CHAIN_ENGINE_CONFIG config{};

        config.cbSize = sizeof config;
        config.hExclusiveRoot = trusted.held;

        if (CertCreateCertificateChainEngine(&config, &engine)) return;

        // Wine (and Windows 7) knows this structure without its last field, `dwExclusiveFlags` from
        // Windows 8, and rejects the full size. Exclusive roots work the same way there.
        config.cbSize = offsetof(CERT_CHAIN_ENGINE_CONFIG, dwExclusiveFlags);

        if (!CertCreateCertificateChainEngine(&config, &engine))
            client_amiss = "The trusted certificates could not be put to use (status " + hexed(GetLastError()) + ").";
    }

    // The identity from PKCS#12. The key goes into the user's key store, under a name Windows
    // chooses, and is removed together with the provider. Keeping it only in memory is not
    // possible: Schannel works in a separate system process and cannot reach a key imported with
    // PKCS12_NO_PERSIST_KEY; Windows 11 then answers SEC_E_NO_CREDENTIALS. A program interrupted
    // halfway leaves the key in the user profile.
    void identifying(const Bytes& given, const std::string& password) {
        CRYPT_DATA_BLOB blob{};

        blob.cbData = static_cast<DWORD>(given.size());
        blob.pbData = const_cast<BYTE*>(reinterpret_cast<const BYTE*>(given.data()));

        const std::wstring spoken = widened(password);

        identities.held = PFXImportCertStore(&blob, spoken.c_str(), CRYPT_USER_KEYSET);

        if (identities.held == nullptr) {
            server_amiss = "The identity could not be read (status " + hexed(GetLastError()) + ").";

            return;
        }

        identity.held = keyed(identities.held);

        if (identity.held == nullptr) {
            server_amiss = "The identity holds no certificate with a key.";

            return;
        }

        const SECURITY_STATUS status = acquired(false, identity.held, server);

        if (status == SEC_E_OK) server_held = true;
        else server_amiss = described("The server credentials could not be acquired", status);
    }
};

// Security for one connection. Ciphertext comes in through `push` into `inbound_` and goes out
// through `pull` from `outbound_`; Schannel gets only these buffers.
class Session : public net::TlsSession {
public:
    // A session for one side. A setting problem stored in `Ground` for that side becomes this
    // session's error at once, so no handshake is attempted and `error` reports it.
    Session(std::shared_ptr<Ground> ground, bool client, std::string host)
        : ground_(std::move(ground)), client_(client), host_(widened(host)) {
        amiss_ = client_ ? ground_->client_amiss : ground_->server_amiss;
    }

    // Deletes the security context, if the handshake ever created one.
    ~Session() override {
        if (begun_) (void)DeleteSecurityContext(&context_);
    }

    Session(const Session&) = delete;
    Session& operator=(const Session&) = delete;
    Session(Session&&) = delete;
    Session& operator=(Session&&) = delete;

    // True once the handshake has finished and, on a checking client, the server certificate has
    // passed.
    [[nodiscard]] bool ready() const override { return settled_; }

    // Appends ciphertext from the peer to `inbound_`, where the next handshake step or `read` finds
    // it.
    void push(Bytes given) override { inbound_.insert(inbound_.end(), given.begin(), given.end()); }

    // Asking for ciphertext drives the handshake, as with OpenSSL.
    [[nodiscard]] Bytes pull() override {
        if (!settled_ && amiss_.empty()) shaken();

        return std::exchange(outbound_, Bytes{});
    }

    // Encrypts `given` into records of at most the size Schannel allows and queues them in
    // `outbound_`. Nothing happens once an error is recorded; before the handshake has finished the
    // write is refused with an error.
    void write(Bytes given) override {
        if (given.empty() || !amiss_.empty()) return;

        if (!settled_) {
            amiss_ = "The handshake has not finished yet.";

            return;
        }

        for (std::size_t at = 0; at < given.size();) {
            const std::size_t part = std::min<std::size_t>(given.size() - at, sizes_.cbMaximumMessage);

            if (!sealed(given.data() + at, part)) return;

            at += part;
        }
    }

    // Decrypts all the complete records that have arrived. A partial record waits for the rest.
    [[nodiscard]] Bytes read() override {
        Bytes made;

        while (settled_ && !over_ && !inbound_.empty()) {
            if (renewing_) {
                shaken();

                if (renewing_) break;

                continue;
            }

            if (!opened(made)) break;
        }

        return made;
    }

    // The close notification goes to `outbound_`, just as OpenSSL puts it in its output buffer:
    // whoever takes the ciphertext once more before closing the socket sends it.
    void close() override {
        if (!settled_ || closed_) return;

        closed_ = true;

        DWORD kind = SCHANNEL_SHUTDOWN;

        SecBuffer token{sizeof kind, SECBUFFER_TOKEN, &kind};
        SecBufferDesc tokens{SECBUFFER_VERSION, 1, &token};

        if (ApplyControlToken(&context_, &tokens) != SEC_E_OK) return;

        SecBuffer none{0, SECBUFFER_EMPTY, nullptr};
        SecBufferDesc input{SECBUFFER_VERSION, 1, &none};

        (void)stepped(&input);
    }

    // Whether the other side has sent its close notification.
    [[nodiscard]] bool closed() const override { return over_; }

    // What went wrong in this session, or empty when nothing has.
    [[nodiscard]] std::string error() const override { return amiss_; }

    // The reason for the recorded failure, from `refusal` or from the certificate check in
    // `verified`; `other` when there is no finer reason.
    [[nodiscard]] net::TlsTrouble::Why why() const override { return why_; }

private:
    // One handshake step: `InitializeSecurityContextW` on the client, `AcceptSecurityContext` on
    // the server. Everything Schannel wants to send goes to `outbound_`; consumed input is removed
    // from `inbound_`, and an unconsumed tail (`SECBUFFER_EXTRA`) stays for the next step.
    SECURITY_STATUS stepped(SecBufferDesc* input) {
        SecBuffer out[2]{{0, SECBUFFER_TOKEN, nullptr}, {0, SECBUFFER_ALERT, nullptr}};
        SecBufferDesc output{SECBUFFER_VERSION, 2, out};

        ULONG got = 0;
        SECURITY_STATUS status = SEC_E_OK;

        if (client_) {
            const ULONG asked = ISC_REQ_SEQUENCE_DETECT | ISC_REQ_REPLAY_DETECT | ISC_REQ_CONFIDENTIALITY |
                                ISC_REQ_ALLOCATE_MEMORY | ISC_REQ_STREAM | ISC_REQ_EXTENDED_ERROR |
                                ISC_REQ_USE_SUPPLIED_CREDS;

            status = InitializeSecurityContextW(&ground_->client, begun_ ? &context_ : nullptr,
                                                host_.empty() ? nullptr : host_.data(), asked, 0, 0, input, 0,
                                                &context_, &output, &got, nullptr);
        } else {
            const ULONG asked = ASC_REQ_SEQUENCE_DETECT | ASC_REQ_REPLAY_DETECT | ASC_REQ_CONFIDENTIALITY |
                                ASC_REQ_ALLOCATE_MEMORY | ASC_REQ_STREAM | ASC_REQ_EXTENDED_ERROR;

            status = AcceptSecurityContext(&ground_->server, begun_ ? &context_ : nullptr, input, asked, 0, &context_,
                                           &output, &got, nullptr);
        }

        if (status == SEC_E_OK || status == SEC_I_CONTINUE_NEEDED) begun_ = true;

        for (SecBuffer& one : out) {
            if (one.pvBuffer == nullptr) continue;

            if (one.BufferType == SECBUFFER_TOKEN) {
                const auto* what = static_cast<const std::byte*>(one.pvBuffer);

                outbound_.insert(outbound_.end(), what, what + one.cbBuffer);
            }

            (void)FreeContextBuffer(one.pvBuffer);
        }

        return status;
    }

    // Runs the handshake as far as the input that has already arrived allows. The client starts
    // with no input; the server waits for the first bytes. The same loop processes the messages
    // that come after the handshake (`SEC_I_RENEGOTIATE`, in TLS 1.3 for example session tickets).
    void shaken() {
        for (;;) {
            if (inbound_.empty() && (begun_ || !client_)) return;

            SecBuffer in[2]{{static_cast<ULONG>(inbound_.size()), SECBUFFER_TOKEN, inbound_.data()},
                            {0, SECBUFFER_EMPTY, nullptr}};
            SecBufferDesc input{SECBUFFER_VERSION, 2, in};

            const bool first = !begun_ && client_;

            const SECURITY_STATUS status = stepped(first ? nullptr : &input);

            if (status == SEC_E_INCOMPLETE_MESSAGE) return;

            const std::size_t left = in[1].BufferType == SECBUFFER_EXTRA ? in[1].cbBuffer : 0;

            inbound_.erase(inbound_.begin(), inbound_.end() - static_cast<std::ptrdiff_t>(left));

            if (status == SEC_I_CONTINUE_NEEDED) continue;

            if (status != SEC_E_OK) {
                amiss_ = described("The handshake failed", status);
                why_ = refusal(status);

                return;
            }

            if (renewing_) {
                renewing_ = false;

                return;
            }

            settle();

            return;
        }
    }

    // Completes the handshake: reads the record sizes needed for encryption and, on a checking
    // client, verifies the server certificate. The session becomes ready only when both succeed.
    void settle() {
        const SECURITY_STATUS status = QueryContextAttributesW(&context_, SECPKG_ATTR_STREAM_SIZES, &sizes_);

        if (status != SEC_E_OK) {
            amiss_ = described("The connection sizes are unknown", status);

            return;
        }

        if (client_ && ground_->checking) amiss_ = verified();

        settled_ = amiss_.empty();
    }

    // The server certificate: a chain to a root (from the Windows store, or only from the given
    // trusted certificates), the "server authentication" purpose, and the host name.
    //
    // Revocation is checked only with the Windows store, and leniently: a revoked certificate is
    // rejected, but "unknown" and "the revocation list cannot be reached" pass. We decide this
    // ourselves from the chain status; the SSL policy then checks the rest with revocation ignored,
    // since a revoked certificate has already been rejected.
    [[nodiscard]] std::string verified() {
        const std::string named = host_.empty() ? std::string{"the server"} : "\"" + narrowed() + "\"";

        PCCERT_CONTEXT given = nullptr;

        if (QueryContextAttributesW(&context_, SECPKG_ATTR_REMOTE_CERT_CONTEXT, &given) != SEC_E_OK || given == nullptr)
            return "The server sent no certificate.";

        const Certificate theirs{given};

        LPSTR usage[1] = {const_cast<LPSTR>(szOID_PKIX_KP_SERVER_AUTH)};

        CERT_CHAIN_PARA para{};

        para.cbSize = sizeof para;
        para.RequestedUsage.dwType = USAGE_MATCH_TYPE_AND;
        para.RequestedUsage.Usage.cUsageIdentifier = 1;
        para.RequestedUsage.Usage.rgpszUsageIdentifier = usage;
        para.dwUrlRetrievalTimeout = revocation_patience;

        const bool system = ground_->engine == nullptr;

        const DWORD flags =
            system ? CERT_CHAIN_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT | CERT_CHAIN_REVOCATION_ACCUMULATIVE_TIMEOUT : 0;

        Chain chain;

        if (!CertGetCertificateChain(ground_->engine, theirs.held, nullptr, theirs.held->hCertStore, &para, flags,
                                     nullptr, &chain.held))
            return "The certificate chain for " + named + " could not be built (status " + hexed(GetLastError()) + ").";

        constexpr DWORD unknown = CERT_TRUST_REVOCATION_STATUS_UNKNOWN | CERT_TRUST_IS_OFFLINE_REVOCATION;

        const DWORD wrong = chain.held->TrustStatus.dwErrorStatus & ~unknown;

        if ((wrong & CERT_TRUST_IS_NOT_TIME_VALID) != 0) {
            why_ = net::TlsTrouble::Why::expired;

            return "The certificate for " + named + " has expired or is not valid yet.";
        }

        if ((wrong & (CERT_TRUST_IS_UNTRUSTED_ROOT | CERT_TRUST_IS_PARTIAL_CHAIN)) != 0) {
            why_ = net::TlsTrouble::Why::untrusted;

            return "The certificate for " + named + " is not trusted.";
        }

        if (wrong != 0) return "The certificate for " + named + " is not acceptable (status " + hexed(wrong) + ").";

        SSL_EXTRA_CERT_CHAIN_POLICY_PARA extra{};

        extra.cbSize = sizeof extra;
        extra.dwAuthType = AUTHTYPE_SERVER;
        extra.fdwChecks = revocation_ignored;
        extra.pwszServerName = host_.empty() ? nullptr : host_.data();

        CERT_CHAIN_POLICY_PARA policy{};

        policy.cbSize = sizeof policy;
        policy.pvExtraPolicyPara = &extra;

        CERT_CHAIN_POLICY_STATUS result{};

        result.cbSize = sizeof result;

        if (!CertVerifyCertificateChainPolicy(CERT_CHAIN_POLICY_SSL, chain.held, &policy, &result))
            return "The certificate for " + named + " could not be checked (status " + hexed(GetLastError()) + ").";

        if (result.dwError == static_cast<DWORD>(CERT_E_CN_NO_MATCH)) {
            why_ = net::TlsTrouble::Why::misnamed;

            return "The certificate does not match " + named + ".";
        }

        if (result.dwError != 0)
            return "The certificate for " + named + " is not acceptable (status " + hexed(result.dwError) + ").";

        return {};
    }

    // The host name back in UTF-8, for messages.
    [[nodiscard]] std::string narrowed() const {
        const int size = WideCharToMultiByte(CP_UTF8, 0, host_.data(), static_cast<int>(host_.size()), nullptr, 0,
                                             nullptr, nullptr);

        std::string made(static_cast<std::size_t>(size), '\0');

        (void)WideCharToMultiByte(CP_UTF8, 0, host_.data(), static_cast<int>(host_.size()), made.data(), size, nullptr,
                                  nullptr);

        return made;
    }

    // One outgoing record: header, data and trailer in one buffer, encrypted in place.
    bool sealed(const std::byte* plain, std::size_t size) {
        Bytes record(sizes_.cbHeader + size + sizes_.cbTrailer);

        std::copy(plain, plain + size, record.begin() + sizes_.cbHeader);

        SecBuffer parts[4]{{sizes_.cbHeader, SECBUFFER_STREAM_HEADER, record.data()},
                           {static_cast<ULONG>(size), SECBUFFER_DATA, record.data() + sizes_.cbHeader},
                           {sizes_.cbTrailer, SECBUFFER_STREAM_TRAILER, record.data() + sizes_.cbHeader + size},
                           {0, SECBUFFER_EMPTY, nullptr}};
        SecBufferDesc message{SECBUFFER_VERSION, 4, parts};

        const SECURITY_STATUS status = EncryptMessage(&context_, 0, &message, 0);

        if (status != SEC_E_OK) {
            amiss_ = described("A record could not be encrypted", status);

            return false;
        }

        const std::size_t whole = parts[0].cbBuffer + parts[1].cbBuffer + parts[2].cbBuffer;

        outbound_.insert(outbound_.end(), record.begin(), record.begin() + static_cast<std::ptrdiff_t>(whole));

        return true;
    }

    // One record from the input. False means "we go no further": no complete record, the end, or
    // trouble. "The other side has closed" is not an error; everything after the close notification
    // is skipped.
    bool opened(Bytes& made) {
        SecBuffer parts[4]{{static_cast<ULONG>(inbound_.size()), SECBUFFER_DATA, inbound_.data()},
                           {0, SECBUFFER_EMPTY, nullptr},
                           {0, SECBUFFER_EMPTY, nullptr},
                           {0, SECBUFFER_EMPTY, nullptr}};
        SecBufferDesc message{SECBUFFER_VERSION, 4, parts};

        const SECURITY_STATUS status = DecryptMessage(&context_, &message, 0, nullptr);

        if (status == SEC_E_INCOMPLETE_MESSAGE) return false;

        // A record with the close notification carries no data, yet Windows 11 still returns
        // something in the data buffer then, so nothing is taken from the buffers.
        if (status == SEC_I_CONTEXT_EXPIRED) {
            over_ = true;

            inbound_.clear();

            return false;
        }

        if (status != SEC_E_OK && status != SEC_I_RENEGOTIATE) {
            amiss_ = described("A record could not be decrypted", status);

            return false;
        }

        Bytes rest;

        for (const SecBuffer& one : parts) {
            const auto* what = static_cast<const std::byte*>(one.pvBuffer);

            if (one.BufferType == SECBUFFER_DATA && one.cbBuffer > 0)
                made.insert(made.end(), what, what + one.cbBuffer);

            if (one.BufferType == SECBUFFER_EXTRA && one.cbBuffer > 0) rest.assign(what, what + one.cbBuffer);
        }

        inbound_ = std::move(rest);

        if (status == SEC_I_RENEGOTIATE) renewing_ = true;

        return true;
    }

    std::shared_ptr<Ground> ground_;
    bool client_ = true;
    std::wstring host_;

    CtxtHandle context_{};
    bool begun_ = false;
    bool settled_ = false;
    bool renewing_ = false;
    bool over_ = false;
    bool closed_ = false;

    SecPkgContext_StreamSizes sizes_{};

    Bytes inbound_;
    Bytes outbound_;
    std::string amiss_;
    net::TlsTrouble::Why why_ = net::TlsTrouble::Why::other;
};

class Adapter : public net::TlsProvider {
public:
    explicit Adapter(const Setting& setting) : ground_(std::make_shared<Ground>(setting)) {}

    // The name this provider is known by in messages and trials.
    [[nodiscard]] std::string_view name() const override { return "Schannel"; }

    // A session for the client side of a connection to the server named `host`.
    [[nodiscard]] std::unique_ptr<net::TlsSession> client(std::string host) override {
        return std::make_unique<Session>(ground_, true, std::move(host));
    }

    // A session for the server side, presenting the identity from the setting.
    [[nodiscard]] std::unique_ptr<net::TlsSession> server() override {
        return std::make_unique<Session>(ground_, false, std::string{});
    }

private:
    std::shared_ptr<Ground> ground_;
};

}

// The TLS provider backed by Schannel, configured by `setting`. Problems with the setting do not
// throw here; the sessions of the affected side report them.
std::shared_ptr<net::TlsProvider> provider(Setting setting) { return std::make_shared<Adapter>(setting); }

}
