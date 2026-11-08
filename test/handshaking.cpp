#include "tal/testing.hpp"

#include <cstddef>
#include <memory>
#include <string>
#include <string_view>
#include <utility>

#include "talcite/bytes.hpp"
#include "talcite/tls.hpp"

#include "tls.hpp"

using namespace talcite;

// The reason for a handshake refusal from libcrypto: the OpenSSL adapter recognizes why a handshake
// failed: a certificate outside the trusted ones or a self-signed one, an expired or not yet valid
// one, one issued for another name, and an alert from a server that found no common ciphers or
// version. The handshake runs in memory, as in the Schannel trials: bytes are carried by hand
// between two sessions.
//
// The test certificates were issued once, outside the trials (Python, the cryptography package,
// P-256 keys): a test authority (valid for a hundred years) signed talcite.test three times, valid
// for a hundred years, valid in the year 2000, and valid only from 2100; a foreign authority signed
// it once; a fourth talcite.test is self-signed. They all have the same key.
namespace {

constexpr std::string_view authority_pem = R"(-----BEGIN CERTIFICATE-----
MIIBbTCCARKgAwIBAgIUJOnD/SzBPfABOFL+OOFZbiZRlBYwCgYIKoZIzj0EAwIw
ITEfMB0GA1UEAwwWdGFsY2l0ZSB1cnrEhWQgcHLDs2JueTAgFw0yNjAxMDEwMDAw
MDBaGA8yMTI2MDEwMTAwMDAwMFowITEfMB0GA1UEAwwWdGFsY2l0ZSB1cnrEhWQg
cHLDs2JueTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABK1nj/ZjRT1X9qKoz1tl
fy44hiMIrOcS/Z5ieLqwgNylFJIptpjNwnQ06eHgO3Hl5I1ZAQIN/zAnXMwtbghr
pMujJjAkMBIGA1UdEwEB/wQIMAYBAf8CAQAwDgYDVR0PAQH/BAQDAgEGMAoGCCqG
SM49BAMCA0kAMEYCIQD7uw4HohfArhDdePAcXVNzuqKmvzuxutEy7uApxcN1xwIh
AKCPeghbfIJdO3rzt5Ofu0iiVc8ra7+l5vZvkd3t/gRo
-----END CERTIFICATE-----
)";

constexpr std::string_view identity_pem = R"(-----BEGIN CERTIFICATE-----
MIIBbDCCARKgAwIBAgIUca4PmoiGJTLA3pCToh4MfmfLHaAwCgYIKoZIzj0EAwIw
ITEfMB0GA1UEAwwWdGFsY2l0ZSB1cnrEhWQgcHLDs2JueTAgFw0yNjAxMDEwMDAw
MDBaGA8yMTI2MDEwMTAwMDAwMFowFzEVMBMGA1UEAwwMdGFsY2l0ZS50ZXN0MFkw
EwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEVC3vXnfWTOaNeZ8V0/lHnPyILm+Tnt0z
fbRC/UQ5qTh+wszLkrqGcTF9orsu0BtTBfSuanIudP25E+XrIpAolqMwMC4wFwYD
VR0RBBAwDoIMdGFsY2l0ZS50ZXN0MBMGA1UdJQQMMAoGCCsGAQUFBwMBMAoGCCqG
SM49BAMCA0gAMEUCIQDndb1nYSafJaI5Ne34Wr0+9YS6Qfz7S1k53pTtoU//vwIg
IYpBpuCFheYdWF4P5WVvoQjui9nsE5BA10F32mq8QP0=
-----END CERTIFICATE-----
)";

constexpr std::string_view expired_pem = R"(-----BEGIN CERTIFICATE-----
MIIBajCCARCgAwIBAgIUV8343R9eHDQSxYxMfKrBTMQO5bwwCgYIKoZIzj0EAwIw
ITEfMB0GA1UEAwwWdGFsY2l0ZSB1cnrEhWQgcHLDs2JueTAeFw0wMDAxMDEwMDAw
MDBaFw0wMTAxMDEwMDAwMDBaMBcxFTATBgNVBAMMDHRhbGNpdGUudGVzdDBZMBMG
ByqGSM49AgEGCCqGSM49AwEHA0IABFQt71531kzmjXmfFdP5R5z8iC5vk57dM320
Qv1EOak4fsLMy5K6hnExfaK7LtAbUwX0rmpyLnT9uRPl6yKQKJajMDAuMBcGA1Ud
EQQQMA6CDHRhbGNpdGUudGVzdDATBgNVHSUEDDAKBggrBgEFBQcDATAKBggqhkjO
PQQDAgNIADBFAiA3GQes+am0yHlNuLfUHdvYEylJTICtJentRuKwn4T0oQIhALBw
GAojHwlWVHPH/tHt3F+EXGifYOLxYSKQhyNNjuRc
-----END CERTIFICATE-----
)";

constexpr std::string_view future_pem = R"(-----BEGIN CERTIFICATE-----
MIIBbzCCARSgAwIBAgIUe6bVm50hgskjAmCphR901gT08dQwCgYIKoZIzj0EAwIw
ITEfMB0GA1UEAwwWdGFsY2l0ZSB1cnrEhWQgcHLDs2JueTAiGA8yMTAwMDEwMTAw
MDAwMFoYDzIxMjYwMTAxMDAwMDAwWjAXMRUwEwYDVQQDDAx0YWxjaXRlLnRlc3Qw
WTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAARULe9ed9ZM5o15nxXT+Uec/Igub5Oe
3TN9tEL9RDmpOH7CzMuSuoZxMX2iuy7QG1MF9K5qci50/bkT5esikCiWozAwLjAX
BgNVHREEEDAOggx0YWxjaXRlLnRlc3QwEwYDVR0lBAwwCgYIKwYBBQUHAwEwCgYI
KoZIzj0EAwIDSQAwRgIhAKVj62kcsCYYNMtUDJmPUi2HAFghkxVgZY+X9aN/pJxw
AiEA3nInEcOKKdyeAw6fIgXTowc+/hYOZJ4DrdDgKC4AwgM=
-----END CERTIFICATE-----
)";

constexpr std::string_view foreign_pem = R"(-----BEGIN CERTIFICATE-----
MIIBYTCCAQegAwIBAgIUD55J1t1UnOjfBYlSZdHGUAn3LUgwCgYIKoZIzj0EAwIw
FjEUMBIGA1UEAwwLb2JjeSB1cnrEhWQwIBcNMjYwMTAxMDAwMDAwWhgPMjEyNjAx
MDEwMDAwMDBaMBcxFTATBgNVBAMMDHRhbGNpdGUudGVzdDBZMBMGByqGSM49AgEG
CCqGSM49AwEHA0IABFQt71531kzmjXmfFdP5R5z8iC5vk57dM320Qv1EOak4fsLM
y5K6hnExfaK7LtAbUwX0rmpyLnT9uRPl6yKQKJajMDAuMBcGA1UdEQQQMA6CDHRh
bGNpdGUudGVzdDATBgNVHSUEDDAKBggrBgEFBQcDATAKBggqhkjOPQQDAgNIADBF
AiAEtf3KWclV7rKRj9Lw8vIFkNMjbbu/KfnBSHmAu283PAIhAJjoBe7HnTXI4qEi
QBDfkB72+wb6ZX75tUazetDg7T9/
-----END CERTIFICATE-----
)";

constexpr std::string_view single_pem = R"(-----BEGIN CERTIFICATE-----
MIIBYjCCAQigAwIBAgIUUHMJQl4RYiD+OhLL4C5rms2F6CowCgYIKoZIzj0EAwIw
FzEVMBMGA1UEAwwMdGFsY2l0ZS50ZXN0MCAXDTI2MDEwMTAwMDAwMFoYDzIxMjYw
MTAxMDAwMDAwWjAXMRUwEwYDVQQDDAx0YWxjaXRlLnRlc3QwWTATBgcqhkjOPQIB
BggqhkjOPQMBBwNCAARULe9ed9ZM5o15nxXT+Uec/Igub5Oe3TN9tEL9RDmpOH7C
zMuSuoZxMX2iuy7QG1MF9K5qci50/bkT5esikCiWozAwLjAXBgNVHREEEDAOggx0
YWxjaXRlLnRlc3QwEwYDVR0lBAwwCgYIKwYBBQUHAwEwCgYIKoZIzj0EAwIDSAAw
RQIhALmEbbDomnUF0+0auLNHydTnElOIXjY75hkLkLVtix1JAiAodKIJLZRWpwmv
ZZvgLOW8XeObKI6dMDZ7SdKVi/+hOQ==
-----END CERTIFICATE-----
)";

constexpr std::string_view key_pem = R"(-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgaoQ1u2Pb2pC0z5rC
3Kix/qIfpf/wcgewqdaGyWIanT2hRANCAARULe9ed9ZM5o15nxXT+Uec/Igub5Oe
3TN9tEL9RDmpOH7CzMuSuoZxMX2iuy7QG1MF9K5qci50/bkT5esikCiW
-----END PRIVATE KEY-----
)";

struct Pair {
    std::unique_ptr<net::TlsSession> client;
    std::unique_ptr<net::TlsSession> server;
};

// A handshake in memory between a client that trusts only the test authority and connects to
// `host`, and a server presenting `certificate` with the shared test key. Bytes go back and forth
// by hand until neither side has anything to send, for at most 20 rounds; both sessions are
// returned for the trial to inspect.
[[nodiscard]] Pair shook(std::string_view certificate, std::string host = "talcite.test") {
    adapters::openssl::Setting ours;

    ours.trusted = std::string{authority_pem};

    adapters::openssl::Setting theirs;

    theirs.certificate = std::string{certificate};
    theirs.key = std::string{key_pem};

    Pair made{adapters::openssl::provider(ours)->client(std::move(host)), adapters::openssl::provider(theirs)->server()};

    for (int round = 0; round < 20; ++round) {
        Bytes there = made.client->pull();
        const bool went = !there.empty();

        made.server->push(std::move(there));

        Bytes back = made.server->pull();
        const bool came = !back.empty();

        made.client->push(std::move(back));

        if (!went && !came) break;
    }

    return made;
}

// A whole TLS 1.2 alert record: fatal, with the given description.
[[nodiscard]] net::TlsTrouble::Why alerted(std::byte description) {
    adapters::openssl::Setting ours;

    ours.trusted = std::string{authority_pem};

    const auto client = adapters::openssl::provider(ours)->client("talcite.test");

    OUGHT(!client->pull().empty());

    client->push(Bytes{std::byte{0x15}, std::byte{0x03}, std::byte{0x03}, std::byte{0x00}, std::byte{0x02},
                       std::byte{0x02}, description});

    (void)client->pull();

    OUGHT(!client->error().empty());
    OUGHT(!client->ready());

    return client->why();
}

}

TRIAL("OpenSSL: a successful handshake has no refusal reason") {
    const Pair one = shook(identity_pem);

    SAME(one.client->error(), std::string{});
    OUGHT(one.client->ready());
    SAME(one.client->why(), net::TlsTrouble::Why::other);
}

TRIAL("OpenSSL: a certificate from a foreign authority or a self-signed one is untrusted") {
    const Pair foreign = shook(foreign_pem);

    OUGHT(!foreign.client->ready());
    SAME(foreign.client->why(), net::TlsTrouble::Why::untrusted);

    const Pair single = shook(single_pem);

    OUGHT(!single.client->ready());
    SAME(single.client->why(), net::TlsTrouble::Why::untrusted);
}

TRIAL("OpenSSL: an expired or not yet valid certificate counts as expired") {
    const Pair expired = shook(expired_pem);

    OUGHT(!expired.client->ready());
    SAME(expired.client->why(), net::TlsTrouble::Why::expired);

    const Pair future = shook(future_pem);

    OUGHT(!future.client->ready());
    SAME(future.client->why(), net::TlsTrouble::Why::expired);
}

TRIAL("OpenSSL: a certificate for another name") {
    const Pair one = shook(identity_pem, "obcy.test");

    OUGHT(!one.client->ready());
    SAME(one.client->why(), net::TlsTrouble::Why::misnamed);
}

// handshake_failure (40) and protocol_version (70): the server found no common ciphers or version.
// Any other alert, here decode_error (50), gives no reason.
TRIAL("OpenSSL: a server alert for no common ciphers or version") {
    SAME(alerted(std::byte{40}), net::TlsTrouble::Why::ciphers);
    SAME(alerted(std::byte{70}), net::TlsTrouble::Why::ciphers);
    SAME(alerted(std::byte{50}), net::TlsTrouble::Why::other);
}

// The end of an answer that runs until the connection closes is whole only when the other side
// said so: `closed()` turns true once its close notice has been read, not before, and not on the
// side that sent it.
TRIAL("OpenSSL: the other side's close notice is seen once it has arrived") {
    const Pair one = shook(identity_pem);

    OUGHT(one.client->ready());
    OUGHT(!one.client->closed());

    one.server->close();

    Bytes notice = one.server->pull();

    OUGHT(!notice.empty());
    OUGHT(!one.client->closed());

    one.client->push(std::move(notice));

    OUGHT(one.client->read().empty());
    OUGHT(one.client->closed());
    OUGHT(!one.server->closed());
    SAME(one.client->error(), std::string{});
}
