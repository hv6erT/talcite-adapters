#include <exception>
#include <iostream>
#include <optional>
#include <string>

#include "talcite/http.hpp"
#include "talcite/seam.hpp"

#include "speaking.hpp"
#include "tls.hpp"

using namespace talcite;

// A live check: a real HTTPS address through Schannel and the Windows store, with no certificate
// files at all. The loopback trials live in talcite-adapters-test; this checks what the trials
// cannot: that the system on this computer trusts a real server.
//
//   talcite-schannel-check                        the TMDB API by default (401 without a key)
//   talcite-schannel-check https://example.org/
int main(int count, char** given) {
    const showing::Speaking speaking;

    const std::string address = count > 1 ? given[1] : "https://api.themoviedb.org/3/configuration";

    const std::optional<net::Url> url = net::Url::from_string(address);

    if (!url || !url->secure) {
        std::cout << "an https://… address is needed, but got: " << address << "\n";

        return 2;
    }

    try {
        const net::HttpClient client{Seam<net::TlsProvider>{adapters::schannel::provider()}};

        const net::Response got = client.get(net::Request{*url, {}}).await();

        std::cout << "handshake with " << url->host << " completed, certificate accepted\n";
        std::cout << "response " << got.status << ", " << got.body.size() << " bytes\n";

        return 0;
    } catch (const std::exception& trouble) {
        std::cout << "trouble: " << trouble.what() << "\n";

        return 1;
    }
}
