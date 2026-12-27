# talcite-adapters

Implementations of talcite's provider interfaces on top of system libraries and a few small
third-party libraries. talcite itself contains no cryptography backend, no parsers and no image
decoders; a program picks the adapters it needs from here and plugs them in.

Each adapter is a separate static library, built only when its option is on, so a program links
nothing it does not use.

## Adapters

| Option | Target | Function | Provides | Platform |
|---|---|---|---|---|
| `ADAPTERS_OPENSSL` | `talcite-openssl` | `openssl::provider()` | TLS 1.2 and 1.3 (`net::TlsProvider`) | any, system OpenSSL |
| | | `openssl::cipher()` | X25519 and AES-256-GCM (`CipherProvider`) | |
| | | `openssl::digests()` | MD5, SHA-1, SHA-256, SHA-512, HMAC (`DigestProvider`) | |
| `ADAPTERS_SCHANNEL` | `talcite-schannel` | `schannel::provider()` | TLS through Schannel (`net::TlsProvider`) | Windows |
| `ADAPTERS_CNG` | `talcite-cng` | `cng::cipher()` | X25519 and AES-256-GCM through CNG (`CipherProvider`) | Windows |
| `ADAPTERS_PUGIXML` | `talcite-pugixml` | `pugixml::codec()` | XML (`Codec<xml::Document>`) | any |
| `ADAPTERS_NLOHMANN` | `talcite-nlohmann` | `nlohmann::codec()` | JSON (`Codec<json::Value>`) | any |
| `ADAPTERS_STB` | `talcite-stb` | `stb::provider()` | PNG, JPEG, BMP and GIF images (`ImageProvider`) | any |
| `ADAPTERS_GIF` | `talcite-gif` | `gif::provider()` | GIF decoded frame by frame (`ImageProvider`) | any |
| `ADAPTERS_TAGS` | `talcite-tags` | `tags::provider(unpacking)` | embedded tags of audio files and the structure of PDF documents (`MetaProvider`) | any |
| `ADAPTERS_MINIZ` | `talcite-miniz` | `miniz::provider()` | unpacking gzip, zlib and raw DEFLATE in pieces (`UnpackProvider`) | any |

The adapters for tal, talcite.next's library, are in the namespace `tal::adapters` and bind tal's
ports:

| Option | Target | Function | Provides | Platform |
|---|---|---|---|---|
| `ADAPTERS_OPENSSL` | `tal-openssl` | `openssl::cipher()` | X25519 and AES-256-GCM (`crypto::Cipher`) | any, system OpenSSL |
| | | `openssl::tls()` | TLS 1.2 and 1.3 (`net::Tls`) | |
| `ADAPTERS_STB` | `tal-stb` | `stb::decoding()` | PNG, JPEG and BMP images (`media::Decoding`), chained before tal-media's own (`media::Chain`), which keep GIF | any |
| `ADAPTERS_LIBARCHIVE` | `tal-libarchive` | `libarchive::archiving()` | archives (`archive::Archiving`): reads zip, 7z, RAR, tar plain and through gzip, xz, bzip2 or zstd; writes zip, 7z, tar, tar.gz and tar.xz; passwords for reading and writing zip and 7z (7z beside libarchive, which knows no encryption of it; no RAR) | any, libarchive 3.4 or newer |

All other functions are in the namespace `talcite::adapters`. Notes:

- OpenSSL TLS accepts TLS 1.2 or newer, checks the host name and uses the system certificate store
  unless other trusted certificates are given in its `Setting`.
- Schannel prefers TLS 1.3 and falls back to TLS 1.2 on systems that do not offer it; older
  protocols are disabled. A server identity is given as a PKCS#12 blob.
- CNG uses the system's X25519 where available and talcite's own implementation on Windows 7, 8
  and 8.1.
- The image decoders refuse a picture larger than talcite's limit of 8,000,000 pixels before
  allocating anything.
- The miniz adapter unpacks gzip (all members, with the CRC-32 and length checked) and raw DEFLATE
  piece by piece, so a file of gigabytes needs one piece of memory; damage is refused, never
  shortened. Only inflate is built from miniz.
- The libarchive adapter runs every open archive on a thread of its own, because libarchive pulls
  its bytes synchronously while tal's files give them through tasks; no pool thread waits on it.
  Only the reader and filter of the archive's format are enabled, and a filter libarchive would
  run as an outside program counts as missing. Names, links and sizes are checked by tal, as for
  its own readers. A password is kept only in memory and wiped with the table it opened. Zip is
  encrypted and decrypted by libarchive (AES-256 and the old way). Encrypted 7z, which libarchive
  neither reads nor writes, is handled here: read, libarchive gets the plain archive it was made
  from, decrypted as it is read and never written down. Every 7z is written here, with a password or
  without: libarchive packs one stream of LZMA2 and the archive around it goes straight into the
  file, with no temporary file, the names hidden when asked. Its key needs SHA-256 (the system's, or
  tal's own by TAL_OWN_SUMS); without it no password for 7z is known. An encrypted RAR is denied as
  locked. 7z and tar.xz are packed on as many threads as there are cores, in no more than a quarter
  of the memory of the computer (about 160 MB a thread). Pictures (JPEG, PNG, WebP, GIF and the
  like) go into a zip as they are, since packing them again saves nothing.
- The tags reader handles MP3 (ID3v1, ID3v2.2 to 2.4, APE), FLAC, Ogg Vorbis, Opus, FLAC in Ogg,
  MP4 and QuickTime (m4a, m4b, mp4, mov), WavPack, Monkey's Audio and Musepack. It only reads;
  WAV, AIFF, WMA, Matroska and raw AAC are not supported.

## Building

Requirements: CMake 3.21 or newer, a C++20 compiler, talcite, for the OpenSSL adapter the OpenSSL
development files (found with CMake's `find_package(OpenSSL)`), and for the libarchive adapter
libarchive's (`find_package(LibArchive)`; on Windows vcpkg's `libarchive` with the static triplet
`x64-windows-static`).

talcite is expected in a sibling directory (`../talcite`); another location is given with
`-DTALCITE_DIR=...`. When the including project has already added talcite, its target is reused.

```sh
cmake -S . -B build -DADAPTERS_OPENSSL=ON -DADAPTERS_PUGIXML=ON -DADAPTERS_TESTS=ON
cmake --build build
./build/test/talcite-adapters-test
```

Besides the adapter options there are:

| Option | Default | Meaning |
|---|---|---|
| `ADAPTERS_TESTS` | `OFF` | Build the test program `talcite-adapters-test` for the enabled adapters. |
| `ADAPTERS_CHECKS` | on when built on its own | Build the check programs; otherwise they are built only when asked for by name. |

The check programs try an adapter end to end: `talcite-openssl-check` runs a real TLS connection
over loopback with a certificate made in memory, `talcite-schannel-check [https-url]` makes a live
HTTPS request, and `talcite-pugixml-check`, `talcite-nlohmann-check` and
`talcite-stb-check [files...]` decode and encode samples.

The test program takes the same flags as `talcite-test`: `--list`, `--file <file>` and
`--only <name>`.

## Using the adapters

In CMake, add talcite and the adapters as subdirectories and link the targets you need:

```cmake
add_subdirectory(../talcite talcite)

set(ADAPTERS_OPENSSL ON CACHE BOOL "" FORCE)
set(ADAPTERS_PUGIXML ON CACHE BOOL "" FORCE)
add_subdirectory(../talcite-adapters talcite-adapters)

target_link_libraries(my-program PRIVATE talcite-openssl talcite-pugixml)
```

In code, pass what the functions return to talcite:

```cpp
#include "talcite/http.hpp"

#include "digest.hpp"
#include "tls.hpp"
#include "xml.hpp"

int main() {
    // Digests for systems that give none (macOS, BSD, a container without AF_ALG).
    talcite::spared(talcite::adapters::openssl::digests());

    const talcite::Seam<talcite::net::TlsProvider> tls{talcite::adapters::openssl::provider()};
    const talcite::Seam<talcite::Codec<talcite::xml::Document>> xml{talcite::adapters::pugixml::codec()};

    talcite::net::HttpClient client{tls};
    // ...
}
```

Adapters with the same role share a header name (`tls.hpp` for OpenSSL and Schannel, `cipher.hpp`
for OpenSSL and CNG), so a program links one of each pair per platform and includes it the same
way.

## Third-party code

Bundled, each with its license file next to it:

- pugixml 1.16, Copyright (c) 2006-2026 Arseny Kapoulkine, MIT (`pugixml/third_party`).
- nlohmann/json 3.12.0, Copyright (c) 2013-2025 Niels Lohmann, MIT (`nlohmann/third_party`).
- stb_image 2.30, Sean Barrett, MIT or public domain; the license is at the end of
  `stb/third_party/stb_image.h`.
- miniz 3.0.2, Copyright (c) 2013-2014 RAD Game Tools and Valve Software, Copyright (c) 2010-2014
  Rich Geldreich and Tenacious Software LLC, MIT (`miniz/third_party`).

Taken from the system: OpenSSL (Apache 2.0), libarchive (BSD 2-Clause) and, on Windows, Schannel
and CNG.

## License

MIT. Copyright (c) 2026 hv6erT. See [LICENSE](LICENSE). Co-written by Claude AI (made by Anthropic).
The bundled libraries keep their own licenses.
