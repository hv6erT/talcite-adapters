# talcite-adapters

Adapters of tal's ports to other people's libraries. tal, the library of
[talcite](https://github.com/hv6erT/talcite), holds no third-party code; what stands on somebody
else's library lives here, and a program picks what it needs and plugs it in.

Each adapter is a separate static library, built only when its option is on, so a program links
nothing it does not use.

## Adapters

The functions are in the namespace `tal::adapters`.

| Option | Target | Function | Provides | Platform |
|---|---|---|---|---|
| `ADAPTERS_LIBARCHIVE` | `tal-libarchive` | `libarchive::archiving()` | archives (`archive::Archiving`): reads zip, 7z, RAR, tar plain and through gzip, xz, bzip2 or zstd; writes zip, 7z, tar, tar.gz and tar.xz; passwords for reading and writing zip and 7z (7z beside libarchive, which knows no encryption of it; no RAR) | any, libarchive 3.4 or newer |
| `ADAPTERS_LIBHEIF` | `tal-heif` | `libheif::decoding()`, `libheif::reads()` | pictures (`media::Decoding`): photos in HEIC and AVIF, as far as there are decoders of them | any, libheif 1.17 or newer |

The libarchive adapter runs every open archive on a thread of its own, because libarchive pulls its
bytes synchronously while tal's files give them through tasks; no pool thread waits on it. Only the
reader and filter of the archive's format are enabled, and a filter libarchive would run as an
outside program counts as missing. Names, links and sizes are checked by tal, as for its own
readers. A password is kept only in memory and wiped with the table it opened. Zip is encrypted and
decrypted by libarchive (AES-256 and the old way). Encrypted 7z, which libarchive neither reads nor
writes, is handled here: read, libarchive gets the plain archive it was made from, decrypted as it
is read and never written down. Every 7z is written here, with a password or without: libarchive
packs one stream of LZMA2 and the archive around it goes straight into the file, with no temporary
file, the names hidden when asked. Its key needs SHA-256 (the system's, or tal's own by
TAL_OWN_SUMS); without it no password for 7z is known. An encrypted RAR is denied as locked. 7z and
tar.xz are packed on as many threads as there are cores, in no more than a quarter of the memory of
the computer (about 160 MB a thread). Pictures (JPEG, PNG, WebP, GIF and the like) go into a zip as
they are, since packing them again saves nothing.

The libheif adapter gives the photo of the file as RGBA, not turned: how it is to be turned is told
by tal's metadata, which read the container's own turn. Where the thumbnail in the file is enough
for what is wanted, it is decoded instead of the photo, a hundred times faster; the photo is decoded
on several threads and reduced as it leaves the decoder, so 48 megapixels never lie in memory as
RGBA. Photos over 256 megapixels are refused. HDR maps, depth and color profiles are left out, and
of deeper samples the eight high bits are taken. Elsewhere than on Windows the system's libheif is
opened when it is first asked for: a program starts without it, and `reads()` tells what it reads.
Many a distribution packs the decoder of HEVC apart (`libheif-plugin-libde265` in Debian and Ubuntu,
RPM Fusion for Fedora). On Windows libheif is linked in with its decoders. HEVC is covered by
patents; whether a program that carries a decoder of it needs a licence is for its publisher to
settle.

## Building

Requirements: CMake 3.21 or newer, a C++20 compiler (GCC 14 or newer, Clang or MSVC), talcite, and
for the adapters built the development files of libarchive (`find_package(LibArchive)`) and the
headers of libheif (`libheif-dev`, `libheif-devel`); on Windows vcpkg's `libarchive` and `libheif`
(its features `libde265` and `dav1d`, without the default ones) with the static triplet
`x64-windows-static`.

talcite is expected in a sibling directory (`../talcite`); another location is given with
`-DTALCITE_DIR=...`. When the including project has already added talcite, its targets are reused.

```sh
cmake -S . -B build -DADAPTERS_LIBARCHIVE=ON -DADAPTERS_LIBHEIF=ON -DADAPTERS_TESTS=ON
cmake --build build
./build/test/talcite-adapters-test
```

`ADAPTERS_TESTS` (`OFF` by default) builds the trials of the enabled adapters. The test program takes
the same flags as talcite's `tal-test`: `--list`, `--file <file>` and `--only <name>`.

## Using the adapters

In CMake, add talcite and the adapters as subdirectories and link the targets you need:

```cmake
add_subdirectory(../talcite talcite)

set(ADAPTERS_LIBARCHIVE ON CACHE BOOL "" FORCE)
add_subdirectory(../talcite-adapters talcite-adapters)

target_link_libraries(my-program PRIVATE tal-libarchive)
```

In code, chain what the function returns with tal's own readers of archives:

```cpp
#include "libarchive.hpp"
#include "tal/archive.hpp"

// Every port of archives made after this asks libarchive first, then tal's own readers.
void bind_archives() {
    std::vector<std::shared_ptr<tal::archive::Archiving>> links;

    links.push_back(tal::adapters::libarchive::archiving());
    links.push_back(tal::archive::Archiving::builtin());

    tal::defaults().set<tal::archive::Archiving>(std::make_shared<tal::archive::Chain>(std::move(links), "mine"));
}
```

## Third-party code

None is bundled. libarchive (BSD 2-Clause) is taken from the system.

## License

MIT. Copyright (c) 2026 hv6erT. See [LICENSE](LICENSE). Co-written by Claude AI (made by Anthropic).
