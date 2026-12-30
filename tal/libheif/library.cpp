#include "library.hpp"

#ifndef TAL_LIBHEIF_STATIC
#include <dlfcn.h>
#endif

// The functions of libheif the adapter calls. Where libheif is built into the program (Windows,
// `TAL_LIBHEIF_STATIC`) they are its own; elsewhere the system's library is opened when it is first
// asked for, so that a program starts, and reads its other pictures, on a system without it. Which
// formats it reads is a matter of the decoders the system gives it: many a distribution packs the
// one of HEVC apart, for its patents.
namespace tal::adapters::libheif {

namespace {

// The name libheif goes by in the system, by its first version of the interface.
#ifdef __APPLE__
constexpr const char* system_name = "libheif.1.dylib";
#else
constexpr const char* system_name = "libheif.so.1";
#endif

}

// The functions of the library `name` of the system, or of the one built in, whatever its name;
// none when there is no such library or it lacks one of them. A library opened stays open while
// the program runs: its decoders are plugins with threads of their own.
std::shared_ptr<const Library> Library::loaded([[maybe_unused]] const std::string& name) {
    const auto made = std::make_shared<Library>();

#ifdef TAL_LIBHEIF_STATIC
#define TAL_LIBHEIF_TAKEN(function) made->function = &::function;
    TAL_LIBHEIF_FUNCTIONS(TAL_LIBHEIF_TAKEN)
#undef TAL_LIBHEIF_TAKEN
#else
    void* const opened = dlopen(name.c_str(), RTLD_NOW | RTLD_LOCAL);

    if (opened == nullptr) return nullptr;

    bool whole = true;

#define TAL_LIBHEIF_TAKEN(function)                                                          \
    made->function = reinterpret_cast<decltype(made->function)>(dlsym(opened, #function));   \
    whole = whole && made->function != nullptr;
    TAL_LIBHEIF_FUNCTIONS(TAL_LIBHEIF_TAKEN)
#undef TAL_LIBHEIF_TAKEN

    if (!whole) {
        dlclose(opened);

        return nullptr;
    }
#endif

    if (made->heif_init(nullptr).code != heif_error_Ok) return nullptr;

    return made;
}

// The one library of the program, loaded when it is first asked for, or none.
const std::shared_ptr<const Library>& Library::shared() {
    static const std::shared_ptr<const Library> made = loaded(system_name);

    return made;
}

// The formats the library has a decoder for.
Reads Library::reads() const { return Reads{heif_have_decoder_for_format(heif_compression_HEVC) != 0, heif_have_decoder_for_format(heif_compression_AV1) != 0}; }

}
