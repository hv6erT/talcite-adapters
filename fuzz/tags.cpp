#include <cstddef>
#include <cstdint>
#include <memory>

#include "talcite/bytes.hpp"
#include "talcite/meta.hpp"
#include "talcite/seam.hpp"
#include "talcite/unpack.hpp"

#include "parsing.hpp"
#include "tags.hpp"
#include "unpack.hpp"

// One input of libFuzzer as a file: the provider with miniz behind its unpacking seam, as twa binds
// it, describes it and is asked for its first picture, which reads the file a second time along
// another path. Neither may crash, hang, read out of bounds or leak; what they answer does not
// matter here.
extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    const std::shared_ptr<talcite::MetaProvider> provider =
        talcite::adapters::tags::provider(talcite::Seam<talcite::UnpackProvider>{talcite::adapters::miniz::provider()});

    const auto* bytes = reinterpret_cast<const std::byte*>(data);

    talcite::adapters::tags::Held from{talcite::Bytes(bytes, bytes + size)};
    talcite::meta::Description made;
    talcite::Bytes picture;

    (void)provider->describe(from, made);
    (void)provider->picture(from, 0, picture);

    return 0;
}
