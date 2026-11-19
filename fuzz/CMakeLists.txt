# The fuzz target of the tag parser, which reads PDF documents too: the provider recognizes a file
# by its bytes, so one target reaches every format. Run it with the dictionary of PDF words and a
# directory of sample files, for example:
#
#   ./talcite-tags-fuzz -dict=pdf.dict -max_len=262144 corpus/
add_executable(talcite-tags-fuzz tags.cpp)

target_link_libraries(talcite-tags-fuzz PRIVATE talcite-tags talcite-miniz)

target_link_options(talcite-tags-fuzz PRIVATE -fsanitize=fuzzer)

configure_file(pdf.dict pdf.dict COPYONLY)

# The adapter of stb_image under tal-media, where it is built: PNG, JPEG and BMP from any bytes.
if(ADAPTERS_STB)
  add_executable(tal-stb-fuzz stb.cpp)

  target_link_libraries(tal-stb-fuzz PRIVATE tal-stb)

  target_link_options(tal-stb-fuzz PRIVATE -fsanitize=fuzzer)
endif()
