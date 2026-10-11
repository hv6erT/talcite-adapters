# pugixml 1.16 vendored in third_party/: one source, one header, the configuration and the license.
add_library(talcite-pugixml STATIC xml.cpp xml.hpp third_party/pugixml.cpp)

target_include_directories(talcite-pugixml PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")

target_link_libraries(talcite-pugixml PUBLIC talcite)

add_executable(talcite-pugixml-check ${ADAPTERS_CHECK_SCOPE} checking.cpp)

target_link_libraries(talcite-pugixml-check PRIVATE talcite-pugixml)
