# nlohmann/json 3.12.0 vendored in third_party/: a single header and its license.
add_library(talcite-nlohmann STATIC json.cpp json.hpp)

target_include_directories(talcite-nlohmann PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")

target_link_libraries(talcite-nlohmann PUBLIC talcite)

add_executable(talcite-nlohmann-check ${ADAPTERS_CHECK_SCOPE} checking.cpp)

target_link_libraries(talcite-nlohmann-check PRIVATE talcite-nlohmann)
