cmake_minimum_required(VERSION 3.20)
project(BriansFreeSpeechPlace VERSION 0.5.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

find_package(OpenSSL REQUIRED)
find_package(Threads REQUIRED)

add_library(bfsp_core STATIC
    src/bfsp_post.cpp
    src/bfsp_bdb_storage.cpp
    src/bfsp_crypto.cpp
    src/bfsp_gossip.cpp
    src/bfsp_http_server.cpp
)
target_include_directories(bfsp_core PUBLIC include)
target_link_libraries(bfsp_core PUBLIC OpenSSL::Crypto Threads::Threads)

add_executable(bfsp_node src/main.cpp)
target_link_libraries(bfsp_node PRIVATE bfsp_core)

enable_testing()
add_executable(bfsp_tests tests/test_bfsp.cpp)
target_link_libraries(bfsp_tests PRIVATE bfsp_core)
add_test(NAME bfsp_core_verification COMMAND bfsp_tests)
