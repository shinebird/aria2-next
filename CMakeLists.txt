cmake_minimum_required(VERSION 3.28)

project(
    aria2-next
    VERSION 0.1.0
    DESCRIPTION "Modern coroutine-based multi-protocol download utility"
    LANGUAGES CXX
)

set(CMAKE_CXX_STANDARD 26)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

include(CTest)

find_package(
    Boost 1.93 CONFIG REQUIRED
    COMPONENTS cobalt cobalt_io url json
)
find_package(spdlog CONFIG REQUIRED)
find_package(msft_proxy4 CONFIG REQUIRED)

add_library(
    aria2next_core STATIC
    src/util/StringUtil.cpp
    src/util/Log.cpp
    src/option/OptionTable.cpp
    src/option/OptionStore.cpp
    src/option/OptionValidator.cpp
    src/option/OptionParser.cpp
    $<$<PLATFORM_ID:Windows>:src/pal/PlatformWin.cpp>
    $<$<NOT:$<PLATFORM_ID:Windows>>:src/pal/PlatformPosix.cpp>
)

target_include_directories(
    aria2next_core
    PUBLIC
        "${CMAKE_CURRENT_SOURCE_DIR}/include"
        "${CMAKE_CURRENT_SOURCE_DIR}/src"
)

target_compile_definitions(
    aria2next_core
    PUBLIC
        $<$<PLATFORM_ID:Windows>:WIN32_LEAN_AND_MEAN NOMINMAX UNICODE _UNICODE>
        BOOST_ASIO_NO_DEPRECATED
        BOOST_SYSTEM_USE_UTF8
)

target_link_libraries(
    aria2next_core
    PUBLIC
        Boost::cobalt
        Boost::cobalt_io
        Boost::url
        Boost::json
        spdlog::spdlog
        msft_proxy4::proxy
        $<$<PLATFORM_ID:Windows>:shell32 ws2_32 crypt32>
)

add_executable(aria2-next src/app/Main.cpp)
target_link_libraries(aria2-next PRIVATE aria2next_core)

if(BUILD_TESTING)
    find_package(Boost 1.93 CONFIG REQUIRED COMPONENTS unit_test_framework)
    add_executable(aria2_next_option_tests tests/OptionParserTest.cpp)
    target_link_libraries(
        aria2_next_option_tests
        PRIVATE
            aria2next_core
            Boost::unit_test_framework
    )
    add_test(NAME option_parser_tests COMMAND aria2_next_option_tests)
endif()
