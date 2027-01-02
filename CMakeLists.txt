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
set(CMAKE_CXX_SCAN_FOR_MODULES OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

include(CTest)
include(GNUInstallDirs)

option(ARIA2_NEXT_ENABLE_BT "Enable BitTorrent metadata, transfers and seeding" ON)
option(ARIA2_NEXT_ENABLE_BT_LIBTORRENT "Enable legacy libtorrent backend fallback" ON)
option(ARIA2_NEXT_ENABLE_BROTLI "Enable Brotli HTTP Content-Encoding decompression" ON)
set(ARIA2_NEXT_BROTLI_ROOT "" CACHE PATH "Path to Brotli install prefix")
option(ARIA2_NEXT_ENABLE_ZSTD "Enable Zstd HTTP Content-Encoding decompression" ON)
set(ARIA2_NEXT_ZSTD_ROOT "" CACHE PATH "Path to Zstd install prefix")
option(ARIA2_NEXT_ENABLE_EVE "Enable EVE SIMD acceleration for string helpers when available" ON)
set(ARIA2_NEXT_EVE_ROOT "" CACHE PATH "Path to EVE install prefix")
option(ARIA2_NEXT_ENABLE_HTTP2 "Enable HTTP/2 support via nghttp2" ON)
set(ARIA2_NEXT_NGHTTP2_ROOT "" CACHE PATH "Path to nghttp2 install prefix")
option(ARIA2_NEXT_ENABLE_HTTP3 "Enable HTTP/3 support via ngtcp2, OpenSSL and nghttp3" ON)
set(ARIA2_NEXT_NGHTTP3_ROOT "" CACHE PATH "Path to nghttp3 install prefix")
set(ARIA2_NEXT_NGTCP2_ROOT "" CACHE PATH "Path to ngtcp2 install prefix")
option(ARIA2_NEXT_RELEASE_BUILD "Build release configuration without developer-only options" OFF)
option(ARIA2_NEXT_ENABLE_WEBUI "Embed built Vue WebUI from data/ui" ON)
option(ARIA2_NEXT_ENABLE_WEBUI_DIR "Enable developer-only --webui-dir option" ON)
option(ARIA2_NEXT_ENABLE_DESKTOP_GUI "Build Windows WebView2 desktop shell (aria2-next-gui)" OFF)
set(ARIA2_NEXT_WEBVIEW2_ROOT "" CACHE PATH "Path to extracted Microsoft.Web.WebView2 SDK root")

find_package(
    Boost 1.93 CONFIG REQUIRED
    COMPONENTS cobalt cobalt_io cobalt_io_ssl url json
)
find_package(spdlog CONFIG REQUIRED)
find_package(msft_proxy4 CONFIG REQUIRED)
find_package(OpenSSL CONFIG REQUIRED)
find_package(c-ares CONFIG REQUIRED)
find_package(ZLIB CONFIG REQUIRED)
find_package(LibXml2 CONFIG REQUIRED)
find_package(SQLite3 REQUIRED)
find_package(libssh2 CONFIG REQUIRED)
find_package(ICU QUIET COMPONENTS uc i18n data)

if(TARGET c-ares::cares_static)
    set(ARIA2_NEXT_CARES_TARGET c-ares::cares_static)
else()
    set(ARIA2_NEXT_CARES_TARGET c-ares::cares)
endif()

if(TARGET ZLIB::ZLIBSTATIC)
    set(ARIA2_NEXT_ZLIB_TARGET ZLIB::ZLIBSTATIC)
else()
    set(ARIA2_NEXT_ZLIB_TARGET ZLIB::ZLIB)
endif()

if(ARIA2_NEXT_ENABLE_BROTLI)
    if(ARIA2_NEXT_BROTLI_ROOT)
        find_path(ARIA2_NEXT_BROTLI_INCLUDE_DIR brotli/decode.h
                  HINTS "${ARIA2_NEXT_BROTLI_ROOT}/include" NO_DEFAULT_PATH)
        find_library(ARIA2_NEXT_BROTLIDEC_LIBRARY NAMES brotlidec brotlidec-static
                     HINTS "${ARIA2_NEXT_BROTLI_ROOT}/lib" NO_DEFAULT_PATH)
        find_library(ARIA2_NEXT_BROTLICOMMON_LIBRARY NAMES brotlicommon brotlicommon-static
                     HINTS "${ARIA2_NEXT_BROTLI_ROOT}/lib" NO_DEFAULT_PATH)
        find_library(ARIA2_NEXT_BROTLIENC_LIBRARY NAMES brotlienc brotlienc-static
                     HINTS "${ARIA2_NEXT_BROTLI_ROOT}/lib" NO_DEFAULT_PATH)
    else()
        find_path(ARIA2_NEXT_BROTLI_INCLUDE_DIR brotli/decode.h)
        find_library(ARIA2_NEXT_BROTLIDEC_LIBRARY NAMES brotlidec brotlidec-static)
        find_library(ARIA2_NEXT_BROTLICOMMON_LIBRARY NAMES brotlicommon brotlicommon-static)
        find_library(ARIA2_NEXT_BROTLIENC_LIBRARY NAMES brotlienc brotlienc-static)
    endif()
    if(NOT ARIA2_NEXT_BROTLI_INCLUDE_DIR OR NOT ARIA2_NEXT_BROTLIDEC_LIBRARY OR
       NOT ARIA2_NEXT_BROTLICOMMON_LIBRARY)
        message(FATAL_ERROR
            "ARIA2_NEXT_ENABLE_BROTLI is ON but Brotli decoder libraries/headers were not found. "
            "Set ARIA2_NEXT_BROTLI_ROOT or pass -DARIA2_NEXT_ENABLE_BROTLI=OFF.")
    endif()
endif()

set(ARIA2_NEXT_ZSTD_TARGET "")
if(ARIA2_NEXT_ENABLE_ZSTD)
    if(ARIA2_NEXT_ZSTD_ROOT)
        find_package(zstd CONFIG QUIET
                     HINTS "${ARIA2_NEXT_ZSTD_ROOT}/lib/cmake/zstd" NO_DEFAULT_PATH)
    else()
        find_package(zstd CONFIG QUIET)
    endif()
    if(TARGET zstd::libzstd_static)
        set(ARIA2_NEXT_ZSTD_TARGET zstd::libzstd_static)
    elseif(TARGET zstd::libzstd_shared)
        set(ARIA2_NEXT_ZSTD_TARGET zstd::libzstd_shared)
    elseif(TARGET zstd::libzstd)
        set(ARIA2_NEXT_ZSTD_TARGET zstd::libzstd)
    else()
        message(FATAL_ERROR
            "ARIA2_NEXT_ENABLE_ZSTD is ON but Zstd CMake package was not found. "
            "Set ARIA2_NEXT_ZSTD_ROOT or pass -DARIA2_NEXT_ENABLE_ZSTD=OFF.")
    endif()
endif()

set(ARIA2_NEXT_EVE_FOUND OFF)
set(ARIA2_NEXT_EVE_INCLUDE_DIR "")
if(ARIA2_NEXT_ENABLE_EVE)
    if(ARIA2_NEXT_EVE_ROOT)
        find_package(eve CONFIG QUIET
                     HINTS "${ARIA2_NEXT_EVE_ROOT}/lib/eve" "${ARIA2_NEXT_EVE_ROOT}/lib/cmake/eve"
                     NO_DEFAULT_PATH)
    else()
        find_package(eve CONFIG QUIET)
    endif()
    if(TARGET eve::eve)
        get_target_property(ARIA2_NEXT_EVE_INCLUDE_DIR eve::eve INTERFACE_INCLUDE_DIRECTORIES)
        set(ARIA2_NEXT_EVE_FOUND ON)
    else()
        message(STATUS "EVE not found; using scalar StringUtil implementations")
    endif()
endif()

set(ARIA2_NEXT_NGHTTP2_TARGET "")
if(ARIA2_NEXT_ENABLE_HTTP2)
    if(ARIA2_NEXT_NGHTTP2_ROOT)
        find_package(nghttp2 CONFIG QUIET
                     HINTS "${ARIA2_NEXT_NGHTTP2_ROOT}/lib/cmake/nghttp2" NO_DEFAULT_PATH)
    else()
        find_package(nghttp2 CONFIG QUIET)
    endif()
    if(TARGET nghttp2::nghttp2_static)
        set(ARIA2_NEXT_NGHTTP2_TARGET nghttp2::nghttp2_static)
        set(ARIA2_NEXT_NGHTTP2_STATIC ON)
    elseif(TARGET nghttp2::nghttp2)
        set(ARIA2_NEXT_NGHTTP2_TARGET nghttp2::nghttp2)
        set(ARIA2_NEXT_NGHTTP2_STATIC OFF)
    else()
        message(FATAL_ERROR
            "ARIA2_NEXT_ENABLE_HTTP2 is ON but nghttp2 CMake package was not found. "
            "Set ARIA2_NEXT_NGHTTP2_ROOT or pass -DARIA2_NEXT_ENABLE_HTTP2=OFF.")
    endif()
endif()

set(ARIA2_NEXT_NGHTTP3_TARGET "")
set(ARIA2_NEXT_NGTCP2_TARGETS "")
if(ARIA2_NEXT_ENABLE_HTTP3)
    if(ARIA2_NEXT_NGHTTP3_ROOT)
        find_package(nghttp3 CONFIG QUIET
                     HINTS "${ARIA2_NEXT_NGHTTP3_ROOT}/lib/cmake/nghttp3" NO_DEFAULT_PATH)
    else()
        find_package(nghttp3 CONFIG QUIET)
    endif()
    if(TARGET nghttp3::nghttp3_static)
        set(ARIA2_NEXT_NGHTTP3_TARGET nghttp3::nghttp3_static)
        set(ARIA2_NEXT_NGHTTP3_STATIC ON)
    elseif(TARGET nghttp3::nghttp3)
        set(ARIA2_NEXT_NGHTTP3_TARGET nghttp3::nghttp3)
        set(ARIA2_NEXT_NGHTTP3_STATIC OFF)
    else()
        message(FATAL_ERROR
            "ARIA2_NEXT_ENABLE_HTTP3 is ON but nghttp3 CMake package was not found. "
            "Set ARIA2_NEXT_NGHTTP3_ROOT or pass -DARIA2_NEXT_ENABLE_HTTP3=OFF.")
    endif()

    if(ARIA2_NEXT_NGTCP2_ROOT)
        find_package(ngtcp2 CONFIG QUIET
                     HINTS "${ARIA2_NEXT_NGTCP2_ROOT}/lib/cmake/ngtcp2" NO_DEFAULT_PATH)
    else()
        find_package(ngtcp2 CONFIG QUIET)
    endif()
    if(TARGET ngtcp2::ngtcp2_static AND TARGET ngtcp2::ngtcp2_crypto_ossl_static)
        set(ARIA2_NEXT_NGTCP2_TARGETS
            ngtcp2::ngtcp2_crypto_ossl_static
            ngtcp2::ngtcp2_static)
    elseif(TARGET ngtcp2::ngtcp2 AND TARGET ngtcp2::ngtcp2_crypto_ossl)
        set(ARIA2_NEXT_NGTCP2_TARGETS
            ngtcp2::ngtcp2_crypto_ossl
            ngtcp2::ngtcp2)
    else()
        message(FATAL_ERROR
            "ARIA2_NEXT_ENABLE_HTTP3 is ON but ngtcp2 (with crypto_ossl) was not found. "
            "Set ARIA2_NEXT_NGTCP2_ROOT or pass -DARIA2_NEXT_ENABLE_HTTP3=OFF.")
    endif()
endif()

add_library(
    aria2next_core STATIC
    src/util/StringUtil.cpp
    src/util/Log.cpp
    src/segment/UriSelector.cpp
    src/core/SessionFile.cpp
    src/app/ConsoleProgress.cpp
    src/core/DownloadIoPool.cpp
    src/metalink/Metalink.cpp
    src/rpc/Dispatcher.cpp
    src/rpc/Server.cpp
    src/rpc/Xml.cpp
    src/core/DownloadEngine.cpp
    src/core/DownloadSourceValidator.cpp
    src/core/OutputReservations.cpp
    src/option/InputFileReader.cpp
    src/option/UriExpander.cpp
    src/pal/HookProcess.cpp
    src/util/AsyncFile.cpp
    src/util/Netrc.cpp
    src/util/TimeParse.cpp
    src/option/OptionTable.cpp
    src/option/OptionStore.cpp
    src/option/OptionValidator.cpp
    src/option/OptionParser.cpp
    src/core/BlockingPool.cpp
    src/core/RateLimiter.cpp
    src/segment/ByteRangeSet.cpp
    src/checksum/DigestEngine.cpp
    src/storage/SingleFileDiskAdaptor.cpp
    src/storage/WriteDiskCache.cpp
    src/storage/LegacyAria2ControlReader.cpp
    src/storage/ResumeDatabase.cpp
    src/net/CoroIoBridge.cpp
    src/net/AnyStream.cpp
    src/net/DnsResolver.cpp
    src/net/TlsContextFactory.cpp
    src/net/HandshakeSplit.cpp
    src/net/TlsStream.cpp
    src/net/ProxyTunnel.cpp
    src/net/SamClient.cpp
    src/net/UtpPacket.cpp
    src/net/UtpContext.cpp
    src/protocol/http/CookieStore.cpp
    src/protocol/http/HttpAuth.cpp
    src/protocol/http/ContentDisposition.cpp
    src/protocol/http/ContentDecoder.cpp
    src/protocol/http/GzipDecoder.cpp
    src/protocol/http/HttpClient.cpp
    $<$<BOOL:${ARIA2_NEXT_ENABLE_HTTP2}>:src/protocol/http/Http2Pool.cpp>
    $<$<BOOL:${ARIA2_NEXT_ENABLE_HTTP2}>:src/protocol/http/Http2Session.cpp>
    $<$<BOOL:${ARIA2_NEXT_ENABLE_HTTP3}>:src/protocol/http/AltSvcCache.cpp>
    $<$<BOOL:${ARIA2_NEXT_ENABLE_HTTP3}>:src/protocol/http/Http3Session.cpp>
    src/protocol/ftp/FtpReply.cpp
    src/protocol/ftp/FtpClient.cpp
    src/protocol/sftp/SftpClient.cpp
    src/segment/HttpSegmentGate.cpp
    src/segment/SegmentScheduler.cpp
    src/segment/SegmentWorker.cpp
    src/core/StreamDownloadTask.cpp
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

if(ARIA2_NEXT_ENABLE_BROTLI)
    target_include_directories(aria2next_core PRIVATE "${ARIA2_NEXT_BROTLI_INCLUDE_DIR}")
    target_link_libraries(aria2next_core PRIVATE
        "${ARIA2_NEXT_BROTLIDEC_LIBRARY}"
        "${ARIA2_NEXT_BROTLICOMMON_LIBRARY}")
    target_compile_definitions(aria2next_core PUBLIC ARIA2_NEXT_HAVE_BROTLI=1)
endif()

if(ARIA2_NEXT_ENABLE_ZSTD)
    target_link_libraries(aria2next_core PRIVATE ${ARIA2_NEXT_ZSTD_TARGET})
    target_compile_definitions(aria2next_core PUBLIC ARIA2_NEXT_HAVE_ZSTD=1)
endif()

if(ARIA2_NEXT_EVE_FOUND)
    target_include_directories(aria2next_core SYSTEM PRIVATE ${ARIA2_NEXT_EVE_INCLUDE_DIR})
    target_compile_definitions(aria2next_core PRIVATE ARIA2_NEXT_HAVE_EVE=1)
endif()

if(ARIA2_NEXT_ENABLE_HTTP2)
    target_link_libraries(aria2next_core PRIVATE ${ARIA2_NEXT_NGHTTP2_TARGET})
    target_compile_definitions(aria2next_core PUBLIC ARIA2_NEXT_HAVE_HTTP2=1)
    if(ARIA2_NEXT_NGHTTP2_STATIC)
        target_compile_definitions(aria2next_core PRIVATE NGHTTP2_STATICLIB)
    endif()
endif()

if(ARIA2_NEXT_ENABLE_HTTP3)
    target_link_libraries(aria2next_core PRIVATE
        ${ARIA2_NEXT_NGHTTP3_TARGET}
        ${ARIA2_NEXT_NGTCP2_TARGETS})
    target_compile_definitions(aria2next_core PUBLIC ARIA2_NEXT_HAVE_HTTP3=1)
    if(ARIA2_NEXT_NGHTTP3_STATIC)
        target_compile_definitions(aria2next_core PRIVATE NGHTTP3_STATICLIB)
    endif()
endif()

if(ARIA2_NEXT_ENABLE_BT)
    # Native bencode, torrent, and magnet parsers have zero libtorrent dependency.
    add_library(aria2next_tracker_reply STATIC
        src/protocol/bt/native/Bencode.cpp
        src/protocol/bt/native/TorrentInfo.cpp
        src/protocol/bt/native/MagnetUri.cpp
        src/protocol/bt/native/TrackerReply.cpp
        src/protocol/bt/native/PeerExtensions.cpp
        src/protocol/bt/native/PeerExchange.cpp
        src/protocol/bt/native/HolePunch.cpp
        src/protocol/bt/native/IpFilter.cpp
        src/protocol/bt/native/PeerPriority.cpp
        src/protocol/bt/native/DhtProtocol.cpp
        src/protocol/bt/native/MetadataProtocol.cpp
        src/protocol/bt/native/V2Payload.cpp
        src/protocol/bt/native/V2Metadata.cpp
    )
    target_include_directories(aria2next_tracker_reply PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src")
    target_link_libraries(aria2next_tracker_reply PRIVATE Boost::headers OpenSSL::Crypto)

    # Keep libtorrent's Asio and OpenSSL definitions out of the download engine.
    add_library(aria2next_bt STATIC
                src/protocol/bt/TorrentMetadata.cpp
                src/protocol/bt/BtSessionCommon.cpp)
    target_include_directories(aria2next_bt PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src")
    target_link_libraries(aria2next_bt PRIVATE Boost::headers aria2next_tracker_reply)
    if(ARIA2_NEXT_ENABLE_BT_LIBTORRENT)
        if(POLICY CMP0167)
            cmake_policy(SET CMP0167 NEW)
        endif()
        find_package(LibtorrentRasterbar 2.1 CONFIG REQUIRED)
        target_sources(aria2next_bt PRIVATE src/protocol/bt/BtSession.cpp)
        target_link_libraries(aria2next_bt PRIVATE LibtorrentRasterbar::torrent-rasterbar)
        target_compile_definitions(aria2next_core PRIVATE ARIA2_NEXT_ENABLE_BT_LIBTORRENT=1)
    else()
        target_sources(aria2next_bt PRIVATE src/protocol/bt/BtSessionNative.cpp)
    endif()
    # Static WebTorrent builds embed Boost.JSON. Resolve them before Boost::json.
    target_link_libraries(aria2next_core PRIVATE aria2next_bt)
    target_sources(aria2next_core PRIVATE
        src/core/BtCheckpoint.cpp
        src/protocol/bt/native/PeerProtocol.cpp
        src/protocol/bt/native/PeerCrypto.cpp
        src/protocol/bt/native/V2PeerProtocol.cpp
        src/protocol/bt/native/V2HashResponder.cpp
        src/protocol/bt/native/PeerWire.cpp
        src/protocol/bt/native/SingleFileDownload.cpp
    )
    target_sources(aria2next_core PRIVATE
        src/core/NativeBt.cpp
        src/protocol/bt/upnp/Gateway.cpp
        src/protocol/bt/upnp/Protocol.cpp
        src/protocol/bt/upnp/PortMap.cpp
        src/protocol/bt/upnp/Client.cpp
        src/protocol/bt/upnp/Service.cpp
        src/protocol/bt/native/MultiFileDisk.cpp
        src/protocol/bt/native/BudgetSlot.cpp
        src/protocol/bt/native/MetadataDownload.cpp
        src/protocol/bt/native/MetadataSession.cpp
        src/protocol/bt/native/G2Scheduler.cpp
        src/protocol/bt/native/BtHttpConnection.cpp
        src/protocol/bt/native/HttpTracker.cpp
        src/protocol/bt/native/WebSeed.cpp
        src/protocol/bt/native/TrackerSession.cpp
        src/protocol/bt/native/UdpTracker.cpp
        src/protocol/bt/native/DhtRpc.cpp
        src/protocol/bt/native/DhtRoutingTable.cpp
        src/protocol/bt/native/DhtLookup.cpp
        src/protocol/bt/native/DhtResponder.cpp
        src/protocol/bt/native/DhtRoutingFile.cpp
        src/protocol/bt/native/DhtSession.cpp
        src/protocol/bt/native/NativeDht.cpp
        src/protocol/bt/native/LpdProtocol.cpp
        src/protocol/bt/native/LpdSession.cpp
        src/protocol/bt/native/NativeLpd.cpp
        src/protocol/bt/native/PieceWindow.cpp
        src/protocol/bt/native/VerifiedPieces.cpp
        src/protocol/bt/native/SeedListener.cpp
        src/protocol/bt/native/SeedPeer.cpp
        src/protocol/bt/native/SeedSession.cpp
        src/protocol/bt/native/SeedSource.cpp
        src/protocol/bt/native/ContentTrackers.cpp
        src/protocol/bt/native/SwarmDownload.cpp
        src/protocol/bt/native/TorrentCreator.cpp
    )
    target_link_libraries(aria2next_core PRIVATE aria2next_tracker_reply
                          $<$<PLATFORM_ID:Windows>:iphlpapi>)
    set_property(SOURCE src/app/Main.cpp src/option/OptionParser.cpp
                 src/option/OptionTable.cpp src/core/DownloadEngine.cpp
                 src/core/StreamDownloadTask.cpp src/rpc/Dispatcher.cpp APPEND
                 PROPERTY COMPILE_DEFINITIONS ARIA2_NEXT_ENABLE_BT=1)
endif()

target_link_libraries(
    aria2next_core
    PUBLIC
        Boost::headers
        Boost::cobalt
        Boost::cobalt_io
        Boost::cobalt_io_ssl
        Boost::url
        Boost::json
        spdlog::spdlog
        msft_proxy4::proxy
        LibXml2::LibXml2
        OpenSSL::SSL
        OpenSSL::Crypto
        libssh2::libssh2
        ${ARIA2_NEXT_CARES_TARGET}
        ${ARIA2_NEXT_ZLIB_TARGET}
        $<$<TARGET_EXISTS:SQLite3::SQLite3>:SQLite3::SQLite3>
        $<$<NOT:$<TARGET_EXISTS:SQLite3::SQLite3>>:SQLite::SQLite3>
        $<$<TARGET_EXISTS:ICU::uc>:ICU::uc>
        $<$<TARGET_EXISTS:ICU::i18n>:ICU::i18n>
        $<$<TARGET_EXISTS:ICU::data>:ICU::data>
        $<$<PLATFORM_ID:Windows>:shell32 ws2_32 crypt32>
)

add_executable(aria2-next src/app/Main.cpp)
target_link_libraries(aria2-next PRIVATE aria2next_core)

if(ARIA2_NEXT_ENABLE_WEBUI)
    set(_aria2_webui_data_dir "${CMAKE_CURRENT_SOURCE_DIR}/data/ui")
    if(EXISTS "${_aria2_webui_data_dir}/index.html")
        add_executable(aria2_next_gen_embed tools/gen-embed/GenEmbed.cpp)
        target_link_libraries(aria2_next_gen_embed PRIVATE OpenSSL::Crypto)

        set(_aria2_embed_dir "${CMAKE_CURRENT_BINARY_DIR}/generated")
        set(_aria2_embed_cpp "${_aria2_embed_dir}/EmbedData.cpp")
        set(_aria2_embed_hpp "${_aria2_embed_dir}/EmbedData.hpp")
        file(GLOB_RECURSE _aria2_webui_assets CONFIGURE_DEPENDS "${_aria2_webui_data_dir}/*")

        add_custom_command(
            OUTPUT "${_aria2_embed_cpp}" "${_aria2_embed_hpp}"
            COMMAND aria2_next_gen_embed
                    --base-path "${_aria2_webui_data_dir}"
                    --url-prefix "/ui"
                    --output "${_aria2_embed_cpp}"
            DEPENDS aria2_next_gen_embed ${_aria2_webui_assets}
            COMMENT "Embedding WebUI assets from data/ui"
            VERBATIM
        )
        target_sources(aria2next_core PRIVATE "${_aria2_embed_cpp}")
        target_include_directories(aria2next_core PRIVATE "${_aria2_embed_dir}")
        target_compile_definitions(aria2next_core PUBLIC ARIA2_NEXT_ENABLE_WEBUI=1)
        if(ARIA2_NEXT_ENABLE_WEBUI_DIR AND NOT ARIA2_NEXT_RELEASE_BUILD)
            target_compile_definitions(aria2next_core PUBLIC ARIA2_NEXT_ENABLE_WEBUI_DIR=1)
        endif()
    else()
        message(WARNING "ARIA2_NEXT_ENABLE_WEBUI is ON but data/ui/index.html is missing; WebUI disabled.")
    endif()
endif()

if(WIN32 AND ARIA2_NEXT_ENABLE_DESKTOP_GUI)
    find_path(WEBVIEW2_INCLUDE_DIR WebView2.h
              HINTS "${ARIA2_NEXT_WEBVIEW2_ROOT}/build/native/include")
    find_library(WEBVIEW2_LOADER_STATIC WebView2LoaderStatic
                 HINTS "${ARIA2_NEXT_WEBVIEW2_ROOT}/build/native/x64")
    if(WEBVIEW2_INCLUDE_DIR AND WEBVIEW2_LOADER_STATIC)
        add_executable(aria2-next-gui WIN32 tools/desktop-win/Main.cpp)
        target_include_directories(aria2-next-gui PRIVATE "${WEBVIEW2_INCLUDE_DIR}")
        target_link_libraries(aria2-next-gui PRIVATE
            "${WEBVIEW2_LOADER_STATIC}"
            user32 shell32 ole32 oleaut32 advapi32 dwmapi shlwapi version bcrypt winhttp ws2_32)
        install(TARGETS aria2-next-gui RUNTIME DESTINATION "${CMAKE_INSTALL_BINDIR}" COMPONENT Runtime)
    else()
        message(WARNING "WebView2 SDK not found; set ARIA2_NEXT_WEBVIEW2_ROOT to build aria2-next-gui.")
    endif()
endif()

set(ARIA2_NEXT_EXTRA_RUNTIME_DLLS "")
if(WIN32 AND DEFINED OPENSSL_INCLUDE_DIR AND NOT OPENSSL_USE_STATIC_LIBS)
    get_filename_component(_aria2_openssl_root "${OPENSSL_INCLUDE_DIR}" DIRECTORY)
    file(GLOB ARIA2_NEXT_EXTRA_RUNTIME_DLLS "${_aria2_openssl_root}/bin/libcrypto*.dll" "${_aria2_openssl_root}/bin/libssl*.dll")
endif()

install(
    TARGETS aria2-next
    RUNTIME DESTINATION "${CMAKE_INSTALL_BINDIR}"
    COMPONENT Runtime
)

if(WIN32)
    if(ARIA2_NEXT_EXTRA_RUNTIME_DLLS)
        add_custom_command(
            TARGET aria2-next
            POST_BUILD
            COMMAND ${CMAKE_COMMAND} -E copy_if_different
                    ${ARIA2_NEXT_EXTRA_RUNTIME_DLLS}
                    $<TARGET_FILE_DIR:aria2-next>
            COMMAND_EXPAND_LISTS
        )
        install(
            FILES ${ARIA2_NEXT_EXTRA_RUNTIME_DLLS}
            DESTINATION "${CMAKE_INSTALL_BINDIR}"
            COMPONENT Runtime
        )
    endif()
    install(
        FILES $<TARGET_RUNTIME_DLLS:aria2-next>
        DESTINATION "${CMAKE_INSTALL_BINDIR}"
        COMPONENT Runtime
    )
endif()

install(
    FILES LICENSE
    DESTINATION "${CMAKE_INSTALL_DATAROOTDIR}/licenses/${PROJECT_NAME}"
    COMPONENT Runtime
)

if(BUILD_TESTING)
    find_package(Boost 1.93 CONFIG REQUIRED COMPONENTS unit_test_framework)

    function(aria2_next_add_test target_name source_file)
        add_executable(${target_name} ${source_file})
        set(test_libraries aria2next_core)
        if(ARGC GREATER 2)
            set(test_libraries ${ARGN})
        endif()
        target_link_libraries(
            ${target_name}
            PRIVATE
                ${test_libraries}
                Boost::unit_test_framework
        )
        add_test(NAME ${target_name} COMMAND ${target_name})
        if(WIN32)
            if(ARIA2_NEXT_EXTRA_RUNTIME_DLLS)
                add_custom_command(
                    TARGET ${target_name}
                    POST_BUILD
                    COMMAND ${CMAKE_COMMAND} -E copy_if_different
                            ${ARIA2_NEXT_EXTRA_RUNTIME_DLLS}
                            $<TARGET_FILE_DIR:${target_name}>
                    COMMAND_EXPAND_LISTS
                )
            endif()
            add_custom_command(
                TARGET ${target_name}
                POST_BUILD
                COMMAND
                    ${CMAKE_COMMAND} -E
                    $<IF:$<BOOL:$<TARGET_RUNTIME_DLLS:${target_name}>>,copy_if_different,true>
                    $<TARGET_RUNTIME_DLLS:${target_name}>
                    $<$<BOOL:$<TARGET_RUNTIME_DLLS:${target_name}>>:$<TARGET_FILE_DIR:${target_name}>>
                COMMAND_EXPAND_LISTS
            )
        endif()
    endfunction()

    if(ARIA2_NEXT_ENABLE_BT)
        aria2_next_add_test(aria2_next_bt_v2_payload_tests tests/BtV2PayloadTest.cpp)
        set_tests_properties(aria2_next_bt_v2_payload_tests PROPERTIES TIMEOUT 30)
        aria2_next_add_test(aria2_next_bt_v2_hash_responder_tests tests/BtV2HashResponderTest.cpp)
        set_tests_properties(aria2_next_bt_v2_hash_responder_tests PROPERTIES TIMEOUT 30)
        aria2_next_add_test(aria2_next_bt_v2_peer_tests tests/BtV2PeerTest.cpp)
        set_tests_properties(aria2_next_bt_v2_peer_tests PROPERTIES TIMEOUT 30)
        aria2_next_add_test(aria2_next_bt_peer_wire_tests tests/BtPeerWireTest.cpp)
        set_tests_properties(aria2_next_bt_peer_wire_tests PROPERTIES TIMEOUT 30)
        aria2_next_add_test(aria2_next_bt_pex_tests tests/BtPexTest.cpp)
        set_tests_properties(aria2_next_bt_pex_tests PROPERTIES TIMEOUT 30)
        aria2_next_add_test(aria2_next_bt_web_seed_tests tests/BtWebSeedTest.cpp)
        set_tests_properties(aria2_next_bt_web_seed_tests PROPERTIES TIMEOUT 30)
        aria2_next_add_test(aria2_next_bt_lpd_tests tests/BtLpdTest.cpp)
        set_tests_properties(aria2_next_bt_lpd_tests PROPERTIES TIMEOUT 30)
        aria2_next_add_test(aria2_next_bt_dht_rpc_tests tests/BtDhtRpcTest.cpp)
        set_tests_properties(aria2_next_bt_dht_rpc_tests PROPERTIES TIMEOUT 30)
        aria2_next_add_test(aria2_next_bt_dht_lookup_tests tests/BtDhtLookupTest.cpp)
        set_tests_properties(aria2_next_bt_dht_lookup_tests PROPERTIES TIMEOUT 30)
        aria2_next_add_test(aria2_next_bt_dht_session_tests tests/BtDhtSessionTest.cpp)
        set_tests_properties(aria2_next_bt_dht_session_tests PROPERTIES TIMEOUT 40)
        aria2_next_add_test(aria2_next_bt_metadata_download_tests tests/BtMetadataDownloadTest.cpp)
        set_tests_properties(aria2_next_bt_metadata_download_tests PROPERTIES TIMEOUT 30)
        aria2_next_add_test(aria2_next_bt_single_file_tests tests/BtSingleFileTest.cpp)
        set_tests_properties(aria2_next_bt_single_file_tests PROPERTIES TIMEOUT 30)
        aria2_next_add_test(aria2_next_bt_swarm_tests tests/BtSwarmTest.cpp)
        set_tests_properties(aria2_next_bt_swarm_tests PROPERTIES TIMEOUT 30)
        aria2_next_add_test(aria2_next_bt_seed_tests tests/BtSeedTest.cpp)
        set_tests_properties(aria2_next_bt_seed_tests PROPERTIES TIMEOUT 30)
        aria2_next_add_test(aria2_next_port_map_tests tests/PortMapTest.cpp)
        set_tests_properties(aria2_next_port_map_tests PROPERTIES TIMEOUT 30)
        aria2_next_add_test(aria2_next_bt_scheduling_tests tests/BtSchedulingTest.cpp)
        set_tests_properties(aria2_next_bt_scheduling_tests PROPERTIES TIMEOUT 30)
        aria2_next_add_test(aria2_next_seed_pressure_tests tests/SeedPressureTest.cpp)
        set_tests_properties(aria2_next_seed_pressure_tests PROPERTIES TIMEOUT 30)
        aria2_next_add_test(aria2_next_holepunch_tests tests/HolePunchTest.cpp)
        set_tests_properties(aria2_next_holepunch_tests PROPERTIES TIMEOUT 30)
        aria2_next_add_test(aria2_next_sam_tests tests/SamTest.cpp)
        set_tests_properties(aria2_next_sam_tests PROPERTIES TIMEOUT 30)
        aria2_next_add_test(aria2_next_bt_ext_v2_tests tests/BtExtensionsV2Test.cpp)
        set_tests_properties(aria2_next_bt_ext_v2_tests PROPERTIES TIMEOUT 30)
        if(ARIA2_NEXT_ENABLE_BT_LIBTORRENT)
            # Exercise the allocator boundary with the same build flags as the BT target.
            aria2_next_add_test(aria2_next_bt_disk_buffer_tests tests/BtDiskBufferTest.cpp
                                LibtorrentRasterbar::torrent-rasterbar)
            add_library(aria2_next_bt_utp_lt_fixture STATIC tests/BtUtpLibtorrentFixture.cpp)
            target_link_libraries(aria2_next_bt_utp_lt_fixture
                                  PRIVATE LibtorrentRasterbar::torrent-rasterbar)
            aria2_next_add_test(aria2_next_bt_utp_interop_tests tests/BtUtpInteropTest.cpp
                                aria2next_core aria2_next_bt_utp_lt_fixture)
            set_tests_properties(aria2_next_bt_utp_interop_tests PROPERTIES TIMEOUT 60)
        endif()
    endif()

    find_package(Python3 QUIET COMPONENTS Interpreter)
    if(Python3_Interpreter_FOUND)
        add_test(NAME aria2_next_torrent_tests COMMAND Python3::Interpreter
                 "${CMAKE_CURRENT_SOURCE_DIR}/tests/TorrentTest.py" $<TARGET_FILE:aria2-next>
                 $<BOOL:${ARIA2_NEXT_ENABLE_BT}>)
        if(ARIA2_NEXT_ENABLE_BT)
            add_test(NAME aria2_next_bt_hybrid_dht_tests COMMAND Python3::Interpreter -B
                     "${CMAKE_CURRENT_SOURCE_DIR}/tests/BtHybridDhtTest.py"
                     $<TARGET_FILE:aria2-next> local)
            set_tests_properties(aria2_next_bt_hybrid_dht_tests PROPERTIES TIMEOUT 150)
            add_test(NAME aria2_next_bt_hybrid_tracker_tests COMMAND Python3::Interpreter -B
                     "${CMAKE_CURRENT_SOURCE_DIR}/tests/BtHybridTrackerTest.py"
                     $<TARGET_FILE:aria2-next> local)
            set_tests_properties(aria2_next_bt_hybrid_tracker_tests PROPERTIES TIMEOUT 150)
            add_test(NAME aria2_next_bt_metadata_download_peer_tests COMMAND Python3::Interpreter -B
                     "${CMAKE_CURRENT_SOURCE_DIR}/tests/BtMetadataDownloadTest.py"
                     $<TARGET_FILE:aria2_next_bt_metadata_download_tests> local)
            set_tests_properties(aria2_next_bt_metadata_download_peer_tests PROPERTIES TIMEOUT 120)
            add_test(NAME aria2_next_bt_single_file_peer_tests COMMAND Python3::Interpreter -B
                     "${CMAKE_CURRENT_SOURCE_DIR}/tests/BtSingleFileTest.py"
                     $<TARGET_FILE:aria2_next_bt_single_file_tests> local)
            set_tests_properties(aria2_next_bt_single_file_peer_tests PROPERTIES TIMEOUT 120)
            add_test(NAME aria2_next_bt_lpd_peer_tests COMMAND Python3::Interpreter -B
                     "${CMAKE_CURRENT_SOURCE_DIR}/tests/BtLpdTest.py"
                     $<TARGET_FILE:aria2_next_bt_lpd_tests>)
            set_tests_properties(aria2_next_bt_lpd_peer_tests PROPERTIES TIMEOUT 40)
            add_test(NAME aria2_next_bt_dht_lookup_peer_tests COMMAND Python3::Interpreter -B
                     "${CMAKE_CURRENT_SOURCE_DIR}/tests/BtDhtLookupTest.py"
                     $<TARGET_FILE:aria2_next_bt_dht_lookup_tests> local)
            set_tests_properties(aria2_next_bt_dht_lookup_peer_tests PROPERTIES TIMEOUT 60)
            add_test(NAME aria2_next_bt_lpd_backend_tests COMMAND Python3::Interpreter -B
                     "${CMAKE_CURRENT_SOURCE_DIR}/tests/BtLpdBackendTest.py"
                     $<TARGET_FILE:aria2-next> local)
            add_test(NAME aria2_next_bt_hybrid_lpd_tests COMMAND Python3::Interpreter -B
                     "${CMAKE_CURRENT_SOURCE_DIR}/tests/BtHybridLpdTest.py"
                     $<TARGET_FILE:aria2-next> local)
            set_tests_properties(aria2_next_bt_lpd_backend_tests aria2_next_bt_hybrid_lpd_tests
                                 PROPERTIES TIMEOUT 100 RESOURCE_LOCK bt_lpd_6771)
            add_test(NAME aria2_next_bt_dht_backend_tests COMMAND Python3::Interpreter -B
                     "${CMAKE_CURRENT_SOURCE_DIR}/tests/BtDhtBackendTest.py"
                     $<TARGET_FILE:aria2-next> local)
            set_tests_properties(aria2_next_bt_dht_backend_tests PROPERTIES TIMEOUT 100)
            add_test(NAME aria2_next_bt_dht_metadata_tests COMMAND Python3::Interpreter -B
                     "${CMAKE_CURRENT_SOURCE_DIR}/tests/BtDhtMetadataTest.py"
                     $<TARGET_FILE:aria2-next> local)
            set_tests_properties(aria2_next_bt_dht_metadata_tests PROPERTIES TIMEOUT 120)
            add_test(NAME aria2_next_bt_dht_rediscovery_tests COMMAND Python3::Interpreter -B
                     "${CMAKE_CURRENT_SOURCE_DIR}/tests/BtDhtBackendTest.py"
                     $<TARGET_FILE:aria2-next> local rediscovery)
            set_tests_properties(aria2_next_bt_dht_rediscovery_tests PROPERTIES TIMEOUT 100)
            add_test(NAME aria2_next_bt_dht_bootstrap_tests COMMAND Python3::Interpreter -B
                     "${CMAKE_CURRENT_SOURCE_DIR}/tests/BtDhtBackendTest.py"
                     $<TARGET_FILE:aria2-next> local bootstrap)
            set_tests_properties(aria2_next_bt_dht_bootstrap_tests PROPERTIES TIMEOUT 100)
            find_program(ARIA2_NEXT_REFERENCE_ARIA2 NAMES aria2c)
            add_test(NAME aria2_next_bt_web_seed_peer_tests COMMAND Python3::Interpreter -B
                     "${CMAKE_CURRENT_SOURCE_DIR}/tests/BtWebSeedTest.py"
                     $<TARGET_FILE:aria2_next_bt_web_seed_tests>
                     "$<IF:$<BOOL:${ARIA2_NEXT_REFERENCE_ARIA2}>,${ARIA2_NEXT_REFERENCE_ARIA2},local>")
            set_tests_properties(aria2_next_bt_web_seed_peer_tests PROPERTIES TIMEOUT 100 SKIP_RETURN_CODE 77)
            add_test(NAME aria2_next_bt_web_seed_mixed_tests COMMAND Python3::Interpreter -B
                     "${CMAKE_CURRENT_SOURCE_DIR}/tests/BtWebSeedMixedTest.py"
                     $<TARGET_FILE:aria2-next>
                     "$<IF:$<BOOL:${ARIA2_NEXT_REFERENCE_ARIA2}>,${ARIA2_NEXT_REFERENCE_ARIA2},local>")
            set_tests_properties(aria2_next_bt_web_seed_mixed_tests PROPERTIES TIMEOUT 120 SKIP_RETURN_CODE 77)
            add_test(NAME aria2_next_bt_metadata_upload_tests COMMAND Python3::Interpreter -B
                     "${CMAKE_CURRENT_SOURCE_DIR}/tests/BtMetadataUploadTest.py" $<TARGET_FILE:aria2-next>
                     "$<IF:$<BOOL:${ARIA2_NEXT_REFERENCE_ARIA2}>,${ARIA2_NEXT_REFERENCE_ARIA2},local>"
                     $<TARGET_FILE:aria2_next_bt_metadata_download_tests>)
            set_tests_properties(aria2_next_bt_metadata_upload_tests PROPERTIES TIMEOUT 120)
            add_test(NAME aria2_next_bt_metadata_session_tests COMMAND Python3::Interpreter -B
                     "${CMAKE_CURRENT_SOURCE_DIR}/tests/BtMetadataSessionTest.py" $<TARGET_FILE:aria2-next>
                     "$<IF:$<BOOL:${ARIA2_NEXT_REFERENCE_ARIA2}>,${ARIA2_NEXT_REFERENCE_ARIA2},local>")
            set_tests_properties(aria2_next_bt_metadata_session_tests PROPERTIES TIMEOUT 120)
            add_test(NAME aria2_next_bt_pex_peer_tests COMMAND Python3::Interpreter -B
                     "${CMAKE_CURRENT_SOURCE_DIR}/tests/BtPexTest.py" $<TARGET_FILE:aria2-next>
                     "$<IF:$<BOOL:${ARIA2_NEXT_REFERENCE_ARIA2}>,${ARIA2_NEXT_REFERENCE_ARIA2},local>")
            set_tests_properties(aria2_next_bt_pex_peer_tests PROPERTIES TIMEOUT 180)
            add_test(NAME aria2_next_bt_hybrid_pex_tests COMMAND Python3::Interpreter -B
                     "${CMAKE_CURRENT_SOURCE_DIR}/tests/BtHybridPexTest.py"
                     $<TARGET_FILE:aria2-next> local)
            set_tests_properties(aria2_next_bt_hybrid_pex_tests PROPERTIES TIMEOUT 100)
            add_test(NAME aria2_next_bt_https_tracker_tests COMMAND Python3::Interpreter -B
                     "${CMAKE_CURRENT_SOURCE_DIR}/tests/BtHttpsTrackerTest.py" $<TARGET_FILE:aria2-next> local)
            set_tests_properties(aria2_next_bt_https_tracker_tests PROPERTIES TIMEOUT 90 SKIP_RETURN_CODE 77)
            add_test(NAME aria2_next_bt_udp_tracker_tests COMMAND Python3::Interpreter -B
                     "${CMAKE_CURRENT_SOURCE_DIR}/tests/BtUdpTrackerTest.py" $<TARGET_FILE:aria2-next> local)
            set_tests_properties(aria2_next_bt_udp_tracker_tests PROPERTIES TIMEOUT 150)
            add_test(NAME aria2_next_bt_mixed_tracker_tests COMMAND Python3::Interpreter -B
                     "${CMAKE_CURRENT_SOURCE_DIR}/tests/BtMixedTrackerTest.py" $<TARGET_FILE:aria2-next> local)
            set_tests_properties(aria2_next_bt_mixed_tracker_tests PROPERTIES TIMEOUT 120)
            add_test(NAME aria2_next_bt_swarm_peer_tests COMMAND Python3::Interpreter -B
                     "${CMAKE_CURRENT_SOURCE_DIR}/tests/BtSwarmTest.py"
                     $<TARGET_FILE:aria2_next_bt_swarm_tests> local)
            set_tests_properties(aria2_next_bt_swarm_peer_tests PROPERTIES TIMEOUT 120)
            add_test(NAME aria2_next_bt_seed_peer_tests COMMAND Python3::Interpreter -B
                     "${CMAKE_CURRENT_SOURCE_DIR}/tests/BtSeedTest.py"
                     $<TARGET_FILE:aria2_next_bt_seed_tests> local)
            set_tests_properties(aria2_next_bt_seed_peer_tests PROPERTIES TIMEOUT 90)
            if(ARIA2_NEXT_ENABLE_BT_LIBTORRENT)
                add_test(NAME aria2_next_bt_hybrid_metadata_tests COMMAND Python3::Interpreter -B
                         "${CMAKE_CURRENT_SOURCE_DIR}/tests/BtHybridMetadataTest.py"
                         $<TARGET_FILE:aria2-next> local)
                set_tests_properties(aria2_next_bt_hybrid_metadata_tests PROPERTIES TIMEOUT 150)
                add_test(NAME aria2_next_bt_v2_compatibility_tests COMMAND Python3::Interpreter -B
                         "${CMAKE_CURRENT_SOURCE_DIR}/tests/BtV2CompatibilityTest.py"
                         $<TARGET_FILE:aria2-next> local)
                set_tests_properties(aria2_next_bt_v2_compatibility_tests PROPERTIES TIMEOUT 180)
                add_test(NAME aria2_next_bt_v2_metadata_tests COMMAND Python3::Interpreter -B
                         "${CMAKE_CURRENT_SOURCE_DIR}/tests/BtV2MetadataTest.py"
                         $<TARGET_FILE:aria2-next> local)
                set_tests_properties(aria2_next_bt_v2_metadata_tests PROPERTIES TIMEOUT 150)
                add_test(NAME aria2_next_bt_v2_web_seed_tests COMMAND Python3::Interpreter -B
                         "${CMAKE_CURRENT_SOURCE_DIR}/tests/BtV2WebSeedTest.py"
                         $<TARGET_FILE:aria2-next> local)
                set_tests_properties(aria2_next_bt_v2_web_seed_tests PROPERTIES TIMEOUT 120)
                add_test(NAME aria2_next_bt_v2_backend_tests COMMAND Python3::Interpreter -B
                         "${CMAKE_CURRENT_SOURCE_DIR}/tests/BtV2BackendTest.py"
                         $<TARGET_FILE:aria2-next> local)
                set_tests_properties(aria2_next_bt_v2_backend_tests PROPERTIES TIMEOUT 120)
                add_test(NAME aria2_next_bt_v2_swarm_tests COMMAND Python3::Interpreter -B
                         "${CMAKE_CURRENT_SOURCE_DIR}/tests/BtV2SwarmTest.py"
                         $<TARGET_FILE:aria2-next> local)
                set_tests_properties(aria2_next_bt_v2_swarm_tests PROPERTIES TIMEOUT 120)
                add_test(NAME aria2_next_bt_v2_seed_tests COMMAND Python3::Interpreter -B
                         "${CMAKE_CURRENT_SOURCE_DIR}/tests/BtV2SeedTest.py"
                         $<TARGET_FILE:aria2-next> local)
                set_tests_properties(aria2_next_bt_v2_seed_tests PROPERTIES TIMEOUT 120)
                add_test(NAME aria2_next_bt_v2_hash_loopback_tests COMMAND Python3::Interpreter -B
                         "${CMAKE_CURRENT_SOURCE_DIR}/tests/BtV2HashResponderTest.py"
                         $<TARGET_FILE:aria2_next_bt_v2_hash_responder_tests> $<TARGET_FILE:aria2-next>)
                set_tests_properties(aria2_next_bt_v2_hash_loopback_tests PROPERTIES TIMEOUT 120)
                add_test(NAME aria2_next_bt_v2_peer_loopback_tests COMMAND Python3::Interpreter -B
                         "${CMAKE_CURRENT_SOURCE_DIR}/tests/BtV2PeerTest.py"
                         $<TARGET_FILE:aria2_next_bt_v2_peer_tests> $<TARGET_FILE:aria2-next>)
                set_tests_properties(aria2_next_bt_v2_peer_loopback_tests PROPERTIES TIMEOUT 90)
                add_test(NAME aria2_next_bt_v2_fixture_tests COMMAND Python3::Interpreter -B
                         "${CMAKE_CURRENT_SOURCE_DIR}/tests/BtV2PayloadTest.py"
                         $<TARGET_FILE:aria2_next_bt_v2_payload_tests> $<TARGET_FILE:aria2-next>)
                set_tests_properties(aria2_next_bt_v2_fixture_tests PROPERTIES TIMEOUT 90)
                add_test(NAME aria2_next_bt_web_seed_backend_tests COMMAND Python3::Interpreter -B
                         "${CMAKE_CURRENT_SOURCE_DIR}/tests/BtWebSeedBackendTest.py"
                         $<TARGET_FILE:aria2-next>
                         "$<IF:$<BOOL:${ARIA2_NEXT_REFERENCE_ARIA2}>,${ARIA2_NEXT_REFERENCE_ARIA2},local>")
                set_tests_properties(aria2_next_bt_web_seed_backend_tests PROPERTIES TIMEOUT 120 SKIP_RETURN_CODE 77)
                add_test(NAME aria2_next_bt_web_seed_multi_tests COMMAND Python3::Interpreter -B
                         "${CMAKE_CURRENT_SOURCE_DIR}/tests/BtWebSeedMultiTest.py"
                         $<TARGET_FILE:aria2-next>
                         "$<IF:$<BOOL:${ARIA2_NEXT_REFERENCE_ARIA2}>,${ARIA2_NEXT_REFERENCE_ARIA2},local>")
                set_tests_properties(aria2_next_bt_web_seed_multi_tests PROPERTIES TIMEOUT 120 SKIP_RETURN_CODE 77)
                add_executable(aria2_next_bt_upnp_fixture src/app/Main.cpp tests/BtUpnpGateway.cpp)
                target_link_libraries(aria2_next_bt_upnp_fixture PRIVATE aria2next_core)
                add_test(NAME aria2_next_bt_upnp_tests COMMAND Python3::Interpreter -B
                         "${CMAKE_CURRENT_SOURCE_DIR}/tests/BtUpnpTest.py"
                         $<TARGET_FILE:aria2_next_bt_upnp_fixture> $<TARGET_FILE:aria2-next>)
                set_tests_properties(aria2_next_bt_upnp_tests PROPERTIES TIMEOUT 120)
                add_test(NAME aria2_next_bt_hybrid_tests COMMAND Python3::Interpreter -B
                         "${CMAKE_CURRENT_SOURCE_DIR}/tests/BtHybridTest.py"
                         $<TARGET_FILE:aria2-next>
                         "$<IF:$<BOOL:${ARIA2_NEXT_REFERENCE_ARIA2}>,${ARIA2_NEXT_REFERENCE_ARIA2},local>")
                set_tests_properties(aria2_next_bt_hybrid_tests PROPERTIES TIMEOUT 120)
                add_test(NAME aria2_next_bt_backend_tests COMMAND Python3::Interpreter -B
                         "${CMAKE_CURRENT_SOURCE_DIR}/tests/BtBackendTest.py" $<TARGET_FILE:aria2-next>
                         "$<IF:$<BOOL:${ARIA2_NEXT_REFERENCE_ARIA2}>,${ARIA2_NEXT_REFERENCE_ARIA2},local>")
                set_tests_properties(aria2_next_bt_backend_tests PROPERTIES TIMEOUT 150)
                add_test(NAME aria2_next_bt_metadata_tests COMMAND Python3::Interpreter -B
                         "${CMAKE_CURRENT_SOURCE_DIR}/tests/BtMetadataTest.py" $<TARGET_FILE:aria2-next>
                         "$<IF:$<BOOL:${ARIA2_NEXT_REFERENCE_ARIA2}>,${ARIA2_NEXT_REFERENCE_ARIA2},local>")
                set_tests_properties(aria2_next_bt_metadata_tests PROPERTIES TIMEOUT 120)
                add_test(NAME aria2_next_bt_exchange_tests COMMAND Python3::Interpreter -B
                         "${CMAKE_CURRENT_SOURCE_DIR}/tests/BtExchangeTest.py" $<TARGET_FILE:aria2-next>
                         "$<IF:$<BOOL:${ARIA2_NEXT_REFERENCE_ARIA2}>,${ARIA2_NEXT_REFERENCE_ARIA2},local>")
                set_tests_properties(aria2_next_bt_exchange_tests PROPERTIES TIMEOUT 120)
            endif()
            if(ARIA2_NEXT_REFERENCE_ARIA2)
                if(ARIA2_NEXT_ENABLE_BT_LIBTORRENT)
                    add_test(NAME aria2_next_bt_continue_tests COMMAND Python3::Interpreter -B
                             "${CMAKE_CURRENT_SOURCE_DIR}/tests/BtContinueTest.py"
                             $<TARGET_FILE:aria2-next> "${ARIA2_NEXT_REFERENCE_ARIA2}")
                    set_tests_properties(aria2_next_bt_continue_tests PROPERTIES TIMEOUT 150)
                endif()
                add_test(NAME aria2_next_bt_seed_aria2_tests COMMAND Python3::Interpreter -B
                         "${CMAKE_CURRENT_SOURCE_DIR}/tests/BtSeedTest.py"
                         $<TARGET_FILE:aria2_next_bt_seed_tests> "${ARIA2_NEXT_REFERENCE_ARIA2}")
                set_tests_properties(aria2_next_bt_seed_aria2_tests PROPERTIES TIMEOUT 90)
                add_test(NAME aria2_next_bt_swarm_aria2_tests COMMAND Python3::Interpreter -B
                         "${CMAKE_CURRENT_SOURCE_DIR}/tests/BtSwarmTest.py"
                         $<TARGET_FILE:aria2_next_bt_swarm_tests> "${ARIA2_NEXT_REFERENCE_ARIA2}")
                set_tests_properties(aria2_next_bt_swarm_aria2_tests PROPERTIES TIMEOUT 90)
                add_test(NAME aria2_next_bt_metadata_download_aria2_tests COMMAND Python3::Interpreter -B
                         "${CMAKE_CURRENT_SOURCE_DIR}/tests/BtMetadataDownloadTest.py"
                         $<TARGET_FILE:aria2_next_bt_metadata_download_tests> "${ARIA2_NEXT_REFERENCE_ARIA2}")
                set_tests_properties(aria2_next_bt_metadata_download_aria2_tests PROPERTIES TIMEOUT 90)
                add_test(NAME aria2_next_bt_dht_rpc_aria2_tests COMMAND Python3::Interpreter -B
                         "${CMAKE_CURRENT_SOURCE_DIR}/tests/BtDhtRpcTest.py"
                         $<TARGET_FILE:aria2_next_bt_dht_rpc_tests> "${ARIA2_NEXT_REFERENCE_ARIA2}")
                set_tests_properties(aria2_next_bt_dht_rpc_aria2_tests PROPERTIES TIMEOUT 60)
                add_test(NAME aria2_next_bt_dht_lookup_aria2_tests COMMAND Python3::Interpreter -B
                         "${CMAKE_CURRENT_SOURCE_DIR}/tests/BtDhtLookupTest.py"
                         $<TARGET_FILE:aria2_next_bt_dht_lookup_tests> "${ARIA2_NEXT_REFERENCE_ARIA2}")
                set_tests_properties(aria2_next_bt_dht_lookup_aria2_tests PROPERTIES TIMEOUT 60)
                add_test(NAME aria2_next_bt_dht_session_aria2_tests COMMAND Python3::Interpreter -B
                         "${CMAKE_CURRENT_SOURCE_DIR}/tests/BtDhtSessionTest.py"
                         $<TARGET_FILE:aria2_next_bt_dht_session_tests> "${ARIA2_NEXT_REFERENCE_ARIA2}")
                set_tests_properties(aria2_next_bt_dht_session_aria2_tests PROPERTIES TIMEOUT 60)
                add_test(NAME aria2_next_bt_single_file_aria2_tests COMMAND Python3::Interpreter -B
                         "${CMAKE_CURRENT_SOURCE_DIR}/tests/BtSingleFileTest.py"
                         $<TARGET_FILE:aria2_next_bt_single_file_tests> "${ARIA2_NEXT_REFERENCE_ARIA2}")
                set_tests_properties(aria2_next_bt_single_file_aria2_tests PROPERTIES TIMEOUT 90)
                if(ARIA2_NEXT_ENABLE_BT_LIBTORRENT)
                    add_test(NAME aria2_next_bt_transfer_tests COMMAND Python3::Interpreter -B
                             "${CMAKE_CURRENT_SOURCE_DIR}/tests/BitTorrentTransferTest.py"
                             $<TARGET_FILE:aria2-next> "${ARIA2_NEXT_REFERENCE_ARIA2}" both)
                    set_tests_properties(aria2_next_bt_transfer_tests PROPERTIES TIMEOUT 180)
                    add_test(NAME aria2_next_bt_resume_tests COMMAND Python3::Interpreter -B
                             "${CMAKE_CURRENT_SOURCE_DIR}/tests/BtResumeTest.py"
                             $<TARGET_FILE:aria2-next> "${ARIA2_NEXT_REFERENCE_ARIA2}")
                    set_tests_properties(aria2_next_bt_resume_tests PROPERTIES TIMEOUT 180)
                endif()
            endif()
        endif()
        add_test(NAME aria2_next_metalink_tests COMMAND Python3::Interpreter "${CMAKE_CURRENT_SOURCE_DIR}/tests/MetalinkTest.py" $<TARGET_FILE:aria2-next>)
        add_test(NAME aria2_next_replace_uri_tests COMMAND Python3::Interpreter -B
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/ReplaceUriTest.py" $<TARGET_FILE:aria2-next>)
        add_test(NAME aria2_next_rpc_tests COMMAND Python3::Interpreter "${CMAKE_CURRENT_SOURCE_DIR}/tests/RpcTest.py" $<TARGET_FILE:aria2-next>)
        add_executable(aria2_next_hook_recorder tests/HookRecorder.cpp)
        target_link_libraries(aria2_next_hook_recorder PRIVATE aria2next_core)
        add_test(NAME aria2_next_queue_cli_tests COMMAND Python3::Interpreter
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/QueueCliTest.py" $<TARGET_FILE:aria2-next> $<TARGET_FILE:aria2_next_hook_recorder>)
    endif()
    aria2_next_add_test(aria2_next_option_tests tests/OptionParserTest.cpp)
    aria2_next_add_test(aria2_next_source_validator_tests tests/DownloadSourceValidatorTest.cpp)
    aria2_next_add_test(aria2_next_storage_tests tests/StorageAndResumeTest.cpp)
    aria2_next_add_test(aria2_next_net_tests tests/NetAndTlsSplitTest.cpp)
    aria2_next_add_test(aria2_next_dns_tests tests/DnsResolverTest.cpp)
    aria2_next_add_test(aria2_next_utp_tests tests/UtpTest.cpp)
    aria2_next_add_test(aria2_next_http_tests tests/HttpDownloadTest.cpp)
    if(ARIA2_NEXT_ENABLE_HTTP2)
        aria2_next_add_test(aria2_next_http2_tests tests/Http2Test.cpp)
        # Resolve the client from the test executable instead of the static archive.
        # No cancellation injection points are compiled into aria2next_core.
        target_sources(aria2_next_http2_tests PRIVATE src/protocol/http/HttpClient.cpp)
        target_compile_definitions(aria2_next_http2_tests PRIVATE ARIA2_NEXT_HTTP2_CANCEL_TEST_HOOKS=1)
        if(Python3_Interpreter_FOUND)
            add_test(NAME aria2_next_http2_cancellation_tests COMMAND Python3::Interpreter -B
                     "${CMAKE_CURRENT_SOURCE_DIR}/tests/Http2CancellationTest.py" $<TARGET_FILE:aria2-next>)
            set_tests_properties(aria2_next_http2_cancellation_tests PROPERTIES TIMEOUT 90 SKIP_RETURN_CODE 77)
            add_test(NAME aria2_next_dns_cancellation_tests COMMAND Python3::Interpreter -B
                     "${CMAKE_CURRENT_SOURCE_DIR}/tests/DnsCancellationTest.py" $<TARGET_FILE:aria2-next>)
            set_tests_properties(aria2_next_dns_cancellation_tests PROPERTIES TIMEOUT 90 SKIP_RETURN_CODE 77)
        endif()
        target_link_libraries(aria2_next_http2_tests PRIVATE ${ARIA2_NEXT_NGHTTP2_TARGET})
        if(ARIA2_NEXT_NGHTTP2_STATIC)
            target_compile_definitions(aria2_next_http2_tests PRIVATE NGHTTP2_STATICLIB)
        endif()
        if(ARIA2_NEXT_ENABLE_BROTLI AND ARIA2_NEXT_BROTLIENC_LIBRARY)
            target_include_directories(aria2_next_http2_tests PRIVATE
                                       "${ARIA2_NEXT_BROTLI_INCLUDE_DIR}")
            target_link_libraries(aria2_next_http2_tests PRIVATE
                "${ARIA2_NEXT_BROTLIENC_LIBRARY}"
                "${ARIA2_NEXT_BROTLICOMMON_LIBRARY}")
            target_compile_definitions(aria2_next_http2_tests PRIVATE ARIA2_NEXT_HAVE_BROTLI_ENC=1)
        endif()
        if(ARIA2_NEXT_ENABLE_ZSTD)
            target_link_libraries(aria2_next_http2_tests PRIVATE ${ARIA2_NEXT_ZSTD_TARGET})
        endif()
        set_tests_properties(aria2_next_http2_tests PROPERTIES TIMEOUT 60)
    endif()
    if(ARIA2_NEXT_ENABLE_HTTP3)
        aria2_next_add_test(aria2_next_http3_tests tests/Http3Test.cpp)
        target_link_libraries(aria2_next_http3_tests PRIVATE ${ARIA2_NEXT_NGHTTP3_TARGET})
        if(ARIA2_NEXT_NGHTTP3_STATIC)
            target_compile_definitions(aria2_next_http3_tests PRIVATE NGHTTP3_STATICLIB)
        endif()
        if(ARIA2_NEXT_ENABLE_BROTLI AND ARIA2_NEXT_BROTLIENC_LIBRARY)
            target_include_directories(aria2_next_http3_tests PRIVATE
                                       "${ARIA2_NEXT_BROTLI_INCLUDE_DIR}")
            target_link_libraries(aria2_next_http3_tests PRIVATE
                "${ARIA2_NEXT_BROTLIENC_LIBRARY}"
                "${ARIA2_NEXT_BROTLICOMMON_LIBRARY}")
            target_compile_definitions(aria2_next_http3_tests PRIVATE ARIA2_NEXT_HAVE_BROTLI_ENC=1)
        endif()
        if(ARIA2_NEXT_ENABLE_ZSTD)
            target_link_libraries(aria2_next_http3_tests PRIVATE ${ARIA2_NEXT_ZSTD_TARGET})
        endif()
        set_tests_properties(aria2_next_http3_tests PROPERTIES TIMEOUT 60)
    endif()
    if(ARIA2_NEXT_ENABLE_BROTLI AND ARIA2_NEXT_BROTLIENC_LIBRARY)
        target_include_directories(aria2_next_http_tests PRIVATE "${ARIA2_NEXT_BROTLI_INCLUDE_DIR}")
        target_link_libraries(aria2_next_http_tests PRIVATE
            "${ARIA2_NEXT_BROTLIENC_LIBRARY}"
            "${ARIA2_NEXT_BROTLICOMMON_LIBRARY}")
        target_compile_definitions(aria2_next_http_tests PRIVATE ARIA2_NEXT_HAVE_BROTLI_ENC=1)
    endif()
    if(ARIA2_NEXT_ENABLE_ZSTD)
        target_link_libraries(aria2_next_http_tests PRIVATE ${ARIA2_NEXT_ZSTD_TARGET})
    endif()
    aria2_next_add_test(aria2_next_async_io_tests tests/AsyncFileIoTest.cpp)
    aria2_next_add_test(aria2_next_ftp_sftp_tests tests/FtpAndSftpTest.cpp)
endif()
