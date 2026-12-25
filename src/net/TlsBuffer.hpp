#pragma once

#include <cstddef>
#include <utility>

#include <openssl/bio.h>
#include <openssl/ssl.h>

namespace aria2_next::net
{
    // Safely rebuild the Asio BIO pair when no TLS or BIO bytes are pending.
    template <class Stream>
    auto swapTlsBuffers(Stream& stream, std::size_t input_size, std::size_t output_size) -> bool
    {
        auto* handle = stream.native_handle();
        if (!handle || ::SSL_pending(handle) != 0 || BIO_pending(::SSL_get_rbio(handle)) != 0 ||
            BIO_pending(::SSL_get_wbio(handle)) != 0)
            return false;
        void* app = SSL_get_app_data(handle);
        SSL_set_app_data(handle, nullptr);
        ::SSL_up_ref(handle);
        if (output_size > 0)
            ::SSL_clear_mode(handle, SSL_MODE_ENABLE_PARTIAL_WRITE);
        else
            ::SSL_set_mode(handle, SSL_MODE_ENABLE_PARTIAL_WRITE);
        auto next = Stream(std::move(stream.next_layer()), handle, input_size, output_size);
        SSL_set_app_data(handle, app);
        stream = std::move(next);
        return true;
    }
} // namespace aria2_next::net
