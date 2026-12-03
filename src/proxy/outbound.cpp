#include "proxy/outbound.hpp"

#include "infra/log.hpp"

namespace proxy {

net::awaitable<void> WriteHttpRejectionResponse(
    common::Context& ctx, transport::MultiBufferWriter& writer) {
    static constexpr char response[] =
        "HTTP/1.1 403 Forbidden\r\n"
        "Connection: close\r\n"
        "Cache-Control: max-age=3600, public\r\n"
        "Content-Length: 0\r\n\r\n";
    const net::const_buffer buffer(response, sizeof(response) - 1);
    try {
        co_await writer.WriteBuffers({&buffer, 1});
        co_await writer.AsyncShutdownWrite();
    } catch (...) {
        LOG_CONN_DEBUG(ctx, "failed to write HTTP rejection response");
        // A rejected connection stays rejected if its response fails.
    }
}

}  // namespace proxy
