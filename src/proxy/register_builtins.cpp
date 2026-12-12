#include "proxy/register_builtins.hpp"

#include "coordinator_services.hpp"
#include "mux/xudp.hpp"

#include <mutex>

namespace proxy {

void RegisterAnyTlsInbound();
void RegisterAnyTlsOutbound();
void RegisterBlackholeOutbound();
void RegisterFreedomOutbound();
void RegisterHysteriaInbounds();
void RegisterShadowsocksInbound();
void RegisterShadowsocksOutbound();
void RegisterTrojanInbound();
void RegisterTrojanOutbound();
void RegisterVlessInbound();
void RegisterVlessOutbound();
void RegisterVmessInbound();
void RegisterVmessOutbound();

CoordinatorServicesPtr PrepareCoordinatorServices() {
    return {new CoordinatorServices, [](CoordinatorServices* services) noexcept { delete services; }};
}

void EnsureBuiltinProtocolsRegistered() {
    static std::once_flag once;
    std::call_once(once, [] {
        RegisterAnyTlsInbound();
        RegisterAnyTlsOutbound();
        RegisterBlackholeOutbound();
        RegisterFreedomOutbound();
        RegisterHysteriaInbounds();
        RegisterShadowsocksInbound();
        RegisterShadowsocksOutbound();
        RegisterTrojanInbound();
        RegisterTrojanOutbound();
        RegisterVlessInbound();
        RegisterVlessOutbound();
        RegisterVmessInbound();
        RegisterVmessOutbound();
        RegisterXudpWorkerExtension();
    });
}

}  // namespace proxy
