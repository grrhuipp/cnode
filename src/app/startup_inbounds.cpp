#include "app/prepared_inbound.hpp"

#include "common/constants.hpp"
#include "infra/config.hpp"
#include "infra/config_types.hpp"

#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace app {
namespace {

infra::StaticInboundConfig MakeTestInboundConfig() {
    infra::StaticInboundConfig source;
    source.protocol = common::kDefaultNodeProtocol;
    source.tags.emplace_back(common::kTestInboundTag);
    source.port = common::kTestPort;
    // The ordinary StreamSettings and SniffConfig defaults are already normalized.
    source.users.push_back(infra::InboundUserSpec{
        .user_id = 0,
        .email = "test@example.com",
        .credential = std::string(common::kTestVmessUuid),
        .flow = {},
        .speed_limit = 0,
        .device_limit = 0,
    });
    return source;
}

// Static-only mapping: tag fallback, outbound selection and the per-user
// email default. Everything else passes through unchanged.
infra::InboundSpec StaticInboundSpec(infra::StaticInboundConfig source) {
    std::string tag = source.tags.empty()
        ? common::BuildProtocolPortTag(source.protocol, source.port)
        : source.tags.front();
    std::vector<std::string> all_tags = source.tags.empty()
        ? std::vector<std::string>{tag}
        : std::move(source.tags);
    routing::OutboundSelectionPolicy outbound_policy = source.outbound_tag
        ? routing::OutboundSelectionPolicy{routing::ForceOutbound(*source.outbound_tag)}
        : (source.routing_enabled
            ? routing::OutboundSelectionPolicy{routing::RouteWithFallback(
                std::string(common::kDirect))}
            : routing::OutboundSelectionPolicy{routing::ForceOutbound(
                std::string(common::kDirect))});
    if (RegisteredProtocolTraits(source.protocol).mailbox_email_defaults_to_tag) {
        for (auto& user : source.users) {
            if (user.email.empty()) user.email = tag;
        }
    }
    return infra::InboundSpec{
        .tag = std::move(tag),
        .all_tags = std::move(all_tags),
        .accounting_key = {},
        .protocol = std::move(source.protocol),
        .listen = std::move(source.listen),
        .port = source.port,
        .proxy_protocol = source.proxy_protocol,
        .settings = std::move(source.settings),
        .users = std::move(source.users),
        .stream_settings = std::move(source.stream_settings),
        .sniffing = std::move(source.sniffing),
        .outbound_policy = std::move(outbound_policy),
    };
}

}  // namespace

std::vector<PreparedInbound> PrepareStartupInbounds(
    std::vector<infra::StaticInboundConfig> sources, bool enable_test_mode) {
    if (enable_test_mode) sources.push_back(MakeTestInboundConfig());
    const auto validation = infra::ValidateStaticInboundSemantics(sources, RegisteredListeners);
    if (!validation.Ok()) {
        throw std::invalid_argument("startup inbound " + validation.Message());
    }
    std::vector<PreparedInbound> prepared;
    prepared.reserve(sources.size());
    for (auto& source : sources) {
        auto inbound = PrepareInbound(StaticInboundSpec(std::move(source)));
        if (UserSetEmpty(*inbound.users)) {
            throw std::invalid_argument(
                "static inbound '" + inbound.binding.tag + "' has no valid users");
        }
        prepared.push_back(std::move(inbound));
    }

    return prepared;
}

}  // namespace app
