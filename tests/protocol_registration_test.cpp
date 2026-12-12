#include <gtest/gtest.h>

#include "app/inbound_handler.hpp"
#include "app/prepared_inbound.hpp"
#include "app/user_online_tracker.hpp"
#include "transport/quic_listener.hpp"
#include "app/relay.hpp"
#include "app/stats.hpp"
#include "app/user_store.hpp"
#include "app/outbound_handler.hpp"
#include "infra/config.hpp"
#include "proxy/inbound.hpp"
#include "transport/async_stream.hpp"
#include "common/awaitable_task_group.hpp"
#include "common/constants.hpp"
#include "worker_coordinator_fixture.hpp"
#include "datagram_only_test_inbound.hpp"

#include <array>
#include <stdexcept>
#include <tuple>

namespace {



class DummyDatagramHandler final : public DatagramOnlyTestInbound {
public:

    tl::expected<
        ::proxy::InboundDatagramResult,
        ::common::ErrorCode> Process(
        const ::proxy::InboundDatagramRequest&) override {
        return tl::unexpected(::common::ErrorCode::PROTOCOL_AUTH_FAILED);
    }
};

class DummyOutbound final : public ::proxy::Outbound {
public:
    struct Session : proxy::OutboundSession {
        explicit Session(proxy::OutboundPrepareContext&) {}
        proxy::OutboundRejection Prepare() { return {common::ErrorCode::NOT_SUPPORTED}; }
    };
    DummyOutbound() : Outbound(std::in_place_type<DummyOutbound>) {}
    auto SessionArguments() const noexcept { return std::tuple{}; }
};

std::unique_ptr<::proxy::Inbound> CreateInboundHandler(
    const ::app::AdmissionEnvironment&,
    const ::app::BuildRequest&) {
    return std::make_unique<UnexpectedStreamTestInbound>();
}

std::unique_ptr<::proxy::PacketInbound> FailDatagramHandler(
    const ::app::AdmissionEnvironment&,
    const ::app::BuildRequest&) {
    return nullptr;
}

std::unique_ptr<::proxy::PacketInbound> CreateDatagramHandler(
    const ::app::AdmissionEnvironment&,
    const ::app::BuildRequest&) {
    return std::make_unique<DummyDatagramHandler>();
}

std::optional<::app::UserSet> BuildVmessUsers(
    const ::app::BuildRequest&,
    std::span<const ::infra::InboundUserSpec>) {
    return ::app::UserSet{
        ::app::PreparedVmessUsers{
            ::app::PreparedVmessUser{.profile = {}}}};
}

std::optional<::app::UserSet> BuildTrojanUsers(
    const ::app::BuildRequest&,
    std::span<const ::infra::InboundUserSpec>) {
    return ::app::UserSet{
        ::app::PreparedTrojanUsers{}};
}

std::optional<::app::PreparedOutboundProxy>
CreateOutboundConfig(
    const ::infra::OutboundSourceConfig&) {
    return ::app::PreparedOutboundProxy{
        .create = ::app::PreparedOutboundCreator{
            {},
            [](std::string_view,
               const std::shared_ptr<const ::app::OutboundProtocolSettings>&,
               ::net::io_context&,
               ::common::AwaitableTaskGroup&) -> std::unique_ptr<::proxy::Outbound> {
                return std::make_unique<DummyOutbound>();
            }},
        .sender = {.stream_settings = {}, .send_through = ::transport::OutboundBind::Auto()},
    };
}

std::optional<::app::PreparedOutboundProxy>
CreateNullOutboundConfig(
    const ::infra::OutboundSourceConfig&) {
    return ::app::PreparedOutboundProxy{
        .create = ::app::PreparedOutboundCreator{
            {},
            [](std::string_view,
               const std::shared_ptr<const ::app::OutboundProtocolSettings>&,
               ::net::io_context&,
               ::common::AwaitableTaskGroup&) -> std::unique_ptr<::proxy::Outbound> {
                return nullptr;
            }},
        .sender = {},
    };
}

std::optional<::app::PreparedOutboundProxy>
CreateEmptyOutboundConfig(
    const ::infra::OutboundSourceConfig&) {
    return ::app::PreparedOutboundProxy{};
}

::app::ProxyRegistration InboundRegistration() {
    ::app::ProxyRegistration registration;
    registration.create_tcp_handler = &CreateInboundHandler;
    return registration;
}

enum class InvalidInbound { EmptyName, MissingQuicFactory, MissingHandler,
                            MissingUserProtocol, OrphanUserProtocol,
                            OrphanQuicFactory, MissingPacketFactory, OrphanPacketFactory,
                            QuicRequiredTcp, NonQuicNonRequiredTcp };
class InvalidInboundRegistration : public ::testing::TestWithParam<InvalidInbound> {};

TEST_P(InvalidInboundRegistration, RejectsIncompleteRegistration) {
    auto registration = InboundRegistration();
    std::string protocol = "invalid-lifecycle-registration";
    switch (GetParam()) {
        case InvalidInbound::EmptyName: protocol.clear(); break;
        case InvalidInbound::MissingQuicFactory:
            registration.listeners = {.tcp = ::transport::TcpListenerMode::None,
                                      .datagram = ::transport::DatagramTransport::Quic};
            break;
        case InvalidInbound::OrphanQuicFactory:
            registration.create_quic_listener = [](uint32_t, uint32_t, ::net::io_context&,
                ::app::DatagramSessionEnvironment) -> std::unique_ptr<::transport::QuicListener> {
                return {};
            };
            break;
        case InvalidInbound::MissingPacketFactory:
            registration.listeners.datagram = ::transport::DatagramTransport::Packet;
            break;
        case InvalidInbound::OrphanPacketFactory:
            registration.create_datagram_handler = &CreateDatagramHandler;
            break;
        case InvalidInbound::MissingHandler: registration.create_tcp_handler = nullptr; break;
        case InvalidInbound::MissingUserProtocol: registration.build_users = &BuildVmessUsers; break;
        case InvalidInbound::OrphanUserProtocol:
            registration.user_protocol = ::app::UserProtocol::Vmess;
            break;
        case InvalidInbound::QuicRequiredTcp:
            registration.listeners = {.tcp = ::transport::TcpListenerMode::Required,
                                      .datagram = ::transport::DatagramTransport::Quic};
            registration.create_quic_listener = [](uint32_t, uint32_t, ::net::io_context&,
                ::app::DatagramSessionEnvironment) -> std::unique_ptr<::transport::QuicListener> {
                return {};
            };
            break;
        case InvalidInbound::NonQuicNonRequiredTcp:
            registration.listeners.tcp = ::transport::TcpListenerMode::AcceptClose;
            break;
    }
    EXPECT_THROW(::app::RegisterProxy(protocol, registration), std::invalid_argument);
}

INSTANTIATE_TEST_SUITE_P(RequiredCapabilities, InvalidInboundRegistration, ::testing::Values(InvalidInbound::EmptyName, InvalidInbound::MissingQuicFactory,
    InvalidInbound::OrphanQuicFactory, InvalidInbound::MissingPacketFactory,
    InvalidInbound::OrphanPacketFactory, InvalidInbound::MissingHandler, InvalidInbound::MissingUserProtocol,
    InvalidInbound::OrphanUserProtocol, InvalidInbound::QuicRequiredTcp, InvalidInbound::NonQuicNonRequiredTcp), ([](const ::testing::TestParamInfo<InvalidInbound>& info) { switch (info.param) {
    case InvalidInbound::EmptyName: return "EmptyName";
    case InvalidInbound::MissingQuicFactory: return "MissingQuicFactory";
    case InvalidInbound::OrphanQuicFactory: return "OrphanQuicFactory";
    case InvalidInbound::MissingPacketFactory: return "MissingPacketFactory";
    case InvalidInbound::OrphanPacketFactory: return "OrphanPacketFactory";
    case InvalidInbound::MissingHandler: return "MissingHandler";
    case InvalidInbound::MissingUserProtocol: return "MissingUserProtocol";
    case InvalidInbound::OrphanUserProtocol: return "OrphanUserProtocol";
    case InvalidInbound::QuicRequiredTcp: return "QuicRequiredTcp";
    case InvalidInbound::NonQuicNonRequiredTcp: return "NonQuicNonRequiredTcp";
}
return "Unknown"; }));

TEST(ProtocolRegistration, DuplicateInboundDoesNotReplacePublishedFactory) {
    const auto registration = InboundRegistration();
    ::app::RegisterProxy("lifecycle-inbound", registration);
    EXPECT_THROW(::app::RegisterProxy("lifecycle-inbound", registration),
                 std::logic_error);
    ::net::io_context io;
    ::WorkerCoordinatorFixture coordinator(io);
    auto limiter = ::app::ConnectionLimiter::Acquire({}, coordinator.Get());
    ::app::UserOnlineTracker tracker(*coordinator.Get());
    ::app::StatsShard stats;
    const ::app::UserStore::WorkerViews user_views;
    const ::app::AdmissionEnvironment environment{
        *coordinator.Get(), *limiter, tracker, stats, user_views};
    ::app::InboundHandlerRegistry registry(environment);
    EXPECT_TRUE(registry.NewHandler({.tag = "lifecycle-inbound", .protocol = "lifecycle-inbound", .settings = {}}));
}

TEST(ProtocolRegistration, PreservesRegisteredTraitsAndQuicFactoryCapability) {
    using namespace ::app;
    auto registration = InboundRegistration();
    registration.listeners = {.tcp = transport::TcpListenerMode::None,
                              .datagram = transport::DatagramTransport::Quic};
    registration.traits = {.mailbox_email_defaults_to_tag = true, .requires_tls = true};
    registration.create_quic_listener = [](uint32_t, uint32_t, ::net::io_context&,
        ::app::DatagramSessionEnvironment) -> std::unique_ptr<::transport::QuicListener> {
        return {};
    };
    EXPECT_NO_THROW(RegisterProxy("lifecycle-quic-traits", registration));
    const auto quic = RegisteredListeners("lifecycle-quic-traits").value();
    EXPECT_EQ(quic.datagram, transport::DatagramTransport::Quic);
    EXPECT_EQ(quic.tcp, transport::TcpListenerMode::None);
    registration.listeners.tcp = transport::TcpListenerMode::AcceptClose;
    EXPECT_NO_THROW(RegisterProxy("lifecycle-quic-probe-traits", registration));
    EXPECT_EQ(RegisteredListeners("lifecycle-quic-probe-traits").value().tcp,
              transport::TcpListenerMode::AcceptClose);
    const auto traits = RegisteredProtocolTraits("lifecycle-quic-traits");
    EXPECT_TRUE(traits.mailbox_email_defaults_to_tag);
    EXPECT_TRUE(traits.requires_tls);
    RegisterProxy("lifecycle-default-traits", InboundRegistration());
    EXPECT_TRUE(RegisteredListeners("lifecycle-default-traits").value().RequiresTcp());
    const auto defaults = RegisteredProtocolTraits("lifecycle-default-traits");
    EXPECT_FALSE(defaults.mailbox_email_defaults_to_tag);
    EXPECT_FALSE(defaults.requires_tls);
    const auto unknown = RegisteredProtocolTraits("lifecycle-unknown-traits");
    EXPECT_FALSE(unknown.mailbox_email_defaults_to_tag);
    EXPECT_FALSE(unknown.requires_tls);
}

TEST(ProtocolRegistration, AliasesUseRegisteredSocketsForValidationAndPreparation) {
    using namespace ::app;
    auto registration = InboundRegistration();
    registration.user_protocol = UserProtocol::Vmess;
    registration.build_users = &BuildVmessUsers;
    registration.listeners = {.tcp = transport::TcpListenerMode::AcceptClose,
                              .datagram = transport::DatagramTransport::Quic};
    registration.create_quic_listener = [](uint32_t, uint32_t, net::io_context&,
        DatagramSessionEnvironment) -> std::unique_ptr<transport::QuicListener> {
        throw std::logic_error("configuration preparation must not open listeners");
    };
    RegisterProxy("probe-alias", registration);
    registration.listeners = {.datagram = transport::DatagramTransport::Packet};
    registration.create_quic_listener = nullptr;
    registration.create_datagram_handler = &CreateDatagramHandler;
    RegisterProxy("packet-alias", registration);

    infra::StaticInboundConfig probe;
    probe.protocol = "probe-alias";
    probe.tags = {"probe"};
    probe.port = common::kTestPort;
    probe.users.resize(1);
    const auto prepared = PrepareStartupInbounds({probe}, true);
    ASSERT_EQ(prepared.size(), 2u);
    const auto probe_claim = prepared.front().binding.Claim();
    EXPECT_FALSE(probe_claim.uses_tcp);
    EXPECT_TRUE(probe_claim.uses_udp);
    EXPECT_FALSE(probe_claim.ConflictsWith(prepared.back().binding.Claim()));

    auto packet = probe;
    packet.protocol = "packet-alias";
    packet.tags = {"packet"};
    const auto packet_claim = PrepareStartupInbounds({packet}, false).front().binding.Claim();
    EXPECT_TRUE(packet_claim.ConflictsWith(probe_claim));
    EXPECT_TRUE(packet_claim.ConflictsWith(prepared.back().binding.Claim()));
    const std::array sources{probe, packet};
    EXPECT_EQ(infra::ValidateStaticInboundSemantics(sources, RegisteredListeners).error,
              infra::StaticInboundSemanticError::DuplicateEndpoint);
}

enum class DatagramBuild { Unknown, Unsupported, Failed, Ready };
class DatagramRegistration : public ::testing::TestWithParam<DatagramBuild> {};

TEST_P(DatagramRegistration, ReportsCapabilityAndConstructionOutcome) {
    using namespace ::app;
    auto registration = InboundRegistration();
    std::string protocol;
    auto expected = DatagramHandlerBuildStatus::Failed;
    switch (GetParam()) {
        case DatagramBuild::Unknown: protocol = "lifecycle-unknown-udp"; break;
        case DatagramBuild::Unsupported:
            protocol = "lifecycle-unsupported-udp";
            expected = DatagramHandlerBuildStatus::Unsupported;
            break;
        case DatagramBuild::Failed:
            protocol = "lifecycle-failed-udp";
            registration.create_datagram_handler = &FailDatagramHandler;
            registration.listeners.datagram = transport::DatagramTransport::Packet;
            break;
        case DatagramBuild::Ready:
            protocol = "lifecycle-ready-udp";
            registration.create_datagram_handler = &CreateDatagramHandler;
            registration.listeners.datagram = transport::DatagramTransport::Packet;
            expected = DatagramHandlerBuildStatus::Ready;
            break;
    }
    if (GetParam() != DatagramBuild::Unknown) RegisterProxy(protocol, registration);
    ::net::io_context io;
    ::WorkerCoordinatorFixture coordinator(io);
    auto limiter = ::app::ConnectionLimiter::Acquire({}, coordinator.Get());
    ::app::UserOnlineTracker tracker(*coordinator.Get());
    ::app::StatsShard stats;
    const UserStore::WorkerViews user_views;
    const AdmissionEnvironment environment{*coordinator.Get(), *limiter, tracker, stats, user_views};
    InboundHandlerRegistry registry(environment);
    const BuildRequest request{.tag = {}, .protocol = protocol, .settings = {}};
    auto result = registry.NewDatagramHandler(request);
    EXPECT_EQ(result.status, expected);
    EXPECT_EQ(bool(result.handler), GetParam() == DatagramBuild::Ready);
}

INSTANTIATE_TEST_SUITE_P(Capabilities, DatagramRegistration, ::testing::Values(DatagramBuild::Unknown, DatagramBuild::Unsupported,
                  DatagramBuild::Failed, DatagramBuild::Ready), ([](const ::testing::TestParamInfo<DatagramBuild>& info) { switch (info.param) {
    case DatagramBuild::Unknown: return "UnknownProtocol";
    case DatagramBuild::Unsupported: return "UnsupportedDatagrams";
    case DatagramBuild::Failed: return "ConstructionFailed";
    case DatagramBuild::Ready: return "Ready";
}
return "Unknown"; }));

TEST(ProtocolRegistration, AliasUsesRegisteredCredentialTypeForPublicationAndRemoval) {
    using namespace ::app;
    auto registration = InboundRegistration();
    registration.user_protocol = UserProtocol::Vmess;
    registration.build_users = &BuildVmessUsers;
    RegisterProxy("lifecycle-vmess-alias", registration);
    const BuildRequest request{
        .tag = "lifecycle-alias-users", .protocol = "lifecycle-vmess-alias", .settings = {}};
    auto users = BuildUsers(request, {});
    ASSERT_TRUE(users);
    EXPECT_EQ(UserProtocolOf(*users), UserProtocol::Vmess);
    const auto protocol = RegisteredUserProtocol(request.protocol);
    ASSERT_TRUE(protocol);
    struct ClearUsers {
        ~ClearUsers() {
            auto empty = UserStore::PrepareClearUsers(UserProtocol::Vmess, "lifecycle-alias-users");
            UserStore::CommitSnapshot(std::move(empty));
        }
    } cleanup;
    auto published = UserStore::PrepareUsers(request.tag, *users);
    auto view = UserStore::PrepareWorkerView(published);
    UserStore::CommitSnapshot(std::move(published));
    UserStore::WorkerViews views(std::move(view));
    EXPECT_FALSE(views.VmessUsers(request.tag).empty());
    auto cleared = UserStore::PrepareClearUsers(*protocol, request.tag);
    view = UserStore::PrepareWorkerView(cleared);
    UserStore::CommitSnapshot(std::move(cleared));
    views.Install(std::move(view));
    EXPECT_TRUE(views.VmessUsers(request.tag).empty());
}

TEST(ProtocolRegistration, RejectsCredentialBuilderReturningDifferentProtocol) {
    using namespace ::app;
    auto registration = InboundRegistration();
    registration.user_protocol = UserProtocol::Vmess;
    registration.build_users = &BuildTrojanUsers;
    RegisterProxy("lifecycle-mismatched-users", registration);
    const BuildRequest request{
        .tag = "lifecycle-mismatched-tag", .protocol = "lifecycle-mismatched-users", .settings = {}};
    EXPECT_FALSE(BuildUsers(request, {}));
}

class InvalidOutboundRegistration : public ::testing::TestWithParam<bool> {};

TEST_P(InvalidOutboundRegistration, RejectsMissingNameOrCreator) {
    EXPECT_THROW(::app::RegisterProxy(
        GetParam() ? "" : "lifecycle-missing-creator",
        GetParam() ? &CreateOutboundConfig : nullptr), std::invalid_argument);
}

INSTANTIATE_TEST_SUITE_P(RequiredCapabilities, InvalidOutboundRegistration, ::testing::Bool(), ([](const ::testing::TestParamInfo<bool>& info) { return info.param ? "EmptyName" : "MissingCreator"; }));

TEST(ProtocolRegistration, DuplicateOutboundDoesNotReplacePublishedCreator) {
    using namespace ::app;
    RegisterProxy("lifecycle-outbound", &CreateOutboundConfig);
    EXPECT_THROW(RegisterProxy("lifecycle-outbound", &CreateNullOutboundConfig), std::logic_error);
    ::infra::OutboundSourceConfig source;
    source.tag = "lifecycle-outbound-tag";
    source.protocol = "lifecycle-outbound";
    auto prepared = PrepareOutboundConfig(source);
    ASSERT_TRUE(prepared);
    ::net::io_context io;
    ::common::ResidentTaskGroup tasks(io.get_executor());
    EXPECT_TRUE(NewProxy(*prepared, io, tasks));
}

TEST(ProtocolRegistration, ExplicitSendThroughOverridesProtocolBinding) {
    using namespace ::app;
    RegisterProxy("lifecycle-bound-outbound", &CreateOutboundConfig);
    ::infra::OutboundSourceConfig source;
    source.tag = "lifecycle-bound-tag";
    source.protocol = "lifecycle-bound-outbound";
    source.send_through = ::transport::OutboundBind{};
    const auto prepared = PrepareOutboundConfig(source);
    ASSERT_TRUE(prepared);
    EXPECT_EQ(prepared->sender.send_through.GetMode(), ::transport::OutboundBind::Mode::None);
}

class InvalidRuntimeCreator : public ::testing::TestWithParam<bool> {};

TEST_P(InvalidRuntimeCreator, RejectsMissingOrNullRuntimeCreator) {
    using namespace ::app;
    ::net::io_context io;
    ::common::ResidentTaskGroup tasks(io.get_executor());
    PreparedOutboundConfig config;
    config.tag = "lifecycle-invalid-runtime";
    if (GetParam()) {
        RegisterProxy("lifecycle-null-outbound", &CreateNullOutboundConfig);
        ::infra::OutboundSourceConfig source;
        source.tag = config.tag;
        source.protocol = "lifecycle-null-outbound";
        auto prepared = PrepareOutboundConfig(source);
        ASSERT_TRUE(prepared);
        config = std::move(*prepared);
    }
    EXPECT_THROW((void)NewProxy(config, io, tasks), std::logic_error);
}

INSTANTIATE_TEST_SUITE_P(RuntimeCreation, InvalidRuntimeCreator, ::testing::Bool(), ([](const ::testing::TestParamInfo<bool>& info) { return info.param ? "NullRuntime" : "MissingCreator"; }));

TEST(ProtocolRegistration, RejectsPreparedOutboundWithoutCreator) {
    using namespace ::app;
    RegisterProxy("lifecycle-empty-outbound", &CreateEmptyOutboundConfig);
    ::infra::OutboundSourceConfig source;
    source.protocol = "lifecycle-empty-outbound";
    EXPECT_FALSE(PrepareOutboundConfig(source));
}

}  // namespace

class BuiltinOutboundSettings
    : public ::testing::TestWithParam<std::tuple<bool, bool>> {};

TEST_P(BuiltinOutboundSettings, CreatesOnlyProtocolMatchingTypedSettings) {
    const auto [freedom_protocol, freedom_settings] = GetParam();
    infra::OutboundSourceConfig source{
        .tag = "typed-outbound",
        .protocol = freedom_protocol ? "freedom" : "blackhole",
        .settings = infra::FreedomSettings{
            .domain_strategy = proxy::DomainStrategy::UseIPv6v4},
        .stream_settings = {},
        .send_through = {},
        .passthrough = false,
    };
    if (!freedom_settings) source.settings = infra::BlackholeSettings{.http_response = true};
    auto prepared = app::PrepareOutboundConfig(source);
    if (freedom_protocol != freedom_settings) {
        EXPECT_FALSE(prepared);
        return;
    }
    ASSERT_TRUE(prepared);
    net::io_context io;
    common::ResidentTaskGroup tasks(io.get_executor());
    EXPECT_TRUE(app::NewProxy(*prepared, io, tasks));
}

INSTANTIATE_TEST_SUITE_P(ProtocolsAndSettings, BuiltinOutboundSettings, ::testing::Combine(::testing::Bool(), ::testing::Bool()), ([](const ::testing::TestParamInfo<BuiltinOutboundSettings::ParamType>& info) { const auto [freedom_protocol, freedom_settings] = info.param;
return std::string(freedom_protocol ? "FreedomProtocol" : "BlackholeProtocol") +
    (freedom_settings ? "FreedomSettings" : "BlackholeSettings"); }));
