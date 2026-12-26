# cnode

cnode 是面向 V2Board 面板的高性能 Linux 代理节点服务端。项目使用 C++20 协程与无共享（Share-Nothing）同构 Worker 架构，将面板同步、配置归一化、协议处理和流量转发拆成清晰的运行边界。

## 文档分工

- `README.md` 面向使用者，说明项目定位、构建、配置、部署、日志格式和对使用者可见的运行语义；本地日志文本格式由本文件[日志格式](#日志格式)一节维护。
- [`AGENTS.md`](AGENTS.md) 面向代码修改和自动化协作者，记录工程准则、架构边界与通用机制。
- [`docs/local_logging.md`](docs/local_logging.md) 说明本地 error/access/console 通道的语义、级别口径与后端行为。

如果只是部署、配置或了解项目，从本文件开始；如果要改代码、做重构或接入新协议/面板，先读 `AGENTS.md`。

## 项目定位

- 支持 VMess、VLESS、Trojan、Shadowsocks、AnyTLS、Hysteria、Hysteria2、Freedom、Blackhole。
- 支持 TCP、TLS、REALITY、WebSocket、HTTPUpgrade、gRPC、XHTTP、PROXY protocol、QUIC、原生 datagram、UDP-over-TCP 和 Mux/子流。
- 支持单进程接入多个 V2Board 面板和多个节点。
- 支持 geoip、geosite、域名、IP、端口、协议、用户等路由条件。
- 默认按多数据 Worker 运行；各数据 Worker 同构，通过 `SO_REUSEPORT` 分别拥有监听和转发资源。

## 构建与测试

仅构建 Linux x86-64 musl 全静态程序，使用 C++20。自有编译与测试规则集中在根 `CMakeLists.txt`；`mise.toml` 管理 CMake、Ninja、ccache 和带 SHA256 校验的 LLVM musl 工具链。依赖和 overlay 入口统一放在 `vcpkg.json`，不设版本基线或固定版本覆盖：`mise run bootstrap`（`configure` 前自动执行）把 `build/vcpkg` 更新到上游最新提交，依赖使用其中的最新端口；设置 `CNODE_VCPKG_COMMIT` 可改用指定提交。BoringSSL 提供 TLS/QUIC 密码实现，overlay 保留 REALITY 与 VMess 所需接口补丁。`cmake/` 仅保留 vcpkg 配方、补丁、triplet 和 musl 工具链。

以下命令适用于 Linux x86-64、Bash。先安装 [mise](https://mise.jdx.dev/getting-started.html)，以及宿主工具（Debian/Ubuntu）：

```sh
sudo apt-get install build-essential binutils git curl zip unzip tar xz-utils pkg-config jq \
  autoconf autoconf-archive automake libtool perl nasm openssl
mise trust
mise install
mise run build
```

产物为 `build/musl/cnode`。默认 `BUILD_TESTING=OFF`，仅构建主程序；不安装测试依赖、不构建测试可执行文件。Ninja 与 vcpkg 使用自动并发；依赖、缓存和临时产物均位于 `build/`。

构建参数统一由 `mise run configure` 传给 CMake，不使用预设文件；额外 CMake 参数通过 `mise run configure -- -D选项=值` 传入。vcpkg 二进制缓存位于 `build/cache/vcpkg`，编译缓存位于 `build/cache/ccache`，CI 会持久化并跨提交恢复；依赖配置变化时仍可恢复旧缓存，由 vcpkg 的 ABI 校验和 ccache 的缓存键决定哪些结果可复用。保留这些目录可避免重复编译。

单元与 E2E 测试均使用 C++ GoogleTest，由 CTest 调度。测试必须显式启用：

```sh
mise run test
```

`mise run test` 构建 `cnode_tests` 并运行 CTest。功能测试分为 `unit` 和 `e2e` 标签；需要分步操作时：

```sh
mise run test:configure
mise exec -- cmake --build build/musl --target cnode_tests
mise exec -- ctest --test-dir build/musl --output-on-failure --no-tests=error --parallel -L '^unit$'
mise exec -- ctest --test-dir build/musl --output-on-failure --no-tests=error --parallel -L '^e2e$'
```

主程序与测试共用 `build/musl`。若只需要某个测试，可显式构建其 `cnode_*_test` 目标，再用 `mise exec -- ctest --test-dir build/musl --output-on-failure --no-tests=error -R <名称>` 执行。切回 `mise run build` 会关闭测试注册。

性能基准默认关闭，显式开启后通过独立的 `cnode_benchmarks` 目标和 CTest `benchmark` 标签运行；各基准的测量范围与口径见对应 `tests/*_benchmark.cpp`、`tests/e2e/*_benchmark.cpp` 文件头注释。真实进程基准可用 `CNODE_BENCHMARK_BINARY=/absolute/path/to/cnode` 指定待测二进制。启用基准时，功能回归使用 `-L '^(unit|e2e)$'`。

```sh
mise run test:configure -- -DBUILD_BENCHMARKS=ON
mise exec -- cmake --build build/musl --target cnode_benchmarks
mise exec -- ctest --test-dir build/musl --no-tests=error -L '^benchmark$' -V
```

官方参考程序互操作测试按需配置，使用本地可执行文件，不在测试期间下载。AnyTLS 参考程序可先用宿主 Go 准备，默认离线且要求固定提交的干净源码：

```sh
CNODE_ANYTLS_SOURCE=/path/to/anytls-go mise run reference:prepare
# 没有本地源码时，只有显式授权下载才会联网：
CNODE_REFERENCE_DOWNLOAD=ON mise run reference:prepare
```

配置参考程序后，仍通过同一 GoogleTest/CTest 入口运行：

```sh
mise run test:configure -- \
  -DCNODE_REFERENCE_GO="$(command -v go)" \
  -DCNODE_REFERENCE_ANYTLS_CLIENT="$PWD/build/reference/anytls/bin/anytls-client" \
  -DCNODE_REFERENCE_ANYTLS_SERVER="$PWD/build/reference/anytls/bin/anytls-server"
mise exec -- cmake --build build/musl --target cnode_tests
mise exec -- ctest --test-dir build/musl --output-on-failure --no-tests=error --parallel -L '^e2e$'
```

Xray 使用 `-DCNODE_REFERENCE_XRAY=/path/to/xray`，要求 `v26.10.31` 对应版本；Hysteria v1/v2 分别使用 `CNODE_REFERENCE_HYSTERIA1`、`CNODE_REFERENCE_HYSTERIA2`，可独立配置。Hysteria 支持带干净版本元数据的源码构建，以及按精确 SHA256 固定的[官方 v2.13.0 Linux amd64 发布文件](https://github.com/HyNetworks/hysteria/releases/tag/app/v2.13.0)。参考测试通过 `CNODE_REFERENCE_GO` 检查来源和构建元数据；AnyTLS 必须同时提供客户端与服务端。不配置参考程序时只注册本地可控对端 E2E，不把缺失参考程序计为测试通过。例如只跑 HY2 参考测试：

```sh
mise run test:configure -- \
  -DCNODE_REFERENCE_GO="$(command -v go)" \
  -DCNODE_REFERENCE_HYSTERIA2=/path/to/hysteria
mise exec -- cmake --build build/musl --target cnode_e2e_reference_hysteria
mise exec -- ctest --test-dir build/musl --no-tests=error \
  -R '^e2e\.reference_hysteria\.(HysteriaReference\.PanelV2_|.*/V2_)' -V
```

本地与 CI 使用同一份 mise 固定工具链和配置入口，均为 `Release`；vcpkg 跟随上游最新提交，CI 每次运行先解析一次最新提交，再供引导与缓存键共用。本地默认关闭 LTO（`CNODE_ENABLE_LTO=OFF`），仅 CI 开启 LTO（`-DCNODE_ENABLE_LTO=ON`）；测试配置统一运行 `mise run test:configure`。宿主发行版无需相同，不要求容器。CTest 使用不指定数量的 `--parallel`，按可用 CPU 自动调度。

CI 只对源码、测试、构建配置变更自动运行，纯文档和部署脚本变更不触发编译；也可手动运行。不设置工作流级并发分组，不同提交可同时运行。`build` job 复用同一构建树，`verify` 步骤统一执行单元、E2E 与静态 ELF 检查。vcpkg 缓存按 vcpkg 提交与依赖配置保存、ccache 按提交增量保存，两者在对应阶段成功后立即保存，不因后续测试失败丢失。仅分支 push 在验证通过后打包，`release` job 的 `publish` 步骤下载并发布产物；PR 和手动运行只验证。

## 架构总览

所有 TCP / UDP 逻辑请求（包括 Mux、AnyTLS 和 QUIC 子流）经过同一条数据链路；物理会话的认证与解复用不替代子请求各自的分发：

```text
Inbound Handler::Process
  -> Dispatcher::Dispatch（嗅探、强制出口或路由规则、未命中回退、请求策略）
  -> Outbound Handler::Process
  -> Relay（TCP / UDP / Mux）
```

每个数据 Worker 独立绑定同一组 `SO_REUSEPORT` 数据端口；连接与有状态会话一生固定在创建它的 Worker 上。Hysteria2 QUIC 连接通过内核态 CID 分流固定到原 Worker，客户端路径迁移后仍由原 Worker 服务。Hysteria2 只提供配置的服务端 UDP 端口，不实现端口跳跃；独立准入事件循环仅在 QUIC 已就绪的地址上尝试独占同端口 TCP 进行 TCPing（`accept` 后不发送字节并立即关闭）。端点已被占用则跳过探针，必需 TCP 入站优先，UDP 不受影响。XHTTP 会话归下行（GET）所在的 Worker，下行数据不跨 Worker；同一会话的上传无论落在哪个 Worker 的哪条连接上，都在该 Worker 完成解析，再经 Worker 间无锁 SPSC 队列交给会话，连接本身不迁移。SS2022 UDP 会话与 XUDP 流（Global ID 非零的 Mux UDP 子会话）归创建它的 Worker：客户端 NAT 重绑定后，或换一条连接续用同一 Global ID 时，数据报无论落到哪个 Worker 都在当地解密，再经 SPSC 队列交给原 Worker，出站 socket 与回包来源端口保持不变。主线程运行主控事件循环（承载面板同步、监控、证书自动续期与 DNS），独立准入事件循环承载全局准入协调器与 TCPing 探针，SS2022 TCP salt 与 VMess 会话防重放同构分片至各数据 Worker。

UDP 寻址与路由分流相互独立。Trojan、Shadowsocks、原生 UDP、Hysteria 与 UoT 非 connect 模式逐包寻址，按原始目标分流；某个目标的路由、解析或拨号失败只结束该子流，后续数据报可以重新建流。VLESS/VMess UDP、Mux 与 XUDP 子会话及 UoT connect 模式使用固定目标，通常直接转发；启用 QUIC 内容嗅探并需要选路时，同一目标上的普通 UDP 和不同 QUIC 连接仍可独立选路，最后一个子流失败即结束该请求。

分流时普通 UDP 以完整目标为键，QUIC 以目标、版本和 Initial DCID 为键并跟踪后续 CID；同一目标只有一个活跃子流且它是 QUIC 时，未识别的短头 CID（例如通过加密的 `NEW_CONNECTION_ID` 轮换）沿用该子流。若还有普通 UDP 或另一条 QUIC 子流，则丢弃无法唯一归属的短头包。每个子流独立嗅探、选路、出站、统计和记录访问日志。回包恢复该子流的原始目标，不同 FakeIP 即使解析到同一真实 IP，也不会共用路由或回包地址。

控制面从面板拉取节点、用户和规则，归一化为不可变运行时快照后原子发布到各 Worker。用户或规则的局部更新保留未变更的监听和资源，成功应用后才确认同步验证器；准备失败保留最后提交的配置。节点独立重试回滚或退役清理，期间仍保留相关端点，不阻塞其他节点发布不冲突的更新。用户列表解码、凭据派生、入站与 TLS 准备及用户索引构建在控制面常驻的单线程上执行。分层职责与边界规则见 [`AGENTS.md`](AGENTS.md)。

## 部署

一键部署脚本 `scripts/cnode.sh` 适用于带 systemd 的 Linux x86-64，需要 root、Bash（用于进程替换）以及 `curl`、`jq`、util-linux 的 `flock`。安装目录固定为 `/opt/cnode`，配置目录 `/opt/cnode/config`，日志目录 `/opt/cnode/log`，服务名 `cnode`。

部署或追加一个面板：

```sh
bash <(curl -sL https://raw.githubusercontent.com/grrhuipp/cnode/main/scripts/cnode.sh) \
  -name xxx -api_host https://panel.example.com -api_key xxx -node_id 1,2 -node_type vmess
```

必填 `-name`、`-api_host`、`-api_key`、`-node_id`（逗号分隔）、`-node_type`。可选项：

| 选项 | 说明 |
| --- | --- |
| `-dns <ip>` | 新建 `config.json` 时写入 `dns.servers`；省略则使用系统 `/etc/resolv.conf` |
| `-tls_enable true`、`-tls_cert <path>`、`-tls_key <path>` | 节点组启用程序内 TLS；成对提供证书与私钥路径，省略路径则设为显式 `selfSigned: true` |
| `-inbound_url`、`-outbound_url`、`-route_url <url>` | 覆盖下载 `inbounds.json`、`outbounds.json`、`routing.json` 片段并登记到 `config.json` 的 `includes` |
| `-v <tag>` | release tag，默认 `cnode-latest`；`latest` 表示 GitHub latest release |
| `-debug_file true` | 额外下载匹配的 `cnode-linux-amd64.debug` 符号文件 |

部署模式仅在缺少主配置时创建 `config.json`，按面板名及 `nodeType` 新增或更新节点组。同面板有多个同类型组时拒绝猜测。三个 URL 必须分别返回单键对象 `{"inbounds": [...]}`、`{"outbounds": [...]}` 或 `{"routing": {...}}`，不接受裸数组。脚本将原始片段登记到 `includes`，用候选二进制检查原配置和暂存配置，成功后才替换文件并重启服务。

无参运行只更新二进制、`geoip.dat` 和 `geosite.dat`，不改写已有面板或片段配置。旧安装器生成的 systemd 启动行会一并改为 `-c /opt/cnode/config/config.json`。缺少主配置、配置无效或下载校验失败时保留原文件，不重启。仅当运行文件变化且原服务仍活跃时重启；替换或重启失败时回滚并尝试恢复原服务。

## Release 产物

GitHub Release 仅发布 musl 全静态二进制及匹配的 `.debug` 符号文件：

```text
cnode-linux-amd64
cnode-linux-amd64.debug
```

CI 在打包前检查 ELF 不含动态解释器和共享库依赖。部署脚本默认只下载二进制，符号文件需显式 `-debug_file true`。x86-64 构建启用 BLAKE3 运行时 SIMD 分派并保留 portable 回退，不要求部署机器与构建机器具有相同指令集。

## 配置

### 文件与启动

单一主配置文件启动（默认当前目录 `config.json`）：

```text
config.json      主配置（可直接内联 panels / inbounds / outbounds / routing，或通过 includes 引入片段）
inbounds.json    可选片段对象 { "inbounds": [...] }（需列在 config.json 的 includes 中）
outbounds.json   可选片段对象 { "outbounds": [...] }（需列在 config.json 的 includes 中）
routing.json     可选片段对象 { "routing": { ... } }（需列在 config.json 的 includes 中）
geoip.dat        位于主配置文件所在目录（路由引用 geoip 时按需加载）
geosite.dat      位于主配置文件所在目录（路由引用 geosite 时按需加载）
```

`config.json` 与所有 `includes` 引入的片段文件顶层均必须是 JSON 对象；不会隐式扫描同目录下未列入 `includes` 的侧车文件。片段文件仅允许包含 `panels`、`inbounds`、`outbounds`、`routing` 四个集合键。主文件和片段必须是普通文件，同一文件不能通过不同路径、硬链接或符号链接重复引入。三个数组按主配置和片段顺序追加，`routing` 最多声明一次。仓库 `config/*.json.example` 是样例，实际文件名不带 `.example`。

所有本地配置对象执行封闭字段集校验：**出现任何未知字段、拼写或大小写错误的键名、重复键、非法 JSON、类型或取值错误均直接阻断启动**。

推荐部署目录：

```text
/opt/cnode/
  cnode
  config/   config.json inbounds.json outbounds.json routing.json geoip.dat geosite.dat
  log/      access_YYYY-MM-DD.log error_YYYY-MM-DD.log 及轮转后的 .gz
```

```sh
./cnode --check -c /opt/cnode/config/config.json
./cnode --config /opt/cnode/config/config.json
```

`-c, --config <file>` 指定主配置文件（不接受目录）。`-v, --version` 输出版本标识。`-t, --test` 显式启用 `test-vmess-10086` 测试入站；未传 `--test` 且未配置任何面板与静态入站时直接拒绝启动。

`--check` 执行启动前校验和准备，包括片段、路由引用的 geo 数据、证书、静态用户和出入站设置。成功输出 `Configuration valid` 并返回 0；配置失败返回 1，命令行用法错误返回 2。该模式不启动日志后台、不联系面板、不绑定端口，因此不验证端口是否被占用。`--check --test` 将测试入站也纳入冲突检查，不会监听测试端口。

### 键名与取值

- 所有本地配置键（含 `includes` 片段、`panels`、`nodes` 和嵌套 `settings`）**严格区分大小写，固定使用精确 `camelCase`**。重复键或未知键直接报错。
- 语义上大小写无关的值统一按小写处理：协议、`nodeType`、面板 `type`、`network`、`security`、日志级别、加密方法、`uot`、`flow`、`decryption`/`encryption`、`packetEncoding`、`auto`、`sendThroughStrategy`、`domainStrategy`、`dnsType`、Blackhole 响应类型、Host/SNI/`serverName`/gRPC `authority`。路径、gRPC `serviceName`、Header 值、标签、邮箱、UUID、密码、密钥与 padding 方案区分大小写。
- 未知枚举、空值、错误类型拒绝加载；路由引用不存在的 outbound 直接报错。
- IP 字段必须是完整地址：IPv4 四段无前导零，IPv6 可带数字 scope ID（如 `fe80::1%3`），不接受接口名 scope。单独的 host、listen、sendThrough 字段不接受端口、方括号或尾随内容；方括号只用于 endpoint/URL 中的 IPv6。出站服务器字段可使用 DNS 主机名。

### config.json

完整样例见 [`config/config.json.example`](config/config.json.example)。

| 字段 | 默认值与说明 |
| --- | --- |
| `log.logLevel` | `none`、`trace`、`debug`、`info`（默认）、`warning`、`error`，其他值拒绝启动 |
| `log.logDir`、`log.access`、`log.error` | 日志目录与基础文件名；显式空字符串报错；access 与 error 不能指向同一文件 |
| `log.rotateDaily`、`log.gzip`、`log.maxDays` | 默认均开启按日轮转与 gzip 压缩；`maxDays` 默认 15 天 |
| `workers` | 数据 Worker 数，`0` 为自动 |
| `blockQuic` | 默认 `"auto"`，按入站承载决定是否拦截代理内的 QUIC Initial。仅接受字符串 `"auto"`、`"on"`（全部拦截）、`"off"`（全部放行） |
| `dns.servers` | 见下文；省略使用系统 DNS，显式空数组报错 |
| `dns.timeout` | 秒，默认 5 |
| `dns.cacheSize` | 默认 10240，`0` 禁用缓存 |
| `dns.minTtl`、`dns.maxTtl` | 默认 60 / 3600 秒 |
| `limits.maxConnections`、`limits.maxConnectionsPerIp` | 全进程共享的连接配额，`0` 表示不限 |
| `limits.ipBan` | 见[认证失败限制](#认证失败限制) |
| `timeouts.handshake` | 握手阶段期限，秒，默认 60 |
| `timeouts.dial` | 出站拨号，秒，默认 10；目标解析出多个地址时按 RFC 8305 交替地址族、每 250 ms 发起下一次尝试，所有尝试共用这一个截止期（含 XHTTP 下行与独立上行目标的首个上行请求） |
| `timeouts.write` | 写期限，秒，默认 30 |
| `timeouts.connIdle` | 连接与 UDP 会话空闲超时，秒，默认 300；UDP association 的上行数据报与回包均刷新空闲计时（同 Xray） |
| `timeouts.uplinkOnly`、`timeouts.downlinkOnly` | 单方向结束后另一方向的剩余时间，秒，默认 5 / 5 |
| `includes` | 可选字符串数组，按顺序加载附加配置片段文件（相对路径基于主配置文件所在目录） |
| `panels`、`inbounds`、`outbounds`、`routing` | 面板、静态入站、静态出站与路由配置（可直接内联，也可拆分至 `includes` 文件） |

`blockQuic: "auto"` 放行 Shadowsocks 原生 UDP 和 Hysteria v1/v2 数据报，拦截由字节流承载的 UDP 中的 QUIC Initial（包括 VLESS、VMess、Trojan、Mux、XUDP 和 Shadowsocks / AnyTLS 的 UoT）。只看入站承载，不看出站、目标端口、`sniffing` 或 SNI。

拦截只阻止新握手，不封整个 UDP/443，也不影响节点自身的 Hysteria 连接。命中后不向目标转发：数据报小于 1200 字节时静默丢弃，否则 QUIC v1/v2 返回 `CONNECTION_REFUSED`，Draft-29 返回版本协商。客户端是否改用 TCP 取决于客户端实现。

`dns.servers` 每项为裸 IPv4/IPv6（默认端口 53）或带端口的 `127.0.0.1:5353`、`[::1]:5353`，只接受 IP。省略时启动加载一次 `/etc/resolv.conf` 的前 3 个 `nameserver`（端口 53），无可用项时使用 `127.0.0.1:53`，文件存在但读取失败则启动报错；运行期修改需重启生效。每次解析向上游并发发出一个 A 与一个 AAAA 查询，同一问题不重复在途（RFC 5452 §5）。查询走 UDP 并以 EDNS0 声明 1232 字节载荷，每次查询使用独立 socket 与内核随机分配的源端口（RFC 5452 §9.2），只接受该上游地址发回、ID 与问题段一致的应答；上游以 FORMERR/NOTIMP 表示不支持 EDNS 时不带 EDNS 重问一次，应答被截断（TC）或超过声明载荷时改用 TCP 向同一上游、同一端口重查，因此上游的 TCP 端口也需可达。每个上游上的一次查询（含上述重试）共用一个 `dns.timeout` 期限。应答只采信从查询名出发、沿 CNAME 链可达的记录，链外记录忽略，CNAME 成环或超过 11 跳按上游失败处理；地址 TTL 取链上记录的最小值。DNS 缓存只保存成功地址与无记录结果，临时失败不缓存；无记录结果按 RFC 2308 取权威段 SOA 的 min(SOA TTL, MINIMUM)，没有对应区的 SOA 时不缓存。零 TTL 结果不受 `minTtl` 延长。上游查询最终失败时以 `warning` 记录一次，负缓存命中按事件汇总，不逐连接刷告警。

### 面板

面板采用「面板连接实例 × `nodes[]` 节点组」两级结构，同一面板下的多协议节点共享面板连接凭据与 HTTP Keep-Alive 连接池，各节点组可按需覆盖外层默认监听、出口源绑定与 TLS 配置：

```json
{
  "name": "main-panel",
  "type": "V2board",
  "apiHost": "https://your-panel.com",
  "key": "your-api-key-here",
  "listenIp": "auto",
  "sendThrough": "auto",
  "enableDns": true,
  "nodes": [
    {
      "nodeIds": [1, 2, 3],
      "nodeType": "vmess"
    },
    {
      "nodeIds": [10],
      "nodeType": "trojan",
      "tls": {
        "enabled": true,
        "certFile": "/opt/cnode/certs/fullchain.pem",
        "keyFile": "/opt/cnode/certs/privkey.pem"
      }
    },
    {
      "nodeIds": [11],
      "nodeType": "hysteria2",
      "sendThrough": ["2001:db8:1234::/64"],
      "sendThroughStrategy": "ip_hash",
      "tls": {
        "enabled": true,
        "selfSigned": true
      }
    }
  ]
}
```

- `nodes[]` 必填非空；每项必填 `nodeIds`（正整数数组）与 `nodeType`（`vmess`、`vless`、`trojan`、`shadowsocks`、`anytls`、`hysteria`、`hysteria2`）。跨面板按归一化 `(apiHost, nodeFamily, nodeId)` 全局判重。
- 外层与 `nodes[]` 均支持 `listenIp`、`sendThrough` + `sendThroughStrategy`（与静态出站相同，支持 `"auto"` 源进源出、单个 IP 或 IP/CIDR 数组）、`enableDns`（默认 `true`）、`dnsType`、`proxyProtocol` 与 `tls`。
- `tls.enabled: true` 允许 cnode 终结节点 TLS（Hysteria v1/v2 必须启用），且必须二选一：成对配置 `certFile` 与 `keyFile`，或显式设置 `selfSigned: true`；`tls.enabled: false` 时不得残留证书路径或 `selfSigned: true`。
- `requestTimeout` 以秒为单位，默认 30，范围 1–3600，覆盖单次面板请求的 DNS、连接、TLS、发送和响应读取。
- 面板 HTTPS 使用系统 CA 校验证书与主机名，最低 TLS 1.2。连接或握手失败可换下一个地址；请求开始发送后失败不跨地址重发。
- 面板节点资源标签为 `panel/{Name}/{NodeID}/{protocol}/{port}`，可在路由 `inboundTag` 与日志筛选中使用；静态入站与出站标签不得使用 `panel/` 前缀。
- 面板下发字段以 xv2board `UniProxyController` 为契约：整数字段同时接受非负整数与纯十进制字符串，`tls` 另接受布尔值与 `"true"`/`"false"`。Hysteria 按 `version` 选择 v1/v2。面板下发的 Shadowsocks/Hysteria 混淆与 VLESS Encryption 不受支持，出现非空值时拒绝该节点。
- V2Board Shadowsocks 2022 节点自动使用面板 `server_key` 作为 identity PSK，并按 V2Board 规则从用户 UUID 构造用户 PSK。
- 面板接口异常（HTTP 错误、超时、无效响应、重复键或嵌套超过 128 层的 JSON、重复用户 `id`、非法正则）时保留最后成功的节点配置与用户。同一入站多个用户派生出相同凭据时本次用户更新失败；只有用户接口返回合法空列表才清空用户。
- 节点监听端点不得与其他节点或静态入站重叠（同端口下通配地址与具体地址视为冲突），冲突时本次更新失败，原监听继续服务。

### 静态入站、出站与路由

样例见 [`config/inbounds.json.example`](config/inbounds.json.example)、[`config/outbounds.json.example`](config/outbounds.json.example)、[`config/routing.json.example`](config/routing.json.example)。

- 静态入站通过单一可选 `outbound` 字段声明选路策略：省略时直接走内置 `"direct"`；设为字符串 `"<tag>"` 时强制走指定出站；设为对象 `{}` 或 `{"fallback": "<tag>"}`（`fallback` 省略默认 `"direct"`）时参与路由并在未命中时回落至 `fallback`。引用的出站标签不存在或为空拒绝启动。
- 静态入站的用户统一配置在 `settings.clients` 数组中：VMess/VLESS 使用 `id`（`flow` 仅用于 VLESS），其他协议使用 `password`。仅 Shadowsocks 2022 AES 方法可用 `settings.serverKey` 指定服务端身份主密钥，与用户密码分开。
- 面板节点自带的 freedom 出站是该节点路由未命中时的回退；命中规则始终优先。出口列表顺序不表达默认出口，明确的出口不存在时请求失败。
- 路由规则直接编写匹配字段与 `outboundTag`（不带 `type` 字段）。未写 `inboundTag` 的规则匹配所有入站；`network`、`inboundTag`、`user`、`source`、`protocol` 写成空字符串或空数组时拒绝启动。
- 启动时只加载路由实际引用的 geoip/geosite 分类；`geosite.dat` 中的 `regexp` 条目经无回溯线性正则引擎编译，数据文件缺失、损坏、引用的分类不存在或包含不支持的回溯正则时拒绝启动。
- `proxyProtocol`（静态入站与面板）：`"off"` 不探测，`"auto"`（默认）自动识别 PROXY v1/v2 或普通字节，`"on"` 强制要求。自动识别不验证来源，只应让可信前置代理访问。
- 本地配置 `streamSettings.network` 只接受规范名称：`tcp`、`ws`、`httpupgrade`、`http`、`h2`、`grpc`、`xhttp`，且只允许声明与当前 `network` 和 `security` 对应的子设置块。`xhttpSettings` 采用单层扁平字段（`path`、`host`、`mode`、`headers`、`noGrpcHeader`、`noSseHeader`、`downloadSettings`）。
- WebSocket 入站默认取 `X-Forwarded-For` 首个 IP 作为客户端地址；`wsSettings.realIpHeader` 可改用其他头，设为 `""` 关闭。该头可被伪造，仅应经可信代理访问，源端口记为 `:0`。
- WebSocket 与 HTTPUpgrade 入站按 URL 路径精确匹配配置（包括 `/`），查询字符串不参与路径匹配；Host 比较前去除首尾空白。
- TLS 入站（含 Hysteria v1/v2，必须显式设置 `streamSettings.security: "tls"`）必须在 `tlsSettings` 中二选一：成对配置 `certFile` 与 `keyFile`，或显式设置 `"selfSigned": true`（为配置的服务端名称或 `localhost` 自动签发并在到期前自动更新自签证书，客户端需信任自签证书）；两者不可混用，漏配时直接拒绝启动。文件在加载时读入，缺失、为空或超过 1 MiB 时拒绝加载。`tlsSettings.caFile` 同样在加载时读取，供 TLS 客户端验证对端。
- XHTTP `mode` 只接受 `auto`（或省略）、`packet-up`、`stream-up`、`stream-one`。
- REALITY 服务端支持 `dest`、`xver`（0/1/2）、`serverNames`、`shortIds`、`privateKey`、`minClientVer`、`maxClientVer`、`maxTimeDiff`、`mldsa65Seed`、`alpn`；客户端支持 `serverName`、`publicKey`、`shortId`、`fingerprint`（`chrome`/`firefox`/`safari`/`ios`/`android`/`edge`/`360`/`qq`/`random`）、`spiderX`、`mldsa65Verify`、`alpn`，ClientHello 与浏览器及 Xray 的 uTLS 预设一致，默认提供 ALPN `h2`、`http/1.1`。未认证连接透明回落到 `dest`，使用 `timeouts.dial`、`connIdle`、`write`、`uplinkOnly`、`downlinkOnly`。V2Board `tls=2` 节点自动同步为 REALITY。
- 所有出站 `settings` 统一采用单层扁平结构（不使用 `vnext` 或 `servers` 数组包装）；Trojan 出站的 TLS 参数（`serverName`、`allowInsecure`、`alpn`、`caFile`）统一在 `streamSettings.tlsSettings` 中配置。
- `tlsSettings.serverName` 非空时必须是 IP 或 DNS 主机名，不能填写端口或路径。非法值在配置加载时拒绝，`allowInsecure` 不跳过名称校验。
- VLESS 出站身份字段为 `id`，支持 UUID 或 1–30 字节自定义 ID，并按 [Xray 的 UUIDv5 映射](https://xtls.github.io/config/outbounds/vless.html#outboundconfigurationobject)处理。Vision flow 要求 TCP 搭配 TLS、REALITY 或 VLESS Encryption；与 Xray 一致，Vision 下的 UDP 一律以 XUDP 承载，默认拒绝 UDP/443，`xtls-rprx-vision-udp443` 仅放开该限制。`packetEncoding` 接受 `none`、`packetaddr`、`xudp`（默认）；[PacketAddr 与 XUDP](https://sing-box.sagernet.org/configuration/outbound/vless/#packet_encoding)分别对应 V2Ray 5+ 与 Xray 的 UDP 封装。
- VMess 出站 `security` 接受 `auto`、`aes-128-gcm`、`chacha20-poly1305`、`none`、`zero`。Shadowsocks 与 Trojan 的凭据字段为 `password`。
- Shadowsocks 出站省略 `method` 时使用 `aes-256-gcm`；SS2022 每段 PSK 必须符合方法密钥长度，身份链只支持 AES 方法。`uot` 接受字符串 `"off"`（默认）、`"v1"`、`"v2"`。Shadowsocks 与 AnyTLS 入站自动识别 UoT v1/v2。
- AnyTLS 出站：`idleSessionCheckInterval` 默认 30 秒，`idleSessionTimeout` 默认 60 秒，`minIdleSession` 默认 0。AnyTLS 入站通过 `settings.clients` 与 `settings.paddingScheme` 配置，padding 方案归一化后最多 65,535 字节，无效方案拒绝加载。
- 出站顶层 `sendThrough` 可填单个源 IP、`auto`，或按优先级排列的 IP/CIDR 数组：按目标地址族选第一个同族条目，CIDR 地址由 `sendThroughStrategy` 选择——`random`（默认）、`ip_hash`（按最初入站客户端 IP）或 `user_hash`（按入站标签与用户标识，无用户时回退 IP）。绑定失败不换源 IP，也不回退系统默认；没有同族条目时由系统选择。
- 代理出站顶层 `"passthrough": true`（默认 `false`）向下一跳 cnode 透传最初入站的标签、用户身份与客户端 IP，供下游 `ip_hash`/`user_hash` 与访问日志使用。
- Freedom `settings.domainStrategy` 接受 `AsIs`、`UseIP`、`UseIPv4`、`UseIPv6`、`UseIPv4v6`、`UseIPv6v4` 及对应 `Force*` 策略；TCP 与 UDP 的地址族选择均由拨号器执行。`settings.redirect` 为 TCP 目标的 `host:port`；源地址统一由出站顶层 `sendThrough` 配置。

### 认证失败限制

`config.json` 可独立开启 IPBan；省略时关闭，默认值如下：

```json
{
  "limits": {
    "ipBan": {
      "enabled": false,
      "failureLimit": 10,
      "windowSeconds": 60,
      "banSeconds": 180
    }
  }
}
```

- IPBan 按入站标签和 PROXY protocol 提供的非空客户端 IP 计数；直连 socket IP、HTTP 转发头不参与。启用后在传输握手前拒绝已封禁 IP，不踢掉已有连接。三个数值字段均为正整数，即使关闭也拒绝非法值。
- **失败凭据限制固定开启，不可配置**：同一入站、同一认证信息跨 IP 累计，60 秒内 10 次失败后拒绝 180 秒。支持 VLESS、Trojan、AnyTLS 和 Hysteria v1/v2；VMess、Shadowsocks 只使用可选 IPBan。`limits.credentialBan` 不是配置项，出现时按未知字段拒绝加载。
- 计数在所有 Worker 间共享，仅保存在内存，重启清空；认证成功不清零，封禁期间不续期。每种规则最多跟踪 16,384 个键；表满时新键不计数、不封禁，照常放行。凭据原文不写入日志。

## 资源上限与运行语义

以下为对使用者可见的固定预算；它们是本地资源限制，不是协议限制。

- 连接配额：`maxConnections`/`maxConnectionsPerIp` 是全进程值。一条 TCP 物理连接与其并发逻辑请求（Mux、AnyTLS、gRPC/XHTTP 子流）合计占 max(1, 并发逻辑请求数) 个额度。TCP 连接在读取 PROXY 头期间即占全局额度（负载均衡器的 socket 地址不计入按 IP 额度）；按 IP 额度在 TLS/REALITY 等传输握手开始前按客户端地址占用：启用 PROXY protocol 时为其提供的地址，否则为 socket 地址；配置了真实 IP 头的 WebSocket、HTTPUpgrade、HTTP 传输把对端视为可信前置代理，握手完成后才按转发地址（请求未带该头时按 socket 地址）占用。Hysteria 的 QUIC 连接只占全局额度，按 IP 额度按并发逻辑流计。按 IP 跟踪表满时，新地址不受按 IP 上限约束。
- 在线设备额度在认证与前置请求校验通过后申请，会话内在途任务收束后才释放；Mux、AnyTLS、QUIC 子流继承物理会话身份，不重复占用设备额度。同一面板节点换端口后，新旧连接按同一用户和 IP 去重，共用设备额度；旧连接在结束前仍计入在线设备与流量。
- 限速：每个转发方向按 bytes/s 独立限速，初始额度一秒流量，空闲最多积累两秒。
- TCP keepalive：空闲 60 秒后开始探测，间隔 10 秒，共 6 次。
- 文件描述符：启动时把 `RLIMIT_NOFILE` 软上限提升到硬上限（同 Go 运行时）；硬上限本身由 systemd `LimitNOFILE` 或 `ulimit -Hn` 提供，提升失败只记录日志、不阻断启动。
- 嗅探：TCP 复制至多 4 KiB 前缀；UDP QUIC 嗅探总窗口 200 ms、最多 64 个数据报、累计 64 KiB。
- DNS：每条上游应答最多取 64 个地址，其余记录仍参与校验与 TTL 计算。
- HTTP/2（gRPC、h2、XHTTP 服务端）：每连接最多 250 个并发流（与 Go net/http 即 Xray 服务端相同），超额 REFUSED_STREAM；已关闭流仍在收尾的请求另计，每连接最多 1000 个；流窗口 4 MiB、连接窗口 8 MiB。gRPC 单条消息正文最多 4 MiB。
- 面板 HTTP：每行最多 64 KiB，响应头（含临时响应及 trailer）累计最多 256 KiB，解码后响应体最多 64 MiB；这些预算不扩大普通代理传输的限制。
- XHTTP：每个 session 排队数据与并发上传共用 4 MiB 预算，最多 1024 个排队包、64 个在途上传。跨 Worker 上传：每对 Worker 之间已读取但会话尚未接收的 packet-up 数据最多 16 MiB，每个 stream-up 上传最多 1 MiB 缓冲占用在途；先于下行到达的上传（HTTP/1.1 与 HTTP/2）在请求握手期限内等待下行，超时重置该请求并释放会话预算与上传槽位。
- Mux：每连接最多 1,024 个子会话；未转发客户端数据共享 4 MiB 预算，降至 2 MiB 后恢复读取（与 Xray 相同的队头阻塞语义）。
- AnyTLS 入站：每个 Session 最多 128 条未结束子流，子流从 SYN 起受 `timeouts.handshake` 绝对期限约束；每条子流接收队列最多 65,535 字节有效数据。
- 原生 UDP：每 Worker 最多 4096 个出站 UDP socket、4096 个存活入站 association、8192 份排队数据报、64 MiB 排队缓冲；满额拒绝新请求，不驱逐已有请求。每个逻辑 UDP 请求独占一个出站 socket，源端口在请求期间不变。上行半关闭后在 `downlinkOnly` 窗口内继续收包。每个 association 最多排队 256 个上行数据报（512 KiB），超出的数据报丢弃、association 保留（同 Xray UDP 入站的溢出丢弃）；回包写入监听 socket 的队列满时等待，不丢弃。单个回包因目的地错误（如 EMSGSIZE、ENETUNREACH、EPERM）发送失败时只丢弃该数据报，同一监听 socket 上其他会话的回包继续发送。监听与出站 UDP socket 分别请求 4 MiB 与 1 MiB 内核接收缓冲（受 `net.core.rmem_max` 限制）。
- UDP 路由子流：每个 association 同时最多 64 个目标、64 个路由子流和 512 个 QUIC CID alias，子流结束后释放其目标与 alias；每个子流最多排队 512 个数据报或 512 KiB（同 Xray 默认的每链路 pipe），association 子流队列合计最多 4 MiB。队列满时暂停读取上游而不丢包、不结束子流。Mux 与 XUDP 的 UDP 回包在连接 UDP 预算（4 MiB）用尽时等待，Hysteria 回包在 QUIC 数据报队列满时等待（同 quic-go）；跨 Worker 转交的 XUDP 回包不等待，超出补发上限即丢弃。
- Hysteria：每个监听 socket 的共享发送队列最多 1024 个包，满时暂停相关连接写出、排空到一半后恢复，不关闭连接。UDP 分片重组：5 秒无新片或 15 秒整体期限即丢弃该轮分片，不关闭会话；同时最多 64 组未完成分片，超出时淘汰最早开始的一组。HTTP/3 请求流只按实际消费的字节归还流控额度。Hysteria v1 服务端使用 BBR v2 拥塞控制，与官方 v1 客户端线协议互通，但带宽控制行为不是 Brutal。
- VMess 重放窗口 180 秒，最多 65,536 项，满时拒绝新记录。
- SS2022 TCP 按 [SIP022 §3.1.5](https://shadowsocks.org/doc/sip022.html#_3-1-5-replay-protection) 记录已认证请求的 salt：进程级去重，保留 65 秒，最多 262,144 项；满时拒绝新记录，不提前淘汰未过期项。重放或跟踪容量拒绝不计入认证失败封禁。
- SS2022 UDP 与 XUDP：多 Worker 下，找不到已有归属且无法登记新会话时，不在本地另建同一会话。已有会话仍交给原 Worker。
- XUDP：Global ID 按入站及其报告的用户身份（ID、email）区分；没有子会话承载的流保留 1 分钟后结束，期间回包最多暂存 256 个（512 KiB）。每个 Worker 最多 16,384 个流，含正在申请的名额。仅当本地名额已满且确认该 Global ID 没有既有归属时，子会话按普通 Mux UDP 处理。跨 Worker 转交的数据报在对端暂不可收时最多排队 1,024 个，超出丢弃。
- TLS 读取以 `close_notify` 为正常结束，未收到关闭通知的断开按截断错误处理。

### 流量上报

- V2Board 上报包含用户流量与在线设备。`online` 统计本 push 周期内产生过流量的不同 UID；人数为 0 时也发送空 `/push`。首次配置生效一个 `push_interval` 后开始上报。新配置准备、失败回滚或旧资源清理期间，按已生效配置继续上报；缩短周期可提前下次上报，延长周期不推迟已安排的上报。
- 流量增量只保存在内存。采集、合并或首次尝试写 HTTP 请求前失败（包括 DNS、TCP 连接及 TLS 握手失败），增量保留到下次合并续报。面板没有幂等键；一旦尝试写请求，写失败、取消、超时、响应中断或 HTTP 非 200 都可能已计费。该批不再重发，`warning` 日志记录 `Traffic dropped` 及用户数和字节数。
- 正常停止在收束会话后做最后一次上报，失败即丢弃；进程崩溃或 SIGKILL 时未上报的增量丢失。
- 流量和在线设备上报收到 HTTP 非 200 响应时，warning 日志记录状态码与正文摘要：内容最多 256 字节，截断时追加 `...`，换行合并、控制字符清理；普通错误字段不做过滤，但已知 API Key 的直接回显会遮蔽。HTTP 200 的成功判定不变，不解析正文中的业务错误码。

### 停机

收到停机信号后先关闭新连接准入、取消面板与监控，再收束请求并上报最终流量，最后停止各 Worker；数据面的在途操作结束后才收束独立准入协调器，不等待代理流量自然排空。转发载荷只按成功写出的字节计入流量。

## 日志格式

控制台采用 [XrayR v25.3.6](https://github.com/XrayR-project/XrayR/blob/974abc9a98d8b64f7f0a7b7b3044140087a1bc4e/service/controller/controller.go) 的 logrus 文本风格，访问和错误文件采用 Xray 文本风格；三个通道不混用前缀。默认 `access` / `error` 配置作为基础文件名，运行时写入 `access_YYYY-MM-DD.log` / `error_YYYY-MM-DD.log`，历史日志轮转后压缩为 `.gz`，`maxDays` 控制保留天数。不提供集中上传。

**控制台**：显示启动、配置、面板状态、上报结果和资源统计。时间为带本地时区偏移的 RFC3339；面板记录附加 `Host`（只保留 origin）、`ID`、`Name`、`Type`，未知字段省略。

```text
time="2026-11-05T12:30:00+08:00" level=info msg="Panel status: state=ready inbound=ready protocol=vless port=443 network=tcp users=128 rules=12 pull=60s push=60s" Host="https://panel.example.com" ID=1041 Name=main Type=vless
```

`Panel status` 每 60 秒输出一次，`state` 取 `connecting / ready / degraded / missing / unavailable`，含义见 [`docs/local_logging.md`](docs/local_logging.md#4-文件和后端)。`info` 级别周期资源日志按 `Runtime activity / memory / traffic / DNS cache`、`Process descriptors`、`Worker activity / UDP resources / UDP traffic`、`Panel node totals` 分行输出；FD 采样不可用时显示 `unknown`。

**访问文件**：只记录访问事实，不带日志级别。接受为 `accepted`，认证、配额与策略拒绝为 `rejected` 并说明原因。嗅探成功时追加 `sniff:<protocol>`；嗅探目标参与路由或替换实际目标时写为 `sniff:<protocol>|<host>:<port>`。`user:` 是数字 UID，`email:` 是用户标识（与 UID 相同时不重复）；收到上游 `passthrough` 元数据时追加 `origin:<ip>|<tag>|<uid>|<email>`；`sendThrough:` 是实际连接的本地地址。认证前不记录候选用户。

```text
2026/11/05 12:30:01.123456 from 192.0.2.10:52000 accepted tcp:example.com:443 [vless-in -> direct] user:123 email:user@example.com sendThrough:198.51.100.2
2026/11/05 12:30:01.234567 from 192.0.2.11:52001 accepted udp:198.18.1.96:443 [ss-in -> us] sniff:quic|chatgpt.com:443 user:124
2026/11/05 12:30:02.123456 from 192.0.2.10:52002 rejected authentication failed: no matching user [vless-in]
```

**错误文件**：受 `logLevel` 控制的诊断，时间精确到微秒。连接记录带完整 64 位连接 ID、组件、已有路由与已确认 UID。

```text
2026/11/05 12:30:02.123456 [Warning] [4294967303] proxy/vless: [vless-in] authentication failed from 192.0.2.10:52001 > no matching user
```

控制台普通诊断同样遵守 `logLevel`，连接认证失败不刷控制台；面板警告与错误同时进入控制台和错误文件。常规控制台 Error 使用 stderr，其余级别使用 stdout；日志后端自身的故障与恢复诊断走 stderr。`none` 不隐藏访问事实或致命启动失败。正常 EOF、取消和停机不输出 Warning/Error。

日志统一转义换行、NUL、ESC 等控制字符，控制台消息同时转义引号与反斜杠；不记录 UUID、密码、认证摘要、密钥或原始认证包。HTTP 诊断去除 URL 用户信息、query 和 fragment；面板 HTTP 失败不回显响应正文。控制台与文件使用独立有界异步输出，慢控制台读者不阻塞服务；队列容量与故障恢复见[本地日志规范](docs/local_logging.md#4-文件和后端)。

## 代码组织

```text
include/              公共 API 和窄接口
src/app/              Worker、DNS、dispatcher、router、proxyman、准入与监控、bootstrap
src/proxy/            协议实现
src/transport/        传输层实现
src/controller/       控制面节点同步与流量上报
src/api/              面板 API client
src/infra/            配置、JSON、日志、校验
src/common/           通用类型、缓冲、队列、在线配额、会话、mux
src/geo/              geoip / geosite 数据读取
src/sniff/            HTTP / TLS / QUIC sniffing
config/               示例配置
scripts/              部署与更新脚本
```
