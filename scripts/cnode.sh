#!/bin/sh

# cnode 一键部署脚本
# 用法: bash <(curl -sL <url>) -name xxx -api_host xxx -api_key xxx -node_id 1,2 -node_type vmess
# 无参数时更新二进制和 geodata，并迁移 timeouts.idle；部署模式添加/覆盖一个 panel，
# 其余已有配置保留，
# 指定 URL 的 sidecar 文件会覆盖下载。

ALLOWED_OPTIONS="name api_host api_key node_id node_type dns tls_enable tls_cert tls_key outbound_url route_url inbound_url v debug_file"
REQUIRED_OPTIONS="name api_host api_key node_id node_type"

INSTALL_DIR="/opt/cnode"
CONFIG_DIR="$INSTALL_DIR/config"
BIN_PATH="$INSTALL_DIR/cnode"
SERVICE_NAME="cnode"
REPO="grrhuipp/cnode"
LOG_DIR="$INSTALL_DIR/log"
CONFIG_JSON="$CONFIG_DIR/config.json"

# ============================================================================
# 参数解析
# ============================================================================

usage() {
    echo "用法: bash <(curl -sL ...) [选项]"
    echo ""
    echo "不带参数时：更新 cnode 二进制（默认 cnode-latest release）和 geoip/geosite 数据"
    echo ""
    echo "必填选项:"
    for opt in $REQUIRED_OPTIONS; do
        echo "  -$opt <value>"
    done
    echo ""
    echo "可选选项:"
    echo "  -dns <ip>              DNS 服务器（默认使用系统 /etc/resolv.conf）"
    echo "  -tls_enable true       启用 TLS（trojan 需要）"
    echo "  -tls_cert <path>       TLS 证书路径"
    echo "  -tls_key <path>        TLS 私钥路径"
    echo "  -outbound_url <url>    远程 outbounds.json 下载地址（指定则覆盖下载）"
    echo "  -route_url <url>       远程 routing.json 下载地址（指定则覆盖下载）"
    echo "  -inbound_url <url>     远程 inbounds.json 下载地址（指定则覆盖下载）"
    echo "  -v <version>           指定 release tag（默认 cnode-latest；latest 表示 GitHub latest）"
    echo "  -debug_file true       额外下载 release 对应的 .debug 符号文件"
    exit 1
}

parse_options() {
    while [ $# -gt 0 ]; do
        case "$1" in
            -*)
                opt="${1#-}"
                valid=0
                for allowed in $ALLOWED_OPTIONS; do
                    if [ "$opt" = "$allowed" ]; then
                        valid=1
                        break
                    fi
                done
                if [ "$valid" -eq 0 ]; then
                    echo "未知选项: $1"
                    usage
                fi
                shift
                if [ $# -eq 0 ]; then
                    echo "选项 -$opt 缺少参数"
                    usage
                fi
                eval "$opt=\$1"
                ;;
            *)
                echo "无法识别的参数: $1"
                usage
                ;;
        esac
        shift
    done
}

has_deploy_options() {
    for req in $REQUIRED_OPTIONS; do
        eval "value=\$$req"
        if [ -n "$value" ]; then
            return 0
        fi
    done
    return 1
}

validate_deploy_inputs() {
    if ! printf '%s\n' "$node_id" | grep -Eq '^[1-9][0-9]*(,[1-9][0-9]*)*$'; then
        echo "错误: -node_id 必须是正整数或逗号分隔的正整数列表（例如 1 或 1,2）: $node_id" >&2
        return 1
    fi
    if ! NODE_ID_JSON=$(printf '%s\n' "$node_id" | tr ',' '\n' | jq -s -e '
        if length == 0 or any(.[]; type != "number" or . < 1 or . > 2147483647 or floor != .)
            or (unique | length) != length then
            error("invalid node_id")
        else . end
    ' 2>/dev/null); then
        echo "错误: -node_id 包含重复或超出 int32 范围的节点 ID: $node_id" >&2
        return 1
    fi
    if [ -n "$dns" ] && ! printf '%s\n' "$dns" | grep -Eq '^[0-9A-Fa-f:.%\[\]]+$'; then
        echo "错误: 无效的 -dns 参数: $dns" >&2
        return 1
    fi
}

# ============================================================================
# 依赖安装
# ============================================================================

install_dependency() {
    if command -v "$1" >/dev/null 2>&1; then
        return 0
    fi
    echo "$1 未安装，尝试自动安装..."
    if command -v apt-get >/dev/null 2>&1; then
        apt-get update -qq && apt-get install -y -qq "$2"
    elif command -v yum >/dev/null 2>&1; then
        yum install -y "$2"
    elif command -v dnf >/dev/null 2>&1; then
        dnf install -y "$2"
    elif command -v pacman >/dev/null 2>&1; then
        pacman -S --needed --noconfirm "$2"
    elif command -v zypper >/dev/null 2>&1; then
        zypper install -y "$2"
    else
        echo "未找到支持的包管理器，请手动安装 $1。"
        return 1
    fi
}

# ============================================================================
# 发布候选准备（不修改现有文件）
# ============================================================================

prepare_binary() {
    ASSET_NAME="cnode-linux-amd64"
    RELEASE_TAG="${v:-cnode-latest}"
    if [ "$RELEASE_TAG" = "latest" ]; then
        RELEASE_API_URL="https://api.github.com/repos/$REPO/releases/latest"
        RELEASE_ASSET_BASE="https://github.com/$REPO/releases/latest/download"
    else
        RELEASE_API_URL="https://api.github.com/repos/$REPO/releases/tags/$RELEASE_TAG"
        RELEASE_ASSET_BASE="https://github.com/$REPO/releases/download/$RELEASE_TAG"
    fi
    RELEASE_INFO=$(curl -fsSL --connect-timeout 10 --max-time 30 --retry 2 \
        -H "Accept: application/vnd.github+json" \
        -H "User-Agent: cnode-installer" \
        "$RELEASE_API_URL" 2>/dev/null) || RELEASE_INFO=""
    REMOTE_ID=$(printf '%s' "$RELEASE_INFO" | jq -r '.body // ""' 2>/dev/null \
        | sed -n 's/.*build_id: \([^,[:space:]]*\).*/\1/p' | head -1)
    if [ -z "$REMOTE_ID" ]; then
        echo "警告: 找不到发布 build_id，将只校验二进制的版本标识。"
    fi

    if ! download_release_asset "$ASSET_NAME" "$INSTALL_STAGE/cnode.new" \
        || ! chmod 0755 "$INSTALL_STAGE/cnode.new" \
        || ! NEW_ID=$(timeout 3 "$INSTALL_STAGE/cnode.new" -v 2>/dev/null); then
        echo "错误: cnode 下载失败或候选无法执行。" >&2
        return 1
    fi
    case "$NEW_ID" in
        release:?*)
            case "${NEW_ID#release:}" in
                *[!A-Za-z0-9._-]*) NEW_ID="" ;;
            esac
            ;;
        *) NEW_ID="" ;;
    esac
    if [ -z "$NEW_ID" ] || { [ -n "$REMOTE_ID" ] && [ "$NEW_ID" != "release:$REMOTE_ID" ]; }; then
        echo "错误: cnode 候选版本标识不符合发布版本。" >&2
        return 1
    fi

    if [ "${debug_file:-false}" = "true" ]; then
        if ! download_release_asset "$ASSET_NAME.debug" "$INSTALL_STAGE/$ASSET_NAME.debug.new" \
            || ! chmod 0644 "$INSTALL_STAGE/$ASSET_NAME.debug.new"; then
            echo "错误: 下载 .debug 文件失败。" >&2
            return 1
        fi
    fi
}

download_release_asset() {
    ASSET_URL=$(printf '%s' "$RELEASE_INFO" \
        | jq -r --arg asset "$1" '.assets[]? | select(.name == $asset) | .browser_download_url // empty' \
            2>/dev/null | head -1)
    curl -fsSL --connect-timeout 10 --max-time 180 --retry 3 \
        "${ASSET_URL:-$RELEASE_ASSET_BASE/$1}" -o "$2" && [ -s "$2" ]
}

prepare_geo_file() {
    # 仅比较摘要，不让远端校验文件决定要读取的本地路径。
    if ! curl -fsSL --connect-timeout 10 --max-time 180 --retry 3 "$1" -o "$2" \
        || [ ! -s "$2" ] \
        || ! CHECKSUM=$(curl -fsSL --connect-timeout 10 --max-time 30 --retry 3 "$1.sha256sum") \
        || ! CANDIDATE_HASH=$(sha256sum < "$2") \
        || [ "${CHECKSUM%%[[:space:]]*}" != "${CANDIDATE_HASH%% *}" ] \
        || ! chmod 0644 "$2"; then
        echo "错误: $3 下载失败、文件为空或 SHA-256 不匹配。" >&2
        return 1
    fi
}

prepare_geodata() {
    prepare_geo_file "https://github.com/v2fly/geoip/releases/latest/download/geoip.dat" \
        "$CONFIG_STAGE/geoip.dat.new" geoip.dat &&
    prepare_geo_file "https://github.com/v2fly/domain-list-community/releases/latest/download/dlc.dat" \
        "$CONFIG_STAGE/geosite.dat.new" geosite.dat
}

# ============================================================================
# systemd 服务
# ============================================================================

install_service() {
    cat > "/etc/systemd/system/$SERVICE_NAME.service" <<EOF
[Unit]
Description=cnode proxy server
After=network.target

[Service]
Type=simple
ExecStart=$BIN_PATH --config-dir $CONFIG_DIR
Restart=always
RestartSec=5
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
EOF

    systemctl daemon-reload
    systemctl enable "$SERVICE_NAME"
    echo "systemd 服务已创建: $SERVICE_NAME"
}

# ============================================================================
# 暂存部署配置（全部写入 CONFIG_STAGE，经事务原子发布与失败回滚）
# ============================================================================

write_default_config_template() {
    DNS_SERVERS_LINE=""
    if [ -n "$dns" ]; then
        DNS_SERVERS_LINE="    \"servers\": [\"$dns\"],
"
    fi
    cat > "$1" <<EOF
{
  "log": {
    "loglevel": "info",
    "access": "$LOG_DIR/access.log",
    "error": "$LOG_DIR/error.log",
    "logDir": "$LOG_DIR"
  },
  "workers": 0,
  "dns": {
${DNS_SERVERS_LINE}    "timeout": 5,
    "cacheSize": 10240,
    "minTTL": 60,
    "maxTTL": 3600
  },
  "timeouts": {
    "handshake": 60,
    "dial": 10,
    "write": 30,
    "connIdle": 300
  },
  "panels": []
}
EOF
    chmod 0600 "$1"
}

prepare_sidecar() {
    [ -n "$1" ] || return 0
    echo "下载 $2: $1"
    if ! curl -fsSL --connect-timeout 10 --max-time 180 --retry 3 \
        "$1" -o "$CONFIG_STAGE/$2.new" \
        || ! jq -e . "$CONFIG_STAGE/$2.new" >/dev/null 2>&1 \
        || ! chmod 0644 "$CONFIG_STAGE/$2.new"; then
        rm -f "$CONFIG_STAGE/$2.new"
        echo "错误: $2 下载失败或不是有效 JSON，保留原文件。" >&2
        return 1
    fi
}

prepare_sidecars() {
    [ "$DEPLOY" -eq 1 ] || return 0
    prepare_sidecar "$inbound_url" inbounds.json &&
    prepare_sidecar "$outbound_url" outbounds.json &&
    prepare_sidecar "$route_url" routing.json
}

# ============================================================================
# 配置文件校验
# ============================================================================

inspect_config_json() {
    # 普通 jq 对象会吞掉同名键；从流事件检查每个打开的对象，再重建原文档。
    jq -n --stream --argjson migrate "$2" '
        def checked_events(events):
            foreach events as $event ([];
                $event[0] as $path |
                if ($event | length) == 1 then .[:(($path | length) - 1)]
                else
                    reduce range(([(length - 1), 0] | max); ($path | length)) as $i (.;
                        $path[$i] as $key |
                        if ($key | type) == "string" then
                            ($key | ascii_downcase) as $folded |
                            if .[$i][$folded] then error("config.json 中存在重复或大小写冲突的字段")
                            else .[$i][$folded] = true end
                        else .[$i] = {} end)
                end;
                $event);
        def uint32:
            type == "number" and . >= 0 and . <= 4294967295 and floor == .;
        [fromstream(checked_events(inputs))] |
        if length != 1 or (.[0] | type) != "object" then
            error("config.json 必须包含一个 JSON 对象")
        else .[0] end |
        if any(to_entries[] | select(.key | ascii_downcase | IN("log", "dns", "limits"));
            .value | type != "object") then
            error("log、dns 和 limits 必须是对象")
        else . end |
        if any(to_entries[] | select(.key | ascii_downcase == "panels");
            .value | type != "array" or any(.[]; type != "object")) then
            error("panels 必须是对象数组")
        else . end |
        (keys_unsorted | map(select(ascii_downcase == "timeouts")) | .[0]) as $timeouts |
        if $timeouts == null then empty
        elif (.[$timeouts] | type) != "object" then error("timeouts 必须是对象")
        else
            .[$timeouts] as $settings |
            ($settings | keys_unsorted | map(select(ascii_downcase == "idle")) | .[0]) as $idle |
            if any($settings | to_entries[] | select(.key | ascii_downcase |
                    IN("handshake", "dial", "write", "connidle", "uplinkonly", "downlinkonly"));
                    .value | ((uint32 and (tostring | test("^[0-9]+$"))) | not)) then
                error("timeouts 字段必须是 uint32 整数")
            elif $idle == null then empty
            elif any($settings | keys_unsorted[]; ascii_downcase == "connidle") then
                error("timeouts 同时包含 idle 和 connIdle")
            elif ($settings[$idle] | uint32 | not) or $settings[$idle] == 0 then
                error("timeouts.idle 必须是 uint32 正整数")
            elif $migrate then
                .[$timeouts] |= with_entries(
                    if .key == $idle then .key = "connIdle" | .value |= floor else . end)
            else empty end
        end
    ' "$1"
}

prepare_config() {
    CONFIG_REVISION=$(file_revision "$CONFIG_JSON") || return 1
    if [ "$CONFIG_REVISION" = missing ]; then
        if [ "$DEPLOY" -eq 1 ]; then
            write_default_config_template "$CONFIG_STAGE/config.json.base" || return 1
        else
            return 0
        fi
    else
        if ! cp -p "$CONFIG_JSON" "$CONFIG_STAGE/config.json.old" \
            || ! inspect_config_json "$CONFIG_STAGE/config.json.old" true > "$CONFIG_STAGE/config.json.new"; then
            echo "错误: 无法验证或迁移 config.json，保留现有文件。" >&2
            return 1
        fi
        config_still_current || return 1
        if [ -s "$CONFIG_STAGE/config.json.new" ]; then
            MIGRATED_CONN_IDLE=1
            cp --attributes-only --preserve=mode,ownership \
                "$CONFIG_STAGE/config.json.old" "$CONFIG_STAGE/config.json.new" || return 1
        else
            rm -f "$CONFIG_STAGE/config.json.new"
        fi
    fi

    if [ "$DEPLOY" -eq 1 ]; then
        stage_panel_upsert || return 1
    fi
}

# ============================================================================
# 暂存添加/覆盖 panel
# ============================================================================

stage_panel_upsert() {
    PANEL_JSON=$(jq -n \
        --arg name "$name" \
        --arg api_host "$api_host" \
        --arg api_key "$api_key" \
        --argjson node_ids "$NODE_ID_JSON" \
        --arg node_type "$node_type" \
        '{
            name: $name,
            type: "V2board",
            apiHost: $api_host,
            key: $api_key,
            nodeIDs: $node_ids,
            nodeType: $node_type,
            listenIP: "auto",
            sendIP: "auto",
            enableDNS: true,
            tlsEnable: false,
            tlsCert: "",
            tlsKey: ""
        }') || return 1

    if [ "$tls_enable" = "true" ]; then
        PANEL_JSON=$(printf '%s\n' "$PANEL_JSON" | jq \
            --arg cert "$tls_cert" \
            --arg key  "$tls_key" \
            '.tlsEnable = true
             | if $cert != "" then .tlsCert = $cert else . end
             | if $key  != "" then .tlsKey = $key else . end') || return 1
    fi

    if [ -f "$CONFIG_STAGE/config.json.new" ]; then
        PANEL_SOURCE="$CONFIG_STAGE/config.json.new"
    elif [ -f "$CONFIG_STAGE/config.json.old" ]; then
        PANEL_SOURCE="$CONFIG_STAGE/config.json.old"
    else
        PANEL_SOURCE="$CONFIG_STAGE/config.json.base"
    fi

    # Match keys case-insensitively, preserving unrelated spelling; panel name is case-sensitive.
    if ! jq --arg name "$name" --argjson panel "$PANEL_JSON" '
        (keys_unsorted | map(select(ascii_downcase == "panels")) | .[0] // "panels") as $key |
        .[$key] = [(.[$key] // [])[] |
            select((with_entries(.key |= ascii_downcase) | .name) != $name)] + [$panel]
    ' "$PANEL_SOURCE" > "$CONFIG_STAGE/config.json.panel" \
        || ! inspect_config_json "$CONFIG_STAGE/config.json.panel" false >/dev/null; then
        echo "错误: panel 配置生成或校验失败，保留原文件。" >&2
        return 1
    fi

    if [ -f "$CONFIG_STAGE/config.json.old" ]; then
        cp --attributes-only --preserve=mode,ownership \
            "$CONFIG_STAGE/config.json.old" "$CONFIG_STAGE/config.json.panel" || return 1
    else
        chmod 0600 "$CONFIG_STAGE/config.json.panel" || return 1
    fi
    mv -f "$CONFIG_STAGE/config.json.panel" "$CONFIG_STAGE/config.json.new" || return 1
}

# ============================================================================
# 更新事务
# ============================================================================

# 同一文件系统内逐个原子替换；每次替换前已备齐该批文件的回滚副本。
# fd 9 保持到整个部署退出，避免另一份脚本在侧车和 panel 仍在写入时开始更新。
lock_installation() {
    mkdir -p "$INSTALL_DIR" "$CONFIG_DIR" || return 1
    exec 9<"$INSTALL_DIR"
    if ! flock -nx 9; then
        echo "错误: 另一项部署或更新正在进行，或无法获取部署锁。" >&2
        return 1
    fi
}

file_revision() {
    if [ -L "$1" ] || { [ -e "$1" ] && [ ! -f "$1" ]; }; then
        echo "错误: 更新目标不是普通文件: $1" >&2
        return 1
    elif [ -f "$1" ]; then
        # 不使用 ctime：创建回滚硬链接和 rename 都会改变它。
        stat -c '%d:%i:%f:%u:%g:%s:%y' -- "$1"
    else
        echo missing
    fi
}

update_paths() {
    case "$1" in
        cnode|cnode-linux-amd64.debug) TARGET="$INSTALL_DIR/$1"; STAGED="$INSTALL_STAGE/$1" ;;
        *) TARGET="$CONFIG_DIR/$1"; STAGED="$CONFIG_STAGE/$1" ;;
    esac
}

config_still_current() {
    EXPECTED_CONFIG="$CONFIG_REVISION"
    if [ -f "$CONFIG_STAGE/config.json.after" ] && [ ! -e "$CONFIG_STAGE/config.json.new" ]; then
        IFS= read -r EXPECTED_CONFIG < "$CONFIG_STAGE/config.json.after" || return 1
    fi
    CURRENT_CONFIG=$(file_revision "$CONFIG_JSON") || return 1
    if [ "$CURRENT_CONFIG" != "$EXPECTED_CONFIG" ] ||
        { [ "$EXPECTED_CONFIG" = "$CONFIG_REVISION" ] && [ "$EXPECTED_CONFIG" != missing ] &&
            ! cmp -s "$CONFIG_JSON" "$CONFIG_STAGE/config.json.old"; }; then
        echo "错误: config.json 已在更新期间变更，保留该编辑并中止更新。" >&2
        return 1
    fi
}

plan_update() {
    for FILE in cnode geoip.dat geosite.dat cnode-linux-amd64.debug config.json inbounds.json outbounds.json routing.json; do
        update_paths "$FILE"
        [ -f "$STAGED.new" ] || continue
        BEFORE=$(file_revision "$TARGET") || return 1
        if { [ "$FILE" != cnode ] || [ -x "$TARGET" ]; } && [ "$BEFORE" != missing ] &&
            cmp -s "$STAGED.new" "$TARGET"; then
            continue
        fi
        if [ "$FILE" != config.json ] && [ "$BEFORE" != missing ]; then
            ln -T "$TARGET" "$STAGED.old" || return 1
        fi
        printf '%s\n' "$BEFORE" > "$STAGED.before" || return 1
        file_revision "$STAGED.new" > "$STAGED.after" || return 1
        CHANGED_FILES="$CHANGED_FILES $FILE"
        if [ "$FILE" != cnode-linux-amd64.debug ]; then
            RUNTIME_CHANGED=1
        fi
    done
}

publish_update() {
    config_still_current || return 1
    for FILE in $CHANGED_FILES; do
        update_paths "$FILE"
        IFS= read -r BEFORE < "$STAGED.before" || return 1
        CURRENT=$(file_revision "$TARGET") || return 1
        if [ "$CURRENT" != "$BEFORE" ]; then
            echo "错误: $FILE 在更新期间变更。" >&2
            return 1
        fi
        # 先登记尝试；若 rename 未发生，候选仍在暂存目录，回滚会跳过。
        ATTEMPTED_FILES="$FILE $ATTEMPTED_FILES"
        if ! mv -fT "$STAGED.new" "$TARGET"; then
            echo "错误: 无法替换 $FILE。" >&2
            return 1
        fi
        config_still_current || return 1
    done
    if [ "$MIGRATED_CONN_IDLE" -eq 1 ] && [ -f "$CONFIG_STAGE/config.json.after" ] &&
        [ -f "$CONFIG_STAGE/config.json.old" ]; then
        MIGRATION_BACKUP=$(mktemp "$CONFIG_JSON.before-connIdle.XXXXXX") || return 1
        cp -p "$CONFIG_STAGE/config.json.old" "$MIGRATION_BACKUP" || return 1
    fi
}

restart_service() {
    systemctl restart "$SERVICE_NAME" && sleep 1 && systemctl is-active --quiet "$SERVICE_NAME"
}

abort_update() {
    trap - 0
    trap '' HUP INT TERM
    ROLLBACK_FAILED=0
    RECOVERY_CONFIG="$CONFIG_REVISION"
    for FILE in $ATTEMPTED_FILES; do
        update_paths "$FILE"
        [ ! -e "$STAGED.new" ] || continue
        if ! IFS= read -r BEFORE < "$STAGED.before" ||
            ! IFS= read -r AFTER < "$STAGED.after" ||
            ! CURRENT=$(file_revision "$TARGET") || [ "$CURRENT" != "$AFTER" ]; then
            echo "错误: $FILE 已被其他操作变更，不覆盖当前文件。" >&2
            ROLLBACK_FAILED=1
            continue
        fi
        if [ "$BEFORE" = missing ]; then
            rm -f "$TARGET" || ROLLBACK_FAILED=1
        elif [ ! -f "$STAGED.old" ]; then
            echo "错误: $FILE 的回滚副本不可用。" >&2
            ROLLBACK_FAILED=1
        else
            if [ "$FILE" = config.json ]; then
                RECOVERY_CONFIG=$(file_revision "$STAGED.old") || ROLLBACK_FAILED=1
            fi
            mv -fT "$STAGED.old" "$TARGET" || ROLLBACK_FAILED=1
        fi
    done
    if [ "$RESTART_ATTEMPTED" -eq 1 ] && [ "$WAS_ACTIVE" -eq 1 ]; then
        if [ "$ROLLBACK_FAILED" -eq 1 ] ||
            ! CURRENT_CONFIG=$(file_revision "$CONFIG_JSON") || [ "$CURRENT_CONFIG" != "$RECOVERY_CONFIG" ] ||
            { [ "$RECOVERY_CONFIG" = "$CONFIG_REVISION" ] && [ -f "$CONFIG_STAGE/config.json.old" ] &&
                ! cmp -s "$CONFIG_JSON" "$CONFIG_STAGE/config.json.old"; }; then
            echo "错误: 无法确认旧文件和配置均已恢复，不再启动服务。" >&2
            ROLLBACK_FAILED=1
        elif ! restart_service; then
            echo "错误: 旧文件已恢复，但服务恢复失败；请检查 journalctl -u $SERVICE_NAME。" >&2
            ROLLBACK_FAILED=1
        fi
    elif [ "$RESTART_ATTEMPTED" -eq 1 ]; then
        systemctl stop "$SERVICE_NAME" >/dev/null 2>&1 || true
    fi
    if [ "$ROLLBACK_FAILED" -eq 0 ]; then
        if [ -n "$MIGRATION_BACKUP" ]; then
            rm -f "$MIGRATION_BACKUP" || ROLLBACK_FAILED=1
        fi
        rm -rf "$INSTALL_STAGE" "$CONFIG_STAGE" || ROLLBACK_FAILED=1
        if [ "$ROLLBACK_FAILED" -eq 0 ] && [ -n "$ATTEMPTED_FILES" ]; then
            echo "更新已回滚，恢复原文件。" >&2
        fi
    fi
    if [ "$ROLLBACK_FAILED" -eq 1 ]; then
        echo "错误: 更新恢复未完成，请检查暂存目录 $INSTALL_STAGE 和 $CONFIG_STAGE。" >&2
    fi
    exit 1
}

update_installation() {
    INSTALL_STAGE="$INSTALL_DIR/.cnode-update"
    CONFIG_STAGE="$CONFIG_DIR/.cnode-update"
    if [ -e "$INSTALL_STAGE" ] || [ -L "$INSTALL_STAGE" ] ||
        [ -e "$CONFIG_STAGE" ] || [ -L "$CONFIG_STAGE" ]; then
        echo "错误: 上次更新尚未清理，请检查 $INSTALL_STAGE 和 $CONFIG_STAGE。" >&2
        return 1
    fi
    CONFIG_REVISION=""
    MIGRATION_BACKUP=""
    MIGRATED_CONN_IDLE=0
    CHANGED_FILES=""
    ATTEMPTED_FILES=""
    RUNTIME_CHANGED=0
    RESTART_ATTEMPTED=0
    trap 'abort_update' 0
    trap 'exit 1' HUP INT TERM
    mkdir -m 0700 "$INSTALL_STAGE" "$CONFIG_STAGE" || exit 1
    if [ "$DEPLOY" -eq 1 ]; then
        mkdir -p "$LOG_DIR" || exit 1
    fi
    install_dependency curl curl || exit 1
    prepare_config && prepare_sidecars && prepare_binary && prepare_geodata &&
        config_still_current && plan_update && publish_update || exit 1

    if [ "$DEPLOY" -eq 1 ] && [ ! -f "/etc/systemd/system/$SERVICE_NAME.service" ]; then
        install_service || exit 1
    fi

    if [ "$DEPLOY" -eq 1 ] || { [ "$WAS_ACTIVE" -eq 1 ] && [ "$RUNTIME_CHANGED" -eq 1 ] &&
        systemctl is-active --quiet "$SERVICE_NAME" 2>/dev/null; }; then
        config_still_current || exit 1
        RESTART_ATTEMPTED=1
        if ! restart_service; then
            echo "错误: 新版本或新配置未能启动服务，正在回滚并恢复原状态。" >&2
            exit 1
        fi
    fi
    config_still_current || exit 1
    trap - 0 HUP INT TERM
    if ! rm -rf "$INSTALL_STAGE" "$CONFIG_STAGE"; then
        echo "错误: 更新已提交，但无法清理暂存目录。" >&2
        return 1
    fi
    if [ -n "$MIGRATION_BACKUP" ]; then
        echo "已迁移 timeouts.idle -> timeouts.connIdle；原配置备份: $MIGRATION_BACKUP"
    fi
    if [ "$DEPLOY" -eq 1 ]; then
        echo "已添加/更新 panel: $name (nodeType=$node_type, NodeIDs=$node_id)"
    elif [ -n "$CHANGED_FILES" ]; then
        echo "更新完成:$CHANGED_FILES"
    else
        echo "二进制及 geodata 已是最新版本: $NEW_ID"
    fi
}

# ============================================================================
# 主流程
# ============================================================================

main() {
    parse_options "$@"

    case "${debug_file:-false}" in
        true|false) ;;
        *)
            echo "无效的 debug_file: $debug_file（仅支持 true/false）" >&2
            exit 1
            ;;
    esac
    DEPLOY=0
    WAS_ACTIVE=0
    if has_deploy_options; then
        DEPLOY=1
        for req in $REQUIRED_OPTIONS; do
            eval "value=\$$req"
            if [ -z "$value" ]; then
                echo "缺少必填选项: -$req"
                usage
            fi
        done
    fi

    install_dependency jq jq && install_dependency flock util-linux && lock_installation || exit 1
    if [ "$DEPLOY" -eq 1 ]; then
        validate_deploy_inputs || exit 1
    fi
    if systemctl is-active --quiet "$SERVICE_NAME" 2>/dev/null; then
        WAS_ACTIVE=1
    fi
    update_installation || exit 1
    [ "$DEPLOY" -eq 1 ] || exit 0

    echo ""
    echo "========================================="
    echo " cnode 部署成功"
    echo "========================================="
    echo " 安装目录: $INSTALL_DIR"
    echo " 配置目录: $CONFIG_DIR"
    echo " 日志目录: $LOG_DIR"
    echo " 服务状态: $(systemctl is-active "$SERVICE_NAME")"
    echo ""
    echo " 管理命令:"
    echo "   systemctl status $SERVICE_NAME"
    echo "   systemctl restart $SERVICE_NAME"
    echo "   systemctl stop $SERVICE_NAME"
    echo "   journalctl -u $SERVICE_NAME -f"
    echo ""
    echo " 再次添加 panel（同一 cnode 实例）:"
    echo "   bash <(curl -sL https://raw.githubusercontent.com/$REPO/main/scripts/cnode.sh) -name xxx -api_host xxx -api_key xxx -node_id 1,2 -node_type vmess"
    echo "========================================="
}

main "$@"
