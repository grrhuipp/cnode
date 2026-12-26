#!/bin/bash

# cnode 一键部署脚本
# 用法: bash <(curl -sL <url>) -name xxx -api_host xxx -api_key xxx -node_id 1,2 -node_type vmess
# 无参数时更新二进制和 geodata；部署模式按名称创建或更新 panel 及其对应协议的 nodes[] 节点组，
# 指定 URL 的配置片段文件会下载并自动登记至 config.json 的 includes。

ALLOWED_OPTIONS="name api_host api_key node_id node_type dns tls_enable tls_cert tls_key outbound_url route_url inbound_url v debug_file"
REQUIRED_OPTIONS="name api_host api_key node_id node_type"

INSTALL_DIR="/opt/cnode"
CONFIG_DIR="$INSTALL_DIR/config"
BIN_PATH="$INSTALL_DIR/cnode"
SERVICE_NAME="cnode"
SERVICE_DIR="/etc/systemd/system"
SERVICE_FILE="$SERVICE_DIR/$SERVICE_NAME.service"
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
    echo "  -tls_enable true       启用节点 TLS（未指定证书对时显式使用自签证书）"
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
    local opt allowed valid
    DEPLOY=0
    for opt in $ALLOWED_OPTIONS; do
        unset "$opt"
    done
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
                if [ $# -eq 0 ] || [ -z "$1" ]; then
                    echo "选项 -$opt 缺少参数"
                    usage
                fi
                printf -v "$opt" '%s' "$1"
                case "$opt" in
                    v|debug_file) ;;
                    *) DEPLOY=1 ;;
                esac
                ;;
            *)
                echo "无法识别的参数: $1"
                usage
                ;;
        esac
        shift
    done
}

validate_deploy_inputs() {
    if ! [[ $node_id =~ ^[1-9][0-9]*(,[1-9][0-9]*)*$ ]]; then
        echo "错误: -node_id 必须是正整数或逗号分隔的正整数列表（例如 1 或 1,2）。" >&2
        return 1
    fi
    case "${tls_enable:-false}" in
        true)
            if { [ -n "$tls_cert" ] && [ -z "$tls_key" ]; } ||
                { [ -z "$tls_cert" ] && [ -n "$tls_key" ]; }; then
                echo "错误: -tls_cert 与 -tls_key 必须成对指定。" >&2
                return 1
            fi
            ;;
        false)
            if [ -n "$tls_cert" ] || [ -n "$tls_key" ]; then
                echo "错误: 指定证书时必须使用 -tls_enable true。" >&2
                return 1
            fi
            ;;
        *)
            echo "错误: -tls_enable 仅支持 true/false。" >&2
            return 1
            ;;
    esac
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

prepare_service() {
    local revision staged old_command="ExecStart=$BIN_PATH --config-dir $CONFIG_DIR"
    revision=$(file_revision "$SERVICE_FILE") || return 1
    if [ "$revision" = missing ]; then
        [ "$DEPLOY" -eq 1 ] || return 0
    else
        # 只替换旧安装器生成的启动行，不重写用户自定义的服务。
        grep -Fxq "$old_command" "$SERVICE_FILE"
        case $? in
            0) ;;
            1) return 0 ;;
            *) return 1 ;;
        esac
    fi
    SERVICE_STAGE=$(mktemp -d "$SERVICE_DIR/.cnode-update.XXXXXX") || return 1
    staged="$SERVICE_STAGE/$SERVICE_NAME.service"
    printf '%s\n' "$revision" > "$staged.before" || return 1
    if [ "$revision" != missing ]; then
        awk -v old="$old_command" \
            -v current="ExecStart=$BIN_PATH -c $CONFIG_JSON" \
            '{print ($0 == old ? current : $0)}' "$SERVICE_FILE" > "$staged.new" &&
            cp --attributes-only --preserve=mode,ownership "$SERVICE_FILE" "$staged.new"
        return $?
    fi

    NEW_SERVICE=1
    cat > "$staged.new" <<EOF || return 1
[Unit]
Description=cnode proxy server
After=network.target

[Service]
Type=simple
ExecStart=$BIN_PATH -c $CONFIG_JSON
Restart=always
RestartSec=5
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
EOF

    chmod 0644 "$staged.new"
}

# ============================================================================
# 暂存部署配置（全部写入 CONFIG_STAGE，经事务原子发布与失败回滚）
# ============================================================================

write_default_config_template() {
    jq -n --arg dir "$LOG_DIR" --arg dns "$dns" '{
        log: {logLevel: "info", access: ($dir + "/access.log"), error: ($dir + "/error.log"), logDir: $dir},
        workers: 0,
        dns: {timeout: 5, cacheSize: 10240, minTtl: 60, maxTtl: 3600},
        timeouts: {handshake: 60, dial: 10, write: 30, connIdle: 300},
        panels: []
    } | if $dns != "" then .dns.servers = [$dns] else . end' > "$1"
}

prepare_fragment() {
    local staged="$CONFIG_STAGE/$2.json" target="$CONFIG_DIR/$2.json" revision
    revision=$(file_revision "$target") || return 1
    printf '%s\n' "$revision" > "$staged.before" || return 1
    echo "下载 $2.json"
    # 只检查 URL 与集合的对应关系。保留原始字节，让 cnode 看到包括重复键在内的完整输入。
    if ! curl -fsSL --connect-timeout 10 --max-time 180 --retry 3 -o "$staged.new" -- "$1" ||
        ! jq -e --arg section "$2" 'type == "object" and keys == [$section]' "$staged.new" >/dev/null; then
        echo "错误: $2.json 下载失败或不是包含 $2 的配置片段对象。" >&2
        return 1
    fi
    if [ "$revision" = missing ]; then
        chmod 0600 "$staged.new"
    else
        cp --attributes-only --preserve=mode,ownership "$target" "$staged.new"
    fi
}

stage_panel_upsert() {
    local source="$1"
    shift
    # 只修改唯一匹配的组，保留其他组的相对次序以及已有的组级覆盖项。
    jq -e --arg name "$name" --arg host "$api_host" --arg key "$api_key" \
        --arg ids "$node_id" --arg type "$node_type" \
        --arg tls "$tls_enable" --arg cert "$tls_cert" --arg private_key "$tls_key" \
        --args '
        ($type | ascii_downcase) as $protocol |
        ({nodeIds: ($ids | split(",") | map(tonumber)), nodeType: $protocol} |
            if $tls == "false" then .tls = {enabled: false}
            elif $tls == "true" then
                .tls = (if $cert == "" then {enabled: true, selfSigned: true}
                        else {enabled: true, certFile: $cert, keyFile: $private_key} end)
            else . end) as $group |
        if any(.panels[]?; .name == $name) then
            (.panels[] | select(.name == $name)) |= (
                .apiHost = $host | .key = $key |
                [.nodes | to_entries[] | select((.value.nodeType | ascii_downcase) == $protocol) | .key] as $matches |
                if ($matches | length) > 1 then error("同一面板存在多个同协议节点组，无法唯一定位")
                elif ($matches | length) == 1 then .nodes[$matches[0]] += $group
                else .nodes += [$group] end
            )
        else
            .panels += [{name: $name, type: "V2board", apiHost: $host, key: $key,
                         listenIp: "auto", sendThrough: "auto", enableDns: true, nodes: [$group]}]
        end |
        if ($ARGS.positional | length) > 0 then .includes += $ARGS.positional else . end
    ' "$@" < "$source" > "$CONFIG_STAGE/config.json.new" || return 1
    if [ "$CONFIG_REVISION" = missing ]; then
        chmod 0600 "$CONFIG_STAGE/config.json.new"
    else
        cp --attributes-only --preserve=mode,ownership "$source" "$CONFIG_STAGE/config.json.new"
    fi
}

check_config() (
    # 与 systemd 默认工作目录一致；证书等相对路径不依赖执行脚本时所在的目录。
    cd / || exit 1
    if ! timeout 60 "$INSTALL_STAGE/cnode.new" --check "$@"; then
        echo "错误: 候选版本配置校验失败，保留现有文件。" >&2
        exit 1
    fi
)

prepare_config() {
    local source="$CONFIG_STAGE/config.json.old" entry section url target index found
    local -a paths=() additions=() check_options=()
    if [ "$CONFIG_REVISION" = missing ]; then
        source="$CONFIG_STAGE/config.json.base"
        write_default_config_template "$source" || return 1
    else
        # 此时只读取路径，不用 jq 重写任何待验证的文档。
        jq -j --arg base "$CONFIG_DIR/" '
            .includes[]? | (if index("\u0000") != null then error("includes 路径含有 NUL")
                            elif startswith("/") then . else $base + . end), "\u0000"
        ' "$source" > "$CONFIG_STAGE/includes" || return 1
        while IFS= read -r -d '' entry; do
            paths+=("$entry")
        done < "$CONFIG_STAGE/includes"
        # 允许向尚无节点的合法配置首次添加面板。最终检查始终禁用测试入站。
        if [ "$DEPLOY" -eq 1 ]; then
            timeout 60 jq -ne '
                any(inputs; (.panels | length) > 0 or (.inbounds | length) > 0)
            ' "$source" "${paths[@]}" >/dev/null
            case $? in
                0) ;;
                1) check_options+=(--test) ;;
                *) return 1 ;;
            esac
        fi
        config_still_current && check_config "${check_options[@]}" -c "$CONFIG_JSON" &&
            config_still_current || return 1
    fi

    if [ "$DEPLOY" -eq 1 ]; then
        for section in inbounds outbounds routing; do
            case "$section" in
                inbounds) url="$inbound_url" ;;
                outbounds) url="$outbound_url" ;;
                routing) url="$route_url" ;;
            esac
            [ -n "$url" ] || continue
            prepare_fragment "$url" "$section" || return 1
            target=$(realpath -- "$CONFIG_DIR/$section.json") || return 1
            found=0
            for index in "${!paths[@]}"; do
                IFS= read -r -d '' entry < <(realpath -ez -- "${paths[$index]}") || return 1
                if [ "$entry" = "$target" ]; then
                    paths[$index]="$CONFIG_STAGE/$section.json.new"
                    found=1
                    break
                fi
            done
            if [ "$found" -eq 0 ]; then
                additions+=("$section.json")
                paths+=("$CONFIG_STAGE/$section.json.new")
            fi
        done
        stage_panel_upsert "$source" "${additions[@]}" || return 1
        source="$CONFIG_STAGE/config.json.new"
    fi

    # 检查副本与候选 geo 同目录；仅副本把原有相对路径定位到线上目录、下载项定位到暂存文件。
    prepare_geodata &&
        ln "$CONFIG_STAGE/geoip.dat.new" "$CONFIG_STAGE/geoip.dat" &&
        ln "$CONFIG_STAGE/geosite.dat.new" "$CONFIG_STAGE/geosite.dat" &&
        jq -e --args 'if has("includes") then .includes = $ARGS.positional else . end' \
            "${paths[@]}" < "$source" > "$CONFIG_STAGE/config.json" &&
        check_config -c "$CONFIG_STAGE/config.json"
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
        "$SERVICE_NAME.service") TARGET="$SERVICE_FILE"; STAGED="$SERVICE_STAGE/$1" ;;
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
    for FILE in cnode geoip.dat geosite.dat cnode-linux-amd64.debug inbounds.json outbounds.json routing.json config.json "$SERVICE_NAME.service"; do
        if [ "$FILE" = "$SERVICE_NAME.service" ] && [ -z "$SERVICE_STAGE" ]; then
            continue
        fi
        update_paths "$FILE"
        [ -f "$STAGED.new" ] || continue
        BEFORE=$(file_revision "$TARGET") || return 1
        if [ -f "$STAGED.before" ]; then
            IFS= read -r EXPECTED < "$STAGED.before" || return 1
            if [ "$BEFORE" != "$EXPECTED" ]; then
                echo "错误: $FILE 在准备期间变更，保留现有文件。" >&2
                return 1
            fi
        fi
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
}

restart_service() {
    systemctl restart "$SERVICE_NAME" && sleep 1 && systemctl is-active --quiet "$SERVICE_NAME"
}

abort_update() {
    trap - 0
    trap '' HUP INT TERM
    ROLLBACK_FAILED=0
    RECOVERY_CONFIG="$CONFIG_REVISION"
    if [ "$RESTART_ATTEMPTED" -eq 1 ] && [ "$WAS_ACTIVE" -eq 0 ]; then
        systemctl stop "$SERVICE_NAME" || ROLLBACK_FAILED=1
    fi
    if [ "$ENABLE_ATTEMPTED" -eq 1 ]; then
        systemctl disable "$SERVICE_NAME" || ROLLBACK_FAILED=1
    fi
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
    if [ "$RELOAD_ATTEMPTED" -eq 1 ]; then
        systemctl daemon-reload || ROLLBACK_FAILED=1
    fi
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
    fi
    if [ "$ROLLBACK_FAILED" -eq 0 ]; then
        rm -rf "$INSTALL_STAGE" "$CONFIG_STAGE" ${SERVICE_STAGE:+"$SERVICE_STAGE"} || ROLLBACK_FAILED=1
        if [ "$ROLLBACK_FAILED" -eq 0 ] && [ -n "$ATTEMPTED_FILES" ]; then
            echo "更新已回滚，恢复原文件。" >&2
        fi
    fi
    if [ "$ROLLBACK_FAILED" -eq 1 ]; then
        echo "错误: 更新恢复未完成，请检查暂存目录 $INSTALL_STAGE $CONFIG_STAGE $SERVICE_STAGE。" >&2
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
    SERVICE_STAGE=""
    NEW_SERVICE=0
    RELOAD_ATTEMPTED=0
    ENABLE_ATTEMPTED=0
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
    CONFIG_REVISION=$(file_revision "$CONFIG_JSON") || exit 1
    if [ "$CONFIG_REVISION" != missing ]; then
        cp -p "$CONFIG_JSON" "$CONFIG_STAGE/config.json.old" && config_still_current || exit 1
    elif [ "$DEPLOY" -eq 0 ]; then
        echo "错误: 未找到 $CONFIG_JSON，无法校验并更新现有部署。" >&2
        exit 1
    fi
    install_dependency curl curl || exit 1
    prepare_binary && prepare_config && prepare_service &&
        config_still_current && plan_update && publish_update || exit 1

    if [ -n "$SERVICE_STAGE" ]; then
        RELOAD_ATTEMPTED=1
        systemctl daemon-reload || exit 1
        if [ "$NEW_SERVICE" -eq 1 ]; then
            ENABLE_ATTEMPTED=1
            systemctl enable "$SERVICE_NAME" || exit 1
        fi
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
    if ! rm -rf "$INSTALL_STAGE" "$CONFIG_STAGE" ${SERVICE_STAGE:+"$SERVICE_STAGE"}; then
        echo "错误: 更新已提交，但无法清理暂存目录。" >&2
        return 1
    fi
    if [ "$DEPLOY" -eq 1 ]; then
        echo "已添加/更新 panel: $name (nodeType=$node_type, nodeIds=$node_id)"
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
    WAS_ACTIVE=0
    if [ "$DEPLOY" -eq 1 ]; then
        for req in $REQUIRED_OPTIONS; do
            if [ -z "${!req}" ]; then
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
