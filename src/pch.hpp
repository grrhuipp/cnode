#pragma once

// ============================================================================
// 预编译头（PCH）
//
// 只放稳定的第三方库和标准库头文件，不放项目自身头文件。
// 项目头文件改动频繁，放进 PCH 会导致全量重编。
//
// 只在使用同一组 Asio 编译选项的目标间共享。协议库按需显式包含。
// ============================================================================

// ============================================================================
// Asio（最重，PCH 收益最大）
// ============================================================================
#include <asio.hpp>
// asio.hpp 总头不含实验特性，单独列出。
#include <asio/experimental/awaitable_operators.hpp>
#include <asio/experimental/channel.hpp>

// ============================================================================
// 标准库
// ============================================================================
#include <algorithm>
#include <array>
#include <atomic>
#include <bit>
#include <cassert>
#include <cctype>
#include <charconv>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <filesystem>
#include <format>
#include <functional>
#include <limits>
#include <memory>
#include <mutex>
#include <optional>
#include <ranges>
#include <span>
#include <string>
#include <string_view>
#include <thread>
#include <type_traits>
#include <unordered_map>
#include <utility>
#include <vector>
