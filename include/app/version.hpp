#pragma once

#include <string_view>

namespace app {

[[nodiscard]] std::string_view BuildChannel() noexcept;
[[nodiscard]] std::string_view BuildId() noexcept;

}  // namespace app
