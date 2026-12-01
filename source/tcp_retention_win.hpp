#pragma once

#include "state.hpp"

namespace zeitgeist {
// Read established IPv4 TCP flows with their creation timestamps.
std::vector<TcpFlow> ipv4_established_tcp();
// Block initial authorization for connections matching a retained flow's endpoints.
void add_tcp_guard(const RetainedTcp& connection, const std::wstring& name);
// Remove a retained flow's guard after checking its ownership marker.
void remove_tcp_guard(const RetainedTcp& connection, const std::wstring& name);
}
