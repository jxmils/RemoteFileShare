#pragma once
#include "transport.hpp"

namespace pairing {
constexpr unsigned port = 47474;
void offer(const string &ip, unsigned dataPort, const fs::path &keys);
string join(string host, unsigned dataPort, const fs::path &keys, const string &code);
} // namespace pairing
