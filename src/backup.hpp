#pragma once
#include "pairing.hpp"

struct BackupStats {
    u64 copied, unchanged, bytes;
};
BackupStats backupOnce(const string &host, const fs::path &dest, const fs::path &keys);
BackupStats pull(Channel &net, const fs::path &root);
#ifndef _WIN32
void serve(Channel &net, const fs::path &root, const std::set<string> &exclude);
#endif
bool valid(const string &name);
unsigned number(const string &arg, unsigned max);
bool contains(const fs::path &base, const fs::path &other);
string utf8(const fs::path &path);
fs::path pathOf(const string &s);
