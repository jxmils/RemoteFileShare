#include "backup.hpp"
#include <limits>
#include <cctype>

constexpr u64 version = 0x52465301;
constexpr size_t batchSize = 256, chunk = 1024 * 1024;
constexpr u64 skip = UINT64_MAX;
struct Entry {
    string name;
    u64 size = 0;
    Digest digest{};
    u64 offset = skip;
};

string utf8(const fs::path &p) {
    auto s = p.generic_u8string();
    return {reinterpret_cast<const char *>(s.data()), s.size()};
}
fs::path pathOf(const string &s) { return fs::path(std::u8string(s.begin(), s.end())); }
bool valid(const string &name) {
    if (name.empty() || name.size() > 16384)
        return false;
    for (size_t start = 0;;) {
        auto end = name.find('/', start);
        auto part = name.substr(start, end - start);
        if (part.empty() || part.back() == '.' || part.back() == ' ')
            return false;
        for (unsigned char c : part)
            if (c < 32 || c == 127 || std::string_view("\\:*?\"<>|").find(c) != std::string_view::npos)
                return false;
        auto base = part.substr(0, part.find('.'));
        while (!base.empty() && base.back() == ' ')
            base.pop_back();
        for (auto &c : base)
            if (c >= 'a' && c <= 'z')
                c -= 32;
        if (base == "NUL" || base == "CON" || base == "AUX" || base == "PRN" || base == "CONIN$" ||
            base == "CONOUT$")
            return false;
        if (base.starts_with("LPT") || base.starts_with("COM")) {
            auto suffix = base.substr(3);
            if ((suffix.size() == 1 && isdigit(static_cast<unsigned char>(suffix[0]))) ||
                suffix == "\xc2\xb9" || suffix == "\xc2\xb2" || suffix == "\xc2\xb3")
                return false;
        }
        if (end == string::npos)
            return true;
        start = end + 1;
    }
}
string hex(const Digest &digest) {
    string out;
    for (auto b : digest) {
        constexpr char digits[] = "0123456789abcdef";
        out += digits[b >> 4];
        out += digits[b & 15];
    }
    return out;
}
using Buffer = std::vector<char>;
#ifndef _WIN32
// Resolve every component relative to a pinned directory. Never follow a link
// even if the tree changes between enumeration and opening the file.
struct File {
    int fd;
    explicit File(int n) : fd(n) { require(fd >= 0, "Source changed or unreadable"); }
    File(const File &) = delete;
    ~File() { close(fd); }
};
void sourceData(int dir, const fs::path &name, u64 start, u64 size, Buffer &buf, Channel *net,
                Digest *digest) {
    if (name.has_parent_path()) {
        File sub(openat(dir, name.begin()->c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW));
        sourceData(sub.fd, name.lexically_relative(*name.begin()), start, size, buf, net, digest);
        return;
    }
    File f(openat(dir, name.c_str(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK));
    struct stat st{};
    require(fstat(f.fd, &st) == 0 && S_ISREG(st.st_mode) && u64(st.st_size) == size,
            "File changed during backup");
    require(lseek(f.fd, start, SEEK_SET) >= 0, "Could not seek source");
    Hash hash;
    while (start < size) {
        auto n = ::read(f.fd, buf.data(), std::min<u64>(buf.size(), size - start));
        require(n > 0, "Source read failed");
        if (net)
            net->send(buf.data(), n);
        else
            hash.update(buf.data(), n);
        start += n;
    }
    if (digest)
        *digest = hash.finish();
}
void serve(Channel &net, const fs::path &root, const std::set<string> &exclude) {
    require(net.get() == version, "Protocol mismatch");
    net.put(version);
    File dir(open(root.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW));
    Buffer buf(chunk);
    std::vector<Entry> entries;
    u64 batchBytes = 0;
    auto flush = [&] {
        if (entries.empty())
            return;
        net.bufferWrites();
        net.put(entries.size());
        for (auto &e : entries) {
            net.put(e.name.size());
            net.send(e.name.data(), e.name.size());
            net.put(e.size);
            net.send(e.digest.data(), e.digest.size());
        }
        net.flush();
        for (auto &e : entries) {
            e.offset = net.get();
            require(e.offset == skip || e.offset <= e.size, "Invalid resume position");
        }
        for (auto &e : entries)
            if (e.offset != skip)
                sourceData(dir.fd, pathOf(e.name), e.offset, e.size, buf, &net, nullptr);
        entries.clear();
        batchBytes = 0;
    };
    fs::recursive_directory_iterator it(root);
    for (; it != fs::recursive_directory_iterator(); ++it) {
        const auto &p = it->path();
        if (exclude.contains(utf8(p.filename()))) {
            it.disable_recursion_pending();
            continue;
        }
        auto status = it->symlink_status();
        if (!fs::is_regular_file(status))
            continue;
        Entry e{utf8(p.lexically_relative(root)), it->file_size()};
        require(valid(e.name), "Unsupported Windows filename: " + e.name);
        sourceData(dir.fd, pathOf(e.name), 0, e.size, buf, nullptr, &e.digest);
        batchBytes += e.size;
        entries.push_back(std::move(e));
        if (entries.size() == batchSize || batchBytes >= 128 * chunk)
            flush();
    }
    flush();
    net.put(0);
    require(net.get() == version, "Receiver did not confirm completion");
    std::cout << "Backup confirmed.\n";
}
#endif

// Reject redirects, including Windows junctions, before using any backup path.
bool existsSafe(const fs::path &path, bool directory = false) {
    auto status = fs::symlink_status(path);
    if (!fs::exists(status))
        return false;
    require(directory ? fs::is_directory(status) : fs::is_regular_file(status),
            "Unsafe or conflicting path: " + utf8(path));
#ifdef _WIN32
    WIN32_FIND_DATAW data{};
    HANDLE found = FindFirstFileW(path.c_str(), &data);
    require(found != INVALID_HANDLE_VALUE, "Cannot inspect destination");
    FindClose(found);
    require(!(data.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) &&
                path.filename().native() == data.cFileName,
            "Junction or filename collision: " + utf8(path));
#endif
    return true;
}
fs::path folder(const fs::path &p) {
    if (!existsSafe(p, true))
        require(fs::create_directory(p), "Unable to create folder");
    return p;
}
fs::path location(fs::path root, const fs::path &relative) {
    for (const auto &part : relative.parent_path())
        root = folder(root / part);
    auto file = root / relative.filename();
    existsSafe(file);
    return file;
}
Digest checksum(const fs::path &path, Buffer &buf) {
    std::ifstream input(path, std::ios::binary);
    require(bool(input), "Cannot read " + utf8(path));
    Hash hash;
    while (input.read(buf.data(), buf.size()) || input.gcount())
        hash.update(buf.data(), input.gcount());
    require(input.eof() && !input.bad(), "Read error");
    return hash.finish();
}
struct Lock {
#ifdef _WIN32
    HANDLE file;
    explicit Lock(const fs::path &path) {
        file = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL,
                           nullptr);
        require(file != INVALID_HANDLE_VALUE, "Destination locked or not writable");
    }
    ~Lock() { CloseHandle(file); }
#else
    File file;
    explicit Lock(const fs::path &path)
        : file(open(path.c_str(), O_WRONLY | O_CREAT | O_NOFOLLOW, 0600)) {
        require(flock(file.fd, LOCK_EX | LOCK_NB) == 0, "Destination already in use");
    }
#endif
};
fs::path partPath(const fs::path &dir, const Entry &e) {
    Hash key;
    key.update(e.name.data(), e.name.size());
    key.update(e.digest.data(), e.digest.size());
    return dir / (hex(key.finish()) + ".part");
}
BackupStats pull(Channel &net, const fs::path &root) {
    using namespace std::chrono;
    auto begin = steady_clock::now();
    net.put(version);
    require(net.get() == version, "Protocol mismatch");
    folder(root);
    Lock lock(root / ".rfs-lock");
    auto current = folder(root / "current"), temp = folder(root / ".partial"),
         history = folder(root / "versions");
    auto stamp =
        std::to_string(duration_cast<microseconds>(system_clock::now().time_since_epoch()).count());
    u64 copied = 0, unchanged = 0, bytes = 0;
    Buffer buf(chunk);
    for (;;) {
        auto count = net.get();
        if (!count)
            break;
        require(count <= batchSize, "Invalid batch");
        std::vector<Entry> entries(count);
        for (auto &e : entries) {
            auto len = net.get();
            require(len && len <= 16384, "Invalid path length");
            e.name.resize(len);
            net.read(e.name.data(), len);
            require(valid(e.name) && utf8(pathOf(e.name)) == e.name, "Unsafe filename");
            e.size = net.get();
            require(e.size <= INT64_MAX, "Invalid size");
            net.read(e.digest.data(), e.digest.size());
        }
        for (auto &e : entries) {
            auto dest = location(current, pathOf(e.name));
            if (existsSafe(dest) && fs::file_size(dest) == e.size && checksum(dest, buf) == e.digest) {
                ++unchanged;
                continue;
            }
            auto part = partPath(temp, e);
            e.offset = 0;
            if (existsSafe(part)) {
                require(fs::hard_link_count(part) == 1, "Linked partial file");
                e.offset = fs::file_size(part);
                if (e.offset > e.size) {
                    fs::remove(part);
                    e.offset = 0;
                }
            }
        }
        net.bufferWrites();
        for (auto &e : entries)
            net.put(e.offset);
        net.flush();
        for (auto &e : entries) {
            if (e.offset == skip)
                continue;
            auto rel = pathOf(e.name), dest = location(current, rel), part = partPath(temp, e);
            if (e.offset)
                std::cout << "Resuming " << e.name << " at " << e.offset << " bytes\n";
            std::ofstream out(part, std::ios::binary | std::ios::app);
            require(bool(out), "Cannot write partial file");
            for (u64 i = e.offset; i < e.size;) {
                auto n = std::min<u64>(buf.size(), e.size - i);
                net.read(buf.data(), n);
                require(bool(out.write(buf.data(), n)), "Write failed. Check free space.");
                i += n;
                bytes += n;
            }
            out.close();
            require(bool(out), "Failed to flush file");
            if (fs::file_size(part) != e.size || checksum(part, buf) != e.digest) {
                fs::remove(part);
                throw std::runtime_error("Checksum mismatch. Retry to refresh " + e.name);
            }
            if (existsSafe(dest)) {
                auto prev = location(folder(history / stamp), rel);
                std::error_code err;
                fs::create_hard_link(dest, prev, err);
                if (err)
                    fs::copy_file(dest, prev);
            }
            fs::rename(part, dest);
            ++copied;
        }
    }
    net.put(version);
    auto seconds = duration<double>(steady_clock::now() - begin).count();
    std::cout << copied << " copied, " << unchanged << " unchanged, " << bytes
              << " bytes transferred in " << seconds << " s (" << bytes / 1e6 / seconds
              << " MB/s overall). Free space: " << fs::space(root).available / 1e9 << " GB\n";
    return {copied, unchanged, bytes};
}
unsigned number(const string &arg, unsigned max) {
    unsigned n = 0;
    auto result = std::from_chars(arg.data(), arg.data() + arg.size(), n);
    require(result.ec == std::errc{} && result.ptr == arg.data() + arg.size() && n > 0 && n <= max,
            "Invalid number: " + arg);
    return n;
}
bool contains(const fs::path &base, const fs::path &other) {
    auto rel = other.lexically_relative(base);
    return !rel.empty() && *rel.begin() != "..";
}
BackupStats backupOnce(const string &host, const fs::path &dest, const fs::path &keys) {
    auto root = fs::weakly_canonical(fs::absolute(dest));
    require(!contains(root, keys) && !contains(keys, root), "Choose a dedicated backup folder");
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(pairing::port);
    require(inet_pton(AF_INET, host.c_str(), &addr.sin_addr) == 1 && addr.sin_addr.s_addr != 0,
            "Enter the Wi-Fi IPv4 address shown on your Mac");
    Identity id(keys);
    Socket connection(socket(AF_INET, SOCK_STREAM, 0));
    require(connect(connection.fd, reinterpret_cast<sockaddr *>(&addr), sizeof addr) == 0,
            "Cannot reach the Mac. Check the Wi-Fi address and open Start Sharing on your Mac.");
    Channel channel(id, connection, false);
    auto stats = pull(channel, root);
    channel.finish();
    return stats;
}
