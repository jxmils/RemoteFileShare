#pragma once
#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#else
#include <arpa/inet.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/file.h>
#include <csignal>
#endif
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <algorithm>
#include <array>
#include <charconv>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <memory>
#include <set>
#include <string_view>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

namespace fs = std::filesystem;
using std::string;
using u64 = std::uint64_t;
using Digest = std::array<unsigned char, 32>;
inline void require(bool ok, const string &msg) {
    if (!ok)
        throw std::runtime_error(msg);
}
#ifdef _WIN32
using Sock = SOCKET;
constexpr auto bad = INVALID_SOCKET;
#else
using Sock = int;
constexpr auto bad = -1;
#endif
struct Socket {
    Sock fd;
    explicit Socket(Sock f) : fd(f) { require(fd != bad, "Socket failed"); }
    Socket(const Socket &) = delete;
    ~Socket() {
#ifdef _WIN32
        closesocket(fd);
#else
        close(fd);
#endif
    }
    void configure(int seconds = 300) const {
        int yes = 1;
#ifdef _WIN32
        DWORD timeout = seconds * 1000;
#else
        timeval timeout{seconds, 0};
#endif
        setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, (const char *)&yes, sizeof yes);
        for (int opt : {SO_RCVTIMEO, SO_SNDTIMEO})
            require(setsockopt(fd, SOL_SOCKET, opt, (const char *)&timeout, sizeof timeout) == 0,
                    "Socket timeout setup failed");
    }
};
inline auto readPem(const fs::path &p) {
    std::ifstream input(p, std::ios::binary);
    require(input && fs::file_size(p) <= 16384, "Missing or invalid pairing file");
    std::array<char, 16384> buf{};
    input.read(buf.data(), buf.size());
    std::unique_ptr<BIO, decltype(&BIO_free)> b(BIO_new(BIO_s_mem()), BIO_free);
    int n = static_cast<int>(input.gcount());
    require(n > 0 && b && BIO_write(b.get(), buf.data(), n) == n, "Cannot read pairing file");
    OPENSSL_cleanse(buf.data(), buf.size());
    return b;
}
inline auto readCertificate(const fs::path &path) {
    auto pem = readPem(path);
    std::unique_ptr<X509, decltype(&X509_free)> cert(
        PEM_read_bio_X509(pem.get(), nullptr, nullptr, nullptr), X509_free);
    require(bool(cert), "Invalid pairing certificate");
    return cert;
}
inline auto readPrivateKey(const fs::path &path) {
    auto pem = readPem(path);
    std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> key(
        PEM_read_bio_PrivateKey(pem.get(), nullptr, nullptr, nullptr), EVP_PKEY_free);
    require(bool(key), "Invalid device key");
    return key;
}
struct Identity {
    std::unique_ptr<SSL_CTX, decltype(&SSL_CTX_free)> ctx{SSL_CTX_new(TLS_method()), SSL_CTX_free};
    std::unique_ptr<X509, decltype(&X509_free)> peer{nullptr, X509_free};
    explicit Identity(const fs::path &folder) {
        auto c = ctx.get();
        require(c && SSL_CTX_set_min_proto_version(c, TLS1_3_VERSION) == 1, "TLS setup failed");
        auto cert = readCertificate(folder / "cert.pem");
        auto key = readPrivateKey(folder / "key.pem");
        require(SSL_CTX_use_certificate(c, cert.get()) == 1 &&
                    SSL_CTX_use_PrivateKey(c, key.get()) == 1 && SSL_CTX_check_private_key(c) == 1,
                "Cannot load device certificate and key");
        peer = readCertificate(folder / "peer.pem");
        require(peer && X509_STORE_add_cert(SSL_CTX_get_cert_store(c), peer.get()) == 1,
                "Invalid peer certificate");
        SSL_CTX_set_verify(c, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, nullptr);
        SSL_CTX_set_num_tickets(c, 0);
    }
};
class Channel {
    // Coalesce the small metadata fields for a batch into one TLS write.
    std::vector<char> metadata;
    bool buffering = false;
    std::unique_ptr<SSL, decltype(&SSL_free)> tls;

  public:
    Channel(const Identity &id, const Socket &socket, bool server)
        : tls(SSL_new(id.ctx.get()), SSL_free) {
        socket.configure();
        auto s = tls.get();
        require(s && SSL_set_fd(s, static_cast<int>(socket.fd)) == 1, "TLS socket setup failed");
        require((server ? SSL_accept(s) : SSL_connect(s)) == 1 && SSL_get_verify_result(s) == X509_V_OK,
                "TLS handshake failed. Check device certificates and clock.");
        auto cert = SSL_get0_peer_certificate(s);
        require(cert && X509_cmp(id.peer.get(), cert) == 0, "Unexpected peer");
    }
    void bufferWrites() { buffering = true; }
    void flush() {
        buffering = false;
        send(metadata.data(), metadata.size());
        metadata.clear();
    }
    void send(const void *data, size_t n) {
        auto p = static_cast<const char *>(data);
        if (buffering) {
            metadata.insert(metadata.end(), p, p + n);
            return;
        }
        while (n) {
            size_t count = 0;
            require(SSL_write_ex(tls.get(), p, n, &count) == 1 && count, "Connection lost writing");
            p += count;
            n -= count;
        }
    }
    void read(void *data, size_t n) {
        auto p = static_cast<char *>(data);
        while (n) {
            size_t count = 0;
            require(SSL_read_ex(tls.get(), p, n, &count) == 1 && count, "Connection lost reading");
            p += count;
            n -= count;
        }
    }
    void put(u64 v) {
        unsigned char b[8];
        for (int i = 7; i >= 0; --i) {
            b[i] = static_cast<unsigned char>(v);
            v >>= 8;
        }
        send(b, 8);
    }
    u64 get() {
        unsigned char b[8];
        read(b, 8);
        u64 v = 0;
        for (auto c : b)
            v = (v << 8) | c;
        return v;
    }
    void finish() { SSL_shutdown(tls.get()); }
};
struct Hash {
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx{EVP_MD_CTX_new(), EVP_MD_CTX_free};
    Hash() {
        require(ctx && EVP_DigestInit_ex(ctx.get(), EVP_sha256(), nullptr) == 1, "SHA-256 init failed");
    }
    void update(const void *data, size_t n) {
        require(EVP_DigestUpdate(ctx.get(), data, n) == 1, "SHA-256 failed");
    }
    Digest finish() {
        Digest d{};
        require(EVP_DigestFinal_ex(ctx.get(), d.data(), nullptr) == 1, "Digest failed");
        return d;
    }
};
