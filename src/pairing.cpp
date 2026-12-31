#include "pairing.hpp"
#include <openssl/rand.h>
#include <mbedtls/ssl.h>
#include <mbedtls/net_sockets.h>
#include <cstdlib>
#ifndef _WIN32
#include <ifaddrs.h>
#include <net/if.h>
#else
#include <iphlpapi.h>
#endif

namespace pairing {
namespace {
using Clock = std::chrono::steady_clock;
using namespace std::chrono_literals;
using Certificate = std::unique_ptr<X509, decltype(&X509_free)>;
using PrivateKey = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
using Bio = std::unique_ptr<BIO, decltype(&BIO_free)>;

void writePem(const fs::path &path, BIO *pem) {
    char *bytes = nullptr;
    auto n = BIO_get_mem_data(pem, &bytes);
    require(n > 0, "Cannot serialize identity");
    auto tmp = path;
    tmp += ".new";
    std::ofstream out(tmp, std::ios::binary | std::ios::trunc);
    out.write(bytes, n);
    out.close();
    require(bool(out), "Cannot save pairing files");
    fs::rename(tmp, path);
}

void storeCert(const fs::path &path, X509 *cert) {
    Bio out(BIO_new(BIO_s_mem()), BIO_free);
    require(out && PEM_write_bio_X509(out.get(), cert) == 1, "Cannot encode certificate");
    writePem(path, out.get());
}

// The private key is generated on this device. Only the public certificate
// is serialized into the pairing channel.
Certificate device(const fs::path &dir) {
    fs::create_directories(dir);
    auto certPath = dir / "cert.pem", keyPath = dir / "key.pem";
    if (fs::exists(keyPath) || fs::exists(certPath)) {
        auto cert = readCertificate(certPath);
        auto key = readPrivateKey(keyPath);
        require(X509_check_private_key(cert.get(), key.get()) == 1, "Device key mismatch");
        return cert;
    }
    PrivateKey key(EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "prime256v1"), EVP_PKEY_free);
    Certificate cert(X509_new(), X509_free);
    std::uint64_t serial = 0;
    require(key && cert && RAND_bytes(reinterpret_cast<unsigned char *>(&serial), sizeof serial) == 1,
            "Cannot create device identity");
    auto c = cert.get();
    auto name = X509_get_subject_name(c);
    require(name && X509_set_version(c, 2) == 1 &&
                ASN1_INTEGER_set_uint64(X509_get_serialNumber(c), serial | 1) == 1 &&
                X509_gmtime_adj(X509_getm_notBefore(c), -300) &&
                X509_gmtime_adj(X509_getm_notAfter(c), 730L * 86400) &&
                X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
                                           reinterpret_cast<const unsigned char *>("RFS device"), -1, -1,
                                           0) == 1 &&
                X509_set_issuer_name(c, name) == 1 && X509_set_pubkey(c, key.get()) == 1 &&
                X509_sign(c, key.get(), EVP_sha256()) > 0,
            "Cannot sign device certificate");
    Bio out(BIO_new(BIO_s_mem()), BIO_free);
    require(out && PEM_write_bio_PrivateKey(out.get(), key.get(), nullptr, nullptr, 0, nullptr,
                                            nullptr) == 1,
            "Cannot encode private key");
    writePem(keyPath, out.get());
    storeCert(certPath, c);
    return cert;
}

sockaddr_in address(const string &ip, unsigned port) {
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_port = htons(static_cast<unsigned short>(port));
    require(port > 0 && port <= 65535 && inet_pton(AF_INET, ip.c_str(), &a.sin_addr) == 1,
            "Invalid IPv4 address or port");
    return a;
}

bool local(in_addr ip) {
    auto a = ntohl(ip.s_addr);
    return a >> 24 == 10 || a >> 24 == 127 || a >> 20 == 0xac1 || a >> 16 == 0xc0a8;
}

int randomBytes(void *, unsigned char *out, size_t len) {
    return RAND_priv_bytes(out, static_cast<int>(len)) == 1 ? 0 : -1;
}

// A separate, short-lived password-authenticated connection. Never negotiate
// any other suite. No application bytes are exchanged until Finished verifies.
class PairChannel {
    mbedtls_ssl_context ssl{};
    mbedtls_ssl_config config{};
    Sock fd;
    Clock::time_point end;
    static int writeSome(void *arg, const unsigned char *p, size_t n) {
        auto self = static_cast<PairChannel *>(arg);
        if (Clock::now() >= self->end)
            return MBEDTLS_ERR_SSL_TIMEOUT;
        int sent = static_cast<int>(
            ::send(self->fd, reinterpret_cast<const char *>(p), static_cast<int>(n), 0));
        return sent > 0 ? sent : MBEDTLS_ERR_NET_SEND_FAILED;
    }
    static int readSome(void *arg, unsigned char *p, size_t n) {
        auto self = static_cast<PairChannel *>(arg);
        if (Clock::now() >= self->end)
            return MBEDTLS_ERR_SSL_TIMEOUT;
        int got =
            static_cast<int>(::recv(self->fd, reinterpret_cast<char *>(p), static_cast<int>(n), 0));
        return got >= 0 ? got : MBEDTLS_ERR_NET_RECV_FAILED;
    }

  public:
    PairChannel(const Socket &sock, Clock::time_point deadline) : fd(sock.fd), end(deadline) {
        sock.configure(8);
        mbedtls_ssl_config_init(&config);
        mbedtls_ssl_init(&ssl);
    }
    PairChannel(const PairChannel &) = delete;
    ~PairChannel() {
        mbedtls_ssl_free(&ssl);
        mbedtls_ssl_config_free(&config);
    }
    void authenticate(bool server, const string &code) {
        static const int onlyPake[] = {MBEDTLS_TLS_ECJPAKE_WITH_AES_128_CCM_8, 0};
        require(
            mbedtls_ssl_config_defaults(&config, server ? MBEDTLS_SSL_IS_SERVER : MBEDTLS_SSL_IS_CLIENT,
                                        MBEDTLS_SSL_TRANSPORT_STREAM, MBEDTLS_SSL_PRESET_DEFAULT) == 0,
            "Pairing configuration failed");
        mbedtls_ssl_conf_min_tls_version(&config, MBEDTLS_SSL_VERSION_TLS1_2);
        mbedtls_ssl_conf_max_tls_version(&config, MBEDTLS_SSL_VERSION_TLS1_2);
        mbedtls_ssl_conf_ciphersuites(&config, onlyPake);
        mbedtls_ssl_conf_rng(&config, randomBytes, nullptr);
        require(mbedtls_ssl_setup(&ssl, &config) == 0 &&
                    mbedtls_ssl_set_hs_ecjpake_password(
                        &ssl, reinterpret_cast<const unsigned char *>(code.data()), code.size()) == 0,
                "Cannot initialize pairing");
        mbedtls_ssl_set_bio(&ssl, this, writeSome, readSome, nullptr);
        require(mbedtls_ssl_handshake(&ssl) == 0 &&
                    mbedtls_ssl_get_ciphersuite_id_from_ssl(&ssl) == onlyPake[0] && Clock::now() < end,
                "Pairing failed. Check the code and the Mac pairing window.");
    }
    void write(const unsigned char *p, size_t n) {
        require(mbedtls_ssl_write(&ssl, p, n) == static_cast<int>(n), "Pairing connection lost");
    }
    void read(unsigned char *p, size_t n) {
        while (n) {
            int count = mbedtls_ssl_read(&ssl, p, n);
            require(count > 0 && Clock::now() < end, "Pairing interrupted or expired");
            p += count;
            n -= count;
        }
    }
    void sendCert(X509 *cert) {
        unsigned char buf[4096];
        int n = i2d_X509(cert, nullptr);
        require(n > 0 && n <= 4094, "Certificate too large");
        buf[0] = static_cast<unsigned char>(n >> 8);
        buf[1] = static_cast<unsigned char>(n);
        auto ptr = buf + 2;
        require(i2d_X509(cert, &ptr) == n, "Certificate encoding failed");
        write(buf, n + 2);
    }
    Certificate receiveCert() {
        unsigned char buf[4096];
        read(buf, 2);
        int n = buf[0] * 256 + buf[1];
        require(n > 0 && n <= 4094, "Invalid certificate length");
        read(buf, n);
        const unsigned char *ptr = buf;
        Certificate c(d2i_X509(nullptr, &ptr, n), X509_free);
        require(c && ptr == buf + n && X509_get0_pubkey(c.get()) &&
                    X509_verify(c.get(), X509_get0_pubkey(c.get())) == 1 &&
                    X509_cmp_current_time(X509_get0_notBefore(c.get())) < 0 &&
                    X509_cmp_current_time(X509_get0_notAfter(c.get())) > 0,
                "Invalid or expired certificate. Check clocks.");
        return c;
    }
};

// Discovery carries only a protocol marker and a random query ID. Addresses
// are hints. The user-entered code authenticates a single selected peer.
using Probe = std::array<unsigned char, 24>;
constexpr std::array<unsigned char, 8> query = {'R', 'F', 'S', '?', '0', '0', '0', '2'};
#ifdef _WIN32
using AddrLen = int;
#else
using AddrLen = socklen_t;
#endif
bool ready(Sock fd, int millis) {
#ifndef _WIN32
    require(fd < FD_SETSIZE, "Socket handle too high");
#endif
    fd_set set;
    FD_ZERO(&set);
    FD_SET(fd, &set);
    timeval tv{millis / 1000, (millis % 1000) * 1000};
    int n = select(static_cast<int>(fd + 1), &set, nullptr, nullptr, &tv);
    require(n >= 0, "Network wait failed");
    return n > 0;
}
// Limited broadcasts can follow a VPN default route. Send the discovery
// datagram only to local broadcast addresses on private LAN interfaces.
std::set<std::uint32_t> broadcasts() {
    std::set<std::uint32_t> destinations;
    auto add = [&](in_addr addr, std::uint32_t mask) {
        if (local(addr) && (ntohl(addr.s_addr) >> 24) != 127 && mask && ntohl(mask) < 0xfffffffeu)
            destinations.insert(addr.s_addr | ~mask);
    };
#ifdef _WIN32
    ULONG bytes = 0;
    constexpr ULONG flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    if (GetAdaptersAddresses(AF_INET, flags, nullptr, nullptr, &bytes) == ERROR_BUFFER_OVERFLOW) {
        std::vector<unsigned char> buf(bytes);
        auto list = reinterpret_cast<IP_ADAPTER_ADDRESSES *>(buf.data());
        if (GetAdaptersAddresses(AF_INET, flags, nullptr, list, &bytes) == NO_ERROR) {
            for (auto p = list; p; p = p->Next) {
                if (p->OperStatus != IfOperStatusUp ||
                    (p->IfType != IF_TYPE_IEEE80211 && p->IfType != IF_TYPE_ETHERNET_CSMACD))
                    continue;
                for (auto u = p->FirstUnicastAddress; u; u = u->Next) {
                    auto prefix = u->OnLinkPrefixLength;
                    if (prefix == 0 || prefix > 30)
                        continue;
                    add(reinterpret_cast<sockaddr_in *>(u->Address.lpSockaddr)->sin_addr,
                        htonl(0xffffffffu << (32 - prefix)));
                }
            }
        }
    }
#else
    ifaddrs *list = nullptr;
    if (getifaddrs(&list) == 0) {
        for (auto p = list; p; p = p->ifa_next) {
            if (!p->ifa_addr || p->ifa_addr->sa_family != AF_INET || !p->ifa_netmask ||
                !(p->ifa_flags & IFF_UP) || !(p->ifa_flags & IFF_BROADCAST))
                continue;
            add(reinterpret_cast<sockaddr_in *>(p->ifa_addr)->sin_addr,
                reinterpret_cast<sockaddr_in *>(p->ifa_netmask)->sin_addr.s_addr);
        }
        freeifaddrs(list);
    }
#endif
    return destinations;
}

string discover(unsigned port) {
    Socket udp(socket(AF_INET, SOCK_DGRAM, 0));
    int yes = 1;
    require(setsockopt(udp.fd, SOL_SOCKET, SO_BROADCAST, (const char *)&yes, sizeof yes) == 0,
            "Cannot enable discovery");
    auto dest = address("0.0.0.0", port);
    auto targets = broadcasts();
    Probe msg{};
    std::copy(query.begin(), query.end(), msg.begin());
    require(randomBytes(nullptr, msg.data() + 8, 16) == 0, "Cannot start discovery");
    auto expected = msg;
    expected[3] = '!';
    std::set<string> hosts;
    for (int attempt = 0; attempt < 3 && hosts.empty(); ++attempt) {
        bool sent = false;
        for (auto target : targets) {
            dest.sin_addr.s_addr = target;
            if (sendto(udp.fd, (const char *)msg.data(), sizeof msg, 0, (sockaddr *)&dest,
                       sizeof dest) == sizeof msg)
                sent = true;
        }
        if (!sent)
            break;
        auto until = Clock::now() + 800ms;
        while (Clock::now() < until && ready(udp.fd, 150)) {
            sockaddr_in peer{};
            AddrLen len = sizeof peer;
            Probe reply{};
            if (recvfrom(udp.fd, (char *)reply.data(), sizeof reply, 0, (sockaddr *)&peer, &len) !=
                    sizeof reply ||
                reply != expected || peer.sin_port != dest.sin_port || !local(peer.sin_addr))
                continue;
            char ip[INET_ADDRSTRLEN]{};
            if (inet_ntop(AF_INET, &peer.sin_addr, ip, sizeof ip))
                hosts.emplace(ip);
        }
    }
    require(
        hosts.size() == 1,
        "Could not find exactly one Mac. Open Pair Windows on the Mac or enter its Wi-Fi IPv4 address.");
    return *hosts.begin();
}

#ifndef _WIN32
std::uint32_t networkMask(in_addr ip) {
    ifaddrs *list = nullptr;
    require(getifaddrs(&list) == 0, "Cannot inspect local interface");
    std::uint32_t result = 0;
    for (auto p = list; p; p = p->ifa_next) {
        if (!p->ifa_addr || p->ifa_addr->sa_family != AF_INET || !p->ifa_netmask)
            continue;
        if (reinterpret_cast<sockaddr_in *>(p->ifa_addr)->sin_addr.s_addr == ip.s_addr)
            result = reinterpret_cast<sockaddr_in *>(p->ifa_netmask)->sin_addr.s_addr;
    }
    freeifaddrs(list);
    require(result != 0, "Choose your Wi-Fi interface address");
    return result;
}
#endif
string newCode() {
    string code;
    while (code.size() != 6) {
        unsigned char digit;
        require(randomBytes(nullptr, &digit, 1) == 0, "Cannot generate pairing code");
        if (digit < 250)
            code += static_cast<char>('0' + digit % 10);
    }
    return code;
}
} // namespace

void offer(const string &ip, unsigned dataPort, const fs::path &keys) {
    auto addr = address(ip, dataPort + 1);
    require(local(addr.sin_addr), "Use a private Wi-Fi address");
#ifdef _WIN32
    require(ip == "127.0.0.1", "Open pairing on the Mac");
    auto mask = 0xffffffffu;
#else
    auto mask = networkMask(addr.sin_addr);
#endif
    auto sameNetwork = [&](in_addr a) { return ((a.s_addr ^ addr.sin_addr.s_addr) & mask) == 0; };
    auto own = device(keys);
    Socket listener(socket(AF_INET, SOCK_STREAM, 0)), udp(socket(AF_INET, SOCK_DGRAM, 0));
    int yes = 1;
#ifdef _WIN32
    setsockopt(listener.fd, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, (const char *)&yes, sizeof yes);
#else
    setsockopt(listener.fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof yes);
#endif
    require(bind(listener.fd, (sockaddr *)&addr, sizeof addr) == 0 && listen(listener.fd, 4) == 0,
            "Pairing port busy. Close any other pairing window.");
    auto any = address(ip.starts_with("127.") ? ip : "0.0.0.0", dataPort + 1);
    require(bind(udp.fd, (sockaddr *)&any, sizeof any) == 0, "Discovery port is busy");
    auto code = newCode();
    auto expires = Clock::now() + 5min;
    std::cout << "\nWindows pairing code: " << code
              << "\n\nValid for 5 minutes, one device, 5 attempts.\n"
              << "If asked for an address, use " << ip
              << ".\nKeep this window open. Press Ctrl+C to cancel.\n";
    int tries = 0;
    while (Clock::now() < expires && tries < 5) {
        if (ready(udp.fd, 150)) {
            Probe request{};
            sockaddr_in from{};
            AddrLen len = sizeof from;
            if (recvfrom(udp.fd, (char *)request.data(), sizeof request, 0, (sockaddr *)&from, &len) ==
                    sizeof request &&
                sameNetwork(from.sin_addr) && std::equal(query.begin(), query.end(), request.begin())) {
                request[3] = '!';
                sendto(udp.fd, (const char *)request.data(), sizeof request, 0, (sockaddr *)&from, len);
            }
        }
        if (!ready(listener.fd, 0))
            continue;
        sockaddr_in peer{};
        AddrLen len = sizeof peer;
        Socket incoming(accept(listener.fd, (sockaddr *)&peer, &len));
        if (!sameNetwork(peer.sin_addr))
            continue;
        ++tries;
        PairChannel net(incoming, std::min(expires, Clock::now() + 15s));
        Certificate client(nullptr, X509_free);
        try {
            net.authenticate(true, code);
            client = net.receiveCert();
            net.sendCert(own.get());
            unsigned char confirm = 0;
            net.read(&confirm, 1);
            require(confirm == 1, "Pairing cancelled");
        } catch (const std::exception &) {
            std::cerr << "Pairing unsuccessful. " << 5 - tries << " attempts left.\n";
            ERR_clear_error();
            continue;
        }
        require(Clock::now() < expires, "Code expired");
        storeCert(keys / "peer.pem", client.get());
        const unsigned char ok = 2;
        net.write(&ok, 1);
        std::cout << "Paired. This code is now closed. You may close this window.\n";
        return;
    }
    throw std::runtime_error("Pairing window closed. Open Pair Windows again for a new code.");
}

string join(string host, unsigned dataPort, const fs::path &keys, const string &code) {
    require(code.size() == 6 && code.find_first_not_of("0123456789") == string::npos,
            "Enter six digits");
    if (host.empty() || host == "auto")
        host = discover(dataPort + 1);
    auto addr = address(host, dataPort + 1);
    require(local(addr.sin_addr), "Use a private Wi-Fi address");
    auto own = device(keys);
    Socket sock(socket(AF_INET, SOCK_STREAM, 0));
    require(connect(sock.fd, (sockaddr *)&addr, sizeof addr) == 0,
            "Cannot reach the Mac. Open Pair Windows on the Mac.");
    PairChannel net(sock, Clock::now() + 15s);
    net.authenticate(false, code);
    net.sendCert(own.get());
    auto server = net.receiveCert();
    const unsigned char confirm = 1;
    net.write(&confirm, 1);
    unsigned char ok = 0;
    net.read(&ok, 1);
    require(ok == 2, "Mac did not confirm pairing");
    storeCert(keys / "peer.pem", server.get());
    return host;
}
} // namespace pairing
