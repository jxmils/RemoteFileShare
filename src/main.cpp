#include "backup.hpp"
int main(int argc, char **argv) try {
    std::cout << std::unitbuf;
    if (argc == 2 && string(argv[1]) == "selftest") {
        for (auto badName : {"", "../file", "/absolute", "sub/../x", "CON.txt", "C:/drive", "a:b",
                             "a\\b", "dir/aux", "x. ", "x//y"})
            require(!valid(badName), "Unsafe name accepted");
        require(valid("Data set/weights-01.bin"), "Valid name rejected");
        return 0;
    }
#ifdef _WIN32
    WSADATA data;
    require(WSAStartup(MAKEWORD(2, 2), &data) == 0, "Windows socket init failed");
#else
    std::signal(SIGPIPE, SIG_IGN);
    umask(0077);
#endif
    if (argc == 5 && string(argv[1]) == "offer") {
        pairing::offer(argv[2], number(argv[3], 65534), fs::absolute(argv[4]));
        return 0;
    }
    if (argc == 5 && string(argv[1]) == "join") {
        string code;
        std::cout << "Pairing code: ";
        std::getline(std::cin, code);
        auto host = pairing::join(argv[2], number(argv[3], 65534), fs::absolute(argv[4]), code);
        std::cout << "Paired with " << host << "\n";
        return 0;
    }
    if (argc < 6) {
        std::cerr << "rfs offer MAC_IPV4 PORT MAC_KEYS\nrfs join auto|MAC_IPV4 PORT WINDOWS_KEYS\n"
                     "rfs serve MAC_IPV4 PORT SOURCE MAC_KEYS [EXCLUDE_NAME ...]\n"
                     "rfs pull MAC_IPV4 PORT DESTINATION WINDOWS_KEYS [REPEAT_SECONDS]\n";
        return 2;
    }
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(static_cast<unsigned short>(number(argv[3], 65535)));
    require(inet_pton(AF_INET, argv[2], &addr.sin_addr) == 1 && addr.sin_addr.s_addr != 0,
            "Specify one IPv4 address");
    auto root = fs::weakly_canonical(fs::absolute(argv[4]));
    auto keys = fs::canonical(argv[5]);
    require(!contains(root, keys) && !contains(keys, root), "Keep keys separate from data");
#ifndef _WIN32
    if (string(argv[1]) == "serve") {
        require(fs::is_directory(root) && root != root.root_path(), "Choose a dedicated source folder");
        std::set<string> exclude{".DS_Store",   ".git",         ".venv",
                                 "__pycache__", "node_modules", ".rfs-lock"};
        exclude.insert(argv + 6, argv + argc);
        Socket listener(socket(AF_INET, SOCK_STREAM, 0));
        int yes = 1;
        setsockopt(listener.fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof yes);
        require(bind(listener.fd, reinterpret_cast<sockaddr *>(&addr), sizeof addr) == 0 &&
                    listen(listener.fd, 8) == 0,
                "Cannot listen on requested IP and port");
        std::cout << "Serving " << root << " on " << argv[2] << ":" << argv[3] << " (read only)\n";
        for (;;) {
            Socket client(accept(listener.fd, nullptr, nullptr));
            try {
                // A successful pairing replaces the previous pin for new connections.
                Identity identity(keys);
                Channel net(identity, client, true);
                serve(net, root, exclude);
                net.finish();
            } catch (const std::exception &e) {
                std::cerr << e.what() << "\n";
                ERR_clear_error();
            }
        }
    }
#endif
    require(string(argv[1]) == "pull" && argc <= 7, "Expected pull command");
    Identity identity(keys);
    auto interval = argc == 7 ? number(argv[6], 31536000) : 0;
    do {
        try {
            Socket connection(socket(AF_INET, SOCK_STREAM, 0));
            require(connect(connection.fd, reinterpret_cast<sockaddr *>(&addr), sizeof addr) == 0,
                    "Cannot reach server");
            Channel net(identity, connection, false);
            pull(net, root);
            net.finish();
        } catch (const std::exception &e) {
            if (!interval)
                throw;
            std::cerr << e.what() << ". Retrying in " << interval << " seconds.\n";
            ERR_clear_error();
        }
        if (interval)
            std::this_thread::sleep_for(std::chrono::seconds(interval));
    } while (interval);
    return 0;
} catch (const std::exception &e) {
    std::cerr << e.what() << "\n";
    ERR_print_errors_fp(stderr);
    return 1;
}
