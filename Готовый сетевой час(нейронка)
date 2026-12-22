#include <thread>
#include <iostream>
#include <string>
#include <atomic>
#include <WinSock2.h>
#include <WS2tcpip.h>
#include <mutex>
#include <vector>

#pragma comment(lib, "WS2_32.Lib")

// ===================== КОНСТАНТЫ =====================
const int default_port = 49500;
const int broadcast_interval_sec = 3;
const int user_timeout_sec = 10;
const int tcp_timeout_ms = 2000;
const int select_timeout_sec = 1;
const int udp_buf_size = 2048;
const size_t max_tcp_line_size = 4096;
const std::string signature = "ITTOP";
const std::string protocol_version = "1";

// ===================== ГЛОБАЛЬНЫЕ =====================
std::atomic<bool> is_program_go{ true };
std::mutex cout_mutex;
std::mutex identity_mutex;
int app_port = default_port;
std::string broadcast_ip = "255.255.255";

// ===================== ИДЕНТИЧНОСТЬ =====================
struct Identity {
    std::string id_;
    std::string nick_;
};
Identity identity{ "200", "Riaff" };

Identity get_identity() {
    std::lock_guard<std::mutex> lock(identity_mutex);
    return identity;
}

void set_identity(const std::string& id, const std::string& nick) {
    std::lock_guard<std::mutex> lock(identity_mutex);
    if (!id.empty())   identity.id_ = id;
    if (!nick.empty()) identity.nick_ = nick;
}

// ===================== ВЫВОД =====================
void print(const std::string& s) {
    std::lock_guard<std::mutex> lock(cout_mutex);
    std::cout << s;
}

void safe_print(const std::string& s) {
    print(s + "\n");
}

void clear_screen() {
    std::lock_guard<std::mutex> lock(cout_mutex);
    system("cls");
}

void pause_screen() {
    print("Нажмите Enter...");
    std::string str;
    std::getline(std::cin, str);
}

// ===================== RAII =====================
class WsaGuard {
    WSADATA ws_data_;
public:
    WsaGuard() {
        if (WSAStartup(MAKEWORD(2, 2), &ws_data_) != 0)
            throw std::runtime_error("WSAStartup failed");
    }
    ~WsaGuard() { WSACleanup(); }
};

class Socket {
    SOCKET s_;
public:
    Socket(SOCKET s) : s_(s) {}
    ~Socket() { if (s_ != INVALID_SOCKET) closesocket(s_); }
    SOCKET get() const { return s_; }
    bool valid() const { return s_ != INVALID_SOCKET; }
};

// ===================== МЕНЕДЖЕР ПИРОВ =====================
struct User {
    std::string id_;
    std::string nickname_;
    std::string ip_;
    time_t last_seen_ = 0;
};

class PeerManager {
    std::vector<User> users_;
    std::mutex mutex_;
public:
    bool update(const std::string& id, const std::string& nick, const std::string& ip) {
        std::lock_guard<std::mutex> lock(mutex_);
        for (auto& u : users_) {
            if (u.id_ == id) {
                u = User{ id, nick, ip, time(nullptr) };
                return false;
            }
        }
        users_.push_back(User{ id, nick, ip, time(nullptr) });
        return true;
    }

    bool remove(const std::string& id) {
        std::lock_guard<std::mutex> lock(mutex_);
        for (size_t i = 0; i < users_.size(); i++) {
            if (users_.at(i).id_ == id) {
                users_.erase(users_.begin() + i);
                return true;
            }
        }
        return false;
    }

    bool find(const std::string& id, User& out) {
        std::lock_guard<std::mutex> lock(mutex_);
        for (const auto& u : users_) {
            if (u.id_ == id) { out = u; return true; }
        }
        return false;
    }

    std::vector<User> snapshot() {
        std::lock_guard<std::mutex> lock(mutex_);
        return users_;
    }

    void remove_expired() {
        std::lock_guard<std::mutex> lock(mutex_);
        time_t now = time(nullptr);
        for (size_t i = 0; i < users_.size();) {
            if (now - users_.at(i).last_seen_ > user_timeout_sec) users_.erase(users_.begin() + i);
            else i++;
        }
    }
};

// ===================== УТИЛИТЫ =====================
bool valid_field(const std::string& s) {
    return !s.empty() && s.find_first_of("|\r\n") == std::string::npos;
}

std::string make_packet(const std::string& type, const std::string& payload = "") {
    Identity me = get_identity();
    return signature + "|" + protocol_version + "|" + type + "|" + me.id_ + "|" + me.nick_ + "|" + payload;
}

bool parse_packet(const std::string& raw, std::string& type, std::string& id, std::string& nick, std::string& payload) {
    std::vector<std::string> parts;
    size_t start = 0; size_t pos;
    while ((pos = raw.find('|', start)) != std::string::npos) {
        parts.push_back(raw.substr(start, pos - start));
        start = pos + 1;
    }
    parts.push_back(raw.substr(start));

    if (parts.size() != 6) return false;
    if (parts[0] != signature || parts[1] != protocol_version) return false;

    type = parts[2];
    id = parts[3];
    nick = parts[4];
    payload = parts[5];

    return valid_field(id) && valid_field(nick);
}

bool read_line(SOCKET s, std::string& line) {
    line.clear();
    line.reserve(256);

    char buffer[256];

    while (true) {
        int received = recv(s, buffer, sizeof(buffer), 0);

        if (received <= 0) return false;

        for (int i = 0; i < received; i++) {
            char c = buffer[i];

            if (c == '\n') return true;
            if (c == '\r') continue;
            if (line.size() >= max_tcp_line_size) return false;
            line.push_back(c);
        }
    }
}

bool send_all(SOCKET s, const std::string& data) {
    size_t sent = 0;
    while (sent < data.size()) {
        int r = send(s, data.c_str() + sent, data.size() - sent, 0);
        if (r <= 0) return false;
        sent += r;
    }
    return true;
}

void set_timeouts(SOCKET s) {
    DWORD ms = tcp_timeout_ms;
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (char*)&ms, sizeof(ms));
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, (char*)&ms, sizeof(ms));
}

bool wait_for_data(SOCKET sock) {
    fd_set fds;
    FD_ZERO(&fds);
    FD_SET(sock, &fds);
    timeval tv{ select_timeout_sec, 0 };
    return select(0, &fds, nullptr, nullptr, &tv) > 0;
}

// ===================== UDP =====================
class UdpSocket {
    Socket sender_;
    Socket receiver_;
    PeerManager& peers_;

    void send_broadcast(const std::string& type) {
        sockaddr_in to;
        SecureZeroMemory(&to, sizeof(to));
        to.sin_family = AF_INET;
        to.sin_port = htons(app_port);
        inet_pton(AF_INET, broadcast_ip.c_str(), &to.sin_addr);
        std::string message = make_packet(type);
        sendto(sender_.get(), message.c_str(), (int)message.size(), 0, (sockaddr*)&to, sizeof(to));
    }

public:
    UdpSocket(PeerManager& peers) : sender_(socket(AF_INET, SOCK_DGRAM, 0)), receiver_(socket(AF_INET, SOCK_DGRAM, 0)), peers_(peers) {
        if (!sender_.valid() || !receiver_.valid()) throw std::runtime_error("socket UDP failed");

        int opt = 1;
        setsockopt(sender_.get(), SOL_SOCKET, SO_BROADCAST, (char*)&opt, sizeof(opt));
        setsockopt(receiver_.get(), SOL_SOCKET, SO_REUSEADDR, (char*)&opt, sizeof(opt));

        sockaddr_in addr;
        SecureZeroMemory(&addr, sizeof(addr));
        addr.sin_family = AF_INET;
        addr.sin_port = htons(app_port);
        addr.sin_addr.s_addr = htonl(INADDR_ANY);
        if (bind(receiver_.get(), (sockaddr*)&addr, sizeof(addr)) != 0)
            throw std::runtime_error("bind UDP failed");
    }

    void UdpBroadcaster() {
        while (is_program_go) {
            send_broadcast("HELLO");
            std::this_thread::sleep_for(std::chrono::seconds(broadcast_interval_sec));
        }
    }

    void UdpListener() {
        char buf[udp_buf_size];
        while (is_program_go) {
            if (!wait_for_data(receiver_.get())) continue;

            sockaddr_in peer;
            SecureZeroMemory(&peer, sizeof(peer));
            int peer_len = sizeof(peer);
            int received = recvfrom(receiver_.get(), buf, sizeof(buf), 0, (sockaddr*)&peer, &peer_len);
            if (received <= 0) continue;

            std::string type, id, nick, payload;
            if (!parse_packet(std::string(buf, received), type, id, nick, payload)) continue;
            if (id == get_identity().id_) continue;

            char ip[INET_ADDRSTRLEN];
            inet_ntop(AF_INET, &peer.sin_addr, ip, sizeof(ip));

            if (type == "HELLO") {
                if (peers_.update(id, nick, ip))
                    safe_print("[UDP] Новый: " + id + " (" + nick + ") " + ip);
            }
            else if (type == "BYE") {
                if (peers_.remove(id))
                    safe_print("[UDP] Пользователь вышел: " + id + " (" + nick + ") " + ip);
            }
        }
    }

    void send_bye() { send_broadcast("BYE"); }
};

// ===================== TCP СЕРВЕР =====================
class TcpServer {
    Socket listen_;
public:
    TcpServer() : listen_(socket(AF_INET, SOCK_STREAM, 0)) {
        if (!listen_.valid()) throw std::runtime_error("socket TCP failed");

        int opt = 1;
        setsockopt(listen_.get(), SOL_SOCKET, SO_REUSEADDR, (char*)&opt, sizeof(opt));

        sockaddr_in addr;
        SecureZeroMemory(&addr, sizeof(addr));
        addr.sin_family = AF_INET;
        addr.sin_port = htons(app_port);
        addr.sin_addr.s_addr = htonl(INADDR_ANY);
        if (bind(listen_.get(), (sockaddr*)&addr, sizeof(addr)) != 0)
            throw std::runtime_error("bind TCP failed");
        if (listen(listen_.get(), SOMAXCONN) != 0)
            throw std::runtime_error("listen TCP failed");
    }

    void TcpListener() {
        while (is_program_go) {
            if (!wait_for_data(listen_.get())) continue;

            sockaddr_in peer;
            SecureZeroMemory(&peer, sizeof(peer));
            int peer_len = sizeof(peer);
            Socket client(accept(listen_.get(), (sockaddr*)&peer, &peer_len));
            if (!client.valid()) continue;
            set_timeouts(client.get());

            std::string line, type, id, nick, payload;
            if (!read_line(client.get(), line)) continue;
            if (!parse_packet(line, type, id, nick, payload) || type != "MSG") continue;

            char ip[INET_ADDRSTRLEN];
            inet_ntop(AF_INET, &peer.sin_addr, ip, sizeof(ip));
            safe_print("[TCP] " + nick + " (" + id + ") @" + ip + ": " + payload);
            send_all(client.get(), make_packet("ACK") + "\n");
        }
    }
};

// ===================== TCP КЛИЕНТ =====================
class TcpClient {
public:
    bool send_message(const std::string& ip, int port, const std::string& text) {
        Socket s(socket(AF_INET, SOCK_STREAM, 0));
        if (!s.valid()) return false;
        set_timeouts(s.get());

        sockaddr_in addr;
        SecureZeroMemory(&addr, sizeof(addr));
        addr.sin_family = AF_INET;
        addr.sin_port = htons(port);
        if (inet_pton(AF_INET, ip.c_str(), &addr.sin_addr) != 1) return false;
        if (connect(s.get(), (sockaddr*)&addr, sizeof(addr)) != 0) return false;
        if (!send_all(s.get(), make_packet("MSG", text) + "\n")) return false;

        std::string line, type, id, nick, payload;
        if (!read_line(s.get(), line)) return false;
        if (!parse_packet(line, type, id, nick, payload) || type != "ACK") return false;

        safe_print("[TCP] ACK от " + nick + " (" + id + ")");
        return true;
    }
};

// ===================== ПОТОК ЧИСТКИ =====================
void cleaner_thread(PeerManager& peers) {
    while (is_program_go) {
        std::this_thread::sleep_for(std::chrono::seconds(1));
        peers.remove_expired();
    }
}

// ===================== MAIN =====================
int main(int argc, char** argv) {
    system("chcp 1251");
    if (argc >= 2) broadcast_ip = argv[1];
    if (argc >= 3) set_identity(argv[2], "");
    if (argc >= 4) set_identity("", argv[3]);
    if (argc >= 5) {
        try { app_port = std::stoi(argv[4]); }
        catch (const std::exception&) { print("Некорректный порт\n"); return 1; }
    }

    if (!valid_field(identity.id_)) { print("Некорректный ID\n"); return 1; }
    if (!valid_field(identity.nick_)) { print("Некорректный nickname\n"); return 1; }

    try {
        WsaGuard wsa;
        PeerManager peers;
        UdpSocket udp(peers);
        TcpServer tcp_server;
        TcpClient tcp_client;

        std::thread th_broadcast(&UdpSocket::UdpBroadcaster, &udp);
        std::thread th_udp_listen(&UdpSocket::UdpListener, &udp);
        std::thread th_tcp_listen(&TcpServer::TcpListener, &tcp_server);
        std::thread th_cleaner(cleaner_thread, std::ref(peers));

        int menu = -1;
        while (is_program_go) {
            clear_screen();
            Identity me = get_identity();
            std::string screen = "=== Chat ===\nID: " + me.id_ + "  Nick: " + me.nick_ + "  Broadcast: " + broadcast_ip + "  Порт: " + std::to_string(app_port) + "\n";

            screen += "1. Список онлайн\n"
                "2. Отправить сообщение (TCP)\n"
                "3. Изменить ID\n"
                "4. Изменить nickname\n"
                "0. Выход\n"
                ">_: ";
            print(screen);

            std::string line;
            if (!std::getline(std::cin, line)) {
                is_program_go = false;
                continue;
            }

            try { menu = std::stoi(line); }
            catch (const std::exception&) { menu = -1; }

            switch (menu) {
            case 1: {
                std::vector<User> list = peers.snapshot();
                std::string out = "--- Пользователи (" + std::to_string(list.size()) + ") ---\n";
                for (const auto& u : list) {
                    out += "  " + u.id_ + " | " + u.nickname_ + " | " + u.ip_ + ":" + std::to_string(app_port) + " | " + std::to_string(time(nullptr) - u.last_seen_) + "с\n";
                }
                print(out);
                pause_screen();
                break;
            }
            case 2: {
                std::string target_id, text;
                print("ID получателя: ");
                std::getline(std::cin, target_id);
                print("Текст: ");
                std::getline(std::cin, text);

                User target;
                if (!peers.find(target_id, target))
                    print("Не найден\n");
                else if (tcp_client.send_message(target.ip_, app_port, text))
                    print("Доставлено\n");
                else
                    print("Ошибка: доставка не подтверждена\n");
                pause_screen();
                break;
            }
            case 3: {
                std::string new_id;
                print("Новый ID: ");
                std::getline(std::cin, new_id);
                if (valid_field(new_id)) set_identity(new_id, "");
                else print("Некорректный ID\n");
                pause_screen();
                break;
            }
            case 4: {
                std::string new_nick;
                print("Новый nickname: ");
                std::getline(std::cin, new_nick);
                if (valid_field(new_nick)) set_identity("", new_nick);
                else print("Некорректный nickname\n");
                pause_screen();
                break;
            }
            case 0:
                udp.send_bye();
                is_program_go = false;
                break;
            default:
                print("Неверный пункт меню\n");
                pause_screen();
                break;
            }
        }

        th_broadcast.join();
        th_udp_listen.join();
        th_tcp_listen.join();
        th_cleaner.join();
    }
    catch (const std::exception& e) {
        print(std::string("ОШИБКА: ") + e.what() + "\n");
        return 1;
    }
    return 0;
}
