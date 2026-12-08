#include "RelayConnection.h"
#include <lwip/sockets.h>
#include <lwip/tcp.h>
#include <errno.h>

bool RelayConnection::open(const Relay& relay, uint32_t timeoutMs) {
    return open(relay.ip, relay.port, timeoutMs);
}

bool RelayConnection::open(const IPAddress& ip, uint16_t port, uint32_t timeoutMs) {
    close();

    if (WiFi.status() != WL_CONNECTED) return false;
    if (ip.type() != IPv6) return false;   // ta biblioteka celowo łączy tylko po IPv6

    if (!_client.connect(ip, port, timeoutMs)) return false;

    _ip = ip;
    _port = port;
    _client.setTimeout(timeoutMs);  // timeout dla readBytes()/readString() itp.
    return true;
}

void RelayConnection::close() {
    _client.stop();
}

bool RelayConnection::closeGracefully(uint32_t timeoutMs) {
    if (!connected()) {
        _client.stop();
        return true;
    }

    _client.flush();
    int fd = _client.fd();
    if (fd >= 0) shutdown(fd, SHUT_WR);           // FIN, nadal możemy odbierać

    uint8_t sink[64];
    uint32_t start = millis();
    while ((millis() - start) < timeoutMs) {
        while (_client.available()) _client.read(sink, sizeof(sink));
        if (!connected()) break;                  // peer zamknął swoją stronę
        delay(5);
    }

    bool peerClosed = !connected();
    _client.stop();
    return peerClosed;
}

bool RelayConnection::connected() {
    if (_client.available() > 0) return true;     // są nieodebrane dane
    if (!_client.connected()) return false;
    int fd = _client.fd();
    if (fd < 0) return false;

    uint8_t b;
    int r = recv(fd, &b, 1, MSG_PEEK | MSG_DONTWAIT);
    if (r == 0) {                                 // FIN od peera: WiFiClient tego nie wykrywa
        _client.stop();
        return false;
    }
    if (r < 0 && errno != EWOULDBLOCK && errno != EAGAIN) {
        _client.stop();
        return false;
    }
    return true;
}

void RelayConnection::setNoDelay(bool enable) {
    _client.setNoDelay(enable);
}

bool RelayConnection::setKeepAlive(bool enable, int idleS, int intervalS, int count) {
    int fd = _client.fd();
    if (fd < 0) return false;

    int on = enable ? 1 : 0;
    if (setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &on, sizeof(on)) < 0) return false;
    if (!enable) return true;

    setsockopt(fd, IPPROTO_TCP, TCP_KEEPIDLE,  &idleS,     sizeof(idleS));
    setsockopt(fd, IPPROTO_TCP, TCP_KEEPINTVL, &intervalS, sizeof(intervalS));
    setsockopt(fd, IPPROTO_TCP, TCP_KEEPCNT,   &count,     sizeof(count));
    return true;
}

bool RelayConnection::writeAll(const uint8_t* data, size_t len, uint32_t timeoutMs) {
    uint32_t start = millis();
    size_t sent = 0;
    while (sent < len) {
        if (!_client.connected()) return false;
        size_t n = _client.write(data + sent, len - sent);
        if (n > 0) {
            sent += n;
            start = millis();               // postęp resetuje timeout
        } else if (millis() - start > timeoutMs) {
            return false;
        } else {
            delay(1);
        }
    }
    return true;
}

bool RelayConnection::readExact(uint8_t* buf, size_t len, uint32_t timeoutMs) {
    uint32_t start = millis();
    size_t got = 0;
    while (got < len) {
        int avail = _client.available();
        if (avail > 0) {
            size_t want = min((size_t)avail, len - got);
            int n = _client.read(buf + got, want);
            if (n > 0) {
                got += n;
                start = millis();
                continue;
            }
        }
        if (!_client.connected() && _client.available() == 0) return false;
        if (millis() - start > timeoutMs) return false;
        delay(1);
    }
    return true;
}

size_t RelayConnection::readAvailable(uint8_t* buf, size_t maxLen) {
    int avail = _client.available();
    if (avail <= 0) return 0;
    int n = _client.read(buf, min((size_t)avail, maxLen));
    return n > 0 ? n : 0;
}

bool RelayConnection::waitReadable(uint32_t timeoutMs) {
    if (_client.available() > 0) return true;   // dane już w buforze WiFiClient
    int fd = _client.fd();
    if (fd < 0) return false;

    fd_set rf;
    FD_ZERO(&rf);
    FD_SET(fd, &rf);
    timeval tv { (time_t)(timeoutMs / 1000), (suseconds_t)((timeoutMs % 1000) * 1000) };
    return select(fd + 1, &rf, nullptr, nullptr, &tv) > 0;
    // true także przy EOF od peera, wtedy available()==0 i connected()==false
}

int    RelayConnection::available()               { return _client.available(); }
int    RelayConnection::read()                    { return _client.read(); }
int    RelayConnection::peek()                    { return _client.peek(); }
size_t RelayConnection::write(uint8_t b)          { return _client.write(b); }
size_t RelayConnection::write(const uint8_t* b, size_t l) { return _client.write(b, l); }
void   RelayConnection::flush()                   { _client.flush(); }
