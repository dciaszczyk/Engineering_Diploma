#include "RelayDirectory.h"
#include "RelayConnection.h"
#include "helpers/log.h"

static constexpr uint32_t TIMEOUT_MS = 5000;
static constexpr size_t   PUB_SIZE = 32;

static constexpr uint8_t OP_REGISTER  = 'R';
static constexpr uint8_t OP_HEARTBEAT = 'H';
static constexpr uint8_t OP_LIST      = 'L';

static constexpr uint8_t STATUS_OK = 0;
static constexpr uint8_t KIND_ANY  = 0xFF;

// Otwiera połączenie, wysyła zapytanie i czyta bajt statusu.
// Każde wywołanie ma własne połączenie i bufory na stosie, więc funkcje są
// bezpieczne przy współbieżnym użyciu z różnych tasków.
static bool sendRequest(RelayConnection& c, const DirectoryServer& server,
                        const uint8_t* req, size_t len, uint8_t& status) {
    if (!c.open(server.ip, server.port, TIMEOUT_MS)) return false;
    c.setTimeout(TIMEOUT_MS);
    if (!c.writeAll(req, len, TIMEOUT_MS)) return false;
    return c.readExact(&status, 1, TIMEOUT_MS);
}

static bool nodeKindToByte(NodeKind kind, uint8_t& out) {
    if (kind != NodeKind::Relay && kind != NodeKind::Service) return false;
    out = static_cast<uint8_t>(kind);
    return true;
}

bool directoryDecodeNode(const uint8_t rec[DIRECTORY_NODE_RECORD_SIZE], Relay& out) {
    if (!rec) return false;

    // układ: [kind:1][port:2][ip:16][pub:32]
    if (rec[0] != static_cast<uint8_t>(NodeKind::Relay) &&
        rec[0] != static_cast<uint8_t>(NodeKind::Service)) return false;

    uint16_t port = (uint16_t(rec[1]) << 8) | rec[2];
    if (port == 0) return false;

    bool unspecified = true;                      // adres :: nie jest użyteczny
    for (int i = 3; i < 19; i++) if (rec[i]) { unspecified = false; break; }
    if (unspecified) return false;

    IPAddress ip;
    if (!networkIPv6FromBytes(rec + 3, ip)) return false;

    out.kind = static_cast<NodeKind>(rec[0]);
    out.port = port;
    out.ip = ip;
    memcpy(out.pub, rec + 19, PUB_SIZE);
    return true;
}

size_t directoryFetchNodes(const DirectoryServer& server, Relay* out, size_t maxCount, NodeKind kind) {
    if (!out || maxCount == 0) return 0;

    uint8_t kindByte = KIND_ANY;
    if (kind != NodeKind::Unknown && !nodeKindToByte(kind, kindByte)) return 0;

    const uint8_t req[3] = { OP_LIST, kindByte, (uint8_t)min(maxCount, (size_t)255) };

    RelayConnection c;
    uint8_t status;
    if (!sendRequest(c, server, req, sizeof(req), status) || status != STATUS_OK) return 0;

    uint8_t count;
    if (!c.readExact(&count, 1, TIMEOUT_MS)) return 0;

    // Rekordy czytane jeden po drugim prosto do wyniku: bez bufora na całą odpowiedź
    size_t n = 0;
    uint8_t rec[DIRECTORY_NODE_RECORD_SIZE];
    for (uint8_t i = 0; i < count && n < maxCount; i++) {
        if (!c.readExact(rec, sizeof(rec), TIMEOUT_MS)) break;
        if (directoryDecodeNode(rec, out[n])) n++;
    }
    return n;
}

bool directoryRegisterNode(const DirectoryServer& server, NodeKind kind, uint16_t port,
                           const uint8_t pub[32], IPAddress* outAddress) {
    uint8_t kindByte;
    if (!pub || port == 0 || !nodeKindToByte(kind, kindByte)) return false;

    uint8_t req[4 + PUB_SIZE] = { OP_REGISTER, kindByte, (uint8_t)(port >> 8), (uint8_t)(port & 0xFF) };
    memcpy(req + 4, pub, PUB_SIZE);

    RelayConnection c;
    uint8_t status;
    if (!sendRequest(c, server, req, sizeof(req), status) || status != STATUS_OK) return false;

    uint8_t ip[16];
    if (!c.readExact(ip, sizeof(ip), TIMEOUT_MS)) return false;

    IPAddress address;
    if (!networkIPv6FromBytes(ip, address)) return false;
    if (outAddress) *outAddress = address;
    return true;
}

bool directorySendHeartbeat(const DirectoryServer& server, const uint8_t pub[32]) {
    if (!pub) return false;

    uint8_t req[1 + PUB_SIZE] = { OP_HEARTBEAT };
    memcpy(req + 1, pub, PUB_SIZE);

    RelayConnection c;
    uint8_t status;
    return sendRequest(c, server, req, sizeof(req), status) && status == STATUS_OK;
}

void directoryPrintNodes(const Relay* nodes, size_t count, Print& out) {
    for (size_t i = 0; i < count; i++) {
        out.printf("\nNODE %u\n", (unsigned)(i + 1));
        nodes[i].print(out);
    }
}

// ---------- DirectoryClient ----------

DirectoryClient::DirectoryClient(const DirectoryServer& server, NodeKind kind, uint16_t port,
                                 const uint8_t pub[32], uint32_t heartbeatIntervalMs)
    : _server(server), _kind(kind), _port(port), _intervalMs(heartbeatIntervalMs) {
    memcpy(_pub, pub, PUB_SIZE);
}

bool DirectoryClient::registerNow() {
    _registered = directoryRegisterNode(_server, _kind, _port, _pub, &_address);
    _nextAttemptMs = millis() + (_registered ? _intervalMs : RETRY_MS);
    return _registered;
}

void DirectoryClient::update() {
    if ((int32_t)(millis() - _nextAttemptMs) < 0) return;

    if (WiFi.status() != WL_CONNECTED) {
        _nextAttemptMs = millis() + RETRY_MS;
        return;
    }

    if (_registered && directorySendHeartbeat(_server, _pub)) {
        _nextAttemptMs = millis() + _intervalMs;
        return;
    }

    // heartbeat nieudany lub jeszcze nie zarejestrowano -> rejestracja (upsert)
    ONION_LOG("heartbeat niemozliwy, rejestruje ponownie");
    registerNow();
}

size_t DirectoryClient::fetchNodes(Relay* out, size_t maxCount, NodeKind kind) const {
    return directoryFetchNodes(_server, out, maxCount, kind);
}