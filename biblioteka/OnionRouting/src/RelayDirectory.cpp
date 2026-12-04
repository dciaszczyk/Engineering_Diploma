#include "RelayDirectory.h"
#include "helpers/requests.h"

namespace onion {
namespace {

constexpr size_t   PUB_SIZE = 32;

// UWAGA: w Arduino HEX to makro (=16), dlatego nazwa HEX_CHARS
void encodePub(const uint8_t* pub, char out[PUB_SIZE * 2 + 1]) {
    static const char HEX_CHARS[] = "0123456789abcdef";
    for (size_t i = 0; i < PUB_SIZE; i++) {
        out[i * 2]     = HEX_CHARS[pub[i] >> 4];
        out[i * 2 + 1] = HEX_CHARS[pub[i] & 0x0F];
    }
    out[PUB_SIZE * 2] = '\0';
}

int nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

bool decodePub(const char* hex, uint8_t* out) {
    if (strlen(hex) != PUB_SIZE * 2) return false;
    for (size_t i = 0; i < PUB_SIZE; i++) {
        int hi = nibble(hex[i * 2]);
        int lo = nibble(hex[i * 2 + 1]);
        if (hi < 0 || lo < 0) return false;
        out[i] = (hi << 4) | lo;
    }
    return true;
}

}  // namespace

size_t parseRelays(JsonArrayConst arr, Relay* out, size_t maxCount) {
    if (!out) return 0;

    size_t n = 0;
    for (JsonObjectConst o : arr) {
        if (n >= maxCount) break;

        Relay r;
        uint32_t port = o["port"] | 0;
        const char* kind = o["kind"] | "";

        if (port == 0 || port > 65535) continue;
        if (!r.ip.fromString(o["ip"] | "")) continue;
        if (!decodePub(o["pub"] | "", r.pub)) continue;

        if      (strcmp(kind, "relay")   == 0) r.kind = NodeKind::Relay;
        else if (strcmp(kind, "service") == 0) r.kind = NodeKind::Service;
        else continue;

        r.port = port;
        out[n++] = r;
    }
    return n;
}

size_t fetchNodes(const char* baseUrl, Relay* out, size_t maxCount, const char* kind) {
    if (!baseUrl || !out) return 0;

    String url = String(baseUrl) + "/nodes";
    if (kind && *kind) url += String("?kind=") + kind;

    JsonDocument doc;
    if (!helpers::httpGetJson(url.c_str(), doc)) return 0;

    JsonArrayConst arr = doc.as<JsonArrayConst>();
    if (arr.isNull()) return 0;

    return parseRelays(arr, out, maxCount);
}

bool registerNode(const char* baseUrl, const char* kind, uint16_t port,
                  const uint8_t pub[32], String* outIp) {
    if (!baseUrl || !kind || !pub || port == 0) return false;

    char pubHex[PUB_SIZE * 2 + 1];
    encodePub(pub, pubHex);

    JsonDocument req;
    req["port"] = port;
    req["pub"]  = pubHex;
    req["kind"] = kind;

    String url = String(baseUrl) + "/register";

    if (!outIp) return helpers::httpPostJson(url.c_str(), req);

    JsonDocument resp;
    if (!helpers::httpPostJson(url.c_str(), req, &resp)) return false;

    *outIp = resp["ip"] | "";
    return outIp->length() > 0;
}

bool heartbeatNode(const char* baseUrl, const uint8_t pub[32]) {
    if (!baseUrl || !pub) return false;

    char pubHex[PUB_SIZE * 2 + 1];
    encodePub(pub, pubHex);

    JsonDocument req;
    req["pub"] = pubHex;

    String url = String(baseUrl) + "/heartbeat";
    return helpers::httpPostJson(url.c_str(), req);
}

}