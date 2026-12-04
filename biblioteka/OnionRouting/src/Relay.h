#pragma once
 
#include <Arduino.h>
#include <IPAddress.h>
 
namespace onion {
 
enum class NodeKind : uint8_t { Relay, Service, Unknown };
 
struct Relay {
    IPAddress ip;
    uint16_t  port = 0;
    uint8_t   pub[32] = {0};
    NodeKind  kind = NodeKind::Unknown;
 
    void print(Print& out = Serial) const {
        out.print(F("IP:   ")); out.println(ip);
        out.print(F("Port: ")); out.println(port);
        out.print(F("Kind: "));
        switch (kind) {
            case NodeKind::Relay:   out.println(F("relay"));   break;
            case NodeKind::Service: out.println(F("service")); break;
            default:                out.println(F("unknown")); break;
        }
        out.print(F("Pub:  "));
        for (uint8_t b : pub) {
            if (b < 16) out.print('0');
            out.print(b, HEX);
        }
        out.println();
    }
};
 
}  // namespace onion
 
