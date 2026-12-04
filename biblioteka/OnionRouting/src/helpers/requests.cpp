#include "requests.h"
#include <HTTPClient.h>
 
namespace helpers {
 
    namespace {
        constexpr uint32_t HTTP_TIMEOUT_MS = 5000;
    }
 
    bool httpGetJson(const char* url, JsonDocument& doc)
    {
        HTTPClient http;
        http.setTimeout(HTTP_TIMEOUT_MS);
        if (!http.begin(url)) return false;
 
        bool ok = false;
        int code = http.GET();
        if (code == 200) {
            ok = !deserializeJson(doc, http.getString());
        } else {
            ONION_LOG("GET %s nieudany: HTTP %d", url, code);
        }
        http.end();
        return ok;
    }
 
    // domyślny argument resp = nullptr jest tylko w nagłówku
    bool httpPostJson(const char* url, const JsonDocument& req, JsonDocument* resp)
    {
        HTTPClient http;
        http.setTimeout(HTTP_TIMEOUT_MS);
        if (!http.begin(url)) return false;
        http.addHeader("Content-Type", "application/json");
 
        String payload;
        serializeJson(req, payload);
 
        int code = http.POST(payload);
        bool ok = (code == 200);
        if (!ok) {
            ONION_LOG("POST %s nieudane: HTTP %d", url, code);
        } else if (resp) {
            ok = !deserializeJson(*resp, http.getString());
        }
        http.end();
        return ok;
    }
}