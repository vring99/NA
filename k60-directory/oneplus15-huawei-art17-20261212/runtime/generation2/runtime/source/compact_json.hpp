#pragma once
#include "json.hpp"
#include <string>

namespace nativeprofile::json_wire {
using Json = nlohmann::ordered_json;

/** Decode compact ASCII JSON strings in spans; unsupported Unicode uses the original parser at the caller. */
inline bool read_ascii_string(const std::string &text, size_t &cursor, std::string &value) {
    value.clear();
    if (cursor >= text.size() || text[cursor] != '"') return false;
    ++cursor;
    for (;;) {
        const auto begin = cursor;
        while (cursor < text.size()) {
            const auto byte = static_cast<unsigned char>(text[cursor]);
            if (byte < 0x20 || byte >= 0x80 || byte == '"' || byte == '\\') break;
            ++cursor;
        }
        value.append(text.data() + begin, cursor - begin);
        if (cursor >= text.size()) return false;
        const auto byte = static_cast<unsigned char>(text[cursor++]);
        if (byte == '"') return true;
        if (byte != '\\' || cursor >= text.size()) return false;
        const auto escaped = text[cursor++];
        switch (escaped) {
            case '"': value.push_back('"'); break;
            case '\\': value.push_back('\\'); break;
            case '/': value.push_back('/'); break;
            case 'b': value.push_back('\b'); break;
            case 'f': value.push_back('\f'); break;
            case 'n': value.push_back('\n'); break;
            case 'r': value.push_back('\r'); break;
            case 't': value.push_back('\t'); break;
            default: return false;
        }
    }
}

/** Accept only complete compact scalar objects; nesting, other scalar types and alternate formatting fall back. */
inline bool compact_object(const std::string &text, Json &result) {
    if (text.size() < 2 || text.front() != '{' || text.back() != '}') return false;
    Json document = Json::object();
    size_t cursor = 1;
    if (cursor == text.size() - 1) { result = std::move(document); return true; }
    for (unsigned fields = 0; fields < 16; ++fields) {
        std::string key, value;
        if (!read_ascii_string(text, cursor, key) || cursor >= text.size() || text[cursor++] != ':') return false;
        if (cursor < text.size() && text[cursor] == '"') {
            if (!read_ascii_string(text, cursor, value)) return false;
            document[key] = std::move(value);
        } else if (!text.compare(cursor, 4, "true")) {
            cursor += 4; document[key] = true;
        } else if (!text.compare(cursor, 5, "false")) {
            cursor += 5; document[key] = false;
        } else if (!text.compare(cursor, 4, "null")) {
            cursor += 4; document[key] = nullptr;
        } else return false;
        if (cursor >= text.size()) return false;
        if (text[cursor] == '}') {
            if (++cursor != text.size()) return false;
            result = std::move(document); return true;
        }
        if (text[cursor++] != ',') return false;
    }
    return false;
}

/** Avoid per-byte token-buffer growth in compact startup envelopes while retaining the original parser for every fallback. */
inline Json parse(const std::string &text) {
    Json result;
    if (compact_object(text, result)) return result;
    return Json::parse(text, nullptr, false);
}

/** Decode the unchanged canonical snapshot wrapper once; the complete payload still passes the original JSON parser. */
inline Json parse_snapshot(const std::string &text) {
    constexpr char prefix[] = "{\"installation\":";
    constexpr char separator[] = ",\"payload\":";
    if (text.size() > sizeof(prefix) + sizeof(separator) &&
        !text.compare(0, sizeof(prefix) - 1, prefix) && text.back() == '}') {
        size_t cursor = sizeof(prefix) - 1;
        std::string installation;
        if (read_ascii_string(text, cursor, installation) &&
            !text.compare(cursor, sizeof(separator) - 1, separator)) {
            cursor += sizeof(separator) - 1;
            if (cursor < text.size() - 1) {
                auto payload = Json::parse(text.begin() + cursor, text.end() - 1, nullptr, false);
                if (!payload.is_discarded())
                    return Json{{"installation", std::move(installation)}, {"payload", std::move(payload)}};
            }
        }
    }
    return Json::parse(text, nullptr, false);
}
} // namespace nativeprofile::json_wire
