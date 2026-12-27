#pragma once

#include <cctype>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <map>
#include <stdexcept>
#include <string>
#include <vector>

namespace callscope::json {

struct Value {
    enum class Kind { Null, Bool, Int, String, Array, Object };

    Kind kind = Kind::Null;
    bool bool_val = false;
    int64_t int_val = 0;
    std::string str_val;
    std::vector<Value> arr_val;
    std::map<std::string, Value> obj_val;

    const Value *get(const std::string &k) const {
        if (kind != Kind::Object) return nullptr;
        auto it = obj_val.find(k);
        return it == obj_val.end() ? nullptr : &it->second;
    }

    std::string get_string(const std::string &k, const std::string &def = "") const {
        const Value *v = get(k);
        return (v && v->kind == Kind::String) ? v->str_val : def;
    }

    uint64_t get_u64(const std::string &k, uint64_t def = 0) const {
        const Value *v = get(k);
        if (!v) return def;
        if (v->kind == Kind::Int) return static_cast<uint64_t>(v->int_val);
        return def;
    }

    bool get_bool(const std::string &k, bool def = false) const {
        const Value *v = get(k);
        return (v && v->kind == Kind::Bool) ? v->bool_val : def;
    }
};

class Parser {
public:
    explicit Parser(const std::string &input) : s_(input), pos_(0) {}

    Value parse() {
        skip_ws();
        Value v = parse_value();
        skip_ws();
        if (pos_ != s_.size()) {
            throw std::runtime_error("trailing characters in JSON line");
        }
        return v;
    }

private:
    const std::string &s_;
    size_t pos_;

    void skip_ws() {
        while (pos_ < s_.size() && std::isspace(static_cast<unsigned char>(s_[pos_]))) {
            ++pos_;
        }
    }

    char peek() const {
        if (pos_ >= s_.size()) throw std::runtime_error("unexpected end of JSON input");
        return s_[pos_];
    }

    char take() {
        char c = peek();
        ++pos_;
        return c;
    }

    void expect(char expected) {
        char c = take();
        if (c != expected) {
            throw std::runtime_error(std::string("expected '") + expected + "' in JSON");
        }
    }

    Value parse_value() {
        skip_ws();
        char c = peek();
        if (c == '{') return parse_object();
        if (c == '[') return parse_array();
        if (c == '"') {
            Value v;
            v.kind = Value::Kind::String;
            v.str_val = parse_string();
            return v;
        }
        if (c == 't') {
            consume_literal("true");
            Value v;
            v.kind = Value::Kind::Bool;
            v.bool_val = true;
            return v;
        }
        if (c == 'f') {
            consume_literal("false");
            Value v;
            v.kind = Value::Kind::Bool;
            v.bool_val = false;
            return v;
        }
        if (c == 'n') {
            consume_literal("null");
            return Value{};
        }
        if (c == '-' || std::isdigit(static_cast<unsigned char>(c))) {
            return parse_number();
        }
        throw std::runtime_error("unexpected token in JSON");
    }

    void consume_literal(const char *lit) {
        for (const char *p = lit; *p; ++p) {
            if (take() != *p) {
                throw std::runtime_error("invalid literal in JSON");
            }
        }
    }

    static uint32_t parse_hex4(const std::string &s, size_t &pos) {
        if (pos + 4 > s.size()) throw std::runtime_error("truncated unicode escape");
        uint32_t val = 0;
        for (int i = 0; i < 4; ++i) {
            char c = s[pos++];
            val <<= 4;
            if (c >= '0' && c <= '9') val |= static_cast<uint32_t>(c - '0');
            else if (c >= 'a' && c <= 'f') val |= static_cast<uint32_t>(10 + c - 'a');
            else if (c >= 'A' && c <= 'F') val |= static_cast<uint32_t>(10 + c - 'A');
            else throw std::runtime_error("invalid hex digit in unicode escape");
        }
        return val;
    }

    static void append_utf8(std::string &out, uint32_t cp) {
        if (cp <= 0x7F) {
            out.push_back(static_cast<char>(cp));
        } else if (cp <= 0x7FF) {
            out.push_back(static_cast<char>(0xC0 | (cp >> 6)));
            out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        } else if (cp <= 0xFFFF) {
            out.push_back(static_cast<char>(0xE0 | (cp >> 12)));
            out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        } else {
            out.push_back(static_cast<char>(0xF0 | (cp >> 18)));
            out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        }
    }

    std::string parse_string() {
        expect('"');
        std::string out;
        while (true) {
            char c = take();
            if (c == '"') return out;
            if (c == '\\') {
                char esc = take();
                switch (esc) {
                    case '"': out.push_back('"'); break;
                    case '\\': out.push_back('\\'); break;
                    case '/': out.push_back('/'); break;
                    case 'b': out.push_back('\b'); break;
                    case 'f': out.push_back('\f'); break;
                    case 'n': out.push_back('\n'); break;
                    case 'r': out.push_back('\r'); break;
                    case 't': out.push_back('\t'); break;
                    case 'u': {
                        uint32_t cp = parse_hex4(s_, pos_);
                        if (cp >= 0xD800 && cp <= 0xDBFF && pos_ + 2 <= s_.size() &&
                            s_[pos_] == '\\' && s_[pos_ + 1] == 'u') {
                            pos_ += 2;
                            uint32_t low = parse_hex4(s_, pos_);
                            if (low >= 0xDC00 && low <= 0xDFFF) {
                                cp = 0x10000 + (((cp - 0xD800) << 10) | (low - 0xDC00));
                            }
                        }
                        append_utf8(out, cp);
                        break;
                    }
                    default: throw std::runtime_error("invalid escape sequence in JSON string");
                }
            } else {
                out.push_back(c);
            }
        }
    }

    Value parse_number() {
        size_t start = pos_;
        if (s_[pos_] == '-') ++pos_;
        while (pos_ < s_.size() && std::isdigit(static_cast<unsigned char>(s_[pos_]))) {
            ++pos_;
        }
        std::string num_str = s_.substr(start, pos_ - start);
        if (pos_ < s_.size() && (s_[pos_] == '.' || s_[pos_] == 'e' || s_[pos_] == 'E')) {
            while (pos_ < s_.size() &&
                   (std::isalnum(static_cast<unsigned char>(s_[pos_])) ||
                    s_[pos_] == '.' || s_[pos_] == '+' || s_[pos_] == '-')) {
                ++pos_;
            }
            num_str = s_.substr(start, pos_ - start);
            Value v;
            v.kind = Value::Kind::Int;
            v.int_val = static_cast<int64_t>(std::strtod(num_str.c_str(), nullptr));
            return v;
        }
        Value v;
        v.kind = Value::Kind::Int;
        if (!num_str.empty() && num_str[0] == '-') {
            v.int_val = static_cast<int64_t>(std::strtoll(num_str.c_str(), nullptr, 10));
        } else {
            v.int_val = static_cast<int64_t>(std::strtoull(num_str.c_str(), nullptr, 10));
        }
        return v;
    }

    Value parse_array() {
        expect('[');
        Value v;
        v.kind = Value::Kind::Array;
        skip_ws();
        if (peek() == ']') {
            ++pos_;
            return v;
        }
        while (true) {
            v.arr_val.push_back(parse_value());
            skip_ws();
            char c = take();
            if (c == ']') break;
            if (c != ',') throw std::runtime_error("expected ',' or ']' in JSON array");
        }
        return v;
    }

    Value parse_object() {
        expect('{');
        Value v;
        v.kind = Value::Kind::Object;
        skip_ws();
        if (peek() == '}') {
            ++pos_;
            return v;
        }
        while (true) {
            skip_ws();
            std::string key = parse_string();
            skip_ws();
            expect(':');
            v.obj_val[std::move(key)] = parse_value();
            skip_ws();
            char c = take();
            if (c == '}') break;
            if (c != ',') throw std::runtime_error("expected ',' or '}' in JSON object");
        }
        return v;
    }
};

inline Value parse(const std::string &line) {
    return Parser(line).parse();
}

inline std::string quote(const std::string &s) {
    std::string out;
    out.reserve(s.size() + 2);
    out.push_back('"');
    for (unsigned char c : s) {
        switch (c) {
            case '"': out.append("\\\""); break;
            case '\\': out.append("\\\\"); break;
            case '\b': out.append("\\b"); break;
            case '\f': out.append("\\f"); break;
            case '\n': out.append("\\n"); break;
            case '\r': out.append("\\r"); break;
            case '\t': out.append("\\t"); break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", c);
                    out.append(buf);
                } else {
                    out.push_back(static_cast<char>(c));
                }
        }
    }
    out.push_back('"');
    return out;
}

} // namespace callscope::json
