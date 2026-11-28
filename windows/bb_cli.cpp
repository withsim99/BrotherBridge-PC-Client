#define WIN32_LEAN_AND_MEAN
#define NOMINMAX

#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <windows.h>
#include <winhttp.h>
#include <bcrypt.h>
#include <shellapi.h>
#include <shlobj.h>
#include <knownfolders.h>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cstdint>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <mutex>
#include <optional>
#include <set>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "iphlpapi.lib")
#pragma comment(lib, "winhttp.lib")
#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "ole32.lib")

namespace fs = std::filesystem;

static std::wstring utf8ToWide(const std::string& s) {
    if (s.empty()) return L"";
    int len = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()), nullptr, 0);
    std::wstring out(len, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()), out.data(), len);
    return out;
}

static std::string wideToUtf8(const std::wstring& s) {
    if (s.empty()) return "";
    int len = WideCharToMultiByte(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()), nullptr, 0, nullptr, nullptr);
    std::string out(len, '\0');
    WideCharToMultiByte(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()), out.data(), len, nullptr, nullptr);
    return out;
}

static std::string getComputerNameUtf8() {
    wchar_t buf[MAX_COMPUTERNAME_LENGTH + 1] = {};
    DWORD sz = MAX_COMPUTERNAME_LENGTH + 1;
    if (GetComputerNameW(buf, &sz) && sz > 0) {
        return wideToUtf8(std::wstring(buf, sz));
    }
    return "Windows-PC";
}

static std::string jsonEscape(const std::string& s) {
    std::string out;
    out.reserve(s.size());
    for (char c : s) {
        if (c == '\\' || c == '"') out.push_back('\\');
        if (static_cast<unsigned char>(c) >= 0x20) out.push_back(c);
    }
    return out;
}

static bool parseIntSafe(const std::string& s, int& outVal) {
    try {
        size_t idx = 0;
        int v = std::stoi(s, &idx);
        if (idx != s.size()) return false;
        outVal = v;
        return true;
    } catch (...) {
        return false;
    }
}

static std::string formatBytes(uint64_t bytes) {
    std::ostringstream oss;
    oss << std::fixed << std::setprecision(1);
    if (bytes >= 1024ULL * 1024ULL) {
        oss << (static_cast<double>(bytes) / (1024.0 * 1024.0)) << " MB";
    } else if (bytes >= 1024ULL) {
        oss << (static_cast<double>(bytes) / 1024.0) << " KB";
    } else {
        return std::to_string(bytes) + " B";
    }
    return oss.str();
}

static std::string formatProgressBar(int percent, int width = 20) {
    int clamped = std::clamp(percent, 0, 100);
    int filled = (clamped * width) / 100;
    std::string bar;
    bar.reserve(static_cast<size_t>(width) + 2);
    bar.push_back('[');
    for (int i = 0; i < width; ++i) {
        bar.push_back(i < filled ? '#' : '-');
    }
    bar.push_back(']');
    return bar;
}

static std::string formatEpochMsLocal(int64_t epochMs) {
    if (epochMs <= 0) return "N/A";
    std::time_t secs = static_cast<std::time_t>(epochMs / 1000LL);
    std::tm tmBuf{};
    if (localtime_s(&tmBuf, &secs) != 0) return std::to_string(epochMs);
    char buf[64] = {};
    std::strftime(buf, sizeof(buf), "%Y-%m-%d %H:%M:%S", &tmBuf);
    return std::string(buf);
}

static fs::path getKnownDir(REFKNOWNFOLDERID id, const wchar_t* sub) {
    PWSTR raw = nullptr;
    fs::path result = fs::current_path();
    if (SUCCEEDED(SHGetKnownFolderPath(id, 0, nullptr, &raw)) && raw) {
        result = fs::path(raw) / sub;
        CoTaskMemFree(raw);
    }
    std::error_code ec;
    fs::create_directories(result, ec);
    return result;
}

static fs::path getCacheFile() {
    return getKnownDir(FOLDERID_LocalAppData, L"BrotherBridge") / L"current_ip.txt";
}

static std::string readCachedIp() {
    std::ifstream in(getCacheFile());
    std::string ip;
    if (in) std::getline(in, ip);
    while (!ip.empty() && (ip.back() == '\r' || ip.back() == '\n' || ip.back() == ' ')) ip.pop_back();
    return ip;
}

static void saveCachedIp(const std::string& ip) {
    std::ofstream out(getCacheFile(), std::ios::trunc);
    if (out) out << ip;
}

struct HttpResponse {
    DWORD status = 0;
    DWORD winError = 0;
    std::vector<uint8_t> body;
    std::string scanSha256;
};

static std::string describeWinHttpError(DWORD err) {
    switch (err) {
    case 12002: return "12002 (Timeout)";
    case 12007: return "12007 (Name not resolved)";
    case 12029: return "12029 (Cannot connect)";
    case 12030: return "12030 (Connection aborted)";
    case 12152: return "12152 (Invalid server response)";
    default:    return std::to_string(err);
    }
}

static HttpResponse httpRequest(
    const std::string& host,
    int port,
    const std::wstring& method,
    const std::wstring& path,
    const std::string& body = "",
    const std::wstring& contentType = L"",
    int connectTimeoutMs = 10000,
    int receiveTimeoutMs = 60000,
    const std::string& clientId = "") {

    HttpResponse res;
    HINTERNET hSession = WinHttpOpen(L"BrotherBridge-CLI/2.2",
        WINHTTP_ACCESS_TYPE_NO_PROXY, WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!hSession) {
        res.winError = GetLastError();
        return res;
    }

    WinHttpSetTimeouts(hSession, connectTimeoutMs, connectTimeoutMs, connectTimeoutMs, receiveTimeoutMs);

    std::wstring wHost = utf8ToWide(host);
    HINTERNET hConnect = WinHttpConnect(hSession, wHost.c_str(), static_cast<INTERNET_PORT>(port), 0);
    if (!hConnect) {
        res.winError = GetLastError();
        WinHttpCloseHandle(hSession);
        return res;
    }

    HINTERNET hReq = WinHttpOpenRequest(hConnect, method.c_str(), path.c_str(),
        nullptr, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, 0);
    if (!hReq) {
        res.winError = GetLastError();
        WinHttpCloseHandle(hConnect);
        WinHttpCloseHandle(hSession);
        return res;
    }

    WinHttpSetTimeouts(hReq, connectTimeoutMs, connectTimeoutMs, connectTimeoutMs, receiveTimeoutMs);

    std::wstring headers = L"Connection: close\r\n";
    headers += L"X-Client-Name: " + utf8ToWide(getComputerNameUtf8()) + L"\r\n";
    headers += L"X-Client-Model: Windows PC\r\n";
    if (!clientId.empty()) {
        headers += L"X-Client-Id: " + utf8ToWide(clientId) + L"\r\n";
    }
    if (!contentType.empty()) {
        headers += L"Content-Type: " + contentType + L"\r\n";
    }

    BOOL ok = WinHttpSendRequest(
        hReq,
        headers.c_str(),
        static_cast<DWORD>(headers.size()),
        body.empty() ? WINHTTP_NO_REQUEST_DATA : const_cast<char*>(body.data()),
        static_cast<DWORD>(body.size()),
        static_cast<DWORD>(body.size()),
        0);

    if (ok && WinHttpReceiveResponse(hReq, nullptr)) {
        DWORD statusSize = sizeof(res.status);
        WinHttpQueryHeaders(hReq, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            WINHTTP_HEADER_NAME_BY_INDEX, &res.status, &statusSize, WINHTTP_NO_HEADER_INDEX);

        wchar_t shaBuf[128] = {};
        DWORD shaLen = sizeof(shaBuf);
        if (WinHttpQueryHeaders(hReq, WINHTTP_QUERY_CUSTOM, L"X-Scan-Sha256",
            shaBuf, &shaLen, WINHTTP_NO_HEADER_INDEX)) {
            res.scanSha256 = wideToUtf8(shaBuf);
        }

        DWORD avail = 0;
        while (WinHttpQueryDataAvailable(hReq, &avail) && avail > 0) {
            size_t prev = res.body.size();
            res.body.resize(prev + avail);
            DWORD read = 0;
            if (WinHttpReadData(hReq, res.body.data() + prev, avail, &read)) {
                res.body.resize(prev + read);
            } else {
                res.winError = GetLastError();
                res.body.resize(prev);
                break;
            }
        }
    } else {
        res.winError = GetLastError();
    }

    WinHttpCloseHandle(hReq);
    WinHttpCloseHandle(hConnect);
    WinHttpCloseHandle(hSession);
    return res;
}

static bool tcpPortOpen(const std::string& ip, int port, int timeoutMs) {
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) return false;

    u_long nonBlocking = 1;
    ioctlsocket(s, FIONBIO, &nonBlocking);

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(static_cast<u_short>(port));
    if (inet_pton(AF_INET, ip.c_str(), &addr.sin_addr) != 1) {
        closesocket(s);
        return false;
    }

    connect(s, reinterpret_cast<sockaddr*>(&addr), sizeof(addr));

    fd_set wfds;
    FD_ZERO(&wfds);
    FD_SET(s, &wfds);

    timeval tv{};
    tv.tv_sec = timeoutMs / 1000;
    tv.tv_usec = (timeoutMs % 1000) * 1000;

    bool open = false;
    if (select(0, nullptr, &wfds, nullptr, &tv) > 0) {
        int err = 0;
        int len = sizeof(err);
        if (getsockopt(s, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&err), &len) == 0 && err == 0) {
            open = true;
        }
    }

    closesocket(s);
    return open;
}

static bool verifyBrotherBridge(const std::string& ip, int port) {
    if (!tcpPortOpen(ip, port, 300)) return false;

    HttpResponse statusRes = httpRequest(ip, port, L"GET", L"/api/status", "", L"", 1500, 2000);
    if (statusRes.status == 200) {
        std::string text(statusRes.body.begin(), statusRes.body.end());
        if (text.find("PrintBridge") != std::string::npos ||
            text.find("printerName") != std::string::npos) {
            return true;
        }
    }

    HttpResponse capsRes = httpRequest(ip, port, L"GET", L"/api/scan/capabilities", "", L"", 1500, 2000);
    if (capsRes.status != 200) return false;
    std::string text(capsRes.body.begin(), capsRes.body.end());
    return text.find("supportsFlatbed") != std::string::npos ||
           text.find("available") != std::string::npos;
}

static std::string discoverHost(int port) {
    std::string cached = readCachedIp();
    if (!cached.empty() && verifyBrotherBridge(cached, port)) {
        return cached;
    }

    ULONG bufLen = 16384;
    std::vector<uint8_t> buf(bufLen);
    auto* addrs = reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buf.data());
    if (GetAdaptersAddresses(AF_INET,
        GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER,
        nullptr, addrs, &bufLen) == ERROR_BUFFER_OVERFLOW) {
        buf.resize(bufLen);
        addrs = reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buf.data());
        if (GetAdaptersAddresses(AF_INET,
            GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER,
            nullptr, addrs, &bufLen) != NO_ERROR) {
            return "";
        }
    }

    std::set<std::string> prefixes;
    for (auto* a = addrs; a; a = a->Next) {
        if (a->OperStatus != IfOperStatusUp) continue;
        if (a->IfType == IF_TYPE_SOFTWARE_LOOPBACK || a->IfType == IF_TYPE_TUNNEL) continue;
        for (auto* u = a->FirstUnicastAddress; u; u = u->Next) {
            if (!u->Address.lpSockaddr || u->Address.lpSockaddr->sa_family != AF_INET) continue;
            auto* sin = reinterpret_cast<sockaddr_in*>(u->Address.lpSockaddr);
            const uint8_t* b = reinterpret_cast<const uint8_t*>(&sin->sin_addr);
            if (b[0] == 127 || (b[0] == 169 && b[1] == 254)) continue;
            prefixes.insert(std::to_string(b[0]) + "." + std::to_string(b[1]) + "." + std::to_string(b[2]));
        }
    }

    std::vector<std::string> candidates;
    for (const auto& p : prefixes) {
        for (int h = 1; h <= 254; ++h) {
            candidates.push_back(p + "." + std::to_string(h));
        }
    }
    if (candidates.empty()) return "";

    std::atomic<size_t> cursor{0};
    std::atomic<bool> found{false};
    std::mutex mtx;
    std::string resultIp;

    const unsigned int workers = std::min<unsigned int>(64, static_cast<unsigned int>(candidates.size()));
    std::vector<std::thread> pool;
    pool.reserve(workers);

    for (unsigned int t = 0; t < workers; ++t) {
        pool.emplace_back([&]() {
            while (!found.load(std::memory_order_relaxed)) {
                size_t idx = cursor.fetch_add(1, std::memory_order_relaxed);
                if (idx >= candidates.size()) break;
                const std::string& ip = candidates[idx];
                if (verifyBrotherBridge(ip, port)) {
                    std::lock_guard<std::mutex> lock(mtx);
                    if (!found.exchange(true)) resultIp = ip;
                    break;
                }
            }
        });
    }
    for (auto& th : pool) th.join();

    if (!resultIp.empty()) saveCachedIp(resultIp);
    return resultIp;
}

static std::string computeSha256Hex(const std::vector<uint8_t>& data) {
    BCRYPT_ALG_HANDLE hAlg = nullptr;
    BCRYPT_HASH_HANDLE hHash = nullptr;
    if (BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) < 0) return "";

    DWORD objLen = 0, hashLen = 0, cbData = 0;
    BCryptGetProperty(hAlg, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&objLen), sizeof(objLen), &cbData, 0);
    BCryptGetProperty(hAlg, BCRYPT_HASH_LENGTH, reinterpret_cast<PUCHAR>(&hashLen), sizeof(hashLen), &cbData, 0);

    std::vector<uint8_t> hashObj(objLen), hash(hashLen);
    std::string hex;
    if (BCryptCreateHash(hAlg, &hHash, hashObj.data(), objLen, nullptr, 0, 0) >= 0) {
        if (BCryptHashData(hHash, const_cast<PUCHAR>(data.data()), static_cast<ULONG>(data.size()), 0) >= 0 &&
            BCryptFinishHash(hHash, hash.data(), hashLen, 0) >= 0) {
            std::ostringstream oss;
            oss << std::hex << std::setfill('0');
            for (uint8_t b : hash) oss << std::setw(2) << static_cast<int>(b);
            hex = oss.str();
        }
        BCryptDestroyHash(hHash);
    }
    BCryptCloseAlgorithmProvider(hAlg, 0);
    return hex;
}

// --- Lightweight JSON Helpers ---

static size_t jsonFindKeyValueStart(const std::string& json, const std::string& key, size_t startPos = 0) {
    std::string needle = "\"" + key + "\"";
    size_t pos = startPos;
    while ((pos = json.find(needle, pos)) != std::string::npos) {
        size_t afterKey = pos + needle.size();
        while (afterKey < json.size() && std::isspace(static_cast<unsigned char>(json[afterKey]))) ++afterKey;
        if (afterKey < json.size() && json[afterKey] == ':') {
            size_t valPos = afterKey + 1;
            while (valPos < json.size() && std::isspace(static_cast<unsigned char>(json[valPos]))) ++valPos;
            return valPos;
        }
        pos += needle.size();
    }
    return std::string::npos;
}

static std::string jsonParseStringAt(const std::string& json, size_t quotePos, size_t* endPosOut = nullptr) {
    if (quotePos >= json.size() || json[quotePos] != '"') return "";
    std::string val;
    for (size_t i = quotePos + 1; i < json.size(); ++i) {
        if (json[i] == '\\' && i + 1 < json.size()) {
            char next = json[++i];
            switch (next) {
            case '"':  val.push_back('"'); break;
            case '\\': val.push_back('\\'); break;
            case '/':  val.push_back('/'); break;
            case 'n':  val.push_back('\n'); break;
            case 'r':  val.push_back('\r'); break;
            case 't':  val.push_back('\t'); break;
            case 'u':
                if (i + 4 < json.size()) {
                    std::string hex = json.substr(i + 1, 4);
                    try {
                        uint32_t cp = static_cast<uint32_t>(std::stoul(hex, nullptr, 16));
                        if (cp < 0x80) {
                            val.push_back(static_cast<char>(cp));
                        } else if (cp < 0x800) {
                            val.push_back(static_cast<char>(0xC0 | (cp >> 6)));
                            val.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
                        } else {
                            val.push_back(static_cast<char>(0xE0 | (cp >> 12)));
                            val.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
                            val.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
                        }
                    } catch (...) {}
                    i += 4;
                }
                break;
            default: val.push_back(next); break;
            }
        } else if (json[i] == '"') {
            if (endPosOut) *endPosOut = i + 1;
            return val;
        } else {
            val.push_back(json[i]);
        }
    }
    return "";
}

static std::string jsonGetString(const std::string& json, const std::string& key, size_t startPos = 0) {
    size_t valPos = jsonFindKeyValueStart(json, key, startPos);
    if (valPos == std::string::npos || valPos >= json.size() || json[valPos] != '"') return "";
    return jsonParseStringAt(json, valPos);
}

static std::vector<std::string> jsonGetAllStrings(const std::string& json, const std::string& key) {
    std::vector<std::string> results;
    std::set<std::string> seen;
    std::string needle = "\"" + key + "\"";
    size_t pos = 0;
    while ((pos = json.find(needle, pos)) != std::string::npos) {
        std::string v = jsonGetString(json, key, pos);
        if (!v.empty() && seen.insert(v).second) {
            results.push_back(v);
        }
        pos += needle.size();
    }
    return results;
}

static std::optional<int64_t> jsonGetOptionalInt64(const std::string& json, const std::string& key, size_t startPos = 0) {
    size_t pos = jsonFindKeyValueStart(json, key, startPos);
    if (pos == std::string::npos || pos >= json.size()) return std::nullopt;
    size_t end = pos;
    if (json[end] == '-') ++end;
    size_t digitsStart = end;
    while (end < json.size() && std::isdigit(static_cast<unsigned char>(json[end]))) ++end;
    if (end == digitsStart) return std::nullopt;
    try {
        return std::stoll(json.substr(pos, end - pos));
    } catch (...) {
        return std::nullopt;
    }
}

static std::optional<int> jsonGetOptionalInt(const std::string& json, const std::string& key, size_t startPos = 0) {
    auto v = jsonGetOptionalInt64(json, key, startPos);
    if (!v.has_value()) return std::nullopt;
    return static_cast<int>(*v);
}

static int jsonGetInt(const std::string& json, const std::string& key, size_t startPos = 0) {
    return jsonGetOptionalInt(json, key, startPos).value_or(-1);
}

static std::optional<bool> jsonGetOptionalBool(const std::string& json, const std::string& key, size_t startPos = 0) {
    size_t pos = jsonFindKeyValueStart(json, key, startPos);
    if (pos == std::string::npos || pos >= json.size()) return std::nullopt;
    if (json.compare(pos, 4, "true") == 0) return true;
    if (json.compare(pos, 5, "false") == 0) return false;
    return std::nullopt;
}

static std::string jsonExtractDelimited(const std::string& json, size_t startPos, char openCh, char closeCh) {
    if (startPos == std::string::npos || startPos >= json.size() || json[startPos] != openCh) return "";
    int depth = 0;
    bool inStr = false;
    for (size_t i = startPos; i < json.size(); ++i) {
        char c = json[i];
        if (inStr) {
            if (c == '\\') ++i;
            else if (c == '"') inStr = false;
            continue;
        }
        if (c == '"') inStr = true;
        else if (c == openCh) ++depth;
        else if (c == closeCh) {
            --depth;
            if (depth == 0) return json.substr(startPos, i - startPos + 1);
        }
    }
    return "";
}

static std::string jsonExtractObject(const std::string& json, const std::string& key, size_t startPos = 0) {
    size_t pos = jsonFindKeyValueStart(json, key, startPos);
    return jsonExtractDelimited(json, pos, '{', '}');
}

static std::string jsonExtractArray(const std::string& json, const std::string& key, size_t startPos = 0) {
    size_t pos = jsonFindKeyValueStart(json, key, startPos);
    return jsonExtractDelimited(json, pos, '[', ']');
}

static std::vector<std::string> jsonGetStringArray(const std::string& json, const std::string& key, size_t startPos = 0) {
    std::vector<std::string> items;
    std::string arr = jsonExtractArray(json, key, startPos);
    if (arr.size() < 2) return items;
    size_t i = 1;
    while (i + 1 < arr.size()) {
        while (i + 1 < arr.size() && (std::isspace(static_cast<unsigned char>(arr[i])) || arr[i] == ',')) ++i;
        if (i + 1 >= arr.size() || arr[i] == ']') break;
        if (arr[i] == '"') {
            size_t nextPos = i + 1;
            std::string item = jsonParseStringAt(arr, i, &nextPos);
            if (!item.empty()) items.push_back(item);
            i = nextPos;
        } else {
            ++i;
        }
    }
    return items;
}

struct PageInfo {
    int index = 0;
    std::string fileName;
    int64_t sizeBytes = 0;
    std::string sha256;
    int width = 0;
    int height = 0;
    bool acked = false;
};

static std::vector<PageInfo> parsePages(const std::string& json) {
    std::vector<PageInfo> pages;
    std::string arr = jsonExtractArray(json, "pages");
    if (arr.size() < 2) return pages;

    size_t pos = 1;
    while (pos + 1 < arr.size()) {
        size_t objStart = arr.find('{', pos);
        if (objStart == std::string::npos) break;
        std::string obj = jsonExtractDelimited(arr, objStart, '{', '}');
        if (obj.empty()) break;

        PageInfo p;
        p.index = jsonGetInt(obj, "index");
        if (p.index <= 0) p.index = jsonGetInt(obj, "pageIndex");
        p.fileName = jsonGetString(obj, "fileName");
        p.sizeBytes = jsonGetOptionalInt64(obj, "sizeBytes").value_or(0);
        p.sha256 = jsonGetString(obj, "sha256");
        p.width = jsonGetOptionalInt(obj, "width").value_or(0);
        p.height = jsonGetOptionalInt(obj, "height").value_or(0);
        p.acked = jsonGetOptionalBool(obj, "acked").value_or(false);
        if (p.index > 0) pages.push_back(p);
        pos = objStart + obj.size();
    }
    return pages;
}

// --- Host Status, Printer Health & Device Info ---

struct HostStatusData {
    std::string rawStatusJson;
    std::string rawCapsJson;
    bool hasStatus = false;
    bool hasCaps = false;
    DWORD lastHttpStatus = 0;
    DWORD lastWinError = 0;
};

static HostStatusData fetchHostStatusAndCaps(
    const std::string& ip,
    int port,
    const std::string& deviceId,
    bool waitForDiagnostics = true) {

    HostStatusData data;
    HttpResponse statusRes = httpRequest(ip, port, L"GET", L"/api/status", "", L"", 5000, 10000, deviceId);
    data.lastHttpStatus = statusRes.status;
    data.lastWinError = statusRes.winError;

    if (statusRes.status == 200 && !statusRes.body.empty()) {
        data.hasStatus = true;
        data.rawStatusJson.assign(statusRes.body.begin(), statusRes.body.end());

        bool isConnected = jsonGetOptionalBool(data.rawStatusJson, "connected").value_or(false);
        std::string busyState = jsonGetString(data.rawStatusJson, "busyState");
        std::string diagObj = jsonExtractObject(data.rawStatusJson, "diagnostics");
        if (waitForDiagnostics && isConnected && diagObj.empty() && busyState == "AVAILABLE") {
            Sleep(1600);
            HttpResponse retryRes = httpRequest(ip, port, L"GET", L"/api/status", "", L"", 5000, 10000, deviceId);
            if (retryRes.status == 200 && !retryRes.body.empty()) {
                data.rawStatusJson.assign(retryRes.body.begin(), retryRes.body.end());
            }
        }
    }

    HttpResponse capsRes = httpRequest(ip, port, L"GET", L"/api/scan/capabilities", "", L"", 5000, 8000, deviceId);
    if (capsRes.status == 200 && !capsRes.body.empty()) {
        data.hasCaps = true;
        data.rawCapsJson.assign(capsRes.body.begin(), capsRes.body.end());
    } else if (!data.hasStatus) {
        data.lastHttpStatus = capsRes.status;
        data.lastWinError = capsRes.winError;
    }

    return data;
}

static std::string boolYesNo(std::optional<bool> v, const std::string& unknown = "Unknown") {
    if (!v.has_value()) return unknown;
    return *v ? "Yes" : "No";
}

static std::string formatSupplyLine(const std::string& status, std::optional<int> pct) {
    std::string label = status.empty() ? "UNKNOWN" : status;
    if (pct.has_value()) {
        int clamped = std::clamp(*pct, 0, 100);
        return label + " (" + std::to_string(clamped) + "% " + formatProgressBar(clamped, 14) + ")";
    }
    return label;
}

static void printDiagnosticsSection(const std::string& statusJson) {
    std::string diag = jsonExtractObject(statusJson, "diagnostics");
    if (diag.empty()) {
        std::cout << "  Telemetry         : Not cached yet (printer may be idle/offline or PJL unsupported)\n";
        return;
    }

    auto online = jsonGetOptionalBool(diag, "online");
    auto hwError = jsonGetOptionalBool(diag, "hasHardwareError");
    std::string lcdMsg = jsonGetString(diag, "lcdDisplayMessage");
    auto pjlCode = jsonGetOptionalInt(diag, "pjlStatusCode");
    std::string paperAvail = jsonGetString(diag, "paperAvailability");
    std::string paperSize = jsonGetString(diag, "loadedPaperSize");
    std::string mediaType = jsonGetString(diag, "loadedMediaType");
    std::string tonerStatus = jsonGetString(diag, "tonerStatus");
    auto tonerPct = jsonGetOptionalInt(diag, "tonerPercent");
    std::string drumStatus = jsonGetString(diag, "drumStatus");
    auto drumPct = jsonGetOptionalInt(diag, "drumPercent");
    auto totalPages = jsonGetOptionalInt(diag, "totalPageCount");
    auto ecoMode = jsonGetOptionalBool(diag, "economyMode");
    auto duplexEnabled = jsonGetOptionalBool(diag, "duplexEnabled");
    std::string firmwareId = jsonGetString(diag, "firmwareId");
    auto cmdLangs = jsonGetStringArray(diag, "commandLanguages");
    auto pjlSupported = jsonGetOptionalBool(diag, "pjlSupported");
    auto portStatusSupported = jsonGetOptionalBool(diag, "portStatusSupported");
    auto queriedAtMs = jsonGetOptionalInt64(diag, "queriedAtMs");

    std::cout << "  Printer Online    : " << boolYesNo(online) << "\n";
    std::cout << "  Hardware Error    : " << boolYesNo(hwError) << "\n";
    if (!lcdMsg.empty()) std::cout << "  LCD / Status Msg  : " << lcdMsg << "\n";
    if (pjlCode.has_value()) std::cout << "  PJL Status Code   : " << *pjlCode << "\n";
    std::cout << "  Toner             : " << formatSupplyLine(tonerStatus, tonerPct) << "\n";
    std::cout << "  Drum              : " << formatSupplyLine(drumStatus, drumPct) << "\n";

    std::string paperSummary = paperAvail.empty() ? "UNKNOWN" : paperAvail;
    if (!paperSize.empty()) paperSummary += " | Size: " + paperSize;
    if (!mediaType.empty()) paperSummary += " | Media: " + mediaType;
    std::cout << "  Paper Tray        : " << paperSummary << "\n";

    if (totalPages.has_value()) std::cout << "  Total Page Count  : " << *totalPages << "\n";
    if (ecoMode.has_value()) std::cout << "  Economy Mode      : " << (*ecoMode ? "Enabled" : "Disabled") << "\n";
    if (duplexEnabled.has_value()) std::cout << "  Duplex Unit       : " << (*duplexEnabled ? "Enabled" : "Disabled") << "\n";
    if (!firmwareId.empty()) std::cout << "  Firmware / ID     : " << firmwareId << "\n";
    if (!cmdLangs.empty()) {
        std::cout << "  Command Languages : ";
        for (size_t i = 0; i < cmdLangs.size(); ++i) {
            if (i > 0) std::cout << ", ";
            std::cout << cmdLangs[i];
        }
        std::cout << "\n";
    }
    if (pjlSupported.has_value() || portStatusSupported.has_value()) {
        std::cout << "  Telemetry Support : PJL=" << boolYesNo(pjlSupported)
                  << ", USB PortStatus=" << boolYesNo(portStatusSupported) << "\n";
    }
    if (queriedAtMs.has_value()) {
        std::cout << "  Last Updated      : " << formatEpochMsLocal(*queriedAtMs) << "\n";
    }
}

static int runStatusCommand(const std::string& ip, int port, const std::string& deviceId, bool jsonOut) {
    HostStatusData data = fetchHostStatusAndCaps(ip, port, deviceId, true);
    if (!data.hasStatus && !data.hasCaps) {
        std::cout << "ERROR: Status check failed (HTTP " << data.lastHttpStatus
                  << ", WinHTTP " << describeWinHttpError(data.lastWinError) << ").\n";
        return 1;
    }

    if (jsonOut) {
        std::cout << "{"
                  << "\"ip\":\"" << jsonEscape(ip) << "\","
                  << "\"port\":" << port << ","
                  << "\"ippUrl\":\"http://" << jsonEscape(ip) << ":" << port << "/ipp/print\","
                  << "\"status\":" << (data.hasStatus ? data.rawStatusJson : "null") << ","
                  << "\"capabilities\":" << (data.hasCaps ? data.rawCapsJson : "null")
                  << "}\n";
        return 0;
    }

    std::cout << "FOUND " << ip << "\n";
    std::cout << "=== BrotherBridge Host Status ===\n";
    std::cout << "  Host Endpoint     : http://" << ip << ":" << port << "/\n";
    std::cout << "  IPP Print URL     : http://" << ip << ":" << port << "/ipp/print\n";

    if (data.hasStatus) {
        std::string serverName = jsonGetString(data.rawStatusJson, "server");
        std::string printerName = jsonGetString(data.rawStatusJson, "printerName");
        std::string model = jsonGetString(data.rawStatusJson, "model");
        auto connected = jsonGetOptionalBool(data.rawStatusJson, "connected");
        std::string busyState = jsonGetString(data.rawStatusJson, "busyState");
        auto qPrint = jsonGetOptionalInt(data.rawStatusJson, "queuedPrintJobs");
        auto qScan = jsonGetOptionalInt(data.rawStatusJson, "queuedScanJobs");

        if (!serverName.empty()) std::cout << "  Server            : " << serverName << "\n";
        if (!printerName.empty()) std::cout << "  Printer Name      : " << printerName << "\n";
        if (!model.empty()) std::cout << "  Device Model      : " << model << "\n";
        std::cout << "  USB Connected     : " << boolYesNo(connected) << "\n";
        if (!busyState.empty()) std::cout << "  Device State      : " << busyState << "\n";
        if (qPrint.has_value() || qScan.has_value()) {
            std::cout << "  Active Queues     : Print=" << qPrint.value_or(0)
                      << ", Scan=" << qScan.value_or(0) << "\n";
        }
    }

    if (data.hasCaps) {
        auto avail = jsonGetOptionalBool(data.rawCapsJson, "available");
        auto busy = jsonGetOptionalBool(data.rawCapsJson, "busy");
        std::string busyReason = jsonGetString(data.rawCapsJson, "busyReason");
        auto flatbed = jsonGetOptionalBool(data.rawCapsJson, "supportsFlatbed");
        auto adf = jsonGetOptionalBool(data.rawCapsJson, "supportsAdf");
        auto adfDuplex = jsonGetOptionalBool(data.rawCapsJson, "supportsAdfDuplex");

        std::cout << "\n=== Scanner Capabilities ===\n";
        std::cout << "  Scanner Ready     : " << boolYesNo(avail) << "\n";
        std::cout << "  Scanner Busy      : " << boolYesNo(busy);
        if (!busyReason.empty()) std::cout << " (" << busyReason << ")";
        std::cout << "\n";
        std::cout << "  Sources           : Flatbed=" << boolYesNo(flatbed)
                  << ", ADF=" << boolYesNo(adf)
                  << ", ADF Duplex=" << boolYesNo(adfDuplex) << "\n";
    }

    if (data.hasStatus) {
        std::cout << "\n=== Printer Health ===\n";
        printDiagnosticsSection(data.rawStatusJson);
    }

    return 0;
}

static int runHealthCommand(const std::string& ip, int port, const std::string& deviceId, bool jsonOut) {
    HostStatusData data = fetchHostStatusAndCaps(ip, port, deviceId, true);
    if (!data.hasStatus) {
        std::cout << "ERROR: Printer health query failed (HTTP " << data.lastHttpStatus
                  << ", WinHTTP " << describeWinHttpError(data.lastWinError) << ").\n";
        return 1;
    }

    if (jsonOut) {
        std::cout << data.rawStatusJson << "\n";
        return 0;
    }

    std::string model = jsonGetString(data.rawStatusJson, "model");
    auto connected = jsonGetOptionalBool(data.rawStatusJson, "connected");
    std::string busyState = jsonGetString(data.rawStatusJson, "busyState");
    auto qPrint = jsonGetOptionalInt(data.rawStatusJson, "queuedPrintJobs");
    auto qScan = jsonGetOptionalInt(data.rawStatusJson, "queuedScanJobs");

    std::cout << "FOUND " << ip << "\n";
    std::cout << "=== Printer Health & Telemetry ===\n";
    if (!model.empty()) std::cout << "  Device Model      : " << model << "\n";
    std::cout << "  USB Connected     : " << boolYesNo(connected) << "\n";
    if (!busyState.empty()) std::cout << "  Device State      : " << busyState << "\n";
    if (qPrint.has_value() || qScan.has_value()) {
        std::cout << "  Queued Jobs       : Print=" << qPrint.value_or(0)
                  << ", Scan=" << qScan.value_or(0) << "\n";
    }
    printDiagnosticsSection(data.rawStatusJson);
    return 0;
}

static int runInfoCommand(const std::string& ip, int port, const std::string& deviceId, bool jsonOut) {
    HostStatusData data = fetchHostStatusAndCaps(ip, port, deviceId, true);
    if (!data.hasStatus && !data.hasCaps) {
        std::cout << "ERROR: Device info query failed (HTTP " << data.lastHttpStatus
                  << ", WinHTTP " << describeWinHttpError(data.lastWinError) << ").\n";
        return 1;
    }

    if (jsonOut) {
        std::cout << "{"
                  << "\"ip\":\"" << jsonEscape(ip) << "\","
                  << "\"port\":" << port << ","
                  << "\"ippUrl\":\"http://" << jsonEscape(ip) << ":" << port << "/ipp/print\","
                  << "\"webConsoleUrl\":\"http://" << jsonEscape(ip) << ":" << port << "/\","
                  << "\"status\":" << (data.hasStatus ? data.rawStatusJson : "null") << ","
                  << "\"capabilities\":" << (data.hasCaps ? data.rawCapsJson : "null")
                  << "}\n";
        return 0;
    }

    std::string diag = data.hasStatus ? jsonExtractObject(data.rawStatusJson, "diagnostics") : "";
    std::string serverName = data.hasStatus ? jsonGetString(data.rawStatusJson, "server") : "";
    std::string printerName = data.hasStatus ? jsonGetString(data.rawStatusJson, "printerName") : "";
    std::string model = data.hasStatus ? jsonGetString(data.rawStatusJson, "model") : "";
    if (model.empty() && data.hasCaps) model = jsonGetString(data.rawCapsJson, "model");
    std::string firmwareId = diag.empty() ? "" : jsonGetString(diag, "firmwareId");
    auto cmdLangs = diag.empty() ? std::vector<std::string>{} : jsonGetStringArray(diag, "commandLanguages");
    auto connected = data.hasStatus ? jsonGetOptionalBool(data.rawStatusJson, "connected") : std::nullopt;
    std::string busyState = data.hasStatus ? jsonGetString(data.rawStatusJson, "busyState") : "";

    auto scanAvail = data.hasCaps
        ? jsonGetOptionalBool(data.rawCapsJson, "available")
        : (data.hasStatus ? jsonGetOptionalBool(data.rawStatusJson, "scannerAvailable") : std::nullopt);
    auto flatbed = data.hasCaps ? jsonGetOptionalBool(data.rawCapsJson, "supportsFlatbed") : std::nullopt;
    auto adf = data.hasCaps
        ? jsonGetOptionalBool(data.rawCapsJson, "supportsAdf")
        : (data.hasStatus ? jsonGetOptionalBool(data.rawStatusJson, "supportsAdf") : std::nullopt);
    auto adfDuplex = data.hasCaps
        ? jsonGetOptionalBool(data.rawCapsJson, "supportsAdfDuplex")
        : (data.hasStatus ? jsonGetOptionalBool(data.rawStatusJson, "supportsAdfDuplex") : std::nullopt);
    auto duplexUnit = diag.empty() ? std::nullopt : jsonGetOptionalBool(diag, "duplexEnabled");
    auto totalPages = diag.empty() ? std::nullopt : jsonGetOptionalInt(diag, "totalPageCount");

    std::cout << "FOUND " << ip << "\n";
    std::cout << "=== Device Information ===\n";
    std::cout << "  Host IP           : " << ip << ":" << port << "\n";
    std::cout << "  IPP Endpoint      : http://" << ip << ":" << port << "/ipp/print\n";
    std::cout << "  Web Console       : http://" << ip << ":" << port << "/\n";
    if (!serverName.empty()) std::cout << "  Server Engine     : " << serverName << "\n";
    if (!printerName.empty()) std::cout << "  Advertised Name   : " << printerName << "\n";
    if (!model.empty()) std::cout << "  Model             : " << model << "\n";
    if (!firmwareId.empty()) std::cout << "  Firmware ID       : " << firmwareId << "\n";
    if (!cmdLangs.empty()) {
        std::cout << "  Command Languages : ";
        for (size_t i = 0; i < cmdLangs.size(); ++i) {
            if (i > 0) std::cout << ", ";
            std::cout << cmdLangs[i];
        }
        std::cout << "\n";
    }
    std::cout << "  USB Connected     : " << boolYesNo(connected) << "\n";
    if (!busyState.empty()) std::cout << "  Current State     : " << busyState << "\n";
    if (duplexUnit.has_value()) std::cout << "  Printer Duplex    : " << (*duplexUnit ? "Enabled" : "Disabled") << "\n";
    if (totalPages.has_value()) std::cout << "  Lifetime Pages    : " << *totalPages << "\n";
    std::cout << "  Scanner Available : " << boolYesNo(scanAvail) << "\n";
    std::cout << "  Flatbed Support   : " << boolYesNo(flatbed) << "\n";
    std::cout << "  ADF Support       : " << boolYesNo(adf) << "\n";
    std::cout << "  ADF Duplex        : " << boolYesNo(adfDuplex) << "\n";
    return 0;
}

// --- Windows IPP Printer Attach ---

static std::string base64Utf16Le(const std::wstring& input) {
    static const char* kTbl = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    const auto* bytes = reinterpret_cast<const uint8_t*>(input.data());
    size_t len = input.size() * sizeof(wchar_t);
    std::string out;
    out.reserve(((len + 2) / 3) * 4);
    for (size_t i = 0; i < len; i += 3) {
        uint32_t v = static_cast<uint32_t>(bytes[i]) << 16;
        if (i + 1 < len) v |= static_cast<uint32_t>(bytes[i + 1]) << 8;
        if (i + 2 < len) v |= static_cast<uint32_t>(bytes[i + 2]);
        out.push_back(kTbl[(v >> 18) & 0x3F]);
        out.push_back(kTbl[(v >> 12) & 0x3F]);
        out.push_back(i + 1 < len ? kTbl[(v >> 6) & 0x3F] : '=');
        out.push_back(i + 2 < len ? kTbl[v & 0x3F] : '=');
    }
    return out;
}

static std::wstring replaceAllW(std::wstring s, const std::wstring& from, const std::wstring& to) {
    for (size_t p = 0; (p = s.find(from, p)) != std::wstring::npos; p += to.size())
        s.replace(p, from.size(), to);
    return s;
}

static int attachPrinterWindows(const std::string& ip, int port) {
    std::wstring wIp = utf8ToWide(ip);
    std::wstring wPort = std::to_wstring(port);
    std::wstring url = L"http://" + wIp + L":" + wPort + L"/ipp/print";

        wchar_t tmp[MAX_PATH] = {};
    GetTempPathW(MAX_PATH, tmp);
    std::wstring logPath = std::wstring(tmp) + L"bb_attach.log";
    DeleteFileW(logPath.c_str());

    std::wstring psScript = LR"PS(
$ErrorActionPreference = 'Continue'
$url  = '@URL@'
$port = @PORT@
$log  = '@LOG@'
function Log($m) { Add-Content -Path $log -Value $m }
$code = 1
try {
    Log 'Removing existing BrotherBridge queues...'
    Get-Printer -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -like '*BrotherBridge*' -or $_.PortName -like ('*:' + $port + '/ipp/print*') } |
        ForEach-Object { Remove-Printer -Name $_.Name -ErrorAction SilentlyContinue }

    Get-PrinterPort -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -like ('*:' + $port + '/ipp/print*') -and $_.Name -ne $url } |
        ForEach-Object { Remove-PrinterPort -Name $_.Name -ErrorAction SilentlyContinue }

    Log 'Removing stale PnP / Device Association entries...'
    Get-PnpDevice -ErrorAction SilentlyContinue |
        Where-Object {
            $_.FriendlyName -like '*BrotherBridge*' -or
            ($_.InstanceId -like 'SWD\DAFIPPProvider\*' -and $_.FriendlyName -like '*Brother*') -or
            ($_.InstanceId -like 'SWD\PRINTENUM\*' -and $_.FriendlyName -like '*BrotherBridge*')
        } |
        ForEach-Object {
            Log ('Removing PnP device: ' + $_.FriendlyName + ' (' + $_.InstanceId + ')')
            pnputil /remove-device $_.InstanceId | Out-Null
        }

    Log 'Restarting Spooler + DeviceAssociationService...'
    Restart-Service -Name Spooler, DeviceAssociationService -Force -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 2

    Get-NetConnectionProfile | Where-Object { $_.NetworkCategory -eq 'Public' } |
        Set-NetConnectionProfile -NetworkCategory Private -ErrorAction SilentlyContinue
    netsh winhttp reset proxy | Out-Null

    Restart-Service -Name DeviceAssociationService, Spooler -Force -ErrorAction SilentlyContinue
    try { (Get-Service Spooler).WaitForStatus('Running', '00:00:20') } catch {}
    Start-Sleep -Seconds 2

    Log 'Adding driver + printer...'
    Add-PrinterDriver -Name 'Microsoft IPP Class Driver' -ErrorAction SilentlyContinue
    Add-Printer -Name 'BrotherBridge' -DriverName 'Microsoft IPP Class Driver' -PortName $url -ErrorAction Stop

    if (Get-Printer -Name 'BrotherBridge' -ErrorAction SilentlyContinue) { $code = 0 }
    else { Log 'ERROR: printer not present after Add-Printer'; $code = 2 }
} catch {
    Log ('ERROR: ' + $_.Exception.Message)
    $code = 1
}
exit $code
)PS";
    psScript = replaceAllW(psScript, L"@URL@",  url);
    psScript = replaceAllW(psScript, L"@PORT@", wPort);
    psScript = replaceAllW(psScript, L"@LOG@",  logPath);
    
    std::wstring encoded = utf8ToWide(base64Utf16Le(psScript));
    std::wstring args = L"-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -EncodedCommand " + encoded;

    std::cout << "Removing stale printers and attaching " << wideToUtf8(url) << "...\n";

    SHELLEXECUTEINFOW sei{};
    sei.cbSize = sizeof(sei);
    sei.fMask = SEE_MASK_NOCLOSEPROCESS;
    sei.lpVerb = IsUserAnAdmin() ? L"open" : L"runas";
    sei.lpFile = L"powershell.exe";
    sei.lpParameters = args.c_str();
    sei.nShow = SW_HIDE;

    if (!ShellExecuteExW(&sei) || !sei.hProcess) {
        std::cout << "ERROR: Failed to launch elevated PowerShell (UAC canceled or denied).\n";
        return 1;
    }

    WaitForSingleObject(sei.hProcess, 120000);
    DWORD exitCode = 1;
    GetExitCodeProcess(sei.hProcess, &exitCode);
    CloseHandle(sei.hProcess);
    {
        std::ifstream in(logPath);
        std::string line;
        while (std::getline(in, line)) {
            while (!line.empty() && (line.back() == '\r' || line.back() == '\n')) line.pop_back();
            if (!line.empty()) std::cout << "  [PS] " << line << "\n";
        }
    }

    if (exitCode == 0) {
        saveCachedIp(ip);
        std::cout << "ATTACHED " << wideToUtf8(url) << "\n";
        return 0;
    }
    std::cout << "ERROR: Windows printer attach failed (exit code " << exitCode << ").\n";
    return static_cast<int>(exitCode);
}

static int printWindowsTestPage() {
    std::wstring args = L"printui.dll,PrintUIEntry /k /n \"BrotherBridge\"";
    SHELLEXECUTEINFOW sei{};
    sei.cbSize = sizeof(sei);
    sei.fMask = SEE_MASK_NOCLOSEPROCESS;
    sei.lpFile = L"rundll32.exe";
    sei.lpParameters = args.c_str();
    sei.nShow = SW_HIDE;
    if (!ShellExecuteExW(&sei) || !sei.hProcess) {
        std::cout << "ERROR: Could not start the Windows test page.\n";
        return 1;
    }
    WaitForSingleObject(sei.hProcess, 30000);
    CloseHandle(sei.hProcess);
    std::cout << "TESTPAGE sent to Windows printer 'BrotherBridge'\n";
    return 0;
}

// --- Scan Progress Formatting & Polling ---

static void printScanProgressLine(
    const std::string& status,
    int progressPct,
    const std::string& statusMessage,
    int queuePosition,
    int attempt,
    int maxAttempts) {

    int pct = std::clamp(progressPct, 0, 100);
    std::cout << "PROGRESS " << std::setw(3) << pct << "% " << formatProgressBar(pct, 20)
              << " " << (status.empty() ? "UNKNOWN" : status);
    if (queuePosition > 0 && status == "QUEUED") {
        std::cout << " [Queue #" << queuePosition << "]";
    }
    if (attempt > 1 && maxAttempts > 1) {
        std::cout << " [Attempt " << attempt << "/" << maxAttempts << "]";
    }
    if (!statusMessage.empty()) {
        std::cout << " | " << statusMessage;
    }
    std::cout << "\n";
}

static int inspectJobProgress(
    const std::string& ip,
    int port,
    const std::string& deviceId,
    const std::string& jobId,
    bool watch,
    bool jsonOut) {

    if (!jsonOut) {
        std::cout << "FOUND " << ip << "\n";
        std::cout << "JOB " << jobId << "\n";
    }

    std::string lastSignature;
    bool printedParams = false;

    while (true) {
        std::wstring progPath = L"/api/scan/jobs/" + utf8ToWide(jobId) +
                                L"/progress?deviceId=" + utf8ToWide(deviceId);
        HttpResponse progRes = httpRequest(ip, port, L"GET", progPath, "", L"", 10000, 30000, deviceId);
        if (progRes.status != 200 || progRes.body.empty()) {
            std::cout << "ERROR: Failed to query progress for " << jobId
                      << " (HTTP " << progRes.status
                      << ", WinHTTP " << describeWinHttpError(progRes.winError) << ").\n";
            return 1;
        }

        std::string json(progRes.body.begin(), progRes.body.end());
        if (jsonOut) {
            std::cout << json << "\n";
            std::string st = jsonGetString(json, "status");
            if (!watch || st == "READY" || st == "FAILED" || st == "CANCELED") {
                return (st == "FAILED" || st == "CANCELED") ? 1 : 0;
            }
            Sleep(2000);
            continue;
        }

        std::string st = jsonGetString(json, "status");
        int progressPct = std::clamp(jsonGetOptionalInt(json, "progress").value_or(0), 0, 100);
        std::string statusMsg = jsonGetString(json, "statusMessage");
        std::string errMsg = jsonGetString(json, "errorMessage");
        int queuePos = jsonGetOptionalInt(json, "queuePosition").value_or(0);
        int attempt = jsonGetOptionalInt(json, "attempt").value_or(1);
        int maxAttempts = jsonGetOptionalInt(json, "maxAttempts").value_or(1);
        auto dpi = jsonGetOptionalInt(json, "dpi");
        std::string colorMode = jsonGetString(json, "colorMode");
        std::string pageSize = jsonGetString(json, "pageSize");
        std::string source = jsonGetString(json, "source");
        auto pages = parsePages(json);

        std::string sig = st + "|" + std::to_string(progressPct) + "|" + statusMsg + "|" + std::to_string(queuePos);
        if (!watch || sig != lastSignature) {
            if (!printedParams && (dpi.has_value() || !source.empty())) {
                std::cout << "  Parameters        : " << dpi.value_or(300) << " DPI, "
                          << (colorMode.empty() ? "COLOR" : colorMode) << ", "
                          << (source.empty() ? "FLATBED" : source) << ", "
                          << (pageSize.empty() ? "A4" : pageSize) << "\n";
                printedParams = true;
            }
            printScanProgressLine(st, progressPct, statusMsg, queuePos, attempt, maxAttempts);
            if (!errMsg.empty()) {
                std::cout << "  Error Detail      : " << errMsg << "\n";
            }
            if (!pages.empty() && (!watch || st == "READY")) {
                std::cout << "  Pages Ready       : " << pages.size() << "\n";
                for (const auto& p : pages) {
                    std::cout << "    - Page " << p.index;
                    if (!p.fileName.empty()) std::cout << " (" << p.fileName << ")";
                    if (p.width > 0 && p.height > 0) std::cout << " " << p.width << "x" << p.height;
                    if (p.sizeBytes > 0) std::cout << ", " << formatBytes(static_cast<uint64_t>(p.sizeBytes));
                    std::cout << (p.acked ? " [acked]" : " [pending]") << "\n";
                }
            }
            lastSignature = sig;
        }

        if (!watch) return (st == "FAILED" || st == "CANCELED") ? 1 : 0;
        if (st == "READY") return 0;
        if (st == "FAILED" || st == "CANCELED") return 1;
        Sleep(2000);
    }
}

static int pollAndDownloadJob(
    const std::string& ip, int port,
    const std::string& deviceId,
    const std::string& jobId,
    const fs::path& outDir,
    bool openAfter,
    bool emitJobHeader = true) {

    if (emitJobHeader) {
        std::cout << "JOB " << jobId << "\n";
    }

    std::string progressJson;
    std::string lastStatus;
    std::string lastProgressSig;
    int consecutiveErrors = 0;
    const int maxConsecutiveErrors = 20;
    const DWORD startTick = GetTickCount();
    const DWORD maxWaitMs = 600000;

    while (true) {
        if (GetTickCount() - startTick > maxWaitMs) {
            std::cout << "ERROR: Scan exceeded 10-minute wait limit. Use 'recover' if it completes later.\n";
            return 1;
        }

        std::wstring progPath = L"/api/scan/jobs/" + utf8ToWide(jobId) +
                                L"/progress?deviceId=" + utf8ToWide(deviceId);
        HttpResponse progRes = httpRequest(ip, port, L"GET", progPath, "", L"", 10000, 30000, deviceId);

        if (progRes.status != 200) {
            ++consecutiveErrors;
            std::cout << "WARN: Poll attempt " << consecutiveErrors << "/" << maxConsecutiveErrors
                      << " failed (HTTP " << progRes.status
                      << ", WinHTTP " << describeWinHttpError(progRes.winError) << ") — retrying...\n";
            if (consecutiveErrors >= maxConsecutiveErrors) {
                std::cout << "ERROR: Lost contact with scanner host. Run 'recover' once phone is reachable.\n";
                return 1;
            }
            Sleep(2000);
            continue;
        }

        consecutiveErrors = 0;
        progressJson.assign(progRes.body.begin(), progRes.body.end());
        std::string st = jsonGetString(progressJson, "status");
        int progressPct = std::clamp(jsonGetOptionalInt(progressJson, "progress").value_or(0), 0, 100);
        std::string statusMsg = jsonGetString(progressJson, "statusMessage");
        std::string errMsg = jsonGetString(progressJson, "errorMessage");
        int queuePos = jsonGetOptionalInt(progressJson, "queuePosition").value_or(0);
        int attempt = jsonGetOptionalInt(progressJson, "attempt").value_or(1);
        int maxAttempts = jsonGetOptionalInt(progressJson, "maxAttempts").value_or(1);

        if (!st.empty() && st != lastStatus) {
            std::cout << "STATUS " << st << "\n";
            lastStatus = st;
        }

        std::string progSig = st + "|" + std::to_string(progressPct) + "|" + statusMsg + "|" +
                              std::to_string(queuePos) + "|" + std::to_string(attempt);
        if (progSig != lastProgressSig) {
            printScanProgressLine(st, progressPct, statusMsg, queuePos, attempt, maxAttempts);
            lastProgressSig = progSig;
        }

        if (st == "READY") break;
        if (st == "FAILED" || st == "CANCELED") {
            std::cout << "ERROR: Scan ended with status " << st;
            if (!errMsg.empty()) std::cout << " (" << errMsg << ")";
            else if (!statusMsg.empty()) std::cout << " (" << statusMsg << ")";
            std::cout << "\n";
            return 1;
        }

        Sleep(2000);
    }

    auto pages = parsePages(progressJson);
    if (pages.empty()) {
        PageInfo fallback;
        fallback.index = 1;
        pages.push_back(fallback);
    }

    std::error_code ec;
    fs::create_directories(outDir, ec);

    std::time_t now = std::time(nullptr);
    std::tm tmBuf{};
    localtime_s(&tmBuf, &now);
    char ts[32];
    std::strftime(ts, sizeof(ts), "%Y%m%d_%H%M%S", &tmBuf);

    for (const auto& p : pages) {
        std::wstring pagePath = L"/api/scan/jobs/" + utf8ToWide(jobId) +
                                L"/page/" + std::to_wstring(p.index) +
                                L"?deviceId=" + utf8ToWide(deviceId);

        HttpResponse imgRes;
        std::string actualSha;
        bool pageOk = false;

        for (int attempt = 1; attempt <= 3; ++attempt) {
            std::cout << "Downloading page " << p.index;
            if (p.width > 0 && p.height > 0) {
                std::cout << " (" << p.width << "x" << p.height;
                if (p.sizeBytes > 0) std::cout << ", " << formatBytes(static_cast<uint64_t>(p.sizeBytes));
                std::cout << ")";
            } else if (p.sizeBytes > 0) {
                std::cout << " (" << formatBytes(static_cast<uint64_t>(p.sizeBytes)) << ")";
            }
            std::cout << " [attempt " << attempt << "/3]...\n";

            imgRes = httpRequest(ip, port, L"GET", pagePath, "", L"", 15000, 180000, deviceId);
            if (imgRes.status != 200 || imgRes.body.empty()) {
                std::cout << "WARN: Page " << p.index << " download failed (HTTP " << imgRes.status
                          << ", WinHTTP " << describeWinHttpError(imgRes.winError) << ")\n";
                Sleep(2000);
                continue;
            }

            actualSha = computeSha256Hex(imgRes.body);
            std::string expectedSha = !imgRes.scanSha256.empty() ? imgRes.scanSha256 : p.sha256;
            std::transform(expectedSha.begin(), expectedSha.end(), expectedSha.begin(),
                [](unsigned char c) { return static_cast<char>(std::tolower(c)); });

            if (!expectedSha.empty() && actualSha != expectedSha) {
                std::cout << "WARN: SHA-256 mismatch on page " << p.index << " — retrying download...\n";
                Sleep(1500);
                continue;
            }

            pageOk = true;
            break;
        }

        if (!pageOk) {
            std::cout << "ERROR: Failed to download/verify page " << p.index
                      << ". File remains safe in host vault; run 'recover' to retry.\n";
            return 1;
        }

        fs::path filePath = outDir / ("Scan_" + std::string(ts) + "_p" + std::to_string(p.index) + ".jpg");
        std::ofstream out(filePath, std::ios::binary | std::ios::trunc);
        if (!out) {
            std::cout << "ERROR: Could not write file: " << wideToUtf8(filePath.wstring()) << "\n";
            return 1;
        }
        out.write(reinterpret_cast<const char*>(imgRes.body.data()), static_cast<std::streamsize>(imgRes.body.size()));
        out.close();

        std::ostringstream ackBody;
        ackBody << "{"
                << "\"deviceId\":\"" << jsonEscape(deviceId) << "\","
                << "\"pageIndex\":" << p.index << ","
                << "\"sha256\":\"" << actualSha << "\","
                << "\"receivedBytes\":" << imgRes.body.size()
                << "}";

        std::wstring ackPath = L"/api/scan/jobs/" + utf8ToWide(jobId) + L"/ack";
        bool acked = false;
        for (int a = 1; a <= 3; ++a) {
            HttpResponse ackRes = httpRequest(ip, port, L"POST", ackPath, ackBody.str(),
                L"application/json", 10000, 20000, deviceId);
            if (ackRes.status == 200 || ackRes.status == 204) {
                acked = true;
                break;
            }
            Sleep(1000);
        }
        if (!acked) {
            std::cout << "WARN: File saved locally, but /ack did not confirm.\n";
        }

        std::cout << "SAVED " << wideToUtf8(filePath.wstring())
                  << " (" << imgRes.body.size() << " bytes)\n";
        if (openAfter) {
            ShellExecuteW(nullptr, L"open", filePath.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
        }
    }

    return 0;
}

static int listPendingScans(const std::string& ip, int port, const std::string& deviceId, bool jsonOut) {
    std::wstring path = L"/api/scan/pending?deviceId=" + utf8ToWide(deviceId);
    HttpResponse res = httpRequest(ip, port, L"GET", path, "", L"", 10000, 30000, deviceId);
    if (res.status != 200) {
        std::cout << "ERROR: /api/scan/pending returned HTTP " << res.status
                  << " (WinHTTP " << describeWinHttpError(res.winError) << ")\n";
        return 1;
    }

    std::string body(res.body.begin(), res.body.end());
    if (jsonOut) {
        std::cout << body << "\n";
        return 0;
    }

    std::cout << "FOUND " << ip << "\n";
    auto jobIds = jsonGetAllStrings(body, "jobId");
    if (jobIds.empty()) jobIds = jsonGetAllStrings(body, "id");

    if (jobIds.empty()) {
        std::cout << "No pending un-acked scans in vault (deviceId=" << deviceId << ").\n";
        return 0;
    }

    std::cout << "Pending vault scan job(s): " << jobIds.size() << "\n";
    for (const auto& jid : jobIds) {
        std::cout << "  - " << jid << "\n";
    }
    return 0;
}

static int recoverPendingScans(
    const std::string& ip, int port,
    const std::string& deviceId,
    const fs::path& outDir,
    bool openAfter) {

    std::cout << "Checking Android host vault for pending scans (deviceId=" << deviceId << ")...\n";
    std::wstring path = L"/api/scan/pending?deviceId=" + utf8ToWide(deviceId);
    HttpResponse res = httpRequest(ip, port, L"GET", path, "", L"", 10000, 30000, deviceId);
    if (res.status != 200) {
        std::cout << "ERROR: /api/scan/pending returned HTTP " << res.status
                  << " (WinHTTP " << describeWinHttpError(res.winError) << ")\n";
        return 1;
    }

    std::string body(res.body.begin(), res.body.end());
    auto jobIds = jsonGetAllStrings(body, "jobId");
    if (jobIds.empty()) jobIds = jsonGetAllStrings(body, "id");

    if (jobIds.empty()) {
        std::cout << "No pending un-acked scans found in vault for deviceId=" << deviceId << ".\n";
        return 0;
    }

    std::cout << "Found " << jobIds.size() << " pending scan job(s). Recovering...\n";
    int overallRc = 0;
    for (const auto& jid : jobIds) {
        if (pollAndDownloadJob(ip, port, deviceId, jid, outDir, openAfter) != 0) {
            overallRc = 1;
        }
    }
    return overallRc;
}

static int runScan(
    const std::string& ip, int port,
    const std::string& deviceId,
    const std::string& source, const std::string& colorMode,
    int dpi, const std::string& pageSize,
    int brightness, int contrast,
    const fs::path& outDir, bool openAfter) {

    std::string clientName = getComputerNameUtf8();
    std::ostringstream startBody;
    startBody << "{"
              << "\"deviceId\":\"" << jsonEscape(deviceId) << "\","
              << "\"clientName\":\"" << jsonEscape(clientName) << "\","
              << "\"source\":\"" << jsonEscape(source) << "\","
              << "\"colorMode\":\"" << jsonEscape(colorMode) << "\","
              << "\"dpi\":" << dpi << ","
              << "\"pageSize\":\"" << jsonEscape(pageSize) << "\","
              << "\"brightness\":" << brightness << ","
              << "\"contrast\":" << contrast
              << "}";

    std::cout << "Starting " << dpi << " DPI " << colorMode << " scan (" << source << ", " << pageSize << ")...\n";
    HttpResponse startRes = httpRequest(ip, port, L"POST", L"/api/scan/start",
        startBody.str(), L"application/json", 15000, 120000, deviceId);

    if (startRes.status != 200 && startRes.status != 202) {
        std::string errBody(startRes.body.begin(), startRes.body.end());
        std::string errDetail = jsonGetString(errBody, "error");
        std::cout << "WARN: /api/scan/start failed (HTTP " << startRes.status
                  << ", WinHTTP " << describeWinHttpError(startRes.winError) << ")";
        if (!errDetail.empty()) std::cout << " - " << errDetail;
        std::cout << "\n";

        if (startRes.status == 0) {
            std::cout << "Checking host vault in case scanner already started...\n";
            Sleep(2500);
            return recoverPendingScans(ip, port, deviceId, outDir, openAfter);
        }
        return 1;
    }

    std::string startJson(startRes.body.begin(), startRes.body.end());
    std::string jobId = jsonGetString(startJson, "jobId");
    if (jobId.empty()) {
        std::cout << "ERROR: Missing jobId in response: " << startJson << "\n";
        return 1;
    }

    // Emit JOB first so GUI enables Cancel immediately
    std::cout << "JOB " << jobId << "\n";

    int initProgress = std::clamp(jsonGetOptionalInt(startJson, "progress").value_or(2), 0, 100);
    std::string initStatus = jsonGetString(startJson, "status");
    std::string initMsg = jsonGetString(startJson, "statusMessage");
    int initQueuePos = jsonGetOptionalInt(startJson, "queuePosition").value_or(0);
    if (!initStatus.empty()) {
        printScanProgressLine(initStatus, initProgress, initMsg, initQueuePos, 1, 3);
    }

    return pollAndDownloadJob(ip, port, deviceId, jobId, outDir, openAfter, false);
}

static int cancelScanJob(const std::string& ip, int port, const std::string& deviceId, const std::string& jobId) {
    std::wstring path = L"/api/scan/jobs/" + utf8ToWide(jobId) + L"/cancel";
    HttpResponse res = httpRequest(ip, port, L"POST", path, "", L"application/json", 10000, 15000, deviceId);
    if (res.status == 200 || res.status == 202 || res.status == 204) {
        std::cout << "CANCELED " << jobId << "\n";
        return 0;
    }
    std::cout << "ERROR: Cancel failed for " << jobId << " (HTTP " << res.status
              << ", WinHTTP " << describeWinHttpError(res.winError) << ")\n";
    return 1;
}

static void printUsage() {
    std::cout << "BrotherBridge Windows CLI (bb-cli.exe)\n"
              << "Usage:\n"
              << "  bb-cli.exe discover [--port 8631]\n"
              << "  bb-cli.exe status   [ip] [--port 8631] [--json]\n"
              << "  bb-cli.exe health   [ip] [--port 8631] [--json]\n"
              << "  bb-cli.exe info     [ip] [--port 8631] [--json]\n"
              << "  bb-cli.exe attach   [ip] [--port 8631]\n"
              << "  bb-cli.exe scan     [ip] [--port 8631] [--device-id bb_win_cli]\n"
              << "                      [--source FLATBED|ADF_SIMPLEX|ADF_DUPLEX]\n"
              << "                      [--color COLOR|GRAYSCALE|MONOCHROME] [--dpi 300]\n"
              << "                      [--size A4|LETTER|A5|ID_CARD] [--brightness 50] [--contrast 50]\n"
              << "                      [--out <folder>] [--open]\n"
              << "  bb-cli.exe progress [ip] <jobId> [--port 8631] [--device-id bb_win_cli] [--watch] [--json]\n"
              << "  bb-cli.exe pending  [ip] [--port 8631] [--device-id bb_win_cli] [--json]\n"
              << "  bb-cli.exe recover  [ip] [--port 8631] [--device-id bb_win_cli] [--out <folder>] [--open]\n"
              << "  bb-cli.exe cancel   [ip] <jobId> [--port 8631] [--device-id bb_win_cli]\n"
              << " bb-cli.exe testpage\n";
}

int wmain(int argc, wchar_t* argv[]) {
    SetConsoleOutputCP(CP_UTF8);
    std::cout << std::unitbuf;
    CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);

    WSADATA wsa{};
    WSAStartup(MAKEWORD(2, 2), &wsa);

    if (argc < 2) {
        printUsage();
        WSACleanup();
        CoUninitialize();
        return 1;
    }

    std::string cmd = wideToUtf8(argv[1]);
    std::vector<std::string> positional;
    int port = 8631;
    std::string deviceId = "bb_win_cli";
    std::string source = "FLATBED";
    std::string colorMode = "COLOR";
    int dpi = 300;
    std::string pageSize = "A4";
    int brightness = 50;
    int contrast = 50;
    bool openAfter = false;
    bool jsonOut = false;
    bool watchProgress = false;
    fs::path outDir = getKnownDir(FOLDERID_Pictures, L"Scans");

    for (int i = 2; i < argc; ++i) {
        std::string arg = wideToUtf8(argv[i]);
        auto nextArg = [&]() -> std::string {
            return (i + 1 < argc) ? wideToUtf8(argv[++i]) : "";
        };

        if (arg == "--port") {
            if (!parseIntSafe(nextArg(), port) || port < 1 || port > 65535) {
                std::cout << "ERROR: Invalid --port value.\n";
                WSACleanup();
                CoUninitialize();
                return 1;
            }
        } else if (arg == "--device-id") {
            deviceId = nextArg();
        } else if (arg == "--source") {
            source = nextArg();
        } else if (arg == "--color") {
            colorMode = nextArg();
        } else if (arg == "--dpi") {
            if (!parseIntSafe(nextArg(), dpi) || dpi <= 0) {
                std::cout << "ERROR: Invalid --dpi value.\n";
                WSACleanup();
                CoUninitialize();
                return 1;
            }
        } else if (arg == "--size") {
            pageSize = nextArg();
        } else if (arg == "--brightness") {
            if (!parseIntSafe(nextArg(), brightness)) {
                std::cout << "ERROR: Invalid --brightness value.\n";
                WSACleanup();
                CoUninitialize();
                return 1;
            }
        } else if (arg == "--contrast") {
            if (!parseIntSafe(nextArg(), contrast)) {
                std::cout << "ERROR: Invalid --contrast value.\n";
                WSACleanup();
                CoUninitialize();
                return 1;
            }
        } else if (arg == "--out") {
            outDir = utf8ToWide(nextArg());
        } else if (arg == "--open") {
            openAfter = true;
        } else if (arg == "--json") {
            jsonOut = true;
        } else if (arg == "--watch") {
            watchProgress = true;
        } else if (!arg.empty() && arg[0] != '-') {
            positional.push_back(arg);
        }
    }

    std::string ip = positional.empty() ? "" : positional[0];
    int rc = 0;

    if (cmd == "discover") {
        std::cout << "Scanning local network for BrotherBridge on port " << port << "...\n";
        std::string found = discoverHost(port);
        if (found.empty()) {
            std::cout << "ERROR: No BrotherBridge host found on port " << port << ".\n";
            rc = 1;
        } else {
            std::cout << "FOUND " << found << "\n";
        }
    } else if (cmd == "status") {
        if (ip.empty()) ip = discoverHost(port);
        if (ip.empty()) {
            std::cout << "ERROR: Host not found.\n";
            rc = 1;
        } else {
            rc = runStatusCommand(ip, port, deviceId, jsonOut);
        }
    } else if (cmd == "health") {
        if (ip.empty()) ip = discoverHost(port);
        if (ip.empty()) {
            std::cout << "ERROR: Host not found.\n";
            rc = 1;
        } else {
            rc = runHealthCommand(ip, port, deviceId, jsonOut);
        }
    } else if (cmd == "info") {
        if (ip.empty()) ip = discoverHost(port);
        if (ip.empty()) {
            std::cout << "ERROR: Host not found.\n";
            rc = 1;
        } else {
            rc = runInfoCommand(ip, port, deviceId, jsonOut);
        }
    } else if (cmd == "attach") {
        if (ip.empty()) {
            std::cout << "Auto-detecting BrotherBridge host...\n";
            ip = discoverHost(port);
        }
        if (ip.empty()) {
            std::cout << "ERROR: No BrotherBridge host found on network.\n";
            rc = 1;
        } else {
            std::cout << "FOUND " << ip << "\n";
            rc = attachPrinterWindows(ip, port);
        }
    } else if (cmd == "testpage") {
        rc = printWindowsTestPage();
    } else if (cmd == "scan") {
        if (ip.empty()) {
            std::cout << "Auto-detecting BrotherBridge host...\n";
            ip = discoverHost(port);
        }
        if (ip.empty()) {
            std::cout << "ERROR: No BrotherBridge host found on network.\n";
            rc = 1;
        } else {
            std::cout << "FOUND " << ip << "\n";
            rc = runScan(ip, port, deviceId, source, colorMode, dpi, pageSize, brightness, contrast, outDir, openAfter);
        }
    } else if (cmd == "progress") {
        std::string jobId;
        if (positional.size() >= 2) {
            ip = positional[0];
            jobId = positional[1];
        } else if (positional.size() == 1) {
            jobId = positional[0];
            ip = discoverHost(port);
        }
        if (ip.empty() || jobId.empty()) {
            std::cout << "ERROR: Usage: bb-cli.exe progress [ip] <jobId> [--port 8631] [--device-id bb_win_cli] [--watch] [--json]\n";
            rc = 1;
        } else {
            rc = inspectJobProgress(ip, port, deviceId, jobId, watchProgress, jsonOut);
        }
    } else if (cmd == "pending") {
        if (ip.empty()) ip = discoverHost(port);
        if (ip.empty()) {
            std::cout << "ERROR: Host not found.\n";
            rc = 1;
        } else {
            rc = listPendingScans(ip, port, deviceId, jsonOut);
        }
    } else if (cmd == "recover") {
        if (ip.empty()) {
            std::cout << "Auto-detecting BrotherBridge host...\n";
            ip = discoverHost(port);
        }
        if (ip.empty()) {
            std::cout << "ERROR: No BrotherBridge host found on network.\n";
            rc = 1;
        } else {
            std::cout << "FOUND " << ip << "\n";
            rc = recoverPendingScans(ip, port, deviceId, outDir, openAfter);
        }
    } else if (cmd == "cancel") {
        std::string jobId;
        if (positional.size() >= 2) {
            ip = positional[0];
            jobId = positional[1];
        } else if (positional.size() == 1) {
            jobId = positional[0];
            ip = discoverHost(port);
        }
        if (ip.empty() || jobId.empty()) {
            std::cout << "ERROR: Usage: bb-cli.exe cancel [ip] <jobId> [--port 8631] [--device-id bb_win_cli]\n";
            rc = 1;
        } else {
            rc = cancelScanJob(ip, port, deviceId, jobId);
        }
    } else {
        printUsage();
        rc = 1;
    }

    WSACleanup();
    CoUninitialize();
    return rc;
}
