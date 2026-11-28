#define WIN32_LEAN_AND_MEAN
#define NOMINMAX

#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <windows.h>
#include <winhttp.h>
#include <winspool.h>
#include <commctrl.h>
#include <shellapi.h>
#include <shlobj.h>
#include <shobjidl.h>
#include <knownfolders.h>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <ctime>
#include <cwctype>
#include <filesystem>
#include <fstream>
#include <iterator>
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
#pragma comment(lib, "winspool.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "gdi32.lib")
#pragma comment(lib, "comctl32.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "uuid.lib")
#pragma comment(linker, "\"/manifestdependency:type='win32' name='Microsoft.Windows.Common-Controls' version='6.0.0.0' processorArchitecture='*' publicKeyToken='6595b64144ccf1df' language='*'\"")

namespace fs = std::filesystem;

#ifndef WM_DPICHANGED
#define WM_DPICHANGED 0x02E0
#endif

#define IDI_APP_ICON 101

enum {
    // Menu commands (zero duplicates with main GUI buttons)
    IDM_FILE_OPEN_DIR   = 1001,
    IDM_FILE_SET_DIR,
    IDM_FILE_EXIT,
    IDM_TOOLS_DISCONNECT,
    IDM_TOOLS_PENDING,
    IDM_TOOLS_RECOVER,
    IDM_TOOLS_EDIT_CONN,
    IDM_TOOLS_WEBUI,
    IDM_HELP_ABOUT,

    // Hidden keyboard-shortcut accelerators
    IDA_REFRESH_NET     = 1101,
    IDA_START_SCAN,
    IDA_REFRESH_HEALTH,

    // Printer tab / Discovery controls
    IDC_BTN_REFRESH_PRN = 2001,
    IDC_BTN_ATTACH,
    IDC_BTN_TEST_PAGE,
    IDC_BTN_RESCAN,
    IDC_BTN_LIST_UP,
    IDC_BTN_LIST_DOWN,
    IDC_BTN_ROW_CONN_0,
    IDC_BTN_ROW_CONN_1,
    IDC_BTN_ROW_CONN_2,

    // Scanner tab controls
    IDC_LBL_SOURCE      = 2101,
    IDC_COMBO_SOURCE,
    IDC_LBL_COLOR,
    IDC_COMBO_COLOR,
    IDC_LBL_DPI,
    IDC_COMBO_DPI,
    IDC_LBL_SIZE,
    IDC_COMBO_SIZE,
    IDC_BTN_ADV_TOGGLE,
    IDC_LBL_BRIGHT,
    IDC_SLIDER_BRIGHT,
    IDC_LBL_BRIGHT_VAL,
    IDC_LBL_CONTRAST,
    IDC_SLIDER_CONTRAST,
    IDC_LBL_CONTRAST_VAL,
    IDC_BTN_RESET_ADV,
    IDC_CHK_OPEN,
    IDC_BTN_SCAN,
    IDC_BTN_CANCEL,

    // Health & Info tab controls
    IDC_BTN_HEALTH_REF  = 2151,

    // Inline Connection Settings controls
    IDC_LBL_CFG_IP      = 2201,
    IDC_EDIT_CFG_IP,
    IDC_LBL_CFG_PORT,
    IDC_EDIT_CFG_PORT,
    IDC_BTN_CFG_SAVE,
    IDC_BTN_CFG_BACK,

    // Inline Help / About control
    IDC_BTN_ABOUT_BACK  = 2301,

    // Inline CLI Output Log controls
    IDC_BTN_LOG_TOGGLE  = 2401,
    IDC_BTN_LOG_COPY,
    IDC_BTN_LOG_CLEAR,
    IDC_LOG_EDIT,
    IDC_PROGRESS
};

static constexpr UINT WM_APP_LOG           = WM_APP + 1;
static constexpr UINT WM_APP_SET_IP        = WM_APP + 2;
static constexpr UINT WM_APP_JOB_ID        = WM_APP + 3;
static constexpr UINT WM_APP_STATUS        = WM_APP + 4;
static constexpr UINT WM_APP_SCAN_PROG     = WM_APP + 5;
static constexpr UINT WM_APP_TELEMETRY     = WM_APP + 6;
static constexpr UINT WM_APP_DONE          = WM_APP + 7;
static constexpr UINT WM_APP_STARTUP       = WM_APP + 8;
static constexpr UINT WM_APP_NET_DISCOVERY = WM_APP + 9;
static constexpr UINT WM_APP_TESTPAGE      = WM_APP + 10;
static constexpr UINT_PTR IDT_SCAN_ANIM    = 1;

// Minimalist Native Light Palette
static constexpr COLORREF CLR_STRIP      = RGB(243, 245, 248);
static constexpr COLORREF CLR_WHITE      = RGB(255, 255, 255);
static constexpr COLORREF CLR_BORDER     = RGB(214, 220, 229);
static constexpr COLORREF CLR_ITEM_BDR   = RGB(226, 232, 240);
static constexpr COLORREF CLR_ITEM_BG    = RGB(250, 251, 253);
static constexpr COLORREF CLR_ITEM_ACT   = RGB(240, 250, 249);
static constexpr COLORREF CLR_HAIRLINE   = RGB(234, 238, 244);
static constexpr COLORREF CLR_TRACK      = RGB(226, 232, 240);
static constexpr COLORREF CLR_TEXT       = RGB(24, 32, 44);
static constexpr COLORREF CLR_MUTED      = RGB(100, 116, 139);
static constexpr COLORREF CLR_TEAL       = RGB(15, 118, 110);
static constexpr COLORREF CLR_TEAL_DARK  = RGB(17, 94, 89);
static constexpr COLORREF CLR_TEAL_SOFT  = RGB(230, 246, 244);
static constexpr COLORREF CLR_TEAL_BDR   = RGB(153, 214, 208);
static constexpr COLORREF CLR_ONLINE     = RGB(22, 163, 74);
static constexpr COLORREF CLR_AMBER      = RGB(217, 119, 6);
static constexpr COLORREF CLR_WORKING    = RGB(37, 99, 235);
static constexpr COLORREF CLR_ERROR      = RGB(220, 38, 38);
static constexpr COLORREF CLR_DANGER_D   = RGB(185, 28, 28);
static constexpr COLORREF CLR_ERR_BG     = RGB(254, 242, 242);
static constexpr COLORREF CLR_ERR_BDR    = RGB(252, 165, 165);
static constexpr COLORREF CLR_ERR_SOFT   = RGB(254, 226, 226);
static constexpr COLORREF CLR_BADGE_OFF  = RGB(241, 245, 249);
static constexpr COLORREF CLR_LOG_BG     = RGB(15, 20, 28);
static constexpr COLORREF CLR_LOG_FG     = RGB(214, 225, 240);
static const wchar_t* APP_VERSION        = L"1.9.0";
static const wchar_t* APP_AUTHOR         = L"utkarsh";
static const wchar_t* GITHUB_ANDROID_URL = L"https://github.com/withsim99/brotherbridge";
static const wchar_t* GITHUB_DESKTOP_URL = L"https://github.com/withsim99/BrotherBridge-PC-Client";

enum class ConnState     { Offline, Saved, Online, Working, Error };
enum class ActiveView    { Printer, Scanner, HealthInfo, ConnSettings, About };
enum class CliMode       { Standard, Discover, Scan, Telemetry };
enum class ScanProgState { Idle, Active, Done, Error };

struct ScanProgressMsg {
    int percent = 0;
    std::wstring label;
    ScanProgState state = ScanProgState::Active;
};

struct DiscoveredPrinter {
    std::wstring model;
    std::wstring printerName;
    std::wstring ip;
    int port = 8631;
    std::optional<bool> usbConnected;
    std::wstring busyState;
    uint32_t ipv4HostOrder = 0;
};

struct NetDiscoveryResult {
    std::vector<DiscoveredPrinter> printers;
    bool silent = false;
    int port = 8631;
};

struct DeviceTelemetry {
    bool valid = false;
    bool hasDiagnostics = false;
    std::wstring ip;
    int port = 8631;
    std::wstring server;
    std::wstring printerName;
    std::wstring model;
    std::optional<bool> usbConnected;
    std::wstring busyState;
    int queuedPrintJobs = 0;
    int queuedScanJobs = 0;

    // Diagnostics / Health
    std::optional<bool> online;
    std::optional<bool> hasHardwareError;
    std::wstring lcdMessage;
    std::wstring paperAvailability;
    std::wstring loadedPaperSize;
    std::wstring loadedMediaType;
    std::wstring tonerStatus;
    std::optional<int> tonerPercent;
    std::wstring drumStatus;
    std::optional<int> drumPercent;
    std::optional<int> totalPageCount;
    std::optional<bool> economyMode;
    std::optional<bool> duplexEnabled;
    std::wstring firmwareId;
    std::wstring commandLanguages;
    int64_t queriedAtMs = 0;

    // Scanner capabilities
    std::optional<bool> scannerAvailable;
    std::optional<bool> scannerBusy;
    std::wstring scannerBusyReason;
    std::optional<bool> supportsFlatbed;
    std::optional<bool> supportsAdf;
    std::optional<bool> supportsAdfDuplex;
};

// Window & Control Handles
static HINSTANCE g_hInst = nullptr;
static HWND g_hMain = nullptr;
static HWND g_hTooltip = nullptr;
static HMENU g_hMenu = nullptr;

static constexpr int MAX_VISIBLE_ROWS = 3;
static HWND g_hBtnRefreshPrn = nullptr;
static HWND g_hAttach = nullptr;
static HWND g_hBtnTestPage = nullptr;
static HWND g_hBtnRescan = nullptr;
static HWND g_hBtnListUp = nullptr, g_hBtnListDown = nullptr;
static HWND g_hRowConnBtns[MAX_VISIBLE_ROWS] = {};

static HWND g_hLblSource = nullptr, g_hSource = nullptr;
static HWND g_hLblColor = nullptr, g_hColor = nullptr;
static HWND g_hLblDpi = nullptr, g_hDpi = nullptr;
static HWND g_hLblSize = nullptr, g_hSize = nullptr;
static HWND g_hBtnAdv = nullptr;
static HWND g_hLblBright = nullptr, g_hBright = nullptr, g_hBrightVal = nullptr;
static HWND g_hLblContrast = nullptr, g_hContrast = nullptr, g_hContrastVal = nullptr;
static HWND g_hBtnResetAdv = nullptr;
static HWND g_hChkOpen = nullptr, g_hScan = nullptr, g_hCancel = nullptr;

static HWND g_hBtnHealthRefresh = nullptr;

static HWND g_hLblCfgIp = nullptr, g_hCfgIp = nullptr;
static HWND g_hLblCfgPort = nullptr, g_hCfgPort = nullptr;
static HWND g_hBtnCfgSave = nullptr, g_hBtnCfgBack = nullptr;
static HWND g_hBtnAboutBack = nullptr;

static HWND g_hBtnLogToggle = nullptr, g_hBtnLogCopy = nullptr, g_hBtnLogClear = nullptr;
static HWND g_hLogEdit = nullptr, g_hProgress = nullptr;

static HFONT g_fTitle = nullptr, g_fBold = nullptr, g_fBody = nullptr;
static HFONT g_fSmall = nullptr, g_fSection = nullptr, g_fMono = nullptr;
static HBRUSH g_brWhite = nullptr, g_brStrip = nullptr, g_brLog = nullptr;
static HICON g_hAboutIcon = nullptr;
static RECT g_rcAboutAndroidUrl{};
static RECT g_rcAboutDesktopUrl{};

static HICON loadAppIcon(HINSTANCE hInst, int cx, int cy);

// Fixed-height borderless workspace metrics (logical px)
static constexpr int WIN_W          = 560;
static constexpr int WORKSPACE_TOP  = 36;
static constexpr int CONTENT_BOTTOM = 288;
static constexpr int LOG_H          = 92;

// Printer tab header geometry (logical px)
static constexpr int MODEL_X        = 72;
static constexpr int MODEL_Y        = 52;
static constexpr int MODEL_H        = 24;
static constexpr int REFRESH_SIZE   = 24;
static constexpr int ATTACH_X       = 402;
static constexpr int ATTACH_W       = 140;
static constexpr int MODEL_MAX_W    = ATTACH_X - 12 - REFRESH_SIZE - 6 - MODEL_X; // 288 px max

// Discovery list geometry (logical px, shown only before connecting)
static constexpr int DISC_LIST_Y    = 40;
static constexpr int DISC_ROW_H     = 52;
static constexpr int DISC_ROW_GAP   = 6;

static int g_dpi = 96;
static int g_modelTextRightPx = 0;
static int g_logTop = CONTENT_BOTTOM + 8;
static int g_logBottom = CONTENT_BOTTOM;
static int g_sbTop = CONTENT_BOTTOM + 8;
static int g_clientH = CONTENT_BOTTOM + 8 + 26;

// App State
static ActiveView g_view = ActiveView::Printer;
static ActiveView g_lastTabView = ActiveView::Printer;
static CliMode g_activeCliMode = CliMode::Standard;
static bool g_isConnected = false;      // true only after connecting to a device
static bool g_connecting = false;       // true while establishing connection to chosen device
static bool g_networkOffline = false;   // true when PC has no active network adapter
static bool g_showAdvanced = false;
static bool g_showLog = false;          // CLI output collapsed by default
static bool g_logAlert = false;         // unseen ERROR/WARN line while log is hidden
static bool g_silentCheck = false;
static bool g_userDisconnected = false;
static bool g_netScanning = false;
static uint32_t g_animTick = 0;
static std::wstring g_connectingName;
static std::wstring g_cachedIpHint;
static std::atomic<bool> g_busy{false};

// Discovered Network Printers
static std::vector<DiscoveredPrinter> g_discoveredPrinters;
static int g_listScrollOffset = 0;

// Scan Progress Bar State
static bool g_scanProgVisible = false;
static int g_scanProgPct = 0;
static std::wstring g_scanProgLabel;
static ScanProgState g_scanProgState = ScanProgState::Idle;

// Host & Telemetry State
static std::wstring g_hostIp;
static std::wstring g_hostPort = L"8631";
static std::wstring g_statusText = L"Ready";
static std::wstring g_activeJobId;
static std::wstring g_saveDir;
static std::wstring g_logHistory;
static ConnState g_connState = ConnState::Offline;
static DeviceTelemetry g_telemetry;
static int g_brightness = 50;
static int g_contrast = 50;
static bool g_openAfterScan = true;

static int S(int px) { return MulDiv(px, g_dpi, 96); }

static int parsePortSafe(const std::wstring& s, int fallback = 8631) {
    try {
        int p = std::stoi(s);
        if (p >= 1 && p <= 65535) return p;
    } catch (...) {}
    return fallback;
}

static std::wstring displayModelName() {
    if (!g_telemetry.model.empty()) return g_telemetry.model;
    if (!g_telemetry.printerName.empty()) return g_telemetry.printerName;
    if (g_netScanning || (g_busy.load() && (g_activeCliMode == CliMode::Discover || g_activeCliMode == CliMode::Telemetry)))
        return L"Checking printer...";
    if (g_userDisconnected) return L"No printer connected";
    if (g_telemetry.valid) return L"Printer (model not reported)";
    return L"No printer connected";
}

static std::wstring discoveredDisplayName(const DiscoveredPrinter& p) {
    if (!p.model.empty()) return p.model;
    if (!p.printerName.empty()) return p.printerName;
    return L"BrotherBridge Printer";
}

static int queryWindowDpi(HWND hwnd) {
    using GetDpiForWindowFn = UINT(WINAPI*)(HWND);
    static GetDpiForWindowFn fn = reinterpret_cast<GetDpiForWindowFn>(
        GetProcAddress(GetModuleHandleW(L"user32.dll"), "GetDpiForWindow"));
    if (fn) {
        UINT d = fn(hwnd);
        if (d) return static_cast<int>(d);
    }
    HDC hdc = GetDC(hwnd);
    int d = GetDeviceCaps(hdc, LOGPIXELSX);
    ReleaseDC(hwnd, hdc);
    return d > 0 ? d : 96;
}

static void adjustRectForDpi(RECT* rc, DWORD style, BOOL hasMenu, DWORD exStyle, int dpi) {
    using AdjustFn = BOOL(WINAPI*)(LPRECT, DWORD, BOOL, DWORD, UINT);
    static AdjustFn fn = reinterpret_cast<AdjustFn>(
        GetProcAddress(GetModuleHandleW(L"user32.dll"), "AdjustWindowRectExForDpi"));
    if (fn && fn(rc, style, hasMenu, exStyle, static_cast<UINT>(dpi))) return;
    AdjustWindowRectEx(rc, style, hasMenu, exStyle);
}

static void createFonts() {
    HFONT* all[] = { &g_fTitle, &g_fBold, &g_fBody, &g_fSmall, &g_fSection, &g_fMono };
    for (HFONT* f : all) {
        if (*f) { DeleteObject(*f); *f = nullptr; }
    }
    g_fTitle   = CreateFontW(-S(16), 0, 0, 0, FW_SEMIBOLD, FALSE, FALSE, FALSE, DEFAULT_CHARSET, 0, 0, CLEARTYPE_QUALITY, 0, L"Segoe UI");
    g_fBold    = CreateFontW(-S(13), 0, 0, 0, FW_SEMIBOLD, FALSE, FALSE, FALSE, DEFAULT_CHARSET, 0, 0, CLEARTYPE_QUALITY, 0, L"Segoe UI");
    g_fBody    = CreateFontW(-S(13), 0, 0, 0, FW_NORMAL,   FALSE, FALSE, FALSE, DEFAULT_CHARSET, 0, 0, CLEARTYPE_QUALITY, 0, L"Segoe UI");
    g_fSmall   = CreateFontW(-S(12), 0, 0, 0, FW_NORMAL,   FALSE, FALSE, FALSE, DEFAULT_CHARSET, 0, 0, CLEARTYPE_QUALITY, 0, L"Segoe UI");
    g_fSection = CreateFontW(-S(11), 0, 0, 0, FW_BOLD,     FALSE, FALSE, FALSE, DEFAULT_CHARSET, 0, 0, CLEARTYPE_QUALITY, 0, L"Segoe UI");
    g_fMono    = CreateFontW(-S(12), 0, 0, 0, FW_NORMAL,   FALSE, FALSE, FALSE, DEFAULT_CHARSET, 0, 0, CLEARTYPE_QUALITY, FIXED_PITCH, L"Consolas");
}

static BOOL CALLBACK applyBodyFontProc(HWND h, LPARAM) {
    SendMessageW(h, WM_SETFONT, reinterpret_cast<WPARAM>(g_fBody), FALSE);
    return TRUE;
}

static void applyFonts() {
    if (!g_hMain) return;
    EnumChildWindows(g_hMain, applyBodyFontProc, 0);
    if (g_hLogEdit) SendMessageW(g_hLogEdit, WM_SETFONT, reinterpret_cast<WPARAM>(g_fMono), TRUE);
}

static void enableDpiAwareness() {
    HMODULE hUser = GetModuleHandleW(L"user32.dll");
    if (hUser) {
        using SetDpiCtxFn = BOOL(WINAPI*)(HANDLE);
        auto fn = reinterpret_cast<SetDpiCtxFn>(GetProcAddress(hUser, "SetProcessDpiAwarenessContext"));
        if (fn && fn(reinterpret_cast<HANDLE>(-4))) return;
    }
    SetProcessDPIAware();
}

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

static std::wstring getControlText(HWND h) {
    int len = GetWindowTextLengthW(h);
    std::wstring s(len + 1, L'\0');
    GetWindowTextW(h, s.data(), len + 1);
    s.resize(len);
    return s;
}

static std::wstring getComboText(HWND h) {
    int sel = static_cast<int>(SendMessageW(h, CB_GETCURSEL, 0, 0));
    if (sel < 0) return L"";
    int len = static_cast<int>(SendMessageW(h, CB_GETLBTEXTLEN, sel, 0));
    std::wstring s(len + 1, L'\0');
    SendMessageW(h, CB_GETLBTEXT, sel, reinterpret_cast<LPARAM>(s.data()));
    s.resize(len);
    return s;
}

static fs::path getCliPath() {
    wchar_t exePath[MAX_PATH] = {};
    GetModuleFileNameW(nullptr, exePath, MAX_PATH);
    return fs::path(exePath).parent_path() / L"bb-cli.exe";
}

static fs::path getKnownDir(REFKNOWNFOLDERID id, const wchar_t* sub) {
    PWSTR raw = nullptr;
    fs::path result = fs::current_path();
    if (SUCCEEDED(SHGetKnownFolderPath(id, 0, nullptr, &raw)) && raw) {
        result = fs::path(raw) / sub;
        CoTaskMemFree(raw);
    }
    return result;
}

static fs::path getCacheFile() {
    return getKnownDir(FOLDERID_LocalAppData, L"BrotherBridge") / L"current_ip.txt";
}

static std::string readCachedIpUtf8() {
    std::ifstream in(getCacheFile());
    std::string ip;
    if (in) std::getline(in, ip);
    while (!ip.empty() && (ip.back() == '\r' || ip.back() == '\n' || ip.back() == ' ')) ip.pop_back();
    return ip;
}

static void saveCachedIp(const std::wstring& ip) {
    fs::path dir = getKnownDir(FOLDERID_LocalAppData, L"BrotherBridge");
    std::error_code ec;
    fs::create_directories(dir, ec);
    std::ofstream out(dir / L"current_ip.txt", std::ios::trunc);
    if (out) out << wideToUtf8(ip);
}

static void clearCachedIp() {
    std::error_code ec;
    fs::remove(getCacheFile(), ec);
}

static std::wstring formatEpochMsShort(int64_t epochMs) {
    if (epochMs <= 0) return L"N/A";
    std::time_t secs = static_cast<std::time_t>(epochMs / 1000LL);
    std::tm tmBuf{};
    if (localtime_s(&tmBuf, &secs) != 0) return L"N/A";
    wchar_t buf[64] = {};
    wcsftime(buf, std::size(buf), L"%H:%M:%S (%Y-%m-%d)", &tmBuf);
    return std::wstring(buf);
}

// --- Lightweight JSON Parser (matches bb-cli.exe status --json & /api/status) ---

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
            default:   val.push_back(next); break;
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

static std::optional<int64_t> jsonGetOptionalInt64(const std::string& json, const std::string& key, size_t startPos = 0) {
    size_t pos = jsonFindKeyValueStart(json, key, startPos);
    if (pos == std::string::npos || pos >= json.size()) return std::nullopt;
    size_t end = pos;
    if (json[end] == '-') ++end;
    size_t digitsStart = end;
    while (end < json.size() && std::isdigit(static_cast<unsigned char>(json[end]))) ++end;
    if (end == digitsStart) return std::nullopt;
    try { return std::stoll(json.substr(pos, end - pos)); } catch (...) { return std::nullopt; }
}

static std::optional<int> jsonGetOptionalInt(const std::string& json, const std::string& key, size_t startPos = 0) {
    auto v = jsonGetOptionalInt64(json, key, startPos);
    return v.has_value() ? std::optional<int>(static_cast<int>(*v)) : std::nullopt;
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
    return jsonExtractDelimited(json, jsonFindKeyValueStart(json, key, startPos), '{', '}');
}

static std::string jsonExtractArray(const std::string& json, const std::string& key, size_t startPos = 0) {
    return jsonExtractDelimited(json, jsonFindKeyValueStart(json, key, startPos), '[', ']');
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

static DeviceTelemetry parseTelemetryJson(const std::string& rootJson) {
    DeviceTelemetry t;
    std::string statusObj = jsonExtractObject(rootJson, "status");
    std::string capsObj = jsonExtractObject(rootJson, "capabilities");
    if (statusObj.empty() && capsObj.empty()) return t;

    t.valid = true;
    t.ip = utf8ToWide(jsonGetString(rootJson, "ip"));
    t.port = jsonGetOptionalInt(rootJson, "port").value_or(8631);

    if (!statusObj.empty()) {
        t.server = utf8ToWide(jsonGetString(statusObj, "server"));
        t.printerName = utf8ToWide(jsonGetString(statusObj, "printerName"));
        t.model = utf8ToWide(jsonGetString(statusObj, "model"));
        t.usbConnected = jsonGetOptionalBool(statusObj, "connected");
        t.busyState = utf8ToWide(jsonGetString(statusObj, "busyState"));
        t.queuedPrintJobs = jsonGetOptionalInt(statusObj, "queuedPrintJobs").value_or(0);
        t.queuedScanJobs = jsonGetOptionalInt(statusObj, "queuedScanJobs").value_or(0);

        std::string diagObj = jsonExtractObject(statusObj, "diagnostics");
        if (!diagObj.empty()) {
            t.hasDiagnostics = true;
            t.online = jsonGetOptionalBool(diagObj, "online");
            t.hasHardwareError = jsonGetOptionalBool(diagObj, "hasHardwareError");
            t.lcdMessage = utf8ToWide(jsonGetString(diagObj, "lcdDisplayMessage"));
            t.paperAvailability = utf8ToWide(jsonGetString(diagObj, "paperAvailability"));
            t.loadedPaperSize = utf8ToWide(jsonGetString(diagObj, "loadedPaperSize"));
            t.loadedMediaType = utf8ToWide(jsonGetString(diagObj, "loadedMediaType"));
            t.tonerStatus = utf8ToWide(jsonGetString(diagObj, "tonerStatus"));
            t.tonerPercent = jsonGetOptionalInt(diagObj, "tonerPercent");
            t.drumStatus = utf8ToWide(jsonGetString(diagObj, "drumStatus"));
            t.drumPercent = jsonGetOptionalInt(diagObj, "drumPercent");
            t.totalPageCount = jsonGetOptionalInt(diagObj, "totalPageCount");
            t.economyMode = jsonGetOptionalBool(diagObj, "economyMode");
            t.duplexEnabled = jsonGetOptionalBool(diagObj, "duplexEnabled");
            t.firmwareId = utf8ToWide(jsonGetString(diagObj, "firmwareId"));
            t.queriedAtMs = jsonGetOptionalInt64(diagObj, "queriedAtMs").value_or(0);

            auto langs = jsonGetStringArray(diagObj, "commandLanguages");
            std::wstring joined;
            for (size_t i = 0; i < langs.size(); ++i) {
                if (i > 0) joined += L", ";
                joined += utf8ToWide(langs[i]);
            }
            t.commandLanguages = joined;
        }
    }

    if (!capsObj.empty()) {
        if (t.model.empty()) t.model = utf8ToWide(jsonGetString(capsObj, "model"));
        t.scannerAvailable = jsonGetOptionalBool(capsObj, "available");
        t.scannerBusy = jsonGetOptionalBool(capsObj, "busy");
        t.scannerBusyReason = utf8ToWide(jsonGetString(capsObj, "busyReason"));
        t.supportsFlatbed = jsonGetOptionalBool(capsObj, "supportsFlatbed");
        t.supportsAdf = jsonGetOptionalBool(capsObj, "supportsAdf");
        t.supportsAdfDuplex = jsonGetOptionalBool(capsObj, "supportsAdfDuplex");
    } else if (!statusObj.empty()) {
        t.scannerAvailable = jsonGetOptionalBool(statusObj, "scannerAvailable");
        t.supportsAdf = jsonGetOptionalBool(statusObj, "supportsAdf");
        t.supportsAdfDuplex = jsonGetOptionalBool(statusObj, "supportsAdfDuplex");
    }

    return t;
}

static bool parseCliProgressLine(const std::string& line, int& outPct, std::wstring& outLabel) {
    if (line.rfind("PROGRESS ", 0) != 0) return false;
    size_t i = 9;
    while (i < line.size() && line[i] == ' ') ++i;
    size_t numStart = i;
    while (i < line.size() && std::isdigit(static_cast<unsigned char>(line[i]))) ++i;
    if (i == numStart) return false;

    try {
        outPct = std::clamp(std::stoi(line.substr(numStart, i - numStart)), 0, 100);
    } catch (...) {
        return false;
    }

    size_t barEnd = line.find(']', i);
    std::string tail = (barEnd != std::string::npos && barEnd + 1 < line.size())
        ? line.substr(barEnd + 1)
        : "";
    while (!tail.empty() && tail.front() == ' ') tail.erase(tail.begin());

    size_t sep = tail.find(" | ");
    if (sep != std::string::npos) {
        tail.replace(sep, 3, " - ");
    }
    outLabel = utf8ToWide(tail.empty() ? "Scanning..." : tail);
    return true;
}

// --- Parallel Local Network Printer Discovery (finds ALL BrotherBridge hosts) ---

static bool tcpPortOpenFast(const std::string& ip, int port, int timeoutMs) {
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

static bool httpGetSmall(const std::string& host, int port, const std::wstring& path,
                         std::string& outBody, int timeoutMs = 1600) {
    outBody.clear();
    HINTERNET hSession = WinHttpOpen(L"BrotherBridge-GUI/1.8",
        WINHTTP_ACCESS_TYPE_NO_PROXY, WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!hSession) return false;

    WinHttpSetTimeouts(hSession, timeoutMs, timeoutMs, timeoutMs, timeoutMs);
    std::wstring wHost = utf8ToWide(host);
    HINTERNET hConnect = WinHttpConnect(hSession, wHost.c_str(), static_cast<INTERNET_PORT>(port), 0);
    if (!hConnect) {
        WinHttpCloseHandle(hSession);
        return false;
    }

    HINTERNET hReq = WinHttpOpenRequest(hConnect, L"GET", path.c_str(),
        nullptr, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, 0);
    if (!hReq) {
        WinHttpCloseHandle(hConnect);
        WinHttpCloseHandle(hSession);
        return false;
    }

    WinHttpSetTimeouts(hReq, timeoutMs, timeoutMs, timeoutMs, timeoutMs);
    std::wstring hdrs = L"Connection: close\r\n";
    bool ok = false;
    if (WinHttpSendRequest(hReq, hdrs.c_str(), static_cast<DWORD>(hdrs.size()),
                           WINHTTP_NO_REQUEST_DATA, 0, 0, 0) &&
        WinHttpReceiveResponse(hReq, nullptr)) {
        DWORD status = 0;
        DWORD sz = sizeof(status);
        WinHttpQueryHeaders(hReq, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            WINHTTP_HEADER_NAME_BY_INDEX, &status, &sz, WINHTTP_NO_HEADER_INDEX);
        if (status == 200) {
            DWORD avail = 0;
            while (WinHttpQueryDataAvailable(hReq, &avail) && avail > 0 && outBody.size() < 65536) {
                size_t prev = outBody.size();
                outBody.resize(prev + avail);
                DWORD read = 0;
                if (WinHttpReadData(hReq, outBody.data() + prev, avail, &read)) {
                    outBody.resize(prev + read);
                } else {
                    outBody.resize(prev);
                    break;
                }
            }
            ok = !outBody.empty();
        }
    }

    WinHttpCloseHandle(hReq);
    WinHttpCloseHandle(hConnect);
    WinHttpCloseHandle(hSession);
    return ok;
}

static std::optional<DiscoveredPrinter> probeBrotherBridgeHost(const std::string& ip, int port) {
    if (!tcpPortOpenFast(ip, port, 280)) return std::nullopt;

    std::string statusBody;
    bool gotStatus = httpGetSmall(ip, port, L"/api/status", statusBody, 1600);
    bool isBridge = gotStatus && (
        statusBody.find("PrintBridge") != std::string::npos ||
        statusBody.find("printerName") != std::string::npos ||
        statusBody.find("busyState") != std::string::npos);

    std::string capsBody;
    if (!isBridge) {
        bool gotCaps = httpGetSmall(ip, port, L"/api/scan/capabilities", capsBody, 1600);
        if (!gotCaps) return std::nullopt;
        isBridge = capsBody.find("supportsFlatbed") != std::string::npos ||
                   capsBody.find("available") != std::string::npos;
        if (!isBridge) return std::nullopt;
    }

    DiscoveredPrinter p;
    p.ip = utf8ToWide(ip);
    p.port = port;

    in_addr ia{};
    if (inet_pton(AF_INET, ip.c_str(), &ia) == 1) {
        p.ipv4HostOrder = ntohl(ia.s_addr);
    }

    if (gotStatus) {
        p.model = utf8ToWide(jsonGetString(statusBody, "model"));
        p.printerName = utf8ToWide(jsonGetString(statusBody, "printerName"));
        p.usbConnected = jsonGetOptionalBool(statusBody, "connected");
        p.busyState = utf8ToWide(jsonGetString(statusBody, "busyState"));
    }
    if (p.model.empty()) {
        if (capsBody.empty()) httpGetSmall(ip, port, L"/api/scan/capabilities", capsBody, 1200);
        if (!capsBody.empty()) {
            p.model = utf8ToWide(jsonGetString(capsBody, "model"));
        }
    }

    return p;
}

static bool containsInsensitive(const std::wstring& haystack, const wchar_t* needle) {
    if (!needle || !*needle) return false;
    std::wstring h = haystack;
    std::wstring n = needle;
    std::transform(h.begin(), h.end(), h.begin(), [](wchar_t c) { return static_cast<wchar_t>(std::towlower(c)); });
    std::transform(n.begin(), n.end(), n.begin(), [](wchar_t c) { return static_cast<wchar_t>(std::towlower(c)); });
    return h.find(n) != std::wstring::npos;
}

static bool isHostOnlyVirtualAdapter(const wchar_t* desc, const wchar_t* friendly) {
    std::wstring d = desc ? desc : L"";
    std::wstring f = friendly ? friendly : L"";
    return containsInsensitive(d, L"loopback") ||
           containsInsensitive(d, L"virtualbox host-only") ||
           containsInsensitive(d, L"vmware virtual ethernet") ||
           containsInsensitive(d, L"hyper-v virtual ethernet") ||
           containsInsensitive(f, L"wsl") ||
           containsInsensitive(f, L"vethernet (wsl") ||
           containsInsensitive(f, L"vethernet (default switch");
}

static bool isPcConnectedToNetwork() {
    ULONG bufLen = 16384;
    std::vector<uint8_t> buf(bufLen);
    auto* addrs = reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buf.data());
    ULONG flags = GAA_FLAG_INCLUDE_GATEWAYS | GAA_FLAG_SKIP_ANYCAST |
                  GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    ULONG rc = GetAdaptersAddresses(AF_INET, flags, nullptr, addrs, &bufLen);
    if (rc == ERROR_BUFFER_OVERFLOW) {
        buf.resize(bufLen);
        addrs = reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buf.data());
        rc = GetAdaptersAddresses(AF_INET, flags, nullptr, addrs, &bufLen);
    }
    if (rc != NO_ERROR) return false;

    for (auto* a = addrs; a; a = a->Next) {
        if (a->OperStatus != IfOperStatusUp) continue;
        if (a->IfType == IF_TYPE_SOFTWARE_LOOPBACK || a->IfType == IF_TYPE_TUNNEL) continue;
        if (isHostOnlyVirtualAdapter(a->Description, a->FriendlyName)) continue;

        for (auto* u = a->FirstUnicastAddress; u; u = u->Next) {
            if (!u->Address.lpSockaddr || u->Address.lpSockaddr->sa_family != AF_INET) continue;
            auto* sin = reinterpret_cast<sockaddr_in*>(u->Address.lpSockaddr);
            const uint8_t* b = reinterpret_cast<const uint8_t*>(&sin->sin_addr);
            if (b[0] == 0 || b[0] == 127 || (b[0] == 169 && b[1] == 254)) continue;
            return true;
        }
    }
    return false;
}

static std::vector<DiscoveredPrinter> scanLocalNetworkPrinters(int port, const std::string& extraIp) {
    std::set<std::string> uniqueCandidates;
    if (!extraIp.empty()) uniqueCandidates.insert(extraIp);
    std::string cached = readCachedIpUtf8();
    if (!cached.empty()) uniqueCandidates.insert(cached);

    ULONG bufLen = 16384;
    std::vector<uint8_t> buf(bufLen);
    auto* addrs = reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buf.data());
    ULONG rc = GetAdaptersAddresses(AF_INET,
        GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER,
        nullptr, addrs, &bufLen);
    if (rc == ERROR_BUFFER_OVERFLOW) {
        buf.resize(bufLen);
        addrs = reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buf.data());
        rc = GetAdaptersAddresses(AF_INET,
            GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER,
            nullptr, addrs, &bufLen);
    }

    std::set<std::string> prefixes;
    if (rc == NO_ERROR) {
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
    }

    for (const auto& prefix : prefixes) {
        for (int h = 1; h <= 254; ++h) {
            uniqueCandidates.insert(prefix + "." + std::to_string(h));
        }
    }

    std::vector<std::string> candidates(uniqueCandidates.begin(), uniqueCandidates.end());
    if (candidates.empty()) return {};

    std::atomic<size_t> cursor{0};
    std::mutex mtx;
    std::vector<DiscoveredPrinter> found;

    const unsigned int workers = std::min<unsigned int>(64, static_cast<unsigned int>(candidates.size()));
    std::vector<std::thread> pool;
    pool.reserve(workers);

    for (unsigned int t = 0; t < workers; ++t) {
        pool.emplace_back([&]() {
            while (true) {
                size_t idx = cursor.fetch_add(1, std::memory_order_relaxed);
                if (idx >= candidates.size()) break;
                auto probed = probeBrotherBridgeHost(candidates[idx], port);
                if (probed.has_value()) {
                    std::lock_guard<std::mutex> lock(mtx);
                    found.push_back(std::move(*probed));
                }
            }
        });
    }
    for (auto& th : pool) th.join();

    std::sort(found.begin(), found.end(), [](const DiscoveredPrinter& a, const DiscoveredPrinter& b) {
        if (a.ipv4HostOrder != b.ipv4HostOrder) return a.ipv4HostOrder < b.ipv4HostOrder;
        return a.ip < b.ip;
    });
    return found;
}

static void upsertDiscoveredFromTelemetry(const DeviceTelemetry& t) {
    if (!t.valid || t.ip.empty()) return;
    for (auto& p : g_discoveredPrinters) {
        if (p.ip == t.ip && p.port == t.port) {
            if (!t.model.empty()) p.model = t.model;
            if (!t.printerName.empty()) p.printerName = t.printerName;
            p.usbConnected = t.usbConnected;
            p.busyState = t.busyState;
            return;
        }
    }
    DiscoveredPrinter np;
    np.ip = t.ip;
    np.port = t.port;
    np.model = t.model;
    np.printerName = t.printerName;
    np.usbConnected = t.usbConnected;
    np.busyState = t.busyState;
    in_addr ia{};
    if (inet_pton(AF_INET, wideToUtf8(t.ip).c_str(), &ia) == 1) {
        np.ipv4HostOrder = ntohl(ia.s_addr);
    }
    g_discoveredPrinters.push_back(std::move(np));
    std::sort(g_discoveredPrinters.begin(), g_discoveredPrinters.end(),
        [](const DiscoveredPrinter& a, const DiscoveredPrinter& b) {
            if (a.ipv4HostOrder != b.ipv4HostOrder) return a.ipv4HostOrder < b.ipv4HostOrder;
            return a.ip < b.ip;
        });
}

// --- Logging & UI Helpers ---

static void updateLogToggleLabel() {
    if (!g_hBtnLogToggle) return;
    const wchar_t* t = g_showLog ? L"\u25BE Hide log"
                     : (g_logAlert ? L"\u25B8 Show log (!)" : L"\u25B8 Show log");
    SetWindowTextW(g_hBtnLogToggle, t);
    InvalidateRect(g_hBtnLogToggle, nullptr, FALSE);
}

static void appendLogLine(const std::wstring& line) {
    g_logHistory += line + L"\r\n";

    bool trimmed = false;
    if (g_logHistory.size() > 60000) {
        size_t from = g_logHistory.size() - 30000;
        size_t cut = g_logHistory.find(L'\n', from);
        g_logHistory.erase(0, cut == std::wstring::npos ? from : cut + 1);
        trimmed = true;
    }

    if (!g_showLog && (line.rfind(L"ERROR", 0) == 0 || line.rfind(L"WARN", 0) == 0)) {
        g_logAlert = true;
        updateLogToggleLabel();
    }

    if (g_hLogEdit && IsWindow(g_hLogEdit)) {
        if (trimmed) {
            SetWindowTextW(g_hLogEdit, g_logHistory.c_str());
            LPARAM end = static_cast<LPARAM>(g_logHistory.size());
            SendMessageW(g_hLogEdit, EM_SETSEL, static_cast<WPARAM>(end), end);
        } else {
            int len = GetWindowTextLengthW(g_hLogEdit);
            SendMessageW(g_hLogEdit, EM_SETSEL, len, len);
            std::wstring text = line + L"\r\n";
            SendMessageW(g_hLogEdit, EM_REPLACESEL, FALSE, reinterpret_cast<LPARAM>(text.c_str()));
        }
        SendMessageW(g_hLogEdit, EM_SCROLLCARET, 0, 0);
    }
}

static void updateMenuStates() {
    if (!g_hMenu) return;
    bool busy = g_busy.load();
    auto setEn = [](UINT id, bool en) {
        EnableMenuItem(g_hMenu, id, MF_BYCOMMAND | (en ? MF_ENABLED : MF_GRAYED));
    };
    setEn(IDM_TOOLS_DISCONNECT, !busy && g_isConnected);
    setEn(IDM_TOOLS_PENDING,    !busy && g_isConnected);
    setEn(IDM_TOOLS_RECOVER,    !busy && g_isConnected);
    setEn(IDM_TOOLS_WEBUI,      g_isConnected && !g_hostIp.empty());
    setEn(IDM_TOOLS_EDIT_CONN,  !busy);
}

static void moveCtrl(HWND h, int x, int y, int w, int ht) {
    if (h) MoveWindow(h, S(x), S(y), S(w), S(ht), TRUE);
}

// Dynamically positions the refresh icon right after the measured model text,
// clamping the model width so it can NEVER overflow or collide with Attach to Windows.
static void positionPrinterRefreshBtn() {
    if (!g_hMain || !g_hBtnRefreshPrn || !g_fTitle) return;

    std::wstring modelTxt = displayModelName();
    HDC hdc = GetDC(g_hMain);
    HGDIOBJ oldF = SelectObject(hdc, g_fTitle);
    SIZE sz{};
    GetTextExtentPoint32W(hdc, modelTxt.c_str(), static_cast<int>(modelTxt.size()), &sz);
    SelectObject(hdc, oldF);
    ReleaseDC(g_hMain, hdc);

    int maxPx = S(MODEL_MAX_W);
    int clampedW = std::min<int>(sz.cx, maxPx);
    if (clampedW < S(40)) clampedW = S(40);

    g_modelTextRightPx = S(MODEL_X) + clampedW + S(2);
    int btnX = S(MODEL_X) + clampedW + S(6);
    int maxBtnX = S(ATTACH_X - 10 - REFRESH_SIZE);
    if (btnX > maxBtnX) btnX = maxBtnX;

    MoveWindow(g_hBtnRefreshPrn, btnX, S(MODEL_Y), S(REFRESH_SIZE), S(REFRESH_SIZE), TRUE);
}

static void updatePrinterListControls() {
    // Device discovery list is ONLY visible before connecting, when idle and online
    bool showList = (!g_isConnected && g_view == ActiveView::Printer &&
                     !g_netScanning && !g_connecting && !g_networkOffline);
    bool busy = g_busy.load();

    int total = static_cast<int>(g_discoveredPrinters.size());
    int maxScroll = std::max(0, total - MAX_VISIBLE_ROWS);
    g_listScrollOffset = std::clamp(g_listScrollOffset, 0, maxScroll);

    bool needScroll = showList && (total > MAX_VISIBLE_ROWS);
    ShowWindow(g_hBtnListUp,   needScroll ? SW_SHOW : SW_HIDE);
    ShowWindow(g_hBtnListDown, needScroll ? SW_SHOW : SW_HIDE);
    if (needScroll) {
        EnableWindow(g_hBtnListUp,   g_listScrollOffset > 0);
        EnableWindow(g_hBtnListDown, g_listScrollOffset < maxScroll);
    }

    for (int i = 0; i < MAX_VISIBLE_ROWS; ++i) {
        int idx = g_listScrollOffset + i;
        bool visible = showList && (idx < total);
        ShowWindow(g_hRowConnBtns[i], visible ? SW_SHOW : SW_HIDE);
        if (visible) {
            SetWindowTextW(g_hRowConnBtns[i], L"Connect");
            EnableWindow(g_hRowConnBtns[i], !busy);
            InvalidateRect(g_hRowConnBtns[i], nullptr, FALSE);
        }
    }
}

static int aboutTopY() {
    return g_isConnected ? 42 : 24;
}

static void reloadAboutIcon() {
    if (g_hAboutIcon) {
        DestroyIcon(g_hAboutIcon);
        g_hAboutIcon = nullptr;
    }
    g_hAboutIcon = loadAppIcon(g_hInst, S(48), S(48));
}

static void layoutAllControls() {
    // Discovery screen controls (shown only when not connected; borderless layout)
    moveCtrl(g_hBtnRescan,   218, 220, 124, 30);
    moveCtrl(g_hBtnListUp,   492, 14, 22, 18);
    moveCtrl(g_hBtnListDown, 518, 14, 22, 18);
    for (int i = 0; i < MAX_VISIBLE_ROWS; ++i) {
        int rowY = DISC_LIST_Y + i * (DISC_ROW_H + DISC_ROW_GAP);
        moveCtrl(g_hRowConnBtns[i], 440, rowY + 11, 92, 30);
    }

    // Connected Home Page (Printer tab) controls
    positionPrinterRefreshBtn();
    moveCtrl(g_hAttach,      ATTACH_X, 60, ATTACH_W, 34);
    moveCtrl(g_hBtnTestPage, 416, 236, 126, 34);

    // Scanner - parameters
    moveCtrl(g_hLblSource, 18, 58, 52, 20);   moveCtrl(g_hSource, 74, 54, 184, 140);
    moveCtrl(g_hLblColor, 282, 58, 48, 20);   moveCtrl(g_hColor, 334, 54, 208, 140);
    moveCtrl(g_hLblDpi, 18, 92, 52, 20);      moveCtrl(g_hDpi, 74, 88, 184, 160);
    moveCtrl(g_hLblSize, 282, 92, 48, 20);    moveCtrl(g_hSize, 334, 88, 208, 140);
    moveCtrl(g_hBtnAdv, 18, 122, 182, 22);

    // Scanner - advanced row
    moveCtrl(g_hLblBright, 18, 160, 64, 20);
    moveCtrl(g_hBright, 84, 157, 126, 24);
    moveCtrl(g_hBrightVal, 214, 160, 26, 20);
    moveCtrl(g_hLblContrast, 256, 160, 54, 20);
    moveCtrl(g_hContrast, 312, 157, 126, 24);
    moveCtrl(g_hContrastVal, 442, 160, 26, 20);
    moveCtrl(g_hBtnResetAdv, 484, 157, 58, 24);

    // Scanner - footer
    moveCtrl(g_hChkOpen, 18, 248, 150, 22);
    moveCtrl(g_hCancel, 336, 244, 84, 30);
    moveCtrl(g_hScan, 428, 244, 114, 30);

    // Health & Info
    moveCtrl(g_hBtnHealthRefresh, 456, 52, 86, 30);

    // Connection settings
    moveCtrl(g_hLblCfgIp, 18, 92, 56, 20);    moveCtrl(g_hCfgIp, 78, 88, 210, 26);
    moveCtrl(g_hLblCfgPort, 306, 92, 34, 20); moveCtrl(g_hCfgPort, 344, 88, 74, 26);
    moveCtrl(g_hBtnCfgSave, 368, 244, 84, 30);
    moveCtrl(g_hBtnCfgBack, 458, 244, 84, 30);

    // About (centered Back button with increased top margin below shortcuts)
    moveCtrl(g_hBtnAboutBack, 230, aboutTopY() + 196, 100, 30);
}

static void clampWindowToWorkArea() {
    if (!g_hMain || IsIconic(g_hMain)) return;
    RECT wr{};
    GetWindowRect(g_hMain, &wr);
    HMONITOR mon = MonitorFromWindow(g_hMain, MONITOR_DEFAULTTONEAREST);
    MONITORINFO mi{};
    mi.cbSize = sizeof(mi);
    if (!GetMonitorInfoW(mon, &mi)) return;

    int dx = 0, dy = 0;
    if (wr.right  > mi.rcWork.right)  dx = mi.rcWork.right  - wr.right;
    if (wr.left + dx < mi.rcWork.left) dx = mi.rcWork.left  - wr.left;
    if (wr.bottom > mi.rcWork.bottom) dy = mi.rcWork.bottom - wr.bottom;
    if (wr.top + dy < mi.rcWork.top)  dy = mi.rcWork.top    - wr.top;
    if (dx || dy) {
        SetWindowPos(g_hMain, nullptr, wr.left + dx, wr.top + dy, 0, 0,
            SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE);
    }
}

static void relayoutWindow() {
    if (!g_hMain) return;

    // Never allow Scanner or HealthInfo views when disconnected
    if (!g_isConnected && (g_view == ActiveView::Scanner || g_view == ActiveView::HealthInfo)) {
        g_view = ActiveView::Printer;
        g_lastTabView = ActiveView::Printer;
    }

    bool isDisc = (!g_isConnected && g_view == ActiveView::Printer);
    bool isHome = (g_isConnected  && g_view == ActiveView::Printer);
    bool isScn  = (g_isConnected  && g_view == ActiveView::Scanner);
    bool isAdv  = isScn && g_showAdvanced;
    bool isHlth = (g_isConnected  && g_view == ActiveView::HealthInfo);
    bool isCfg  = (g_view == ActiveView::ConnSettings);
    bool isAbt  = (g_view == ActiveView::About);

    layoutAllControls();

    // Discovery view button
    ShowWindow(g_hBtnRescan, isDisc ? SW_SHOW : SW_HIDE);
    if (isDisc) {
        const wchar_t* btnTxt = g_netScanning ? L"Scanning..."
                              : (g_connecting ? L"Connecting..."
                              : (g_networkOffline ? L"Retry Scan" : L"Scan Again"));
        SetWindowTextW(g_hBtnRescan, btnTxt);
        EnableWindow(g_hBtnRescan, !g_busy.load());
    }

    // Connected Home Page buttons (hidden while not connected)
    ShowWindow(g_hBtnRefreshPrn, isHome ? SW_SHOW : SW_HIDE);
    ShowWindow(g_hAttach,        isHome ? SW_SHOW : SW_HIDE);
    ShowWindow(g_hBtnTestPage,   isHome ? SW_SHOW : SW_HIDE);
    updatePrinterListControls();

    HWND scnBase[] = {
        g_hLblSource, g_hSource, g_hLblColor, g_hColor,
        g_hLblDpi, g_hDpi, g_hLblSize, g_hSize,
        g_hBtnAdv, g_hChkOpen, g_hScan, g_hCancel
    };
    for (HWND c : scnBase) ShowWindow(c, isScn ? SW_SHOW : SW_HIDE);

    HWND scnAdv[] = {
        g_hLblBright, g_hBright, g_hBrightVal,
        g_hLblContrast, g_hContrast, g_hContrastVal,
        g_hBtnResetAdv
    };
    for (HWND c : scnAdv) ShowWindow(c, isAdv ? SW_SHOW : SW_HIDE);

    SetWindowTextW(g_hBtnAdv, g_showAdvanced ? L"\u25BE Hide Advanced Options" : L"\u25B8 Show Advanced Options");

    ShowWindow(g_hBtnHealthRefresh, isHlth ? SW_SHOW : SW_HIDE);

    HWND cfgCtrls[] = {
        g_hLblCfgIp, g_hCfgIp, g_hLblCfgPort, g_hCfgPort,
        g_hBtnCfgSave, g_hBtnCfgBack
    };
    for (HWND c : cfgCtrls) ShowWindow(c, isCfg ? SW_SHOW : SW_HIDE);

    ShowWindow(g_hBtnAboutBack, isAbt ? SW_SHOW : SW_HIDE);

    // Collapsible CLI output below main section
    g_logTop = CONTENT_BOTTOM + 8;
    moveCtrl(g_hBtnLogCopy,  434, g_logTop, 50, 22);
    moveCtrl(g_hBtnLogClear, 490, g_logTop, 52, 22);
    ShowWindow(g_hBtnLogCopy,  g_showLog ? SW_SHOW : SW_HIDE);
    ShowWindow(g_hBtnLogClear, g_showLog ? SW_SHOW : SW_HIDE);
    ShowWindow(g_hLogEdit,     g_showLog ? SW_SHOW : SW_HIDE);

    if (g_showLog) {
        moveCtrl(g_hLogEdit, 18, g_logTop + 26, 524, LOG_H);
        g_logBottom = g_logTop + 26 + LOG_H;
    } else {
        g_logBottom = CONTENT_BOTTOM;
    }

    // Bottom status bar
    g_sbTop = g_logBottom + 8;
    g_clientH = g_sbTop + 26;
    moveCtrl(g_hProgress, 304, g_sbTop + 8, 110, 10);
    moveCtrl(g_hBtnLogToggle, 424, g_sbTop + 2, 122, 22);
    updateLogToggleLabel();

    DWORD style   = static_cast<DWORD>(GetWindowLongPtrW(g_hMain, GWL_STYLE));
    DWORD exStyle = static_cast<DWORD>(GetWindowLongPtrW(g_hMain, GWL_EXSTYLE));
    RECT rc{0, 0, S(WIN_W), S(g_clientH)};
    adjustRectForDpi(&rc, style, TRUE, exStyle, g_dpi);
    SetWindowPos(g_hMain, nullptr, 0, 0, rc.right - rc.left, rc.bottom - rc.top,
        SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE);
    clampWindowToWorkArea();

    RedrawWindow(g_hMain, nullptr, nullptr, RDW_INVALIDATE | RDW_ALLCHILDREN);
}

static void setWorkingState(bool working) {
    EnableWindow(g_hBtnRescan,        !working);
    EnableWindow(g_hBtnRefreshPrn,    !working && g_isConnected);
    EnableWindow(g_hAttach,           !working && g_isConnected && !g_hostIp.empty());
    EnableWindow(g_hBtnTestPage,      !working && g_isConnected);
    EnableWindow(g_hScan,             !working && g_isConnected && !g_hostIp.empty());
    EnableWindow(g_hBtnHealthRefresh, !working && g_isConnected);
    updatePrinterListControls();

    if (working) {
        bool hasCustomAnim = (!g_isConnected && g_view == ActiveView::Printer && (g_netScanning || g_connecting)) ||
                             (g_activeCliMode == CliMode::Scan && g_view == ActiveView::Scanner);
        bool showMarquee = !hasCustomAnim;
        ShowWindow(g_hProgress, showMarquee ? SW_SHOW : SW_HIDE);
        if (showMarquee) SendMessageW(g_hProgress, PBM_SETMARQUEE, TRUE, 35);
    } else {
        g_activeJobId.clear();
        EnableWindow(g_hCancel, FALSE);
        SendMessageW(g_hProgress, PBM_SETMARQUEE, FALSE, 0);
        ShowWindow(g_hProgress, SW_HIDE);
    }
    updateMenuStates();
    positionPrinterRefreshBtn();
    InvalidateRect(g_hMain, nullptr, FALSE);
}

static void startScanAnimTimer() {
    if (g_hMain) {
        g_animTick = 0;
        SetTimer(g_hMain, IDT_SCAN_ANIM, 30, nullptr);
    }
}

static void stopScanAnimTimer() {
    if (g_hMain) {
        KillTimer(g_hMain, IDT_SCAN_ANIM);
    }
}

static void runCliAsync(const std::wstring& args, const std::wstring& statusLabel, CliMode mode = CliMode::Standard) {
    if (g_busy.exchange(true)) return;
    g_activeCliMode = mode;
    g_statusText = statusLabel;
    g_connState = ConnState::Working;

    if (mode == CliMode::Scan) {
        g_scanProgVisible = true;
        g_scanProgPct = 2;
        g_scanProgLabel = L"Starting scan job...";
        g_scanProgState = ScanProgState::Active;
        InvalidateRect(g_hMain, nullptr, FALSE);
    }

    setWorkingState(true);

    fs::path cli = getCliPath();
    if (!fs::exists(cli)) {
        appendLogLine(L"ERROR: bb-cli.exe not found next to bb-gui.exe.");
        g_statusText = L"Missing bb-cli.exe";
        g_connState = ConnState::Error;
        if (mode == CliMode::Scan) {
            g_scanProgState = ScanProgState::Error;
            g_scanProgLabel = L"Missing bb-cli.exe";
        }
        if (g_connecting) {
            g_connecting = false;
            g_connectingName.clear();
            stopScanAnimTimer();
            if (!g_isConnected) {
                g_hostIp.clear();
            }
        }
        g_busy = false;
        setWorkingState(false);
        relayoutWindow();
        return;
    }

    std::wstring cmdLine = L"\"" + cli.wstring() + L"\" " + args;
    appendLogLine(L"$ bb-cli.exe " + args);

    HWND hwnd = g_hMain;
    std::thread([hwnd, cmdLine, mode]() {
        SECURITY_ATTRIBUTES sa{sizeof(SECURITY_ATTRIBUTES), nullptr, TRUE};
        HANDLE hRead = nullptr, hWrite = nullptr;
        if (!CreatePipe(&hRead, &hWrite, &sa, 0)) {
            PostMessageW(hwnd, WM_APP_DONE, 1, static_cast<LPARAM>(mode));
            return;
        }
        SetHandleInformation(hRead, HANDLE_FLAG_INHERIT, 0);

        STARTUPINFOW si{};
        si.cb = sizeof(si);
        si.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
        si.hStdOutput = hWrite;
        si.hStdError = hWrite;
        si.wShowWindow = SW_HIDE;

        PROCESS_INFORMATION pi{};
        std::vector<wchar_t> mutableCmd(cmdLine.begin(), cmdLine.end());
        mutableCmd.push_back(L'\0');

        BOOL ok = CreateProcessW(nullptr, mutableCmd.data(), nullptr, nullptr, TRUE,
            CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi);
        CloseHandle(hWrite);

        DWORD exitCode = 1;
        if (ok) {
            char buf[1024];
            DWORD bytesRead = 0;
            std::string pending;

            auto flushLine = [&](std::string line) {
                if (!line.empty() && line.back() == '\r') line.pop_back();
                if (line.empty()) return;

                if (mode == CliMode::Telemetry && line.front() == '{') {
                    DeviceTelemetry parsed = parseTelemetryJson(line);
                    if (parsed.valid) {
                        PostMessageW(hwnd, WM_APP_TELEMETRY, 0,
                            reinterpret_cast<LPARAM>(new DeviceTelemetry(std::move(parsed))));
                        return;
                    }
                }

                if (line.rfind("FOUND ", 0) == 0) {
                    PostMessageW(hwnd, WM_APP_SET_IP, 0,
                        reinterpret_cast<LPARAM>(new std::wstring(utf8ToWide(line.substr(6)))));
                } else if (line.rfind("JOB ", 0) == 0) {
                    PostMessageW(hwnd, WM_APP_JOB_ID, 0,
                        reinterpret_cast<LPARAM>(new std::wstring(utf8ToWide(line.substr(4)))));
                } else if (line.rfind("PROGRESS ", 0) == 0) {
                    int pct = 0;
                    std::wstring lbl;
                    if (parseCliProgressLine(line, pct, lbl)) {
                        auto* pm = new ScanProgressMsg{pct, lbl, ScanProgState::Active};
                        PostMessageW(hwnd, WM_APP_SCAN_PROG, 0, reinterpret_cast<LPARAM>(pm));
                    }
                } else if (line.rfind("Downloading page ", 0) == 0) {
                    auto* pm = new ScanProgressMsg{97, utf8ToWide(line), ScanProgState::Active};
                    PostMessageW(hwnd, WM_APP_SCAN_PROG, 0, reinterpret_cast<LPARAM>(pm));
                } else if (line.rfind("SAVED ", 0) == 0) {
                    auto* pm = new ScanProgressMsg{100, L"Scan saved & verified", ScanProgState::Done};
                    PostMessageW(hwnd, WM_APP_SCAN_PROG, 0, reinterpret_cast<LPARAM>(pm));
                } else if (line.rfind("ATTACHED ", 0) == 0) {
                    PostMessageW(hwnd, WM_APP_STATUS, 0,
                        reinterpret_cast<LPARAM>(new std::wstring(L"Printer attached")));
                }

                PostMessageW(hwnd, WM_APP_LOG, 0,
                    reinterpret_cast<LPARAM>(new std::wstring(utf8ToWide(line))));
            };

            while (ReadFile(hRead, buf, sizeof(buf), &bytesRead, nullptr) && bytesRead > 0) {
                pending.append(buf, bytesRead);
                size_t nl = 0;
                while ((nl = pending.find('\n')) != std::string::npos) {
                    flushLine(pending.substr(0, nl));
                    pending.erase(0, nl + 1);
                }
            }
            if (!pending.empty()) flushLine(pending);

            WaitForSingleObject(pi.hProcess, INFINITE);
            GetExitCodeProcess(pi.hProcess, &exitCode);
            CloseHandle(pi.hProcess);
            CloseHandle(pi.hThread);
        } else {
            PostMessageW(hwnd, WM_APP_LOG, 0,
                reinterpret_cast<LPARAM>(new std::wstring(L"ERROR: Failed to launch bb-cli.exe.")));
        }

        CloseHandle(hRead);
        PostMessageW(hwnd, WM_APP_DONE, static_cast<WPARAM>(exitCode), static_cast<LPARAM>(mode));
    }).detach();
}

static void showNoNetworkError(bool showDialog) {
    stopScanAnimTimer();
    g_networkOffline = true;
    g_netScanning = false;
    g_connecting = false;
    g_connState = ConnState::Error;
    g_statusText = L"No network connection detected";
    if (!g_isConnected) {
        g_discoveredPrinters.clear();
        g_listScrollOffset = 0;
    }
    appendLogLine(L"ERROR: PC is not connected to any network. Connect to Wi-Fi or Ethernet and try again.");
    relayoutWindow();
    UpdateWindow(g_hMain);
    if (showDialog) {
        MessageBoxW(
            g_hMain,
            L"No network connection detected.\n\nYour PC is not connected to any Wi-Fi or Ethernet network. Please connect to the same network as your BrotherBridge Android host and try again.",
            L"No Network Connection",
            MB_OK | MB_ICONERROR);
    }
}

// =====================================================================
//  TEST PAGE
//  Prints a full diagnostic page through the Windows print queue that
//  "Attach to Windows" creates (same path every other Windows app uses).
// =====================================================================

static bool g_testPageAfterAttach = false;   // user chose "attach first, then print"
static bool g_attachRunning = false;         // the CLI run in progress is "attach" (to report the result)

struct PrintQueueInfo {
    bool found = false;       // name is "BrotherBridge" AND its port contains the host IP
    bool nameFound = false;   // a "BrotherBridge" queue exists (maybe pointing at another host)
    std::wstring name;
    std::wstring port;
    std::wstring driver;
};

struct TestPageData {
    PrintQueueInfo queue;
    std::wstring hostIp;
    std::wstring hostPort;
    std::wstring model;
    DeviceTelemetry t;
    std::wstring computer;
    std::wstring user;
    std::wstring osName;
};

struct TestPageResult {
    int level = 0;            // 0 = error, 1 = success, 2 = warning
    std::wstring message;
};

// True when `ip` appears in the port string as a whole address
// (10.0.0.8 must NOT match 10.0.0.84 or 110.0.0.8).
static bool portContainsHostIp(const std::wstring& port, const std::wstring& ip) {
    if (ip.empty()) return false;
    for (size_t pos = port.find(ip); pos != std::wstring::npos; pos = port.find(ip, pos + 1)) {
        const bool okBefore = (pos == 0) || !(std::iswdigit(port[pos - 1]) || port[pos - 1] == L'.');
        const size_t e = pos + ip.size();
        const bool okAfter = (e >= port.size()) || !std::iswdigit(port[e]);
        if (okBefore && okAfter) return true;
    }
    return false;
}

static bool isBrotherBridgeQueueName(const std::wstring& name) {
    static const std::wstring kName = L"BrotherBridge";
    if (name.size() < kName.size()) return false;
    return containsInsensitive(name.substr(0, kName.size()), kName.c_str());   // "BrotherBridge", "BrotherBridge (Copy 1)"
}

// Strict check of the Windows printers list:
//   1. the printer name must be "BrotherBridge", AND
//   2. its port (IPP URL) must contain the IP of the host we are connected to.
// Only a queue passing both checks is returned with found = true.
static PrintQueueInfo findBrotherBridgeQueue(const std::wstring& hostIp) {
    PrintQueueInfo res;
    DWORD needed = 0, count = 0;
    const DWORD flags = PRINTER_ENUM_LOCAL | PRINTER_ENUM_CONNECTIONS;
    EnumPrintersW(flags, nullptr, 2, nullptr, 0, &needed, &count);
    if (needed == 0) return res;

    std::vector<BYTE> buf(needed);
    if (!EnumPrintersW(flags, nullptr, 2, buf.data(), needed, &needed, &count)) return res;

    const auto* info = reinterpret_cast<const PRINTER_INFO_2W*>(buf.data());
    for (DWORD i = 0; i < count; ++i) {
        std::wstring name   = info[i].pPrinterName ? info[i].pPrinterName : L"";
        std::wstring port   = info[i].pPortName    ? info[i].pPortName    : L"";
        std::wstring driver = info[i].pDriverName  ? info[i].pDriverName  : L"";

        if (!isBrotherBridgeQueueName(name)) continue;

        if (portContainsHostIp(port, hostIp)) {
            res.found = true;
            res.nameFound = true;
            res.name = name;
            res.port = port;
            res.driver = driver;
            return res;                       // verified: right name + right host
        }
        if (!res.nameFound) {                 // remember the mismatching queue for the message
            res.nameFound = true;
            res.name = name;
            res.port = port;
            res.driver = driver;
        }
    }
    return res;
}

// ---- Windows attachment status of the connected printer ----
enum class WinAttachState { Unknown, Attached, NotAttached, OtherHost };
static WinAttachState g_winAttach = WinAttachState::Unknown;
static std::wstring g_winQueueName;
static std::wstring g_winQueuePort;

// Detects whether the connected printer is already attached to Windows
// (queue named "BrotherBridge" whose port contains the host IP) and refreshes the UI hints.
static void syncWindowsAttachState() {
    WinAttachState next = WinAttachState::Unknown;
    PrintQueueInfo q;
    if (g_isConnected && !g_hostIp.empty()) {
        q = findBrotherBridgeQueue(g_hostIp);
        next = q.found ? WinAttachState::Attached
             : (q.nameFound ? WinAttachState::OtherHost : WinAttachState::NotAttached);
    }

    const bool changed = (next != g_winAttach) || (q.name != g_winQueueName) || (q.port != g_winQueuePort);
    g_winAttach = next;
    g_winQueueName = q.name;
    g_winQueuePort = q.port;

    if (changed) {
        if (next == WinAttachState::Attached)
            appendLogLine(L"Windows: printer \"" + q.name + L"\" is already attached (" + q.port + L").");
        else if (next == WinAttachState::OtherHost)
            appendLogLine(L"Windows: \"" + q.name + L"\" exists but points to another host (" + q.port + L"); re-attach needed for " + g_hostIp + L".");
        else if (next == WinAttachState::NotAttached)
            appendLogLine(L"Windows: this printer is not attached yet (no \"BrotherBridge\" queue).");
    }

    if (g_hAttach) {
        SetWindowTextW(g_hAttach, next == WinAttachState::Attached || next == WinAttachState::OtherHost
                                      ? L"Re-attach" : L"Attach to Windows");
        InvalidateRect(g_hAttach, nullptr, FALSE);
    }
    if (g_hMain) InvalidateRect(g_hMain, nullptr, FALSE);
}

static std::wstring windowsVersionString() {
    using RtlGetVersionFn = LONG(WINAPI*)(OSVERSIONINFOW*);
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    RtlGetVersionFn fn = nt ? reinterpret_cast<RtlGetVersionFn>(GetProcAddress(nt, "RtlGetVersion")) : nullptr;
    if (!fn) return L"Windows";
    OSVERSIONINFOW vi{};
    vi.dwOSVersionInfoSize = sizeof(vi);
    if (fn(&vi) != 0) return L"Windows";
    const wchar_t* name = L"Windows";
    if (vi.dwMajorVersion >= 10) name = (vi.dwBuildNumber >= 22000) ? L"Windows 11" : L"Windows 10";
    return std::wstring(name) + L" (build " + std::to_wstring(vi.dwBuildNumber) + L")";
}

static std::wstring currentDateTimeString() {
    SYSTEMTIME st{};
    GetLocalTime(&st);
    wchar_t buf[64] = {};
    swprintf_s(buf, L"%04d-%02d-%02d %02d:%02d:%02d", st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
    return buf;
}

// Draws the page with GDI and spools it. Runs on a worker thread (no UI access).
static TestPageResult printTestPageToQueue(const TestPageData& d) {
    TestPageResult res;

    HDC dc = CreateDCW(L"WINSPOOL", d.queue.name.c_str(), nullptr, nullptr);
    if (!dc) {
        res.message = L"Could not open the Windows printer \"" + d.queue.name + L"\" (error " +
                      std::to_wstring(GetLastError()) + L").";
        return res;
    }

    const int dpiX = std::max(1, GetDeviceCaps(dc, LOGPIXELSX));
    const int dpiY = std::max(1, GetDeviceCaps(dc, LOGPIXELSY));
    const int pw = GetDeviceCaps(dc, HORZRES);
    const int ph = GetDeviceCaps(dc, VERTRES);
    const double pageWmm = pw * 25.4 / dpiX;
    const double pageHmm = ph * 25.4 / dpiY;

    // Paper size label from the physical page
    const double physWmm = GetDeviceCaps(dc, PHYSICALWIDTH)  * 25.4 / dpiX;
    const double physHmm = GetDeviceCaps(dc, PHYSICALHEIGHT) * 25.4 / dpiY;
    auto nearMm = [](double a, double b) { return std::fabs(a - b) < 4.0; };
    std::wstring paperName;
    if (nearMm(physWmm, 210) && nearMm(physHmm, 297))            paperName = L"A4";
    else if (nearMm(physWmm, 215.9) && nearMm(physHmm, 279.4))   paperName = L"Letter";
    else if (nearMm(physWmm, 215.9) && nearMm(physHmm, 355.6))   paperName = L"Legal";
    else if (nearMm(physWmm, 148) && nearMm(physHmm, 210))       paperName = L"A5";
    else paperName = std::to_wstring(static_cast<int>(std::lround(physWmm))) + L" x " +
                     std::to_wstring(static_cast<int>(std::lround(physHmm))) + L" mm";
    const std::wstring pageSetup = paperName + L"  \u2022  " + std::to_wstring(dpiX) + L" x " +
                                   std::to_wstring(dpiY) + L" dpi";

    const int colorCap = DeviceCapabilitiesW(d.queue.name.c_str(), d.queue.port.c_str(), DC_COLORDEVICE, nullptr, nullptr);
    const bool isColor = (colorCap == 1);

    DOCINFOW di{};
    di.cbSize = sizeof(di);
    di.lpszDocName = L"BrotherBridge Test Page";
    const int jobId = StartDocW(dc, &di);
    if (jobId <= 0) {
        res.message = L"The printer rejected the print job (StartDoc error " + std::to_wstring(GetLastError()) + L").";
        DeleteDC(dc);
        return res;
    }
    if (StartPage(dc) <= 0) {
        res.message = L"Could not start the test page (StartPage error " + std::to_wstring(GetLastError()) + L").";
        AbortDoc(dc);
        DeleteDC(dc);
        return res;
    }

    // ---- drawing helpers (all coordinates in millimetres from the printable area) ----
    auto X = [&](double mm) { return static_cast<int>(std::lround(mm * dpiX / 25.4)); };
    auto Y = [&](double mm) { return static_cast<int>(std::lround(mm * dpiY / 25.4)); };

    const COLORREF cBlack = RGB(0, 0, 0);
    const COLORREF cGray  = RGB(85, 85, 85);
    const COLORREF cLight = RGB(170, 170, 170);

    std::vector<HFONT> fonts;
    auto mk = [&](double pt, int weight, const wchar_t* face) {
        HFONT f = CreateFontW(-static_cast<int>(std::lround(pt * dpiY / 72.0)), 0, 0, 0, weight, FALSE, FALSE, FALSE,
            DEFAULT_CHARSET, OUT_TT_PRECIS, CLIP_DEFAULT_PRECIS, PROOF_QUALITY, DEFAULT_PITCH | FF_DONTCARE, face);
        fonts.push_back(f);
        return f;
    };
    HFONT fTitle = mk(24,  FW_BOLD,     L"Segoe UI");
    HFONT fSub   = mk(11,  FW_NORMAL,   L"Segoe UI");
    HFONT fHead  = mk(8,   FW_BOLD,     L"Segoe UI");
    HFONT fKey   = mk(8,   FW_SEMIBOLD, L"Segoe UI");
    HFONT fVal   = mk(8.5, FW_NORMAL,   L"Segoe UI");
    HFONT fSmall = mk(6.5, FW_NORMAL,   L"Segoe UI");
    HFONT fBold  = mk(9.5, FW_BOLD,     L"Segoe UI");
    HFONT fMono  = mk(8,   FW_NORMAL,   L"Consolas");

    SetBkMode(dc, TRANSPARENT);

    auto txt = [&](HFONT f, COLORREF c, double x1, double y1, double x2, const std::wstring& str, UINT align = DT_LEFT) {
        RECT rc{X(x1), Y(y1), X(x2), Y(y1 + 40)};
        HGDIOBJ old = SelectObject(dc, f);
        SetTextColor(dc, c);
        DrawTextW(dc, str.c_str(), -1, &rc, align | DT_SINGLELINE | DT_NOPREFIX | DT_END_ELLIPSIS);
        SelectObject(dc, old);
    };
    auto fillRect = [&](double x1, double y1, double x2, double y2, COLORREF c) {
        HBRUSH b = CreateSolidBrush(c);
        RECT r{X(x1), Y(y1), X(x2), Y(y2)};
        if (r.right <= r.left) r.right = r.left + 1;
        if (r.bottom <= r.top) r.bottom = r.top + 1;
        FillRect(dc, &r, b);
        DeleteObject(b);
    };
    auto outline = [&](double x1, double y1, double x2, double y2, COLORREF c, double wmm) {
        HPEN pen = CreatePen(PS_SOLID, std::max(1, X(wmm)), c);
        HGDIOBJ op = SelectObject(dc, pen);
        HGDIOBJ ob = SelectObject(dc, GetStockObject(NULL_BRUSH));
        Rectangle(dc, X(x1), Y(y1), X(x2), Y(y2));
        SelectObject(dc, op);
        SelectObject(dc, ob);
        DeleteObject(pen);
    };
    auto circle = [&](double cx, double cy, double r, double wmm) {
        HPEN pen = CreatePen(PS_SOLID, std::max(1, X(wmm)), cBlack);
        HGDIOBJ op = SelectObject(dc, pen);
        HGDIOBJ ob = SelectObject(dc, GetStockObject(NULL_BRUSH));
        Ellipse(dc, X(cx - r), Y(cy - r), X(cx + r), Y(cy + r));
        SelectObject(dc, op);
        SelectObject(dc, ob);
        DeleteObject(pen);
    };

    const double mL = 9.0;
    const double mR = pageWmm - 9.0;
    const double CW = mR - mL;
    const std::wstring stamp = currentDateTimeString();

    // ---- corner alignment marks ----
    for (int cx = 0; cx < 2; ++cx) {
        for (int cy = 0; cy < 2; ++cy) {
            double x = cx ? pageWmm - 2.5 : 2.5;
            double yy = cy ? pageHmm - 2.5 : 2.5;
            double dx = cx ? -6.0 : 6.0;
            double dy = cy ? -6.0 : 6.0;
            fillRect(std::min(x, x + dx), yy, std::max(x, x + dx), yy + 0.3, cBlack);
            fillRect(x, std::min(yy, yy + dy), x + 0.3, std::max(yy, yy + dy), cBlack);
        }
    }

    // ---- header ----
    double y = 4.0;
    txt(fTitle, cBlack, mL, y, mR, L"BrotherBridge");
    txt(fSub, cGray, mL, y + 10.5, mR - 60, L"Printer Test Page");
    txt(fVal, cGray, mR - 70, y + 3.0, mR, stamp, DT_RIGHT);
    txt(fSmall, cGray, mR - 70, y + 8.0, mR, L"Computer: " + d.computer, DT_RIGHT);
    y += 18.0;
    fillRect(mL, y, mR, y + 0.8, cBlack);
    y += 4.0;

    txt(fBold, cBlack, mL, y, mR, L"If you can read this page, your printer is installed and printing correctly.");
    y += 7.0;

    auto section = [&](const wchar_t* title) {
        txt(fHead, cGray, mL, y, mR, title);
        y += 4.2;
        fillRect(mL, y, mR, y + 0.2, cLight);
        y += 2.0;
    };

    // ---- printer information ----
    const DeviceTelemetry& t = d.t;
    auto orNA = [](const std::wstring& v) { return v.empty() ? std::wstring(L"N/A") : v; };
    auto yesNo = [](std::optional<bool> b, const wchar_t* yes, const wchar_t* no) {
        return b.has_value() ? std::wstring(*b ? yes : no) : std::wstring(L"N/A");
    };
    auto supply = [](const std::wstring& status, std::optional<int> pct) {
        std::wstring out = status;
        if (pct.has_value()) {
            if (!out.empty()) out += L" ";
            out += L"(" + std::to_wstring(*pct) + L"%)";
        }
        return out.empty() ? std::wstring(L"N/A") : out;
    };

    std::wstring scanCaps;
    auto addCap = [&](const wchar_t* c) { if (!scanCaps.empty()) scanCaps += L", "; scanCaps += c; };
    if (t.supportsFlatbed.value_or(false))   addCap(L"Flatbed");
    if (t.supportsAdf.value_or(false))       addCap(L"ADF");
    if (t.supportsAdfDuplex.value_or(false)) addCap(L"ADF duplex");
    std::wstring scannerTxt = yesNo(t.scannerAvailable, L"Available", L"Unavailable");
    if (!scanCaps.empty()) scannerTxt += L" (" + scanCaps + L")";

    std::wstring jobsTxt = std::to_wstring(t.queuedPrintJobs) + L" print / " + std::to_wstring(t.queuedScanJobs) + L" scan";
    std::wstring paperTxt = t.paperAvailability;
    if (!t.loadedPaperSize.empty()) paperTxt += (paperTxt.empty() ? L"" : L"  ") + std::wstring(L"[") + t.loadedPaperSize + L"]";

    using Row = std::pair<const wchar_t*, std::wstring>;
    std::vector<Row> leftRows = {
        {L"Model",           orNA(d.model)},
        {L"Printer name",    orNA(t.printerName)},
        {L"Windows queue",   orNA(d.queue.name)},
        {L"Driver",          orNA(d.queue.driver)},
        {L"Host address",    d.hostIp + L":" + d.hostPort},
        {L"Host software",   orNA(t.server)},
        {L"USB link",        yesNo(t.usbConnected, L"Connected", L"Disconnected")},
        {L"Status",          orNA(t.busyState)},
        {L"Queued jobs",     t.valid ? jobsTxt : std::wstring(L"N/A")},
        {L"Color printing",  isColor ? std::wstring(L"Yes") : std::wstring(L"No (monochrome)")},
        {L"Page setup",      pageSetup},
    };
    std::vector<Row> rightRows = {
        {L"Toner",           supply(t.tonerStatus, t.tonerPercent)},
        {L"Drum",            supply(t.drumStatus, t.drumPercent)},
        {L"Paper tray",      orNA(paperTxt)},
        {L"Media type",      orNA(t.loadedMediaType)},
        {L"Pages printed",   t.totalPageCount.has_value() ? std::to_wstring(*t.totalPageCount) : std::wstring(L"N/A")},
        {L"Economy mode",    yesNo(t.economyMode, L"On", L"Off")},
        {L"Duplex",          yesNo(t.duplexEnabled, L"Enabled", L"Disabled")},
        {L"Hardware error",  yesNo(t.hasHardwareError, L"YES - check printer", L"None")},
        {L"LCD message",     orNA(t.lcdMessage)},
        {L"Scanner",         scannerTxt},
        {L"Data as of",      t.queriedAtMs > 0 ? formatEpochMsShort(t.queriedAtMs) : std::wstring(L"N/A")},
    };

    section(L"PRINTER INFORMATION");
    const double keyW = 27.0, colGap = 8.0, colW = (CW - colGap) / 2.0, rowH = 4.6;
    auto kv = [&](double x0, double yy, double w, const wchar_t* k, const std::wstring& v) {
        txt(fKey, cGray, x0, yy, x0 + keyW, k);
        txt(fVal, cBlack, x0 + keyW, yy, x0 + w, v);
    };
    const size_t nRows = std::max(leftRows.size(), rightRows.size());
    for (size_t i = 0; i < nRows; ++i) {
        double yy = y + i * rowH;
        if (i < leftRows.size())  kv(mL, yy, colW, leftRows[i].first, leftRows[i].second);
        if (i < rightRows.size()) kv(mL + colW + colGap, yy, colW, rightRows[i].first, rightRows[i].second);
    }
    y += nRows * rowH + 1.0;
    kv(mL, y, CW, L"IPP URL",           L"http://" + d.hostIp + L":" + d.hostPort + L"/ipp/print"); y += rowH;
    kv(mL, y, CW, L"Firmware ID",       orNA(t.firmwareId));                                        y += rowH;
    kv(mL, y, CW, L"Command languages", orNA(t.commandLanguages));                                  y += rowH;
    if (!t.valid) {
        txt(fSmall, cGray, mL, y, mR, L"Live printer data was not available. Press refresh on the Printer page before printing for full details.");
        y += rowH;
    }
    y += 2.5;

    // ---- host system ----
    section(L"HOST SYSTEM");
    kv(mL, y, colW, L"Computer", orNA(d.computer));
    kv(mL + colW + colGap, y, colW, L"Operating system", orNA(d.osName));
    y += rowH;
    kv(mL, y, colW, L"User", orNA(d.user));
    kv(mL + colW + colGap, y, colW, L"Software", std::wstring(L"BrotherBridge v") + APP_VERSION);
    y += rowH + 2.5;

    // ---- print quality tests ----
    section(L"PRINT QUALITY & ALIGNMENT TESTS");

    // grayscale ramp
    txt(fKey, cGray, mL, y, mR, L"Grayscale ramp (0% - 100% black)");
    y += 4.0;
    {
        const int n = 11;
        const double bw = CW / n;
        for (int k = 0; k < n; ++k) {
            int v = 255 - static_cast<int>(std::lround(255.0 * k / 10.0));
            fillRect(mL + k * bw, y, mL + (k + 1) * bw, y + 9.0, RGB(v, v, v));
            txt(fSmall, cGray, mL + k * bw, y + 9.6, mL + (k + 1) * bw, std::to_wstring(k * 10) + L"%", DT_CENTER);
        }
        outline(mL, y, mR, y + 9.0, cBlack, 0.15);
        y += 14.5;
    }

    // color swatches
    txt(fKey, cGray, mL, y, mR, isColor ? L"Color swatches" : L"Color swatches (this printer prints them in grayscale)");
    y += 4.0;
    {
        struct Sw { const wchar_t* name; COLORREF c; };
        const Sw sw[] = {
            {L"Cyan", RGB(0, 174, 239)}, {L"Magenta", RGB(236, 0, 140)}, {L"Yellow", RGB(255, 242, 0)},
            {L"Black", RGB(0, 0, 0)},    {L"Red", RGB(237, 28, 36)},     {L"Green", RGB(0, 166, 81)},
            {L"Blue", RGB(46, 49, 146)},
        };
        const int n = 7;
        const double bw = CW / n;
        for (int k = 0; k < n; ++k) {
            fillRect(mL + k * bw + 0.5, y, mL + (k + 1) * bw - 0.5, y + 9.0, sw[k].c);
            txt(fSmall, cGray, mL + k * bw, y + 9.6, mL + (k + 1) * bw, sw[k].name, DT_CENTER);
        }
        y += 14.5;
    }

    // resolution lines + alignment target
    txt(fKey, cGray, mL, y, mR, L"Resolution lines & alignment target");
    y += 4.0;
    {
        const double gw = 16.0, gh = 14.0, gap = 2.5;
        double gx = mL;
        const double hs[] = {0.25, 0.4, 0.6, 1.0};
        for (double sp : hs) {
            for (double yy = y; yy < y + gh; yy += sp) fillRect(gx, yy, gx + gw, yy + 0.05, cBlack);
            wchar_t lb[24];
            swprintf_s(lb, L"%.2f mm", sp);
            txt(fSmall, cGray, gx, y + gh + 0.8, gx + gw, lb, DT_CENTER);
            gx += gw + gap;
        }
        const double vs[] = {0.4, 0.8};
        for (double sp : vs) {
            for (double xx = gx; xx < gx + gw; xx += sp) fillRect(xx, y, xx + 0.05, y + gh, cBlack);
            wchar_t lb[24];
            swprintf_s(lb, L"%.2f mm", sp);
            txt(fSmall, cGray, gx, y + gh + 0.8, gx + gw, lb, DT_CENTER);
            gx += gw + gap;
        }
        const double cx = mR - 20.0, cy = y + gh / 2.0;
        circle(cx, cy, 11.0, 0.25);
        circle(cx, cy, 5.5, 0.25);
        fillRect(cx - 14.0, cy - 0.12, cx + 14.0, cy + 0.12, cBlack);
        fillRect(cx - 0.12, cy - 12.5, cx + 0.12, cy + 12.5, cBlack);
        txt(fSmall, cGray, cx - 20.0, y + gh + 0.8, cx + 20.0, L"Alignment", DT_CENTER);
        y += gh + 6.5;
    }

    // text samples
    txt(fKey, cGray, mL, y, mR, L"Text samples");
    y += 4.0;
    {
        const double sizes[] = {6, 8, 10, 14};
        for (double pt : sizes) {
            HFONT f = mk(pt, FW_NORMAL, L"Segoe UI");
            txt(f, cBlack, mL, y, mR - 18.0, L"The quick brown fox jumps over the lazy dog  0123456789");
            wchar_t lb[16];
            swprintf_s(lb, L"%d pt", static_cast<int>(pt));
            txt(fSmall, cGray, mR - 16.0, y + 0.4, mR, lb, DT_RIGHT);
            y += pt * 0.3528 * 1.35;
        }
        txt(fMono, cBlack, mL, y + 0.5, mR, L"ABCDEFGHIJKLMNOPQRSTUVWXYZ abcdefghijklmnopqrstuvwxyz 0123456789 !@#$%&*()[]{}<>?/");
        y += 5.0;
    }

    // ---- footer (anchored near the bottom of the page) ----
    {
        const double fy = std::max(y + 3.0, pageHmm - 17.0);
        fillRect(mL, fy, mR, fy + 0.5, cBlack);
        txt(fBold, cBlack, mL, fy + 2.2, mR,
            std::wstring(L"Author: ") + APP_AUTHOR + L"   \u2022   BrotherBridge v" + APP_VERSION, DT_CENTER);
        txt(fSmall, cGray, mL, fy + 7.0, mR,
            std::wstring(L"Android host: ") + GITHUB_ANDROID_URL + L"   \u2022   PC client: " + GITHUB_DESKTOP_URL, DT_CENTER);
        txt(fSmall, cGray, mL, fy + 10.2, mR,
            L"Generated " + stamp + L"   \u2022   Page 1 of 1", DT_CENTER);
    }

    const int endPageRc = EndPage(dc);
    const int endDocRc = (endPageRc > 0) ? EndDoc(dc) : (AbortDoc(dc), -1);
    for (HFONT f : fonts) DeleteObject(f);
    DeleteDC(dc);

    if (endPageRc <= 0 || endDocRc <= 0) {
        res.message = L"Windows could not spool the test page to \"" + d.queue.name + L"\".";
        return res;
    }

    // ---- watch the spooler job so the user learns whether it reached the printer ----
    bool delivered = false;
    std::wstring problem;
    HANDLE hPrn = nullptr;
    if (OpenPrinterW(const_cast<LPWSTR>(d.queue.name.c_str()), &hPrn, nullptr) && hPrn) {
        for (int i = 0; i < 50; ++i) {
            DWORD need = 0;
            GetJobW(hPrn, static_cast<DWORD>(jobId), 1, nullptr, 0, &need);
            if (need == 0) { delivered = true; break; }          // job left the queue
            std::vector<BYTE> jb(need);
            if (!GetJobW(hPrn, static_cast<DWORD>(jobId), 1, jb.data(), need, &need)) { delivered = true; break; }
            const auto* ji = reinterpret_cast<const JOB_INFO_1W*>(jb.data());
            if (ji->Status & (JOB_STATUS_PRINTED | JOB_STATUS_COMPLETE)) { delivered = true; break; }
            if (ji->Status & JOB_STATUS_PAPEROUT)          { problem = L"the printer is out of paper"; break; }
            if (ji->Status & JOB_STATUS_OFFLINE)           { problem = L"the printer is offline"; break; }
            if (ji->Status & JOB_STATUS_USER_INTERVENTION) { problem = L"the printer needs attention"; break; }
            if (ji->Status & JOB_STATUS_ERROR)             { problem = L"the print job reported an error"; break; }
            Sleep(500);
        }
        ClosePrinter(hPrn);
    }

    if (delivered) {
        res.level = 1;
        res.message = L"Test page sent to \"" + d.queue.name + L"\" and delivered to the printer.";
    } else if (!problem.empty()) {
        res.level = 2;
        res.message = L"The test page is in the Windows queue \"" + d.queue.name + L"\", but " + problem +
                      L". Fix this and it will print (or cancel it in Devices and Printers).";
    } else {
        res.level = 2;
        res.message = L"The test page was queued on \"" + d.queue.name +
                      L"\" but is still waiting after 25 seconds. Check that the printer is on, connected by USB to the host and has paper.";
    }
    return res;
}

// Finds the queue (offering to attach first), then prints on a worker thread.
static void startTestPagePrint(bool offerAttach) {
    // Step 1: verify the printer is correctly attached to Windows
    PrintQueueInfo q = findBrotherBridgeQueue(g_hostIp);
    if (!q.found) {
        std::wstring why;
        if (q.nameFound) {
            why = L"A printer named \"" + q.name + L"\" exists in Windows, but it is attached to a different host:\n" +
                  q.port + L"\n\nThe connected host is " + g_hostIp + L":" + g_hostPort + L".";
        } else {
            why = L"No printer named \"BrotherBridge\" was found in the Windows printers list.";
        }
        appendLogLine(L"WARN: Test page - printer not correctly attached. " +
                      (q.nameFound ? (L"\"" + q.name + L"\" uses port " + q.port + L", expected host " + g_hostIp)
                                   : std::wstring(L"No \"BrotherBridge\" queue in Windows.")));

        if (!offerAttach) {
            MessageBoxW(g_hMain,
                (why + L"\n\nAttaching did not fix this. Open the log (bottom right) for details.").c_str(),
                L"Test Page", MB_OK | MB_ICONERROR);
            return;
        }
        int ans = MessageBoxW(g_hMain,
            (why + L"\n\nAttach the printer to Windows now (needs administrator approval) and print the test page afterwards?").c_str(),
            L"Test Page - printer not attached", MB_YESNO | MB_ICONQUESTION);
        if (ans != IDYES) return;
        if (!isPcConnectedToNetwork()) {
            showNoNetworkError(true);
            return;
        }
        g_testPageAfterAttach = true;
        g_attachRunning = true;
        runCliAsync(L"attach " + g_hostIp + L" --port " + g_hostPort, L"Attaching printer to Windows...", CliMode::Standard);
        if (!g_busy.load()) { g_attachRunning = false; g_testPageAfterAttach = false; }   // could not start
        return;
    }
    appendLogLine(L"Test page: Windows printer \"" + q.name + L"\" verified (port " + q.port + L" matches host " + g_hostIp + L").");

    // Step 2: print on exactly that verified queue
    TestPageData d;
    d.queue = q;
    d.hostIp = g_hostIp;
    d.hostPort = g_hostPort;
    d.model = displayModelName();
    d.t = g_telemetry;
    d.osName = windowsVersionString();
    {
        wchar_t buf[256] = {};
        DWORD n = static_cast<DWORD>(std::size(buf));
        if (GetComputerNameW(buf, &n)) d.computer = buf;
        n = static_cast<DWORD>(std::size(buf));
        buf[0] = 0;
        if (GetUserNameW(buf, &n)) d.user = buf;
    }

    if (g_busy.exchange(true)) return;
    g_activeCliMode = CliMode::Standard;
    g_statusText = L"Printing test page...";
    g_connState = ConnState::Working;
    setWorkingState(true);
    appendLogLine(L"Test page: printing to Windows queue \"" + q.name + L"\" (" + q.port + L")...");

    HWND hwnd = g_hMain;
    std::thread([d, hwnd]() {
        TestPageResult r = printTestPageToQueue(d);
        auto* msg = new std::wstring(r.message);
        if (!PostMessageW(hwnd, WM_APP_TESTPAGE, static_cast<WPARAM>(r.level), reinterpret_cast<LPARAM>(msg))) {
            delete msg;
        }
    }).detach();
}

static void handleTestPageClick() {
    if (!g_isConnected || g_hostIp.empty()) {
        MessageBoxW(g_hMain, L"Please connect to a printer first.", L"Test Page", MB_OK | MB_ICONWARNING);
        return;
    }
    startTestPagePrint(true);
}

static void triggerTelemetryRefresh(bool silent = false) {
    g_silentCheck = silent;
    std::wstring args = L"status";
    if (!g_hostIp.empty()) args += L" " + g_hostIp;
    args += L" --port " + g_hostPort + L" --json";
    runCliAsync(args, L"Fetching printer health & model info...", CliMode::Telemetry);
}

static void startNetworkDiscovery(bool silent) {
    if (g_busy.load()) return;

    // Instantly detect whether PC is connected to any active network
    if (!isPcConnectedToNetwork()) {
        showNoNetworkError(true);
        return;
    }

    if (g_busy.exchange(true)) return;
    g_networkOffline = false;
    g_netScanning = true;
    g_connecting = false;
    g_silentCheck = silent;
    g_activeCliMode = CliMode::Discover;
    g_statusText = L"Scanning local network...";
    g_connState = ConnState::Working;

    startScanAnimTimer();
    relayoutWindow();
    setWorkingState(true);

    int port = parsePortSafe(g_hostPort);
    std::string extraIp = wideToUtf8(!g_hostIp.empty() ? g_hostIp : g_cachedIpHint);
    appendLogLine(L"Scanning local network for BrotherBridge devices on port " + std::to_wstring(port) + L"...");

    HWND hwnd = g_hMain;
    std::thread([hwnd, port, extraIp, silent]() {
        auto printers = scanLocalNetworkPrinters(port, extraIp);
        auto* res = new NetDiscoveryResult{std::move(printers), silent, port};
        PostMessageW(hwnd, WM_APP_NET_DISCOVERY, 0, reinterpret_cast<LPARAM>(res));
    }).detach();
}

static void connectToPrinter(const DiscoveredPrinter& p, bool silent = false) {
    if (!isPcConnectedToNetwork()) {
        showNoNetworkError(true);
        return;
    }

    g_networkOffline = false;
    g_userDisconnected = false;
    g_connecting = true;
    g_connectingName = discoveredDisplayName(p);
    g_hostIp = p.ip;
    g_hostPort = std::to_wstring(p.port);
    g_cachedIpHint = p.ip;
    saveCachedIp(g_hostIp);

    // Populate model name immediately while full telemetry loads from bb-cli.exe
    g_telemetry = DeviceTelemetry{};
    g_telemetry.ip = p.ip;
    g_telemetry.port = p.port;
    g_telemetry.model = p.model;
    g_telemetry.printerName = p.printerName;
    g_telemetry.usbConnected = p.usbConnected;
    g_telemetry.busyState = p.busyState;

    appendLogLine(L"Connecting to " + g_connectingName + L" (" + p.ip + L":" + std::to_wstring(p.port) + L")...");
    if (!g_isConnected) {
        startScanAnimTimer();
    }
    relayoutWindow();
    triggerTelemetryRefresh(silent);
}

static void disconnectActivePrinter() {
    if (g_busy.load()) return;
    stopScanAnimTimer();
    std::wstring prev = g_hostIp.empty() ? L"" : (g_hostIp + L":" + g_hostPort);
    g_isConnected = false;
    g_connecting = false;
    g_userDisconnected = true;
    g_hostIp.clear();
    g_telemetry = DeviceTelemetry{};
    syncWindowsAttachState();   // not connected -> attachment status unknown, button label reset
    g_connState = ConnState::Offline;
    g_statusText = L"Disconnected";
    g_view = ActiveView::Printer;
    g_lastTabView = ActiveView::Printer;
    clearCachedIp();

    if (!prev.empty()) {
        appendLogLine(L"Disconnected from " + prev + L".");
    } else {
        appendLogLine(L"Disconnected.");
    }

    relayoutWindow();
    updateMenuStates();
    InvalidateRect(g_hMain, nullptr, FALSE);
}

static void runCancelAsync() {
    fs::path cli = getCliPath();
    if (!fs::exists(cli) || g_activeJobId.empty()) return;

    std::wstring args = L"cancel ";
    if (!g_hostIp.empty()) args += g_hostIp + L" ";
    args += g_activeJobId + L" --port " + g_hostPort;
    std::wstring cmdLine = L"\"" + cli.wstring() + L"\" " + args;
    appendLogLine(L"$ bb-cli.exe " + args);

    EnableWindow(g_hCancel, FALSE);
    g_statusText = L"Canceling scan...";
    g_scanProgLabel = L"Canceling scan...";
    InvalidateRect(g_hMain, nullptr, FALSE);

    HWND hwnd = g_hMain;
    std::thread([hwnd, cmdLine]() {
        STARTUPINFOW si{};
        si.cb = sizeof(si);
        si.dwFlags = STARTF_USESHOWWINDOW;
        si.wShowWindow = SW_HIDE;
        PROCESS_INFORMATION pi{};
        std::vector<wchar_t> mutableCmd(cmdLine.begin(), cmdLine.end());
        mutableCmd.push_back(L'\0');
        if (CreateProcessW(nullptr, mutableCmd.data(), nullptr, nullptr, FALSE,
            CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) {
            WaitForSingleObject(pi.hProcess, 15000);
            CloseHandle(pi.hProcess);
            CloseHandle(pi.hThread);
        }
        PostMessageW(hwnd, WM_APP_LOG, 0,
            reinterpret_cast<LPARAM>(new std::wstring(L"Cancel request sent.")));
    }).detach();
}

static bool browseForFolder(HWND owner, std::wstring& outPath) {
    IFileOpenDialog* dlg = nullptr;
    if (FAILED(CoCreateInstance(CLSID_FileOpenDialog, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&dlg)))) {
        return false;
    }
    DWORD opts = 0;
    dlg->GetOptions(&opts);
    dlg->SetOptions(opts | FOS_PICKFOLDERS | FOS_FORCEFILESYSTEM);
    bool picked = false;
    if (SUCCEEDED(dlg->Show(owner))) {
        IShellItem* item = nullptr;
        if (SUCCEEDED(dlg->GetResult(&item))) {
            PWSTR p = nullptr;
            if (SUCCEEDED(item->GetDisplayName(SIGDN_FILESYSPATH, &p)) && p) {
                outPath = p;
                CoTaskMemFree(p);
                picked = true;
            }
            item->Release();
        }
    }
    dlg->Release();
    return picked;
}

static void triggerScan() {
    // Hard guard: never allow scanning unless connected to a device and PC has network
    if (!g_isConnected || g_hostIp.empty()) {
        g_statusText = L"Connect to a device before scanning";
        appendLogLine(L"ERROR: Scanning is not allowed until connected to a device.");
        InvalidateRect(g_hMain, nullptr, FALSE);
        MessageBoxW(
            g_hMain,
            L"No device is connected.\n\nPlease connect to a BrotherBridge device before scanning.",
            L"Device Not Connected",
            MB_OK | MB_ICONWARNING);
        return;
    }
    if (!isPcConnectedToNetwork()) {
        showNoNetworkError(true);
        return;
    }

    std::wstring args = L"scan";
    args += L" " + g_hostIp;
    args += L" --port " + g_hostPort;
    args += L" --source " + getComboText(g_hSource);
    args += L" --color " + getComboText(g_hColor);
    args += L" --dpi " + getComboText(g_hDpi);
    args += L" --size " + getComboText(g_hSize);
    args += L" --brightness " + std::to_wstring(g_brightness);
    args += L" --contrast " + std::to_wstring(g_contrast);
    if (!g_saveDir.empty()) args += L" --out \"" + g_saveDir + L"\"";
    if (g_openAfterScan) args += L" --open";
    runCliAsync(args, L"Scanning...", CliMode::Scan);
}

// --- Custom Vector & Gauge Drawing ---

static void drawPrinterIcon(HDC hdc, int x, int y) {
    HBRUSH brBody = CreateSolidBrush(RGB(118, 128, 142));
    HBRUSH brPaper = CreateSolidBrush(CLR_WHITE);
    HBRUSH brTop = CreateSolidBrush(RGB(168, 178, 190));
    HPEN penOutline = CreatePen(PS_SOLID, 1, RGB(100, 110, 124));
    HPEN penNull = static_cast<HPEN>(GetStockObject(NULL_PEN));

    HGDIOBJ oldBr = SelectObject(hdc, brTop);
    HGDIOBJ oldPen = SelectObject(hdc, penOutline);

    Rectangle(hdc, S(x + 8), S(y + 1), S(x + 30), S(y + 11));

    SelectObject(hdc, brBody);
    RoundRect(hdc, S(x + 1), S(y + 9), S(x + 37), S(y + 26), S(5), S(5));

    SelectObject(hdc, brPaper);
    Rectangle(hdc, S(x + 9), S(y + 19), S(x + 29), S(y + 33));

    HPEN penLine = CreatePen(PS_SOLID, 1, RGB(180, 190, 202));
    SelectObject(hdc, penLine);
    MoveToEx(hdc, S(x + 13), S(y + 24), nullptr); LineTo(hdc, S(x + 25), S(y + 24));
    MoveToEx(hdc, S(x + 13), S(y + 28), nullptr); LineTo(hdc, S(x + 22), S(y + 28));

    bool ledGreen = (g_connState == ConnState::Online) &&
                    (!g_telemetry.valid || g_telemetry.usbConnected.value_or(true));
    HBRUSH brLed = CreateSolidBrush(ledGreen ? CLR_ONLINE : RGB(203, 213, 225));
    SelectObject(hdc, brLed);
    SelectObject(hdc, penNull);
    Ellipse(hdc, S(x + 29), S(y + 13), S(x + 33), S(y + 17));

    SelectObject(hdc, oldBr);
    SelectObject(hdc, oldPen);
    DeleteObject(brBody);
    DeleteObject(brPaper);
    DeleteObject(brTop);
    DeleteObject(brLed);
    DeleteObject(penOutline);
    DeleteObject(penLine);
}

static void drawRefreshIconButton(HDC hdc, const RECT& rc, bool disabled, bool pressed) {
    FillRect(hdc, &rc, g_brWhite);

    if (pressed) {
        HBRUSH bgBr = CreateSolidBrush(RGB(226, 232, 240));
        HPEN bgPen = CreatePen(PS_SOLID, 1, CLR_BORDER);
        HGDIOBJ ob = SelectObject(hdc, bgBr);
        HGDIOBJ op = SelectObject(hdc, bgPen);
        RoundRect(hdc, rc.left, rc.top, rc.right, rc.bottom, S(6), S(6));
        SelectObject(hdc, ob);
        SelectObject(hdc, op);
        DeleteObject(bgBr);
        DeleteObject(bgPen);
    } else if (!disabled) {
        HBRUSH bgBr = CreateSolidBrush(RGB(246, 249, 252));
        HPEN bgPen = CreatePen(PS_SOLID, 1, RGB(222, 228, 236));
        HGDIOBJ ob = SelectObject(hdc, bgBr);
        HGDIOBJ op = SelectObject(hdc, bgPen);
        RoundRect(hdc, rc.left, rc.top, rc.right, rc.bottom, S(6), S(6));
        SelectObject(hdc, ob);
        SelectObject(hdc, op);
        DeleteObject(bgBr);
        DeleteObject(bgPen);
    }

    int cx = (rc.left + rc.right) / 2;
    int cy = (rc.top + rc.bottom) / 2;
    int r = std::max(4, S(5));

    COLORREF iconClr = disabled ? RGB(160, 174, 192) : (pressed ? CLR_TEAL_DARK : CLR_TEAL);
    LOGBRUSH lb{BS_SOLID, iconClr, 0};
    DWORD penW = static_cast<DWORD>(std::max(1, S(2)));
    HPEN arcPen = ExtCreatePen(PS_GEOMETRIC | PS_SOLID | PS_ENDCAP_ROUND | PS_JOIN_ROUND, penW, &lb, 0, nullptr);
    HGDIOBJ oldPen = SelectObject(hdc, arcPen);

    // Draw ~285-degree arc counter-clockwise from ~1:30 to ~4:00 (leaves gap on right)
    Arc(hdc, cx - r, cy - r, cx + r, cy + r,
        cx + S(4), cy - S(4),
        cx + S(5), cy + S(3));

    // Crisp filled clockwise arrowhead at upper-right (1:30)
    HBRUSH arrowBr = CreateSolidBrush(iconClr);
    HPEN nullPen = static_cast<HPEN>(GetStockObject(NULL_PEN));
    HGDIOBJ oldBr = SelectObject(hdc, arrowBr);
    SelectObject(hdc, nullPen);
    POINT tri[3] = {
        { cx + S(6), cy - S(1) },
        { cx + S(5), cy - S(6) },
        { cx + S(1), cy - S(2) }
    };
    Polygon(hdc, tri, 3);

    SelectObject(hdc, oldBr);
    SelectObject(hdc, oldPen);
    DeleteObject(arrowBr);
    DeleteObject(arcPen);
}

static void drawRoundedBar(HDC hdc, int x, int y, int w, int h, int percent, COLORREF fillClr) {
    HPEN nullPen = static_cast<HPEN>(GetStockObject(NULL_PEN));
    HBRUSH trackBr = CreateSolidBrush(CLR_TRACK);
    HGDIOBJ oldPen = SelectObject(hdc, nullPen);
    HGDIOBJ oldBr = SelectObject(hdc, trackBr);

    RoundRect(hdc, S(x), S(y), S(x + w), S(y + h), S(h), S(h));

    int clamped = std::clamp(percent, 0, 100);
    if (clamped > 0) {
        int fillW = std::max(h, (w * clamped) / 100);
        if (fillW > w) fillW = w;
        HBRUSH fillBr = CreateSolidBrush(fillClr);
        SelectObject(hdc, fillBr);
        RoundRect(hdc, S(x), S(y), S(x + fillW), S(y + h), S(h), S(h));
        SelectObject(hdc, trackBr);
        DeleteObject(fillBr);
    }

    SelectObject(hdc, oldBr);
    SelectObject(hdc, oldPen);
    DeleteObject(trackBr);
}

static COLORREF supplyColor(const std::wstring& status, std::optional<int> pct) {
    if (status == L"EMPTY" || status == L"REPLACE" || status == L"ERROR") return CLR_ERROR;
    if (status == L"LOW") return CLR_AMBER;
    if (pct.has_value()) {
        if (*pct <= 15) return CLR_ERROR;
        if (*pct <= 30) return CLR_AMBER;
        return CLR_ONLINE;
    }
    if (status == L"OK") return CLR_ONLINE;
    return CLR_MUTED;
}

static void drawCapabilityBadge(HDC hdc, int x, int y, int w, int h, const wchar_t* text, std::optional<bool> supported) {
    bool on = supported.value_or(false);
    COLORREF bg = on ? CLR_TEAL_SOFT : CLR_BADGE_OFF;
    COLORREF bdr = on ? CLR_TEAL_BDR : CLR_BORDER;
    COLORREF fg = on ? CLR_TEAL_DARK : CLR_MUTED;

    HBRUSH br = CreateSolidBrush(bg);
    HPEN pen = CreatePen(PS_SOLID, 1, bdr);
    HGDIOBJ oldBr = SelectObject(hdc, br);
    HGDIOBJ oldPen = SelectObject(hdc, pen);
    RoundRect(hdc, S(x), S(y), S(x + w), S(y + h), S(10), S(10));
    SelectObject(hdc, oldBr);
    SelectObject(hdc, oldPen);
    DeleteObject(br);
    DeleteObject(pen);

    SetTextColor(hdc, fg);
    HGDIOBJ oldF = SelectObject(hdc, on ? g_fBold : g_fSmall);
    RECT rc{S(x), S(y), S(x + w), S(y + h)};
    DrawTextW(hdc, text, -1, &rc, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);
    SelectObject(hdc, oldF);
}

static void drawHLine(HDC hdc, int x1, int x2, int y, COLORREF clr) {
    HPEN pen = CreatePen(PS_SOLID, 1, clr);
    HGDIOBJ old = SelectObject(hdc, pen);
    MoveToEx(hdc, S(x1), S(y), nullptr);
    LineTo(hdc, S(x2), S(y));
    SelectObject(hdc, old);
    DeleteObject(pen);
}

static COLORREF lerpColor(COLORREF a, COLORREF b, double t) {
    t = std::clamp(t, 0.0, 1.0);
    int r  = static_cast<int>(GetRValue(a) + (GetRValue(b) - GetRValue(a)) * t);
    int g  = static_cast<int>(GetGValue(a) + (GetGValue(b) - GetGValue(a)) * t);
    int bl = static_cast<int>(GetBValue(a) + (GetBValue(b) - GetBValue(a)) * t);
    return RGB(std::clamp(r, 0, 255), std::clamp(g, 0, 255), std::clamp(bl, 0, 255));
}

static void drawScanningAnimationCard(HDC hdc, const std::wstring& title, const std::wstring& subtitle) {
    // Borderless scanning animation directly on the clean white workspace
    const int cx = S(280);
    const int cy = S(78);

    // Expanding sonar pulse rings fading smoothly into white canvas
    HGDIOBJ prevBr = SelectObject(hdc, GetStockObject(NULL_BRUSH));
    double p0 = std::fmod(g_animTick * 0.018, 1.0);
    double phases[2] = { p0, std::fmod(p0 + 0.5, 1.0) };
    for (double p : phases) {
        int r = S(12) + static_cast<int>(p * S(30));
        COLORREF ringClr = lerpColor(CLR_TEAL, CLR_WHITE, p * p);
        HPEN pPen = CreatePen(PS_SOLID, std::max(1, S(2)), ringClr);
        HGDIOBJ pp = SelectObject(hdc, pPen);
        Ellipse(hdc, cx - r, cy - r, cx + r, cy + r);
        SelectObject(hdc, pp);
        DeleteObject(pPen);
    }

    // Subtle static radar guide ring
    int guideR = S(24);
    HPEN guidePen = CreatePen(PS_SOLID, 1, CLR_TEAL_BDR);
    HGDIOBJ gp = SelectObject(hdc, guidePen);
    Ellipse(hdc, cx - guideR, cy - guideR, cx + guideR, cy + guideR);
    SelectObject(hdc, gp);
    DeleteObject(guidePen);

    // Smoothly rotating teal scanner arc
    double angle = g_animTick * 0.11;
    double span = 1.35;
    int xStart = cx + static_cast<int>(std::cos(angle) * S(48));
    int yStart = cy - static_cast<int>(std::sin(angle) * S(48));
    int xEnd   = cx + static_cast<int>(std::cos(angle + span) * S(48));
    int yEnd   = cy - static_cast<int>(std::sin(angle + span) * S(48));

    LOGBRUSH lb{BS_SOLID, CLR_TEAL, 0};
    HPEN arcPen = ExtCreatePen(PS_GEOMETRIC | PS_SOLID | PS_ENDCAP_ROUND,
        static_cast<DWORD>(std::max(2, S(3))), &lb, 0, nullptr);
    HGDIOBJ ap = SelectObject(hdc, arcPen);
    Arc(hdc, cx - guideR, cy - guideR, cx + guideR, cy + guideR, xStart, yStart, xEnd, yEnd);
    SelectObject(hdc, ap);
    DeleteObject(arcPen);

    // Center teal hub circle + inner dot
    int hubR = S(11);
    HBRUSH hubBr = CreateSolidBrush(CLR_TEAL_SOFT);
    HPEN hubPen = CreatePen(PS_SOLID, 1, CLR_TEAL);
    SelectObject(hdc, hubBr);
    HGDIOBJ hp = SelectObject(hdc, hubPen);
    Ellipse(hdc, cx - hubR, cy - hubR, cx + hubR, cy + hubR);
    SelectObject(hdc, hp);
    DeleteObject(hubPen);
    DeleteObject(hubBr);

    int dotR = S(4);
    HBRUSH dotBr = CreateSolidBrush(CLR_TEAL);
    SelectObject(hdc, dotBr);
    HGDIOBJ np = SelectObject(hdc, GetStockObject(NULL_PEN));
    Ellipse(hdc, cx - dotR, cy - dotR, cx + dotR, cy + dotR);
    SelectObject(hdc, np);
    SelectObject(hdc, prevBr);
    DeleteObject(dotBr);

    // Scanning title & subtitle
    HGDIOBJ oldF = SelectObject(hdc, g_fBold);
    SetTextColor(hdc, CLR_TEXT);
    RECT tRc{S(32), S(128), S(528), S(150)};
    DrawTextW(hdc, title.c_str(), -1, &tRc, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);

    SelectObject(hdc, g_fSmall);
    SetTextColor(hdc, CLR_MUTED);
    RECT sRc{S(32), S(150), S(528), S(168)};
    DrawTextW(hdc, subtitle.c_str(), -1, &sRc, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
    SelectObject(hdc, oldF);

    // Smooth gliding indeterminate pill bar
    const int barX = 150, barY = 182, barW = 260, barH = 7, pillW = 72;
    HBRUSH trackBr = CreateSolidBrush(CLR_TRACK);
    HBRUSH pillBr  = CreateSolidBrush(CLR_TEAL);
    HGDIOBJ tb = SelectObject(hdc, trackBr);
    HGDIOBJ tp = SelectObject(hdc, GetStockObject(NULL_PEN));
    RoundRect(hdc, S(barX), S(barY), S(barX + barW), S(barY + barH), S(barH), S(barH));

    double u = 0.5 - 0.5 * std::cos(g_animTick * 0.085);
    int pillX = barX + static_cast<int>(u * (barW - pillW));
    SelectObject(hdc, pillBr);
    RoundRect(hdc, S(pillX), S(barY), S(pillX + pillW), S(barY + barH), S(barH), S(barH));

    SelectObject(hdc, tb);
    SelectObject(hdc, tp);
    DeleteObject(trackBr);
    DeleteObject(pillBr);
}

static void drawOwnerButton(const DRAWITEMSTRUCT* dis) {
    HDC hdc = dis->hDC;
    RECT rc = dis->rcItem;
    int id = static_cast<int>(dis->CtlID);
    bool disabled = (dis->itemState & ODS_DISABLED) != 0;
    bool pressed = (dis->itemState & ODS_SELECTED) != 0;
    std::wstring text = getControlText(dis->hwndItem);

    // Custom vector refresh icon right next to device model
    if (id == IDC_BTN_REFRESH_PRN) {
        drawRefreshIconButton(hdc, rc, disabled, pressed);
        return;
    }

    // Bottom-bar "Show log / Hide log" toggle on status strip
    if (id == IDC_BTN_LOG_TOGGLE) {
        FillRect(hdc, &rc, g_brStrip);
        SetBkMode(hdc, TRANSPARENT);
        SetTextColor(hdc, (g_logAlert && !g_showLog) ? CLR_ERROR : (pressed ? CLR_TEAL_DARK : CLR_TEAL));
        HGDIOBJ oldF = SelectObject(hdc, g_fBold);
        RECT tr = rc;
        tr.right -= S(2);
        DrawTextW(hdc, text.c_str(), -1, &tr, DT_RIGHT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);
        SelectObject(hdc, oldF);
        return;
    }

    // Per-row Connect button inside discovered device row
    bool isRowConn = (id >= IDC_BTN_ROW_CONN_0 && id < IDC_BTN_ROW_CONN_0 + MAX_VISIBLE_ROWS);
    if (isRowConn) {
        HBRUSH rowBg = CreateSolidBrush(CLR_ITEM_BG);
        FillRect(hdc, &rc, rowBg);
        DeleteObject(rowBg);

        COLORREF bg, border, fg;
        HFONT font = g_fBold;
        if (disabled) {
            bg = RGB(241, 245, 249);
            border = CLR_BORDER;
            fg = RGB(148, 163, 184);
            font = g_fBody;
        } else {
            bg = pressed ? CLR_TEAL_DARK : CLR_TEAL;
            border = bg;
            fg = CLR_WHITE;
        }

        HBRUSH br = CreateSolidBrush(bg);
        HPEN pen = CreatePen(PS_SOLID, 1, border);
        HGDIOBJ oldBr = SelectObject(hdc, br);
        HGDIOBJ oldPen = SelectObject(hdc, pen);
        RoundRect(hdc, rc.left, rc.top, rc.right, rc.bottom, S(6), S(6));
        SelectObject(hdc, oldBr);
        SelectObject(hdc, oldPen);
        DeleteObject(br);
        DeleteObject(pen);

        SetBkMode(hdc, TRANSPARENT);
        SetTextColor(hdc, fg);
        HGDIOBJ oldF = SelectObject(hdc, font);
        DrawTextW(hdc, text.c_str(), -1, &rc, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);
        SelectObject(hdc, oldF);
        return;
    }

    FillRect(hdc, &rc, g_brWhite);

    if (id == IDC_BTN_ADV_TOGGLE) {
        SetBkMode(hdc, TRANSPARENT);
        SetTextColor(hdc, pressed ? CLR_TEAL_DARK : CLR_TEAL);
        HGDIOBJ oldF = SelectObject(hdc, g_fBold);
        DrawTextW(hdc, text.c_str(), -1, &rc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);
        SelectObject(hdc, oldF);
        return;
    }

    COLORREF bg = CLR_WHITE;
    COLORREF border = RGB(196, 204, 216);
    COLORREF fg = CLR_TEXT;
    HFONT font = g_fBody;

    if (id == IDC_BTN_ATTACH || id == IDC_BTN_SCAN || id == IDC_BTN_CFG_SAVE) {
        bg = disabled ? RGB(148, 163, 184) : (pressed ? CLR_TEAL_DARK : CLR_TEAL);
        border = bg;
        fg = CLR_WHITE;
        font = g_fBold;
    } else if (id == IDC_BTN_RESCAN) {
        bool emphasize = g_networkOffline || g_discoveredPrinters.empty();
        if (disabled) {
            bg = RGB(241, 245, 249);
            border = CLR_BORDER;
            fg = RGB(148, 163, 184);
        } else if (emphasize) {
            bg = pressed ? CLR_TEAL_DARK : CLR_TEAL;
            border = bg;
            fg = CLR_WHITE;
            font = g_fBold;
        } else {
            bg = pressed ? RGB(236, 240, 245) : CLR_WHITE;
            border = RGB(196, 204, 216);
            fg = CLR_TEXT;
            font = g_fBold;
        }
    } else if (id == IDC_BTN_TEST_PAGE) {
        bg = disabled ? RGB(244, 246, 249) : (pressed ? RGB(204, 236, 232) : CLR_TEAL_SOFT);
        border = disabled ? CLR_BORDER : CLR_TEAL_BDR;
        fg = disabled ? RGB(148, 163, 184) : CLR_TEAL_DARK;
        font = g_fBold;
    } else if (id == IDC_BTN_CANCEL) {
        bg = disabled ? RGB(244, 246, 249) : (pressed ? CLR_DANGER_D : CLR_ERROR);
        border = disabled ? CLR_BORDER : bg;
        fg = disabled ? RGB(148, 163, 184) : CLR_WHITE;
        font = disabled ? g_fBody : g_fBold;
    } else if (id == IDC_BTN_LOG_COPY || id == IDC_BTN_LOG_CLEAR || id == IDC_BTN_RESET_ADV ||
               id == IDC_BTN_LIST_UP || id == IDC_BTN_LIST_DOWN) {
        bg = disabled ? RGB(248, 250, 252) : (pressed ? RGB(236, 240, 245) : RGB(248, 250, 252));
        border = CLR_BORDER;
        fg = disabled ? RGB(180, 190, 204) : CLR_MUTED;
        font = g_fSmall;
    } else {
        bg = disabled ? RGB(248, 250, 252) : (pressed ? RGB(236, 240, 245) : CLR_WHITE);
        border = disabled ? RGB(226, 232, 240) : RGB(196, 204, 216);
        fg = disabled ? RGB(148, 163, 184) : CLR_TEXT;
    }

    HBRUSH br = CreateSolidBrush(bg);
    HPEN pen = CreatePen(PS_SOLID, 1, border);
    HGDIOBJ oldBr = SelectObject(hdc, br);
    HGDIOBJ oldPen = SelectObject(hdc, pen);
    RoundRect(hdc, rc.left, rc.top, rc.right, rc.bottom, S(6), S(6));
    SelectObject(hdc, oldBr);
    SelectObject(hdc, oldPen);
    DeleteObject(br);
    DeleteObject(pen);

    SetBkMode(hdc, TRANSPARENT);
    SetTextColor(hdc, fg);
    HGDIOBJ oldF = SelectObject(hdc, font);
    DrawTextW(hdc, text.c_str(), -1, &rc, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);
    SelectObject(hdc, oldF);
}

static RECT getTabRect(int idx) {
    if (idx == 0) return RECT{S(14),  S(6), S(96),  S(36)};
    if (idx == 1) return RECT{S(96),  S(6), S(182), S(36)};
    return               RECT{S(182), S(6), S(296), S(36)};
}

// Menu Bar — includes Disconnect Printer under Tools, zero duplicates with main UI
static HMENU buildMainMenu() {
    HMENU hMenu = CreateMenu();

    HMENU hFile = CreatePopupMenu();
    AppendMenuW(hFile, MF_STRING, IDM_FILE_OPEN_DIR, L"&Open Scans Folder\tCtrl+O");
    AppendMenuW(hFile, MF_STRING, IDM_FILE_SET_DIR,  L"Change &Save Folder...");
    AppendMenuW(hFile, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(hFile, MF_STRING, IDM_FILE_EXIT,     L"E&xit\tAlt+F4");

    HMENU hTools = CreatePopupMenu();
    AppendMenuW(hTools, MF_STRING, IDM_TOOLS_DISCONNECT, L"&Disconnect Printer");
    AppendMenuW(hTools, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(hTools, MF_STRING, IDM_TOOLS_PENDING,    L"Check &Pending Vault");
    AppendMenuW(hTools, MF_STRING, IDM_TOOLS_RECOVER,    L"&Recover Vault Scans");
    AppendMenuW(hTools, MF_STRING, IDM_TOOLS_EDIT_CONN,  L"&Edit IP && Port...");
    AppendMenuW(hTools, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(hTools, MF_STRING, IDM_TOOLS_WEBUI,      L"Open Host &Web UI");

    HMENU hHelp = CreatePopupMenu();
    AppendMenuW(hHelp, MF_STRING, IDM_HELP_ABOUT, L"&About && Shortcuts");

    AppendMenuW(hMenu, MF_POPUP, reinterpret_cast<UINT_PTR>(hFile),  L"&File");
    AppendMenuW(hMenu, MF_POPUP, reinterpret_cast<UINT_PTR>(hTools), L"&Tools");
    AppendMenuW(hMenu, MF_POPUP, reinterpret_cast<UINT_PTR>(hHelp),  L"&Help");
    return hMenu;
}

static void addComboItems(HWND h, const std::vector<const wchar_t*>& items, int defaultIdx) {
    for (const wchar_t* it : items) SendMessageW(h, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(it));
    SendMessageW(h, CB_SETCURSEL, defaultIdx, 0);
}

static void addTooltip(HWND target, const wchar_t* tipText) {
    if (!g_hTooltip || !target) return;
    TOOLINFOW ti{};
    ti.cbSize = sizeof(ti);
    ti.uFlags = TTF_IDISHWND | TTF_SUBCLASS;
    ti.hwnd = g_hMain;
    ti.uId = reinterpret_cast<UINT_PTR>(target);
    ti.lpszText = const_cast<LPWSTR>(tipText);
    SendMessageW(g_hTooltip, TTM_ADDTOOLW, 0, reinterpret_cast<LPARAM>(&ti));
}

static LRESULT CALLBACK MainWndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    switch (msg) {
    case WM_CREATE: {
        g_hMain = hwnd;
        g_dpi = queryWindowDpi(hwnd);

        createFonts();

        g_brWhite = CreateSolidBrush(CLR_WHITE);
        g_brStrip = CreateSolidBrush(CLR_STRIP);
        g_brLog   = CreateSolidBrush(CLR_LOG_BG);

        g_saveDir = getKnownDir(FOLDERID_Pictures, L"Scans").wstring();

        g_hTooltip = CreateWindowExW(WS_EX_TOPMOST, TOOLTIPS_CLASSW, nullptr,
            WS_POPUP | TTS_ALWAYSTIP | TTS_NOPREFIX,
            CW_USEDEFAULT, CW_USEDEFAULT, CW_USEDEFAULT, CW_USEDEFAULT,
            hwnd, nullptr, g_hInst, nullptr);

        auto makeBtn = [&](const wchar_t* text, int x, int y, int w, int h, int id) {
            HWND c = CreateWindowW(L"BUTTON", text, WS_CHILD | WS_VISIBLE | BS_OWNERDRAW | WS_TABSTOP,
                S(x), S(y), S(w), S(h), hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), g_hInst, nullptr);
            SendMessageW(c, WM_SETFONT, reinterpret_cast<WPARAM>(g_fBody), TRUE);
            return c;
        };

        auto makeLbl = [&](const wchar_t* text, int x, int y, int w, int h, int id) {
            HWND c = CreateWindowW(L"STATIC", text, WS_CHILD | WS_VISIBLE,
                S(x), S(y), S(w), S(h), hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), g_hInst, nullptr);
            SendMessageW(c, WM_SETFONT, reinterpret_cast<WPARAM>(g_fBody), TRUE);
            return c;
        };

        // --- Discovery & Connected Printer Home Controls ---
        reloadAboutIcon();

        g_hBtnRescan = makeBtn(L"Scan Again", 218, 220, 124, 30, IDC_BTN_RESCAN);
        addTooltip(g_hBtnRescan, L"Scan local network for BrotherBridge devices (F5)");

        g_hBtnRefreshPrn = makeBtn(L"", MODEL_X + 120, MODEL_Y, REFRESH_SIZE, REFRESH_SIZE, IDC_BTN_REFRESH_PRN);
        addTooltip(g_hBtnRefreshPrn, L"Refresh connected printer status & health (F5)");

        g_hAttach = makeBtn(L"Attach to Windows", ATTACH_X, 60, ATTACH_W, 34, IDC_BTN_ATTACH);
        g_hBtnTestPage = makeBtn(L"Test Page", 416, 236, 126, 34, IDC_BTN_TEST_PAGE);
        addTooltip(g_hBtnTestPage, L"Print a test page with printer details and quality checks");

        g_hBtnListUp   = makeBtn(L"\u25B2", 492, 14, 22, 18, IDC_BTN_LIST_UP);
        g_hBtnListDown = makeBtn(L"\u25BC", 518, 14, 22, 18, IDC_BTN_LIST_DOWN);
        for (int i = 0; i < MAX_VISIBLE_ROWS; ++i) {
            int rowY = DISC_LIST_Y + i * (DISC_ROW_H + DISC_ROW_GAP);
            g_hRowConnBtns[i] = makeBtn(L"Connect", 440, rowY + 11, 92, 30, IDC_BTN_ROW_CONN_0 + i);
            ShowWindow(g_hRowConnBtns[i], SW_HIDE);
        }

        // --- Tab 1: Scanner ---
        g_hLblSource = makeLbl(L"Source", 18, 58, 52, 20, IDC_LBL_SOURCE);
        g_hSource = CreateWindowW(L"COMBOBOX", L"", WS_CHILD | WS_VISIBLE | CBS_DROPDOWNLIST | WS_TABSTOP,
            S(74), S(54), S(184), S(140), hwnd, reinterpret_cast<HMENU>(IDC_COMBO_SOURCE), g_hInst, nullptr);
        addComboItems(g_hSource, {L"FLATBED", L"ADF_SIMPLEX", L"ADF_DUPLEX"}, 0);

        g_hLblColor = makeLbl(L"Color", 282, 58, 48, 20, IDC_LBL_COLOR);
        g_hColor = CreateWindowW(L"COMBOBOX", L"", WS_CHILD | WS_VISIBLE | CBS_DROPDOWNLIST | WS_TABSTOP,
            S(334), S(54), S(208), S(140), hwnd, reinterpret_cast<HMENU>(IDC_COMBO_COLOR), g_hInst, nullptr);
        addComboItems(g_hColor, {L"COLOR", L"GRAYSCALE", L"MONOCHROME"}, 0);

        g_hLblDpi = makeLbl(L"DPI", 18, 92, 52, 20, IDC_LBL_DPI);
        g_hDpi = CreateWindowW(L"COMBOBOX", L"", WS_CHILD | WS_VISIBLE | CBS_DROPDOWNLIST | WS_TABSTOP,
            S(74), S(88), S(184), S(160), hwnd, reinterpret_cast<HMENU>(IDC_COMBO_DPI), g_hInst, nullptr);
        addComboItems(g_hDpi, {L"150", L"300", L"600", L"1200", L"2400"}, 1);

        g_hLblSize = makeLbl(L"Size", 282, 92, 48, 20, IDC_LBL_SIZE);
        g_hSize = CreateWindowW(L"COMBOBOX", L"", WS_CHILD | WS_VISIBLE | CBS_DROPDOWNLIST | WS_TABSTOP,
            S(334), S(88), S(208), S(140), hwnd, reinterpret_cast<HMENU>(IDC_COMBO_SIZE), g_hInst, nullptr);
        addComboItems(g_hSize, {L"A4", L"LETTER", L"A5", L"ID_CARD"}, 0);

        g_hBtnAdv = makeBtn(L"\u25B8 Show Advanced Options", 18, 122, 182, 22, IDC_BTN_ADV_TOGGLE);

        g_hLblBright = makeLbl(L"Brightness", 18, 160, 64, 20, IDC_LBL_BRIGHT);
        g_hBright = CreateWindowW(TRACKBAR_CLASSW, L"", WS_CHILD | TBS_HORZ | TBS_NOTICKS | WS_TABSTOP,
            S(84), S(157), S(126), S(24), hwnd, reinterpret_cast<HMENU>(IDC_SLIDER_BRIGHT), g_hInst, nullptr);
        SendMessageW(g_hBright, TBM_SETRANGE, TRUE, MAKELONG(0, 100));
        SendMessageW(g_hBright, TBM_SETPOS, TRUE, g_brightness);
        g_hBrightVal = makeLbl(L"50", 214, 160, 26, 20, IDC_LBL_BRIGHT_VAL);

        g_hLblContrast = makeLbl(L"Contrast", 256, 160, 54, 20, IDC_LBL_CONTRAST);
        g_hContrast = CreateWindowW(TRACKBAR_CLASSW, L"", WS_CHILD | TBS_HORZ | TBS_NOTICKS | WS_TABSTOP,
            S(312), S(157), S(126), S(24), hwnd, reinterpret_cast<HMENU>(IDC_SLIDER_CONTRAST), g_hInst, nullptr);
        SendMessageW(g_hContrast, TBM_SETRANGE, TRUE, MAKELONG(0, 100));
        SendMessageW(g_hContrast, TBM_SETPOS, TRUE, g_contrast);
        g_hContrastVal = makeLbl(L"50", 442, 160, 26, 20, IDC_LBL_CONTRAST_VAL);

        g_hBtnResetAdv = makeBtn(L"Reset", 484, 157, 58, 24, IDC_BTN_RESET_ADV);

        g_hChkOpen = CreateWindowW(L"BUTTON", L"Open after scan",
            WS_CHILD | WS_VISIBLE | BS_AUTOCHECKBOX | WS_TABSTOP,
            S(18), S(248), S(150), S(22), hwnd, reinterpret_cast<HMENU>(IDC_CHK_OPEN), g_hInst, nullptr);
        SendMessageW(g_hChkOpen, BM_SETCHECK, BST_CHECKED, 0);

        g_hCancel = makeBtn(L"Cancel",     336, 244, 84,  30, IDC_BTN_CANCEL);
        g_hScan   = makeBtn(L"Start Scan", 428, 244, 114, 30, IDC_BTN_SCAN);
        EnableWindow(g_hCancel, FALSE);

        // --- Tab 2: Health & Info ---
        g_hBtnHealthRefresh = makeBtn(L"Refresh", 456, 52, 86, 30, IDC_BTN_HEALTH_REF);

        // --- Inline Connection Settings View ---
        g_hLblCfgIp = makeLbl(L"Host IP", 18, 92, 56, 20, IDC_LBL_CFG_IP);
        g_hCfgIp = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"",
            WS_CHILD | ES_AUTOHSCROLL | WS_TABSTOP,
            S(78), S(88), S(210), S(26), hwnd, reinterpret_cast<HMENU>(IDC_EDIT_CFG_IP), g_hInst, nullptr);

        g_hLblCfgPort = makeLbl(L"Port", 306, 92, 34, 20, IDC_LBL_CFG_PORT);
        g_hCfgPort = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"8631",
            WS_CHILD | ES_NUMBER | WS_TABSTOP,
            S(344), S(88), S(74), S(26), hwnd, reinterpret_cast<HMENU>(IDC_EDIT_CFG_PORT), g_hInst, nullptr);

        g_hBtnCfgSave = makeBtn(L"Save", 368, 244, 84, 30, IDC_BTN_CFG_SAVE);
        g_hBtnCfgBack = makeBtn(L"Back", 458, 244, 84, 30, IDC_BTN_CFG_BACK);

        // --- Inline About View ---
        g_hBtnAboutBack = makeBtn(L"Back", 230, 210, 100, 30, IDC_BTN_ABOUT_BACK);

        // --- Inline CLI Output ---
        g_hBtnLogToggle = makeBtn(L"\u25B8 Show log", 424, 298, 122, 22, IDC_BTN_LOG_TOGGLE);
        g_hBtnLogCopy   = makeBtn(L"Copy",             434, 296, 50,  22, IDC_BTN_LOG_COPY);
        g_hBtnLogClear  = makeBtn(L"Clear",            490, 296, 52,  22, IDC_BTN_LOG_CLEAR);

        g_hLogEdit = CreateWindowW(L"EDIT", L"",
            WS_CHILD | WS_VISIBLE | WS_VSCROLL | ES_MULTILINE | ES_AUTOVSCROLL | ES_READONLY | ES_NOHIDESEL,
            S(18), S(322), S(524), S(LOG_H), hwnd, reinterpret_cast<HMENU>(IDC_LOG_EDIT), g_hInst, nullptr);

        g_hProgress = CreateWindowW(PROGRESS_CLASSW, L"", WS_CHILD | PBS_MARQUEE,
            S(304), S(304), S(110), S(10), hwnd, reinterpret_cast<HMENU>(IDC_PROGRESS), g_hInst, nullptr);

        SendMessageW(g_hLogEdit, EM_SETLIMITTEXT, 0, 0);
        applyFonts();

        // Load cached host IP as a discovery hint only (stay disconnected until user clicks Connect)
        std::string cachedIp = readCachedIpUtf8();
        if (!cachedIp.empty()) {
            g_cachedIpHint = utf8ToWide(cachedIp);
        }
        g_hostIp.clear();
        g_isConnected = false;
        g_connState = ConnState::Offline;
        EnableWindow(g_hAttach, FALSE);
        EnableWindow(g_hScan, FALSE);
        EnableWindow(g_hBtnTestPage, FALSE);

        relayoutWindow();
        updateMenuStates();

        PostMessageW(hwnd, WM_APP_STARTUP, 0, 0);
        return 0;
    }

    case WM_APP_STARTUP:
        startNetworkDiscovery(true);
        return 0;

    case WM_TIMER: {
        if (wParam == IDT_SCAN_ANIM) {
            if (!g_isConnected && (g_netScanning || g_connecting)) {
                ++g_animTick;
                RECT animRc{S(16), S(16), S(544), S(212)};
                InvalidateRect(hwnd, &animRc, FALSE);
            } else {
                stopScanAnimTimer();
            }
            return 0;
        }
        break;
    }

    case WM_DPICHANGED: {
        g_dpi = static_cast<int>(HIWORD(wParam));
        createFonts();
        applyFonts();
        reloadAboutIcon();
        const RECT* sug = reinterpret_cast<const RECT*>(lParam);
        if (sug) {
            SetWindowPos(hwnd, nullptr, sug->left, sug->top,
                sug->right - sug->left, sug->bottom - sug->top,
                SWP_NOZORDER | SWP_NOACTIVATE);
        }
        relayoutWindow();
        return 0;
    }

    case WM_SETCURSOR: {
        if (LOWORD(lParam) == HTCLIENT && g_view == ActiveView::About) {
            POINT pt{};
            GetCursorPos(&pt);
            ScreenToClient(hwnd, &pt);
            if (PtInRect(&g_rcAboutAndroidUrl, pt) || PtInRect(&g_rcAboutDesktopUrl, pt)) {
                SetCursor(LoadCursorW(nullptr, IDC_HAND));
                return TRUE;
            }
        }
        break;
    }

    case WM_MOUSEWHEEL: {
        if (!g_isConnected && g_view == ActiveView::Printer &&
            !g_netScanning && !g_connecting && !g_networkOffline &&
            static_cast<int>(g_discoveredPrinters.size()) > MAX_VISIBLE_ROWS) {
            int delta = GET_WHEEL_DELTA_WPARAM(wParam);
            int maxScroll = static_cast<int>(g_discoveredPrinters.size()) - MAX_VISIBLE_ROWS;
            int next = std::clamp(g_listScrollOffset + (delta > 0 ? -1 : 1), 0, maxScroll);
            if (next != g_listScrollOffset) {
                g_listScrollOffset = next;
                updatePrinterListControls();
                InvalidateRect(hwnd, nullptr, FALSE);
            }
            return 0;
        }
        break;
    }

    case WM_LBUTTONDOWN: {
        POINT pt{static_cast<short>(LOWORD(lParam)), static_cast<short>(HIWORD(lParam))};

        if (g_view == ActiveView::About) {
            if (PtInRect(&g_rcAboutAndroidUrl, pt)) {
                ShellExecuteW(hwnd, L"open", GITHUB_ANDROID_URL, nullptr, nullptr, SW_SHOWNORMAL);
                return 0;
            }
            if (PtInRect(&g_rcAboutDesktopUrl, pt)) {
                ShellExecuteW(hwnd, L"open", GITHUB_DESKTOP_URL, nullptr, nullptr, SW_SHOWNORMAL);
                return 0;
            }
        }

        // Upper Printer / Scanner / Health & Info tabs are hidden & inactive until connected
        if (!g_isConnected) {
            return 0;
        }

        RECT r0 = getTabRect(0);
        RECT r1 = getTabRect(1);
        RECT r2 = getTabRect(2);

        if (PtInRect(&r0, pt) && g_view != ActiveView::Printer) {
            g_view = ActiveView::Printer;
            g_lastTabView = ActiveView::Printer;
            relayoutWindow();
        } else if (PtInRect(&r1, pt) && g_view != ActiveView::Scanner) {
            g_view = ActiveView::Scanner;
            g_lastTabView = ActiveView::Scanner;
            relayoutWindow();
        } else if (PtInRect(&r2, pt) && g_view != ActiveView::HealthInfo) {
            g_view = ActiveView::HealthInfo;
            g_lastTabView = ActiveView::HealthInfo;
            relayoutWindow();
            if (!g_telemetry.valid && !g_busy.load() && !g_hostIp.empty()) {
                triggerTelemetryRefresh();
            }
        }
        return 0;
    }

    case WM_HSCROLL: {
        HWND slider = reinterpret_cast<HWND>(lParam);
        if (slider == g_hBright) {
            g_brightness = static_cast<int>(SendMessageW(g_hBright, TBM_GETPOS, 0, 0));
            SetWindowTextW(g_hBrightVal, std::to_wstring(g_brightness).c_str());
        } else if (slider == g_hContrast) {
            g_contrast = static_cast<int>(SendMessageW(g_hContrast, TBM_GETPOS, 0, 0));
            SetWindowTextW(g_hContrastVal, std::to_wstring(g_contrast).c_str());
        }
        return 0;
    }

    case WM_COMMAND: {
        int id = LOWORD(wParam);

        // Per-row Connect buttons
        if (id >= IDC_BTN_ROW_CONN_0 && id < IDC_BTN_ROW_CONN_0 + MAX_VISIBLE_ROWS) {
            int idx = g_listScrollOffset + (id - IDC_BTN_ROW_CONN_0);
            if (!g_busy.load() && idx >= 0 && idx < static_cast<int>(g_discoveredPrinters.size())) {
                connectToPrinter(g_discoveredPrinters[idx], false);
            }
            return 0;
        }

        switch (id) {
        case IDC_BTN_RESCAN:
            if (!g_busy.load()) startNetworkDiscovery(false);
            break;

        case IDC_BTN_REFRESH_PRN:
            if (!g_busy.load() && g_isConnected) {
                if (!isPcConnectedToNetwork()) {
                    showNoNetworkError(true);
                } else {
                    triggerTelemetryRefresh(false);
                }
            }
            break;

        case IDA_REFRESH_NET:
            if (!g_busy.load()) {
                if (!g_isConnected) {
                    startNetworkDiscovery(false);
                } else if (!isPcConnectedToNetwork()) {
                    showNoNetworkError(true);
                } else {
                    triggerTelemetryRefresh(false);
                }
            }
            break;

        case IDC_BTN_LIST_UP:
            if (g_listScrollOffset > 0) {
                --g_listScrollOffset;
                updatePrinterListControls();
                InvalidateRect(hwnd, nullptr, FALSE);
            }
            break;

        case IDC_BTN_LIST_DOWN: {
            int maxScroll = std::max(0, static_cast<int>(g_discoveredPrinters.size()) - MAX_VISIBLE_ROWS);
            if (g_listScrollOffset < maxScroll) {
                ++g_listScrollOffset;
                updatePrinterListControls();
                InvalidateRect(hwnd, nullptr, FALSE);
            }
            break;
        }

        case IDC_BTN_ATTACH: {
            if (!g_isConnected || g_hostIp.empty()) break;
            if (!isPcConnectedToNetwork()) {
                showNoNetworkError(true);
                break;
            }
            if (g_winAttach == WinAttachState::Attached) {
                int ans = MessageBoxW(hwnd,
                    (L"This printer is already attached to Windows as \"" + g_winQueueName + L"\".\n\nRe-attach it anyway? "
                     L"The existing printer is removed and created again (needs administrator approval).").c_str(),
                    L"Attach to Windows", MB_YESNO | MB_ICONQUESTION);
                if (ans != IDYES) break;
            }
            std::wstring args = L"attach " + g_hostIp + L" --port " + g_hostPort;
            g_attachRunning = true;
            runCliAsync(args, L"Attaching printer to Windows...", CliMode::Standard);
            if (!g_busy.load()) g_attachRunning = false;   // could not start (e.g. bb-cli.exe missing)
            break;
        }

        case IDC_BTN_TEST_PAGE:
            if (!g_busy.load()) handleTestPageClick();
            break;

        case IDC_BTN_HEALTH_REF:
        case IDA_REFRESH_HEALTH:
            if (!g_busy.load() && g_isConnected && !g_hostIp.empty()) {
                if (!isPcConnectedToNetwork()) {
                    showNoNetworkError(true);
                } else {
                    triggerTelemetryRefresh();
                }
            }
            break;

        case IDC_BTN_ADV_TOGGLE:
            g_showAdvanced = !g_showAdvanced;
            relayoutWindow();
            break;

        case IDC_BTN_RESET_ADV:
            g_brightness = 50;
            g_contrast = 50;
            SendMessageW(g_hBright, TBM_SETPOS, TRUE, 50);
            SendMessageW(g_hContrast, TBM_SETPOS, TRUE, 50);
            SetWindowTextW(g_hBrightVal, L"50");
            SetWindowTextW(g_hContrastVal, L"50");
            InvalidateRect(hwnd, nullptr, FALSE);
            break;

        case IDC_CHK_OPEN:
            g_openAfterScan = (SendMessageW(g_hChkOpen, BM_GETCHECK, 0, 0) == BST_CHECKED);
            break;

        case IDC_BTN_SCAN:
        case IDA_START_SCAN:
            if (!g_busy.load()) triggerScan();
            break;

        case IDC_BTN_CANCEL:
            runCancelAsync();
            break;

        // --- Menu Bar Commands ---
        case IDM_FILE_OPEN_DIR: {
            std::error_code ec;
            fs::create_directories(g_saveDir, ec);
            ShellExecuteW(hwnd, L"open", g_saveDir.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
            break;
        }

        case IDM_FILE_SET_DIR: {
            std::wstring picked;
            if (browseForFolder(hwnd, picked)) {
                g_saveDir = picked;
                g_statusText = L"Save folder updated";
                appendLogLine(L"Save folder set to: " + g_saveDir);
                InvalidateRect(hwnd, nullptr, FALSE);
            }
            break;
        }

        case IDM_FILE_EXIT:
            DestroyWindow(hwnd);
            break;

        case IDM_TOOLS_DISCONNECT:
            disconnectActivePrinter();
            break;

        case IDM_TOOLS_PENDING: {
            if (!g_isConnected || g_hostIp.empty()) break;
            if (!isPcConnectedToNetwork()) {
                showNoNetworkError(true);
                break;
            }
            std::wstring args = L"pending " + g_hostIp + L" --port " + g_hostPort;
            runCliAsync(args, L"Checking pending vault scans...", CliMode::Standard);
            break;
        }

        case IDM_TOOLS_RECOVER: {
            if (!g_isConnected || g_hostIp.empty()) break;
            if (!isPcConnectedToNetwork()) {
                showNoNetworkError(true);
                break;
            }
            std::wstring args = L"recover " + g_hostIp + L" --port " + g_hostPort;
            if (!g_saveDir.empty()) args += L" --out \"" + g_saveDir + L"\"";
            if (g_openAfterScan) args += L" --open";
            runCliAsync(args, L"Recovering vault scans...", CliMode::Scan);
            break;
        }

        case IDM_TOOLS_EDIT_CONN:
            if (g_view == ActiveView::Printer || g_view == ActiveView::Scanner || g_view == ActiveView::HealthInfo) {
                g_lastTabView = g_view;
            }
            SetWindowTextW(g_hCfgIp, (!g_hostIp.empty() ? g_hostIp : g_cachedIpHint).c_str());
            SetWindowTextW(g_hCfgPort, g_hostPort.c_str());
            g_view = ActiveView::ConnSettings;
            relayoutWindow();
            SetFocus(g_hCfgIp);
            break;

        case IDC_BTN_CFG_SAVE: {
            std::wstring newIp = getControlText(g_hCfgIp);
            std::wstring newPort = getControlText(g_hCfgPort);
            if (newPort.empty()) newPort = L"8631";
            g_hostPort = newPort;
            g_telemetry = DeviceTelemetry{};
            if (!newIp.empty()) {
                if (!isPcConnectedToNetwork()) {
                    g_view = ActiveView::Printer;
                    showNoNetworkError(true);
                    break;
                }
                g_hostIp = newIp;
                g_cachedIpHint = newIp;
                g_userDisconnected = false;
                g_networkOffline = false;
                g_connecting = true;
                g_connectingName = newIp;
                saveCachedIp(g_hostIp);
                g_connState = ConnState::Working;
                appendLogLine(L"Connecting to manual host " + g_hostIp + L":" + g_hostPort + L"...");
                g_view = g_isConnected ? g_lastTabView : ActiveView::Printer;
                if (!g_isConnected) startScanAnimTimer();
                relayoutWindow();
                if (!g_busy.load()) triggerTelemetryRefresh(false);
            } else {
                g_isConnected = false;
                g_connecting = false;
                g_hostIp.clear();
                g_connState = ConnState::Offline;
                clearCachedIp();
                g_view = ActiveView::Printer;
                relayoutWindow();
            }
            break;
        }

        case IDC_BTN_CFG_BACK:
        case IDC_BTN_ABOUT_BACK:
            g_view = g_isConnected ? g_lastTabView : ActiveView::Printer;
            relayoutWindow();
            break;

        case IDM_TOOLS_WEBUI: {
            if (g_hostIp.empty()) {
                g_statusText = L"No printer connected";
                appendLogLine(L"WARN: No printer connected yet. Connect to a printer first.");
                InvalidateRect(hwnd, nullptr, FALSE);
            } else {
                std::wstring url = L"http://" + g_hostIp + L":" + g_hostPort + L"/";
                ShellExecuteW(hwnd, L"open", url.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
            }
            break;
        }

        case IDM_HELP_ABOUT:
            if (g_view == ActiveView::Printer || g_view == ActiveView::Scanner || g_view == ActiveView::HealthInfo) {
                g_lastTabView = g_view;
            }
            g_view = ActiveView::About;
            relayoutWindow();
            break;

        // --- Inline CLI Log Controls ---
        case IDC_BTN_LOG_TOGGLE:
            g_showLog = !g_showLog;
            if (g_showLog) g_logAlert = false;
            relayoutWindow();
            break;

        case IDC_BTN_LOG_CLEAR:
            g_logHistory.clear();
            SetWindowTextW(g_hLogEdit, L"");
            break;

        case IDC_BTN_LOG_COPY:
            if (OpenClipboard(hwnd)) {
                EmptyClipboard();
                size_t bytes = (g_logHistory.size() + 1) * sizeof(wchar_t);
                HGLOBAL hMem = GlobalAlloc(GMEM_MOVEABLE, bytes);
                if (hMem) {
                    void* ptr = GlobalLock(hMem);
                    std::memcpy(ptr, g_logHistory.c_str(), bytes);
                    GlobalUnlock(hMem);
                    SetClipboardData(CF_UNICODETEXT, hMem);
                }
                CloseClipboard();
                g_statusText = L"CLI output copied";
                InvalidateRect(hwnd, nullptr, FALSE);
            }
            break;
        }
        return 0;
    }

    case WM_CTLCOLORSTATIC: {
        HDC hdc = reinterpret_cast<HDC>(wParam);
        HWND ctrl = reinterpret_cast<HWND>(lParam);
        if (ctrl == g_hLogEdit) {
            SetTextColor(hdc, CLR_LOG_FG);
            SetBkColor(hdc, CLR_LOG_BG);
            return reinterpret_cast<LRESULT>(g_brLog);
        }
        SetBkColor(hdc, CLR_WHITE);
        SetTextColor(hdc, (ctrl == g_hBrightVal || ctrl == g_hContrastVal) ? CLR_MUTED : CLR_TEXT);
        return reinterpret_cast<LRESULT>(g_brWhite);
    }

    case WM_DRAWITEM: {
        drawOwnerButton(reinterpret_cast<const DRAWITEMSTRUCT*>(lParam));
        return TRUE;
    }

    case WM_ERASEBKGND:
        return 1;

    case WM_PAINT: {
        PAINTSTRUCT ps;
        HDC hdcReal = BeginPaint(hwnd, &ps);

        RECT client{};
        GetClientRect(hwnd, &client);

        HDC hdc = CreateCompatibleDC(hdcReal);
        HBITMAP hBmp = CreateCompatibleBitmap(hdcReal, client.right, client.bottom);
        HGDIOBJ oldBmp = SelectObject(hdc, hBmp);

        // 1. Clean borderless white workspace background
        FillRect(hdc, &client, g_brWhite);

        HPEN borderPen = CreatePen(PS_SOLID, 1, CLR_BORDER);
        HGDIOBJ oldPen = SelectObject(hdc, borderPen);
        SetBkMode(hdc, TRANSPARENT);

        // 2. Top Tab Strip (y = 0..36) — ONLY shown when connected to a device
        if (g_isConnected) {
            RECT stripRc{0, 0, client.right, S(WORKSPACE_TOP)};
            FillRect(hdc, &stripRc, g_brStrip);

            MoveToEx(hdc, 0, S(WORKSPACE_TOP - 1), nullptr);
            LineTo(hdc, client.right, S(WORKSPACE_TOP - 1));

            const wchar_t* tabLabels[3] = {L"Printer", L"Scanner", L"Health & Info"};
            for (int i = 0; i < 3; ++i) {
                RECT tr = getTabRect(i);
                bool active = (i == 0 && g_view == ActiveView::Printer) ||
                              (i == 1 && g_view == ActiveView::Scanner) ||
                              (i == 2 && g_view == ActiveView::HealthInfo);
                if (active) {
                    HBRUSH wBr = CreateSolidBrush(CLR_WHITE);
                    HGDIOBJ oldBr = SelectObject(hdc, wBr);
                    RoundRect(hdc, tr.left, tr.top, tr.right, tr.bottom + S(4), S(6), S(6));
                    SelectObject(hdc, oldBr);
                    DeleteObject(wBr);

                    RECT seam{tr.left + 1, S(WORKSPACE_TOP - 2), tr.right - 1, S(WORKSPACE_TOP + 3)};
                    FillRect(hdc, &seam, g_brWhite);
                }
                SelectObject(hdc, active ? g_fBold : g_fBody);
                SetTextColor(hdc, active ? CLR_TEXT : CLR_MUTED);
                DrawTextW(hdc, tabLabels[i], -1, &tr, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);
            }
        }

        // 3. Borderless Active Workspace Content
        HGDIOBJ oldF = SelectObject(hdc, g_fTitle);

        if (g_view == ActiveView::Printer && !g_isConnected) {
            // --- DISCONNECTED DISCOVERY VIEW (borderless, no top container; Scan Again sits right above manual hint) ---
            if (g_netScanning) {
                drawScanningAnimationCard(
                    hdc,
                    L"Scanning local network...",
                    L"Looking for BrotherBridge Android hosts on port " + g_hostPort);
            } else if (g_connecting) {
                drawScanningAnimationCard(
                    hdc,
                    L"Connecting to " + (g_connectingName.empty() ? g_hostIp : g_connectingName) + L"...",
                    L"Verifying host " + g_hostIp + L":" + g_hostPort);
            } else if (g_networkOffline) {
                // Borderless Instant No-Network Error View
                int ecx = S(280), ecy = S(66), er = S(20);
                HBRUSH badgeBr = CreateSolidBrush(CLR_ERR_SOFT);
                HPEN badgePen = CreatePen(PS_SOLID, std::max(1, S(2)), CLR_ERROR);
                HGDIOBJ ob = SelectObject(hdc, badgeBr);
                HGDIOBJ op = SelectObject(hdc, badgePen);
                Ellipse(hdc, ecx - er, ecy - er, ecx + er, ecy + er);
                SelectObject(hdc, ob);
                SelectObject(hdc, op);
                DeleteObject(badgeBr);
                DeleteObject(badgePen);

                SelectObject(hdc, g_fTitle);
                SetTextColor(hdc, CLR_ERROR);
                RECT bangRc{ecx - er, ecy - er, ecx + er, ecy + er};
                DrawTextW(hdc, L"!", -1, &bangRc, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);

                RECT errTitle{S(32), S(98), S(528), S(122)};
                DrawTextW(hdc, L"No Network Connection Detected", -1, &errTitle,
                    DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);

                SelectObject(hdc, g_fSmall);
                SetTextColor(hdc, CLR_TEXT);
                RECT errDesc{S(44), S(128), S(516), S(168)};
                DrawTextW(hdc,
                    L"Your PC is not connected to any Wi-Fi or Ethernet network.\nConnect to the same network as your Android OTG host and click Retry Scan.",
                    -1, &errDesc, DT_CENTER | DT_WORDBREAK | DT_NOPREFIX);

                SetTextColor(hdc, CLR_MUTED);
                RECT errHint{S(32), S(176), S(528), S(196)};
                DrawTextW(hdc, L"Scanning is disabled until connected to a network and device.", -1, &errHint,
                    DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);
            } else if (g_discoveredPrinters.empty()) {
                // Borderless empty-state view
                drawPrinterIcon(hdc, 261, 46);

                SelectObject(hdc, g_fBold);
                SetTextColor(hdc, CLR_TEXT);
                RECT eTitle{S(32), S(96), S(528), S(118)};
                DrawTextW(hdc, L"No BrotherBridge Devices Found", -1, &eTitle,
                    DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);

                SelectObject(hdc, g_fSmall);
                SetTextColor(hdc, CLR_MUTED);
                std::wstring eBody = L"Make sure the BrotherBridge Android host is running on the same\nWi-Fi network (Port " + g_hostPort + L"), then click Scan Again.";
                RECT eDesc{S(44), S(126), S(516), S(166)};
                DrawTextW(hdc, eBody.c_str(), -1, &eDesc, DT_CENTER | DT_WORDBREAK | DT_NOPREFIX);
            } else {
                // Discovered devices list with Connect button per row
                SelectObject(hdc, g_fSection);
                SetTextColor(hdc, CLR_MUTED);
                RECT secRc{S(18), S(14), S(330), S(32)};
                DrawTextW(hdc, L"DISCOVERED DEVICES", -1, &secRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);

                SelectObject(hdc, g_fSmall);
                std::wstring countTxt = std::to_wstring(g_discoveredPrinters.size()) + L" found";
                int countRight = (static_cast<int>(g_discoveredPrinters.size()) > MAX_VISIBLE_ROWS) ? 484 : 542;
                RECT cntRc{S(334), S(14), S(countRight), S(32)};
                DrawTextW(hdc, countTxt.c_str(), -1, &cntRc, DT_RIGHT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);

                int total = static_cast<int>(g_discoveredPrinters.size());
                int visible = std::min(MAX_VISIBLE_ROWS, total - g_listScrollOffset);
                for (int i = 0; i < visible; ++i) {
                    const auto& p = g_discoveredPrinters[g_listScrollOffset + i];
                    int ry = DISC_LIST_Y + i * (DISC_ROW_H + DISC_ROW_GAP);

                    HBRUSH rowBr = CreateSolidBrush(CLR_ITEM_BG);
                    HPEN rowPen = CreatePen(PS_SOLID, 1, CLR_ITEM_BDR);
                    HGDIOBJ ob = SelectObject(hdc, rowBr);
                    HGDIOBJ op = SelectObject(hdc, rowPen);
                    RoundRect(hdc, S(18), S(ry), S(542), S(ry + DISC_ROW_H), S(7), S(7));
                    SelectObject(hdc, ob);
                    SelectObject(hdc, op);
                    DeleteObject(rowBr);
                    DeleteObject(rowPen);

                    COLORREF pDotClr = (!p.usbConnected.has_value() || *p.usbConnected) ? CLR_ONLINE : CLR_AMBER;
                    HBRUSH pDotBr = CreateSolidBrush(pDotClr);
                    HGDIOBJ ob2 = SelectObject(hdc, pDotBr);
                    HGDIOBJ op2 = SelectObject(hdc, GetStockObject(NULL_PEN));
                    Ellipse(hdc, S(30), S(ry + 22), S(38), S(ry + 30));
                    SelectObject(hdc, ob2);
                    SelectObject(hdc, op2);
                    DeleteObject(pDotBr);

                    SelectObject(hdc, g_fBold);
                    SetTextColor(hdc, CLR_TEXT);
                    std::wstring pName = discoveredDisplayName(p);
                    RECT mRc{S(46), S(ry + 8), S(430), S(ry + 27)};
                    DrawTextW(hdc, pName.c_str(), -1, &mRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);

                    SelectObject(hdc, g_fSmall);
                    SetTextColor(hdc, CLR_MUTED);
                    std::wstring meta = L"IP: " + p.ip + L"   \u2022   Port: " + std::to_wstring(p.port);
                    if (p.usbConnected.has_value()) {
                        meta += *p.usbConnected ? L"   \u2022   USB Ready" : L"   \u2022   USB Offline";
                    }
                    if (!g_cachedIpHint.empty() && p.ip == g_cachedIpHint) {
                        meta += L"   \u2022   Last used";
                    }
                    RECT iRc{S(46), S(ry + 27), S(430), S(ry + 45)};
                    DrawTextW(hdc, meta.c_str(), -1, &iRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
                }
            }

            // Manual connection hint directly below the centered "Scan Again" button
            SelectObject(hdc, g_fSmall);
            SetTextColor(hdc, CLR_MUTED);
            RECT manualHint{S(32), S(258), S(528), S(278)};
            DrawTextW(hdc, L"Or use Tools > Edit IP & Port to connect manually.", -1, &manualHint,
                DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);

        } else if (g_view == ActiveView::Printer && g_isConnected) {
            // --- CONNECTED HOME PAGE (no animation, no other devices list, Attach to Windows + Test Page) ---
            drawPrinterIcon(hdc, 20, 56);

            SetTextColor(hdc, CLR_TEXT);
            std::wstring modelTxt = displayModelName();
            int rightBound = g_modelTextRightPx > S(MODEL_X) ? g_modelTextRightPx : S(MODEL_X + MODEL_MAX_W);
            RECT nameRc{S(MODEL_X), S(MODEL_Y), rightBound, S(MODEL_Y + MODEL_H)};
            DrawTextW(hdc, modelTxt.c_str(), -1, &nameRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);

            COLORREF dotClr = CLR_ONLINE;
            std::wstring connText;
            if (g_connState == ConnState::Working) {
                dotClr = CLR_WORKING;
                connText = g_statusText;
            } else if (g_connState == ConnState::Error) {
                dotClr = CLR_ERROR;
                connText = L"Error  \u2022  " + g_hostIp + L":" + g_hostPort;
            } else {
                bool usbOk = !g_telemetry.valid || g_telemetry.usbConnected.value_or(true);
                dotClr = usbOk ? CLR_ONLINE : CLR_AMBER;
                connText = (usbOk ? L"Connected  \u2022  " : L"USB Unplugged  \u2022  ") + g_hostIp + L":" + g_hostPort;
            }

            HBRUSH dotBr = CreateSolidBrush(dotClr);
            HGDIOBJ prevBrDot = SelectObject(hdc, dotBr);
            HGDIOBJ prevPenDot = SelectObject(hdc, GetStockObject(NULL_PEN));
            Ellipse(hdc, S(MODEL_X), S(83), S(MODEL_X + 8), S(91));
            SelectObject(hdc, prevBrDot);
            SelectObject(hdc, prevPenDot);
            DeleteObject(dotBr);

            SelectObject(hdc, g_fSmall);
            SetTextColor(hdc, dotClr);
            RECT subRc{S(MODEL_X + 14), S(78), S(ATTACH_X - 10), S(97)};
            DrawTextW(hdc, connText.c_str(), -1, &subRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);

            drawHLine(hdc, 18, 542, 108, CLR_HAIRLINE);

            // Connected Device Overview Card (replaces other devices list)
            HBRUSH ovBr = CreateSolidBrush(CLR_ITEM_BG);
            HPEN ovPen = CreatePen(PS_SOLID, 1, CLR_ITEM_BDR);
            HGDIOBJ ob = SelectObject(hdc, ovBr);
            HGDIOBJ op = SelectObject(hdc, ovPen);
            RoundRect(hdc, S(18), S(120), S(542), S(222), S(7), S(7));
            SelectObject(hdc, ob);
            SelectObject(hdc, op);
            DeleteObject(ovBr);
            DeleteObject(ovPen);

            SelectObject(hdc, g_fSection);
            SetTextColor(hdc, CLR_MUTED);
            RECT ovSec{S(30), S(128), S(530), S(144)};
            DrawTextW(hdc, L"CONNECTED DEVICE OVERVIEW", -1, &ovSec, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);

            SelectObject(hdc, g_fSmall);
            SetTextColor(hdc, CLR_TEXT);
            std::wstring hostLine = L"Host:  http://" + g_hostIp + L":" + g_hostPort;
            RECT cL1{S(30), S(149), S(278), S(167)};
            DrawTextW(hdc, hostLine.c_str(), -1, &cL1, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);

            bool usbOk = g_telemetry.usbConnected.value_or(true);
            SetTextColor(hdc, usbOk ? CLR_ONLINE : CLR_AMBER);
            std::wstring usbLine = std::wstring(L"USB OTG:  ") + (usbOk ? L"Connected" : L"Disconnected");
            RECT cL2{S(30), S(172), S(278), S(190)};
            DrawTextW(hdc, usbLine.c_str(), -1, &cL2, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);

            SetTextColor(hdc, CLR_TEXT);
            std::wstring stVal = g_telemetry.busyState.empty() ? L"READY" : g_telemetry.busyState;
            std::wstring stLine = L"Device State:  " + stVal;
            RECT cL3{S(30), S(195), S(278), S(213)};
            DrawTextW(hdc, stLine.c_str(), -1, &cL3, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);

            // Right column
            std::wstring scnStatus = L"Unavailable";
            COLORREF scnClr = CLR_MUTED;
            if (g_telemetry.scannerAvailable.value_or(false)) {
                bool sBusy = g_telemetry.scannerBusy.value_or(false);
                scnStatus = sBusy ? L"Busy" : L"Ready";
                scnClr = sBusy ? CLR_AMBER : CLR_ONLINE;
            }
            SetTextColor(hdc, scnClr);
            std::wstring scnLine = L"Scanner:  " + scnStatus;
            RECT cR1{S(292), S(149), S(530), S(167)};
            DrawTextW(hdc, scnLine.c_str(), -1, &cR1, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);

            SetTextColor(hdc, CLR_TEXT);
            std::wstring supplyVal = L"N/A";
            if (g_telemetry.hasDiagnostics) {
                if (g_telemetry.tonerPercent.has_value()) {
                    supplyVal = std::to_wstring(*g_telemetry.tonerPercent) + L"%";
                } else if (!g_telemetry.tonerStatus.empty()) {
                    supplyVal = g_telemetry.tonerStatus;
                }
            }
            std::wstring supLine = L"Toner:  " + supplyVal;
            if (g_telemetry.hasDiagnostics && !g_telemetry.paperAvailability.empty()) {
                supLine += L"   \u2022   Paper: " + g_telemetry.paperAvailability;
            }
            RECT cR2{S(292), S(172), S(530), S(190)};
            DrawTextW(hdc, supLine.c_str(), -1, &cR2, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);

            SetTextColor(hdc, CLR_MUTED);
            std::wstring qLine = L"Active Queues:  Print " + std::to_wstring(g_telemetry.queuedPrintJobs) +
                                 L"  \u2022  Scan " + std::to_wstring(g_telemetry.queuedScanJobs);
            RECT cR3{S(292), S(195), S(530), S(213)};
            DrawTextW(hdc, qLine.c_str(), -1, &cR3, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);

            // Windows attachment status (detected when connecting)
            {
                COLORREF wc = CLR_MUTED;
                std::wstring wt;
                switch (g_winAttach) {
                case WinAttachState::Attached:
                    wc = CLR_ONLINE;
                    wt = L"Attached to Windows as \"" + g_winQueueName + L"\"";
                    break;
                case WinAttachState::OtherHost:
                    wc = CLR_AMBER;
                    wt = L"\"" + g_winQueueName + L"\" points to another host - re-attach needed";
                    break;
                case WinAttachState::NotAttached:
                    wc = CLR_AMBER;
                    wt = L"Not attached to Windows yet - click Attach to Windows";
                    break;
                default:
                    wt = L"Checking Windows printers...";
                    break;
                }
                SetTextColor(hdc, wc);
                std::wstring winLine = L"Windows:  " + wt;
                RECT cW{S(39), S(218), S(530), S(245)};
                DrawTextW(hdc, winLine.c_str(), -1, &cW, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
            }

            // Bottom action row caption next to Test Page button
            SetTextColor(hdc, CLR_MUTED);
            std::wstring ippLine = L"IPP Print URL: http://" + g_hostIp + L":" + g_hostPort + L"/ipp/print";
            RECT ippRc{S(18), S(238), S(404), S(268)};
            DrawTextW(hdc, ippLine.c_str(), -1, &ippRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);

        } else if (g_view == ActiveView::Scanner) {
            if (!g_showAdvanced) {
                SelectObject(hdc, g_fSmall);
                SetTextColor(hdc, CLR_MUTED);
                std::wstring adj = L"Brightness " + std::to_wstring(g_brightness) +
                                   L"  \u2022  Contrast " + std::to_wstring(g_contrast);
                RECT adjRc{S(250), S(122), S(542), S(144)};
                DrawTextW(hdc, adj.c_str(), -1, &adjRc, DT_RIGHT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);
            } else {
                drawHLine(hdc, 18, 542, 149, CLR_HAIRLINE);
            }

            // Scan progress strip
            const int progY = 194;
            drawHLine(hdc, 18, 542, progY, CLR_HAIRLINE);

            COLORREF barClr = CLR_TEAL;
            COLORREF txtClr = g_scanProgVisible ? CLR_TEXT : CLR_MUTED;
            if (g_scanProgVisible && g_scanProgState == ScanProgState::Done)  { barClr = CLR_ONLINE; txtClr = CLR_ONLINE; }
            if (g_scanProgVisible && g_scanProgState == ScanProgState::Error) { barClr = CLR_ERROR;  txtClr = CLR_ERROR; }

            std::wstring progLbl = g_scanProgVisible ? g_scanProgLabel
                                                     : std::wstring(L"Ready - choose options, then press Start Scan");
            SelectObject(hdc, g_fSmall);
            SetTextColor(hdc, txtClr);
            RECT lblRc{S(18), S(progY + 7), S(474), S(progY + 25)};
            DrawTextW(hdc, progLbl.c_str(), -1, &lblRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);

            if (g_scanProgVisible) {
                SelectObject(hdc, g_fBold);
                SetTextColor(hdc, barClr);
                std::wstring pctTxt = std::to_wstring(g_scanProgPct) + L"%";
                RECT pctRc{S(478), S(progY + 7), S(542), S(progY + 25)};
                DrawTextW(hdc, pctTxt.c_str(), -1, &pctRc, DT_RIGHT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);
            }
            drawRoundedBar(hdc, 18, progY + 29, 524, 9, g_scanProgVisible ? g_scanProgPct : 0, barClr);

        } else if (g_view == ActiveView::HealthInfo) {
            SetTextColor(hdc, CLR_TEXT);
            std::wstring titleModel = displayModelName();
            RECT hdrRc{S(18), S(50), S(444), S(74)};
            DrawTextW(hdc, titleModel.c_str(), -1, &hdrRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);

            SelectObject(hdc, g_fSmall);
            std::wstring subLine;
            if (!g_telemetry.valid) {
                SetTextColor(hdc, CLR_MUTED);
                subLine = g_busy.load() ? L"Querying Android host telemetry..." : L"No telemetry loaded yet - connect a printer or click Refresh.";
            } else {
                bool usbOk = g_telemetry.usbConnected.value_or(false);
                SetTextColor(hdc, usbOk ? CLR_ONLINE : CLR_AMBER);
                std::wstring st = g_telemetry.busyState.empty() ? L"UNKNOWN" : g_telemetry.busyState;
                subLine = (usbOk ? L"USB Connected" : L"USB Disconnected") +
                          std::wstring(L"  \u2022  ") + st +
                          L"  \u2022  " + g_telemetry.ip + L":" + std::to_wstring(g_telemetry.port);
            }
            RECT subRc{S(18), S(74), S(444), S(91)};
            DrawTextW(hdc, subLine.c_str(), -1, &subRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);

            HPEN hairPen = CreatePen(PS_SOLID, 1, CLR_HAIRLINE);
            SelectObject(hdc, hairPen);
            MoveToEx(hdc, S(18), S(99), nullptr); LineTo(hdc, S(542), S(99));
            MoveToEx(hdc, S(280), S(107), nullptr); LineTo(hdc, S(280), S(270));
            DeleteObject(hairPen);

            // --- Left Column: PRINTER HEALTH ---
            SelectObject(hdc, g_fSection);
            SetTextColor(hdc, CLR_MUTED);
            RECT secL{S(18), S(108), S(266), S(122)};
            DrawTextW(hdc, L"PRINTER HEALTH", -1, &secL, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);

            SelectObject(hdc, g_fSmall);
            SetTextColor(hdc, CLR_TEXT);
            RECT tLbl{S(18), S(128), S(100), S(144)};
            DrawTextW(hdc, L"Toner", -1, &tLbl, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);

            std::wstring tonerTxt = L"N/A";
            int tonerBarPct = 0;
            COLORREF tonerClr = CLR_MUTED;
            if (g_telemetry.hasDiagnostics) {
                tonerClr = supplyColor(g_telemetry.tonerStatus, g_telemetry.tonerPercent);
                if (g_telemetry.tonerPercent.has_value()) {
                    tonerBarPct = *g_telemetry.tonerPercent;
                    tonerTxt = (g_telemetry.tonerStatus.empty() ? L"OK" : g_telemetry.tonerStatus) +
                               L" (" + std::to_wstring(tonerBarPct) + L"%)";
                } else if (!g_telemetry.tonerStatus.empty()) {
                    tonerTxt = g_telemetry.tonerStatus;
                    tonerBarPct = (g_telemetry.tonerStatus == L"OK") ? 100 : (g_telemetry.tonerStatus == L"LOW" ? 20 : 0);
                }
            }
            SetTextColor(hdc, tonerClr);
            RECT tVal{S(102), S(128), S(266), S(144)};
            DrawTextW(hdc, tonerTxt.c_str(), -1, &tVal, DT_RIGHT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
            drawRoundedBar(hdc, 18, 148, 248, 7, tonerBarPct, tonerClr);

            SetTextColor(hdc, CLR_TEXT);
            RECT dLbl{S(18), S(164), S(100), S(180)};
            DrawTextW(hdc, L"Drum", -1, &dLbl, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);

            std::wstring drumTxt = L"N/A";
            int drumBarPct = 0;
            COLORREF drumClr = CLR_MUTED;
            if (g_telemetry.hasDiagnostics) {
                drumClr = supplyColor(g_telemetry.drumStatus, g_telemetry.drumPercent);
                if (g_telemetry.drumPercent.has_value()) {
                    drumBarPct = *g_telemetry.drumPercent;
                    drumTxt = (g_telemetry.drumStatus.empty() ? L"OK" : g_telemetry.drumStatus) +
                              L" (" + std::to_wstring(drumBarPct) + L"%)";
                } else if (!g_telemetry.drumStatus.empty()) {
                    drumTxt = g_telemetry.drumStatus;
                    drumBarPct = (g_telemetry.drumStatus == L"OK") ? 100 : (g_telemetry.drumStatus == L"LOW" ? 20 : 0);
                }
            }
            SetTextColor(hdc, drumClr);
            RECT dVal{S(102), S(164), S(266), S(180)};
            DrawTextW(hdc, drumTxt.c_str(), -1, &dVal, DT_RIGHT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
            drawRoundedBar(hdc, 18, 184, 248, 7, drumBarPct, drumClr);

            std::wstring paperLine = L"Paper: N/A";
            if (g_telemetry.hasDiagnostics && !g_telemetry.paperAvailability.empty()) {
                paperLine = L"Paper: " + g_telemetry.paperAvailability;
                if (!g_telemetry.loadedPaperSize.empty()) paperLine += L" (" + g_telemetry.loadedPaperSize + L")";
            }
            SetTextColor(hdc, CLR_TEXT);
            RECT pRow{S(18), S(204), S(266), S(221)};
            DrawTextW(hdc, paperLine.c_str(), -1, &pRow, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);

            std::wstring hwLine = L"Hardware: N/A";
            COLORREF hwClr = CLR_MUTED;
            if (g_telemetry.hasDiagnostics) {
                bool err = g_telemetry.hasHardwareError.value_or(false);
                hwClr = err ? CLR_ERROR : CLR_ONLINE;
                if (!g_telemetry.lcdMessage.empty()) {
                    hwLine = L"LCD: " + g_telemetry.lcdMessage;
                } else {
                    hwLine = err ? L"Hardware: Error Detected" : L"Hardware: Healthy (No Errors)";
                }
            }
            SetTextColor(hdc, hwClr);
            RECT hRow{S(18), S(225), S(266), S(242)};
            DrawTextW(hdc, hwLine.c_str(), -1, &hRow, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);

            std::wstring pqLine = L"Pages: N/A";
            if (g_telemetry.valid) {
                std::wstring pagesStr = g_telemetry.totalPageCount.has_value()
                    ? std::to_wstring(*g_telemetry.totalPageCount) : L"N/A";
                pqLine = L"Pages: " + pagesStr + L"  \u2022  Queues: P:" +
                         std::to_wstring(g_telemetry.queuedPrintJobs) + L" S:" +
                         std::to_wstring(g_telemetry.queuedScanJobs);
            }
            SetTextColor(hdc, CLR_MUTED);
            RECT qRow{S(18), S(246), S(266), S(263)};
            DrawTextW(hdc, pqLine.c_str(), -1, &qRow, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);

            // --- Right Column: MODEL & CAPABILITIES ---
            SelectObject(hdc, g_fSection);
            SetTextColor(hdc, CLR_MUTED);
            RECT secR{S(296), S(108), S(542), S(122)};
            DrawTextW(hdc, L"MODEL & CAPABILITIES", -1, &secR, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);

            SelectObject(hdc, g_fSmall);
            SetTextColor(hdc, CLR_TEXT);

            std::wstring nameLine = L"Name: " + (g_telemetry.printerName.empty() ? L"N/A" : g_telemetry.printerName);
            RECT r1{S(296), S(128), S(542), S(144)};
            DrawTextW(hdc, nameLine.c_str(), -1, &r1, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);

            std::wstring fwLine = L"Firmware: " + (g_telemetry.firmwareId.empty() ? L"N/A" : g_telemetry.firmwareId);
            RECT r2{S(296), S(149), S(542), S(165)};
            DrawTextW(hdc, fwLine.c_str(), -1, &r2, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);

            std::wstring langLine = L"Languages: " + (g_telemetry.commandLanguages.empty() ? L"N/A" : g_telemetry.commandLanguages);
            RECT r3{S(296), S(170), S(542), S(186)};
            DrawTextW(hdc, langLine.c_str(), -1, &r3, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);

            std::wstring dupStr = g_telemetry.duplexEnabled.has_value()
                ? (*g_telemetry.duplexEnabled ? L"On" : L"Off") : L"N/A";
            std::wstring ecoStr = g_telemetry.economyMode.has_value()
                ? (*g_telemetry.economyMode ? L"On" : L"Off") : L"N/A";
            std::wstring featLine = L"Duplex: " + dupStr + L"   \u2022   Eco Mode: " + ecoStr;
            RECT r4{S(296), S(191), S(542), S(207)};
            DrawTextW(hdc, featLine.c_str(), -1, &r4, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);

            drawCapabilityBadge(hdc, 296, 215, 74, 22, L"Flatbed",    g_telemetry.supportsFlatbed);
            drawCapabilityBadge(hdc, 376, 215, 60, 22, L"ADF",        g_telemetry.supportsAdf);
            drawCapabilityBadge(hdc, 442, 215, 100, 22, L"ADF Duplex", g_telemetry.supportsAdfDuplex);

            SetTextColor(hdc, CLR_MUTED);
            std::wstring updLine = g_telemetry.queriedAtMs > 0
                ? (L"Updated: " + formatEpochMsShort(g_telemetry.queriedAtMs))
                : (g_telemetry.server.empty() ? L"Server: N/A" : (L"Server: " + g_telemetry.server));
            RECT r5{S(296), S(246), S(542), S(263)};
            DrawTextW(hdc, updLine.c_str(), -1, &r5, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);

        } else if (g_view == ActiveView::ConnSettings) {
            SetTextColor(hdc, CLR_TEXT);
            RECT hdrRc{S(18), S(54), S(542), S(76)};
            DrawTextW(hdc, L"Connection Settings", -1, &hdrRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);

            SelectObject(hdc, g_fSmall);
            SetTextColor(hdc, CLR_MUTED);
            RECT noteRc{S(18), S(124), S(542), S(146)};
            DrawTextW(hdc, L"Manually override host IP or IPP/Scan port.", -1, &noteRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);

        } else if (g_view == ActiveView::About) {
            const int baseY = aboutTopY();
            const int iconSizePx = S(48);
            const int iconX = (client.right - iconSizePx) / 2;
            const int iconY = S(baseY);

            // 1. Centered App Icon
            if (g_hAboutIcon) {
                DrawIconEx(hdc, iconX, iconY, g_hAboutIcon, iconSizePx, iconSizePx, 0, nullptr, DI_NORMAL);
            } else {
                drawPrinterIcon(hdc, 261, baseY + 5);
            }

            // 2. Centered Version
            SelectObject(hdc, g_fBold);
            SetTextColor(hdc, CLR_TEXT);
            std::wstring verLine = std::wstring(L"BrotherBridge  v") + APP_VERSION;
            RECT vRc{S(18), S(baseY + 52), S(542), S(baseY + 70)};
            DrawTextW(hdc, verLine.c_str(), -1, &vRc, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);

            // 3. Centered Author Name
            SelectObject(hdc, g_fSmall);
            SetTextColor(hdc, CLR_MUTED);
            std::wstring authLine = std::wstring(L"\u2764 ") + APP_AUTHOR + L" \U0001F525";
            RECT aRc{S(18), S(baseY + 72), S(542), S(baseY + 92)};
            DrawTextW(hdc, authLine.c_str(), -1, &aRc, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);

            // 4. Centered CLI Filename
            std::wstring cliName = getCliPath().filename().wstring();
            std::wstring cliLine = L"$ " + (cliName.empty() ? std::wstring(L"bb-cli.exe") : cliName) + L" --help";
            RECT cRc{S(18), S(baseY + 89), S(542), S(baseY + 104)};
            DrawTextW(hdc, cliLine.c_str(), -1, &cRc, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);

            // 5. Centered Android & Desktop GitHub Repo Links (clean text labels, no platform icons)
            SelectObject(hdc, g_fSmall);
            const wchar_t* lblAnd  = L"Android";
            const wchar_t* lblDesk = L"Desktop";
            SIZE szLblAnd{}, szLblDesk{}, szUrlAnd{}, szUrlDesk{};
            GetTextExtentPoint32W(hdc, lblAnd,  lstrlenW(lblAnd),  &szLblAnd);
            GetTextExtentPoint32W(hdc, lblDesk, lstrlenW(lblDesk), &szLblDesk);
            GetTextExtentPoint32W(hdc, GITHUB_ANDROID_URL, lstrlenW(GITHUB_ANDROID_URL), &szUrlAnd);
            GetTextExtentPoint32W(hdc, GITHUB_DESKTOP_URL, lstrlenW(GITHUB_DESKTOP_URL), &szUrlDesk);

            const int colGap   = S(14);
            const int lblColW  = std::max(szLblAnd.cx, szLblDesk.cx);
            const int urlColW  = std::max(szUrlAnd.cx, szUrlDesk.cx);
            const int blockW   = lblColW + colGap + urlColW;
            const int blockX   = (client.right - blockW) / 2;
            const int urlX     = blockX + lblColW + colGap;

            // Row 1: Android <android_repo>
            int andTop = S(baseY + 112);
            int andBot = S(baseY + 129);
            SetTextColor(hdc, CLR_TEXT);
            RECT andLblRc{blockX, andTop, blockX + lblColW + S(2), andBot};
            DrawTextW(hdc, lblAnd, -1, &andLblRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);

            SetTextColor(hdc, CLR_TEAL);
            RECT andUrlRc{urlX, andTop, urlX + szUrlAnd.cx + S(4), andBot};
            DrawTextW(hdc, GITHUB_ANDROID_URL, -1, &andUrlRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);
            g_rcAboutAndroidUrl = RECT{urlX - S(2), andTop, urlX + szUrlAnd.cx + S(4), andBot};

            // Row 2: Desktop <desktop_repo>
            int deskTop = S(baseY + 131);
            int deskBot = S(baseY + 148);
            SetTextColor(hdc, CLR_TEXT);
            RECT deskLblRc{blockX, deskTop, blockX + lblColW + S(2), deskBot};
            DrawTextW(hdc, lblDesk, -1, &deskLblRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);

            SetTextColor(hdc, CLR_TEAL);
            RECT deskUrlRc{urlX, deskTop, urlX + szUrlDesk.cx + S(4), deskBot};
            DrawTextW(hdc, GITHUB_DESKTOP_URL, -1, &deskUrlRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);
            g_rcAboutDesktopUrl = RECT{urlX - S(2), deskTop, urlX + szUrlDesk.cx + S(4), deskBot};

            // 6. Centered App Shortcuts
            SetTextColor(hdc, CLR_MUTED);
            RECT scRc{S(18), S(baseY + 156), S(542), S(baseY + 173)};
            DrawTextW(hdc,
                L"Shortcuts:  F5 Refresh  \u2022  Ctrl+S Scan  \u2022  Ctrl+R Health  \u2022  Ctrl+O Folder",
                -1, &scRc, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);
        }

        // 4. Collapsible CLI Output
        if (g_showLog) {
            drawHLine(hdc, 18, 542, CONTENT_BOTTOM + 2, CLR_HAIRLINE);

            SelectObject(hdc, g_fSection);
            SetTextColor(hdc, CLR_MUTED);
            RECT logHdr{S(18), S(g_logTop), S(300), S(g_logTop + 22)};
            DrawTextW(hdc, L"CLI OUTPUT", -1, &logHdr, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);

            HBRUSH logBr = CreateSolidBrush(CLR_LOG_BG);
            HPEN logPen = CreatePen(PS_SOLID, 1, RGB(34, 44, 58));
            HGDIOBJ prevBrLog = SelectObject(hdc, logBr);
            HGDIOBJ prevPenLog = SelectObject(hdc, logPen);
            Rectangle(hdc, S(17), S(g_logTop + 25), S(543), S(g_logTop + 26 + LOG_H + 1));
            SelectObject(hdc, prevBrLog);
            SelectObject(hdc, prevPenLog);
            DeleteObject(logBr);
            DeleteObject(logPen);
        }

        // 5. Bottom Slim Status Bar
        RECT sbRc{0, S(g_sbTop), client.right, client.bottom};
        FillRect(hdc, &sbRc, g_brStrip);

        SelectObject(hdc, borderPen);
        MoveToEx(hdc, 0, S(g_sbTop), nullptr);
        LineTo(hdc, client.right, S(g_sbTop));

        SelectObject(hdc, g_fSmall);
        SetTextColor(hdc, CLR_TEXT);
        std::wstring sbText = g_statusText + L"   |   IPP Port " + g_hostPort;
        RECT sbTxtRc{S(14), S(g_sbTop + 1), S(g_busy.load() ? 298 : 418), client.bottom};
        DrawTextW(hdc, sbText.c_str(), -1, &sbTxtRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);

        SelectObject(hdc, oldF);
        SelectObject(hdc, oldPen);
        DeleteObject(borderPen);

        BitBlt(hdcReal, 0, 0, client.right, client.bottom, hdc, 0, 0, SRCCOPY);
        SelectObject(hdc, oldBmp);
        DeleteObject(hBmp);
        DeleteDC(hdc);

        EndPaint(hwnd, &ps);
        return 0;
    }

    case WM_APP_NET_DISCOVERY: {
        auto* res = reinterpret_cast<NetDiscoveryResult*>(lParam);
        stopScanAnimTimer();
        g_netScanning = false;
        g_busy = false;

        std::vector<DiscoveredPrinter> found;
        if (res) {
            found = std::move(res->printers);
            delete res;
        }

        // Keep last-used device at top of the list for convenience (user still clicks Connect)
        if (!g_cachedIpHint.empty() && found.size() > 1) {
            std::stable_partition(found.begin(), found.end(), [](const DiscoveredPrinter& p) {
                return p.ip == g_cachedIpHint;
            });
        }

        g_discoveredPrinters = std::move(found);
        g_listScrollOffset = 0;

        appendLogLine(L"Network scan complete: " + std::to_wstring(g_discoveredPrinters.size()) + L" device(s) found.");
        for (const auto& p : g_discoveredPrinters) {
            appendLogLine(L"  - " + discoveredDisplayName(p) + L" (" + p.ip + L":" + std::to_wstring(p.port) + L")");
        }

        g_connState = ConnState::Offline;
        g_statusText = g_discoveredPrinters.empty()
            ? L"No devices found"
            : (std::to_wstring(g_discoveredPrinters.size()) + L" device(s) found - click Connect");

        setWorkingState(false);
        relayoutWindow();
        return 0;
    }

    case WM_APP_LOG: {
        auto* p = reinterpret_cast<std::wstring*>(lParam);
        if (p) { appendLogLine(*p); delete p; }
        return 0;
    }

    case WM_APP_SET_IP: {
        auto* p = reinterpret_cast<std::wstring*>(lParam);
        if (p) {
            g_hostIp = *p;
            delete p;
            InvalidateRect(hwnd, nullptr, FALSE);
        }
        return 0;
    }

    case WM_APP_JOB_ID: {
        auto* p = reinterpret_cast<std::wstring*>(lParam);
        if (p) {
            g_activeJobId = *p;
            delete p;
            EnableWindow(g_hCancel, TRUE);
            InvalidateRect(g_hCancel, nullptr, FALSE);
        }
        return 0;
    }

    case WM_APP_STATUS: {
        auto* p = reinterpret_cast<std::wstring*>(lParam);
        if (p) {
            g_statusText = *p;
            delete p;
            InvalidateRect(hwnd, nullptr, FALSE);
        }
        return 0;
    }

    case WM_APP_SCAN_PROG: {
        auto* p = reinterpret_cast<ScanProgressMsg*>(lParam);
        if (p) {
            g_scanProgVisible = true;
            g_scanProgPct = p->percent;
            g_scanProgLabel = p->label;
            g_scanProgState = p->state;
            g_statusText = L"Scan " + std::to_wstring(p->percent) + L"% - " + p->label;
            delete p;
            InvalidateRect(hwnd, nullptr, FALSE);
        }
        return 0;
    }

    case WM_APP_TELEMETRY: {
        auto* p = reinterpret_cast<DeviceTelemetry*>(lParam);
        if (p) {
            g_telemetry = std::move(*p);
            delete p;
            if (!g_telemetry.ip.empty()) g_hostIp = g_telemetry.ip;
            upsertDiscoveredFromTelemetry(g_telemetry);

            std::wstring toner = g_telemetry.tonerPercent.has_value()
                ? (std::to_wstring(*g_telemetry.tonerPercent) + L"%")
                : (g_telemetry.tonerStatus.empty() ? L"N/A" : g_telemetry.tonerStatus);
            std::wstring drum = g_telemetry.drumPercent.has_value()
                ? (std::to_wstring(*g_telemetry.drumPercent) + L"%")
                : (g_telemetry.drumStatus.empty() ? L"N/A" : g_telemetry.drumStatus);
            std::wstring usb = g_telemetry.usbConnected.value_or(false) ? L"Yes" : L"No";
            appendLogLine(L"Telemetry OK: " + displayModelName() +
                          L" | USB: " + usb +
                          L" | Toner: " + toner +
                          L" | Drum: " + drum);
            positionPrinterRefreshBtn();
            updatePrinterListControls();
            InvalidateRect(hwnd, nullptr, FALSE);
        }
        return 0;
    }

    case WM_APP_DONE: {
        DWORD code = static_cast<DWORD>(wParam);
        CliMode finishedMode = static_cast<CliMode>(lParam);
        const bool probe  = (finishedMode == CliMode::Discover || finishedMode == CliMode::Telemetry);
        const bool silent = g_silentCheck;
        const bool wasConnecting = g_connecting;
        const bool wasAttach = g_attachRunning;
        g_attachRunning = false;
        g_silentCheck = false;
        g_connecting = false;
        stopScanAnimTimer();

        if (code == 0) {
            if ((finishedMode == CliMode::Telemetry || wasConnecting) && !g_hostIp.empty()) {
                g_isConnected = true;
                g_view = (g_view == ActiveView::Scanner || g_view == ActiveView::HealthInfo)
                    ? g_view : ActiveView::Printer;
                g_lastTabView = g_view;
            }
            g_connState = g_isConnected ? ConnState::Online : ConnState::Offline;
            g_statusText = L"Ready";
            if (finishedMode == CliMode::Scan && g_scanProgVisible) {
                g_scanProgPct = 100;
                g_scanProgState = ScanProgState::Done;
                if (g_scanProgLabel.empty() || g_scanProgLabel == L"Starting scan job...") {
                    g_scanProgLabel = L"Completed";
                }
            }
        } else {
            if (probe) g_telemetry = DeviceTelemetry{};

            if (wasConnecting && !g_isConnected) {
                std::wstring failedHost = g_hostIp;
                g_hostIp.clear();
                g_connState = ConnState::Error;
                g_statusText = L"Connection failed";
                g_busy = false;
                setWorkingState(false);
                relayoutWindow();
                MessageBoxW(
                    hwnd,
                    (L"Could not connect to " + failedHost + L":" + g_hostPort +
                     L".\n\nVerify the Android host app is running and reachable on your network.").c_str(),
                    L"Connection Failed",
                    MB_OK | MB_ICONERROR);
                return 0;
            }

            if (probe && silent) {
                g_connState = ConnState::Offline;
                g_statusText = L"Device not responding";
            } else {
                g_connState = ConnState::Error;
                g_statusText = L"Failed (open the log for details)";
            }
            if (finishedMode == CliMode::Scan && g_scanProgVisible) {
                g_scanProgState = ScanProgState::Error;
                g_scanProgLabel = L"Scan failed or canceled";
            }
        }

        g_busy = false;
        setWorkingState(false);
        relayoutWindow();

        // Detect whether the (now) connected printer is already attached to Windows
        syncWindowsAttachState();

        // Report the result of "Attach to Windows"
        if (wasAttach) {
            const bool fromTestPage = g_testPageAfterAttach;   // the print result dialog follows in that case
            if (code == 0) {
                // Don't just trust the exit code: confirm the queue really exists in Windows with this host
                PrintQueueInfo q = findBrotherBridgeQueue(g_hostIp);
                if (q.found) {
                    g_statusText = L"Printer attached to Windows";
                    appendLogLine(L"Attach OK: Windows printer \"" + q.name + L"\" -> " + q.port);
                    InvalidateRect(hwnd, nullptr, FALSE);
                    if (!fromTestPage) {
                        MessageBoxW(hwnd,
                            (L"The printer was attached to Windows successfully.\n\n"
                             L"Printer name:  " + q.name + L"\nPort:  " + q.port + L"\nDriver:  " + q.driver +
                             L"\n\nIt now appears in Settings > Printers & scanners and in the print dialog of any app.").c_str(),
                            L"Attach to Windows", MB_OK | MB_ICONINFORMATION);
                    }
                } else {
                    g_statusText = L"Attach finished - printer not found in Windows";
                    appendLogLine(L"WARN: Attach reported success but no \"BrotherBridge\" printer for host " + g_hostIp + L" was found in Windows.");
                    InvalidateRect(hwnd, nullptr, FALSE);
                    if (!fromTestPage) {
                        MessageBoxW(hwnd,
                            L"The attach command finished, but a \"BrotherBridge\" printer for this host was not found in the Windows printers list.\n\nOpen the log (bottom right) for details and try again.",
                            L"Attach to Windows", MB_OK | MB_ICONWARNING);
                    }
                }
            } else {
                g_statusText = L"Attach to Windows failed";
                InvalidateRect(hwnd, nullptr, FALSE);
                if (!fromTestPage) {
                    MessageBoxW(hwnd,
                        L"Could not attach the printer to Windows.\n\nThe administrator approval (UAC) may have been cancelled, or the setup failed. Open the log (bottom right) for details.",
                        L"Attach to Windows", MB_OK | MB_ICONERROR);
                }
            }
        }

        // "Test Page" chose to attach the printer to Windows first
        if (g_testPageAfterAttach) {
            g_testPageAfterAttach = false;
            if (code == 0) {
                startTestPagePrint(false);
            } else {
                MessageBoxW(hwnd,
                    L"Attaching the printer to Windows failed, so the test page was not printed.\n\nOpen the log (bottom right) for details.",
                    L"Test Page", MB_OK | MB_ICONERROR);
            }
        }
        return 0;
    }

    case WM_APP_TESTPAGE: {
        std::wstring* msg = reinterpret_cast<std::wstring*>(lParam);
        const int level = static_cast<int>(wParam);
        const std::wstring text = msg ? *msg : std::wstring();
        delete msg;

        g_busy = false;
        g_connState = g_isConnected ? ConnState::Online : ConnState::Offline;
        g_statusText = (level == 0) ? L"Test page failed"
                     : (level == 1) ? L"Test page sent"
                                    : L"Test page queued - check printer";
        setWorkingState(false);
        appendLogLine((level == 0 ? std::wstring(L"ERROR: ") : (level == 2 ? std::wstring(L"WARN: ") : std::wstring())) + text);
        relayoutWindow();
        MessageBoxW(hwnd, text.c_str(), L"Test Page",
            MB_OK | (level == 0 ? MB_ICONERROR : (level == 2 ? MB_ICONWARNING : MB_ICONINFORMATION)));
        return 0;
    }

    case WM_ACTIVATEAPP:
        if (wParam && g_isConnected && !g_busy.load()) syncWindowsAttachState();
        break;

    case WM_DESTROY:
        stopScanAnimTimer();
        if (g_hAboutIcon) { DestroyIcon(g_hAboutIcon); g_hAboutIcon = nullptr; }
        if (g_fTitle)   DeleteObject(g_fTitle);
        if (g_fBold)    DeleteObject(g_fBold);
        if (g_fBody)    DeleteObject(g_fBody);
        if (g_fSmall)   DeleteObject(g_fSmall);
        if (g_fSection) DeleteObject(g_fSection);
        if (g_fMono)    DeleteObject(g_fMono);
        if (g_brWhite)  DeleteObject(g_brWhite);
        if (g_brStrip)  DeleteObject(g_brStrip);
        if (g_brLog)    DeleteObject(g_brLog);
        PostQuitMessage(0);
        return 0;
    }

    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

// Embedded transparent 48x48 PNG app icon fallback (used if compiled without app.rc)
static const unsigned char kEmbeddedAppIconPng[] = {
    0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52, 0x00, 0x00, 0x00, 0x30,
    0x00, 0x00, 0x00, 0x30, 0x08, 0x06, 0x00, 0x00, 0x00, 0x57, 0x02, 0xF9, 0x87, 0x00, 0x00, 0x0F, 0x8F, 0x49, 0x44, 0x41,
    0x54, 0x68, 0xDE, 0xCD, 0x5A, 0x79, 0x74, 0x5C, 0xD5, 0x79, 0xFF, 0x7D, 0xF7, 0xBD, 0x37, 0xEF, 0xCD, 0xA6, 0x91, 0x34,
    0x92, 0xC6, 0xBB, 0x8D, 0x77, 0x49, 0x36, 0x78, 0xC3, 0xC2, 0x78, 0xC3, 0x60, 0x83, 0xD9, 0x02, 0x84, 0x10, 0x92, 0x12,
    0x20, 0x75, 0xD8, 0xDC, 0xC3, 0x92, 0xA5, 0x39, 0x94, 0xA6, 0x69, 0x13, 0xDA, 0xF4, 0xF4, 0xD0, 0xD0, 0x70, 0x72, 0x80,
    0xDA, 0xD4, 0x09, 0x04, 0x28, 0x60, 0x0A, 0x25, 0xA1, 0x18, 0x30, 0x2E, 0x5E, 0xB0, 0xB1, 0x8D, 0x31, 0x36, 0x18, 0x5B,
    0xB2, 0x05, 0x36, 0x06, 0x2F, 0xDA, 0x2C, 0x59, 0xA3, 0xD1, 0x2C, 0x6F, 0xB9, 0xF7, 0xEB, 0x1F, 0x33, 0x23, 0xCD, 0x48,
    0xB2, 0x2D, 0x9B, 0xF6, 0x9C, 0xCE, 0x39, 0x77, 0xCE, 0x9B, 0xF7, 0xEE, 0xBC, 0xF7, 0xAD, 0xBF, 0xEF, 0xF7, 0xDD, 0xFB,
    0x08, 0x5F, 0xE3, 0x13, 0x89, 0xD5, 0xE4, 0x0F, 0xE9, 0x1C, 0x6F, 0xC1, 0x00, 0x10, 0x6F, 0xA9, 0x3F, 0x67, 0x19, 0xE8,
    0x6B, 0x08, 0x5E, 0xF4, 0x5F, 0x76, 0xBB, 0x61, 0x77, 0x1D, 0x83, 0xED, 0xC9, 0xBC, 0x60, 0x34, 0x80, 0xB0, 0x64, 0xEA,
    0x1A, 0xCC, 0x92, 0x11, 0x20, 0x23, 0xD8, 0x4F, 0x99, 0x73, 0x51, 0x84, 0xBE, 0x9E, 0xC5, 0x19, 0x5E, 0xAA, 0x0D, 0xC9,
    0xC4, 0x09, 0x58, 0xBE, 0x80, 0x08, 0xCF, 0xF8, 0xBB, 0xB0, 0x51, 0x39, 0x77, 0x28, 0x99, 0xD1, 0xE1, 0xA4, 0xF9, 0xAB,
    0x40, 0x5A, 0x10, 0x00, 0x81, 0x55, 0x8A, 0x65, 0xAA, 0x85, 0xED, 0x13, 0x47, 0xDD, 0xB6, 0x6D, 0x4D, 0x89, 0x5D, 0xBF,
    0x48, 0x64, 0x9C, 0x94, 0x0A, 0x86, 0xAB, 0xA0, 0x07, 0xA2, 0x85, 0x62, 0x9C, 0xB5, 0x47, 0xE8, 0x5C, 0xAD, 0xAE, 0x9C,
    0x6E, 0x24, 0x4E, 0x7E, 0x85, 0xB2, 0xEA, 0x65, 0x96, 0x7F, 0xC2, 0x9D, 0xD5, 0x5A, 0x70, 0xD4, 0x65, 0xA4, 0x87, 0x16,
    0x42, 0x18, 0x35, 0x20, 0x51, 0x01, 0x50, 0x00, 0x80, 0x96, 0x9F, 0x0E, 0x70, 0x12, 0xAC, 0x4E, 0x40, 0xB9, 0xF5, 0xEC,
    0x75, 0x6F, 0x94, 0xA9, 0x23, 0xEB, 0xD3, 0x9F, 0xFD, 0xBE, 0xE1, 0x64, 0xFD, 0x53, 0x99, 0x70, 0xF9, 0x28, 0x08, 0x23,
    0x74, 0x4E, 0xDE, 0xA0, 0x73, 0x11, 0x3E, 0xD3, 0x56, 0x4F, 0x46, 0xF4, 0x7C, 0xBD, 0xA4, 0xEE, 0xF1, 0x1A, 0x2D, 0x32,
    0xE9, 0x76, 0xD2, 0xC3, 0x37, 0x80, 0xB4, 0x51, 0x80, 0x02, 0xBC, 0x74, 0x5C, 0x79, 0xC9, 0x13, 0xF0, 0xBA, 0x3B, 0x58,
    0xD9, 0x29, 0x00, 0x4C, 0xC2, 0x0C, 0x40, 0x0F, 0x96, 0x93, 0x1E, 0xAA, 0x20, 0xCD, 0x5F, 0x0A, 0x12, 0x00, 0xCB, 0x23,
    0xEC, 0x25, 0x5E, 0x95, 0xF1, 0xFD, 0x7F, 0x88, 0x6F, 0xBF, 0xB7, 0xDE, 0x3B, 0xF9, 0xA9, 0xB4, 0x2A, 0x6A, 0xF8, 0x6C,
    0x95, 0xA0, 0xB3, 0x0B, 0x1B, 0x42, 0x57, 0xCB, 0x3E, 0x2A, 0x9F, 0xF6, 0xD3, 0xB0, 0x7F, 0xE2, 0x3D, 0x37, 0x0B, 0x7F,
    0xEC, 0xC7, 0x20, 0xDF, 0x24, 0xA8, 0x4C, 0x52, 0xA5, 0x9B, 0xEA, 0x65, 0x57, 0xE3, 0x47, 0x5E, 0xE7, 0xA7, 0xF5, 0x32,
    0xD1, 0x78, 0x8C, 0x9D, 0xCE, 0x6E, 0x96, 0x69, 0x97, 0xC8, 0x20, 0x90, 0xD0, 0xC9, 0x57, 0x16, 0xD4, 0xC2, 0x13, 0x86,
    0xE9, 0x65, 0xE7, 0xD7, 0x6A, 0x25, 0x13, 0x67, 0x0A, 0xFF, 0xB0, 0x5A, 0x08, 0x33, 0x08, 0x76, 0xF7, 0xAB, 0x74, 0xCB,
    0x6F, 0xD2, 0x8D, 0x2B, 0x57, 0x77, 0x7C, 0xFC, 0x48, 0xA2, 0x24, 0x56, 0xCB, 0xB9, 0x48, 0x1A, 0x54, 0x38, 0xD1, 0xA0,
    0xAD, 0xCF, 0x8C, 0x4C, 0x6B, 0x03, 0x45, 0xE6, 0x3F, 0x59, 0x69, 0x8E, 0xB8, 0xFE, 0x27, 0x64, 0x96, 0x2F, 0x07, 0x2B,
    0x4B, 0xA5, 0x8E, 0xED, 0x76, 0xDB, 0x36, 0xAF, 0x71, 0x8E, 0xBE, 0xF1, 0x01, 0x94, 0xDD, 0x69, 0x0C, 0x5D, 0x12, 0xD1,
    0xCB, 0xA6, 0x8D, 0x20, 0xB3, 0x62, 0x28, 0x69, 0x56, 0x04, 0x20, 0xC1, 0x32, 0x7D, 0x92, 0xED, 0x8E, 0x16, 0x2F, 0xBE,
    0xF7, 0x98, 0xDB, 0xB4, 0xF6, 0x24, 0xC8, 0x57, 0xEA, 0x1B, 0x76, 0xC5, 0x2C, 0xA3, 0x6A, 0xFE, 0xD5, 0x22, 0x30, 0x72,
    0x06, 0x48, 0xD8, 0x6C, 0x77, 0x3C, 0x61, 0x1F, 0x79, 0xE5, 0x5F, 0xBA, 0xB6, 0xDC, 0x7F, 0xC2, 0xAC, 0xAA, 0x66, 0x10,
    0x0D, 0xCA, 0x0B, 0xFA, 0xD9, 0xE0, 0x9D, 0x0B, 0x08, 0x23, 0xB6, 0xE8, 0x5A, 0x32, 0xCB, 0xEF, 0x87, 0x4C, 0x77, 0xBB,
    0x27, 0x76, 0xFC, 0xBB, 0x7D, 0xE8, 0xE9, 0xD7, 0xD9, 0x4B, 0xB6, 0x58, 0x93, 0x1E, 0xA8, 0xD6, 0x23, 0x35, 0xB7, 0x90,
    0x51, 0x52, 0x07, 0x61, 0x8C, 0x00, 0x91, 0x05, 0xCE, 0x19, 0x88, 0xC0, 0x60, 0xCE, 0xE8, 0xE5, 0x33, 0x9A, 0xCC, 0x11,
    0xD7, 0x7F, 0xE0, 0x75, 0x35, 0xBC, 0x9D, 0x69, 0x7C, 0xE2, 0x2D, 0xE7, 0xF8, 0xDB, 0x3B, 0xAC, 0x71, 0xCB, 0xAE, 0xD5,
    0x2B, 0x2E, 0xFA, 0x36, 0x99, 0xE5, 0x0F, 0x18, 0xB1, 0xCB, 0x0E, 0xD8, 0xC0, 0x73, 0x3E, 0x40, 0x0E, 0x36, 0x39, 0xB5,
    0x33, 0x4D, 0xB0, 0x42, 0x95, 0x79, 0x4F, 0x91, 0xC8, 0x9C, 0xD0, 0x7D, 0xB1, 0x39, 0xE5, 0x10, 0x86, 0xE5, 0x36, 0xAD,
    0x7B, 0x31, 0xB9, 0xEB, 0x27, 0xAB, 0xCD, 0x91, 0xDF, 0x64, 0x7F, 0xED, 0x5F, 0xDD, 0xA5, 0x97, 0x4C, 0xFA, 0x11, 0xE9,
    0xA1, 0x3A, 0xB0, 0x17, 0x60, 0xA7, 0xA3, 0x49, 0xA5, 0x9B, 0x1A, 0x39, 0x75, 0xB4, 0x5E, 0x65, 0x9A, 0x0F, 0xB2, 0x9B,
    0x68, 0x23, 0xF6, 0x24, 0x69, 0xE6, 0x50, 0x32, 0x4A, 0x66, 0x68, 0x81, 0x11, 0x0B, 0x7D, 0xB1, 0x4B, 0xC2, 0xEC, 0x74,
    0x6C, 0x4D, 0x7D, 0xF2, 0xD0, 0xFB, 0xC2, 0xAA, 0x3A, 0x42, 0x7A, 0x30, 0x21, 0x4F, 0xEE, 0x7E, 0x4F, 0x7D, 0xF9, 0xDA,
    0x11, 0x11, 0xA8, 0x54, 0x94, 0xF5, 0x00, 0xEC, 0x64, 0xDB, 0xFF, 0x52, 0x08, 0x65, 0xA7, 0x6B, 0xEC, 0x26, 0x4A, 0x20,
    0xF4, 0x12, 0x65, 0xB7, 0xBB, 0xA1, 0xBA, 0x55, 0x63, 0x8D, 0xA1, 0x8B, 0xFF, 0x81, 0xF4, 0xE0, 0x7C, 0x78, 0xE9, 0x6E,
    0xD9, 0xFD, 0xC5, 0x0E, 0xAF, 0x63, 0xE7, 0x16, 0xAF, 0x63, 0xE7, 0x7E, 0x95, 0x39, 0x11, 0x27, 0xCD, 0xA7, 0x00, 0x02,
    0x4B, 0x9B, 0x84, 0xAF, 0xAC, 0x44, 0x8F, 0xCE, 0x9C, 0xA4, 0x47, 0xEB, 0xE6, 0x6B, 0xA1, 0xB1, 0x75, 0xD0, 0xFC, 0x61,
    0x96, 0xC9, 0xCD, 0x6E, 0xF3, 0xFA, 0xBF, 0xE9, 0xDE, 0xBE, 0xEC, 0xA0, 0x30, 0xCB, 0x7D, 0x60, 0x19, 0x27, 0x3D, 0x9C,
    0x00, 0x58, 0x0E, 0x36, 0x91, 0xF5, 0xB3, 0x2C, 0x9C, 0x0A, 0x7A, 0xB0, 0x0B, 0x50, 0xDD, 0x2A, 0x19, 0x37, 0xF4, 0xE8,
    0xAC, 0x2B, 0x49, 0xF3, 0x2F, 0x50, 0xE9, 0xA6, 0xBD, 0xEE, 0xF1, 0xB5, 0x2F, 0x3A, 0xC7, 0xDE, 0xF8, 0x40, 0x0B, 0x8F,
    0x97, 0xBE, 0x11, 0x37, 0x8C, 0x11, 0xC1, 0x51, 0x53, 0x48, 0x0F, 0xC4, 0x00, 0x10, 0xBC, 0x74, 0xAB, 0x4C, 0x7D, 0xD5,
    0xE8, 0x36, 0xAD, 0xDB, 0xEC, 0x1C, 0x7B, 0x73, 0xAB, 0x6F, 0xD8, 0x55, 0x17, 0x1A, 0xC3, 0x96, 0x7E, 0x57, 0xF8, 0x87,
    0xCC, 0xD7, 0xCB, 0xA7, 0x5F, 0xA9, 0x92, 0xF1, 0x5F, 0x09, 0xFF, 0x10, 0x17, 0x10, 0x0A, 0x60, 0x75, 0x36, 0x12, 0xE9,
    0x67, 0x91, 0x02, 0x04, 0x80, 0x89, 0x48, 0x32, 0x0B, 0x25, 0x02, 0x61, 0xCD, 0x6D, 0x5E, 0xB7, 0x51, 0x0B, 0x8D, 0x25,
    0xE7, 0xE8, 0x1B, 0xDB, 0xED, 0xAF, 0x56, 0x37, 0x84, 0xEA, 0x7E, 0x37, 0x55, 0xAF, 0x98, 0x7D, 0x37, 0xE9, 0xC1, 0xD9,
    0x20, 0x2D, 0x02, 0xCE, 0xA1, 0x22, 0x11, 0x44, 0x68, 0x74, 0x97, 0x5E, 0x3E, 0x73, 0xA7, 0xD7, 0xBE, 0xF3, 0xA9, 0xEE,
    0x6D, 0xDF, 0xFF, 0x4F, 0x5F, 0x7C, 0xEF, 0x3E, 0xDF, 0x88, 0xEB, 0x2E, 0x52, 0xDD, 0x5F, 0x6C, 0x12, 0x81, 0xB0, 0x02,
    0x84, 0x47, 0x44, 0xDC, 0x97, 0x66, 0xFC, 0x9F, 0x15, 0x32, 0x40, 0x68, 0x2A, 0xD3, 0x1C, 0x64, 0x69, 0xFB, 0x41, 0x42,
    0x45, 0x96, 0xBC, 0x77, 0xB5, 0x16, 0x1E, 0xFF, 0x30, 0x48, 0x1F, 0xC1, 0x6E, 0xBC, 0x49, 0xA5, 0x8F, 0x37, 0x28, 0xBB,
    0xBD, 0x09, 0xCC, 0x2C, 0xCC, 0x8A, 0x61, 0x22, 0x30, 0xAC, 0x9A, 0x8C, 0xC8, 0x50, 0xB0, 0x77, 0x54, 0x26, 0x3E, 0xFB,
    0x79, 0x7C, 0xDD, 0x82, 0x35, 0x60, 0xA5, 0x91, 0x66, 0xA6, 0x85, 0x35, 0x34, 0x09, 0x28, 0x79, 0x2E, 0x85, 0x4C, 0x3F,
    0x77, 0xA2, 0xA6, 0x14, 0x99, 0x95, 0xDD, 0xA4, 0xEC, 0x24, 0x84, 0x19, 0x22, 0x5F, 0xD9, 0xC5, 0x60, 0x55, 0xEE, 0x75,
    0xEE, 0x7E, 0xC5, 0x39, 0xFC, 0xD2, 0x1F, 0xDD, 0xD6, 0x4D, 0x9F, 0xAB, 0x4C, 0x4B, 0x02, 0x00, 0x84, 0x15, 0x0B, 0x1B,
    0xB1, 0x4B, 0x26, 0xF8, 0x46, 0xDF, 0x7C, 0xBD, 0x1E, 0xA9, 0xBD, 0x92, 0x7C, 0xE5, 0x73, 0x85, 0x35, 0xE4, 0x35, 0xB0,
    0x4C, 0x42, 0xF8, 0x18, 0x50, 0x7D, 0xAD, 0x4D, 0x05, 0xCF, 0x3F, 0x6D, 0x3D, 0xA0, 0x33, 0x59, 0x9B, 0x99, 0xE1, 0x7A,
    0x1E, 0x5C, 0xD7, 0x03, 0x40, 0xD0, 0x34, 0x0D, 0x3E, 0x9F, 0x0E, 0x25, 0x25, 0x6C, 0xC7, 0x85, 0xAE, 0x0B, 0x32, 0x60,
    0xFB, 0xAD, 0x89, 0xCB, 0x67, 0x90, 0xAF, 0x74, 0xAC, 0xF3, 0xE5, 0xEA, 0x4F, 0x65, 0xBC, 0xFE, 0x28, 0x8C, 0xD2, 0x24,
    0x48, 0xF7, 0xB2, 0x22, 0x78, 0x3A, 0xDC, 0xCE, 0xA0, 0x16, 0xA9, 0x19, 0x61, 0x8E, 0xFE, 0xCE, 0x54, 0xE5, 0xC6, 0xBF,
    0xC8, 0x1C, 0x78, 0xF2, 0x23, 0x97, 0x7D, 0x69, 0x57, 0x2A, 0xB6, 0x7C, 0x06, 0x84, 0xA6, 0xC1, 0x76, 0x5C, 0x28, 0x29,
    0x01, 0x10, 0x0C, 0x43, 0x87, 0xA1, 0x6B, 0xC8, 0xA3, 0xD1, 0xA9, 0x14, 0xA1, 0xD3, 0x09, 0x2F, 0x3D, 0x17, 0xE9, 0x44,
    0x2B, 0xA4, 0x13, 0x07, 0x00, 0x91, 0xCD, 0x01, 0x0D, 0x66, 0x78, 0x18, 0x9C, 0x54, 0x3B, 0x94, 0x97, 0xCA, 0xCF, 0xD5,
    0x00, 0x58, 0x39, 0x8F, 0x3A, 0x00, 0xEC, 0x2C, 0xFF, 0x29, 0xFA, 0x08, 0x00, 0x26, 0x00, 0x1F, 0x00, 0x0F, 0x40, 0x06,
    0x80, 0x04, 0xC0, 0xA4, 0x07, 0x60, 0x05, 0xA2, 0xC8, 0x24, 0x8E, 0x83, 0xB9, 0xA7, 0x04, 0x28, 0xCD, 0x17, 0x86, 0x3F,
    0x1C, 0x23, 0x4D, 0xF7, 0xF1, 0xA9, 0x42, 0x8B, 0x4E, 0x25, 0xBC, 0x27, 0x15, 0x25, 0x4F, 0xEC, 0x17, 0x1B, 0x36, 0xBE,
    0x3B, 0x71, 0xDC, 0xB8, 0x31, 0x4B, 0x04, 0x89, 0x48, 0x16, 0x87, 0xE4, 0x89, 0x97, 0xFE, 0xE3, 0x8D, 0xD7, 0xAF, 0xBE,
    0x6A, 0xF1, 0xF4, 0x48, 0x49, 0x68, 0x86, 0x52, 0x59, 0xF7, 0x33, 0x83, 0xF2, 0xA9, 0x4E, 0x44, 0x4C, 0x39, 0x36, 0x50,
    0x90, 0xFD, 0x60, 0x80, 0xF2, 0xD1, 0x92, 0x2B, 0xB4, 0x2C, 0x84, 0x46, 0xF1, 0xAE, 0xEE, 0x5D, 0x6F, 0xAC, 0x59, 0xB7,
    0xFB, 0xBB, 0x37, 0x5F, 0x7B, 0x1D, 0x09, 0x2D, 0x0A, 0x30, 0x98, 0xB9, 0xEB, 0x8B, 0xC3, 0x47, 0xDF, 0x5D, 0x30, 0x7F,
    0x61, 0x43, 0x20, 0x3A, 0x49, 0x19, 0xBA, 0x36, 0xA0, 0x12, 0xFA, 0x00, 0x31, 0x0F, 0x22, 0x81, 0xE4, 0x89, 0x7A, 0x3C,
    0xB1, 0x62, 0xE5, 0x98, 0x29, 0x53, 0x26, 0x3F, 0x16, 0xF0, 0x5B, 0x4B, 0x88, 0x01, 0x22, 0x42, 0x4B, 0x5B, 0xFB, 0xDA,
    0x54, 0xDA, 0x6E, 0x8C, 0x55, 0x95, 0x3D, 0xEC, 0xF7, 0xFB, 0xA7, 0x41, 0xF1, 0x80, 0x71, 0xC8, 0x60, 0x30, 0x28, 0x77,
    0xAD, 0xB7, 0x3D, 0xA0, 0x82, 0x78, 0x60, 0x30, 0x40, 0x04, 0xCB, 0x32, 0x3E, 0xC9, 0xB8, 0xDE, 0x4F, 0x3D, 0xC5, 0xD7,
    0xC4, 0x2A, 0x4A, 0x96, 0x32, 0x03, 0xC4, 0x80, 0xDF, 0x6F, 0x6D, 0x58, 0xF9, 0x6F, 0xAB, 0xEE, 0xBE, 0xFB, 0xCE, 0x3B,
    0x0E, 0x96, 0x0E, 0x99, 0x02, 0xCE, 0x21, 0x6C, 0x24, 0x56, 0xD3, 0x13, 0x4A, 0x62, 0xA0, 0x9C, 0xE8, 0x6C, 0x3E, 0x4A,
    0x66, 0xF8, 0x3C, 0xFF, 0xA5, 0x97, 0x5C, 0xFC, 0xBD, 0x80, 0xDF, 0x5A, 0x94, 0xBF, 0xE2, 0xBA, 0x6E, 0xFA, 0xBF, 0x37,
    0x6C, 0xDB, 0x58, 0x77, 0xE1, 0xB4, 0x85, 0xA6, 0x69, 0xD6, 0x32, 0x73, 0x6F, 0x89, 0xEB, 0x73, 0x13, 0x02, 0x41, 0x14,
    0x1C, 0xD3, 0x00, 0x73, 0x04, 0x08, 0xC4, 0x0C, 0xD3, 0x32, 0x6B, 0xEB, 0x2E, 0x9C, 0xB6, 0xF0, 0xAD, 0x77, 0xDE, 0x7B,
    0xD7, 0x71, 0xBD, 0x14, 0x11, 0x01, 0x04, 0xF8, 0x2D, 0x73, 0xC1, 0xC2, 0xF9, 0x75, 0xB7, 0x95, 0x54, 0x4E, 0x0A, 0x74,
    0x36, 0x7F, 0x49, 0x03, 0x45, 0x8D, 0xE8, 0x6B, 0x7D, 0xA1, 0x69, 0x00, 0x3A, 0xE9, 0xF9, 0x67, 0x1E, 0x9D, 0x31, 0x24,
    0x56, 0x79, 0x1B, 0x11, 0xE9, 0x79, 0x9F, 0x37, 0xB7, 0xB6, 0xED, 0xD9, 0xB2, 0xF5, 0xC3, 0xC3, 0x53, 0xA7, 0x4C, 0xBC,
    0x4A, 0x08, 0x61, 0xF4, 0x58, 0x92, 0xFA, 0x80, 0x36, 0x0D, 0x12, 0xBF, 0x29, 0xAB, 0x9C, 0x46, 0x42, 0x9F, 0x52, 0x33,
    0xEE, 0xCA, 0x1D, 0x1F, 0x7E, 0x7C, 0xA4, 0xA5, 0xA5, 0x7D, 0x0F, 0x72, 0xF7, 0x23, 0x41, 0xDA, 0x90, 0x58, 0xE5, 0xAD,
    0xCF, 0xAE, 0x7A, 0x64, 0x16, 0x90, 0x10, 0x42, 0x68, 0xFD, 0x50, 0x52, 0xEB, 0xC3, 0x77, 0xD0, 0xD9, 0xBC, 0x8F, 0x6E,
    0xBC, 0x79, 0x59, 0xF9, 0xB2, 0xDB, 0xBF, 0xF9, 0x50, 0x49, 0x38, 0x74, 0x49, 0x36, 0xA6, 0x01, 0xE9, 0x49, 0x67, 0xDD,
    0xFA, 0x6D, 0xCF, 0xD5, 0x4C, 0x1E, 0x17, 0x99, 0x3A, 0x65, 0xE2, 0xB7, 0x08, 0x42, 0x2F, 0xB4, 0x2A, 0x51, 0xEE, 0x8B,
    0x8A, 0xDC, 0x90, 0x1B, 0x54, 0xFC, 0xBB, 0xD8, 0x55, 0x60, 0x00, 0xA6, 0xCF, 0x57, 0xAE, 0x69, 0x7A, 0x43, 0xE3, 0xE7,
    0x87, 0x0F, 0x55, 0x4F, 0x1A, 0x3B, 0x47, 0xD3, 0x84, 0x0E, 0x06, 0x34, 0x4D, 0x2B, 0x8D, 0x44, 0xC2, 0xBE, 0xD6, 0x0E,
    0xEF, 0xBD, 0x1D, 0x5B, 0xD6, 0xA4, 0x0B, 0x65, 0xB5, 0x93, 0x6D, 0xC5, 0x21, 0xA4, 0x94, 0x02, 0x00, 0xBA, 0xFF, 0xDE,
    0xDB, 0xE7, 0x86, 0xC3, 0xE1, 0x25, 0xAE, 0xEB, 0x39, 0x8E, 0xED, 0xDA, 0x9E, 0x23, 0xDD, 0x96, 0xD6, 0xF6, 0x3D, 0xEF,
    0xAE, 0xDF, 0xBA, 0x7B, 0xE6, 0xF4, 0xA9, 0xF3, 0xA5, 0x64, 0xE1, 0x38, 0x8E, 0xED, 0x38, 0x6E, 0x6E, 0x78, 0xB6, 0xED,
    0xB8, 0xB6, 0xED, 0x38, 0xB6, 0xED, 0xB8, 0x76, 0x26, 0x37, 0xEC, 0x9E, 0xE1, 0x14, 0x1C, 0xBB, 0xB6, 0xED, 0xE6, 0x46,
    0xC1, 0x39, 0xA9, 0x58, 0x4C, 0xBF, 0xA0, 0x7A, 0xFE, 0x86, 0x4D, 0xDB, 0x3E, 0x69, 0x69, 0x6D, 0xFF, 0xD8, 0x75, 0xA5,
    0xEB, 0x38, 0xAE, 0xED, 0xB8, 0xAE, 0x13, 0x0A, 0x05, 0x2F, 0x5D, 0x7E, 0xD7, 0x77, 0xE6, 0x03, 0x10, 0x9E, 0x2C, 0x06,
    0x37, 0xBD, 0x28, 0x7C, 0x84, 0x20, 0xA0, 0x54, 0xDF, 0xBC, 0xE5, 0xC3, 0xD6, 0x4F, 0xF6, 0x34, 0xFC, 0x3A, 0x91, 0x48,
    0x05, 0x95, 0x52, 0x64, 0x18, 0xBA, 0x3C, 0xDE, 0xD4, 0xF6, 0xD9, 0xC7, 0x7B, 0x1A, 0x0E, 0xBD, 0xBE, 0x66, 0xFD, 0x6A,
    0xDB, 0x76, 0x36, 0xB9, 0xAE, 0xAB, 0xF7, 0x58, 0x91, 0x09, 0x44, 0x80, 0x10, 0xA4, 0x34, 0x2D, 0x8F, 0x16, 0x94, 0xCD,
    0x61, 0x2E, 0xAE, 0x51, 0x9E, 0x94, 0xC4, 0x4A, 0x11, 0x33, 0x65, 0x13, 0x83, 0xB3, 0xD3, 0x74, 0x43, 0x97, 0xA6, 0xA9,
    0x37, 0xED, 0xD9, 0xDB, 0x78, 0xE8, 0xB7, 0x4F, 0x3C, 0xF7, 0xE8, 0xF0, 0x61, 0x55, 0x13, 0x5D, 0xCF, 0xD3, 0x84, 0x10,
    0x1C, 0x0A, 0xFA, 0x93, 0xC9, 0x64, 0xB2, 0x19, 0xA8, 0xD0, 0x34, 0x41, 0x2A, 0x5F, 0x13, 0x22, 0xB1, 0x9A, 0x9E, 0x8A,
    0x47, 0xB9, 0x22, 0x41, 0x8F, 0x3E, 0xF6, 0x44, 0xE5, 0xD2, 0xCB, 0xE7, 0xDF, 0xE9, 0xD8, 0xF6, 0x68, 0xD7, 0xF1, 0x34,
    0x06, 0x93, 0x10, 0x42, 0x59, 0x7E, 0xCB, 0x35, 0x7D, 0x86, 0x97, 0xCE, 0xD8, 0xBA, 0x6D, 0x3B, 0x06, 0x33, 0x8B, 0x82,
    0xC6, 0x89, 0x49, 0x13, 0xD8, 0xBF, 0xFF, 0xD0, 0xE6, 0xDB, 0xBE, 0x77, 0xCF, 0x7A, 0x40, 0xB8, 0x03, 0x47, 0xBE, 0xA7,
    0x3F, 0xFD, 0xEC, 0x8A, 0x45, 0xB5, 0xD5, 0xE3, 0x17, 0xB2, 0x52, 0x05, 0xC1, 0xC7, 0x4C, 0x82, 0xD8, 0x34, 0x4D, 0xD7,
    0x6F, 0x59, 0x9E, 0x63, 0x3B, 0x7A, 0xDA, 0xCE, 0x18, 0x52, 0x31, 0x11, 0x00, 0xC3, 0xD0, 0xA5, 0x69, 0x9A, 0x5F, 0xAD,
    0x7B, 0x77, 0xEB, 0xAA, 0x1F, 0xDE, 0x77, 0x4F, 0x4B, 0x24, 0xD6, 0xD3, 0x7A, 0x72, 0x5F, 0x2A, 0x41, 0xCC, 0x5C, 0x35,
    0x34, 0x56, 0x79, 0x5B, 0xC0, 0x32, 0x27, 0xF4, 0x02, 0x62, 0x7F, 0x76, 0x45, 0x45, 0x90, 0x48, 0x60, 0x02, 0xC6, 0x9D,
    0x37, 0x72, 0xDA, 0xBF, 0xAE, 0xFC, 0xF5, 0xAE, 0xE5, 0x77, 0xDF, 0xB5, 0x6F, 0x00, 0x32, 0x46, 0x8F, 0x3F, 0xB9, 0xA2,
    0xFA, 0x1B, 0x57, 0x5D, 0x72, 0x6F, 0x30, 0x10, 0x98, 0x55, 0x78, 0x95, 0x4F, 0xC5, 0xDD, 0x88, 0xC0, 0x9C, 0x7D, 0xBE,
    0x6D, 0x3B, 0x07, 0x41, 0x78, 0x1D, 0x40, 0x6B, 0xE1, 0xE4, 0x7E, 0x0A, 0x74, 0x74, 0x74, 0x9A, 0x9E, 0x27, 0x05, 0x83,
    0x7B, 0xE0, 0x9B, 0xB9, 0xF8, 0x21, 0x94, 0xAB, 0x59, 0xBD, 0x48, 0xCF, 0x00, 0x33, 0xFC, 0xA6, 0x75, 0xC1, 0xE2, 0x45,
    0xF3, 0xEE, 0xFC, 0xDD, 0xD3, 0xCF, 0x3E, 0x35, 0x6C, 0x58, 0xCC, 0xA1, 0x02, 0x15, 0x8F, 0x35, 0xB5, 0x18, 0xF3, 0xE7,
    0xCE, 0xBC, 0xC3, 0x6F, 0x59, 0x33, 0xA0, 0x7A, 0x0B, 0x5C, 0xFE, 0xEF, 0x7D, 0x6B, 0x48, 0x2E, 0x08, 0x7B, 0x6A, 0x85,
    0x27, 0xA5, 0xE8, 0xE8, 0xE8, 0x34, 0xFB, 0x62, 0x5C, 0x3F, 0x32, 0x27, 0xA5, 0x2A, 0x06, 0x45, 0xCE, 0x17, 0xA5, 0x81,
    0x10, 0x92, 0x0A, 0x8E, 0x08, 0x00, 0xC4, 0xD0, 0x58, 0xC5, 0x9F, 0xDF, 0x78, 0xFD, 0xE5, 0x57, 0x92, 0x10, 0xAA, 0xA8,
    0x68, 0xB1, 0x12, 0x9A, 0x26, 0x62, 0x44, 0x24, 0xB2, 0xE5, 0xA3, 0x58, 0xF2, 0xC2, 0x23, 0xA6, 0xDE, 0xE7, 0x16, 0x4E,
    0x50, 0x4A, 0xD1, 0x19, 0xD9, 0x68, 0x8E, 0x3B, 0x11, 0x9F, 0x02, 0xCE, 0xB9, 0x27, 0x68, 0x06, 0x06, 0x7B, 0xA1, 0x6B,
    0x01, 0x1F, 0xB4, 0xB1, 0xBD, 0x97, 0xF3, 0x82, 0x6A, 0x60, 0xCE, 0x12, 0x24, 0x51, 0x18, 0x98, 0x7D, 0xBC, 0x9B, 0x55,
    0x76, 0x40, 0xC6, 0x49, 0x83, 0xA3, 0xD3, 0x7D, 0xB0, 0x9A, 0xF3, 0x0D, 0x09, 0xD1, 0x80, 0x7D, 0x46, 0x5F, 0x55, 0xE8,
    0x34, 0xA4, 0x97, 0xE8, 0x54, 0x93, 0x8A, 0xA9, 0x46, 0x16, 0xBC, 0xB8, 0x8F, 0x26, 0x3C, 0xD8, 0x7E, 0xA0, 0x98, 0xB3,
    0x80, 0x80, 0xEE, 0x44, 0xF2, 0xE4, 0xB1, 0xA6, 0xB6, 0x83, 0x82, 0x48, 0x9E, 0xB9, 0xCA, 0xD2, 0x60, 0x9B, 0xA9, 0x53,
    0xF6, 0x7E, 0x8A, 0x95, 0x36, 0x74, 0x48, 0xE5, 0x79, 0x91, 0x92, 0x50, 0x94, 0x72, 0x5E, 0xEB, 0xD5, 0xFE, 0x4C, 0x0A,
    0xE4, 0x88, 0x14, 0xF5, 0xD8, 0x85, 0xD0, 0xDA, 0xD6, 0xBE, 0xFF, 0xD6, 0x65, 0x7F, 0xF9, 0xAB, 0x44, 0x77, 0xEA, 0x24,
    0x09, 0x62, 0x02, 0xA0, 0x98, 0x91, 0x4E, 0x67, 0x58, 0xA9, 0xAF, 0x21, 0x2C, 0x00, 0x21, 0x08, 0x7E, 0xBF, 0x45, 0x79,
    0x0F, 0x2B, 0xC5, 0x64, 0x9A, 0x46, 0xE4, 0xE5, 0xE7, 0x1E, 0x7B, 0xB0, 0xB4, 0x24, 0xBC, 0xB0, 0xC7, 0x18, 0x3C, 0x58,
    0x0F, 0x30, 0xF7, 0xB3, 0xA4, 0xDF, 0x32, 0x53, 0x42, 0x50, 0xE3, 0x57, 0x47, 0x8E, 0x37, 0x99, 0xA6, 0x4F, 0xD9, 0xB6,
    0x43, 0x4B, 0x2F, 0x5F, 0xE0, 0xFF, 0x8B, 0xBB, 0xFE, 0xAC, 0xC6, 0xF0, 0xE9, 0x41, 0x95, 0xC7, 0x74, 0x2E, 0x4E, 0xA4,
    0xA2, 0xFB, 0x51, 0x7F, 0x0F, 0x09, 0x12, 0x70, 0x3D, 0x99, 0x5C, 0xB9, 0xEA, 0xA5, 0x86, 0x35, 0x6F, 0xAD, 0x4F, 0x99,
    0xA6, 0xC9, 0xAE, 0xEB, 0x89, 0x51, 0x23, 0x87, 0x56, 0x05, 0x02, 0x56, 0x92, 0x06, 0x08, 0xAE, 0x33, 0x2A, 0xC0, 0xD4,
    0x2F, 0xA1, 0x21, 0x84, 0x50, 0x81, 0x80, 0x95, 0x41, 0xA6, 0x3D, 0x6D, 0x45, 0xC6, 0x28, 0x3B, 0x7E, 0x50, 0xDC, 0xB7,
    0xFC, 0x96, 0x0B, 0xE6, 0x5D, 0x3C, 0xEB, 0x29, 0x4D, 0x13, 0x43, 0xF2, 0xCD, 0x4B, 0x21, 0x56, 0x51, 0x51, 0x74, 0x17,
    0x83, 0x70, 0x81, 0x3E, 0x42, 0x4A, 0xD9, 0xA2, 0x6B, 0xF8, 0xC1, 0x9A, 0xD7, 0x9E, 0xDD, 0x66, 0x45, 0x6A, 0x94, 0x1D,
    0xEF, 0x10, 0x96, 0x39, 0x26, 0x23, 0x84, 0x26, 0xB9, 0xE0, 0x5E, 0x74, 0x8A, 0xFC, 0xD2, 0x4F, 0xB7, 0xF1, 0xC0, 0x7D,
    0x0D, 0x07, 0x99, 0x6B, 0x2D, 0x61, 0x54, 0x55, 0x95, 0xCF, 0xD1, 0x74, 0x31, 0x5E, 0x10, 0x69, 0x79, 0xAB, 0x72, 0x91,
    0xE8, 0x85, 0x0A, 0x50, 0x9F, 0x64, 0xA5, 0x1E, 0xEF, 0x90, 0x26, 0x42, 0x55, 0x15, 0xE5, 0x73, 0x00, 0xEC, 0x74, 0x5D,
    0xCF, 0x06, 0x1C, 0x2E, 0x96, 0xB6, 0x57, 0x0A, 0x26, 0xC6, 0x20, 0x60, 0x94, 0x90, 0x6F, 0x44, 0xA9, 0x40, 0x97, 0x6C,
    0x24, 0xD8, 0x9C, 0xEA, 0x68, 0xC4, 0x94, 0x99, 0x97, 0x85, 0xA2, 0xD1, 0xE8, 0x6C, 0x41, 0xA4, 0xA5, 0xD3, 0x19, 0x74,
    0x74, 0xC4, 0x8B, 0x30, 0x9B, 0x0A, 0x14, 0x1A, 0x38, 0xBD, 0x09, 0x82, 0x80, 0xF2, 0xB2, 0x08, 0xFC, 0x96, 0xA5, 0x45,
    0xA3, 0xD1, 0xBA, 0xE9, 0x17, 0x5D, 0xF1, 0xCC, 0xEE, 0xED, 0x6B, 0xED, 0x53, 0xA2, 0x14, 0x0D, 0xD2, 0x03, 0xAE, 0xEB,
    0x49, 0x66, 0x96, 0x7D, 0x5D, 0xEE, 0xD8, 0x0E, 0x3D, 0xF3, 0xEC, 0xF3, 0x65, 0xFE, 0x80, 0x69, 0xEC, 0xAB, 0xFF, 0x3C,
    0x16, 0x0E, 0xFA, 0xA7, 0x02, 0x04, 0xC7, 0x71, 0xD0, 0xDD, 0xDD, 0x7D, 0x96, 0x7B, 0x25, 0xD9, 0x3B, 0x07, 0x03, 0x7E,
    0x04, 0x2C, 0x3F, 0x42, 0x21, 0x7F, 0xED, 0xF5, 0xD7, 0x5C, 0x3A, 0xFC, 0xC1, 0x1F, 0xFD, 0x40, 0x93, 0x8A, 0xBD, 0xBF,
    0x7D, 0xF8, 0x31, 0x2A, 0xE0, 0x89, 0x39, 0x67, 0xB1, 0x74, 0x5D, 0x4F, 0x9D, 0x41, 0x81, 0x12, 0xDE, 0xB4, 0x65, 0x47,
    0xFB, 0x2D, 0x37, 0x5F, 0xFB, 0xE1, 0xD8, 0xB1, 0x23, 0x47, 0x11, 0x41, 0x23, 0x22, 0xE1, 0x29, 0x76, 0xCB, 0xCB, 0x22,
    0xA1, 0x25, 0x97, 0xCD, 0xFD, 0x61, 0xC7, 0xC9, 0xCE, 0xE3, 0x4A, 0x72, 0x93, 0xE9, 0xF3, 0x8D, 0x04, 0x03, 0xE1, 0x70,
    0x18, 0xA1, 0x50, 0xA8, 0xA7, 0x49, 0x3C, 0xAB, 0xED, 0x21, 0x12, 0x60, 0x30, 0x2C, 0x9F, 0x31, 0x62, 0xD2, 0xC4, 0x31,
    0x53, 0x6A, 0xAA, 0x27, 0x5C, 0x5A, 0x11, 0x2D, 0x1B, 0x35, 0x7C, 0x58, 0x6C, 0x85, 0x92, 0xCA, 0x73, 0xA5, 0x54, 0x8A,
    0x59, 0x31, 0x2B, 0x79, 0xBC, 0xA9, 0xF5, 0xA3, 0xCD, 0xEF, 0x7F, 0x74, 0x02, 0x08, 0x0E, 0xB8, 0xFE, 0x42, 0xB9, 0xF0,
    0xA1, 0xCE, 0x78, 0x57, 0xF0, 0xEA, 0x2B, 0x16, 0xD6, 0x2C, 0xBE, 0x6C, 0xEE, 0x3C, 0x9F, 0xA1, 0x97, 0xEA, 0xBA, 0x2E,
    0xDB, 0xDB, 0x3B, 0x1B, 0xC7, 0x8F, 0x1F, 0x65, 0x2E, 0xBE, 0x74, 0xCE, 0x2F, 0xD6, 0xBC, 0xB9, 0xE9, 0x91, 0x71, 0xE3,
    0x46, 0x4F, 0x98, 0x36, 0x75, 0xD2, 0x03, 0xAE, 0xE7, 0xA1, 0xAD, 0xAD, 0x1D, 0xAE, 0xE7, 0x9D, 0xD3, 0x66, 0x9B, 0xAE,
    0xEB, 0xA8, 0xAA, 0x88, 0x42, 0x33, 0x34, 0xEC, 0xD9, 0xDB, 0xF8, 0xDB, 0x03, 0x8D, 0x87, 0x1A, 0xBE, 0x71, 0xCD, 0xA2,
    0x87, 0x36, 0x6C, 0xFC, 0xE0, 0x97, 0x0D, 0x07, 0x0E, 0xA7, 0x2A, 0x2B, 0xCA, 0x26, 0x7B, 0x9E, 0x27, 0x5C, 0xD7, 0xEB,
    0x5A, 0xBF, 0x69, 0xFB, 0xFB, 0xFF, 0xB5, 0x66, 0xC3, 0xBE, 0x48, 0x24, 0xD4, 0xCD, 0x05, 0xFC, 0x52, 0x2F, 0xCC, 0x14,
    0x66, 0xE6, 0x48, 0xA4, 0x24, 0xBD, 0xF6, 0xED, 0xF5, 0xFB, 0xD6, 0xFC, 0xF1, 0x4F, 0x5F, 0x00, 0x9A, 0x0F, 0x48, 0xF3,
    0x75, 0x37, 0xDE, 0x18, 0xBD, 0xFD, 0xD6, 0x1B, 0x1E, 0x73, 0x1C, 0xCF, 0x7B, 0x7F, 0xFB, 0x47, 0xAD, 0x73, 0xE7, 0xCE,
    0xBC, 0x09, 0x82, 0xE0, 0x49, 0x17, 0x99, 0x4C, 0x06, 0x52, 0x72, 0x71, 0x04, 0xF1, 0xA9, 0xEB, 0x5A, 0x61, 0x3A, 0x7B,
    0x9E, 0x84, 0x27, 0x3D, 0xE8, 0x3E, 0x1D, 0x43, 0x62, 0x95, 0xD3, 0xFF, 0xF0, 0xFC, 0xAB, 0x5B, 0x96, 0x5E, 0x3E, 0xCF,
    0x9D, 0x33, 0x7B, 0xFA, 0x6D, 0x2F, 0xBC, 0xF8, 0xDA, 0x03, 0xAF, 0xBE, 0xFC, 0xF2, 0x66, 0xC0, 0x4F, 0x80, 0x74, 0x74,
    0x2B, 0x94, 0x2A, 0x29, 0x2D, 0xCF, 0x70, 0x6F, 0x3D, 0x60, 0x00, 0xD0, 0xE3, 0x2D, 0xF5, 0x45, 0x3D, 0x31, 0x98, 0x65,
    0x30, 0x52, 0x9A, 0x42, 0xA4, 0x34, 0xED, 0x79, 0x92, 0x92, 0xED, 0x8D, 0xE6, 0xCF, 0x7F, 0x76, 0xDF, 0x4D, 0xA5, 0x25,
    0xC1, 0xB9, 0x9F, 0x1F, 0x3A, 0xBA, 0x36, 0x10, 0xF0, 0xEB, 0x91, 0x70, 0x70, 0x3C, 0x18, 0xB0, 0x4C, 0x0B, 0x63, 0x46,
    0x8F, 0xE8, 0x91, 0x6C, 0x20, 0xC2, 0xD7, 0x73, 0x8E, 0x7B, 0x7B, 0x60, 0x62, 0xEA, 0x39, 0x2F, 0x72, 0x6C, 0xB7, 0x24,
    0x1C, 0x18, 0x1B, 0x0C, 0xF8, 0xF5, 0x96, 0x96, 0x8E, 0xBD, 0xE3, 0xC7, 0x8E, 0xBC, 0xEA, 0x67, 0x0F, 0xDD, 0xBB, 0xF8,
    0xD5, 0x97, 0x5F, 0x5A, 0x11, 0x88, 0x56, 0xD9, 0x86, 0xAE, 0xE7, 0xC8, 0x6F, 0x71, 0x35, 0x8B, 0xB7, 0xD4, 0x67, 0x7B,
    0x62, 0x3B, 0xD9, 0x56, 0xD4, 0x17, 0x03, 0x00, 0x09, 0xC1, 0x89, 0xD6, 0x06, 0xFA, 0xFD, 0x33, 0xCF, 0xD5, 0x5C, 0x34,
    0x7B, 0xDA, 0xDF, 0x4B, 0x29, 0xFD, 0xAB, 0x5F, 0x79, 0x73, 0xE5, 0xD4, 0x29, 0x93, 0xAB, 0xAA, 0x27, 0x8D, 0xBB, 0x86,
    0x95, 0xD2, 0x5A, 0x5B, 0x3B, 0xD0, 0xDE, 0x7E, 0x12, 0xF1, 0x78, 0x37, 0xE2, 0x5D, 0x09, 0x74, 0xC5, 0xB3, 0x23, 0x5E,
    0x30, 0xBA, 0x3A, 0xB3, 0xE7, 0x34, 0x4D, 0x83, 0xDF, 0xB2, 0xB2, 0x0A, 0x10, 0x81, 0x04, 0xE5, 0xC0, 0x2E, 0x8B, 0x59,
    0x42, 0x13, 0x56, 0x26, 0xE3, 0xEE, 0xDA, 0xFE, 0xE1, 0x27, 0x7B, 0xA7, 0x5F, 0x50, 0xBD, 0xB0, 0x34, 0x52, 0x32, 0x6E,
    0x72, 0xED, 0xD4, 0xCD, 0xAF, 0xBC, 0xB0, 0xAA, 0x39, 0x50, 0x12, 0x53, 0x7D, 0x64, 0xE7, 0x7E, 0xCB, 0x2A, 0xB9, 0x13,
    0x3D, 0xB3, 0x3A, 0x9B, 0xF6, 0xD1, 0xE4, 0xF3, 0xE7, 0x85, 0x16, 0xCC, 0x9B, 0x7D, 0xBB, 0x65, 0x5A, 0xB5, 0x8D, 0x9F,
    0x7F, 0xF9, 0xCE, 0xE3, 0x2B, 0x9E, 0xDF, 0x55, 0x33, 0x79, 0xFC, 0x14, 0x21, 0x84, 0x4F, 0x29, 0x05, 0xCF, 0x75, 0x20,
    0x95, 0x82, 0x52, 0x0A, 0x4A, 0x72, 0xCF, 0x90, 0x52, 0xE5, 0x06, 0x43, 0xAA, 0xEC, 0xC8, 0xF7, 0x14, 0xF9, 0xA1, 0x38,
    0x4B, 0xD2, 0x99, 0x18, 0x0A, 0x0C, 0x12, 0xC2, 0x57, 0x33, 0x79, 0xFC, 0xD4, 0x27, 0x9F, 0x7A, 0xE1, 0xE3, 0x03, 0x8D,
    0x87, 0xDE, 0x36, 0x4D, 0xAB, 0x66, 0xC1, 0xBC, 0xBA, 0xEF, 0x9F, 0x3F, 0x6B, 0x51, 0xE8, 0x64, 0xD3, 0x5E, 0x3A, 0xD5,
    0xC2, 0xEF, 0x80, 0x0B, 0x5B, 0xB9, 0x79, 0xE2, 0x37, 0xFF, 0xFC, 0xD7, 0x17, 0x55, 0x56, 0x46, 0xBE, 0x2D, 0xA5, 0x74,
    0x9B, 0x5B, 0x3A, 0x1A, 0x67, 0x4C, 0xAF, 0x11, 0xD1, 0x68, 0xA4, 0x16, 0x00, 0x34, 0x5D, 0xC7, 0xF0, 0xE1, 0x43, 0x7B,
    0xD9, 0xE3, 0x00, 0x08, 0xC4, 0x03, 0x2C, 0x76, 0xF5, 0xEE, 0x30, 0xF7, 0xA7, 0xB0, 0xD1, 0x8A, 0xD2, 0x29, 0x75, 0x17,
    0x9E, 0xAF, 0x35, 0x35, 0x77, 0x34, 0xD6, 0x54, 0x7B, 0x4E, 0x45, 0x45, 0xE9, 0x4D, 0x8F, 0xFC, 0xE3, 0x83, 0x6F, 0x2D,
    0xBD, 0x7C, 0xC3, 0x3A, 0x80, 0x64, 0xFE, 0x5F, 0x85, 0x0B, 0x5B, 0xDA, 0x00, 0x5B, 0x49, 0x88, 0xB7, 0xD4, 0xD3, 0x1D,
    0xCB, 0x7F, 0x5C, 0xF6, 0xAD, 0x1B, 0x96, 0x3E, 0x68, 0x59, 0xE6, 0x85, 0x00, 0xE0, 0x7A, 0x72, 0x9F, 0xCF, 0xD0, 0x4F,
    0x4E, 0xBF, 0xA0, 0xFA, 0x26, 0x30, 0x2C, 0xA5, 0x94, 0x54, 0x8A, 0xA5, 0x52, 0x2C, 0x65, 0xC1, 0x71, 0xE1, 0x90, 0x8A,
    0x65, 0xEF, 0x3C, 0x75, 0xFA, 0xC1, 0xAC, 0x88, 0x48, 0x24, 0xBA, 0x53, 0x5B, 0x6B, 0xAB, 0xC7, 0x4D, 0x8E, 0x46, 0x4B,
    0x67, 0x82, 0x10, 0x0C, 0x87, 0xC3, 0x7A, 0xD2, 0x31, 0x36, 0x6D, 0xDD, 0xF0, 0xA7, 0x7E, 0x4B, 0x2A, 0xA7, 0x5D, 0x5E,
    0xCF, 0x64, 0x32, 0xB4, 0x7E, 0xE3, 0xF6, 0xB7, 0x92, 0xC9, 0xD4, 0x5E, 0x06, 0xBC, 0xFD, 0x07, 0x0E, 0xED, 0xB4, 0x6D,
    0x37, 0x65, 0xBE, 0xF6, 0xCE, 0x3F, 0x25, 0x93, 0xA9, 0xB0, 0xEA, 0x69, 0xEA, 0x4F, 0xF7, 0x66, 0x41, 0xBE, 0x67, 0x2F,
    0x98, 0x43, 0x85, 0x24, 0xAF, 0xF7, 0x37, 0x11, 0xA9, 0x60, 0x30, 0x90, 0xD8, 0xF3, 0x69, 0xE3, 0xE1, 0x86, 0x03, 0x87,
    0x5A, 0xAB, 0x27, 0x9D, 0xF7, 0x25, 0x40, 0x5A, 0x28, 0x14, 0x3C, 0x96, 0xC9, 0xD8, 0x74, 0xC6, 0x0D, 0x8E, 0xA2, 0x7A,
    0x20, 0x04, 0xD9, 0xA9, 0x84, 0x91, 0x8E, 0x37, 0xFB, 0x01, 0x9F, 0x05, 0x28, 0x65, 0xF8, 0x83, 0x19, 0xA1, 0x19, 0x6C,
    0x77, 0x77, 0x58, 0x80, 0xCF, 0xC0, 0x80, 0xC5, 0x9D, 0xCF, 0xE1, 0xF5, 0x8B, 0x9E, 0xE5, 0x5F, 0x06, 0x1C, 0xD7, 0x0C,
    0x95, 0x65, 0x94, 0xF4, 0xC8, 0x4D, 0x27, 0x2D, 0x40, 0x08, 0xC0, 0xC9, 0xF8, 0x23, 0x43, 0xD2, 0x66, 0xA0, 0xC4, 0x65,
    0x25, 0xFB, 0x2D, 0xF0, 0xD2, 0x69, 0x36, 0x34, 0x0A, 0x49, 0x60, 0x61, 0x99, 0xA5, 0xAF, 0xF1, 0x76, 0xCA, 0x60, 0xB4,
    0xE9, 0xFB, 0x1C, 0xEE, 0x73, 0xBE, 0x68, 0x9F, 0x80, 0xCE, 0xF4, 0x16, 0xCA, 0xFF, 0xC3, 0x4F, 0x11, 0x0A, 0xFD, 0x0F,
    0x20, 0xEC, 0x01, 0x6B, 0x97, 0x54, 0xEA, 0xC4, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4E, 0x44, 0xAE, 0x42, 0x60, 0x82
};

static HICON loadAppIcon(HINSTANCE hInst, int cx, int cy) {
    // 1. Prefer the multi-resolution ICO embedded in the EXE via app.rc (IDI_APP_ICON = 101)
    HICON hIcon = static_cast<HICON>(LoadImageW(
        hInst, MAKEINTRESOURCEW(IDI_APP_ICON), IMAGE_ICON, cx, cy, LR_DEFAULTCOLOR));
    if (hIcon) return hIcon;

    // 2. Fallback to app_icon.ico placed next to bb-gui.exe
    wchar_t exePath[MAX_PATH] = {};
    if (GetModuleFileNameW(nullptr, exePath, MAX_PATH) > 0) {
        fs::path icoPath = fs::path(exePath).parent_path() / L"app_icon.ico";
        if (fs::exists(icoPath)) {
            hIcon = static_cast<HICON>(LoadImageW(
                nullptr, icoPath.c_str(), IMAGE_ICON, cx, cy, LR_LOADFROMFILE | LR_DEFAULTCOLOR));
            if (hIcon) return hIcon;
        }
    }

    // 3. Fallback to embedded transparent PNG bytes (Windows Vista+ supports PNG in CreateIconFromResourceEx)
    return CreateIconFromResourceEx(
        const_cast<PBYTE>(kEmbeddedAppIconPng),
        static_cast<DWORD>(sizeof(kEmbeddedAppIconPng)),
        TRUE, 0x00030000, cx, cy, LR_DEFAULTCOLOR);
}

int WINAPI wWinMain(HINSTANCE hInst, HINSTANCE, PWSTR, int nCmdShow) {
    g_hInst = hInst;
    enableDpiAwareness();
    CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);

    WSADATA wsa{};
    WSAStartup(MAKEWORD(2, 2), &wsa);

    INITCOMMONCONTROLSEX icc{sizeof(icc),
        ICC_STANDARD_CLASSES | ICC_BAR_CLASSES | ICC_PROGRESS_CLASS | ICC_WIN95_CLASSES};
    InitCommonControlsEx(&icc);

    HDC hdc = GetDC(nullptr);
    g_dpi = GetDeviceCaps(hdc, LOGPIXELSX);
    ReleaseDC(nullptr, hdc);

    HICON hIconLarge = loadAppIcon(hInst, GetSystemMetrics(SM_CXICON), GetSystemMetrics(SM_CYICON));
    HICON hIconSmall = loadAppIcon(hInst, GetSystemMetrics(SM_CXSMICON), GetSystemMetrics(SM_CYSMICON));

    WNDCLASSEXW wc{};
    wc.cbSize = sizeof(WNDCLASSEXW);
    wc.lpfnWndProc = MainWndProc;
    wc.hInstance = hInst;
    wc.lpszClassName = L"BrotherBridgeCompactGui";
    wc.hbrBackground = nullptr;
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    wc.hIcon = hIconLarge;
    wc.hIconSm = hIconSmall;
    RegisterClassExW(&wc);

    g_hMenu = buildMainMenu();
    DWORD style = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX | WS_CLIPCHILDREN;
    RECT rc{0, 0, S(WIN_W), S(g_clientH)};
    adjustRectForDpi(&rc, style, TRUE, 0, g_dpi);

    HWND hwnd = CreateWindowW(L"BrotherBridgeCompactGui", L"BrotherBridge",
        style, CW_USEDEFAULT, CW_USEDEFAULT, rc.right - rc.left, rc.bottom - rc.top,
        nullptr, g_hMenu, hInst, nullptr);
    if (hwnd) {
        if (hIconLarge) SendMessageW(hwnd, WM_SETICON, ICON_BIG, reinterpret_cast<LPARAM>(hIconLarge));
        if (hIconSmall) SendMessageW(hwnd, WM_SETICON, ICON_SMALL, reinterpret_cast<LPARAM>(hIconSmall));
    }

    ACCEL accels[] = {
        {FCONTROL | FVIRTKEY, 'O',   IDM_FILE_OPEN_DIR},
        {FVIRTKEY,            VK_F5, IDA_REFRESH_NET},
        {FCONTROL | FVIRTKEY, 'S',   IDA_START_SCAN},
        {FCONTROL | FVIRTKEY, 'R',   IDA_REFRESH_HEALTH}
    };
    HACCEL hAccel = CreateAcceleratorTableW(accels, static_cast<int>(std::size(accels)));

    ShowWindow(hwnd, nCmdShow);
    UpdateWindow(hwnd);

    MSG msg{};
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
        if (!TranslateAcceleratorW(hwnd, hAccel, &msg)) {
            if (!IsDialogMessageW(hwnd, &msg)) {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }
    }

    DestroyAcceleratorTable(hAccel);
    if (hIconLarge) DestroyIcon(hIconLarge);
    if (hIconSmall) DestroyIcon(hIconSmall);
    WSACleanup();
    CoUninitialize();
    return 0;
}
