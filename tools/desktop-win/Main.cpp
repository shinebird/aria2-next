#ifndef UNICODE
    #define UNICODE
#endif
#ifndef _UNICODE
    #define _UNICODE
#endif
#ifndef WIN32_LEAN_AND_MEAN
    #define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
    #define NOMINMAX
#endif

#include <windows.h>

#include <bcrypt.h>
#include <dwmapi.h>
#include <objbase.h>
#include <shellapi.h>
#include <shobjidl.h>
#include <winhttp.h>
#include <winsock2.h>
#include <ws2tcpip.h>

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <cwchar>
#include <filesystem>
#include <fstream>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <WebView2.h>

namespace fs = std::filesystem;

namespace
{
    constexpr wchar_t kWindowClass[] = L"Aria2NextDesktopWindow";
    constexpr wchar_t kMutexName[] = L"Local\\aria2-next-gui-single-instance";
    constexpr UINT kMsgTray = WM_APP + 1;
    constexpr UINT kMsgRestore = WM_APP + 2;
    constexpr UINT kTrayId = 1001;
    constexpr UINT kCmdShow = 2001;
    constexpr UINT kCmdPauseAll = 2002;
    constexpr UINT kCmdResumeAll = 2003;
    constexpr UINT kCmdOpenBrowser = 2004;
    constexpr UINT kCmdExit = 2005;

    struct AppState
    {
            HWND hwnd_ = nullptr;
            ICoreWebView2Controller* controller_ = nullptr;
            ICoreWebView2* webview_ = nullptr;
            NOTIFYICONDATAW nid_{};
            HANDLE child_process_ = nullptr;
            DWORD child_pid_ = 0;
            std::wstring origin_;
            std::wstring ui_url_;
            std::wstring rpc_host_ = L"127.0.0.1";
            std::uint16_t rpc_port_ = 0;
            bool rpc_https_ = false;
            std::wstring rpc_path_ = L"/jsonrpc";
            std::string rpc_token_;
            std::wstring init_script_;
            bool tray_added_ = false;
            bool quitting_ = false;
            bool attached_ = false;
            std::vector<std::wstring> backend_args_;
            bool has_custom_port_ = false;
            bool has_custom_secret_ = false;
            bool has_custom_listen_all_ = false;
    };

    AppState g_state;

    // Minimal COM callback wrapper (avoids WRL/libc++ template issues on clang-cl).
    template <typename Interface, typename Arg1, typename Arg2, typename Fn>
    class ComTwoArgHandler final : public Interface
    {
        public:
            explicit ComTwoArgHandler(Fn fn) : fn_(std::move(fn)) {}
            ~ComTwoArgHandler() = default;

            auto STDMETHODCALLTYPE QueryInterface(REFIID riid, void** ppv) -> HRESULT override
            {
                if (!ppv)
                    return E_POINTER;
                if (riid == IID_IUnknown || riid == __uuidof(Interface))
                {
                    *ppv = static_cast<Interface*>(this);
                    AddRef();
                    return S_OK;
                }
                *ppv = nullptr;
                return E_NOINTERFACE;
            }

            auto STDMETHODCALLTYPE AddRef() -> ULONG override { return ++refs_; }

            auto STDMETHODCALLTYPE Release() -> ULONG override
            {
                const ULONG count = --refs_;
                if (count == 0)
                    delete this;
                return count;
            }

            auto STDMETHODCALLTYPE Invoke(Arg1 a1, Arg2 a2) -> HRESULT override
            {
                return fn_(a1, a2);
            }

        private:
            std::atomic<ULONG> refs_{1};
            Fn fn_;
    };

    template <typename Interface, typename Arg1, typename Arg2, typename Fn>
    auto makeHandler(Fn&& fn) -> Interface*
    {
        return new ComTwoArgHandler<Interface, Arg1, Arg2, std::decay_t<Fn>>(std::forward<Fn>(fn));
    }

    auto wideToUtf8(std::wstring_view wide) -> std::string
    {
        if (wide.empty())
            return {};
        const int len = WideCharToMultiByte(CP_UTF8, 0, wide.data(), static_cast<int>(wide.size()),
                                            nullptr, 0, nullptr, nullptr);
        if (len <= 0)
            return {};
        std::string out(static_cast<std::size_t>(len), '\0');
        WideCharToMultiByte(CP_UTF8, 0, wide.data(), static_cast<int>(wide.size()), out.data(), len,
                            nullptr, nullptr);
        return out;
    }

    auto utf8ToWide(std::string_view utf8) -> std::wstring
    {
        if (utf8.empty())
            return {};
        const int len =
            MultiByteToWideChar(CP_UTF8, 0, utf8.data(), static_cast<int>(utf8.size()), nullptr, 0);
        if (len <= 0)
            return {};
        std::wstring out(static_cast<std::size_t>(len), L'\0');
        MultiByteToWideChar(CP_UTF8, 0, utf8.data(), static_cast<int>(utf8.size()), out.data(),
                            len);
        return out;
    }

    auto toLowerWide(std::wstring_view in) -> std::wstring
    {
        std::wstring out(in);
        for (wchar_t& ch : out)
        {
            if (ch >= L'A' && ch <= L'Z')
                ch = static_cast<wchar_t>(ch - L'A' + L'a');
        }
        return out;
    }

    auto jsonEscape(std::string_view in) -> std::string
    {
        std::string out;
        out.reserve(in.size() + 8);
        for (unsigned char ch : in)
        {
            switch (ch)
            {
            case '"':
                out += "\\\"";
                break;
            case '\\':
                out += "\\\\";
                break;
            case '\b':
                out += "\\b";
                break;
            case '\f':
                out += "\\f";
                break;
            case '\n':
                out += "\\n";
                break;
            case '\r':
                out += "\\r";
                break;
            case '\t':
                out += "\\t";
                break;
            default:
                if (ch < 0x20)
                {
                    constexpr char hex[] = "0123456789abcdef";
                    out += "\\u00";
                    out.push_back(hex[(ch >> 4) & 0xF]);
                    out.push_back(hex[ch & 0xF]);
                }
                else
                {
                    out.push_back(static_cast<char>(ch));
                }
                break;
            }
        }
        return out;
    }

    auto extractJsonString(std::string_view json, std::string_view key)
        -> std::optional<std::string>
    {
        const std::string needle = "\"" + std::string(key) + "\"";
        std::size_t pos = json.find(needle);
        if (pos == std::string_view::npos)
            return std::nullopt;
        pos = json.find(':', pos + needle.size());
        if (pos == std::string_view::npos)
            return std::nullopt;
        ++pos;
        while (pos < json.size() &&
               (json[pos] == ' ' || json[pos] == '\t' || json[pos] == '\r' || json[pos] == '\n'))
            ++pos;
        if (pos >= json.size() || json[pos] != '"')
            return std::nullopt;
        ++pos;

        std::string out;
        while (pos < json.size())
        {
            const char ch = json[pos++];
            if (ch == '"')
                return out;
            if (ch == '\\' && pos < json.size())
            {
                const char esc = json[pos++];
                switch (esc)
                {
                case '"':
                case '\\':
                case '/':
                    out.push_back(esc);
                    break;
                case 'b':
                    out.push_back('\b');
                    break;
                case 'f':
                    out.push_back('\f');
                    break;
                case 'n':
                    out.push_back('\n');
                    break;
                case 'r':
                    out.push_back('\r');
                    break;
                case 't':
                    out.push_back('\t');
                    break;
                case 'u':
                    if (pos + 4 <= json.size())
                    {
                        unsigned int cp = 0;
                        for (int k = 0; k < 4; ++k)
                        {
                            const char h = json[pos++];
                            cp <<= 4;
                            if (h >= '0' && h <= '9')
                                cp |= static_cast<unsigned int>(h - '0');
                            else if (h >= 'a' && h <= 'f')
                                cp |= static_cast<unsigned int>(h - 'a' + 10);
                            else if (h >= 'A' && h <= 'F')
                                cp |= static_cast<unsigned int>(h - 'A' + 10);
                        }
                        wchar_t wch = static_cast<wchar_t>(cp);
                        out += wideToUtf8(std::wstring_view(&wch, 1));
                    }
                    break;
                default:
                    out.push_back(esc);
                    break;
                }
            }
            else
            {
                out.push_back(ch);
            }
        }
        return std::nullopt;
    }

    auto base64Encode(const std::vector<unsigned char>& bytes) -> std::string
    {
        static constexpr char kAlphabet[] =
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        std::string out;
        out.reserve(((bytes.size() + 2) / 3) * 4);
        std::size_t i = 0;
        while (i + 3 <= bytes.size())
        {
            const std::uint32_t v = (static_cast<std::uint32_t>(bytes[i]) << 16) |
                                    (static_cast<std::uint32_t>(bytes[i + 1]) << 8) |
                                    static_cast<std::uint32_t>(bytes[i + 2]);
            out.push_back(kAlphabet[(v >> 18) & 0x3F]);
            out.push_back(kAlphabet[(v >> 12) & 0x3F]);
            out.push_back(kAlphabet[(v >> 6) & 0x3F]);
            out.push_back(kAlphabet[v & 0x3F]);
            i += 3;
        }
        if (i + 1 == bytes.size())
        {
            const std::uint32_t v = static_cast<std::uint32_t>(bytes[i]) << 16;
            out.push_back(kAlphabet[(v >> 18) & 0x3F]);
            out.push_back(kAlphabet[(v >> 12) & 0x3F]);
            out += "==";
        }
        else if (i + 2 == bytes.size())
        {
            const std::uint32_t v = (static_cast<std::uint32_t>(bytes[i]) << 16) |
                                    (static_cast<std::uint32_t>(bytes[i + 1]) << 8);
            out.push_back(kAlphabet[(v >> 18) & 0x3F]);
            out.push_back(kAlphabet[(v >> 12) & 0x3F]);
            out.push_back(kAlphabet[(v >> 6) & 0x3F]);
            out.push_back('=');
        }
        return out;
    }

    auto generateRandomToken() -> std::string
    {
        unsigned char raw[16]{};
        BCryptGenRandom(nullptr, raw, sizeof(raw), BCRYPT_USE_SYSTEM_PREFERRED_RNG);
        static constexpr char hex[] = "0123456789abcdef";
        std::string out;
        out.reserve(32);
        for (unsigned char b : raw)
        {
            out.push_back(hex[(b >> 4) & 0xF]);
            out.push_back(hex[b & 0xF]);
        }
        return out;
    }

    auto findFreeLoopbackPort() -> std::uint16_t
    {
        WSADATA wsa{};
        WSAStartup(MAKEWORD(2, 2), &wsa);
        SOCKET sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (sock == INVALID_SOCKET)
        {
            WSACleanup();
            return 6800;
        }
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = 0;
        std::uint16_t port = 6800;
        if (bind(sock, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) == 0)
        {
            int len = sizeof(addr);
            if (getsockname(sock, reinterpret_cast<sockaddr*>(&addr), &len) == 0)
            {
                port = ntohs(addr.sin_port);
            }
        }
        closesocket(sock);
        WSACleanup();
        return port;
    }

    enum class BackendWaitResult
    {
        ready,
        exited,
        timeout,
    };

    auto drainStderrPipe(HANDLE pipe, std::string& out) -> void
    {
        if (!pipe)
            return;
        constexpr std::size_t kMaxStderrBytes = 4096;
        char buf[1024];
        for (;;)
        {
            DWORD avail = 0;
            if (!PeekNamedPipe(pipe, nullptr, 0, nullptr, &avail, nullptr) || avail == 0)
                break;
            const DWORD to_read = std::min<DWORD>(avail, static_cast<DWORD>(sizeof(buf)));
            DWORD read = 0;
            if (!ReadFile(pipe, buf, to_read, &read, nullptr) || read == 0)
                break;
            out.append(buf, read);
            if (out.size() > kMaxStderrBytes)
                out.erase(0, out.size() - kMaxStderrBytes);
        }
    }

    auto trimAsciiWhitespace(std::string_view text) -> std::string_view
    {
        while (!text.empty() && (text.front() == ' ' || text.front() == '\t' ||
                                 text.front() == '\r' || text.front() == '\n'))
        {
            text.remove_prefix(1);
        }
        while (!text.empty() && (text.back() == ' ' || text.back() == '\t' || text.back() == '\r' ||
                                 text.back() == '\n'))
        {
            text.remove_suffix(1);
        }
        return text;
    }

    auto waitForBackendReady(HANDLE child, std::uint16_t port, DWORD timeout_ms, HANDLE stderr_read,
                             DWORD* exit_code, std::string* stderr_out) -> BackendWaitResult
    {
        WSADATA wsa{};
        WSAStartup(MAKEWORD(2, 2), &wsa);
        const ULONGLONG deadline = GetTickCount64() + timeout_ms;
        auto result = BackendWaitResult::timeout;
        while (GetTickCount64() < deadline)
        {
            if (stderr_out)
                drainStderrPipe(stderr_read, *stderr_out);
            if (child && WaitForSingleObject(child, 0) == WAIT_OBJECT_0)
            {
                if (exit_code)
                    GetExitCodeProcess(child, exit_code);
                if (stderr_out)
                    drainStderrPipe(stderr_read, *stderr_out);
                result = BackendWaitResult::exited;
                break;
            }
            constexpr DWORD kPollIntervalMs = 50;
            bool waited_in_select = false;
            SOCKET sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
            if (sock != INVALID_SOCKET)
            {
                u_long nonblocking = 1;
                ioctlsocket(sock, FIONBIO, &nonblocking);

                sockaddr_in addr{};
                addr.sin_family = AF_INET;
                addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
                addr.sin_port = htons(port);

                const int rc =
                    connect(sock, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr));
                if (rc == 0)
                {
                    result = BackendWaitResult::ready;
                    closesocket(sock);
                    break;
                }
                if (WSAGetLastError() == WSAEWOULDBLOCK)
                {
                    const ULONGLONG now = GetTickCount64();
                    const ULONGLONG wait_ms =
                        now < deadline ? std::min<ULONGLONG>(kPollIntervalMs, deadline - now) : 0;
                    fd_set write_fds;
                    fd_set except_fds;
                    FD_ZERO(&write_fds);
                    FD_ZERO(&except_fds);
                    FD_SET(sock, &write_fds);
                    FD_SET(sock, &except_fds);
                    timeval tv{};
                    tv.tv_usec = static_cast<long>(wait_ms * 1000);
                    const int sel = select(0, nullptr, &write_fds, &except_fds, &tv);
                    if (sel == 0)
                    {
                        waited_in_select = true;
                    }
                    else if (sel > 0 && FD_ISSET(sock, &write_fds))
                    {
                        int so_error = 0;
                        int opt_len = sizeof(so_error);
                        if (getsockopt(sock, SOL_SOCKET, SO_ERROR,
                                       reinterpret_cast<char*>(&so_error), &opt_len) == 0 &&
                            so_error == 0)
                        {
                            result = BackendWaitResult::ready;
                            closesocket(sock);
                            break;
                        }
                    }
                }
                closesocket(sock);
            }
            if (!waited_in_select)
            {
                if (child)
                {
                    if (WaitForSingleObject(child, kPollIntervalMs) == WAIT_OBJECT_0)
                    {
                        if (exit_code)
                            GetExitCodeProcess(child, exit_code);
                        if (stderr_out)
                            drainStderrPipe(stderr_read, *stderr_out);
                        result = BackendWaitResult::exited;
                        break;
                    }
                }
                else
                {
                    Sleep(kPollIntervalMs);
                }
            }
        }
        WSACleanup();
        return result;
    }

    auto sendRpcMethod(std::string_view method) -> void
    {
        if (g_state.rpc_port_ == 0)
            return;
        std::string body = "{\"jsonrpc\":\"2.0\",\"id\":\"tray\",\"method\":\"";
        body += method;
        body += "\",\"params\":[";
        if (!g_state.rpc_token_.empty())
        {
            body += "\"token:";
            body += jsonEscape(g_state.rpc_token_);
            body += "\"";
        }
        body += "]}";

        HINTERNET session = WinHttpOpen(L"aria2-next-gui/1.0", WINHTTP_ACCESS_TYPE_NO_PROXY,
                                        WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
        if (!session)
            return;
        HINTERNET conn = WinHttpConnect(session, g_state.rpc_host_.c_str(), g_state.rpc_port_, 0);
        if (conn)
        {
            const DWORD flags = g_state.rpc_https_ ? WINHTTP_FLAG_SECURE : 0;
            HINTERNET req =
                WinHttpOpenRequest(conn, L"POST", g_state.rpc_path_.c_str(), nullptr,
                                   WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, flags);
            if (req)
            {
                constexpr wchar_t kHeaders[] = L"Content-Type: application/json\r\n";
                WinHttpSetTimeouts(req, 1000, 1000, 1000, 1000);
                if (WinHttpSendRequest(req, kHeaders, static_cast<DWORD>(-1), body.data(),
                                       static_cast<DWORD>(body.size()),
                                       static_cast<DWORD>(body.size()), 0))
                {
                    WinHttpReceiveResponse(req, nullptr);
                }
                WinHttpCloseHandle(req);
            }
            WinHttpCloseHandle(conn);
        }
        WinHttpCloseHandle(session);
    }

    auto isDarkThemePreferred() -> bool
    {
        DWORD value = 1;
        DWORD size = sizeof(value);
        if (RegGetValueW(HKEY_CURRENT_USER,
                         L"Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize",
                         L"AppsUseLightTheme", RRF_RT_REG_DWORD, nullptr, &value,
                         &size) == ERROR_SUCCESS)
        {
            return value == 0;
        }
        return false;
    }

    auto applyDarkTitleBar(HWND hwnd) -> void
    {
        const BOOL dark = isDarkThemePreferred() ? TRUE : FALSE;
        constexpr DWORD kDwmUseImmersiveDarkMode = 20;
        DwmSetWindowAttribute(hwnd, kDwmUseImmersiveDarkMode, &dark, sizeof(dark));
    }

    auto isSafeLocalPath(std::wstring_view path) -> bool
    {
        if (path.empty() || path.size() > 32768)
            return false;
        const auto lower = toLowerWide(path);
        if (lower.starts_with(L"http:") || lower.starts_with(L"https:") ||
            lower.starts_with(L"file:") || lower.starts_with(L"cmd:") ||
            lower.starts_with(L"javascript:") || lower.starts_with(L"ms-"))
        {
            return false;
        }
        if (path.find(L'\0') != std::wstring_view::npos ||
            path.find(L"..") != std::wstring_view::npos)
        {
            return false;
        }
        return GetFileAttributesW(std::wstring(path).c_str()) != INVALID_FILE_ATTRIBUTES;
    }

    auto showBalloon(std::wstring_view title, std::wstring_view body) -> void
    {
        if (!g_state.tray_added_)
            return;
        g_state.nid_.uFlags = NIF_INFO;
        g_state.nid_.dwInfoFlags = NIIF_INFO | NIIF_NOSOUND;
        wcsncpy_s(g_state.nid_.szInfoTitle, std::wstring(title).c_str(), _TRUNCATE);
        wcsncpy_s(g_state.nid_.szInfo, std::wstring(body).c_str(), _TRUNCATE);
        Shell_NotifyIconW(NIM_MODIFY, &g_state.nid_);
    }

    auto pickDirectory(HWND hwnd) -> std::optional<std::wstring>
    {
        IFileOpenDialog* dlg = nullptr;
        if (FAILED(CoCreateInstance(CLSID_FileOpenDialog, nullptr, CLSCTX_INPROC_SERVER,
                                    IID_PPV_ARGS(&dlg))) ||
            !dlg)
        {
            return std::nullopt;
        }
        DWORD opts = 0;
        dlg->GetOptions(&opts);
        dlg->SetOptions(opts | FOS_PICKFOLDERS | FOS_FORCEFILESYSTEM);
        std::optional<std::wstring> picked;
        if (SUCCEEDED(dlg->Show(hwnd)))
        {
            IShellItem* item = nullptr;
            if (SUCCEEDED(dlg->GetResult(&item)) && item)
            {
                PWSTR path = nullptr;
                if (SUCCEEDED(item->GetDisplayName(SIGDN_FILESYSPATH, &path)) && path)
                {
                    picked = path;
                    CoTaskMemFree(path);
                }
                item->Release();
            }
        }
        dlg->Release();
        return picked;
    }

    auto postJsonToWeb(std::string_view json_utf8) -> void
    {
        if (!g_state.webview_)
            return;
        const auto wide = utf8ToWide(json_utf8);
        g_state.webview_->PostWebMessageAsJson(wide.c_str());
    }

    auto matchesOrigin(std::wstring_view uri, std::wstring_view origin) -> bool
    {
        if (origin.empty())
            return false;
        return uri.starts_with(origin) &&
               (uri.size() == origin.size() || uri[origin.size()] == L'/');
    }

    auto handleWebMessage(std::wstring_view source_uri, std::wstring_view json_wide) -> void
    {
        if (!matchesOrigin(source_uri, g_state.origin_))
            return;
        const auto msg = wideToUtf8(json_wide);
        const auto type = extractJsonString(msg, "type");
        if (!type.has_value())
            return;

        if (*type == "reveal")
        {
            if (const auto path_u8 = extractJsonString(msg, "path"))
            {
                const auto path = utf8ToWide(*path_u8);
                if (isSafeLocalPath(path))
                {
                    const std::wstring arg = L"/select,\"" + path + L"\"";
                    ShellExecuteW(nullptr, L"open", L"explorer.exe", arg.c_str(), nullptr,
                                  SW_SHOWNORMAL);
                }
            }
        }
        else if (*type == "open")
        {
            if (const auto path_u8 = extractJsonString(msg, "path"))
            {
                const auto path = utf8ToWide(*path_u8);
                if (isSafeLocalPath(path))
                {
                    ShellExecuteW(nullptr, L"open", path.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
                }
            }
        }
        else if (*type == "pickDir")
        {
            const auto picked = pickDirectory(g_state.hwnd_);
            const std::string reply = "{\"type\":\"pickedDir\",\"path\":\"" +
                                      (picked ? jsonEscape(wideToUtf8(*picked)) : std::string{}) +
                                      "\"}";
            postJsonToWeb(reply);
        }
        else if (*type == "notify")
        {
            const auto title = extractJsonString(msg, "title").value_or("aria2-next");
            const auto body = extractJsonString(msg, "body").value_or("");
            showBalloon(utf8ToWide(title), utf8ToWide(body));
        }
    }

    auto handleTorrentDrop(HDROP drop) -> void
    {
        const UINT count = DragQueryFileW(drop, 0xFFFFFFFF, nullptr, 0);
        for (UINT i = 0; i < count; ++i)
        {
            const UINT len = DragQueryFileW(drop, i, nullptr, 0);
            std::wstring file_path(len, L'\0');
            DragQueryFileW(drop, i, file_path.data(), len + 1);
            const fs::path p(file_path);
            if (toLowerWide(p.extension().wstring()) != L".torrent")
                continue;
            std::ifstream in(p, std::ios::binary);
            if (!in.is_open())
                continue;
            std::vector<unsigned char> data((std::istreambuf_iterator<char>(in)),
                                            std::istreambuf_iterator<char>());
            if (data.empty() || data.size() > 16U * 1024U * 1024U)
                continue;
            const std::string msg = "{\"type\":\"torrentDrop\",\"name\":\"" +
                                    jsonEscape(wideToUtf8(p.filename().wstring())) +
                                    "\",\"data\":\"" + base64Encode(data) + "\"}";
            postJsonToWeb(msg);
        }
        DragFinish(drop);
    }

    auto quoteWin32Arg(std::wstring_view arg) -> std::wstring
    {
        const bool needs_quotes =
            arg.empty() || arg.find_first_of(L" \t\n\v\"") != std::wstring_view::npos;
        if (!needs_quotes)
            return std::wstring(arg);

        std::wstring out;
        out.reserve(arg.size() + 2);
        out.push_back(L'"');
        for (std::size_t i = 0; i < arg.size();)
        {
            std::size_t backslashes = 0;
            while (i < arg.size() && arg[i] == L'\\')
            {
                ++backslashes;
                ++i;
            }
            if (i == arg.size())
            {
                out.append(backslashes * 2, L'\\');
                break;
            }
            if (arg[i] == L'"')
            {
                out.append(backslashes * 2 + 1, L'\\');
                out.push_back(L'"');
            }
            else
            {
                out.append(backslashes, L'\\');
                out.push_back(arg[i]);
            }
            ++i;
        }
        out.push_back(L'"');
        return out;
    }

    auto parsePort(std::wstring_view text) -> std::optional<std::uint16_t>
    {
        if (text.empty())
            return std::nullopt;
        std::uint32_t value = 0;
        for (const wchar_t ch : text)
        {
            if (ch < L'0' || ch > L'9')
                return std::nullopt;
            value = value * 10U + static_cast<std::uint32_t>(ch - L'0');
            if (value > 65535U)
                return std::nullopt;
        }
        if (value == 0U)
            return std::nullopt;
        return static_cast<std::uint16_t>(value);
    }

    auto launchLocalBackend() -> bool
    {
        wchar_t exe_buf[MAX_PATH]{};
        GetModuleFileNameW(nullptr, exe_buf, MAX_PATH);
        const fs::path self_dir = fs::path(exe_buf).parent_path();
        const fs::path backend = self_dir / L"aria2-next.exe";
        if (!fs::is_regular_file(backend))
        {
            MessageBoxW(nullptr, L"未找到同目录下的 aria2-next.exe。", L"aria2-next",
                        MB_OK | MB_ICONERROR);
            return false;
        }

        if (!g_state.has_custom_port_)
            g_state.rpc_port_ = findFreeLoopbackPort();
        g_state.rpc_host_ = L"127.0.0.1";
        g_state.rpc_https_ = false;
        g_state.rpc_path_ = L"/jsonrpc";
        if (!g_state.has_custom_secret_)
            g_state.rpc_token_ = generateRandomToken();
        g_state.origin_ = L"http://127.0.0.1:" + std::to_wstring(g_state.rpc_port_);
        g_state.ui_url_ = g_state.origin_ + L"/ui/";

        std::wstring cmd = quoteWin32Arg(backend.wstring());
        for (const auto& arg : g_state.backend_args_)
        {
            cmd.push_back(L' ');
            cmd.append(quoteWin32Arg(arg));
        }
        cmd.append(L" --enable-rpc --enable-webui=true");
        if (!g_state.has_custom_port_)
        {
            if (!g_state.has_custom_listen_all_)
                cmd.append(L" --rpc-listen-all=false");
            cmd.append(L" --rpc-listen-port=" + std::to_wstring(g_state.rpc_port_));
        }
        if (!g_state.has_custom_secret_)
        {
            cmd.append(L" --rpc-secret=" + quoteWin32Arg(utf8ToWide(g_state.rpc_token_)));
        }
        cmd.append(L" --stop-with-process=" + std::to_wstring(GetCurrentProcessId()));

        SECURITY_ATTRIBUTES sa{};
        sa.nLength = sizeof(sa);
        sa.bInheritHandle = TRUE;
        HANDLE stderr_read = nullptr;
        HANDLE stderr_write = nullptr;
        HANDLE nul_out = INVALID_HANDLE_VALUE;
        BOOL inherit_handles = FALSE;

        STARTUPINFOW si{};
        si.cb = sizeof(si);
        if (CreatePipe(&stderr_read, &stderr_write, &sa, 0))
        {
            SetHandleInformation(stderr_read, HANDLE_FLAG_INHERIT, 0);
            nul_out = CreateFileW(L"NUL", GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, &sa,
                                  OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
            si.dwFlags = STARTF_USESTDHANDLES;
            si.hStdInput = INVALID_HANDLE_VALUE;
            si.hStdOutput = nul_out;
            si.hStdError = stderr_write;
            inherit_handles = TRUE;
        }

        PROCESS_INFORMATION pi{};
        const BOOL created =
            CreateProcessW(backend.c_str(), cmd.data(), nullptr, nullptr, inherit_handles,
                           CREATE_NO_WINDOW, nullptr, self_dir.c_str(), &si, &pi);
        if (stderr_write)
            CloseHandle(stderr_write);
        if (nul_out != INVALID_HANDLE_VALUE)
            CloseHandle(nul_out);
        if (!created)
        {
            if (stderr_read)
                CloseHandle(stderr_read);
            MessageBoxW(nullptr, L"无法启动 aria2-next.exe。", L"aria2-next", MB_OK | MB_ICONERROR);
            return false;
        }
        CloseHandle(pi.hThread);
        g_state.child_process_ = pi.hProcess;
        g_state.child_pid_ = pi.dwProcessId;

        DWORD exit_code = 0;
        std::string stderr_tail;
        const auto wait_res = waitForBackendReady(g_state.child_process_, g_state.rpc_port_, 4000,
                                                  stderr_read, &exit_code, &stderr_tail);
        if (stderr_read)
            CloseHandle(stderr_read);
        if (wait_res == BackendWaitResult::exited)
        {
            CloseHandle(g_state.child_process_);
            g_state.child_process_ = nullptr;
            g_state.child_pid_ = 0;
            std::wstring msg =
                L"aria2-next.exe 启动后提前退出（退出码：" + std::to_wstring(exit_code) + L"）。";
            const auto trimmed = trimAsciiWhitespace(stderr_tail);
            if (!trimmed.empty())
            {
                msg.append(L"\n\n");
                msg.append(utf8ToWide(trimmed));
            }
            else
            {
                msg.append(L"\n请检查传入的命令行参数或配置文件。");
            }
            MessageBoxW(nullptr, msg.c_str(), L"aria2-next", MB_OK | MB_ICONERROR);
            return false;
        }

        const std::string ws_url =
            "ws://127.0.0.1:" + std::to_string(g_state.rpc_port_) + "/jsonrpc";
        g_state.init_script_ = utf8ToWide(
            "localStorage.setItem('aria2_next_rpc_token','" + jsonEscape(g_state.rpc_token_) +
            "');localStorage.setItem('aria2_next_rpc_endpoint','" + jsonEscape(ws_url) + "');");
        return true;
    }

    auto parseCommandLine() -> bool
    {
        int argc = 0;
        LPWSTR* argv = CommandLineToArgvW(GetCommandLineW(), &argc);
        if (!argv)
            return false;
        std::wstring attach_url;
        std::string attach_token;
        bool passthrough_only = false;
        for (int i = 1; i < argc; ++i)
        {
            const std::wstring_view arg = argv[i];
            if (!passthrough_only)
            {
                if (arg == L"--")
                {
                    passthrough_only = true;
                    continue;
                }
                if (arg == L"--attach" && i + 1 < argc)
                {
                    attach_url = argv[++i];
                    continue;
                }
                if (arg.starts_with(L"--attach="))
                {
                    attach_url = arg.substr(9);
                    continue;
                }
                if (arg == L"--token" && i + 1 < argc)
                {
                    attach_token = wideToUtf8(argv[++i]);
                    continue;
                }
                if (arg.starts_with(L"--token="))
                {
                    attach_token = wideToUtf8(arg.substr(8));
                    continue;
                }
            }

            if (arg.starts_with(L"--rpc-listen-port="))
            {
                if (const auto port = parsePort(arg.substr(18)))
                {
                    g_state.rpc_port_ = *port;
                    g_state.has_custom_port_ = true;
                }
            }
            else if (arg == L"--rpc-listen-port" && i + 1 < argc)
            {
                g_state.backend_args_.emplace_back(arg);
                const std::wstring_view val = argv[++i];
                if (const auto port = parsePort(val))
                {
                    g_state.rpc_port_ = *port;
                    g_state.has_custom_port_ = true;
                }
                g_state.backend_args_.emplace_back(val);
                continue;
            }
            else if (arg.starts_with(L"--rpc-secret="))
            {
                g_state.rpc_token_ = wideToUtf8(arg.substr(13));
                g_state.has_custom_secret_ = true;
            }
            else if (arg == L"--rpc-secret" && i + 1 < argc)
            {
                g_state.backend_args_.emplace_back(arg);
                const std::wstring_view val = argv[++i];
                g_state.rpc_token_ = wideToUtf8(val);
                g_state.has_custom_secret_ = true;
                g_state.backend_args_.emplace_back(val);
                continue;
            }
            else if (arg == L"--rpc-listen-all" || arg.starts_with(L"--rpc-listen-all="))
            {
                g_state.has_custom_listen_all_ = true;
            }

            g_state.backend_args_.emplace_back(arg);
        }
        LocalFree(argv);
        if (attach_url.empty())
            return false;

        g_state.attached_ = true;
        g_state.rpc_token_ = std::move(attach_token);
        const bool https = attach_url.starts_with(L"https://");
        g_state.rpc_https_ = https;
        const std::size_t scheme_len = https ? 8 : (attach_url.starts_with(L"http://") ? 7 : 0);
        const std::size_t slash = attach_url.find(L'/', scheme_len);
        const std::wstring host_port = slash == std::wstring::npos
                                           ? attach_url.substr(scheme_len)
                                           : attach_url.substr(scheme_len, slash - scheme_len);
        const std::size_t colon = host_port.rfind(L':');
        if (colon != std::wstring::npos)
        {
            g_state.rpc_host_ = host_port.substr(0, colon);
            g_state.rpc_port_ =
                static_cast<std::uint16_t>(_wtoi(host_port.substr(colon + 1).c_str()));
        }
        else
        {
            g_state.rpc_host_ = host_port;
            g_state.rpc_port_ = https ? 443 : 80;
        }
        g_state.origin_ = (https ? L"https://" : L"http://") + host_port;
        g_state.ui_url_ = g_state.origin_ + L"/ui/";
        if (!g_state.rpc_token_.empty())
        {
            const std::string ws_url =
                (https ? "wss://" : "ws://") + wideToUtf8(host_port) + "/jsonrpc";
            g_state.init_script_ = utf8ToWide(
                "localStorage.setItem('aria2_next_rpc_token','" + jsonEscape(g_state.rpc_token_) +
                "');localStorage.setItem('aria2_next_rpc_endpoint','" + jsonEscape(ws_url) + "');");
        }
        return true;
    }

    auto shutdownAndExit() -> void
    {
        if (g_state.quitting_)
            return;
        g_state.quitting_ = true;
        if (!g_state.attached_)
        {
            sendRpcMethod("aria2.shutdown");
            if (g_state.child_process_)
            {
                if (WaitForSingleObject(g_state.child_process_, 3000) == WAIT_TIMEOUT)
                {
                    TerminateProcess(g_state.child_process_, 0);
                }
                CloseHandle(g_state.child_process_);
                g_state.child_process_ = nullptr;
            }
        }
        if (g_state.tray_added_)
        {
            Shell_NotifyIconW(NIM_DELETE, &g_state.nid_);
            g_state.tray_added_ = false;
        }
        DestroyWindow(g_state.hwnd_);
    }

    auto addTrayIcon(HWND hwnd) -> void
    {
        g_state.nid_.cbSize = sizeof(NOTIFYICONDATAW);
        g_state.nid_.hWnd = hwnd;
        g_state.nid_.uID = kTrayId;
        g_state.nid_.uFlags = NIF_ICON | NIF_MESSAGE | NIF_TIP;
        g_state.nid_.uCallbackMessage = kMsgTray;
        g_state.nid_.hIcon = LoadIconW(nullptr, IDI_APPLICATION);
        wcscpy_s(g_state.nid_.szTip, L"aria2-next");
        g_state.tray_added_ = Shell_NotifyIconW(NIM_ADD, &g_state.nid_) == TRUE;
    }

    auto showTrayMenu(HWND hwnd) -> void
    {
        HMENU menu = CreatePopupMenu();
        AppendMenuW(menu, MF_STRING, kCmdShow, L"显示主窗口");
        AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
        AppendMenuW(menu, MF_STRING, kCmdPauseAll, L"暂停全部");
        AppendMenuW(menu, MF_STRING, kCmdResumeAll, L"恢复全部");
        AppendMenuW(menu, MF_STRING, kCmdOpenBrowser, L"在浏览器中打开 WebUI");
        AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
        AppendMenuW(menu, MF_STRING, kCmdExit, L"退出");

        POINT pt{};
        GetCursorPos(&pt);
        SetForegroundWindow(hwnd);
        TrackPopupMenu(menu, TPM_RIGHTBUTTON | TPM_BOTTOMALIGN, pt.x, pt.y, 0, hwnd, nullptr);
        PostMessageW(hwnd, WM_NULL, 0, 0);
        DestroyMenu(menu);
    }

    auto resizeWebView() -> void
    {
        if (!g_state.controller_ || !g_state.hwnd_)
            return;
        RECT bounds{};
        GetClientRect(g_state.hwnd_, &bounds);
        g_state.controller_->put_Bounds(bounds);
    }

    auto initWebView(HWND hwnd) -> void
    {
        wchar_t local_app_data[MAX_PATH]{};
        const DWORD len = GetEnvironmentVariableW(L"LOCALAPPDATA", local_app_data, MAX_PATH);
        const fs::path user_data =
            (len > 0 ? fs::path(local_app_data) : fs::temp_directory_path()) / L"aria2-next" /
            L"webview2";
        fs::create_directories(user_data);

        auto* env_handler = makeHandler<ICoreWebView2CreateCoreWebView2EnvironmentCompletedHandler,
                                        HRESULT, ICoreWebView2Environment*>(
            [hwnd](HRESULT result, ICoreWebView2Environment* env) -> HRESULT
            {
                if (FAILED(result) || !env)
                {
                    MessageBoxW(hwnd, L"无法初始化 WebView2 Runtime。", L"aria2-next",
                                MB_OK | MB_ICONERROR);
                    return S_OK;
                }
                auto* ctrl_handler = makeHandler<
                    ICoreWebView2CreateCoreWebView2ControllerCompletedHandler, HRESULT,
                    ICoreWebView2Controller*>(
                    [hwnd](HRESULT ctrl_res, ICoreWebView2Controller* ctrl) -> HRESULT
                    {
                        if (FAILED(ctrl_res) || !ctrl)
                            return S_OK;
                        g_state.controller_ = ctrl;
                        g_state.controller_->AddRef();
                        g_state.controller_->get_CoreWebView2(&g_state.webview_);
                        resizeWebView();

                        if (!g_state.webview_)
                            return S_OK;

                        EventRegistrationToken tok{};
                        auto* msg_handler =
                            makeHandler<ICoreWebView2WebMessageReceivedEventHandler, ICoreWebView2*,
                                        ICoreWebView2WebMessageReceivedEventArgs*>(
                                [](ICoreWebView2*,
                                   ICoreWebView2WebMessageReceivedEventArgs* args) -> HRESULT
                                {
                                    LPWSTR source = nullptr;
                                    LPWSTR message = nullptr;
                                    if (SUCCEEDED(args->get_Source(&source)) &&
                                        SUCCEEDED(args->TryGetWebMessageAsString(&message)) &&
                                        source && message)
                                    {
                                        handleWebMessage(source, message);
                                    }
                                    if (source)
                                        CoTaskMemFree(source);
                                    if (message)
                                        CoTaskMemFree(message);
                                    return S_OK;
                                });
                        g_state.webview_->add_WebMessageReceived(msg_handler, &tok);
                        msg_handler->Release();

                        auto* nav_handler =
                            makeHandler<ICoreWebView2NavigationStartingEventHandler, ICoreWebView2*,
                                        ICoreWebView2NavigationStartingEventArgs*>(
                                [](ICoreWebView2*,
                                   ICoreWebView2NavigationStartingEventArgs* args) -> HRESULT
                                {
                                    LPWSTR uri = nullptr;
                                    if (SUCCEEDED(args->get_Uri(&uri)) && uri)
                                    {
                                        const std::wstring_view u(uri);
                                        const bool allowed = matchesOrigin(u, g_state.origin_) ||
                                                             u == L"about:blank";
                                        if (!allowed)
                                        {
                                            args->put_Cancel(TRUE);
                                            if (u.starts_with(L"http://") ||
                                                u.starts_with(L"https://"))
                                            {
                                                ShellExecuteW(nullptr, L"open", uri, nullptr,
                                                              nullptr, SW_SHOWNORMAL);
                                            }
                                        }
                                        CoTaskMemFree(uri);
                                    }
                                    return S_OK;
                                });
                        g_state.webview_->add_NavigationStarting(nav_handler, &tok);
                        nav_handler->Release();

                        auto* popup_handler =
                            makeHandler<ICoreWebView2NewWindowRequestedEventHandler, ICoreWebView2*,
                                        ICoreWebView2NewWindowRequestedEventArgs*>(
                                [](ICoreWebView2*,
                                   ICoreWebView2NewWindowRequestedEventArgs* args) -> HRESULT
                                {
                                    LPWSTR uri = nullptr;
                                    args->put_Handled(TRUE);
                                    if (SUCCEEDED(args->get_Uri(&uri)) && uri)
                                    {
                                        const std::wstring_view u(uri);
                                        if (u.starts_with(L"http://") || u.starts_with(L"https://"))
                                        {
                                            ShellExecuteW(nullptr, L"open", uri, nullptr, nullptr,
                                                          SW_SHOWNORMAL);
                                        }
                                        CoTaskMemFree(uri);
                                    }
                                    return S_OK;
                                });
                        g_state.webview_->add_NewWindowRequested(popup_handler, &tok);
                        popup_handler->Release();

                        if (!g_state.init_script_.empty())
                        {
                            g_state.webview_->AddScriptToExecuteOnDocumentCreated(
                                g_state.init_script_.c_str(), nullptr);
                        }
                        g_state.webview_->Navigate(g_state.ui_url_.c_str());
                        return S_OK;
                    });
                env->CreateCoreWebView2Controller(hwnd, ctrl_handler);
                ctrl_handler->Release();
                return S_OK;
            });

        CreateCoreWebView2EnvironmentWithOptions(nullptr, user_data.c_str(), nullptr, env_handler);
        env_handler->Release();
    }

    auto CALLBACK wndProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) -> LRESULT
    {
        switch (msg)
        {
        case WM_SIZE:
            resizeWebView();
            return 0;
        case WM_SETTINGCHANGE:
            applyDarkTitleBar(hwnd);
            return 0;
        case WM_DROPFILES:
            handleTorrentDrop(reinterpret_cast<HDROP>(wp));
            return 0;
        case kMsgRestore:
            ShowWindow(hwnd, SW_RESTORE);
            SetForegroundWindow(hwnd);
            return 0;
        case kMsgTray:
            if (lp == WM_LBUTTONUP || lp == WM_LBUTTONDBLCLK)
            {
                ShowWindow(hwnd, SW_RESTORE);
                SetForegroundWindow(hwnd);
            }
            else if (lp == WM_RBUTTONUP || lp == WM_CONTEXTMENU)
            {
                showTrayMenu(hwnd);
            }
            return 0;
        case WM_COMMAND:
            switch (LOWORD(wp))
            {
            case kCmdShow:
                ShowWindow(hwnd, SW_RESTORE);
                SetForegroundWindow(hwnd);
                break;
            case kCmdPauseAll:
                sendRpcMethod("aria2.pauseAll");
                break;
            case kCmdResumeAll:
                sendRpcMethod("aria2.unpauseAll");
                break;
            case kCmdOpenBrowser:
                ShellExecuteW(nullptr, L"open", g_state.ui_url_.c_str(), nullptr, nullptr,
                              SW_SHOWNORMAL);
                break;
            case kCmdExit:
                shutdownAndExit();
                break;
            default:
                break;
            }
            return 0;
        case WM_CLOSE:
            if (!g_state.quitting_)
            {
                ShowWindow(hwnd, SW_HIDE);
                return 0;
            }
            break;
        case WM_DESTROY:
            if (g_state.webview_)
            {
                g_state.webview_->Release();
                g_state.webview_ = nullptr;
            }
            if (g_state.controller_)
            {
                g_state.controller_->Close();
                g_state.controller_->Release();
                g_state.controller_ = nullptr;
            }
            PostQuitMessage(0);
            return 0;
        default:
            break;
        }
        return DefWindowProcW(hwnd, msg, wp, lp);
    }
} // namespace

auto WINAPI wWinMain(HINSTANCE hInstance, HINSTANCE, LPWSTR, int) -> int
{
    SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);

    HANDLE mutex = CreateMutexW(nullptr, TRUE, kMutexName);
    if (mutex && GetLastError() == ERROR_ALREADY_EXISTS)
    {
        if (HWND existing = FindWindowW(kWindowClass, nullptr))
        {
            PostMessageW(existing, kMsgRestore, 0, 0);
        }
        CloseHandle(mutex);
        return 0;
    }

    if (!parseCommandLine() && !launchLocalBackend())
    {
        if (mutex)
            CloseHandle(mutex);
        return 1;
    }

    CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);

    WNDCLASSEXW wc{};
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = wndProc;
    wc.hInstance = hInstance;
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    wc.hIcon = LoadIconW(nullptr, IDI_APPLICATION);
    wc.lpszClassName = kWindowClass;
    RegisterClassExW(&wc);

    HWND hwnd = CreateWindowExW(0, kWindowClass, L"aria2-next", WS_OVERLAPPEDWINDOW, CW_USEDEFAULT,
                                CW_USEDEFAULT, 1120, 720, nullptr, nullptr, hInstance, nullptr);
    if (!hwnd)
    {
        CoUninitialize();
        if (mutex)
            CloseHandle(mutex);
        return 1;
    }
    g_state.hwnd_ = hwnd;
    applyDarkTitleBar(hwnd);
    DragAcceptFiles(hwnd, TRUE);
    addTrayIcon(hwnd);
    ShowWindow(hwnd, SW_SHOW);
    UpdateWindow(hwnd);
    initWebView(hwnd);

    MSG msg{};
    while (GetMessageW(&msg, nullptr, 0, 0) > 0)
    {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }

    CoUninitialize();
    if (mutex)
        CloseHandle(mutex);
    return static_cast<int>(msg.wParam);
}
