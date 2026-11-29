// In-process network logger for XDefiant. Compiled into the UPC stub when
// built with -DUPC_STUB_NETLOG. Uses MinHook (vendored) to inline-hook the
// name-resolution and connect entry points, so we see every host/port the
// client reaches for during the ubiservices "wait for login" phase — before
// TLS, from inside the process, with no admin or hosts edit.
//
// The client's imports are packed/resolved at runtime, so IAT hooking would
// miss them; inline hooks on the system DLLs catch every caller.

#include <winsock2.h>   // must precede windows.h (pulled in by MinHook.h)
#include <ws2tcpip.h>
#include <stdio.h>
#include "vendor/minhook/include/MinHook.h"

// Logging helper lives in upc_stub.c.
void netlog_line(const char* s);

static void log_hostport(const char* tag, const char* host, const char* svc) {
    char line[600];
    snprintf(line, sizeof(line), "%s host=%s port=%s", tag,
             host ? host : "(null)", svc ? svc : "(null)");
    netlog_line(line);
}

// ---- host redirect -------------------------------------------------------
// When built with -DUPC_STUB_REDIRECT, the listed Ubisoft backend hosts are
// resolved to 127.0.0.1 so a local mock/capture server sees the traffic. We
// substitute the node string "127.0.0.1" into the real resolver, which yields
// a well-formed loopback addrinfo without us building one by hand.
static int should_redirect(const char* host) {
#ifdef UPC_STUB_REDIRECT
    if (!host) return 0;
    // ubiservices REST + websocket + gaap, and the ubistatic online-config CDN.
    if (strstr(host, "ubiservices.ubi.com")) return 1;   // public-, public-ws-, gaap.
    if (strstr(host, "ubistatic"))           return 1;   // ubistatic-a.ubisoft.com
    return 0;
#else
    (void)host; return 0;
#endif
}

// ---- getaddrinfo (ANSI) ---------------------------------------------------
typedef int (WSAAPI *getaddrinfo_t)(PCSTR, PCSTR, const ADDRINFOA*, PADDRINFOA*);
static getaddrinfo_t real_getaddrinfo;
static int WSAAPI hook_getaddrinfo(PCSTR node, PCSTR svc, const ADDRINFOA* hints, PADDRINFOA* res) {
    log_hostport("getaddrinfo", node, svc);
    if (should_redirect(node)) {
        char line[320];
        snprintf(line, sizeof(line), "getaddrinfo REDIRECT %s -> 127.0.0.1", node);
        netlog_line(line);
        return real_getaddrinfo("127.0.0.1", svc, hints, res);
    }
    return real_getaddrinfo(node, svc, hints, res);
}

// ---- GetAddrInfoW (wide) --------------------------------------------------
typedef int (WSAAPI *GetAddrInfoW_t)(PCWSTR, PCWSTR, const ADDRINFOW*, PADDRINFOW*);
static GetAddrInfoW_t real_GetAddrInfoW;
static int WSAAPI hook_GetAddrInfoW(PCWSTR node, PCWSTR svc, const ADDRINFOW* hints, PADDRINFOW* res) {
    char h[256] = {0}, s[64] = {0};
    if (node) WideCharToMultiByte(CP_UTF8, 0, node, -1, h, sizeof(h) - 1, 0, 0);
    if (svc)  WideCharToMultiByte(CP_UTF8, 0, svc,  -1, s, sizeof(s) - 1, 0, 0);
    log_hostport("GetAddrInfoW", node ? h : 0, svc ? s : 0);
    if (node && should_redirect(h)) {
        char line[320];
        snprintf(line, sizeof(line), "GetAddrInfoW REDIRECT %s -> 127.0.0.1", h);
        netlog_line(line);
        return real_GetAddrInfoW(L"127.0.0.1", svc, hints, res);
    }
    return real_GetAddrInfoW(node, svc, hints, res);
}

// ---- connect / WSAConnect (capture raw IP targets) ------------------------
static void log_sockaddr(const char* tag, const struct sockaddr* name, int len) {
    if (!name) { netlog_line(tag); return; }
    char ip[64] = "?"; unsigned port = 0;
    if (name->sa_family == AF_INET && len >= (int)sizeof(struct sockaddr_in)) {
        struct sockaddr_in* a = (struct sockaddr_in*)name;
        InetNtopA(AF_INET, &a->sin_addr, ip, sizeof(ip));
        port = ntohs(a->sin_port);
    } else if (name->sa_family == AF_INET6 && len >= (int)sizeof(struct sockaddr_in6)) {
        struct sockaddr_in6* a = (struct sockaddr_in6*)name;
        InetNtopA(AF_INET6, &a->sin6_addr, ip, sizeof(ip));
        port = ntohs(a->sin6_port);
    }
    char line[300];
    snprintf(line, sizeof(line), "%s ip=%s port=%u", tag, ip, port);
    netlog_line(line);
}
typedef int (WSAAPI *connect_t)(SOCKET, const struct sockaddr*, int);
static connect_t real_connect;
static int WSAAPI hook_connect(SOCKET s, const struct sockaddr* name, int len) {
    log_sockaddr("connect", name, len);
    return real_connect(s, name, len);
}
typedef int (WSAAPI *WSAConnect_t)(SOCKET, const struct sockaddr*, int,
                                   LPWSABUF, LPWSABUF, LPQOS, LPQOS);
static WSAConnect_t real_WSAConnect;
static int WSAAPI hook_WSAConnect(SOCKET s, const struct sockaddr* name, int len,
                                  LPWSABUF cd, LPWSABUF cad, LPQOS sq, LPQOS gq) {
    log_sockaddr("WSAConnect", name, len);
    return real_WSAConnect(s, name, len, cd, cad, sq, gq);
}

// ---- WinHTTP: capture full request URLs (host + verb + path) --------------
typedef void* HINTERNETx;
typedef HINTERNETx (WINAPI *WinHttpConnect_t)(HINTERNETx, LPCWSTR, WORD, DWORD);
static WinHttpConnect_t real_WinHttpConnect;
static HINTERNETx WINAPI hook_WinHttpConnect(HINTERNETx s, LPCWSTR server, WORD port, DWORD r) {
    char h[256] = {0};
    if (server) WideCharToMultiByte(CP_UTF8, 0, server, -1, h, sizeof(h) - 1, 0, 0);
    char line[320];
    snprintf(line, sizeof(line), "WinHttpConnect host=%s port=%u", server ? h : "(null)", port);
    netlog_line(line);
    return real_WinHttpConnect(s, server, port, r);
}
typedef HINTERNETx (WINAPI *WinHttpOpenRequest_t)(HINTERNETx, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR*, DWORD);
static WinHttpOpenRequest_t real_WinHttpOpenRequest;
static HINTERNETx WINAPI hook_WinHttpOpenRequest(HINTERNETx c, LPCWSTR verb, LPCWSTR obj, LPCWSTR ver,
                                                 LPCWSTR ref, LPCWSTR* acc, DWORD flags) {
    char v[32] = {0}, o[512] = {0};
    if (verb) WideCharToMultiByte(CP_UTF8, 0, verb, -1, v, sizeof(v) - 1, 0, 0);
    if (obj)  WideCharToMultiByte(CP_UTF8, 0, obj,  -1, o, sizeof(o) - 1, 0, 0);
    char line[700];
    snprintf(line, sizeof(line), "WinHttpOpenRequest %s %s (flags=0x%lX)",
             verb ? v : "GET", obj ? o : "/", (unsigned long)flags);
    netlog_line(line);
    return real_WinHttpOpenRequest(c, verb, obj, ver, ref, acc, flags);
}

static int mk(const char* dll, const char* fn, void* detour, void** orig) {
    HMODULE m = GetModuleHandleA(dll);
    if (!m) m = LoadLibraryA(dll);
    if (!m) return 0;
    void* tgt = (void*)GetProcAddress(m, fn);
    if (!tgt) return 0;
    if (MH_CreateHook(tgt, detour, orig) != MH_OK) return 0;
    if (MH_EnableHook(tgt) != MH_OK) return 0;
    return 1;
}

static DWORD WINAPI netlog_thread(LPVOID p) {
    Sleep(2000);  // let ws2_32 load
    if (MH_Initialize() != MH_OK) { netlog_line("netlog: MH_Initialize failed"); return 0; }
    int n = 0;
    n += mk("ws2_32.dll", "getaddrinfo",  (void*)hook_getaddrinfo,  (void**)&real_getaddrinfo);
    n += mk("ws2_32.dll", "GetAddrInfoW", (void*)hook_GetAddrInfoW, (void**)&real_GetAddrInfoW);
    n += mk("ws2_32.dll", "connect",      (void*)hook_connect,      (void**)&real_connect);
    n += mk("ws2_32.dll", "WSAConnect",   (void*)hook_WSAConnect,   (void**)&real_WSAConnect);
    n += mk("winhttp.dll", "WinHttpConnect",     (void*)hook_WinHttpConnect,     (void**)&real_WinHttpConnect);
    n += mk("winhttp.dll", "WinHttpOpenRequest", (void*)hook_WinHttpOpenRequest, (void**)&real_WinHttpOpenRequest);
    char line[80]; snprintf(line, sizeof(line), "netlog: %d/6 hooks installed", n);
    netlog_line(line);
    return 0;
}

void netlog_start(void) {
    CloseHandle(CreateThread(NULL, 0, netlog_thread, NULL, 0, NULL));
}
