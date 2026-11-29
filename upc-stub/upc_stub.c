// Ubisoft Connect (UPC R2) stub for XDefiant offline launch.
// First-cut INSTRUMENTED stub: every export logs its call to upc_stub_log.txt
// next to the DLL, then returns UPC_Result_Ok (0). Logs from the first real
// run tell us call order and the exact out-param contracts to implement next.
#include <windows.h>
#include <stdio.h>
#include <stdarg.h>
#include <tlhelp32.h>

static CRITICAL_SECTION g_lock;
static int g_init = 0;

static void stub_log(const char* fn) {
    if (!g_init) return;
    EnterCriticalSection(&g_lock);
    FILE* f = fopen("upc_stub_log.txt", "a");
    if (f) {
        SYSTEMTIME st; GetLocalTime(&st);
        fprintf(f, "%02d:%02d:%02d.%03d  %s\n", st.wHour, st.wMinute, st.wSecond, st.wMilliseconds, fn);
        fclose(f);
    }
    LeaveCriticalSection(&g_lock);
}

static void stub_logf(const char* fmt, ...) {
    char buf[512];
    va_list ap; va_start(ap, fmt);
    _vsnprintf(buf, sizeof(buf)-1, fmt, ap); buf[sizeof(buf)-1] = 0;
    va_end(ap);
    stub_log(buf);
}

// ---- In-process memory scanner -------------------------------------------
// The stub is mapped into XDefiant.exe's address space, so after the packed
// image unpacks we can read the whole process directly and harvest backend
// URLs, host names and config keys into upc_endpoints.txt. No external dumper,
// no debugger, no timing race.

static const char* g_keywords[] = {
    "http", "://", "ubi", "uplay", "ubisoft", "ubiservices", "onlineconfig",
    "onlineservices", "127.0.0", "localhost", "matchmak", "ticket", "telemetr",
    "dedicated", "listen", "session", "backend", "datacenter", "crowd",
    "sdk.", "api.", "auth", "lobby", "connectivity", "prs-", "public-ws",
    "demdex", "scalar", "party", "nadeo", "snowdrop", ".com", ".net", ".ubi",
    NULL
};

static int ascii_lc_contains(const char* hay, const char* needle) {
    for (; *hay; hay++) {
        const char* h = hay; const char* n = needle;
        while (*n) {
            char a = *h, b = *n;
            if (a >= 'A' && a <= 'Z') a += 32;
            if (b >= 'A' && b <= 'Z') b += 32;
            if (a != b) break;
            h++; n++;
        }
        if (!*n) return 1;
    }
    return 0;
}

static int interesting(const char* s) {
    for (int i = 0; g_keywords[i]; i++)
        if (ascii_lc_contains(s, g_keywords[i])) return 1;
    return 0;
}

static void emit(FILE* f, const unsigned char* base, const char* s) {
    if (interesting(s)) fprintf(f, "%p  %s\n", (const void*)base, s);
}

static void scan_region(const unsigned char* base, SIZE_T size, FILE* f) {
    char buf[1024];
    // ASCII strings (printable run >= 5)
    SIZE_T i = 0, n = 0;
    for (i = 0; i < size; i++) {
        unsigned char c = base[i];
        if (c >= 0x20 && c <= 0x7E) {
            if (n < sizeof(buf) - 1) buf[n++] = (char)c;
        } else {
            if (n >= 5) { buf[n] = 0; emit(f, base + i - n, buf); }
            n = 0;
        }
    }
    if (n >= 5) { buf[n] = 0; emit(f, base + size - n, buf); }
    // UTF-16LE strings (ASCII char followed by 0x00)
    n = 0;
    for (i = 0; i + 1 < size; i += 2) {
        unsigned char c = base[i], hi = base[i + 1];
        if (hi == 0 && c >= 0x20 && c <= 0x7E) {
            if (n < sizeof(buf) - 1) buf[n++] = (char)c;
        } else {
            if (n >= 5) { buf[n] = 0; emit(f, base + i - n * 2, buf); }
            n = 0;
        }
    }
    if (n >= 5) { buf[n] = 0; emit(f, base + size - n * 2, buf); }
}

static volatile LONG g_scan_started = 0;

static void kick_scan(void);  // fwd

static void run_scan(void) {
    stub_log("=== run_scan: starting memory scan ===");
    FILE* f = fopen("upc_endpoints.txt", "w");
    if (!f) { stub_log("=== run_scan: could not open output ==="); return; }
    fprintf(f, "# XDefiant in-process memory scan (interesting strings only)\n");
    SYSTEM_INFO si; GetSystemInfo(&si);
    unsigned char* addr = (unsigned char*)si.lpMinimumApplicationAddress;
    unsigned char* maxa = (unsigned char*)si.lpMaximumApplicationAddress;
    MEMORY_BASIC_INFORMATION mbi;
    const DWORD readable = PAGE_READONLY | PAGE_READWRITE | PAGE_WRITECOPY |
                           PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE |
                           PAGE_EXECUTE_WRITECOPY;
    unsigned long long scanned = 0;
    while (addr < maxa) {
        if (VirtualQuery(addr, &mbi, sizeof(mbi)) == 0) break;
        if (mbi.State == MEM_COMMIT &&
            !(mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS)) &&
            (mbi.Protect & readable)) {
            scan_region((const unsigned char*)mbi.BaseAddress, mbi.RegionSize, f);
            scanned += mbi.RegionSize;
            fflush(f);  // flush as we go so a fast exit still leaves data
        }
        unsigned char* next = (unsigned char*)mbi.BaseAddress + mbi.RegionSize;
        if (next <= addr) break;
        addr = next;
    }
    fprintf(f, "# scan complete: %llu bytes committed\n", scanned);
    fclose(f);
    stub_log("=== run_scan: scan complete ===");
}

static DWORD WINAPI scan_thread(LPVOID p) {
    run_scan();
    return 0;
}

// ---- Hardware-breakpoint hooks (no code writes) --------------------------
// XDefiant.exe packs its own code (.UBX sections) and write-protects the
// unpacked .text: VirtualProtect(...anything) on it returns ERROR_ACCESS_DENIED
// (confirmed; ACG is OFF and no user-mode anti-cheat is loaded). So we cannot
// byte-patch. Instead we set CPU debug registers (DR0/DR1) on the two function
// entries; the resulting #DB is delivered to our VEH, where we force the
// function's return value and return to the caller WITHOUT executing it and
// WITHOUT modifying any code page.
// mode SKIP: emulate `return rax` (pop return addr, don't run the function).
// mode SETRAX: set rax, then let the hooked INSTRUCTION execute once (RF) and
//   continue — used to override a value mid-function without skipping anything.
enum { HK_SKIP = 0, HK_SETRAX = 1, HK_LOGPTR = 2 };
struct hw_hook { const char* label; unsigned rva; DWORD64 rax; int mode; LONG hits; };
static struct hw_hook g_hooks[] = {
    // Let X509_verify_cert RUN (so it builds ctx->chain; skipping it crashed
    // downstream with a NULL chain). Instead override the caller
    // (ssl_verify_cert_chain) where it consumes the result:
    {"verify result -> 1",   0x3fba871, 1, HK_SETRAX, 0}, // mov ebp,eax : force eax=1
    {"verify_result -> OK",  0x3fba886, 0, HK_SETRAX, 0}, // mov [s+0x668],eax : force eax=0 (X509_V_OK)
    {"Curl_pin -> CURLE_OK", 0x3bc3ce0, 0, HK_SKIP,   0}, // pin leaf: skip, return 0
    // DIAGNOSTIC (read-only): WebSocketClient::openConnection entry. If this
    // fires, the client reached ws-open; we log the url arg (RCX/RDX/R8 as
    // candidate C-strings / std::string buffers) to learn the real ws url.
    // If it never fires, login fails BEFORE ws-open (url-build/config problem).
    {"WS openConnection",    0x41cc5e0, 0, HK_LOGPTR, 0},
};
static unsigned char* g_img_base = NULL;

// Log a candidate C-string at p, validating the page is committed+readable so a
// bad pointer can't fault us inside the VEH. Bounds to the committed region and
// to printable ASCII.
static void log_cstr_safe(const char* tag, const void* p) {
    if (!p) { stub_logf("    %s = (null)", tag); return; }
    MEMORY_BASIC_INFORMATION mbi;
    DWORD ok = PAGE_READONLY|PAGE_READWRITE|PAGE_EXECUTE_READ|
               PAGE_EXECUTE_READWRITE|PAGE_WRITECOPY|PAGE_EXECUTE_WRITECOPY;
    if (!VirtualQuery(p, &mbi, sizeof(mbi)) || mbi.State != MEM_COMMIT ||
        !(mbi.Protect & ok)) { return; }
    const char* s = (const char*)p;
    const char* end = (const char*)mbi.BaseAddress + mbi.RegionSize;
    char buf[300]; int n = 0;
    while (n < 290 && (s + n) < end && s[n] >= 0x20 && (unsigned char)s[n] < 0x7f) {
        buf[n] = s[n]; n++;
    }
    if (n >= 4) { buf[n] = 0; stub_logf("    %s -> \"%s\"", tag, buf); }
}

// Vectored exception handler: the client faults ~1s after init. We run the
// scan *inside* the handler so the faulting thread is frozen at the crash
// point with memory maximally populated, then let the game's own handler run.
static volatile LONG g_crash_handled = 0;
static LONG CALLBACK veh(PEXCEPTION_POINTERS ep) {
    DWORD code = ep->ExceptionRecord->ExceptionCode;

    // Hardware-breakpoint hit (single-step / debug exception): if RIP is one of
    // our hooked entries, emulate `return <rax>` to the caller and continue.
    if (code == EXCEPTION_SINGLE_STEP /* 0x80000004, also DR hits */) {
        CONTEXT* c = ep->ContextRecord;
        if (g_img_base) {
            for (int i = 0; i < (int)(sizeof(g_hooks)/sizeof(g_hooks[0])); i++) {
                if (c->Rip == (DWORD64)(g_img_base + g_hooks[i].rva)) {
                    if (g_hooks[i].mode == HK_SKIP) {
                        c->Rax  = g_hooks[i].rax;         // return value
                        c->Rip  = *(DWORD64*)c->Rsp;      // pop return address
                        c->Rsp += 8;                      // ... off the stack
                    } else if (g_hooks[i].mode == HK_LOGPTR) {
                        // read-only probe: log candidate string args, then let
                        // the function run normally (don't disturb execution).
                        LONG n = InterlockedIncrement(&g_hooks[i].hits);
                        if (n <= 4) {
                            stub_logf("hwbp: %s entry (hit %ld) rcx=%p rdx=%p r8=%p r9=%p",
                                      g_hooks[i].label, n, (void*)c->Rcx, (void*)c->Rdx,
                                      (void*)c->R8, (void*)c->R9);
                            // char* or SSO std::string buffer at the reg itself:
                            log_cstr_safe("rcx*", (void*)c->Rcx);
                            log_cstr_safe("rdx*", (void*)c->Rdx);
                            log_cstr_safe("r8*",  (void*)c->R8);
                            // large std::string: data pointer at *(reg):
                            if (c->Rdx) log_cstr_safe("[rdx]", *(void**)c->Rdx);
                            if (c->Rcx) log_cstr_safe("[rcx]", *(void**)c->Rcx);
                            if (c->R8)  log_cstr_safe("[r8]",  *(void**)c->R8);
                        }
                        c->EFlags |= 0x10000;             // RF: run instruction, don't re-trigger
                        c->Dr6 = 0;
                        return EXCEPTION_CONTINUE_EXECUTION;
                    } else { // HK_SETRAX: override rax, run the instruction once
                        c->Rax    = g_hooks[i].rax;
                        c->EFlags |= 0x10000;             // RF: don't re-trigger on this insn
                    }
                    c->Dr6  = 0;                          // clear debug status
                    if (g_hooks[i].hits < 3) {
                        LONG n = InterlockedIncrement(&g_hooks[i].hits);
                        stub_logf("hwbp: %s intercepted (hit %ld)", g_hooks[i].label, n);
                    } else {
                        InterlockedIncrement(&g_hooks[i].hits);
                    }
                    return EXCEPTION_CONTINUE_EXECUTION;
                }
            }
        }
        return EXCEPTION_CONTINUE_SEARCH;
    }

    if (code == EXCEPTION_ACCESS_VIOLATION || code == EXCEPTION_ILLEGAL_INSTRUCTION ||
        code == EXCEPTION_STACK_OVERFLOW || code == 0xC0000374 /* heap corruption */ ||
        code == EXCEPTION_PRIV_INSTRUCTION) {
        if (InterlockedExchange(&g_crash_handled, 1) == 0) {
            void* at = ep->ExceptionRecord->ExceptionAddress;
            MEMORY_BASIC_INFORMATION mbi; char mod[MAX_PATH] = "?";
            void* base = NULL;
            if (VirtualQuery(at, &mbi, sizeof(mbi))) {
                base = mbi.AllocationBase;
                GetModuleFileNameA((HMODULE)mbi.AllocationBase, mod, MAX_PATH);
            }
            void* tried = NULL;
            if (code == EXCEPTION_ACCESS_VIOLATION &&
                ep->ExceptionRecord->NumberParameters >= 2)
                tried = (void*)ep->ExceptionRecord->ExceptionInformation[1];
            // wsprintfA has no %ll/%p; use the CRT's snprintf for 64-bit fields.
            char line[800];
            snprintf(line, sizeof(line),
                     "EXCEPTION code=0x%08lX at=%p module=%s base=%p off=0x%llX accessed=%p",
                     (unsigned long)code, at, mod, base,
                     (unsigned long long)((char*)at - (char*)base), tried);
            stub_log(line);
            // NOTE: scanning here is disabled. The client now survives init and
            // runs live; scanning its address space concurrently raced with the
            // game freeing memory and itself faulted. We only LOG crashes now.
            // To re-harvest strings, define UPC_STUB_SCAN_ON_CRASH at build time.
#ifdef UPC_STUB_SCAN_ON_CRASH
            InterlockedExchange(&g_scan_started, 1);
            run_scan();
#endif
        }
    }
    return EXCEPTION_CONTINUE_SEARCH;  // let the game's own handler run too
}

static void kick_scan(void) {
    if (InterlockedExchange(&g_scan_started, 1) != 0) return;  // one-shot
    CloseHandle(CreateThread(NULL, 0, scan_thread, NULL, 0, NULL));
}

// ---- One-shot dump of the unpacked main module (code + rdata) -------------
// After the packer runs, XDefiant.exe's .text/.rdata are populated in memory.
// Those sections are MEM_IMAGE and stay mapped while the game runs, so dumping
// them does NOT race the heap (unlike the earlier full scan). We write the
// range [base, base+rdata_end] to xdefiant_unpacked.bin, zero-filling any gaps
// so that file offset == RVA, plus a sidecar with the base and section table
// for the disassembler.
static DWORD WINAPI dump_thread(LPVOID p) {
    Sleep(18000);  // let the client reach its stable, running UI first
    unsigned char* base = (unsigned char*)GetModuleHandleA(NULL);
    IMAGE_DOS_HEADER* dos = (IMAGE_DOS_HEADER*)base;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) { stub_log("dump: bad DOS magic"); return 0; }
    IMAGE_NT_HEADERS* nt = (IMAGE_NT_HEADERS*)(base + dos->e_lfanew);
    DWORD size_image = nt->OptionalHeader.SizeOfImage;

    // Dump through the end of .rdata (start of .data) to keep it ~100MB: code,
    // const data, vtables and strings — enough to disassemble the UPC handling.
    IMAGE_SECTION_HEADER* sec = IMAGE_FIRST_SECTION(nt);
    DWORD dump_end = 0;
    FILE* s = fopen("xdefiant_unpacked.txt", "w");
    if (s) {
        fprintf(s, "base=%p size_image=0x%lX\n", (void*)base, (unsigned long)size_image);
        for (int i = 0; i < nt->FileHeader.NumberOfSections; i++) {
            char nm[9]; memcpy(nm, sec[i].Name, 8); nm[8] = 0;
            fprintf(s, "sec %-8s rva=0x%lX vsize=0x%lX\n", nm,
                    (unsigned long)sec[i].VirtualAddress, (unsigned long)sec[i].Misc.VirtualSize);
            if (memcmp(nm, ".data", 5) == 0 && dump_end == 0)
                dump_end = sec[i].VirtualAddress;  // stop at .data
        }
        fclose(s);
    }
    if (dump_end == 0 || dump_end > 0x7000000) dump_end = 0x6809000;  // fallback

    FILE* f = fopen("xdefiant_unpacked.bin", "wb");
    if (!f) { stub_log("dump: cannot open bin"); return 0; }
    char zero[4096]; memset(zero, 0, sizeof(zero));
    MEMORY_BASIC_INFORMATION mbi;
    const DWORD readable = PAGE_READONLY | PAGE_READWRITE | PAGE_WRITECOPY |
                           PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE |
                           PAGE_EXECUTE_WRITECOPY;
    DWORD off = 0;
    while (off < dump_end) {
        unsigned char* a = base + off;
        if (VirtualQuery(a, &mbi, sizeof(mbi)) == 0) break;
        DWORD region = (DWORD)mbi.RegionSize;
        if ((DWORD)((unsigned char*)mbi.BaseAddress + mbi.RegionSize - base) > dump_end)
            region = dump_end - off;
        int ok = (mbi.State == MEM_COMMIT) &&
                 !(mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS)) &&
                 (mbi.Protect & readable);
        if (ok) {
            fwrite(a, 1, region, f);
        } else {
            DWORD left = region;
            while (left) { DWORD n = left < sizeof(zero) ? left : sizeof(zero);
                           fwrite(zero, 1, n, f); left -= n; }
        }
        off += region;
    }
    fclose(f);
    stub_log("dump: xdefiant_unpacked.bin written");
    return 0;
}

#ifdef UPC_STUB_NETLOG
// Separate log file for network events; shares the same lock.
void netlog_line(const char* s) {
    if (!g_init) return;
    EnterCriticalSection(&g_lock);
    FILE* f = fopen("upc_netlog.txt", "a");
    if (f) {
        SYSTEMTIME st; GetLocalTime(&st);
        fprintf(f, "%02d:%02d:%02d.%03d  %s\n", st.wHour, st.wMinute, st.wSecond, st.wMilliseconds, s);
        fclose(f);
    }
    LeaveCriticalSection(&g_lock);
}
void netlog_start(void);
#endif

// ---- TLS pinning bypass ---------------------------------------------------
// The ubiservices SDK pins the server public key via curl's
// CURLOPT_PINNEDPUBLICKEY; the check is curl's Curl_pin_peer_pubkey(), which
// returns CURLE_OK(0) on match and CURLE_SSL_PINNEDPUBKEYNOTMATCH on mismatch.
// We patch its entry to `xor eax,eax; ret` so it always reports a match, so
// the client accepts our local server's cert (already CA-trusted via the mock
// CA install). Found at module RVA 0x3bc3ce0 in the unpacked image; we verify
// the expected prologue before patching so a different build is left alone.
static int page_readable(void* p, SIZE_T len) {
    MEMORY_BASIC_INFORMATION mbi;
    if (!VirtualQuery(p, &mbi, sizeof(mbi))) return 0;
    if (mbi.State != MEM_COMMIT) return 0;
    DWORD ok = PAGE_EXECUTE_READ|PAGE_EXECUTE_READWRITE|PAGE_READONLY|
               PAGE_READWRITE|PAGE_EXECUTE_WRITECOPY|PAGE_WRITECOPY|PAGE_EXECUTE;
    if (!(mbi.Protect & ok)) return 0;
    (void)len; return 1;
}

// A module-relative byte patch, guarded by an expected prologue so a different
// game build is left untouched.
struct byte_patch {
    const char*          label;
    unsigned             rva;
    const unsigned char* expect;   // prologue we must see before patching
    unsigned             expect_len;
    const unsigned char* repl;     // bytes we write
    unsigned             repl_len;
    int                  done;
};

// (1) TLS pinning: curl Curl_pin_peer_pubkey() returns CURLE_OK(0) on match /
//     CURLE_SSL_PINNEDPUBKEYNOTMATCH on mismatch. `xor eax,eax; ret` => always
//     "match". RVA 0x3bc3ce0 in the unpacked image.
static const unsigned char PIN_EXPECT[12] =
    {0x40,0x53,0x55,0x57,0x41,0x54,0x41,0x55,0x41,0x56,0x41,0x57}; // push rbx..r15
static const unsigned char PIN_REPL[3]   = {0x31,0xC0,0xC3};       // xor eax,eax; ret

// (2) CA-trust: OpenSSL X509_verify_cert(X509_STORE_CTX*) returns 1 on a valid
//     chain, <=0 otherwise. The ubiservices login handle has an EMPTY trust
//     store, so chain verify fails and the client aborts the handshake with a
//     TLSV1_ALERT_UNKNOWN_CA (before the pin check even runs). `mov eax,1; ret`
//     => chain always "verified"; ctx->error stays X509_V_OK so the post-check
//     and SSL_get_verify_result pass too. RVA 0x35e31e0; found via the
//     app_verify_callback/X509_verify_cert branch in ssl_verify_cert_chain.
//     Harmless to the already-trusted ubistatic CDN handshake and to the game
//     server (which uses its own, separate verification path).
static const unsigned char X509_EXPECT[12] =
    {0x48,0x89,0x5C,0x24,0x20,0x56,0x48,0x83,0xEC,0x30,0x48,0x8B};
static const unsigned char X509_REPL[6]    = {0xB8,0x01,0x00,0x00,0x00,0xC3}; // mov eax,1; ret

static struct byte_patch g_patches[] = {
    {"Curl_pin_peer_pubkey -> CURLE_OK", 0x3bc3ce0,
     PIN_EXPECT, sizeof(PIN_EXPECT), PIN_REPL, sizeof(PIN_REPL), 0},
    {"X509_verify_cert -> return 1",     0x35e31e0,
     X509_EXPECT, sizeof(X509_EXPECT), X509_REPL, sizeof(X509_REPL), 0},
};

static void diag_dump(unsigned char* tgt, const char* label) {
    MEMORY_BASIC_INFORMATION mbi;
    if (!VirtualQuery(tgt, &mbi, sizeof(mbi))) {
        stub_logf("diag: %s VirtualQuery failed err=%lu", label, GetLastError());
        return;
    }
    char bytes[64] = {0};
    int readable = (mbi.State==MEM_COMMIT) &&
        (mbi.Protect & (PAGE_EXECUTE_READ|PAGE_EXECUTE_READWRITE|PAGE_READONLY|
                        PAGE_READWRITE|PAGE_EXECUTE_WRITECOPY|PAGE_WRITECOPY));
    if (readable) {
        for (int j=0;j<12;j++) { char h[4]; snprintf(h,sizeof(h),"%02x ",tgt[j]); strcat(bytes,h); }
    } else {
        strcpy(bytes,"(not readable)");
    }
    stub_logf("diag: %s tgt=%p State=%#lx Protect=%#lx Alloc=%#lx bytes=%s",
              label, tgt, mbi.State, mbi.Protect, mbi.AllocationProtect, bytes);
}

// One-time diagnosis of WHY VirtualProtect(...RWX) was denied (err 5).
static void diag_protect_denied(unsigned char* tgt) {
    static long once = 0;
    if (InterlockedCompareExchange(&once, 1, 0) != 0) return;

    // (1) Arbitrary Code Guard (dynamic-code prohibition)?
    typedef BOOL (WINAPI *pGPMP)(HANDLE, int, PVOID, SIZE_T);
    pGPMP gp = (pGPMP)GetProcAddress(GetModuleHandleA("kernel32.dll"),
                                     "GetProcessMitigationPolicy");
    if (gp) {
        // ProcessDynamicCodePolicy == 2; struct is one DWORD of flags.
        DWORD dc = 0;
        if (gp(GetCurrentProcess(), 2 /*ProcessDynamicCodePolicy*/, &dc, sizeof(dc)))
            stub_logf("diag: ACG ProcessDynamicCodePolicy flags=%#lx "
                      "(bit0 ProhibitDynamicCode, bit1 AllowThreadOptOut, bit2 AllowRemoteDowngrade)", dc);
        else
            stub_logf("diag: GetProcessMitigationPolicy(DynamicCode) failed err=%lu", GetLastError());
    } else {
        stub_logf("diag: GetProcessMitigationPolicy not available");
    }

    // (2) Which protections ARE allowed on this page?
    DWORD old;
    struct { DWORD p; const char* n; } tries[] = {
        {PAGE_READWRITE,"RW"}, {PAGE_WRITECOPY,"WC"},
        {PAGE_EXECUTE_WRITECOPY,"EWC"}, {PAGE_EXECUTE_READWRITE,"ERW"},
    };
    for (int i=0;i<4;i++) {
        if (VirtualProtect(tgt, 1, tries[i].p, &old)) {
            stub_logf("diag: VirtualProtect->%s OK (prev=%#lx); restoring", tries[i].n, old);
            VirtualProtect(tgt, 1, old, &old);
        } else {
            stub_logf("diag: VirtualProtect->%s FAILED err=%lu", tries[i].n, GetLastError());
        }
    }

    // (3) Anti-cheat modules present?
    const char* mods[] = {"BEClient_x64.dll","BEClient.dll","BEService_x64.dll",
                          "BEDaisy.sys","EasyAntiCheat.dll", NULL};
    for (int i=0; mods[i]; i++)
        if (GetModuleHandleA(mods[i]))
            stub_logf("diag: anti-cheat module loaded: %s", mods[i]);
}

// Arm DR0/DR1 execute breakpoints on every thread (existing + future), and
// re-arm periodically in case the packer/anti-cheat scrubs the debug regs.
static void hwbp_arm_all(unsigned char* base, int* out_armed, int* out_kept) {
    int armed = 0, kept = 0;
    DWORD mypid = GetCurrentProcessId();
    DWORD mytid = GetCurrentThreadId();
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (snap == INVALID_HANDLE_VALUE) { *out_armed = -1; *out_kept = -1; return; }
    THREADENTRY32 te; te.dwSize = sizeof(te);
    if (Thread32First(snap, &te)) {
        do {
            if (te.th32OwnerProcessID != mypid) continue;
            if (te.th32ThreadID == mytid) continue;
            HANDLE h = OpenThread(THREAD_GET_CONTEXT|THREAD_SET_CONTEXT|
                                  THREAD_SUSPEND_RESUME, FALSE, te.th32ThreadID);
            if (!h) continue;
            SuspendThread(h);
            CONTEXT c; c.ContextFlags = CONTEXT_DEBUG_REGISTERS;
            if (GetThreadContext(h, &c)) {
                c.Dr0 = (DWORD64)(base + g_hooks[0].rva);
                c.Dr1 = (DWORD64)(base + g_hooks[1].rva);
                c.Dr2 = (DWORD64)(base + g_hooks[2].rva);
                c.Dr3 = (DWORD64)(base + g_hooks[3].rva);
                // DR7: enable L0/L1/L2/L3 (bits 0,2,4,6 = 0x55); clear RW/LEN
                // fields for DR0-DR3 (bits 16-31) => execute breakpoints, len 1.
                c.Dr7 = (c.Dr7 & ~(DWORD64)0xffff00ffULL) | 0x55ULL;
                c.Dr6 = 0;
                c.ContextFlags = CONTEXT_DEBUG_REGISTERS;
                if (SetThreadContext(h, &c)) {
                    armed++;
                    CONTEXT v; v.ContextFlags = CONTEXT_DEBUG_REGISTERS;
                    if (GetThreadContext(h, &v) &&
                        v.Dr0 == (DWORD64)(base + g_hooks[0].rva) && (v.Dr7 & 0x1))
                        kept++;
                }
            }
            ResumeThread(h);
            CloseHandle(h);
        } while (Thread32Next(snap, &te));
    }
    CloseHandle(snap);
    *out_armed = armed; *out_kept = kept;
}

static DWORD WINAPI hwbp_arm_thread(LPVOID p) {
    unsigned char* base = (unsigned char*)GetModuleHandleA(NULL);
    g_img_base = base;
    stub_logf("hwbp: arm thread start base=%p DR3(wsopen)=%p DR0=%p DR1=%p DR2=%p",
              base, base + g_hooks[3].rva,
              base + g_hooks[0].rva, base + g_hooks[1].rva, base + g_hooks[2].rva);
    int last_armed = -2, last_kept = -2, logged = 0;
    for (int i = 0; i < 4000; i++) {          // ~1000s of coverage, 250ms steps
        int armed = 0, kept = 0;
        hwbp_arm_all(base, &armed, &kept);
        if (logged < 6 && (armed != last_armed || kept != last_kept)) {
            stub_logf("hwbp: armed %d threads, DRs retained on %d (re-check)", armed, kept);
            last_armed = armed; last_kept = kept; logged++;
        }
        Sleep(250);
    }
    return 0;
}

static DWORD WINAPI pin_patch_thread(LPVOID p) {
    unsigned char* base = (unsigned char*)GetModuleHandleA(NULL);
    const int N = (int)(sizeof(g_patches)/sizeof(g_patches[0]));
    stub_logf("patch: thread start base=%p (%d targets)", base, N);
    for (int i = 0; i < 1200; i++) {              // up to ~600s, 500ms steps
        int remaining = 0;
        for (int k = 0; k < N; k++) {
            struct byte_patch* bp = &g_patches[k];
            if (bp->done) continue;
            unsigned char* tgt = base + bp->rva;
            if (page_readable(tgt, 16) &&
                memcmp(tgt, bp->expect, bp->expect_len) == 0) {
                DWORD old;
                if (VirtualProtect(tgt, bp->repl_len, PAGE_EXECUTE_READWRITE, &old)) {
                    memcpy(tgt, bp->repl, bp->repl_len);
                    VirtualProtect(tgt, bp->repl_len, old, &old);
                    FlushInstructionCache(GetCurrentProcess(), tgt, bp->repl_len);
                    stub_logf("patch: %s (rva %#x) APPLIED", bp->label, bp->rva);
                } else {
                    stub_logf("patch: %s VirtualProtect failed err=%lu", bp->label, GetLastError());
                    diag_protect_denied(tgt);
                }
                bp->done = 1;
            } else {
                remaining++;
                // Diagnose the live state of each still-unmatched target at
                // 0s, ~5s, ~15s, ~30s, ~60s so we see WHY it won't match.
                if (i==0 || i==10 || i==30 || i==60 || i==120)
                    diag_dump(tgt, bp->label);
            }
        }
        if (!remaining) return 0;
        Sleep(500);
    }
    for (int k = 0; k < N; k++)
        if (!g_patches[k].done)
            stub_logf("patch: %s prologue never matched (NOT patched)", g_patches[k].label);
    return 0;
}

BOOL WINAPI DllMain(HINSTANCE h, DWORD reason, LPVOID r) {
    if (reason == DLL_PROCESS_ATTACH) {
        InitializeCriticalSection(&g_lock);
        g_init = 1;
        DisableThreadLibraryCalls(h);
        stub_log("=== DllMain PROCESS_ATTACH (build: hwbp v8 (ws-open probe DR3)) ===");
        CloseHandle(CreateThread(NULL, 0, pin_patch_thread, NULL, 0, NULL));
        {   // log the game's launch command line: tells us which online flags
            // (-online / -login_ubiservices / -use_battlecat_flow ...) are set.
            char cl[1024]; const char* p = GetCommandLineA();
            snprintf(cl, sizeof(cl), "cmdline: %s", p ? p : "(null)");
            stub_log(cl);
        }
        AddVectoredExceptionHandler(1, veh);  // hw-bp hooks + crash logging
        CloseHandle(CreateThread(NULL, 0, hwbp_arm_thread, NULL, 0, NULL));
#ifdef UPC_STUB_DUMP_MODULE
        CloseHandle(CreateThread(NULL, 0, dump_thread, NULL, 0, NULL));
#endif
#ifdef UPC_STUB_NETLOG
        netlog_start();
#endif
    }
    return TRUE;
}

// Keep the scanner reachable for deliberate re-harvesting, silence unused
// warnings when it is not wired to any trigger.
static void upc_stub_unused_refs(void) { (void)kick_scan; (void)scan_thread; (void)dump_thread; }

#define UPC_OK 0

// Log the first four x64 integer/pointer args (RCX, RDX, R8, R9). Declaring a
// function with four void* params receives exactly those registers regardless
// of the real arity; we only log the VALUES (never deref), so it is always
// safe. This reveals which argument is the out-pointer each getter writes to.
static void stub_logv(const char* fn, void* a, void* b, void* c, void* d) {
    char line[256];
    snprintf(line, sizeof(line), "%s(rcx=%p rdx=%p r8=%p r9=%p)", fn, a, b, c, d);
    stub_log(line);
}
#define STUB(name) long long name(void* a, void* b, void* c, void* d) { \
    stub_logv(#name, a, b, c, d); return UPC_OK; }

// ---- Real implementations for the getters on the startup path -------------
// Arg layout learned empirically from the register log: for each of these the
// context is RCX and the OUT pointer is RDX. The first-cut stub left RDX
// untouched, so the client read a NULL context and crashed. Here we hand back
// a non-null (zeroed) context object and valid-but-empty results.

// Identity returned to the client. Matches the Goldberg R2 emulator contract
// (real upc.h / uplay_r2). These can later be made user-configurable (custom
// names were a project goal); the ticket is accepted by our own mock backend.
static char g_ctx[8192];        // stand-in UPC context object (zeroed)
static char g_empty_list[256];  // zeroed list header => count 0, items NULL
static unsigned int g_app_id = 0;   // captured from UPC_Init
static const char* g_lang      = "en-US";
static const char* g_uplay_id  = "80f33a39-e682-4d1f-b693-39267e890df2";
static const char* g_name      = "LocalPlayer";
// Ubisoft Connect ticket is a JWT (header.payload.signature). A non-JWT string
// is rejected by the ubiservices client locally before it ever hits the
// network, which stalls the "Connecting" screen. This is a well-formed JWT
// (sub=our uplay id, far-future exp); the signature is a placeholder our own
// mock backend will accept.
static const char* g_ticket =
    "eyJ0eXAiOiJKV1QiLCJhbGciOiJIUzI1NiIsInZlciI6IjEifQ."
    "eyJzdWIiOiI4MGYzM2EzOS1lNjgyLTRkMWYtYjY5My0zOTI2N2U4OTBkZjIiLCJuYW1lIjoiTG9j"
    "YWxQbGF5ZXIiLCJpc3MiOiJ1YmlzZXJ2aWNlcyIsImF1ZCI6InViaXNlcnZpY2VzIiwiaWF0Ijox"
    "NzAwMDAwMDAwLCJleHAiOjQxMDI0NDQ4MDAsInNlc3Npb25pZCI6IjAwMDAwMDAwLTAwMDAtMDAw"
    "MC0wMDAwLTAwMDAwMDAwMDAwMSIsImVudiI6IlByb2QifQ."
    "bG9jYWxyZXZpdmVzaWduYXR1cmUwMDAwMDAwMDAwMDAw";

// UPC_Init(version, appId) -> UPC_InitResult_Ok(0).
long long UPC_Init(void* rcx, void* rdx, void* r8, void* r9) {
    stub_logv("UPC_Init", rcx, rdx, r8, r9);
    g_app_id = (unsigned int)(unsigned long long)rdx;
    return UPC_OK;
}

// UPC_ContextCreate(version, optSetting) -> returns the context handle in RAX
// (it is NOT an out-parameter). Earlier we wrongly wrote it into the arg.
long long UPC_ContextCreate(void* rcx, void* rdx, void* r8, void* r9) {
    stub_logv("UPC_ContextCreate", rcx, rdx, r8, r9);
    return (long long)(void*)g_ctx;
}
// Identity getters that return the string directly (RAX).
long long UPC_IdGet(void* rcx, void* rdx, void* r8, void* r9) {
    stub_logv("UPC_IdGet", rcx, rdx, r8, r9); return (long long)(void*)g_uplay_id; }
long long UPC_NameGet(void* rcx, void* rdx, void* r8, void* r9) {
    stub_logv("UPC_NameGet", rcx, rdx, r8, r9); return (long long)(void*)g_name; }
long long UPC_TicketGet(void* rcx, void* rdx, void* r8, void* r9) {
    stub_logv("UPC_TicketGet", rcx, rdx, r8, r9); return (long long)(void*)g_ticket; }
// _Extended variants write the string through the out-pointer (rdx) and return 0.
long long UPC_IdGet_Extended(void* rcx, void* rdx, void* r8, void* r9) {
    stub_logv("UPC_IdGet_Extended", rcx, rdx, r8, r9);
    if (rdx) *(const char**)rdx = g_uplay_id; return UPC_OK; }
long long UPC_NameGet_Extended(void* rcx, void* rdx, void* r8, void* r9) {
    stub_logv("UPC_NameGet_Extended", rcx, rdx, r8, r9);
    if (rdx) *(const char**)rdx = g_name; return UPC_OK; }
long long UPC_TicketGet_Extended(void* rcx, void* rdx, void* r8, void* r9) {
    stub_logv("UPC_TicketGet_Extended", rcx, rdx, r8, r9);
    if (rdx) *(const char**)rdx = g_ticket; return UPC_OK; }
// ---- async callback queue -------------------------------------------------
// UPC is asynchronous: functions like UPC_UserGet take a completion callback
// (in r9) + user data (5th arg) and return a sync status; the client then pumps
// the SDK, and the callback must fire with a result code for the operation to
// be considered COMPLETE. In the real/Goldberg SDK UPC_Update drains the queue,
// but THIS client never calls UPC_Update — it pumps UPC_EventNextPoll ~1000x a
// run. So we fire pending callbacks from EventNextPoll. Callback ABI (Goldberg):
//   void cb(unsigned long result, void* userData);   result 0 == success.
// Not firing it is why the client sat on "Connecting": UserGet never completed.
typedef void (*upc_cb_t)(unsigned long, void*);
struct cb_entry { upc_cb_t fn; void* data; unsigned long result; };
static struct cb_entry g_cbq[256];
static volatile int g_cbq_head = 0, g_cbq_tail = 0;
static volatile long g_cb_draining = 0;

static void cb_enqueue(void* fn, void* data, unsigned long result) {
    if (!fn) return;
    if (g_init) EnterCriticalSection(&g_lock);
    int next = (g_cbq_tail + 1) % 256;
    if (next != g_cbq_head) {  // drop if full
        g_cbq[g_cbq_tail].fn = (upc_cb_t)fn;
        g_cbq[g_cbq_tail].data = data;
        g_cbq[g_cbq_tail].result = result;
        g_cbq_tail = next;
    }
    if (g_init) LeaveCriticalSection(&g_lock);
}

static void cb_drain(void) {
    // Guard against re-entrancy: a fired callback may itself poll/enqueue.
    if (InterlockedCompareExchange(&g_cb_draining, 1, 0) != 0) return;
    for (;;) {
        struct cb_entry e; int have = 0;
        if (g_init) EnterCriticalSection(&g_lock);
        if (g_cbq_head != g_cbq_tail) {
            e = g_cbq[g_cbq_head];
            g_cbq_head = (g_cbq_head + 1) % 256;
            have = 1;
        }
        if (g_init) LeaveCriticalSection(&g_lock);
        if (!have) break;
        if (e.fn) e.fn(e.result, e.data);  // fire completion: cb(result, data)
    }
    InterlockedExchange(&g_cb_draining, 0);
}

// Event pump: -6 == "no event pending". Returning 0 (Ok) wrongly signalled an
// event was present and left the client processing an empty/garbage event.
// We also drain the async-callback queue here (see above).
long long UPC_EventNextPoll(void* rcx, void* rdx, void* r8, void* r9) {
    cb_drain();
    return -6;  // not logged (polled ~1000x/run)
}
long long UPC_Update(void* rcx, void* rdx, void* r8, void* r9) {
    cb_drain();
    return UPC_OK;
}
long long UPC_ApplicationIdGet(void* rcx, void* rdx, void* r8, void* r9) {
    stub_logv("UPC_ApplicationIdGet", rcx, rdx, r8, r9);
    // NOTE: rdx here points at a real 64-bit pointer in the client's .data,
    // not a uint32 app-id slot — writing it corrupted that pointer and the
    // client crashed dereferencing 0x7ff6'0000<appid>. Leave rdx untouched;
    // the app id travels via the return value / elsewhere. (void)g_app_id.
    return UPC_OK;
}
long long UPC_InstallChunkListGet(void* rcx, void* rdx, void* r8, void* r9) {
    stub_logv("UPC_InstallChunkListGet", rcx, rdx, r8, r9);
    if (rdx) *(void**)rdx = g_empty_list;  // empty chunk list
    return UPC_OK;
}

// UPC_UserGet(context, optUserId, outUser (r8), callback, callbackData).
// Returns the uplay_user struct { char* uplay_id; char* username; void* unknown;
// uint32_t* unknown_int(=1) } through *outUser and returns 0x10000, matching the
// real SDK / Goldberg R2. A static instance is fine (the client calls UserFree,
// which our stub no-ops, so nothing frees these).
struct uplay_user { char* uplay_id; char* username; void* unknown; unsigned int* unknown_int; };
static struct uplay_user g_user_obj;
static unsigned int g_user_one = 1;
// UPC_UserGet(context=rcx, optUserId=rdx, outUser=r8, callback=r9, callbackData=5th).
// r9 is a real client .text pointer (the completion callback); the 5th arg (on
// the stack) is its user data. We fill the user synchronously, then queue the
// callback so it fires from the next EventNextPoll with result 0 (success).
long long UPC_UserGet(void* rcx, void* rdx, void* r8, void* r9, void* cbdata) {
    stub_logv("UPC_UserGet", rcx, rdx, r8, r9);
    g_user_obj.uplay_id    = (char*)g_uplay_id;
    g_user_obj.username    = (char*)g_name;
    g_user_obj.unknown     = 0;
    g_user_obj.unknown_int = &g_user_one;
    if (r8) *(struct uplay_user**)r8 = &g_user_obj;
    cb_enqueue(r9, cbdata, 0);  // complete UserGet asynchronously, success
    return 0x10000;
}

STUB(UPC_AchievementImageFree)
STUB(UPC_AchievementImageGet)
STUB(UPC_AchievementListFree)
STUB(UPC_AchievementListGet)
STUB(UPC_AchievementUnlock)
STUB(UPC_AvatarFree)
STUB(UPC_AvatarGet)
STUB(UPC_BlacklistAdd)
STUB(UPC_BlacklistHas)
STUB(UPC_BlacklistHas_Extended)
STUB(UPC_CPUScoreGet)
STUB(UPC_Cancel)
STUB(UPC_ContextFree)
STUB(UPC_EmailGet)
STUB(UPC_EmailGet_Extended)
STUB(UPC_ErrorToString)
STUB(UPC_EventNextPeek)
STUB(UPC_EventRegisterHandler)
STUB(UPC_EventUnregisterHandler)
STUB(UPC_FriendAdd)
STUB(UPC_FriendCheck)
STUB(UPC_FriendCheck_Extended)
STUB(UPC_FriendListFree)
STUB(UPC_FriendListGet)
STUB(UPC_FriendRemove)
STUB(UPC_GPUScoreGet)
STUB(UPC_InstallChunkListFree)
STUB(UPC_InstallChunksOrderUpdate)
STUB(UPC_InstallChunksOrderUpdate_Extended)
STUB(UPC_InstallChunksPresenceCheck)
STUB(UPC_InstallLanguageGet)
// Deepest call the client reaches before it exits — scan right here so we
// beat the self-close, and still return Ok.
long long UPC_InstallLanguageGet_Extended(void* rcx, void* rdx, void* r8, void* r9) {
    stub_logv("UPC_InstallLanguageGet_Extended", rcx, rdx, r8, r9);
    if (rdx) *(const char**)rdx = g_lang;   // hand back "en-US"
    return UPC_OK;
}
STUB(UPC_LaunchApp)
STUB(UPC_MultiplayerInvite)
STUB(UPC_MultiplayerInviteAnswer)
STUB(UPC_MultiplayerSessionClear)
STUB(UPC_MultiplayerSessionClear_Extended)
STUB(UPC_MultiplayerSessionFree)
STUB(UPC_MultiplayerSessionGet)
STUB(UPC_MultiplayerSessionSet)
STUB(UPC_MultiplayerSessionSet_Extended)
STUB(UPC_OverlayBrowserUrlShow)
STUB(UPC_OverlayFriendInvitationShow)
STUB(UPC_OverlayFriendInvitationShow_Extended)
STUB(UPC_OverlayFriendSelectionFree)
STUB(UPC_OverlayFriendSelectionShow)
STUB(UPC_OverlayMicroAppShow)
STUB(UPC_OverlayNotificationShow)
STUB(UPC_OverlayNotificationShow_Extended)
STUB(UPC_OverlayShow)
STUB(UPC_ProductConsume)
STUB(UPC_ProductConsumeSignatureFree)
STUB(UPC_ProductListFree)
STUB(UPC_ProductListGet)
STUB(UPC_RichPresenceSet)
STUB(UPC_RichPresenceSet_Extended)
STUB(UPC_ShowBrowserUrl)
STUB(UPC_StorageFileClose)
STUB(UPC_StorageFileDelete)
STUB(UPC_StorageFileListFree)
STUB(UPC_StorageFileListGet)
STUB(UPC_StorageFileOpen)
STUB(UPC_StorageFileRead)
STUB(UPC_StorageFileWrite)
STUB(UPC_StoreCheckout)
STUB(UPC_StoreIsEnabled)
STUB(UPC_StoreIsEnabled_Extended)
STUB(UPC_StoreLanguageSet)
STUB(UPC_StorePartnerGet)
STUB(UPC_StorePartnerGet_Extended)
STUB(UPC_StoreProductDetailsShow)
STUB(UPC_StoreProductListFree)
STUB(UPC_StoreProductListGet)
STUB(UPC_StoreProductsShow)
STUB(UPC_StreamingCurrentUserCountryFree)
STUB(UPC_StreamingCurrentUserCountryGet)
STUB(UPC_StreamingDeviceTypeGet)
STUB(UPC_StreamingInputGamepadTypeGet)
STUB(UPC_StreamingInputTypeGet)
STUB(UPC_StreamingNetworkDelayForInputGet)
STUB(UPC_StreamingNetworkDelayForVideoGet)
STUB(UPC_StreamingNetworkDelayRoundtripGet)
STUB(UPC_StreamingResolutionFree)
STUB(UPC_StreamingResolutionGet)
STUB(UPC_StreamingTypeGet)
STUB(UPC_Uninit)
STUB(UPC_UserFree)
STUB(UPC_UserPlayedWithAdd)
STUB(UPC_UserPlayedWithAdd_Extended)
