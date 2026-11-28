// Ubisoft Connect (UPC R2) stub for XDefiant offline launch.
// First-cut INSTRUMENTED stub: every export logs its call to upc_stub_log.txt
// next to the DLL, then returns UPC_Result_Ok (0). Logs from the first real
// run tell us call order and the exact out-param contracts to implement next.
#include <windows.h>
#include <stdio.h>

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

// Vectored exception handler: the client faults ~1s after init. We run the
// scan *inside* the handler so the faulting thread is frozen at the crash
// point with memory maximally populated, then let the game's own handler run.
static volatile LONG g_crash_handled = 0;
static LONG CALLBACK veh(PEXCEPTION_POINTERS ep) {
    DWORD code = ep->ExceptionRecord->ExceptionCode;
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
// CA install). Found at module RVA 0x3bc4ce0 in the unpacked image; we verify
// the expected prologue before patching so a different build is left alone.
#define PIN_RVA 0x3bc4ce0
static const unsigned char PIN_EXPECT[12] =
    {0x40,0x53,0x55,0x57,0x41,0x54,0x41,0x55,0x41,0x56,0x41,0x57}; // push rbx..r15
static int page_readable(void* p, SIZE_T len) {
    MEMORY_BASIC_INFORMATION mbi;
    if (!VirtualQuery(p, &mbi, sizeof(mbi))) return 0;
    if (mbi.State != MEM_COMMIT) return 0;
    DWORD ok = PAGE_EXECUTE_READ|PAGE_EXECUTE_READWRITE|PAGE_READONLY|
               PAGE_READWRITE|PAGE_EXECUTE_WRITECOPY|PAGE_WRITECOPY|PAGE_EXECUTE;
    if (!(mbi.Protect & ok)) return 0;
    (void)len; return 1;
}
static DWORD WINAPI pin_patch_thread(LPVOID p) {
    unsigned char* base = (unsigned char*)GetModuleHandleA(NULL);
    unsigned char* tgt = base + PIN_RVA;
    for (int i = 0; i < 240; i++) {               // up to ~120s, 500ms steps
        if (page_readable(tgt, 16) &&
            memcmp(tgt, PIN_EXPECT, sizeof(PIN_EXPECT)) == 0) {
            DWORD old;
            if (VirtualProtect(tgt, 3, PAGE_EXECUTE_READWRITE, &old)) {
                tgt[0] = 0x31; tgt[1] = 0xC0; tgt[2] = 0xC3;  // xor eax,eax; ret
                VirtualProtect(tgt, 3, old, &old);
                FlushInstructionCache(GetCurrentProcess(), tgt, 3);
                stub_log("pin: Curl_pin_peer_pubkey patched -> return CURLE_OK");
            } else {
                stub_log("pin: VirtualProtect failed");
            }
            return 0;
        }
        Sleep(500);
    }
    stub_log("pin: target prologue never matched (NOT patched)");
    return 0;
}

BOOL WINAPI DllMain(HINSTANCE h, DWORD reason, LPVOID r) {
    if (reason == DLL_PROCESS_ATTACH) {
        InitializeCriticalSection(&g_lock);
        g_init = 1;
        DisableThreadLibraryCalls(h);
        stub_log("=== DllMain PROCESS_ATTACH ===");
        CloseHandle(CreateThread(NULL, 0, pin_patch_thread, NULL, 0, NULL));
        {   // log the game's launch command line: tells us which online flags
            // (-online / -login_ubiservices / -use_battlecat_flow ...) are set.
            char cl[1024]; const char* p = GetCommandLineA();
            snprintf(cl, sizeof(cl), "cmdline: %s", p ? p : "(null)");
            stub_log(cl);
        }
        AddVectoredExceptionHandler(1, veh);  // log crashes (no live scanning)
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
