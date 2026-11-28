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

BOOL WINAPI DllMain(HINSTANCE h, DWORD reason, LPVOID r) {
    if (reason == DLL_PROCESS_ATTACH) {
        InitializeCriticalSection(&g_lock);
        g_init = 1;
        DisableThreadLibraryCalls(h);
        stub_log("=== DllMain PROCESS_ATTACH ===");
    }
    return TRUE;
}

#define UPC_OK 0
// Generic stub: ignore all args (x64 passes them in registers), log, return Ok.
#define STUB(name) long long name(void) { stub_log(#name); return UPC_OK; }

STUB(UPC_AchievementImageFree)
STUB(UPC_AchievementImageGet)
STUB(UPC_AchievementListFree)
STUB(UPC_AchievementListGet)
STUB(UPC_AchievementUnlock)
STUB(UPC_ApplicationIdGet)
STUB(UPC_AvatarFree)
STUB(UPC_AvatarGet)
STUB(UPC_BlacklistAdd)
STUB(UPC_BlacklistHas)
STUB(UPC_BlacklistHas_Extended)
STUB(UPC_CPUScoreGet)
STUB(UPC_Cancel)
STUB(UPC_ContextCreate)
STUB(UPC_ContextFree)
STUB(UPC_EmailGet)
STUB(UPC_EmailGet_Extended)
STUB(UPC_ErrorToString)
STUB(UPC_EventNextPeek)
STUB(UPC_EventNextPoll)
STUB(UPC_EventRegisterHandler)
STUB(UPC_EventUnregisterHandler)
STUB(UPC_FriendAdd)
STUB(UPC_FriendCheck)
STUB(UPC_FriendCheck_Extended)
STUB(UPC_FriendListFree)
STUB(UPC_FriendListGet)
STUB(UPC_FriendRemove)
STUB(UPC_GPUScoreGet)
STUB(UPC_IdGet)
STUB(UPC_IdGet_Extended)
STUB(UPC_Init)
STUB(UPC_InstallChunkListFree)
STUB(UPC_InstallChunkListGet)
STUB(UPC_InstallChunksOrderUpdate)
STUB(UPC_InstallChunksOrderUpdate_Extended)
STUB(UPC_InstallChunksPresenceCheck)
STUB(UPC_InstallLanguageGet)
STUB(UPC_InstallLanguageGet_Extended)
STUB(UPC_LaunchApp)
STUB(UPC_MultiplayerInvite)
STUB(UPC_MultiplayerInviteAnswer)
STUB(UPC_MultiplayerSessionClear)
STUB(UPC_MultiplayerSessionClear_Extended)
STUB(UPC_MultiplayerSessionFree)
STUB(UPC_MultiplayerSessionGet)
STUB(UPC_MultiplayerSessionSet)
STUB(UPC_MultiplayerSessionSet_Extended)
STUB(UPC_NameGet)
STUB(UPC_NameGet_Extended)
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
STUB(UPC_TicketGet)
STUB(UPC_TicketGet_Extended)
STUB(UPC_Uninit)
STUB(UPC_Update)
STUB(UPC_UserFree)
STUB(UPC_UserPlayedWithAdd)
STUB(UPC_UserPlayedWithAdd_Extended)
STUB(UPC_UserGet)
