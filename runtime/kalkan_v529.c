/* kalkan_v529.c — PC cephesi: GetSystemFirmwareTable kanca (KozVM-394 returnZero).
 * VMProtect 3.9.4'ün firmware-tarayıcı bacağı GetSystemFirmwareTable ile
 * VMware/QEMU dizgileri arar (KozVM blogu, V524/V525 kanıtları). V525 exe
 * CPUID bacağını dosya-yamasıyla çoktan geçti; kalan TEK engel bu bacak.
 * Bu DLL loader sürecine enjekte edilir: kernel32!GetSystemFirmwareTable'in
 * başına 5-bayt jmp yazar → sorgular 0 döner (firma tablosu "boş").
 * Derleme: i686-w64-mingw32-gcc -shared -o kalkan_v529.dll kalkan_v529.c
 */
#include <windows.h>

typedef UINT (WINAPI *GSFT_t)(DWORD, DWORD, PVOID, DWORD);

static UINT WINAPI gsft_sifir(DWORD provider, DWORD id, PVOID buf, DWORD cap)
{
    (void)provider; (void)id; (void)buf; (void)cap;
    return 0;   /* KozVM politikası: returnZero — taranacak dizgi yok */
}

/* İsteğe bağlı: ilk baytları sakla (tanı/gerekirse) */
static BYTE sakla[8];

BOOL WINAPI DllMain(HINSTANCE hInst, DWORD neden, LPVOID rezerve)
{
    (void)rezerve;
    if (neden == DLL_PROCESS_ATTACH) {
        HMODULE k32 = GetModuleHandleA("kernel32.dll");
        if (!k32) return TRUE;
        GSFT_t gercek = (GSFT_t)GetProcAddress(k32, "GetSystemFirmwareTable");
        if (!gercek) return TRUE;
        DWORD koruma = 0;
        if (VirtualProtect(gercek, 8, PAGE_EXECUTE_READWRITE, &koruma)) {
            /* ilk 5 baytı kaydet (tanı) */
            volatile BYTE *p = (volatile BYTE *)gercek;
            for (int i = 0; i < 5; i++) sakla[i] = p[i];
            /* 5 bayt jmp gsft_sifir */
            BYTE *hedef = (BYTE *)&gsft_sifir;
            p[0] = 0xE9;
            *(DWORD *)((BYTE *)gercek + 1) =
                (DWORD)(hedef - (BYTE *)gercek - 5);
            DWORD k2;
            VirtualProtect(gercek, 8, koruma, &k2);
            FlushInstructionCache(GetCurrentProcess(), gercek, 8);
        }
    }
    return TRUE;
}
