/* kalkan_v529b.c — PC cephesi v2: firmware taramasını TAM kes.
 * VMP 3.9.4'ün firmware bacağı iki yoldan okur:
 *   1) kernel32!GetSystemFirmwareTable (sarmalayıcı) → kanca: 0 dön
 *   2) ntdll!NtQuerySystemInformation(class=76 SystemFirmwareInformation)
 *      → kanca: sınıf 76 ise boş tampon + STATUS_SUCCESS, değilse özgüne akıt
 * Özgün ntdll stub'un ilk 5 baytı 'mov eax, <id32>' (WOW64) — trambolin
 * kopyalanabilir. Derleme:
 *   i686-w64-mingw32-gcc -shared -O2 -o kalkan_v529b.dll kalkan_v529b.c
 */
#include <windows.h>

typedef UINT (WINAPI *GSFT_t)(DWORD, DWORD, PVOID, DWORD);
typedef LONG (NTAPI *NQSI_t)(int, PVOID, ULONG, PULONG);

/* ---- NtQuerySystemInformation trambolini ---- */
static BYTE trampo[16];
static NQSI_t nqsi_gercek = (NQSI_t)trampo;

static LONG NTAPI nqsi_kanca(int sinif, PVOID buf, ULONG uzun, PULONG donus)
{
    if (sinif == 76) {   /* SystemFirmwareInformation — VM taraması */
        if (buf && uzun) memset(buf, 0, uzun);
        if (donus) *donus = 0;
        return 0;        /* STATUS_SUCCESS — tablo boş */
    }
    return nqsi_gercek(sinif, buf, uzun, donus);
}

static void ntdll_kanca_kur(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    if (!nt) return;
    FARPROC nqsi = GetProcAddress(nt, "NtQuerySystemInformation");
    if (!nqsi) return;
    BYTE *p = (BYTE *)nqsi;
    DWORD koruma = 0;
    if (!VirtualProtect(p, 16, PAGE_EXECUTE_READWRITE, &koruma)) return;
    /* trambolin: özgün ilk 5 bayt + jmp özgün+5 */
    memcpy(trampo, p, 5);
    trampo[5] = 0xE9;
    *(DWORD *)(trampo + 6) = (DWORD)((BYTE *)p + 5 - (trampo + 10));
    /* kanca: 5 bayt jmp nqsi_kanca */
    p[0] = 0xE9;
    *(DWORD *)(p + 1) = (DWORD)((BYTE *)&nqsi_kanca - p - 5);
    DWORD k2;
    VirtualProtect(p, 16, koruma, &k2);
    FlushInstructionCache(GetCurrentProcess(), p, 16);
}

/* ---- GetSystemFirmwareTable kanca (v529) ---- */
static UINT WINAPI gsft_sifir(DWORD a, DWORD b, PVOID c, DWORD d)
{
    (void)a; (void)b; (void)c; (void)d;
    return 0;
}

static void gsft_kanca_kur(void)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    if (!k32) return;
    FARPROC g = GetProcAddress(k32, "GetSystemFirmwareTable");
    if (!g) return;
    BYTE *p = (BYTE *)g;
    DWORD koruma = 0;
    if (!VirtualProtect(p, 8, PAGE_EXECUTE_READWRITE, &koruma)) return;
    p[0] = 0xE9;
    *(DWORD *)(p + 1) = (DWORD)((BYTE *)&gsft_sifir - p - 5);
    DWORD k2;
    VirtualProtect(p, 8, koruma, &k2);
    FlushInstructionCache(GetCurrentProcess(), p, 8);
}

BOOL WINAPI DllMain(HINSTANCE h, DWORD neden, LPVOID r)
{
    (void)r;
    if (neden == DLL_PROCESS_ATTACH) {
        gsft_kanca_kur();
        ntdll_kanca_kur();
    }
    return TRUE;
}
