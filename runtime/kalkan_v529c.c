/* kalkan_v529c.c — PC cephesi v3: firmware + registry blokları.
 * Kancalar (hepsi kanıtlanmış 5-bayt jmp + trambolin):
 *   1) kernel32!GetSystemFirmwareTable → 0
 *   2) ntdll!NtQuerySystemInformation(76) → boş
 *   3) advapi32!RegOpenKeyExA/W → 'vmware|vmtools|vmci|vmdebug|vgauth|
 *      VMware Tools' içeren alt anahtar → FILE_NOT_FOUND
 * VMware legleri: firmware tabloları (1,2) + kayıt defteri (3).
 * Derleme: i686-w64-mingw32-gcc -shared -O2 -o kalkan_v529c.dll kalkan_v529c.c
 */
#include <windows.h>
#include <string.h>
#include <ctype.h>

typedef UINT (WINAPI *GSFT_t)(DWORD, DWORD, PVOID, DWORD);
typedef LONG (NTAPI *NQSI_t)(int, PVOID, ULONG, PULONG);
typedef LONG (WINAPI *ROKEA_t)(HKEY, LPCSTR, DWORD, REGSAM, PHKEY);
typedef LONG (WINAPI *ROKEW_t)(HKEY, LPCWSTR, DWORD, REGSAM, PHKEY);

/* ---------- ortak yardımcılar ---------- */
static int vm_kelimesi_a(const char *s)
{
    if (!s) return 0;
    static const char *kel[] = {
        "vmware", "vmtools", "vmci", "vmdebug", "vmnet", "vmxnet",
        "vgauth", "VMware Tools", "vmguest", NULL
    };
    for (int i = 0; kel[i]; i++) {
        const char *h = s, *k = kel[i];
        while (*h && *k) {
            if (tolower((unsigned char)*h) != tolower((unsigned char)*k)) {
                h -= (k - kel[i]) - 1;
                k = kel[i];
                continue;
            }
            h++; k++;
        }
        if (!*k) return 1;
    }
    return 0;
}

static int vm_kelimesi_w(const wchar_t *s)
{
    if (!s) return 0;
    char tmp[512];
    int i;
    for (i = 0; s[i] && i < 511; i++)
        tmp[i] = (char)(s[i] < 128 ? s[i] : '?');
    tmp[i] = 0;
    return vm_kelimesi_a(tmp);
}

static void jmp5(BYTE *hedef, void *kanca)
{
    DWORD koruma;
    if (!VirtualProtect(hedef, 8, PAGE_EXECUTE_READWRITE, &koruma)) return;
    hedef[0] = 0xE9;
    *(DWORD *)(hedef + 1) = (DWORD)((BYTE *)kanca - hedef - 5);
    DWORD k2;
    VirtualProtect(hedef, 8, koruma, &k2);
    FlushInstructionCache(GetCurrentProcess(), hedef, 8);
}

/* trambolin: özgün ilk 5 bayt (mov edi,edi; push ebp; mov ebp,esp pad'li
 * API'ler için güvenli) + jmp özgün+5 */
typedef struct { BYTE kod[11]; } Trampo5;

static void trampo5_yap(Trampo5 *t, BYTE *org)
{
    memcpy(t->kod, org, 5);
    t->kod[5] = 0xE9;
    *(DWORD *)(t->kod + 6) = (DWORD)((BYTE *)org + 5 - (t->kod + 10));
}

/* ---------- 1) GetSystemFirmwareTable ---------- */
static UINT WINAPI gsft_sifir(DWORD a, DWORD b, PVOID c, DWORD d)
{
    (void)a; (void)b; (void)c; (void)d;
    return 0;
}

/* ---------- 2) NtQuerySystemInformation ---------- */
static BYTE nqsi_trampo_kod[16];
static NQSI_t nqsi_gercek = (NQSI_t)nqsi_trampo_kod;

static LONG NTAPI nqsi_kanca(int sinif, PVOID buf, ULONG uzun, PULONG donus)
{
    if (sinif == 76) {
        if (buf && uzun) memset(buf, 0, uzun);
        if (donus) *donus = 0;
        return 0;
    }
    return nqsi_gercek(sinif, buf, uzun, donus);
}

static void ntdll_kanca_kur(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    if (!nt) return;
    BYTE *p = (BYTE *)GetProcAddress(nt, "NtQuerySystemInformation");
    if (!p) return;
    memcpy(nqsi_trampo_kod, p, 5);
    nqsi_trampo_kod[5] = 0xE9;
    *(DWORD *)(nqsi_trampo_kod + 6) = (DWORD)((BYTE *)p + 5 - (nqsi_trampo_kod + 10));
    jmp5(p, (void *)&nqsi_kanca);
}

/* ---------- 3) RegOpenKeyExA/W ---------- */
static Trampo5 rokea_tr, rokew_tr;
static ROKEA_t rokea_gercek = (ROKEA_t)&rokea_tr;
static ROKEW_t rokew_gercek = (ROKEW_t)&rokew_tr;

static LONG WINAPI rokea_kanca(HKEY kok, LPCSTR alt, DWORD opt, REGSAM sam, PHKEY sonuc)
{
    if (vm_kelimesi_a(alt)) {
        if (sonuc) *sonuc = NULL;
        return 2;   /* ERROR_FILE_NOT_FOUND */
    }
    return rokea_gercek(kok, alt, opt, sam, sonuc);
}

static LONG WINAPI rokew_kanca(HKEY kok, LPCWSTR alt, DWORD opt, REGSAM sam, PHKEY sonuc)
{
    if (vm_kelimesi_w(alt)) {
        if (sonuc) *sonuc = NULL;
        return 2;
    }
    return rokew_gercek(kok, alt, opt, sam, sonuc);
}

static void registry_kanca_kur(void)
{
    HMODULE adv = GetModuleHandleA("advapi32.dll");
    if (!adv) adv = LoadLibraryA("advapi32.dll");
    if (!adv) return;
    BYTE *pa = (BYTE *)GetProcAddress(adv, "RegOpenKeyExA");
    if (pa) {
        trampo5_yap(&rokea_tr, pa);
        jmp5(pa, (void *)&rokea_kanca);
    }
    BYTE *pw = (BYTE *)GetProcAddress(adv, "RegOpenKeyExW");
    if (pw) {
        trampo5_yap(&rokew_tr, pw);
        jmp5(pw, (void *)&rokew_kanca);
    }
}

BOOL WINAPI DllMain(HINSTANCE h, DWORD neden, LPVOID r)
{
    (void)r;
    if (neden == DLL_PROCESS_ATTACH) {
        HMODULE k32 = GetModuleHandleA("kernel32.dll");
        if (k32) {
            BYTE *g = (BYTE *)GetProcAddress(k32, "GetSystemFirmwareTable");
            if (g) jmp5(g, (void *)&gsft_sifir);
        }
        ntdll_kanca_kur();
        registry_kanca_kur();
    }
    return TRUE;
}
