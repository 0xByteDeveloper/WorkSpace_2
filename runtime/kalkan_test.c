#include <windows.h>
#include <stdio.h>
typedef UINT (WINAPI *GSFT_t)(DWORD, DWORD, PVOID, DWORD);
typedef LONG (NTAPI *NQSI_t)(int, PVOID, ULONG, PULONG);
int main(int argc, char **argv)
{
    const char *dll = argc > 1 ? argv[1] : "kalkan_v529b.dll";
    HMODULE h = LoadLibraryA(dll);
    if (!h) {
        printf("DLL-YUKLENEMEDI gle=%lu\n", GetLastError());
        return 1;
    }
    printf("DLL-YUKLENDI %p\n", (void *)h);
    GSFT_t g = (GSFT_t)GetProcAddress(GetModuleHandleA("kernel32.dll"), "GetSystemFirmwareTable");
    UINT r = g('RSMB', 0, NULL, 0);
    printf("GSFT-RSMB-kap=%u (kanca 0 olmali)\n", r);
    BYTE buf[16];
    ULONG ret = 0;
    NQSI_t n = (NQSI_t)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtQuerySystemInformation");
    LONG st = n(76, buf, 16, &ret);
    printf("NQSI-76 st=%ld len=%lu (kanca 0,0 olmali)\n", st, ret);
    printf("TEST-TAMAM\n");
    return 0;
}
