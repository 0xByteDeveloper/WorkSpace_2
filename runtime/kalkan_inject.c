/* kalkan_inject.c — PC: kalkan_v529.dll'i loader sürecine enjekte et.
 * Kullanım: kalkan_inject.exe [dll_yolu] [surec_adi_oneki]
 * Süreci Toolhelp32 anlık görüntüsüyle bulur, CreateRemoteThread/LoadLibraryA.
 * Derleme: i686-w64-mingw32-gcc -O2 -o kalkan_inject.exe kalkan_inject.c
 */
#include <windows.h>
#include <stdio.h>
#include <tlhelp32.h>
#include <string.h>


static HANDLE g_lf = INVALID_HANDLE_VALUE;
static void logla(const char *s)
{
    if (g_lf == INVALID_HANDLE_VALUE) return;
    DWORD w;
    WriteFile(g_lf, s, lstrlenA(s), &w, NULL);
    WriteFile(g_lf, "\r\n", 2, &w, NULL);
}

int CALLBACK WinMain(HINSTANCE h, HINSTANCE p, LPSTR cmd, int goster)
{
    g_lf = CreateFileA("C:\\Users\\Admib\\Desktop\\mobware_mt2\\inject_v529b.log", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    (void)p; (void)goster;
    char dll_yolu[MAX_PATH] = {0};
    char onek[64] = "metin2-mobware";
    /* komut satırı: basit ayrıştırma */
    LPSTR args = GetCommandLineA();
    char *t1 = args;
    /* ilk belirteç = exe adı — atla */
    while (*t1 && *t1 != ' ') t1++;
    while (*t1 == ' ') t1++;
    char *t2 = t1;
    while (*t2 && *t2 != ' ') t2++;
    if (*t2) { *t2 = 0; strncpy(dll_yolu, t1, MAX_PATH - 1); t2++; while (*t2 == ' ') t2++; }
    if (*t2) strncpy(onek, t2, 63);
    if (!dll_yolu[0]) {
        GetModuleFileNameA(NULL, dll_yolu, MAX_PATH - 1);
        char *b = strrchr(dll_yolu, '\\');
        if (b) { *(b + 1) = 0; strcat(dll_yolu, "kalkan_v529.dll"); }
    }

    logla("kalkan_inject: basladi");
    /* süreçleri tara */
    HANDLE anlik = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (anlik == INVALID_HANDLE_VALUE) {
        logla("anlik goruntu hatasi");
        return 1;
    }
    PROCESSENTRY32 pe;
    memset(&pe, 0, sizeof(pe));
    pe.dwSize = sizeof(pe);
    DWORD pid = 0;
    if (Process32First(anlik, &pe)) {
        do {
            if (strncmp(pe.szExeFile, onek, strlen(onek)) == 0) {
                pid = pe.th32ProcessID;
                break;
            }
        } while (Process32Next(anlik, &pe));
    }
    CloseHandle(anlik);
    if (!pid) {
        logla("surec bulunamadi");
        return 2;
    }

    char msj[256];
    wsprintfA(msj, "surec: %s pid=%lu dll=%s", pe.szExeFile, pid, dll_yolu);
    logla(msj);

    HANDLE hp = OpenProcess(PROCESS_ALL_ACCESS, FALSE, pid);
    if (!hp) {
        logla("OpenProcess hatasi");
        return 3;
    }
    SIZE_T boyut = strlen(dll_yolu) + 1;
    LPVOID uzak = VirtualAllocEx(hp, NULL, boyut, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!uzak) {
        logla("VirtualAllocEx hatasi");
        CloseHandle(hp);
        return 4;
    }
    SIZE_T yazilan = 0;
    if (!WriteProcessMemory(hp, uzak, dll_yolu, boyut, &yazilan)) {
        logla("WriteProcessMemory hatasi");
        CloseHandle(hp);
        return 5;
    }
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    FARPROC lla = GetProcAddress(k32, "LoadLibraryA");
    HANDLE th = CreateRemoteThread(hp, NULL, 0,
                                    (LPTHREAD_START_ROUTINE)lla, uzak, 0, NULL);
    if (!th) {
        logla("CreateRemoteThread hatasi");
        CloseHandle(hp);
        return 6;
    }
    WaitForSingleObject(th, 8000);
    CloseHandle(th);
    CloseHandle(hp);
    logla("TAMAM — kanca kuruldu");
    if (g_lf != INVALID_HANDLE_VALUE) CloseHandle(g_lf);
    return 0;
}
