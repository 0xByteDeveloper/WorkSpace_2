#include <windows.h>
#include <stdio.h>
/* VMware backdoor testi: EAX='VMXh' magic, DX=0x5658 → IN.
 * VMware'de: döner (magic yanıt). Gerçek donanımda: #GP → istisna 0xC0000096. */
static unsigned int bd_dene(void)
{
    unsigned int sonuc = 0;
    __asm__ __volatile__(
        "movl $0x564D5868, %%eax\n\t"   /* 'VMXh' */
        "movl $0x0A, %%ebx\n\t"          /* get-version komutu */
        "movl $0x10, %%ecx\n\t"
        "movl $0x5658, %%edx\n\t"        /* backdoor portu */
        "inl %%dx, %%eax\n\t"
        "movl %%eax, %0\n\t"
        : "=r"(sonuc)
        :
        : "eax", "ebx", "ecx", "edx");
    return sonuc;
}
static LONG WINAPI veh(struct _EXCEPTION_POINTERS *ep)
{
    printf("ISTISNA: 0x%08lX — backdoor KAPALI / gerçek donanım gibi.\n",
           ep->ExceptionRecord->ExceptionCode);
    fflush(stdout);
    ExitProcess(0);
}
int main(void)
{
    AddVectoredExceptionHandler(1, veh);
    unsigned int r = bd_dene();
    printf("BACKDOOR-DONDU: 0x%08X — VMware backdoor ACIK!\n", r);
    printf("TEST-TAMAM\n");
    return 0;
}
