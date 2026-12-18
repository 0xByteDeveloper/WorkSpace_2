/* kozcpuid.c — KozVM tekniğinin tezgah portlaması: CPUID avcısı.
 * Her çevrilmiş blokta 2-baytlık 0F A2 (cpuid) talimatını bulur,
 * yalnız ONU çalıştırma kancasına alır; tetiklenince PC + EAX(yaprak) yazar.
 * KozVM/src/cpuid_discovery.h modeli: 3-yapraklı zincir (1 → 0x40000000 →
 * 0x40000003) VM-kontrolünün imzasıdır.
 */
#include <stdio.h>
#include <unistd.h>
#include <stdlib.h>
#include <string.h>
#include <glib.h>
#include <inttypes.h>
#include <stdint.h>
#include <qemu/qemu-plugin.h>

QEMU_PLUGIN_EXPORT int qemu_plugin_version = 4;

static FILE *logfp;
static struct qemu_plugin_register *h_eax;
static unsigned long long toplam = 0;

static void insn_cb(unsigned int vcpu, void *ud)
{
    uint64_t pc = (uint64_t)(uintptr_t)ud;
    unsigned long leaf = 0;
    if (h_eax) {
        GByteArray *buf = g_byte_array_sized_new(8);
        if (qemu_plugin_read_register(h_eax, buf) >= 4) {
            leaf = (unsigned long)buf->data[0] |
                   ((unsigned long)buf->data[1] << 8) |
                   ((unsigned long)buf->data[2] << 16) |
                   ((unsigned long)buf->data[3] << 24);
        }
        g_byte_array_free(buf, TRUE);
    }
    toplam++;
    fprintf(logfp, "CPUID #%llu pc=0x%llx leaf=0x%lx\n",
            toplam, (unsigned long long)pc, leaf);
    fflush(logfp);
}

static void tb_trans_cb(qemu_plugin_id_t id, struct qemu_plugin_tb *tb)
{
    size_t n = qemu_plugin_tb_n_insns(tb);
    for (size_t i = 0; i < n; i++) {
        struct qemu_plugin_insn *insn = qemu_plugin_tb_get_insn(tb, i);
        size_t sz = qemu_plugin_insn_size(insn);
        if (sz == 2) {
            uint8_t b[2] = { 0, 0 };
            qemu_plugin_insn_data(insn, b, 2);
            if (b[0] == 0x0f && b[1] == 0xa2) {
                uint64_t pc = qemu_plugin_insn_vaddr(insn);
                qemu_plugin_register_vcpu_insn_exec_cb(
                    insn, insn_cb, QEMU_PLUGIN_CB_R_REGS,
                    (void *)(uintptr_t)pc);
            }
        }
    }
}

static void vcpu_init_cb(qemu_plugin_id_t id, unsigned int vcpu)
{
    GArray *regs = qemu_plugin_get_registers();
    if (!regs) {
        return;
    }
    for (guint i = 0; i < regs->len; i++) {
        qemu_plugin_reg_descriptor *d = &g_array_index(
            regs, qemu_plugin_reg_descriptor, i);
        if (strstr(d->name, "eax")) {
            h_eax = d->handle;
            break;
        }
    }
    g_array_free(regs, TRUE);
}

QEMU_PLUGIN_EXPORT int qemu_plugin_install(qemu_plugin_id_t id,
                                            const qemu_info_t *info,
                                            int argc, char **argv)
{
    const char *yol = getenv("KOZ_CPUID_LOG");
    logfp = fopen(yol ? yol : "/tmp/koz_cpuid.log", "a");
    if (!logfp) {
        return -1;
    }
    fprintf(logfp, "# kozcpuid pid=%d başladı\n", (int)getpid());
    qemu_plugin_register_vcpu_init_cb(id, vcpu_init_cb);
    qemu_plugin_register_vcpu_tb_trans_cb(id, tb_trans_cb);
    return 0;
}
