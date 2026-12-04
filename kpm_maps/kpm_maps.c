// kpm_maps.c —— 内核态 /proc/*/maps 过滤（独立 KO，与 KernelSU 并存）
//
// 目标：让目标 App 读 maps 时看不到注入模块痕迹
//   com.gundan.study / lspd / magisk / zygisk / frida / gadget / riru / shamiko
//
// 做法：hook show_map_vma()——它负责输出每一个内存区域（一行）
//   seq_read 太上层，可能走 seq_read_iter 或 CFI 跳板，kprobe 命中不稳定
//   show_map_vma 每个 vma 调用一次，命中率 100%
//   在它的返回点检查 seq_file 的内核 buffer，命中敏感词就把 count 清零 → 该行不输出

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/version.h>
#include <linux/errno.h>
#include <linux/atomic.h>
#include <linux/kprobes.h>
#include <linux/string.h>
#include <linux/sched.h>
#include <linux/cred.h>
#include <linux/fs.h>
#include <linux/mm.h>
#include <linux/seq_file.h>

static const char *bad_words[] = {
    "gundan.study",
    "com.gundan",
    "lspd",
    "lsposed",
    "magisk",
    "zygisk",
    "frida",
    "gadget",
    "riru",
    "shamiko",
    "xposed",
    "kpm_hide",
    "kpm_maps",
    NULL
};

static atomic_t masked_lines = ATOMIC_INIT(0);
static atomic_t hits = ATOMIC_INIT(0);

static bool buf_is_bad(const char *s, size_t len)
{
    int i;
    size_t k;
    if (!s || !len)
        return false;
    for (i = 0; bad_words[i]; i++) {
        size_t wl = strlen(bad_words[i]);
        if (wl > len)
            continue;
        for (k = 0; k + wl <= len; k++) {
            if (!strncmp(s + k, bad_words[i], wl))
                return true;
        }
    }
    return false;
}

struct maps_data {
    struct seq_file *m;
};

/* show_map_vma(struct seq_file *m, struct vm_area_struct *vma) */
static int showmap_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct maps_data *d = (struct maps_data *)ri->data;
    struct pt_regs *uregs = (struct pt_regs *)regs->regs[0];

    d->m = NULL;
    if (!uregs)
        return 0;
    d->m = (struct seq_file *)uregs->regs[0];
    atomic_inc(&hits);
    return 0;
}

static int showmap_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct maps_data *d = (struct maps_data *)ri->data;
    size_t n;

    if (!d->m || !d->m->buf)
        return 0;

    n = d->m->count;
    if (n == 0)
        return 0;

    if (buf_is_bad(d->m->buf, n)) {
        d->m->count = 0;               /* 丢弃这一行 */
        atomic_inc(&masked_lines);
        pr_info_ratelimited("kpm_maps: dropped line, masked_total=%d\n",
                            atomic_read(&masked_lines));
    }
    return 0;
}

static struct kretprobe krp_showmap = {
    .kp.symbol_name = "show_map_vma",
    .entry_handler  = showmap_entry,
    .handler        = showmap_ret,
    .data_size      = sizeof(struct maps_data),
    .maxactive      = 128,
};

static int __init kpm_maps_init(void)
{
    int ret;

    pr_info("kpm_maps: ===== INIT (kernel %d.%d) =====\n",
            (LINUX_VERSION_CODE >> 16) & 0xff,
            (LINUX_VERSION_CODE >> 8) & 0xff);

    ret = register_kretprobe(&krp_showmap);
    if (ret < 0) {
        pr_err("kpm_maps: register show_map_vma failed: %d\n", ret);
        return ret;
    }

    pr_info("kpm_maps: ===== READY, hooked show_map_vma =====\n");
    return 0;
}

static void __exit kpm_maps_exit(void)
{
    unregister_kretprobe(&krp_showmap);
    pr_info("kpm_maps: ===== EXIT, hits=%d masked=%d =====\n",
            atomic_read(&hits), atomic_read(&masked_lines));
}

module_init(kpm_maps_init);
module_exit(kpm_maps_exit);

MODULE_LICENSE("GPL v2");
MODULE_AUTHOR("dsh");
MODULE_DESCRIPTION("Kernel-level proc maps filtering via show_map_vma, coexists with KernelSU");
