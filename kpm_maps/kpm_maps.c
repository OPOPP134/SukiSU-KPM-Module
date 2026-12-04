// kpm_maps.c —— 内核态 /proc/self/maps 过滤（独立 KO，与 KernelSU 并存）
// 目的：让目标 App 读 /proc/self/maps 时看不到注入模块的痕迹
//   com.gundan.study / lspd / magisk / zygisk / frida / gadget / riru / shamiko
//
// 原理：kretprobe hook seq_read()
//   seq_read 把 maps 内容写进用户 buffer 后返回写入字节数
//   在 ret_handler 里读回 buffer，把命中关键词的整行替换成等长空格（保留换行）
//   长度不变 -> seq_file 的 offset 不会错乱

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/version.h>
#include <linux/errno.h>
#include <linux/atomic.h>
#include <linux/kprobes.h>
#include <linux/uaccess.h>
#include <linux/string.h>
#include <linux/sched.h>
#include <linux/cred.h>
#include <linux/fs.h>
#include <linux/dcache.h>
#include <linux/slab.h>

/* 命中即整行抹掉的关键词 */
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
static atomic_t scans = ATOMIC_INIT(0);

/* 判断一行是否含敏感词 */
static bool line_is_bad(const char *s, size_t len)
{
    int i;
    size_t k;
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
    bool   is_maps;
    char __user *ubuf;
    size_t count;
};

static int maps_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct maps_data *d = (struct maps_data *)ri->data;
    struct pt_regs *uregs = (struct pt_regs *)regs->regs[0];
    struct file *f;
    const char *dname = NULL;

    d->is_maps = false;
    d->ubuf = NULL;
    d->count = 0;

    if (!uregs)
        return 0;

    f = (struct file *)uregs->regs[0];
    d->ubuf = (char __user *)uregs->regs[1];
    d->count = (size_t)uregs->regs[2];

    if (!f || !f->f_path.dentry)
        return 0;

    dname = f->f_path.dentry->d_name.name;
    if (dname && !strcmp(dname, "maps"))
        d->is_maps = true;

    return 0;
}

static int maps_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct maps_data *d = (struct maps_data *)ri->data;
    long ret = (long)regs->regs[0];
    char *kbuf;
    size_t i, line_start;
    size_t masked = 0;

    if (!d->is_maps || ret <= 0 || !d->ubuf)
        return 0;

    pr_info_ratelimited("kpm_maps: maps read intercepted, ret=%ld\n", ret);

    kbuf = kmalloc(ret + 1, GFP_ATOMIC);
    if (!kbuf)
        return 0;

    if (copy_from_user(kbuf, d->ubuf, ret)) {
        kfree(kbuf);
        return 0;
    }
    kbuf[ret] = 0;

    /* 逐行扫描：命中关键词的行整行用空格覆盖（换行保留） */
    line_start = 0;
    for (i = 0; i <= (size_t)ret; i++) {
        if (i == (size_t)ret || kbuf[i] == '\n') {
            size_t len = i - line_start;
            if (len > 0 && line_is_bad(kbuf + line_start, len)) {
                memset(kbuf + line_start, ' ', len);
                masked++;
            }
            line_start = i + 1;
        }
    }

    if (masked) {
        if (copy_to_user(d->ubuf, kbuf, ret) == 0) {
            atomic_add(masked, &masked_lines);
            pr_info("kpm_maps: masked %zu line(s), total=%d\n",
                    masked, atomic_read(&masked_lines));
        }
    }

    kfree(kbuf);
    return 0;
}

static struct kretprobe krp_seqread = {
    .kp.symbol_name = "seq_read",
    .entry_handler  = maps_entry,
    .handler        = maps_ret,
    .data_size      = sizeof(struct maps_data),
    .maxactive      = 64,
};

static int __init kpm_maps_init(void)
{
    int ret;

    pr_info("kpm_maps: ===== INIT (kernel %d.%d) =====\n",
            (LINUX_VERSION_CODE >> 16) & 0xff,
            (LINUX_VERSION_CODE >> 8) & 0xff);

    ret = register_kretprobe(&krp_seqread);
    if (ret < 0) {
        pr_err("kpm_maps: register seq_read failed: %d\n", ret);
        return ret;
    }

    pr_info("kpm_maps: ===== READY, hooked seq_read =====\n");
    return 0;
}

static void __exit kpm_maps_exit(void)
{
    unregister_kretprobe(&krp_seqread);
    pr_info("kpm_maps: ===== EXIT, masked total=%d =====\n",
            atomic_read(&masked_lines));
}

module_init(kpm_maps_init);
module_exit(kpm_maps_exit);

MODULE_LICENSE("GPL v2");
MODULE_AUTHOR("dsh");
MODULE_DESCRIPTION("Kernel-level /proc/self/maps filtering, coexists with KernelSU");
