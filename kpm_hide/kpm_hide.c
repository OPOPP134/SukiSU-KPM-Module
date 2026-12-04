// kpm_hide.c —— 内核态路径隐藏（独立 KO 模块，与 KernelSU 并存）
// 原理：kretprobe hook syscall，对非 root 进程隐藏指定路径
//   __arm64_sys_openat     -> 隐藏文件打开
//   __arm64_sys_faccessat  -> 隐藏 access() 检查
//   __arm64_sys_newfstatat -> 隐藏 stat()
// 不修改 sys_call_table，不碰其它进程，只改目标 syscall 的返回值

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

#define MAX_PATH 256

/* 要隐藏的路径（前缀匹配） */
static const char *hide_paths[] = {
    "/system/bin/su",
    "/system/xbin/su",
    "/sbin/su",
    "/vendor/bin/su",
    "/data/adb",
    "/data/adb/",
    "/data/adb/modules",
    "/data/adb/ksu",
    "/data/adb/ksud",
    "/data/adb/lspd",
    "/sbin/.magisk",
    NULL
};

/* 命中计数，便于确认 hook 生效 */
static atomic_t hit_count = ATOMIC_INIT(0);

static bool path_is_hidden(const char *p)
{
    int i;
    if (!p || !p[0])
        return false;

    for (i = 0; hide_paths[i]; i++) {
        size_t l = strlen(hide_paths[i]);
        if (!strncmp(p, hide_paths[i], l))
            return true;
    }

    /* DISABLED: do NOT intercept proc maps.
     * Tested: intercepting it makes com.miui.home (launcher) and hardened
     * (packed) apps fail to read their own maps, leading to SIGABRT and a
     * boot loop. Code kept here but turned off on purpose.
     */
#if 0
    {
        size_t len = strlen(p);
        if (len >= 5 && !strcmp(p + len - 5, "/maps") && strstr(p, "/proc/"))
            return true;
    }
#endif

    return false;
}

struct probe_data {
    bool hide;
};

/* entry：取路径参数
 * 关键：__arm64_sys_xxx(const struct pt_regs *regs) 的第一个参数是 pt_regs 指针，
 * 它本身在 kprobe 的 regs->regs[0] 里；真正的 syscall 参数在它指向的结构里。
 */
static int hide_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct probe_data *d = (struct probe_data *)ri->data;
    struct pt_regs *uregs;
    const char __user *fn;
    char buf[MAX_PATH];
    long n;

    d->hide = false;

    uregs = (struct pt_regs *)regs->regs[0];
    if (!uregs)
        return 0;

    fn = (const char __user *)uregs->regs[1];
    if (!fn)
        return 0;

    n = strncpy_from_user(buf, fn, sizeof(buf) - 1);
    if (n <= 0)
        return 0;
    buf[sizeof(buf) - 1] = 0;

    if (path_is_hidden(buf)) {
        bool is_root = (current_euid().val == 0);
        d->hide = !is_root;
        atomic_inc(&hit_count);
        pr_info("kpm_hide: MATCH %s uid=%u euid=%u root=%d hide=%d\n",
                buf, current_uid().val, current_euid().val, is_root, d->hide);
    }
    return 0;
}

/* return：改返回值为 -ENOENT */
static int hide_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct probe_data *d = (struct probe_data *)ri->data;
    if (d->hide)
        regs->regs[0] = -ENOENT;
    return 0;
}

#define DEFINE_KRETPROBE(name, sym)                              \
    static struct kretprobe krp_##name = {                       \
        .kp.symbol_name = sym,                                   \
        .entry_handler = hide_entry,                             \
        .handler       = hide_ret,                               \
        .data_size     = sizeof(struct probe_data),              \
        .maxactive     = 64,                                     \
    }

DEFINE_KRETPROBE(openat,   "__arm64_sys_openat");
DEFINE_KRETPROBE(faccessat,"__arm64_sys_faccessat");
DEFINE_KRETPROBE(fstatat,  "__arm64_sys_newfstatat");

static struct kretprobe *all_probes[] = {
    &krp_openat, &krp_faccessat, &krp_fstatat, NULL
};

static int __init kpm_hide_init(void)
{
    int i, ret;

    pr_info("kpm_hide: ===== INIT (kernel %d.%d.%d) =====\n",
            (LINUX_VERSION_CODE >> 16) & 0xff,
            (LINUX_VERSION_CODE >> 8) & 0xff,
            LINUX_VERSION_CODE & 0xff);

    for (i = 0; all_probes[i]; i++) {
        ret = register_kretprobe(all_probes[i]);
        if (ret < 0) {
            pr_err("kpm_hide: register %s failed: %d\n",
                   all_probes[i]->kp.symbol_name, ret);
            /* 回滚已注册的 */
            for (i--; i >= 0; i--)
                unregister_kretprobe(all_probes[i]);
            return ret;
        }
        pr_info("kpm_hide: hooked %s\n", all_probes[i]->kp.symbol_name);
    }

    pr_info("kpm_hide: ===== READY, hits=%d =====\n", atomic_read(&hit_count));
    return 0;
}

static void __exit kpm_hide_exit(void)
{
    int i;
    for (i = 0; all_probes[i]; i++)
        unregister_kretprobe(all_probes[i]);
    pr_info("kpm_hide: ===== EXIT, total hits=%d =====\n", atomic_read(&hit_count));
}

module_init(kpm_hide_init);
module_exit(kpm_hide_exit);

MODULE_LICENSE("GPL v2");
MODULE_AUTHOR("dsh");
MODULE_DESCRIPTION("Kernel-level path hiding (kretprobe), coexists with KernelSU");
