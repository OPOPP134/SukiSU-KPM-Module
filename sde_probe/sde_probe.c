// sde_probe.c —— 第一步：验证能否 hook 到 Qualcomm SDE 的 plane 更新
// 只打印指针，不访问任何结构体字段（跨版本安全）
// 目标符号带 CFI hash 后缀，先试全名，失败再试短名

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/version.h>
#include <linux/kprobes.h>
#include <linux/atomic.h>

static atomic_t cnt = ATOMIC_INIT(0);

static int pre_handler(struct kprobe *p, struct pt_regs *regs)
{
    int n = atomic_inc_return(&cnt);
    /* 只打印指针值，不解引用（避免结构体偏移问题） */
    if (n <= 5 || (n % 200 == 0))
        pr_info("sde_probe: #%d psde=%px state=%px pid=%d\n",
                n, (void *)regs->regs[0], (void *)regs->regs[1],
                current->pid);

    /* 第 1 次：dump state，并顺着 fb 往下挖 */
    if (n <= 3) {
        u64 *q = (u64 *)regs->regs[1];
        int i;
        if (q) {
            pr_info("sde_probe: STATE[%d] dump:", n);
            for (i = 0; i < 16; i++)
                pr_info("  +%02x = %016llx", i * 8, (unsigned long long)q[i]);
        }
    }

    /* 第 1 次另外 dump framebuffer：state->fb 在 +0x10 */
    if (n == 1) {
        u64 *q = (u64 *)regs->regs[1];
        u64 fb = q ? q[2] : 0;
        pr_info("sde_probe: FB = %px", (void *)fb);
        if (fb) {
            u64 *f = (u64 *)fb;
            int j;
            for (j = 0; j < 20; j++)
                pr_info("  FB+%02x = %016llx", j * 8, (unsigned long long)f[j]);
        }
    }
    return 0;
}

static struct kprobe kp_full = {
    .symbol_name = "sde_plane_atomic_update$838be747fdd1a6e21e235fbd7955f15f",
    .pre_handler = pre_handler,
};

static struct kprobe kp_short = {
    .symbol_name = "sde_plane_atomic_update",
    .pre_handler = pre_handler,
};

static int __init sde_probe_init(void)
{
    int r;

    pr_info("sde_probe: ===== INIT (kernel %d.%d) =====\n",
            (LINUX_VERSION_CODE >> 16) & 0xff,
            (LINUX_VERSION_CODE >> 8) & 0xff);

    r = register_kprobe(&kp_full);
    pr_info("sde_probe: full-name register=%d\n", r);
    if (r < 0) {
        r = register_kprobe(&kp_short);
        pr_info("sde_probe: short-name register=%d\n", r);
        if (r < 0) {
            pr_err("sde_probe: both failed, symbol not hookable\n");
            return r;
        }
    }

    pr_info("sde_probe: ===== READY =====\n");
    return 0;
}

static void __exit sde_probe_exit(void)
{
    unregister_kprobe(&kp_full);
    unregister_kprobe(&kp_short);
    pr_info("sde_probe: ===== EXIT, total hits=%d =====\n",
            atomic_read(&cnt));
}

module_init(sde_probe_init);
module_exit(sde_probe_exit);

MODULE_LICENSE("GPL v2");
MODULE_AUTHOR("dsh");
MODULE_DESCRIPTION("Probe Qualcomm SDE plane atomic update (read-only)");
