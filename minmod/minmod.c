// minmod.c —— 最小内核模块：只做加载/卸载打印，验证 KSU 环境下能否并存加载
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>

static int __init minmod_init(void)
{
    pr_info("minmod: ===== LOADED OK =====\n");
    pr_info("minmod: kernel version check\n");
    return 0;
}

static void __exit minmod_exit(void)
{
    pr_info("minmod: ===== UNLOADED =====\n");
}

module_init(minmod_init);
module_exit(minmod_exit);

MODULE_LICENSE("GPL v2");
MODULE_AUTHOR("dsh-test");
MODULE_DESCRIPTION("Minimal kernel module load test under KernelSU");
