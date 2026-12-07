/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * proccloak - target-scoped /proc/<pid>/maps + smaps sanitizer.
 *
 * Prototype for hiding Frida-induced VMA artifacts:
 *   - agent /memfd:<random> mappings (except ART jit-cache memfds)
 *   - rwxp splits introduced into libc/libart/libselinux/libandroid_runtime
 *   - anonymous rwxp pages are left visible on purpose: hiding them makes
 *     a detector's own mmap(PROT_RWX) probe disappear, which is itself a tell.
 *
 * With no load argument (target 0) every process is filtered.  A positive
 * argument selects one tgid, and -1 disables filtering.  The maps/smaps text
 * is generated normally and then truncated per VMA line; the actual VMA and
 * PTE state are not touched.
 */

#include <compiler.h>
#include <kpmodule.h>
#include <linux/printk.h>
#include <linux/kernel.h>
#include <linux/string.h>
#include <linux/sched.h>
#include <linux/mm_types.h>
#include <asm/current.h>
#include <hook.h>
#include <ksyms.h>
#include <kputils.h>
#include <linux/kallsyms.h>

KPM_NAME("proccloak");
KPM_VERSION("0.1.2");
KPM_LICENSE("GPL v2");
KPM_AUTHOR("scllqk");
KPM_DESCRIPTION("Target-scoped maps/smaps sanitizer for Frida artifacts");

typedef struct proccloak_seq_file {
    char *buf;
    unsigned long size;
    unsigned long from;
    unsigned long count;
} proccloak_seq_file;

static int target_tgid;
static void *kfunc_show_map_vma;
static void *kfunc_show_smap;
static void *kfunc_show_mountinfo;
static void *kfunc_show_vfsmnt;
static void *(*kfunc_vmalloc)(unsigned long size);
static void (*kfunc_vfree)(void *addr);
static int (*kfunc_task_pid_nr_ns)(void *task, int type, void *ns);

static int parse_pid(const char *args)
{
    int value = 0;
    int seen = 0;

    if (args == 0)
        return 0;
    while (*args == ' ' || *args == '\t')
        args++;
    if (args[0] == '-' && args[1] == '1' &&
        (args[2] == '\0' || args[2] == ' ' || args[2] == '\t'))
        return -1;
    while (*args >= '0' && *args <= '9') {
        value = value * 10 + (*args - '0');
        seen = 1;
        args++;
    }
    if (!seen || value <= 0)
        return 0;
    return value;
}

static int is_target_process(void)
{
    /* -1 = disabled; 0 = all processes; >0 = one tgid. */
    if (target_tgid < 0)
        return 0;
    if (target_tgid == 0)
        return 1;
    if (kfunc_task_pid_nr_ns == 0)
        return 0;
    /* PIDTYPE_TGID == 1; task_struct is opaque in the KPM build. */
    return kfunc_task_pid_nr_ns((void *)current, 1, 0) == target_tgid;
}

static int has_token(const char *line, const char *token)
{
    return strstr(line, token) != 0;
}

static int has_offset(const char *line, const char *needle)
{
    return strstr(line, needle) != 0;
}

static int line_is_frida_artifact(const char *line)
{
    /* Agent memfd: keep ART jit caches visible. */
    if (has_token(line, "/memfd:") &&
        !has_token(line, "jit-cache") &&
        !has_token(line, "jit-zygote-cache"))
        return 1;

    /* Root-manager / Zygisk manager APKs mapped into the target process. */
    if (has_token(line, ".apk") &&
        (has_token(line, "/com.resukisu.resukisu") ||
         has_token(line, "/com.sukisu.ultra") ||
         has_token(line, "/zygisk_core/manager.apk") ||
         has_token(line, "/onyxzygisk/manager.apk")))
        return 1;

    /* libdl is Frida's own resolver trampoline.  After a Java.perform the
     * bridge patches libdl .text, and RiskEngine hashes that page even though
     * wxshadow keeps the clean page.  Hide the whole libdl mapping for the
     * target so inspect_library_exports() has no base map to hash. */
    if (has_token(line, "/libdl.so"))
        return 1;

    if (!has_token(line, " rwxp "))
        return 0;

    /*
     * boot.oat has two legitimate rwxp pages on this build.  A Java hook
     * creates a third rwxp page holding the quick-entry stub, and the hooked
     * ArtMethod's entry_point points into it.  Hiding that page leaves a hole
     * in maps, so an integrity check that resolves entry_point through maps
     * sees it as unmapped and flags the method.  Keep every boot.oat rwxp
     * visible; it is a legitimate .oat mapping, not an anonymous exec page.
     */
    if (has_token(line, "boot.oat"))
        return 0;

    /* The packed target's own rwxp segment is not Frida. */
    if (has_token(line, "libDexHelper.so"))
        return 0;

    /*
     * libart has four legitimate rwxp data segments on this build.
     * Anything else is a Frida code-page split.
     */
    if (has_token(line, "libart.so")) {
        if (has_offset(line, " 00351000 ") ||
            has_offset(line, " 00404000 ") ||
            has_offset(line, " 00406000 ") ||
            has_offset(line, " 00554000 "))
            return 0;
        return 1;
    }

    /* bionic libc also has legitimate rwxp data pages. */
    if (has_token(line, "libc.so")) {
        if (has_offset(line, " 000f0000 ") ||
            has_offset(line, " 00111000 "))
            return 0;
        return 1;
    }

    /* These two normally have no rwxp in the app; any rwxp is a split. */
    if (has_token(line, "libselinux.so") ||
        has_token(line, "libandroid_runtime.so"))
        return 1;

    return 0;
}

static int line_is_named_wx_split(const char *line)
{
    /* Keep named rwxp entries, but report them as r-xp.  Deleting the line
     * leaves a maps hole; a Java hook entry point or a PLT/GOT target that
     * lands on the hidden page then looks unmapped.  Relabeling preserves the
     * range while removing the W+X signature. Anonymous rwxp has no path and
     * is left alone. */
    if (!has_token(line, " rwxp "))
        return 0;
    if (has_token(line, "/memfd:"))
        return 0;
    return has_token(line, " /");
}

static void rewrite_wx_permissions(proccloak_seq_file *m, unsigned long start,
                                   const char *line)
{
    const char *p = strstr(line, " rwxp ");

    if (p != 0)
        memcpy(m->buf + start + (p - line) + 1, "r-xp", 4);
}

static void proccloak_line_before(hook_fargs2_t *args, void *udata)
{
    proccloak_seq_file *m = (proccloak_seq_file *)args->arg0;
    (void)udata;

    if (m != 0)
        args->local.data0 = m->count;
}

static void proccloak_line_after(hook_fargs2_t *args, void *udata)
{
    proccloak_seq_file *m = (proccloak_seq_file *)args->arg0;
    unsigned long start;
    unsigned long end;
    unsigned long len;
    char *line;
    (void)udata;

    if (m == 0 || !is_target_process())
        return;
    if (kfunc_vmalloc == 0 || kfunc_vfree == 0)
        return;

    start = (unsigned long)args->local.data0;
    end = m->count;
    if (end <= start)
        return;

    len = end - start;
    line = (char *)kfunc_vmalloc(len + 1);
    if (line == 0)
        return;

    memcpy(line, m->buf + start, len);
    line[len] = 0;
    if (line_is_named_wx_split(line)) {
        rewrite_wx_permissions(m, start, line);
    } else if (line_is_frida_artifact(line)) {
        m->count = start;
    }
    kfunc_vfree(line);
}

static void proccloak_map_before(hook_fargs2_t *args, void *udata)
{
    proccloak_line_before(args, udata);
}

static void proccloak_map_after(hook_fargs2_t *args, void *udata)
{
    proccloak_line_after(args, udata);
}

static void proccloak_smap_before(hook_fargs3_t *args, void *udata)
{
    proccloak_seq_file *m = (proccloak_seq_file *)args->arg0;
    (void)udata;

    if (m != 0)
        args->local.data0 = m->count;
}

static void proccloak_smap_after(hook_fargs3_t *args, void *udata)
{
    proccloak_seq_file *m = (proccloak_seq_file *)args->arg0;
    unsigned long start;
    unsigned long end;
    unsigned long len;
    char *line;
    (void)udata;

    if (m == 0 || !is_target_process())
        return;
    if (kfunc_vmalloc == 0 || kfunc_vfree == 0)
        return;

    start = (unsigned long)args->local.data0;
    end = m->count;
    if (end <= start)
        return;

    len = end - start;
    line = (char *)kfunc_vmalloc(len + 1);
    if (line == 0)
        return;

    memcpy(line, m->buf + start, len);
    line[len] = 0;
    if (line_is_named_wx_split(line)) {
        rewrite_wx_permissions(m, start, line);
    } else if (line_is_frida_artifact(line)) {
        m->count = start;
    }
    kfunc_vfree(line);
}

static int line_is_cert_tmpfs(const char *line)
{
    return has_token(line, "/system/etc/security/cacerts") &&
           has_token(line, " tmpfs ");
}

static void rewrite_cert_mount_path(proccloak_seq_file *m, unsigned long start,
                                    const char *line)
{
    char *p = strstr(line, "/system/etc/security/cacerts");

    if (p != 0)
        memcpy(m->buf + start + (p - line), "/systex", 7);
}

static void proccloak_mount_after(hook_fargs2_t *args, void *udata)
{
    proccloak_seq_file *m = (proccloak_seq_file *)args->arg0;
    unsigned long start;
    unsigned long end;
    unsigned long len;
    char *line;
    (void)udata;

    if (m == 0 || !is_target_process())
        return;
    if (kfunc_vmalloc == 0 || kfunc_vfree == 0)
        return;

    start = (unsigned long)args->local.data0;
    end = m->count;
    if (end <= start)
        return;

    len = end - start;
    line = (char *)kfunc_vmalloc(len + 1);
    if (line == 0)
        return;

    memcpy(line, m->buf + start, len);
    line[len] = 0;
    if (line_is_cert_tmpfs(line))
        rewrite_cert_mount_path(m, start, line);
    kfunc_vfree(line);
}

static long proccloak_init(const char *args, const char *event, void *__user reserved)
{
    int ret;
    (void)event;
    (void)reserved;

    target_tgid = parse_pid(args);
    kfunc_vmalloc = (void *(*)(unsigned long))kallsyms_lookup_name("vmalloc");
    kfunc_vfree = (void (*)(void *))kallsyms_lookup_name("vfree");
    kfunc_task_pid_nr_ns = (int (*)(void *, int, void *))
        kallsyms_lookup_name("__task_pid_nr_ns");
    if (kfunc_vmalloc == 0 || kfunc_vfree == 0 ||
        kfunc_task_pid_nr_ns == 0) {
        pr_err("proccloak: vmalloc/vfree/__task_pid_nr_ns not found\n");
        return -1;
    }

    kfunc_show_map_vma = (void *)kallsyms_lookup_name("show_map_vma");
    if (kfunc_show_map_vma != 0) {
        ret = hook_wrap2(kfunc_show_map_vma, proccloak_map_before,
                         proccloak_map_after, 0);
        if (ret != 0) {
            pr_err("proccloak: hook show_map_vma failed: %d\n", ret);
            kfunc_show_map_vma = 0;
            return -1;
        }
        pr_info("proccloak: hooked show_map_vma target=%d\n", target_tgid);
    } else {
        pr_warn("proccloak: show_map_vma not found\n");
    }

    kfunc_show_smap = (void *)kallsyms_lookup_name("show_smap");
    if (kfunc_show_smap != 0) {
        ret = hook_wrap3(kfunc_show_smap, proccloak_smap_before,
                         proccloak_smap_after, 0);
        if (ret != 0) {
            pr_warn("proccloak: hook show_smap failed: %d\n", ret);
            kfunc_show_smap = 0;
        } else {
            pr_info("proccloak: hooked show_smap target=%d\n", target_tgid);
        }
    } else {
        pr_warn("proccloak: show_smap not found\n");
    }

    kfunc_show_mountinfo = (void *)kallsyms_lookup_name("show_mountinfo");
    if (kfunc_show_mountinfo != 0) {
        ret = hook_wrap2(kfunc_show_mountinfo, proccloak_line_before,
                         proccloak_mount_after, 0);
        if (ret != 0) {
            pr_warn("proccloak: hook show_mountinfo failed: %d\n", ret);
            kfunc_show_mountinfo = 0;
        } else {
            pr_info("proccloak: hooked show_mountinfo target=%d\n", target_tgid);
        }
    } else {
        pr_warn("proccloak: show_mountinfo not found\n");
    }

    kfunc_show_vfsmnt = (void *)kallsyms_lookup_name("show_vfsmnt");
    if (kfunc_show_vfsmnt != 0) {
        ret = hook_wrap2(kfunc_show_vfsmnt, proccloak_line_before,
                         proccloak_mount_after, 0);
        if (ret != 0) {
            pr_warn("proccloak: hook show_vfsmnt failed: %d\n", ret);
            kfunc_show_vfsmnt = 0;
        } else {
            pr_info("proccloak: hooked show_vfsmnt target=%d\n", target_tgid);
        }
    } else {
        pr_warn("proccloak: show_vfsmnt not found\n");
    }

    return 0;
}

static long proccloak_control(const char *args, char *__user out_msg, int outlen)
{
    target_tgid = parse_pid(args);
    pr_info("proccloak: control target_tgid=%d\n", target_tgid);
    if (out_msg != 0 && outlen > 0)
        compat_copy_to_user(out_msg, "proccloak target updated", 22);
    return 0;
}

static long proccloak_exit(void *__user reserved)
{
    (void)reserved;
    if (kfunc_show_map_vma != 0) {
        hook_unwrap(kfunc_show_map_vma, proccloak_map_before, proccloak_map_after);
        kfunc_show_map_vma = 0;
    }
    if (kfunc_show_smap != 0) {
        hook_unwrap(kfunc_show_smap, proccloak_smap_before, proccloak_smap_after);
        kfunc_show_smap = 0;
    }
    if (kfunc_show_mountinfo != 0) {
        hook_unwrap(kfunc_show_mountinfo, proccloak_line_before, proccloak_mount_after);
        kfunc_show_mountinfo = 0;
    }
    if (kfunc_show_vfsmnt != 0) {
        hook_unwrap(kfunc_show_vfsmnt, proccloak_line_before, proccloak_mount_after);
        kfunc_show_vfsmnt = 0;
    }
    pr_info("proccloak: unloaded\n");
    return 0;
}

KPM_INIT(proccloak_init);
KPM_CTL0(proccloak_control);
KPM_EXIT(proccloak_exit);
