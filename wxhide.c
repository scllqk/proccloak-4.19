/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * wxhide - target-scoped /proc/<pid>/maps + smaps sanitizer.
 *
 * Prototype for hiding Frida-induced VMA artifacts:
 *   - agent /memfd:<random> mappings (except ART jit-cache memfds)
 *   - rwxp splits introduced into libc/libart/libselinux/libandroid_runtime
 *   - anonymous rwxp trampoline pages
 *
 * Only the process selected by the load argument or ctl0 is affected.
 * The maps/smaps text is generated normally and then truncated per VMA line;
 * the actual VMA and PTE state are not touched.
 */

#include <compiler.h>
#include <kpmodule.h>
#include <linux/printk.h>
#include <linux/kernel.h>
#include <linux/types.h>
#include <linux/stddef.h>
#include <linux/string.h>
#include <linux/sched.h>
#include <linux/mm_types.h>
#include <asm/current.h>
#include <hook.h>
#include <ksyms.h>
#include <kputils.h>
#include <linux/kallsyms.h>

KPM_NAME("wxhide");
KPM_VERSION("0.1.0");
KPM_LICENSE("GPL v2");
KPM_AUTHOR("scllqk");
KPM_DESCRIPTION("Target-scoped maps/smaps sanitizer for Frida artifacts");

typedef struct wxhide_seq_file {
    char *buf;
    size_t size;
    size_t from;
    size_t count;
} wxhide_seq_file;

static int target_tgid;
static void *kfunc_show_map_vma;
static void *kfunc_show_smap;
static void *(*kfunc_vmalloc)(unsigned long size);
static void (*kfunc_vfree)(void *addr);

static int parse_pid(const char *args)
{
    int value = 0;
    int seen = 0;

    if (args == NULL)
        return 0;
    while (*args == ' ' || *args == '\t')
        args++;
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
    if (target_tgid <= 0)
        return 0;
    return current->tgid == target_tgid;
}

static int has_token(const char *line, const char *token)
{
    return strstr(line, token) != NULL;
}

static int has_offset(const char *line, const char *offset)
{
    char pattern[32];
    int n;

    n = snprintf(pattern, sizeof(pattern), " %s ", offset);
    if (n <= 0 || n >= (int)sizeof(pattern))
        return 0;
    return strstr(line, pattern) != NULL;
}

static int line_is_frida_artifact(const char *line)
{
    /* Agent memfd: keep ART jit caches visible. */
    if (has_token(line, "/memfd:") &&
        !has_token(line, "jit-cache") &&
        !has_token(line, "jit-zygote-cache"))
        return 1;

    if (!has_token(line, " rwxp "))
        return 0;

    /* The packed target's own rwxp segment is not Frida. */
    if (has_token(line, "libDexHelper.so"))
        return 0;

    /*
     * libart has four legitimate rwxp data segments on this build.
     * Anything else is a Frida code-page split.
     */
    if (has_token(line, "libart.so")) {
        if (has_offset(line, "00351000") ||
            has_offset(line, "00404000") ||
            has_offset(line, "00406000") ||
            has_offset(line, "00554000"))
            return 0;
        return 1;
    }

    /* bionic libc also has legitimate rwxp data pages. */
    if (has_token(line, "libc.so")) {
        if (has_offset(line, "000f0000") ||
            has_offset(line, "00111000"))
            return 0;
        return 1;
    }

    /* These two normally have no rwxp in the app; any rwxp is a split. */
    if (has_token(line, "libselinux.so") ||
        has_token(line, "libandroid_runtime.so"))
        return 1;

    /*
     * Anonymous rwxp trampoline page.  [anon:...] and file-backed mappings
     * are skipped; only a bare 00:00 0 mapping is considered.
     */
    if (!has_token(line, "[") &&
        !has_token(line, "/") &&
        has_token(line, " 00:00 0"))
        return 1;

    return 0;
}

static void wxhide_line_before(hook_fargs2_t *args, void *udata)
{
    wxhide_seq_file *m = (wxhide_seq_file *)args->arg0;
    (void)udata;

    if (m != NULL)
        args->local.data0 = m->count;
}

static void wxhide_line_after(hook_fargs2_t *args, void *udata)
{
    wxhide_seq_file *m = (wxhide_seq_file *)args->arg0;
    size_t start;
    size_t end;
    size_t len;
    char *line;
    (void)udata;

    if (m == NULL || !is_target_process())
        return;
    if (kfunc_vmalloc == NULL || kfunc_vfree == NULL)
        return;

    start = (size_t)args->local.data0;
    end = m->count;
    if (end <= start)
        return;

    len = end - start;
    line = (char *)kfunc_vmalloc(len + 1);
    if (line == NULL)
        return;

    memcpy(line, m->buf + start, len);
    line[len] = 0;
    if (line_is_frida_artifact(line))
        m->count = start;
    kfunc_vfree(line);
}

static void wxhide_map_before(hook_fargs2_t *args, void *udata)
{
    wxhide_line_before(args, udata);
}

static void wxhide_map_after(hook_fargs2_t *args, void *udata)
{
    wxhide_line_after(args, udata);
}

static void wxhide_smap_before(hook_fargs3_t *args, void *udata)
{
    wxhide_seq_file *m = (wxhide_seq_file *)args->arg0;
    (void)udata;

    if (m != NULL)
        args->local.data0 = m->count;
}

static void wxhide_smap_after(hook_fargs3_t *args, void *udata)
{
    wxhide_seq_file *m = (wxhide_seq_file *)args->arg0;
    size_t start;
    size_t end;
    size_t len;
    char *line;
    (void)udata;

    if (m == NULL || !is_target_process())
        return;
    if (kfunc_vmalloc == NULL || kfunc_vfree == NULL)
        return;

    start = (size_t)args->local.data0;
    end = m->count;
    if (end <= start)
        return;

    len = end - start;
    line = (char *)kfunc_vmalloc(len + 1);
    if (line == NULL)
        return;

    memcpy(line, m->buf + start, len);
    line[len] = 0;
    if (line_is_frida_artifact(line))
        m->count = start;
    kfunc_vfree(line);
}

static long wxhide_init(const char *args, const char *event, void *__user reserved)
{
    int ret;
    (void)event;
    (void)reserved;

    target_tgid = parse_pid(args);
    kfunc_vmalloc = (void *(*)(unsigned long))kallsyms_lookup_name("vmalloc");
    kfunc_vfree = (void (*)(void *))kallsyms_lookup_name("vfree");
    if (kfunc_vmalloc == NULL || kfunc_vfree == NULL) {
        pr_err("wxhide: vmalloc/vfree not found\n");
        return -1;
    }

    kfunc_show_map_vma = (void *)kallsyms_lookup_name("show_map_vma");
    if (kfunc_show_map_vma != NULL) {
        ret = hook_wrap2(kfunc_show_map_vma, wxhide_map_before,
                         wxhide_map_after, NULL);
        if (ret != 0) {
            pr_err("wxhide: hook show_map_vma failed: %d\n", ret);
            kfunc_show_map_vma = NULL;
            return -1;
        }
        pr_info("wxhide: hooked show_map_vma target=%d\n", target_tgid);
    } else {
        pr_warn("wxhide: show_map_vma not found\n");
    }

    kfunc_show_smap = (void *)kallsyms_lookup_name("show_smap");
    if (kfunc_show_smap != NULL) {
        ret = hook_wrap3(kfunc_show_smap, wxhide_smap_before,
                         wxhide_smap_after, NULL);
        if (ret != 0) {
            pr_warn("wxhide: hook show_smap failed: %d\n", ret);
            kfunc_show_smap = NULL;
        } else {
            pr_info("wxhide: hooked show_smap target=%d\n", target_tgid);
        }
    } else {
        pr_warn("wxhide: show_smap not found\n");
    }

    return 0;
}

static long wxhide_control(const char *args, char *__user out_msg, int outlen)
{
    char buf[64];
    int n;

    target_tgid = parse_pid(args);
    n = snprintf(buf, sizeof(buf), "wxhide target_tgid=%d\n", target_tgid);
    pr_info("wxhide: control target_tgid=%d\n", target_tgid);
    if (out_msg != NULL && outlen > 0) {
        if (n >= outlen)
            n = outlen - 1;
        if (n > 0)
            compat_copy_to_user(out_msg, buf, n + 1);
    }
    return 0;
}

static long wxhide_exit(void *__user reserved)
{
    (void)reserved;
    if (kfunc_show_map_vma != NULL) {
        hook_unwrap(kfunc_show_map_vma, wxhide_map_before, wxhide_map_after);
        kfunc_show_map_vma = NULL;
    }
    if (kfunc_show_smap != NULL) {
        hook_unwrap(kfunc_show_smap, wxhide_smap_before, wxhide_smap_after);
        kfunc_show_smap = NULL;
    }
    pr_info("wxhide: unloaded\n");
    return 0;
}

KPM_INIT(wxhide_init);
KPM_CTL0(wxhide_control);
KPM_EXIT(wxhide_exit);
