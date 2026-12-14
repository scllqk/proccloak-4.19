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

/*
 * Signals whose kernel handler is Frida's gum-exceptor in the injected
 * process.  A raw rt_sigaction() query (inline svc, bypassing libc and
 * libsigchain) returns that handler, which lives in a memfd:jit-cache
 * mapping -- a direct fingerprint.  Queries are rewritten to SIG_DFL.
 */
#define PROCCLOAK_SIGILL  4
#define PROCCLOAK_SIGBUS  7
#define PROCCLOAK_SIGSEGV 11
#define PROCCLOAK_SIGSYS  31

/* struct sigaction as copied out by rt_sigaction (handler first). */
typedef struct proccloak_k_sigaction {
    void *handler;
    unsigned long flags;
    void *restorer;
    unsigned long mask;
} proccloak_k_sigaction;

KPM_NAME("proccloak");
KPM_VERSION("0.1.5");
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
static void *kfunc_do_sigaction;
static void *kfunc_show_mountinfo;
static void *kfunc_show_vfsmnt;
static void *(*kfunc_vmalloc)(unsigned long size);
static void (*kfunc_vfree)(void *addr);
static int (*kfunc_task_pid_nr_ns)(void *task, int type, void *ns);
static void *kfunc_sys_mincore;
static struct vm_area_struct *(*kfunc_find_vma)(struct mm_struct *mm,
                                                unsigned long addr);
static long (*kfunc_copy_to_user)(void *to, const void *from, unsigned long n);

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

/*
 * Header layout: "<range> rwxp <offset> ...", so the space after the range is
 * followed by the four perms characters.  ART maps its jit caches
 * MAP_SHARED (perms[3] == 's'); the injected agent is a MAP_PRIVATE ELF
 * carrying the very same label.
 */
static int __attribute__((unused)) memfd_private_nonexec(const char *line)
{
    const char *p = strchr(line, ' ');

    if (p == 0 || p[1] == 0 || p[2] == 0 || p[3] == 0 || p[4] == 0)
        return 0;

    return p[3] != 'x' && p[4] == 'p';
}

/* perms[3] == 'p' means MAP_PRIVATE; ART's jit caches are MAP_SHARED. */
static int memfd_private(const char *line)
{
    const char *p = strchr(line, ' ');

    if (p == 0 || p[1] == 0 || p[2] == 0 || p[3] == 0 || p[4] == 0)
        return 0;

    return p[4] == 'p';
}

static int line_is_frida_artifact(const char *line)
{
    /* Any other memfd name is ours; ART's two jit caches are not. */
    if (has_token(line, "/memfd:") &&
        !has_token(line, "jit-cache") &&
        !has_token(line, "jit-zygote-cache"))
        return 1;

    /*
     * The agent rides in a memfd deliberately labelled jit-cache, but it is
     * MAP_PRIVATE whereas ART's are MAP_SHARED.  Drop the private jit-cache
     * lines (perms[3] == 'p'), including r-xp: in-process scanners group memfd
     * maps and only need one private exec segment at offset 0 to read the ELF
     * magic and flag us.  ART's shared jit-cache stays visible so the address
     * space has no unexplained resident holes for mincore() to find.
     */
    if (has_token(line, "/memfd:") && has_token(line, "jit-cache") &&
        memfd_private(line))
        return 1;


    /* Root-manager / Zygisk manager APKs mapped into the target process. */
    if (has_token(line, ".apk") &&
        (has_token(line, "/com.resukisu.resukisu") ||
         has_token(line, "/com.sukisu.ultra") ||
         has_token(line, "/zygisk_core/manager.apk") ||
         has_token(line, "/onyxzygisk/manager.apk")))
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

static int hex_value(char c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    return -1;
}

static int parse_hex64(const char *p, unsigned long *out)
{
    unsigned long v = 0;
    int i;

    for (i = 0; i < 16; i++) {
        int d = hex_value(p[i]);

        if (d < 0)
            break;
        v = (v << 4) | (unsigned long)d;
    }
    if (i == 0)
        return 0;
    *out = v;
    return 1;
}

static void write_hex12(char *p, unsigned long v)
{
    static const char digits[] = "0123456789abcdef";
    int i;

    for (i = 11; i >= 0; i--) {
        p[i] = digits[v & 0xf];
        v >>= 4;
    }
}

/*
 * Deleting a line leaves a hole in the address space.  The pages are still
 * mapped, so mincore() over the hole reports them resident and a probe learns
 * "there is a mapping the file does not describe" without ever seeing our
 * name.  Rewrite the line in place into an anonymous PROT_NONE guard of the
 * same range: the address space stays continuous, mincore() sees a guard VMA
 * (not resident), and the memfd name is gone.
 */
static void rewrite_hidden_to_guard(proccloak_seq_file *m, unsigned long start,
                                    unsigned long len)
{
    char *line = m->buf + start;
    unsigned long i;
    static const char guard[] = " ---p 00000000 00:00 0";
    unsigned long glen = sizeof (guard) - 1;

    if (len < 25 + glen)
        return;

    memcpy(line + 25, guard, glen);
    for (i = 25 + glen; i < len; i++) {
        if (line[i] == '\n')
            break;
        line[i] = ' ';
    }
}

static void merge_hidden_range(proccloak_seq_file *m, unsigned long start,
                               const char *line)
{
    unsigned long del_start, del_end, prev_start, prev_end, q;
    const char *dash;

    if (start == 0 || m->count < start)
        return;
    if (!parse_hex64(line, &del_start))
        return;
    dash = strchr(line, '-');
    if (dash == 0 || !parse_hex64(dash + 1, &del_end))
        return;

    prev_start = start;
    while (prev_start > 0 && m->buf[prev_start - 1] != '\n')
        prev_start--;

    if (prev_start + 25 > start)
        return;
    q = prev_start;
    while (q < prev_start + 13 && m->buf[q] != '-')
        q++;
    if (q >= prev_start + 13 || m->buf[q] != '-' || q + 13 > start)
        return;
    if (!parse_hex64(m->buf + q + 1, &prev_end))
        return;

    if (prev_end != del_start)
        return;

    write_hex12(m->buf + q + 1, del_end);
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
        rewrite_hidden_to_guard(m, start, len);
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

/*
 * do_sigaction(int sig, struct k_sigaction *act, struct k_sigaction *oact)
 *
 * A query (act == NULL, oact != NULL) copies the real kernel handler into
 * oact.  For the signals Frida's exception handler took over, rewrite the
 * copy to SIG_DFL so a raw svc query cannot see a memfd-backed handler.
 * The installed action itself is never touched.
 */
static void proccloak_sigaction_before(hook_fargs3_t *args, void *udata)
{
    int sig = (int) args->arg0;
    unsigned long act = (unsigned long) args->arg1;
    unsigned long oact = (unsigned long) args->arg2;
    (void)udata;

    args->local.data0 = 0;
    /* Unlike the map hooks, this is a global kernel hook on a hot path
     * (every process on the device).  target_tgid == 0 means "all" for
     * filtering, but rewriting another process's signal queries breaks
     * system_server -- only act when one tgid is explicitly targeted. */
    if (target_tgid <= 0)
        return;
    if (!is_target_process() || act != 0 || oact == 0)
        return;
    if (sig != PROCCLOAK_SIGILL && sig != PROCCLOAK_SIGBUS &&
        sig != PROCCLOAK_SIGSEGV && sig != PROCCLOAK_SIGSYS)
        return;
    args->local.data0 = oact;
}

static void proccloak_sigaction_after(hook_fargs3_t *args, void *udata)
{
    proccloak_k_sigaction *oact =
        (proccloak_k_sigaction *) args->local.data0;
    (void)udata;

    if (oact == 0)
        return;
    oact->handler = 0;
    oact->flags = 0;
    oact->restorer = 0;
    oact->mask = 0;
}


/*
 * mincore reports PTE-resident pages even when the shadow layer has mapped
 * them without a VMA.  A detector can therefore find agent pages by looking
 * for resident pages in maps holes.  For the target process only, clear the
 * resident bit of every page that has no covering VMA.
 */
static void proccloak_mincore_before(hook_fargs1_t *args, void *udata)
{
    unsigned long *regs;
    unsigned long start, len;
    (void)udata;

    args->local.data3 = 0;
    if (!is_target_process() || kfunc_find_vma == 0 ||
        kfunc_copy_to_user == 0)
        return;
    if (current == 0 || current->mm == 0 || args->arg0 == 0)
        return;

    /* __arm64_sys_mincore(pt_regs): x0=start, x1=len, x2=vec */
    regs = (unsigned long *) args->arg0;
    start = regs[0];
    len = regs[1];
    if (len == 0 || len > (4096 * 4096))   /* cap at 16 MB */
        return;
    if (regs[2] == 0)
        return;

    args->local.data0 = start;
    args->local.data1 = len;
    args->local.data2 = regs[2];
    args->local.data3 = 1;
}

static void proccloak_mincore_after(hook_fargs1_t *args, void *udata)
{
    unsigned long start, len, i;
    unsigned char __user *vec;
    unsigned char zero = 0;
    (void)udata;

    if (args->local.data3 == 0 || (long) args->ret != 0)
        return;
    if (current == 0 || current->mm == 0)
        return;

    start = args->local.data0;
    len = args->local.data1;
    vec = (unsigned char __user *) args->local.data2;
    for (i = 0; i < (len >> 12); i++) {
        unsigned long addr = start + (i << 12);
        struct vm_area_struct *vma = kfunc_find_vma(current->mm, addr);

        if (vma == 0 || addr < vma->vm_start)
            kfunc_copy_to_user(vec + i, &zero, 1);
    }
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
        merge_hidden_range(m, start, line);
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

    kfunc_do_sigaction = (void *)kallsyms_lookup_name("do_sigaction");
    if (kfunc_do_sigaction != 0) {
        ret = hook_wrap3(kfunc_do_sigaction, proccloak_sigaction_before,
                         proccloak_sigaction_after, 0);
        if (ret != 0) {
            pr_warn("proccloak: hook do_sigaction failed: %d\n", ret);
            kfunc_do_sigaction = 0;
        } else {
            pr_info("proccloak: hooked do_sigaction target=%d\n", target_tgid);
        }
    } else {
        pr_warn("proccloak: do_sigaction not found\n");
    }

    kfunc_find_vma = (struct vm_area_struct *(*)(struct mm_struct *, unsigned long))
        kallsyms_lookup_name("find_vma");
    kfunc_copy_to_user = (long (*)(void *, const void *, unsigned long))
        kallsyms_lookup_name("copy_to_user");
    kfunc_sys_mincore = (void *)kallsyms_lookup_name("__arm64_sys_mincore");
    if (kfunc_sys_mincore != 0 && kfunc_find_vma != 0 &&
        kfunc_copy_to_user != 0) {
        ret = hook_wrap1(kfunc_sys_mincore, proccloak_mincore_before,
                         proccloak_mincore_after, 0);
        if (ret != 0) {
            pr_warn("proccloak: hook mincore failed: %d\n", ret);
            kfunc_sys_mincore = 0;
        } else {
            pr_info("proccloak: hooked mincore target=%d\n", target_tgid);
        }
    } else {
        pr_warn("proccloak: mincore/find_vma/copy_to_user not found\n");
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
    if (kfunc_sys_mincore != 0) {
        hook_unwrap(kfunc_sys_mincore, proccloak_mincore_before,
                    proccloak_mincore_after);
        kfunc_sys_mincore = 0;
    }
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
    if (kfunc_do_sigaction != 0) {
        hook_unwrap(kfunc_do_sigaction, proccloak_sigaction_before, proccloak_sigaction_after);
        kfunc_do_sigaction = 0;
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