# proccloak-4.19

Target-scoped `/proc/<pid>/maps` and `/proc/<pid>/smaps` sanitizer KPM for Android 4.19 / ARM64.

This is a separate KPM from `wxshadow-4.19`:

- `wxshadow` hides patched code-page **content** (execute shadow, read original).
- `proccloak` hides Frida-induced **VMA artifacts** in procfs output.

## Build

GitHub Actions only:

```bash
gh workflow run build-kpm.yml -R scllqk/proccloak-4.19 --ref main
```

Artifact: `proccloak.kpm`.

## Load

Default is global (target 0), so no pid is needed:

```bash
# global: all processes
kpatch kpm load /data/local/tmp/proccloak.kpm

# target one process
kpatch kpm ctl0 proccloak <tgid>

# disable
kpatch kpm ctl0 proccloak -1
```

Unload:

```bash
kpatch kpm unload proccloak
```

## Scope

Hides for all processes by default (target 0), or only for the selected `tgid`
after `ctl0 proccloak <tgid>`:

- `/memfd:<random>` agent mappings, except ART `jit-cache` / `jit-zygote-cache`
- Frida `rwxp` splits in `libc.so`, `libart.so`, `libselinux.so`, `libandroid_runtime.so`
- bare anonymous `rwxp` trampoline pages

It does **not** yet hide:

- `/proc/<pid>/fd` symlinks
- `/proc/<pid>/task` entries
- `mincore` residency gaps
- linker list / signal handlers / ArtMethod flags

## Verification

```bash
pid=$(pidof com.iss.rizhaobank)
kpatch kpm load /data/local/tmp/proccloak.kpm "$pid"
# read maps from inside the target process; do not compare maps from shell
```

`show_map_vma` / `show_smap` truncates the line after generation; the VMA and PTE state are not modified.
