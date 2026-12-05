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

Target process must be known after the App has started:

```bash
# load and target pid in one shot
kpatch kpm load /data/local/tmp/proccloak.kpm <tgid>

# or load first, then set target
kpatch kpm load /data/local/tmp/proccloak.kpm
kpatch kpm ctl0 proccloak <tgid>
```

Unload:

```bash
kpatch kpm unload proccloak
```

## Scope

Hides only for the selected `tgid` when that process reads its own maps/smaps:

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
