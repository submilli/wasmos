#!/usr/bin/env python3
"""Install sanitized Linux v6.12 UAPI headers into `toolchain/sysroot/include`.

Mirrors Linux's `scripts/headers_install.sh` + `arch/arm64/include/uapi/asm/Kbuild`
generic-y wrappers, without requiring a full host kbuild tree or GNU sed.
"""

from __future__ import annotations

import pathlib
import re

ROOT = pathlib.Path(__file__).resolve().parents[2]
LINUX_UAPI = ROOT / "toolchain/sources/linux/include/uapi"
ARM64_ASM = ROOT / "toolchain/sources/linux/arch/arm64/include/uapi/asm"
DEST_INC = ROOT / "toolchain/sysroot/include"

RE_USER = re.compile(r"([\s(*])(?:__user|__force|__iomem)(?=[\s)*,;]|$)")
RE_ATTR_CONST = re.compile(r"__attribute_const__(?=\s|$)")
RE_COMPILER_INC = re.compile(r"^#include <linux/compiler(?:|_types)\.h>.*$", re.MULTILINE)
RE_PACKED = re.compile(r"(^|[^a-zA-Z0-9])__packed([^a-zA-Z0-9_]|$)", re.MULTILINE)
RE_KW = re.compile(r"(^|[\s(])(inline|asm|volatile)(?=[\s(]|$)", re.MULTILINE)
RE_UAPI_GUARD = re.compile(
    r"^#(ifndef|define|endif\s*/\*)\s*_UAPI", re.MULTILINE
)


def strip_kernel_blocks(text: str) -> str:
    """Evaluate `#ifdef __KERNEL__` / `#if defined(__KERNEL__)` as false."""
    out: list[str] = []
    # Stack of (is_kernel_cond, keep_current_branch)
    stack: list[tuple[bool, bool]] = []

    if_re = re.compile(r"^\s*#\s*(ifdef|ifndef|if|elif|else|endif)\b(.*)$")
    for line in text.splitlines(keepends=True):
        m = if_re.match(line)
        if m:
            directive, rest = m.group(1), m.group(2).strip()
            # Strip trailing comments from `rest`
            rest_clean = re.sub(r"/\*.*?\*/", "", rest)
            rest_clean = re.sub(r"//.*$", "", rest_clean).strip()

            parent_keep = all(k for _, k in stack)

            if directive == "ifdef":
                if rest_clean == "__KERNEL__":
                    stack.append((True, False))
                    continue
                stack.append((False, parent_keep))
            elif directive == "ifndef":
                if rest_clean == "__KERNEL__":
                    stack.append((True, parent_keep))
                    continue
                stack.append((False, parent_keep))
            elif directive == "if":
                if rest_clean in ("defined(__KERNEL__)", "defined (__KERNEL__)"):
                    stack.append((True, False))
                    continue
                if rest_clean in ("!defined(__KERNEL__)", "!defined (__KERNEL__)"):
                    stack.append((True, parent_keep))
                    continue
                stack.append((False, parent_keep))
            elif directive == "else":
                if stack and stack[-1][0]:
                    _, prev_keep = stack[-1]
                    parent_outer = all(k for _, k in stack[:-1])
                    stack[-1] = (True, parent_outer and not prev_keep)
                    continue
            elif directive == "elif":
                if stack and stack[-1][0]:
                    # Convert `#ifdef __KERNEL__ ... #elif FOO` into `#if FOO`
                    stack[-1] = (False, parent_keep)
                    if parent_keep:
                        out.append(f"#if {rest}\n")
                    continue
            elif directive == "endif":
                if stack:
                    was_kernel, _ = stack.pop()
                    if was_kernel:
                        continue

        if all(k for _, k in stack):
            out.append(line)

    return "".join(out)


def sanitize_header(src: pathlib.Path) -> str:
    text = src.read_text(encoding="utf-8", errors="replace")
    text = RE_COMPILER_INC.sub("", text)
    text = RE_USER.sub(r"\1", text)
    text = RE_ATTR_CONST.sub("", text)
    text = RE_PACKED.sub(r"\1__attribute__((packed))\2", text)
    text = RE_KW.sub(r"\1__\2__", text)
    text = RE_UAPI_GUARD.sub(r"#\1 ", text)
    return strip_kernel_blocks(text)


def install_tree(src_root: pathlib.Path, dst_root: pathlib.Path) -> int:
    count = 0
    for src in sorted(src_root.rglob("*.h")):
        rel = src.relative_to(src_root)
        dst = dst_root / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_text(sanitize_header(src), encoding="utf-8")
        count += 1
    return count


def main() -> None:
    DEST_INC.mkdir(parents=True, exist_ok=True)
    total = install_tree(LINUX_UAPI, DEST_INC)
    total += install_tree(ARM64_ASM, DEST_INC / "asm")

    # Install `generic-y` forwarding headers in `<asm/*.h>` for every header in
    # `<asm-generic/*.h>` that arm64 doesn't override directly.
    asm_dir = DEST_INC / "asm"
    asm_dir.mkdir(parents=True, exist_ok=True)
    for generic_hdr in sorted((DEST_INC / "asm-generic").glob("*.h")):
        target = asm_dir / generic_hdr.name
        if not target.exists():
            target.write_text(
                f"#include <asm-generic/{generic_hdr.name}>\n",
                encoding="utf-8",
            )
            total += 1

    # Linux generated `<linux/version.h>` (6.12.0 = (6 << 16) + (12 << 8) + 0 = 396288)
    version_h = DEST_INC / "linux/version.h"
    version_h.parent.mkdir(parents=True, exist_ok=True)
    version_h.write_text(
        "#define LINUX_VERSION_CODE 396288\n"
        "#define KERNEL_VERSION(a,b,c) (((a) << 16) + ((b) << 8) + ((c) > 255 ? 255 : (c)))\n"
        "#define LINUX_VERSION_MAJOR 6\n"
        "#define LINUX_VERSION_PATCHLEVEL 12\n"
        "#define LINUX_VERSION_SUBLEVEL 0\n",
        encoding="utf-8",
    )
    total += 1
    # Minimal `<linux/compiler.h>` fallback for headers referencing `__user`/`__force` macros.
    compiler_h = DEST_INC / "linux/compiler.h"
    compiler_h.write_text(
        "#ifndef _LINUX_COMPILER_H\n"
        "#define _LINUX_COMPILER_H\n"
        "#ifndef __user\n#define __user\n#endif\n"
        "#ifndef __force\n#define __force\n#endif\n"
        "#ifndef __iomem\n#define __iomem\n#endif\n"
        "#endif\n",
        encoding="utf-8",
    )
    total += 1
    print(f"Installed {total} sanitized Linux 6.12 UAPI headers to {DEST_INC}")


if __name__ == "__main__":
    main()
