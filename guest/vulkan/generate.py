#!/usr/bin/env python3
"""Makes the two sides of the bridge to the host's Vulkan from its registry.

generate.py VK_XML SOURCE: writes src/gpu/table.rs for the kernel, and for the guest's
vulkan-1.dll functions.h, stubs-x64.S, stubs-arm64.S and vulkan-1.def in guest/vulkan.
"""
import sys
import xml.etree.ElementTree as ET
import zlib

# What needs another bridge than this one: descriptors, and windows of the host's.
OURS = ("_fd", "_dma_buf", "_drm_", "_display", "_surface", "swapchain", "_present", "incremental_present")
# Memory of the GPU's may be shared: src/gpu/share.rs has the descriptors, and gives guests numbers.
SHARES = {"VK_KHR_external_memory_fd"}
# Functions of the guest's library itself.
OWN = {"vkGetInstanceProcAddr", "vkGetDeviceProcAddr"}
# Arguments that say how long to wait.
WAITS = {"vkWaitForFences": 4, "vkWaitSemaphores": 2}
# What may take any time and cannot be told how long, and what compiles.
IDLE = {"vkDeviceWaitIdle", "vkQueueWaitIdle"}
COMPILES = {
    "vkCreateGraphicsPipelines", "vkCreateComputePipelines", "vkCreateRayTracingPipelinesKHR",
    "vkCreateRayTracingPipelinesNV", "vkCreateShadersEXT", "vkDeferredOperationJoinKHR",
}
SPECIAL = {
    "vkCreateInstance": "Instance", "vkCreateDevice": "Device", "vkAllocateMemory": "Allocate",
    "vkEnumerateInstanceExtensionProperties": "Extensions(1)",
    "vkEnumerateDeviceExtensionProperties": "Extensions(2)", "vkGetQueryPoolResults": "Query",
    "vkGetMemoryFdKHR": "Export", "vkGetMemoryFdPropertiesKHR": "Refused",
}
# Structures that give away a descriptor of the host's, where an extension is not needed for them.
TAKES_DESCRIPTOR = {"VkImportMemoryFdInfoKHR"}


def for_vulkan(e):
    return e.get("api") is None or "vulkan" in e.get("api").split(",")


def text(e):
    return " ".join("".join(e.itertext()).split())


class Registry:
    def __init__(self, path):
        r = ET.parse(path).getroot()
        self.extensions = [e for e in r.find("extensions") if "vulkan" in (e.get("supported") or "").split(",")]
        self.features = [f for f in r.findall("feature") if for_vulkan(f)]
        pointers = {t.findtext("name") for t in r.find("types") if t.get("category") == "funcpointer"}
        self.commands = {}
        for c in filter(for_vulkan, r.find("commands")):
            self.commands[c.get("name") or c.findtext("proto/name")] = c
        structs = [t for t in r.find("types") if t.get("category") == "struct"]
        # Structures with calls back into the program, by what they say they are.
        self.calls_back = [
            self.says(t) for t in structs if self.says(t) and any(m.findtext("type") in pointers for m in t.findall("member"))
        ]
        self.takes = [self.says(t) for t in structs if t.get("name") in TAKES_DESCRIPTOR]
        self.values = {}
        for e in r.iter("enum"):
            if e.get("name") and e.get("value"):
                self.values.setdefault(e.get("name"), e.get("value"))
        for x in r.find("extensions"):
            for e in x.iter("enum"):
                if e.get("offset"):
                    n = int(e.get("extnumber") or x.get("number"))
                    self.values[e.get("name")] = 1000000000 + (n - 1) * 1000 + int(e.get("offset"))
        refused = {self.extension_of(s) for s in self.calls_back}
        self.allowed = sorted(
            x.get("name") for x in self.extensions
            if x.get("name") in SHARES
            or not x.get("platform") and not any(o in x.get("name") for o in OURS) and x.get("name") not in refused
        )

    @staticmethod
    def says(struct):
        return next((m.get("values") for m in struct.findall("member") if m.get("values")), None)

    def extension_of(self, enum):
        for x in self.extensions:
            if any(e.get("name") == enum for e in x.iter("enum")):
                return x.get("name")

    def wanted(self):
        """Names of commands, and those of Vulkan itself among them."""
        core = {c.get("name") for f in self.features for c in f.iter("command")}
        allowed = set(self.allowed)
        more = {c.get("name") for x in self.extensions if x.get("name") in allowed for c in x.iter("command")}
        return sorted((core | more) - OWN), core

    def parameters(self, name):
        c = self.commands[name]
        while c.get("alias"):
            c = self.commands[c.get("alias")]
        found = []
        for p in filter(for_vulkan, c.findall("param")):
            t, whole = p.findtext("type"), text(p)
            kind = "pointer" if "*" in whole or "[" in whole else "float" if t == "float" else "number"
            assert t != "double", name
            found.append((kind, t))
        return c.findtext("proto/name"), found


def main(xml, source):
    r = Registry(xml)
    names, core = r.wanted()
    rows = []
    for n in names:
        target, ps = r.parameters(n)
        assert len(ps) <= 15, n
        floats = sum(1 << i for i, (k, _) in enumerate(ps) if k == "float")
        # Those in registers only, so that the guest can move them.
        assert floats < 16, n
        null = sum(1 << i for i, (_, t) in enumerate(ps) if t == "VkAllocationCallbacks")
        if target in WAITS:
            kind = f"Wait({WAITS[target]})"
        elif target in IDLE:
            kind = "Idle"
        elif target in COMPILES:
            kind = "Compile"
        else:
            kind = SPECIAL.get(target, "Plain")
        rows.append((n, len(ps), floats, null, kind))
    check = zlib.crc32("\n".join(map(str, rows)).encode())
    with open(xml) as f:
        rights = next(line.strip() for line in f if line.startswith("Copyright") and "Khronos" in line)
    made = [
        "SPDX-License-Identifier: Apache-2.0", rights,
        "Made by guest/vulkan/generate.py from the registry of Vulkan. Not to be edited.",
    ]
    above = lambda mark: "".join(f"{mark} {line}\n" for line in made)

    with open(f"{source}/src/gpu/table.rs", "w") as f:
        f.write(above("//!") + "use super::{Function, Kind::*};\n\n")
        f.write(f"pub const CHECK: u32 = {check:#010x};\n")
        f.write("const fn f(name: &'static std::ffi::CStr, args: u8, floats: u16, null: u16, kind: super::Kind) -> Function {\n")
        f.write("    Function { name, args, floats, null, kind }\n}\n")
        f.write(f"pub static FUNCTIONS: [Function; {len(rows)}] = [\n")
        for n, a, fl, null, kind in rows:
            f.write(f'    f(c"{n}", {a}, {fl:#x}, {null:#x}, {kind}),\n')
        f.write("];\n/// In order.\n")
        f.write(f"pub static EXTENSIONS: [&str; {len(r.allowed)}] = [\n" + "".join(f'    "{x}",\n' for x in r.allowed) + "];\n")
        numbers = lambda all: ", ".join(str(v) for v in sorted({int(r.values[s]) for s in all if s in r.values}))
        f.write(f"/// Structures with calls back into the program.\npub const CALLS_BACK: &[u32] = &[{numbers(r.calls_back)}];\n")
        f.write(f"/// Structures that give away a descriptor.\npub const TAKES_DESCRIPTOR: &[u32] = &[{numbers(r.takes)}];\n")

    out = f"{source}/guest/vulkan"
    with open(f"{out}/functions.h", "w") as f:
        f.write(above("//") + f"#define CHECK {check:#010x}u\n#define FUNCTIONS(F) \\\n")
        f.write(" \\\n".join(f"  F({n})" for n in names) + "\n")
    with open(f"{out}/stubs-x64.S", "w") as f:
        f.write(above("//") + X64)
        f.write("    stub ask, 0\n")
        for i, (n, _, fl, _, _) in enumerate(rows, 1):
            f.write(f"    stub {n}, {i}{''.join(f', {k}' for k in range(4) if fl >> k & 1)}\n")
    with open(f"{out}/stubs-arm64.S", "w") as f:
        f.write(above("//") + ARM64)
        f.write("    stub ask, 0\n")
        for i, (n, _, fl, _, _) in enumerate(rows, 1):
            # The registers for numbers that the floats leave free are counted without them.
            order = [k for k in range(4) if fl >> k & 1]
            f.write(f"    stub {n}, {i}{''.join(f', {k}, {j}' for j, k in enumerate(order))}\n")
    with open(f"{out}/vulkan-1.def", "w") as f:
        f.write(above(";") + "LIBRARY vulkan-1.dll\nEXPORTS\n")
        f.write("".join(f"{n}\n" for n in sorted(OWN | {n for n in names if n in core})))


X64 = """
// System calls 0x2000 and up, in the form of ntdll's own, so that the kernel finds them. Floats
// go where whole numbers would be.
    .intel_syntax noprefix
    .macro take n
    .if \\n == 0
    movd ecx, xmm0
    .elseif \\n == 1
    movd edx, xmm1
    .elseif \\n == 2
    movd r8d, xmm2
    .else
    movd r9d, xmm3
    .endif
    .endm
    .macro stub name, n, a, b, c
    .balign 16
    .globl \\name
\\name:
    .ifnb \\a
    take \\a
    .ifnb \\b
    take \\b
    .ifnb \\c
    take \\c
    .endif
    .endif
    .balign 16, 0x90
    .endif
    .byte 0x4C, 0x8B, 0xD1              // mov r10, rcx
    .byte 0xB8                          // mov eax, n
    .long 0x2000 + \\n
    test byte ptr [0x7FFE0308], 1
    jne 1f
    syscall
    ret
1:  int 0x2E
    ret
    .endm

    .text
"""
ARM64 = """
// System calls 0x2000 and up, in the form of ntdll's own, so that the kernel finds them. Floats
// have registers of their own, so that they go between the whole numbers, last ones first.
    .macro take n, from
    .if \\n < 3
    mov x3, x2
    .endif
    .if \\n < 2
    mov x2, x1
    .endif
    .if \\n < 1
    mov x1, x0
    .endif
    fmov w\\n, s\\from
    .endm
    .macro stub name, n, a, i, b, j, c, k
    .balign 16
    .globl \\name
\\name:
    .ifnb \\a
    take \\a, \\i
    .ifnb \\b
    take \\b, \\j
    .ifnb \\c
    take \\c, \\k
    .endif
    .endif
    .balign 16
    .endif
    svc #(0x2000 + \\n)
    ret
    .balign 16, 0
    .endm

    .text
"""

if __name__ == "__main__":
    main(*sys.argv[1:])
