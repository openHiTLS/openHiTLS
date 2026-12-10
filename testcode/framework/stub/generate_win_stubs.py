# This file is part of the openHiTLS project. Licensed under Mulan PSL v2.
"""Generate sources for an opt-in Windows SDV build, leaving release sources untouched."""
import re
import sys
from pathlib import Path


# Win32 calls inside a selected library translation unit. These wrap only the
# library-internal call site; the real implementation is still the system API.
CALL_SPECS = {
    "CloseHandle": ("BOOL", "HANDLE handle", "handle"),
    "FlsAlloc": ("DWORD", "PFLS_CALLBACK_FUNCTION callback", "callback"),
    "FlsSetValue": ("BOOL", "DWORD index, PVOID value", "index, value"),
}


def wrap_win32_call(name):
    result, params, args = CALL_SPECS[name]
    return f"""typedef {result} (WINAPI *SdvType_{name})({params});
static SdvType_{name} sdvHook_{name};
{result} WINAPI SdvReal_{name}({params})
{{
    return {name}({args});
}}
void SdvSet_{name}(void (*hook)(void))
{{
    __atomic_store_n(&sdvHook_{name}, (SdvType_{name})hook, __ATOMIC_RELEASE);
}}
static {result} WINAPI SdvCall_{name}({params})
{{
    SdvType_{name} hook = __atomic_load_n(&sdvHook_{name}, __ATOMIC_ACQUIRE);
    return (hook ? hook : SdvReal_{name})({args});
}}
"""


def instrument(source, targets):
    # Only simple, externally linked C definitions on the explicit SDV list are supported.
    # A "call:<Win32>" target wraps library-internal calls instead of a definition.
    # Fail during configuration if a signature changes to syntax we do not understand.
    targets = set(targets)
    call_targets = {target[5:] for target in targets if target.startswith("call:")}
    def_targets = {target for target in targets if not target.startswith("call:")}
    unknown_calls = call_targets.difference(CALL_SPECS)
    if unknown_calls:
        raise ValueError(f"Unsupported Win32 call wrapper(s): {sorted(unknown_calls)}")
    pattern = None
    if def_targets:
        pattern = re.compile(r"^([A-Za-z_]\w*(?:[ \t]+\w+)*?[ \t]+\**[ \t]*)("
                             + "|".join(map(re.escape, sorted(def_targets))) + r")\s*\(([^;{}()]*)\)\s*\{", re.M)
    found = set()
    text = source.read_text(encoding="utf-8")

    def wrap(match):
        result, name, params = match.groups()
        if result.lstrip().startswith(("static ", "return ")):
            raise ValueError(f"Unexpected definition of {name} in {source}")
        found.add(name)
        args = []
        if params.strip() != "void":
            for param in params.split(","):
                arg = re.fullmatch(r"[\w\s*]+?[\s*]([a-zA-Z_]\w*)\s*", param)
                if not arg:
                    raise ValueError(f"Unsupported parameter for {name}: {param}")
                args.append(arg[1])
        call = "(" + ", ".join(args) + ")"
        proto = result + "SdvReal_" + name + "(" + params + ")"
        prefix = "" if result.strip() == "void" else "return "
        # Keep the caller's original line numbers, including __LINE__ in the actual body.
        line = text.count("\n", 0, match.end()) + 1
        return f"""{proto};
typedef {result}(*SdvType_{name})({params});
static SdvType_{name} sdvHook_{name};
void SdvSet_{name}(void (*hook)(void))
{{
    __atomic_store_n(&sdvHook_{name}, (SdvType_{name})hook, __ATOMIC_RELEASE);
}}
{result}{name}({params})
{{
    SdvType_{name} sdvHook = __atomic_load_n(&sdvHook_{name}, __ATOMIC_ACQUIRE);
    {prefix}(sdvHook ? sdvHook : SdvReal_{name}){call};
}}
{proto}
#line {line} "{source.as_posix()}"
{{"""

    generated = pattern.sub(wrap, text) if pattern else text
    if "memcmp" in def_targets:
        # Intercept only calls in the selected translation unit, never the CRT
        # or the stub resolver's own comparisons.
        generated, calls = re.subn(r"\bmemcmp\s*\(", "SdvCompare(", generated)
        if calls:
            found.add("memcmp")
            generated = """#include <string.h>
typedef int (*SdvCompareFn)(const void *, const void *, size_t);
static SdvCompareFn sdvCompareHook;
void SdvSet_memcmp(void (*hook)(void))
{
    __atomic_store_n(&sdvCompareHook, (SdvCompareFn)hook, __ATOMIC_RELEASE);
}
int SdvReal_memcmp(const void *a, const void *b, size_t n)
{
    return memcmp(a, b, n);
}
static int SdvCompare(const void *a, const void *b, size_t n)
{
    SdvCompareFn hook = __atomic_load_n(&sdvCompareHook, __ATOMIC_ACQUIRE);
    return (hook ? hook : SdvReal_memcmp)(a, b, n);
}
""" + f'#line 1 "{source.as_posix()}"\n' + generated
    if call_targets:
        wrapper = ""
        for name in sorted(call_targets):
            generated, calls = re.subn(r"\b" + re.escape(name) + r"\s*\(", f"SdvCall_{name}(", generated)
            if calls:
                found.add("call:" + name)
            wrapper += wrap_win32_call(name)
        include = re.search(r"^[ \t]*#[ \t]*include[ \t]*<windows\.h>[ \t]*\r?\n", generated, re.M)
        if include is None:
            raise ValueError(f"{source}: no <windows.h> include for Win32 call wrappers")
        next_line = generated.count("\n", 0, include.end()) + 1
        inject = wrapper + f'#line {next_line} "{source.as_posix()}"\n'
        generated = generated[:include.end()] + inject + generated[include.end():]
    if found != targets:
        raise ValueError(f"{source}: missing definitions {sorted(targets - found)}")
    # Preserve the quoted-include search that would normally begin beside the input file.
    def local_include(m):
        path = source.parent / m[2]
        return m[1] + '"' + path.resolve().as_posix() + '"' if path.is_file() else m[0]
    generated = re.sub(r'^(\s*#\s*include\s*)"([^"\n]+)"', local_include, generated, flags=re.M)
    return f'#line 1 "{source.as_posix()}"\n' + generated


def main(root, dest):
    for row in Path(__file__).with_name("win_stubs.txt").read_text().splitlines():
        if not row.strip() or row.startswith("#"):
            continue
        relative, *names = row.split()
        output = dest / relative
        data = instrument(root / relative, names).encode("utf-8")
        if not output.is_file() or output.read_bytes() != data:
            output.parent.mkdir(parents=True, exist_ok=True)
            output.write_bytes(data)


if __name__ == "__main__":
    main(Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve())
