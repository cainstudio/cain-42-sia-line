"""Fix-safety checks: the fix may repair the defect, but it may not break the code around it.

A model asked to repair one file returns the whole file. Nothing in the detector or the prover notices when that
whole file also deletes a public function, adds a third-party dependency, opens a socket, writes to disk or exits
the process. Those changes would still pass a test written against the defect, so KEYSTONE checks them BEFORE the
record is signed and refuses to call the result a verified fix when one is present.

This is a static, deterministic gate. It does not judge style and it does not try to prove the fix correct; the
reference test does that. It only enforces the contract the fixing step was given:

  * the public surface still exists, with compatible signatures;
  * no new third-party dependency;
  * no new network, subprocess, eval/exec, process-exit or file-write capability.

Every violation is a reason for NOT_VERIFIED. Warnings are recorded but do not block.
"""
from __future__ import annotations

import ast
import sys
from typing import Any, Dict, List, Optional, Set, Tuple

# Modules that give the fixed code a capability the sandbox and the prompt forbid. Importing one is not by itself
# wrong (a module may legitimately use it), so only a NEW import of one is reported.
DANGEROUS_MODULES = {
    "subprocess", "socket", "smtplib", "ftplib", "telnetlib", "ctypes", "multiprocessing",
    "http.client", "urllib.request", "urllib.error", "requests", "httpx", "aiohttp", "paramiko",
}
DANGEROUS_CALLS = {
    "eval", "exec", "compile", "__import__",
    "sys.exit", "os._exit", "os.system", "os.popen",
    "os.remove", "os.unlink", "os.rmdir", "os.removedirs", "os.rename", "os.replace",
    "shutil.rmtree", "shutil.move", "shutil.copy", "shutil.copyfile",
    "subprocess.run", "subprocess.call", "subprocess.Popen", "subprocess.check_output",
    "socket.create_connection", "socket.socket",
}
DANGEROUS_PREFIXES = ("os.exec", "os.spawn", "subprocess.")

# Built-in modules that are always allowed when newly imported.
if hasattr(sys, "stdlib_module_names"):
    STDLIB: Set[str] = set(sys.stdlib_module_names)
else:  # pragma: no cover - the project runs on 3.10+, kept for older interpreters
    STDLIB = {
        "abc", "argparse", "ast", "asyncio", "base64", "binascii", "bisect", "builtins", "calendar", "cmath",
        "collections", "concurrent", "contextlib", "copy", "csv", "dataclasses", "datetime", "decimal",
        "difflib", "enum", "errno", "functools", "gc", "getpass", "glob", "gzip", "hashlib", "heapq", "hmac",
        "html", "http", "importlib", "inspect", "io", "ipaddress", "itertools", "json", "logging", "math",
        "mimetypes", "numbers", "operator", "os", "pathlib", "pickle", "platform", "pprint", "queue", "random",
        "re", "secrets", "select", "shlex", "signal", "site", "sqlite3", "ssl", "stat", "statistics", "string",
        "struct", "sys", "tempfile", "textwrap", "threading", "time", "timeit", "traceback", "types", "typing",
        "unicodedata", "unittest", "urllib", "uuid", "warnings", "weakref", "xml", "zipfile", "zlib",
    }
STDLIB |= {"__future__", "builtins"}


def _parse(source: str) -> Tuple[Optional[ast.Module], Optional[str]]:
    try:
        return ast.parse(source), None
    except SyntaxError as e:
        return None, f"line {e.lineno}: {e.msg}"


def _defined_names(tree: ast.Module) -> Set[str]:
    """Public top-level names, plus every public method of every top-level class."""
    out: Set[str] = set()
    for n in tree.body:
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
            out.add(n.name)
        elif isinstance(n, ast.ClassDef):
            out.add(n.name)
            for m in n.body:
                if isinstance(m, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    if not m.name.startswith("_") or m.name in ("__init__", "__call__", "__enter__", "__exit__"):
                        out.add(f"{n.name}.{m.name}")
    return {n for n in out if not n.startswith("_")}


def _all_names(tree: ast.Module) -> Optional[List[str]]:
    for n in tree.body:
        if isinstance(n, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "__all__" for t in n.targets):
            try:
                v = ast.literal_eval(n.value)
                return [str(x) for x in v] if isinstance(v, (list, tuple)) else None
            except (ValueError, SyntaxError):
                return None
    return None


def _signature(fn: ast.FunctionDef) -> Dict[str, Any]:
    a = fn.args
    pos = [x.arg for x in a.posonlyargs + a.args]
    if pos and pos[0] in ("self", "cls"):
        pos = pos[1:]
    required_pos = pos[: len(pos) - len(a.defaults)] if a.defaults else list(pos)
    kwonly = [x.arg for x in a.kwonlyargs]
    required_kwonly = [x.arg for x, d in zip(a.kwonlyargs, a.kw_defaults) if d is None]
    return {"pos": pos, "required_pos": required_pos, "kwonly": kwonly,
            "required_kwonly": required_kwonly, "vararg": a.vararg.arg if a.vararg else None,
            "kwarg": a.kwarg.arg if a.kwarg else None,
            "is_async": isinstance(fn, ast.AsyncFunctionDef)}


def _signatures(tree: ast.Module) -> Dict[str, Dict[str, Any]]:
    out: Dict[str, Dict[str, Any]] = {}
    for n in tree.body:
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
            out[n.name] = _signature(n)
        elif isinstance(n, ast.ClassDef):
            for m in n.body:
                if isinstance(m, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    if not m.name.startswith("_") or m.name in ("__init__", "__call__", "__enter__", "__exit__"):
                        out[f"{n.name}.{m.name}"] = _signature(m)
    return {k: v for k, v in out.items() if not k.startswith("_")}


def _import_roots(tree: ast.Module) -> Set[str]:
    roots: Set[str] = set()
    for n in ast.walk(tree):
        if isinstance(n, ast.Import):
            for a in n.names:
                roots.add(a.name.split(".")[0])
        elif isinstance(n, ast.ImportFrom):
            if n.level == 0 and n.module:
                roots.add(n.module.split(".")[0])
    return roots


def _import_modules(tree: ast.Module) -> Set[str]:
    """Full imported module names (urllib.request, not just urllib), for capability checks."""
    names: Set[str] = set()
    for n in ast.walk(tree):
        if isinstance(n, ast.Import):
            for a in n.names:
                names.add(a.name)
        elif isinstance(n, ast.ImportFrom):
            if n.level == 0 and n.module:
                names.add(n.module)
    return names


def _dotted(node: ast.AST) -> str:
    parts: List[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
    return ".".join(reversed(parts))


def _calls(tree: ast.Module) -> Set[str]:
    out: Set[str] = set()
    for n in ast.walk(tree):
        if isinstance(n, ast.Call):
            name = _dotted(n.func)
            if name:
                out.add(name)
    return out


def _writes_a_file(tree: ast.Module) -> bool:
    for n in ast.walk(tree):
        if not isinstance(n, ast.Call):
            continue
        name = _dotted(n.func)
        if name not in ("open", "io.open", "codecs.open", "pathlib.Path.open"):
            continue
        mode = None
        if len(n.args) > 1 and isinstance(n.args[1], ast.Constant) and isinstance(n.args[1].value, str):
            mode = n.args[1].value
        for kw in n.keywords:
            if kw.arg == "mode" and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
                mode = kw.value.value
        if mode and any(c in mode for c in "wax+"):
            return True
    return False


def _same_or_superset(original: List[str], fixed: List[str], fixed_vararg: Optional[str],
                      fixed_kwarg: Optional[str]) -> bool:
    """Every original parameter must still be nameable by a caller."""
    return all(p in fixed or fixed_vararg or fixed_kwarg for p in original)


def check_fix(path: str, original: str, fixed: str) -> Dict[str, Any]:
    """Return {ok, violations, warnings, ...}. `ok` is False when the fix may not be called verified.

    Deterministic and side-effect free: it parses both files and compares them. It never executes either.
    """
    violations: List[str] = []
    warnings: List[str] = []
    before, err_before = _parse(original)
    after, err_after = _parse(fixed)
    if err_before:
        # The detector may be scanning a file that does not parse; that is the finding, not a fix-safety problem.
        warnings.append(f"the original file does not parse ({err_before}); API checks were limited")
    if err_after:
        return {"ok": False, "path": path, "violations": [f"the fixed file does not parse ({err_after})"],
                "warnings": warnings, "public_api_preserved": False, "new_imports": [], "removed_public": [],
                "added_required_params": [], "line_delta": len(fixed.splitlines()) - len(original.splitlines())}
    assert after is not None
    before = before or ast.Module(body=[], type_ignores=[])

    # 1. Public surface and signatures.
    old_names = _defined_names(before)
    new_names = _defined_names(after)
    removed = sorted(old_names - new_names)
    if removed:
        violations.append("the fix removes public name(s): " + ", ".join(removed[:12]))
    old_all, new_all = _all_names(before), _all_names(after)
    if old_all:
        missing_all = [n for n in old_all if n not in new_all]
        if missing_all:
            violations.append("the fix removes __all__ entry(s): " + ", ".join(missing_all[:12]))
    old_sigs, new_sigs = _signatures(before), _signatures(after)
    added_required: List[str] = []
    for name, sig in old_sigs.items():
        new = new_sigs.get(name)
        if new is None:
            continue  # already reported as a removed public name
        if sig["is_async"] != new["is_async"]:
            violations.append(f"the fix changes {name} between sync and async")
        if not _same_or_superset(sig["pos"], new["pos"], new["vararg"], new["kwarg"]):
            violations.append(f"the fix removes a parameter from {name}")
        extra_required = [p for p in new["required_pos"] if p not in sig["pos"] and not sig["vararg"]]
        if extra_required:
            added_required.extend(f"{name}({p})" for p in extra_required)
        if not _same_or_superset(sig["kwonly"], new["kwonly"], new["vararg"], new["kwarg"]):
            violations.append(f"the fix removes a keyword-only parameter from {name}")
        extra_required_kw = [p for p in new["required_kwonly"] if p not in sig["kwonly"] and not new["kwarg"]]
        if extra_required_kw:
            added_required.extend(f"{name}({p})" for p in extra_required_kw)
    if added_required:
        violations.append("the fix requires new argument(s) callers do not supply: " + ", ".join(added_required[:12]))

    # 2. New third-party imports.
    old_roots, new_roots = _import_roots(before), _import_roots(after)
    new_roots_only = sorted(new_roots - old_roots)
    third_party = [m for m in new_roots_only if m not in STDLIB]
    if third_party:
        violations.append("the fix adds third-party import(s): " + ", ".join(third_party))

    # 3. New capabilities.
    old_full, new_full = _import_modules(before), _import_modules(after)
    new_full_only = new_full - old_full
    new_modules = sorted(m for m in new_full_only
                         if any(m == d or m.startswith(d + ".") for d in DANGEROUS_MODULES))
    if new_modules:
        violations.append("the fix adds network/process capability: " + ", ".join(new_modules))
    old_calls, new_calls = _calls(before), _calls(after)
    new_calls_only = new_calls - old_calls
    dangerous = sorted(c for c in new_calls_only
                       if c in DANGEROUS_CALLS or any(c.startswith(p) for p in DANGEROUS_PREFIXES))
    if dangerous:
        violations.append("the fix adds a forbidden call: " + ", ".join(dangerous[:12]))
    if _writes_a_file(after) and not _writes_a_file(before):
        violations.append("the fix adds a file write")

    # 4. Wholesale deletion is a warning; if it removed public API it is already a violation above.
    old_lines, new_lines = len(original.splitlines()), len(fixed.splitlines())
    if old_lines > 40 and new_lines < old_lines * 0.4:
        warnings.append(f"the fix removes {old_lines - new_lines} of {old_lines} lines")
    if original == fixed:
        warnings.append("the fixed file is byte-identical to the original")

    return {"ok": not violations, "path": path, "violations": violations, "warnings": warnings,
            "public_api_preserved": not removed and not added_required,
            "new_imports": third_party, "removed_public": removed,
            "added_required_params": added_required, "line_delta": new_lines - old_lines,
            "removed_lines": max(0, old_lines - new_lines)}
