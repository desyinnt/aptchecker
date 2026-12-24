"""Slither and Mythril wrappers, and the list of all static tools.

Slither and Mythril run with JSON output and get turned into Finding objects. The solc version
comes from the pragma (installed with solc-select, picked via SOLC_VERSION). The built-in
detectors live in detectors.py and need neither.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from ..models import Finding, StaticRun, sort_static
from .detectors import run_builtin
from .solidity import SoliditySource, resolve_solc_version

SLITHER_CATEGORY = {
    "reentrancy-eth": "reentrancy", "reentrancy-no-eth": "reentrancy", "reentrancy-benign": "reentrancy",
    "reentrancy-events": "reentrancy", "reentrancy-unlimited-gas": "reentrancy",
    "tx-origin": "tx_origin", "timestamp": "timestamp_dependency", "weak-prng": "bad_randomness",
    "unchecked-send": "unchecked_call", "unchecked-lowlevel": "unchecked_call",
    "unchecked-transfer": "unchecked_call", "unused-return": "unchecked_call",
    "suicidal": "unprotected_selfdestruct", "arbitrary-send-eth": "unprotected_withdrawal",
    "arbitrary-send": "unprotected_withdrawal", "arbitrary-send-erc20": "access_control",
    "arbitrary-send-erc20-permit": "access_control", "incorrect-modifier": "access_control",
    "unprotected-upgrade": "access_control", "protected-vars": "access_control",
    "controlled-delegatecall": "delegatecall", "delegatecall-loop": "delegatecall",
    "shadowing-state": "shadowing", "shadowing-abstract": "shadowing", "shadowing-local": "shadowing",
    "shadowing-builtin": "shadowing", "uninitialized-storage": "uninitialized_storage",
    "incorrect-equality": "unexpected_balance", "locked-ether": "locked_ether",
    "deprecated-standards": "deprecated", "rtlo": "rtlo", "encode-packed-collision": "hash_collision",
    "controlled-array-length": "arbitrary_storage_write", "calls-loop": "dos", "costly-loop": "dos",
    "msg-value-loop": "dos", "divide-before-multiply": "logic_error", "tautology": "logic_error",
    "boolean-cst": "logic_error", "incorrect-shift": "logic_error", "write-after-write": "logic_error",
    "tautological-compare": "logic_error", "erc20-interface": "logic_error", "dead-code": "unused_code",
    "unused-state": "unused_code", "redundant-statements": "unused_code",
}
SLITHER_SEVERITY = {"High": "high", "Medium": "medium", "Low": "low",
                    "Informational": "informational", "Optimization": "informational"}

# fallback when there's no usable pragma - most old contracts are 0.4.x
DEFAULT_SOLC_VERSION = "0.4.26"

MYTHRIL_SWC_CATEGORY = {
    "101": "integer_overflow", "104": "unchecked_call", "105": "unprotected_withdrawal",
    "106": "unprotected_selfdestruct", "107": "reentrancy", "110": "assert_violation", "111": "deprecated",
    "112": "delegatecall", "113": "dos", "114": "front_running", "115": "tx_origin",
    "116": "timestamp_dependency", "120": "bad_randomness", "123": "requirement_violation",
    "124": "arbitrary_storage_write", "128": "dos",
}


def tool_available(name: str) -> bool:
    return _executable(name) is not None


def _executable(name: str) -> str | None:
    """Look on PATH first, then next to the current python (i.e. the venv)."""
    found = shutil.which(name)
    if found:
        return found
    candidate = Path(sys.executable).parent / name
    return str(candidate) if candidate.exists() else None


def ensure_solc(version: str | None, auto_install: bool = True) -> str | None:
    """Install `version` with solc-select if needed. Returns None if that fails."""
    if not version:
        return None
    solc_select = _executable("solc-select")
    if solc_select is None:
        return version  # rely on whatever solc is on PATH
    artifacts = Path.home() / ".solc-select" / "artifacts" / f"solc-{version}"
    if artifacts.exists() or not auto_install:
        return version
    proc = subprocess.run([solc_select, "install", version], capture_output=True, text=True, timeout=300)
    return version if proc.returncode == 0 else None


def _tail(text: str | None, n: int = 3) -> str:
    lines = [ln.strip() for ln in (text or "").splitlines() if ln.strip() and not ln.lstrip().startswith("{")]
    return " | ".join(lines[-n:])


def _pick_file(reported: str, files: dict[str, SoliditySource] | None, root: Path | None,
               default: SoliditySource | None) -> tuple[str, SoliditySource | None]:
    """Which of our files a tool's file name refers to: ("" , main source) unless it's an import we loaded."""
    if not files or not reported:
        return "", default
    key = reported
    if root is not None and os.path.isabs(reported):
        key = os.path.relpath(reported, root)
    key = Path(key).as_posix()
    if key.startswith("./"):
        key = key[2:]
    main = next(iter(files))
    if key in files and key != main:
        return key, files[key]
    return "", default


def run_slither(path: str | Path, source: SoliditySource | None = None, *, timeout: int = 300,
                include_informational: bool = False, auto_install_solc: bool = True,
                files: dict[str, SoliditySource] | None = None, remappings: list[str] | None = None,
                project_root: str | Path | None = None) -> StaticRun:
    start = time.time()
    path = Path(path).resolve()
    source = source or SoliditySource.from_file(path)
    exe = _executable("slither")
    if exe is None:
        return StaticRun(tool="slither", ok=False, error="slither is not installed (pip install slither-analyzer)")
    version = ensure_solc(resolve_solc_version(source.pragma) or DEFAULT_SOLC_VERSION, auto_install_solc)
    env = dict(os.environ)
    if version:
        env["SOLC_VERSION"] = version
    env.setdefault("PATH", "")
    env["PATH"] = f"{Path(sys.executable).parent}{os.pathsep}{env['PATH']}"
    with tempfile.TemporaryDirectory(prefix="aptchecker-slither-") as scratch:
        cwd, cmd, base = slither_command(exe, path, files, remappings, project_root, Path(scratch))
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, env=env, cwd=str(cwd))
        except subprocess.TimeoutExpired:
            return StaticRun(tool="slither", ok=False, error=f"timeout after {timeout}s", solc_version=version,
                             duration_s=time.time() - start)
    try:
        data = json.loads(proc.stdout or "{}")
    except json.JSONDecodeError:
        data = {}
    # slither exits non-zero whenever it finds something, so go by 'success' instead
    if not data.get("success"):
        err = data.get("error") or _tail(proc.stderr) or _tail(proc.stdout) or "slither failed"
        return StaticRun(tool="slither", ok=False, error=str(err)[:500], solc_version=version,
                         duration_s=time.time() - start)
    findings = normalize_slither(data, source, include_informational=include_informational, files=files,
                                 base=base, root=path.parent)
    return StaticRun(tool="slither", ok=True, solc_version=version, findings=findings,
                     duration_s=time.time() - start)


FRAMEWORK_MARKERS = ("foundry.toml", "hardhat.config.js", "hardhat.config.ts", "truffle-config.js", "truffle.js",
                     "brownie-config.yaml")


def _inside_framework_project(folder: Path) -> bool:
    return any((p / marker).exists() for p in (folder, *folder.parents) for marker in FRAMEWORK_MARKERS)


def slither_command(exe: str, path: Path, files: dict[str, SoliditySource] | None, remappings: list[str] | None,
                    project_root: str | Path | None, scratch: Path) -> tuple[Path, list[str], Path]:
    """(cwd, argv, base). Slither reports paths relative to cwd; base is where those paths really live.

    Inside a Foundry/Hardhat/... project crytic-compile insists on that framework's build tool (forge,
    npx hardhat), even for one file. We don't need it: copy the files we already resolved into a scratch
    folder with the same layout and compile with plain solc plus our remappings. That also keeps the
    remappings relative, which matters because --solc-remaps is split on spaces."""
    in_place = (path.parent, [exe, str(path), "--json", "-"], path.parent)
    if not remappings and not _inside_framework_project(path.parent):
        return in_place
    root = Path(project_root).resolve() if project_root else path.parent
    copies = {}
    for key in files or {path.name: None}:
        absolute = (path.parent / key).resolve()
        relative = os.path.relpath(absolute, root)
        if relative.startswith(".."):
            return in_place  # a file outside the project can't be mirrored; let slither try as-is
        copies[absolute] = relative
    for absolute, relative in copies.items():
        dest = scratch / relative
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(absolute, dest)
    argv = [exe, os.path.relpath(path, root), "--json", "-"]
    if remappings:
        mapped = []
        for entry in remappings:
            prefix, target = entry.split("=", 1)
            mapped.append(f"{prefix}={Path(os.path.relpath(target, root)).as_posix().rstrip('/')}/")
        argv += ["--solc-remaps", " ".join(mapped)]
    return scratch, argv, root


def normalize_slither(data: dict, source: SoliditySource | None = None, *, include_informational: bool = False,
                      files: dict[str, SoliditySource] | None = None, base: Path | None = None,
                      root: Path | None = None) -> list[Finding]:
    findings: list[Finding] = []
    for det in (data.get("results") or {}).get("detectors", []) or []:
        severity = SLITHER_SEVERITY.get(det.get("impact", ""), "low")
        if severity == "informational" and not include_informational:
            continue
        check = det.get("check", "unknown")
        func_name, lines, reported = "", [], ""
        for el in det.get("elements", []):
            el_type = el.get("type")
            parent = (el.get("type_specific_fields") or {}).get("parent") or {}
            mapping = el.get("source_mapping", {})
            if el_type == "function":
                func_name, lines, reported = el.get("name", ""), mapping.get("lines", []), mapping.get(
                    "filename_relative", "")
                break
            if el_type == "node" and parent.get("type") == "function":
                func_name, lines, reported = parent.get("name", ""), mapping.get("lines", []), mapping.get(
                    "filename_relative", "")
                break
            if not lines:
                lines, reported = mapping.get("lines", []), mapping.get("filename_relative", "")
        if base is not None and reported and not os.path.isabs(reported):
            reported = str((Path(base) / reported).resolve())  # slither reports paths relative to its cwd
        file, src = _pick_file(reported, files, root, source)
        code = ""
        if src is not None:
            matches = src.find_functions(func_name) if func_name else []
            if matches:
                code = matches[0].source
            elif lines:
                fn = src.function_at_line(lines[0])
                if fn:
                    func_name, code = fn.name, fn.source
        description = " ".join((det.get("description") or "").split())
        findings.append(Finding(
            function_name=func_name or "(contract)", file=file,
            vulnerability=f"{check} ({det.get('impact', '?')} impact, {det.get('confidence', '?')} confidence)",
            category=SLITHER_CATEGORY.get(check, "other"),
            severity=severity, confidence=det.get("confidence"), lines=lines[:50], code=code,
            reason=description[:1500],
            source="slither", evidence=[f"slither:{check}"],
        ))
    return sort_static(findings)


def run_mythril(path: str | Path, source: SoliditySource | None = None, *, timeout: int = 600,
                execution_timeout: int = 120, auto_install_solc: bool = True,
                files: dict[str, SoliditySource] | None = None) -> StaticRun:
    start = time.time()
    path = Path(path).resolve()
    source = source or SoliditySource.from_file(path)
    exe = _executable("myth")
    if exe is None:
        return StaticRun(tool="mythril", ok=False, error="mythril is not installed (pip install mythril)")
    version = ensure_solc(resolve_solc_version(source.pragma) or DEFAULT_SOLC_VERSION, auto_install_solc)
    cmd = [exe, "analyze", str(path), "-o", "json", "--execution-timeout", str(execution_timeout)]
    env = dict(os.environ)
    binary = Path.home() / ".solc-select" / "artifacts" / f"solc-{version}" / f"solc-{version}"
    if version and binary.exists():
        # Hand mythril solc-select's binary through $SOLC. Its own downloader still points at
        # solc-bin.ethereum.org, which doesn't resolve anymore.
        env["SOLC"] = str(binary)
    elif version:
        cmd += ["--solv", version]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, env=env)
    except subprocess.TimeoutExpired:
        return StaticRun(tool="mythril", ok=False, error=f"timeout after {timeout}s", solc_version=version,
                         duration_s=time.time() - start)
    try:
        data = json.loads(proc.stdout or "{}")
    except json.JSONDecodeError:
        return StaticRun(tool="mythril", ok=False, solc_version=version, duration_s=time.time() - start,
                         error=((proc.stderr or proc.stdout or "mythril produced no JSON").strip()[-500:]))
    if data.get("error"):
        return StaticRun(tool="mythril", ok=False, error=str(data["error"])[:500], solc_version=version,
                         duration_s=time.time() - start)
    findings = normalize_mythril(data, source, files=files, root=path.parent)
    return StaticRun(tool="mythril", ok=True, solc_version=version, findings=findings,
                     duration_s=time.time() - start)


def normalize_mythril(data: dict, source: SoliditySource | None = None, *,
                      files: dict[str, SoliditySource] | None = None, root: Path | None = None) -> list[Finding]:
    findings: list[Finding] = []
    for issue in data.get("issues", []) or []:
        swc = str(issue.get("swc-id", "")).replace("SWC-", "")
        func = issue.get("function") or ""
        lineno = issue.get("lineno")
        lines = [int(lineno)] if isinstance(lineno, int) or (isinstance(lineno, str) and lineno.isdigit()) else []
        code = issue.get("code") or ""
        file, src = _pick_file(str(issue.get("filename") or ""), files, root, source)
        if src is not None:
            name = func.split("(")[0] if func and func not in ("fallback", "constructor") else func
            matches = src.find_functions(name) if name else []
            if matches:
                func, code = matches[0].name, matches[0].source
            elif lines:
                fn = src.function_at_line(lines[0])
                if fn:
                    func, code = fn.name, fn.source
        findings.append(Finding(
            function_name=func or "(contract)", file=file,
            vulnerability=f"{issue.get('title', 'Mythril issue')} (SWC-{swc})" if swc else issue.get("title", ""),
            category=MYTHRIL_SWC_CATEGORY.get(swc, "other"),
            severity=str(issue.get("severity", "medium")).lower(), confidence=issue.get("confidence"),
            lines=lines, code=code, reason=" ".join(str(issue.get("description", "")).split())[:1500],
            source="mythril", evidence=[f"mythril:SWC-{swc}"] if swc else ["mythril"],
        ))
    return sort_static(findings)


STATIC_TOOLS = {"builtin": run_builtin, "slither": run_slither, "mythril": run_mythril}
DEFAULT_STATIC_TOOLS = ("builtin", "slither")


def summarize_for_agent(run: StaticRun, max_items: int = 30) -> str:
    """Short text version of a run, to hand back to the agent."""
    if not run.ok:
        return f"{run.tool} could not analyse this contract: {run.error}"
    name = run.tool if run.tool == "builtin" else f"{run.tool} (solc {run.solc_version or '?'})"
    if not run.findings:
        return f"{name} reported no issues at low severity or above."
    rows = [f"{name} reported {len(run.findings)} issue(s). "
            "These are unverified hints: static analyzers have many false positives and miss logic bugs."]
    for i, f in enumerate(run.findings[:max_items], 1):
        where = f"lines {f.lines[0]}-{f.lines[-1]}" if f.lines else "no line info"
        rows.append(f"{i}. [{f.severity}] {f.vulnerability} in `{f.function_name}` ({where}): {f.reason[:400]}")
    if len(run.findings) > max_items:
        rows.append(f"... {len(run.findings) - max_items} more omitted")
    return "\n".join(rows)
