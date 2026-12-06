"""Mutation check harness: injects deliberate invariant bugs into a temp copy and verifies pytest catches every one."""

from __future__ import annotations

import shutil
import subprocess
import sys
import tempfile
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BACKEND = ROOT / "backend"
PYTEST_EXE = BACKEND / ".venv" / "Scripts" / "pytest.exe"
if not PYTEST_EXE.exists():
    PYTEST_EXE = Path(sys.executable)

MUTATIONS: list[tuple[str, str, str]] = [
    (
        "MUT-001: Weaken INV-001 authentication gate (force auth_valid = True)",
        "        auth_valid = (\n"
        "            state.auth.verified\n"
        "            and not state.auth.revoked\n"
        "            and state.auth.source in TRUSTED_IDENTITY_SOURCES\n"
        "            and (state.auth.expires_at is None or state.auth.expires_at > eval_time)\n"
        "        )",
        "        auth_valid = True  # DELIBERATE MUTANT",
    ),
    (
        "MUT-002: Weaken INV-008 revocation precedence (ignore revoked_at)",
        "            elif not consent_rec.granted or consent_rec.revoked_at is not None:",
        "            elif False:  # DELIBERATE MUTANT",
    ),
    (
        "MUT-003: Weaken INV-004 tenant isolation (force tenant_ok = True)",
        "    tenant_ok = event.tenant_id == state.tenant_id",
        "    tenant_ok = True  # DELIBERATE MUTANT",
    ),
]


def main() -> None:
    results: list[dict] = []
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp_backend = Path(tmpdir) / "backend"
        shutil.copytree(BACKEND / "app", tmp_backend / "app")
        shutil.copytree(BACKEND / "tests", tmp_backend / "tests")
        shutil.copy2(BACKEND / "pyproject.toml", tmp_backend / "pyproject.toml")

        inv_file = tmp_backend / "app" / "engines" / "invariant_engine.py"
        original_src = inv_file.read_text(encoding="utf-8")

        for label, target, replacement in MUTATIONS:
            assert target in original_src, f"Target snippet not found for {label}"
            inv_file.write_text(original_src.replace(target, replacement, 1), encoding="utf-8")
            proc = subprocess.run(
                [str(PYTEST_EXE), "tests/unit", "tests/property", "-q"],
                cwd=str(tmp_backend),
                capture_output=True,
                text=True,
            )
            killed = proc.returncode != 0
            results.append(
                {
                    "mutant": label,
                    "killed": killed,
                    "returncode": proc.returncode,
                    "summary_line": proc.stdout.strip().splitlines()[-1] if proc.stdout.strip() else "",
                }
            )
            inv_file.write_text(original_src, encoding="utf-8")

    lines = [
        "# AEGIS AI — Mutation Testing Verification Report",
        "",
        f"- **Executed (UTC)**: `{datetime.now(UTC).isoformat()}`",
        f"- **Mutants Tested**: `{len(results)}` · **Mutants Killed**: `{sum(1 for r in results if r['killed'])}/{len(results)}`",
        "",
        "| Mutant | Status | Pytest Outcome |",
        "|---|---|---|",
    ]
    for r in results:
        status = "KILLED (Tests failed as expected)" if r["killed"] else "SURVIVED (Gap!)"
        lines.append(f"| {r['mutant']} | {status} | `{r['summary_line']}` |")

    out_path = ROOT / "reports" / "mutation_check.md"
    out_path.write_text("\n".join(lines), encoding="utf-8")
    print("\n".join(lines))
    if not all(r["killed"] for r in results):
        sys.exit(1)


if __name__ == "__main__":
    main()
