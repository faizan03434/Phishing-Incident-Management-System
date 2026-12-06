"""Run every test suite individually and report results."""
import subprocess
import sys
import os

os.chdir(os.path.dirname(os.path.abspath(__file__)))

suites = [
    "tests.test_auth",
    "tests.test_storage",
    "tests.test_inspector",
    "tests.test_risk_engine",
    "tests.test_incident_manager",
    "tests.test_awareness",
    "tests.test_reports",
]

grand_run  = 0
grand_fail = 0
grand_err  = 0

for suite in suites:
    r = subprocess.run(
        [sys.executable, "-m", "unittest", suite, "-v"],
        capture_output=True, text=True, encoding="utf-8", errors="replace"
    )
    output = r.stdout + r.stderr
    # Find "Ran N test" line
    for line in output.splitlines():
        if line.startswith("Ran "):
            parts = line.split()
            try:
                grand_run += int(parts[1])
            except (IndexError, ValueError):
                pass
        if "FAILED" in line:
            grand_fail += 1
        if "ERROR" in line and "Ran" not in line:
            grand_err += 1

    # Determine pass/fail
    passed = r.returncode == 0
    # Get last meaningful line
    meaningful = [l for l in output.splitlines() if l.strip() and "DeprecationWarning" not in l]
    summary = meaningful[-1] if meaningful else "?"
    status = "✓ OK" if passed else "✗ FAILED"
    print(f"  {status}  {suite:50s}  {summary}")

print()
print(f"  Total tests run : {grand_run}")
print(f"  {'ALL PASSED' if grand_fail == 0 and grand_err == 0 else 'SOME FAILED'}")
