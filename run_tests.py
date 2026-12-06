"""Helper: run tests programmatically and report concisely."""
import unittest
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

loader = unittest.TestLoader()
suite  = loader.discover("tests")

import io
buf    = io.StringIO()
runner = unittest.TextTestRunner(verbosity=2, stream=buf)
result = runner.run(suite)

output = buf.getvalue()
# Print only last 60 lines to avoid terminal width wrapping issues
lines = output.splitlines()
for line in lines[-60:]:
    print(line)

print()
print(f"Tests run : {result.testsRun}")
print(f"Errors    : {len(result.errors)}")
print(f"Failures  : {len(result.failures)}")

if result.errors:
    print("\nERRORS:")
    for t, e in result.errors:
        print(f"  {t}")
        print(f"  {e[-300:]}")

if result.failures:
    print("\nFAILURES:")
    for t, f in result.failures:
        print(f"  {t}")
        print(f"  {f[-300:]}")

print()
print("RESULT:", "OK" if result.wasSuccessful() else "FAILED")
sys.exit(0 if result.wasSuccessful() else 1)
