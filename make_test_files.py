"""Create harmless files for trying out detection, quarantine and deletion.

    python make_test_files.py [folder]      default: your Downloads folder

The app can do the same: Dashboard > "Create safe test files".
"""

import sys
from pathlib import Path

from clearscan import paths, testfiles

parent = Path(sys.argv[1]) if len(sys.argv) > 1 else paths.known_folder("Downloads")
folder, failed = testfiles.create(parent)
print(f"Test files are in: {folder}")
for name, (_, bad) in testfiles.FILES.items():
    print(f"  {name:<28} {'should be reported' if bad else 'should NOT be reported'}")
for name in failed:
    print(f"  Could not write {name!r}. Your regular antivirus probably blocked it, which is normal.")
