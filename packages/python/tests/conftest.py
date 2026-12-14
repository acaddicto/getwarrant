import os
import sys

# Test against this checkout, not whatever copy of warrant_fastapi happens to be installed.
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
