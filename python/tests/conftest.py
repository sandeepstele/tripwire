import sys
from pathlib import Path

# The eval code is a flat package under python/, not an installed distribution.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
