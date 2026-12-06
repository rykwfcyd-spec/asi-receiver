"""Module entrypoint for `python -m asi_receiver`."""
import sys
from .cli import main

if __name__ == "__main__":
    sys.exit(main())
