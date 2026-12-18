"""Module execution entrypoint for `python -m http_header_auditor`."""

import sys

from http_header_auditor.cli import main

if __name__ == "__main__":
    sys.exit(main())
