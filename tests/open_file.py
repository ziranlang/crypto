#!/usr/bin/env python3
"""Builds tests/open_file.c with the sanitizers on and runs it in an empty folder."""

import pathlib
import subprocess
import tempfile

MODULE = pathlib.Path(__file__).resolve().parents[1]

with tempfile.TemporaryDirectory() as folder:
    program = pathlib.Path(folder) / "test"
    sources = [MODULE / name for name in ("tests/open_file.c", "open_file.c", "ciphers.c", "hashes.c")]
    subprocess.run(["cc", "-g", "-O1", "-std=c11", "-Wall", "-Wextra", "-fsanitize=address,undefined",
                    "-I", MODULE.parents[1] / "src", "-o", program, *sources], check=True)
    subprocess.run([program], cwd=folder, check=True)
