from pathlib import Path
from timeit import repeat
from statistics import median
import ast, os, tempfile, sys
root = Path(__file__).resolve().parent
sys.path.insert(0, str(root))
import ctypes as ct
with tempfile.TemporaryDirectory() as tmp:
    lib = Path(tmp) / "codec.dll"
    sp_args = ["gcc", "-O2", "-shared", str(root / "dns_parser.c"), "-o", str(lib), "-lws2_32"]
    import subprocess
    subprocess.run(sp_args, check=True)
    import shutil
    # Load the DLL from a separate, temporary location on Windows.
    cache = tempfile.mkdtemp()
    dll = ct.CDLL(str(shutil.copy(lib, cache)))
buf = ct.create_string_buffer(256)
def run():
    return dll.format_domain_name(b"docs.example.org", buf, 256)
assert run() == 18 and buf.raw[:18] == b"\x04docs\x07example\x03org\x00"
print("Domain              docs.example.org")
print("Label sizes         4 / 7 / 3")
print("Wire format         18 bytes, verified")

samples = repeat(run, number=30000, repeat=7)
print(f"Median of 7 batches {median(samples)*1e6/30000:.3f} us/op")
import _ctypes
_ctypes.FreeLibrary(dll._handle)
shutil.rmtree(cache)
