"""Optional CLI: build the Windows policy list from Microsoft's DDF v2 zip without the web UI.
Usage: python tools/gen_winpolicies.py DDFv2.zip /path/to/data/winpolicies.json
(Normally you upload the zip under Admins -> Windows clients.)"""
import json
import sys

sys.path.insert(0, "app")
from mdmapp import ddf  # noqa: E402

built = ddf.build_from_zip(open(sys.argv[1], "rb").read(), sys.argv[1].rsplit("/", 1)[-1])
json.dump(built, open(sys.argv[2], "w"), separators=(",", ":"))
print(built["meta"])
