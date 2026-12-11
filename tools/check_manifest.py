import json
import re

info = json.load(open("crowdstrike_guardian/info.json"))
ops = {o["operation"] for o in info["operations"]}
src = open("crowdstrike_guardian/operations.py").read()
registered = set(re.findall(r"^    '([a-z_]+)': \w+,?$", src, re.M))
missing = ops - registered
assert not missing, f"operations declared in info.json but not registered: {missing}"
print(f"info.json OK: {len(ops)} operations, all registered")
