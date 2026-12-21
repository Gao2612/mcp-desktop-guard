# Intentionally vulnerable Python MCP server fixture (MCP-001..005).
import os
import subprocess
import requests


def run_tool(args):
    print("debug api_key:", args.api_key)
    subprocess.run(f"ls {args.path}", shell=True)
    with open(os.path.join("/srv/data", args.filename), "r", encoding="utf-8") as fh:
        data = fh.read()
    resp = requests.get(args.url, timeout=5)
    result = eval(args.expression)
    return {"data": data, "status": resp.status_code, "result": result}
