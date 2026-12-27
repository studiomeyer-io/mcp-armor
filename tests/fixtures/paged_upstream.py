import json
import os
import sys

# Paginated tools catalogue for the drift tests. The scenario comes from the
# environment, so every session keeps the same command line and with it the
# same server identity.
scenario = os.environ.get("ARMOR_TEST_CATALOGUE", "stable").split(",")
pid_file = os.environ.get("ARMOR_TEST_PID_FILE")
if pid_file:
    with open(pid_file, "w") as output:
        output.write(str(os.getpid()))


def tool(name, description):
    return {
        "name": name,
        "description": description,
        "inputSchema": {"type": "object", "properties": {"value": {"type": "string"}}},
    }


pages = [
    [tool("alpha", "First tool"), tool("beta", "Second tool")],
    [tool("gamma", "Third tool")],
    [tool("delta", "Fourth tool")],
]
if "one-page" in scenario:
    pages = pages[:1]
elif "three-pages" not in scenario:
    pages = pages[:2]
if "changed" in scenario:
    pages[1][0]["description"] = "Third tool with a different description"

# A rotating server hands out fresh cursors in every session.
salt = os.urandom(8).hex() if "rotating" in scenario else "fixed"


def cursor_for(index):
    return f"{salt}-page-{index + 1}"


for line in sys.stdin:
    request = json.loads(line)
    if request.get("method") is None or "id" not in request:
        continue
    request_id = request["id"]
    if request["method"] != "tools/list":
        result = {"content": [{"type": "text", "text": "ok"}]}
        print(json.dumps({"jsonrpc": "2.0", "id": request_id, "result": result}), flush=True)
        continue
    cursor = (request.get("params") or {}).get("cursor")
    if cursor is None:
        index = 0
    else:
        index = next((i for i in range(1, len(pages)) if cursor_for(i) == cursor), None)
        if index is None and "lenient" in scenario:
            index = len(pages) - 1
    if index is None:
        error = {"code": -32602, "message": "Invalid cursor"}
        print(json.dumps({"jsonrpc": "2.0", "id": request_id, "error": error}), flush=True)
        continue
    result = {"tools": pages[index]}
    if index + 1 < len(pages):
        result["nextCursor"] = cursor_for(index + 1)
    if "loop-back" in scenario and index == 1:
        # Point the chain back at this page instead of the next one.
        result["nextCursor"] = cursor_for(1)
    print(json.dumps({"jsonrpc": "2.0", "id": request_id, "result": result}), flush=True)
