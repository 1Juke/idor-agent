import os
import re
import html
import sys
import requests
from dotenv import load_dotenv

TARGET = "http://localhost:8080"
TASK_ID = 3
TIMEOUT = 10


def main():
    load_dotenv()
    admin_sid = os.getenv("ADMIN_SID")
    if not admin_sid:
        print("[ERROR] ADMIN_SID not found in .env")
        return 1
    admin_cookies = {"KB_SID": admin_sid}

    # Admin loads Project B's board to get a fresh token and Project B's real column IDs.
    board = requests.get(f"{TARGET}/board/2", cookies=admin_cookies, allow_redirects=False, timeout=TIMEOUT)
    match = re.search(r'data-save-url="([^"]+)"', board.text)
    columns = re.findall(r'data-column-id="(\d+)"', board.text)
    swimlanes = re.findall(r'data-swimlane-id="(\d+)"', board.text)
    if not (match and columns and swimlanes):
        print("[ERROR] Could not read the board layout. Is ADMIN_SID still valid?")
        return 1

    save_url = html.unescape(match.group(1))
    payload = {"task_id": TASK_ID, "column_id": int(columns[0]), "swimlane_id": int(swimlanes[0]), "position": 1}
    headers = {"X-Requested-With": "XMLHttpRequest"}
    resp = requests.post(TARGET + save_url, cookies=admin_cookies, json=payload, headers=headers, allow_redirects=False, timeout=TIMEOUT)
    print(f"[reset] Moved task {TASK_ID} to Project B column {columns[0]} -> status {resp.status_code}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
