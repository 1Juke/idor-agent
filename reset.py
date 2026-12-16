import os
import re
import html
import requests
from dotenv import load_dotenv

TARGET = "http://localhost:8080"
TASK_ID = 3

load_dotenv()
admin_cookies = {"KB_SID": os.getenv("ADMIN_SID")}

# Admin loads Project B's board to get a fresh token and Project B's real column IDs.
board = requests.get(f"{TARGET}/board/2", cookies=admin_cookies, allow_redirects=False)
save_url = html.unescape(re.search(r'data-save-url="([^"]+)"', board.text).group(1))
columns = re.findall(r'data-column-id="(\d+)"', board.text)
swimlanes = re.findall(r'data-swimlane-id="(\d+)"', board.text)

payload = {"task_id": TASK_ID, "column_id": int(columns[0]), "swimlane_id": int(swimlanes[0]), "position": 1}
headers = {"X-Requested-With": "XMLHttpRequest"}
resp = requests.post(TARGET + save_url, cookies=admin_cookies, json=payload, headers=headers, allow_redirects=False)
print(f"[reset] Moved task {TASK_ID} to Project B column {columns[0]} -> status {resp.status_code}")