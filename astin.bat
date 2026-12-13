@echo off & goto :batch
r"""
:batch
:: =====================================================================
::  Finstein ERP helper for Windows - login / checkin / checkout / timesheet
::  Windows port of checkinauto.sh. See README.md for full usage.
::
::    checkinauto              interactive menu
::    checkinauto login        log in and open the ERP in your browser
::    checkinauto checkin      punch IN
::    checkinauto checkout     submit timesheet if still Draft, then punch OUT
::    checkinauto ts           add a line to today's timesheet
::    checkinauto status       show today's punches
::    checkinauto otp          live TOTP code
::
::  This file is both a batch script and a Python script: cmd runs the
::  part up to "exit /b", then hands the whole file to Python, which skips
::  line 1 (-x) and runs the code below the closing quotes.
:: =====================================================================
setlocal

:: ---- Your settings. Environment variables of the same name win. -----
if not defined ERP_URL    set "ERP_URL=https://erp.finstein.ai"
if not defined ERP_USER   set "ERP_USER=surendhar.s@finstein.ai"
if not defined ERP_PASS   set "ERP_PASS=shexxxxxxxxxxxxxk1.@"
if not defined ERP_SECRET set "ERP_SECRET=5447Pxxxxxxxxxx47CMK"
:: Location stamped on the punch (office coordinates)
if not defined ERP_LAT    set "ERP_LAT=13.0574082"
if not defined ERP_LON    set "ERP_LON=80.2532681"
:: ---------------------------------------------------------------------

set "PY="
where py >nul 2>nul && set "PY=py -3"
if not defined PY (
    where python >nul 2>nul && set "PY=python"
)
if not defined PY (
    echo Python 3 is required. Install it from https://www.python.org/downloads/
    echo and tick "Add python.exe to PATH" during setup.
    if "%~1"=="" pause
    exit /b 1
)

%PY% -x "%~f0" %*
set "RC=%ERRORLEVEL%"
:: Keep the window open when started by double-click (menu mode)
if "%~1"=="" pause
exit /b %RC%
"""
# ---------------------------------------------------------------- Python
import base64
import hashlib
import hmac
import http.cookiejar
import json
import os
import re
import struct
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import webbrowser
from datetime import datetime, timedelta

if os.name == "nt":
    os.system("")                                   # turn on ANSI colours in cmd/PowerShell
    for _s in (sys.stdout, sys.stderr):
        try:
            _s.reconfigure(encoding="utf-8", errors="replace")
        except AttributeError:
            pass

URL = os.environ["ERP_URL"].rstrip("/")
USER = os.environ["ERP_USER"]
PASS = os.environ["ERP_PASS"]
SECRET = os.environ["ERP_SECRET"]
LAT = float(os.environ["ERP_LAT"])
LON = float(os.environ["ERP_LON"])

SID_CACHE = os.path.expanduser("~/.cache/erp_sid")


def now():
    """Wall clock; ERP_NOW (YYYY-MM-DD HH:MM:SS) pins it for the test suite."""
    pinned = os.environ.get("ERP_NOW")
    return datetime.strptime(pinned, "%Y-%m-%d %H:%M:%S") if pinned else datetime.now()

BOLD, DIM, RED, GRN, YEL, CYN, RST = (
    "\033[1m", "\033[2m", "\033[31m", "\033[32m", "\033[33m", "\033[36m", "\033[0m"
)


def say(msg, colour=""):
    print(f"{colour}{msg}{RST}")


def die(msg):
    say(f"✗ {msg}", RED)
    sys.exit(1)


def ask(prompt):
    """Prompt the user; with no input available, answer as 'no'."""
    try:
        return input(prompt).strip().lower()
    except EOFError:
        say(f"{prompt}  (no input — assuming no)", DIM)
        return ""


# ---------------------------------------------------------------- TOTP

def totp(at=None):
    key = base64.b32decode(SECRET.upper() + "=" * (-len(SECRET) % 8))
    counter = int(at or time.time()) // 30
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return f"{code % 1000000:06d}"


def watch_otp():
    say("Live OTP — Ctrl+C to stop", DIM)
    try:
        while True:
            remaining = 30 - (int(time.time()) % 30)
            print(
                f"\rCurrent OTP: {BOLD}{totp()}{RST} | "
                f"Expires in: {remaining:2d}s | "
                f"Time: {datetime.now().strftime('%H:%M:%S')}   ",
                end="", flush=True,
            )
            time.sleep(1)
    except KeyboardInterrupt:
        print()


# ---------------------------------------------------------------- HTTP

jar = http.cookiejar.CookieJar()
opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
opener.addheaders = [("Accept", "application/json")]


CSRF = {"token": None}


def fetch_csrf():
    """A session that has opened the desk (e.g. `erp login`) gets a CSRF token, and
    Frappe then rejects writes without it ("Invalid Request"). Read it from /app."""
    req = urllib.request.Request(f"{URL}/app", headers={"Accept": "text/html"})
    try:
        with opener.open(req, timeout=30) as resp:
            html = resp.read().decode("utf-8", "replace")
    except urllib.error.URLError:
        return None
    m = re.search(r"csrf_token\s*[=:]\s*[\"']([^\"']+)[\"']", html)
    return m.group(1) if m and m.group(1) != "None" else None


def call(path, data=None, method=None, _retry=True):
    """Return (status, parsed-json-or-text)."""
    url = f"{URL}{path}"
    body = None
    headers = {"Accept": "application/json"}
    if data is not None:
        body = json.dumps(data).encode()
        headers["Content-Type"] = "application/json"
    if CSRF["token"] and (method or ("POST" if body else "GET")) != "GET":
        headers["X-Frappe-CSRF-Token"] = CSRF["token"]
    req = urllib.request.Request(url, data=body, headers=headers, method=method)
    try:
        with opener.open(req, timeout=30) as resp:
            raw = resp.read().decode("utf-8", "replace")
            status = resp.status
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", "replace")
        status = e.code
    except urllib.error.URLError as e:
        die(f"cannot reach {URL} — {e.reason}")
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError:
        return status, raw
    if (_retry and isinstance(parsed, dict) and parsed.get("exc_type") == "CSRFTokenError"
            and not path.startswith("/api/method/login")):
        CSRF["token"] = fetch_csrf()
        if CSRF["token"]:
            return call(path, data, method, _retry=False)
    return status, parsed


def current_sid():
    for c in jar:
        if c.name == "sid":
            return c.value
    return None


def load_cached_sid():
    try:
        with open(SID_CACHE) as fh:
            sid = fh.read().strip()
    except OSError:
        return False
    if not sid:
        return False
    jar.set_cookie(http.cookiejar.Cookie(
        0, "sid", sid, None, False,
        urllib.parse.urlparse(URL).hostname, False, False,
        "/", True, URL.startswith("https"), None, False, None, None, {},
    ))
    status, res = call("/api/method/frappe.auth.get_logged_user")
    if status == 200 and isinstance(res, dict) and res.get("message") == USER:
        return True
    jar.clear()
    return False


def save_sid():
    sid = current_sid()
    if not sid:
        return
    os.makedirs(os.path.dirname(SID_CACHE), exist_ok=True)
    fd = os.open(SID_CACHE, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        fh.write(sid)


def login(force=False):
    """Authenticate (password + TOTP). Returns the session id."""
    if not force and load_cached_sid():
        say("✓ Reusing existing session", DIM)
        return current_sid()

    jar.clear()
    status, res = call("/api/method/login", {"usr": USER, "pwd": PASS})
    if status != 200 or not isinstance(res, dict):
        die(f"login failed: {res}")

    if res.get("message") == "Logged In":          # 2FA disabled
        save_sid()
        say(f"✓ Logged in as {res.get('full_name', USER)}", GRN)
        return current_sid()

    tmp_id = res.get("tmp_id")
    if not tmp_id:
        die(f"unexpected login response: {res}")

    # Don't submit a code that is about to expire.
    if 30 - (int(time.time()) % 30) < 3:
        time.sleep(3)

    code = totp()
    say(f"  OTP {code}", DIM)
    status, res = call("/api/method/login", {
        "usr": USER, "pwd": PASS, "otp": code, "tmp_id": tmp_id,
    })
    if status != 200 or not isinstance(res, dict) or res.get("message") != "Logged In":
        die(f"2FA failed: {res}")

    save_sid()
    say(f"✓ Logged in as {res.get('full_name', USER)}", GRN)
    return current_sid()


# ---------------------------------------------------------------- ERP

def resource(doctype, **params):
    qs = urllib.parse.urlencode(params)
    status, res = call(f"/api/resource/{urllib.parse.quote(doctype)}?{qs}")
    if status != 200 or not isinstance(res, dict):
        die(f"{doctype} query failed: {res}")
    return res.get("data", [])


def employee_id():
    rows = resource(
        "Employee",
        filters=json.dumps([["user_id", "=", USER]]),
        fields=json.dumps(["name", "employee_name"]),
        limit_page_length=1,
    )
    if not rows:
        die(f"no Employee record linked to {USER}")
    return rows[0]["name"], rows[0]["employee_name"]


def recent_logs(emp, limit=10):
    return resource(
        "Employee Checkin",
        filters=json.dumps([["employee", "=", emp]]),
        fields=json.dumps(["name", "log_type", "time"]),
        order_by="time desc",
        limit_page_length=limit,
    )


def show_status():
    login()
    emp, name = employee_id()
    logs = recent_logs(emp)
    today = now().strftime("%Y-%m-%d")
    todays = [l for l in logs if l["time"].startswith(today)]

    say(f"\n{BOLD}{name}{RST} ({emp}) — {today}")
    if not todays:
        say("  no punches today", DIM)
    for log in reversed(todays):
        mark = "→ IN " if log["log_type"] == "IN" else "← OUT"
        colour = GRN if log["log_type"] == "IN" else YEL
        say(f"  {colour}{mark}{RST}  {log['time'][11:19]}")

    last = logs[0]["log_type"] if logs else None
    state = "CHECKED IN (button shows Check Out)" if last == "IN" else "CHECKED OUT"
    say(f"\n  Status: {BOLD}{state}{RST}\n")
    return emp, name, last


def last_punch_today(emp):
    """Today's most recent punch, or None. Yesterday's punches don't count."""
    today = now().strftime("%Y-%m-%d")
    logs = [l for l in recent_logs(emp) if l["time"].startswith(today)]
    return logs[0] if logs else None


def punch_blocked(emp, log_type):
    """Explain and return True when this punch would be a duplicate."""
    last = last_punch_today(emp)
    if log_type == "IN" and last and last["log_type"] == "IN":
        say(f"✓ Already checked in today at {BOLD}{last['time'][11:19]}{RST}", GRN)
        return True
    if log_type == "OUT" and not last:
        say("! Not checked in today — nothing to check out.", YEL)
        return True
    if log_type == "OUT" and last["log_type"] == "OUT":
        say(f"✓ Already checked out today at {BOLD}{last['time'][11:19]}{RST}", GRN)
        return True
    return False


def punch(log_type):
    login()
    emp, name = employee_id()
    if punch_blocked(emp, log_type):
        return

    payload = {
        "doctype": "Employee Checkin",
        "employee": emp,
        "log_type": log_type,
        "time": now().strftime("%Y-%m-%d %H:%M:%S"),
        "latitude": LAT,
        "longitude": LON,
        "geolocation": json.dumps({
            "type": "FeatureCollection",
            "features": [{
                "type": "Feature",
                "properties": {},
                "geometry": {"type": "Point", "coordinates": [LON, LAT]},
            }],
        }),
    }
    status, res = call("/api/resource/Employee%20Checkin", payload, method="POST")
    if status not in (200, 201) or not isinstance(res, dict) or "data" not in res:
        msg = res
        if isinstance(res, dict):
            msg = res.get("_server_messages") or res.get("exception") or res
        die(f"{log_type} failed: {msg}")

    doc = res["data"]
    word = "Checked IN" if log_type == "IN" else "Checked OUT"
    say(f"✓ {word} at {BOLD}{doc['time'][11:19]}{RST}  ({doc['name']})", GRN)
    if doc.get("shift"):
        say(f"  shift: {doc['shift']}", DIM)


# ---------------------------------------------------------------- Timesheet
#
# Server rules (finerp Timesheet form): row 1 From Time is pinned to the check-in,
# later rows chain from the previous To Time, no To Time in the future, max 8 h
# per row and per day, Activity Type required. Checkout needs it submitted.

MAX_HOURS = 8.0
DEFAULT_ACTIVITY = "Execution"
PLAN_FILE = os.path.expanduser("~/.config/erp/timesheet.json")
TS_FMT = "%Y-%m-%d %H:%M:%S"


def parse_dt(s):
    return datetime.strptime(s[:19], TS_FMT)


def search_link(doctype, query, filters=None, txt=""):
    params = {"doctype": doctype, "txt": txt, "query": query, "page_length": 50}
    if filters is not None:
        params["filters"] = json.dumps(filters)
    status, res = call("/api/method/frappe.desk.search.search_link?"
                       + urllib.parse.urlencode(params))
    if status != 200 or not isinstance(res, dict):
        die(f"{doctype} lookup failed: {res}")
    return res.get("message", [])


def my_projects():
    return search_link("Project", "finerp.api.weekly_timesheet.project_picker_query")


def project_tasks(project, used=()):
    return search_link("Task", "finerp.api.weekly_timesheet.task_picker_query",
                       {"project": project, "used_tasks": list(used)})


def activity_types():
    return [r["name"] for r in resource("Activity Type", limit_page_length=100)]


def today_timesheet(emp):
    today = now().strftime("%Y-%m-%d")
    rows = resource(
        "Timesheet",
        filters=json.dumps([["employee", "=", emp], ["start_date", "=", today],
                            ["docstatus", "<", 2]]),
        order_by="creation desc",
        limit_page_length=1,
    )
    if not rows:
        return None
    status, res = call(f"/api/resource/Timesheet/{rows[0]['name']}")
    if status != 200:
        die(f"cannot load {rows[0]['name']}: {res}")
    return res["data"]


def resolve_project(text, projects):
    t = text.strip().lower()
    for p in projects:
        if p["value"].lower() == t or p.get("label", "").lower() == t:
            return p
    hits = [p for p in projects if t in p.get("label", "").lower()]
    if len(hits) == 1:
        return hits[0]
    names = "\n  ".join(f"{p['value']}  {p.get('label', '')}" for p in (hits or projects))
    die(f"project '{text}' is {'ambiguous' if hits else 'not found'}. Options:\n  {names}")


def resolve_task(text, project, used, create=True):
    """Task ID, or a subject: reuse an open task with that subject, else create one."""
    text = text.strip()
    if text.upper().startswith("TASK-"):
        return text.upper()
    rows = resource(
        "Task",
        filters=json.dumps([["project", "=", project], ["subject", "=", text],
                            ["name", "not in", list(used) or [""]]]),
        fields=json.dumps(["name", "status"]),
        order_by="creation desc",
        limit_page_length=1,
    )
    if rows:
        return rows[0]["name"]
    if not create:
        return f"(new task) {text}"
    status, res = call("/api/resource/Task",
                       {"subject": text, "project": project}, method="POST")
    if status not in (200, 201) or "data" not in res:
        die(f"could not create task '{text}': {server_error(res)}")
    say(f"  + created task {res['data']['name']}: {text}", DIM)
    return res["data"]["name"]


def server_error(res):
    if not isinstance(res, dict):
        return res
    msgs = res.get("_server_messages")
    if msgs:
        try:
            return " | ".join(json.loads(m).get("message", m) for m in json.loads(msgs))
        except (ValueError, AttributeError):
            return msgs
    return res.get("exception") or res.get("message") or res


def parse_entry_arg(arg, activities):
    """'project:task[:hours][:activity]' -> dict. Task text may contain ':'."""
    parts = arg.split(":")
    if len(parts) < 2:
        die(f"bad entry '{arg}' — use project:task[:hours][:activity]")
    entry = {"project": parts.pop(0)}
    if parts and parts[-1].strip() in activities and len(parts) > 1:
        entry["activity"] = parts.pop().strip()
    if len(parts) > 1:
        try:
            entry["hours"] = float(parts[-1])
            parts.pop()
        except ValueError:
            pass
    entry["task"] = ":".join(parts)
    return entry


def pick(prompt, options, label):
    for i, o in enumerate(options, 1):
        print(f"  {i:2d}) {label(o)}")
    choice = ask(prompt)
    if choice.isdigit() and 1 <= int(choice) <= len(options):
        return options[int(choice) - 1]
    return choice or None


def interactive_entries(projects, activities, left, used):
    """Ask for one line at a time; after each, offer another (default: stop)."""
    entries = []
    while left > 0.005:
        say(f"\n{BOLD}New line{RST} {DIM}({left:g} h left today, blank = cancel){RST}")
        proj = pick("Project #: ", projects, lambda p: f"{p['value']}  {p.get('label', '')}")
        if not proj:
            break
        if isinstance(proj, str):
            proj = resolve_project(proj, projects)
        taken = list(used) + [e["task"] for e in entries if e["task"].startswith("TASK-")]
        tasks = [t for t in project_tasks(proj["value"], taken)
                 if not t.get("description", "").endswith(", Submitted")][:15]
        say(f"Tasks in {proj.get('label', proj['value'])}:", DIM)
        task = pick("Task # (or type a new task subject): ", tasks,
                    lambda t: f"{t['value']}  {t.get('description', '')}")
        if not task:
            break
        task = task["value"] if isinstance(task, dict) else task
        hrs = ask(f"Hours [{left:g}]: ") or str(left)
        try:
            hrs = float(hrs)
        except ValueError:
            die(f"not a number: {hrs}")
        act = ask(f"Activity [{DEFAULT_ACTIVITY}] ({', '.join(activities)}): ")
        act = next((a for a in activities if a.lower() == act), DEFAULT_ACTIVITY)
        entries.append({"project": proj["value"], "task": task, "hours": hrs, "activity": act})
        left -= hrs
        if left <= 0.005 or ask("Add another line now? [y/N] ") != "y":
            break
    return entries


def build_rows(entries, start, projects, budget, used=(), create=True):
    """Resolve names, give a blank-hours line the rest of the budget, chain from start."""
    total_given = sum(e["hours"] for e in entries if e.get("hours") is not None)
    open_ = [e for e in entries if e.get("hours") is None]
    if len(open_) > 1:
        die("only one line may leave hours blank (it takes the rest of the 8 h)")
    if open_:
        open_[0]["hours"] = round(budget - total_given, 4)
    total = sum(e["hours"] for e in entries)
    if any(e["hours"] <= 0 for e in entries):
        die(f"every line needs hours > 0 ({budget:g} h left today)")
    if round(total, 2) > round(budget, 2):
        die(f"{total:g} h is more than the {budget:g} h left today (max {MAX_HOURS:g} h)")
    if any(e["hours"] > MAX_HOURS for e in entries):
        die(f"a single line cannot exceed {MAX_HOURS:g} h")

    end = start + timedelta(seconds=round(total * 3600))
    if end > now():
        avail = max(0.0, (now() - start).total_seconds() / 3600)
        die(f"{total:g} h from {start:%H:%M} ends at {end:%H:%M}, which is in the future "
            f"(only {avail:.2f} h available now). Run again after {end:%H:%M}.")

    rows, t, used = [], start, list(used)
    for e in entries:
        proj = resolve_project(e["project"], projects)
        task = resolve_task(e["task"], proj["value"], used, create)
        used.append(task)
        nxt = t + timedelta(seconds=round(e["hours"] * 3600))
        rows.append({
            "from_time": t.strftime(TS_FMT), "to_time": nxt.strftime(TS_FMT),
            "hours": round(e["hours"], 6), "project": proj["value"], "task": task,
            "activity_type": e.get("activity") or DEFAULT_ACTIVITY,
            "_label": proj.get("label", ""),
        })
        t = nxt
    return rows, total


def print_rows(rows, first=1):
    for i, r in enumerate(rows, first):
        say(f"  {i}. {r['from_time'][11:16]}–{r['to_time'][11:16]}  {float(r['hours']):5.2f} h  "
            f"{r['project']} {r.get('_label') or r.get('project_name') or ''}  "
            f"{r['task']}  [{r['activity_type']}]")


def saved_rows(doc):
    """Lines already filled in on the sheet (an untouched row 1 doesn't count)."""
    return [r for r in doc["time_logs"] if r.get("project") and r.get("to_time")]


def logged_hours(doc):
    return round(sum(float(r.get("hours") or 0) for r in saved_rows(doc)), 4)


def submit_timesheet(name):
    status, res = call(f"/api/resource/Timesheet/{name}")
    doc = res["data"]
    total = round(logged_hours(doc), 2)
    if total <= 0:
        die("nothing logged yet — add a line with `checkinauto ts` first")
    if total < MAX_HOURS:
        if ask(f"Total {total} h is less than {MAX_HOURS:g} h. Submit anyway? [y/N] ") != "y":
            say("  not submitted (saved as draft)", DIM)
            return False
    status, res = call("/api/method/frappe.model.workflow.apply_workflow",
                       {"doc": json.dumps(doc), "action": "Submit for Approval"},
                       method="POST")
    if status != 200 or not isinstance(res, dict) or "message" not in res:
        die(f"submit failed: {server_error(res)}")
    say(f"✓ {name} sent for approval — {res['message'].get('workflow_state')}", GRN)
    return True


KEEP = ("name", "from_time", "to_time", "hours", "project", "task", "activity_type")


def submit_from_ts(name, for_checkout):
    """Submit; when run from `checkinauto ts` (not from checkout itself), offer to punch OUT."""
    if not submit_timesheet(name):
        return False
    if not for_checkout and ask("Check out now? [y/N] ") in ("y", "yes"):
        punch("OUT")
    return True


def timesheet(argv=(), for_checkout=False):
    """Add lines after the ones already saved, save, and stop. Submit once the day is
    full (or at checkout). Returns True when the sheet is out of Draft."""
    args = list(argv)
    dry = "--dry-run" in args
    args = [a for a in args if a != "--dry-run"]
    sub = args[0] if args and args[0] in ("show", "submit", "plan") else None
    if sub:
        args = args[1:]

    login()
    emp, _ = employee_id()
    doc = today_timesheet(emp)
    if not doc:
        die("no timesheet for today — check in first (check-in creates it)")
    name, state = doc["name"], doc.get("workflow_state") or doc["status"]
    saved = saved_rows(doc)
    done = logged_hours(doc)
    say(f"\n{BOLD}{name}{RST}  state: {state}  logged: {done:g} of {MAX_HOURS:g} h")
    print_rows(saved)

    if sub == "show":
        return state != "Draft"
    if state != "Draft":
        say("  already out of Draft — nothing to do", DIM)
        return True
    if sub == "submit":
        return submit_from_ts(name, for_checkout)

    left = round(MAX_HOURS - done, 4)
    if left <= 0.005:
        say("  8 h already logged.", DIM)
        if for_checkout or ask("Submit for approval now? [Y/n] ") in ("", "y", "yes"):
            return submit_from_ts(name, for_checkout)
        return False

    first = doc["time_logs"][0] if doc["time_logs"] else None
    if saved:
        start = parse_dt(saved[-1]["to_time"])          # continue after the last line
    elif first and first.get("from_time"):
        start = parse_dt(first["from_time"])            # row 1, pinned to check-in
    else:
        die("row 1 has no From Time (no check-in today?)")

    projects, activities = my_projects(), activity_types()
    used = [r["task"] for r in saved if r.get("task")]
    if args:
        entries = [parse_entry_arg(a, activities) for a in args]
    elif sub == "plan" or (not sys.stdin.isatty() and os.path.exists(PLAN_FILE)):
        try:
            with open(PLAN_FILE) as fh:
                entries = json.load(fh)
        except (OSError, ValueError) as e:
            die(f"cannot read {PLAN_FILE}: {e}")
        say(f"  using {PLAN_FILE}", DIM)
    else:
        entries = interactive_entries(projects, activities, left, used)
    if not entries:
        say("  nothing entered", DIM)
        return False

    rows, added = build_rows(entries, start, projects, left, used, create=not dry)
    if dry:
        say(f"\n{YEL}dry run — would add {added:g} h (nothing saved):{RST}")
        print_rows(rows, len(saved) + 1)
        return False
    say(f"\nAdding {added:g} h:")
    print_rows(rows, len(saved) + 1)

    new = [{k: v for k, v in r.items() if not k.startswith("_")} for r in rows]
    if not saved and first:
        new[0]["name"] = first["name"]                  # fill the pinned check-in row
    logs = [{k: r[k] for k in KEEP if k in r} for r in saved] + new
    status, res = call(f"/api/resource/Timesheet/{name}", {"time_logs": logs}, method="PUT")
    if status != 200 or "data" not in res:
        die(f"save failed: {server_error(res)}")
    total = logged_hours(res["data"])
    say(f"✓ saved — {total:g} of {MAX_HOURS:g} h logged", GRN)

    if round(total, 2) >= MAX_HOURS or for_checkout:
        if for_checkout or ask("Day is full. Submit for approval now? [Y/n] ") in ("", "y", "yes"):
            return submit_from_ts(name, for_checkout)
        return False
    say(f"  {MAX_HOURS - total:g} h left — run `checkinauto ts` again to add the next line, "
        f"`checkinauto ts submit` to submit early.", DIM)
    return False


def timesheet_submitted():
    emp, _ = employee_id()
    doc = today_timesheet(emp)
    return doc is None or (doc.get("workflow_state") or doc["status"]) != "Draft"


def checkout():
    login()
    emp, _ = employee_id()
    if punch_blocked(emp, "OUT"):
        return
    if not timesheet_submitted():
        say("! Today's timesheet is still Draft — checkout needs it submitted.", YEL)
        if not timesheet(for_checkout=True):
            die("timesheet not submitted — checkout skipped")
    punch("OUT")


def open_browser():
    sid = login()
    target = f"{URL}/app/hrms?sid={sid}"
    say(f"→ opening {URL}/app/hrms", CYN)
    if webbrowser.open(target):
        return
    say("  couldn't find a browser; open this URL yourself:", YEL)
    print(f"  {target}")


# ---------------------------------------------------------------- CLI

ACTIONS = {
    "login": open_browser,
    "checkin": lambda: punch("IN"),
    "in": lambda: punch("IN"),
    "checkout": checkout,
    "out": checkout,
    "timesheet": lambda: timesheet(sys.argv[2:]),
    "ts": lambda: timesheet(sys.argv[2:]),
    "status": show_status,
    "otp": watch_otp,
}


def menu():
    say(f"\n{BOLD}Finstein ERP{RST} {DIM}({USER}){RST}")
    print("""
  1) Login      — sign in and open the ERP in your browser
  2) Check In   — punch IN
  3) Check Out  — submit timesheet if needed, then punch OUT
  4) Status     — today's punches
  5) OTP        — live 2FA code
  6) Timesheet  — fill and submit today's timesheet
  q) Quit
""")
    choice = ask("Choose [1-6/q]: ")
    print()
    if choice in ("q", "quit", ""):
        return "quit"
    action = {
        "1": "login", "2": "checkin", "3": "checkout",
        "4": "status", "5": "otp", "6": "timesheet",
    }.get(choice)
    if action is None:
        say(f"not an option: {choice}", RED)
        return "quit"
    return action


def main():
    args = [a for a in sys.argv[1:] if a not in ("-h", "--help")]
    if len(sys.argv) > 1 and sys.argv[1] in ("-h", "--help"):
        print("usage: erp [login|checkin|checkout|ts|status|otp]  (details: README.md)")
        return

    action = args[0].lower() if args else menu()
    if action == "quit":
        return
    if action not in ACTIONS:
        die(f"unknown option: {action}  (login|checkin|checkout|ts|status|otp)")
    ACTIONS[action]()


try:
    main()
except KeyboardInterrupt:
    print()
