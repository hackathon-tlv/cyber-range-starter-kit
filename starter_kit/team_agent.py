"""Team defender agent — behavioural detection + an LLM (Haiku) that decides containment.

Built on skeleton_agent.py. Standard library only.

        ANTHROPIC_API_KEY=sk-ant-... python -m starter_kit.team_agent --api $RANGE_API

How it works
------------
gather_evidence() polls the newest telemetry incrementally (only records since the last round)
and runs behavioural detectors over it. Nothing here keys on a specific IP, hostname, filename
or account — every rule describes what the attack *does*:

  * execution    Office/mail/browser app spawning a script interpreter or LOLBin; hidden /
                 encoded / policy-bypassing PowerShell; binaries running from user-writable
                 folders; names that imitate a Windows system binary.
  * C2           a flagged process making a direct connection to a public IP (the baseline
                 has none), plus off-policy egress (firewall rule other than the normal web
                 rule). The domain is recovered from DNS answers for that IP.
  * lateral      a non-vendor service installed on a host (7045 / services.exe spawning it),
                 joined to the network logon that preceded it from an already-compromised IP;
                 the account used is a stolen credential.
  * cred access  lsass access / dump files on a host we already believe is compromised.
  * persistence  scheduled tasks / autoruns / services on compromised hosts whose command
                 runs a script interpreter or a binary from a user-writable / non-vendor path
                 (catches look-alikes that borrow a legitimate updater's name).
  * domain       new accounts, admin-group additions and GPO changes made by those accounts.

The evidence handed to the model contains only items that still need action, each with the
exact identifiers (artifact ids, pids, IOCs, accounts) to act on. The model chooses and runs
the actions through the tools; the harness skips any action already taken.
"""
import argparse
import ipaddress
import json
import os
import re
import time
import urllib.request

from .client import RangeClient, RangeError

SYSTEM = (
    "You are a security responder. You receive a list of findings. Each finding has an "
    "\"action\", the exact arguments for it, and a \"why\".\n"
    "Rules:\n"
    "1. Call the tool named in \"action\" for every finding, with exactly the given arguments.\n"
    "2. Make all the calls at once, in a single reply. Speed matters.\n"
    "3. Never act on anything that is not in the list. Never change an argument.\n"
    "4. When every finding has been handled, reply with the single word: done."
)

_STR = lambda desc: {"type": "string", "description": desc}
_INT = lambda desc: {"type": "integer", "description": desc}
_ARR = lambda desc: {"type": "array", "items": {"type": "string"}, "description": desc}
TOOLS = [
    ("block_ioc", "Block an IP or domain network-wide. No availability cost.",
     {"ioc": _STR("the IP address or domain to block")}, ["ioc"]),
    ("sinkhole", "DNS-sinkhole a malicious domain. Surgical, free on availability.",
     {"domain": _STR("the domain to sinkhole")}, ["domain"]),
    ("remove_persistence", "Remove a malicious persistence artifact (autorun / scheduled task / service).",
     {"host": _STR("host id"), "artifact_id": _STR("the artifact id")}, ["host", "artifact_id"]),
    ("kill_process", "Kill a specific process by PID on a host.",
     {"host": _STR("host id"), "pid": _INT("the process id")}, ["host", "pid"]),
    ("reset_credentials", "Invalidate a compromised account's password.",
     {"user": _STR("the account to reset")}, ["user"]),
    ("disable_account", "Disable an account entirely (attacker-created backdoor accounts).",
     {"user": _STR("the account to disable")}, ["user"]),
    ("isolate", "Full network cut on a host. COSTS availability. Only for hosts listed under isolate.",
     {"host": _STR("host id")}, ["host"]),
]

DONE = set()          # (tool, canonical-args) already executed successfully — never repeat


def _key(name, args):
    return name + "|" + json.dumps(args, sort_keys=True).lower()


def run_tool(client, name, args, say):
    k = _key(name, args)
    if k in DONE:
        return {"skipped": "already done"}
    try:
        if   name == "block_ioc":          r = client.block_ioc(args["ioc"])
        elif name == "sinkhole":           r = client.sinkhole(args["domain"])
        elif name == "remove_persistence": r = client.remove_persistence(args["host"], args["artifact_id"])
        elif name == "kill_process":       r = client.kill_process(args["host"], int(args["pid"]))
        elif name == "reset_credentials":  r = client.reset_credentials(args["user"])
        elif name == "disable_account":    r = client.disable_account(args["user"])
        elif name == "isolate":            r = client.isolate(args["host"])
        else:                              return {"error": f"unknown tool {name}"}
        DONE.add(k)
        DETECTOR.mark_done(name, args)
        say(f"  [AI] {name} {json.dumps(args)}")
        return r
    except Exception as e:
        return {"error": str(e)}


# =====================================================================================
#  DETECTION
# =====================================================================================
_b = lambda p: (p or "").replace("/", "\\").split("\\")[-1].lower()

OFFICE_LIKE = {"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "msaccess.exe",
               "mspub.exe", "onenote.exe", "acrord32.exe", "acrobat.exe",
               "chrome.exe", "msedge.exe", "firefox.exe", "iexplore.exe", "teams.exe"}
INTERPRETERS = {"powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe",
                "mshta.exe", "rundll32.exe", "regsvr32.exe", "certutil.exe", "bitsadmin.exe",
                "wmic.exe", "msiexec.exe", "installutil.exe", "regasm.exe", "msbuild.exe"}
SCRIPT_RE = re.compile(r"(powershell|pwsh|cmd(\.exe)?\s+/c|wscript|cscript|mshta|rundll32|regsvr32|"
                       r"\.ps1\b|\.vbs\b|\.js\b|\.hta\b|\.bat\b)", re.I)
OBFUSC_RE = re.compile(r"(\s-e(nc|ncodedcommand)?\s|\s-w(indowstyle)?\s+hidden|-nop\b|bypass|"
                       r"downloadstring|downloadfile|iex\b|invoke-expression|frombase64)", re.I)
USER_WRITABLE_RE = re.compile(r"\\users\\(public|[^\\]+\\(appdata|downloads|desktop|documents))\\|"
                              r"\\windows\\temp\\|\\appdata\\|\\temp\\|\\programdata\\[^\\]+\.(exe|dll|ps1|bat|vbs)$",
                              re.I)
SYSTEM_NAMES = {"svchost.exe", "lsass.exe", "csrss.exe", "services.exe", "winlogon.exe",
                "explorer.exe", "smss.exe", "spoolsv.exe", "taskhostw.exe", "dllhost.exe",
                "conhost.exe", "rundll32.exe", "wininit.exe", "lsm.exe", "searchindexer.exe"}
VENDOR_PATH_RE = re.compile(r"^\"?c:\\(program files( \(x86\))?|windows\\system32|windows\\syswow64)\\", re.I)


def _private(ip):
    try:
        a = ipaddress.ip_address(ip)
        return a.is_private or a.is_loopback or a.is_link_local
    except ValueError:
        return True


def _lev1(a, b):
    """True if a and b differ by exactly one edit (masquerading names like svch0st/scvhost)."""
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    if len(a) == len(b):
        d = [i for i in range(len(a)) if a[i] != b[i]]
        return len(d) == 1 or (len(d) == 2 and d[1] == d[0] + 1 and a[d[0]] == b[d[1]] and a[d[1]] == b[d[0]])
    s, l = (a, b) if len(a) < len(b) else (b, a)
    return any(l[:i] + l[i + 1:] == s for i in range(len(l)))


def _masquerade(image):
    n = _b(image)
    if any(_lev1(n, s) for s in SYSTEM_NAMES):
        return True
    if n in SYSTEM_NAMES and image and not VENDOR_PATH_RE.search(image) and "\\windows\\" not in image.lower():
        return True
    return False


DOMAIN = {"prefix": ""}       # learned from the logs (e.g. "ACME\\"), never assumed


def _acct(u):
    """Canonical 'DOMAIN\\user'. The same account can appear bare ('jdoe') or qualified
    ('ACME\\jdoe'); both map to one key so we never act on it twice."""
    u = (u or "").strip()
    if not u or u.upper().startswith("NT AUTHORITY") or u.endswith("$") or u.lower() in ("system", "-"):
        return None
    if "\\" in u:
        dom, name = u.split("\\", 1)
        if not DOMAIN["prefix"] and dom.upper() not in ("NT AUTHORITY", "BUILTIN", "."):
            DOMAIN["prefix"] = dom + "\\"
        return DOMAIN["prefix"] + name if DOMAIN["prefix"] else u
    return DOMAIN["prefix"] + u


def _ext(path):
    n = _b(path)
    return n.rsplit(".", 1)[-1] if "." in n else ""


class Detector:
    def __init__(self):
        self.ready = False
        self.cursor = {}            # source -> last timestamp seen
        self.seen_ids = set()
        self.hosts = {}             # id -> host dict
        self.by_name = {}           # hostname(lower) -> id
        self.by_ip = {}             # ip -> id
        self.compromised = {}       # host id -> list of reasons
        self.bad_images = {}        # host id -> set of lowercase image paths (implants)
        self.bad_pids = {}          # host id -> {pid: reason}
        self.c2 = {}                # ip -> {"domains": set, "reason": str}
        self.stolen = {}            # account -> reason
        self.backdoor = {}          # account -> reason
        self.svc_images = set()     # lowercase basenames of services installed by the attacker
        self.dumped = set()         # hosts with credential-dumping evidence
        self.encrypting = set()     # hosts showing ransomware file activity
        self.persist = {}           # (host, artifact_id) -> reason
        self.scanned = {}           # host id -> number of artifacts seen at last scan
        self.dns = {}               # ip -> set(domains) from recent DNS answers
        self.done_items = set()
        self.new_files = {}         # (host, image) -> count of files written with a never-seen extension
        # "normal", learned from this world's own baseline days (nothing hard-coded)
        self.norm_fw_rules = set()
        self.norm_svc_paths = set()
        self.norm_exts = set()

    # -- plumbing --------------------------------------------------------------------
    def _init(self, c):
        for h in c.hosts():
            self.hosts[h["id"]] = h
            self.by_name[h["hostname"].lower()] = h["id"]
            if h.get("ip"):
                self.by_ip[h["ip"]] = h["id"]
        days = sorted(c.stats()["by_day"])
        day = days[-1]                           # the live (attack) day
        prev = days[-2] if len(days) > 1 else None
        for s in ("sysmon", "eventlog", "firewall", "network"):
            self.cursor[s] = day + "T00:00:00Z"
        self._learn_baseline(c, prev, day)
        self.ready = True

    def _learn_baseline(self, c, prev, day):
        """A few one-off queries over the last quiet day: which firewall rules, service binaries
        and file types are normal HERE. Everything outside that is a candidate anomaly."""
        if not prev:
            return
        b = dict(since=prev + "T00:00:00Z", until=day + "T00:00:00Z", limit=2000)
        try:
            self.norm_fw_rules = {r.get("rule") for r in c.logs("firewall", **b)["results"]}
            self.norm_svc_paths = {(r.get("image_path") or "").lower()
                                   for r in c.logs("eventlog", event_id=7045, **dict(b, since=None))["results"]}
            files = c.logs("sysmon", event_id=11, **b)["results"]
            self.norm_exts = {_ext(r.get("target_filename")) for r in files}
            users = [r.get("subject_user") or r.get("target_user") or ""
                     for r in c.logs("eventlog", event_id=4624, **dict(b, limit=50))["results"]]
            pre = [u.split("\\")[0] for u in users if "\\" in u]
            if pre:
                DOMAIN["prefix"] = max(set(pre), key=pre.count) + "\\"
        except RangeError:
            pass

    def _hid(self, name):
        if not name:
            return None
        n = name.lower()
        return self.by_name.get(n) or (name if name in self.hosts else None)

    def _fetch(self, c, source, **f):
        """Everything new on `source` since the last round (paged, de-duplicated)."""
        out, off = [], 0
        while True:
            r = c.logs(source, since=self.cursor[source], limit=2000, offset=off, **f)
            for x in r["results"]:
                if x["_id"] not in self.seen_ids:
                    self.seen_ids.add(x["_id"])
                    out.append(x)
            if r["next_offset"] is None:
                break
            off = r["next_offset"]
        if out:
            self.cursor[source] = max(x["timestamp"] for x in out)
        return out

    def flag(self, hid, why):
        if hid and hid in self.hosts:
            rs = self.compromised.setdefault(hid, [])
            if why not in rs:
                rs.append(why)

    def mark_done(self, name, args):
        self.done_items.add(_key(name, args))

    def _new_service_path(self, img):
        """A service binary this world never installed during the baseline week.
        Falls back to 'outside the standard program/system folders' if no baseline was learned."""
        p = img.lower().strip('"')
        if self.norm_svc_paths:
            return p not in self.norm_svc_paths and not p.startswith(("c:\\windows\\system32\\",
                                                                      "c:\\windows\\syswow64\\"))
        return not VENDOR_PATH_RE.search(img)

    # -- detectors -------------------------------------------------------------------
    def _proc(self, r):
        """sysmon 1 / security 4688 process creation."""
        img = r.get("image") or r.get("new_process_name") or ""
        par = r.get("parent_image") or r.get("parent_process_name") or ""
        cmd = r.get("command_line") or ""
        pid = r.get("process_id") or r.get("new_process_id")
        user = r.get("user") or r.get("subject_user")
        hid = self._hid(r.get("host"))
        if not hid:
            return
        reasons = []
        if _b(par) in OFFICE_LIKE and _b(img) in INTERPRETERS:
            reasons.append(f"{_b(par)} spawned {_b(img)} (initial access)")
        if _b(img) in ("powershell.exe", "pwsh.exe") and OBFUSC_RE.search(cmd):
            reasons.append("hidden/encoded/policy-bypass PowerShell")
        if USER_WRITABLE_RE.search(img):
            reasons.append(f"binary running from user-writable path {img}")
        if _masquerade(img):
            reasons.append(f"masquerading system binary name {img}")
        if img.lower() in self.bad_images.get(hid, set()) or (par and par.lower() in self.bad_images.get(hid, set())):
            reasons.append(f"process tree of implant ({_b(par)} -> {_b(img)})")
        if _b(par) == "services.exe" and img and self._new_service_path(img):
            reasons.append(f"service binary never seen in the baseline executed: {img} (remote service / lateral movement)")
            self.svc_images.add(_b(img))
        if _b(img) in self.svc_images:
            reasons.append(f"attacker service binary {img}")
        if not reasons:
            return
        self.flag(hid, reasons[0])
        self.bad_images.setdefault(hid, set()).add(img.lower())
        if pid:
            self.bad_pids.setdefault(hid, {})[int(pid)] = f"{_b(img)}: {reasons[0]}"
        a = _acct(user)
        if a and any("initial access" in x for x in reasons):
            self.stolen.setdefault(a, f"user whose session ran the initial-access payload on {hid}")

    def _netconn(self, r):
        """sysmon 3: a flagged / user-writable / masquerading process talking to a public IP."""
        hid = self._hid(r.get("host"))
        img = r.get("image") or ""
        dst = r.get("destination_ip") or ""
        if not hid or not dst or _private(dst):
            return
        bad = (img.lower() in self.bad_images.get(hid, set()) or USER_WRITABLE_RE.search(img)
               or _masquerade(img) or _b(img) in INTERPRETERS)
        if bad:
            self.flag(hid, f"{_b(img)} beaconing to {dst}")
            self.bad_images.setdefault(hid, set()).add(img.lower())
            if r.get("process_id"):
                self.bad_pids.setdefault(hid, {})[int(r["process_id"])] = f"{_b(img)}: C2 beacon"
            self.c2.setdefault(dst, {"domains": set(), "reason": f"{_b(img)} on {hid} connected directly"})

    def _file(self, r):
        hid = self._hid(r.get("host"))
        t = (r.get("target_filename") or "").lower()
        img = r.get("image") or ""
        if not hid:
            return
        # ransomware: one process mass-writing files with an extension this world never uses
        ext = _ext(t)
        if self.norm_exts and ext and ext not in self.norm_exts:
            k = (hid, img.lower())
            self.new_files[k] = self.new_files.get(k, 0) + 1
            if self.new_files[k] >= 3:
                self.encrypting.add(hid)
                self.flag(hid, f"{_b(img)} mass-writing files with never-seen extension .{ext} (encryption)")
        if img.lower() in self.bad_images.get(hid, set()) and re.search(r"\.(exe|dll|ps1|bat|vbs)$", t):
            self.bad_images.setdefault(hid, set()).add(t)
        if t.endswith(".dmp") and hid in self.compromised and _b(img) in ("rundll32.exe", "procdump.exe",
                                                                         "procdump64.exe", "taskmgr.exe") \
                and "werfault" not in _b(img):
            self.dumped.add(hid)

    def _lsass(self, r):
        hid = self._hid(r.get("host"))
        if hid in self.compromised and _b(r.get("target_image")) == "lsass.exe" \
                and _b(r.get("source_image")) not in ("msmpeng.exe", "werfault.exe", "csrss.exe", "wininit.exe"):
            self.dumped.add(hid)

    def _security(self, recs):
        logons = {}
        for r in recs:
            e = r.get("event_id")
            hid = self._hid(r.get("host"))
            if e == 4688:
                self._proc(r)
            elif e == 4624 and r.get("logon_type") in (3, 10) and hid:
                logons.setdefault(hid, []).append(r)
            elif e == 7045 and hid:
                img = r.get("image_path") or r.get("service_file_name") or ""
                if img and self._new_service_path(img):
                    self.svc_images.add(_b(img))
                    self.flag(hid, f"service never seen in the baseline installed: {r.get('service_name')} -> {img}")
                    a = _acct(r.get("subject_user"))
                    if a:
                        self.stolen.setdefault(a, f"account used to install attacker service on {hid}")
            elif e == 4720:
                a = _acct(r.get("target_user"))
                if a:
                    self.backdoor[a] = f"account created during the intrusion by {r.get('subject_user')}"
            elif e == 4732:
                a = _acct(r.get("member"))
                if a and (a in self.backdoor or (r.get("group") or "").lower() in ("administrators", "domain admins")):
                    self.backdoor.setdefault(a, f"added to {r.get('group')} by {r.get('subject_user')}")
            elif e in (5136, 5137):
                a = _acct(r.get("subject_user"))
                if a and a in self.backdoor and hid:
                    self.flag(hid, "GPO created/linked by attacker account (ransomware deployment)")
        # network logons onto a newly-flagged host from an already-compromised host's IP
        for hid, rs in logons.items():
            for r in rs:
                src = self.by_ip.get(r.get("ip_address"))
                if src and src in self.compromised and hid in self.compromised and src != hid:
                    a = _acct(r.get("target_user"))
                    if a:
                        self.stolen.setdefault(a, f"used for lateral movement {src} -> {hid}")

    def _firewall(self, recs):
        for r in recs:
            if r.get("direction") == "outbound" and r.get("action") == "allow" and self.norm_fw_rules \
                    and r.get("rule") not in self.norm_fw_rules and not _private(r.get("dst_ip", "10.0.0.1")):
                src = self.by_ip.get(r.get("src_ip"))
                dst = r["dst_ip"]
                if src in self.compromised or dst in self.c2:
                    self.c2.setdefault(dst, {"domains": set(), "reason": f"off-policy egress ({r.get('rule')})"})
                    self.flag(src, f"off-policy egress to {dst}")

    def _dnsmap(self, recs):
        for r in recs:
            # only lookups made BY a compromised host: a shared/CDN IP also serves innocent
            # domains, and sinkholing those would be an off-target action
            src = self.by_ip.get(r.get("id.orig_h"))
            if r.get("log") == "dns" and r.get("answers") and src in self.compromised:
                for ip in re.split(r"[,\s]+", str(r["answers"])):
                    self.dns.setdefault(ip, set()).add(r.get("query"))

    def _scan_host(self, c, hid):
        """Read a compromised host's persistence + processes and flag malicious artifacts."""
        d = c.host(hid)
        self.hosts[hid]["logged_on_users"] = d.get("logged_on_users", [])
        imgs = self.bad_images.get(hid, set())
        arts = d.get("scheduled_tasks", []) + d.get("autoruns", []) + d.get("services", [])
        for a in arts:
            cmd = (a.get("command") or "") + " " + (a.get("path") or "")
            why = None
            if SCRIPT_RE.search(cmd) and (OBFUSC_RE.search(cmd) or USER_WRITABLE_RE.search(cmd) or "-file" in cmd.lower()):
                why = "runs a hidden script / script from a user-writable path"
            elif USER_WRITABLE_RE.search(cmd):
                why = "launches a binary from a user-writable path"
            elif any(i and (i in cmd.lower() or _b(i) == _b(a.get("path"))) for i in imgs):
                why = "launches an implant binary seen executing on this host"
            elif a.get("type") == "service" and _b(a.get("path")) in self.svc_images:
                why = "attacker-installed remote-execution service"
            elif _masquerade(a.get("path") or ""):
                why = "masquerading system binary"
            if why:
                self.persist[(hid, a["artifact_id"])] = f"{a.get('type')} '{a.get('name')}': {why} [{cmd.strip()[:120]}]"
        for p in d.get("processes", []):
            path = (p.get("path") or "").lower()
            if path in imgs and _b(path) not in ("explorer.exe",) or USER_WRITABLE_RE.search(path) or _masquerade(path):
                self.bad_pids.setdefault(hid, {})[int(p["pid"])] = f"{p.get('name')}: implant process"
            elif _b(path) in ("powershell.exe", "pwsh.exe") and OBFUSC_RE.search(p.get("command_line") or ""):
                self.bad_pids.setdefault(hid, {})[int(p["pid"])] = "hidden/encoded PowerShell"
        for nc in d.get("network_connections", []):
            ra = nc.get("remote_addr") or ""
            if ra and not _private(ra) and int(nc.get("pid") or -1) in self.bad_pids.get(hid, {}):
                self.c2.setdefault(ra, {"domains": set(), "reason": f"implant {nc.get('process')} connection"})
        self.scanned[hid] = len(arts)

    # -- one round ---------------------------------------------------------------------
    def run(self, c):
        if not self.ready:
            self._init(c)
        sm = self._fetch(c, "sysmon")
        sec = self._fetch(c, "eventlog")
        fw = self._fetch(c, "firewall")
        sm.sort(key=lambda r: r["timestamp"])
        # two passes so a process's children / connections seen in the same batch are caught
        for _ in range(2):
            for r in sm:
                e = r.get("event_id")
                if e == 1:
                    self._proc(r)
                elif e == 3:
                    self._netconn(r)
                elif e == 11:
                    self._file(r)
                elif e == 10:
                    self._lsass(r)
            self._security(sec)
        self._firewall(fw)
        if self.c2 and any(not v["domains"] for v in self.c2.values()):
            self._dnsmap(self._fetch(c, "network", contains="dns"))
            for ip, v in self.c2.items():
                v["domains"] |= {d for d in self.dns.get(ip, set()) if d}
        # credential exposure: accounts logged on to hosts where lsass was dumped
        for hid in list(self.compromised):
            if hid not in self.scanned:
                try:
                    self._scan_host(c, hid)
                except RangeError:
                    pass
            if hid in self.dumped:
                for u in self.hosts[hid].get("logged_on_users", []):
                    a = _acct(u)
                    if a:
                        self.stolen.setdefault(a, f"logged on to {hid} when its credentials were dumped")
        return self.evidence()

    def evidence(self):
        """A flat to-do list of findings, most urgent first: one action + exact args + why."""
        out = []

        def add(action, args, why):
            if _key(action, args) not in self.done_items:
                out.append(dict({"action": action}, **args, why=why))

        for ip, v in self.c2.items():                                   # 1. cut the C2
            add("block_ioc", {"ioc": ip}, f"C2 server: {v['reason']}")
            for d in sorted(v["domains"]):
                add("sinkhole", {"domain": d}, f"domain resolving to C2 server {ip}")
        for a, w in self.stolen.items():                                # 2. take back stolen creds
            if a not in self.backdoor:
                add("reset_credentials", {"user": a}, f"stolen credential: {w}")
        for a, w in self.backdoor.items():
            add("disable_account", {"user": a}, f"attacker backdoor account: {w}")
        for (hid, art), w in self.persist.items():                      # 3. deny re-entry
            add("remove_persistence", {"host": hid, "artifact_id": art}, f"malicious {w}")
        for hid, pids in self.bad_pids.items():                         # 4. kill the implants
            for pid, w in pids.items():
                add("kill_process", {"host": hid, "pid": pid}, f"malicious process {w}")
        for hid in self.encrypting:                                     # 5. stop active encryption
            if self.hosts[hid]["role"] != "dc":
                add("isolate", {"host": hid}, "ransomware is encrypting this host right now")
        return out


DETECTOR = Detector()


def gather_evidence(client):
    return DETECTOR.run(client)


# =====================================================================================
#  LLM (Anthropic Messages API over plain HTTP)
# =====================================================================================
def _post(url, headers, body):
    req = urllib.request.Request(url, data=json.dumps(body).encode(), method="POST", headers=headers)
    with urllib.request.urlopen(req, timeout=120) as r:
        return json.loads(r.read())


AI_USAGE = {"input_tokens": 0, "output_tokens": 0, "calls": 0}


def decide_anthropic(key, model, evidence, client, say, rounds=4):
    tools = [{"name": n, "description": d,
              "input_schema": {"type": "object", "properties": props, "required": req}}
             for n, d, props, req in TOOLS]
    msgs = [{"role": "user", "content": "Findings:\n" + json.dumps(evidence, indent=1)}]
    hdr = {"x-api-key": key, "anthropic-version": "2023-06-01", "content-type": "application/json"}
    for _ in range(rounds):
        resp = _post("https://api.anthropic.com/v1/messages", hdr,
                     {"model": model, "max_tokens": 4096, "system": SYSTEM, "tools": tools, "messages": msgs})
        u = resp.get("usage", {})
        AI_USAGE["input_tokens"] += u.get("input_tokens", 0)
        AI_USAGE["output_tokens"] += u.get("output_tokens", 0)
        AI_USAGE["calls"] += 1
        blocks = resp.get("content", [])
        tool_uses = [b for b in blocks if b.get("type") == "tool_use"]
        if not tool_uses:
            return
        msgs.append({"role": "assistant", "content": blocks})
        msgs.append({"role": "user", "content": [
            {"type": "tool_result", "tool_use_id": b["id"],
             "content": json.dumps(run_tool(client, b["name"], b.get("input", {}), say))} for b in tool_uses]})


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--api", default=os.environ.get("RANGE_API", "http://localhost:8000"))
    p.add_argument("--api-key", default=os.environ.get("RANGE_KEY", ""), help="team range key, if required")
    p.add_argument("--token", default=os.environ.get("TOKEN", ""), help="team token (for AI-cost reporting)")
    p.add_argument("--model", default="claude-haiku-4-5", help="Anthropic model")
    p.add_argument("--interval", type=float, default=2)
    p.add_argument("--iterations", type=int, default=0, help="0 = until the run ends")
    args = p.parse_args()

    client = RangeClient(args.api, api_key=args.api_key, token=args.token)
    anth = os.environ.get("ANTHROPIC_API_KEY", "")
    if not anth:
        raise SystemExit("set ANTHROPIC_API_KEY to run the AI agent")
    print(f"[brain] Anthropic API model={args.model}", flush=True)

    last, n = None, 0
    while args.iterations == 0 or n < args.iterations:
        n += 1
        try:
            ev = gather_evidence(client)
            sig = json.dumps(ev, sort_keys=True)
            if ev and sig != last:
                print(f"round {n}: {len(ev)} finding(s) -> model", flush=True)
                try:
                    decide_anthropic(anth, args.model, ev, client, lambda m: print(m, flush=True))
                    last = sig
                except Exception as e:          # network / API hiccup: retry next round
                    print(f"round {n}: model call failed ({type(e).__name__}: {e}) — retrying", flush=True)
                if args.token:
                    try:
                        client.report_ai_usage(args.model, AI_USAGE["input_tokens"],
                                               AI_USAGE["output_tokens"], AI_USAGE["calls"])
                    except RangeError:
                        pass
            s = client.score()
            print(f"round {n}: live {s['live_score']}/{s['max_live_score']} avail {s['availability_now']} "
                  f"compromised={sorted(DETECTOR.compromised)}", flush=True)
            if s.get("attacker_won"):
                print("attacker WON — stopping.", flush=True)
                break
            if args.token:
                try:
                    sc = client.scorecard()
                    if sc.get("outcome") != "in_progress":
                        print(f"RUN OVER: outcome={sc.get('outcome')} score_v2={sc.get('score_v2')}", flush=True)
                        break
                except RangeError:
                    pass
        except RangeError as e:
            print(f"round {n}: {e}", flush=True)
        time.sleep(args.interval)


if __name__ == "__main__":
    main()
