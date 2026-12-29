"""Week 2 - parsers that turn five log formats into one schema.

Every parser yields either a normalised record or a quarantine record. Nothing is dropped silently.
Text inside logs is treated as data only; nothing is executed.
"""
import collections, datetime as dt, io, json, re, statistics, zipfile

SCHEMA = ["event_uid","source","recording","raw_line","timestamp_utc","time_original","utc_offset_minutes","time_basis",
          "time_confidence","host_id","host_original","environment","event_type","event_code","channel","process","pid",
          "user","remote_id","src_ip","src_port","dst_ip","dst_port","outcome","flags","message"]
MONTHS = {m: i for i, m in enumerate("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split(), 1)}
DAYS = "Mon Tue Wed Thu Fri Sat Sun".split()

class Bad(Exception):
    """Record cannot be trusted; carries a short reason code."""

def mask(t):
    t = re.sub(r"(?i)(-enc\w*\s+)\S+", r"\1[encoded text removed]", t or "")
    return re.sub(r"(?i)(/rc4:)\S+", r"\1[hash removed]", t)
def clean(t, n=500): return re.sub(r"\s+", " ", mask(t)).strip()[:n]
def quarantine(source, rec, n, reason, raw):
    return dict(source=source, recording=rec, raw_line=n, reason=reason, raw_excerpt=clean(raw.replace("\x00", "\\0"), 200))
def make_time(y, mon, d, h, m, s, us=0):
    if mon not in MONTHS and not isinstance(mon, int): raise Bad("invalid_timestamp")
    try: return dt.datetime(int(y), MONTHS.get(mon, mon), int(d), int(h), int(m), int(s), us)
    except ValueError: raise Bad("invalid_timestamp")
def iso(t): return t.strftime("%Y-%m-%dT%H:%M:%S.") + f"{t.microsecond//1000:03d}Z"
def check_text(line):
    if not line.strip(): raise Bad("blank_line")
    if "\x00" in line or "\ufffd" in line: raise Bad("undecodable_bytes")

# ------------------------------------------------------------------ shared event types
RULES = [(t, re.compile(r)) for t, r in [
 ("auth_failure", r"Failed (?:password|none) for|authentication failure;|more authentication failure|message repeated .*Failed password|Authentication failed"),
 ("auth_success", r"Accepted password"), ("invalid_user", r"[Ii]nvalid user|user unknown"),
 ("auth_limit_exceeded", r"Too many authentication failures|ignoring max retries"),
 ("reverse_dns_mismatch", r"reverse mapping|POSSIBLE BREAK-IN"), ("probe_no_banner", r"Did not receive identification"),
 ("session_open", r"session opened"), ("session_close", r"session closed"),
 ("disconnect", r"[Dd]isconnect|Connection closed|Connection reset"), ("network_connection", r"connection from"),
 ("web_forbidden_index", r"Directory index forbidden"), ("service_error", r"^\[error\]"), ("service_status", r"^\[notice\]")]]
def text_type(m): return next((t for t, r in RULES if r.search(m)), "system_other")
OUTCOME = {"auth_failure":"failure","auth_success":"success","invalid_user":"failure","auth_limit_exceeded":"failure","web_forbidden_index":"failure","service_error":"failure"}

_W = """Sysmon 1 process_create|Sysmon 2 file_time_change|Sysmon 3 network_connection|Sysmon 5 process_end|Sysmon 6 driver_load|Sysmon 7 module_load|Sysmon 8 remote_thread|Sysmon 9 raw_disk_read
Sysmon 10 process_access|Sysmon 11 file_create|Sysmon 12 registry_change|Sysmon 13 registry_change|Sysmon 14 registry_change|Sysmon 15 file_stream|Sysmon 17 named_pipe|Sysmon 18 named_pipe|Sysmon 19 wmi_activity|Sysmon 20 wmi_activity|Sysmon 21 wmi_activity|Sysmon 22 dns_query|Sysmon 23 file_delete
Security 4624 auth_success|Security 4625 auth_failure|Security 4627 auth_success|Security 4634 session_close|Security 4648 explicit_credential_logon|Security 4656 object_access|Security 4658 object_access|Security 4660 object_access|Security 4661 object_access|Security 4662 object_access|Security 4663 object_access|Security 4670 permission_change|Security 4690 object_access
Security 4672 privileged_logon|Security 4673 privileged_service|Security 4674 privileged_service|Security 4703 privilege_change|Security 4688 process_create|Security 4689 process_end|Security 4697 service_install|Security 4698 scheduled_task|Security 4699 scheduled_task|Security 4702 scheduled_task|Security 4768 kerberos_ticket|Security 4769 kerberos_ticket|Security 4770 kerberos_ticket|Security 4776 credential_check
Security 4798 group_enumeration|Security 4799 group_enumeration|Security 5140 share_access|Security 5145 share_access|Security 5154 network_bind|Security 5156 network_connection|Security 5157 network_blocked|Security 5158 network_bind|Security 4946 firewall_change|Security 4947 firewall_change|Security 4948 firewall_change
System 7045 service_install|System 7036 service_status|System 7040 service_status|PowerShell 400 script_engine|PowerShell 403 script_engine|PowerShell 600 script_engine|PowerShell 800 script_activity|PowerShell 4103 script_activity|PowerShell 4104 script_activity|PowerShell 4105 script_activity|PowerShell 4106 script_activity|PowerShell 40961 script_engine|PowerShell 40962 script_engine|PowerShell 53504 script_engine"""
WIN = {(p, int(i)): t for p, i, t in (x.split() for x in _W.replace("\n", "|").split("|"))}
def family(c):
    c = c.lower()
    for k, v in (("sysmon","Sysmon"),("powershell","PowerShell"),("wmi-activity","WMI"),("taskscheduler","TaskScheduler")):
        if k in c: return v
    return {"security":"Security","system":"System"}.get(c, "Other")

# ------------------------------------------------------------------ host identity
def norm_host(h): return h.strip().rstrip(".").lower().split(".")[0]
def host_id(env, h): return f"{env}/{norm_host(h)}"

# ------------------------------------------------------------------ syslog (OpenSSH, Linux) and Apache
SYSLOG = re.compile(r"([A-Z][a-z]{2})\s+(\d{1,2}) (\d{2}):(\d{2}):(\d{2}) (\S+) (.*?)(?:\[(\d+)\])?: (.*)$")
APACHE = re.compile(r"\[([A-Z][a-z]{2}) ([A-Z][a-z]{2}) (\d{2}) (\d{2}):(\d{2}):(\d{2}) (\d{4})\] (\[\w+\] .*)$")
IP4 = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])")
def valid_ip(a): return a if a and all(int(x) < 256 for x in a.split(".")) else ""

def parse_text(source, lines, cfg):
    seen, last_month, year = set(), None, cfg["year"]
    for n, line in enumerate(lines, 1):
        line = line.rstrip("\r\n")
        try:
            check_text(line)
            if source == "apache":
                m = APACHE.match(line)
                if not m: raise Bad("format_mismatch")
                wd, mon, d, h, mi, s, y, msg = m.groups(); t = make_time(y, mon, d, h, mi, s)
                if DAYS[t.weekday()] != wd: raise Bad("weekday_date_conflict")
                host, proc, pid = cfg["host"], "httpd", ""; orig = line[1:line.index("]")]
            else:
                m = SYSLOG.match(line)
                if not m: raise Bad("format_mismatch")
                mon, d, h, mi, s, host, proc, pid, msg = m.groups()
                t = make_time(year, mon, d, h, mi, s)
                if last_month and MONTHS[mon] < last_month - 6: year += 1; t = make_time(year, mon, d, h, mi, s)  # Dec -> Jan
                last_month, orig = MONTHS[mon], line[:15]
        except Bad as e:
            yield None, quarantine(source, source, n, str(e), line); continue
        flags = ["timezone_assumed"] if cfg["tz_basis"] == "assumed" else []
        if cfg["year_basis"] == "placeholder": flags.append("year_placeholder")
        if line in seen: flags.append("identical_line_seen_before")
        seen.add(line)
        rh = re.search(r"rhost=(\S+)", msg); ip = IP4.search(msg); ip = valid_ip(ip[1]) if ip else ""
        port = re.search(r" port (\d+)", msg)
        user = re.search(r"(?:invalid user|Invalid user|password for|session (?:opened|closed) for user|\buser=)\s*(\S+)", msg)
        remote = ip or (rh[1].lower() if rh else ""); et = text_type(msg)
        yield dict(source=source, recording=source, raw_line=n, timestamp_utc=iso(t - dt.timedelta(minutes=cfg["utc_offset_minutes"])),
            time_original=orig, utc_offset_minutes=cfg["utc_offset_minutes"], time_basis="log time with "+cfg["tz_basis"]+" offset",
            time_confidence="low" if cfg["tz_basis"] == "assumed" else "high", host_id=host_id(cfg["environment"], host), host_original=host,
            environment=cfg["environment"], event_type=et, event_code="", channel="syslog" if source != "apache" else "error_log", process=proc, pid=pid or "",
            user=user[1] if user else "", remote_id=f"{'ip' if ip else 'name'}:{remote}" if remote else "", src_ip=ip, src_port=port[1] if port and ip else "",
            dst_ip="", dst_port="", outcome=OUTCOME.get(et, ""), flags=";".join(flags), message=clean(msg)), None

# ------------------------------------------------------------------ Windows JSON recordings
def win_time(v):
    m = re.fullmatch(r"(\d{4})-(\d\d)-(\d\d)[ T](\d\d):(\d\d):(\d\d)(?:\.(\d+))?Z?", str(v or "").strip())
    if not m: raise Bad("missing_timestamp" if not v else "invalid_timestamp")
    return make_time(m[1], int(m[2]), *m.group(3, 4, 5, 6), us=int((m[7] or "0")[:6].ljust(6, "0")))
def field(e, *names):
    """Structured field first, then the 'Name: value' line in the message text."""
    for n in names:
        if str(e.get(n) or "").strip(): return str(e[n]).strip()
    msg = str(e.get("Message") or "")
    for n in names:
        m = re.search(r"(?m)^\s*" + re.escape(n) + r":[ \t]*([^\r\n]+)", msg)
        if m and m[1].strip() not in ("-", ""): return m[1].strip()
    return ""
def local_time(e): return e.get("EventTime") or e.get("TimeCreated")
def sysmon_utc(e):
    if "sysmon" not in str(e.get("Channel")).lower(): return None
    v = field(e, "UtcTime"); return win_time(v) if v else None

def load_windows(rec, lines):
    good, bad = [], []
    for n, l in enumerate(lines, 1):
        try:
            check_text(l)
            try: e = json.loads(l)
            except ValueError: raise Bad("invalid_json")
            if not isinstance(e, dict): raise Bad("invalid_json")
            if not str(e.get("EventID") or "").isdigit(): raise Bad("missing_event_id")
            if not e.get("Hostname"): raise Bad("missing_host")
            if not e.get("Channel"): raise Bad("missing_channel")
            win_time(local_time(e)); sysmon_utc(e); good.append((n, l, e))
        except Bad as x: bad.append(quarantine("windows", rec, n, str(x), l))
    return good, bad
def clock_offset(events):
    """Offset (minutes) that turns the recorded local time into UTC: median of Sysmon's UTC minus local time."""
    diffs = [(sysmon_utc(e) - win_time(local_time(e))).total_seconds()/60 for _, _, e in events if sysmon_utc(e)]
    if not diffs: return None, 0, None
    off = 15*round(statistics.median(diffs)/15)
    return off, len(diffs), sum(abs(d-off) <= 2/60 for d in diffs)/len(diffs)
def environment(events):
    """Lab identity = most common machine/domain SID prefix. Same hostname with another SID is another machine."""
    c = collections.Counter(x for _, l, _ in events for x in re.findall(r"S-1-5-21-\d+-\d+-\d+", l))
    return "sid-" + c.most_common(1)[0][0].split("-")[4] if c else "unknown"

def parse_windows(rec, lines):
    good, bad = load_windows(rec, lines)
    off, pairs, agree = clock_offset(good); env, seen, out = environment(good), set(), []
    for n, l, e in good:
        u, fl = sysmon_utc(e), []
        local = win_time(local_time(e))
        if u: t, basis, conf = u, "Sysmon UtcTime", "high"
        elif off is not None: t, basis, conf = local + dt.timedelta(minutes=off), "recorded time + offset measured from Sysmon", "medium"
        else: bad.append(quarantine("windows", rec, n, "no_utc_reference", l)); continue
        fam, eid = family(e["Channel"]), int(e["EventID"]); et = WIN.get((fam, eid), "other")
        if l in seen: fl.append("identical_line_seen_before")
        seen.add(l)
        if str(e.get("@timestamp") or e.get("TimeCreated") or "").endswith("Z") and off and not e.get("EventTime"): fl.append("false_utc_marker")
        if et == "other": fl.append("event_code_not_mapped")
        g = lambda *k: field(e, *k)
        addr = lambda v: "" if v in ("-", "::1", "127.0.0.1", "0:0:0:0:0:0:0:1") else v.replace("::ffff:", "")
        src = addr(g("SourceIp","SourceAddress","IpAddress","Source Address","Source Network Address","Client Address")); dst = addr(g("DestinationIp","DestAddress","Destination Address"))
        img = g("Image","SourceImage","NewProcessName","New Process Name","ProcessName","Process Name","Application","Application Name")
        msg = next((str(e[k]) for k in ("CommandLine","ScriptBlockText","Message","Payload") if str(e.get(k) or "").strip()), "")
        if not msg: msg = "; ".join(f"{k}={e[k]}" for k in ("TargetObject","TargetImage","ImageLoaded","TargetFilename","PipeName","GrantedAccess") if e.get(k)); fl.append("message_missing_in_source")
        host = e["Hostname"]
        out.append(dict(source="windows", recording=rec, raw_line=n, timestamp_utc=iso(t), time_original=str(local_time(e)), utc_offset_minutes=off if off is not None else "",
            time_basis=basis, time_confidence=conf, host_id=host_id(env, host), host_original=host, environment=env, event_type=et, event_code=str(eid), channel=fam,
            process=re.split(r"[\\/]", img)[-1].lower(), pid=g("ProcessId","SourceProcessId","NewProcessId","New Process ID","ProcessID","Process ID"),
            user=g("User","SubjectUserName","TargetUserName","AccountName","Account Name"), remote_id=f"ip:{src}" if src else "",
            src_ip=src, src_port=g("SourcePort","IpPort","Source Port") if src else "", dst_ip=dst, dst_port=g("DestinationPort","DestPort","Destination Port") if dst else "",
            outcome=OUTCOME.get(et, "success" if et == "auth_success" else ""), flags=";".join(fl), message=clean(msg),
            _initiated=eid == 3 and fam == "Sysmon" and g("Initiated").lower() == "true"))
    clock = dict(recording=rec, environment=env, events=len(good), sysmon_pairs=pairs, offset_minutes=off, pairs_within_2s=agree,
                 false_utc_marker=any("false_utc_marker" in r["flags"] for r in out))
    return out, bad, clock

# ------------------------------------------------------------------ NSL-KDD (no time, no host)
NSL = """duration protocol_type service flag src_bytes dst_bytes land wrong_fragment urgent hot num_failed_logins logged_in num_compromised root_shell su_attempted num_root num_file_creations num_shells
num_access_files num_outbound_cmds is_host_login is_guest_login count srv_count serror_rate srv_serror_rate rerror_rate srv_rerror_rate same_srv_rate diff_srv_rate srv_diff_host_rate dst_host_count dst_host_srv_count
dst_host_same_srv_rate dst_host_diff_srv_rate dst_host_same_src_port_rate dst_host_srv_diff_host_rate dst_host_serror_rate dst_host_srv_serror_rate dst_host_rerror_rate dst_host_srv_rerror_rate attack_type difficulty""".split()
TEXTCOL = {"protocol_type","service","flag","attack_type"}
def parse_nsl(rec, lines):
    for n, line in enumerate(lines, 1):
        line = line.rstrip("\r\n")
        try:
            check_text(line); v = line.split(",")
            if len(v) != 43: raise Bad("wrong_column_count")
            r = dict(zip(NSL, v))
            for k in NSL:
                if k in TEXTCOL: continue
                try: x = float(r[k])
                except ValueError: raise Bad("non_numeric_value")
                if not x >= 0 or x == float("inf"): raise Bad("value_out_of_range")
                if k.endswith("_rate") and x > 1: raise Bad("value_out_of_range")
            if r["protocol_type"] not in ("tcp","udp","icmp"): raise Bad("unknown_protocol")
        except Bad as e: yield None, quarantine("nslkdd", rec, n, str(e), line); continue
        r["flags"] = "su_attempted_not_binary" if r["su_attempted"] == "2" else ""
        yield dict(event_uid=f"nslkdd:{rec}:{n}", recording=rec, raw_line=n, event_type="network_connection", **r), None
