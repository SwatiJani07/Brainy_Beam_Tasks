"""Week 1 - collect public security logs, label events, define incident groups, reserve evaluation groups.

Run:  pip install pandas pyyaml requests
      python week1_pipeline.py            # downloads into ./raw, writes CSVs into ./data
Defensive analysis only: recordings are parsed as text, nothing in them is executed.
"""
import collections, hashlib, io, json, re, zipfile
from pathlib import Path
import pandas as pd, requests, yaml

RAW, OUT = Path("raw"), Path("data")
RAW.mkdir(exist_ok=True); OUT.mkdir(exist_ok=True)
LOGHUB = "https://raw.githubusercontent.com/logpai/loghub/master/"
OTRF = "https://raw.githubusercontent.com/OTRF/Security-Datasets/master/datasets/atomic/"
NSL = "https://raw.githubusercontent.com/defcom17/NSL_KDD/master/"
EVAL_SHARE = 0.30          # share of groups reserved per label
BRUTE_MIN = 10             # failed logins from one source
ENUM_MIN = 3               # distinct invalid usernames from one source

def fetch(url, name):
    p = RAW / name
    if not p.exists():
        r = requests.get(url, timeout=120); r.raise_for_status(); p.write_bytes(r.content)
    return p
def digest(p): return hashlib.sha256(p.read_bytes()).hexdigest()
def h(s): return int(hashlib.sha256(("week1|" + s).encode()).hexdigest(), 16)

# ---------------------------------------------------------------- 1. text logs
IP = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])")
RULES = [  # (event_type, regex) - first match wins
 ("auth_failure", r"Failed (?:password|none) for|authentication failure;|more authentication failure|message repeated .*Failed password|Authentication failed"),
 ("auth_success", r"Accepted password"),
 ("invalid_user", r"[Ii]nvalid user|user unknown"),
 ("auth_limit_exceeded", r"Too many authentication failures|ignoring max retries"),
 ("reverse_dns_mismatch", r"reverse mapping|POSSIBLE BREAK-IN"),
 ("probe_no_banner", r"Did not receive identification"),
 ("session_open", r"session opened"), ("session_close", r"session closed"),
 ("disconnect", r"[Dd]isconnect|Connection closed|Connection reset"),
 ("network_connection", r"connection from"),
 ("web_forbidden_index", r"Directory index forbidden"),
 ("service_error", r"\[error\]|error state"),
 ("service_status", r"\[notice\]"),
]
RULES = [(t, re.compile(r)) for t, r in RULES]
def etype(m): return next((t for t, r in RULES if r.search(m)), "system_other")

def parse_text():
    rows = []
    tpl = pd.read_csv(fetch(LOGHUB+"OpenSSH/OpenSSH_2k.log_structured.csv", "OpenSSH_2k_structured.csv")).set_index("LineId").EventId
    for src, path in (("openssh","OpenSSH/OpenSSH_2k.log"),("linux","Linux/Linux_2k.log"),("apache","Apache/Apache_2k.log")):
        for n, line in enumerate(fetch(LOGHUB+path, path.split("/")[1]).read_text(errors="replace").splitlines(), 1):
            if src == "apache":
                m = re.match(r"\[(\w+ \w+ \d+ [\d:]+ \d+)\] (.*)", line)
                t, host, proc, pid, msg = (m[1] if m else ""), "", "httpd", "", (m[2] if m else line)
            else:
                m = re.match(r"(\w{3}\s+\d+ [\d:]{8}) (\S+) (.*?)(?:\[(\d+)\])?: (.*)", line)
                if m: t, host, proc, pid, msg = m[1], m[2], m[3], m[4] or "", m[5]
                else: t, host, proc, pid, msg = line[:15], "", "", "", line[16:]
            ip = IP.search(re.sub(r"rhost=(\S+)", r" \1 ", msg))
            rh = re.search(r"rhost=(\S+)", msg)
            who = re.search(r"(?:invalid user|Invalid user|password for|user=)\s*(\S+)", msg)
            rep = re.search(r"message repeated (\d+) times", msg)
            rows.append(dict(source=src, line=n, time_raw=t, host=host, process=proc, pid=pid,
              event_id=tpl.get(n, "") if src == "openssh" else "", event_type=etype(msg),
              src=(ip[1] if ip else rh[1] if rh else ""), user=who[1] if who else "",
              repeat=int(rep[1]) if rep else 1, message=msg))
    d = pd.DataFrame(rows)
    # correlate lines without an address to the address seen in the same sshd process
    for s in ("openssh", "linux"):
        q = d[(d.source == s) & (d.src != "") & (d.pid != "")]
        one = q.groupby(["process","pid"]).src.agg(lambda x: x.iloc[0] if x.nunique() == 1 else "")
        miss = (d.source == s) & (d.src == "") & (d.pid != "") & d.process.str.startswith("sshd")
        d.loc[miss, "src"] = [one.get((a, b), "") for a, b in zip(d[miss].process, d[miss].pid)]
    return d

def label_text(d):
    inc = []
    for (s, a), g in d[d.src != ""].groupby(["source","src"]):
        # one attempt is logged twice by OpenSSH (PAM + sshd): count only the sshd line there
        f = g[g.message.str.contains("Failed password") if s == "openssh" else g.event_type.eq("auth_failure")]
        fails = int(f.repeat.sum()); bad = g[g.message.str.contains("nvalid user")].user.replace("", None).nunique()
        ok = int(g.event_type.eq("auth_success").sum())
        lab = ("credential_brute_force" if fails >= BRUTE_MIN else "username_enumeration" if bad >= ENUM_MIN
               else "successful_login" if ok and not fails else "web_probe" if g.event_type.eq("web_forbidden_index").any()
               else "low_volume_auth_failure" if fails or bad else "connection_only")
        net = ".".join(a.split(".")[:3]) + ".0/24" if IP.fullmatch(a) else a
        inc.append(dict(incident_id=f"{s}:{a}", source=s, src=a, group_id="net:"+net, label=lab, events=len(g),
              failed_logins=fails, invalid_usernames=bad, successful_logins=ok,
              first_seen=g.time_raw.iloc[0], last_seen=g.time_raw.iloc[-1], first_line=int(g.line.min()), last_line=int(g.line.max())))
    return pd.DataFrame(inc)

def reserve(inc):
    """Whole groups go to one side. Stratified on each group's most serious label; order fixed by SHA-256."""
    rank = ["credential_brute_force","username_enumeration","web_probe","successful_login","low_volume_auth_failure","connection_only"]
    top = inc.assign(r=inc.label.map(rank.index)).groupby("group_id").r.min()
    ev = set()
    for r, g in top.groupby(top):
        ids = sorted(g.index, key=h); k = round(len(ids)*EVAL_SHARE)
        ev |= set(ids[:k])
    return ev

# ---------------------------------------------------------------- 2. recorded Windows incidents
# name: (path, metadata id, evidence regex, evidence event IDs, split group)
WIN = {
 "lsass_dump_comsvcs": ("credential_access/host/psh_lsass_memory_dump_comsvcs","SDWIN-201018195009",r"comsvcs",(1,4688,4104,4103,800,10,11),"win:os_credential_dumping"),
 "mimikatz_logonpasswords": ("credential_access/host/empire_mimikatz_logonpasswords","SDWIN-190518202151",r"(?s)SourceImage:[^\r\n]*powershell\.exe.*TargetImage:[^\r\n]*lsass\.exe",(10,),"win:os_credential_dumping"),
 "sam_copy_esentutl": ("credential_access/host/cmd_sam_copy_esentutl","SDWIN-201019002900",r"esentutl.*(?:SAM|vss)",(1,4688,11),"win:os_credential_dumping"),
 "rubeus_asktgt_ptt": ("credential_access/host/empire_shell_rubeus_asktgt_ptt","SDWIN-190319145126",r"rubeus|asktgt",(1,4688,4104,4103,800),"win:empire_2020-09-21"),
 "net_local_users": ("discovery/host/empire_shell_net_local_users","SDWIN-190319020729",r"net1?(?:\.exe)?\"?\s+user",(1,4688,4104,4103,800),"win:empire_2020-09-21"),
 "seatbelt_group_user": ("discovery/host/cmd_seatbelt_group_user","SDWIN-201102163918",r"Seatbelt",(1,4688,4673),"win:seatbelt"),
 "bitsadmin_download": ("defense_evasion/host/cmd_bitsadmin_download_psh_script","SDWIN-201023023651",r"bitsadmin.*transfer",(1,4688),"win:bitsadmin"),
 "mshta_vbscript": ("defense_evasion/host/cmd_mshta_vbscript_execute_psh","SDWIN-201022025808",r"mshta.*vbscript",(1,4688),"win:mshta"),
 "netsh_open_ports": ("defense_evasion/host/cmd_netsh_fw_mod_open_ports","SDWIN-201021001911",r"netsh.*firewall",(1,4688),"win:netsh"),
 "remote_schtask_create": ("lateral_movement/host/schtask_create","SDWIN-201219070027",r"schtasks|A scheduled task was",(1,4688,4698,4702),"win:schtask"),
 "smb_file_copy": ("lateral_movement/host/covenant_copy_smb_CreateRequest","SDWIN-200806015757",r"C\$|ADMIN\$",(5140,5145),"win:smb_copy"),
 "psexec_service": ("lateral_movement/host/empire_psexec_dcerpc_tcp_svcctl","SDWIN-190518210652",r"service was installed|A service was|Windows\\\\System32\\\\services\.exe.*(?:cmd|powershell)",(7045,4697,1,4688),"win:psexec"),
}
WIN_EVAL = {"win:empire_2020-09-21", "win:smb_copy", "win:mshta"}
ETYPES = {(p, i): t for p, i, t in [
 ("Sysmon",1,"process_create"),("Sysmon",3,"network_connection"),("Sysmon",5,"process_end"),("Sysmon",7,"module_load"),("Sysmon",8,"remote_thread"),
 ("Sysmon",9,"raw_disk_read"),("Sysmon",10,"process_access"),("Sysmon",11,"file_create"),("Sysmon",12,"registry_change"),("Sysmon",13,"registry_change"),
 ("Sysmon",17,"named_pipe"),("Sysmon",18,"named_pipe"),("Sysmon",22,"dns_query"),("Sysmon",23,"file_delete"),
 ("Security",4624,"auth_success"),("Security",4625,"auth_failure"),("Security",4634,"session_close"),("Security",4648,"explicit_credential_logon"),
 ("Security",4656,"object_access"),("Security",4658,"object_access"),("Security",4663,"object_access"),("Security",4690,"object_access"),
 ("Security",4672,"privileged_logon"),("Security",4673,"privileged_service"),("Security",4688,"process_create"),("Security",4689,"process_end"),
 ("Security",4697,"service_install"),("Security",4698,"scheduled_task"),("Security",4702,"scheduled_task"),("Security",4768,"kerberos_ticket"),("Security",4769,"kerberos_ticket"),
 ("Security",4799,"group_enumeration"),("Security",5140,"share_access"),("Security",5145,"share_access"),("Security",5156,"network_connection"),("Security",5158,"network_bind"),
 ("System",7045,"service_install"),("PowerShell",800,"script_activity"),("PowerShell",4103,"script_activity"),("PowerShell",4104,"script_activity")]}
def family(c):
    c = (c or "").lower()
    return "Sysmon" if "sysmon" in c else "PowerShell" if "powershell" in c else "Security" if c == "security" else "System" if c == "system" else "Other"

def tidy(e):
    t = next((str(e[k]) for k in ("CommandLine","ScriptBlockText","Message","Payload") if str(e.get(k) or "").strip()), "")
    t = re.sub(r"(?i)(-enc\w*\s+)\S+", r"\1[encoded text removed]", re.sub(r"(?i)(/rc4:)\S+", r"\1[hash removed]", t))
    return re.sub(r"\s+", " ", t).strip()[:300]

def windows():
    inc, ev = [], []
    for name, (path, meta, rx, ids, grp) in WIN.items():
        m = yaml.safe_load(fetch(OTRF+f"_metadata/{meta}.yaml", meta+".yaml").read_text())
        z = zipfile.ZipFile(fetch(OTRF+f"windows/{path}.zip", name+".zip"))
        rx, rows = re.compile(rx, re.I), []
        for member in z.namelist():
            for n, l in enumerate(io.TextIOWrapper(z.open(member), errors="replace"), 1):
                if not l.strip(): continue
                try: e = json.loads(l)
                except ValueError: rows.append(None); continue
                fam, eid = family(e.get("Channel")), e.get("EventID")
                text = " ".join(str(e.get(k) or "") for k in ("CommandLine","ScriptBlockText","Payload","Message"))
                hit = eid in ids and bool(rx.search(text))
                rows.append(dict(source="windows_otrf", incident_id="win:"+name, line=n, time_raw=str(e.get("@timestamp") or e.get("EventTime") or e.get("TimeCreated") or ""),
                    host=e.get("Hostname") or "", channel=fam, event_id=eid, event_type=ETYPES.get((fam, eid), "other"),
                    label="technique_evidence" if hit else "unlabelled_context", group_id=grp,
                    split="evaluation" if grp in WIN_EVAL else "development",
                    evidence=tidy(e) if hit else ""))
        bad = rows.count(None); rows = [r for r in rows if r]; ev += rows
        am = m["attack_mappings"]
        inc.append(dict(incident_id="win:"+name, title=m["title"], dataset_id=meta,
            technique=", ".join(str(a["technique"])+("."+str(a["sub-technique"]) if a.get("sub-technique") else "") for a in am),
            tactics=", ".join(sorted({t for a in am for t in a["tactics"]})), events=len(rows), unparsed_lines=bad,
            evidence_events=sum(r["label"]=="technique_evidence" for r in rows), hosts=len({r["host"] for r in rows}),
            first_seen=min(r["time_raw"] for r in rows), last_seen=max(r["time_raw"] for r in rows), group_id=grp, split=rows[0]["split"]))
    return pd.DataFrame(inc), pd.DataFrame(ev)

# ---------------------------------------------------------------- 3. NSL-KDD network records
CAT = {c: k for k, v in {
 "dos":"neptune smurf back teardrop pod land apache2 processtable mailbomb udpstorm worm",
 "probe":"satan ipsweep portsweep nmap mscan saint",
 "r2l":"warezclient guess_passwd warezmaster imap ftp_write multihop phf spy snmpguess snmpgetattack httptunnel named sendmail xlock xsnoop",
 "u2r":"buffer_overflow rootkit loadmodule perl ps xterm sqlattack","normal":"normal"}.items() for c in v.split()}
def nsl():
    a, b = (pd.read_csv(fetch(NSL+f"KDD{x}%2B.txt", f"KDD{x}+.txt"), header=None) for x in ("Train","Test"))
    seen = set(map(tuple, a.iloc[:, :41].values)); dup = [tuple(r) in seen for r in b.iloc[:, :41].values]
    t = pd.DataFrame({"development_records": a[41].value_counts(), "evaluation_records": b[41].value_counts(),
                      "evaluation_overlap": b[41][dup].value_counts()}).fillna(0).astype(int)
    t.insert(0, "category", t.index.map(CAT)); t["unseen_in_development"] = t.development_records.eq(0)
    t["evaluation_clean"] = t.evaluation_records - t.evaluation_overlap
    pd.Series([i+1 for i, x in enumerate(dup) if x], name="KDDTest_line_to_drop").to_csv(OUT/"nslkdd_overlap_lines.csv", index=False)
    assert t.category.notna().all()
    return t.rename_axis("attack_type").reset_index().sort_values(["category","attack_type"])

if __name__ == "__main__":
    d = parse_text(); inc = label_text(d); ev = reserve(inc)
    inc["split"] = inc.group_id.map(lambda g: "evaluation" if g in ev else "development")
    d["incident_id"] = [f"{s}:{a}" if a else "" for s, a in zip(d.source, d.src)]
    d = d.merge(inc[["incident_id","label","group_id","split"]], on="incident_id", how="left")
    bg = d.label.isna()
    day = d.time_raw.str.extract(r"(\w{3}\s+\d+)")[0]
    d.loc[bg, "label"] = "background"
    d.loc[bg, "group_id"] = "bg:" + d.source[bg] + ":" + day[bg].fillna("").str.replace(r"\s+", " ", regex=True)
    be = set()
    for s, g in d[bg].groupby("source"):
        ids = sorted(g.group_id.unique(), key=h); be |= set(ids[:round(len(ids)*EVAL_SHARE)])
    d.loc[bg, "split"] = d.group_id[bg].map(lambda g: "evaluation" if g in be else "development")
    wi, we = windows(); k = nsl()
    # ---- checks
    allg = pd.concat([d[["group_id","split"]], we[["group_id","split"]]]).drop_duplicates()
    assert allg.group_id.is_unique, "a group is on both sides"
    assert len(d) == 6000 and d.split.notna().all() and wi.evidence_events.gt(0).all()
    d.to_csv(OUT/"events_text_logs.csv", index=False); we.to_csv(OUT/"events_windows.csv", index=False)
    inc.to_csv(OUT/"incidents_text_logs.csv", index=False); wi.to_csv(OUT/"incidents_windows.csv", index=False)
    k.to_csv(OUT/"nslkdd_labels.csv", index=False); allg.sort_values("group_id").to_csv(OUT/"split_manifest.csv", index=False)
    pd.DataFrame([(p.name, p.stat().st_size, digest(p)) for p in sorted(RAW.iterdir())], columns=["file","bytes","sha256"]).to_csv(OUT/"raw_file_hashes.csv", index=False)
    pd.set_option("display.width", 250, "display.max_columns", 30, "display.max_colwidth", 60)
    print(d.groupby(["source","event_type"]).size().to_string()); print(pd.crosstab([inc.source, inc.label], inc.split)); print(pd.crosstab([d.source,d.label], d.split))
    print(inc.sort_values("failed_logins", ascending=False).head(12).drop(columns=["incident_id","first_line","last_line"]))
    print(wi.drop(columns=["title"])); print(k.to_string())
    for i, g in we[we.label == "technique_evidence"].groupby("incident_id"):
        print("##", i, g.groupby(["channel","event_id"]).size().to_dict()); print(g[["line","time_raw","evidence"]].drop_duplicates("evidence").head(4).to_string(header=False, max_colwidth=230))
    print("checks passed")
