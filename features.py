"""Week 3 - rolling counts, inter-event intervals and fixed-window aggregates.

Rules that keep the features honest
  * A sequence is one host inside one recording. Windows never cross hosts or recordings.
  * Windows look backwards only: (t - w, t], including the current event. Events are ordered by time, then line number.
  * Repeated identical events are kept (see the notebook audit); is_repeat lets a model test the alternative.
  * The first event of a sequence has no interval: it stays empty, never 0.
"""
import re, sqlite3
import numpy as np, pandas as pd
WINDOWS = {"10s": 10, "60s": 60, "300s": 300, "900s": 900, "3600s": 3600}

def load(db="data/normalized_events.db"):
    with sqlite3.connect(db) as c: d = pd.read_sql("SELECT * FROM events", c)
    return prepare(d)
def prepare(d):
    d = d.copy(); d["ms"] = pd.to_datetime(d.timestamp_utc, errors="coerce", utc=True).map(lambda t: np.nan if pd.isna(t) else t.value // 10**6)
    if d.ms.isna().any(): raise ValueError(f"{int(d.ms.isna().sum())} events have no timestamp: quarantine them first")
    d["ms"] = d.ms.astype("int64"); d["sequence"] = d.host_id + "|" + d.recording
    # login attempts: OpenSSH logs each one twice (PAM + sshd), so only sshd's line counts; 'repeated N times' counts N
    fail = np.where(d.source.eq("openssh"), d.message.str.contains("Failed password"), d.event_type.eq("auth_failure"))
    rep = d.message.str.extract(r"message repeated (\d+) times")[0].fillna(1).astype(int)
    d["failed_attempts"] = np.where(fail, rep, 0); d["is_repeat"] = d["flags"].str.contains("identical_line").astype(int)
    return d.sort_values(["sequence", "ms", "raw_line"], kind="stable").reset_index(drop=True)

def rolling(ms, w, weight=None, cat=None):
    """Trailing count, weighted sum or distinct count for one ordered sequence."""
    ms = np.asarray(ms); lo = np.searchsorted(ms, ms - w*1000, side="right"); i = np.arange(len(ms))
    if cat is not None:
        out, n, a = np.zeros(len(ms), int), {}, 0
        for k in i:
            if cat[k] != "": n[cat[k]] = n.get(cat[k], 0) + 1
            while a < lo[k]:
                if cat[a] != "":
                    n[cat[a]] -= 1
                    if not n[cat[a]]: del n[cat[a]]
                a += 1
            out[k] = len(n)
        return out
    c = np.concatenate([[0], np.cumsum(np.ones(len(ms), int) if weight is None else np.asarray(weight))])
    return c[i+1] - c[lo]

def build(d, windows=WINDOWS):
    f = d[["event_uid","source","recording","host_id","sequence","remote_id","timestamp_utc","time_confidence","event_type","label","split","is_repeat","failed_attempts","ms"]].copy()
    first = d.groupby("sequence").ms.transform("min"); new = {}
    for n, w in windows.items(): new[f"full_history_{n}"] = (d.ms - first >= w*1000).astype(int)
    def fill(col, idx, val, default=0, typ=int): new.setdefault(col, np.full(len(d), default, dtype=typ))[idx] = val
    for idx in d.groupby("sequence").indices.values():
        g = d.iloc[idx]; ms = g.ms.values
        fill("host_gap_s", idx[1:], np.diff(ms)/1000, np.nan, float)
        for n, w in windows.items():
            fill(f"host_events_{n}", idx, rolling(ms, w)); fill(f"host_failed_logins_{n}", idx, rolling(ms, w, g.failed_attempts.values))
            fill(f"host_repeats_{n}", idx, rolling(ms, w, g.is_repeat.values))
            fill(f"host_event_types_{n}", idx, rolling(ms, w, cat=g.event_type.values)); fill(f"host_remotes_{n}", idx, rolling(ms, w, cat=g.remote_id.values))
    for idx in d.groupby(["sequence","event_type"]).indices.values(): fill("same_type_gap_s", idx[1:], np.diff(d.ms.values[idx])/1000, np.nan, float)
    r = d[d.remote_id.ne("")]
    for idx in r.groupby(["sequence","remote_id"]).indices.values():
        g = r.iloc[idx]; idx = g.index.values; ms = g.ms.values
        fill("remote_gap_s", idx[1:], np.diff(ms)/1000, np.nan, float)
        for n, w in windows.items():
            fill(f"remote_events_{n}", idx, rolling(ms, w)); fill(f"remote_failed_logins_{n}", idx, rolling(ms, w, g.failed_attempts.values)); fill(f"remote_users_{n}", idx, rolling(ms, w, cat=g.user.values))
    f = pd.concat([f, pd.DataFrame(new, index=f.index)], axis=1)
    f["host_burst_ratio"] = (f.host_events_10s/10) / (f.host_events_300s/300)   # 1 = steady over 5 min, 30 = all activity in last 10 s
    return f
def aggregates(d, windows=("60s","300s","3600s")):
    """Fixed (tumbling) windows aligned to the clock. Empty windows are reported as a count, not as rows."""
    out = []
    for n in windows:
        w = WINDOWS[n]*1000; g = d.assign(window=d.ms//w).groupby(["sequence","window"])
        a = g.agg(events=("ms","size"), event_types=("event_type","nunique"), failed_logins=("failed_attempts","sum"), repeats=("is_repeat","sum"),
                  remotes=("remote_id", lambda v: v[v != ""].nunique()), first_ms=("ms","min"), last_ms=("ms","max")).reset_index()
        a["empty_windows_before"] = a.groupby("sequence").window.diff().sub(1).fillna(0).astype(int)
        a["mean_gap_s"] = ((a.last_ms-a.first_ms)/1000/(a.events-1)).where(a.events > 1)
        a.insert(0, "size", n); a["window_start_utc"] = pd.to_datetime(a.window*w, unit="ms").dt.strftime("%Y-%m-%dT%H:%M:%SZ"); out.append(a.drop(columns=["window","first_ms","last_ms"]))
    return pd.concat(out, ignore_index=True)
def brute_force_count(d, k, w, by="sequence"):
    """Slow reference used only for checking: scan every event for one row."""
    x = d.iloc[k]; g = d[(d[by] == x[by]) & (d.sequence == x.sequence)]
    past = (g.ms > x.ms - w*1000) & ((g.ms < x.ms) | ((g.ms == x.ms) & (g.raw_line <= x.raw_line)))
    return g[past]
