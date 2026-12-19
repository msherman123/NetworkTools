"""SQLite storage for devices, owned scope, jobs and their output."""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any, Callable, Iterable

SCHEMA = """
CREATE TABLE IF NOT EXISTS devices (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    key TEXT NOT NULL UNIQUE,
    name TEXT,
    kind TEXT,
    vendor TEXT,
    ip TEXT,
    mac TEXT,
    hostname TEXT,
    bt_address TEXT,
    bssid TEXT,
    mediums TEXT NOT NULL DEFAULT '[]',
    rssi INTEGER,
    extra TEXT NOT NULL DEFAULT '{}',
    owned INTEGER NOT NULL DEFAULT 0,
    notes TEXT NOT NULL DEFAULT '',
    first_seen REAL NOT NULL,
    last_seen REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS owned_networks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    kind TEXT NOT NULL CHECK (kind IN ('subnet', 'ssid')),
    value TEXT NOT NULL,
    label TEXT NOT NULL DEFAULT '',
    created REAL NOT NULL,
    UNIQUE (kind, value)
);
CREATE TABLE IF NOT EXISTS jobs (
    id TEXT PRIMARY KEY,
    tool TEXT NOT NULL,
    params TEXT NOT NULL,
    status TEXT NOT NULL,
    started REAL NOT NULL,
    finished REAL,
    command TEXT NOT NULL DEFAULT '',
    summary TEXT NOT NULL DEFAULT '',
    error TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS job_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    job_id TEXT NOT NULL REFERENCES jobs(id) ON DELETE CASCADE,
    ts REAL NOT NULL,
    kind TEXT NOT NULL,
    data TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_job_events_job ON job_events(job_id, id);
CREATE TABLE IF NOT EXISTS host_snapshots (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ip TEXT NOT NULL,
    created REAL NOT NULL,
    data TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_host_snapshots_ip ON host_snapshots(ip, created);
CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ip TEXT NOT NULL,
    host TEXT NOT NULL DEFAULT '',
    fid TEXT NOT NULL,
    source TEXT NOT NULL DEFAULT 'investigate',
    severity TEXT NOT NULL,
    area TEXT NOT NULL DEFAULT '',
    title TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT '',
    port INTEGER,
    evidence TEXT NOT NULL DEFAULT '{}',
    why TEXT NOT NULL DEFAULT '',
    fix TEXT NOT NULL DEFAULT '',
    job_id TEXT,
    first_seen REAL NOT NULL,
    last_seen REAL NOT NULL,
    resolved REAL,
    reviewed REAL,
    UNIQUE (ip, source, fid)
);
CREATE INDEX IF NOT EXISTS idx_findings_open ON findings(resolved, severity, last_seen);
CREATE TABLE IF NOT EXISTS monitor_targets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL DEFAULT '',
    host TEXT NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('ping', 'tcp', 'http', 'cert')),
    port INTEGER,
    interval_s INTEGER NOT NULL DEFAULT 30,
    fail_after INTEGER NOT NULL DEFAULT 3,
    enabled INTEGER NOT NULL DEFAULT 1,
    created REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS monitor_samples (
    target_id INTEGER NOT NULL REFERENCES monitor_targets(id) ON DELETE CASCADE,
    ts REAL NOT NULL,
    ok INTEGER NOT NULL,
    latency_ms REAL
);
CREATE INDEX IF NOT EXISTS idx_monitor_samples ON monitor_samples(target_id, ts);
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    source TEXT NOT NULL,
    level TEXT NOT NULL DEFAULT 'warn',
    title TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT '',
    key TEXT NOT NULL DEFAULT '',
    data TEXT NOT NULL DEFAULT '{}',
    seen INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_alerts_ts ON alerts(ts);
CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
"""

DEVICE_FIELDS = ("name", "kind", "vendor", "ip", "mac", "hostname", "bt_address", "bssid", "rssi")


# devices first seen this long after the very first one are 'new'; earlier ones are the starting baseline
BASELINE_WINDOW = 15 * 60


class Database:
    def __init__(self, path: Path | str):
        self.path = str(path)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(self.path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA foreign_keys = ON")
        self._conn.execute("PRAGMA journal_mode = WAL")
        self._conn.executescript(SCHEMA)
        self._conn.commit()
        self._migrate()

    def _migrate(self) -> None:
        """Bring databases made by older versions up to date."""
        row = self._conn.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name='monitor_targets'").fetchone()
        if row and "'http'" not in (row["sql"] or ""):
            # Monitor gained web-page and certificate checks: widen the kind CHECK (SQLite needs a table rebuild)
            new_sql = row["sql"].replace("CHECK (kind IN ('ping', 'tcp'))", "CHECK (kind IN ('ping', 'tcp', 'http', 'cert'))")
            new_sql = new_sql.replace("CREATE TABLE monitor_targets", "CREATE TABLE monitor_targets_new", 1)
            self._conn.execute("PRAGMA foreign_keys = OFF")
            try:
                with self._conn:
                    self._conn.execute(new_sql)
                    self._conn.execute("INSERT INTO monitor_targets_new SELECT * FROM monitor_targets")
                    self._conn.execute("DROP TABLE monitor_targets")
                    self._conn.execute("ALTER TABLE monitor_targets_new RENAME TO monitor_targets")
            finally:
                self._conn.execute("PRAGMA foreign_keys = ON")

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def execute(self, sql: str, args: Iterable[Any] = ()) -> sqlite3.Cursor:
        with self._lock:
            cur = self._conn.execute(sql, tuple(args))
            self._conn.commit()
            return cur

    def query(self, sql: str, args: Iterable[Any] = ()) -> list[dict[str, Any]]:
        with self._lock:
            return [dict(r) for r in self._conn.execute(sql, tuple(args)).fetchall()]

    # ---- devices -------------------------------------------------------
    @staticmethod
    def device_key(d: dict[str, Any]) -> str:
        for field in ("mac", "bt_address", "bssid"):
            if d.get(field):
                return f"{field}:{str(d[field]).lower()}"
        if d.get("ip"):
            return f"ip:{d['ip']}"
        raise ValueError("a device needs a mac, bt_address, bssid or ip")

    def upsert_device(self, d: dict[str, Any], medium: str) -> dict[str, Any]:
        """Insert or merge a discovered device. Returns the stored row."""
        now = time.time()
        key = self.device_key(d)
        with self._lock:
            row = self._conn.execute("SELECT * FROM devices WHERE key = ?", (key,)).fetchone()
            if row is None and d.get("ip") and not key.startswith("ip:"):
                # a device first seen by IP only, now seen with its MAC: merge into it
                row = self._conn.execute("SELECT * FROM devices WHERE key = ?", (f"ip:{d['ip']}",)).fetchone()
                if row is not None:
                    self._conn.execute("UPDATE devices SET key = ? WHERE id = ?", (key, row["id"]))
            if row is None and key.startswith("ip:"):
                # seen by IP only (mDNS, SSDP, a port scan), but already known with its MAC: use that record
                row = self._conn.execute("SELECT * FROM devices WHERE ip = ? AND key LIKE 'mac:%' ORDER BY last_seen DESC",
                                         (d["ip"],)).fetchone()
            if row is None:
                mediums = [medium]
                extra = d.get("extra") or {}
                cur = self._conn.execute(
                    "INSERT INTO devices (key, name, kind, vendor, ip, mac, hostname, bt_address, bssid, mediums, rssi, extra,"
                    " first_seen, last_seen) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (key, d.get("name"), d.get("kind"), d.get("vendor"), d.get("ip"), d.get("mac"), d.get("hostname"),
                     d.get("bt_address"), d.get("bssid"), json.dumps(mediums), d.get("rssi"), json.dumps(extra), now, now),
                )
                device_id = cur.lastrowid
            else:
                device_id = row["id"]
                mediums = json.loads(row["mediums"])
                if medium not in mediums:
                    mediums.append(medium)
                extra = json.loads(row["extra"])
                extra.update(d.get("extra") or {})
                sets = {f: d[f] for f in DEVICE_FIELDS if d.get(f) not in (None, "")}
                if row["name"]:
                    sets.pop("name", None)  # keep the first name found, or the one the user gave it
                sets.update(mediums=json.dumps(mediums), extra=json.dumps(extra), last_seen=now)
                cols = ", ".join(f"{k} = ?" for k in sets)
                self._conn.execute(f"UPDATE devices SET {cols} WHERE id = ?", (*sets.values(), device_id))
            self._conn.commit()
        return self.get_device(device_id)  # type: ignore[return-value]

    def merge_duplicates(self) -> int:
        """Fold IP-only records into the MAC-keyed record with the same IP (left by older versions). Returns merges."""
        merged = 0
        with self._lock:
            for dup in self._conn.execute("SELECT * FROM devices WHERE key LIKE 'ip:%'").fetchall():
                main = self._conn.execute("SELECT * FROM devices WHERE ip = ? AND key LIKE 'mac:%' ORDER BY last_seen DESC",
                                          (dup["ip"],)).fetchone()
                if main is None:
                    continue
                mediums = json.loads(main["mediums"])
                mediums += [m for m in json.loads(dup["mediums"]) if m not in mediums]
                extra = {**json.loads(dup["extra"]), **json.loads(main["extra"])}
                self._conn.execute(
                    "UPDATE devices SET mediums = ?, extra = ?, name = COALESCE(name, ?), hostname = COALESCE(hostname, ?),"
                    " owned = MAX(owned, ?), first_seen = MIN(first_seen, ?), last_seen = MAX(last_seen, ?) WHERE id = ?",
                    (json.dumps(mediums), json.dumps(extra), dup["name"], dup["hostname"], dup["owned"],
                     dup["first_seen"], dup["last_seen"], main["id"]))
                self._conn.execute("DELETE FROM devices WHERE id = ?", (dup["id"],))
                merged += 1
            self._conn.commit()
        return merged

    def backfill_vendors(self, lookup) -> int:
        """Fill in missing vendors from MAC or BSSID once the vendor list is available. Returns the count."""
        n = 0
        with self._lock:
            for r in self._conn.execute("SELECT id, mac, bssid FROM devices WHERE vendor IS NULL OR vendor = ''").fetchall():
                vendor = lookup(r["mac"] or r["bssid"] or "")
                if vendor:
                    self._conn.execute("UPDATE devices SET vendor = ? WHERE id = ?", (vendor, r["id"]))
                    n += 1
            self._conn.commit()
        return n

    @staticmethod
    def _device_row(r: dict[str, Any]) -> dict[str, Any]:
        r["mediums"] = json.loads(r["mediums"])
        r["extra"] = json.loads(r["extra"])
        r["owned"] = bool(r["owned"])
        return r

    def get_device(self, device_id: int) -> dict[str, Any] | None:
        rows = self.query("SELECT * FROM devices WHERE id = ?", (device_id,))
        return self._device_row(rows[0]) if rows else None

    def list_devices(self) -> list[dict[str, Any]]:
        """Every device, without this PC's own loopback address (a scan of 127.0.0.1 is not a device on the network).
        is_new marks devices that joined in the last hour, but not the ones found by the very first discovery:
        those are the baseline, so a first scan does not flag everything as new."""
        rows = [self._device_row(r) for r in self.query(
            "SELECT * FROM devices WHERE NOT (key LIKE 'ip:%' AND (ip LIKE '127.%' OR ip = '::1')) ORDER BY owned DESC, last_seen DESC")]
        if rows:
            baseline = min(r["first_seen"] for r in rows) + BASELINE_WINDOW
            hour_ago = time.time() - 3600
            for r in rows:
                r["is_new"] = (not r["owned"]) and r["first_seen"] > hour_ago and r["first_seen"] > baseline
        return rows

    def update_device(self, device_id: int, owned: bool | None = None, name: str | None = None,
                      notes: str | None = None) -> dict[str, Any] | None:
        sets: dict[str, Any] = {}
        if owned is not None:
            sets["owned"] = int(owned)
        if name is not None:
            sets["name"] = name
        if notes is not None:
            sets["notes"] = notes
        if sets:
            cols = ", ".join(f"{k} = ?" for k in sets)
            self.execute(f"UPDATE devices SET {cols} WHERE id = ?", (*sets.values(), device_id))
        return self.get_device(device_id)

    def delete_device(self, device_id: int) -> None:
        self.execute("DELETE FROM devices WHERE id = ?", (device_id,))

    # ---- owned networks -----------------------------------------------
    def list_networks(self) -> list[dict[str, Any]]:
        return self.query("SELECT * FROM owned_networks ORDER BY kind, value")

    def add_network(self, kind: str, value: str, label: str = "") -> dict[str, Any]:
        self.execute("INSERT OR IGNORE INTO owned_networks (kind, value, label, created) VALUES (?,?,?,?)",
                     (kind, value, label, time.time()))
        return self.query("SELECT * FROM owned_networks WHERE kind = ? AND value = ?", (kind, value))[0]

    def delete_network(self, network_id: int) -> None:
        self.execute("DELETE FROM owned_networks WHERE id = ?", (network_id,))

    # ---- jobs ----------------------------------------------------------
    def create_job(self, job_id: str, tool: str, params: dict[str, Any]) -> None:
        self.execute("INSERT INTO jobs (id, tool, params, status, started) VALUES (?,?,?,?,?)",
                     (job_id, tool, json.dumps(params), "running", time.time()))

    def finish_job(self, job_id: str, status: str, summary: str = "", error: str = "") -> None:
        self.execute("UPDATE jobs SET status = ?, finished = ?, summary = ?, error = ? WHERE id = ?",
                     (status, time.time(), summary, error, job_id))

    def close_orphan_jobs(self) -> int:
        """Runs still saved as running from an earlier engine (closed, restarted or crashed mid-run) can never finish.
        Mark them failed so nothing shows them as running forever. Call once at startup. Returns how many."""
        cur = self.execute("UPDATE jobs SET status = 'failed', finished = COALESCE(finished, ?), error = ? "
                           "WHERE status = 'running'",
                           (time.time(), "NetworkTools closed before this run finished."))
        return cur.rowcount

    def set_job_command(self, job_id: str, command: str) -> None:
        self.execute("UPDATE jobs SET command = ? WHERE id = ?", (command, job_id))

    def dedupe_jobs(self, job_id: str, tool: str, params: dict[str, Any]) -> int:
        """Remove older finished runs of the same tool with the same inputs, keeping this one. Returns how many went."""
        with self._lock:
            old = self._conn.execute(
                "SELECT id FROM jobs WHERE tool = ? AND params = ? AND id != ? AND status != 'running'",
                (tool, json.dumps(params), job_id)).fetchall()
            ids = [r["id"] for r in old]
            for jid in ids:
                self._conn.execute("DELETE FROM job_events WHERE job_id = ?", (jid,))
                self._conn.execute("DELETE FROM jobs WHERE id = ?", (jid,))
            self._conn.commit()
        return len(ids)

    def delete_job(self, job_id: str) -> None:
        with self._lock:
            self._conn.execute("DELETE FROM job_events WHERE job_id = ?", (job_id,))
            self._conn.execute("DELETE FROM jobs WHERE id = ?", (job_id,))
            self._conn.commit()

    # ---- settings -------------------------------------------------------
    def get_setting(self, key: str, default: Any = None) -> Any:
        rows = self.query("SELECT value FROM settings WHERE key = ?", (key,))
        return json.loads(rows[0]["value"]) if rows else default

    def set_setting(self, key: str, value: Any) -> None:
        self.execute("INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                     (key, json.dumps(value)))

    # ---- monitor targets and history -------------------------------------
    def list_targets(self) -> list[dict[str, Any]]:
        rows = self.query("SELECT * FROM monitor_targets ORDER BY id")
        for r in rows:
            r["enabled"] = bool(r["enabled"])
        return rows

    def get_target(self, target_id: int) -> dict[str, Any] | None:
        rows = [r for r in self.list_targets() if r["id"] == target_id]
        return rows[0] if rows else None

    def add_target(self, t: dict[str, Any]) -> dict[str, Any]:
        cur = self.execute("INSERT INTO monitor_targets (name, host, kind, port, interval_s, fail_after, enabled, created) "
                           "VALUES (?,?,?,?,?,?,?,?)", (t.get("name", ""), t["host"], t["kind"], t.get("port"),
                                                       t.get("interval_s", 30), t.get("fail_after", 3), 1, time.time()))
        return self.get_target(int(cur.lastrowid))  # type: ignore[return-value]

    def update_target(self, target_id: int, fields: dict[str, Any]) -> dict[str, Any] | None:
        allowed = {k: v for k, v in fields.items() if k in ("name", "host", "kind", "port", "interval_s", "fail_after", "enabled")
                   and v is not None}
        if allowed:
            sets = ", ".join(f"{k} = ?" for k in allowed)
            self.execute(f"UPDATE monitor_targets SET {sets} WHERE id = ?", (*[int(v) if isinstance(v, bool) else v for v in allowed.values()], target_id))
        return self.get_target(target_id)

    def delete_target(self, target_id: int) -> None:
        with self._lock:
            self._conn.execute("DELETE FROM monitor_samples WHERE target_id = ?", (target_id,))
            self._conn.execute("DELETE FROM monitor_targets WHERE id = ?", (target_id,))
            self._conn.commit()

    def add_sample(self, target_id: int, ok: bool, latency_ms: float | None, ts: float | None = None) -> None:
        self.execute("INSERT INTO monitor_samples (target_id, ts, ok, latency_ms) VALUES (?,?,?,?)",
                     (target_id, ts or time.time(), int(ok), latency_ms))

    def samples(self, target_id: int, since: float) -> list[dict[str, Any]]:
        return self.query("SELECT ts, ok, latency_ms FROM monitor_samples WHERE target_id = ? AND ts >= ? ORDER BY ts",
                          (target_id, since))

    def prune_samples(self, older_than: float) -> None:
        self.execute("DELETE FROM monitor_samples WHERE ts < ?", (older_than,))

    # ---- alerts -----------------------------------------------------------
    def add_alert(self, source: str, title: str, detail: str = "", level: str = "warn", key: str = "",
                  data: dict[str, Any] | None = None) -> dict[str, Any]:
        ts = time.time()
        cur = self.execute("INSERT INTO alerts (ts, source, level, title, detail, key, data) VALUES (?,?,?,?,?,?,?)",
                           (ts, source, level, title, detail, key, json.dumps(data or {})))
        return {"id": cur.lastrowid, "ts": ts, "source": source, "level": level, "title": title, "detail": detail,
                "key": key, "data": data or {}, "seen": False}

    def list_alerts(self, limit: int = 300, source: str | None = None) -> list[dict[str, Any]]:
        where, args = ("WHERE source = ?", (source, limit)) if source else ("", (limit,))
        rows = self.query(f"SELECT * FROM alerts {where} ORDER BY id DESC LIMIT ?", args)
        for r in rows:
            r["data"] = json.loads(r["data"])
            r["seen"] = bool(r["seen"])
        return rows

    def mark_alerts_seen(self) -> None:
        self.execute("UPDATE alerts SET seen = 1 WHERE seen = 0")

    def clear_alerts(self, source: str | None = None) -> int:
        cur = self.execute("DELETE FROM alerts" + (" WHERE source = ?" if source else ""), (source,) if source else ())
        return cur.rowcount

    def unseen_alerts(self) -> int:
        return self.query("SELECT COUNT(*) AS n FROM alerts WHERE seen = 0")[0]["n"]

    # ---- host snapshots (for compare-with-previous) --------------------
    def save_snapshot(self, ip: str, data: dict[str, Any], keep: int = 10) -> None:
        with self._lock:
            self._conn.execute("INSERT INTO host_snapshots (ip, created, data) VALUES (?,?,?)",
                               (ip, time.time(), json.dumps(data)))
            old = self._conn.execute(
                "SELECT id FROM host_snapshots WHERE ip = ? ORDER BY created DESC LIMIT -1 OFFSET ?",
                (ip, keep)).fetchall()
            for r in old:
                self._conn.execute("DELETE FROM host_snapshots WHERE id = ?", (r["id"],))
            self._conn.commit()

    def latest_snapshots(self, since: float) -> list[dict[str, Any]]:
        """The newest snapshot of every host investigated since a time, newest first."""
        rows = self.query("SELECT s.ip, s.created, s.data FROM host_snapshots s JOIN (SELECT ip, MAX(created) AS m FROM host_snapshots "
                          "WHERE created >= ? GROUP BY ip) l ON s.ip = l.ip AND s.created = l.m ORDER BY s.created DESC", (since,))
        out = []
        for r in rows:
            try:
                data = json.loads(r["data"])
            except (TypeError, ValueError):
                continue
            out.append({"ip": r["ip"], "created": r["created"], "data": data})
        return out

    # ---- findings (what a Host dossier found, kept so the Overview can show the details later) ----
    def record_findings(self, ip: str, host: str, findings: list[dict[str, Any]], job_id: str | None = None,
                        source: str = "investigate", now: float | None = None) -> dict[str, int]:
        """Save one run's findings for a host. New ones are added, ones seen again are refreshed (and reopened if they
        had gone away), and open ones this run didn't find are marked resolved. A finding the person marked as
        reviewed stays reviewed while it keeps showing up."""
        now = now or time.time()
        added = 0
        with self._lock:
            seen = []
            for f in findings:
                fid = f.get("id") or f"{f.get('area')}:{f.get('title')}:{f.get('port') or ''}"
                seen.append(fid)
                ev = json.dumps(f.get("evidence") or {})
                cur = self._conn.execute(
                    "UPDATE findings SET host=?, severity=?, area=?, title=?, detail=?, port=?, evidence=?, why=?, fix=?, job_id=?, "
                    "last_seen=?, resolved=NULL WHERE ip=? AND source=? AND fid=?",
                    (host or "", f.get("severity", "info"), f.get("area", ""), f.get("title", ""), f.get("detail") or "", f.get("port"),
                     ev, f.get("why") or "", f.get("fix") or "", job_id, now, ip, source, fid))
                if cur.rowcount == 0:
                    self._conn.execute(
                        "INSERT INTO findings (ip, host, fid, source, severity, area, title, detail, port, evidence, why, fix, job_id, "
                        "first_seen, last_seen) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                        (ip, host or "", fid, source, f.get("severity", "info"), f.get("area", ""), f.get("title", ""), f.get("detail") or "",
                         f.get("port"), ev, f.get("why") or "", f.get("fix") or "", job_id, now, now))
                    added += 1
            marks = ",".join("?" * len(seen))
            gone = self._conn.execute(
                f"UPDATE findings SET resolved=? WHERE ip=? AND source=? AND resolved IS NULL" + (f" AND fid NOT IN ({marks})" if seen else ""),
                (now, ip, source, *seen)).rowcount
            self._conn.commit()
        return {"added": added, "resolved": gone}

    @staticmethod
    def _finding_row(r: dict[str, Any]) -> dict[str, Any]:
        try:
            r["evidence"] = json.loads(r.get("evidence") or "{}")
        except (TypeError, ValueError):
            r["evidence"] = {}
        return r

    def list_findings(self, severities: Iterable[str] | None = None, since: float = 0, include_resolved: bool = False,
                      include_reviewed: bool = False, ip: str | None = None) -> list[dict[str, Any]]:
        """Saved findings, worst first, then newest. By default only open, not-yet-reviewed ones."""
        where, args = ["last_seen >= ?"], [since]
        sev = list(severities or [])
        if sev:
            where.append(f"severity IN ({','.join('?' * len(sev))})"); args += sev
        if not include_resolved:
            where.append("resolved IS NULL")
        if not include_reviewed:
            where.append("reviewed IS NULL")
        if ip:
            where.append("ip = ?"); args.append(ip)
        order = "CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END"
        rows = self.query(f"SELECT * FROM findings WHERE {' AND '.join(where)} ORDER BY {order}, last_seen DESC, id", args)
        return [self._finding_row(r) for r in rows]

    def get_finding(self, finding_id: int) -> dict[str, Any] | None:
        rows = self.query("SELECT * FROM findings WHERE id = ?", (finding_id,))
        return self._finding_row(rows[0]) if rows else None

    def set_finding_reviewed(self, finding_id: int, reviewed: bool) -> bool:
        cur = self.execute("UPDATE findings SET reviewed = ? WHERE id = ?", (time.time() if reviewed else None, finding_id))
        return cur.rowcount > 0

    def backfill_findings(self, advice: Callable[[str, str], tuple[str, str]] | None = None) -> int:
        """One time: turn the findings kept in older dossier snapshots (title and severity only) into saved findings,
        linked to the dossier run that made them when it is still in Run history."""
        if self.query("SELECT 1 FROM settings WHERE key = 'findings_backfilled'"):
            return 0
        n = 0
        for s in self.latest_snapshots(0):
            d = s["data"]
            items = []
            for fid, text in (d.get("risk_titles") or {}).items():
                title, sev = text, "info"
                if text.endswith("]") and " [" in text:
                    title, sev = text[:-1].rsplit(" [", 1)
                area = fid.split(":", 1)[0] if ":" in fid else ""
                port = fid.rsplit(":", 1)[-1] if fid.count(":") >= 2 else ""
                why, fix = advice(area, title) if advice else ("", "")
                items.append({"id": fid, "severity": sev if sev in ("critical", "high", "medium", "low", "info") else "info", "area": area,
                              "title": title, "port": int(port) if port.isdigit() else None, "why": why, "fix": fix,
                              "evidence": {"note": "Saved by an earlier version, which kept only the title. Open the dossier run for the details."}})
            job = self.query("SELECT id FROM jobs WHERE tool = 'investigate' AND params LIKE ? AND status = 'done' AND started <= ? "
                             "ORDER BY started DESC LIMIT 1", (f'%"{s["ip"]}"%', s["created"] + 1))
            if items:
                self.record_findings(s["ip"], d.get("name") or "", items, job[0]["id"] if job else None, now=s["created"])
                n += len(items)
        self.execute("INSERT OR REPLACE INTO settings (key, value) VALUES ('findings_backfilled', '1')")
        return n

    def list_snapshots(self, ip: str, limit: int = 10) -> list[dict[str, Any]]:
        rows = self.query("SELECT id, ip, created, data FROM host_snapshots WHERE ip = ? ORDER BY created DESC LIMIT ?",
                          (ip, limit))
        for r in rows:
            r["data"] = json.loads(r["data"])
        return rows

    def clear_jobs(self, tool: str | None = None) -> int:
        """Delete finished jobs (all, or just one tool's). Running jobs are left alone. Returns how many went."""
        with self._lock:
            where = "status != 'running'" + (" AND tool = ?" if tool else "")
            args = (tool,) if tool else ()
            ids = [r["id"] for r in self._conn.execute(f"SELECT id FROM jobs WHERE {where}", args).fetchall()]
            if ids:
                marks = ",".join("?" * len(ids))
                self._conn.execute(f"DELETE FROM job_events WHERE job_id IN ({marks})", ids)
                self._conn.execute(f"DELETE FROM jobs WHERE id IN ({marks})", ids)
                self._conn.commit()
        return len(ids)

    def add_event(self, job_id: str, kind: str, data: Any) -> dict[str, Any]:
        ts = time.time()
        cur = self.execute("INSERT INTO job_events (job_id, ts, kind, data) VALUES (?,?,?,?)",
                           (job_id, ts, kind, json.dumps(data)))
        return {"id": cur.lastrowid, "job_id": job_id, "ts": ts, "kind": kind, "data": data}

    def list_jobs(self, limit: int = 100) -> list[dict[str, Any]]:
        rows = self.query("SELECT * FROM jobs ORDER BY started DESC LIMIT ?", (limit,))
        for r in rows:
            r["params"] = json.loads(r["params"])
        return rows

    def previous_data(self, tool: str, key: str, exclude: str, where: dict[str, Any] | None = None,
                      limit: int = 50) -> tuple[dict[str, Any], Any] | None:
        """The newest finished run of a tool (other than `exclude`) whose params include `where`, and the last value it
        sent under data key `key`. None when there is no such run."""
        for job in self.query("SELECT * FROM jobs WHERE tool = ? AND id != ? AND status = 'done' ORDER BY started DESC LIMIT ?",
                              (tool, exclude, limit)):
            params = json.loads(job["params"])
            if where and any(str(params.get(k, "")).strip().lower() != str(v).strip().lower() for k, v in where.items()):
                continue
            for e in self.query("SELECT data FROM job_events WHERE job_id = ? AND kind = 'data' ORDER BY id DESC", (job["id"],)):
                d = json.loads(e["data"])
                if d.get("key") == key:
                    job["params"] = params
                    return job, d.get("value")
        return None

    def get_job(self, job_id: str) -> dict[str, Any] | None:
        rows = self.query("SELECT * FROM jobs WHERE id = ?", (job_id,))
        if not rows:
            return None
        job = rows[0]
        job["params"] = json.loads(job["params"])
        job["events"] = [
            {**e, "data": json.loads(e["data"])}
            for e in self.query("SELECT * FROM job_events WHERE job_id = ? ORDER BY id", (job_id,))
        ]
        return job
