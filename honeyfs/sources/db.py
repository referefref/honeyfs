"""Database content: schemas and seeded rows that fit the organisation.

One dataset (HR, CRM, finance, inventory and application users) is rendered
for several engines: MySQL/MariaDB and PostgreSQL init scripts (usable in
docker-entrypoint-initdb.d), a T-SQL script for MSSQL, a real SQLite file,
MongoDB extended-JSON exports with an init script, and Redis commands.
"""
from __future__ import annotations

import datetime as dt
import json
import os
import sqlite3
import tempfile
from typing import Any

from honeyfs import lures as L
from honeyfs.rng import HASH64, Rng
from honeyfs.timeline import DAY

PRODUCTS = ["Pallet wrap", "Thermal labels", "Barcode scanner", "Safety boots", "Hi-vis vest", "Cable ties", "Packing tape",
            "Laptop stand", "Monitor arm", "Toner cartridge", "Hand scanner", "Label printer", "Storage crate", "Shelving unit",
            "Hard hat", "Ear defenders", "Work gloves", "First aid kit", "Fire extinguisher", "Desk lamp"]


def bcrypt_like(rng: Rng) -> str:
    return "$2y$10$" + rng.chars(53, HASH64)


def _d(ts: int) -> str:
    return dt.datetime.fromtimestamp(ts, tz=dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def dataset(org, rng: Rng, lures: L.LureBook, size: str = "medium") -> dict:
    """{db_name: [(table, [(col, type)], rows)]} with referential integrity."""
    r = rng
    scale = {"small": 1, "medium": 3, "large": 10}.get(size, 3)
    hr = []
    hr.append(("departments", [("id", "int"), ("name", "str"), ("head_id", "int")],
               [[i + 1, d, (org.by_dept(d) or org.employees)[0].id] for i, d in enumerate(org.departments)]))
    dep_id = {d: i + 1 for i, d in enumerate(org.departments)}
    hr.append(("employees", [("id", "int"), ("first_name", "str"), ("last_name", "str"), ("email", "str"), ("department_id", "int"),
                             ("job_title", "str"), ("manager_id", "int"), ("phone", "str"), ("start_date", "date"), ("salary", "int")],
               [[e.id, e.first, e.last, e.email, dep_id[e.dept], e.title, e.manager_id, e.phone, _d(e.start_ts)[:10], e.salary] for e in org.employees]))
    leave = []
    for i in range(len(org.employees) * scale):
        e = r.pick(org.employees)
        s = org.now - r.randint(1, 400) * DAY
        leave.append([i + 1, e.id, _d(s)[:10], _d(s + r.randint(1, 10) * DAY)[:10], r.pick(["annual", "annual", "sick", "parental", "unpaid"]), r.pick(["approved", "approved", "pending", "rejected"])])
    hr.append(("leave_requests", [("id", "int"), ("employee_id", "int"), ("start_date", "date"), ("end_date", "date"), ("type", "str"), ("status", "str")], leave))
    crm = []
    crm.append(("customers", [("id", "int"), ("name", "str"), ("domain", "str"), ("city", "str"), ("phone", "str"), ("created_at", "datetime")],
                [[c.id, c.name, c.domain, c.city, c.phone, _d(c.since_ts)] for c in org.customers]))
    crm.append(("contacts", [("id", "int"), ("customer_id", "int"), ("name", "str"), ("email", "str"), ("phone", "str")],
                [[c.id, c.id, c.contact, c.email, c.phone] for c in org.customers]))
    sales = org.by_dept("Sales") or org.employees
    opps = []
    for i in range(len(org.customers) * scale * 2):
        c = r.pick(org.customers)
        ts = max(c.since_ts, org.now - r.randint(1, 600) * DAY)
        opps.append([i + 1, c.id, r.pick(sales).id, r.pick(["Renewal", "New contract", "Upsell", "Pilot", "Support extension"]),
                     r.randint(2, 300) * 1000, r.pick(["lead", "qualified", "proposal", "won", "lost"]), _d(ts)])
    crm.append(("opportunities", [("id", "int"), ("customer_id", "int"), ("owner_id", "int"), ("title", "str"), ("value", "int"), ("stage", "str"), ("updated_at", "datetime")], opps))
    fin = []
    fin.append(("suppliers", [("id", "int"), ("name", "str"), ("email", "str"), ("phone", "str")],
                [[s.id, s.name, s.email, s.phone] for s in org.suppliers]))
    inv = []
    pay = []
    for i in range(len(org.customers) * scale * 4):
        c = r.pick(org.customers)
        ts = max(c.since_ts, org.now - r.randint(1, 700) * DAY)
        amt = round(r.randint(300, 60000) + r.random(), 2)
        paid = r.chance(0.8) and ts < org.now - 35 * DAY
        inv.append([i + 1, f"INV{10000 + i}", c.id, _d(ts)[:10], amt, "paid" if paid else r.pick(["sent", "overdue"])])
        if paid:
            pay.append([len(pay) + 1, i + 1, _d(ts + r.randint(5, 45) * DAY)[:10], amt, r.pick(["BACS", "card", "cheque"])])
    fin.append(("invoices", [("id", "int"), ("number", "str"), ("customer_id", "int"), ("issued_on", "date"), ("amount", "num"), ("status", "str")], inv))
    fin.append(("payments", [("id", "int"), ("invoice_id", "int"), ("paid_on", "date"), ("amount", "num"), ("method", "str")], pay))
    inv_db = []
    prods = [[i + 1, f"SKU-{r.randint(10000, 99999)}", n, round(r.uniform(1, 400), 2), r.pick(org.suppliers).id if org.suppliers else None]
             for i, n in enumerate(r.subset(PRODUCTS, min(len(PRODUCTS), 8 + scale * 3)))]
    inv_db.append(("products", [("id", "int"), ("sku", "str"), ("name", "str"), ("unit_price", "num"), ("supplier_id", "int")], prods))
    inv_db.append(("stock_levels", [("product_id", "int"), ("site", "str"), ("quantity", "int"), ("updated_at", "datetime")],
                   [[p_[0], s, r.randint(0, 900), _d(org.now - r.randint(600, 30 * DAY))] for p_ in prods for s in org.sites]))
    app = []
    users = []
    for e in org.employees:
        users.append([e.id, e.username, e.email, bcrypt_like(r), r.pick(["user", "user", "user", "manager"]) if e.dept != "IT" else "admin",
                      _d(e.start_ts + DAY), _d(org.now - r.randint(600, 40 * DAY)) if r.chance(0.85) else None])
    app.append(("users", [("id", "int"), ("username", "str"), ("email", "str"), ("password_hash", "str"), ("role", "str"), ("created_at", "datetime"), ("last_login", "datetime")], users))
    keys = []
    for i, (svc, fn) in enumerate([("aws-s3-uploads", "aws"), ("payments-gateway", "tok"), ("reporting-api", "tok"), ("github-ci", "gh")]):
        if fn == "aws":
            ak, sk, can = lures.aws("database-api-keys")
            val = f"{ak}:{sk}"
        elif fn == "gh":
            val, can = lures.token("database-api-keys", L.github_token(r))
        else:
            val, can = lures.token("database-api-keys", "sk_live_" + r.chars(32))
        keys.append([i + 1, svc, val, r.pick(org.by_dept("IT") or org.employees).id, _d(org.now - r.randint(10, 300) * DAY)])
        lures.record(f"db:app.api_keys/{svc}", "database-api-key", {"service": svc, "value": val}, can)
    app.append(("api_keys", [("id", "int"), ("service", "str"), ("secret", "str"), ("created_by", "int"), ("created_at", "datetime")], keys))
    audit = []
    for i in range(len(org.employees) * scale * 3):
        e = r.pick(org.employees)
        audit.append([i + 1, e.id, r.pick(["login", "login", "logout", "export_report", "update_record", "password_change"]),
                      f"10.{r.randint(0, 250)}.{r.randint(0, 254)}.{r.randint(2, 250)}", _d(org.now - r.randint(0, 90 * DAY))])
    audit.sort(key=lambda row: row[4])
    for i, row in enumerate(audit):
        row[0] = i + 1
    app.append(("audit_log", [("id", "int"), ("user_id", "int"), ("action", "str"), ("source_ip", "str"), ("created_at", "datetime")], audit))
    return {"hr": hr, "crm": crm, "finance": fin, "inventory": inv_db, "app": app}


def _lit(v: Any, dialect: str) -> str:
    if v is None:
        return "NULL"
    if isinstance(v, (int, float)) and not isinstance(v, bool):
        return repr(v)
    s = str(v).replace("'", "''")
    return ("N'" if dialect == "mssql" else "'") + s + "'"


SQL_TYPES = {
    "mysql": {"int": "INT", "str": "VARCHAR(255)", "date": "DATE", "datetime": "DATETIME", "num": "DECIMAL(12,2)"},
    "postgres": {"int": "INTEGER", "str": "VARCHAR(255)", "date": "DATE", "datetime": "TIMESTAMP", "num": "NUMERIC(12,2)"},
    "mssql": {"int": "INT", "str": "NVARCHAR(255)", "date": "DATE", "datetime": "DATETIME2", "num": "DECIMAL(12,2)"},
    "sqlite": {"int": "INTEGER", "str": "TEXT", "date": "TEXT", "datetime": "TEXT", "num": "REAL"},
}


def sql_dump(ds: dict, dialect: str, org) -> str:
    q = {"mysql": "`{}`", "postgres": '"{}"', "mssql": "[{}]", "sqlite": '"{}"'}[dialect]
    gen = dt.datetime.fromtimestamp(org.now - 3600 * 5, tz=dt.timezone.utc)
    out = []
    if dialect == "mysql":
        out.append(f"-- MySQL dump 10.13  Distrib 8.0.39, for Linux (x86_64)\n--\n-- Host: localhost    Database: \n-- ------------------------------------------------------\n-- Server version\t8.0.39\n\n/*!40101 SET NAMES utf8mb4 */;\nSET FOREIGN_KEY_CHECKS=0;\n")
    elif dialect == "postgres":
        out.append("--\n-- PostgreSQL database dump\n--\n\nSET statement_timeout = 0;\nSET client_encoding = 'UTF8';\nSET standard_conforming_strings = on;\n")
    elif dialect == "mssql":
        out.append(f"-- Script generated {gen:%d/%m/%Y %H:%M:%S}\nSET NOCOUNT ON;\nGO\n")
    for db, tables in ds.items():
        if dialect == "mysql":
            out.append(f"\n--\n-- Current Database: `{db}`\n--\n\nCREATE DATABASE /*!32312 IF NOT EXISTS*/ `{db}` /*!40100 DEFAULT CHARACTER SET utf8mb4 */;\nUSE `{db}`;\n")
        elif dialect == "postgres":
            out.append(f"\nCREATE SCHEMA IF NOT EXISTS {db};\nSET search_path = {db}, public;\n")
        elif dialect == "mssql":
            out.append(f"\nIF DB_ID(N'{db}') IS NULL CREATE DATABASE [{db}];\nGO\nUSE [{db}];\nGO\n")
        for name, cols, rows in tables:
            coldefs = ",\n  ".join(f"{q.format(c)} {SQL_TYPES[dialect][t]}" + (" NOT NULL" if c == "id" else "") for c, t in cols)
            pk = f",\n  PRIMARY KEY ({q.format(cols[0][0])})" if cols[0][0] == "id" else ""
            tail = " ENGINE=InnoDB DEFAULT CHARSET=utf8mb4" if dialect == "mysql" else ""
            if dialect == "mysql":
                out.append(f"\n--\n-- Table structure for table `{name}`\n--\n\nDROP TABLE IF EXISTS `{name}`;")
            out.append(f"CREATE TABLE {q.format(name)} (\n  {coldefs}{pk}\n){tail};")
            if dialect == "mssql":
                out.append("GO")
            if rows:
                if dialect == "mysql":
                    out.append(f"\n--\n-- Dumping data for table `{name}`\n--\n\nLOCK TABLES `{name}` WRITE;")
                for i in range(0, len(rows), 200):
                    chunk = rows[i:i + 200]
                    vals = ",".join("(" + ",".join(_lit(v, dialect) for v in row) + ")" for row in chunk)
                    out.append(f"INSERT INTO {q.format(name)} VALUES {vals};")
                if dialect == "mysql":
                    out.append("UNLOCK TABLES;")
                if dialect == "mssql":
                    out.append("GO")
    if dialect == "mysql":
        out.append(f"SET FOREIGN_KEY_CHECKS=1;\n\n-- Dump completed on {gen:%Y-%m-%d %H:%M:%S}\n")
    elif dialect == "postgres":
        out.append("\n--\n-- PostgreSQL database dump complete\n--\n")
    return "\n".join(out) + "\n"


def sqlite_bytes(ds: dict, db: str) -> bytes:
    fd, path = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    try:
        con = sqlite3.connect(path)
        for name, cols, rows in ds[db]:
            con.execute(f'CREATE TABLE "{name}" (' + ", ".join(f'"{c}" {SQL_TYPES["sqlite"][t]}' + (" PRIMARY KEY" if c == "id" else "") for c, t in cols) + ")")
            con.executemany(f'INSERT INTO "{name}" VALUES ({",".join("?" * len(cols))})', rows)
        con.commit()
        con.close()
        with open(path, "rb") as f:
            return f.read()
    finally:
        os.remove(path)


def mongo_export(ds: dict, org) -> dict:
    """{relative path: text} for mongoimport (extended JSON lines) plus an init script."""
    files = {}
    init = [f"// mongosh init script: load with mongosh < init.js or mount in /docker-entrypoint-initdb.d"]
    for db, tables in ds.items():
        for name, cols, rows in tables:
            lines = []
            for row in rows:
                doc: dict = {}
                for (c, t), v in zip(cols, row):
                    if c == "id":
                        doc["_id"] = v
                    elif t in ("date", "datetime") and v:
                        doc[c] = {"$date": str(v).replace(" ", "T") + ("Z" if " " in str(v) else "T00:00:00Z")}
                    else:
                        doc[c] = v
                lines.append(json.dumps(doc, separators=(",", ":")))
            files[f"{db}/{name}.json"] = "\n".join(lines) + "\n"
            init.append(f"db = db.getSiblingDB('{db}'); db.{name}.insertMany({json.dumps([json.loads(l) for l in lines[:500]])}.map(d => {{ for (const k in d) if (d[k] && d[k]['$date']) d[k] = new Date(d[k]['$date']); return d; }}));")
    files["init.js"] = "\n".join(init) + "\n"
    return files


def redis_commands(ds: dict, org, rng: Rng) -> str:
    out = []
    for row in ds["app"][0][2][:200]:
        uid, un, em = row[0], row[1], row[2]
        out.append(f'HSET user:{uid} username "{un}" email "{em}" role "{row[4]}"')
        if row[6]:
            out.append(f'SET session:{rng.hexstr(32)} "{{\\"user_id\\":{uid},\\"username\\":\\"{un}\\"}}" EX {rng.randint(600, 86400)}')
    for _, svc, val, _, _ in ds["app"][1][2]:
        out.append(f'SET config:apikey:{svc} "{val}"')
    out.append(f'SET config:smtp_host "mail.{org.internal_domain}"')
    out.append(f'INCRBY stats:logins:{dt.datetime.fromtimestamp(org.now, tz=dt.timezone.utc):%Y%m%d} {rng.randint(40, 900)}')
    return "\n".join(out) + "\n"
