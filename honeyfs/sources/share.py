"""SMB/NFS share trees full of departmental documents in real formats."""
from __future__ import annotations

import csv
import datetime as dt
import io
from typing import Callable, Optional

from honeyfs.lures import LureBook
from honeyfs.rng import Rng
from honeyfs.sources import office
from honeyfs.timeline import DAY
from honeyfs.tree import Tree

POLICIES = {
    "Remote Working Policy": ["Staff may work remotely with the agreement of their line manager.",
                              "Company laptops must be used for all work and connected through the VPN.",
                              "Confidential documents must not be printed at home.",
                              "Report any loss or theft of equipment to IT the same day."],
    "Annual Leave Policy": ["The leave year runs from 1 January to 31 December.",
                            "Requests should be made through the HR system at least two weeks in advance.",
                            "Up to five days may be carried over with the approval of your manager."],
    "Acceptable Use Policy": ["Company systems are provided for business use.",
                              "Passwords must be at least 12 characters and must not be shared.",
                              "Software may only be installed by IT.",
                              "All activity on company systems may be monitored."],
    "Information Security Policy": ["All information is classified as Public, Internal, Confidential or Restricted.",
                                    "Restricted information must be stored only on approved systems.",
                                    "Security incidents must be reported to the IT service desk immediately."],
    "Expenses Policy": ["Claims must be submitted within 30 days with receipts attached.",
                        "Mileage is paid at the published rate per mile.", "Alcohol is not reimbursed."],
}


class ShareBuilder:
    def __init__(self, tree: Tree, base: str, org, rng: Rng, lures: LureBook, hosts: list,
                 own: Callable, size: dict, windows: bool = False, start: Optional[int] = None) -> None:
        self.t, self.base, self.org, self.r, self.lures = tree, base.rstrip("/"), org, rng, lures
        self.hosts, self.own, self.size, self.windows = hosts, own, size, windows
        self.zone = org.zone
        self.start = start or org.now - 3 * 365 * DAY
        self.count = 0

    # time helpers -------------------------------------------------------
    def when(self, lo: Optional[int] = None, hi: Optional[int] = None) -> int:
        lo = max(self.start, lo or self.start)
        hi = min(self.org.now - 3600, hi or self.org.now - 3600)
        if hi <= lo:
            hi = lo + DAY
        for _ in range(40):
            ts = self.r.randint(lo, hi)
            d = self.zone.local(ts)
            if d.weekday() < 5:
                d = d.replace(hour=int(self.r.triangular(8, 18, 11)), minute=self.r.randint(0, 59), second=self.r.randint(0, 59))
                ts = int(d.timestamp())
                if lo <= ts <= hi:
                    return ts
        return lo

    def person(self, dept: str):
        return self.r.pick(self.org.by_dept(dept) or self.org.employees)

    def _cap(self, created: int, modified: int) -> int:
        """Keep a modified time in the past without piling files up at one instant."""
        limit = self.org.now - self.r.randint(900, 3 * DAY)
        if modified <= limit:
            return modified
        return max(created + self.r.randint(60, 3600), min(limit, created + 3600)) if created < limit else created

    def put(self, rel: str, data: bytes, author, mtime: int, dept: str, lure: Optional[tuple] = None) -> None:
        path = f"{self.base}/{rel}"
        self.t.add_file(path, data, mode=0o660, own=self.own(author, dept), mtime=mtime,
                        category="lure" if lure else "doc", attrs=[])
        if lure:
            self.lures.record(path, lure[0], lure[1], lure[2] if len(lure) > 2 else False)
        self.count += 1

    def doc(self, rel: str, title: str, paras: list, dept: str, lo=None, hi=None, author=None) -> None:
        a = author or self.person(dept)
        m = a if self.r.chance(0.6) else self.person(dept)
        c = self.when(lo, hi)
        mod = self._cap(c, c + self.r.randint(0, 40) * DAY + self.r.randint(0, 20000))
        data = office.docx(title, paras, a.full, m.full, self.org.name, c, mod, self.r.randint(1, 14))
        self.put(rel, data, m, mod, dept)

    def sheet(self, rel: str, title: str, sheets: list, dept: str, lo=None, hi=None, lure=None, author=None) -> None:
        a = author or self.person(dept)
        c = self.when(lo, hi)
        mod = self._cap(c, c + self.r.randint(0, 60) * DAY + self.r.randint(0, 20000))
        data = office.xlsx(title, sheets, a.full, a.full, self.org.name, c, mod, self.r.randint(1, 9))
        self.put(rel, data, a, mod, dept, lure)

    def pdfdoc(self, rel: str, title: str, text: str, dept: str, lo=None, hi=None, producer=None, author=None) -> None:
        a = author or self.person(dept)
        c = self.when(lo, hi)
        mod = c + self.r.randint(10, 600)
        data = office.pdf(title, office.wrap(text), a.full, "Microsoft Word for Microsoft 365", c, mod,
                          producer or "Microsoft: Print To PDF")
        self.put(rel, data, a, mod + self.r.randint(1, 120), dept)

    def text(self, rel: str, text: str, dept: str, lo=None, hi=None, lure=None, author=None) -> None:
        a = author or self.person(dept)
        m = self.when(lo, hi)
        if self.windows:
            text = text.replace("\n", "\r\n")
        self.put(rel, text.encode("utf-8"), a, m, dept, lure)

    # departments --------------------------------------------------------
    def build(self, depts: Optional[list] = None) -> int:
        depts = depts or ["Finance", "HR", "IT", "Projects", "Sales", "Public", "Scans"]
        for d in depts:
            getattr(self, "_" + d.lower(), lambda: None)()
        return self.count

    def _finance(self) -> None:
        o, r = self.org, self.r
        z = self.zone
        year = z.local(o.now).year
        for fy in range(year - 2, year + 1):
            rows = [["Cost centre", "Owner", f"FY{str(fy)[2:]}/{str(fy + 1)[2:]} budget", "Spent to date", "Variance"]]
            for dept in o.departments:
                head = (o.by_dept(dept) or o.employees)[0]
                b = r.randint(40, 900) * 1000
                s = int(b * r.uniform(0.3, 1.1))
                rows.append([dept, head.full, b, s, b - s])
            self.sheet(f"Finance/Budgets/FY{str(fy)[2:]}-{str(fy + 1)[2:]} Budget.xlsx", f"Budget FY{fy}", [("Budget", rows)], "Finance",
                       lo=int(dt.datetime(fy, 1, 10, tzinfo=dt.timezone.utc).timestamp()), hi=int(dt.datetime(fy, 4, 30, tzinfo=dt.timezone.utc).timestamp()))
        n_inv = self.size.get("share_files", 20)
        for i in range(n_inv):
            s = r.pick(o.suppliers or o.customers)
            ts = self.when()
            d = z.local(ts)
            num = f"INV-{d:%y%m}-{r.randint(1000, 9999)}"
            amount = r.randint(120, 24000) + r.randint(0, 99) / 100
            text = (f"{s.name}\n{s.city}\n\nINVOICE {num}\nDate: {d:%d/%m/%Y}\n\nBill to: {o.name}, Accounts Payable\n\n"
                    f"Description: {r.pick(['Monthly service charge', 'Consultancy', 'Hardware', 'Support contract', 'Licences'])}\n"
                    f"Amount due: {amount:,.2f}\nPayment terms: 30 days\n\nContact: {s.contact}, {s.email}, {s.phone}\n")
            self.pdfdoc(f"Finance/Invoices/{d:%Y}/{s.name.split()[0]} {s.name.split()[1].rstrip('.')}/{num}.pdf", f"Invoice {num}", text, "Finance",
                        lo=ts - DAY, hi=ts + DAY, producer=r.pick(["Sage", "Xero", "QuickBooks Online"]))
        for m in range(r.randint(2, 6)):
            ts = o.now - (m + 1) * 30 * DAY
            month = z.local(ts).strftime("%B %Y")
            rows = [["Employee", "Department", "Description", "Amount"]]
            for _ in range(r.randint(5, 15)):
                e = r.pick(o.employees)
                rows.append([e.full, e.dept, r.pick(["Train fare", "Hotel", "Client lunch", "Mileage", "Parking", "Conference ticket"]), r.randint(8, 450)])
            self.sheet(f"Finance/Expenses/Expenses {month}.xlsx", f"Expenses {month}", [("Claims", rows)], "Finance", lo=ts, hi=ts + 25 * DAY)
        ts = o.now - r.randint(5, 25) * DAY
        buf = io.StringIO()
        w = csv.writer(buf, lineterminator="\r\n" if self.windows else "\n")
        w.writerow(["Employee ID", "Name", "Department", "Job title", "Annual salary", "Start date"])
        for e in o.employees:
            w.writerow([f"E{e.id:04d}", e.full, e.dept, e.title, e.salary, z.local(e.start_ts).strftime("%d/%m/%Y")])
        self.put(f"Finance/Payroll/Payroll {z.local(ts):%B %Y}.csv", buf.getvalue().encode(), self.person("Finance"), ts, "Finance")

    def _hr(self) -> None:
        o, r = self.org, self.r
        for title, lines in POLICIES.items():
            paras = [("Title", f"{o.short_name} {title}"), ("", f"Version {r.randint(1, 4)}.{r.randint(0, 3)}"), ("Heading1", "Purpose"),
                     ("", f"This policy applies to all employees and contractors of {o.name}."), ("Heading1", "Policy")]
            paras += [("", l) for l in lines]
            paras += [("Heading1", "Contact"), ("", f"Questions about this policy should go to {self.person('HR').full}, HR.")]
            self.doc(f"HR/Policies/{title}.docx", title, paras, "HR")
        rows = [["Name", "Department", "Job title", "Email", "Phone", "Mobile", "Manager", "Start date"]]
        for e in o.employees:
            mgr = o.emp(e.manager_id)
            rows.append([e.full, e.dept, e.title, e.email, e.phone, e.mobile, mgr.full if mgr else "", self.zone.local(e.start_ts).strftime("%d/%m/%Y")])
        self.sheet("HR/Staff/Staff List.xlsx", "Staff list", [("Staff", rows)], "HR", lo=o.now - 40 * DAY)
        recent = sorted(o.employees, key=lambda e: -e.start_ts)[:4]
        for e in recent:
            paras = [("Title", f"Job description: {e.title}"), ("", f"Department: {e.dept}"), ("", f"Reports to: {(o.emp(e.manager_id) or e).title}"),
                     ("Heading1", "Main responsibilities"), ("", "Deliver the team plan agreed with the department head."),
                     ("", "Keep records accurate and up to date in the company systems."), ("Heading1", "Location"), ("", f"{o.site.upper()} office, hybrid working")]
            self.doc(f"HR/Recruitment/JD - {e.title}.docx", f"Job description {e.title}", paras, "HR", lo=e.start_ts - 90 * DAY, hi=e.start_ts - 20 * DAY)
        rows = [["Name", "Type", "Date", "Department", "IT account", "Laptop returned"]]
        for e in recent:
            rows.append([e.full, "Starter", self.zone.local(e.start_ts).strftime("%d/%m/%Y"), e.dept, e.username, ""])
        self.sheet("HR/Starters and Leavers.xlsx", "Starters and leavers", [("Log", rows)], "HR", lo=o.now - 20 * DAY)

    def _it(self) -> None:
        o, r = self.org, self.r
        rows = [["Hostname", "FQDN", "IP address", "Role", "Notes"]]
        for h in self.hosts:
            rows.append([h.name, h.fqdn, h.ip, h.key, r.pick(["", "VM", "physical", "replace next year", "backups nightly"])])
        self.sheet("IT/Network/IP addresses.xlsx", "IP address register", [("Servers", rows)], "IT")
        pw_rows = [["System", "URL / host", "Username", "Password", "Notes"]]
        rec = []
        for h in self.hosts[:6]:
            u = r.pick(["administrator", "admin", "root", f"svc_{h.key}", "backup"])
            pw = self.lures.password(type("P", (), {"extra": {"passwords": o.passwords}})())
            pw_rows.append([h.key.upper(), h.fqdn, u, pw, r.pick(["", "change after audit", "shared with supplier", ""])])
            rec.append({"host": h.fqdn, "user": u, "password": pw})
        self.sheet(f"IT/Admin/{r.pick(['passwords', 'Server logins', 'admin accounts'])}.xlsx", "Logins", [("Logins", pw_rows)], "IT",
                   lure=("password-spreadsheet", {"entries": rec}))
        for h in self.hosts[:4]:
            paras = [("Title", f"{h.name} runbook"), ("", f"Owner: {self.person('IT').full}"), ("Heading1", "Overview"),
                     ("", f"{h.fqdn} ({h.ip}) provides the {h.key} service for {o.short_name}."), ("Heading1", "Restart"),
                     ("", "Check monitoring first, then restart the service during the maintenance window."),
                     ("Heading1", "Backups"), ("", "Backups run nightly. Test a restore once a quarter.")]
            self.doc(f"IT/Runbooks/{h.name} runbook.docx", f"{h.name} runbook", paras, "IT")
        rows = [["Product", "Supplier", "Seats", "Renewal date", "Cost"]]
        for prod in r.sample(["Microsoft 365 E3", "Adobe Acrobat Pro", "Veeam Backup", "Sophos Central", "Atlassian Jira", "Zoom Business", "VMware vSphere", "1Password Business"], 5):
            rows.append([prod, r.pick(o.suppliers).name if o.suppliers else "", r.randint(5, 200), self.zone.local(o.now + r.randint(20, 300) * DAY).strftime("%d/%m/%Y"), r.randint(500, 40000)])
        self.sheet("IT/Licences.xlsx", "Licences", [("Licences", rows)], "IT")
        self.text("IT/New starter checklist.txt", "New starter checklist\n\n1. Create the AD account from the HR form\n2. Add to department groups and the VPN group\n3. Build the laptop and enrol it in device management\n4. Set up MFA on the first morning\n5. Add to the department mailing list\n", "IT")

    def _projects(self) -> None:
        o, r = self.org, self.r
        for pr in o.projects:
            lead = o.emp(pr.lead_id) or self.person(pr.dept)
            base = f"Projects/{pr.code} {pr.name}"
            paras = [("Title", f"{pr.name} project plan"), ("", f"Project code: {pr.code}"), ("", f"Lead: {lead.full}"),
                     ("", f"Status: {pr.status}"), ("Heading1", "Objectives")]
            if pr.customer:
                paras.append(("", f"Deliver the agreed scope for {pr.customer} within the approved budget of {pr.budget:,}."))
            paras += [("", "Agree milestones with the steering group."), ("Heading1", "Team")]
            paras += [("", f"{e.full}, {e.title}") for e in r.subset(o.by_dept(pr.dept) or o.employees, 4)]
            self.doc(f"{base}/Project Plan.docx", f"{pr.name} project plan", paras, pr.dept, lo=pr.start_ts, hi=pr.start_ts + 20 * DAY, author=lead)
            risks = [["ID", "Risk", "Likelihood", "Impact", "Owner", "Mitigation"]]
            for i in range(r.randint(3, 8)):
                risks.append([f"R{i + 1}", r.pick(["Supplier delay", "Key person leaves", "Budget overrun", "Data migration issues", "Scope creep", "Security review fails"]),
                              r.pick(["Low", "Medium", "High"]), r.pick(["Low", "Medium", "High"]), r.pick(o.employees).full, r.pick(["Weekly check-in", "Second supplier", "Contingency budget", "Early testing"])])
            self.sheet(f"{base}/Risk Register.xlsx", f"{pr.name} risks", [("Risks", risks)], pr.dept, lo=pr.start_ts, author=lead)
            for k in range(r.randint(1, 3)):
                ts = self.when(pr.start_ts)
                d = self.zone.local(ts)
                text = f"{pr.name} status report\n{d:%d %B %Y}\n\nOverall status: {r.pick(['Green', 'Amber', 'Green', 'Red'])}\n\nProgress this period:\n- {r.pick(['Design signed off', 'Test environment built', 'Supplier contract agreed', 'Data mapping complete'])}\n- {r.pick(['User testing started', 'Training plan drafted', 'Budget reviewed'])}\n\nPrepared by {lead.full}\n"
                self.pdfdoc(f"{base}/Status Report {d:%Y-%m-%d}.pdf", f"{pr.name} status report", text, pr.dept, lo=ts, hi=ts + 3600, author=lead)
            deck = office.pptx(f"{pr.name} kickoff", [(f"{pr.name} kickoff", [o.name, lead.full]), ("Goals", ["Scope", "Timeline", "Budget"])],
                               lead.full, o.name, pr.start_ts, pr.start_ts + DAY)
            if deck:
                self.put(f"{base}/{pr.name} kickoff.pptx", deck, lead, pr.start_ts + DAY, pr.dept)

    def _sales(self) -> None:
        o, r = self.org, self.r
        rows = [["Customer", "Contact", "Email", "Stage", "Value", "Owner"]]
        for c in o.customers:
            rows.append([c.name, c.contact, c.email, r.pick(["Lead", "Qualified", "Proposal", "Negotiation", "Won", "Lost"]), r.randint(5, 400) * 1000, self.person("Sales").full])
        self.sheet("Sales/Pipeline.xlsx", "Sales pipeline", [("Pipeline", rows)], "Sales", lo=o.now - 30 * DAY)
        for c in r.subset(o.customers, min(len(o.customers), self.size.get("share_files", 20) // 4 + 1)):
            paras = [("Title", f"Proposal for {c.name}"), ("", f"Prepared for {c.contact}"), ("Heading1", "Summary"),
                     ("", f"{o.short_name} proposes to provide services to {c.name} from our {o.site.upper()} office."), ("Heading1", "Pricing"),
                     ("", f"Total contract value: {r.randint(20, 300) * 1000:,} over {r.pick([12, 24, 36])} months.")]
            self.doc(f"Sales/Customers/{c.name.rstrip('. ')}/Proposal - {c.name.rstrip('. ')}.docx", f"Proposal {c.name}", paras, "Sales", lo=c.since_ts - 30 * DAY, hi=c.since_ts)

    def _public(self) -> None:
        o = self.org
        self.doc("Public/Templates/Letterhead.docx", f"{o.short_name} letterhead", [("Title", o.name), ("", o.domain), ("", "")], "Operations")
        self.sheet("Public/Forms/Expense Claim Form.xlsx", "Expense claim form", [("Claim", [["Name", "", "Department", ""], ["Date", "Description", "Amount", "Receipt"]])], "Finance")
        self.text("Public/Office information.txt", f"{o.name}\n\nWi-Fi: {o.short_name.replace(' ', '')}-Guest\nReception: {self.person('Operations').phone}\nIT service desk: it-support@{o.domain}\n", "Operations")

    def _scans(self) -> None:
        o, r = self.org, self.r
        model = r.pick(["Canon iR-ADV C5535", "Xerox AltaLink C8130", "Brother MFC-L8900CDW", "Kyocera TASKalfa 3253ci"])
        for i in range(max(3, self.size.get("share_files", 20) // 3)):
            ts = self.when(o.now - 120 * DAY)
            d = self.zone.local(ts)
            text = r.pick(["Signed contract page", "Delivery note", "Receipt", "Signed timesheet", "Visitor log"]) + f"\n{d:%d/%m/%Y}\n"
            data = office.pdf(f"Scan_{d:%Y%m%d_%H%M%S}", [text], "", model, ts, ts, model)
            self.put(f"Scans/Scan_{d:%Y%m%d_%H%M%S}.pdf", data, self.person("Operations"), ts + 2, "Operations")
