"""The organisation world model, shared by every host and content source.

It depends only on the seed (and the reference time), so a Linux server, a
Windows file share, a database dump and a mailbox generated with the same seed
all describe the same company, the same people and the same projects.
"""
from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field
from typing import Any, Optional

from honeyfs import data
from honeyfs.rng import Rng
from honeyfs.timeline import DAY, Zone

DEPT_TITLES = {
    "IT": ["Head of IT", "Systems Administrator", "Senior Systems Engineer", "Infrastructure Engineer",
           "IT Support Analyst", "Network Engineer", "Security Analyst", "Platform Engineer"],
    "Engineering": ["Engineering Manager", "Software Engineer", "Senior Developer", "Backend Developer",
                    "DevOps Engineer", "Data Engineer", "QA Engineer", "Full Stack Developer"],
    "Finance": ["Finance Director", "Finance Manager", "Accountant", "Accounts Payable Clerk", "Payroll Officer",
                "Management Accountant"],
    "HR": ["HR Manager", "HR Advisor", "Recruitment Coordinator", "People Partner"],
    "Sales": ["Sales Director", "Account Manager", "Business Development Manager", "Sales Executive"],
    "Operations": ["Operations Director", "Operations Manager", "Logistics Coordinator", "Facilities Manager",
                   "Project Coordinator"],
    "Legal": ["General Counsel", "Legal Counsel", "Contracts Manager", "Compliance Officer"],
    "Marketing": ["Marketing Manager", "Content Specialist", "Digital Marketing Executive"],
    "Executive": ["Chief Executive Officer", "Chief Operating Officer", "Executive Assistant"],
}
CUSTOMER_FIRST = ["Northgate", "Bluewater", "Crestline", "Hollis", "Pinecrest", "Summerfield", "Abbotsford",
                  "Lindell", "Morrow", "Tidewell", "Greystone", "Oakhurst", "Fernleigh", "Castlebay", "Rivermead"]
CUSTOMER_SECOND = ["Holdings", "Retail", "Healthcare", "Transport", "Council", "Foods", "Logistics", "Systems",
                   "Construction", "Properties", "Partners", "Manufacturing", "Group", "Services"]
SUPPLIER_NAMES = ["Office Supplies", "IT Solutions", "Cleaning Services", "Telecoms", "Print Services",
                  "Security Services", "Consulting", "Freight", "Catering", "Software"]


@dataclass
class Employee:
    id: int
    first: str
    last: str
    username: str
    email: str
    dept: str
    title: str
    phone: str
    mobile: str
    start_ts: int
    manager_id: Optional[int] = None
    salary: int = 0

    @property
    def full(self) -> str:
        return f"{self.first} {self.last}"


@dataclass
class Project:
    code: str
    name: str
    dept: str
    lead_id: int
    start_ts: int
    status: str
    customer: str = ""
    budget: int = 0


@dataclass
class Company:
    id: int
    name: str
    domain: str
    contact: str
    email: str
    phone: str
    city: str
    kind: str  # customer or supplier
    since_ts: int


@dataclass
class Org:
    seed: str
    now: int
    name: str
    short_name: str
    word: str
    org_short: str
    domain: str
    internal_domain: str
    region: str
    timezone: str
    tz_fallback: int
    locale: str
    site: str
    sites: list
    uname_style: str
    founded_year: int
    employees: list = field(default_factory=list)
    projects: list = field(default_factory=list)
    customers: list = field(default_factory=list)
    suppliers: list = field(default_factory=list)
    departments: list = field(default_factory=list)
    passwords: list = field(default_factory=list)

    @property
    def zone(self) -> Zone:
        return Zone(self.timezone, self.tz_fallback)

    def by_dept(self, dept: str) -> list:
        return [e for e in self.employees if e.dept == dept]

    def emp(self, emp_id: Optional[int]) -> Optional[Employee]:
        return next((e for e in self.employees if e.id == emp_id), None)

    def by_username(self, name: str) -> Optional[Employee]:
        return next((e for e in self.employees if e.username == name), None)

    def to_json(self) -> dict:
        return asdict(self)


def _slug(s: str) -> str:
    return re.sub(r"[^a-z0-9]", "", s.lower())


def make_username(first: str, last: str, style: str) -> str:
    f, l = _slug(first), _slug(last)
    return {"flast": f[:1] + l, "first.last": f"{f}.{l}", "first": f, "lastf": l + f[:1]}.get(style, f + l[:1])[:20]


def phone(rng: Rng, region: str, mobile: bool = False) -> str:
    if region == "uk":
        return f"07{rng.randint(100, 999)} {rng.randint(100000, 999999)}" if mobile else f"0{rng.pick(['20', '161', '117', '131', '113'])} {rng.randint(1000, 9999)} {rng.randint(1000, 9999)}"
    if region == "au":
        return f"04{rng.randint(10, 99)} {rng.randint(100, 999)} {rng.randint(100, 999)}" if mobile else f"(0{rng.pick(['2', '3', '8', '7'])}) {rng.randint(8000, 9999)} {rng.randint(1000, 9999)}"
    if region == "nz":
        return f"021 {rng.randint(100, 999)} {rng.randint(1000, 9999)}" if mobile else f"(09) {rng.randint(300, 999)} {rng.randint(1000, 9999)}"
    if region == "ie":
        return f"08{rng.randint(3, 9)} {rng.randint(100, 999)} {rng.randint(1000, 9999)}" if mobile else f"(01) {rng.randint(400, 999)} {rng.randint(1000, 9999)}"
    return f"({rng.randint(201, 989)}) {rng.randint(200, 999)}-{rng.randint(1000, 9999)}"


CITIES = {"uk": ["London", "Manchester", "Bristol", "Leeds", "Birmingham", "Glasgow", "Reading"],
          "au": ["Sydney", "Melbourne", "Perth", "Brisbane", "Adelaide"],
          "us": ["Chicago", "Denver", "Austin", "Boston", "Atlanta", "Seattle"],
          "ca": ["Toronto", "Vancouver", "Calgary", "Ottawa"], "nz": ["Auckland", "Wellington", "Christchurch"],
          "ie": ["Dublin", "Cork", "Galway"]}


def build_org(seed: Any, now: int, size: str = "medium") -> Org:
    root = Rng(seed)
    r = root.child("org")
    region = r.weighted([("uk", 3), ("us", 3), ("au", 2), ("ca", 1), ("nz", 1), ("ie", 1)])
    tld, zones, locale, sites = data.REGIONS[region]
    tzname, tzoff = r.pick(zones)
    first_word = r.pick(data.ORG_FIRST)
    second, second_slug = r.pick(data.ORG_SECOND)
    name = f"{first_word} {second} {r.pick(data.ORG_SUFFIX[region])}"
    dstyle = r.pick(["joined", "first", "dashed"])
    domain = {"joined": f"{_slug(first_word)}{second_slug}{tld}", "first": f"{_slug(first_word)}{tld}",
              "dashed": f"{_slug(first_word)}-{second_slug}{tld}"}[dstyle]
    org_short = (first_word[0] + second[0]).lower()
    istyle = r.pick(["corp", "short", "sub", "ad"])
    isuf = r.pick(data.INTERNAL_SUFFIXES)
    if istyle == "corp":
        internal = f"corp.{domain}"
    elif istyle == "short":
        internal = f"{_slug(first_word)}.{isuf}"
    elif istyle == "ad":
        internal = f"{org_short}{r.pick(['', 'corp', 'ad'])}.{isuf}"
    else:
        internal = f"{r.pick(['int', 'office', 'ad', 'lan'])}.{domain}"
    site = r.pick(sites)
    org = Org(str(seed), now, name, f"{first_word} {second}", first_word, org_short, domain, internal, region,
              tzname, tzoff, locale, site, r.subset(sites, min(3, len(sites))), r.pick(["flast", "first.last", "first", "firstl", "lastf"]),
              r.randint(1978, 2016))
    # people ---------------------------------------------------------------
    re_ = root.child("employees")
    headcount = {"small": (25, 40), "medium": (45, 90), "large": (90, 180)}.get(size, (45, 90))
    n = re_.randint(*headcount)
    depts = ["Executive", "IT", "Engineering", "Finance", "HR", "Sales", "Operations", "Legal", "Marketing"]
    weights = {"Executive": 1, "IT": 3, "Engineering": 4, "Finance": 3, "HR": 2, "Sales": 4, "Operations": 5, "Legal": 1, "Marketing": 2}
    org.departments = depts
    used_names: set = set()
    used_users: set = set()
    emps = []
    for i in range(n):
        dept = depts[i] if i < len(depts) else re_.weighted([(d, weights[d]) for d in depts])
        for _ in range(20):
            f, l = re_.pick(data.FIRST_NAMES), re_.pick(data.LAST_NAMES)
            if (f, l) not in used_names:
                break
        used_names.add((f, l))
        un = make_username(f, l, org.uname_style)
        while un in used_users:
            un += str(re_.randint(2, 9))
        used_users.add(un)
        titles = DEPT_TITLES[dept]
        senior = not any(e.dept == dept for e in emps)
        title = titles[0] if senior else re_.pick(titles[1:])
        start = now - re_.randint(60, 365 * 9) * DAY
        salary_band = {"Executive": (120, 210), "IT": (42, 95), "Engineering": (48, 110), "Finance": (34, 90),
                       "HR": (30, 70), "Sales": (32, 85), "Operations": (28, 70), "Legal": (55, 130), "Marketing": (30, 70)}[dept]
        sal = re_.randint(*salary_band) * 1000 + (25000 if senior else 0)
        emps.append(Employee(i + 1, f, l, un, f"{make_username(f, l, 'first.last')}@{domain}", dept, title,
                             phone(re_, region), phone(re_, region, True), start, None, sal))
    heads = {e.dept: e.id for e in emps if e.title == DEPT_TITLES[e.dept][0]}
    ceo = heads.get("Executive")
    for e in emps:
        e.manager_id = heads.get(e.dept) if heads.get(e.dept) != e.id else (ceo if e.id != ceo else None)
    org.employees = emps
    # companies -------------------------------------------------------------
    rc = root.child("companies")
    cities = CITIES[region]
    for kind, count in (("customer", rc.randint(8, 18)), ("supplier", rc.randint(5, 10))):
        seen = set()
        for i in range(count):
            for _ in range(20):
                nm = (f"{rc.pick(CUSTOMER_FIRST)} {rc.pick(CUSTOMER_SECOND)}" if kind == "customer"
                      else f"{rc.pick(CUSTOMER_FIRST)} {rc.pick(SUPPLIER_NAMES)}")
                if nm not in seen:
                    break
            seen.add(nm)
            dom = _slug(nm.split()[0]) + _slug(nm.split()[1])[:8] + tld
            cf, cl = rc.pick(data.FIRST_NAMES), rc.pick(data.LAST_NAMES)
            c = Company(i + 1, nm + " " + rc.pick(data.ORG_SUFFIX[region]), dom, f"{cf} {cl}",
                        f"{_slug(cf)}.{_slug(cl)}@{dom}", phone(rc, region), rc.pick(cities), kind,
                        now - rc.randint(90, 365 * 8) * DAY)
            (org.customers if kind == "customer" else org.suppliers).append(c)
    # projects ---------------------------------------------------------------
    rp = root.child("projects")
    for i, word in enumerate(rp.subset(data.PROJECT_WORDS, rp.randint(5, 9))):
        dept = rp.pick(["Engineering", "IT", "Operations", "Sales", "Finance"])
        lead = rp.pick(org.by_dept(dept) or emps)
        org.projects.append(Project(f"{org_short.upper()}-{rp.randint(100, 999)}", word.capitalize(), dept, lead.id,
                                    now - rp.randint(20, 700) * DAY, rp.pick(["active", "active", "planning", "on hold", "closed"]),
                                    rp.pick(org.customers).name if org.customers and rp.chance(0.6) else "",
                                    rp.randint(15, 400) * 1000))
    org.passwords = _passwords(root.child("pw"), first_word, org_short)
    return org


def _passwords(rng: Rng, org_word: str, org_short: str) -> list:
    year = rng.pick(["2023", "2024", "2025", "23", "24", "25"])
    forms = [
        lambda: f"{rng.pick(data.PASSWORD_WORDS)}{rng.randint(1, 99)}{rng.pick(['!', '#', '@', '$', ''])}",
        lambda: f"{org_word}{year}{rng.pick(['!', '#', '@', ''])}",
        lambda: f"{rng.pick(data.PASSWORD_WORDS)}{year}{rng.pick(['!', '#', '@'])}",
        lambda: f"{org_short.upper()}{rng.pick(['admin', 'Admin', 'svc', 'Backup'])}{rng.randint(10, 999)}",
        lambda: f"{rng.pick(['Welcome', 'Passw0rd', 'Letmein'])}{rng.randint(1, 9)}{rng.pick(['!', '@', ''])}",
    ]
    out: list = []
    for _ in range(8):
        p = rng.pick(forms)()
        if p not in out:
            out.append(p)
    return out
