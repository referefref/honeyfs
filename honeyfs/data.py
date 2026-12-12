"""Word lists used to build personas. Every choice from these is seeded."""
from __future__ import annotations

FIRST_NAMES = [
    "Aaron", "Abigail", "Adam", "Aisha", "Alan", "Alice", "Amir", "Amy", "Andrew", "Anita",
    "Ben", "Bethany", "Brendan", "Caitlin", "Carlos", "Catherine", "Chloe", "Chris", "Connor",
    "Daniel", "Darren", "David", "Deepa", "Dominic", "Eleanor", "Elena", "Emily", "Ethan",
    "Farah", "Fiona", "Gareth", "Grace", "Hannah", "Harjit", "Helen", "Ian", "Imran", "Isla",
    "Jack", "James", "Jasmine", "Jessica", "Joel", "Jonathan", "Karen", "Katie", "Kevin",
    "Laura", "Leon", "Liam", "Lucy", "Mai", "Marcus", "Maria", "Mark", "Matthew", "Megan",
    "Michael", "Mohammed", "Nadia", "Natalie", "Neil", "Nicola", "Oliver", "Olivia", "Owen",
    "Paul", "Priya", "Rachel", "Rajesh", "Rebecca", "Richard", "Rory", "Ruth", "Ryan", "Sam",
    "Sarah", "Sean", "Simon", "Sophie", "Stephen", "Tara", "Thomas", "Tom", "Vikram", "Wei",
    "Yusuf", "Zoe",
]

LAST_NAMES = [
    "Adams", "Ahmed", "Allen", "Anderson", "Bailey", "Baker", "Banerjee", "Barnes", "Bell",
    "Bennett", "Brooks", "Brown", "Campbell", "Carter", "Chen", "Clarke", "Collins", "Cooper",
    "Davies", "Dixon", "Edwards", "Evans", "Fisher", "Fleming", "Foster", "Gallagher", "Gill",
    "Gordon", "Graham", "Green", "Hall", "Harris", "Hughes", "Hunt", "Jackson", "James",
    "Jenkins", "Johnson", "Jones", "Kaur", "Kelly", "Khan", "King", "Lee", "Lewis", "Lloyd",
    "Marshall", "Martin", "Mason", "McDonald", "Mitchell", "Moore", "Morgan", "Murphy",
    "Murray", "Nguyen", "O'Brien", "Owen", "Palmer", "Parker", "Patel", "Phillips", "Price",
    "Reid", "Reynolds", "Richards", "Roberts", "Robinson", "Ross", "Russell", "Scott", "Shaw",
    "Singh", "Smith", "Stewart", "Sullivan", "Taylor", "Thompson", "Turner", "Walker", "Wang",
    "Ward", "Watson", "White", "Williams", "Wilson", "Wood", "Wright", "Young",
]

ORG_FIRST = [
    "Ashford", "Bramley", "Brightwater", "Calder", "Carrow", "Coldharbour", "Corran", "Delmont",
    "Eastgate", "Elmstead", "Fairhaven", "Fenwick", "Glenmore", "Granite", "Harlow", "Hawthorne",
    "Highmoor", "Ironbridge", "Kestrel", "Kingsway", "Lakeside", "Larkspur", "Marlow", "Meridian",
    "Northfield", "Oakridge", "Pennant", "Quayside", "Redbank", "Riverside", "Rowan", "Saltmarsh",
    "Severn", "Silverline", "Southwold", "Stonebridge", "Thornbury", "Westbrook", "Whitecliff",
    "Willowmere", "Yarrow",
]

ORG_SECOND = [
    ("Logistics", "logistics"), ("Engineering", "engineering"), ("Health", "health"),
    ("Analytics", "analytics"), ("Freight", "freight"), ("Insurance", "insurance"),
    ("Property", "property"), ("Energy", "energy"), ("Foods", "foods"), ("Legal", "legal"),
    ("Consulting", "consulting"), ("Manufacturing", "mfg"), ("Retail", "retail"),
    ("Pharma", "pharma"), ("Capital", "capital"), ("Software", "software"),
    ("Telecom", "telecom"), ("Water", "water"), ("Medical", "medical"), ("Labs", "labs"),
]

ORG_SUFFIX = {"uk": ["Ltd", "plc", "Group"], "au": ["Pty Ltd", "Group"], "us": ["Inc.", "LLC", "Corp."],
              "ca": ["Inc.", "Ltd."], "nz": ["Ltd", "Group"], "ie": ["Ltd", "DAC"]}

# region -> (public TLD, timezones with fixed fallback offsets in minutes, locale, site codes)
REGIONS = {
    "uk": (".co.uk", [("Europe/London", 0)], "en_GB.UTF-8",
           ["lon", "man", "bri", "edi", "gla", "ldn", "bham", "lds"]),
    "au": (".com.au", [("Australia/Sydney", 600), ("Australia/Melbourne", 600), ("Australia/Perth", 480),
                       ("Australia/Brisbane", 600)], "en_AU.UTF-8", ["syd", "mel", "per", "bne", "adl"]),
    "us": (".com", [("America/New_York", -300), ("America/Chicago", -360), ("America/Denver", -420),
                    ("America/Los_Angeles", -480)], "en_US.UTF-8",
           ["nyc", "chi", "dal", "sea", "atl", "bos", "den", "sfo", "phx"]),
    "ca": (".ca", [("America/Toronto", -300), ("America/Vancouver", -480)], "en_CA.UTF-8",
           ["tor", "van", "mtl", "cgy", "ott"]),
    "nz": (".co.nz", [("Pacific/Auckland", 720)], "en_NZ.UTF-8", ["akl", "wlg", "chc"]),
    "ie": (".ie", [("Europe/Dublin", 0)], "en_IE.UTF-8", ["dub", "cork", "gwy"]),
}

INTERNAL_SUFFIXES = ["corp", "internal", "local", "lan", "int", "ad", "office"]

JOB_TITLES = {
    "admin": ["Systems Administrator", "Senior Systems Engineer", "Infrastructure Engineer",
              "IT Operations Lead", "Platform Engineer", "Site Reliability Engineer"],
    "dev": ["Software Engineer", "Senior Developer", "Backend Developer", "DevOps Engineer",
            "Full Stack Developer", "Data Engineer"],
    "staff": ["Finance Manager", "HR Advisor", "Operations Manager", "Office Manager",
              "Account Manager", "Project Coordinator", "Payroll Officer"],
}

DEPARTMENTS = ["Finance", "HR", "Operations", "Sales", "IT", "Projects", "Legal", "Marketing", "Procurement"]

PASSWORD_WORDS = ["Summer", "Winter", "Autumn", "Spring", "Welcome", "Monday", "Football", "Dragon",
                  "Sunshine", "Password", "Letmein", "Liverpool", "Chelsea", "Arsenal", "Holiday",
                  "Coffee", "Rangers", "Tigers", "Eagles", "Falcon", "Thunder", "Phoenix"]

PROJECT_WORDS = ["atlas", "beacon", "cobalt", "compass", "falcon", "harbour", "ledger", "lighthouse",
                 "mercury", "orbit", "pioneer", "quartz", "relay", "sentinel", "summit", "tempo",
                 "trident", "vector", "voyager", "zephyr", "anvil", "kite", "lantern", "meadow"]

APP_NOUNS = ["portal", "billing", "orders", "inventory", "crm", "booking", "payroll", "intranet",
             "reports", "tracking", "claims", "dispatch", "shop", "support", "catalogue"]

CPU_MODELS = {
    "x86_64": [
        ("GenuineIntel", "Intel(R) Xeon(R) Silver 4214R CPU @ 2.40GHz", 6, 85, 7, 2400.000, 16896),
        ("GenuineIntel", "Intel(R) Xeon(R) Gold 6230 CPU @ 2.10GHz", 6, 85, 7, 2100.000, 28160),
        ("GenuineIntel", "Intel(R) Xeon(R) Gold 5318Y CPU @ 2.10GHz", 6, 106, 6, 2100.000, 36864),
        ("GenuineIntel", "Intel(R) Xeon(R) E-2236 CPU @ 3.40GHz", 6, 158, 10, 3400.000, 12288),
        ("GenuineIntel", "Intel(R) Xeon(R) CPU E5-2680 v4 @ 2.40GHz", 6, 79, 1, 2400.000, 35840),
        ("GenuineIntel", "Intel(R) Xeon(R) Platinum 8259CL CPU @ 2.50GHz", 6, 85, 7, 2500.000, 36608),
        ("AuthenticAMD", "AMD EPYC 7302P 16-Core Processor", 23, 49, 0, 3000.000, 512),
        ("AuthenticAMD", "AMD EPYC 7543 32-Core Processor", 25, 1, 1, 2800.000, 512),
        ("AuthenticAMD", "AMD EPYC 7R13 Processor", 25, 1, 1, 2650.000, 512),
        ("GenuineIntel", "Intel(R) Core(TM) i7-10700 CPU @ 2.90GHz", 6, 165, 5, 2900.000, 16384),
    ],
}

DESKTOP_CPUS = [
    "Intel(R) Core(TM) i7-1185G7 @ 3.00GHz", "Intel(R) Core(TM) i5-1245U", "Intel(R) Core(TM) i7-1265U",
    "Intel(R) Core(TM) i5-10310U CPU @ 1.70GHz", "AMD Ryzen 7 PRO 5850U with Radeon Graphics",
    "13th Gen Intel(R) Core(TM) i7-1365U",
]

PUBLIC_PREFIXES = [  # plausible public client address blocks for logs
    (81, 2), (86, 1), (92, 4), (109, 1), (151, 2), (176, 2), (185, 3), (188, 1), (203, 0),
    (49, 4), (101, 1), (122, 2), (139, 1), (66, 1), (73, 1), (98, 3), (24, 4), (174, 1),
]

USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{chrome}.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.{saf} Safari/605.1.15",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:{ff}.0) Gecko/20100101 Firefox/{ff}.0",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_{ios} like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.{ios} Mobile/15E148 Safari/604.1",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{chrome}.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{chrome}.0.0.0 Safari/537.36 Edg/{chrome}.0.0.0",
]
