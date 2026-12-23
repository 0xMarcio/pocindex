"""Shared site names, URLs, typeface and source credits."""

BRAND = "PoC Index"
TITLE = f"{BRAND}: Search CVE Proof-of-Concept Exploits"
# Meta description, the JSON-LD description and the GitHub About box, which are
# three places a reader meets the same sentence and so should be one string.
# Keep this evergreen: search engines cache snippets independently of the
# corpus updates. Exact counts belong in the generated page, not this promise.
DESCRIPTION = (
    "Search public CVE proof-of-concept exploits from GitHub, Nuclei, ExploitDB, "
    "Metasploit and Vulhub, with CVSS, EPSS and CISA KEV context."
)

SEARCH_GUIDE = (
    "Find exploits by CVE, vendor, product or keyword. Compare CVSS severity, "
    "EPSS exploitation scores and CISA known-exploited status."
)

SITE = "https://pocindex.io"
SLUG = "0xMarcio/pocindex"
# Proves to Bing and the others that index_now.py speaks for the site. It is
# public by design: they look for it at /{key}.txt.
INDEXNOW_KEY = "c1336ef1d6af423ba0ef1c30054819b0"


def host() -> str:
    """SITE without the scheme, for the places that display a bare domain."""
    return SITE.split("://", 1)[-1].rstrip("/")

# Self-hosted: one variable file, the same on every page.
FONT = "/fonts/atkinson-hyperlegible-next.woff2"

# What the index is made from, credited on the homepage.
CREDITS = (
    ("Exploits", (
        ("GitHub", "https://github.com/search?q=cve+poc&type=repositories"),
        ("Exploit-DB", "https://www.exploit-db.com/"),
        ("Metasploit", "https://github.com/rapid7/metasploit-framework"),
        ("Nuclei", "https://github.com/projectdiscovery/nuclei-templates"),
        ("Vulhub", "https://github.com/vulhub/vulhub"),
    )),
    ("CVE records", (
        ("NVD", "https://nvd.nist.gov/"),
        ("CVE Program", "https://www.cve.org/"),
        ("GitHub Advisories", "https://github.com/advisories"),
        ("CISA Vulnrichment", "https://github.com/cisagov/vulnrichment"),
    )),
    ("Exploitation", (
        ("CISA KEV", "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"),
        ("FIRST EPSS", "https://www.first.org/epss/"),
    )),
)
REPO = f"https://github.com/{SLUG}"
# Linked in the footer only once the Sponsors profile is public.
SPONSOR = "https://github.com/sponsors/0xMarcio"
