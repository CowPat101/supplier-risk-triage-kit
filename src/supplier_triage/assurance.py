"""Inventory of assurance documents and claims, built only from fetched material."""

from __future__ import annotations

from dataclasses import replace
import re
from urllib.parse import unquote, urlsplit

from . import attribution, browser, crawl
from .catalogue import GATE_CONTROL
from .collector import EXTERNAL_DOC_HOSTS, registrable_domain, ssrf_block_reason
from .crawl import canonical, classify, is_niche, is_noise, role_of, segments, stable_url, words
from .facts import EMPTY, document_facts, freshness, tidy  # noqa: F401
from .models import FetchedDocument

PUBLIC, GATED, CLAIM, UNREAD, ABSENT = "Public document", "Request access", "Vendor claim", "Could not read", "Not found"
STATUSES = (PUBLIC, GATED, CLAIM, UNREAD, ABSENT)
RANK = {PUBLIC: 4, GATED: 3, CLAIM: 2, UNREAD: 1, ABSENT: 0}

ISO = ("27001", "27017", "27018", "27701", "42001", "22301", "9001")
TYPES = {
    **{f"iso{n}": (f"ISO {n}", rf"iso(?:[ /-]*iec)?[ :/-]*{n}") for n in ISO},
    "soc2": ("SOC 2", r"soc[ -]*(?:1,?[ ]*(?:&|and|/|,)[ ]*)?(?:ii|2)(?!\d)"),
    "soc3": ("SOC 3", r"soc[ -]*(?:iii|3)(?!\d)"),
    "cyber_essentials": ("Cyber Essentials", r"cyber[ -]?essentials(?:[ -]?plus)?"),
    "csa_star": ("CSA STAR", r"(?:csa|cloud security alliance)[ -]*star(?:[ -]?caiq)?|star registry"),
    "pci_dss": ("PCI DSS", r"pci[ -]*dss|pci (?:aoc|level [1-4]|complian\w*|certif\w*|attestation of compliance)"),
    "pen_test": ("Penetration testing", r"pen(?:etration)?[ -]?test(?:s|ed|ing)?"),
    "cyber_insurance": ("Cyber insurance", r"cyber[ -]?(?:security[ -]|liability[ -]|risk[ -])?(?:insurance|liabilit(?:y|ies)|coverage)|"
                        r"(?:technology |tech )?errors (?:and|&) omissions|certificate of (?:liability |cyber )?insurance|"
                        r"(?:proof|evidence|certificate) of insurance|insurance (?:certificate|polic(?:y|ies)|coverage)|technology e&o|"
                        r"(?:cyber|network security)[ -](?:and privacy[ -])?(?:liability )?insurance"),
    "dlp_controls": ("Data loss prevention", r"dlp|data[ -](?:loss|leak(?:age)?)[ -](?:prevention|protection)"),
    "incident_response": ("Incident response", r"(?:security[ -]|cyber[ -]?(?:security)?[ -])?incident[ -](?:response|management|handling)|ir (?:plan|policy)|(?:data |personal data |security )?breach (?:response|management) (?:plan|policy|procedures?|process)"),
    "bcp_dr": ("Business continuity and disaster recovery", r"business[ -]continuity|business resilience (?:plan|program(?:me)?|policy)|disaster[ -]recovery|bc ?/ ?dr|bcp(?: ?/ ?drp?|dr)?|bcdrp?|drp? plan|continuity (?:plan|of operations)"),
    "vuln_disclosure": ("Vulnerability disclosure", r"(?:vulnerability|responsible|co[ -]?ordinated)[ -]disclosure|bug[ -]bounty|report(?:ing)? (?:a |security )?(?:vulnerabilit(?:y|ies)|security (?:issues?|bugs?))|security\.txt"),
    "dpa": ("Data processing agreement", r"data[ -](?:processing|protection)[ -](?:agreement|addendum|terms)|dpa"),
    "privacy_policy": ("Privacy policy", r"privacy[ -](?:notice|policy|statement)"),
    "subprocessors": ("Subprocessor list", r"sub[ -]?processors?(?:[ -]list)?|list of (?:authori[sz]ed )?(?:data )?processors|data processors"),
    "security_policy": ("Security policy", r"(?:information|info|it|data|global|corporate|enterprise)[ -]security[ -](?:policy|policies|standards?|program(?:me)?)|"
                        r"security[ -](?:policy|policies|measures|practices|overview|white ?paper|addendum|standards|documentation|statement)|"
                        r"technical (?:and |& )?organi[sz]ational (?:security )?measures"),
    "acceptable_use": ("Acceptable use policy", r"acceptable[ -]use(?:[ -](?:policy|terms))?"),
    "modern_slavery": ("Modern slavery statement", r"modern[ -]slavery"),
    "security_questionnaire": ("Security questionnaire (CAIQ, SIG, VSA)", r"caiq|consensus assessments? initiative(?: questionnaire)?|sig[ -](?:lite|core)|vsa(?:[ -](?:core|full))?|security questionnaire|standard information gathering"),
    "other": ("Other document", r"(?!x)x"),
}
CERTS = {f"iso{n}" for n in ISO} | {"soc2", "soc3", "cyber_essentials", "csa_star", "pci_dss"}
CONTROLS = {"pen_test", "cyber_insurance", "dlp_controls", "incident_response", "bcp_dr", "vuln_disclosure"}
POLICIES = {"dpa", "privacy_policy", "subprocessors", "security_policy", "acceptable_use", "modern_slavery"}
EXPECTED = [k for k in TYPES if k not in ("other", "security_questionnaire", "iso9001", "iso22301", "modern_slavery", "acceptable_use")]

_KIND = re.compile(r"(?<![a-z0-9])(?:" + "|".join(f"(?P<{k}>{p})" for k, (_, p) in TYPES.items()) + r")(?![a-z])", re.I)

PROBE_SOURCES = {"tls_probe", "dns_doh", "statuspage_api", "companies_house", "uk_ico_register", "nvd_api", "breach_api", "cve_api"}

PLATFORMS = {"SafeBase": "safebase.io", "Vanta Trust": "vanta.com", "Drata": "drata.com", "Whistic": "whistic.com",
             "Conveyor": "conveyor.com", "Secureframe": "secureframe.com", "Wolfia": "wolfia.com", "Sprinto": "sprinto.com"}


def loosen(text: str) -> str:
    """Make filename-style text ('PCI-DSS_2026', 'CyberEssentials') readable."""
    t = unquote(tidy(text))
    t = re.sub(r"[_]+|\.(?:pdf|docx?|xlsx?)$", " ", t, flags=re.I)
    t = re.sub(r"(?<=[a-z]{2})(?=[A-Z][a-z])", " ", t)
    t = re.sub(r"(?<=[A-Za-z]{3})-(?=[A-Za-z]{2})", " ", t)
    t = re.sub(r"(?i)\b(iso|iec|soc|pci)-", r"\1 ", t)
    return " ".join(t.split())


def kinds_in(text: str, title: bool = False) -> list[str]:
    found = kinds_spans(text)
    out = list(dict.fromkeys(k for k, _, _ in found))
    if title and not out and re.fullmatch(r"(?i)\W*(?:our |global )?(?:privacy|security)\W*", text):
        out = ["privacy_policy" if "priv" in text.lower() else "security_policy"]
    if title and re.search(r"(?i)\binsurance\b", text) and "cyber_insurance" not in out and _insurance_title(text):
        out.append("cyber_insurance")
    if title and not out and re.search(r"(?i)\b(?:application|network|web app\w*|api|mobile|infrastructure) security (?:assessment|test(?:ing)?)\b|attestation letter|letter of attestation", text) \
            and not re.search(r"(?i)questionnaire|self", text):
        out = ["pen_test"]
    if title and "pci_dss" not in out and re.search(r"(?i)\bpci\b", text):
        out.append("pci_dss")
    return out


def _insurance_title(text):
    """A bare 'insurance' title counts only when it names cover, not an industry or a product."""
    t = " ".join(text.split())
    if re.search(r"(?i)\b(?:health|life|medical|dental|car|auto|motor|home|travel|pet|property|claims?|insurers?|industry|companies|sector|guide|for insurance)\b", t):
        return False
    return bool(re.fullmatch(r"(?i)\W*(?:our |company |corporate )?(?:(?:liability|professional(?: indemnity| liability)?|commercial|general liability)\s+)?insurance"
                             r"(?:\s+(?:certificates?|certification|summary|details|documents?|information|schedule|letter|confirmation|coi))?(?:\s*[\(\[]?(?:20\d\d(?:[-/ ]\d{2,4})?|pdf)[\)\]]?)*\W*", t)
                or re.search(r"(?i)\b(?:certificate|confirmation|proof|evidence|summary|schedule) of (?:\w+ )?insurance\b|\binsurance (?:certificate|coi|confirmation)\b", t))


def kinds_spans(text: str):
    spans = [(m.lastgroup, m.start(), m.end()) for m in _KIND.finditer(text)]
    extra = []
    for k, s, e in spans:
        if k.startswith("iso"):
            m = re.match(r"(?::\d{4})?((?:\s*(?:,|/|&|and|\+|, and)\s*(?::)?(?:iso\s*)?(?:iec)?\s*\d{4,5}(?::\d{4})?)+)", text[e:e + 80], re.I)
            if m:
                for n in ISO:
                    j = re.search(rf"\b{n}\b", m[1])
                    if j and f"iso{n}" != k:
                        extra.append((f"iso{n}", e + j.start(), e + j.end()))
        if k == "soc2":
            m = re.match(r"(?:\s*\(?type\s*(?:ii|2)\)?)?\s*(?:,|/|&|and|\+|, and)\s*(?:soc\s*)?(3)\b", text[e:e + 30], re.I)
            if m:
                extra.append(("soc3", e + m.start(1), e + m.end(1)))
    return sorted(spans + extra, key=lambda x: x[1])


def _public(url: str) -> bool:
    return bool(url) and not ssrf_block_reason(url, resolve=False) and "@" not in urlsplit(url).netloc


def platform_of(url: str, tag: str = "", text: str = "") -> str:
    host = (urlsplit(url).hostname or "").lower()
    for name, domain in PLATFORMS.items():
        brand = name.split()[0].lower()
        if host == domain or host.endswith("." + domain) or tag.lower().startswith(brand) or (browser.platform_domain(host) or ("",))[0] == brand:
            return name
        if text and re.search(rf"(?i)\b(?:powered by|trust cent(?:re|er) by) {brand}\b", text):
            return name
    return ""


def is_centre(doc_or_url, title: str = "") -> bool:
    url = doc_or_url if isinstance(doc_or_url, str) else doc_or_url.final_url
    role, score = classify(url)
    return role == "trust" or bool(re.search(r"(?i)trust[ -]?cent(?:re|er)", title))


_RAW_URL = re.compile(r"(?i)^<?(?:https?://|www\.)\S+>?$|^[\w-]+(?:\.[\w-]+)+/\S*$")


def row(kind, title, status, url="", summary="", provenance="", **facts):
    title = " ".join((title or "").split())
    if _RAW_URL.match(title):
        title = TYPES[kind][0]
    out = dict(type=kind, label=TYPES[kind][0], title=title[:160], status=status,
               url=stable_url(url) if url else "", gated=status == GATED, provenance=provenance,
               summary=" ".join((summary or "").split())[:400])
    out.update(EMPTY)
    out.update({k: v for k, v in facts.items() if v is not None})
    return out


# ---------- claims inside prose ----------
_DENY = re.compile(r"(?i)\b(?:we|it)\s+(?:have no|(?:do not|don't|does not|doesn't|have not|haven't)\s+(?:currently\s+|yet\s+|presently\s+)?"
                   r"(?:have|maintain|carry|hold|use|perform|conduct|operate|offer|run|employ)|are not|aren't|is not|isn't)\s+"
                   r"(?:(?:a|an|any|formal|documented|currently|yet|our own)\s+)*$|\bno\s+(?:(?:formal|current|documented)\s+)?$|\b(?:not|aren't|isn't)\s+(?:yet\s+|currently\s+)?$|"
                   r"\b(?:have|has|do|does)(?: not|n't)\s+(?:yet\s+)?(?:completed|achieved|obtained|undergone)\s+(?:(?:a|an|our)\s+)?$")
_UNSURE = re.compile(r"(?i)\b(?:planned|planning to|plans? to (?:obtain|achieve|implement|become)|pursuing|in progress|in process|working toward?s?|(?:extending|expanding|moving|progressing|building|heading) (?:[\w-]+ ){0,3}toward?s?|"
                     r"working on|coming soon|roadmap|will (?:implement|be obtaining|pursue|seek)|aim(?:ing)? to|intend(?:s)? to|expect(?:s)? to|"
                     r"preparing for|in preparation|under way|underway|no longer|not (?:yet )?(?:required|necessary|in scope|applicable)|"
                     r"(?:does|do)(?: not|n't) (?:apply|require|need)|if you|whether|in the future)\b")
_PRODUCT = re.compile(r"(?i)\b(?:helps? (?:you|your|teams|customers|organi[sz]ations|security)|you can|customers can (?:use|configure|set|create|build|enable|automate|manage|enforce)|"
                      r"(?:enable|allow|let|empower)s? (?:you|your|customers|admins?|administrators|teams|users|organi[sz]ations)|"
                      r"your (?:own )?(?:\w+ )?(?:dlp|data loss|incident response|insurance|business continuity|disaster recovery|team|organi[sz]ation|security team|tools?|stack|provider|siem)|"
                      r"integrat\w+ (?:with|into)|integration|add-on|connector|(?:features?|functionality|dashboards?|playbook automation|alerts?) (?:for|that|to|such)|(?:offered|available) (?:as|with|on) (?:an? |the |our )?(?:enterprise|business|paid|add)|"
                      r"(?:for|to) (?:our )?(?:customers|clients|admins|administrators|users) to\b|self-serve|automate|streamline|accelerate|"
                      r"admins? can|administrators can|(?:configure|set up|create|turn on|enable) (?:a |an |your |the )?(?:dlp|data loss|incident)|"
                      r"customers(?:'|s)? (?:dlp|incident|security)|(?:speed up|faster|reduce) (?:your |their )?|"
                      r"(?:tools?|solutions?|platforms?|software|vendors?) (?:like|such as)|such as your|providers? you use)\b|\b(?:dlp|data loss prevention)\)?\s+(?:providers?|partners?|tools? such|integrations?)")
_OBLIGES_OTHERS = re.compile(r"(?i)\b(?:you|customer|client|user|recipient|licensee|vendor|supplier|contractor|partner)s?\s+(?:shall|must|agrees? to|will (?:maintain|carry|obtain|be responsible|ensure|notify)|is responsible|are responsible|acknowledges?)|"
                             r"\b(?:customer's|your|client's) (?:responsibilit|obligation|own)|\b(?:not|neither)\s+(?:responsible|liable)|\bdisclaim")
_OWNS = re.compile(r"(?i)\b(?:we|we've|we're|our|us|maintains?|maintained|has|have|holds?|carr(?:y|ies)|conducts?|conducted|performs?|performed|"
                   r"undergoes?|undergone|engages?|engaged|commissions?|employs?|implements?|implemented|operates?|established|established|"
                   r"in place|follows?|tests? (?:annually|regularly|at least)|tested|reviewed|exercised|documented|deployed|deploys|utili[sz]es?|uses|"
                   r"covered by|insured|annual(?:ly)?|regular(?:ly)?|periodic(?:ally)?|at least (?:once|annually)|quarterly|each year|every year|"
                   r"(?:plan|policy|procedures?|process|program(?:me)?|controls?|measures|strategy) (?:is|are|exists?)|is subject to|are subject to|"
                   r"exists?|ensures?|requires?|maintenance of|(?:is|are) designed to|guarantees?|designed to (?:quickly|ensure|respond))\b")
_FIRST = re.compile(r"(?i)\b(?:we|we've|we're|we'll|our|us)\b")
_GATE_PROSE = re.compile(r"(?i)\b(?:(?:up)?on request|(?:up)?on (?:written )?request|under (?:an? |mutual )?(?:nda|non[- ]disclosure)|subject to (?:an? )?(?:nda|non[- ]disclosure)|"
                         r"(?:after|upon|following) (?:signing|executing|execution of|signing of) (?:an? |the )?(?:m?nda|non)|nda (?:is )?required|"
                         r"available (?:to (?:\w+ ){0,4}(?:customers|clients|prospects)|(?:by|via|through) request|on demand|for review)|"
                         r"(?:can|may|will) be (?:shared|provided|made available|requested|obtained|furnished)|(?:can|may) (?:request|obtain)|"
                         r"(?:will|shall) (?:make available|provide|furnish)|request (?:a copy|access|our))\b")
_DOCNOUN = r"(?:reports?|certificates?|summary|summaries|attestations?|letters?|results|certification|copy|documentation|polic(?:y|ies)|plans?|evidence|proof)"
_DEFINITION = re.compile(r'^\W*(?:[\d.]+\s*)?["“‘\'][^"”’]{2,60}["”’\']\s*(?:\([^)]*\)\s*)?(?:means|shall mean|refers to|has the meaning)\b', re.I)
_FAQ_STYLE_SKIP = re.compile(r"(?i)\b(?:read more|learn more|click here|sign up|subscribe|newsletter|get started|book a demo|contact sales|privacy settings|cookie)\b")


# Case-study and customer-story headlines.
_STORY = re.compile(r"(?i)^\W*(?:see |learn |read )?how (?!(?:we|our|you|to|do|does|is|are|can|long|often)\b)(?:[\w&'-]+\.?)+\b[^.?!]{5,200}$|"
                    r"\bhelped (?!(?:us|our|to|ensure|protect|keep|maintain|shape|inform|drive)\b)[\w.&'-]+ (?:to )?[a-z]+\b|\b(?:case study|customer story|testimonial)\b")


# A mention that only describes who is involved in an activity, as in a list of data subjects.
_INCIDENTAL = re.compile(r"(?i)\b(?:individuals?|persons?|people|users?|employees?|personnel|data subjects?|anyone|those|others|parties|contacts?)\s+"
                         r"(?:(?:who|that)\s+(?:are|were|is|may be|have been)\s+)?(?:involved|participat\w+|mentioned|named|included|affected|identified|referenced)\s+(?:in|by|during)\b")
# "X uses AI to help with incident response" describes what a product does.
_PRODUCT_AID = re.compile(r"(?i)\b(?:uses?|using|leverag\w+|applies|apply)\s+(?:\w+\s+){0,2}(?:ai|artificial intelligence|machine learning|automation|llms?)\s+to\s+(?:help|assist|support|reduce|ease|simplify)\b")
_SUBJECT_VERB = (r"(?:\s+(?-i:[A-Z][\w&-]*))?(?:,?\s+(?:inc|ltd|llc|limited|gmbh|corp)\.?)?(?:'s)?\s+(?:(?:also|currently|now|already|regularly|annually|periodically|will|shall|does|may)\s+)*"
                 r"(?:runs?|offers?|provides?|operates?|uses?|applies|adopts?|adopted|follows?|keeps?|retains?|contracts?|hires?|undergoes|takes? out|"
                 r"purchases?|complies with|adheres to|publishes?|hosts?|sponsors?|funds?|is covered by|is insured|"
                 r"makes? available|can (?:provide|share|make available)|shares?|discloses?)\b")
_STATES = re.compile(r"(?i)\b(?:is|are|was|were|be|been)\s+(?:\w+\s+){0,2}(?:available|provided|shared|made available|offered|published|run|managed|in operation)\b|"
                     r"\b(?:can|may|will|shall) be (?:provided|shared|made available|requested|obtained)\b|"
                     r"^\s*(?:and (?:disaster recovery|business continuity) )?(?:plan|policy|program(?:me)?|procedures?|process|strategy|framework)s?\s+(?:\([^)]{0,12}\)\s*)?(?:provides?|covers?|outlines?|defines?|describes?|sets? out|establishes|governs?|details?|includes?|addresses?|guides?|specifies|documents?)\b")


# Advice or description aimed at organisations in general.
_GENERAL = re.compile(r"(?i)\b(?:(?:many|most|some|all|every|any|other|modern|leading|successful|regulated|small|mid-?sized|large)\s+(?:\w+\s+)?(?:organi[sz]ations?|business(?:es)?|compan(?:y|ies)|enterprises?|teams|firms|msps?|insurers?|carriers?|employers?|providers?)|"
                      r"(?:organi[sz]ations?|businesses|companies|enterprises|insurers|underwriters|carriers|regulators|auditors|buyers|boards|ciso?s|cisos|msps|it teams|security teams)\s+"
                      r"(?:(?:now|often|typically|usually|increasingly|generally|commonly|also|frequently)\s+)?(?:should|must|need|needs|expect|require|requires|seek|seeking|looking|want|use|rely|face|can|may|will|are (?:required|expected|increasingly)|that|who|with)|"
                      r"\b(?:should|ought to|consider|make sure|be sure to|it(?:'s| is) (?:important|essential|critical|vital|wise|recommended)|generally speaking|in general|(?:employees|staff) need to)\b|"
                      r"\b(?:is|are) (?:an?|the) (?:(?:[\w-]+)\s+){0,4}?(?:type|form|kind|process|approach|practice|strategy|framework|set|method|discipline|concept|term)\b|"
                      r"\b(?:refers to|is defined as|stands for|helps? (?:organi[sz]ations|businesses|companies)|takes? a similar approach|seeking)\b)")
_EDU_TITLE = re.compile(r"(?i)^\W*(?:what(?:'s| is| are| does| do)\b|why\b|how to\b|understanding\b|introduction to\b|intro to\b|an? (?:\w+ )?(?:guide|introduction|overview of)\b|"
                        r"the (?:ultimate|complete|definitive|beginner)|(?:top )?\d+ (?:best|ways|tips|steps|things|reasons)\b|everything you need)|"
                        r"\b(?:(?:complete|ultimate|definitive|beginner'?s|buyer'?s|practical|comprehensive) guide|guide to|explained|defined|definition|glossary|meaning|checklist|"
                        r"best practices|for beginners|101|blog posts?|template)\b")
_STORE_TITLE = re.compile(r"(?i)\b(?:extension|plugin|plug-in|add-?on|integration|app|template|connector)s? for\b|\bsearch results\b|^\W*search\b|\b(?:app|extension|plugin) (?:store|directory|marketplace)\b")
_STORE_BODY = re.compile(r"(?im)^\s*(?:[\d,.]+k?\+? (?:installs|downloads|users installed)|install (?:extension|app|plugin|integration|now)|add to (?:cart|basket|bag)|(?:0|no) results(?: found)?)\s*$")


def not_assurance_page(doc, names=()):
    """Educational, marketing, store and search pages are not the supplier's assurance material."""
    url = doc.final_url
    if crawl.is_search(url) or crawl.is_explainer(url):
        return True
    parts = [p.strip() for p in re.split(r"\s+[|–—-]\s+|\s*\|\s*", attribution.norm(doc.title or "")) if p.strip()]
    own = [p for p in parts if p.lower() not in {n.lower() for n in names}] or parts
    head = own[0] if own else ""
    segs = segments(url)
    area = any(crawl._OWN_AREA.match(s.lower()) for s in segs[:-1]) or (urlsplit(url).hostname or "").startswith(("trust", "legal."))
    if _STORE_TITLE.search(head) or (segs and not area and _STORE_BODY.search(doc.extracted_text[:20000]) and not re.search(r"(?i)polic|notice|terms|agreement", head)):
        return True
    if area or doc.discovery_source == "homepage":
        return False
    if _EDU_TITLE.search(head) and not re.search(r"(?i)\b(?:our|we|us)\b", head) and not any(len(n) > 2 and n.lower() in head.lower() for n in names):
        return True
    return any(re.fullmatch(r"(?i)(?:guides?|blog|glossary|resources? (?:hub|library)|learn(?:ing)?(?: cent(?:er|re))?|articles?|news)", p) for p in parts[1:])


def _testimonial(sent, named):
    """A customer's words quoted on the supplier's site."""
    t = sent.strip()
    if re.search(r"[.!?][\"”]$", t) and not re.search(r"[\"“]", t[:-1]) and len(t) > 40:
        return True
    if re.match(r"[\"“]", t) and re.search(r"[.!?]?[\"”][.,]?$", t) and len(t) > 60:
        return True
    return names_re_ok(named) and bool(re.search(r"(?i)\b(?:with|using|thanks to|since (?:using|switching to|adopting)|before)\s+" + named.pattern.replace("(?i)", "") + r"\b[^.]*\b(?:we|our)\b", t))


_HOLDER = re.compile(r"(?:^|[,:]\s*|\b(?:and|while|whereas)\s+)([A-Z][\w&.-]*(?:\s+[A-Z][\w&.-]*){0,3})\s+(?:also\s+)?(?:has|holds?|maintains?|is|are|have)\s+(?:[\w-]+\s+){0,5}?(?:certif\w*|accredit\w*|attest\w*|complian\w*|audited)")
_GENERIC_HOLDER = re.compile(r"(?i)^(?:the|this|our|we|it|its|they|company|processor|controller|provider|supplier|vendor|importer|exporter|data|service|services|platform|infrastructure|"
                             r"information|security|group|organi[sz]ation|business|entity|licensor|contractor|customer|additionally|also|furthermore|currently|today|in|as|all|each|both|"
                             r"which|that|who|and|management|system|systems|operations|production|hosting|cloud|team|staff|personnel|employees|subprocessor|sub-processor|isms|host|licensee|"
                             r"licensor|partner|recipient|discloser|merchant|seller|buyer|user|client|member|firm|agency|operator|manufacturer|developer|owner|affiliate|subsidiary|parent|yes|no|now|here|there|everything|everyone)\b")


def _other_holder(before, named):
    """'<Other company> maintains certifications including ...'"""
    m = None
    before = before[-220:].lstrip()
    for m in _HOLDER.finditer(before):
        pass
    if not m:
        return False
    who = m[1]
    if named.search(who) or _GENERIC_HOLDER.match(who) or re.search(r"(?i)\b(?:we|our)\b", before[-220:][m.start():]):
        return False
    if any(w.lower() in named.pattern.lower() for w in re.findall(r"[A-Za-z]{4,}", who)):
        return False
    return bool(re.fullmatch(r"[A-Z0-9]{2,6}", who) or re.search(r"(?i)\b(?:cloud|web services|hosting|data ?cent\w+|payments?)\b", who)
                or re.search(r"(?i)(?:range|number|variety|series|suite|set) of", before[-220:][m.start():]))


def _named_subject(named, before, after):
    """The supplier's name as the one who has or does the thing, not merely a word in the same clause."""
    for m in named.finditer(before):
        tail = before[m.end():]
        v = re.match(r"(?i)" + _SUBJECT_VERB, tail)
        rest = tail[v.end():] if v else ""
        # The control must be what the verb governs, not something mentioned further on.
        if v and len(rest.split()) <= 8 and not re.search(r"(?i)\bto (?:help|make|let|allow|enable)\b|\bhelp", rest) or re.match(r"(?i)'s\s+(?:[\w-]+\s+){0,3}$", tail) and _STATES.search(after):
            return True
    return False


def _fragment(sent, named):
    """The tail of a sentence cut off mid-way: starts in lower case and has no subject or verb of its own."""
    t = sent.lstrip("•·*-–— ")
    if not t[:1].islower() or named.match(t) or re.match(r"[\w-]+\.[a-z]{2,}\b", t):
        return False
    return not (_FIRST.search(t) or _OWNS.search(t) or _STATES.search(t)
                or re.search(r"(?i)\b(?:is|are|was|were|been|certified|compliant|audited|attested|accredited|achieved|obtained)\b", t))


def names_re_ok(named):
    return named.pattern != "(?!x)x"


def _named(names):
    names = [re.escape(n) for n in names if len(n) >= 3]
    return re.compile(r"(?i)\b(?:" + "|".join(names) + r")\b") if names else re.compile(r"(?!x)x")


def claim_ok(kind, sent, s, e, *, trusted, named, heading=False):
    """'yes', 'denied' or '' for one mention in prose."""
    sent = attribution.norm(sent)
    before, after = attribution.clause_around(sent, s, e)
    clause = before + sent[s:e] + after
    # "We don't hold A, B or C": the denial covers the whole list.
    lead = re.sub(r"(?i)(?:(?:an? |any )?(?:soc[ -]*[123]|iso(?:[ /-]iec)?[ -]*\d{4,5}(?::\d{4})?|pci[ -]dss|cyber essentials(?: plus)?|csa star)"
                  r"(?:\s*\(?type\s*(?:ii|2|i|1)\)?)?(?:\s+(?:certifications?|reports?|audits?|attestations?))?\s*(?:,|,?\s*(?:or|nor|and)|/)\s*)+$", "", before[-200:])
    if _DENY.search(lead[-60:]):
        return "denied" if re.search(r"(?i)\b(?:we|it)\b", lead[-60:]) else ""
    if _UNSURE.search(before[-120:] + sent[s:e] + after[:80]):
        return ""
    if len(sent) > 900 or _DEFINITION.search(sent[:80]) or _testimonial(sent, named):
        return ""
    if kind in CERTS:
        if attribution.foreign_claim(sent, s, e):
            return ""
        if names_re_ok(named) and attribution.other_host(before, lambda w: bool(named.search(w))):
            return ""
        if names_re_ok(named) and _other_holder(before, named):
            return ""
        if re.search(r"(?i)\b(?:supports?|supporting|helps? (?:with|support)|for)\s+(?:your\s+)?$", before[-20:]) and re.search(r"(?i)\b(?:learn how|discover how|see how|supports?)\b", before) \
                and not re.search(r"(?i)\b(?:we|our)\b", before[-40:]) and not named.search(before[-60:]):
            return ""
        if re.match(r"(?i)\s*(?:security\s+)?(?:awareness\s+)?(?:training|conversation|course|module|content|curriculum|readiness)\b", after):
            return ""
        if heading:
            return "yes" if trusted else ""
        if _GENERAL.search(clause) and not (_FIRST.search(clause) or named.search(clause)) and not re.search(r"(?i)\b(?:auditors?|regulators?)\b", clause):
            return ""
        if not trusted:
            own = attribution.own_voice(sent, s) or re.search(r"(?i)\bour\b[^.;]{0,60}\b(?:which|that) (?:is|has been) (?:independently )?(?:certified|audited|attested)\b", before[-120:]) or (named.search(before[-160:]) and re.search(
                r"(?i)\b(?:is|are|has|have|holds?|maintains?|achieved|obtained|received|completed|undergoes|certified|complian\w+|attested|audited)\b", clause)) \
                or re.search(r"(?i)\b(?:certified|complian\w+|attested|audited|certifications?)\b", clause) and len(sent) < 160 and not re.search(r"(?i)\b(?:your|you|customers?|clients?)\b", clause)
            return "yes" if own else ""
        if re.match(r"(?i)[^.]{0,40}?\bis (?:an?|the) (?:\w+ ){0,4}(?:standard|specification|framework|extension)\b", after) and not (_FIRST.search(after) or named.search(after)):
            return ""
        if before.strip().lower() in ("", "a", "an", "the") and not (_FIRST.search(after) or named.search(after)) and re.match(
                r"(?i)[\s:v\d.]*(?:(?:type\s*\w+\s*)?(?:reports?|audits?|certifications?|attestations?)\s+)?(?:is (?:an?|the) (?:[\w-]+ ){0,4}(?:auditing|audit|attestation|reporting|examination)\b|(?:verifies|demonstrates|proves|shows|means|indicates|evaluates|assesses|examines) (?:that )?(?:an?|the|how|whether) )", after):
            return ""
        if re.match(r"(?i)[\s:v\d.]*(?:standard\s+)?(?:defines|specifies|sets out|establishes|provides (?:a |an )?(?:framework|guidelines|requirements)|requires|applies to|was (?:developed|created|published))\b", after) \
                and not before.strip() and not (_FIRST.search(after) or named.search(after)):
            return ""
        return "yes"
    if kind not in CONTROLS:
        return ""
    if kind == "incident_response" and re.search(r"(?i)management|handling", sent[s:e]):
        # Bare "incident management" often names a product; tie it to security or to an owned process.
        if not re.search(r"(?i)(?:security|privacy|cyber|data|breach)[ -]?(?:\w+ )?$", sent[max(0, s - 25):s] + re.split(r"(?i)incident", sent[s:e])[0]) \
                and not re.search(r"(?i)(?:our|we (?:have|maintain|follow|operate)|documented|formal|established?)\s+(?:\w+\s+){0,3}$", before[-40:]) \
                and not (re.search(named.pattern + r"'s\s+(?:\w+\s+){0,2}$", before[-60:], re.I) and re.match(r"(?i)\s+(?:polic|procedure|process|plan|program)", after)):
            return ""
        if re.search(r"(?i)\b(?:product|platform|software|tool)s? (?:to|for|that)\b.{0,30}$", before[-60:]):
            return ""
    if kind == "pen_test" and (attribution.TEST_PROHIBITION.search(sent) or re.search(r"(?i)\b(?:may|can|permitted to|allowed to) (?:conduct|perform|carry out)|self-service|customer(?:-led|-initiated| initiated)|your (?:own )?(?:pen)|without (?:prior|our)", sent)):
        return ""
    if _STORY.search(sent) or _INCIDENTAL.search(sent[:s][-160:]) or (kind != "dlp_controls" and _PRODUCT_AID.search(before[-120:])):
        return ""
    if _PRODUCT.search(clause) or _OBLIGES_OTHERS.search(clause) or re.search(r"(?i)\b(?:you(?:'ll| will) learn|in this (?:[\w-]+ ){0,2}(?:series|guide|article|webinar|ebook|session|course)|your clients|your prospects)\b", sent):
        return ""
    if _GENERAL.search(clause) and not (_FIRST.search(clause) or named.search(clause) or re.search(r"(?i)\b(?:the )?(?:company|processor|data importer|service provider|supplier|vendor)\s+(?:shall|will|maintains|has)\b", clause)):
        return ""
    if kind == "cyber_insurance" and re.match(r"(?i)insurance|errors|proof|evidence|certificate", sent[s:e]) and not re.search(r"(?i)cyber|security|privacy|data breach|technology|e&o|errors", sent + " "):
        return ""
    if kind == "cyber_insurance" and re.search(r"(?i)\b(?:limit(?:ation)? of liability|liability (?:cap|limit)|shall not exceed|in no event)\b", clause):
        return ""
    if kind == "cyber_insurance" and re.search(r"(?i)\b(?:premiums?|discounts?|savings?|insurability|get a quote|brokers?|underwrit\w+|partner(?:ship)? program(?:me)?|insurance (?:program(?:me)?|readiness|requirements?|partners?))\b", clause) \
            and not re.search(r"(?i)\b(?:we|company)\s+(?:also\s+)?(?:maintain|carry|hold|have)\b", clause):
        return ""  # insurance offered or explained to customers
    if kind == "dlp_controls" and re.search(r"(?i)\b(?:customers?|admins?|administrators?|workspace|organi[sz]ation owners?|enterprise plan|\bapi\b|export controls?|eDiscovery|casb|feature)\b", clause) \
            and not re.search(r"(?i)\b(?:internal|employees?|endpoints?|corporate|our (?:staff|devices|laptops))\b", clause):
        return ""
    if re.search(r"(?i)\b(?:vendors?|suppliers?|sub-?processors?|third[- ]part(?:y|ies)|(?:cloud|hosting) providers?)\b[^.]{0,60}$", before) and \
            kind != "pen_test" and not re.search(r"(?i)\b(?:we|our)\b", before[-40:]):
        return ""
    if re.search(r"(?i)\b(?:vendors?|suppliers?|sub-?processors?)\b[^.;]{0,80}\b(?:have|maintain|must|are required|their)\b", before[-160:]):
        return ""
    if re.search(r"(?i)\b(?:assess|evaluat|review|vet|audit|monitor|check)\w*\s+(?:(?:our|its|all|each|potential|prospective|new|third[- ]party)\s+){0,2}(?:vendors?|suppliers?|sub-?processors?|third[- ]part(?:y|ies))(?:'|s'|s|')", before[-260:]):
        return ""  # controls the supplier looks for in its own vendors
    if kind in ("bcp_dr", "incident_response") and re.search(r"(?i)\binsurance\s+(?:(?:coverage|cover|polic(?:y|ies))\s+)?(?:relevant to|relating to|related to|covering|for|against|that covers)\b[^.;]{0,80}$", before[-120:]):
        return ""  # what an insurance policy covers
    if not trusted:
        return "yes" if (_FIRST.search(clause) or named.search(before[-120:])) and kind in ("pen_test", "cyber_insurance") and _OWNS.search(clause) else ""
    if heading:
        return "yes"
    return "yes" if (_OWNS.search(clause) or _named_subject(named, before[-160:], after)) else ""


_PORTAL = r"(?:(?:trust|security|compliance)\s*(?:cent(?:er|re)|portal|hub|room|page)|data\s*room|trust\.[\w-]+\.[a-z.]+)"
_GATE_MORE = re.compile(r"(?i)\b(?:(?:up)?on (?:your|the [\w ]{2,25}?'s|[\w]+'s|reasonable|prior|written|customer'?s?|client'?s?)\s+(?:written |reasonable |prior )?request|"
                        r"(?:sign(?:ing|ed)?|accept(?:ing|ance of)?|execut\w+|completion of|complet\w+|requir\w+|need\w*|subject to|with|under|via|through|behind)\s+(?:(?:an?|our|the|mutual|signed|executed|standard)\s+){0,3}(?:m?nda|non[- ]?disclosure)|"
                        r"m?nda (?:must|needs to|has to|will need|is needed|required|workflow)|"
                        r"(?:to |please |can |may |could )?request(?:ing)? (?:(?:a|an|the|our|your|access to|copies of|copy of|full|latest|current|most recent)\s+){1,4}(?:[\w/:-]+\s+){0,4}?(?:reports?|certificates?|certifications?|summary|documentation|attestations?|dpa|addendum|agreement)|"
                        r"(?:available|provided|shared|accessible|accessed|obtained|requested|distributed|found|viewed|reviewed|share[sd]?|provide[sd]?|offers?|obtain|access(?:ing)?|get|view|review|request|uploaded)\b[^.;]{0,90}?\b(?:in|on|at|via|through|from|to|by visiting)\s+(?:(?:our|the|their|its|a|[\w.-]+(?:'s)?)\s+){0,3}" + _PORTAL + r"|"
                        r"(?:available|provided|shared|released) (?:to|for) (?:approved|verified|authori[sz]ed|existing|prospective|qualified)\b|"
                        r"(?:will|shall|can|may|are happy to|happy to) (?:provide|share|supply|furnish|make available|give)\b[^.;]{0,120}?\b(?:up)?on request|"
                        r"(?:can|may) be (?:accessed|viewed|reviewed|released|supplied)\b[^.;]{0,60}?(?:request|nda|non[- ]?disclosure)|"
                        r"(?:contact|e-?mail|write to|reach out to|get in touch with|speak (?:to|with)|ask)\s+(?:us|sales|support|[\w.+-]+@[\w.-]+|(?:your|our|the)\s+(?:[\w-]+\s+){0,2}?(?:manager|executive|representative|rep|team|contact|support|department|officer))\b[^;]{0,40}?\b(?:for|to (?:get|obtain|receive|request|access|view))\s+(?:(?:a|an|the|our|your|latest|current|full|most recent|copy of|access to)\s+){0,4}(?:[\w/:-]+\s+){0,4}?(?:copy|copies|reports?|certificates?|summary|access|documentation)\b|"
                        r"(?:reports?|certificates?|copy|copies|summary|documentation)\b[^.;]{0,30}?\b(?:can|may) be (?:requested|obtained)\s+(?:by|from|via)\b|"
                        r"available (?:by|via|through) (?:e-?mail|your account)|"
                        r"(?:may|can) request,? (?:in writing,? )?[^.;]{0,60}?\bprovide\b)")
_OPEN = re.compile(r"(?i)\b(?:available for (?:public |free )?download|publicly (?:available|accessible)|general distribution|is public\b|without (?:an? )?(?:nda|request)|no nda|free(?:ly)? (?:to )?download)")
_GATE_NOUN = r"(?:reports?|certificates?|certifications?|summary|summaries|attestations?|letters?|results|copy|copies|documentation|documents|polic(?:y|ies)|plans?|evidence|proof|audits?|data\s*room|aoc)"


def _gate_match(sent):
    return _GATE_PROSE.search(sent) or _GATE_MORE.search(sent)


def _gated_prose(kind, sent, s, e):
    if kind in ("dlp_controls", "vuln_disclosure"):
        return False
    sent = attribution.norm(sent)
    # "A is public; B needs an NDA": judge the part that names this document.
    cut = max(sent.rfind(";", 0, s), -1)
    stop = sent.find(";", e)
    part = sent[cut + 1:stop if stop >= 0 else len(sent)]
    if _OPEN.search(part) and not re.search(r"(?i)\bm?nda\b|non[- ]?disclosure|request", part):
        return False
    more = _GATE_MORE.search(part)
    if more and abs(more.start() - (s - cut - 1)) <= 220 and not re.search(r"(?i)\b(?:returned|deleted|property of)\b", part):
        near = sent[max(0, s - 80):e + 90]
        nda = re.search(r"(?i)\bm?nda\b|non[- ]?disclosure", more[0])
        if (nda and kind in CERTS | {"pen_test"}) or re.search(rf"(?i)\b{_GATE_NOUN}\b", near):
            if not (kind == "soc3" and not nda and not re.search(r"(?i)request", more[0])):
                return True
    m = _GATE_PROSE.search(sent)
    if not m or abs(m.start() - s) > 200:
        return False
    if not re.search(r"(?i)report|certif|summary|attestation|letter|results|copy|copies|documentation|polic|plan|evidence|proof|audits?\b|data ?room", sent[max(0, m.start() - 90):m.end() + 90]):
        return False
    near = sent[max(0, s - 60):e + 70]
    if re.search(r"(?i)\b(?:download|publicly available|available (?:on|at) (?:our|the) website)\b", sent) and not re.search(r"(?i)nda|request", sent):
        return False
    if re.search(r"(?i)\b(?:audit rights?|right to audit|on-site|information necessary)\b", sent) and not re.search(_DOCNOUN, near, re.I):
        return False
    return bool(re.search(rf"(?i)\b{_DOCNOUN}\b|\b(?:copies|audits|data ?room)\b", near))


_FOLLOWS = re.compile(r"(?i)^(?:(?:please\s+)?(?:contact|e-?mail|write to|reach out|get in touch)\b|(?:the|this|current|latest|full|these|that|those|our|a|an|full|copies|copy|summary|summaries|results|reports?|certificates?|certifications?|it|they|customers?|clients?|you|if you|to (?:obtain|access|request|view|get)|for access|access)\b)")
_BLANKET = re.compile(r"(?i)\b(?:certificates|certifications|audit reports|(?:compliance|security|audit|attestation) reports|reports)\b")
_POLICY_GATE = re.compile(r"(?i)(?:(?:up)?on (?:written )?request|(?:can|may) (?:request|obtain)|request (?:a|an|our|the) (?:copy|signed)|available (?:by|via|through) request|(?:will|can) (?:provide|send|supply)[^.]{0,40}request)")


def _follow_on(kind, sent, nxt):
    """'We run annual tests. The report is available on request.'"""
    if not nxt or kind in ("dlp_controls", "vuln_disclosure") or len(nxt) > 400 or not _FOLLOWS.match(nxt) or attribution.is_question(nxt):
        return False
    if any(k != kind for k in kinds_in(nxt)):
        return False
    n = attribution.norm(nxt)
    if kind == "cyber_insurance" and re.search(r"(?i)\b(?:documentation|documents?|proof|evidence)\b[^.]{0,30}?(?:up)?on request", n):
        return True
    return bool(_gate_match(n) and re.search(r"(?i)\b(?:reports?|certificates?|certifications?|summary|summaries|results|copy|copies|attestations?|letter)\b", n[:120])
                and not _OPEN.search(n) and _gated_prose(kind, "report " + n, 0, 0))


def blanket_gate(text):
    """A page-level statement that certificates and reports must be requested."""
    for s in attribution.sentences(text[:60000]):
        n = attribution.norm(s)
        if len(n) > 350 or not _BLANKET.search(n) or kinds_in(n) or attribution.is_question(n):
            continue
        if re.search(r"(?i)\b(?:shall|dpa|agreement|sub-?processors?|vendors?|suppliers?|such as|any certifications|it holds|your)\b", n):
            continue
        if re.search(r"(?i)\b(?:(?:up)?on request|request(?:ing)? (?:access|(?:our |the )?(?:certificates|certifications|reports|audit))|(?:can|may) be requested|"
                     r"(?:accept|sign|agree to|under|requires?)\w*\s+(?:(?:an?|our|the|mutual)\s+)?(?:m?nda|non[- ]?disclosure)|(?:m?nda|non[- ]?disclosure agreement) (?:must|is required))", n):
            return s
    return ""


_REACH = r"(?:please\s+|kindly\s+)?(?:contact|e-?mail|write to|reach out to|get in touch with|speak (?:to|with))\s+(?:us|sales|support|[\w.+-]+(?:@|\(at\))[\w.-]+|(?:your|our|the)\s+(?:[\w-]+\s+){0,3}?(?:manager|executive|representative|team|support|department|officer|contact))"
_CONCLUDE = r"(?:(?:the\s+)?(?:conclusion|execution|signing)\s+of|(?:enter into|conclude|sign|execute|obtain|receive|get|request|arrange|put in place|agree))\s+(?:(?:a|an|our|the|copy of)\s+){0,2}"


def _contact_offer(s, prev):
    """'To enter into a data processing agreement, please contact us.'"""
    if not re.search(r"(?i)" + _REACH, s) or re.search(r"(?i)\b(?:signed|countersigned|executed|amend\w*|changes?|updates?|notif\w*|questions?|queries|enquir\w+|inquir\w+|https?:|download|available (?:at|here|on our))\b", s):
        return False
    dpa = TYPES["dpa"][1]
    s = re.sub(r"(?i)\b(art|sec|no|para)\.", r"\1", s)
    s = re.sub(r"(\d)\.(\d)", r"\1-\2", s)
    if re.search(rf"(?i)\b(?:to|for|in order to)\s+{_CONCLUDE}(?:{dpa})\b[^.?!]{{0,120}}?{_REACH}", s) or re.search(rf"(?i){_REACH}[^.?!]{{0,40}}?\b(?:to|for|in order to)\s+{_CONCLUDE}(?:{dpa})\b", s):
        return True
    return bool(re.search(rf"(?i)\b(?:to|for)\s+{_CONCLUDE}(?:such an? |this |that )(?:agreement|addendum|dpa)\b[^.?!]{{0,40}}?{_REACH}", s) and "dpa" in kinds_in(prev))


def policy_offers(text, names=()):
    """A DPA or subprocessor list that the page says is supplied on request."""
    named = _named(names)
    prev = ""
    for s in attribution.sentences(re.sub(r"\b(Art|art)\.\s*(?=\d)", r"\1 ", text[:100000])):
        last, prev = prev, s
        if len(s) <= 400 and not attribution.is_question(s) and _contact_offer(s, last):
            yield "dpa", s if "dpa" in kinds_in(s) else f"{last} {s}"[-400:]
            continue
        if len(s) > 400 or not _POLICY_GATE.search(s) or attribution.is_question(s):
            continue
        for kind, a, b in kinds_spans(s):
            if kind not in ("dpa", "subprocessors"):
                continue
            before, after = attribution.clause_around(attribution.norm(s), a, b)
            g = re.match(r"(?i)\s*(?:\([^)]{0,12}\)\s*)?(?:list\s+)?(?:(?:is|are|will be|can be|may be)\s+)?(?:(?:also\s+)?(?:available|provided|supplied|shared|made available|offered)\s+)?(?:(?:to|for)\s+(?:\w+\s+){0,3})?(?:up)?on (?:written )?request", after) \
                or re.search(r"(?i)(?:(?:up)?on (?:written )?request,? (?:we|[\w.-]+) (?:will |can |shall )?(?:provide|offer|supply|send|share)|(?:can|may) (?:request|obtain)|request)\s+(?:(?:a|an|our|the|copy of|current)\s+){0,3}$", before[-80:])
            if not g:
                continue
            if kind == "subprocessors" and not re.search(r"(?i)list|register", before[-40:] + s[a:b] + after[:15]):
                continue
            if re.search(r"(?i)\b(?:signed|countersigned|executed|amend\w*|changes?|updates?|notif\w*|delete|deletion|return|copy of (?:the|this)|https?:|available (?:at|here|on our))\b", before[-60:] + after[:80]):
                continue
            if _FIRST.search(s) or named.search(before[-120:]) or re.search(r"(?i)" + _REACH, s):
                yield kind, s
                break


# ---------- whole documents ----------
_CERT_MARK = re.compile(r"(?i)certificate of (?:registration|approval|conformity|conformance|compliance|assurance)|this is to certify|hereby (?:certifies|confirms)|"
                        r"certif(?:ies|y) that|has been (?:assessed|audited) and (?:found|certified|approved)|conforms? to the requirements|"
                        r"certificate (?:no|number|id|#)|attestation of compliance|\bcertificate\b")
_SOC_MARK = re.compile(r"(?i)independent service auditor|service auditor'?s report|report on (?:controls at a service organi[sz]ation|[\w .,&'-]{2,60}?'s description of its)|"
                       r"system and organi[sz]ation controls|soc for service organi[sz]ations|management'?s assertion")
_GENERIC_LABEL = re.compile(r"(?i)^(?:here|download(?:\s+(?:pdf|now|file|here|certificate|report|document|\(pdf\)))?|view(?:\s+(?:pdf|certificate|report|document|more|file))?|"
                            r"(?:(?:access|get)\s+(?:the\s+)?)?(?:certification|document|full report|access|download)?(?:\s*(?:certificate|certification|report))?|pdf|\(pdf\)|click here|learn more|read more|open|see (?:more|certificate)|certificate|report|(?:view|see|read) (?:the )?(?:certificate|report|full report)|more|link|[↓↗→>»]+)?$")


def _filename(url):
    return unquote(urlsplit(url).path.rstrip("/").rsplit("/", 1)[-1])


def _pdf_body(doc):
    return "\n".join(l for l in tidy(doc.extracted_text).splitlines() if not re.match(r"(?:Public PDF document|PDF Title|PDF Subject):", l))


def _doc_title(doc):
    """Prefer the link text that led here over an opaque filename."""
    link = (getattr(doc, "link_title", "") or "").strip()
    link = re.sub(r"(?i)^(?:download|view|read|see|open)\s+(?:the\s+|our\s+)?|\s*[\(\[]?pdf[\)\]]?\s*$|\s*\(?\d[\d.]*\s*[kmg]b\)?\s*$", "", link).strip(" ↗→↓.")
    meta = str((doc.pdf_metadata or {}).get("title") or "")
    fname = _filename(doc.final_url)
    cands = [c for c in (link if not _GENERIC_LABEL.match(link) and len(link) <= 120 else "", meta if doc.is_pdf else doc.title) if c]
    for c in cands:
        if c.lower() in (fname.lower(), "") or re.search(r"(?i)^(?:untitled|microsoft (?:word|powerpoint)|document\d*|powerpoint presentation)", c):
            continue
        c = re.sub(r"(?i)\.(?:pdf|docx?|pptx?|xlsx?)$", "", c)
        if kinds_in(loosen(c), True) or c == link and not (doc.is_pdf and kinds_in(loosen(fname))):
            return loosen(c) if "_" in c else c
    if cands and not doc.is_pdf:
        return cands[0]
    if doc.is_pdf and not kinds_in(loosen(fname)):
        return cands_ok(cands, fname) or ("" if _opaque(fname) else loosen(fname))
    if not _opaque(fname):
        return loosen(fname) if doc.is_pdf else (cands[0] if cands else fname)
    return cands[0] if cands and cands[0] != fname else ""


def cands_ok(cands, fname):
    return next((c for c in cands if c != fname and not _opaque(c) and not re.search(r"(?i)^(?:untitled|microsoft|powerpoint|document\d*$)", c)), "")


def _opaque(name):
    stem = re.sub(r"\.\w+$", "", name)
    return not re.search(r"[A-Za-z]{4,}", stem) or (len(stem) >= 12 and sum(ch.isdigit() for ch in stem) >= 3 and not re.search(r"[-_ ]", stem)) \
        or bool(re.fullmatch(r"[0-9a-f-]{16,}|doc(?:ument)?\d*|file\d*|download\d*", stem, re.I))


def _fact_kind(kind):
    if kind in ("soc2", "soc3"):
        return "soc"
    if kind in CERTS:
        return "certificate"
    return {"pen_test": "pen_test", "cyber_insurance": "insurance"}.get(kind, "policy")


def _classify_pdf(doc):
    """Return (kinds, title, body) for a PDF treated as one document."""
    body = _pdf_body(doc)
    title = _doc_title(doc)
    lines = [l.strip() for l in body.splitlines() if len(l.strip()) > 2 and not l.strip().isdigit()]
    head = "\n".join(lines[:12])[:900]
    front = " ".join(" ".join(lines[:6])[:200].split())
    flat = " ".join(body[:12000].split())
    by_title = kinds_in(loosen(title), True) if title else []
    by_file = kinds_in(loosen(" ".join((_filename(doc.requested_url), _filename(doc.final_url), str((doc.pdf_metadata or {}).get("served_name") or "")))))
    named = by_title or by_file
    if not named and re.search(r"data handling (?:agreement|addendum)", words(" ".join((title, _filename(doc.final_url), front[:80])))) and _dpa_body(body):
        named = ["dpa"]
    is_soc = bool(_SOC_MARK.search(flat)) and bool(re.search(r"(?i)independent service auditor|service auditor'?s", flat))
    short = len(body) < 15000
    is_cert = short and bool(_CERT_MARK.search(flat)) and bool(re.search(r"(?i)certif|compliance|registration", flat))

    cert_named = [k for k in named if k in CERTS]
    if is_soc and (not named or set(named) & {"soc2", "soc3"} or len(named) == 0):
        ks = [k for k in named if k in ("soc2", "soc3")] or [k for k in kinds_in(head) if k in ("soc2", "soc3")]
        if not ks:
            m = re.search(r"(?i)\bsoc\s*(?:for service organi[sz]ations\s*)?(?:®\s*)?([23])\b|service organi[sz]ations:\s*soc\s*([23])", flat)
            if m:
                ks = [f"soc{m[1] or m[2]}"]
        if ks:
            return ks[:1], (title if by_title else f"{TYPES[ks[0]][0]} report"), body
    if is_cert and (cert_named or not named):
        # Only the standards the certificate is issued against; later "aligned to" mentions do not count.
        m = re.search(r"(?i)(?:requirements? (?:of|stated in)|in accordance with|conforms? to|compliance with|certified (?:to|under|against)|standard:?)\s*(?:the\s+)?(?:standard:?\s*)?((?:iso|cyber essentials|pci).{0,90})", flat)
        span = re.split(r"(?i)\b(?:for|in accordance|which|scope|with|aligned)\b|\.\s", m[1])[0] if m else ""
        stated = [k for k in kinds_in(span) if k in CERTS]
        ks = list(dict.fromkeys(cert_named + (stated if set(stated) & set(cert_named) or not cert_named else [])))
        if len(flat) > 300:
            # A mislabelled link: the file names a different scheme and never mentions this one.
            ks = [k for k in ks if k in by_file or _standard_in(k, flat) or not (stated or re.search(r"(?i)data protection registration|registration reference|information commissioner|iso\s*\d{4,5}", flat))]
            if not ks:
                return [], loosen(_filename(doc.final_url)), body
        if not ks and re.search(r"(?i)\bthis is to certify|hereby certif|certificate of (?:registration|approval)", flat):
            ks = [k for k in kinds_in(flat) if k in CERTS][:1]
        if ks and not by_title:
            title = ""
        if ks:
            return ks, title or " and ".join(TYPES[k][0] for k in ks) + " certificate", body
    rest = [k for k in named if k not in CERTS or (short and not _looks_overview(title) and (not flat.strip() or is_cert or is_soc or _cert_like(flat, title + " " + _filename(doc.final_url))))]
    if rest:
        if "security_policy" in rest and len(rest) > 1:
            rest = ["security_policy"]
        if len(rest) > 1 and not all(k in CERTS for k in rest):
            rest = rest[:1]
        return rest, title, body
    if named and not rest:
        return (["security_policy"] if re.search(r"(?i)security", title) else []), title, body
    ks = kinds_in(loosen(front[:160]))
    overview = bool(re.search(r"(?i)security (?:at|overview|white ?paper|program|practices)|(?:information|data|cloud|platform) security|security (?:and|&) (?:privacy|compliance)|trust (?:and|&) security|white ?paper", front))
    if ks and ks[0] not in CERTS and not (overview and ks[0] != "security_policy"):
        return ks[:1], title or lines[0][:120], body
    if overview and len(body) > 1500 and re.search(r"(?i)security", front) and (not title or re.search(r"(?i)secur|trust|white ?paper|overview", title)):
        return ["security_policy"], title or " ".join(lines[:2])[:120], body
    return [], title or (lines[0][:120] if lines else _filename(doc.final_url)), body


def _standard_in(kind, flat):
    if kind.startswith("iso"):
        return kind[3:] in re.sub(r"\s", "", flat)
    return bool(re.search({"soc2": r"(?i)soc|service organi", "soc3": r"(?i)soc|service organi", "cyber_essentials": r"(?i)cyber\s*essentials",
                           "csa_star": r"(?i)star|cloud security alliance", "pci_dss": r"(?i)pci|payment card"}[kind], flat))


def _cert_like(flat, title):
    """A file named after a standard is a certificate only if it reads like one."""
    if re.search(r"(?i)\b(?:guidance|guide|guidelines?|supplement|requirements and testing|template|checklist|brochure|datasheet|data sheet|white ?paper|ebook|responding to|how to|understanding)\b", loosen(title)):
        return False
    return bool(re.search(r"(?i)\b(?:certif\w+|attest\w+|audit(?:ed|or)?|compliant|compliance|registration|conform\w*|approved|assessed|examination|report)\b", flat[:4000]))


def _offsite(url, names, domains):
    """True for a host that is neither the supplier's nor shared file storage."""
    host = (urlsplit(url).hostname or "").lower()
    dom = registrable_domain(url)
    if not domains or dom in domains or any(host == h or host.endswith("." + h) for h in EXTERNAL_DOC_HOSTS):
        return False
    stems = [re.sub(r"[^a-z0-9]", "", n.lower()) for n in names if len(n) > 2]
    return not any(s and s in re.sub(r"[^a-z0-9]", "", host) for s in stems)


def _mentions(text, names):
    flat = re.sub(r"[^a-z0-9]", "", text.lower())
    return any(re.sub(r"[^a-z0-9]", "", n.lower()) in flat for n in names if len(n) > 2)


def _standards_body(url):
    """Hosts that publish standards and guidance rather than one company's certificate."""
    host = (urlsplit(url).hostname or "").lower()
    return bool(re.search(r"(?:^|\.)(?:[\w-]*standards?|iso|iec|nist|enisa|aicpa[\w-]*|ncsc|owasp|cisecurity|europa|gov|gouv)(?:\.|$)", host))


def _looks_overview(title):
    return bool(re.search(r"(?i)overview|white ?paper|guide|faq|handbook|shared responsibility|checklist", title or ""))


_ROLE_KIND = {"dpa": "dpa", "privacy": "privacy_policy", "subprocessors": "subprocessors", "security": "security_policy"}


def _holder_title(doc, title, names):
    """Name of the page holding a section; skip a leading brand in 'Brand | Privacy policy'."""
    if title.strip().lower() in {n.lower() for n in names}:
        rest = re.split(r"\s+[|–—-]\s+|\s*\|\s*", doc.title or "")[1:]
        return rest[0].strip() if rest else ""
    return title


_DPA_TOPICS = (r"controller", r"processor", r"sub[- ]?process|sub[- ]?contract", r"instructions", r"data subjects?", r"breach", r"delet|return", r"audit")


def _dpa_body(text, need=6):
    low = " ".join((text or "")[:60000].lower().split())
    return sum(bool(re.search(p, low)) for p in _DPA_TOPICS) >= need and bool(re.search(r"\b(?:shall|will|agrees?|undertakes?)\b", low))


def _slug_title(doc):
    segs = segments(doc.final_url)
    t = " ".join(re.sub(r"[_+\-]+", " ", unquote(segs[-1])).split()) if segs else ""
    t = re.sub(r"\.\w{2,5}$", "", t)
    return t[:1].upper() + t[1:]


def _page_kind(doc):
    """The single document an HTML page represents, from its path and title."""
    kind, title = _page_kind_named(doc)
    segs = segments(doc.final_url)
    slug = words(segs[-1]) if segs else ""
    if kind == "dpa" and re.search(r"data handling", slug + " " + words(title)) and not re.search(r"\bdpa\b|processing|protection", slug + " " + words(title)):
        # The name alone is ambiguous: the text must read as a DPA.
        if not _dpa_body(doc.extracted_text):
            return "", title
        if not re.search(r"(?i)handling", title):
            title = "Data handling agreement"
    if kind and segs and not role_of(title)[0] and not kinds_in(title) and (crawl.is_help(doc.final_url) or _RAW_URL.match(title or "")) and role_of(slug)[0]:
        title = _slug_title(doc)
    if not kind and segs and crawl.role_of(slug)[0] == "disclosure" and re.search(r"reporting", slug) and not is_noise(doc.final_url) \
            and re.search(r"(?i)vulnerab|security (?:flaw|issue|problem|bug|weakness)|disclos", doc.extracted_text or ""):
        return "vuln_disclosure", title
    return kind, title


def _page_kind_named(doc):
    segs = segments(doc.final_url)
    title = re.split(r"\s+[|–—-]\s+|\s*\|\s*|\s*::\s*", doc.title or "")
    title = title[0] if len(title[0]) > 3 else (doc.title or "")
    slug = words(segs[-1]) if segs else ""
    if segs and (is_niche(doc.final_url) or is_niche("", title)):
        regs = r"(?i)\b(?:ccpa|cpra|california|hipaa)\b"
        plain_url = re.sub(regs, "", doc.final_url)
        if not (role_of(slug)[0] in ("subprocessors", "dpa") and not is_niche(plain_url) and not is_niche("", re.sub(regs, "", title))):
            return "", title
    link = getattr(doc, "link_title", "")
    for text in (slug, words(title), words(link)):
        if not text or len(text) > 70:
            continue
        role, _ = role_of(text)
        if role == "security" and text == slug and title and not re.search(r"(?i)secur|measures|polic", title) and len(words(title).split()) > 1 and not crawl.is_help(doc.final_url):
            return "", title
        ks = kinds_in(text)
        if role in _ROLE_KIND and not (role == "security" and len(text.split()) > 7):
            if role == "privacy" and re.search(r"cent(?:er|re)|hub", text):
                continue
            if role == "subprocessors" and not re.search(r"processors|processor list|list of", text):
                continue
            return _ROLE_KIND[role], title
        if ks and ks[0] in ("vuln_disclosure", "acceptable_use", "modern_slavery") and len(text.split()) <= 8 and not re.search(r"dashboard|advisories|tracker|database", text):
            return ks[0], title
        if ks and ks[0] in ("incident_response", "bcp_dr") and re.search(r"\b(?:plan|policy|program(?:me)?|statement)\b", text) and (text == slug or (len(slug) <= 5 and text == words(title) and len(text.split()) <= 6)):
            return ks[0], title
        if role in ("trust", "legal", "compliance", "terms"):
            return "", title
        if text == slug and role and role not in ("security_more", "privacy_more", "disclosure", "faq"):
            return "", title
    host = (urlsplit(doc.final_url).hostname or "")
    if not segs and host.startswith("security.") and not doc.platform_tag:
        return "security_policy", title
    return "", title


def _reflow(text):
    """Join hard-wrapped PDF lines into paragraphs."""
    out, cur = [], ""
    for line in text.splitlines():
        line = line.strip()
        if not line or re.search(r"\.{6,}", line):
            if cur:
                out.append(cur)
            cur = ""
            continue
        cur = f"{cur} {line}".strip() if cur else line
        if cur.endswith((".", ":", "?", "!")) or (len(line) < 45 and len(cur) < 60):
            out.append(cur)
            cur = ""
    if cur:
        out.append(cur)
    return "\n".join(out)


def _gated_list(sents, i):
    """'These are shared under NDA:' followed by the documents."""
    for j in range(i - 1, max(-1, i - 10), -1):
        s = attribution.norm(sents[j])
        if s.endswith(":"):
            if len(s) < 300 and re.search(r"(?i)\bm?nda\b|non[- ]?disclosure|(?:up)?on request|(?:can|may) be requested|by request|request access", s) \
                    and not re.search(r"(?i)\b(?:not|never|no longer|vendors?|suppliers?|sub-?processors?|must provide|you (?:must|shall|will)|we (?:require|ask|collect))\b", s) and not _OPEN.search(s):
                return sents[j]
            return ""
        if len(s) > 100 or s.endswith((".", "?")):
            return ""
    return ""


def scan_claims(text, *, trusted, names=(), headings=False, limit=150000, hosts=None):
    """Yield (kind, sentence, verdict, gated) for prose."""
    named = _named(names)
    text = text[:limit]
    if not _KIND.search(text):
        return
    own = lambda w: bool(named.search(w))
    if hosts is None:
        hosts = attribution.host_names(text, own) if names_re_ok(named) else set()
    sents = [s for chunk in text.splitlines() if chunk for s in attribution.sentences(chunk)]
    dc = attribution.dc_by_provider(text)
    for i, sent in enumerate(sents):
        spans = kinds_spans(sent)
        if not spans:
            continue
        nxt = sents[i + 1] if i + 1 < len(sents) else ""
        question = attribution.is_question(sent)
        run_in = trusted and len(sent) <= 50 and sent.endswith(".") and len(sent.split()) <= 5 and len(nxt) > 40 and not re.search(r"\b[a-z]{4}", sent)
        heading = len(sent) <= 70 and (run_in or not sent.endswith(".")) and len(sent.split()) <= 9 and not _OWNS.search(sent)
        done = set()
        for kind, s, e in spans:
            if kind in done or kind not in CERTS and kind not in CONTROLS:
                continue
            done.add(kind)
            if question:
                pol = attribution.answer_polarity(sent, nxt)
                if trusted and kind in CERTS | {"pen_test"} and nxt and _HOW_GET.match(sent) and re.search(r"(?i)\byour\b", sent) and not attribution.is_question(nxt) \
                        and not attribution._NO.match(nxt) and re.search(r"(?i)\bm?nda\b|non[- ]?disclosure|(?:up)?on request", nxt):
                    yield kind, f"{sent} {nxt}"[:400], "yes", True
                    continue
                if attribution.foreign_claim(sent, s, e) or not trusted:
                    continue
                if pol == "negated":
                    yield kind, f"{sent} {nxt}", "denied", False
                elif pol == "affirmed":
                    later = sents[i + 2] if i + 2 < len(sents) else ""
                    yield kind, f"{sent} {nxt}"[:400], "yes", _gated_prose(kind, nxt, 0, min(len(nxt), 20)) or _follow_on(kind, nxt, later)
                elif kind in CERTS | {"pen_test"} and nxt and not attribution.is_question(nxt) and (attribution._ACCESS_Q.search(sent) or _HOW_GET.match(sent)) and not attribution._NO.match(nxt) \
                        and re.search(r"(?i)\b(?:your|you)\b", sent) and (_gated_prose(kind, nxt, 0, min(len(nxt), 20)) or _follow_on(kind, sent, nxt) or re.search(r"(?i)\bm?nda\b|non[- ]?disclosure|(?:up)?on request", nxt)):
                    yield kind, f"{sent} {nxt}"[:400], "yes", True
                continue
            if _FAQ_STYLE_SKIP.search(sent) and len(sent) < 60:
                continue
            if kind in CERTS and (hosts and attribution.held_by_host(sent[:s], hosts, own) or dc and attribution.own_dc_claim(sent[:s])):
                continue
            if trusted and len(sent) <= 100 and not sent.endswith(".") and kind not in ("dlp_controls", "vuln_disclosure") and not _UNSURE.search(sent):
                lead = _gated_list(sents, i)
                if lead and not attribution.foreign_claim(sent, s, e) and not re.search(r"(?i)\byour\b", sent):
                    yield kind, f"{lead} {sent}"[:400], "yes", True
                    continue
            if heading:
                if kind in CONTROLS and trusted and len(nxt) > 40 and not attribution.is_question(nxt) and not _UNSURE.search(sent) \
                        and (re.search(r"(?i)\b(?:has|have|maintain|operat|implement|establish|in place|conduct|perform|follow|documented|carr(?:y|ies)|hold|deploy|use)", nxt)
                             or kind in ("incident_response", "bcp_dr") and re.search(r"(?i)\b(?:will|shall)\s+(?:\w+\s+)?(?:react|respond|investigate|notify|recover|restore)\b", nxt)) \
                        and (_FIRST.search(nxt) or named.search(nxt[:60]) or re.match(r"(?i)^(?:the )?(?:company|processor|provider)\b", nxt)) and not _PRODUCT.search(nxt) and not _UNSURE.search(nxt) \
                        and not (kind == "bcp_dr" and re.search(r"(?i)\binsurance\b", nxt)):
                    later = sents[i + 2] if i + 2 < len(sents) else ""
                    if _follow_on(kind, nxt, later):
                        yield kind, f"{sent}: {nxt} {later}"[:400], "yes", True
                        continue
                    yield kind, f"{sent.rstrip('.')}: {nxt}"[:400], "yes", _gated_prose(kind, sent + " " + nxt, s, e)
                    continue
                if run_in:
                    continue
                if kind in ("bcp_dr", "incident_response", "pen_test") and trusted and not _UNSURE.search(sent) and not _PRODUCT.search(sent):
                    lead = _list_lead(sents, i, named)
                    if lead:
                        yield kind, f"{lead} {sent}"[:400], "yes", False
                        continue
                if not (headings and trusted):
                    continue
                if re.search(r"(?i)\b(?:your|ready|readiness|faq|what|how|why|guide|vs|template|more|\d+\s+controls)\b", sent) or re.search(r"[·•]|: ?(?:A|CC)\.?\d", sent):
                    continue
                if kind in CONTROLS and kind not in ("pen_test", "cyber_insurance", "dlp_controls"):
                    continue
            if not heading and _fragment(sent, named):
                continue
            verdict = claim_ok(kind, sent, s, e, trusted=trusted, named=named, heading=heading)
            if verdict == "yes" and kind in CERTS and re.search(r"(?i)(?:up)?on (?:the )?execution of (?:an? |the )?(?:m?nda|non[- ]?disclosure)", sent):
                yield kind, sent, "yes", True
                continue
            if not verdict and trusted and not heading and kind in CERTS and named.search(sent[:s]) and re.search(r"(?i)(?:up)?on (?:the )?execution of (?:an? |the )?(?:m?nda|non[- ]?disclosure)", sent) \
                    and not attribution.foreign_claim(sent, s, e):
                yield kind, sent, "yes", True
                continue
            if not verdict and trusted and not heading and kind in CERTS | {"pen_test"} and _access_offer(kind, sent, s, e, named):
                yield kind, sent, "yes", True
                continue
            if verdict == "yes" and not heading and not _gated_prose(kind, sent, s, e) and _follow_on(kind, sent, nxt) \
                    and len({k for k, _, _ in spans if k in CERTS | {"pen_test"}}) == 1:
                yield kind, (f"{sent} {nxt}" if len(sent) + len(nxt) < 300 else f"{TYPES[kind][0]}: {nxt}")[:400], verdict, True
                continue
            if verdict:
                yield kind, sent, verdict, verdict == "yes" and _gated_prose(kind, sent, s, e)


def _list_lead(sents, i, named):
    """'How we protect data:' followed by short items."""
    for j in range(i - 1, max(-1, i - 10), -1):
        s = sents[j]
        if s.endswith(":"):
            own = re.search(r"(?i)\b(?:we|our)\b", s) or named.search(s)
            if own and len(s) < 300 and not re.search(r"(?i)\b(?:you can|customers can|help|features?|your (?:team|organi)|sub-?processors?|vendors?|suppliers?|third[- ]part|not|never|following (?:data|information|purposes)|use your|share)\b", s) \
                    and re.search(r"(?i)secur|protect|maintain|resilien|controls?|measures|safeguard|monitor|practices|in place|implement|program", s):
                return s
            return ""
        if len(s) > 80 or s.endswith((".", "?")):
            return ""
    return ""


_HOW_GET = re.compile(r"(?i)^(?:how|where)\s+(?:can|do|could|may)\s+(?:i|we|customers?|clients?|(?:my|our) (?:[\w-]+ ){0,2}(?:team|company|organi[sz]ation|department))\s+(?:get|obtain|request|access|see|view|receive|find)\b")


def _access_offer(kind, sent, s, e, named):
    """'If you would like access to our X report, sign our NDA.'"""
    t = attribution.norm(sent)
    before, after = attribution.clause_around(t, s, e)
    if len(t) > 500 or not re.search(r"(?i)\bm?nda\b|non[- ]?disclosure|(?:up)?on request|request access|to request|(?:contact|e-?mail)\b.{0,60}\bfor\b", t):
        return False
    if not (re.search(r"(?i)\bour\s+(?:[\w-]+\s+){0,3}$", before[-50:]) or named.search(before[-60:]) or (named.search(before[-160:]) and re.search(r"(?i)\bits\s+(?:[\w-]+\s+){0,2}$", before[-40:]))):
        return False
    if re.search(r"(?i)\byour\s+(?:own\s+)?$", before[-20:]) or attribution.foreign_claim(t, s, e) or re.search(r"(?i)\b(?:in progress|planned|working towards?|not yet|do not|don't|no longer)\b", t):
        return False
    return _gated_prose(kind, t, s, e)


def _trusted(doc, kind=""):
    if kind in ("dpa", "security_policy"):
        return True
    segs = [s.lower() for s in segments(doc.final_url)]
    if segs and (segs[0] in ("platform", "product", "products", "features", "solutions") or segs[0].startswith("why-")) and not any(crawl._OWN_AREA.match(s) for s in segs[1:]):
        return False  # product marketing
    if re.search(r"(?i)\b(?:training|managed (?:soc|detection|security))\b", (doc.title or "").split("|")[0]):
        return False
    role, score = classify(doc.final_url, getattr(doc, "link_title", ""))
    trole, _ = role_of(re.split(r"\s+[|–—]\s+", doc.title or "")[0])
    good = {"trust", "security", "compliance", "certificate", "dpa", "resilience", "disclosure", "ai", "security_more", "privacy_more"}
    if doc.platform_tag and "trust" in doc.platform_tag.lower():
        return True
    if role == "security_more" and segs and crawl.is_help(doc.final_url) and re.search(r"(?:security|privacy|trust) (?:and )?(?:security|privacy|trust) (?:information|overview|faqs?)$", words(segs[-1])):
        return True
    if role == "privacy_more" and not re.search(r"(?i)enterprise|product|data protection", doc.final_url + " " + doc.title):
        role = ""
        trole = trole if trole != "privacy_more" else ""
    if not doc.is_pdf and segs and not any(crawl._OWN_AREA.match(s) for s in segs[:-1]) \
            and not (urlsplit(doc.final_url).hostname or "").startswith(("trust", "security.", "legal.", "compliance.", "help.", "support.", "docs.")):
        where = words(segs[-1])
        if re.search(r"\binsurance\b", where) and not re.search(r"\b(?:certificate|proof|evidence|confirmation|our)\b", where):
            return False  # a standalone page about insurance is usually selling or explaining it
    if "resilience" in (role, trole) and role in ("resilience", ""):
        # These topics are often sold as products; trust the page only when it reads as the supplier's own.
        where = " ".join(words(s) for s in segments(doc.final_url)) + " " + (doc.title or "").lower()
        if not re.search(r"\b(?:polic(?:y|ies)|plan|statement|program(?:me)?|security|trust|legal|compliance|overview|our)\b", where):
            return False
    if role in good and score >= 40 or (trole in good - {"security_more", "privacy_more"} and not is_noise(doc.final_url)):
        return not (doc.discovery_source == "homepage" and not segs_have(doc))
    return False


def segs_have(doc):
    return bool(segments(doc.final_url))


def _registry(doc, vendor_name):
    u = urlsplit(doc.final_url)
    if (vendor_name and u.scheme == "https" and re.fullmatch(r"/star/registry/[^/]+(?:/services/[^/]+)?/?", u.path)
            and re.fullmatch(r"STAR Registry (?:Listing|Entries) for " + re.escape(vendor_name.strip()) + r"(?: \| CSA)?", doc.title, re.I)
            and re.search(r"\bSTAR Level [12]\b", doc.extracted_text, re.I)):
        return row("csa_star", doc.title, PUBLIC, doc.final_url, "CSA STAR registry listing for this organisation.", "Registry")
    return None


def _unread_reason(doc):
    note = getattr(doc, "unread_reason", "")
    if note:
        return note
    if doc.outcome == "skipped":
        return doc.note or "Not opened before time ran out."
    if doc.outcome == "js_shell":
        return "The page only loads with JavaScript."
    if doc.http_status in (401, 403, 429) or doc.outcome == "blocked":
        return f"The site refused access (HTTP {doc.http_status})." if doc.http_status and doc.http_status != 200 else "The site showed a bot check."
    if doc.outcome == "timeout":
        return "The page timed out."
    if doc.is_pdf and not _pdf_body(doc).strip() and (doc.pdf_metadata or {}).get("extracted_text_chars", None) == 0:
        return "This PDF has no readable text; it looks like a scanned image. Open it to check the details."
    if doc.is_pdf and doc.outcome != "ok":
        return doc.note or "The PDF could not be read."
    if "PDF" in (doc.note or "") and doc.outcome == "error":
        return doc.note
    if doc.outcome == "error" and doc.discovery_source == "homepage" and "SSRF" not in (doc.note or ""):
        return "The site could not be reached."
    if doc.outcome in ("http_error", "error") and (doc.http_status or 0) >= 500:
        return f"The site returned HTTP {doc.http_status}."
    return ""


def _listing_kinds(item):
    title = loosen(item["title"])
    # Material that helps customers comply is a real document, but not the supplier's certificate.
    if re.search(r"(?i)compliance with|how .{1,40} (?:supports?|helps?)|your compliance|shared responsibility|supporting|\bguide\b|supports? (?:your|customer)", title):
        return ["other"]
    ks = kinds_in(title, True)
    if not ks and item.get("filename"):
        ks = kinds_in(loosen(item["filename"]), True)
    if not ks:
        cat = kinds_in(loosen(item.get("category", "")))
        ks = [k for k in cat if k in ("pen_test", "cyber_insurance")]
        if not ks and re.search(r"(?i)\b(?:information )?security (?:and compliance )?(?:overview|faqs?|white ?paper)|white ?paper.*security|security.*faqs?", title):
            ks = ["security_policy"]
    if len(ks) > 1 and not all(k in CERTS for k in ks):
        pref = [k for k in ks if k != "security_policy"] if ks[0] != "security_policy" else ks
        ks = (pref or ks)[:1]
    return ks or ["other"]


def platform_links(doc):
    """Links, or bare addresses in the text, to a centre the kit will not read."""
    found = [h for h, _, _ in doc.discovered_links]
    if re.search(r"(?i)(?:vanta|drata|safebase|wolfia|whistic)\.", doc.extracted_text or ""):
        found += [m.rstrip(".,);") for m in re.findall(r"https?://[^\s<>\"')\]]+", doc.extracted_text)]
    for href in found:
        try:
            host = (urlsplit(href).hostname or "").lower()
        except ValueError:
            continue
        if host.split(".")[0] in ("cdn", "assets", "static", "help", "support", "docs", "status", "blog", "images", "media", "try", "go", "get", "info", "learn", "community", "developers", "developer", "api", "marketing", "pages", "resources"):
            continue
        if browser.fetch_restriction("", href) or browser.login_gated(href):
            yield href, platform_of(href)


def unread_centre(href):
    rule = browser.fetch_restriction("", href)
    name = rule[0] if rule else browser.login_gated(href)
    return FetchedDocument(href, href, None, "blocked", "Trust & Security", platform_tag=f"{name.capitalize()} Trust Centre",
                           discovery_source="page_link", unread_reason=browser.NO_FETCH_REASON if rule else browser.LOGIN_GATED_REASON,
                           terms_url=rule[1] if rule else "")


def _brand(name, documents):
    """'acmehq' is usually written 'Acme' on its own site."""
    m = re.fullmatch(r"(?:get|try|use|join|go)?([a-z]{4,}?)(?:hq|hr|crm|app|ai|inc|labs|software|networks|group|plc|tech|io|online)?", name.lower())
    if not m or m[1] == name.lower():
        return ""
    sample = " ".join(f"{d.title} {d.extracted_text[:4000]}" for d in documents[:8] if d.outcome == "ok")
    return m[1] if len(re.findall(rf"(?i)\b{m[1]}\b", sample)) >= 2 else ""


CHECK_CENTRE = "Check the trust centre for the document."


def _shared_app(url):
    """A page inside a platform's own application, such as a login or one customer's profile path."""
    u = urlsplit(url)
    host = (u.hostname or "").lower()
    on = any(host.endswith("." + d) for d in PLATFORMS.values()) or bool(browser.platform_domain(host))
    return on and host.split(".")[0] in ("app", "login", "auth", "accounts", "my", "dashboard", "share", "public", "portal")


def _own_centres(centres, names, domains):
    """Drop links into a platform's application that are not this supplier's centre."""
    def read(c):
        return c.outcome == "ok" and not getattr(c, "unread_reason", "")
    own_read = any(read(c) and registrable_domain(c.final_url) in domains for c, _ in centres)
    keep = []
    for c, plat in centres:
        if _shared_app(c.final_url) and not read(c) and c.discovery_source not in ("extra_url", "homepage"):
            path = urlsplit(c.final_url).path
            if own_read or not segments(c.final_url) or re.search(r"(?i)/(?:log-?in|sign-?in|auth|oauth|sso)(?:/|$)", path):
                continue
            first = segments(c.final_url)[0].lower()
            if re.fullmatch(r"[a-z0-9-]+\.[a-z.]{2,8}", first) and not _mentions(first, names):
                continue  # another company's profile
        keep.append((c, plat))
    return keep


_SEC_TOPICS = (r"encrypt", r"access control|role[- ]based|least privilege|multi[- ]?factor|\bmfa\b|two[- ]factor|single sign", r"backup|disaster recovery|business continuity|redundan|failover",
               r"pen(?:etration)? test|vulnerabilit", r"incident", r"iso[ /a-z]*27001|soc ?2|cyber essentials", r"monitor|logging|audit log", r"gdpr|data protection|data residency|hosted in")


def _overview_page(doc, role, score, names):
    """A trust or security page on the main site that describes the supplier's own security posture."""
    segs, foreign = crawl._strip_locale(segments(doc.final_url))
    if foreign or not segs or len(segs) > 2 or doc.platform_tag or crawl.is_help(doc.final_url) or len(doc.extracted_text) < 1200:
        return False
    if any(s.lower() in crawl._SOFT_NOISE for s in segs[:-1]) or attribution.page_context(doc.final_url) or is_niche(doc.final_url):
        return False
    slug = words(segs[-1])
    if role == "trust" and score >= 90:
        pass
    elif role in ("security_more", "compliance") and score >= 50 and len(slug.split()) <= 4 and re.search(
            r"(?:^| )(?:(?:data|information|cloud|enterprise|platform|customer) security|security (?:and )?(?:privacy|compliance|trust)|(?:privacy|trust|compliance) (?:and )?security)$", slug) \
            and not re.search(r"\b(?:chain|network|endpoint|email|ot|iot|api|web|application|offensive|managed)\b", slug):
        pass
    else:
        return False
    low = doc.extracted_text[:60000].lower()
    topics = sum(bool(re.search(p, low)) for p in _SEC_TOPICS)
    if topics < (2 if role == "trust" and re.search(r"secur", low) else 3):
        return False
    named = _named(names)
    return any(v == "yes" and k in CERTS | {"pen_test", "incident_response", "bcp_dr"} for k, _, v, _ in scan_claims(doc.extracted_text, trusted=True, names=names, headings=True, limit=60000)) \
        and bool(_FIRST.search(low) or named.search(low))


def _nothing_found(web, home, vendor_url, domains):
    """What to say when a run produced no evidence and no unread source."""
    url = (home.final_url or home.requested_url) if home else vendor_url
    if not url or not _public(url):
        return None
    ok = [d for d in web if d.outcome == "ok" and d.extracted_text.strip()]
    failed = [d for d in web if d.outcome != "ok" and d.discovery_source not in ("common_path", "subdomain_discovery", "subdomain_probe", "well_known")]
    opened = {canonical(d.requested_url) for d in web} | {canonical(d.final_url) for d in web if d.final_url}
    helps = []
    for d in ok:
        for href, _, _ in d.discovered_links:
            try:
                h = (urlsplit(href).hostname or "").lower()
            except ValueError:
                continue
            if h and h != (urlsplit(d.final_url).hostname or "") and registrable_domain(href) in domains and crawl.is_help(href) and canonical(href) not in opened and h not in helps:
                helps.append(h)
    why = f"{len(ok)} page{'s were' if len(ok) != 1 else ' was'} read but no security, privacy or legal documents were recognised." if ok else "No pages on the site could be read."
    if failed:
        why += f" {len(failed)} linked page{'s' if len(failed) != 1 else ''} could not be opened."
    if helps:
        why += f" The linked help centre at {helps[0]} was not searched."
    return {"title": "Supplier website", "url": stable_url(url), "reason": why + " Check the site yourself.", "terms_url": ""}


def extract_assurance_profile(documents, *, vendor_name="", vendor_url="", timeout=4.0):
    docs_out, claims, unread, denials = [], {}, [], []
    home = next((d for d in documents if d.discovery_source == "homepage"), None)
    domains = {registrable_domain(u) for u in (vendor_url, home.final_url if home else "") if u}
    names = tuple(dict.fromkeys([n for n in (vendor_name.strip(), *(d.split(".")[0] for d in domains)) if n]))
    names += tuple(dict.fromkeys(b for b in (_brand(n, documents) for n in names) if b and b.lower() not in {x.lower() for x in names}))

    trust = {"platform": "", "url": "", "status": "", "reason": "", "gated_documents": [], "access_request": ""}
    web = [d for d in documents if d.discovery_source not in PROBE_SOURCES and _public(d.final_url or d.requested_url)]
    centres = []
    for d in web:
        plat = platform_of(d.final_url, d.platform_tag, d.extracted_text[:200000] if d.outcome == "ok" else "")
        own_platform_site = plat and PLATFORMS[plat] in domains
        if own_platform_site and not is_centre(d):
            plat = ""
        cat = getattr(d, "catalogue", None) or {}
        if (plat or is_centre(d, d.title) or (cat.get("documents") and cat.get("source") == "embedded data")) and d.outcome != "http_error" \
                and not (d.discovery_source in ("subdomain_probe", "common_path", "subdomain_discovery") and d.http_status is None and not getattr(d, "terms_url", "")):
            centres.append((d, plat))
    # A barred or login-gated centre linked from any opened page counts even if the crawl never reached it.
    have_hosts = {(urlsplit(c.final_url).hostname or "").lower() for c, _ in centres}
    for d in web:
        if d.outcome != "ok" or d.is_pdf or classify(d.final_url)[0] == "subprocessors" or attribution.page_context(d.final_url):
            continue
        if any(p for _, p in centres):
            break
        src_role = classify(d.final_url, getattr(d, "link_title", ""))[0]
        for href, plat in platform_links(d):
            h = (urlsplit(href).hostname or "").lower()
            if not (_mentions(href, names) or src_role in ("trust", "security", "compliance", "certificate", "dpa", "legal", "privacy", "security_more", "privacy_more")
                    or (d.discovery_source == "homepage" and not segments(href))):
                continue
            if h in have_hosts or (browser.platform_domain(h) or ("", ""))[1] in domains:
                continue
            have_hosts.add(h)
            centres.append((unread_centre(href), plat))
    centres = _own_centres(centres, names, domains)
    centres.sort(key=lambda c: (not c[1], len(segments(c[0].final_url)), c[0].final_url))
    centre_ids = {id(d) for d, _ in centres}
    if centres:
        d, plat = centres[0]
        u = urlsplit(d.final_url)
        url = f"{u.scheme}://{u.netloc}" if (plat or u.hostname.startswith(("trust", "security", "compliance"))) else d.final_url
        if plat and u.path.strip("/") and (browser.login_gated(d.final_url) or (u.hostname.split(".")[0] in ("app", "share", "public", "portal") and browser.platform_domain(u.hostname))):
            url = d.final_url  # the customer's profile lives on a path of a shared host
        readable = any(c.outcome == "ok" and not getattr(c, "unread_reason", "") for c, _ in centres if urlsplit(c.final_url).netloc == u.netloc)
        trust.update(platform=plat, url=stable_url(url), status="read" if readable else UNREAD,
                     reason="" if readable else (_unread_reason(d) or d.note or "The page could not be read."))
        if not readable:
            unread.append({"title": f"{plat + ' ' if plat else ''}trust centre".capitalize() if not plat else f"{plat.split()[0]} trust centre",
                           "url": trust["url"], "reason": trust["reason"], "terms_url": getattr(d, "terms_url", "")})

    fetched = {}
    stand_in = set()
    for d in web:
        if (d.pdf_metadata or {}).get("listed_on"):
            stand_in.add(canonical(d.final_url))
            fetched["listed:" + d.link_title] = d
            continue
        if d.outcome == "ok":
            fetched[canonical(d.requested_url)] = d
            fetched[canonical(d.final_url)] = d
    tried = {canonical(u) for d in web for u in (d.requested_url, d.final_url) if u and _unread_reason(d)}
    link_origin = {}
    for d in web:
        for href, label, _ in d.discovered_links:
            link_origin.setdefault(canonical(href), (d, label))

    def add_claim(kind, sent, verdict, gated, url, prov, weight):
        if verdict == "denied":
            denials.append({"type": kind, "summary": sent[:300], "url": url})
            return
        status = GATED if gated else CLAIM
        cand = row(kind, TYPES[kind][0], status, url, sent, prov)
        key = (RANK[status], weight, bool(30 <= len(sent) <= 360 and not sent[:1].islower() and not re.match(r"(?i)notwithstanding|except", sent)))
        if kind not in claims or key > claims[kind][0]:
            claims[kind] = (key, cand)

    seen_hosts_cat = set()
    overviews = []
    own_name = _named(names)
    hosts = set()
    if names_re_ok(own_name):
        for d in web:
            if d.outcome == "ok" and not d.is_pdf and registrable_domain(d.final_url) in domains and _trusted(d):
                hosts |= attribution.host_names(d.extracted_text, lambda w: bool(own_name.search(w)))
    for d in web:
        url = d.final_url or d.requested_url
        host = (urlsplit(url).hostname or "").lower()
        if host == "cloudsecurityalliance.org":
            if r := _registry(d, vendor_name):
                docs_out.append(r)
            continue
        role, score = classify(url, getattr(d, "link_title", ""))
        reason = _unread_reason(d)
        if reason:
            important = d.is_pdf or "PDF" in (d.note or "") or (role in ("trust", "legal", "dpa", "privacy", "subprocessors", "security", "certificate", "compliance") and score >= 60) \
                or d.discovery_source == "homepage"
            speculative = d.discovery_source in ("common_path", "subdomain_discovery", "subdomain_probe", "well_known") and d.outcome != "js_shell" and not d.platform_tag
            if url and ".well-known" in url:
                important = False
            same_centre = trust["status"] == UNREAD and urlsplit(trust["url"]).netloc == urlsplit(url).netloc and (id(d) in centre_ids or not segments(trust["url"]))
            if important and not speculative and not same_centre:
                ks = kinds_in(loosen((getattr(d, "link_title", "") or "") + " " + _filename(url)))
                if not ks and role in _ROLE_KIND:
                    ks = [_ROLE_KIND[role]]
                title = getattr(d, "link_title", "") or (TYPES[ks[0]][0] if ks else ("Homepage" if d.discovery_source == "homepage" else tidy(_filename(url)) or host))
                if d.discovery_source == "homepage" and not getattr(d, "terms_url", ""):
                    got = sum(1 for o in web if o.outcome == "ok" and o.discovery_source != "homepage" and registrable_domain(o.final_url) in domains)
                    if d.http_status in (401, 403, 429) or d.outcome == "blocked":
                        code = f" (HTTP {d.http_status})" if d.http_status and d.http_status != 200 else " with a bot check"
                        reason = f"The site refused access{code}."
                    elif d.outcome == "timeout":
                        reason = "The site did not respond in time."
                    else:
                        reason = _unread_reason(d)
                    if d.outcome != "js_shell":
                        reason += f" Only {got} other page{'s' if got != 1 else ''} on the site could be read, so results are incomplete." if got else \
                            " No pages on the site could be read, so nothing here shows what the supplier publishes."
                unread.append({"title": title[:120], "url": stable_url(url), "reason": reason, "terms_url": getattr(d, "terms_url", "")})
                for k in ks[:1] or ["other"]:
                    docs_out.append(row(k, title, UNREAD, url, reason, "Unread source"))
            continue
        if d.outcome != "ok" or not d.extracted_text.strip():
            continue
        if d.discovery_source == "github_security_md":
            docs_out.append(row("vuln_disclosure", d.title or "SECURITY.md", PUBLIC, url, "", "Public repository file"))
            continue
        if urlsplit(url).path.endswith("security.txt"):
            if re.search(r"(?im)^contact:", d.extracted_text):
                docs_out.append(row("vuln_disclosure", "security.txt", PUBLIC, url, "RFC 9116 security contact file.", "security.txt"))
            continue
        if "json" in (d.content_type or "") or attribution.excluded_page(url, d.title):
            continue

        if d.is_pdf:
            ks, title, body = _classify_pdf(d)
            if ks and ks[0] in POLICIES and _unnamed_offsite(d, body, names, domains):
                trust.setdefault("foreign", []).append(url)
                continue
            origin = link_origin.get(canonical(d.requested_url), (None, ""))[0]
            if d.discovery_source not in ("extra_url", "homepage", "") and not (d.pdf_metadata or {}).get("listed_on") and _offsite(url, names, domains) \
                    and (_standards_body(url) or (body.strip() and not _mentions(body[:60000] + " " + url, names))):
                if not (ks and ks[0] in POLICIES and not _standards_body(url)):
                    trust.setdefault("foreign", []).append(url)
                    continue
            if not ks and re.search(r"(?i)\b(?:guide|ebook|e-book|brochure|datasheet|data sheet|case study|checklist|playbook|buyers?)\b", loosen(title + " " + _filename(url))):
                continue
            for k in ks:
                if k in CERTS and _foreign_pdf(d, body, names, origin):
                    trust.setdefault("foreign", []).append(url)
                    continue
                facts = document_facts(body, _fact_kind(k))
                note = ""
                if facts["freshness"] == "expired" and k in CERTS:
                    note = f"Expired{' on ' + facts['expires'] if facts['expires'] else ''}. This certificate is out of date."
                docs_out.append(row(k, title or TYPES[k][0], PUBLIC, url, note, "Public PDF", **facts))
            if not ks and origin is not None and (id(origin) in centre_ids or _trusted(origin)):
                docs_out.append(row("other", title, PUBLIC, url, "", "Public PDF", **document_facts(body, "certificate" if len(body) < 6000 and _CERT_MARK.search(body) else "policy")))
            if "dpa" not in ks and (not ks or ks[0] in POLICIES) and len(body) > 4000 and _dpa_section(body):
                docs_out.append(row("dpa", f"Data processing agreement (in {title or 'this document'})"[:120], PUBLIC, url, "", "Public PDF"))
            if not ks or ks[0] in ("security_policy", "dpa", "other"):
                if ks or (not re.search(r"(?i)responsibilit|obligations|customer guide", title + " " + body[:400] + " " + _filename(url)) and re.search(r"(?i)security|trust|compliance|privacy", title + " " + body[:300])):
                    for kind, sent, verdict, gated in scan_claims(_reflow(body), trusted=True, names=names):
                        add_claim(kind, sent, verdict, gated, url, "Statement in a public PDF", 2)
            continue

        cat = getattr(d, "catalogue", None) or {}
        if cat and host not in seen_hosts_cat:
            seen_hosts_cat.add(host if cat.get("documents") else object())
            base = trust["url"] if trust["url"] and urlsplit(trust["url"]).hostname == host else url
            for item in cat.get("documents", []):
                if re.match(r"(?i)(?:get|request|gain|unlock|need|want)\s+(?:full\s+)?access\b|(?:sign|log)\s*in\b", item["title"]):
                    continue  # a call to action, not a document
                if id(d) not in centre_ids and cat.get("source") != "embedded data" and _listing_kinds(item) == ["other"]:
                    continue  # outside a trust centre, only recognisable documents
                target = fetched.get("listed:" + item["title"]) or (fetched.get(canonical(item["url"])) if item.get("url") else None)
                if target is not None and (target.is_pdf or _page_kind(target)[0]):
                    continue  # the fetched file speaks for itself
                status = GATED if item["access"] != "public" else PUBLIC
                link = item.get("url") if status == PUBLIC and _public(item.get("url", "")) else base
                note = item.get("description", "")
                if status == PUBLIC and not item.get("url"):
                    note = "Listed as publicly available on the trust centre."
                for k in _listing_kinds(item):
                    docs_out.append(row(k, item["title"], status, link, note, "Trust centre listing", issuer=item.get("issuer", "")))
            for item in cat.get("certifications", []):
                for k in kinds_in(loosen(item["title"])):
                    if k in CERTS:
                        add_claim(k, f"Listed on the trust centre: {item['title']}", "yes", False, base, "Trust centre listing", 4)
                        if item.get("issuer") and claims[k][1]["url"] == base:
                            claims[k][1]["issuer"] = item["issuer"]
            for item in cat.get("controls", []):
                t = loosen(item["title"])
                for k in kinds_in(t):
                    if k in CONTROLS or k in CERTS:
                        desc = item.get("description", "")
                        text = f"{item['title']}: {desc}" if desc else item["title"]
                        sp = kinds_spans(t)
                        s0, e0 = next(((a, b) for kk, a, b in sp if kk == k), (0, len(t)))
                        if _UNSURE.search(text) or (k in CERTS and (attribution.foreign_claim(t, s0, e0) or (k != "csa_star" and not re.search(r"(?i)certif|attest|audited|report", text)) )):
                            continue
                        if re.search(r"(?i)vendor|supplier|third[- ]party risk|sub-?processor", t) or (k in CERTS and len(t) > 40):
                            continue
                        add_claim(k, text, "yes", False, base, "Trust centre control", 3)
            if cat.get("subprocessors"):
                n = len(cat["subprocessors"])
                docs_out.append(row("subprocessors", f"Subprocessor list ({n} listed)", PUBLIC, base, "", "Trust centre listing"))
            if cat.get("source") == "embedded data":
                continue

        if id(d) not in centre_ids and not_assurance_page(d, names):
            continue
        if id(d) not in centre_ids or not (getattr(d, "platform_tag", "")):
            kind, title = _page_kind(d)
        else:
            kind, title = "", d.title
        if kind:
            body = d.extracted_text
            if kind == "dpa" and (re.search(r"(?i)\b(?:(?:dpa|data[ -]processing[ -]\w+)[ -]?(?:request[ -]?)?form|request (?:a|our|the) (?:signed )?(?:dpa|data processing)|fill out (?:this|the) form|complete (?:this|the) form)", title + " " + url + " " + body[:1500])) and len(body) < 6000:
                docs_out.append(row(kind, title or TYPES[kind][0], GATED, url, "Available through a request form.", "Request form"))
            else:
                facts = document_facts(body, "policy") if kind in ("dpa", "security_policy", "subprocessors", "privacy_policy") else {}
                docs_out.append(row(kind, title or TYPES[kind][0], PUBLIC, url, "", "Public web page", **facts))
            if kind == "dpa" and re.search(r"(?im)^(?:[\dIVX.A-Z]+[.)]?\s*)?(?:(?:annex|schedule|appendix|exhibit|attachment)\s*[\w]*\s*[:.\-–]?\s*)?[^\n]{0,15}\b(?:technical and organi[sz]ational|security) measures\b[^\n]{0,40}$|"
                                           r"^(?:annex|schedule|appendix|exhibit|attachment)[^\n]{0,20}(?:information )?security[^\n]{0,40}$", body):
                docs_out.append(row("security_policy", "Security measures (annex to the DPA)", PUBLIC, url, "", "Public web page"))

        if kind != "dpa" and (role in ("terms", "legal", "privacy_more", "compliance", "trust") or kind in ("privacy_policy", "security_policy") or re.search(r"(?i)terms|agreement|legal|policies", urlsplit(url).path)):
            if _dpa_section(d.extracted_text):
                docs_out.append(row("dpa", f"Data processing agreement (in {_holder_title(d, title, names) or 'this page'})"[:120], PUBLIC, url, "", "Public web page"))
                if not kind:
                    for k, sent, verdict, gated in scan_claims(_reflow_keep(d.extracted_text), trusted=True, names=names):
                        add_claim(k, sent, verdict, gated, url, "Vendor web page", 2)
        if kind != "subprocessors" and (kind in ("dpa", "privacy_policy", "security_policy") or role in ("privacy_more", "compliance", "trust", "legal", "terms")):
            sect = _sub_section(d)
            if sect:
                docs_out.append(row("subprocessors", f"Subprocessor list (in {_holder_title(d, title, names) or 'this page'})"[:120], PUBLIC, url, "", "Public web page"))
            elif kind == "dpa" and _sub_image(d):
                why = "The DPA shows its subprocessor list as an image, so it could not be read. Open the page to check."
                docs_out.append(row("subprocessors", "Subprocessor list (image in the DPA)", UNREAD, url, why, "Unread source"))
                unread.append({"title": "Subprocessor list (image in the DPA)", "url": stable_url(url), "reason": why, "terms_url": ""})
        if not kind and d.discovery_source != "homepage" and registrable_domain(url) in domains and _overview_page(d, role, score, names):
            overviews.append(row("security_policy", title or TYPES["security_policy"][0], PUBLIC, url, "", "Public web page"))

        centre = id(d) in centre_ids
        trusted = centre or _trusted(d, kind)
        if not trusted and is_noise(url) and not (d.discovery_source == "homepage"):
            continue
        weight = 3 if trusted else 1
        if kind in ("privacy_policy", "acceptable_use", "terms") or (kind == "subprocessors") :
            weight, scan_trusted = 0, False
        else:
            scan_trusted = trusted
        if role == "subprocessors":
            continue
        text = _reflow_keep(d.extracted_text)
        listed_here = bool(cat.get("documents")) or (trust["status"] == "read" and centre and any((c.catalogue or {}).get("documents") for c, _ in centres))
        blanket = blanket_gate(text) if scan_trusted and not listed_here and kind != "dpa" else ""
        for k, sent, verdict, gated in scan_claims(text, trusted=scan_trusted, names=names, headings=centre or trusted, hosts=hosts):
            if gated and listed_here and not re.search(r"(?i)request|nda|non[- ]?disclosure", sent):
                gated = False  # the centre's own listing says what is gated
            if blanket and not gated and verdict == "yes" and k in CERTS and k not in ("soc3", "csa_star", "iso9001"):
                gated, sent = True, f"{sent[:200].rstrip('.')}. {blanket}"[:400]
            add_claim(k, sent, verdict, gated, url, "Trust centre page" if centre else "Vendor web page", weight)
        if kind == "dpa":
            for m in re.finditer(r"(?i)sub[- ]?processors?\b[^\n]{0,120}?(https?://[^\s<>\"')\]]+)", text):
                href = m[1].rstrip(".,;")
                if (browser.fetch_restriction("", href) or browser.login_gated(href)) and re.search(r"(?i)list|available|found|located|set out|published", m[0]):
                    docs_out.append(row("subprocessors", "Subprocessor list", UNREAD, href, "The DPA says the list is held in a trust centre that was not read.", "Unread source"))
                    break
        if kind != "dpa":
            for k, sent in policy_offers(text, names):
                if k != kind:
                    add_claim(k, sent, "yes", True, url, "Vendor web page", weight)

        # Links from trust and legal pages to documents elsewhere.
        if trusted or role in ("legal", "dpa", "privacy"):
            for href, label, in_nav in d.discovered_links:
                if not label or len(label) > 120 or not _public(href) or canonical(href) in fetched:
                    continue
                lrole, lscore = classify(href, label, from_hub=True)
                lhost = (urlsplit(href).hostname or "").lower()
                if re.search(r"(?:^|\.)(?:hackerone|bugcrowd|intigriti|yeswehack)\.com$", lhost) and segments(href) and (trusted or in_nav):
                    if any(n.lower().replace(" ", "") in href.lower() for n in names if len(n) > 2) or role == "disclosure" or role in ("security", "trust"):
                        if domains and lhost.split(".")[-2] not in " ".join(domains):
                            docs_out.append(row("vuln_disclosure", label, PUBLIC, href, "Disclosure programme linked from the supplier's site.", "Linked programme"))
                    continue
                if href.lower().split("?")[0].endswith(".pdf") and trusted:
                    ks = kinds_in(loosen(label), True) or kinds_in(loosen(_filename(href)))
                    t = label if not _GENERIC_LABEL.match(label) else loosen(_filename(href))
                    if _standards_body(href) or (_offsite(href, names, domains) and not _mentions(href + " " + label, names)):
                        continue
                    for k in ks:
                        if k in CERTS and _foreign_name(href + " " + label, names):
                            continue
                        if k in CERTS or k in ("pen_test", "cyber_insurance"):
                            # Not called public until the file itself has been opened.
                            if canonical(href) not in tried:
                                why = "Linked from the supplier's site but not opened in this run. Open it to check."
                                docs_out.append(row(k, t, UNREAD, href, why, "Unread source"))
                                unread.append({"title": t[:120], "url": stable_url(href), "reason": why, "terms_url": ""})
                            continue
                        docs_out.append(row(k, t, PUBLIC, href, "Linked from " + url, "Linked PDF"))
        if centre and not cat.get("documents"):
            docs_out.extend(_gated_lines(d))

    for r in docs_out:
        if r["provenance"] == "Public PDF" and canonical(r["url"]) in stand_in:
            r["listed"] = True
    if overviews and not any(r["type"] == "security_policy" and r["status"] in (PUBLIC, GATED) for r in docs_out):
        docs_out.append(overviews[0])
    if not unread and not claims and not any(r["status"] in (PUBLIC, GATED, CLAIM) for r in docs_out) and trust["status"] != UNREAD:
        gap = _nothing_found(web, home, vendor_url, domains)
        if gap:
            unread.append(gap)
    return _assemble(docs_out, [c for _, c in sorted(claims.values(), key=lambda x: -x[0][0])], unread, denials, trust)


def _unnamed_offsite(d, body, names, domains):
    """A policy hosted on another company's website that never mentions the supplier."""
    if not domains or registrable_domain(d.final_url) in domains or d.discovery_source in ("extra_url", "homepage", "") or (d.pdf_metadata or {}).get("listed_on"):
        return False
    flat = " ".join(body.split()).lower()
    return bool(flat) and not any(n.lower().replace(" ", "") in (flat + d.final_url.lower()).replace(" ", "") for n in names if len(n) > 2)


def _foreign_name(text, names):
    t = loosen(text)
    return bool(re.search(r"(?i)\b(?:hosting|provider|colo(?:cation)?|data ?cent(?:er|re)|subservice|third[- ]party|vendor|supplier)\b", t)) and \
        not any(n.lower() in t.lower() for n in names if len(n) > 2) and not re.search(r"(?i)third[- ]party (?:pen|audit|assessment|test)", t)


def _foreign_pdf(doc, body, names, origin):
    """A host's certificate republished by the supplier."""
    if not names:
        return False
    flat = " ".join(body.split()).lower()
    stems = [n.lower() for n in names if len(n) > 2]
    if any(s in flat or s.replace("-", " ") in flat or s.replace(" ", "") in flat.replace(" ", "") for s in stems):
        return False
    where = (urlsplit(doc.final_url).path + " " + (getattr(doc, "link_title", "") or ""))
    if _foreign_name(where, names):
        return True
    if origin is not None and flat:
        for line in origin.extracted_text.splitlines():
            if re.search(r"(?i)\b(?:hosting|colo\w*|cloud|infrastructure|data ?cent\w+) (?:provider|partner|operator)|subservice", line) and \
                    any(k in kinds_in(line) for k in _classify_pdf(doc)[0]):
                return True
    return False


def _gated_lines(doc):
    out, lines = [], [l.strip() for l in doc.extracted_text.splitlines() if l.strip()]
    for i, line in enumerate(lines[1:], 1):
        if GATE_CONTROL.match(line) and line.lower() not in ("private", "confidential", "unlock"):
            prev = lines[i - 1]
            if len(prev) <= 100 and not prev.endswith("."):
                for k in kinds_in(loosen(prev))[:1]:
                    out.append(row(k, prev, GATED, doc.final_url, "", "Trust centre page"))
    return out


def _tkey(t):
    return re.sub(r"[^a-z0-9]+", "", t.lower())


def _assemble(docs_out, claims, unread, denials, trust):
    order = {k: i for i, k in enumerate(TYPES)}
    rows, seen = [], set()
    # Fetched files before listings of the same document.
    def rank(r):
        aside = bool(re.search(r"\b(?:ai|faqs?)\b|\((?:in|annex) ", r["title"], re.I))
        src = {"Public PDF": 0, "security.txt": 0, "Linked PDF": 2}.get(r["provenance"], 0 if r["provenance"] == "Public web page" else 1)
        vague = r["type"] == "security_policy" and not re.search(r"(?i)polic|overview|white ?paper|practices|standards|measures|security at", r["title"])
        return (-RANK[r["status"]], r.get("freshness") == "expired", aside, src == 2, vague, src, 0 if src == 1 else len(r["url"]))

    docs_out.sort(key=rank)
    held = {}
    per_type = {}
    for r in docs_out:
        k = (r["type"], _tkey(r["title"]), r["status"])
        uk = (r["type"], canonical(r["url"]) if r["url"] else "")
        listing = r["provenance"].startswith("Trust centre") or (r.get("listed") is True)
        if k in seen or (not listing and uk in seen) or (r["status"] == UNREAD and (r["type"], _tkey(r["title"])) in held):
            continue
        if listing and r["status"] == PUBLIC and r["type"] != "other" and held.get(("pub", r["type"])) in ("Public PDF", "Public web page"):
            continue
        group = per_type.setdefault(r["type"], [])
        if r["type"] in POLICIES and not listing and r["status"] == PUBLIC and any(g["status"] == PUBLIC for g in group):
            continue  # one main privacy policy, DPA and so on
        if r["type"] in POLICIES and listing and r["status"] == PUBLIC and any(g["status"] == PUBLIC for g in group):
            continue
        if r["type"] == "vuln_disclosure" and r["status"] == PUBLIC and sum(g["status"] == PUBLIC for g in group) >= 2:
            continue
        if r["type"] == "other" and not listing and sum(1 for g in group if not g["provenance"].startswith("Trust")) >= 5:
            continue
        seen.update((k, uk))
        held[(r["type"], _tkey(r["title"]))] = 1
        if r["status"] == PUBLIC:
            held.setdefault(("pub", r["type"]), r["provenance"])
        group.append(r)
        rows.append(r)
    for c in claims:
        have = [g for g in per_type.get(c["type"], []) if g["status"] != UNREAD]
        if not have:
            rows.append(c)
        elif c["status"] == CLAIM:
            for g in have:
                if g["status"] == GATED and not g["summary"]:
                    g["summary"] = c["summary"]
                    break
    if trust["status"] == UNREAD:
        rows.append(row("other", unread[0]["title"], UNREAD, trust["url"], trust["reason"], "Unread source"))
        for r in rows:
            if r["status"] == CLAIM and (r["type"] in CERTS or r["type"] == "pen_test"):
                r["summary"] = f"{CHECK_CENTRE} {r['summary']}"[:400]
    rows = [r for r in rows if not (r["status"] == UNREAD and r["type"] != "other" and any(o["type"] == r["type"] and o["status"] in (PUBLIC, GATED) for o in rows))]
    rows.sort(key=lambda r: (-RANK[r["status"]], order[r["type"]]))
    for r in rows:
        r.pop("listed", None)
    present = {r["type"] for r in rows}
    for k in EXPECTED:
        if k not in present:
            rows.append(row(k, "", ABSENT))
    gated = [r for r in rows if r["status"] == GATED]
    titles = list(dict.fromkeys(r["title"] for r in gated))
    trust["gated_documents"] = [{"title": r["title"], "type": r["type"], "url": r["url"]} for r in gated]
    if titles:
        where = f" listed at {trust['url']}" if trust["url"] and all(urlsplit(r["url"]).netloc == urlsplit(trust["url"]).netloc for r in gated) else ""
        trust["access_request"] = ("Please provide access to the following documents" + where + ", with their scope and current dates:\n"
                                   + "\n".join(f"- {t}" for t in titles))
    dedup = {}
    for u in unread:
        dedup.setdefault(canonical(u["url"]), u)
    trust["unread"] = list(dedup.values())
    trust["denials"] = [d for i, d in enumerate(denials) if d["type"] not in {x["type"] for x in denials[:i]} and d["type"] not in present]
    return rows, trust

def _reflow_keep(text):
    """Rejoin PDF lines that wrap mid-sentence, so one statement is read whole."""
    out = []
    for line in text.splitlines():
        if out and len(out[-1]) < 1200 and len(out[-1]) >= 50 and not out[-1].endswith((".", ":", "?", "!", ";")) and line[:1].islower():
            out[-1] += " " + line
        else:
            out.append(line)
    return "\n".join(out)


def mark_documents(documents, profile):
    """Tell the checks which PDFs the inventory treated as the supplier's own (or another's) certificate."""
    foreign = set(profile[1].get("foreign", []))
    proven = {r["url"] for r in profile[0] if r["type"] in CERTS and r["provenance"] == "Public PDF" and (r["issuer"] or r["identifier"] or r["expires"])}
    live = {r["url"] for r in profile[0] if r["type"] in CERTS and r["freshness"] != "expired"}
    stale = {r["url"] for r in profile[0] if r["type"] in CERTS and r["freshness"] == "expired"} - live
    out = []
    for d in documents:
        flag = {"foreign_certificate": True} if d.final_url in foreign or (d.is_pdf and d.final_url in stale) else {"certificate_facts": True} if d.is_pdf and d.final_url in proven else None
        out.append(replace(d, pdf_metadata={**d.pdf_metadata, **flag}) if flag else d)
    return out

_SUB_HEAD = re.compile(r"(?im)^[\d.]*\s*(?:(?:annex|schedule|appendix|exhibit|attachment)\s*\w*\s*[:.\-–]?\s*)?(?:(?:our|current|list of|authori[sz]ed|approved|third[- ]party)\s+)*(?:sub[- ]?processors|data processors)(?:\s+list)?\s*:?\s*$")


_SUB_HEAD2 = re.compile(r"(?im)^[\d.)\s]*(?:(?:annex|schedule|appendix|exhibit|attachment|part)\s*\w*\s*[:.\-–—]?\s*)?[^\n.!?]{0,40}?\b(?:sub[- ]?processors|data processors|list of (?:[\w-]+ ){0,2}processors)(?:\s+(?:list|we use|used(?: by [\w .-]{1,30})?|engaged(?: by [\w .-]{1,30})?))?\s*:?\s*$|"
                        r"^[^\n]{0,160}?\b(?:the following|below|these)\b[^\n]{0,80}?\b(?:list|table)\b[^\n]{0,80}?sub[- ]?processors\b|^[^\n]{0,120}?\b(?:list|table)\b[^\n]{0,60}?sub[- ]?processors\b[^\n]{0,80}?(?:below|as follows|:)[^\n]{0,40}$|"
                        r"^[^\n]{0,120}?sub[- ]?processors\b[^\n]{0,60}?\b(?:are|is) (?:listed|set out|shown) (?:below|in the (?:table|following))[^\n]{0,80}$|^[^\n]{0,100}?\b(?:use|engage|uses|engages) the following (?:[\w-]+ ){0,2}sub[- ]?processors[^\n]{0,100}$")
_COL = re.compile(r"(?i)^(?:(?:sub[- ]?processor|entity|company|vendor|service|third[- ]party|data|processing)\s+)?(?:name|entity|company|vendor|service providers?|providers?|processors?|sub[- ]?processors?|description|"
                  r"purpose(?:s)?|services?(?: provided)?|function|country|locations?|region|place of processing|nature of processing|activit(?:y|ies)|website|data (?:collected|processed|shared)|categor(?:y|ies) of)\b.{0,40}$")
_FIRM_LINE = re.compile(r"(?m)^[^\n]{2,60}?\b(?:Inc|Ltd|LLC|Limited|GmbH|Corp|Corporation|B\.V|S\.A|SAS|AB|Pty|plc|AG|ApS|Oy)\b\.?[^\n]{0,40}$")


_SUB_INLINE = re.compile(r"(?i)\b(?:uses?|engages?|appoints?|utili[sz]es?)\s+the\s+following\s+(?:[\w-]+\s+){0,2}sub[- ]?processors\s*:\s*|(?i:\b(?:current|authori[sz]ed|approved)\s+sub[- ]?processors\s+(?:are|include)\s*:?\s*)")
_ANNEX = r"(?:annex|schedule|appendix|exhibit|attachment)\s+(?:[ivx]+|\d+|[a-z])\b"


def _sub_inline(text):
    for m in _SUB_INLINE.finditer(text):
        line = text[m.end():m.end() + 900].split("\n")[0]
        line = re.split(r"\.\s+(?=[A-Z][a-z]+\s+[a-z])", line)[0]
        items = [i.strip(" .") for i in re.split(r",|;|\band\b", line) if i.strip(" .")]
        proper = [i for i in items if i[:1].isupper() and len(i.split()) <= 5 and not re.search(r"(?i)providers?|services$|categories|hosting|software|\[", i)]
        if len(proper) >= 3 and len(proper) >= 0.7 * len(items):
            return True
    return False


def _sub_image(doc):
    """An annex the DPA points to for its subprocessors that holds only a picture."""
    text = doc.extracted_text or ""
    for head in (doc.pdf_metadata or {}).get("image_sections", []):
        m = re.match(r"(?i)" + _ANNEX, head)
        if re.search(r"(?i)sub[- ]?processors", head):
            return head
        if m and re.search(rf"(?i)sub[- ]?process\w*[^.]{{0,300}}?\b(?:in|at|under)\s+{re.escape(m[0])}\b", text):
            return head
    return ""


def _sub_section(doc):
    """A subprocessor table that sits inside another policy page."""
    if _sub_section_strict(doc):
        return True
    text = doc.extracted_text or ""
    if _sub_inline(text):
        return True
    for m in list(_SUB_HEAD2.finditer(text))[:8]:
        head = m[0].strip()
        if re.search(r"(?i)\b(?:changes?|notif\w*|object\w*|obligations?|authori[sz]ation|appointment|engagement|rights?|new|updates?)\b", head) and len(head) < 80:
            continue
        window = text[m.end():m.end() + 2500]
        tail = [l.strip() for l in window.splitlines() if l.strip()]
        if re.search(r"(?im)\[(?:insert|enter|add|name|tbc|tbd)[^\]]*\]|^(?:e\.g\.|example:|\[)", "\n".join(tail[:12])):
            continue  # an unfilled template
        cols = {l.lower() for l in tail[:14] if len(l) <= 45 and _COL.match(l)}
        firms = len(_FIRM_LINE.findall(window))
        if (len(cols) >= 2 and len(tail) >= 8) or (firms >= 3 and (cols or len(head) > 60 or re.search(r"(?i)annex|schedule|appendix|exhibit|list", head))):
            return True
    return False


_DPA_HEAD = re.compile(r"(?im)^[ \t]*(?:(?:annex|schedule|appendix|exhibit|attachment|part|addendum)\s*[\w.]{0,6}\s*(?:to [^\n:]{0,40})?[:.\-–—]?\s*|[\dIVX]+[.)]\s*)?"
                       r"(?:(?:[\w.&'-]+\s+){0,3})?(?:data[ -](?:processing|protection)[ -](?:agreement|addendum|terms|schedule|exhibit)|dpa)(?:\s*\([^)]{0,20}\))?[ \t]*:?[ \t]*$")
_DPA_CLAUSE = re.compile(r"(?im)^[ \t\u200b\u200d]*(?:[\dIVX]+[.)]?[ \t]*)?(?:[\w-]+[ \t]+){0,2}data[ -]processing(?:[ -](?:clauses?|provisions?|conditions|obligations|terms and conditions))?(?:[ \t]+(?:by|for|with)[ \t]+[\w .-]{1,30})?[ \t]*:?[ \t]*$")


def _dpa_section(text):
    """A full DPA held as an attachment or tab inside another page."""
    for m in list(_DPA_HEAD.finditer(text or ""))[:10]:
        body = text[m.end():m.end() + 14000]
        if len(body) < 3000:
            continue
        low = body.lower()
        intro = re.search(r"this (?:[\w-]+ ){0,2}(?:data (?:processing|protection) (?:agreement|addendum|terms|schedule|exhibit)|dpa|addendum|schedule|exhibit|attachment|annex)\b", low[:5000])
        topics = sum(bool(re.search(p, low)) for p in (r"controller", r"processor", r"sub[- ]?process", r"instructions", r"data subjects?", r"breach", r"delet|return", r"audit"))
        if intro and topics >= 6 and re.search(r"\b(?:shall|will|agrees?)\b", low):
            return " ".join(m[0].split())
    # A numbered clause of the terms that sets out the full processor obligations.
    for m in list(_DPA_CLAUSE.finditer(text or ""))[:4]:
        head = " ".join(m[0].split())
        if not re.search(r"(?i)^\W*\d|clause|provision|conditions|obligations", head):
            continue
        body = text[m.end():m.end() + 14000]
        num = re.match(r"\W*(\d+)", head)
        if num:
            stop = re.search(rf"(?m)^[\W_]*{int(num[1]) + 1}[.)]?\s+[A-Z]", body)
            body = body[:stop.start()] if stop else body
        low = body.lower()
        if len(body) >= 3000 and re.search(r"controller", low[:2500]) and re.search(r"processor", low[:2500]) and _dpa_body(body, 7):
            return head
    return ""


def _sub_section_strict(doc):
    m = _SUB_HEAD.search(doc.extracted_text or "")
    if not m:
        return False
    tail = [l.strip() for l in doc.extracted_text[m.end():m.end() + 1500].splitlines() if l.strip()][:10]
    if re.search(r"(?im)\[(?:insert|enter|tbc|tbd)[^\]]*\]|^(?:e\.g\.|example:)", "\n".join(tail)):
        return False
    heads = sum(bool(re.fullmatch(r"(?i)(?:(?:sub[- ]?processor|entity|company|vendor|service)\s+)?(?:name|entity|company|vendor|service provider|provider|sub[- ]?processor|description|purpose(?: of processing)?|"
                                  r"services?|function|country|location|region|processing location|location of processing|nature of processing|activity|website)\b.{0,25}", l)) for l in tail)
    return heads >= 2 and not (heads < 3 and len(tail) < 6)
