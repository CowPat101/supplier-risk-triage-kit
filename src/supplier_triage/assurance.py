"""Inventory of assurance documents and claims, built only from fetched material."""

from __future__ import annotations

from dataclasses import replace
import re
from urllib.parse import unquote, urlsplit

from . import attribution
from .catalogue import GATE_CONTROL
from .collector import registrable_domain, ssrf_block_reason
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
    "incident_response": ("Incident response", r"(?:security[ -]|cyber[ -]?(?:security)?[ -])?incident[ -](?:response|management|handling)|ir (?:plan|policy)"),
    "bcp_dr": ("Business continuity and disaster recovery", r"business[ -]continuity|disaster[ -]recovery|bc ?/ ?dr|bcp(?: ?/ ?drp?|dr)?|bcdrp?|drp? plan|continuity (?:plan|of operations)"),
    "vuln_disclosure": ("Vulnerability disclosure", r"(?:vulnerability|responsible|co[ -]?ordinated)[ -]disclosure|bug[ -]bounty|report(?:ing)? (?:a |security )?(?:vulnerabilit(?:y|ies)|security (?:issues?|bugs?))|security\.txt"),
    "dpa": ("Data processing agreement", r"data[ -](?:processing|protection)[ -](?:agreement|addendum|terms)|dpa"),
    "privacy_policy": ("Privacy policy", r"privacy[ -](?:notice|policy|statement)"),
    "subprocessors": ("Subprocessor list", r"sub[ -]?processors?(?:[ -]list)?|list of (?:authori[sz]ed )?(?:data )?processors|data processors"),
    "security_policy": ("Security policy", r"(?:information|info|it|data|global|corporate|enterprise)[ -]security[ -](?:policy|policies|standards?|program(?:me)?)|"
                        r"security[ -](?:policy|policies|measures|practices|overview|white ?paper|addendum|standards|documentation|statement)|"
                        r"technical (?:and|&) organi[sz]ational (?:security )?measures"),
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
    if title and re.search(r"(?i)\binsurance\b", text) and "cyber_insurance" not in out:
        out.append("cyber_insurance")
    if title and not out and re.search(r"(?i)\b(?:application|network|web app\w*|api|mobile|infrastructure) security (?:assessment|test(?:ing)?)\b|attestation letter|letter of attestation", text) \
            and not re.search(r"(?i)questionnaire|self", text):
        out = ["pen_test"]
    if title and "pci_dss" not in out and re.search(r"(?i)\bpci\b", text):
        out.append("pci_dss")
    return out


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
        if host == domain or host.endswith("." + domain) or tag.lower().startswith(brand):
            return name
        if text and re.search(rf"(?i)\b(?:powered by|trust cent(?:re|er) by) {brand}\b", text):
            return name
    return ""


def is_centre(doc_or_url, title: str = "") -> bool:
    url = doc_or_url if isinstance(doc_or_url, str) else doc_or_url.final_url
    role, score = classify(url)
    return role == "trust" or bool(re.search(r"(?i)trust[ -]?cent(?:re|er)", title))


def row(kind, title, status, url="", summary="", provenance="", **facts):
    out = dict(type=kind, label=TYPES[kind][0], title=" ".join((title or "").split())[:160], status=status,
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
_UNSURE = re.compile(r"(?i)\b(?:planned|planning to|plans? to (?:obtain|achieve|implement|become)|pursuing|in progress|in process|working toward?s?|"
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
                   r"exists?|ensures?|requires?)\b")
_FIRST = re.compile(r"(?i)\b(?:we|we've|we're|we'll|our|us)\b")
_GATE_PROSE = re.compile(r"(?i)\b(?:(?:up)?on request|(?:up)?on (?:written )?request|under (?:an? |mutual )?(?:nda|non[- ]disclosure)|subject to (?:an? )?(?:nda|non[- ]disclosure)|"
                         r"(?:after|upon|following) (?:signing|executing|execution of|signing of) (?:an? )?(?:nda|non)|nda (?:is )?required|"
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
                     r"\b(?:can|may|will|shall) be (?:provided|shared|made available|requested|obtained)\b")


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
    if len(sent) > 900 or _DEFINITION.search(sent[:80]):
        return ""
    if kind in CERTS:
        if attribution.foreign_claim(sent, s, e):
            return ""
        if names_re_ok(named) and attribution.other_host(before, lambda w: bool(named.search(w))):
            return ""
        if heading:
            return "yes" if trusted else ""
        if not trusted:
            own = attribution.own_voice(sent, s) or re.search(r"(?i)\bour\b[^.;]{0,60}\b(?:which|that) (?:is|has been) (?:independently )?(?:certified|audited|attested)\b", before[-120:]) or (named.search(before[-160:]) and re.search(
                r"(?i)\b(?:is|are|has|have|holds?|maintains?|achieved|obtained|received|completed|undergoes|certified|complian\w+|attested|audited)\b", clause)) \
                or re.search(r"(?i)\b(?:certified|complian\w+|attested|audited|certifications?)\b", clause) and len(sent) < 160 and not re.search(r"(?i)\b(?:your|you|customers?|clients?)\b", clause)
            return "yes" if own else ""
        if re.match(r"(?i)[^.]{0,40}?\bis (?:an?|the) (?:\w+ ){0,4}(?:standard|specification|framework|extension)\b", after) and not (_FIRST.search(after) or named.search(after)):
            return ""
        return "yes"
    if kind not in CONTROLS:
        return ""
    if kind == "incident_response" and re.search(r"(?i)management|handling", sent[s:e]):
        # Bare "incident management" often names a product; tie it to security or to an owned process.
        if not re.search(r"(?i)(?:security|privacy|cyber|data|breach)[ -]?(?:\w+ )?$", sent[max(0, s - 25):s] + re.split(r"(?i)incident", sent[s:e])[0]) \
                and not re.search(r"(?i)(?:our|we (?:have|maintain|follow)|documented|formal|established?)\s+(?:\w+\s+){0,3}$", before[-40:]):
            return ""
        if re.search(r"(?i)\b(?:product|platform|software|tool)s? (?:to|for|that)\b.{0,30}$", before[-60:]):
            return ""
    if kind == "pen_test" and (attribution.TEST_PROHIBITION.search(sent) or re.search(r"(?i)\b(?:may|can|permitted to|allowed to) (?:conduct|perform|carry out)|self-service|customer(?:-led|-initiated| initiated)|your (?:own )?(?:pen)|without (?:prior|our)", sent)):
        return ""
    if _STORY.search(sent) or _INCIDENTAL.search(sent[:s][-160:]) or (kind != "dlp_controls" and _PRODUCT_AID.search(before[-120:])):
        return ""
    if _PRODUCT.search(clause) or _OBLIGES_OTHERS.search(clause):
        return ""
    if kind == "cyber_insurance" and re.match(r"(?i)insurance|errors|proof|evidence|certificate", sent[s:e]) and not re.search(r"(?i)cyber|security|privacy|data breach|technology|e&o|errors", sent + " "):
        return ""
    if kind == "cyber_insurance" and re.search(r"(?i)\b(?:limit(?:ation)? of liability|liability (?:cap|limit)|shall not exceed|in no event)\b", clause):
        return ""
    if kind == "dlp_controls" and re.search(r"(?i)\b(?:customers?|admins?|administrators?|workspace|organi[sz]ation owners?|enterprise plan|\bapi\b|export controls?|eDiscovery|casb|feature)\b", clause) \
            and not re.search(r"(?i)\b(?:internal|employees?|endpoints?|corporate|our (?:staff|devices|laptops))\b", clause):
        return ""
    if re.search(r"(?i)\b(?:vendors?|suppliers?|sub-?processors?|third[- ]part(?:y|ies)|(?:cloud|hosting) providers?)\b[^.]{0,60}$", before) and \
            kind != "pen_test" and not re.search(r"(?i)\b(?:we|our)\b", before[-40:]):
        return ""
    if re.search(r"(?i)\b(?:vendors?|suppliers?|sub-?processors?)\b[^.;]{0,80}\b(?:have|maintain|must|are required|their)\b", before[-160:]):
        return ""
    if not trusted:
        return "yes" if (_FIRST.search(clause) or named.search(before[-120:])) and kind in ("pen_test", "cyber_insurance") and _OWNS.search(clause) else ""
    if heading:
        return "yes"
    return "yes" if (_OWNS.search(clause) or _named_subject(named, before[-160:], after)) else ""


def _gated_prose(kind, sent, s, e):
    if kind in ("dlp_controls", "vuln_disclosure"):
        return False
    m = _GATE_PROSE.search(sent)
    if not m or abs(m.start() - s) > 200:
        return False
    if not re.search(r"(?i)report|certif|summary|attestation|letter|results|copy|documentation|polic|plan|evidence|proof", sent[max(0, m.start() - 90):m.end() + 90]):
        return False
    near = sent[max(0, s - 60):e + 70]
    if re.search(r"(?i)\b(?:download|publicly available|available (?:on|at) (?:our|the) website)\b", sent) and not re.search(r"(?i)nda|request", sent):
        return False
    if re.search(r"(?i)\b(?:audit rights?|right to audit|on-site|information necessary)\b", sent) and not re.search(_DOCNOUN, near, re.I):
        return False
    return bool(re.search(rf"(?i)\b{_DOCNOUN}\b", near))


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
        if not ks and re.search(r"(?i)\bthis is to certify|hereby certif|certificate of (?:registration|approval)", flat):
            ks = [k for k in kinds_in(flat) if k in CERTS][:1]
        if ks and not by_title:
            title = ""
        if ks:
            return ks, title or " and ".join(TYPES[k][0] for k in ks) + " certificate", body
    rest = [k for k in named if k not in CERTS or (short and not _looks_overview(title))]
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


def _looks_overview(title):
    return bool(re.search(r"(?i)overview|white ?paper|guide|faq|handbook|shared responsibility|checklist", title or ""))


_ROLE_KIND = {"dpa": "dpa", "privacy": "privacy_policy", "subprocessors": "subprocessors", "security": "security_policy"}


def _page_kind(doc):
    """The single document an HTML page represents, from its path and title."""
    segs = segments(doc.final_url)
    title = re.split(r"\s+[|–—-]\s+|\s*\|\s*|\s*::\s*", doc.title or "")
    title = title[0] if len(title[0]) > 3 else (doc.title or "")
    slug = words(segs[-1]) if segs else ""
    if segs and (is_niche(doc.final_url) or is_niche("", title)):
        return "", title
    link = getattr(doc, "link_title", "")
    for text in (slug, words(title), words(link)):
        if not text or len(text) > 70:
            continue
        role, _ = role_of(text)
        if role == "security" and text == slug and title and not re.search(r"(?i)secur|measures|polic", title) and len(words(title).split()) > 1:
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
        if ks and ks[0] in ("incident_response", "bcp_dr") and re.search(r"\b(?:plan|policy|program(?:me)?|statement)\b", text) and text == slug:
            return ks[0], title
        if role in ("trust", "legal", "compliance", "terms"):
            return "", title
        if text == slug and role and role not in ("security_more", "privacy_more", "disclosure"):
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


def scan_claims(text, *, trusted, names=(), headings=False, limit=150000):
    """Yield (kind, sentence, verdict, gated) for prose."""
    named = _named(names)
    text = text[:limit]
    if not _KIND.search(text):
        return
    sents = [s for chunk in text.splitlines() if chunk for s in attribution.sentences(chunk)]
    for i, sent in enumerate(sents):
        spans = kinds_spans(sent)
        if not spans:
            continue
        nxt = sents[i + 1] if i + 1 < len(sents) else ""
        question = attribution.is_question(sent)
        heading = len(sent) <= 70 and not sent.endswith(".") and len(sent.split()) <= 9 and not _OWNS.search(sent)
        done = set()
        for kind, s, e in spans:
            if kind in done or kind not in CERTS and kind not in CONTROLS:
                continue
            done.add(kind)
            if question:
                pol = attribution.answer_polarity(sent, nxt)
                if attribution.foreign_claim(sent, s, e) or not trusted:
                    continue
                if pol == "negated":
                    yield kind, f"{sent} {nxt}", "denied", False
                elif pol == "affirmed":
                    yield kind, f"{sent} {nxt}"[:400], "yes", _gated_prose(kind, nxt, 0, min(len(nxt), 20))
                continue
            if _FAQ_STYLE_SKIP.search(sent) and len(sent) < 60:
                continue
            if heading:
                if kind in CONTROLS and trusted and len(nxt) > 40 and not attribution.is_question(nxt) and not _UNSURE.search(sent) \
                        and re.search(r"(?i)\b(?:has|have|maintain|operat|implement|establish|in place|conduct|perform|follow|documented|carr(?:y|ies)|hold|deploy|use)", nxt) \
                        and (_FIRST.search(nxt) or named.search(nxt[:60]) or re.match(r"(?i)^(?:the )?(?:company|processor|provider)\b", nxt)) and not _PRODUCT.search(nxt) and not _UNSURE.search(nxt):
                    yield kind, f"{sent}: {nxt}"[:400], "yes", _gated_prose(kind, sent + " " + nxt, s, e)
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
            if verdict:
                yield kind, sent, verdict, verdict == "yes" and _gated_prose(kind, sent, s, e)


def _trusted(doc, kind=""):
    if kind in ("dpa", "security_policy"):
        return True
    role, score = classify(doc.final_url, getattr(doc, "link_title", ""))
    trole, _ = role_of(re.split(r"\s+[|–—]\s+", doc.title or "")[0])
    good = {"trust", "security", "compliance", "certificate", "dpa", "resilience", "disclosure", "ai", "security_more", "privacy_more"}
    if doc.platform_tag and "trust" in doc.platform_tag.lower():
        return True
    if role == "privacy_more" and not re.search(r"(?i)enterprise|product|data protection", doc.final_url + " " + doc.title):
        role = ""
        trole = trole if trole != "privacy_more" else ""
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
        return "No text could be read from this PDF."
    if doc.is_pdf and doc.outcome != "ok":
        return doc.note or "The PDF could not be read."
    if "PDF" in (doc.note or "") and doc.outcome == "error":
        return doc.note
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


def extract_assurance_profile(documents, *, vendor_name="", vendor_url="", timeout=4.0):
    docs_out, claims, unread, denials = [], {}, [], []
    home = next((d for d in documents if d.discovery_source == "homepage"), None)
    domains = {registrable_domain(u) for u in (vendor_url, home.final_url if home else "") if u}
    names = tuple(dict.fromkeys([n for n in (vendor_name.strip(), *(d.split(".")[0] for d in domains)) if n]))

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
                and not (d.discovery_source in ("subdomain_probe", "common_path", "ct_subdomain") and d.http_status is None and not getattr(d, "terms_url", "")):
            centres.append((d, plat))
    centres.sort(key=lambda c: (not c[1], len(segments(c[0].final_url)), c[0].final_url))
    centre_ids = {id(d) for d, _ in centres}
    if centres:
        d, plat = centres[0]
        u = urlsplit(d.final_url)
        url = f"{u.scheme}://{u.netloc}" if (plat or u.hostname.startswith(("trust", "security", "compliance"))) else d.final_url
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
            speculative = d.discovery_source in ("common_path", "ct_subdomain", "subdomain_probe", "well_known") and d.outcome != "js_shell" and not d.platform_tag
            if url and ".well-known" in url:
                important = False
            same_centre = trust["status"] == UNREAD and urlsplit(trust["url"]).netloc == urlsplit(url).netloc and (id(d) in centre_ids or not segments(trust["url"]))
            if important and not speculative and not same_centre:
                ks = kinds_in(loosen((getattr(d, "link_title", "") or "") + " " + _filename(url)))
                if not ks and role in _ROLE_KIND:
                    ks = [_ROLE_KIND[role]]
                title = getattr(d, "link_title", "") or (TYPES[ks[0]][0] if ks else ("Homepage" if d.discovery_source == "homepage" else tidy(_filename(url)) or host))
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
            for k in ks:
                if k in CERTS and _foreign_pdf(d, body, names, origin):
                    trust.setdefault("foreign", []).append(url)
                    continue
                docs_out.append(row(k, title or TYPES[k][0], PUBLIC, url, "", "Public PDF", **document_facts(body, _fact_kind(k))))
            if not ks and origin is not None and (id(origin) in centre_ids or _trusted(origin)):
                docs_out.append(row("other", title, PUBLIC, url, "", "Public PDF", **document_facts(body, "certificate" if len(body) < 6000 and _CERT_MARK.search(body) else "policy")))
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

        if kind != "subprocessors" and (kind in ("dpa", "privacy_policy", "security_policy") or role in ("privacy_more", "compliance", "trust", "legal")):
            sect = _sub_section(d)
            if sect:
                docs_out.append(row("subprocessors", f"Subprocessor list (in {title or 'this page'})"[:120], PUBLIC, url, "", "Public web page"))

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
        for k, sent, verdict, gated in scan_claims(_reflow_keep(d.extracted_text), trusted=scan_trusted, names=names, headings=centre or trusted):
            add_claim(k, sent, verdict, gated, url, "Trust centre page" if centre else "Vendor web page", weight)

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
                    for k in ks:
                        if k in CERTS and _foreign_name(href + " " + label, names):
                            continue
                        docs_out.append(row(k, t, PUBLIC, href, "Linked from " + url, "Linked PDF"))
        if centre and not cat.get("documents"):
            docs_out.extend(_gated_lines(d))

    for r in docs_out:
        if r["provenance"] == "Public PDF" and canonical(r["url"]) in stand_in:
            r["listed"] = True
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
        return (-RANK[r["status"]], aside, src == 2, vague, src, 0 if src == 1 else len(r["url"]))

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
    out = []
    for d in documents:
        flag = {"foreign_certificate": True} if d.final_url in foreign else {"certificate_facts": True} if d.is_pdf and d.final_url in proven else None
        out.append(replace(d, pdf_metadata={**d.pdf_metadata, **flag}) if flag else d)
    return out

_SUB_HEAD = re.compile(r"(?im)^[\d.]*\s*(?:(?:annex|schedule|appendix|exhibit|attachment)\s*\w*\s*[:.\-–]?\s*)?(?:(?:our|current|list of|authori[sz]ed|approved|third[- ]party)\s+)*(?:sub[- ]?processors|data processors)(?:\s+list)?\s*:?\s*$")


def _sub_section(doc):
    """A subprocessor table that sits inside another policy page."""
    m = _SUB_HEAD.search(doc.extracted_text or "")
    if not m:
        return False
    tail = [l.strip() for l in doc.extracted_text[m.end():m.end() + 1500].splitlines() if l.strip()][:10]
    heads = sum(bool(re.fullmatch(r"(?i)(?:(?:sub[- ]?processor|entity|company|vendor|service)\s+)?(?:name|entity|company|vendor|service provider|provider|sub[- ]?processor|description|purpose(?: of processing)?|"
                                  r"services?|function|country|location|region|processing location|location of processing|nature of processing|activity|website)\b.{0,25}", l)) for l in tail)
    return heads >= 2 and not (heads < 3 and len(tail) < 6)
