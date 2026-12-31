"""Supplier-neutral crawl planning: what a URL is likely to be, and which ones to open first."""

from __future__ import annotations

import re
from urllib.parse import unquote, urlsplit, urlunsplit, parse_qsl, urlencode

_TRACKING = re.compile(r"^(?:utm_\w+|gclid|fbclid|msclkid|mc_\w+|ref|referrer|source|src|_ga|_gl|hsctatracking|__hs\w+|_hs\w+|ccpa|hl|lang|locale)$", re.I)
SIGNED = re.compile(r"^(?:x-amz-.*|x-goog-.*|signature|sig|expires|key-pair-id|policy|token|se|sp|sv|skoid|awsaccesskeyid|googleaccessid|verify|hdnts|__token__)$", re.I)


def is_signed(url: str) -> bool:
    keys = {k.lower() for k, _ in parse_qsl(urlsplit(url).query)}
    return bool(keys & {"x-amz-signature", "x-goog-signature", "key-pair-id", "hdnts", "__token__"}) or \
        ("sig" in keys and bool(keys & {"se", "expires", "exp", "expiry"})) or ("signature" in keys and bool(keys & {"expires", "exp", "expiry"})) \
        or ("token" in keys and bool(keys & {"expires", "exp", "expiry"}))


def stable_url(url: str, fallback: str = "") -> str:
    """Never publish a link that expires. Fall back to the stable link that led to it."""
    if not is_signed(url):
        return url
    if fallback and not is_signed(fallback):
        return fallback
    p = urlsplit(url)
    return urlunsplit((p.scheme, p.netloc, p.path, "", ""))


def canonical(url: str) -> str:
    p = urlsplit(url.strip())
    host = (p.hostname or "").lower().removeprefix("www.")
    try:
        port = p.port
    except ValueError:
        port = None
    if port and port not in (80, 443):
        host += f":{port}"
    path = re.sub(r"/(?:index\.(?:html?|php))?$", "", p.path or "")
    if not path and host.startswith(("trust.", "trustcenter.", "trustcentre.", "security.")):
        return host  # query strings on a portal root only switch tabs
    q = "" if is_signed(url) else urlencode(sorted((k, v) for k, v in parse_qsl(p.query) if not _TRACKING.match(k)))
    return f"{host}{path}" + (f"?{q}" if q else "")


def clean_fetch_url(url: str) -> str:
    if is_signed(url):
        return url
    p = urlsplit(url)
    netloc = re.sub(r":(?:443|80)$", "", p.netloc)
    q = urlencode([(k, v) for k, v in parse_qsl(p.query, keep_blank_values=True) if not _TRACKING.match(k)])
    return urlunsplit((p.scheme, netloc, p.path, q, ""))


def words(s: str) -> str:
    s = unquote(s or "").replace("ı", "i")
    # Help-centre slugs often start with an opaque id: "5qv1x2w80b-privacy-and-security".
    s = re.sub(r"^(?=[a-z0-9]*\d[a-z])(?=[a-z0-9]*[a-z]\d)[a-z0-9]{8,14}-(?=[a-z])|^\d{5,}-(?=[a-z])", "", s)
    s = re.sub(r"\.(?:html?|php|aspx?|pdf|md|docx?)$", "", s, flags=re.I)
    if " " not in s.strip():
        s = re.sub(r"(?<=[a-z]{3})(?=[A-Z][a-z]{2})", " ", s)
    s = re.sub(r"[_+.\-–—|:()\[\]&/,]+", " ", s)
    return " ".join(s.lower().split())


_LOCALE = re.compile(r"^(?:[a-z]{2}(?:[-_][a-z]{2,4})?)$", re.I)
_LANGS = set("de fr es it pt nl ja jp ko kr zh ru pl sv da no nb fi tr cs hu ro uk ar he th vi id el bg sk hr ca".split())

# (role, weight, pattern over the normalised last path segment or link label)
ROLES = [
    ("trust", 100, r"^(?:(?:our|the)\s+)?(?:trust|trust\s*(?:and\s+)?security|security\s+(?:and\s+)?trust|trust\s*cent(?:er|re)|trust\s+(?:hub|portal|page)|security\s+(?:and\s+)?(?:trust\s+)?portal|security\s+trust\s+cent(?:er|re))(?:\s+cent(?:er|re))?$|\btrust\s*cent(?:er|re)\b"),
    ("dpa", 96, r"\b(?:dpa|data\s*processing\s*(?:addendum|agreement|terms|exhibit|appendix)|data\s+protection\s+(?:addendum|agreement)|processing\s+addendum|data\s+handling\s+(?:addendum|agreement)|(?:dpa|data\s+processing\s+\w+)\s*(?:request\s*)?form)\b"),
    ("subprocessors", 95, r"\b(?:sub\s*processors?|subprocessors?(?:list)?|third\s+party\s+(?:sub\s*)?processors|data\s+processors|list\s+of\s+processors|authori[sz]ed\s+processors)\b"),
    ("privacy", 94, r"^(?:(?:our|global|website|online|customer|company|data)\s+)?privacy(?:\s+(?:policy|notice|statement|centre|center|hub))?$|^(?:our\s+)?privacy\s+(?:and\s+)?data\s+protection(?:\s+(?:policy|notice|statement))?$|^privacypolicy$"),
    ("security", 93, r"^(?:(?:our|company|corporate|information|info|data|platform|about|enterprise)\s+)?security(?:\s+(?:policy|policies|overview|practices|measures|program(?:me)?|standards?|documentation|white\s*paper|faqs?|statement|page|at\s+\w+|(?:and\s+)?(?:reliability|availability|resilience)))?$|\b(?:information|info|data|it|technical\s+and\s+organi[sz]ational)\s+security\s+(?:policy|policies|measures|standards?|practices|overview)\b|\bsecurity\s+(?:policy|measures|practices|addendum|exhibit|white\s*paper|overview|standards)\b|\btechnical\s+(?:and\s+)?organi[sz]ational\s+(?:security\s+)?measures\b|^security\s+at\b"),
    ("legal", 92, r"^(?:(?:our|company)\s+)?(?:legal|legals|legal\s+(?:cent(?:er|re)|hub|information|info|documents?|docs|policies|notices?|resources|overview|terms)|policies|policy\s+(?:cent(?:er|re)|hub)|terms\s+(?:and\s+)?policies|legal\s+and\s+(?:policies|privacy|compliance|trust)(?:\s+(?:cent(?:er|re)|hub))?|trust\s+(?:and\s+)?legal|(?:our\s+|company\s+|corporate\s+)?(?:polic(?:y|ies)|compliance|governance)\s+(?:and\s+\w+\s+)?(?:documents?|documentation|library|downloads|repository|centre|center|hub)(?:\s+downloads?)?|(?:legal|compliance)\s+(?:library|downloads|repository)|policies\s+and\s+(?:documents|procedures|statements))$"),
    ("certificate", 85, r"\b(?:iso(?:\s*iec)?(?:\s*\d{4,5})?|27001|27017|27018|27701|42001|22301|soc\s*(?:for\s+service\s+organi[sz]ations\s+)?[123]|cyber\s*essentials|pci(?:\s*dss)?|csa\s+star|certificat(?:e|ion)s?|accreditations?|attestations?|pen(?:etration)?\s*test\w*|caiq|(?:cyber|cybersecurity|cyber\s+security)\s+(?:liability\s+)?insurance|(?:certificate|proof|evidence)\s+of\s+insurance|insurance\s+certificates?)\b|^insurance$"),
    ("compliance", 82, r"\bcompliance\b|^security\s*(?:and\s+)?(?:privacy|compliance)|^privacy\s+(?:and\s+)?security|^trust\s+(?:and\s+)?\w+$"),
    ("disclosure", 72, r"\b(?:(?:responsible|vulnerability|coordinated)\s+disclosure|bug\s*bounty|report\s+a\s+vulnerability|^(?:security|vulnerability)\s+(?:issue\s+)?reporting(?:\s+(?:policy|page))?$|report(?:ing)?\s+(?:a\s+)?(?:security\s+(?:issues?|vulnerabilit(?:y|ies)|bugs?)|vulnerabilit(?:y|ies))|product\s+security|psirt|vdp)\b"),
    ("resilience", 64, r"\b(?:business\s+continuity|disaster\s+recovery|incident\s+response|bcp|continuity\s+plan)\b"),
    ("ai", 62, r"\b(?:ai\s+(?:security|privacy|trust|governance|policy|terms|principles|data|addendum|faq)s?|(?:security|privacy|trust)\s+(?:and\s+)?ai|data\s+usage|how\s+(?:we\s+use|your\s+data\s+is\s+used)|model\s+training|zero\s+data\s+retention|ai\s+and\s+(?:data|privacy|security))\b"),
    ("security_more", 60, r"\b(?:security|trust)\b"),
    ("privacy_more", 58, r"\b(?:privacy|gdpr|data\s+protection|data\s+policy|data\s+retention|data\s+residency|enterprise\s+privacy)\b"),
    ("terms", 45, r"^(?:terms|tos|terms\s+(?:of\s+(?:service|use)|(?:and\s+)?conditions)|customer\s+(?:agreement|terms(?:\s+of\s+service)?)|(?:subscription|service|saas|commercial)\s+(?:terms|agreement)|master\s+(?:subscription|service)s?\s+agreement|msa|acceptable\s+use(?:\s+policy)?|aup)$"),
    ("faq", 28, r"^(?:faqs?|frequently\s+asked\s+questions|help\s+faqs?)$"),
    ("sla", 40, r"\b(?:sla|service\s+level\s+agreement|uptime|system\s+status|service\s+status)\b|^status$"),
    ("governance", 30, r"\b(?:modern\s+slavery|esg|sustainability|corporate\s+(?:social\s+)?responsibility|reporting?(?:\s+(?:hub|centre|center|and\s+\w+))?|governance|sustainability\s+report|annual\s+report|impact\s+report)\b"),
]
_ROLE_RES = [(r, w, re.compile(p)) for r, w, p in ROLES]
CORE = ("trust", "legal", "dpa", "privacy", "subprocessors", "security")
ASSURANCE_ROLES = set(CORE) | {"certificate", "compliance", "disclosure", "resilience", "ai"}

_NOISE = set(("blog blogs news newsroom press pressroom events event webinar webinars video videos podcast podcasts glossary dictionary "
              "wiki lexicon encyclopedia careers career jobs job recruiting case-studies case-study customers customer-stories stories testimonials "
              "post changelog release-notes whats-new tags tag category categories author authors templates template compare comparison comparisons vs alternatives "
              "integrations integration marketplace apps solutions industries use-cases academy courses training learn university community forum forums "
              "topics topic contract-templates posts insights guides ebooks store shop marketplace extensions plugins search search-results pricing login signin sign-in signup sign-up register demo "
              "press-releases press-release media-releases media-centre media-center explainers explainer definitions terminology knowledge-hub learning "
              "learning-center learning-centre education library-articles tutorials product-updates industry verticals "
              "partners partner speakers research labs teams team audience audiences personas").split())
_SOFT_NOISE = {"resources", "products", "product", "features", "platform", "services", "solutions"}
_NICHE = re.compile(r"\b(?:candidates?|applicants?|recruit\w*|hiring|job|careers?|employees?|workforce|staff|workers?|hr|personnel|sms|text\s+messag\w*|cookies?|children|child|kids|"
                    r"california|ccpa|cpra|events?|marketing|suppliers?|vendors?|contractors?|visitors?|mobile\s+app|choices|preferences|do\s+not\s+sell|requests?|portal\s+login|"
                    r"beta|trial|affiliates?|resellers?|partners?|marketplace|developers?|api|referral|contest|sweepstakes|promo\w*|region(?:al)?|brazil|lgpd|"
                    r"australia|japan|korea|china|india|canada|quebec|students?|schools?|ferpa|coppa|hipaa|baa|notice\s+at\s+collection|zero\s+trust)\b")
_ARCHIVE = re.compile(r"\b(?:archiv\w*|previous|superseded|deprecated|legacy|history|prior|old|historical|past\s+versions?)\b|archiv")


def segments(url: str) -> list[str]:
    return [s for s in unquote(urlsplit(url).path).strip("/").split("/") if s]


def _strip_locale(segs: list[str]) -> tuple[list[str], bool]:
    foreign = False
    if segs and segs[0].lower() in ("intl", "locale", "lang"):
        segs = segs[1:]
    if segs and _LOCALE.match(segs[0]):
        loc = segs[0].lower()
        if loc[:2] in _LANGS or loc[:2] == "en":
            foreign = not loc.startswith("en")
            segs = segs[1:]
    return segs, foreign


def role_of(text: str) -> tuple[str, int]:
    w = words(text)
    if not w or len(w) > 80:
        return "", 0
    for role, weight, rx in _ROLE_RES:
        if rx.search(w):
            return role, weight
    return "", 0


def is_niche(url: str, title: str = "") -> bool:
    segs = segments(url)
    w = words(" ".join([segs[-1] if segs else "", title.split("|")[0]]))
    # "Privacy and cookies" is the main privacy policy under a combined name.
    w = re.sub(r"\b(privacy(?:\s+(?:policy|notice|statement))?)\s+(?:and\s+)?cookies?(?:\s+(?:policy|notice|statement))?\b", r"\1", w)
    w = re.sub(r"\bcookies?(?:\s+(?:policy|notice))?\s+and\s+(privacy)\b", r"\1", w)
    return bool(_NICHE.search(w) or _ARCHIVE.search(words(" ".join(segs[-2:]))))


# Sections and slugs of explainer, editorial and shopping content.
_EDU_SEG = re.compile(r"(?:^|-)(?:101|glossar(?:y|ies)|wiki|encyclopedia|encyclopaedia|dictionary|explained|explainer|definition|basics|fundamentals|"
                      r"blog-[\w-]+|[\w-]+-blog|newsroom|insights|masterclass(?:es)?|workshops?|press-releases?|news|ebooks?|e-books?|checklists?|best-practices|ultimate|beginners?|buyers?-guide|"
                      r"complete-guide|definitive-guide|guide-to|playbook|how-much|costs?|pricing|for-dummies|everything-you-need)(?:-|$)")
_GUIDE_SEG = re.compile(r"(?:^|-)guides?(?:-|$)")
_OWN_AREA = re.compile(r"^(?:legal|legals|trust|trust-cent(?:er|re)|policies|policy|compliance|security|company|about)$")
_SEARCH_KEY = re.compile(r"^(?:q|query|search|s|keyword|keywords|term|filter|category|cat|tag|sort)$", re.I)


def is_search(url: str) -> bool:
    p = urlsplit(url)
    segs = [s.lower() for s in segments(url)]
    if (p.hostname or "").startswith(("trust", "security.")):
        return False
    if segs and re.fullmatch(r"(?:site-?)?search(?:[-_]?results?)?(?:\.\w+)?", segs[-1]):
        return True
    return any(_SEARCH_KEY.match(k) for k, _ in parse_qsl(p.query))


_HELP_HOSTS = ("help", "support", "docs", "kb", "knowledge", "knowledgebase", "helpdesk", "helpcenter", "helpcentre", "documentation", "wiki", "answers", "faq")


def is_help(url: str) -> bool:
    """A help centre, knowledge base or company wiki, on its own host or under a help path."""
    host = (urlsplit(url).hostname or "").lower()
    segs = [s.lower() for s in segments(url)]
    if host.count(".") >= 2 and host.split(".")[0] in _HELP_HOSTS:
        return True
    return bool(segs) and (segs[0] in ("help", "support", "hc", "kb", "docs", "documentation") or (segs[0] == "wiki" and len(segs) > 2 and segs[1] in ("spaces", "display")))


def is_explainer(url: str) -> bool:
    """Educational and editorial sections, judged from the path."""
    segs = [s.lower().replace("_", "-") for s in _strip_locale(segments(url))[0]]
    if not segs or segs[-1].endswith(".pdf"):
        return False
    if segs[0] == "wiki" and is_help(url):
        segs = segs[1:]
        if any(s in ("articles", "article") for s in segs[:-1]):
            return False
    if any(s in ("articles", "article") for s in segs[:-1]) and (urlsplit(url).hostname or "").split(".")[0] not in ("privacy", "trust", "security", "legal", "help", "support", "docs", "kb") \
            and segs[0] not in ("help", "support", "hc", "kb", "docs", "documentation", "legal", "trust", "security"):
        return True
    if any(_EDU_SEG.search(s) for s in segs) and not (any(_OWN_AREA.match(s) for s in segs[:-1]) and not any(_EDU_SEG.search(s) for s in segs[:-1])):
        # Help-centre articles live under /articles/ and can hold real policies.
        if not (segs[0] in ("help", "support", "hc", "kb", "docs", "documentation") or (urlsplit(url).hostname or "").split(".")[0] in ("help", "support", "docs", "kb")):
            return True
    if any(_GUIDE_SEG.search(s) for s in segs):
        own = any(_OWN_AREA.match(s) for s in segs[:-1]) or re.search(r"(?:^|-)(?:our|dpa|data-processing|sub-?processors?)(?:-|$)", segs[-1])
        return not own
    return False


def is_noise(url: str) -> bool:
    host = (urlsplit(url).hostname or "").lower()
    segs = [s.lower() for s in segments(url)]
    if host.split(".")[0] in ("blog", "community", "careers", "jobs", "news", "newsroom", "academy", "learn", "events", "forum", "store", "shop", "marketplace"):
        return True
    if is_search(url) or is_explainer(url):
        return True
    if segs and segs[0] == "wiki" and is_help(url):
        segs = segs[1:]
    return any(s in _NOISE for s in segs[:-1] or segs) or bool(segs and re.search(r"(?:^|-)(?:what-is|how-to|vs|alternatives?|webinar|ebook|whitepaper-download)(?:-|$)", segs[-1]))


def _unbrand(text, host):
    """Drop the site's own name from a slug, so a brand containing 'staff' or 'hr' is not read as a niche page."""
    brand = re.sub(r"[^a-z0-9]", "", host.removeprefix("www."))
    toks = text.split()
    out, i = [], 0
    while i < len(toks):
        for n in (3, 2, 1):
            chunk = "".join(toks[i:i + n])
            if len(toks[i:i + n]) == n and len(chunk) >= (6 if n > 1 else 4) and chunk in brand and not (n == 1 and chunk in ("security", "trust", "legal", "privacy")):
                i += n
                break
        else:
            out.append(toks[i])
            i += 1
    return " ".join(out)


_REGION = r"(?:us|usa|uk|eu|emea|apac|row|intl|international|global|americas|europe|na|anz|au|ca|rest\s+of\s+(?:the\s+)?world|non\s+us)"


def terms_variant(url: str) -> str:
    """'customer-terms-row/tos' -> 'customer terms': the family a regional copy of the terms belongs to."""
    segs = _strip_locale(segments(url))[0][-2:]
    if len(segs) == 2 and role_of(segs[-1])[0] != "terms":
        segs = segs[-1:]
    for s in reversed(segs):
        w = words(s)
        m = re.fullmatch(rf"(.+?)\s+{_REGION}|{_REGION}\s+(.+)", w)
        if m:
            base = m[1] or m[2]
            if role_of(base)[0] == "terms":
                return base
    return ""


def classify(url: str, label: str = "", *, in_nav: bool = False, from_hub: bool = False, external: bool = False) -> tuple[str, int]:
    """Return (role, score). The best single match counts; matches are never added together."""
    p = urlsplit(url)
    host = (p.hostname or "").lower()
    path = p.path.lower()
    if re.search(r"\.(?:png|jpe?g|gif|webp|svg|ico|css|js|json|xml|mp4|mp3|woff2?|zip|ics|rss|atom|gz|tar|exe|dmg|txt)$", path):
        return "", 0
    pdf = path.endswith(".pdf")
    if not pdf and (is_noise(url) or "media" in [s.lower() for s in segments(url)[:-1]]):
        return "", 0
    segs, foreign = _strip_locale(segments(url))
    sub = host.split(".")[0]
    last = words(segs[-1]) if segs else ""
    role, weight = role_of(segs[-1]) if segs else ("", 0)
    lab = re.sub(r"[^\w\s&/-]", " ", label or "").strip()
    lab = re.sub(r"^(?:view|read|see|download|visit|explore|open|go\s+to|our)\s+(?:the\s+|our\s+)?", "", lab, flags=re.I)
    lrole, lweight = role_of(lab) if lab and len(lab) <= 70 else ("", 0)
    if not segs:
        host_role = {
            "trust": ("trust", 100),
            "trustcenter": ("trust", 100),
            "trustcentre": ("trust", 100),
            "trust-center": ("trust", 100),
            "trust-centre": ("trust", 100),
            "assurance": ("trust", 95),
            "security": ("security", 93),
            "compliance": ("compliance", 90),
            "legal": ("legal", 92),
            "privacy": ("privacy", 94),
            "dpa": ("dpa", 92),
            "subprocessors": ("subprocessors", 90),
            "status": ("sla", 50),
        }.get(sub)
        if host_role:
            return host_role if not (lrole == "trust") else ("trust", 100)
        return (lrole, lweight) if lrole in CORE or lrole == "disclosure" else ("", 0)
    if not role and terms_variant(url):
        role, weight = "terms", 36
    if role == "terms" and lrole in ("privacy", "security", "trust") and not pdf:
        lrole, lweight = "", 0  # a mislabelled link to the terms
    if lweight > weight and (lrole not in ("security_more", "privacy_more", "governance", "faq") or not role):
        role, weight = lrole, lweight
    if not role:
        if pdf and from_hub:
            return "pdf", 50
        return "", 0
    score = weight + (25 if pdf and role == "governance" else 0)
    joined = words(" ".join(segs) + " " + lab)
    nwords = len(last.split())
    if role in ("security_more", "privacy_more", "compliance", "certificate") and nwords > 5 and not pdf:
        score -= 30
    elif nwords > 7 and not pdf:
        score -= 25
    docs_path = segs[0].lower() in ("docs", "help", "support", "kb", "documentation")
    if any(s.lower() in _SOFT_NOISE for s in segs[:-1]) and not pdf and not (docs_path and role in CORE):
        score -= 25 if role not in CORE else 12
    if sub in ("app", "my", "dashboard", "portal", "console", "admin", "account", "accounts") and role in CORE and host.count(".") >= 2:
        score -= 20  # the same page on the main site is the likelier public copy
    if sub in ("docs", "help", "support", "kb", "community", "developers", "developer", "answers", "faq") or (segs[0].lower() in ("docs", "help", "support", "kb", "documentation") and len(segs) > 1):
        score -= 8 if role in ("dpa", "subprocessors", "certificate", "compliance", "disclosure") else 18
    if role == "faq" and (len(segs) > 1 or sub not in ("www",) and host.count(".") >= 2 and not re.search(r"\.(?:co|com)\.\w\w$", host)):
        return "", 0
    if any(words(s) in ("legal", "trust", "company", "policies", "security", "about", "about us", "trust center", "trust centre") for s in segs[:-1]):
        score += 4
    if _ARCHIVE.search(joined):
        score -= 50
    elif _NICHE.search(_unbrand(last, host) + " " + words(lab)) and not (role in ("subprocessors", "dpa") and not _NICHE.search(re.sub(r"\b(?:ccpa|cpra|california|gdpr|hipaa)\b", "", last + " " + words(lab)))):
        score -= 40
    if sub in _LANGS and host.count(".") >= 2:
        foreign = True  # a translated copy on a language subdomain
    if foreign:
        score -= 45
    if role == "compliance" and not pdf and re.search(r"\bcompliance\b", last) and not re.search(r"\b(?:security|privacy|trust|data|our|certif\w*)\b", last) \
            and not re.fullmatch(r"(?:(?:legal|regulatory|corporate|company)\s+)?compliance(?:\s+(?:cent(?:er|re)|hub|overview|program(?:me)?))?", last):
        score -= 25  # a page about one regulation is usually about the customer's compliance
    if role == "compliance" and re.search(r"\bfaqs?\b", last):
        score += 4
    if role == "certificate" and not re.search(r"2700|2701|2770|4200|2230|soc\s*[123]|cyber\s*essentials|pci|star|pen|caiq|insurance", joined):
        if re.search(r"\biso(?:\s*iec)?\s*\d{4,5}\b|\b(?:environmental|quality|declaration|conformity|training|course|exam)\b", joined) and "9001" not in joined:
            score -= 45  # a certificate for something other than security
        elif "9001" in joined:
            score -= 20
    if role in ("certificate", "compliance", "resilience", "ai", "security_more") and not pdf and re.search(r"\b(?:training|courses?|software|automation|management\s+system\s+software|for\s+(?:msps|businesses|enterprises?|startups))\b", last + " " + words(lab)):
        score -= 35  # usually a product sold to help the customer
    if re.search(r"\b(?:quiz|calculator|assessment\s+tool)\b", last):
        score -= 40
    if re.search(r"\b20[01]\d\b|\b202[0-3]\b", last) and not pdf:
        score -= 15
    score -= min(6, 2 * max(0, len(segs) - 1))
    if in_nav:
        score += 6
    if from_hub:
        score += 8 if pdf or role == "certificate" else 3
    if pdf and role == "certificate":
        score += 8
    if external and role not in CORE and role not in ("certificate", "disclosure", "sla", "compliance"):
        score -= 15
    return role, max(0, score)


_CAPS = {"pdf": 3, "certificate": 6, "trust": 2, "legal": 2, "dpa": 2, "privacy": 1, "subprocessors": 2, "security": 3, "compliance": 2,
         "disclosure": 2, "ai": 2, "terms": 1, "security_more": 2, "privacy_more": 2, "resilience": 2}


def select(cands: dict[str, tuple[int, str, str, str]], budget: int, have: dict[str, int] | None = None, floor: int = 24):
    """cands: key -> (score, role, url, source). One slot per core role first, then by score with per-role caps."""
    counts = dict(have or {})
    ranked = sorted(cands.items(), key=lambda kv: (-kv[1][0], len(kv[1][2]), kv[1][2]))
    chosen, taken = [], set()

    def take(k, v):
        chosen.append((k, v))
        taken.add(k)
        counts[v[1]] = counts.get(v[1], 0) + 1

    for role in CORE:
        if len(chosen) >= budget:
            break
        if counts.get(role):
            continue
        best = next(((k, v) for k, v in ranked if v[1] == role and v[0] >= 55), None)
        if best:
            take(*best)
    # Regional copies of the same terms can hold different schedules; read up to two of them.
    family = {terms_variant(v[2]) for _, v in ranked if v[1] == "terms"} - {""}
    variants = [v[2].rstrip("/") for _, v in ranked if v[1] == "terms" and terms_variant(v[2])]
    landing = {a for a in variants if any(b.startswith(a + "/") for b in variants)}
    for k, v in ranked:
        if len(chosen) >= budget:
            break
        if k in taken or v[0] < floor:
            continue
        cap = _CAPS.get(v[1], 1)
        if v[1] == "terms" and v[2].rstrip("/") in landing:
            continue
        if v[1] == "terms" and terms_variant(v[2]) in family:
            cap = 3 if any(not terms_variant(o[2]) for _, o in chosen if o[1] == "terms") or (have or {}).get("terms_hub") else 2
        if counts.get(v[1], 0) >= cap:
            continue
        take(k, v)
    return chosen
