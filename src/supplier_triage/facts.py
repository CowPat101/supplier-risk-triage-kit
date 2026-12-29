"""Facts stated in an assurance document. Nothing is inferred: an unstated field stays empty."""

from __future__ import annotations

from datetime import date, datetime, timedelta
import re
import unicodedata

_MON = r"(?:jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|june?|july?|aug(?:ust)?|sep(?:t(?:ember)?)?|oct(?:ober)?|nov(?:ember)?|dec(?:ember)?)\.?"
DATE = (rf"(?:\d{{4}}[-/.]\d{{2}}[-/.]\d{{2}}|\d{{1,2}}[/.-]\d{{1,2}}[/.-]\d{{4}}|"
        rf"\d{{1,2}}(?:st|nd|rd|th)?[\s.-]+(?:of\s+)?{_MON},?[\s.-]+\d{{4}}|{_MON}\s+\d{{1,2}}(?:st|nd|rd|th)?,?\s+\d{{4}}|"
        rf"\d{{4}}\s+{_MON}\s+\d{{1,2}})")
_DATE_RE = re.compile(DATE, re.I)
_MONTHS = {m: i for i, m in enumerate("jan feb mar apr may jun jul aug sep oct nov dec".split(), 1)}


def tidy(text: str) -> str:
    text = unicodedata.normalize("NFKC", text or "").replace("’", "'").replace(" ", " ")
    return text


def parse_date(raw: str, month_first: bool | None = None) -> date | None:
    parts = re.findall(r"[a-z]+|\d+", re.sub(r"(\d)(?:st|nd|rd|th)\b", r"\1", raw.lower()).replace(" of ", " "))
    if len(parts) != 3:
        return None
    try:
        mon = [p for p in parts if p.isalpha()]
        if mon:
            m = _MONTHS[mon[0][:3]]
            nums = [p for p in parts if p.isdigit()]
            y, d = (nums[0], nums[1]) if len(nums[0]) == 4 else (nums[1], nums[0])
            return _sane(date(int(y), m, int(d)))
        a, b, c = (int(p) for p in parts)
        if len(parts[0]) == 4:
            return _sane(date(a, b, c))
        if a > 12:
            return _sane(date(c, b, a))
        if b > 12:
            return _sane(date(c, a, b))
        if a == b:
            return _sane(date(c, a, b))
        if month_first is None:
            return None  # ambiguous day/month order
        return _sane(date(c, a, b) if month_first else date(c, b, a))
    except (KeyError, ValueError):
        return None


def _sane(d: date) -> date | None:
    return d if 1995 <= d.year <= 2100 else None


def _order(text: str) -> bool | None:
    for a, b in re.findall(r"\b(\d{1,2})[/.](\d{1,2})[/.]\d{4}\b", text):
        if int(a) > 12:
            return False
        if int(b) > 12:
            return True
    return None


_ISSUE = (r"(?:(?:latest|current|most recent|re-?)\s*)?(?:issue|issuance|issued|revision|reissue)\s+date|"
          r"date\s+of\s+(?:issue|issuance|this\s+certificate|certification|latest\s+issue|current\s+issue|report|the\s+report|assessment|test)|"
          r"(?:effective|certification|report|test|assessment|issuance|current\s+certification|start)\s+date|"
          r"certificate\s+(?:granted|issued|date)|issued(?:\s+on)?|valid\s+(?:since|from)|effective\s+(?:from|since|on)|"
          r"tested\s+on|completed\s+on|recertification\s+date|certified\s+(?:on|since)")
_ORIGINAL = r"(?:original|initial|first|earliest)\s+(?:issue|registration|approval|certification|certificate)?\s*(?:date)|date\s+of\s+(?:initial|original)\s+(?:registration|certification|certificat\w+|approval)"
_EXPIRY = (r"(?:certificate\s+)?(?:expir(?:y|ation|es|ed)?(?:\s+(?:date|on))?)|date\s+of\s+expir(?:y|ation)|expiration|"
           r"(?:certificate\s+)?valid(?:ity)?\s+(?:until|through|thru|to|till)|valid\s+up\s+to|expires?\s+on|end\s+date|recertification\s+due(?:\s+date)?|"
           r"(?:this\s+certificate\s+)?(?:is|remains|will\s+remain)\s+valid\s+(?:until|to|through)")
_LABEL = re.compile(rf"\b(?:(?P<orig>{_ORIGINAL})|(?P<exp>{_EXPIRY})|(?P<iss>{_ISSUE}))\b", re.I)
_OTHER_COL = re.compile(r"\b(?:certificate\s+(?:id|no\.?|number|version)|version|revision(?:\s+no\.?)?|issue\s+(?:no\.?|number)|status)\b", re.I)


def labelled_dates(text: str) -> dict[str, date]:
    order = _order(text)
    found: dict[str, date] = {}

    def put(kind, raw):
        d = parse_date(raw, order)
        if d and kind not in found:
            found[kind] = d

    lines = [l.strip() for l in text.splitlines() if l.strip()]
    for i, line in enumerate(lines):
        labels = list(_LABEL.finditer(line))
        if len(labels) >= 2 and not _DATE_RE.search(line) and i + 1 < len(lines):
            # Column headings on one line, values on the next.
            values = _DATE_RE.findall(lines[i + 1])
            leftover = _OTHER_COL.sub("", _LABEL.sub("", line))
            if len(values) == len(labels) and len(re.findall(r"[a-z]{3,}", leftover, re.I)) <= 1:
                for lab, val in zip(labels, values):
                    put(lab.lastgroup, val)
            continue
        for lab in labels:
            tail = line[lab.end():]
            m = re.match(rf"\s*[:\-–]?\s*(?:on\s+)?({DATE})", tail, re.I)
            if m:
                put(lab.lastgroup, m[1])
            elif not tail.strip(" :-–") and len(line) < 45 and len(labels) == 1 and i + 1 < len(lines):
                m = re.fullmatch(rf"({DATE})\.?", lines[i + 1], re.I)
                if m:
                    put(lab.lastgroup, m[1])
    return found


_NUM = r"[\w.-]*(?:\d)[\w./-]*"
_ID_RE = re.compile(
    r"\b(?:cert(?:ificate|ification)?|registration|licen[cs]e|policy|report|credential|attestation)\s*"
    r"(?:registration\s*)?(?:no\.?|nr\.?|number|num\.?|id|ref(?:erence)?\.?|#|code)\s*[:#]?\s*\n?\s*"
    rf"((?:[A-Z]{{1,6}}[ -])?{_NUM})", re.I)


def identifier(text: str, certificate: bool) -> str:
    for m in _ID_RE.finditer(text):
        if certificate and re.match(r"(?:registration|licen)", m[0], re.I) and not re.match(r"(?:[A-Z]{1,6}[ -])", m[1]):
            continue
        if certificate and re.match(r"(?:policy|report)", m[0], re.I):
            continue
        val = m[1].strip(".-/")
        if len(val) >= 4 and not parse_date(val, False):
            return val
    m = re.search(r"Certificate ID\s*\n[^\n]*?\b([A-Z]{1,5}-?\d{4,})\b", text)
    return m[1] if m else ""


_ORG = r"[A-Z][\w&.'’()-]*(?:[ ,]+(?:[A-Z][\w&.'’()-]*|&|of|and|de)){0,7}?"
_STOP = r"(?=\s+(?:hereby|certifies|certify|confirms|has|have|and\s+is|and\s+may|during|at\s|on\s|in\s|is\s|which|for\s)|[\n;|:(]|\.(?:\s+[A-Z][a-z]+\s+[a-z]|\s*$|\s*\n)|$)"
_ISSUER_PATTERNS = [
    rf"(?i:certification\s+body\s+of)\s+({_ORG}){_STOP}",
    rf"(?i:certificate\s+(?:is|remains)\s+the\s+(?:sole\s+)?property\s+of)\s+({_ORG}){_STOP}",
    rf"(?i:for\s+and\s+on\s+behalf\s+of)\s*:?\s*({_ORG}){_STOP}",
    rf"(?i:on\s+behalf\s+of)\s*:?\s*({_ORG}){_STOP}",
    rf"(?im)^[#\s]*(?:issuer|issued\s+by|issuing\s+(?:body|authority|organi[sz]ation)|certification\s+(?:body|authority)|certifying\s+(?:body|authority)|"
    rf"certification\s+organi[sz]ation|registrar|auditor|audit\s+firm|service\s+auditor|insurer|insurer\s+a|underwrit(?:er|ten\s+by)|insured\s+by|"
    rf"tester|testing\s+(?:firm|company|provider)|assessor|assessment\s+(?:body|company))\s*(?::|\n)\s*([^\n:;|]{{2,80}})$",
    rf"(?i:\b(?:issued|certified|audited|conducted|performed|carried\s+out|underwritten|insured|tested|assessed)\s+by)\s+({_ORG}){_STOP}",
]
_FIRM = re.compile(r"(?m)^[ \t]{0,40}((?:/s/\s*)?[A-Z][\w&'’., -]{2,60}?(?:,?\s+(?:LLP|L\.L\.P\.|P\.C\.|PLLC|& Co\.?|& Company|LLC|Ltd\.?|Limited|GmbH|Inc\.?|CPAs?)))[ \t]*$")


def issuer(text: str, soc: bool = False) -> str:
    for pat in (() if soc else _ISSUER_PATTERNS):  # in a SOC report "issued by X" often names the audited company
        m = re.search(pat, text)
        if m:
            val = re.sub(r"\s+", " ", m[1]).strip(" ,.-:")
            if 2 < len(val) <= 80 and not re.match(r"(?i)(?:the|this|an?|our|we|management|it)\b", val):
                return val
    if soc:
        for m in _FIRM.finditer(text):
            window = text[m.end():m.end() + 160]
            val = m[1].removeprefix("/s/").strip()
            if _DATE_RE.search(window) and len(val.split()) <= 8:
                low, stem = " ".join(text.lower().split()), re.escape(val.split()[0].lower().strip(","))
                if not re.search(r"LLP|L\.L\.P|CPA|/s/", m[1]) and re.search(rf"(?:examined|assertion of)\s+(?:the\s+)?{stem}|{stem}\S*'s", low):
                    continue
                return val
    return ""


_SCOPE_END = (r"(?=\n\s*\n|\n\s*(?:statement\s+of\s+applicability|this\s+is\s+in\s+accordance|see\s+page|which\s+includes|"
              r"certificate\s+(?:no|number)|certificat\w+\s+(?:no|number|id)|issue\s+date|original|initial|effective|valid|"
              r"date\s+of|locations?\b|in-scope\s+locations|registration)|\Z)")


def _clip(s: str, n: int = 260) -> str:
    s = " ".join(s.split()).strip(" :-")
    return s if len(s) <= n else s[:n].rsplit(" ", 1)[0] + "…"


def scope(text: str, soc: bool = False) -> str:
    if soc:
        flat = " ".join(text.split())
        m = re.search(r"controls\s+(?:within|of|in|relevant\s+to)\s+(?:the\s+)?(.{4,200}?)\s*(?:\(\s*[“\"]?(?:the\s+)?[“\"]?system|[“\"]?(?:were|was)\s+(?:effective|suitably))", flat, re.I) \
            or re.search(r"(?:SOC\s*[123]\S*(?:\s+type\s+[i12]+)?\s+report)\s+(?:for|on)\s+(?:the\s+)?(.{4,120}?)\s+(?:for\s+the\s+period|for\s+period|throughout)", flat, re.I)
        return _clip(re.sub(r"\s+system$", "", m[1].strip(" ,"))) if m else ""
    m = re.search(r"(?im)^\s*(?:for\s+the\s+following\s+)?(?:scope(?:\s+of\s+(?:the\s+)?(?:certification|registration|certificate|approval|assessment|activities|audit))?|"
                  r"(?:certification|certified)\s+scope|for\s+the\s+following\s+(?:scope|activities|field\s+of\s+activities)|applicable\s+to|"
                  r"the\s+scope\s+of\s+(?:activities|certification))(?:[ \t]*:[ \t]*|[ \t]*\n(?:[ \t]*\n)*)(.{10,900}?)" + _SCOPE_END, text, re.S | re.I)
    if not m:
        m = re.search(r"\b(?:The\s+scope\s+of\s+(?:the\s+)?[^.\n]{0,60}?(?:covers|includes|is\s+limited\s+to|comprises))\s+(.{10,600}?)(?:\n\s*\n|" + _SCOPE_END[3:], text, re.S | re.I)
    return _clip(re.sub(r"(?i)^the\s+scope\s+of\s+.{0,70}?(?:covers|includes|is\s+limited\s+to|comprises)\s+", "", " ".join(m[1].split()))) if m else ""


def freshness(issued: date | None, expires: date | None, *, today: date | None = None, annual: bool = False) -> str:
    """Inclusive expiry, 30 days' warning. Annual test age is not a certificate expiry."""
    today = today or date.today()
    if issued and (issued > today or (expires and issued > expires)):
        return "unknown"
    if annual and issued:
        review = issued + timedelta(days=365)
        expires = min(review, expires) if expires else review
    if not expires:
        return "unknown" if issued else "undated"
    left = (expires - today).days
    return "expired" if left < 0 else "expiring_soon" if left <= 30 else "current"


EMPTY = {"issuer": "", "identifier": "", "scope": "", "issued": "", "expires": "", "period": "", "freshness": "undated"}


def document_facts(text: str, kind: str) -> dict:
    """kind: 'certificate', 'soc', 'pen_test', 'insurance' or 'policy'."""
    text = tidy(text)[:40000]
    dates = labelled_dates(text)
    issued, expires = dates.get("iss"), dates.get("exp")
    out = dict(EMPTY)
    if kind in ("certificate", "soc", "pen_test", "insurance"):
        flat = " ".join(text.split())
        if kind == "insurance":
            m = re.search(rf"(?i)period\s+of\s+(?:insurance|cover)\W*(?:from\s*)?({DATE})\W*(?:to|until|-|–|through)\s*({DATE})", flat) or \
                re.search(rf"(?i)\beff(?:ective)?\.?\s*(?:\(mm/dd/yyyy\))?\W*({DATE})\W+exp(?:ir\w*)?\.?\s*\W*({DATE})", flat)
            if m:
                order = _order(text)
                issued, expires = parse_date(m[1], order) or issued, parse_date(m[2], order) or expires
        if kind in ("soc", "pen_test"):
            expires = None
            m = re.search(rf"(?i)(?:period|from|between|covering|for\s+the\s+review)\s*(?:of|from|covered|under\s+review)?\s*:?\s*({DATE})\s*,?\s*(?:to|through|until|and|-|–)\s*({DATE})", flat)
            if m:
                order = _order(text)
                a, b = parse_date(m[1], order), parse_date(m[2], order)
                if a and b and a < b:
                    out["period"] = f"{a} to {b}"
        if kind == "soc" and not issued:
            # The service auditor signs and dates the end of their report.
            m = re.search(rf"(?im)^[ \t]*[A-Z][A-Za-z .]+,\s*[A-Z][A-Za-z .]+\s*,?\s*\n?\s*({DATE})[ \t]*$", text) or \
                re.search(rf"(?m)^[ \t]*\n?[^\n]*(?:LLP|L\.L\.P\.|P\.C\.)[^\n]*\n(?:[^\n]*\n){{0,4}}?\s*({DATE})\s*$", text)
            if m:
                issued = parse_date(m[1], _order(text))
        out["issuer"] = issuer(text, soc=kind == "soc")
        out["identifier"] = identifier(text, kind == "certificate")
        if kind in ("certificate", "soc", "pen_test"):
            out["scope"] = scope(text, soc=kind == "soc")
        if kind == "certificate" and not issued:
            issued = dates.get("orig")
    else:
        expires = None
        head = text[:2500]
        d = re.search(rf"(?i)(?:effective\s+date|last\s+(?:updated|revised|reviewed|modified)|date\s+of\s+last\s+revision)\s*(?:on|:|-)?\s*:?\s*({DATE})", head)
        issued = parse_date(d[1], _order(head)) if d else None
    if issued and expires and issued > expires:
        issued = expires = None
    out.update(issued=str(issued or ""), expires=str(expires or ""),
               freshness=freshness(issued, expires, annual=kind == "pen_test"))
    return out
