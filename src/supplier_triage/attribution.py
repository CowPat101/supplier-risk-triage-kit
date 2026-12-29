"""Decide whether a certification mention belongs to the supplier itself.

Generic rules only: no supplier names. A mention is ignored when it describes someone
else's certificate (a host, subprocessor, customer), is a bare question, or only
illustrates or aligns with a standard.
"""

from __future__ import annotations

import re
from urllib.parse import urlsplit

_ABBREV = re.compile(r"\b(e\.\s?g|i\.\s?e|etc|vs|incl|approx|no|inc|ltd|corp|co)\.(?=\s)", re.I)
_SPLIT = re.compile(r"(?<=[.!?])\s+(?=[A-Z0-9\"'(“])")


def sentences(text: str) -> list[str]:
    """Like the evaluator's splitter, but keeps short answers and 'e.g.' with its sentence."""
    out = []
    for line in text.splitlines():
        line = " ".join(line.split())
        if not line:
            continue
        protected = _ABBREV.sub(lambda m: m[1] + "\u0001", line)
        out.extend(p.replace("\u0001", ".").strip() for p in _SPLIT.split(protected) if p.strip())
    return out


def norm(text: str) -> str:
    return text.replace("’", "'").replace("‘", "'")


_THIRD = (
    r"(?:third[\s-]*part(?:y|ies)(?![\s-]*(?:audit|assessor|assess|attest|pen|security\s+(?:audit|assess|firm|expert)|"
    r"expert|firm|test|accredit|certif|valid|review|verif|inspect|lab|examin|organi[sz]ations?\s+to\s+(?:audit|test)))|"
    r"sub[\s-]*(?:processors?|contractors?|service\s+organi[sz]ations?)|"
    r"(?:hosting|cloud(?:\s+(?:service|infrastructure|hosting))?|infrastructure|data[\s-]*cent(?:re|er)|colocation|"
    r"critical|key|(?:infrastructure|hosting|cloud)\s+and\s+(?:infrastructure|hosting|cloud))\s+(?:service\s+)?(?:providers?|partners?|vendors?|hosts?|suppliers?)|"
    r"(?:our|its)\s+(?:(?:\w+)\s+){0,2}(?:vendors?|suppliers?|partners?|hosts?|processors?)|"
    r"vendors|suppliers|(?<!own\s)(?<!our\s)data[\s-]*cent(?:re|er)s?|colocation\s+facilit(?:y|ies))"
)
_THIRD_RE = re.compile(r"\b" + _THIRD, re.I)
# "hosted on <X>, which maintains ...", "stored with <X> that is ... certified"
_HOSTED_RE = re.compile(
    r"\b(?:hosted|hosting|hosts?|runs?|running|built|deployed|stored|resides?|relies|rely|relied|uses?|using|utili[sz]es?|"
    r"leverag(?:es?|ing)|powered)\s+(?:(?:all\s+)?(?:\w+\s+){0,3})?(?:on|in|with|by|upon|at)\b.{0,90}?"
    r"(?:\b(?:which|who|that|both\s+of\s+which|all\s+of\s+which)\b[\s,]+(?:\w+\s+){0,3}?"
    r"(?:maintains?|holds?|is|are|has|have|compl\w+|achieved|meets?)\b|\b(?:an?|the)\s*$|[\s,(]$)",
    re.I,
)
_HOSTED_SIMPLE = re.compile(r"\b(?:hosted|housed|operated|controlled|maintained)\s+(?:on|by|with|at|in)\b", re.I)
_HOSTED_AFTER = re.compile(
    r"^[^.;]{0,60}?(?:[\s-]*(?:certified|compliant|audited|attested))?[^.;]{0,25}?\b(?:data[\s-]*cent(?:re|er)s?|"
    r"(?:cloud|hosting|infrastructure|colocation)\s+(?:service\s+)?(?:providers?|partners?|hosts?|vendors?)|"
    r"providers\b|vendors\b|suppliers\b|hosts\b|facilities|facilit(?:y|ies))\b",
    re.I,
)
_HELPING = re.compile(
    r"\b(?:helps?|helping|helped|enabl\w+|empowers?|empowering|allows?|allowing|lets?|makes?\s+it\s+eas\w+)\s+(?:(?:\w+)\s+){0,6}?"
    r"(?:achiev\w+|get|obtain\w*|maintain\w*|become|meet\w*|pass\w*|manag\w+|streamlin\w+|prepar\w+|complet\w+|accelerat\w+|"
    r"automate|prove|demonstrat\w+|stay|comply|attain|simplify)\b|"
    r"\b(?:help|get|keep)\s+(?:you|your\s+\w+|customers|teams|companies|businesses)\s+(?:to\s+)?(?:get|stay|become|be)\b|"
    r"\b(?:you|customers?|clients?|teams?|companies|organi[sz]ations?|businesses|buyers?)\s+(?:who|that)?\s*"
    r"(?:need|needs|require|requires|must|should|want|preparing|seeking|working\s+towards?|pursuing)\b|"
    r"\byour\s+(?:own\s+)?(?:\w+\s+){0,2}$|"
    r"\b(?:(?:to|for)\s+(?:achieve|get|obtain)|automat(?:e|ing)|manag(?:e|ing)|simplif(?:y|ying)|streamlin(?:e|ing)|"
    r"prepar(?:e|ing)(?:\s+for)?|evidence\s+for|ready\s+for|readiness\s+for)\s+(?:(?:your|and|for|frameworks?|like|such\s+as)\s+){0,4}$|"
    r"\bframeworks?\s+(?:like|such\s+as)\b",
    re.I,
)
_ILLUSTRATIVE = re.compile(
    r"(?:\be\.\s?g\.|\bi\.\s?e\.|\bfor\s+example\b|\bsuch\s+as\b|\bor\s+(?:an?\s+)?(?:equivalent|similar|comparable)\b|"
    r"\bwhere\s+(?:such\s+is\s+)?(?:relevant|applicable|available)\b|\bif\s+(?:available|applicable)\b|\bif\s+any\b)",
    re.I,
)
_STRONG_OWN = re.compile(
    r"\b(?:we|our\s+\w+)\s+(?:are|is|have|has|hold|holds|maintain|maintains|undergo|undergoes|achieved|completed|"
    r"hold|obtain(?:ed)?|perform|conduct)\b|\bundergone\s+by\b|\b(?:maintains|holds|undergoes|has\s+(?:achieved|obtained|completed)|"
    r"is\s+certified|are\s+certified)\b",
    re.I,
)
_ALIGNED = re.compile(
    r"\b(?:based\s+(?:up)?on|aligned|aligns?|aligning|alignment|mapped|maps?|mapping|informed\s+by|guided\s+by|"
    r"inspired\s+by|modell?ed\s+(?:up)?on|follows?\s+the\s+principles|principles\s+of|"
    r"according\s+to\s+the\s+principles)\b(?:\s+\S+){0,9}\s*$",
    re.I,
)
_DEFINITION = re.compile(
    r"\bis\s+(?:an?|the)\s+(?:(?:[\w-]+|set\s+of)\s+){0,4}?(?:standard|specification|framework|audit(?:ing)?|report|certification|"
    r"attestation|process|procedure|scheme|extension|code)\b",
    re.I,
)
_CLAUSE = re.compile(
    r";|\s[—–]\s|,?\s+(?:and|but|while|whilst|whereas)\s+(?=(?:we|our|it|us)\s+(?:are|is|have|has|hold|maintain|also|ourselves|don't|do|do\s+not|'re)\b|we're\b)|"
    r",\s*(?:while|whereas|whilst)\b|\b(?:while|whereas)\s+(?=\w+\s+(?:is|are|holds?|maintains?)\b)",
    re.I,
)


def clause_around(sentence: str, start: int, end: int) -> tuple[str, str]:
    """Text before and after the match, inside the same clause."""
    lo, hi = 0, len(sentence)
    for m in _CLAUSE.finditer(sentence):
        if m.end() <= start:
            lo = m.end()
        elif m.start() >= end:
            hi = m.start()
            break
    return sentence[lo:start], sentence[end:hi]


_HOSTING_SUBJECT = re.compile(r"\b(?:hosting|colocation|co-location|hosting\s+(?:infrastructure|environment|services?|platform|facilities))\s+"
                              r"(?:(?:is|are|was|were|has\s+been|have\s+been|holds?|maintains?)\s+)(?:(?:also|fully|all|now)\s+)?(?:[\w/:.,-]+\s+){0,4}$", re.I)
_INFRA_AFTER = re.compile(r"^[^.;]{0,60}?[\s-](?:certified|compliant|audited|accredited)\s+(?:\w+\s+)?(?:infrastructure|cloud|hosting|environments?)\b", re.I)


def _hosting_subject(before: str, after: str) -> bool:
    """'All of our hosting is ISO 27001 accredited' or 'stored on X, on ISO 27001 certified infrastructure'."""
    if _HOSTING_SUBJECT.search(before[-120:]):
        return True
    return bool(_INFRA_AFTER.match(after) and not re.search(r"\b(?:our|its)\s+(?:own\s+)?$", before[-12:], re.I) and re.search(r"\b(?:hosted|stored|runs?|running|built|deployed|on|in|uses?|using)\b[^.;]{0,60}$", before[-80:], re.I)
                and re.search(r"\b(?:hosted|stored|runs?|running|built|deployed|uses?|using|rel(?:y|ies))\b", before[-120:], re.I))


_PROPER = r"([A-Z][\w&-]+(?:\s+[A-Z][\w&-]+){0,2})"
_HOST_INTRO = re.compile(
    r"\b(?:hosted|housed|stored|deployed|runs?|running|built|operated)\s+(?:\w+\s+){0,2}?(?:on|by|with|at|in)\s+(?:the\s+)?" + _PROPER + r"|"
    r"\b(?:hosting|cloud|infrastructure|data[\s-]*cent(?:re|er)|colocation)\s+(?:service\s+)?(?:provider|partner|host)s?\s*(?:is|are|:|,)?\s*" + _PROPER + r"|"
    r"\b" + _PROPER + r"\s*(?:,|\()\s*(?:is\s+)?(?:our|its|the)\s+(?:hosting|cloud|infrastructure|data[\s-]*cent(?:re|er)|colocation)\b|"
    r"\b(?:uses?|using|utili[sz]es?|rel(?:y|ies)\s+on|leverages?)\s+" + _PROPER + r"\s+(?:for\s+(?:hosting|infrastructure)|(?:cloud|hosting|infrastructure|data\s*cent))")
_NOT_HOST = set("the this that our their its a an all each one two europe european union united kingdom states america germany france ireland netherlands "
                "london dublin frankfurt paris eu uk us usa eea emea apac cloud data centre center secure production iso soc company customer customers "
                "service services platform processor controller provider client region regions north south east west central".split())
_HOLDS = r"\s*(?:\([^)]{0,20}\)\s*)?(?:,\s*[^,]{0,60},\s*)?(?:'s)?\s+(?:(?:also|itself|too|currently|independently)\s+)?(?:is|are|has|have|holds?|maintains?|achieved|complies|undergoes|was|were|obtained)\b"


def host_names(text: str, is_own=lambda w: False) -> set:
    """Names a page introduces as the place its service is hosted."""
    out = set()
    for m in _HOST_INTRO.finditer(norm(text[:150000])):
        name = next(g for g in m.groups() if g)
        toks = [t for t in name.split() if t.lower() not in _NOT_HOST]
        if not toks or name.split()[0].lower() in _NOT_HOST or is_own(name) or any(is_own(t) for t in toks):
            continue
        out.add(" ".join(toks))
        if len(toks) > 1:
            out.update(t for t in toks if len(t) >= 4)
    return out


_DC_PROVIDER = re.compile(r"\b(?:data[\s-]*cent(?:re|er)|colocation|hosting)\s+(?:service\s+)?(?:providers?|partners?|operators?)\b", re.I)
_OWN_DC = re.compile(r"\b(?:our|its)\s+(?:own\s+)?data[\s-]*cent(?:re|er)s?\s+(?:(?:also|all)\s+)?(?:is|are|has|have|holds?|maintains?)\b[^.;]{0,60}$", re.I)


def dc_by_provider(text: str) -> bool:
    return bool(_DC_PROVIDER.search(text[:150000]))


def own_dc_claim(before: str) -> bool:
    """'Our data centres are certified' on a page that says a provider runs them."""
    return bool(_OWN_DC.search(before[-120:]))


def held_by_host(before: str, hosts, is_own=lambda w: False) -> bool:
    """True when a host named elsewhere on the page is the one holding the certificate."""
    if not hosts:
        return False
    tail = norm(before[-220:])
    for h in hosts:
        if h not in tail:
            continue
        m = None
        for m in re.finditer(r"\b" + re.escape(h) + r"(?:\s+[A-Z][\w&-]+)?(?:'s\s+(?:[\w-]+\s+){0,3}?" + _HOLDS + r"|" + _HOLDS + r")", tail):
            pass
        if m:
            rest = tail[m.end():]
            if not re.search(r"\b(?:we|our|us)\b", rest, re.I) and not is_own(rest) and not re.search(r"\b(?:we|our)\s+(?:\w+\s+){0,2}$", tail[:m.start()], re.I):
                return True
        if re.search(r"\b" + re.escape(h) + r"(?:\s+[A-Z][\w&-]+)?'s\s+(?:[\w-]+\s+){0,2}$", tail):
            return True
    return False


def foreign_claim(sentence: str, start: int, end: int) -> bool:
    """True when the standard named at [start:end] is not credited to the supplier."""
    s = norm(sentence)
    before, after = clause_around(s, start, end)
    near = before[-260:]
    clause = before + s[start:end] + after
    third = None
    for third in _THIRD_RE.finditer(near):
        pass
    if third:
        gap = near[third.end():]
        # "Our customers can download our SOC 2 report"; "subprocessors ... Our ..." handled by clause split.
        own_after = re.search(r"\b(?:our|we)\b", gap, re.I) and not re.search(r"\btheir\b|'\s*s\b|s'\s", gap, re.I)
        audit_of_us = re.search(r"\b(?:audited|certified|assessed|attested|tested|verified|reviewed|performed|conducted)\s+by\s+(?:an?\s+)?(?:\w+\s+){0,2}$",
                                near[:third.start()], re.I)
        vendor_audit = re.search(r"(?:independent|accredited|external|qualified)\s*$", near[:third.start()], re.I) or \
            re.match(r"\s*(?:,\s*)?(?:to|who|which|that)\s+(?:independently\s+)?(?:perform|conduct|carry|audit|attest|assess|review|test|certify)", gap, re.I)
        if not own_after and not (audit_of_us and re.match(r"third", third[0], re.I)) and not (
                vendor_audit and re.match(r"third", third[0], re.I)):
            # a long distance with a fresh subject in between is not attribution
            if len(gap) <= 200:
                return True
    if _HOSTED_RE.search(near[-200:]) and re.search(r"\b(?:which|who|that|of\s+which|hosted|built\s+on|runs?\s+on|powered\s+by)\b", near, re.I):
        m = _HOSTED_RE.search(near[-200:])
        connector = re.search(r"\b(?:which|who|that)\b", m[0], re.I)
        if connector and re.search(r"\b(?:hosted|hosting|hosts|host|runs?|running|built|deployed|stored|utili|leverag|powered|rel|us)\w*\s", m[0], re.I):
            if not re.search(r"\b(?:customers?|you|clients?|users?)\b", m[0], re.I):
                return True
        if _HOSTED_SIMPLE.search(near) and re.match(r"[^.;]{0,40}?(?:certified|compliant|audited)", after, re.I):
            return True
    elif _HOSTED_SIMPLE.search(near[-120:]) and re.match(r"[^.;]{0,40}?(?:certified|compliant|audited)\s+(?:company|organi|facilit|infra|cloud|environment)", after, re.I):
        return True
    if re.search(r"\b(?:build|built|run|runs|running)\s+on\s+(?:an?\s+)?$|\b(?:on|in|with|use|uses|using|select|choose|partner\s+with|work\s+with)\s+(?:an?\s+)?$", near, re.I):
        if re.match(r"[^.;]{0,50}?(?:certified|compliant|audited)[\s-]+(?:\w+\s+)?(?:infrastructure|cloud|data|hosting|providers?|partners?|company|compan)", after, re.I) \
                and not re.search(r"\b(?:certified|accredited|attested)\s+(?:on|in|with)\s*$", near, re.I):
            return True
    if _hosting_subject(near, after):
        return True
    # "(e.g. ISO 27001), (iv) ..., or (v) other appropriate certificates": one example among alternatives.
    if re.search(r"\(\s*(?:e\.\s?g|i\.\s?e)\.?,?\s*[^()]{0,30}$", near[-50:], re.I) and not _STRONG_OWN.search(clause) \
            and re.search(r"\bor\s+(?:\(\w{1,4}\)|other|any|an?\b|another|such other|similar|equivalent)", clause, re.I) and not re.search(r"\b(?:will|shall)\s+(?:provide|make available)\b", clause, re.I):
        return True
    if re.search(r"\bor\s+\((?:ii|iii|iv|v|vi|b|c|d)\)\s+(?:an?|any)\s+(?:\w+\s+){0,2}(?:suitable|appropriate|equivalent|comparable|recogni[sz]ed|similar|relevant|other)\b", before[-200:], re.I) \
            and re.search(r"\(\s*(?:e\.\s?g|i\.\s?e|such as)", before[-60:], re.I):
        return True
    if re.search(r"\bor\s+(?:\(\w{1,4}\)\s+)?(?:any\s+)?(?:other|equivalent|comparable|similar)\s+(?:\w+\s+){0,2}(?:certif|audit|report|standard)", clause, re.I) \
            and not _STRONG_OWN.search(clause):
        return True
    m = _HOSTED_AFTER.match(after)
    if re.search(r"\b(?:fields?|tags?|labels?|frameworks?|standards?|mappings?|mapped|mapping|map)\s+(?:to|with|for|against)?\s*(?:like|such\s+as|including|e\.g\.)?[\s,\w/-]{0,30}$", near[-70:], re.I) \
            and re.search(r"\b(?:like|such\s+as|fields?|tags?|labels?|map(?:s|ped|ping)?)\b", near[-70:], re.I) and not _STRONG_OWN.search(clause):
        return True
    if m and re.search(r"certified|compliant|audited|attested", m[0], re.I) and not re.search(r"\b(?:for|to|and\s+(?:our|we)|that|which|so)\b", m[0], re.I):
        return True
    if re.search(r"\b(?:held|maintained|achieved|obtained)\s+by\s+(?:our\s+|the\s+|its\s+)?(?:\w+\s+)?" + _THIRD, after, re.I) or \
            re.search(r"\b(?:of|for|from|held\s+by)\s+(?:our|its|each|all)\s+(?:\w+\s+){0,2}(?:vendors?|suppliers?|sub[\s-]*processors?|(?:hosting|cloud|infrastructure)\s+providers?|third\s+part)", after[:90], re.I):
        return True
    if _HELPING.search(near[-160:]) or re.match(r"[^.;]{0,30}?\b(?:readiness|automation|toolkit|templates?|made\s+easy|checklist)\b", after, re.I):
        if not re.search(r"\b(?:we|our)\b[^.]{0,40}\b(?:obtain|complete|maintain)", near[-80:], re.I) or re.search(r"\byour\b|\bhelp", near[-160:], re.I):
            return True
    if re.search(r"\b(?:like|such\s+as|e\.g\.)\s+(?:[\w/ -]{2,20},?\s+){0,4}[\w/ -]*$", near[-50:], re.I) and re.search(r"\s+or\s+(?:soc|iso|pci)", clause, re.I):
        return True
    if _ILLUSTRATIVE.search(clause) and re.search(r"\b(?:or\s+)?(?:equivalent|similar|comparable|alternative)\b|\b(?:where|if|when)\s+(?:\S+\s+){0,3}(?:available|applicable|relevant)\b|\bif\s+any\b|"
                                                  r"(?:soc\s*[- ]?2|iso\S*\s*\d{4,5}|pci\S*)\s+or\s+(?:soc|iso|other|any)", clause, re.I) \
            and not _STRONG_OWN.search(clause) and not re.search(r"\b(?:performed|conducted|undergone)\s+by\b", clause, re.I):
        return True
    if _ALIGNED.search(near) and not re.search(r"\bcertif\w+|\battest\w+|\baudit", clause, re.I):
        return True
    return False


# Pages that talk about other people's certifications or explain a standard.
_REGISTER_URL = re.compile(r"sub[\s_-]*processors?|data-processors|third[\s-]part(?:y|ies)|vendor[\s-](?:list|code|requirements|security|management)|"
                           r"supplier[\s-](?:code|list|requirements|security|policy|manual|questionnaire)|code[\s-]of[\s-]conduct|procurement", re.I)
_EDITORIAL_URL = re.compile(r"(?:/|//)(?:integrations?|marketplace|compare|comparisons?|alternatives?|vs|glossary|dictionary|"
                            r"templates?|guides?|learn|academy|tutorials?|how-to|what-is|solutions?|use-cases?|customers|"
                            r"customer-stories|case-stud(?:y|ies)|testimonials?|careers?|jobs|webinars?|videos?|podcasts?|"
                            r"events?|products?|features?|partners?)(?:[/.]|$)|/[^/]*(?:what-is|how-to|guide-to|-checklist|-vs-)[^/]*", re.I)
_OWN_VOICE = re.compile(r"\b(?:we(?:'re|'ve|\s+(?:are|have|hold|maintain|achieved|obtained|completed|undergo))|our\s+(?:own\s+)?(?:\S+\s+){0,2}$)", re.I)


def page_context(url: str) -> str:
    """'register' for pages about other companies, 'editorial' for product and explainer pages."""
    path = urlsplit(url).path
    host = (urlsplit(url).hostname or "").split(".")[0]
    probe = f"//{host}{path}"
    if _REGISTER_URL.search(path):
        return "register"
    if _EDITORIAL_URL.search(probe) and not re.search(r"/(?:trust|security|compliance|legal)(?:/|-|$)", path, re.I) \
            and not (re.search(r"/(?:features?|products?|solutions?)/", path, re.I) and re.search(r"(?:soc[-_ ]?2|iso|27001|cyber-essentials)[^/]*(?:complian|certif|audit|report|attest)", path, re.I)):
        return "editorial"
    return ""


def own_voice(sentence: str, start: int, names: tuple[str, ...] = ()) -> bool:
    before = norm(sentence)[:start]
    if _OWN_VOICE.search(before[-160:]):
        return True
    for n in names:
        if len(n) >= 3 and re.search(rf"\b{re.escape(n)}(?:'s)?\b(?:\s+\S+){{0,6}}\s*$|\b{re.escape(n)}\s+(?:is|has|holds|maintains|achieved|"
                                     r"received|receives|completed|recently|successfully|obtained|was)\b", before, re.I):
            return True
    return False


# "<Company> computing environments are audited ...": infrastructure belonging to a named third party.
_NAMED_HOST = re.compile(r"\b([A-Z][\w&.-]+(?:'s)?)\s+(?:(?:computing|compute|cloud|hosting|production)\s+)?(?:environments?|infrastructure|facilit(?:y|ies)|regions?|servers)\s+(?:(?:is|are|has|have)\b|holds?|maintains?)")


def other_host(before: str, is_own) -> bool:
    m = _NAMED_HOST.search(before[-300:])
    return bool(m) and not is_own(m[1]) and not re.match(r"(?i)(?:our|the|all|these|this|its|their|production|cloud|company|corporate|internal|customer|global|core|it|security|enterprise|primary|managed|modern|secure|underlying|physical|network|server|application|platform|product|saas|both|each|every|any|such|where|and|in|of|for|with|to|that|as|a|an|on|by|at|from|across|within|entire|whole|dedicated|shared|multi|public|private|hybrid|compliant|certified|audited|independent|regular|annual|external|internal)(?:'s)?\b", m[1])


def names_from_url(url: str) -> tuple[str, ...]:
    labels = (urlsplit(url).hostname or "").lower().split(".")
    labels = [l for l in labels[:-1] if l not in {"co", "com", "org", "www", "ac", "gov"}]
    return (labels[-1].replace("-", " "),) if labels else ()


# A denial of penetration testing permission is not evidence that testing happens.
TEST_PROHIBITION = re.compile(
    r"\b(?:not\s+(?:permitted|allowed|authori[sz]ed)\s+to|(?:may|must|shall|will|do)\s+not\s+(?:\w+\s+){0,3}?(?:conduct|perform|carry|attempt|engage)\b|(?:don|can|won)'t\s+(?:conduct|perform|attempt|test)\b|cannot\s+(?:conduct|perform|test)\b|"
    r"refrain|(?:written|prior|express|explicit)\s+permission|permission\s+(?:from|before|to\s+(?:conduct|perform|test))|prohibited\s+from|unauthori[sz]ed\s+purpose|prior\s+(?:written\s+)?(?:consent|approval|authori[sz]ation)|without\s+(?:our\s+)?(?:prior|express|written))\b", re.I)

_NO = re.compile(r"^(?:a(?:nswer)?\s*[:.]\s*|q&a\s*)?(?:no\b(?!\s+(?:later|fewer|matter|problem|worries|action|additional|extra|need|"
                 r"one|customer|user|personal|data|sensitive|access))|nope\b|not\s+(?:yet|currently|at\s+(?:this|the)\s+(?:time|moment|present|stage)|at\s+present|right\s+now)\b|"
                 r"unfortunately,?\s+(?:no|not)\b|we\s+(?:are|'re)\s*(?:not|aren't)\b|we(?:'re|\s+are)\s+not\b|we\s+aren't\b|"
                 r"we\s+(?:do\s+not|don't|have\s+not|haven't)\b)", re.I)
_SOON = re.compile(r"^(?:a(?:nswer)?\s*[:.]\s*)?(?:coming\s+soon|in\s+progress|soon\b)|"
                   r"\b(?:working\s+(?:on|towards?)|in\s+the\s+process\s+of|currently\s+(?:pursuing|undergoing|preparing)|in\s+progress|underway)\b", re.I)
_YES = re.compile(r"^(?:a(?:nswer)?\s*[:.]\s*)?(?:yes\b|yep\b|absolutely\b|certainly\b|correct\b|indeed\b|we\s+(?:are|do|have|hold|maintain)\b(?!\s+not))", re.I)
_HOLDING_Q = re.compile(r"\b(?:are|is|do|does|have|has|did|can|will)\b.{0,80}?", re.I)
_ACCESS_Q = re.compile(r"^(?:where|when|how|what|why|which|who)\b|\b(?:can|could|may)\s+(?:i|we)\b|\b(?:download|access|obtain|get|request|see|view|share)\s+(?:a\s+copy|your|the|a)\b", re.I)


def is_question(sentence: str) -> bool:
    return sentence.rstrip(" \"'”)▾▸+-").endswith("?")


_PRESUPPOSED = re.compile(
    r"(?:where|how|when)\b.{0,50}\b(?:find|get|obtain|request|access|download|view|see|receive)\b.{0,30}(?:\byour\b|\b[A-Z][\w.-]*'s\b)|"
    r"\b(?:[Cc]an|[Cc]ould|[Mm]ay)\s+(?:I|we)\s+(?:\w+\s+){0,3}?(?:your\b|[A-Z][\w.-]*'s\b)|"
    r"[Hh]ow\s+often\s+(?:is|are|do(?:es)?)\s+(?:you|[A-Z])|[Ww]hat\s+is\s+(?:the\s+scope|covered|in\s+scope)\b.{0,20}(?:your\b|[A-Z][\w.-]*'s\b)")


def answer_polarity(question: str, answer: str) -> str:
    """Map the reply to an FAQ question about holding a certificate to a polarity, or ''."""
    q, a = norm(question).strip(), norm(answer).strip()
    q = re.sub(r"^(?:q\d*\s*[:.]|\d+[.)])\s*", "", q, flags=re.I)
    if _PRESUPPOSED.search(q):
        return "" if _NO.match(a) or is_question(a) else "affirmed"
    if not a or is_question(a) or _ACCESS_Q.search(q) or not _HOLDING_Q.match(q):
        return ""
    if _NO.match(a):
        return "negated"
    if _SOON.search(a[:140]) and not _YES.match(a):
        return "roadmap"
    if _YES.match(a):
        return "affirmed"
    return ""


# ---- Shared context rules for checks and inventory rows ----
_RECRUIT = re.compile(r"\b(?:candidates?|applicants?|recruit\w*|hiring|job\s+(?:seekers?|applic\w*)|careers?|employees?|workforce|"
                      r"staff|personnel|workers?|talent|interns?|contingent)\b")
_NOTICE = re.compile(r"privacy|notice|policy|data|gdpr|statement", re.I)
_JUNK_PATH = re.compile(r"/(?:testimonials?|case-stud(?:y|ies)|customer-stories|customers|stories|tutorials?|glossary|dictionary|"
                        r"academy|courses|webinars?|videos?|podcasts?|events?|careers|jobs|compare|comparisons?|alternatives|vs|"
                        r"templates|integrations|marketplace)(?:/|$)|/(?:what-is|how-to)-|-(?:vs|alternatives?)(?:-|/|$)", re.I)


def excluded_page(url: str, title: str = "") -> bool:
    """Recruitment and staff notices, testimonials, tutorials and similar pages say nothing about customer data."""
    p = urlsplit(url)
    segs = [s for s in p.path.lower().split("/") if s]
    last = re.sub(r"[_.+-]+", " ", segs[-1]) if segs else ""
    head = re.split(r"\s[|–—-]\s", (title or "").lower())[0]
    if _JUNK_PATH.search(p.path):
        return True
    for text in (last, head if len(head) < 90 else ""):
        if _RECRUIT.search(text) and _NOTICE.search(text) and not re.search(r"customer|user|global", text):
            return True
    return False
