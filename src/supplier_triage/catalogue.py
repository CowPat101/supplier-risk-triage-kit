"""Generic readers for document lists embedded in a page.

Two readers, neither tied to a platform:
* embedded JSON (application/json scripts such as __NEXT_DATA__, window.* assignments,
  and framework flight payloads) is walked for objects that look like listed documents
  and carry an access flag;
* HTML cards are read where one container holds a title and an access control.
"""

from __future__ import annotations

import json
import re
from html.parser import HTMLParser
from urllib.parse import urljoin

_SCRIPT = re.compile(r"<script\b([^>]*)>(.*?)<\/script>", re.S | re.I)
_ASSIGN = re.compile(r"(?:^|[;\s])(?:window|self)\.__?[A-Za-z_][\w$]*\s*=\s*|(?:^|[;\s])window\.[A-Za-z_][\w$]*\s*=\s*")


def _k(key) -> str:
    return re.sub(r"[^a-z0-9]", "", str(key).lower())


_OPEN_FLAGS = ("ispublic", "public", "publicaccess", "publiclyaccessible", "ispubliclyaccessible", "ispublicdocument", "openaccess")
_SHUT_FLAGS = ("isprivate", "private", "isrestricted", "restricted", "isgated", "gated", "requiresaccess", "accessrequired",
               "islocked", "locked", "isprotected", "protected", "requiresauth", "requiresrequest", "ndarequired", "requiresnda", "needsnda", "nda", "isnda", "undernda", "onrequest", "availableonrequest", "requestrequired", "requestonly", "isrequestable", "requestable", "needsapproval", "requiresapproval", "approvalrequired")
_LEVEL_KEYS = ("availability", "accesspolicy", "accessrestriction", "restriction", "accesslevel", "access", "accesstype", "documentaccesstype", "visibility", "accessmode", "permission", "privacy")
_OPEN_WORDS = {"public", "open", "anyone", "everyone", "unrestricted", "free", "ungated"}
_SHUT_WORDS = {"private", "protected", "restricted", "gated", "nda", "request", "onrequest", "requestaccess", "internal",
               "confidential", "locked", "authenticated", "customers", "approved", "requiresaccess", "uponrequest", "availableonrequest", "requestonly", "requestrequired", "undernda", "ndarequired", "requiresnda", "byrequest", "customersonly", "loginrequired"}


def access_of(obj: dict) -> str:
    """'public', 'gated' or '' from an object's own access fields."""
    f = {_k(k): v for k, v in obj.items()}
    shut = opened = False
    for key in _OPEN_FLAGS:
        if key in f and isinstance(f[key], bool):
            opened, shut = opened or f[key], shut or not f[key]
    for key in _SHUT_FLAGS:
        if key in f and isinstance(f[key], bool):
            shut, opened = shut or f[key], opened or (not f[key] and key not in ("ndarequired", "requiresnda"))
    for key in _LEVEL_KEYS:
        v = f.get(key)
        if isinstance(v, str):
            w = _k(v)
            opened, shut = opened or w in _OPEN_WORDS, shut or w in _SHUT_WORDS
    return "gated" if shut else "public" if opened else ""


def _s(v) -> str:
    return " ".join(v.split()) if isinstance(v, str) else ""


def _title(f: dict) -> str:
    for key in ("title", "displayname", "name", "documentname", "documenttitle", "label", "filename", "originalname"):
        if _s(f.get(key)):
            return _s(f[key])
    text = f.get("text")
    if isinstance(text, dict):
        return _s(text.get("title") or text.get("name"))
    return ""


def _desc(f: dict) -> str:
    for key in ("description", "explanation", "summary"):
        if _s(f.get(key)):
            return _s(f[key])[:1200]
    return ""


_URL_KEYS = ("downloadurl", "publiclinkurl", "fileurl", "publicurl", "documenturl", "linkurl", "externalurl", "signedurl", "url", "href", "link")
_DOC_HINT = {"mimetype", "contenttype", "filetype", "filesize", "filename", "originalname", "documenttype", "fileid", "downloadurl",
             "fileurl", "latestversion", "isviewonly", "islink", "fileupdatedat"}
_FILE_LISTS = ("files", "attachments", "downloads")
_SKIP_BRANCH = re.compile(r"customer|client|testimonial|logo|faq|update|announcement|advisor|i18n|translation|locale|menu|navigation|theme|branding|team|user|author|integration", re.I)


def _url(f: dict, base: str) -> str:
    for key in _URL_KEYS:
        v = f.get(key)
        if isinstance(v, str) and v.startswith(("http://", "https://", "/")):
            return urljoin(base, v)
    return ""


def _issuer(obj: dict) -> str:
    for k, v in obj.items():
        if isinstance(v, str) and v.strip() and re.search(r"auditor|issuer|issuedby|certificationbody|issuingcertificationbody|certifier", _k(k)):
            return _s(v)[:100]
    return ""


def embedded_json(html: str) -> list:
    found = []
    decoder = json.JSONDecoder()
    flight = []
    for m in _SCRIPT.finditer(html):
        attrs, body = m[1].lower(), m[2]
        if len(body) < 200 or "ld+json" in attrs:
            continue
        if "application/json" in attrs or "__next_data__" in attrs or "__nuxt_data__" in attrs:
            try:
                found.append(json.loads(body))
            except ValueError:
                pass
            continue
        if "__next_f.push" in body[:40]:
            for chunk in re.finditer(r'__next_f\.push\(\[\d+,', body):
                try:
                    val, _ = decoder.raw_decode(body, chunk.end())
                    if isinstance(val, str):
                        flight.append(val)
                except ValueError:
                    pass
            continue
        for a in _ASSIGN.finditer(body):
            if body[a.end():a.end() + 1] in ("{", "["):
                try:
                    found.append(decoder.raw_decode(body, a.end())[0])
                except ValueError:
                    pass
    blob = "".join(flight)
    if blob and re.search(r'"(?:is_?[pP]ublic|is_?[pP]rivate|access_?[lL]evel|visibility|isRestricted|requires_?[aA]ccess|is_?[gG]ated)"', blob):
        for line in blob.splitlines():
            _, _, payload = line.partition(":")
            if payload[:1] in ("{", "[") and len(payload) > 100:
                try:
                    found.append(json.loads(payload))
                except ValueError:
                    pass
    return found


def read_json_catalogue(data, base: str) -> dict:
    docs, controls, certs, subs = {}, {}, {}, {}
    index: dict[str, dict] = {}
    attached: list[tuple[str, list]] = []

    def entry(f, obj, access, files_only=""):
        title = _title(f) or files_only
        if not title or len(title) > 160:
            return
        key = str(f.get("id") or f.get("uid") or title.lower())
        cat = _s(f.get("categoryname")) or _s(f.get("category")) or (_s(f["category"].get("name")) if isinstance(f.get("category"), dict) else "")
        row = {"title": title, "access": access or "gated", "access_known": bool(access), "description": _desc(f),
               "url": _url(f, base) if access == "public" else "", "issuer": _issuer(obj), "category": cat}
        old = docs.get(key)
        if old is None or (not old["url"] and row["url"]):
            docs[key] = row

    def file_access(parent, files):
        flags = [access_of(x) for x in files if isinstance(x, dict)]
        own = access_of(parent)
        if "gated" in flags:
            return "gated"
        if own:
            return own
        if "public" in flags:
            return "public"
        return ""

    def visit(node, branch, depth):
        if depth > 14:
            return
        if isinstance(node, list):
            for v in node:
                visit(v, branch, depth + 1)
            return
        if not isinstance(node, dict):
            return
        f = {_k(k): v for k, v in node.items()}
        title = _title(f)
        low = branch.lower()
        if re.search(r"sub[_-]?processors?", low):
            comp = f.get("company") if isinstance(f.get("company"), dict) else {}
            name = title or _s(comp.get("name"))
            if name and any(k in f for k in ("location", "locations", "purpose", "servicedescription", "description", "country", "countries", "service", "usage")):
                purpose = next((_s(f[k]) for k in ("purpose", "servicedescription", "description", "service", "usage") if _s(f.get(k))), "")
                loc = f.get("location") or f.get("locations") or f.get("country") or f.get("countries") or ""
                loc = ", ".join(map(str, loc)) if isinstance(loc, list) else _s(loc)
                subs.setdefault(name.lower(), {"name": name, "purpose": purpose, "location": loc})
                return
        if f.get("show") is False or f.get("hidden") is True or f.get("isarchived") is True:
            return
        if _k(f.get("maturity") or f.get("status") or "") in ("inprogress", "planned", "upcoming", "notstarted", "comingsoon"):
            return
        for key, val in node.items():
            m = re.fullmatch(r"default(.+?)(?:Id|_id)", str(key))
            group = node.get(m[1] + "s") if m and isinstance(val, str) else None
            if isinstance(group, dict) and val in group:
                node = {**node, m[1] + "s": {val: group[val], **group}}
        if title:
            if f.get("id") and isinstance(f["id"], str):
                index.setdefault(f["id"], node)
            access = access_of(node)
            in_docs = bool(re.search(r"document|resource|attachment|files|download|dataroom|reports", low))
            in_certs = bool(re.search(r"certification|compliance|framework|attestation|badge", low))
            hints = _DOC_HINT & f.keys() or _k(f.get("type") or "") in ("document", "file", "resource")
            files = next((f[k] for k in _FILE_LISTS if isinstance(f.get(k), list) and f[k] and isinstance(f[k][0], dict)), None)
            if files:
                acc = file_access(node, files)
                entry(f, node, acc)
                if acc == "public":
                    key = str(f.get("id") or f.get("uid") or title.lower())
                    if key in docs and not docs[key]["url"]:
                        docs[key]["url"] = _url({_k(k): v for k, v in files[0].items()}, base)
                return
            if access and (hints or in_docs) and not (re.search(r"page|tab|section|folder", low) and not hints):
                entry(f, node, access)
                return
            if in_certs and not in_docs:
                label = _s(f.get("shortname")) or title
                certs.setdefault(label.lower(), {"title": label, "description": _desc(f), "issuer": _issuer(node)})
            elif ("control" in low or "maturity" in f or "items" == low) and not isinstance(f.get("items"), list) \
                    and not isinstance(f.get("controls"), list):
                controls.setdefault(title.lower(), {"title": title, "description": _desc(f), "issuer": _issuer(node)})
        for k, v in node.items():
            if not isinstance(v, (dict, list)):
                continue
            kk = _k(k)
            if _SKIP_BRANCH.search(str(k)) or kk in _FILE_LISTS and isinstance(v, list):
                continue
            if isinstance(v, dict) and v and all(isinstance(x, (dict, list)) for x in v.values()):
                keyed = len(v) > 0 and sum(1 for x in v if len(str(x)) >= 12 and not re.fullmatch(r"[A-Za-z_]+", str(x))) >= max(1, len(v) // 2)
                if keyed and kk in _FILE_LISTS:
                    for ident, x in v.items():
                        files = x if isinstance(x, list) else [x]
                        if files and isinstance(files[0], dict):
                            attached.append((str(ident), files))
                    continue
                if keyed and kk not in ("swrfallback",) and not any(str(x).startswith(("/", "http", "@")) for x in v):
                    for ident, x in v.items():
                        if isinstance(x, dict):
                            prev = index.get(str(ident))
                            index[str(ident)] = {**x, **prev} if prev else x
                        visit(x, str(k), depth + 1)
                    continue
            visit(v, str(k), depth + 1)

    visit(data, "", 0)
    for ident, files in attached:
        parent = index.get(ident)
        if not parent:
            continue
        f = {_k(k): v for k, v in parent.items()}
        ff = {_k(k): v for k, v in files[0].items()}
        acc = file_access(parent, files)
        f["id"] = ident
        entry(f, parent, acc, _title(ff))
        if acc == "public" and ident in docs:
            docs[ident]["url"] = docs[ident]["url"] or _url(ff, base)
            name = _s(ff.get("originalname") or ff.get("filename") or ff.get("name"))
            if name:
                docs[ident]["filename"] = name
    listed = {d["title"].lower() for d in docs.values()}
    unique = {}
    for d in docs.values():
        unique.setdefault((d["title"].lower(), d["access"]), d)
    return {"documents": list(unique.values()),
            "controls": [c for k, c in controls.items() if k not in listed][:400],
            "certifications": list(certs.values())[:60],
            "subprocessors": list(subs.values())[:300]}


# ---------------- HTML cards ----------------
GATE_CONTROL = re.compile(r"^(?:🔒\s*)?(?:request(?:\s+(?:access|download|document|a\s+copy|report))?|get\s+access|request\s+to\s+view|"
                          r"access\s+required|restricted(?:\s+access)?|private|locked|nda\s+required|requires\s+nda|"
                          r"(?:available\s+)?(?:(?:up)?on\s+request|under\s+nda|by\s+request)|(?:log|sign)[ -]?in\s+to\s+(?:view|access|download)(?:\s+document)?|unlock|confidential)$", re.I)
OPEN_CONTROL = re.compile(r"^(?:view|download|open|preview|get)(?:\s+(?:document|file|pdf|report|certificate|now))?$", re.I)
_BADGE = {"restricted", "restricted access", "private", "locked", "confidential", "nda required", "requires nda", "access required"}
_VOID = {"br", "img", "input", "meta", "link", "hr", "source", "wbr", "col", "area", "embed"}


class _Node:
    __slots__ = ("kids", "parent", "href", "tag")

    def __init__(self, tag, parent, href=""):
        self.tag, self.parent, self.href, self.kids = tag, parent, href, []


class _Tree(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.root = self.cur = _Node("root", None)
        self.skip = 0
        self.leaves = []

    def handle_starttag(self, tag, attrs):
        if tag in ("script", "style", "svg", "template", "head", "noscript"):
            self.skip += 1
        if self.skip or tag in _VOID:
            return
        a = dict(attrs)
        n = _Node(tag, self.cur, a.get("href") or a.get("data-href") or "")
        self.cur.kids.append(n)
        self.cur = n

    def handle_endtag(self, tag):
        if tag in ("script", "style", "svg", "template", "head", "noscript"):
            self.skip = max(0, self.skip - 1)
            return
        if self.skip:
            return
        n = self.cur
        for _ in range(6):
            if n.parent is None:
                return
            if n.tag == tag:
                self.cur = n.parent
                return
            n = n.parent

    def handle_data(self, data):
        t = " ".join(data.split())
        if t and not self.skip:
            self.cur.kids.append(t)
            if len(t) < 40:
                self.leaves.append((self.cur, t))


def _texts(node, out, limit=40):
    for k in node.kids:
        if len(out) > limit:
            return out
        if isinstance(k, str):
            out.append((k, node))
        else:
            _texts(k, out, limit)
    return out


def _href(node):
    while node is not None and not node.href:
        node = node.parent
    return node.href if node is not None else ""


_META = re.compile(r"^(?:pdf|docx?|xlsx?|csv|zip|·|•|\||[\d.,]+\s*[kmg]b|(?:pdf|xlsx?|docx?)\s*·.*|copy link.*|public|new|updated.*|\d+)$", re.I)


def read_cards(html: str, base: str) -> list[dict]:
    """Find cards on a trust page: the smallest container with one control and a title."""
    tree = _Tree()
    try:
        tree.feed(html)
    except Exception:
        return []
    out, seen = [], set()
    for node, text in tree.leaves:
        clean = text.strip(" ↗→↓")
        gated = bool(GATE_CONTROL.match(clean))
        if not gated and not (OPEN_CONTROL.match(clean) and _href(node)):
            continue
        if _in_chrome(node):
            continue
        ctrl = GATE_CONTROL if gated else OPEN_CONTROL
        box = node.parent
        for _ in range(7):
            if box is None or box.tag in ("body", "main", "root"):
                break
            items = _texts(box, [], 14)
            if len(items) > 14:
                break
            actions = [t for t, _ in items if ctrl.match(t.strip(" ↗→↓")) and t.lower() not in _BADGE]
            if len(actions) > 1:
                break
            rest = [t for t, _ in items if not (GATE_CONTROL.match(t.strip(" ↗→↓")) or OPEN_CONTROL.match(t.strip(" ↗→↓"))
                                                or _META.match(t) or len(t) < 3)]
            if rest:
                title = re.sub(r"^(?:copy link for|link to)\s+", "", rest[0], flags=re.I)
                if 3 <= len(title) <= 110 and not title.endswith((".", ":")) and title.lower() not in seen \
                        and not re.fullmatch(r"(?:documents?|resources?|reports?|compliance|certifications?|policies|overview)", title, re.I):
                    seen.add(title.lower())
                    desc = next((t for t in rest[1:] if len(t) > 25), "")
                    out.append({"title": title, "access": "gated" if gated else "public", "access_known": True,
                                "description": desc, "url": "" if gated else urljoin(base, _href(node)),
                                "issuer": "", "category": "", "source": "card"})
                break
            box = box.parent
    return out


def _in_chrome(node):
    while node is not None:
        if node.tag in ("nav", "header", "footer"):
            return True
        node = node.parent
    return False


def read_catalogue(html: str, base: str, trust_page: bool) -> dict:
    if not trust_page:
        return {}
    merged = {"documents": [], "controls": [], "certifications": [], "subprocessors": []}
    for blob in embedded_json(html):
        part = read_json_catalogue(blob, base)
        for k in merged:
            field = "name" if k == "subprocessors" else "title"
            have = {r[field].lower() for r in merged[k]}
            merged[k].extend(r for r in part[k] if r[field].lower() not in have)
    merged["source"] = "embedded data" if merged["documents"] else ""
    if not merged["documents"]:
        merged["documents"] = read_cards(html, base)
        merged["source"] = "page markup" if merged["documents"] else ""
    # A very long certification list is usually a platform's reference table, not the supplier's own.
    if len(merged["certifications"]) > 30:
        merged["certifications"] = []
    return merged if any(merged[k] for k in ("documents", "controls", "certifications", "subprocessors")) else {}
