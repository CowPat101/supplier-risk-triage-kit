"""Every supplier gets the same pipeline: no supplier-specific hosts or names in source."""

import json
from pathlib import Path
import re
import tempfile
import unittest
from unittest.mock import patch

from supplier_triage import collector

ROOT = Path(__file__).resolve().parents[1]

# Shared infrastructure any supplier's assessment may touch: registries, feeds, hosting and
# trust-centre, status, documentation and bug-bounty platforms. Adding a supplier here is not allowed.
SHARED = set("""
github.com githubusercontent.com npmjs.com pypi.org osv.dev nist.gov cisa.gov haveibeenpwned.com creativecommons.org
europa.eu ico.org.uk service.gov.uk cloudsecurityalliance.org certspotter.com cloudflare-dns.com letsencrypt.org
vanta.com drata.com safebase.io secureframe.com sprinto.com whistic.com conveyor.com wolfia.com onetrust.com
statuspage.io instatus.com betterstack.com betteruptime.com betterstackdata.com cachethq.io
notion.site notion.so gitbook.io helpscoutdocs.com intercom.help zendesk.com readme.io
hackerone.com bugcrowd.com intigriti.com yeswehack.com immunefi.com
ctfassets.net amazonaws.com cloudfront.net googleapis.com google.com windows.net r2.dev cloudflarestorage.com sanity.io
umbraco.io website-files.com hubspotusercontent.net
example.com vendor.com gov.uk
""".split())
HOST = re.compile(r"(?<![\w.-])((?:[a-z0-9-]+\.)+(?:com|org|net|io|app|ai|so|dev|gov\.uk|co\.uk|co|uk|gov|eu|int|site|help|tech|cloud|xyz|info|de|fr))(?![\w-])")
# Suppliers the kit has been developed against, and one-off paths once written for a single supplier.
NAMES = re.compile(r"\b(?:openai|chatgpt|anthropic|claude|salesforce|figma|zapier|plausible|airtable|supabase|typeform|dropbox|1password|grafana|miro|claroty|perplexity|"
                   r"synthesia|savvycal|tally\.so|incident\.io|cal\.com|linear\.app|slack\.com|cursor\.com|loom\.com|buttondown|posthog|"
                   r"charliehr|breathehr|pinpointhq|juro|raycast|staffcircle|capsulecrm|calendly|contentful|ashby|speechmatics|polyai|luminance|nozomi|armis|huntress|renishaw|bunzl|travisperkins|"
                   r"aggreko|algolia|brightpearl|cognassist|darktrace|deepl|dragos|farewill|hotjar|landbot|ometria|pipedrive|satago|scoro|toggl|unleashedsoftware|userlane|yapily|hive\.com|brake\.co\.uk|"
                   r"notion-ai|reporting-hub|support-for-residents|group-policies|news-and-projects|gas[- ]safe|constructionline)\b|"
                   r"""["'](?:linear|cursor|loom|slack|notion|tally|zoom|stripe)["']""", re.I)


def sources(root=ROOT):
    for top in ("src", "api", "rubric"):
        for p in (root / top).rglob("*"):
            # reference.json is a dictionary of third parties applied to every supplier alike.
            if p.suffix in (".py", ".js", ".html", ".json", ".css") and p.name != "reference.json":
                yield p, p.read_text(encoding="utf-8").replace("\\.", ".")


def offending_hosts(text):
    out = set()
    for h in HOST.findall(text.lower()):
        if h not in ("chrome.app", "httpd.app") and not any(h == s or h.endswith("." + s) for s in SHARED):
            out.add(h)
    return out


class TestNeutrality(unittest.TestCase):
    def test_no_supplier_hosts(self):
        found = {p.name: offending_hosts(t) for p, t in sources()}
        self.assertEqual({k: v for k, v in found.items() if v}, {})

    def test_no_supplier_names(self):
        found = {p.name: sorted(set(NAMES.findall(t))) for p, t in sources()}
        self.assertEqual({k: v for k, v in found.items() if v}, {})

    def test_benchmark_suppliers_absent(self):
        data = json.loads((ROOT / "benchmark/vendors.json").read_text())
        hosts = {collector.registrable_domain(v["url"]) for v in data["vendors"]} - SHARED
        for p, t in sources():
            for h in hosts:
                self.assertNotRegex(t, rf"(?<![\w-]){re.escape(h)}\b", p.name)

    def test_guard_catches_a_special_case(self):
        self.assertEqual(offending_hosts('if host == "quillworks.io":'), {"quillworks.io"})
        self.assertTrue(NAMES.search('"/reporting-hub"'))

    def test_guard_catches_reintroduction_in_a_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "src").mkdir()
            (root / "src" / "rules.py").write_text('SPECIAL = re.compile(r"quillworks\\.io")\nPATHS = ("/group-policies",)\n')
            (_, text), = sources(root)
            self.assertEqual(offending_hosts(text), {"quillworks.io"})
            self.assertTrue(NAMES.search(text))

    def test_reference_data_is_only_vocabulary(self):
        ref = json.loads((ROOT / "src/supplier_triage/reference.json").read_text(encoding="utf-8"))
        self.assertEqual(set(ref), {"note", "dns_txt", "subprocessors", "bug_bounty", "auditors", "context_terms"})
        self.assertEqual(set(ref["context_terms"]), {"idp", "siem", "bounty", "infra", "ai"})
        # Development suppliers have no place in the shared vocabulary.
        self.assertNotRegex(json.dumps(ref), r"(?i)plausible|airtable|grafana|miro|claroty|perplexity|synthesia|savvycal|tally|incident|linear|cal\.com")
        users = {p.name for p, t in sources() if "REFERENCE" in t or "reference.json" in t}
        self.assertEqual(users, {"discovery.py", "evaluator.py"})

    def test_cli_and_web_run_the_same_pipeline(self):
        from supplier_triage import cli, engine, server
        seen = []

        def spy(vendor, **kw):
            seen.append(kw)
            raise RuntimeError("stop")
        with patch.object(cli, "run_triage", spy), self.assertRaises(RuntimeError):
            cli.main(["triage", "quillworks.example"])
        app = server.TriageWebApp(triage_fn=spy)
        app.handle_post("/api/triage", json.dumps({"vendor": "quillworks.example"}).encode())
        for k in ("max_pages", "timeout", "time_budget", "include_nvd", "include_tls", "ai_applicable"):
            self.assertEqual(seen[0][k], seen[1][k], k)
        self.assertIsNotNone(seen[0]["breach_catalogue"])
        self.assertEqual(len(engine.run_triage("quillworks.example", prefetched_documents=[]).findings), 22)

    def test_reference_data_never_selects_behaviour(self):
        for p, t in sources():
            self.assertNotRegex(t, r"(?:vendor_name|primary_domain|site_domain)\s*(?:\.lower\(\))?\s*(?:==|!=)\s*[\"']", p.name)
