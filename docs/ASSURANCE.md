# Assurance documents

Every supplier goes through the same pipeline on the CLI and the web: the same discovery routes, readers, document types, 22 checks and threat signals. There are no rules for individual suppliers, and `tests/test_neutrality.py` fails if a supplier's host or name is added to the source. `src/supplier_triage/reference.json` is a shared vocabulary for recognising third parties, such as auditors and common subprocessors, and is applied to every supplier alike. A stage skipped because time ran out is named in the result.

## States

| State | Meaning |
| :--- | :--- |
| Public document | The document itself is openly available. Educational, marketing, store and search pages, and guidance from standards bodies, do not count. |
| Request access | The document exists but must be requested. Access is taken from the trust centre's own data, or from text saying the document is available on request, under NDA or through the trust centre. |
| Vendor claim | A statement on a page, with no document behind it. If the trust centre could not be read, certificate and penetration-test claims suggest checking it. |
| Could not read | A relevant page or PDF could not be read: a refusal such as HTTP 403, a JavaScript-only page, an unreadable PDF, a login-gated profile, or a trust centre whose platform terms forbid automated reading (see [RENDERING.md](RENDERING.md)). |
| Not found | Nothing was found in what was read. |

## Crawl order

One slot each is reserved for the trust centre, legal hub, DPA, privacy policy, subprocessor list and security page. Each link gets the score of its single best match. Videos, glossaries, archives, translations and niche notices rank lower, and near-duplicate URLs are fetched once. Linked certificate PDFs get their own slots. If the entry page times out or refuses access, the kit tries the www or apex form and the sitemap.

The kit also follows policies into a linked help centre or company wiki, opens up to two assurance pages from that site's sitemap, reads up to two regional versions of the same terms, and follows policy addresses written out in a PDF. A general FAQ page is read at low priority. If a run finds nothing, it says how many pages were read and what was left unsearched.

A DPA or subprocessor list held inside terms or another policy is reported from that page. A trust or data-security page on the main site counts as the security overview when no separate one exists and the page describes the supplier's own controls. A subprocessor list published only as an image is listed under Could not read. Documents offered on request, under NDA or by contacting the supplier are shown as Request access.

## Attribution

Certificates held by a supplier's hosts, subprocessors or customers are not credited to the supplier. This includes hosting in general and any company the supplier's pages say hosts the service. Questions, negative answers, product features, customer stories, tutorials and recruitment notices are ignored. Checks C19 to C22 are graded from the same rows that appear in the document list, and C01 is graded from those rows too.

C01 is Green only when a current ISO 27001 certificate or SOC 2 Type II report was opened and read. If the supplier only claims one, offers it on request, or lists it without a readable copy, C01 is Amber and says which. C03, C07, C08 and C11 keep their rubric grades, but where the matching document is missing they say it is only referred to or claimed. A claim needs a complete statement that the supplier has the control; a cut-off fragment or a passing mention does not count.

## PDFs

Text is read with [pypdf](https://pypi.org/project/pypdf/), including on Vercel. Issuer, identifier, scope and dates are filled in only when the document states them. Certificates and penetration-test reports are opened before they are listed as public. Expired certificates are marked expired and are not used as evidence. A scanned PDF with no text is listed under Could not read. Expiring signed links are replaced with a stable link.

## Checks C19 to C22

| Check | Green needs |
| :--- | :--- |
| C19 Cyber insurance | A current public document stating the insurer and the amount of cover. |
| C20 Data loss prevention | Blocking across at least two of endpoint, email and SaaS. |
| C21 Penetration testing | A public document from the last year naming an independent tester and the scope. |
| C22 Incident response | A plan, exercises and breach notification. |

Other evidence is Amber. An expired insurance or test document, or a statement that the control is not in place, is Red. No evidence is Ask Vendor.
