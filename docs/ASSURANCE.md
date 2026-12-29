# Assurance documents

Every supplier goes through the same pipeline on the CLI and the web: the same discovery routes, readers, document types, 22 checks and threat signals. There are no rules for individual suppliers, and `tests/test_neutrality.py` fails if a supplier's host or name is added to the source. `src/supplier_triage/reference.json` is a shared vocabulary for recognising third parties, such as auditors and common subprocessors, and is applied to every supplier alike. A stage skipped because time ran out is named in the result.

## States

| State | Meaning |
| :--- | :--- |
| Public document | The document itself is openly available. |
| Request access | The document exists but must be requested. Access is taken from the trust centre's own data where it has any. |
| Vendor claim | A statement on a page, with no document behind it. |
| Could not read | A relevant page or PDF could not be read: a refusal such as HTTP 403, a JavaScript-only page, an unreadable PDF, or a trust centre whose platform terms forbid automated reading (see [RENDERING.md](RENDERING.md)). |
| Not found | Nothing was found in what was read. |

## Crawl order

One slot each is reserved for the trust centre, legal hub, DPA, privacy policy, subprocessor list and security page. Each link gets the score of its single best match. Videos, glossaries, archives, translations and niche notices rank lower, and near-duplicate URLs are fetched once.

## Attribution

Certificates held by a supplier's hosts, subprocessors or customers are not credited to the supplier. Questions, negative answers, product features, customer stories, tutorials and recruitment notices are ignored. Checks C19 to C22 are graded from the same rows that appear in the document list, and C01 is graded from those rows too.

C01 is Green only when a current ISO 27001 certificate or SOC 2 Type II report was opened and read. If the supplier only claims one, offers it on request, or lists it without a readable copy, C01 is Amber and says which. C03, C07, C08 and C11 keep their rubric grades, but where the matching document is missing they say it is only referred to or claimed. A claim needs a complete statement that the supplier has the control; a cut-off fragment or a passing mention does not count.

## PDFs

Text is read with [pypdf](https://pypi.org/project/pypdf/), including on Vercel. Issuer, identifier, scope and dates are filled in only when the document states them. Expiring signed links are replaced with a stable link.

## Checks C19 to C22

| Check | Green needs |
| :--- | :--- |
| C19 Cyber insurance | A current public document stating the insurer and the amount of cover. |
| C20 Data loss prevention | Blocking across at least two of endpoint, email and SaaS. |
| C21 Penetration testing | A public document from the last year naming an independent tester and the scope. |
| C22 Incident response | A plan, exercises and breach notification. |

Other evidence is Amber. An expired insurance or test document, or a statement that the control is not in place, is Red. No evidence is Ask Vendor.
