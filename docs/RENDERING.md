# Browser rendering and platform terms

## What is rendered

When a plain fetch of a trust, legal, security or other assurance page (or the homepage) returns a JavaScript shell, the kit tries to read it with a headless Chrome or Chromium. The rule depends only on the kind of page, never on the supplier. The rendered page goes through the same reader as any other page.

- Each page gets at most 8 seconds. Up to two pages render at once, alongside the rest of the crawl.
- All browser traffic passes through a local proxy that resolves each host once, refuses non-public addresses and ports other than 80 and 443, and connects to the address it checked.
- The kit does not log in, request access, call a platform's internal API directly, or get round a block. Login and sign-in pages are not rendered.
- `robots.txt` is checked before each render.
- If a page cannot be rendered, it is listed under **Could not read** with the reason and its link.

## Where it runs

Locally, the CLI and `srtk serve` use an installed Chrome or Chromium on Linux or macOS. Set `SRTK_CHROME` to point at a particular binary, or use `--no-render` (or `SRTK_RENDER=0`) to turn it off.

To run the browser elsewhere, start `srtk render-worker` with `SRTK_RENDER_TOKEN` set to a secret of at least 16 characters. On the calling instance set `SRTK_RENDER_URL` and the same `SRTK_RENDER_TOKEN`. The worker listens on 127.0.0.1:8790 by default; put TLS in front of it if it is reached over a network.

The Vercel deployment has no browser. Pages that need one are shown there as **Could not read** unless a worker is configured. `/api/health` reports `browser_rendering`.

## Platform terms

Reviewed on 29 December 2026. This is a cautious reading of published terms, not legal advice. The rule depends only on the platform, never on the supplier.

Where a platform's terms forbid automated access, or the restriction is specific enough that the cautious course is to stay out, the kit does not read that platform's pages at all, by plain fetch or by browser. This applies to Vanta, Drata, SafeBase and Wolfia. A page on any of the platform's hosting domains is not requested. The rule matches the platform's name on common domain endings and subdomains, such as safebase.io, safebase.us and app.eu.vanta.com. Before opening a trust, security or compliance subdomain, the kit checks its public DNS alias and does not request it if it points to one of these platforms. A redirect onto a platform domain is not followed. Otherwise a custom domain can only be recognised after one request; its content is then discarded unread. Either way the page is listed under **Could not read** with links to it and to the terms. A link to such a centre on any page the kit opened is enough to flag it, except a login link, another company's profile, or a link into the platform's application when the supplier's own centre was read.

When a centre is unread, the kit relies on the supplier's own pages instead. A certification the supplier claims stays a **Vendor claim** marked "Check the trust centre", unless a page says the document can be requested, needs an NDA or is provided through the trust centre. Then it is shown as **Request access**.

| Platform | What the terms say | robots.txt seen | Plain fetch | Rendering |
| :--- | :--- | :--- | :--- | :--- |
| Vanta | [External User Terms](https://www.vanta.com/legal/external-user-terms): "You agree not to: (i) use any automated means, including bots, spiders, or scrapers, to access or collect data from the Vanta Services". | `/robots.txt` returns the application shell, so there are no rules. | Off | Off |
| Drata | [Trust Center Terms of Use](https://drata.com/trust-center-terms-of-use): "In connection with your use of the Service you will not engage in or use any data mining, robots, scraping or similar data gathering or extraction methods." | Allows `/`; disallows `/api/` (except share paths), `/_next/data/`, `/preview`, `/*/external`. | Off | Off |
| SafeBase | Owned by [Drata](https://help.drata.com/en/articles/10524109-safebase-acquisition). SafeBase trust centres link their "Terms of Use" to the same [Drata terms](https://drata.com/trust-center-terms-of-use). | Same as Drata. | Off | Off |
| Wolfia | [Terms of Service](https://wolfia.com/terms) §4.5: "Customer and its Authorized Users will not: … (f) use robots, scrapers, or similar tools except through documented APIs". This is a customer agreement and no terms for visitors were found, but the ban on robots and scrapers is specific, so the kit does not read Wolfia pages. | Allows `/`. | Off | Off |
| Secureframe | [Web Site Terms](https://secureframe.com/websiteterms) cover pages "powered" by Secureframe and list "crawling" and "using bots or scripts" inside a ban on attacking or abusing systems. | Empty file. | On (doubtful) | Off |
| Sprinto | [Terms of Service](https://sprinto.com/terms/) forbid crawling, scraping or spidering. They are addressed to customers and account holders. | Allows listed trust-centre paths and blocks the rest. | On (doubtful) | Off |
| Whistic | [Terms of Service](https://www.whistic.com/terms) govern use of the website, but the ban on automated scraping and access by robots or spiders is worded as what a "Customer may not" do. | Disallows `/error/` only. | Off for hosted profiles, which keep documents behind registration or login and are flagged as **Could not read** | Off |
| Conveyor | The [Acceptable Use Policy](https://www.conveyor.com/legal/acceptable-use) forbids crawling only where it "impairs or disrupts" a system. No wider ban was found in the [Terms of Service](https://www.conveyor.com/legal/terms-of-service). | Blocks only Baiduspider. | On | On |

### Scanned certificates

Some certificate PDFs are images with no text. The kit lists them under **Could not read** and says so. It does not run OCR: the Vercel deployment has no OCR engine, and adding one would not fit its size and time limits.

### Document lists in page data

Some trust centres include their document list and access flags inside the HTML of the page itself. The kit reads that embedded data with one generic reader, except on platforms where plain fetching is off, and does not crawl further into a restricted platform.

"On (doubtful)" means the wording restricts automated collection but it is unclear whether it binds an anonymous visitor reading a public page. Check that your use is permitted before relying on it.
