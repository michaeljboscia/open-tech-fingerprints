# techprint

Detect 7,500+ technologies on any website using fingerprint matching.

techprint uses the [WebAppAnalyzer](https://github.com/AliasIO/wappalyzer) fingerprint database plus proprietary detection patterns to identify the technology stack powering any website — from JavaScript frameworks and CMS platforms to analytics tools and payment processors.

## Install

```bash
pip install techprint
```

## Quick Start

### CLI

```bash
# Scan a website
techprint https://www.example-store.com

# JSON output
techprint https://www.example-store.com --json

# Version info
techprint --version
```

### Python API

```python
from techprint import TechDetector, TechEvidence

detector = TechDetector()

# From raw HTML (simplest)
profile = detector.detect_from_raw(
    url='https://example.com',
    html=page_html,
    resource_urls=script_urls,
    response_headers={'server': 'nginx'},
)

for tech in profile.technologies:
    print(f'{tech.name} — {tech.categories} (confidence: {tech.confidence}%)')

# From structured evidence (full control)
evidence = TechEvidence(
    html=page_html,
    resource_urls=script_urls,
    response_headers={'server': 'nginx'},
    js_globals={'React.version': '18.2.0', '__NEXT_DATA__': 'object'},
    cookies={'_shopify_y': 'abc123'},
    local_storage={'__kla_id': 'user-segment'},
    css_custom_properties=['--tw-shadow', '--bs-primary'],
    dom_signatures={'yotpo': True},
    sw_registrations=['/OneSignalSDKWorker.js'],
)
techs = detector.detect(evidence=evidence)
```

### Browser Integration (Playwright)

```python
from playwright.sync_api import sync_playwright
from techprint import TechDetector, TechEvidence

detector = TechDetector()

with sync_playwright() as p:
    browser = p.chromium.launch()
    page = browser.new_page()
    page.goto('https://example.com')

    # Use the generated JS probe to detect globals
    js_probe = detector.build_js_probe()
    js_globals = page.evaluate(js_probe)

    evidence = TechEvidence(
        html=page.content(),
        resource_urls=[],  # populate from network events
        js_globals=js_globals,
    )
    techs = detector.detect(evidence=evidence)
    browser.close()
```

## Detection Vectors

| Vector | Source | Method |
|---|---|---|
| `scriptSrc` | Resource URLs | Regex match against script/asset URLs |
| `html` | Raw HTML | Regex match against page source |
| `headers` | HTTP response headers | Header name + value pattern matching |
| `meta` | Meta tags | `<meta name="..." content="...">` matching |
| `js` | JS globals | `window.*` variable existence/value checks |
| `cookies` | Browser cookies | Cookie name/value pattern matching |
| `localStorage` | localStorage keys | Prefix matching |
| `css` | CSS custom properties | `--prefix-` matching |
| `dom` | DOM selectors | Widget presence detection |
| `serviceWorker` | SW registrations | Path string matching |

## Ecommerce Gap Analysis

techprint includes an ecommerce-focused gap analysis that checks for essential technology categories:

```python
from techprint import TechDetector
from techprint.models import SiteTechProfile

detector = TechDetector()
site = SiteTechProfile(domain='example.com')
# ... merge page profiles ...
gaps = detector.detect_gaps(site)

for cat, info in gaps.items():
    status = 'OK' if info['status'] == 'covered' else 'MISSING'
    print(f'{status}: {cat} — {info["description"]}')
```

Categories checked: ESP, Fraud Protection, Site Search, BNPL, Reviews/UGC, Tax Compliance, Shipping, CDN, Personalization, Analytics, Loyalty/Rewards.

## Contributing

Contributions welcome! To add new technology fingerprints:

1. For Wappalyzer-format fingerprints: add entries to the appropriate `a-z.json` file
2. For proprietary detections: add entries to `proprietary.json`
3. Include a test case for each new fingerprint

## License

MIT
