# PHISH!

![PHISH! mochi cat icon](extension/assets/mochi-cat-48.png)

**A privacy-focused, explainable URL security analyser.**

PHISH! identifies suspicious URL structures, supported brand impersonation and deceptive destination patterns without visiting the submitted link. The standalone website and Chrome extension analyse URLs entirely on the user's device.

## Screenshots

**Static website**

![PHISH! website with the fishing cat mascot, desktop shortcuts and URL analyser](screenshots/website.png)

**Chrome extension**

![PHISH! extension verdict panel for example.org on a synthetic test page](screenshots/extension.png)

## Features

- Detection of supported brand impersonation and typosquatting patterns.
- Misleading hostname and destination analysis.
- Strict URL validation and Unicode hostname handling.
- Explainable assessments with supporting evidence.
- Explicit reporting of incomplete security checks.
- Right-click analysis through a Manifest V3 browser extension.
- Local processing without transmitting submitted URLs or storing scan history.

## How it works

The website and browser extension share a deterministic JavaScript detection engine, ported from the frozen CF.5 Python implementation.

```text
Submitted URL
      ↓
Strict URL validation
      ↓
Domain boundary identification
      ↓
Structural and brand impersonation checks
      ↓
Evidence-based assessment
```

The engine uses a pinned Public Suffix List and reviewed brand references to distinguish actual destinations from misleading URL components.

The website and extension present three assessment outcomes:

- **Suspicious patterns detected**
- **No strong suspicious patterns detected**
- **Analysis incomplete**

Invalid URLs are rejected without a verdict. If a supported warning is found and other checks are incomplete, the warning stays visible and the assessment notes the incomplete checks.

## Technical stack

| Component | Technology |
| --- | --- |
| Frontend | HTML, CSS, JavaScript |
| Detection engine | JavaScript, ported from Python |
| Browser extension | Chrome Manifest V3 |
| Private development backend | Python, Flask; not required or bundled |
| Historical machine learning research | scikit-learn, pandas; not part of the released detector |
| Verification | Python unittest, Node.js, Chrome |

## Testing and verification

- **2,466/2,466** development cases matched between each packaged JavaScript engine and the frozen Python reference.
- The guarded private regression suite recorded **313 passes**, one expected legacy failure, and one historical integrity check blocked because it tried to read a protected split.
- Two local builds from the same verified inputs produced matching website and extension package hashes.
- Warm detector latency was below 1 ms at p95 on the sampled development corpus in local Node.js and Chrome benchmarks. This excludes startup, rendering and hosting latency.
- No assessment HTTP requests were observed during monitored browser tests. Chrome 159 was used for the browser checks.

These results establish implementation consistency and tested behaviour, not real-world phishing detection accuracy.

## Research and development

PHISH! was initially explored as a machine-learning-based phishing detector. Historical evaluation found dataset bias, sensitivity to URL formatting and poor transfer beyond the training distribution. Those findings informed the move to a narrower detector that requires supported evidence for warnings and makes uncertainty explicit.

Machine learning remains offline research and does not influence released assessments. See [RESEARCH.md](RESEARCH.md) for the evaluation scope and limitations.

## Run locally

### Website

Serve the website directory using a local HTTP server:

```bash
python -m http.server 8000 --bind 127.0.0.1 --directory website
```

Open [the local site](http://127.0.0.1:8000/) in your browser. No Flask server or API key is required.

### Browser extension

1. Open a local copy of the repository.
2. Open `chrome://extensions`.
3. Enable Developer mode.
4. Select **Load unpacked**.
5. Choose the `extension/` directory.

Right-click a hyperlink or selected URL and choose **Analyse with PHISH!**. On restricted pages, use the extension toolbar to paste a URL instead. The extension is installed manually and is not available through the Chrome Web Store.

Run the local smoke tests with `node --test tests/smoke.mjs`.

## Repository structure

```text
PHISH!/
├── website/       Static website and shared engine copy
├── extension/     Manifest V3 extension and shared engine copy
├── screenshots/   Website and extension previews
├── tests/         Public smoke tests
├── build.mjs      Local packaging script
├── BUILD.md       Build instructions
├── RESEARCH.md    Research findings
└── LICENSE.txt    Software licence
```

## Privacy and limitations

Submitted URLs are processed locally. PHISH! does not visit destination websites, inspect page contents, consult live threat intelligence or automatically block navigation.

Website hosting may record ordinary page visits. Avoid submitting URLs containing passwords or private tokens.

A warning is not confirmation of phishing, and the absence of a warning does not establish that a link is safe.

## Licence

PHISH! is proprietary, source-visible software available for personal, non-commercial use under [LICENSE.txt](LICENSE.txt). Applicable original branding rights are reserved. Third-party materials remain subject to their respective licences.

The verdict illustrations were generated using ChatGPT from text descriptions. See the [website notices](website/notices/THIRD-PARTY-NOTICES.md) and [extension notices](extension/notices/THIRD-PARTY-NOTICES.md) for attribution.
