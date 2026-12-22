<h1>
  <img src="extension/assets/mochi-cat-48.png" width="36" alt="PHISH! mascot">
  PHISH!
</h1>

![HTML5](https://img.shields.io/badge/HTML5-E34F26?style=flat-square&logo=html5&logoColor=white)
![CSS](https://img.shields.io/badge/CSS-663399?style=flat-square&logo=css&logoColor=white)
![Vanilla JavaScript](https://img.shields.io/badge/Vanilla%20JavaScript-F7DF1E?style=flat-square&logo=javascript&logoColor=black)
![Chrome Manifest V3](https://img.shields.io/badge/Chrome%20Manifest%20V3-4285F4?style=flat-square&logo=googlechrome&logoColor=white)

**Check a link for suspicious patterns without opening it.**

[Live website](https://kneeyeti.github.io/PHISH/) · [Download the Chrome extension v1.0.0](https://github.com/kneeYeti/PHISH/releases/download/v1.0.0/PHISH-extension-v1.0.0.zip)

PHISH! is an explainable URL analyser that runs on your device. Paste a URL into the website or extension toolbar, or right-click a hyperlink or selected URL in Chrome to analyse it in place.



**Website preview**


![PHISH! website with the fishing cat mascot and URL analyser](screenshots/website.png)

**Chrome extension preview**

<table>
  <tr>
    <td align="center" valign="top" width="50%">
      <img src="screenshots/extension.png" width="100%" alt="No strong suspicious patterns detected">
    </td>
    <td align="center" valign="top" width="50%">
      <img src="screenshots/extension-warning.png.png" width="100%" alt="Suspicious patterns with expanded evidence">
    </td>
  </tr>
  <tr>
    <td align="center">No strong suspicious patterns</td>
    <td align="center">Suspicious patterns and supporting evidence</td>
  </tr>
</table>

## What PHISH! checks

The website and extension share a deterministic JavaScript engine. It validates URLs, handles Unicode hostnames, and uses a pinned Public Suffix List to identify the registrable destination. It then looks for supported patterns such as misleading hostnames, deceptive destination text and typosquatting.

Reviewed brand references include Google, Microsoft, Apple, PayPal, Amazon and GitHub.

Each assessment explains its findings and reports checks it could not complete. A supported warning stays visible even if another check is incomplete. Invalid URLs are rejected without a verdict.

| Example URL | Actual outcome | Why |
| --- | --- | --- |
| `https://example.org/` | No strong suspicious patterns detected | The completed checks found no supported warning pattern. |
| `https://google.com.example.org/` | Suspicious patterns detected | `google.com` appears inside the hostname, but the registrable destination is `example.org`. |
| `https://example.invalid/` | Analysis incomplete | The pinned suffix list does not provide a registrable destination boundary for `.invalid`. |

## Run locally

### Website

From the repository root, serve the `website/` directory:

```bash
python -m http.server 8000 --bind 127.0.0.1 --directory website
```

Open [localhost:8000](http://127.0.0.1:8000/) in your browser.

No application backend or API key is required.

### Chrome extension

1. [Download the v1.0.0 ZIP](https://github.com/kneeYeti/PHISH/releases/download/v1.0.0/PHISH-extension-v1.0.0.zip) and extract it. If you already have the repository, use its `extension/` directory.
2. Open `chrome://extensions`.
3. Enable **Developer mode** and choose **Load unpacked**.
4. Select the folder containing `manifest.json`.
5. Right-click a hyperlink or selected URL and choose **Analyse with PHISH!**.

On restricted pages, paste the URL into the extension toolbar instead.

The extension is installed manually and is not available through the Chrome Web Store.

See [BUILD.md](BUILD.md) for packaging instructions.

## Why rules instead of a model?

PHISH! started as a machine learning project. The early models performed well on their own datasets but struggled with unfamiliar URLs. Further testing revealed that predictions were influenced by URL formatting and dataset bias.

This led to a change in approach. Instead of relying on model predictions, PHISH! now uses explicit rules that explain why a link was flagged and acknowledge when there isn't enough information to complete a check.

The machine learning experiments remain separate from the released detector. See [RESEARCH.md](RESEARCH.md) for the findings.

Both JavaScript engines matched the frozen Python reference across **2,466 development cases**. This verifies consistency between implementations, not phishing detection accuracy.

Run the included smoke tests with:

```bash
node --test tests/smoke.mjs
```

## Privacy and limits

PHISH! processes submitted URLs locally without sending them to a service or storing scan history. It does not visit destinations, inspect page contents, consult live threat intelligence or block navigation.

Website hosting may still log ordinary page visits. Avoid pasting links that contain passwords or private tokens.

**A warning is not confirmation of phishing. No warning does not mean a link is safe.**

## Licence and credits

PHISH! is proprietary, source-visible software available for personal, non-commercial use under [LICENSE.txt](LICENSE.txt). Applicable original branding rights are reserved. Third-party materials retain their own licences.

The website uses Balsamiq Sans and pixel icons by Syed Sarib Sultan based on Lucide forms. The verdict illustrations were generated using ChatGPT from text descriptions.

See the [website notices](website/notices/THIRD-PARTY-NOTICES.md) and [extension notices](extension/notices/THIRD-PARTY-NOTICES.md) for attribution and reference-data licences.
