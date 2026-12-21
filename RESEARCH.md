# Evaluation notes

CF.5 is a narrow, deterministic URL-text detector. It requires supported evidence before warning and reports gaps such as unavailable destination boundaries independently from warning status. It does not infer safety from HTTPS, recognition of a brand domain, or absence of a warning.

- **Development parity:** both public-package engines matched the frozen Python reference on 2,466 authored and generated development cases. The checks compared validation, destination identity, evidence, explanations and incomplete checks. That is implementation parity, not independent phishing detection accuracy.
- **Historical capability check:** the CF.3 inference baseline that informed CF.5 warned on 24 of 33 authored positive examples and zero of 15 controls. It warned on only six of 15 URL-deception examples in that set. The samples were not an independently sourced or representative population, and zero warnings among 15 controls does not establish a false-positive ceiling.
- **Scope:** no public release contains the historical models, raw datasets or evaluation cases. No ML, live reputation or page-content inspection contributes to results. The small public smoke test is synthetic and does not reproduce the historical evaluation.
