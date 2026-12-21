# Build and verification

This repository provides the readable release modules and pinned generated data, not the private development, research, or Flask application. The `website/` and `extension/` folders can be used directly. Runtime needs no Node, Python, Flask, API keys or CDN.

- To stage fresh distribution folders, run `node build.mjs /path/to/new-output-directory` (Node 24 was verified). The output directory must not exist. The builder checks the two reference bundles are identical, then copies the two source trees, including their licences and source notices. It never modifies these source trees.
- For a local website use a static HTTP server and serve the staged `website/` folder. Relative paths also work at a project subpath. Preserve `.nojekyll` and all licence/source paths.
- For an unpacked Chrome extension use the staged `extension/` folder. When creating a local ZIP, put its contents, including `manifest.json`, at the ZIP root; do not archive the whole repository.
- Run `node --test tests/smoke.mjs`. The included PSL text and conversion script reproduce the suffix arrays; see [source instructions](website/notices/psl-source/SOURCE.md). The pinned full reference module is shipped as an input to this packaging build; the private Python/research pipeline is not needed or included.
