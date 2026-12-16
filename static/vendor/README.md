# Vendored browser assets

This directory contains browser dependencies downloaded in advance and stored
in the repository.

The panel must work without internet access, so templates do not load assets
from external CDNs. Every browser dependency is served locally.

## xterm.js 5.5.0

Terminal emulator used by the Terminal page. Reimplementing it would be
unreasonable: RouterOS sends VT100 control sequences interactively, and parsing
them by hand would amount to rewriting an existing library poorly.

- `xterm.js` and `xterm.css` come from the `@xterm/xterm@5.5.0` package.
- The MIT license text is in `xterm.LICENSE`.
- To update: run `npm pack @xterm/xterm@<version>`, extract the package, and
  replace both files.

No bundler is needed: the file is self-contained and loaded with a script tag.
