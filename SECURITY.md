# Security policy

Report suspected problems privately through GitHub's "Report a vulnerability"
button on this repository (Security tab). Do not open a public issue for a
vulnerability in a published wheel, in the build recipe, or in the release
pipeline.

Scope:

- A published wheel that does not match its SHA256SUMS or the manifest.
- A build that loads code, or links a library, that the recipe does not pin.
- A release workflow that can be run, or a tag that can be moved, by someone
  other than the maintainers.

Out of scope: vulnerabilities in `cryptography` or OpenSSL themselves. Report
those upstream; we will rebuild the pinned versions when they are fixed.
