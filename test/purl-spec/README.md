# Vendored purl-spec test suite

These files are copied unchanged from
[package-url/purl-spec](https://github.com/package-url/purl-spec) at commit
`70765e8fb475604072b9d476c2aae2d5df469a5b` (17 Dec 2026, "Register new PURL type: spack (#898)"):

- `tests/spec/*.json` - core specification tests
- `tests/types/*-test.json` - one test file per registered type

Licence: MIT, Copyright (c) the purl authors (see `LICENSE` in this folder).

To update: copy the `tests/` folder of a newer purl-spec checkout here, run
`node scripts/gen-types.mjs <checkout> <sha>` to refresh `docs/purl-types.js`,
update the commit above, and run `npm test`.
