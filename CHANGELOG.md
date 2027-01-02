# Changelog

## 1.1.0

### Fixed

- Registrable aggregated country-code domains such as `example.co.uk` can be used as wildcard bases, while public suffixes below aggregators such as `nsw.edu.au` and direct `sch.uk` suffixes stay refused.
- A config that lists `Set-Cookie` as an allowed request header now throws at startup in any letter case. Set the dangerous explicit override `allowForbiddenHeaders: true` only if this non-browser behavior is intended.
- The CLI accepts `--version` and `-v` as the first argument and prints the package version.
- Type declarations now cover the CommonJS entry point under node16 module resolution.
