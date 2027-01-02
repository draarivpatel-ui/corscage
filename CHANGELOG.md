# Changelog

## 1.1.0

### Fixed

- A wildcard below your own domain under an ending such as `co.uk` works, such as `https://*.example.co.uk`. It was refused as too broad. Endings under which strangers can register their own names, such as `no-ip.co.uk` and `nsw.edu.au`, stay refused.
- A config that lists `Set-Cookie` as an allowed request header now throws at startup in any letter case. Set the dangerous explicit override `allowForbiddenHeaders: true` only if this non-browser behavior is intended. `lintCorsPolicy` and `assertSafeCorsConfig` report it even with the override.
- The CLI accepts `--version` and `-v` as the first argument and prints the package version.
- Type declarations now cover the CommonJS entry point under node16 module resolution.
