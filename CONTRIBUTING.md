# Contributing to LARVA

Contributions that improve autonomous testing quality, tool integrations, security posture, and UI clarity are welcome.

## Guidelines

1. **Focused pull requests:** keep each PR scoped to a single feature, bug fix, or module improvement.
2. **Tests included:** add or update Go unit tests (`go test ./...`) for backend changes and verify TypeScript compilation (`npm run build:static` in `web/`) for frontend changes.
3. **Zero secrets or live target data:** never include real API keys, tokens, session cookies, `.env` files, or client-identifiable target data in commits, tests, or screenshots. Use synthetic examples (`example.com`, `acme.com`).
4. **Authorized offensive scope:** new tools and skills must respect Target Gate, scope boundaries, and non-destructive verification defaults.

## Reporting Security Issues

Do **not** open public issues for security vulnerabilities in LARVA itself. Follow [SECURITY.md](SECURITY.md) to report privately via GitHub Security Advisories on `LARV-DEV/LARVA`.
