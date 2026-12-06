# Contributing

## Ground rules

- Never commit a real HAR file, HTTP capture, cookie jar, token or customer data.
  Tests use synthetic fixtures only.
- Do not add third-party runtime scripts, remote fonts, analytics or a backend.
  The product's privacy and security model depends on a static, local-only build.
- Do not use `dangerouslySetInnerHTML`, `innerHTML`, `eval` or `new Function`.
  HAR content is rendered as text.
- Do not add a network call in application code without updating the CSP, security
  model and privacy docs first.

## Development

```bash
nvm use
npm ci
npm run dev
```

Before opening a pull request:

```bash
npm run check
```

This runs TypeScript, ESLint, Vitest with coverage and the production build.
The CI also builds the container and runs it read-only with the production CSP.

## Code conventions

- TypeScript strict mode; no `any`.
- Keep parsing/analysis/security logic in `src/lib` and free of React.
- Prefer pure functions for anything tested.
- Preserve the normalized HAR model; do not pass raw HAR objects into views.
- Any new external string must be rendered as text (React escapes by default).
- Keep the runtime dependency set minimal.
- Use semantic HTML, labels and keyboard actions for new controls.

## Adding a diagnostic rule

1. Add an aggregate finding in `src/lib/analysis/rules.ts`. Do not emit one
   finding per request; aggregate and keep evidence.
2. Write a concrete “what to try” recommendation, not just “check the server”.
3. Use sanitized URLs for evidence (`sanitizeUrlForReport`), never raw query
   values.
4. Add a test in `src/lib/analysis/analyze.test.ts`.
5. Update `docs/DIAGNOSTICS.md`.
6. If it has a threshold, export it through `AnalysisConfig` and show it in the
   UI threshold table.

## Adding a parser field

- Extend raw/normalized types in `src/lib/har/types.ts`.
- Normalize defensively: missing, negative and wrong-typed values must not throw.
- Add parser tests and, if it affects a view, a demo-capture example.
- Consider memory limits and whether the field can be huge or hostile.

## Security changes

Use private vulnerability reporting for exploitable issues; see
[SECURITY.md](SECURITY.md). Security-sensitive pull requests should explain:

- the trust boundary touched;
- why the change cannot become an XSS/SSRF/leak path;
- tests added;
- any CSP/container changes.

## Commits and pull requests

- Small, focused commits with an imperative subject.
- Describe user-visible behavior and test evidence.
- Include a note if a capture fixture is synthetic.
- Do not force-push over another contributor's work.
