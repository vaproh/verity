## Summary

<!-- What changes, and why? Link the issue or describe the problem. -->

## Checks

- [ ] `go test -race -count=1 ./...` and `go vet ./...` pass
- [ ] `gofmt -l cmd internal sdk examples/go examples/step-up scripts` is empty
- [ ] `npm run typecheck && npm test && npm run build` pass (dist committed if src changed)
- [ ] Relevant widget/dashboard/full-stack e2e passes
- [ ] `go run ./scripts/checkpq` passes
- [ ] Docs updated (`README.md`, `docs/*`, screenshots/demo if UI changed)
- [ ] Security impact considered (no secrets, tokens, answers or admin data exposed)

## Release notes

<!-- User-visible changes, breaking changes, migration notes, or "none". -->

## Screenshots / traces

<!-- Optional: UI before/after, browser/OS tested, or Playwright failure traces. -->
