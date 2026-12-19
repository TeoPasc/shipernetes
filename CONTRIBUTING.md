# Contributing

Thanks for helping. The easiest contributions need no Go:

- **New rule:** add a YAML file in `rules/` and a recorded incident in `test/fixtures/`.
- **New status mapping:** add it in `mappings/`.
- **Report template:** add it in `templates/`.

For code changes, run `make test` and keep rules and mappers pure (no I/O) so they stay testable. Open an issue first for larger changes.
