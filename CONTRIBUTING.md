# Contributing

Contributions are welcome when they keep the project safe, testable, and license-clean.

## Before Opening A Pull Request

1. Open an issue for behavior changes or new runtime hooks.
2. Add or update tests before implementation.
3. Run `./setup.sh`.
4. Review the diff for target data, secrets, binaries, generated agents, and reports.
5. Explain authorization and provenance for any signature data.

## Signature Contributions

Do not submit byte patterns copied from a repository, gist, blog post, commercial product, or client binary unless redistribution rights are explicit and documented.

A signature contribution must include:

- How the signature was independently derived.
- Flutter version and platform coverage.
- False-positive testing across unrelated binaries.
- License and provenance evidence.
- A synthetic or redistributable test fixture.

Maintainers may reject signatures whose rights or reliability cannot be verified.

## Test Commands

```bash
python3 -m unittest discover -s tests -v
python3 -m compileall -q flutter_tls_universal_generator.py tests
```

## Style

- Support Python 3.9 or newer.
- Keep external dependencies at zero unless a strong need is demonstrated.
- Validate file and archive input before allocation.
- Return clear `GeneratorError` messages at CLI boundaries.
- Do not weaken fingerprint checks or input limits without tests and rationale.

## Commit Format

Use Conventional Commits, for example:

```text
fix: reject oversized archive members
test: cover custom signature validation
docs: clarify report privacy
```
