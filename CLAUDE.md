# Project Guide

## Commands

```bash
./setup.sh
python3 -m unittest discover -s tests -v
python3 flutter_tls_universal_generator.py --help
```

## Architecture

`flutter_tls_universal_generator.py` contains four layers:

1. Input collection and bounded archive reads.
2. ELF parsing, symbol resolution, and optional signature scanning.
3. Frida JavaScript generation.
4. CLI validation and report output.

`tests/test_generator.py` covers parsing, file safety, signature schema validation, generated-agent privacy, and CLI flows.

## Safety Rules

- Never add client binaries, generated agents, reports, real target addresses, hashes, or offsets.
- Never add third-party signatures without explicit redistribution rights and provenance.
- Keep reports opt-in.
- Add a failing test before changing parser, archive, or generated-agent behavior.
