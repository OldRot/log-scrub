# Contributing

Thanks for your interest in log-scrub.

## Development

Requirements: Rust (stable), Python 3 for the eval harness.

```sh
cargo test
cargo build --release
```

## Detection changes

Any change to detectors must include tests. Run the evaluation harness:

```sh
python eval/gen_corpus.py
python eval/run_eval.py   # requires target/release/log-scrub (or .exe on Windows)
```

See `docs/DEGERLENDIRME.md` for methodology.

## Policy

- Standard library only. No external crates in the core.
- Keep changes focused and minimal.
- Update docs/CHANGELOG for user-facing changes.