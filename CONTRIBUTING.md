# Contributing to pulzros-manager

Bug reports, protocol proposals, fixes and documentation are welcome.

## In short

1. **Open an issue first** for anything bigger than a fix, and always for a
   protocol change, so the design is agreed before you write it.
2. **Keep a change to one thing.**
3. **Protocol changes are additions only within a major version.** Change
   `spec/` first, add an example under `spec/examples/` that CI checks against
   the schemas, then the code. See
   [Versioning](https://oss.pulzr.net/pulzros-manager/versioning.html).
4. **Run the checks** before you push:

   ```sh
   pip install -e '.[test]' ruff
   ruff check src tests scripts
   pytest
   ```

5. **Readers stay forgiving.** A report or push with one bad value drops that
   value, never the whole document: a gateway in the field may be older or
   newer than the manager.
6. **Comments say why, not what.** No emoji anywhere.
7. **Sign off every commit** (`git commit -s`), certifying the
   [Developer Certificate of Origin](https://developercertificate.org/) 1.1.
8. **Say how you tested it** in the pull request, and against which PulzrOS
   version if it talked to a gateway.

No secrets, and no customer or site names, in code, comments, docs or commits:
the repository is public.

Security problems go to security@pulzr.net ([SECURITY.md](SECURITY.md)), not to
an issue.

## License

Your contribution is licensed under the [MIT license](LICENSE).

By taking part you agree to the [Code of Conduct](CODE_OF_CONDUCT.md).
