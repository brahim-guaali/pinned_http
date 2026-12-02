# Contributing

Thanks for helping. Issues and pull requests are welcome.

- **Security issues:** report them privately (see [SECURITY.md](SECURITY.md)).
- **Before a big change,** open an issue so we can agree on the approach.
- **Tests:** `dart test` runs unit tests and real TLS servers on localhost. Any change to how pins are checked needs a test that fails without it.
- **Devices:** `tool/selftest.sh ios|android` runs the example's self-test on a simulator or emulator against mitmproxy (see the script header).
- **Style:** `dart format .` and `dart analyze` must be clean.
- **Test certificates** live in `test/fixtures/`; regenerate them with the commands in its README. Their expected pins are computed with openssl, not with this package.
