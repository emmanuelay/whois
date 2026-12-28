# Third-party notices

## likexian/whois-parser

Copyright 2014-2026 Li Kexian. Licensed under the Apache License 2.0; the full text is in [testdata/LICENSE](testdata/LICENSE).
Source: https://github.com/likexian/whois-parser

This project includes the following material from it:

- **WHOIS test fixtures** in `testdata/noterror/` and `testdata/notfound/`. Some expected results were modified; [testdata/README.md](testdata/README.md) lists them.
- **Result types** in `whois.go`: `WhoisInfo`, `Domain` and `Contact` are derived from its `struct.go`. Modified: a `Status` field was added and the `...DateInTime` fields were removed.
