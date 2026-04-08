# whois

A Go library and CLI for retrieving and parsing WHOIS responses across a wide range of TLDs.

## Install

```sh
go get github.com/emmanuelay/whois
```

CLI:

```sh
go install github.com/emmanuelay/whois/cmd/whois@latest
```

## CLI usage

```sh
whois example.com
whois -raw example.com    # also print the raw response on stderr
```

Output is JSON containing `domain`, `registrar`, `registrant`, `administrative`, `technical`, and `billing` sections (fields populated where available).

## Library usage

```go
package main

import (
    "encoding/json"
    "fmt"

    "github.com/emmanuelay/whois"
)

func main() {
    resp, err := whois.Retrieve("example.com")
    if err != nil {
        panic(err)
    }
    info := whois.NewLexer(resp).ParseToWhoisInfo()
    out, _ := json.MarshalIndent(info, "", "  ")
    fmt.Println(string(out))
}
```

`WhoisInfo` exposes:

- `Domain` — name, punycode, status, name servers, DNSSEC, created/updated/expiration dates, whois server.
- `Registrar`, `Registrant`, `Administrative`, `Technical`, `Billing` — `*Contact` with name, organization, address, phone/fax, email.

Date fields are stored as the source string. Registrars emit a wide variety of formats; consumers needing `time.Time` should parse the string themselves.

## Format coverage

The parser groups WHOIS responses into 14 format families (ICANN-EPP, RIPE-RPSL, JPRS-Bracketed, NIC.AT, IRTLD-Block, CoCCA-EPP, NeuStar, Dotted-Key, EURid, HKIRC, Minimal, ChinaNet-CNNIC, RNIDS, TKIS) covering 80+ TLDs. See [FORMATS.md](FORMATS.md) for the full taxonomy and current edge cases.

## Tests

```sh
go test ./...
```

Test fixtures live under `testdata/noterror/` (successful lookups) and `testdata/notfound/` (negative responses), each paired with an expected `.json` snapshot.

## License

See repository.
