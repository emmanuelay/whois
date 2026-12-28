# whois

A Go library and CLI for retrieving and parsing WHOIS responses across a wide range of TLDs, with RDAP support for registries that have dropped WHOIS (`.info`, `.mobi`, `.pro`, ...).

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
whois -rdap example.com   # skip WHOIS and use RDAP only
```

Output is JSON containing `domain`, `registrar`, `registrant`, `administrative`, `technical`, and `billing` sections (fields populated where available).

## Library usage

```go
package main

import (
    "context"
    "encoding/json"
    "fmt"

    "github.com/emmanuelay/whois"
)

func main() {
    result, err := whois.Lookup(context.Background(), "example.com")
    if err != nil {
        panic(err)
    }
    out, _ := json.MarshalIndent(result.Info, "", "  ")
    fmt.Println(string(out))
}
```

`Lookup` asks WHOIS first and falls back to RDAP when the TLD has no WHOIS server, or the server is unreachable or throttling. `result.Source` says which one answered and `result.Raw` holds the unprocessed bodies.

Cancel or bound a lookup through its context. An expired deadline matches both `ErrTimeout` and `context.DeadlineExceeded`. A lookup contacts several servers in turn, each with its own 10-second limits, so set a deadline if you need to cap the total.

Lower-level entry points:

- `LookupRDAP(ctx, domain)` — RDAP only. Merges the registry's record with the registrar's, when linked.
- `ParseRDAP(body)` — parse an RDAP domain response you already have.
- `Retrieve(ctx, domain)` — raw WHOIS text only, no RDAP fallback. Parse it with `NewLexer(resp).ParseToWhoisInfo()`.

RDAP values the server marks as redacted are left blank; WHOIS placeholders are kept as sent.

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
