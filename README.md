# whois

A Go library and CLI for retrieving and parsing WHOIS responses across a wide range of TLDs, using RDAP where the registry supports it.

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
whois -for-sale example.nl  # also check DNS for a for-sale marker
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

`Lookup` picks the protocol for you: RDAP first, falling back to WHOIS when the TLD has no RDAP server, the server is unreachable or throttling, or its reply holds no data. `result.Source` says which one answered and `result.Raw` holds the unprocessed bodies.

Cancel or bound a lookup through its context. An expired deadline matches both `ErrTimeout` and `context.DeadlineExceeded`. A lookup contacts several servers in turn, each with its own 10-second limits, so set a deadline if you need to cap the total.

Lower-level entry points:

- `LookupRDAP(ctx, domain)` — RDAP only. Merges the registry's record with the registrar's, when linked.
- `ParseRDAP(body)` — parse an RDAP domain response you already have.
- `Retrieve(ctx, domain)` — raw WHOIS text only, no RDAP fallback. Parse it with `NewLexer(resp).ParseToWhoisInfo()`.

RDAP values the server marks as redacted are left blank; WHOIS placeholders are kept as sent.

### Domains for sale

Holders can publish a `_for-sale` marker in DNS ([RFC 10023](https://www.rfc-editor.org/info/rfc10023)). Pass `WithForSale` to check for it during a lookup:

```go
result, err := whois.Lookup(ctx, "example.nl", whois.WithForSale)
if err == nil && result.ForSale != nil {
    fmt.Println(result.ForSale.Prices)
}
```

`result.ForSale` holds any asking prices, URIs, texts and codes, or is `nil` if there is no marker. If only this check fails, the registration data is still returned and `result.ForSaleErr` says why.

`LookupForSale(ctx, domain)` runs the check on its own, and `ParseForSale(records)` interprets TXT records you fetched yourself.

This content is written by the domain holder: escape it before display, never open a URI without asking the user, and treat prices as indicative.

### Result fields

`WhoisInfo` exposes:

- `Domain` — name, punycode, status, name servers, DNSSEC, created/updated/expiration dates, whois server.
- `Registrar`, `Registrant`, `Administrative`, `Technical`, `Billing` — `*Contact` with name, organization, address, phone/fax, email.

Date fields are stored as the source string. RDAP dates are RFC 3339, but WHOIS registrars emit a wide variety of formats; consumers needing `time.Time` should parse the string themselves.

## Format coverage

The parser groups WHOIS responses into 14 format families (ICANN-EPP, RIPE-RPSL, JPRS-Bracketed, NIC.AT, IRTLD-Block, CoCCA-EPP, NeuStar, Dotted-Key, EURid, HKIRC, Minimal, ChinaNet-CNNIC, RNIDS, TKIS) covering 80+ TLDs. See [FORMATS.md](FORMATS.md) for the full taxonomy and current edge cases.

## Tests

```sh
go test ./...
```

Test fixtures live under `testdata/noterror/` (successful lookups) and `testdata/notfound/` (negative responses), each paired with an expected `.json` snapshot.

## License

See repository.
