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
whois -proxy socks5://127.0.0.1:1080 example.com
whois -server whois.nic.io example.io   # ask this WHOIS server only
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

IANA is asked which server is responsible for a TLD. [`registries.go`](registries.go) adds what IANA doesn't say: servers it leaves out, such as RDAP for `.ch` and `.io`, and suffixes run by another registry than their TLD. So `example.za.com` is looked up at CentralNic, and `za.com` itself at `.com`'s registry.

An unregistered name gives `ErrNotFound`, or `ErrAvailable` if the registry says that it is free. A name that cannot be registered, because it is reserved or blocked, gives `ErrReserved` if the registry says so. Many don't, so `ErrNotFound` is no guarantee that the name can be registered. `ErrThrottled` means that the server refuses more queries for now.

Cancel or bound a lookup through its context. An expired deadline matches both `ErrTimeout` and `context.DeadlineExceeded`. A lookup contacts several servers in turn, each with its own 10-second limits, so set a deadline if you need to cap the total.

To use a proxy, pass `WithProxy` to `Lookup`, `LookupRDAP` or `Retrieve`:

```go
result, err := whois.Lookup(ctx, "example.com", whois.WithProxy("socks5://user:password@127.0.0.1:1080"))
```

It takes `socks5://`, `socks5h://`, `http://` and `https://` URLs, and the proxy resolves the server names. If the proxy fails, so does the lookup; it never connects directly instead. WHOIS uses port 43, which many HTTP proxies refuse, so SOCKS is the safer choice. The DNS query made by `WithForSale` does not go through the proxy.

Without this option, RDAP follows `HTTPS_PROXY` and WHOIS connects directly.

To choose the WHOIS server yourself, pass `WithServer` to `Lookup` or `Retrieve`. The port defaults to 43:

```go
result, err := whois.Lookup(ctx, "example.com", whois.WithServer("whois.example.net:4343"))
```

Only that server is asked: there is no RDAP, and referrals are not followed.

Lower-level entry points:

- `LookupRDAP(ctx, domain)` — RDAP only. Merges the registry's record with the registrar's, when linked.
- `ParseRDAP(body)` — parse an RDAP domain response you already have.
- `Retrieve(ctx, domain)` — raw WHOIS text only, no RDAP fallback. Parse it with `NewLexer(resp).ParseToWhoisInfo()`.
- `Query(ctx, server, query)` — send any text to a WHOIS server and get its reply, both unchanged. This is for servers with their own syntax, such as `whois.Query(ctx, "whois.radb.net", "-i origin AS15169")`.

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

Date fields are stored as the source string. RDAP dates are RFC 3339, but WHOIS servers use many formats, so `Domain` has methods that parse them: `CreatedAt()`, `UpdatedAt()` and `ExpiresAt()`.

```go
if expires, ok := result.Info.Domain.ExpiresAt(); ok {
    fmt.Println(time.Until(expires))
}
```

`ok` is false when the date is missing or can't be read reliably, such as `before Aug-1996`. The TLD settles whether `05-06-1999` is in May or June; if the order isn't known for that TLD, `ok` is false. Times are in UTC. Dates without a time zone are read as UTC, so they can be some hours off.

## How WHOIS text is parsed

WHOIS has no standard format: every registry lays out its text differently. Instead of matching lines with regular expressions, this package treats a response like source code and runs it through a lexer and parser:

1. **Lexer** (`lexer.go`) turns the text into tokens: text, colons, brackets, tabs, comments, newlines and section breaks.
2. **Parser** (`parser.go`) builds a tree of key/value nodes from the tokens, handling `key: value`, `[key] value`, tab-separated and multi-line layouts.
3. **Classification** (`classify.go`, `field_maps.go`) works out what each key means, such as an expiration date or a technical contact's phone.
4. **Sections** (`sections.go`) groups nodes into the domain, registrar and contact blocks.
5. **Extraction** (`extractor.go`) fills in `WhoisInfo`.

The parser is driven by the layout of the text and does not need to know the TLD, so a registry with a familiar layout usually works without new code. Registry quirks still need special cases, mostly in the later steps. RDAP responses are JSON and skip all of this.

## Format coverage

The parser groups WHOIS responses into 14 format families (ICANN-EPP, RIPE-RPSL, JPRS-Bracketed, NIC.AT, IRTLD-Block, CoCCA-EPP, NeuStar, Dotted-Key, EURid, HKIRC, Minimal, ChinaNet-CNNIC, RNIDS, TKIS) covering 80+ TLDs. See [FORMATS.md](FORMATS.md) for the full taxonomy and current edge cases.

## Compared to likexian/whois

[likexian/whois](https://github.com/likexian/whois) and [likexian/whois-parser](https://github.com/likexian/whois-parser) are the established Go packages for this. They are mature, and this project builds on their test data and result types.

| | This package | likexian (whois 1.15.7, whois-parser 1.24.21) |
|---|---|---|
| Packages | One for lookup and parsing | Separate client and parser |
| WHOIS parsing | Lexer and parser, driven by the layout | Per-registry rewriting, then line splitting on `:` |
| RDAP | Yes, preferred, with WHOIS fallback | No |
| TLDs without a WHOIS server (`.info`, `.mobi`, ...) | Through RDAP | Not supported |
| `context.Context` | Yes | No, but a configurable timeout |
| For-sale marker (RFC 10023) | Yes | No |
| IP address and ASN lookups | No | Yes |
| Proxy | SOCKS5, HTTP and HTTPS, by URL | Through a custom dialer |
| Custom WHOIS server | Yes, `WithServer` | Yes |
| Custom dialer | No | Yes |
| Dates | Source string, and `time.Time` through methods | Source string and parsed `time.Time` |
| Reserved and brand-blocked names | One error, `ErrReserved` | Separate errors |
| Premium names | Not distinguished | Separate error |

**Choose likexian** if you need IP or ASN lookups, a custom dialer, or a long track record. **Choose this package** if you need RDAP, cancellation, or one call that picks the protocol.

### WHOIS parsing

On the same WHOIS text the two parsers extract nearly the same data. This is from 967 cached responses, of which 606 were registration records:

| Records with... | This package | likexian |
|---|---:|---:|
| Registrar | 549 | 542 |
| Registrant | 418 | 419 |
| Creation date | 561 | 561 |
| Expiration date | 528 | 527 |
| Name servers | 561 | 559 |
| Populated fields, total | 17,235 | 17,025 |
| Average parse time per response | 0.07 ms | 0.07 ms |

This package fills about 1% more fields, at about the same speed. Read the numbers with care: a populated field is not necessarily a correct one, this package's own classifier chose which responses count as records, and its parser was tuned against this sample.

A fairer test uses samples and expected results from two other projects, [weppos/whois-parser](https://github.com/weppos/whois-parser) and [flipbit/whois](https://github.com/flipbit/whois):

| Correct results | This package | likexian |
|---|---:|---:|
| Registered domain recognised (weppos) | 315/334 (94%) | 297/334 (89%) |
| Registered domain recognised (flipbit) | 123/133 (92%) | 115/133 (86%) |
| Not found or available recognised (weppos) | 228/251 (91%) | 161/251 (64%) |
| Not found or available recognised (flipbit) | 129/140 (92%) | 112/140 (80%) |
| Reserved name recognised (weppos) | 10/18 (56%) | 0/18 (0%) |
| Reserved name recognised (flipbit) | 12/19 (63%) | 0/19 (0%) |
| Throttling recognised (weppos) | 20/21 (95%) | 4/21 (19%) |
| Throttling recognised (flipbit) | 20/21 (95%) | 4/21 (19%) |
| Creation date (weppos) | 207/222 (93%) | 201/222 (91%) |
| Expiration date (weppos) | 186/201 (93%) | 177/201 (88%) |
| Creation date as `time.Time` (weppos) | 207/222 (93%) | 160/222 (72%) |
| Expiration date as `time.Time` (weppos) | 190/201 (95%) | 143/201 (71%) |
| Name servers (weppos) | 217/235 (92%) | 198/235 (84%) |
| Registrar name (weppos) | 100/123 (81%) | 99/123 (80%) |

The two collections overlap, and many samples are of formats that registries have since replaced. Some failures seen here, throttling and reserved-name messages in particular, have been fixed in this package, which favours it.

To repeat it, run `go run ./score` in `benchmarks`. The first run downloads the samples; they are not included in this repo because they contain contact details of real people. The command fails if a score drops below `score/baseline.json`. It also reports a quarter of the servers separately as held out: don't tune the parser on those.

To run the first comparison on your own domains, put one per line in `benchmarks/domains.txt`, then:

```sh
cd benchmarks
go run ./fetch
go run ./testrunner
```

## Tests

```sh
go test ./...         # includes a few live lookups
go test -short ./...  # offline only
```

### Where the test data comes from

- **WHOIS fixtures** (`testdata/noterror/` and `testdata/notfound/`) come from [likexian/whois-parser](https://github.com/likexian/whois-parser), under the Apache License 2.0. The raw responses are unmodified. Some expected results were changed to match how this parser assigns fields.
- **RDAP fixtures** (`testdata/rdap/`) were fetched from public RDAP servers for this project.

The parser matches the expected result for 201 of the 205 registered-domain fixtures. The other four are skipped, with reasons, in `extractor_test.go`. See [testdata/README.md](testdata/README.md) for the full list of changes.

## License

Copyright 2026 Emmanuel Ay. Licensed under the [Apache License 2.0](LICENSE).

Includes material from likexian/whois-parser, under the same license; see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
