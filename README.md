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

The servers come from a list generated from IANA's data and embedded in the package, so a lookup normally goes straight to the registry. [`registries.go`](registries.go) adds what IANA doesn't say: servers it leaves out, such as RDAP for `.ch` and `.io`, and suffixes run by another registry than their TLD. So `example.za.com` is looked up at CentralNic, and `za.com` itself at `.com`'s registry.

Cancel or bound a lookup through its context. An expired deadline matches both `ErrTimeout` and `context.DeadlineExceeded`. A lookup contacts several servers in turn, each with its own 10-second limits, so set a deadline if you need to cap the total.

Lower-level entry points:

- `LookupRDAP(ctx, domain)` — RDAP only. Merges the registry's record with the registrar's, when linked.
- `ParseRDAP(body)` — parse an RDAP domain response you already have.
- `Retrieve(ctx, domain)` — raw WHOIS text only, no RDAP fallback. Parse it with `NewLexer(resp).ParseToWhoisInfo()`.

RDAP values the server marks as redacted are left blank; WHOIS placeholders are kept as sent.

### Which server a registry uses

`Servers` tells where a registry answers, from a list embedded in the package. It needs no network access, so it can also be used to validate a suffix, or to set up rate limits per server before a search:

```go
info, err := whois.Servers("co.uk")
// info.WhoisServer: "whois.nic.uk"
// info.RDAPURLs:    ["https://rdap.nominet.uk/uk/"]
```

**Pass a suffix, not a domain name.** `za.com` is both: `Servers("za.com")` returns the registry of names like `example.za.com`, which knows nothing about `za.com` itself. That name is registered under `com`. To find the server for a domain, cut off its first label: `strings.Cut(domain, ".")`.

- `ErrUnknownSuffix` — not a suffix, such as `google.com` or `github.io`.
- `ErrNoServers` — a valid suffix without a known WHOIS or RDAP server, such as `gr`.

Valid suffixes are the TLDs on IANA's list, the ICANN section of the [Public Suffix List](https://publicsuffix.org/), and the suffixes in [`registries.go`](registries.go).

#### How old data is handled

The list ages with the version of this package you use. `Lookup`, `LookupRDAP` and `Retrieve` use it first, and ask IANA over the network when:

- the TLD is missing from the list, or
- the listed server can't be reached, and IANA names a different one. This is not done for suffixes that aren't run by their TLD's registry, since IANA would name the wrong server.

They do not notice when a TLD that had no server gets one, or when an old server keeps answering after the registry has moved. `Servers` itself never asks IANA. Update this package to get newer data.

#### Updating the list

```sh
go generate   # writes servers.txt
```

This asks IANA about each of the 1,400+ TLDs, one per second or slower, and takes up to an hour. Answers are saved in your user cache directory for 24 hours, so an interrupted run can be started again and continues where it stopped. It writes nothing if IANA throttles, if any query fails, or if more than 3% of the TLDs lost a server. If such a loss is real, run `go run ./internal/genservers -allow-loss`.

Then run `go test ./...`, which also tests every exception against the live servers.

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
| Custom WHOIS server, proxy or dialer | No | Yes |
| Dates | Source string, and `time.Time` through methods | Source string and parsed `time.Time` |
| Premium and brand-blocked names | Not distinguished | Separate errors |

**Choose likexian** if you need IP or ASN lookups, a proxy, or a long track record. **Choose this package** if you need RDAP, cancellation, or one call that picks the protocol.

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
| Registered domain recognised (weppos) | 303/346 (88%) | 305/346 (88%) |
| Registered domain recognised (flipbit) | 110/133 (83%) | 115/133 (86%) |
| Not found or available recognised (weppos) | 227/251 (90%) | 161/251 (64%) |
| Not found or available recognised (flipbit) | 128/140 (91%) | 112/140 (80%) |
| Throttling recognised (weppos) | 20/21 (95%) | 4/21 (19%) |
| Throttling recognised (flipbit) | 20/21 (95%) | 4/21 (19%) |
| Creation date (weppos) | 202/222 (91%) | 201/222 (91%) |
| Expiration date (weppos) | 180/201 (90%) | 177/201 (88%) |
| Creation date as `time.Time` (weppos) | 199/222 (90%) | 160/222 (72%) |
| Expiration date as `time.Time` (weppos) | 182/201 (91%) | 143/201 (71%) |
| Name servers (weppos) | 211/235 (90%) | 198/235 (84%) |
| Registrar name (weppos) | 99/123 (80%) | 99/123 (80%) |

The two collections overlap, and many samples are of formats that registries have since replaced. Some failures seen here, throttling messages in particular, have been fixed in this package, which favours it.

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

- **WHOIS fixtures** (`testdata/noterror/` and `testdata/notfound/`) come from [likexian/whois-parser](https://github.com/likexian/whois-parser), under the Apache License 2.0. The raw responses are unmodified. Twelve expected results were changed to match how this parser assigns fields.
- **RDAP fixtures** (`testdata/rdap/`) were fetched from public RDAP servers for this project.

The parser matches the expected result for 200 of the 205 registered-domain fixtures. The other five are skipped, with reasons, in `extractor_test.go`. See [testdata/README.md](testdata/README.md) for the full list of changes.

## License

Copyright 2026 Emmanuel Ay. Licensed under the [Apache License 2.0](LICENSE).

Includes material from likexian/whois-parser, under the same license; see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
