# Test data

| Directory | Contents | Origin |
|---|---|---|
| `noterror/` | WHOIS responses for registered domains, with the expected result in `<name>.json` | [likexian/whois-parser](https://github.com/likexian/whois-parser) |
| `notfound/` | WHOIS responses for unregistered or reserved names | [likexian/whois-parser](https://github.com/likexian/whois-parser) |
| `rdap/` | RDAP responses | Fetched from the public RDAP servers for this project, December 2026 |

The `.pre` files in `noterror/` also come from upstream: they are the output of its preprocessing step and are not used here.

## License of the WHOIS fixtures

`noterror/` and `notfound/` are Copyright Li Kexian, licensed under the Apache License 2.0 (see [LICENSE](LICENSE)).

## Changes from upstream

The raw responses are unmodified. These expected results were changed to match how this parser assigns fields:

| File | Change |
|---|---|
| `at_*.json` | registrar added |
| `jp_goo.ne.jp.json`, `jp_google.co.jp.json`, `jp_mod.go.jp.json`, `jp_titech.ac.jp.json` | expiration date added |
| `br_espm.br.json`, `br_unip.br.json` | contact IDs added |
| `ch_switch.ch.json`, `nl_git.nl.json`, `nl_google.nl.json` | address split into street, city, postal code and country |
| `gg_google.gg.json` | statuses kept whole, creation date as the source wrote it, registrant moved from name to organization |
| `kz_google.kz.json`, `kz_ps.kz.json`, `tk_google.tk.json` | province added |
| `pl_aftermarket.pl.json`, `pl_nazwa.pl.json` | registrar phone and fax added or corrected |
| `pl_google.pl.json` | city and postal code added to the registrar's street |
| `rs_git.rs.json` | `Individual` moved from organization to name |

The `.mo` (`moo.mo`, `yp.mo`) and `.tk` (`yazeji.tk`, `zcore.tk`) fixtures were removed because those registries no longer return data in that format.
