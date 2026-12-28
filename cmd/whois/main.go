// Command whois retrieves and parses registration data for a domain, printing
// the result as JSON to stdout. It uses RDAP, falling back to WHOIS.
//
// Usage:
//
//	whois example.com
//	whois -raw example.com      # also print the raw response on stderr
//	whois -rdap example.com     # skip WHOIS and use RDAP only
//	whois -for-sale example.com # also check DNS for a for-sale marker
//	whois -server whois.nic.io example.io # ask this WHOIS server only
//	whois -proxy socks5://127.0.0.1:1080 example.com
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"

	"github.com/emmanuelay/whois"
)

func main() {
	raw := flag.Bool("raw", false, "also print the raw response on stderr")
	rdap := flag.Bool("rdap", false, "skip WHOIS and use RDAP only")
	forSale := flag.Bool("for-sale", false, "also check DNS for a for-sale marker (RFC 10023)")
	proxy := flag.String("proxy", "", "send the lookup through a proxy: socks5://, http:// or https://[user:password@]host[:port]")
	server := flag.String("server", "", "ask only this WHOIS server: host[:port]")
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "Usage: %s [-raw] [-rdap] [-for-sale] [-proxy url] [-server host[:port]] <domain>\n", os.Args[0])
		flag.PrintDefaults()
	}
	flag.Parse()

	if flag.NArg() != 1 || *rdap && *server != "" {
		flag.Usage()
		os.Exit(2)
	}
	domain := flag.Arg(0)

	lookup := whois.Lookup
	if *rdap {
		lookup = whois.LookupRDAP
	}
	var opts []whois.Option
	if *forSale {
		opts = append(opts, whois.WithForSale)
	}
	if *proxy != "" {
		opts = append(opts, whois.WithProxy(*proxy))
	}
	if *server != "" {
		opts = append(opts, whois.WithServer(*server))
	}
	result, err := lookup(context.Background(), domain, opts...)
	if err != nil {
		fmt.Fprintf(os.Stderr, "%v\n", err)
		os.Exit(1)
	}
	if *raw {
		for _, body := range result.Raw {
			fmt.Fprintln(os.Stderr, body)
		}
	}

	output := struct {
		*whois.WhoisInfo
		ForSale *whois.ForSale `json:"for_sale,omitempty"`
	}{result.Info, result.ForSale}
	if result.ForSaleErr != nil {
		// The registration data is still worth printing.
		fmt.Fprintf(os.Stderr, "whois: for-sale check: %v\n", result.ForSaleErr)
	}
	out, err := json.MarshalIndent(output, "", "  ")
	if err != nil {
		fmt.Fprintf(os.Stderr, "whois: encode json: %v\n", err)
		os.Exit(1)
	}
	fmt.Println(string(out))
}
