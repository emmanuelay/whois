// Command whois retrieves and parses registration data for a domain, printing
// the result as JSON to stdout. It uses WHOIS, falling back to RDAP.
//
// Usage:
//
//	whois example.com
//	whois -raw example.com      # also print the raw response on stderr
//	whois -rdap example.com     # skip WHOIS and use RDAP only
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
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "Usage: %s [-raw] [-rdap] <domain>\n", os.Args[0])
		flag.PrintDefaults()
	}
	flag.Parse()

	if flag.NArg() != 1 {
		flag.Usage()
		os.Exit(2)
	}
	domain := flag.Arg(0)

	lookup := whois.Lookup
	if *rdap {
		lookup = whois.LookupRDAP
	}
	result, err := lookup(context.Background(), domain)
	if err != nil {
		fmt.Fprintf(os.Stderr, "%v\n", err)
		os.Exit(1)
	}
	if *raw {
		for _, body := range result.Raw {
			fmt.Fprintln(os.Stderr, body)
		}
	}

	out, err := json.MarshalIndent(result.Info, "", "  ")
	if err != nil {
		fmt.Fprintf(os.Stderr, "whois: encode json: %v\n", err)
		os.Exit(1)
	}
	fmt.Println(string(out))
}
