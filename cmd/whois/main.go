// Command whois retrieves and parses WHOIS data for a domain, printing the
// result as JSON to stdout.
//
// Usage:
//
//	whois example.com
//	whois -raw example.com      # also print the raw whois response on stderr
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"

	"github.com/emmanuelay/whois"
)

func main() {
	raw := flag.Bool("raw", false, "also print the raw whois response on stderr")
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "Usage: %s [-raw] <domain>\n", os.Args[0])
		flag.PrintDefaults()
	}
	flag.Parse()

	if flag.NArg() != 1 {
		flag.Usage()
		os.Exit(2)
	}
	domain := flag.Arg(0)

	resp, err := whois.Retrieve(domain)
	if err != nil {
		fmt.Fprintf(os.Stderr, "whois: %v\n", err)
		os.Exit(1)
	}
	if *raw {
		fmt.Fprintln(os.Stderr, resp)
	}

	info := whois.NewLexer(resp).ParseToWhoisInfo()
	out, err := json.MarshalIndent(info, "", "  ")
	if err != nil {
		fmt.Fprintf(os.Stderr, "whois: encode json: %v\n", err)
		os.Exit(1)
	}
	fmt.Println(string(out))
}
