// Command testrunner walks the data directory of cached raw whois responses
// and runs each one through both parsers (this repo's parser and the
// likexian/whois-parser library), writing per-domain JSON outputs and
// printing a summary at the end.
//
// What's measured:
//   - Per-parser parse time in nanoseconds (so totals don't round to zero).
//   - Per-parser populated-field counts, on the OK subset only — files
//     that this repo's parser classifies as not_found / available /
//     throttled / empty are excluded so the field-coverage comparison is
//     fair (neither parser should be penalized for receiving a body with
//     no record data in it).
//   - Per-field disagreement counts between the two parsers, written
//     in aggregate to summary.json and per-domain to results/diffs/.
//
// Outputs:
//
//	results/ours/<domain>.json        — this parser's WhoisInfo
//	results/likexians/<domain>.json   — likexian/whois-parser's WhoisInfo
//	results/diffs/<domain>.json       — field-level disagreements (OK only)
//	results/summary.json              — full machine-readable summary
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"time"

	mywhois "github.com/emmanuelay/whois"
	likeparser "github.com/likexian/whois-parser"
)

type stats struct {
	Total          int            `json:"total"`
	ParseErrors    int            `json:"parse_errors"`
	WithDomain     int            `json:"with_domain"`
	WithRegistrar  int            `json:"with_registrar"`
	WithRegistrant int            `json:"with_registrant"`
	WithAdmin      int            `json:"with_admin"`
	WithTech       int            `json:"with_tech"`
	WithCreated    int            `json:"with_created_date"`
	WithExpires    int            `json:"with_expiration_date"`
	WithStatus     int            `json:"with_status"`
	WithNS         int            `json:"with_name_servers"`
	NonEmptyFields int            `json:"non_empty_fields_total"`
	DurationNS     int64          `json:"duration_ns"`
	ErrorsByType   map[string]int `json:"errors_by_type,omitempty"`
}

type summary struct {
	GeneratedAt    time.Time      `json:"generated_at"`
	DataDir        string         `json:"data_dir"`
	FilesScanned   int            `json:"files_scanned"`
	StatusCounts   map[string]int `json:"status_counts"`
	OKEvaluated    int            `json:"ok_evaluated"`
	Ours           stats          `json:"ours"`
	Likexians      stats          `json:"likexians"`
	BothPopulated  int            `json:"both_populated_domain"`
	OnlyOurs       int            `json:"only_ours_populated_domain"`
	OnlyLikex      int            `json:"only_likexians_populated_domain"`
	NeitherOK      int            `json:"neither_populated"`
	FieldDisagreed map[string]int `json:"field_disagreement_counts"`
	TopDisagreed   []fieldCount   `json:"top_field_disagreements"`
}

type fieldCount struct {
	Field string `json:"field"`
	Count int    `json:"count"`
}

func main() {
	dataDir := flag.String("data", "data", "directory containing raw whois .txt files")
	outDir := flag.String("out", "results", "directory to write per-parser JSON outputs and summary")
	flag.Parse()

	oursDir := filepath.Join(*outDir, "ours")
	likeDir := filepath.Join(*outDir, "likexians")
	diffDir := filepath.Join(*outDir, "diffs")
	// Wipe the diffs directory each run — testrunner only writes a diff
	// file when ours and likexians disagree on at least one field, so a
	// stale file from a previous run would falsely look like a current
	// disagreement after a parser fix closed it.
	_ = os.RemoveAll(diffDir)
	for _, d := range []string{oursDir, likeDir, diffDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			fmt.Fprintln(os.Stderr, "testrunner:", err)
			os.Exit(1)
		}
	}

	entries, err := os.ReadDir(*dataDir)
	if err != nil {
		fmt.Fprintln(os.Stderr, "testrunner:", err)
		os.Exit(1)
	}

	sum := summary{GeneratedAt: time.Now(), DataDir: *dataDir}
	sum.StatusCounts = map[string]int{}
	sum.FieldDisagreed = map[string]int{}
	sum.Ours.ErrorsByType = map[string]int{}
	sum.Likexians.ErrorsByType = map[string]int{}

	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".txt") {
			continue
		}
		domain := strings.TrimSuffix(e.Name(), ".txt")
		raw, err := os.ReadFile(filepath.Join(*dataDir, e.Name()))
		if err != nil || len(raw) == 0 {
			continue
		}
		sum.FilesScanned++
		text := string(raw)

		// Ours.
		t0 := time.Now()
		ourInfo := mywhois.NewLexer(text).ParseToWhoisInfo()
		sum.Ours.DurationNS += time.Since(t0).Nanoseconds()
		writeJSON(filepath.Join(oursDir, domain+".json"), ourInfo)

		status := "unknown"
		if ourInfo != nil {
			status = ourInfo.Status.String()
		}
		sum.StatusCounts[status]++

		// Likexians.
		t1 := time.Now()
		lInfo, lErr := likeparser.Parse(text)
		sum.Likexians.DurationNS += time.Since(t1).Nanoseconds()
		if lErr != nil {
			sum.Likexians.ParseErrors++
			sum.Likexians.ErrorsByType[lErr.Error()]++
			writeJSON(filepath.Join(likeDir, domain+".json"), map[string]string{"error": lErr.Error()})
		} else {
			writeJSON(filepath.Join(likeDir, domain+".json"), lInfo)
		}

		// Field-coverage and diff comparisons only run on responses that
		// our classifier marks as OK — non-OK bodies don't carry record
		// data and would unfairly inflate "neither populated" counts.
		if ourInfo == nil || ourInfo.Status != mywhois.StatusOK {
			continue
		}
		sum.OKEvaluated++
		sum.Ours.Total++
		sum.Likexians.Total++

		ourOK := tallyOurs(&sum.Ours, ourInfo)
		likeOK := lErr == nil && tallyLikex(&sum.Likexians, lInfo)

		switch {
		case ourOK && likeOK:
			sum.BothPopulated++
		case ourOK:
			sum.OnlyOurs++
		case likeOK:
			sum.OnlyLikex++
		default:
			sum.NeitherOK++
		}

		if lErr == nil {
			diffs := diffWhoisInfo(ourInfo, lInfo)
			if len(diffs) > 0 {
				writeJSON(filepath.Join(diffDir, domain+".json"), diffs)
				for field := range diffs {
					sum.FieldDisagreed[field]++
				}
			}
		}
	}

	// Top disagreed fields, sorted descending.
	for f, c := range sum.FieldDisagreed {
		sum.TopDisagreed = append(sum.TopDisagreed, fieldCount{Field: f, Count: c})
	}
	sort.Slice(sum.TopDisagreed, func(i, j int) bool {
		return sum.TopDisagreed[i].Count > sum.TopDisagreed[j].Count
	})

	writeJSON(filepath.Join(*outDir, "summary.json"), sum)
	printSummary(sum)
}

func writeJSON(path string, v any) {
	f, err := os.Create(path)
	if err != nil {
		return
	}
	defer f.Close()
	enc := json.NewEncoder(f)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}

func tallyOurs(s *stats, info *mywhois.WhoisInfo) bool {
	if info == nil {
		s.ParseErrors++
		return false
	}
	populated := false
	if info.Domain != nil && info.Domain.Domain != "" {
		s.WithDomain++
		populated = true
		if info.Domain.CreatedDate != "" {
			s.WithCreated++
		}
		if info.Domain.ExpirationDate != "" {
			s.WithExpires++
		}
		if len(info.Domain.Status) > 0 {
			s.WithStatus++
		}
		if len(info.Domain.NameServers) > 0 {
			s.WithNS++
		}
	}
	if contactNonEmpty(info.Registrar) {
		s.WithRegistrar++
	}
	if contactNonEmpty(info.Registrant) {
		s.WithRegistrant++
	}
	if contactNonEmpty(info.Administrative) {
		s.WithAdmin++
	}
	if contactNonEmpty(info.Technical) {
		s.WithTech++
	}
	s.NonEmptyFields += countNonEmptyFields(info)
	return populated
}

func tallyLikex(s *stats, info likeparser.WhoisInfo) bool {
	populated := false
	if info.Domain != nil && info.Domain.Domain != "" {
		s.WithDomain++
		populated = true
		if info.Domain.CreatedDate != "" {
			s.WithCreated++
		}
		if info.Domain.ExpirationDate != "" {
			s.WithExpires++
		}
		if len(info.Domain.Status) > 0 {
			s.WithStatus++
		}
		if len(info.Domain.NameServers) > 0 {
			s.WithNS++
		}
	}
	if info.Registrar != nil && (info.Registrar.Name != "" || info.Registrar.Organization != "") {
		s.WithRegistrar++
	}
	if info.Registrant != nil && !isZero(*info.Registrant) {
		s.WithRegistrant++
	}
	if info.Administrative != nil && !isZero(*info.Administrative) {
		s.WithAdmin++
	}
	if info.Technical != nil && !isZero(*info.Technical) {
		s.WithTech++
	}
	s.NonEmptyFields += countNonEmptyFields(info)
	return populated
}

func contactNonEmpty(c *mywhois.Contact) bool {
	return c != nil && !isZero(*c)
}

func isZero(v any) bool {
	return reflect.DeepEqual(v, reflect.Zero(reflect.TypeOf(v)).Interface())
}

// countNonEmptyFields walks the struct via reflection and counts string,
// []string, and bool fields that hold a non-zero value. The same rule
// applies to both parser outputs so the comparison is apples-to-apples.
func countNonEmptyFields(v any) int {
	rv := reflect.ValueOf(v)
	if rv.Kind() == reflect.Ptr {
		if rv.IsNil() {
			return 0
		}
		rv = rv.Elem()
	}
	return walk(rv)
}

func walk(rv reflect.Value) int {
	switch rv.Kind() {
	case reflect.Ptr, reflect.Interface:
		if rv.IsNil() {
			return 0
		}
		return walk(rv.Elem())
	case reflect.Struct:
		n := 0
		for i := 0; i < rv.NumField(); i++ {
			n += walk(rv.Field(i))
		}
		return n
	case reflect.String:
		if rv.Len() > 0 {
			return 1
		}
	case reflect.Slice, reflect.Array:
		if rv.Len() > 0 {
			return 1
		}
	case reflect.Bool:
		if rv.Bool() {
			return 1
		}
	}
	return 0
}

// diffWhoisInfo compares two parser outputs field-by-field and returns a
// map of qualified field path → {ours, likexians} pair for any field
// where the two parsers disagree. Both structs share the same field names
// (intentionally) so the comparison is straightforward. We compare:
// strings (case-insensitive, trimmed), []string (as sorted sets), and
// bools (as-is). The DateInTime fields on likexian's struct are skipped
// since this repo doesn't expose those.
func diffWhoisInfo(ours *mywhois.WhoisInfo, like likeparser.WhoisInfo) map[string][2]any {
	out := map[string][2]any{}
	if ours == nil {
		return out
	}
	diffDomain(out, "domain", ours.Domain, like.Domain)
	diffContact(out, "registrar", ours.Registrar, like.Registrar)
	diffContact(out, "registrant", ours.Registrant, like.Registrant)
	diffContact(out, "administrative", ours.Administrative, like.Administrative)
	diffContact(out, "technical", ours.Technical, like.Technical)
	diffContact(out, "billing", ours.Billing, like.Billing)
	return out
}

func diffDomain(out map[string][2]any, prefix string, a *mywhois.Domain, b *likeparser.Domain) {
	if a == nil && b == nil {
		return
	}
	if a == nil {
		a = &mywhois.Domain{}
	}
	if b == nil {
		b = &likeparser.Domain{}
	}
	cmpStr(out, prefix+".id", a.ID, b.ID)
	cmpStr(out, prefix+".domain", a.Domain, b.Domain)
	cmpStr(out, prefix+".punycode", a.Punycode, b.Punycode)
	cmpStr(out, prefix+".name", a.Name, b.Name)
	cmpStr(out, prefix+".extension", a.Extension, b.Extension)
	cmpStr(out, prefix+".whois_server", a.WhoisServer, b.WhoisServer)
	cmpDate(out, prefix+".created_date", a.CreatedDate, b.CreatedDate)
	cmpDate(out, prefix+".updated_date", a.UpdatedDate, b.UpdatedDate)
	cmpDate(out, prefix+".expiration_date", a.ExpirationDate, b.ExpirationDate)
	cmpSlice(out, prefix+".status", a.Status, b.Status)
	cmpSlice(out, prefix+".name_servers", a.NameServers, b.NameServers)
	if a.DNSSec != b.DNSSec {
		out[prefix+".dnssec"] = [2]any{a.DNSSec, b.DNSSec}
	}
}

func diffContact(out map[string][2]any, prefix string, a *mywhois.Contact, b *likeparser.Contact) {
	if a == nil && b == nil {
		return
	}
	if a == nil {
		a = &mywhois.Contact{}
	}
	if b == nil {
		b = &likeparser.Contact{}
	}
	cmpStr(out, prefix+".id", a.ID, b.ID)
	cmpStr(out, prefix+".name", a.Name, b.Name)
	cmpStr(out, prefix+".organization", a.Organization, b.Organization)
	cmpStr(out, prefix+".street", a.Street, b.Street)
	cmpStr(out, prefix+".city", a.City, b.City)
	cmpStr(out, prefix+".province", a.Province, b.Province)
	cmpStr(out, prefix+".postal_code", a.PostalCode, b.PostalCode)
	cmpStr(out, prefix+".country", a.Country, b.Country)
	cmpStr(out, prefix+".phone", a.Phone, b.Phone)
	cmpStr(out, prefix+".phone_ext", a.PhoneExt, b.PhoneExt)
	cmpStr(out, prefix+".fax", a.Fax, b.Fax)
	cmpStr(out, prefix+".fax_ext", a.FaxExt, b.FaxExt)
	cmpStr(out, prefix+".email", a.Email, b.Email)
	cmpStr(out, prefix+".referral_url", a.ReferralURL, b.ReferralURL)
}

func cmpStr(out map[string][2]any, key, a, b string) {
	if normStr(a) == normStr(b) {
		return
	}
	out[key] = [2]any{a, b}
}

func cmpDate(out map[string][2]any, key, a, b string) {
	// Date strings vary in format between parsers (one may emit ISO
	// while the other emits the registry's native format). Strip
	// non-digits and compare the digit sequences — same instant in any
	// format produces the same fingerprint.
	if dateDigits(a) == dateDigits(b) {
		return
	}
	out[key] = [2]any{a, b}
}

func cmpSlice(out map[string][2]any, key string, a, b []string) {
	na := normSlice(a)
	nb := normSlice(b)
	if reflect.DeepEqual(na, nb) {
		return
	}
	out[key] = [2]any{a, b}
}

func normStr(s string) string { return strings.ToLower(strings.TrimSpace(s)) }

func normSlice(s []string) []string {
	out := make([]string, 0, len(s))
	for _, v := range s {
		v = normStr(v)
		if v != "" {
			out = append(out, v)
		}
	}
	sort.Strings(out)
	return out
}

func dateDigits(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r >= '0' && r <= '9' {
			b.WriteRune(r)
		}
	}
	d := b.String()
	// Trim trailing zeros that come from time-of-day padding so
	// "20200101000000" matches "20200101".
	return strings.TrimRight(d, "0")
}

func printSummary(s summary) {
	fmt.Println("=== whois parser benchmark ===")
	fmt.Printf("data dir:       %s\n", s.DataDir)
	fmt.Printf("files scanned:  %d\n", s.FilesScanned)
	fmt.Printf("ok evaluated:   %d\n\n", s.OKEvaluated)

	fmt.Println("response status histogram:")
	keys := make([]string, 0, len(s.StatusCounts))
	for k := range s.StatusCounts {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		fmt.Printf("  %-12s %6d\n", k, s.StatusCounts[k])
	}
	fmt.Println()

	row := func(label string, a, b int) {
		fmt.Printf("  %-22s %10d   %10d\n", label, a, b)
	}
	fmt.Printf("  %-22s %10s   %10s\n", "metric", "ours", "likexians")
	fmt.Printf("  %-22s %10s   %10s\n", "------", "----", "---------")
	row("parse errors", s.Ours.ParseErrors, s.Likexians.ParseErrors)
	row("with domain", s.Ours.WithDomain, s.Likexians.WithDomain)
	row("with registrar", s.Ours.WithRegistrar, s.Likexians.WithRegistrar)
	row("with registrant", s.Ours.WithRegistrant, s.Likexians.WithRegistrant)
	row("with admin", s.Ours.WithAdmin, s.Likexians.WithAdmin)
	row("with technical", s.Ours.WithTech, s.Likexians.WithTech)
	row("with created date", s.Ours.WithCreated, s.Likexians.WithCreated)
	row("with expiration date", s.Ours.WithExpires, s.Likexians.WithExpires)
	row("with status", s.Ours.WithStatus, s.Likexians.WithStatus)
	row("with name servers", s.Ours.WithNS, s.Likexians.WithNS)
	row("non-empty fields", s.Ours.NonEmptyFields, s.Likexians.NonEmptyFields)
	row("total parse time (µs)", int(s.Ours.DurationNS/1000), int(s.Likexians.DurationNS/1000))

	fmt.Println()
	fmt.Printf("  both populated domain:        %d\n", s.BothPopulated)
	fmt.Printf("  only ours populated domain:   %d\n", s.OnlyOurs)
	fmt.Printf("  only likex populated domain:  %d\n", s.OnlyLikex)
	fmt.Printf("  neither populated:            %d\n", s.NeitherOK)

	if len(s.TopDisagreed) > 0 {
		fmt.Println()
		fmt.Println("top field disagreements (count of OK files where ours != likex):")
		n := len(s.TopDisagreed)
		if n > 15 {
			n = 15
		}
		for _, fc := range s.TopDisagreed[:n] {
			fmt.Printf("  %-32s %6d\n", fc.Field, fc.Count)
		}
	}
}
