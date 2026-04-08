package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/emmanuelay/whois"
	"github.com/google/go-cmp/cmp"
)

type TestResult struct {
	File     string
	Passed   bool
	Errors   []string
	Expected *whois.WhoisInfo
	Actual   *whois.WhoisInfo
}

type Summary struct {
	Total       int
	Passed      int
	Failed      int
	ByTLD       map[string]*TLDStats
	Failures    []TestResult
}

type TLDStats struct {
	Total  int
	Passed int
	Failed int
}

func main() {
	verbose := flag.Bool("v", false, "Verbose output")
	tldFilter := flag.String("tld", "", "Filter by TLD (e.g., 'com')")
	pattern := flag.String("pattern", "", "Filter by file pattern")
	showPassing := flag.Bool("show-passing", false, "Show passing tests")
	flag.Parse()

	// Find all test files
	files, err := findTestFiles("testdata/noterror", *tldFilter, *pattern)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error finding test files: %v\n", err)
		os.Exit(1)
	}

	if len(files) == 0 {
		fmt.Println("No test files found")
		return
	}

	fmt.Printf("Running tests on %d files...\n\n", len(files))

	summary := &Summary{
		ByTLD: make(map[string]*TLDStats),
	}

	// Run tests
	for _, file := range files {
		result := runTest(file, *verbose)
		summary.Total++

		// Extract TLD
		tld := extractTLD(file)
		if _, exists := summary.ByTLD[tld]; !exists {
			summary.ByTLD[tld] = &TLDStats{}
		}
		summary.ByTLD[tld].Total++

		if result.Passed {
			summary.Passed++
			summary.ByTLD[tld].Passed++
			if *showPassing {
				fmt.Printf("✓ %s\n", filepath.Base(file))
			}
		} else {
			summary.Failed++
			summary.ByTLD[tld].Failed++
			summary.Failures = append(summary.Failures, result)
			if !*verbose {
				fmt.Printf("✗ %s\n", filepath.Base(file))
			}
		}
	}

	// Print summary
	printSummary(summary, *verbose)
}

func findTestFiles(dir, tldFilter, pattern string) ([]string, error) {
	var files []string

	err := filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}

		if info.IsDir() {
			return nil
		}

		// Skip .json and .pre files
		if strings.HasSuffix(path, ".json") || strings.HasSuffix(path, ".pre") {
			return nil
		}

		// Apply TLD filter
		if tldFilter != "" {
			if !strings.Contains(path, "."+tldFilter) {
				return nil
			}
		}

		// Apply pattern filter
		if pattern != "" {
			if !strings.Contains(filepath.Base(path), pattern) {
				return nil
			}
		}

		// Check if corresponding .json file exists
		jsonFile := path + ".json"
		if _, err := os.Stat(jsonFile); err == nil {
			files = append(files, path)
		}

		return nil
	})

	sort.Strings(files)
	return files, err
}

func runTest(file string, verbose bool) TestResult {
	result := TestResult{
		File:   file,
		Passed: true,
		Errors: []string{},
	}

	// Read raw WHOIS data
	raw, err := os.ReadFile(file)
	if err != nil {
		result.Passed = false
		result.Errors = append(result.Errors, fmt.Sprintf("Failed to read input file: %v", err))
		return result
	}

	// Parse to WhoisInfo
	lexer := whois.NewLexer(string(raw))
	actual := lexer.ParseToWhoisInfo()
	result.Actual = actual

	// Read expected output
	jsonFile := file + ".json"
	expectedJSON, err := os.ReadFile(jsonFile)
	if err != nil {
		result.Passed = false
		result.Errors = append(result.Errors, fmt.Sprintf("Failed to read expected JSON: %v", err))
		return result
	}

	var expected whois.WhoisInfo
	if err := json.Unmarshal(expectedJSON, &expected); err != nil {
		result.Passed = false
		result.Errors = append(result.Errors, fmt.Sprintf("Failed to parse expected JSON: %v", err))
		return result
	}
	result.Expected = &expected

	// Apply the canonical normalization (drop time fields and IDs the
	// fixture didn't specify) and then diff strictly. This is the SAME
	// comparison go test uses, so the two surfaces always agree.
	whois.CompareForTest(&expected, actual)
	if diff := cmp.Diff(&expected, actual); diff != "" {
		result.Passed = false
		// Render the diff as a single error string per file. The exact
		// shape doesn't matter — what matters is that pass/fail agrees
		// with go test ./...
		for _, line := range strings.Split(strings.TrimSpace(diff), "\n") {
			result.Errors = append(result.Errors, line)
		}
	}

	if verbose && !result.Passed {
		fmt.Printf("\n✗ %s\n", filepath.Base(file))
		for _, err := range result.Errors {
			fmt.Printf("  - %s\n", err)
		}
	}

	return result
}

func extractTLD(file string) string {
	base := filepath.Base(file)
	parts := strings.Split(base, "_")
	if len(parts) >= 2 {
		// Extract TLD from second part
		domainParts := strings.Split(parts[1], ".")
		if len(domainParts) >= 2 {
			return domainParts[len(domainParts)-1]
		}
	}
	return "unknown"
}

func printSummary(summary *Summary, verbose bool) {
	fmt.Printf("\n")
	fmt.Printf("=== WHOIS Parser Test Results ===\n")
	fmt.Printf("Total:  %d files\n", summary.Total)
	fmt.Printf("Passed: %d (%.1f%%)\n", summary.Passed, float64(summary.Passed)/float64(summary.Total)*100)
	fmt.Printf("Failed: %d (%.1f%%)\n", summary.Failed, float64(summary.Failed)/float64(summary.Total)*100)

	// Print TLD statistics
	if len(summary.ByTLD) > 0 {
		fmt.Printf("\n=== Results by TLD ===\n")

		// Sort TLDs by total count (descending)
		type tldStat struct {
			tld   string
			stats *TLDStats
		}
		tldStats := []tldStat{}
		for tld, stats := range summary.ByTLD {
			tldStats = append(tldStats, tldStat{tld, stats})
		}
		sort.Slice(tldStats, func(i, j int) bool {
			return tldStats[i].stats.Total > tldStats[j].stats.Total
		})

		for _, ts := range tldStats {
			passRate := float64(ts.stats.Passed) / float64(ts.stats.Total) * 100
			fmt.Printf(".%-12s  %3d/%3d  (%.1f%%)\n",
				ts.tld, ts.stats.Passed, ts.stats.Total, passRate)
		}
	}

	// Print sample failures
	if len(summary.Failures) > 0 && !verbose {
		fmt.Printf("\n=== Sample Failures (first 10) ===\n")
		count := len(summary.Failures)
		if count > 10 {
			count = 10
		}
		for i := 0; i < count; i++ {
			failure := summary.Failures[i]
			fmt.Printf("\n[%s]\n", filepath.Base(failure.File))
			for j, err := range failure.Errors {
				if j >= 5 {
					fmt.Printf("  ... and %d more errors\n", len(failure.Errors)-5)
					break
				}
				fmt.Printf("  - %s\n", err)
			}
		}
	}
}
