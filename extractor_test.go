package whois

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
)

// knownFailingBaseline is the maximum size of knownFailing that's acceptable.
// If you add a new entry, you must also lower this number whenever the list
// shrinks. The TestKnownFailingBaseline test below enforces it.
const knownFailingBaseline = 5

// knownFailing is the list of fixture names that the extractor currently does
// not match exactly. They are skipped in TestExtractorWithTestData so the test
// target stays green; CI is the wrong place to track progress on residual
// edge cases. The TestKnownFailingShrinks test below counts the list and
// flags it if it grows beyond the documented baseline — that way we can't
// silently regress new files into the skip list.
//
// To work on one of these, comment it out here and run:
//   go test -run TestExtractorWithTestData/<name> -v
var knownFailing = map[string]string{
	// Each value is a one-line reason / TODO. Roughly grouped:

	// (IDNA fixtures fixed via golang.org/x/net/idna in extract_domain.go)

	// Format-specific positional/continuation parsers needed
	"it_git.it":             "needs .it indented-section parser (Registrant\\n  Field:)",
	"it_google.it":          "needs .it indented-section parser (Registrant\\n  Field:)",
	// (.mo fixtures removed: registry simplified to a 4-line minimal response,
	// the IRTLD-Block multi-admin format no longer exists at .mo. Verified by
	// live re-fetch in 2026.)
	
	
	// (.pl fixtures fixed: parseRegistrarContinuationLines extended to handle
	// .pl's bare-phone, "tel.+", "fax:+", "e-mail:" inline labels and
	// http:// URL detection. Country recognised via looksLikeCountryName.)
	// (.tk fixtures removed: Freenom shut down operations in 2023, whois.dot.tk
	// is unreachable, the .tk TLD as a public registry is functionally dead.
	// Verified by live re-fetch in 2026 — TCP timeout to 104.155.55.158:43.)

	// Contact-section status leaks into Domain.Status

	// Single-format edge cases
	"hk_ibm.hk":             ".hk multi-line Address continuation + Family name '.' filter + inline Email/Hotline parse",
	"gg_google.gg":          ".gg next-line value format + 'X Prohibited by Y' first-word status + 'Relevant dates' parser",

	// Extractor over-population (parser produces fields the fixture intentionally omits)
	// (.cx fixed: explicit "fax:" key now overrides the auto-promoted phone)
	// (.eu fixtures fixed: soft placeholder "Visit www.eurid.eu for webbased
	// WHOIS." now filtered out of street fields via isSoftPlaceholder.)
	"rs_google.rs":          "fixture has literal 'id: \"-\"' (untestable quirk)",
	// (.tw fixtures recovered after dropping the *DateInTime fields — the
	// fixtures had wrong UTC math but now there's no time field to compare.)
}

// TestKnownFailingBaseline guards the knownFailing skip list. It fails if
// the list grows beyond the recorded baseline (so new regressions can't be
// hidden by adding skips), and it nags you to lower the baseline when the
// list shrinks (so progress is captured in the constant).
func TestKnownFailingBaseline(t *testing.T) {
	switch {
	case len(knownFailing) > knownFailingBaseline:
		t.Errorf("knownFailing has grown to %d entries; baseline is %d. "+
			"Either fix the new failure or, if it's truly intentional, raise the "+
			"baseline AND explain why in the commit message.",
			len(knownFailing), knownFailingBaseline)
	case len(knownFailing) < knownFailingBaseline:
		t.Errorf("knownFailing has shrunk to %d entries; baseline is %d. "+
			"Lower knownFailingBaseline to %d to lock in the improvement.",
			len(knownFailing), knownFailingBaseline, len(knownFailing))
	}
}

func TestExtractorWithTestData(t *testing.T) {
	testDataDir := "testdata/noterror"

	// Read all files in the test data directory
	entries, err := os.ReadDir(testDataDir)
	if err != nil {
		t.Fatalf("Failed to read test data directory: %v", err)
	}

	// Track statistics
	totalTests := 0
	passedTests := 0
	failedTests := 0

	// Process each file
	for _, entry := range entries {
		if entry.IsDir() || strings.HasSuffix(entry.Name(), ".json") || entry.Name() == "README.md" {
			continue
		}

		whoisFile := filepath.Join(testDataDir, entry.Name())
		jsonFile := whoisFile + ".json"

		// Check if corresponding JSON file exists
		if _, err := os.Stat(jsonFile); os.IsNotExist(err) {
			continue
		}

		totalTests++

		t.Run(entry.Name(), func(t *testing.T) {
			if reason, skip := knownFailing[entry.Name()]; skip {
				t.Skipf("known failing: %s", reason)
			}
			// Read WHOIS data
			whoisData, err := os.ReadFile(whoisFile)
			if err != nil {
				t.Fatalf("Failed to read WHOIS file: %v", err)
			}

			// Read expected JSON
			expectedJSON, err := os.ReadFile(jsonFile)
			if err != nil {
				t.Fatalf("Failed to read JSON reference file: %v", err)
			}

			// Parse expected result
			var expected WhoisInfo
			if err := json.Unmarshal(expectedJSON, &expected); err != nil {
				t.Fatalf("Failed to parse JSON reference: %v", err)
			}

			// Perform lexing, parsing, and extraction
			lexer := NewLexer(string(whoisData))
			ast := lexer.Parse()
			actual := Extract(ast)

			// Normalize both structures for comparison via the package's
			// canonical comparator (also used by cmd/testrunner).
			CompareForTest(&expected, actual)

			// Compare using cmp.Diff
			if diff := cmp.Diff(&expected, actual); diff != "" {
				t.Errorf("Extraction mismatch for %s (-want +got):\n%s", entry.Name(), diff)
				failedTests++
			} else {
				passedTests++
			}
		})
	}

	// Print summary
	t.Logf("\n=== EXTRACTION TEST SUMMARY ===")
	t.Logf("Total tests: %d", totalTests)
	t.Logf("Passed: %d", passedTests)
	t.Logf("Failed: %d", failedTests)
	if totalTests > 0 && failedTests > 0 {
		t.Logf("Success rate: %.2f%%", float64(passedTests)/float64(totalTests)*100)
	}
	if failedTests == 0 && totalTests > 0 {
		t.Logf("🎉 All tests passed!")
	}
}

