package whois

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
)

// idLenienceAuditList is the canonical list of fixtures that pass the test
// suite ONLY because CompareForTest drops Contact IDs the fixture didn't
// specify. See the audit comment in compare.go.
//
// If this list changes, either:
//
//   - the parser started extracting an ID for a new fixture (probably good,
//     but the fixture should be updated to list it explicitly)
//   - the parser STOPPED extracting an ID for a fixture on the list (probably
//     a regression — investigate before just removing the entry)
//
// In either case, run TestIDLenienceAudit, copy the actual list it prints,
// and update this slice. The point is that the lenience can no longer hide
// silent drift in either direction.
var idLenienceAuditList = []string{
	"br_espm.br",
	"br_unip.br",
	"cn_cn",
	"com_com",
	"google_google",
	"int_esa.int",
	"int_wto.int",
	"swiss_swiss",
}

func TestIDLenienceAudit(t *testing.T) {
	dir := "testdata/noterror"
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read dir: %v", err)
	}

	var actuallyMasked []string
	for _, e := range entries {
		if e.IsDir() || strings.HasSuffix(e.Name(), ".json") || strings.HasSuffix(e.Name(), ".pre") || e.Name() == "README.md" {
			continue
		}
		// Skip fixtures already in the known-failing skip list — they'd fail
		// regardless of ID lenience for unrelated reasons.
		if _, skip := knownFailing[e.Name()]; skip {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			continue
		}
		jb, err := os.ReadFile(filepath.Join(dir, e.Name()+".json"))
		if err != nil {
			continue
		}
		var exp WhoisInfo
		if json.Unmarshal(jb, &exp) != nil {
			continue
		}
		actual := NewLexer(string(raw)).ParseToWhoisInfo()

		// strict: don't apply ID lenience
		strictExp, strictActual := exp, *actual
		strictPasses := cmp.Diff(&strictExp, &strictActual) == ""

		// lenient: also clear IDs
		lenExp, lenActual := exp, *actual
		CompareForTest(&lenExp, &lenActual)
		lenientPasses := cmp.Diff(&lenExp, &lenActual) == ""

		if !strictPasses && lenientPasses {
			actuallyMasked = append(actuallyMasked, e.Name())
		}
	}

	sort.Strings(actuallyMasked)
	want := append([]string(nil), idLenienceAuditList...)
	sort.Strings(want)

	if diff := cmp.Diff(want, actuallyMasked); diff != "" {
		t.Errorf("ID-lenience masked set has drifted (-recorded +actual):\n%s\n\n"+
			"Update idLenienceAuditList in compare_test.go to match. Investigate any "+
			"new entries before accepting them — they may indicate the parser is "+
			"extracting IDs in cases the fixture intentionally omitted, OR a fixture "+
			"that you should fill in.",
			diff)
	}
}
