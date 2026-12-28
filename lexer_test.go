package whois

import (
	"os"
	"testing"

	"github.com/google/go-cmp/cmp"
)

func TestLexer(t *testing.T) {
	raw, err := os.ReadFile("testdata/noterror/com_google.com")
	if err != nil {
		t.Fatalf("Failed to read test file: %v", err)
	}

	lexer := NewLexer(string(raw))
	ast := lexer.Parse()

	if ast == nil {
		t.Fatal("AST is nil")
	}

	if len(ast.Nodes) == 0 {
		t.Fatal("AST has no nodes")
	}

	// All nodes are key-value pairs now
	nodeCount := len(ast.Nodes)
	t.Logf("Total key-value nodes: %d", nodeCount)

	if nodeCount == 0 {
		t.Error("Expected some nodes")
	}

	// Verify we captured the domain name
	foundDomain := false
	for _, node := range ast.Nodes {
		if node.Key == "Domain Name" && node.Value == "google.com" {
			foundDomain = true
			break
		}
	}

	if !foundDomain {
		t.Error("Did not find domain name in nodes")
	}
}

func TestLexerBracketFormat(t *testing.T) {
	raw, err := os.ReadFile("testdata/noterror/jp_google.jp")
	if err != nil {
		t.Fatalf("Failed to read test file: %v", err)
	}

	lexer := NewLexer(string(raw))
	ast := lexer.Parse()

	// Look for bracketed nodes like [Domain Name]
	foundBracketedNode := false
	for _, node := range ast.Nodes {
		if node.Key == "Domain Name" {
			foundBracketedNode = true
			t.Logf("Found bracketed node: [%s] = %s", node.Key, node.Value)
			break
		}
	}

	if !foundBracketedNode {
		t.Error("Did not find bracketed nodes in JP format")
	}
}

// TestParserPreservesUnclassifiedNodes guards the change in addNode that
// stopped silently dropping nodes whose key didn't match any field map.
// The AST should now contain a node for "Unrecognized Field: foo" with an
// empty FieldCategory, proving that future debugging can inspect the raw
// parser output even when classification fails.
func TestParserPreservesUnclassifiedNodes(t *testing.T) {
	input := "Domain Name: example.com\nUnrecognized Field: foo\n"
	ast := NewLexer(input).Parse()

	var sawDomain, sawUnknown bool
	for _, n := range ast.Nodes {
		if n.Key == "Domain Name" && n.FieldCategory == CategoryDomain {
			sawDomain = true
		}
		if n.Key == "Unrecognized Field" && n.FieldCategory == "" && n.Value == "foo" {
			sawUnknown = true
		}
	}
	if !sawDomain {
		t.Error("expected classified Domain Name node, missing")
	}
	if !sawUnknown {
		t.Error("expected unclassified 'Unrecognized Field' node to be retained " +
			"(addNode should not silently drop on empty category)")
	}
}

func TestLexerSkipDetection(t *testing.T) {
	tests := []struct {
		input    string
		expected bool
	}{
		// Legal text (realistic examples with multiple indicators)
		{"By submitting a WHOIS query, you agree to abide by the following terms of use", true},
		{"The data is provided for information purposes only, and to assist persons in obtaining information", true},
		{"Use of this data for any purpose prohibited by law is strictly forbidden", true},

		// Section headers
		{"Domain Information", true},
		{"Contact Information", true},

		// Valid data - should NOT skip
		{"Domain Name: google.com", false},
		{"Registrar: MarkMonitor", false},
		{"Normal text", false},
	}

	for _, test := range tests {
		result := shouldSkipLegalText(test.input) || shouldSkipSectionHeader(test.input)
		if result != test.expected {
			t.Errorf("shouldSkip(%q) = %v, want %v", test.input, result, test.expected)
		}
	}
}

func TestTokenize(t *testing.T) {
	type tok struct {
		Type   string
		Lexeme string
		Line   int
		Column int
	}
	cases := []struct {
		name string
		in   string
		want []tok
	}{
		{"key and value", "Name: Café\n", []tok{
			{"TEXT", "Name", 1, 1}, {"COLON", ":", 1, 5}, {"TEXT", "Café", 1, 7}, {"NEWLINE", "\n", 1, 11}, {"EOF", "", 2, 1}}},
		{"brackets", "[Key] v", []tok{
			{"BRACKET_OPEN", "[", 1, 1}, {"TEXT", "Key", 1, 2}, {"BRACKET_CLOSE", "]", 1, 5}, {"TEXT", "v", 1, 7}, {"EOF", "", 1, 8}}},
		{"tab", "a\tb", []tok{
			{"TEXT", "a", 1, 1}, {"TAB", "\t", 1, 2}, {"TEXT", "b", 1, 3}, {"EOF", "", 1, 4}}},
		{"url keeps its colon", "u: https://a.b/c", []tok{
			{"TEXT", "u", 1, 1}, {"COLON", ":", 1, 2}, {"URL", "https://a.b/c", 1, 4}, {"EOF", "", 1, 17}}},
		{"blank line breaks the section", "a\n \nb", []tok{
			{"TEXT", "a", 1, 1}, {"SECTION_BREAK", "", 1, 2}, {"TEXT", "b", 3, 1}, {"EOF", "", 3, 2}}},
		{"crlf", "a\r\nb\r\n", []tok{
			{"TEXT", "a", 1, 1}, {"NEWLINE", "\n", 1, 2}, {"TEXT", "b", 2, 1}, {"NEWLINE", "\n", 2, 2}, {"EOF", "", 3, 1}}},
		{"byte order mark", "\uFEFFa", []tok{{"TEXT", "a", 1, 1}, {"EOF", "", 1, 2}}},
		{"comment lines", "% x\n  # y\n", []tok{{"SECTION_BREAK", "", 1, 4}, {"EOF", "", 3, 1}}},
		{"comment marker in a value", "s: #5 Main", []tok{
			{"TEXT", "s", 1, 1}, {"COLON", ":", 1, 2}, {"TEXT", "#5 Main", 1, 4}, {"EOF", "", 1, 11}}},
		{"dashes are a blank value", "s: ---", []tok{{"TEXT", "s", 1, 1}, {"COLON", ":", 1, 2}, {"EOF", "", 1, 7}}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var got []tok
			for _, k := range NewLexer(c.in).Tokenize() {
				got = append(got, tok{tokenTypeName(k.Type), k.Lexeme, k.Line, k.Column})
			}
			if diff := cmp.Diff(c.want, got); diff != "" {
				t.Errorf("mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

// A value that starts with a comment marker must survive to the result.
func TestCommentMarkersInValues(t *testing.T) {
	for _, street := range []string{"#5 Main St", "; Suite 4", "// Dock 9", "% owner", ">>> rear", "-- 12 Elm St", "5 Main St #5"} {
		info := Extract(NewLexer("\uFEFFDomain Name: example.com\r\nRegistrant Name: Jo\r\nRegistrant Street: " + street + "\r\n").Parse())
		if info.Domain == nil || info.Domain.Domain != "example.com" {
			t.Errorf("%q: domain = %+v", street, info.Domain)
		}
		if info.Registrant == nil || info.Registrant.Street != street {
			t.Errorf("%q: registrant = %+v", street, info.Registrant)
		}
	}
}

func FuzzParse(f *testing.F) {
	for _, s := range []string{
		"Domain Name: a.com\r\nRegistrar: x\r\n", "a. [Domain Name] A.JP\n", "Name servers\n\tns1.a.b\t1.2.3.4\n",
		"% Registrant:\nname: #1\n\n>>> end <<<", "Registrant:\n\n  No.1, x\n  a@b.c\n", "h://\n--",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		NewLexer(s).ParseToWhoisInfo()
		Extract(NewLexer(s).Parse()) // also when classification would skip it
	})
}
