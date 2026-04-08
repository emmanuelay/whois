package whois

import (
	"os"
	"testing"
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
