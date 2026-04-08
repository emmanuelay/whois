package whois

// CompareForTest is the canonical comparison routine used by both
// extractor_test.go (go test ./...) and cmd/testrunner. It mutates `actual`
// to drop fields that the expected fixture intentionally leaves empty
// (currently: contact IDs), so the two surfaces always agree on what counts
// as a passing test.
//
// IMPORTANT: this is the SINGLE source of truth for "did extraction match
// expectation". Any divergence here historically caused the unit test and
// testrunner to disagree on the pass rate.
//
// History note: this function used to also clear *DateInTime fields. Those
// fields no longer exist on Domain (the redundant string-and-time pair was
// collapsed into a single source string).
func CompareForTest(expected, actual *WhoisInfo) {
	if actual == nil || expected == nil {
		return
	}

	// Drop contact IDs the fixture didn't specify.
	//
	// AUDIT RESULT (task #10):
	//
	// 8 fixtures pass only because of this lenience — they have contact
	// sections where the parser extracts a real handle ID but the fixture
	// doesn't list one. These are fixture-incompleteness, not parser bugs:
	//
	//     br_espm.br        Registrant.ID  = "CLA75"
	//     br_unip.br        Registrant.ID  = "LBS2"
	//     cn_cn             Administrative.ID present
	//     com_com           Administrative.ID present
	//     google_google     Administrative.ID present
	//     int_esa.int       Administrative.ID present
	//     int_wto.int       Administrative.ID present
	//     swiss_swiss       Administrative.ID present
	//
	// The .dk "***N/A***" placeholder bug that USED to be in this list was
	// fixed in extractor.go via isPlaceholderValue.
	//
	// TestIDLenienceAuditList in compare_test.go pins the list above so any
	// drift (parser starts/stops producing IDs in cases not on the list) is
	// caught immediately rather than silently masked here.
	clearID := func(want, got *Contact) {
		if want != nil && got != nil && want.ID == "" {
			got.ID = ""
		}
	}
	clearID(expected.Registrant, actual.Registrant)
	clearID(expected.Administrative, actual.Administrative)
	clearID(expected.Technical, actual.Technical)
	clearID(expected.Billing, actual.Billing)
}
