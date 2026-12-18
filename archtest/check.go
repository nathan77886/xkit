package archtest

import "testing"

// Check runs archtest.Run(cfg) and fails the test if any violation is reported.
func Check(t testing.TB, cfg Config) {
	t.Helper()
	violations, err := Run(cfg)
	if err != nil {
		t.Fatalf("archtest error: %v", err)
	}
	for _, v := range violations {
		t.Errorf("%s", v.String())
	}
}
