package worker

import "testing"

// The harness table lacks these; without a local rate their scans record $0
// and never reach a cost cap.
func TestCostFromUsage_pricesModelsMissingFromHarness(t *testing.T) {
	const million = 1_000_000
	u := Usage{InputTokens: 2 * million, CacheReadTokens: million, OutputTokens: million}
	for model, want := range map[string]float64{
		"gpt-6.3-astra": 48.40,
		"gpt-6.2-astra": 48.40,
		"gpt-6.2-sol":   12.10,
		"gpt-6-cyber":   122.00,
	} {
		if got := CostFromUsage(model, u); got < want-0.001 || got > want+0.001 {
			t.Errorf("%s = %v, want %v", model, got, want)
		}
	}
}
