package worker

import (
	"strings"

	"github.com/alpha-omega-security/harness"
)

const (
	modelDaybreakBlueID = "gpt-daybreak-blue-latest"
	modelGPT56SolID     = "gpt-5.6-sol"
	modelGPT6AstraID    = "gpt-6-astra"
	modelGPT6SolID      = "gpt-6-sol"
	modelGPT6LunaID     = "gpt-6-luna"
	modelGPT52ID        = "gpt-5.2"
	perMillionTokens    = 1e6

	// Standard base list prices in USD per million tokens.
	gpt52InputPrice       = 1.75
	gpt52OutputPrice      = 14.00
	gpt52CachedInputPrice = 0.175
)

// Standard short-context (<=272K input tokens) list prices per 1M tokens from
// developers.openai.com/api/docs/pricing; cache write is the 30-minute rate.
// Long-context requests bill higher, so these are a floor for huge prompts.
// gpt-6-cyber is the Daybreak trusted-access list price, which may not match
// what the program actually bills.
const (
	modelGPT63AstraID = "gpt-6.3-astra"
	modelGPT62AstraID = "gpt-6.2-astra"
	modelGPT62SolID   = "gpt-6.2-sol"
	modelGPT6CyberID  = "gpt-6-cyber"

	gpt62AstraInputPrice       = 8.00
	gpt62AstraOutputPrice      = 40.00
	gpt62AstraCachedInputPrice = 0.40
	gpt62AstraCacheWritePrice  = 10.00

	gpt62SolInputPrice       = 2.00
	gpt62SolOutputPrice      = 10.00
	gpt62SolCachedInputPrice = 0.10
	gpt62SolCacheWritePrice  = 2.50

	gpt6CyberInputPrice       = 20.00
	gpt6CyberOutputPrice      = 100.00
	gpt6CyberCachedInputPrice = 2.00
	gpt6CyberCacheWritePrice  = 25.00
)

// modelPrice is one model's standard base list price in USD per million tokens.
type modelPrice struct{ in, cachedIn, cacheWrite, out float64 }

// localPricing covers models the harness table lacks. Configured scans can
// still run gpt-5.2, which the harness no longer prices. A model in neither
// table costs $0, which also disables its cost caps.
var localPricing = map[string]modelPrice{
	// gpt-5.2 has no cache write price, so cache writes bill at the input rate.
	modelGPT52ID: {gpt52InputPrice, gpt52CachedInputPrice, gpt52InputPrice, gpt52OutputPrice},

	modelGPT63AstraID: {gpt62AstraInputPrice, gpt62AstraCachedInputPrice, gpt62AstraCacheWritePrice, gpt62AstraOutputPrice},
	modelGPT62AstraID: {gpt62AstraInputPrice, gpt62AstraCachedInputPrice, gpt62AstraCacheWritePrice, gpt62AstraOutputPrice},
	modelGPT62SolID:   {gpt62SolInputPrice, gpt62SolCachedInputPrice, gpt62SolCacheWritePrice, gpt62SolOutputPrice},
	modelGPT6CyberID:  {gpt6CyberInputPrice, gpt6CyberCachedInputPrice, gpt6CyberCacheWritePrice, gpt6CyberOutputPrice},
}

// CostFromUsage computes the dollar cost of one result event's token usage
// against the given model's list price. Harness owns the shared pricing table;
// localPricing fills its gaps.
func CostFromUsage(model string, u Usage) float64 {
	price, ok := localPricing[normalizePricingModelID(model)]
	if !ok {
		return harness.CostFromUsage(model, u)
	}

	uncached := u.InputTokens - u.CacheReadTokens - u.CacheWriteTokens
	if uncached < 0 {
		uncached = 0
	}
	return (float64(uncached)*price.in +
		float64(u.CacheReadTokens)*price.cachedIn +
		float64(u.CacheWriteTokens)*price.cacheWrite +
		float64(u.OutputTokens)*price.out) / perMillionTokens
}

func normalizePricingModelID(id string) string {
	if slash := strings.LastIndexByte(id, '/'); slash >= 0 {
		id = id[slash+1:]
	}
	if bracket := strings.IndexByte(id, '['); bracket > 0 {
		id = id[:bracket]
	}
	return id
}
