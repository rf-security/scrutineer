package main

import (
	"testing"

	"scrutineer/internal/config"
	"scrutineer/internal/queue"
)

func TestFlagsMerge_reservedConcurrency(t *testing.T) {
	ptr := func(n int) *int { return &n }
	for _, tt := range []struct {
		name string
		cfg  *int
		want int
	}{
		{"unset uses default", nil, queue.DefaultReservedConcurrency},
		{"explicit", ptr(5), 5},
		{"zero disables", ptr(0), 0},
		{"negative clamps to zero", ptr(-3), 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := &flags{set: map[string]bool{}}
			f.merge(&config.Config{ReservedConcurrency: tt.cfg})
			if f.reservedConcurrency != tt.want {
				t.Errorf("reservedConcurrency = %d, want %d", f.reservedConcurrency, tt.want)
			}
		})
	}
}
