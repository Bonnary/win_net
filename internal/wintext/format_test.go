package wintext

import (
	"testing"
	"time"
)

func TestTracertRTT(t *testing.T) {
	cases := map[time.Duration]string{
		0:                      "<1 ms",
		999 * time.Microsecond: "<1 ms",
		time.Millisecond:       "1 ms",
		44 * time.Millisecond:  "44 ms",
		287 * time.Millisecond: "287 ms",
	}
	for d, want := range cases {
		if got := TracertRTT(d); got != want {
			t.Errorf("TracertRTT(%v) = %q, want %q", d, got, want)
		}
	}
}

func TestPingRTT(t *testing.T) {
	cases := map[time.Duration]string{
		0:                      "<1ms",
		999 * time.Microsecond: "<1ms",
		time.Millisecond:       "1ms",
		44 * time.Millisecond:  "44ms",
	}
	for d, want := range cases {
		if got := PingRTT(d); got != want {
			t.Errorf("PingRTT(%v) = %q, want %q", d, got, want)
		}
	}
}

func TestTimeoutField(t *testing.T) {
	if len(TimeoutField) != 9 {
		t.Fatalf("len = %d", len(TimeoutField))
	}
	if TimeoutField[5] != '*' {
		t.Fatalf("star at %d", TimeoutField[5])
	}
}
