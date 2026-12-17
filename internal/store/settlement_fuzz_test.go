package store

import (
	"fmt"
	"strings"
	"testing"
)

func FuzzSettlementDeliveryIdentity(f *testing.F) {
	f.Add(0, "NO_TOOL_CALL", true, false, "", "none")
	f.Add(4, "USER_CANCELED", false, true, "failure", "path:21:42")
	f.Fuzz(func(t *testing.T, n int, reason string, idle, active bool, errText, key string) {
		a := DeterministicDeliveryKey(n, reason, idle, active, errText, key)
		if a != DeterministicDeliveryKey(n, reason, idle, active, errText, key) {
			t.Fatal("unstable delivery identity")
		}
		if n > 0 {
			if a != fmt.Sprintf("exec:%d", n) {
				t.Fatal("numbered replay identity changed")
			}
			return
		}
		if !strings.HasPrefix(a, "zero:") || len(a) != 69 || a == DeterministicDeliveryKey(n, reason, idle, active, errText, key+"next") || a == DeterministicDeliveryKey(n, reason, !idle, active, errText, key) {
			t.Fatal("distinct zero deliveries collided")
		}
	})
}
