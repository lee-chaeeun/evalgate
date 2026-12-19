// Audit probe: run-token behaviour with hostile run IDs and boundary inputs.
// Part of the evalgate module so it may import internal packages; it changes
// no implementation code.
package main

import (
	"fmt"
	"time"

	"evalgate/internal/gate"
)

func main() {
	key := []byte("audit-key")
	now := time.Now()
	exp := now.Add(10 * time.Minute)
	fails := 0
	check := func(ok bool, what string) {
		s := "ok  "
		if !ok {
			s = "FAIL"
			fails++
		}
		fmt.Printf("[%s] %s\n", s, what)
	}

	t := gate.IssueToken(key, "S7-normal-offline", "abc123", exp)
	check(gate.CheckToken(key, t, "S7-normal-offline", now) == nil, "honest token accepted")
	check(gate.CheckToken(key, t, "S1-incident-DLv2", now) != nil, "token for one run rejected for another")
	check(gate.CheckToken(key, t, "S7-normal-offline", exp.Add(time.Second)) != nil, "expired token rejected")
	check(gate.CheckToken([]byte("other-key"), t, "S7-normal-offline", now) != nil, "token under the wrong key rejected")
	check(gate.CheckToken(key, t[:len(t)-1]+"0", "S7-normal-offline", now) != nil, "flipped MAC byte rejected")
	check(gate.CheckToken(key, "", "S7-normal-offline", now) != nil, "empty token rejected")

	// Hostile run IDs. run_id comes from the (attested but operator-written)
	// manifest, so the token format must not be confusable.
	for _, rid := range []string{"a|b", "a b", "a|b|c", "x|" + "deadbeef" + "|9999999999"} {
		tok := gate.IssueToken(key, rid, "abc123", exp)
		selfOK := gate.CheckToken(key, tok, rid, now) == nil
		crossOK := false
		for _, other := range []string{"a", "b", "a|b", "x"} {
			if other != rid && gate.CheckToken(key, tok, other, now) == nil {
				crossOK = true
			}
		}
		check(!crossOK, fmt.Sprintf("run id %q: no cross-run acceptance", rid))
		if !selfOK {
			fmt.Printf("[note] run id %q: its own token does not verify (availability defect, not a forgery)\n", rid)
		}
	}
	if fails > 0 {
		fmt.Println("TOKENPROBE FAILURES:", fails)
	} else {
		fmt.Println("tokenprobe: no forgery or confusion found; see notes for availability defects")
	}
}
