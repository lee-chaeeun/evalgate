// Second-audit probe: does the first audit's Python re-encoding of leaf bytes
// match Go for every possible content, or only for the benign charset this run
// happens to use? Go's json.Marshal HTML-escapes < > &; Python's json.dumps does
// not. A leaf containing one of those bytes would make the independent verifier
// disagree with the implementation (a false alarm, or masked real alarm).
package main

import (
	"fmt"

	"evalgate/internal/tlog"
)

func main() {
	l := tlog.Leaf{Seq: 0, Type: "a<b&c>d", RunID: "r", Time: "t", Commitment: "c"}
	fmt.Printf("go-leaf-bytes: %s\n", tlog.LeafBytes(l))
}
