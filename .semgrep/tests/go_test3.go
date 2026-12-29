//go:build ignore

package internal
// ruleid: ruru-go-insecure-rand
import "math/rand"
func main() {
  _ = rand.Intn(10)
}

package main
// ruleid: ruru-go-insecure-rand
import "math/rand"
func main() {
  _ = rand.Intn(10)
}

package internal
// ruleid: ruru-go-insecure-rand
import "math/rand/v2"
func main() {
  _ = rand.IntN(10)
}

package internal
// ok: ruru-go-insecure-rand
import "crypto/rand"
func main() {
  b := make([]byte, 10)
  _, _ = rand.Read(b)
}