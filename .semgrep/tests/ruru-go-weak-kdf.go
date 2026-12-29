//go:build ignore

// ruleid: ruru-go-weak-kdf
package main
import "golang.org/x/crypto/argon2"
func main() {
  key := argon2.IDKey([]byte("password"), []byte("salt"), 3, 32768, 4, 32)
  _ = key
}

// ruleid: ruru-go-weak-kdf
package main
import "golang.org/x/crypto/argon2"
func main() {
  key := argon2.IDKey([]byte("password"), []byte("salt"), 2, 65536, 4, 32)
  _ = key
}

// ruleid: ruru-go-weak-kdf
package main
import "golang.org/x/crypto/argon2"
func main() {
  key := argon2.IDKey([]byte("password"), []byte("salt"), 2, 32768, 4, 32)
  _ = key
}

// ok: ruru-go-weak-kdf
package main
import "golang.org/x/crypto/argon2"
func main() {
  key := argon2.IDKey([]byte("password"), []byte("salt"), 3, 65536, 4, 32)
  _ = key
}

// ok: ruru-go-weak-kdf
package main
import "golang.org/x/crypto/argon2"
func main() {
  key := argon2.IDKey([]byte("password"), []byte("salt"), 4, 131072, 4, 32)
  _ = key
}

// ok: ruru-go-weak-kdf
package main
import "golang.org/x/crypto/argon2"
func TestSomething() {
  key := argon2.IDKey([]byte("password"), []byte("salt"), 2, 32768, 4, 32)
  _ = key
}