//go:build ignore

package main
import (
  "io"
  "net/http"
)
func handler(r *http.Request) {
  // ruleid: ruru-go-unbounded-body
  body, _ := io.ReadAll(r.Body)
  _ = body
}

package main
import (
  "io"
  "net/http"
)
func handler(req *http.Request) {
  // ruleid: ruru-go-unbounded-body
  body, _ := io.ReadAll(req.Body)
  _ = body
}

package main
import (
  "encoding/json"
  "net/http"
)
func handler(r *http.Request) {
  // ruleid: ruru-go-unbounded-body
  dec := json.NewDecoder(r.Body)
  _ = dec
}

package main
import (
  "encoding/json"
  "net/http"
)
func handler(req *http.Request) {
  // ruleid: ruru-go-unbounded-body
  dec := json.NewDecoder(req.Body)
  _ = dec
}

package main
import (
  "io"
  "net/http"
)
func handler(r *http.Request) {
  // ok: ruru-go-unbounded-body
  body, _ := io.ReadAll(http.MaxBytesReader(nil, r.Body, 1024))
  _ = body
}

package main
import (
  "encoding/json"
  "net/http"
)
func handler(r *http.Request) {
  // ok: ruru-go-unbounded-body
  dec := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 1024))
  _ = dec
}