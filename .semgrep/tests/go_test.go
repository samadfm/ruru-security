//go:build ignore

package main
import "net/http"
func main() {
  // ruleid: ruru-go-raw-http-client
  resp, _ := http.Get("https://example.com")
  _ = resp
}

package main
import "net/http"
func main() {
  // ruleid: ruru-go-raw-http-client
  resp, _ := http.DefaultClient.Get("https://example.com")
  _ = resp
}

package main
import "net/http"
func main() {
  // ruleid: ruru-go-raw-http-client
  client := &http.Client{}
  resp, _ := client.Get("https://example.com")
  _ = resp
}

package main
import "net/http"
func main() {
  // ruleid: ruru-go-raw-http-client
  client := http.Client{}
  resp, _ := client.Get("https://example.com")
  _ = resp
}

package main
import "net/http"
func main() {
  // ok: ruru-go-raw-http-client
  resp, _ := http.Post("https://example.com", "application/json", nil)
  _ = resp
}

package main
import "net/http"
func main() {
  // ok: ruru-go-raw-http-client
  req, _ := http.NewRequest("GET", "https://example.com", nil)
  client := &myClient{}
  resp, _ := client.Do(req)
  _ = resp
}

type myClient struct{}
func (c *myClient) Do(req *http.Request) (*http.Response, error) {
  return nil, nil
}