//go:build ignore

package main
import "os/exec"
func main() {
  // ruleid: ruru-go-shell-exec
  cmd := exec.Command("cmd", "/c", "echo hello")
  _ = cmd
}

package main
import "os/exec"
func main() {
  // ruleid: ruru-go-shell-exec
  cmd := exec.Command("cmd", "/C", "echo hello")
  _ = cmd
}

package main
import "os/exec"
func main() {
  // ruleid: ruru-go-shell-exec
  cmd := exec.Command("powershell", "-Command", "Write-Host hello")
  _ = cmd
}

package main
import "os/exec"
func main() {
  // ruleid: ruru-go-shell-exec
  cmd := exec.Command("pwsh", "-c", "Write-Host hello")
  _ = cmd
}

package main
import "os/exec"
func main() {
  // ruleid: ruru-go-shell-exec
  cmd := exec.Command("sh", "-c", "echo hello")
  _ = cmd
}

package main
import "os/exec"
func main() {
  // ruleid: ruru-go-shell-exec
  cmd := exec.Command("bash", "-c", "echo hello")
  _ = cmd
}

package main
import (
  "context"
  "os/exec"
)
func main() {
  ctx := context.Background()
  // ruleid: ruru-go-shell-exec
  cmd := exec.CommandContext(ctx, "cmd", "/c", "echo hello")
  _ = cmd
}

package main
import "os/exec"
func main() {
  // ok: ruru-go-shell-exec
  cmd := exec.Command("echo", "hello")
  _ = cmd
}

package main
import (
  "context"
  "os/exec"
)
func main() {
  ctx := context.Background()
  // ok: ruru-go-shell-exec
  cmd := exec.CommandContext(ctx, "echo", "hello")
  _ = cmd
}