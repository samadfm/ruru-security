# Reverse Proxy Setup (Agent TCP Passthrough and Optional Public Console)

Ruru has 2 very different TLS models:

1. **Agent port (`8443`):** Uses mutual TLS 1.3 pinned directly to your Ruru installation CA. Any proxy in front of `8443` **must use raw TCP passthrough** (no TLS termination).
2. **Console port (`9443`):** Standard HTTPS for browsers. Keep it on LAN/VPN by default. If you choose to publish it on the internet behind a reverse proxy, configure `RURU_TRUSTED_PROXIES` with the exact proxy loopback or LAN IP/CIDR.

> **Do not use HTTP/HTTPS-terminating proxies for port 8443.**
> Cloudflare orange-cloud proxy, Azure Application Gateway (HTTP mode), and standard nginx `http {}` blocks terminate TLS with their own certificate and will break agent connections.

---

## 1. Agent port (8443 or 443): TCP passthrough only

### Option A: nginx `stream` module

Place this at the top level of `/etc/nginx/nginx.conf` (outside `http {}`):

```nginx
stream {
    upstream ruru_agents {
        server 127.0.0.1:8443;
    }

    server {
        listen 8443;
        listen [::]:8443;
        proxy_pass ruru_agents;
        proxy_connect_timeout 5s;
        proxy_timeout 120s;
    }
}
```

### Option B: HAProxy (`mode tcp`)

```haproxy
frontend ruru_agent_in
    bind *:8443
    mode tcp
    default_backend ruru_agent_backend

backend ruru_agent_backend
    mode tcp
    server ruru1 127.0.0.1:8443
```

### Option C: Caddy (`layer4` note)

Standard Caddy binaries only ship with HTTP/HTTPS handlers and terminate TLS. To pass raw TCP through Caddy for port `8443`, you must build Caddy with the `github.com/mholt/caddy-l4` module using `xcaddy`. If you do not want a custom Caddy build, use nginx `stream` or HAProxy `mode tcp` for `8443` and use standard Caddy only for the Console below.

---

## 2. Optional: Public Console HTTPS with Caddy (6-line Caddyfile)

Only set this up if you want admins to reach the Console from the internet without a VPN.

1. Point a DNS record (for example `console.example.com`) to your server.
2. Create `/etc/caddy/Caddyfile`:

```caddyfile
console.example.com {
    reverse_proxy https://127.0.0.1:9443 {
        transport http {
            tls_trusted_ca_certs /var/lib/ruru/ruru-console-ca.crt
        }
    }
}
```

3. Set `RURU_TRUSTED_PROXIES` on `ruru-server` to the exact proxy IP so rate limiting and audit logs see real client IPs:

```bash
RURU_TRUSTED_PROXIES=127.0.0.1/32
```

> **Security rule:** Ruru Server refuses wide public proxy ranges such as `0.0.0.0/0` or `::/0` at startup. Always list only the exact loopback or private IP/CIDR of your reverse proxy.

## Direct port forward is better

Behind a TCP proxy every agent appears to come from the proxy address, so per address limits such as the installer code limit apply to all agents together. Forward the agent port directly when you can.
