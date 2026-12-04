# External TLS check

The [public page](https://mahdihedhli.github.io/PQC-Scanner/) is served by GitHub Pages from `docs/`. The Go function in this directory runs separately on Vercel. The local workbench remains available for private inventory.

The browser generates a temporary P-256 key pair. The operator publishes the public key at the fixed verification URL. The private key stays in the tab. The request signature covers the hostname, proof path, expiration, and site origin. The backend checks the signature before resolving the hostname, requires public DNS answers, and pins one address for a single verified HTTPS GET on port 443. The same connection supplies the TLS evidence if the file matches. Redirects are returned as proof failures and are never followed.

The function limits request bodies, response headers, proof size, connection time, and per-process scan rates. It stores no results. Rate controls at the hosting edge can further limit traffic across instances. The check reports the negotiation made by this client at the reached edge. It separates key establishment, the certificate’s public key, and the certificate issuer’s signature.

Run the backend tests with Go 1.26.2 or later.

```sh
cd external
go test -race ./...
```
