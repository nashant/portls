# PorTLS

A portal where your devices enrol for mutual TLS behind Traefik. A device opens
the page, signs in, names itself and downloads a client certificate. PorTLS adds
that certificate to the bundle Traefik trusts. Revoking a device removes its
certificate from the bundle.

## How it works

- **One self-signed certificate per device, no CA:** Go's TLS accepts a client
  certificate that is itself in the trusted pool, so each device is trusted on
  its own and can be revoked on its own. Traefik has no CRL or OCSP check for
  client certificates, so a CA could not do that. `handshake_test.go` checks
  this against `crypto/tls`.
- **The bundle is the only state:** one Kubernetes Secret, which a Traefik
  `TLSOption` names under `clientAuth.secretNames`. The device name and the
  person who enrolled it are in each certificate.
- **The private key is not kept:** it is made in the pod, sent once inside the
  PKCS#12 download and dropped. Keys are P-384.
- **Subjects are random IDs:** a TLS server sends the subject of every trusted
  certificate to any client that connects. The name and owner are in the subject
  alternative names, which only the device sends.

## What it needs

- **A forward-auth proxy in front:** PorTLS does no login of its own. It refuses
  any request without exactly one `X-Auth-Request-Email` header, so the ingress
  must set that header (oauth2-proxy does) and strip it from client requests.
- **A private route:** whoever can use the page can give a device standing
  access, so expose it only where you would hand out that access.
- **The Secret, made beforehand:** PorTLS needs `get` and `update` on it and
  nothing else. It cannot create Secrets.
- **A bundle that is never empty:** Traefik rejects a `TLSOption` whose bundle is
  empty. Create the Secret with a placeholder certificate that can authenticate
  nobody, such as one that has expired. PorTLS keeps certificates it did not
  issue and refuses to remove the last one.

## Configuration

| Variable | Required | Meaning |
|---|---|---|
| `BUNDLE_NAMESPACE` | yes | Namespace of the bundle Secret |
| `BUNDLE_SECRET` | yes | Name of the bundle Secret; the bundle is its `ca.crt` key |
| `ORIGIN` | yes | The page's own origin, such as `https://portls.example.com`; POSTs from any other origin are refused |
| `CERT_DAYS` | no | Certificate lifetime in days; default 730 |
| `MAX_DEVICES` | no | Most devices enrolled at once; default 50 |
| `LISTEN_ADDR` | no | Address to listen on; default `:8080` |

It reads the pod's service account to reach the Kubernetes API, and runs as
user 65532. `/healthz` answers without a login.

## The download

The file is PKCS#12. **Modern** is AES-256 with SHA-256, which OpenSSL 1.1.1 and
later can read. **Legacy** is triple DES with SHA-1, for importers that reject
the newer encryption. The file password is 8 to 128 printable ASCII characters,
because importers disagree on how to encode anything else.

## Turning mutual TLS on

Name the bundle in the `TLSOption` of the hosts to protect:

    clientAuth:
      secretNames: [client-certs]
      clientAuthType: VerifyClientCertIfGiven

With `VerifyClientCertIfGiven` a device without a certificate still gets in, so
it is safe to run while devices enrol. `RequireAndVerifyClientCert` shuts out
every device without one.

## Revoking

Revoke on the page. Traefik reloads the bundle and refuses new connections from
that certificate. A connection that is already open stays open until it closes.

## Develop

    go test -race ./...
    golangci-lint run ./...
    go test . -run '^$' -fuzz '^FuzzParseBundle$' -fuzztime 30s

A push to `main` publishes `ghcr.io/nashant/portls:sha-<commit>`. A tag `vX.Y.Z`
publishes `ghcr.io/nashant/portls:X.Y.Z`.
