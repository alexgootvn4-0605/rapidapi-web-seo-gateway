# DevIntel Web, DNS, SSL & SEO Gateway

Zero-dependency Cloudflare Workers REST API gateway exposing 5 high-demand web intelligence endpoints:

- `GET /v1/dns-whois-audit?domain=example.com`
- `GET /v1/ssl-subdomains?domain=example.com&limit=50`
- `GET /v1/meta-seo-extract?url=https://example.com`
- `GET /v1/tech-stack-detect?url=https://example.com`
- `GET /v1/ip-asn-intel?ip=1.1.1.1`

Includes constant-time authentication (`X-RapidAPI-Proxy-Secret` / `X-Zyla-Secret`), CORS `OPTIONS` 204, strict SSRF filtering, and a 512KB response cap.

## Test
```bash
npm test
```

## License
MIT
