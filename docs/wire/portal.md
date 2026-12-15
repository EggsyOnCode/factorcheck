# Mock portal invoice status pages (provisional, lane L3a)

Spec: FR-SRC-06, FR-SRC-07, FR-ZK-01 to FR-ZK-05; decision D-s3-l3a-1 (PROVISIONAL). Producer: `services/mock-portal`.
Consumer (later): the config-driven portal adapter and the zkTLS prover (lane L3b), which prove and parse these pages.
All values are text; the portal applies no business rules and interprets nothing. HTTP/1.1, `Connection: close`,
`Content-Length` always set, bound to 127.0.0.1 only.

## Routes

| Method and path | Auth | Response |
| --- | --- | --- |
| `GET /api/invoices/{invoice_id}` | yes | 200 `application/json`, the JSON page |
| `GET /invoices/{invoice_id}` | yes | 200 `text/html; charset=utf-8`, the HTML page |
| `GET /health` | no | 200 `text/plain`, body `ok\n` |

Auth: `Authorization: Bearer <token>` or a `Cookie` header with a `session=<token>` pair (pairs separated by `; `).
Missing or wrong credentials: 401, body `{"error":"unauthorized"}`, no invoice data. Unknown invoice or path: 404,
body `{"error":"not_found"}`. A method other than GET on a known path: 405 with `Allow: GET`. A malformed request
line: 400. The token is never echoed in any body or header.

## JSON page

Compact (no whitespace), fixed key order, every value a JSON string, standard JSON escaping:

```
{"invoice_id":"INV-1001","status":"approved","amount":"1250.50","currency":"USD","customer_reference":"PO-77","due_date":"2026-04-04","remit_to":"ACME PAYMENTS LLC"}
```

JSONPath for the adapter field map: `$.invoice_id`, `$.status`, `$.amount`, `$.currency`, `$.customer_reference`,
`$.due_date`, `$.remit_to`. `status` is free text; the sample portal uses `pending`, `approved`, `paid`, `rejected`
(the adapter's status map decides what they mean, FR-SRC-07). `amount` is a decimal string with a point.

## HTML page

Exact layout (`\n` line ends, final newline); values are HTML-escaped (`&` `<` `>` `"` `'` become `&amp;` `&lt;`
`&gt;` `&quot;` `&#39;`):

```
<!doctype html>
<html>
<head><title>Invoice INV-1001</title></head>
<body>
<table id="invoice">
<tr><th>Invoice</th><td data-field="invoice_id">INV-1001</td></tr>
<tr><th>Status</th><td data-field="status">approved</td></tr>
<tr><th>Amount</th><td data-field="amount">1250.50</td></tr>
<tr><th>Currency</th><td data-field="currency">USD</td></tr>
<tr><th>Customer reference</th><td data-field="customer_reference">PO-77</td></tr>
<tr><th>Due date</th><td data-field="due_date">2026-04-04</td></tr>
<tr><th>Remit to</th><td data-field="remit_to">ACME PAYMENTS LLC</td></tr>
</table>
</body>
</html>
```

## TLS

Plain HTTP when no TLS material is configured. With TLS (rustls, `ring` provider) the portal accepts exactly the
configured versions: TLS 1.2 only, TLS 1.3 only, or both. Certificates come from `make certs` (`target/certs`,
git-ignored): `ca.pem`, `server.pem`, `server.key`; the server certificate is valid for `localhost`,
`portal-a.test`, `portal-b.test`, `cxml.test`. A client reaches 127.0.0.1 and presents one of those names as SNI and
certificate name; nothing edits /etc/hosts.
