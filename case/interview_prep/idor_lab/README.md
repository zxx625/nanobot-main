# Local IDOR Lab

This is a tiny intentionally vulnerable local web app for interview practice.

It demonstrates `IDOR`:

- `Insecure Direct Object Reference`
- The server returns an object only because the client requested its ID.
- The server does **not** properly verify whether the current user owns that object.

## What You Will Practice

1. Visit a page as `alice`
2. See a request that loads Alice's order
3. Change the order ID from Alice's order to Bob's order
4. Observe that the vulnerable endpoint still returns Bob's data
5. Compare it with the safe endpoint, which correctly returns `403`

## Run

From the repo root:

```powershell
& 'F:\miniconda\python.exe' case\interview_prep\idor_lab\server.py
```

Then open:

```text
http://127.0.0.1:8008
```

## Demo Accounts

- `alice`
- `bob`

The app does not require a password because it is only a training lab.

## Suggested Demo Flow

1. Open `http://127.0.0.1:8008/login?user=alice`
2. Click "Alice dashboard"
3. Open browser DevTools `Network`
4. Reload the page and watch this request:

```text
GET /api/orders/1001
```

5. Change the request path to:

```text
/api/orders/1002
```

6. Notice that the vulnerable endpoint returns Bob's order even though you are logged in as Alice
7. Try the safe endpoint:

```text
/api/safe/orders/1002
```

8. Observe the `403 Forbidden`

## What To Say In The Interview

Root cause:

- The server uses the object ID from the request, but does not enforce object-level authorization.

Impact:

- A user may read or modify another user's data by changing a predictable identifier.

Fix:

- On every request, the server must verify that the requested object belongs to the authenticated user or that the user has the required role.
- Never trust the client-side object ID by itself.

## Optional Burp/ZAP Use

If you have Burp or ZAP:

1. Proxy your browser through it
2. Visit the lab as `alice`
3. Intercept `GET /api/orders/1001`
4. Change it to `GET /api/orders/1002`
5. Forward the request and inspect the response

## Optional Wireshark Use

If you want to use Wireshark, filter on:

```text
tcp.port == 8008
```

This is only to observe the HTTP traffic. For actually changing requests, Burp/ZAP or the browser is easier.
