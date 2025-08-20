go-csrf
===

A minimal Go web app demonstrating cookie-based JWT auth with refresh tokens and a CSRF protection flow. It serves three pages: register, login, and a restricted area protected by both JWT cookies and a CSRF secret.

Prerequisites
-------------
- Go 1.20+
- OpenSSL (to generate RSA keys)

Project layout
--------------
```
go-csrf/
  main.go
  server/
    server.go
    middleware/
      middleware.go
      myJwt/
        myJwt.go
    templates/
      static/
        login.html
        register.html
        restricted.html
      templates.go
  db/
    db.go
    models/
      models.go
  randomstring/
    randomstrings.go
  keys/
    (place your RSA keys here)
```

Quick start
-----------
1) Install dependencies
```
go mod download
```

2) Generate RSA keys
- The app expects keys at `keys/private.pem` and `keys/public.pem`.
```
mkdir keys
openssl genrsa -out keys/private.pem 2048
openssl rsa -in keys/private.pem -pubout -out keys/public.pem
```
- If you already have keys with different names (e.g., `keys/app.rsa.pub`), either rename them or update these constants in `server/middleware/myJwt/myJwt.go`:
```go
const (
    privKeyPath = "keys/private.pem" // ### CHANGE THIS ####
    pubKeyPath  = "keys/public.pem"  // ### CHANGE THIS ####
)
```

3) Optional: Change host/port
- Defaults are set in `main.go`:
```go
var (
    host = "localhost" // ### CHANGE THIS ####
    port = "8080"      // ### CHANGE THIS ####
)
```

4) Run the server
```
go run .
```
- You should see: `Starting server on localhost:8080`

5) Open the app
- Login page: `http://localhost:8080/login`
- Register page: `http://localhost:8080/register`

How it works
------------
- JWTs
  - On login/register success, the server sets two HttpOnly cookies: `AuthToken` (short-lived) and `RefreshToken` (long-lived).
  - Tokens are RSA-signed (RS256). The refresh token ID is tracked server-side to allow revocation and rotation.
- CSRF
  - The server also returns a CSRF secret in the `X-CSRF-Token` response header on successful auth.
  - The frontend reads that header and immediately performs a POST to `/restricted` including the same value as `X-CSRF-Token` (form field or header).
  - The middleware validates: cookies present, tokens valid/refreshable, and CSRF secret matches what’s embedded in the token claims.

Endpoints
---------
- GET `/login`: Render login page.
- POST `/login`: Expects `username`, `password` (client-side SHA256 in the demo). On success, sets cookies and returns `X-CSRF-Token` header.
- GET `/register`: Render register page.
- POST `/register`: Creates a user, sets cookies, returns `X-CSRF-Token` header.
- POST `/restricted`: Requires valid cookies and `X-CSRF-Token` (form value or header). Renders restricted page.
- POST `/logout`: Requires valid cookies and CSRF. Clears tokens and redirects to `/login`.
- POST `/deleteUser`: Requires valid cookies and CSRF. Deletes the current user and redirects to `/login`.

Frontend templates
------------------
- `login.html` and `register.html` submit a hidden form via jQuery after receiving `X-CSRF-Token` so the server can render `/restricted`.
- To display optional alerts from the server safely, use Go template conditionals and quote the message correctly. In `login.html` and `register.html`, inside the `<script>` tag:
```html
{{ if .BAlertUser }}alert({{ printf "%q" .AlertMsg }});{{ end }} <!-- ### CHANGE THIS #### -->
```
If you accidentally add spaces inside Go template braces (e.g., `{ { if .BAlertUser } }`), the template will not parse.

Known limitations / things to tweak
-----------------------------------
- `restricted.html` expects values like `CsrfSecret` and `SecretMessage`, but the current rendering in `middleware.go` only sets alert fields. If you want the page to include the CSRF token for subsequent POSTs (logout/delete), update the data passed to the template, for example:
```go
// Inside /restricted case after validating CSRF
csrfToken := grabCsrfFromReq(r)
templates.RenderTemplate(w, "restricted", struct {
    BAlertUser    bool
    AlertMsg      string
    CsrfSecret    string
    SecretMessage string
}{
    BAlertUser:    csrfToken != "",
    AlertMsg:      "Hello",
    CsrfSecret:    csrfToken,     // ### CHANGE THIS ####
    SecretMessage: "Your secret", // ### CHANGE THIS ####
})
```
- Adjust key paths in `myJwt.go` if your keys are named differently. See the note above.
- This is a demo: no persistent storage; users and refresh tokens live in-memory.

Troubleshooting
---------------
- 401 Unauthorized when accessing `/restricted`, `/logout`, or `/deleteUser`:
  - Ensure you first logged in or registered to set cookies.
  - Ensure your POST includes `X-CSRF-Token` matching the token in your cookies.
- Template error mentioning unexpected token or missing `end`:
  - Verify Go template braces are `{{ ... }}` with no extra spaces, especially in `<script>` snippets.
- Key loading errors:
  - Ensure `keys/private.pem` and `keys/public.pem` exist and are readable by the process.

Security notes
--------------
- Demo only; not production-hardened.
- Cookies are not marked `Secure`/`SameSite` here. Add those for real deployments.
- Client-side hashing is for demo purposes; prefer TLS and standard server-side verification.



