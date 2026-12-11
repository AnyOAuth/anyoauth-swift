# AnyOAuth

Google and GitHub login for your app. [Quickstart](https://anyoauth.com/docs/) · [Frontend integrations](https://anyoauth.com/docs/frontend-integrations/) · [Custom integration](https://anyoauth.com/docs/custom-integration/)

## Install

Add the current checkout as a local Swift package dependency. Import `AnyOAuth`. Requires Swift 5.9+, macOS 10.15+ or iOS 13+.

The new helpers are in the updated source; initial published `0.1.0` packages predate them. Registry publication and GitHub source distribution are separate steps.

## Use your backend

Open your backend's login route to sign in. Its confidential SDK verifies the result and establishes the application session. Client secrets stay on the backend. Browser-only OAuth is deferred. Native callbacks must use HTTPS or HTTP loopback; app-resume behavior is application-owned.

For existing code integrations, local helpers remain available:

```swift
import Foundation
import AnyOAuth

func env(_ key: String, _ fallback: String) -> String { ProcessInfo.processInfo.environment[key] ?? fallback }
let client = try AnyOAuth(clientId: env("ANYOAUTH_CLIENT_ID", "YOUR_CLIENT_ID"), baseUrl: env("ANYOAUTH_API_ORIGIN", "https://api.anyoauth.com"))

let transaction = try client.createLoginAttempt()
// Persist the transaction in the initiating session.
let authorizationUrl = try client.createLoginURL(provider: "google", redirectUri: env("ANYOAUTH_REDIRECT_URI", "https://your-app.example/auth/callback"), state: transaction.state, codeChallenge: transaction.codeChallenge)
```

Persist the generated attempt before navigation and validate the callback against its saved state and expiry. Your backend redeems the code with the original verifier and client secret. [Callback protection](https://anyoauth.com/docs/redirects/).

## Reference and compatibility

[sdk.json](sdk.json) defines public methods, inputs, outputs and supported managed integrations. [schema.json](schema.json) contains HTTP and SDK models. Field names stay camelCase; methods use the language's normal casing. Existing SDK methods and HTTP payloads remain compatible.

- `createLoginAttempt`
- `createLoginURL`
- `validateLoginCallback`

## Verify

Run `node verify.mjs` with the native toolchain installed. Tests use local fixtures, not production credentials.

License: MIT.

## Source and releases

Repository: https://github.com/AnyOAuth/anyoauth-swift

Initial source prerelease: https://github.com/AnyOAuth/anyoauth-swift/releases/tag/v0.2.0. See the installation section for availability of the new API. Source is generated in the AnyOAuth monorepo; propose changes there so every language stays aligned. Registry publication and GitHub distribution are separate release steps.
