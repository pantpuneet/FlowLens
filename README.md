# FlowLens Desktop 0.4.0

FlowLens is a C# Windows desktop application for inspecting HTTP, HTTPS and WebSocket activity in a separate Chrome session, testing local APIs and diagnosing crawler output.

## Build from source

Install the Windows x64 .NET 10 SDK and Google Chrome. From the project folder run `dotnet run -c Release` or run `dotnet publish -c Release -o bin/bundle` and open `bin/bundle/FlowLens.exe`. The included package.ps1 creates a portable framework-dependent Windows ZIP. The built app needs both Windows Desktop Runtime 10 and ASP.NET Core Runtime 10. Close previous instances first.

## Inspect Chrome

1. Click **Launch / stop Chrome** on the Traffic tab. Wait for **Chrome live** and visit a test website in the newly opened browser. This uses a fresh temporary profile and an inherited DevTools pipe. Your usual Chrome windows remain separate.
2. Select a row to see request and response headers and bodies in the right pane. The inspector merges Chrome's regular and extra header events. The protected marker replaces common credential values before storage. Some headers may be missing when Chrome omits or delays events.
3. To inspect text and JSON payloads on an authorized test host, enter the exact host in **Body host** and click **Apply host**. Or select a request and click **Use selected host**. Repeat the request. Subdomains are separate. A blank host disables future Chrome payload previews. Toggle **Format JSON** to switch formatting. Chrome body previews are limited to 131,072 characters. Non-text data, large or evicted responses, and bodies flagged as potentially sensitive may show a placeholder.
4. Choose **WebSockets** to see handshakes and frames. The source column groups Chrome rows by connection ID. Select an outgoing frame for the Request pane or an incoming frame for Response. Text previews use the same host setting. Binary frames show their size.
5. **Pause capture** stops recording new rows while clients continue to work. **Resume capture** records new traffic. Pausing does not suspend forwarding, mocking or breakpoints. Connections opened while paused may need to reconnect. The Live button leaves a saved file and returns to the current session.
6. **Export visible** saves the rows matching your filters. Use JSON or NDJSON to reopen a session with WebSockets. CSV and TSV include headers and previews. HTML is a standalone expandable report. TXT is a plain text transcript. Use the HTTP filter before exporting HAR when sockets are present.
7. Close the test browser or click the launch button again to end the debugging session. The app attempts to remove only its generated profile after Chrome exits. A crash or locked file may leave temporary files.

Use only on sites you are authorized to inspect. Use test accounts and avoid personal or payment data. No system proxy changes, installed roots or TLS bypasses. Capture begins at attachment, so reload pages opened before Chrome live. Chrome enterprise policies may prevent debugging. Page events can miss workers, embedded content, long-lived requests and cached transfers. Browser byte counts are encoded transfer sizes. Timings are approximate. Mocking, replay, payload analysis and breakpoints are limited to the local API tools.

## Local API walkthrough


Extract the Windows ZIP in a folder and open FlowLens.exe. Keep the local API field empty to use the demo. Windows Desktop Runtime 10 and ASP.NET Core Runtime 10 are required. No administrator privileges, proxy settings or trusted root installation are needed. Close earlier FlowLens versions first.

1. Under Composer, choose POST, leave TLS checked and click Send HTTP. Inspect the response, then the request. Select Copy to composer to reuse its path and preview.
2. Under Rules & breakpoints choose Both, enter /items in the path filter and return to Composer. Send another POST. Edit the JSON, apply, then edit the response status or body. Each pause resumes unchanged after 90 seconds, including time spent behind other paused requests. Turn pauses Off when done.
3. Save the example rule to simulate a 429 response. Explicit method rules win over the wildcard. Matching uses the exact encoded path without query parameters. Save reusable rules to JSON with Export rules. Load merges by method and path. Closing the program clears unsaved rules.
4. In Composer click Send WS text with TLS checked. The demo echoes a message. Select WS → and WS ← in Traffic to inspect both directions. Source identifies the conversation. The composer waits for one reply for up to five seconds. External clients can keep connections open.
5. Under Crawler analysis choose Use current as baseline. Clear live traffic, make more requests, then Analyze. Compare the last observed result for each method and path. A field like data.items checks for missing or empty values on HTTP 200 JSON responses. The check traverses objects, not arrays. P95 includes manual pauses and mock delays.
6. Filter Traffic with space-separated terms such as POST status:2 ms:50. All terms must match. Status is a prefix, ms is a minimum. Other terms search paths, methods, status, source and previews. Export uses the visible rows.

## Route a local test client

Start your own API on a different loopback port. Enter its origin, e.g. http://127.0.0.1:5000, then Apply. Leave blank and Apply for demo mode. Set your test client's base URL to one of these addresses.

- http://127.0.0.1:8788 or https://127.0.0.1:8789
- ws://127.0.0.1:8788 or wss://127.0.0.1:8789

This is an explicit reverse proxy, not an OS proxy. Only the numeric 127.0.0.1 host is supported. Cross-origin browser clients are rejected. HTTPS ends at FlowLens. The upstream connection uses the configured scheme with normal certificate validation. The app creates a fresh one-day non-CA certificate for 127.0.0.1 on launch. Composer checks that exact certificate. Save public PEM exports only its public certificate for a test client with per-connection certificate pinning. Restart after a day and refresh the pin. No system trust changes.

## Data and limits

Use synthetic traffic on a trusted workstation. Any local process can reach the listeners. Use a dedicated nonprivileged test API. Paths and body previews may contain secrets. The proxy passes HTTP request headers and queries through to the local API, and omits query strings from recorded URLs. Header protection and Chrome preview screening cannot reliably detect every secret. Local bodies and imported files may contain sensitive data. Review exports and rules before sharing. A redirect can point a client outside the proxy.

- HTTP request limit 1 MiB, buffered upstream response limit 4 MiB, upstream timeout 30 seconds. No streaming or server-sent events. Breakpoints support empty or uncompressed text, XML and JSON bodies plus response status. No header, method or destination rewriting. Preview edits in Composer are not byte-exact replay.
- Up to 500 exchanges in memory. Local proxy text previews use up to 16 KiB, binary previews up to 128 bytes of hex. WS inspection groups fragments into messages. No raw control frames, custom handshake headers, authentication forwarding or subprotocol negotiation for WS.
- JSON sessions include WS. HAR 1.2 export contains HTTP previews, approximate timing and selected headers only. HAR import reads content as supplied, including Base64 strings. Open accepts up to 128 MiB and retains up to 500 rows. Live collection continues while viewing files. Live returns to current traffic.
- Duplicate detection compares previews across endpoints. Comparison groups by method and URL without query strings. Check results against full source data before relying on them.
- No transparent interception, automatic browser/device configuration, third-party TLS decryption, remote forward proxy or full HTTP Toolkit parity.

## Build and verify

From the source directory with Windows .NET 10 SDK run

    dotnet build -c Release
    dotnet publish -c Release -o bin/bundle

From the published directory run these PowerShell commands separately with FlowLens closed.

    Start-Process .\FlowLens.exe -ArgumentList '--test' -Wait
    Get-Content checks.log
    Start-Process .\FlowLens.exe -ArgumentList '--smoke' -Wait
    Get-Content desktop-check.log

The integration suite also launches a separate headless Chrome with a temporary profile and a local HTTP and WebSocket test page. Tests bind only 127.0.0.1 on 8788, 8789 and 18789 and write logs to the working directory. Smoke test closes automatically. The build is unsigned. No repository or release is published automatically.

