# Xtarwall.XDefend for .NET

The XDefend guard inside ASP.NET Core apps: the same rules and the same answers as the JavaScript, Python, Go and JVM
guards (`conformance/cases.json`, 100%), checked on raw HTTP bytes through a real Kestrel (`conformance/http-cases.json`).
Observe mode by default (a match is reported, the request goes on); block mode answers 403 / 429 / 404 / 401 / 413 / 415
itself. It fails open on its own errors and has no network code.

Targets .NET 8, .NET 10 (LTS) and .NET 11. Package id `Xtarwall.XDefend` (not on NuGet yet: build from `dotnet/`).

```csharp
using Xtarwall.XDefend;
using Xtarwall.XDefend.AspNetCore;

var builder = WebApplication.CreateBuilder(args);
builder.Services.AddXDefend(o => o.Mode(Mode.Block));   // one guard: its block and rate-limit tables are shared
var app = builder.Build();
app.UseXDefend();                                        // first in the pipeline
app.MapPost("/orders", (Order o) => Results.Ok(o));    // the JSON body the guard inspected
app.Run();
```

Tested with minimal APIs (`HttpContext`, `[FromForm]`, a JSON body parameter) and MVC controllers (`[FromForm]`,
`IFormFile`, `[FromBody]`). Razor Pages and anything else on the ASP.NET Core pipeline read the same `Request.Body` and
`IFormFeature`, but are not covered by a test yet.

## What the app reads

- `Request.Body` is every byte the guard read, then the rest of Kestrel's stream: the app reads the bytes the guard
  inspected (JSON input formatters, `ReadFromJsonAsync`, `StreamReader`).
- The form (`Request.Form`, `ReadFormAsync`, `[FromForm]`, `IFormFile`) is the guard's own parse of the bytes it read
  whole: urlencoded pairs decoded as the guard decoded them (UTF-8, `+` as space, every value of a repeated key), and the
  multipart parts as the guard's strict scanner read them (the same boundary, the same file-or-field decision, file
  bytes served from the guard's spooled copy). ASP.NET never parses the form a second time.
- A form the guard could not read whole and inspect (over `MaxRead` / `MaxUpload`, uninspectable, a Content-Encoding)
  makes `ReadFormAsync` throw `InvalidDataException`, as ASP.NET does past its own form limits (MVC and minimal APIs
  answer 400). Because the form is read before the endpoint runs, per-endpoint `[RequestFormLimits]` does not apply:
  the guard's `MaxRead` (102,400 bytes) and `MaxUpload` (25 MiB) do.
- The guard reads the body synchronously on a pool thread, so the middleware allows synchronous I/O for the request.
- `HttpContext.Items["xdefend.reported"]` holds the rule the guard reported (also in observe mode).

## Options

`Mode`, `AllowBlock`, `Disable`, `Decoys` (`DecoyGuard.Builder()`), `BlockSeconds`, `RateLimit` / `RateLimitOff`,
`InspectBody`, `MaxBody`, `MaxRead`, `MaxUpload`, `ProxyHops` (X-Forwarded-For read from the right, only for proxies you
run), `IpOf`, `MaxSources`, `Hints`, `OnError`. The core without ASP.NET: `XDefend.Create(options).Decide(Info.Of("GET",
"/.env").Ip("203.0.113.5"))`.

Regexes run on .NET's linear-time `RegexOptions.NonBacktracking` engine; the patterns it cannot read are small code checks,
as in the Go port. Tests: `dotnet test` in `dotnet/`.
