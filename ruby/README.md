# XDefend for Ruby

The XDefend in-app guard for Ruby: the same rules and the same decisions as the JavaScript reference, in your own
process, with no network code. Ruby 3.1 or newer, standard library only (Rack is used when your app has it). It embeds
`lib/xdefend/rules.json` (generated from the JavaScript rules) and passes the whole shared conformance suite
(`conformance/cases.json`, and `conformance/http-cases.json` as raw bytes over a socket to Puma running the middleware).

```ruby
# Gemfile (not yet on RubyGems; until then)
gem "xdefend", git: "https://github.com/xtarwall/xdefend", glob: "ruby/*.gemspec"
```

## Rack (tested: Puma, Rack 2.2 and 3.x, Ruby 3.1 and the latest stable)

```ruby
# config.ru
require "xdefend"
use XDefend::Rack, mode: :block     # default :observe: report, never block
run MyApp
```

## Rails (tested in CI: a real Rails app behind Puma)

```ruby
# config/application.rb
require "xdefend"
config.middleware.insert_before 0, XDefend::Rack, mode: :block
```

## Sinatra (tested in CI)

```ruby
class App < Sinatra::Base
  use XDefend::Rack, mode: :block
end
```

Hanami, Roda and any other Rack app take it the same way (`use XDefend::Rack`); only Rack itself, Rails and Sinatra
are run in CI.

## The core, without Rack

```ruby
guard = XDefend.create(mode: :block, hints: false)
guard.decide("method" => "GET", "url" => "/item?id=1' OR 1=1--", "headers" => {}, "ip" => "203.0.113.9")
# => {"respond"=>{"status"=>403, "text"=>"Forbidden"}, "rule"=>"sqli.tautology"}
```

Options (snake_case; the JavaScript camelCase names are accepted too): `mode` (`:observe` / `:block`), `allow_block`,
`disable` (rule ids), `decoys` (`XDefend.decoys(routes:, canaries:, records:)`), `block_seconds`, `rate_limit`
(`{matches:, per_seconds:, hold_seconds:}` or `false`), `inspect_body`, `max_body`, `max_read` (102,400),
`max_upload` (25 MiB), `proxy_hops`, `ip_of` (a callable given the Rack env), `max_sources`, `hints`, `now`, `on_error`.

## Bodies

The shared body policy (the same as the Python and Go ports): every body is read up to `max_read` bytes and checked as
several views, each whole and on its own (UTF-8, every declared charset, UTF-16/32 by BOM or null pattern, JSON, the
first JSON value, the form, the first and last value of a repeated key); gzip / deflate are inflated (bounded); any
other Content-Encoding answers 415 in block mode; a body past `max_read` answers 413; multipart is parsed strictly and
whole and anything frameworks read differently is `body.uninspectable` (403 in block mode, reported in observe mode).

Rack-specific, so the guard inspects what the app's parser produces:

- `rack.input` is replaced with a rewindable stream over exactly the bytes the guard read (spooled to a temporary file
  past 1 MiB, removed when the guard answers or once the response body is closed), so Rails and Rack parse those
  bytes. Reading stops at `max_read` + 1 bytes (a multipart body: `max_upload` + 1): block mode answers 413 without
  reading the rest; observe mode hands the app the unread rest through the same stream (a rewind never repeats bytes).
- Every query string and form body is also read by `Rack::QueryParser` with `&` and with `&;` as separators (Rack 2
  splits on `;`, Rack 3 does not) and nested keys are flattened: `?a=1;amount=-5`, `?order[amount][]=-5` and
  `?amount%5B%5D=-5` are checked as `amount=-5`. A structure deeper than the guard walks (Rack's `param_depth_limit`
  + 4) is `body.uninspectable`, never dropped (this answer needs body inspection on, the default).
- A multipart body is parsed with the boundary the installed Rack takes (`Rack::Multipart::Parser.parse_boundary`):
  when the guard's own reading differs, is missing or was cut at 200 characters, the body is `body.uninspectable`. It
  is also read by `Rack::Multipart` and its text fields are a view.
- `Content-Encoding: gzip` / `deflate`: Rack, Rails and Sinatra never inflate a request body, so besides the inflated
  text the guard reads the RAW bytes the way Rack's form parser does (a gzip header comment or file name can carry
  `&amount=-5&`).
- A JSON body is also read by Ruby's JSON parser (it accepts `/* comments */` that JS `JSON.parse` refuses).
- Regexes run with a per-match timeout on Ruby 3.2+; a timeout is answered as `body.uninspectable`, never a silent pass,
  also when an app-wide `Regexp.timeout` fires inside the adapter or the decoy checks.
  Ruby 3.1 has no regex timeout; the patterns stay linear there (the shared timing cases pass).

Known differences from JavaScript, by design: a JS lone surrogate becomes U+FFFD (as in Go); JSON bodies nested deeper
than 1,000 levels are checked as text only (Ruby's JSON parser recurses on the C stack); a declared `utf-8-sig` charset
(a Python codec name, not a Ruby encoding) is uninspectable.

## Tests

```sh
cd ruby && bundle install && bundle exec ruby -Ilib -e 'Dir["test/test_*.rb"].sort.each { |f| require File.expand_path(f) }'
bundle exec ruby -Ilib test/frameworks/test_rails.rb && bundle exec ruby -Ilib test/frameworks/test_sinatra.rb
```

`test/http-cases-ruby.json` lists any `http-cases.json` case the Rack server cannot match, with the reason and its proof.
