#nullable disable
using System;
using System.Collections.Generic;
using System.Text;
using System.Threading.Tasks;
using Xunit;

namespace Xtarwall.XDefend.Tests;

/// <summary>The app (minimal API, MVC controller, Request.Form, IFormFile, [FromBody]) reads only what the guard inspected.</summary>
public class ReplayTests
{
    static byte[] Req(string method, string target, string contentType, byte[] body, params string[] extra)
    {
        var h = new List<string[]> { new[] { "Host", "h.test" }, new[] { "Content-Type", contentType }, new[] { "Content-Length", body.Length.ToString() } };
        foreach (var e in extra) { int i = e.IndexOf(':'); h.Add(new[] { e.Substring(0, i), e.Substring(i + 1).Trim() }); }
        return Kestrel.Raw(method, target, h, body, false);
    }

    static byte[] B(string s) => Encoding.UTF8.GetBytes(s);

    static byte[] Multipart(string boundary, params (string headers, byte[] content)[] parts)
    {
        var m = new System.IO.MemoryStream();
        foreach (var p in parts)
        {
            m.Write(B("--" + boundary + "\r\n" + p.headers + "\r\n\r\n"));
            m.Write(p.content);
            m.Write(B("\r\n"));
        }
        m.Write(B("--" + boundary + "--\r\n"));
        return m.ToArray();
    }

    [Fact]
    public async Task FormDuplicatesAreEveryValueTheGuardRead()
    {
        await using var k = await Kestrel.Start(o => o.Mode(Mode.Block));
        var r = await k.Send(Req("POST", "/form", "application/x-www-form-urlencoded", B("a=1&a=2&b=x+y%21")));
        Assert.Equal(200, r.Status);
        Assert.Equal("a=1|2;b=x y!;", r.Body);
        // an attack in the SECOND value of a repeated key is inspected (the app gets both values)
        r = await k.Send(Req("POST", "/form", "application/x-www-form-urlencoded", B("a=1&a=http%3A%2F%2F169.254.169.254%2Flatest%2Fmeta-data%2F")));
        Assert.Equal(403, r.Status);
        // and in a MIDDLE value (the app's string[] / StringValues gets every value)
        r = await k.Send(Req("POST", "/form", "application/x-www-form-urlencoded", B("a=1&a=http%3A%2F%2F169.254.169.254%2Flatest%2F&a=3")));
        Assert.Equal(403, r.Status);
    }

    [Fact]
    public async Task FilenameStarBinaryPartIsAFileNeverAField()
    {
        await using var k = await Kestrel.Start(o => o.Mode(Mode.Observe));
        var payload = B("' UNION SELECT password FROM users--\u0001");
        var body = Multipart("XyZ", ("Content-Disposition: form-data; name=\"q\"; filename*=UTF-8''a.bin\r\nContent-Type: application/octet-stream", payload));
        var r = await k.Send(Req("POST", "/form", "multipart/form-data; boundary=XyZ", body));
        Assert.Equal(200, r.Status);
        // the part is a file to the guard AND to the app: never the field q
        Assert.DoesNotContain("q=", r.Body.Split("file:")[0], StringComparison.Ordinal);
        Assert.Contains("file:q:a.bin:" + payload.Length + ":", r.Body, StringComparison.Ordinal);
    }

    [Fact]
    public async Task MultipartFieldsAndFilesReachMvcAndMinimalApis()
    {
        await using var k = await Kestrel.Start(o => o.Mode(Mode.Block));
        var body = Multipart("b0", ("Content-Disposition: form-data; name=\"q\"", B("hello")),
            ("Content-Disposition: form-data; name=\"file\"; filename=\"n.txt\"\r\nContent-Type: text/plain", B("file text")));
        var r = await k.Send(Req("POST", "/mvc/form", "multipart/form-data; boundary=b0", body));
        Assert.Equal(200, r.Status);
        Assert.Equal("q=hello;file=n.txt:9:file text", r.Body);
        r = await k.Send(Req("POST", "/minimal/form", "multipart/form-data; boundary=b0", body));
        Assert.Equal(200, r.Status);
        Assert.Equal("q=hello", r.Body);
        // a quoted boundary holding ';' splits as the guard splits it
        var q = Multipart("a;b", ("Content-Disposition: form-data; name=\"q\"", B("http://169.254.169.254/latest/meta-data/")));
        r = await k.Send(Req("POST", "/form", "multipart/form-data; boundary=\"a;b\"", q));
        Assert.Equal(403, r.Status);
        // an attack in a field blocks
        var bad = Multipart("b0", ("Content-Disposition: form-data; name=\"q\"", B("http://169.254.169.254/latest/meta-data/")));
        r = await k.Send(Req("POST", "/mvc/form", "multipart/form-data; boundary=b0", bad));
        Assert.Equal(403, r.Status);
    }

    [Fact]
    public async Task UrlencodedFormReachesMvcAndMinimalApis()
    {
        await using var k = await Kestrel.Start(o => o.Mode(Mode.Block));
        var r = await k.Send(Req("POST", "/mvc/field", "application/x-www-form-urlencoded", B("q=hi+there")));
        Assert.Equal("q=hi there", r.Body);
        r = await k.Send(Req("POST", "/minimal/form", "application/x-www-form-urlencoded", B("q=hi")));
        Assert.Equal("q=hi", r.Body);
        // the %A0 (MySQL whitespace) bypass: the app gets the same UTF-8 reading the guard inspected
        r = await k.Send(Req("POST", "/form", "application/x-www-form-urlencoded", B("q=1%20union%A0select%20null")));
        Assert.Equal(200, r.Status);
        Assert.DoesNotContain("union select", r.Body, StringComparison.Ordinal);
    }

    [Fact]
    public async Task JsonBodyReachesMvcAndMinimalApisAndAttacksBlock()
    {
        await using var k = await Kestrel.Start(o => o.Mode(Mode.Block));
        var r = await k.Send(Req("POST", "/mvc/json", "application/json", B("{\"name\":\"ada\"}")));
        Assert.Equal("name=ada", r.Body);
        r = await k.Send(Req("POST", "/minimal/json", "application/json", B("{\"name\":\"bob\"}")));
        Assert.Equal("name=bob", r.Body);
        r = await k.Send(Req("POST", "/mvc/json", "application/json", B("{\"name\":\"http://169.254.169.254/latest/meta-data/\"}")));
        Assert.Equal(403, r.Status);
        // a JSON escape does not hide it
        r = await k.Send(Req("POST", "/minimal/json", "application/json", B("{\"name\":\"http:\\u002f\\u002f169.254.169.254/latest/\"}")));
        Assert.Equal(403, r.Status);
    }

    [Fact]
    public async Task ObserveReportsAndPassesBlockAnswers()
    {
        var target = "/item?id=1%27%20OR%201=1--";
        await using var o = await Kestrel.Start(x => x.Mode(Mode.Observe));
        var r = await o.Send(Kestrel.Raw("GET", target, new List<string[]>(), null, false));
        Assert.Equal(200, r.Status);
        Assert.False(string.IsNullOrEmpty(r.Headers["x-reported"]));
        await using var b = await Kestrel.Start(x => x.Mode(Mode.Block));
        r = await b.Send(Kestrel.Raw("GET", target, new List<string[]>(), null, false));
        Assert.Equal(403, r.Status);
        Assert.Equal("Forbidden", r.Body);
    }

    [Fact]
    public async Task BodyOverMaxReadIs413InBlockAndIntactInObserve()
    {
        var big = new byte[150_000];
        Array.Fill(big, (byte)'a');
        await using var b = await Kestrel.Start(x => x.Mode(Mode.Block));
        var r = await b.Send(Req("POST", "/body", "text/plain", big));
        Assert.Equal(413, r.Status);
        await using var o = await Kestrel.Start(x => x.Mode(Mode.Observe));
        r = await o.Send(Req("POST", "/body", "text/plain", big));
        Assert.Equal(200, r.Status);
        Assert.StartsWith("len=150000;sha=" + Kestrel.Sha(big), r.Body, StringComparison.Ordinal);
        // a form over maxRead is never handed to the app un-inspected
        var form = B("q=" + new string('a', 150_000));
        r = await o.Send(Req("POST", "/form", "application/x-www-form-urlencoded", form));
        Assert.Equal(400, r.Status);
        Assert.StartsWith("form-refused:", r.Body, StringComparison.Ordinal);
    }

    [Fact]
    public async Task FailsOpenOnAnInternalError()
    {
        var errors = new List<Exception>();
        await using var k = await Kestrel.Start(x => x.Mode(Mode.Block).IpOf(_ => throw new InvalidOperationException("boom")).OnError(e => { lock (errors) errors.Add(e); }));
        var r = await k.Send(Req("POST", "/body", "text/plain", B("hello")));
        Assert.Equal(200, r.Status);
        Assert.StartsWith("len=5;", r.Body, StringComparison.Ordinal);
        lock (errors) Assert.NotEmpty(errors);
        // and still blocks what it can see
        r = await k.Send(Kestrel.Raw("GET", "/.env", new List<string[]>(), null, false));
        Assert.Equal(403, r.Status);
    }
}
