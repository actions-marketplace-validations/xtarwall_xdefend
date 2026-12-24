#nullable disable
using System;
using System.Collections.Generic;
using System.IO;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;

namespace Xtarwall.XDefend.AspNetCore;

/// <summary>
/// The response head while a BLOCK-mode tripwire holds the body: it forwards everything to the server's
/// <see cref="IHttpResponseFeature"/> except <c>OnStarting</c>. The app's OnStarting callbacks (session, antiforgery and
/// authentication cookies, custom headers) are kept here and run, last registered first as the server would, from ONE
/// callback registered on the server's feature when the tripwire was installed, and only when the response is not
/// refused: a 403 refusal never carries a header such a callback would add (Set-Cookie above all). OnStarting callbacks
/// registered by middleware OUTSIDE the guard (before it, on the server's own feature) still run on every response,
/// the refusal included.
/// </summary>
internal sealed class TripHead : IHttpResponseFeature
{
    readonly IHttpResponseFeature inner;
    readonly TripResponse trip;
    readonly Stack<KeyValuePair<Func<object, Task>, object>> starting = new();

    internal TripHead(IHttpResponseFeature inner, TripResponse trip)
    {
        this.inner = inner;
        this.trip = trip;
        inner.OnStarting(static s => ((TripHead)s).StartingAsync(), this);
    }

    async Task StartingAsync()
    {
        if (trip.Refused)
        {
            starting.Clear();
            return;
        }
        // a callback may register another one while running: it runs too, as on the server's own feature
        while (starting.Count > 0)
        {
            var cb = starting.Pop();
            await cb.Key(cb.Value).ConfigureAwait(false);
        }
    }

    public int StatusCode
    {
        get => inner.StatusCode;
        set => inner.StatusCode = value;
    }

    public string ReasonPhrase
    {
        get => inner.ReasonPhrase;
        set => inner.ReasonPhrase = value;
    }

    public IHeaderDictionary Headers
    {
        get => inner.Headers;
        set => inner.Headers = value;
    }

#pragma warning disable CS0618 // IHttpResponseFeature.Body is obsolete; forwarded as it is
    public Stream Body
    {
        get => inner.Body;
        set => inner.Body = value;
    }
#pragma warning restore CS0618

    public bool HasStarted => inner.HasStarted;

    public void OnStarting(Func<object, Task> callback, object state)
    {
        if (callback == null) throw new ArgumentNullException(nameof(callback));
        if (inner.HasStarted)
        {
            inner.OnStarting(callback, state); // the server's own answer (it throws once the response started)
            return;
        }
        starting.Push(new KeyValuePair<Func<object, Task>, object>(callback, state));
    }

    public void OnCompleted(Func<object, Task> callback, object state) => inner.OnCompleted(callback, state);
}
