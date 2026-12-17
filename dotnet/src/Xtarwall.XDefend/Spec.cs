#nullable disable
using System;
using System.Collections.Generic;
using System.IO;
using System.Text;

namespace Xtarwall.XDefend;

/// <summary>The embedded rules.json (generated from the JavaScript rules by scripts/export-rules.mjs): every number, set, pattern and answer.</summary>
internal static class Spec
{
    internal static readonly byte[] RAW;
    internal static readonly Js.JsObject ROOT;

    static Spec()
    {
        try
        {
            using (Stream in_ = typeof(Spec).Assembly.GetManifestResourceStream("Xtarwall.XDefend.rules.json"))
            {
                if (in_ == null) throw new InvalidOperationException("xdefend: rules.json is missing");
                using (MemoryStream ms = new MemoryStream())
                {
                    in_.CopyTo(ms);
                    RAW = ms.ToArray();
                }
            }
            object v = Js.jsonParse(new UTF8Encoding(false, false).GetString(RAW));
            if (!(v is Js.JsObject)) throw new InvalidOperationException("xdefend: rules.json is not an object");
            ROOT = (Js.JsObject)v;
        }
        catch (IOException e)
        {
            throw new InvalidOperationException("xdefend: rules.json does not parse", e);
        }
        catch (Js.NotJson e)
        {
            throw new InvalidOperationException("xdefend: rules.json does not parse", e);
        }
        if (!"xdefend-rules".Equals(ROOT.get("format")) || num(ROOT.get("formatVersion")) != 1)
        {
            throw new InvalidOperationException("xdefend: rules.json has a format this version does not read");
        }
    }

    internal static Js.JsObject obj(object v)
    {
        if (!(v is Js.JsObject)) throw new InvalidOperationException("xdefend: rules.json: an object is missing");
        return (Js.JsObject)v;
    }

    /// <summary>a nested object of the root: at("guard", "responses")</summary>
    internal static Js.JsObject at(params string[] path)
    {
        Js.JsObject o = ROOT;
        foreach (string k in path) o = obj(o.get(k));
        return o;
    }

    internal static List<object> list(object v)
    {
        if (!(v is List<object>)) throw new InvalidOperationException("xdefend: rules.json: a list is missing");
        return (List<object>)v;
    }

    internal static int num(object v)
    {
        if (!(v is double)) throw new InvalidOperationException("xdefend: rules.json: a number is missing");
        double d = (double)v;
        // Java's (int) cast: NaN is 0, out of range saturates, otherwise truncation toward zero
        if (double.IsNaN(d)) return 0;
        if (d >= int.MaxValue) return int.MaxValue;
        if (d <= int.MinValue) return int.MinValue;
        return (int)d;
    }

    internal static double dbl(object v)
    {
        if (!(v is double)) throw new InvalidOperationException("xdefend: rules.json: a number is missing");
        return (double)v;
    }

    internal static string str(object v)
    {
        if (!(v is string)) throw new InvalidOperationException("xdefend: rules.json: a string is missing");
        return (string)v;
    }

    internal static List<string> strings(object v)
    {
        List<string> out_ = new List<string>();
        foreach (object o in list(v)) out_.Add(str(o));
        return out_;
    }

    internal static int constant(string name) { return num(at("constants").get(name)); }

    /// <summary>{default, min, max}</summary>
    internal static double[] clamp(Js.JsObject parent, string name)
    {
        Js.JsObject c = obj(parent.get(name));
        return new double[] { dbl(c.get("default")), dbl(c.get("min")), dbl(c.get("max")) };
    }
}
