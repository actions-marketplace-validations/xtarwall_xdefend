package com.xtarwall.xdefend;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

/** The embedded rules.json (generated from the JavaScript rules by scripts/export-rules.mjs): every number, set, pattern and answer. */
final class Spec {
    private Spec() {}

    static final byte[] RAW;
    static final Js.JsObject ROOT;

    static {
        try (InputStream in = Spec.class.getResourceAsStream("rules.json")) {
            if (in == null) throw new IllegalStateException("xdefend: rules.json is missing");
            RAW = in.readAllBytes();
            Object v = Js.jsonParse(new String(RAW, StandardCharsets.UTF_8));
            if (!(v instanceof Js.JsObject)) throw new IllegalStateException("xdefend: rules.json is not an object");
            ROOT = (Js.JsObject) v;
        } catch (IOException | Js.NotJson e) {
            throw new IllegalStateException("xdefend: rules.json does not parse", e);
        }
        if (!"xdefend-rules".equals(ROOT.get("format")) || num(ROOT.get("formatVersion")) != 1) {
            throw new IllegalStateException("xdefend: rules.json has a format this version does not read");
        }
    }

    static Js.JsObject obj(Object v) {
        if (!(v instanceof Js.JsObject)) throw new IllegalStateException("xdefend: rules.json: an object is missing");
        return (Js.JsObject) v;
    }

    /** a nested object of the root: at("guard", "responses") */
    static Js.JsObject at(String... path) {
        Js.JsObject o = ROOT;
        for (String k : path) o = obj(o.get(k));
        return o;
    }

    @SuppressWarnings("unchecked")
    static List<Object> list(Object v) {
        if (!(v instanceof List)) throw new IllegalStateException("xdefend: rules.json: a list is missing");
        return (List<Object>) v;
    }

    static int num(Object v) {
        if (!(v instanceof Double)) throw new IllegalStateException("xdefend: rules.json: a number is missing");
        return (int) (double) (Double) v;
    }

    static double dbl(Object v) {
        if (!(v instanceof Double)) throw new IllegalStateException("xdefend: rules.json: a number is missing");
        return (Double) v;
    }

    static String str(Object v) {
        if (!(v instanceof String)) throw new IllegalStateException("xdefend: rules.json: a string is missing");
        return (String) v;
    }

    static List<String> strings(Object v) {
        List<String> out = new ArrayList<>();
        for (Object o : list(v)) out.add(str(o));
        return out;
    }

    static int constant(String name) { return num(obj("constants").get(name)); }

    /** {default, min, max} */
    static double[] clamp(Js.JsObject parent, String name) {
        Js.JsObject c = obj(parent.get(name));
        return new double[] {dbl(c.get("default")), dbl(c.get("min")), dbl(c.get("max"))};
    }
}
