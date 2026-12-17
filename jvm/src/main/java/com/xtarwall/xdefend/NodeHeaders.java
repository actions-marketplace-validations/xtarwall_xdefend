package com.xtarwall.xdefend;

import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/** Node's http module: a repeated header in FIRST_ONLY keeps its first value; cookie is joined with "; ", every other with ", ". */
final class NodeHeaders {
    private NodeHeaders() {}

    static final Set<String> FIRST_ONLY = new HashSet<>(Arrays.asList("age", "authorization", "content-length", "content-type",
            "etag", "expires", "from", "host", "if-modified-since", "if-unmodified-since", "last-modified", "location",
            "max-forwards", "proxy-authorization", "referer", "retry-after", "server", "user-agent"));

    static String join(String lowerName, List<String> vs) {
        if (vs.size() == 1) return vs.get(0);
        if (FIRST_ONLY.contains(lowerName)) return vs.get(0);
        if (lowerName.equals("cookie")) return String.join("; ", vs);
        return String.join(", ", vs);
    }
}
