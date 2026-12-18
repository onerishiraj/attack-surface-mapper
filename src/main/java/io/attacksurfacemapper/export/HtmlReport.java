package io.attacksurfacemapper.export;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import io.attacksurfacemapper.layout.Scene;
import io.attacksurfacemapper.ui.Theme;
import io.attacksurfacemapper.util.Json;

/**
 * Self-contained offline HTML report: inline SVG map, searchable endpoint table and findings. No external
 * resources; a Content-Security-Policy forbids any network access from the page. Data is embedded as escaped JSON
 * and inserted with textContent only.
 */
public final class HtmlReport {
    private HtmlReport() {}

    public static String render(ExportData d, Scene s, Theme t) {
        ArrayNode rows = Json.MAPPER.createArrayNode();
        for (JsonNode e : d.array("endpoints")) {
            ObjectNode r = rows.addObject();
            r.put("method", e.path("method").asText());
            r.put("origin", DataFormats.originLabel(e.path("origin")));
            r.put("path", e.path("template").asText());
            r.put("evidence", e.path("evidence").asText());
            r.put("count", e.path("count").asLong());
            StringBuilder st = new StringBuilder();
            e.path("statusCounts").fieldNames().forEachRemaining(k -> st.append(st.length() > 0 ? " " : "").append(k.equals("-1") ? "none" : k));
            r.put("statuses", st.toString());
        }
        ArrayNode findings = Json.MAPPER.createArrayNode();
        for (JsonNode f : d.array("findings")) {
            ObjectNode r = findings.addObject();
            r.put("severity", f.path("severity").asText());
            r.put("title", f.path("title").asText());
            r.put("verification", f.path("verification").asText());
            r.put("description", f.path("description").asText());
        }
        java.util.Map<String, String> names = new java.util.HashMap<>();
        for (JsonNode e : d.array("endpoints")) {
            names.put(e.path("id").asText(), e.path("method").asText() + " " + e.path("template").asText());
        }
        ArrayNode ideas = Json.MAPPER.createArrayNode();
        for (JsonNode x : d.array("scenarios")) {
            ObjectNode r = ideas.addObject();
            r.put("signal", x.path("signal").asText());
            r.put("owasp", x.path("owasp").asText());
            r.put("title", x.path("title").asText());
            r.put("endpoint", names.getOrDefault(x.path("endpointId").asText(), ""));
            java.util.List<String> ev = new java.util.ArrayList<>();
            x.path("evidence").forEach(v -> ev.add(v.asText()));
            r.put("evidence", String.join("; ", ev));
        }
        ObjectNode payload = Json.MAPPER.createObjectNode();
        payload.set("ideas", ideas);
        payload.set("endpoints", rows);
        payload.set("findings", findings);
        String json = Esc.jsonForScript(Json.write(payload));
        String svg = s == null ? "" : GraphFormats.svg(s, t, d.redacted());
        StringBuilder b = new StringBuilder();
        b.append("<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">\n");
        b.append("<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:\">\n");
        b.append("<meta name=\"referrer\" content=\"no-referrer\">\n");
        b.append("<title>").append(Esc.xml(io.attacksurfacemapper.Product.NAME + " report — " + d.projectName())).append("</title>\n");
        b.append("<style>body{font:14px -apple-system,Segoe UI,Helvetica,Arial,sans-serif;margin:0;color:#1d2330;background:#f6f7f9}"
                + "header{padding:16px 24px;background:#1f2430;color:#fff}h1{font-size:18px;margin:0}header p{margin:4px 0 0;color:#aab}"
                + "section{padding:16px 24px}.map{overflow:auto;max-height:70vh;border:1px solid #ccd;background:#1b1f27}"
                + "table{border-collapse:collapse;width:100%;background:#fff}th,td{text-align:left;padding:4px 8px;border-bottom:1px solid #e3e6ea;"
                + "font-size:13px;vertical-align:top}th{background:#eef0f3}td.m{font-weight:bold}input{padding:6px 8px;width:320px;font-size:13px}"
                + ".warn{color:#a33}</style>\n</head><body>\n");
        b.append("<header><h1>").append(Esc.xml(d.projectName())).append("</h1><p>Generated ")
                .append(Esc.xml(java.time.Instant.ofEpochMilli(d.generatedAt()).toString())).append(" · Scope: ")
                .append(Esc.xml(d.options().scopeLabel())).append(" · ")
                .append(d.redacted() ? "Secrets redacted" : "<span class=\"warn\">NOT redacted: may contain credentials</span>")
                .append("</p></header>\n");
        if (!svg.isEmpty()) b.append("<section><h2>Map</h2><div class=\"map\">").append(svg).append("</div></section>\n");
        b.append("<section><h2>Endpoints</h2><p><label>Filter <input id=\"q\" type=\"search\" placeholder=\"path, method, status\"></label> "
                + "<span id=\"n\"></span></p><table><thead><tr><th>Method</th><th>Origin</th><th>Path</th><th>Statuses</th><th>Count</th>"
                + "<th>Evidence</th></tr></thead><tbody id=\"eps\"></tbody></table></section>\n");
        b.append("<section><h2>Findings</h2><table><thead><tr><th>Severity</th><th>Title</th><th>Verification</th><th>Description</th></tr></thead>"
                + "<tbody id=\"fs\"></tbody></table></section>\n");
        b.append("<section><h2>Test ideas</h2><p>Derived from observed traffic; not findings.</p><table><thead><tr><th>Signal</th>"
                + "<th>OWASP</th><th>Scenario</th><th>Endpoint</th><th>Why</th></tr></thead><tbody id=\"ti\"></tbody></table></section>\n");
        b.append("<script type=\"application/json\" id=\"data\">").append(json).append("</script>\n");
        b.append("<script>(function(){var d=JSON.parse(document.getElementById('data').textContent);"
                + "function cell(tr,v,c){var td=document.createElement('td');td.textContent=String(v);if(c)td.className=c;tr.appendChild(td);}"
                + "var tb=document.getElementById('eps'),q=document.getElementById('q'),n=document.getElementById('n');"
                + "function draw(){var s=q.value.toLowerCase();tb.textContent='';var k=0;d.endpoints.forEach(function(e){"
                + "var t=(e.method+' '+e.origin+e.path+' '+e.statuses).toLowerCase();if(s&&t.indexOf(s)<0)return;k++;"
                + "var tr=document.createElement('tr');cell(tr,e.method,'m');cell(tr,e.origin);cell(tr,e.path);cell(tr,e.statuses);"
                + "cell(tr,e.count);cell(tr,e.evidence);tb.appendChild(tr);});n.textContent=k+' of '+d.endpoints.length;}"
                + "q.addEventListener('input',draw);draw();var fs=document.getElementById('fs');d.findings.forEach(function(f){"
                + "var tr=document.createElement('tr');cell(tr,f.severity);cell(tr,f.title);cell(tr,f.verification);cell(tr,f.description);"
                + "fs.appendChild(tr);});var ti=document.getElementById('ti');d.ideas.forEach(function(x){"
                + "var tr=document.createElement('tr');cell(tr,x.signal);cell(tr,x.owasp);cell(tr,x.title);cell(tr,x.endpoint);cell(tr,x.evidence);"
                + "ti.appendChild(tr);});})();</script>\n");
        return b.append("</body></html>\n").toString();
    }
}
