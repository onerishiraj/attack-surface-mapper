package io.attacksurfacemapper.capture;

import io.attacksurfacemapper.domain.ScopeCheck;
import io.attacksurfacemapper.model.ProjectModel;

import java.util.List;
import java.util.Map;

/** Existing host traffic (Burp Proxy history, site map, issues). Implemented by the Burp adapter only. */
public interface HistorySource {
    record Options(boolean proxyHistory, boolean siteMap, boolean issues, boolean inScopeOnly, int maxBody) {}

    record Preview(int proxyTotal, int proxyInScope, int proxyWithoutResponse, int siteMapTotal, int siteMapInScope,
                   int siteMapWithoutResponse, int issues, String issuesNote, List<String> origins, long estimatedBytes) {}

    record Result(Map<RecordImporter.Outcome, Long> counts, int issuesImported, boolean cancelled, String note) {}

    Preview preview(ScopeCheck scope, int maxBody);

    Result run(Options o, RecordImporter sink, ProjectModel model, ScopeCheck scope, ImportProgress progress);
}
