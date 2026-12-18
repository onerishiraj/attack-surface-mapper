package io.attacksurfacemapper.graph;

import io.attacksurfacemapper.assessment.Coverage;
import io.attacksurfacemapper.assessment.TestStatus;
import io.attacksurfacemapper.domain.EvidenceLevel;
import io.attacksurfacemapper.layout.ClusterLayout;
import io.attacksurfacemapper.layout.LayeredLayout;
import io.attacksurfacemapper.layout.Scene;
import io.attacksurfacemapper.layout.TreeLayout;
import io.attacksurfacemapper.model.Annotation;
import io.attacksurfacemapper.model.Edge;
import io.attacksurfacemapper.model.EdgeType;
import io.attacksurfacemapper.model.Endpoint;
import io.attacksurfacemapper.model.FunctionGroup;
import io.attacksurfacemapper.model.LayoutPos;
import io.attacksurfacemapper.model.ProjectModel;
import io.attacksurfacemapper.model.Recording;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.Deque;
import java.util.EnumSet;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;

/**
 * Builds positioned scenes from the model for each view. Pure functions of (model, filter, options); must run
 * inside {@code model.read()}. No Swing here, so they run on worker threads and in tests.
 */
public final class Projections {
    /** Shown when the project has no endpoints: the usual cause is an empty Burp target scope. */
    public static final String EMPTY_PROJECT = "No endpoints yet. Add the target to Burp's target scope (Target → Scope), browse it "
            + "through Burp, or use Import… for existing proxy history.";

    public interface TextMeasure {
        double width(String text);

        TextMeasure APPROX = s -> s == null ? 0 : s.length() * 7.2;
    }

    public enum ColorMode { NONE, STATUS, COVERAGE }

    public static final class Options {
        public Set<String> expanded = new HashSet<>();
        public Set<String> collapsed = new HashSet<>();
        public int autoExpandBudget = 400;
        public EnumSet<EdgeType> overlay = EnumSet.noneOf(EdgeType.class);
        public boolean includeHeuristic;
        public ColorMode color = ColorMode.NONE;
        public String recordingId;
        public int maxNodes = 1500;
        public String view = "directory";
        public Map<String, LayoutPos> pinned = Map.of();
        public boolean radial;
    }

    public static final double NODE_H = 26;
    public static final double ORIGIN_H = 32;

    private Projections() {}

    // ---------------------------------------------------------------- directory / mind map

    private static final class Folder {
        final String id;
        final String label;
        final int depth;
        final Map<String, Folder> children = new TreeMap<>();
        final List<Endpoint> endpoints = new ArrayList<>();
        int size;

        Folder(String id, String label, int depth) {
            this.id = id;
            this.label = label;
            this.depth = depth;
        }
    }

    public record TreeResult(Scene scene, TreeLayout.Tree tree) {}

    public static TreeResult hierarchy(ProjectModel m, EndpointFilter f, Options o, TextMeasure tm, boolean radial) {
        o.radial = radial;
        Map<String, Folder> origins = new TreeMap<>();
        Map<String, Endpoint> visible = new HashMap<>();
        for (Endpoint e : m.endpoints()) {
            if (!f.matches(m, e)) continue;
            visible.put(e.id(), e);
            String okey = e.origin().key();
            Folder cur = origins.computeIfAbsent(e.origin().label(), k -> new Folder("o:" + okey, e.origin().label(), 0));
            cur.size++;
            String[] segs = e.template().split("/");
            StringBuilder path = new StringBuilder();
            for (int i = 1; i < segs.length - 1; i++) {
                path.append('/').append(segs[i]);
                String fid = "f:" + okey + path;
                final int depth = i;
                final String label = segs[i] + "/";
                cur = cur.children.computeIfAbsent(label, k -> new Folder(fid, label, depth));
                cur.size++;
            }
            cur.endpoints.add(e);
        }
        Set<String> open = decideExpansion(origins.values(), o);
        Scene s = new Scene();
        TreeLayout.Tree tree = new TreeLayout.Tree();
        Map<String, String> endpointToVisible = new HashMap<>();
        Map<String, double[]> coverageAcc = new HashMap<>();
        for (Folder origin : origins.values()) emit(m, s, tree, null, origin, open, o, tm, endpointToVisible, coverageAcc);
        if (o.color == ColorMode.COVERAGE) {
            for (Scene.Node n : s.nodes) {
                double[] acc = coverageAcc.get(n.id);
                if (acc != null && n.kind != Scene.NodeKind.ENDPOINT && acc[1] > 0) {
                    n.fill = coverageColor(acc[0] / acc[1], false);
                    String pct = Math.round(100 * acc[0] / acc[1]) + "%";
                    n.badge = n.collapsed ? pct + " · " + n.hiddenChildren : pct;
                    n.w = Math.max(n.w, tm.width(n.label) * (n.kind == Scene.NodeKind.ORIGIN ? 1.12 : 1.0) + 46 + tm.width(n.badge) + 22);
                }
            }
        }
        overlayEdges(m, s, o, endpointToVisible);
        if (radial) TreeLayout.radial(s, tree);
        else TreeLayout.horizontal(s, tree);
        applyPinned(s, o.pinned);
        if (s.nodes.isEmpty()) s.emptyMessage = visible.isEmpty() && m.endpointCount() > 0
                ? "No endpoints match the current filters." : EMPTY_PROJECT;
        return new TreeResult(s, tree);
    }

    /** Explicit expand/collapse wins; otherwise expand breadth-first while the visible node budget allows. */
    private static Set<String> decideExpansion(java.util.Collection<Folder> roots, Options o) {
        Set<String> open = new HashSet<>();
        Deque<Folder> q = new ArrayDeque<>(roots);
        int visible = roots.size();
        while (!q.isEmpty()) {
            Folder fo = q.poll();
            int cost = fo.children.size() + fo.endpoints.size();
            boolean explicitOpen = o.expanded.contains(fo.id);
            boolean explicitClosed = o.collapsed.contains(fo.id);
            if (explicitClosed) continue;
            if (explicitOpen || visible + cost <= o.autoExpandBudget || fo.depth == 0 && cost <= 60) {
                open.add(fo.id);
                visible += cost;
                q.addAll(fo.children.values());
            }
        }
        return open;
    }

    private static void emit(ProjectModel m, Scene s, TreeLayout.Tree tree, String parent, Folder fo, Set<String> open, Options o,
                             TextMeasure tm, Map<String, String> endpointToVisible, Map<String, double[]> coverageAcc) {
        boolean isOpen = open.contains(fo.id);
        Scene.Node n = new Scene.Node(fo.id, fo.depth == 0 ? Scene.NodeKind.ORIGIN : Scene.NodeKind.FOLDER, fo.label);
        n.expandable = !fo.children.isEmpty() || !fo.endpoints.isEmpty();
        n.collapsed = !isOpen;
        n.hiddenChildren = isOpen ? 0 : fo.size;
        n.badge = isOpen ? null : String.valueOf(fo.size);
        n.h = fo.depth == 0 ? ORIGIN_H : NODE_H;
        // padding: expand glyph + margins; origins are drawn bold (~10% wider); badge pill when collapsed or coloured
        double text = tm.width(fo.label) * (fo.depth == 0 ? 1.12 : 1.0);
        n.w = Math.max(60, text + 46 + (n.badge == null ? 0 : tm.width(n.badge) + 22));
        n.tooltip = fo.label + " — " + fo.size + " endpoint" + (fo.size == 1 ? "" : "s");
        s.add(n);
        tree.add(parent, n.id);
        if (parent != null) s.edges.add(new Scene.Edge(parent, n.id, "TREE", Scene.EdgeStyle.TREE, false));
        if (!isOpen) {
            mapCollapsed(fo, fo.id, endpointToVisible, m, o, coverageAcc);
            return;
        }
        for (Folder c : fo.children.values()) emit(m, s, tree, n.id, c, open, o, tm, endpointToVisible, coverageAcc);
        fo.endpoints.sort(Comparator.comparing((Endpoint e) -> e.template()).thenComparing(Endpoint::method));
        for (Endpoint e : fo.endpoints) {
            Scene.Node en = endpointNode(m, e, o, tm, true);
            if (o.radial && en.label.length() > 30) {
                en.label = en.label.substring(0, 29) + "…";
                en.w = Math.max(80, tm.width(e.method()) * 1.12 + tm.width(en.label) + tm.width("200") + 52);
            }
            s.add(en);
            tree.add(n.id, en.id);
            s.edges.add(new Scene.Edge(n.id, en.id, "TREE", Scene.EdgeStyle.TREE, false));
            endpointToVisible.put(e.id(), en.id);
            if (o.color == ColorMode.COVERAGE && Coverage.counted(e, m)) {
                double r = Coverage.endpointRatio(m, e.id());
                for (String anc : ancestors(fo.id, e)) coverageAcc.computeIfAbsent(anc, k -> new double[2])[0] += r;
                for (String anc : ancestors(fo.id, e)) coverageAcc.get(anc)[1] += 1;
            }
        }
    }

    private static List<String> ancestors(String folderId, Endpoint e) {
        List<String> out = new ArrayList<>();
        String okey = e.origin().key();
        out.add("o:" + okey);
        String[] segs = e.template().split("/");
        StringBuilder path = new StringBuilder();
        for (int i = 1; i < segs.length - 1; i++) {
            path.append('/').append(segs[i]);
            out.add("f:" + okey + path);
        }
        return out;
    }

    private static void mapCollapsed(Folder fo, String visibleId, Map<String, String> map, ProjectModel m, Options o,
                                     Map<String, double[]> acc) {
        for (Endpoint e : fo.endpoints) {
            map.put(e.id(), visibleId);
            if (o.color == ColorMode.COVERAGE && Coverage.counted(e, m)) {
                double[] a = acc.computeIfAbsent(visibleId, k -> new double[2]);
                a[0] += Coverage.endpointRatio(m, e.id());
                a[1] += 1;
                for (String anc : ancestors(visibleId, e)) {
                    if (anc.equals(visibleId)) continue;
                    double[] b = acc.computeIfAbsent(anc, k -> new double[2]);
                    b[0] += Coverage.endpointRatio(m, e.id());
                    b[1] += 1;
                }
            }
        }
        for (Folder c : fo.children.values()) mapCollapsed(c, visibleId, map, m, o, acc);
    }

    public static Scene.Node endpointNode(ProjectModel m, Endpoint e, Options o, TextMeasure tm, boolean shortLabel) {
        String last = e.template().substring(e.template().lastIndexOf('/') + 1);
        // displayPath() already carries the operation; the short (tree) label adds it explicitly
        String label = shortLabel ? (last.isEmpty() ? "/" : last) + (e.operation() != null ? " · " + e.operation().label() : "") : e.displayPath();
        Annotation a = m.annotation(e.id());
        if (a.label() != null && !a.label().isBlank()) label = a.label();
        Scene.Node n = new Scene.Node(e.id(), Scene.NodeKind.ENDPOINT, label);
        n.refId = e.id();
        n.method = e.method();
        n.status = e.lastStatus();
        n.sublabel = e.origin().label();
        n.dashedOutline = e.evidence().compareTo(EvidenceLevel.REQUEST_ONLY) < 0;
        n.bookmarked = a.bookmarked();
        n.flagged = m.findings().stream().anyMatch(fd -> fd.open() && fd.endpointIds().contains(e.id()));
        n.h = NODE_H;
        String statusText = e.lastStatus() == null ? (e.hasNoResponse() ? "none" : "") : String.valueOf(e.lastStatus());
        n.w = Math.max(80, tm.width(e.method()) * 1.12 + tm.width(label) + tm.width(statusText) + 52);
        n.tooltip = e.method() + " " + e.origin().label() + e.displayPath() + "\n" + e.evidence().label() + " · seen " + e.count() + "×";
        if (o.color == ColorMode.COVERAGE) {
            double r = Coverage.counted(e, m) ? Coverage.endpointRatio(m, e.id()) : -1;
            boolean finding = m.tests().stream().anyMatch(t -> t.endpointId().equals(e.id()) && t.status() == TestStatus.FINDING);
            n.fill = r < 0 ? -1 : coverageColor(r, finding);
            n.badge = r < 0 ? null : Math.round(r * 100) + "%";
            if (n.badge != null) n.w = Math.max(n.w, tm.width(e.method()) * 1.12 + tm.width(label) + tm.width(n.badge) + 60);
        }
        return n;
    }

    /** Untested grey → partial amber → covered green; any confirmed finding red. */
    public static int coverageColor(double ratio, boolean finding) {
        if (finding) return 0xC94C4C;
        if (ratio <= 0) return 0x5A5D63;
        if (ratio < 0.5) return 0xB8860B;
        if (ratio < 1) return 0x8FAE3B;
        return 0x2E9D6A;
    }

    private static void overlayEdges(ProjectModel m, Scene s, Options o, Map<String, String> endpointToVisible) {
        if (o.overlay.isEmpty()) return;
        Map<String, Scene.Edge> agg = new LinkedHashMap<>();
        for (Edge e : m.edges()) {
            if (!o.overlay.contains(e.type()) || e.state() != Edge.State.ACTIVE) continue;
            if (e.heuristic() && !o.includeHeuristic) continue;
            String a = endpointToVisible.get(e.from()), b = endpointToVisible.get(e.to());
            if (a == null || b == null || a.equals(b)) continue;
            String key = e.type() + "|" + a + "|" + b;
            Scene.Edge se = agg.get(key);
            if (se == null) {
                se = new Scene.Edge(a, b, e.type().name(), e.heuristic() ? Scene.EdgeStyle.DASHED : Scene.EdgeStyle.SOLID, e.type().directed());
                se.refId = e.id();
                se.label = e.type().label();
                agg.put(key, se);
            } else se.weight++;
        }
        s.edges.addAll(agg.values());
    }

    private static void applyPinned(Scene s, Map<String, LayoutPos> pinned) {
        if (pinned.isEmpty()) return;
        for (Scene.Node n : s.nodes) {
            LayoutPos p = pinned.get(n.id);
            if (p != null && p.pinned()) {
                n.x = p.x();
                n.y = p.y();
                n.pinned = true;
            }
        }
    }

    // ---------------------------------------------------------------- functional clusters

    public static Scene functions(ProjectModel m, EndpointFilter f, Options o, TextMeasure tm) {
        Scene s = new Scene();
        List<FunctionGroup> groups = new ArrayList<>(m.groups());
        groups.sort(Comparator.comparingInt((FunctionGroup g) -> g.order).thenComparing(g -> g.name));
        List<ClusterLayout.Cluster> clusters = new ArrayList<>();
        Set<String> placed = new HashSet<>();
        List<Endpoint> matching = new ArrayList<>();
        for (Endpoint e : m.endpoints()) if (f.matches(m, e)) matching.add(e);
        matching.sort(Comparator.comparing((Endpoint e) -> e.origin().key()).thenComparing(Endpoint::template).thenComparing(Endpoint::method));
        int budget = o.maxNodes;
        for (FunctionGroup g : groups) {
            List<Scene.Node> members = new ArrayList<>();
            for (Endpoint e : matching) {
                FunctionGroup.Member mem = g.members.get(e.id());
                if (mem == null || mem.status() == FunctionGroup.MemberStatus.REJECTED) continue;
                if (budget-- <= 0) {
                    s.aggregated++;
                    continue;
                }
                Scene.Node n = endpointNode(m, e, o, tm, false);
                n.id = g.id + "/" + e.id();
                if (mem.status() == FunctionGroup.MemberStatus.SUGGESTED) {
                    n.dashedOutline = true;
                    n.tooltip += "\nSuggested by rule: " + mem.reason() + " (confirm or reject in the inspector)";
                }
                members.add(n);
                placed.add(e.id());
            }
            if (members.isEmpty()) continue;
            Scene.Region r = new Scene.Region("g:" + g.id, g.name + "  (" + members.size() + ")", g.color);
            r.refId = g.id;
            clusters.add(new ClusterLayout.Cluster(r, members));
        }
        List<Scene.Node> rest = new ArrayList<>();
        for (Endpoint e : matching) {
            if (placed.contains(e.id())) continue;
            if (budget-- <= 0) {
                s.aggregated++;
                continue;
            }
            rest.add(endpointNode(m, e, o, tm, false));
        }
        if (!rest.isEmpty()) {
            Scene.Region r = new Scene.Region("g:uncategorized", "Uncategorized  (" + rest.size() + ")", 0x7A7D83);
            r.dashed = true;
            clusters.add(new ClusterLayout.Cluster(r, rest));
        }
        ClusterLayout.layout(clusters);
        for (ClusterLayout.Cluster c : clusters) {
            s.regions.add(c.region());
            c.members().forEach(s::add);
        }
        if (s.nodes.isEmpty()) s.emptyMessage = m.endpointCount() == 0 ? "No endpoints yet." : "No endpoints match the current filters.";
        return s;
    }

    // ---------------------------------------------------------------- workflow

    public static Scene workflow(ProjectModel m, EndpointFilter f, Options o, TextMeasure tm) {
        Scene s = new Scene();
        Recording rec = o.recordingId == null ? null : m.recording(o.recordingId);
        Map<String, Scene.Node> nodes = new LinkedHashMap<>();
        if (rec != null) {
            for (Recording.Step st : rec.steps) {
                Endpoint e = st.endpointId() == null ? null : m.endpoint(st.endpointId());
                if (e == null || !f.matches(m, e)) continue;
                nodes.computeIfAbsent(e.id(), k -> endpointNode(m, e, o, tm, false));
            }
            for (Edge e : m.edges()) {
                if (e.state() != Edge.State.ACTIVE) continue;
                boolean inRec = e.type() == EdgeType.WORKFLOW && rec.id.equals(e.qualifier());
                boolean redirect = e.type() == EdgeType.REDIRECTS;
                if (!(inRec || redirect) || !nodes.containsKey(e.from()) || !nodes.containsKey(e.to())) continue;
                Scene.Edge se = new Scene.Edge(e.from(), e.to(), e.type().name(),
                        e.confidence().ordinal() <= io.attacksurfacemapper.model.Confidence.LOW.ordinal() ? Scene.EdgeStyle.DASHED : Scene.EdgeStyle.SOLID, true);
                se.refId = e.id();
                se.label = e.type() == EdgeType.WORKFLOW ? "×" + e.count() : "redirect";
                se.weight = (int) Math.min(Integer.MAX_VALUE, e.count());
                s.edges.add(se);
            }
            if (nodes.isEmpty()) s.emptyMessage = "Recording \"" + rec.name + "\" has no steps matching the filters.";
        } else {
            EnumSet<EdgeType> types = EnumSet.of(EdgeType.REDIRECTS, EdgeType.WORKFLOW, EdgeType.LINKS, EdgeType.MANUAL);
            if (o.includeHeuristic) types.addAll(EnumSet.of(EdgeType.REFERER, EdgeType.TEMPORAL));
            Map<String, Integer> degree = new HashMap<>();
            List<Edge> chosen = new ArrayList<>();
            for (Edge e : m.edges()) {
                if (!types.contains(e.type()) || e.state() != Edge.State.ACTIVE) continue;
                Endpoint a = m.endpoint(e.from()), b = m.endpoint(e.to());
                if (a == null || b == null || !f.matches(m, a) || !f.matches(m, b)) continue;
                chosen.add(e);
                degree.merge(a.id(), 1, Integer::sum);
                degree.merge(b.id(), 1, Integer::sum);
            }
            List<String> ids = new ArrayList<>(degree.keySet());
            ids.sort(Comparator.comparingInt((String id) -> -degree.get(id)).thenComparing(id -> id));
            Set<String> keep = new HashSet<>(ids.subList(0, Math.min(ids.size(), o.maxNodes)));
            s.aggregated = ids.size() - keep.size();
            ids.stream().filter(keep::contains).map(m::endpoint)
                    .sorted(Comparator.comparingLong(Endpoint::firstSeen).thenComparing(Endpoint::id))
                    .forEach(e -> nodes.put(e.id(), endpointNode(m, e, o, tm, false)));
            for (Edge e : chosen) {
                if (!keep.contains(e.from()) || !keep.contains(e.to())) continue;
                Scene.Edge se = new Scene.Edge(e.from(), e.to(), e.type().name(), e.heuristic() ? Scene.EdgeStyle.DASHED : Scene.EdgeStyle.SOLID,
                        e.type().directed());
                se.refId = e.id();
                se.label = e.type().label();
                s.edges.add(se);
            }
            if (nodes.isEmpty()) s.emptyMessage = "No observed relationships between the filtered endpoints yet. "
                    + "Start a workflow recording to capture an ordered user journey.";
        }
        nodes.values().forEach(s::add);
        LayeredLayout.layout(s);
        applyPinned(s, o.pinned);
        return s;
    }

    // ---------------------------------------------------------------- relations (force-directed)

    /** Relation types shown by default in the Relations graph: observed, not inferred. */
    public static final EnumSet<EdgeType> RELATION_DEFAULT = EnumSet.of(EdgeType.LINKS, EdgeType.REDIRECTS, EdgeType.WORKFLOW, EdgeType.MANUAL);

    /**
     * Endpoints connected by the chosen relation types, laid out by {@link io.attacksurfacemapper.layout.ForceLayout}. Only endpoints
     * with at least one relation are shown; above {@code maxNodes} the most connected ones are kept.
     */
    public static Scene relations(ProjectModel m, EndpointFilter f, Options o, TextMeasure tm) {
        Scene s = new Scene();
        EnumSet<EdgeType> types = o.overlay.isEmpty() ? RELATION_DEFAULT : o.overlay;
        Map<String, Integer> degree = new HashMap<>();
        Map<String, Edge> chosen = new LinkedHashMap<>();
        for (Edge e : m.edges()) {
            if (!types.contains(e.type()) || e.state() != Edge.State.ACTIVE || e.from().equals(e.to())) continue;
            Endpoint a = m.endpoint(e.from()), b = m.endpoint(e.to());
            if (a == null || b == null || !f.matches(m, a) || !f.matches(m, b)) continue;
            chosen.put(e.id(), e);
            degree.merge(a.id(), 1, Integer::sum);
            degree.merge(b.id(), 1, Integer::sum);
        }
        List<String> ids = new ArrayList<>(degree.keySet());
        ids.sort(Comparator.comparingInt((String id) -> -degree.get(id)).thenComparing(id -> id));
        Set<String> keep = new HashSet<>(ids.subList(0, Math.min(ids.size(), o.maxNodes)));
        s.aggregated = ids.size() - keep.size();
        ids.stream().filter(keep::contains).sorted().map(m::endpoint).forEach(e -> {
            Scene.Node n = endpointNode(m, e, o, tm, false);
            n.badge = degree.get(e.id()) > 1 ? String.valueOf(degree.get(e.id())) : null;
            s.add(n);
        });
        List<Edge> edges = new ArrayList<>(chosen.values());
        edges.sort(Comparator.comparing(Edge::id));
        for (Edge e : edges) {
            if (!keep.contains(e.from()) || !keep.contains(e.to())) continue;
            Scene.Edge se = new Scene.Edge(e.from(), e.to(), e.type().name(), e.heuristic() ? Scene.EdgeStyle.DASHED : Scene.EdgeStyle.SOLID,
                    e.type().directed());
            se.refId = e.id();
            se.label = e.type().label();
            se.weight = (int) Math.min(Integer.MAX_VALUE, e.count());
            s.edges.add(se);
        }
        applyPinned(s, o.pinned);
        io.attacksurfacemapper.layout.ForceLayout.layout(s, new io.attacksurfacemapper.layout.ForceLayout.Options());
        if (s.nodes.isEmpty()) {
            s.emptyMessage = m.endpointCount() == 0 ? EMPTY_PROJECT
                    : "No relations of the selected kinds between the filtered endpoints. Links, redirects and workflow steps "
                    + "appear as you browse; tick Referer or Temporal to include inferred relations.";
        }
        return s;
    }

    // ---------------------------------------------------------------- snapshot comparison

    /**
     * Directory-style tree over the union of both sides of a diff. Removed endpoints exist only in the snapshot, so
     * the tree is built from diff entries, not from the live model. Colour and outline encode the change; the badge
     * text repeats it so colour is never the only signal.
     */
    public static Scene compare(io.attacksurfacemapper.assessment.Snapshots.Diff diff, Set<String> liveIds, TextMeasure tm, boolean hideUnchanged) {
        Scene s = new Scene();
        TreeLayout.Tree tree = new TreeLayout.Tree();
        Map<String, Map<String, Object>> folders = new TreeMap<>();
        Map<String, int[]> folderCounts = new HashMap<>();
        Map<String, Scene.Node> folderNodes = new HashMap<>();
        java.util.List<io.attacksurfacemapper.assessment.Snapshots.EntryDiff> entries = new ArrayList<>(diff.entries().values());
        entries.sort(Comparator.comparing(d -> side(d).origin() + side(d).path() + " " + side(d).method()));
        for (var d : entries) {
            if (hideUnchanged && d.change() == io.attacksurfacemapper.assessment.Snapshots.Change.UNCHANGED) continue;
            var e = side(d);
            String originId = "o:" + e.origin();
            String parent = ensureFolder(s, tree, folderNodes, null, originId, e.origin(), 0, tm);
            count(folderCounts, originId, d.change());
            String[] segs = e.path().split(" ")[0].split("/");
            StringBuilder path = new StringBuilder();
            for (int i = 1; i < segs.length - 1; i++) {
                path.append('/').append(segs[i]);
                String fid = "f:" + e.origin() + path;
                parent = ensureFolder(s, tree, folderNodes, parent, fid, segs[i] + "/", i, tm);
                count(folderCounts, fid, d.change());
            }
            String last = e.path().substring(e.path().lastIndexOf('/') + 1);
            Scene.Node n = new Scene.Node("d:" + d.key(), Scene.NodeKind.ENDPOINT, last.isEmpty() ? "/" : last);
            n.method = e.method();
            n.refId = liveIds.contains(e.endpointId()) ? e.endpointId() : null;
            n.h = NODE_H;
            String badge = switch (d.change()) {
                case ADDED -> "added";
                case REMOVED -> "removed";
                case CHANGED -> "changed";
                default -> null;
            };
            n.badge = badge;
            n.fill = switch (d.change()) {
                case ADDED -> 0x2E9D6A;
                case REMOVED -> 0xA8473F;
                case CHANGED -> 0xB8860B;
                default -> -1;
            };
            n.dashedOutline = d.change() == io.attacksurfacemapper.assessment.Snapshots.Change.REMOVED;
            n.w = Math.max(90, tm.width(e.method()) * 1.12 + tm.width(n.label) + (badge == null ? 0 : tm.width(badge) + 22) + 52);
            n.tooltip = e.method() + " " + e.origin() + e.path() + "\n" + d.change().name().toLowerCase(Locale.ROOT)
                    + (d.details().isEmpty() ? "" : "\n" + String.join("\n", d.details()));
            s.add(n);
            tree.add(parent, n.id);
            s.edges.add(new Scene.Edge(parent, n.id, "TREE", Scene.EdgeStyle.TREE, false));
        }
        for (var en : folderCounts.entrySet()) {
            Scene.Node f = folderNodes.get(en.getKey());
            int[] c = en.getValue();
            StringBuilder b = new StringBuilder();
            if (c[0] > 0) b.append("+").append(c[0]).append(' ');
            if (c[1] > 0) b.append("−").append(c[1]).append(' ');
            if (c[2] > 0) b.append("~").append(c[2]);
            f.badge = b.toString().strip().isEmpty() ? null : b.toString().strip();
            if (f.badge != null) f.w += tm.width(f.badge) + 22;
        }
        TreeLayout.horizontal(s, tree);
        if (s.nodes.isEmpty()) s.emptyMessage = hideUnchanged ? "No differences between the two maps." : "Both maps are empty.";
        return s;
    }

    private static io.attacksurfacemapper.model.Snapshot.Entry side(io.attacksurfacemapper.assessment.Snapshots.EntryDiff d) {
        return d.after() != null ? d.after() : d.before();
    }

    private static String ensureFolder(Scene s, TreeLayout.Tree tree, Map<String, Scene.Node> nodes, String parent, String id, String label,
                                       int depth, TextMeasure tm) {
        if (nodes.containsKey(id)) return id;
        Scene.Node n = new Scene.Node(id, depth == 0 ? Scene.NodeKind.ORIGIN : Scene.NodeKind.FOLDER, label);
        n.h = depth == 0 ? ORIGIN_H : NODE_H;
        n.w = Math.max(60, tm.width(label) * (depth == 0 ? 1.12 : 1) + 46);
        s.add(n);
        nodes.put(id, n);
        tree.add(parent, id);
        if (parent != null) s.edges.add(new Scene.Edge(parent, id, "TREE", Scene.EdgeStyle.TREE, false));
        return id;
    }

    private static void count(Map<String, int[]> m, String id, io.attacksurfacemapper.assessment.Snapshots.Change c) {
        int[] a = m.computeIfAbsent(id, k -> new int[3]);
        switch (c) {
            case ADDED -> a[0]++;
            case REMOVED -> a[1]++;
            case CHANGED -> a[2]++;
            default -> { }
        }
    }

    public static String describeOverlay(Set<EdgeType> types) {
        StringBuilder b = new StringBuilder();
        for (EdgeType t : types) b.append(t.label().toLowerCase(Locale.ROOT)).append(", ");
        return b.length() == 0 ? "none" : b.substring(0, b.length() - 2);
    }

}
