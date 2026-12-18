package io.attacksurfacemapper.ui.panels;

import io.attacksurfacemapper.graph.EndpointFilter;
import io.attacksurfacemapper.model.Endpoint;
import io.attacksurfacemapper.model.ProjectModel;
import io.attacksurfacemapper.ui.Theme;
import io.attacksurfacemapper.ui.UiContext;

import javax.swing.JLabel;
import javax.swing.JScrollPane;
import javax.swing.JTree;
import javax.swing.tree.DefaultMutableTreeNode;
import javax.swing.tree.DefaultTreeCellRenderer;
import javax.swing.tree.DefaultTreeModel;
import javax.swing.tree.TreePath;
import javax.swing.tree.TreeSelectionModel;
import java.awt.Component;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;

/** Origin → path segment → endpoint tree for quick navigation; follows the window's filter. */
public final class NavTree extends JScrollPane {
    /** Tree node payload. endpointId is null for origin/folder nodes. */
    public record Item(String label, String endpointId, String method, Integer status, int count) {
        @Override
        public String toString() { return label; }
    }

    private final UiContext ctx;
    private final JTree tree = new JTree();
    private EndpointFilter filter = new EndpointFilter();
    private boolean adjusting;

    public NavTree(UiContext ctx) {
        this.ctx = ctx;
        tree.setModel(new DefaultTreeModel(new DefaultMutableTreeNode(new Item("root", null, null, null, 0))));
        setViewportView(tree);
        tree.setRootVisible(false);
        tree.setShowsRootHandles(true);
        tree.getSelectionModel().setSelectionMode(TreeSelectionModel.SINGLE_TREE_SELECTION);
        tree.setCellRenderer(new Renderer(ctx.theme()));
        tree.getAccessibleContext().setAccessibleName("Endpoint navigation tree");
        tree.addTreeSelectionListener(e -> {
            if (adjusting) return;
            TreePath p = e.getNewLeadSelectionPath();
            if (p == null) return;
            Object uo = ((DefaultMutableTreeNode) p.getLastPathComponent()).getUserObject();
            if (uo instanceof Item it && it.endpointId() != null) ctx.selection.select(this, it.endpointId());
        });
        setMinimumSize(new java.awt.Dimension(180, 100));
        reload();
    }

    public JTree tree() { return tree; }

    public void setFilter(EndpointFilter f) {
        filter = f;
        reload();
    }

    public void reload() {
        ProjectModel m = ctx.model();
        EndpointFilter f = filter;
        DefaultMutableTreeNode root = m.read(() -> build(m, f));
        Set<String> expanded = expandedKeys();
        adjusting = true;
        try {
            tree.setModel(new DefaultTreeModel(root));
            if (expanded.isEmpty()) {
                for (int i = 0; i < root.getChildCount(); i++) tree.expandPath(new TreePath(((DefaultMutableTreeNode) root.getChildAt(i)).getPath()));
            } else restoreExpanded(root, expanded);
            selectionChanged(null);
        } finally {
            adjusting = false;
        }
    }

    public static DefaultMutableTreeNode build(ProjectModel m, EndpointFilter f) {
        Map<String, Folder> origins = new TreeMap<>();
        for (Endpoint e : m.endpoints()) {
            if (!f.matches(m, e)) continue;
            Folder o = origins.computeIfAbsent(e.origin().label(), k -> new Folder());
            String[] segs = e.template().split("/");
            Folder cur = o;
            for (int i = 1; i < segs.length - 1; i++) cur = cur.children.computeIfAbsent(segs[i] + "/", k -> new Folder());
            cur.endpoints.add(e);
        }
        DefaultMutableTreeNode root = new DefaultMutableTreeNode(new Item("root", null, null, null, 0));
        origins.forEach((label, folder) -> root.add(toNode(label, folder)));
        return root;
    }

    private static DefaultMutableTreeNode toNode(String label, Folder f) {
        DefaultMutableTreeNode n = new DefaultMutableTreeNode(new Item(label, null, null, null, f.size()));
        f.children.forEach((k, v) -> n.add(toNode(k, v)));
        f.endpoints.sort((a, b) -> a.displayPath().compareTo(b.displayPath()) != 0 ? a.displayPath().compareTo(b.displayPath())
                : a.method().compareTo(b.method()));
        for (Endpoint e : f.endpoints) {
            String last = e.template().substring(e.template().lastIndexOf('/') + 1);
            if (last.isEmpty()) last = "/";
            if (e.operation() != null) last += " · " + e.operation().label();
            n.add(new DefaultMutableTreeNode(new Item(last, e.id(), e.method(), e.lastStatus(), (int) Math.min(Integer.MAX_VALUE, e.count()))));
        }
        return n;
    }

    private static final class Folder {
        final Map<String, Folder> children = new TreeMap<>();
        final List<Endpoint> endpoints = new ArrayList<>();

        int size() {
            int n = endpoints.size();
            for (Folder c : children.values()) n += c.size();
            return n;
        }
    }

    private Set<String> expandedKeys() {
        Set<String> out = new HashSet<>();
        Enumeration<TreePath> en = tree.getExpandedDescendants(new TreePath(tree.getModel().getRoot()));
        if (en != null) while (en.hasMoreElements()) out.add(key(en.nextElement()));
        return out;
    }

    private void restoreExpanded(DefaultMutableTreeNode root, Set<String> keys) {
        Enumeration<javax.swing.tree.TreeNode> en = root.breadthFirstEnumeration();
        while (en.hasMoreElements()) {
            DefaultMutableTreeNode n = (DefaultMutableTreeNode) en.nextElement();
            if (n.isLeaf()) continue;
            TreePath p = new TreePath(n.getPath());
            if (keys.contains(key(p))) tree.expandPath(p);
        }
    }

    private static String key(TreePath p) {
        StringBuilder b = new StringBuilder();
        for (Object o : p.getPath()) b.append(((DefaultMutableTreeNode) o).getUserObject()).append('\u0001');
        return b.toString();
    }

    public void selectionChanged(Object source) {
        if (source == this) return;
        String id = ctx.selection.primary();
        if (id == null) return;
        DefaultMutableTreeNode root = (DefaultMutableTreeNode) tree.getModel().getRoot();
        Enumeration<javax.swing.tree.TreeNode> en = root.depthFirstEnumeration();
        while (en.hasMoreElements()) {
            DefaultMutableTreeNode n = (DefaultMutableTreeNode) en.nextElement();
            if (n.getUserObject() instanceof Item it && id.equals(it.endpointId())) {
                boolean was = adjusting;
                adjusting = true;
                TreePath p = new TreePath(n.getPath());
                tree.setSelectionPath(p);
                tree.scrollPathToVisible(p);
                adjusting = was;
                return;
            }
        }
    }

    static final class Renderer extends DefaultTreeCellRenderer {
        private final Theme theme;

        Renderer(Theme theme) {
            this.theme = theme;
            putClientProperty("html.disable", Boolean.TRUE);
        }

        @Override
        public Component getTreeCellRendererComponent(JTree t, Object value, boolean sel, boolean exp, boolean leaf, int row, boolean focus) {
            Object uo = value instanceof DefaultMutableTreeNode n ? n.getUserObject() : value;
            Item it = uo instanceof Item i ? i : null;
            if (it == null) return super.getTreeCellRendererComponent(t, String.valueOf(uo), sel, exp, leaf, row, focus);
            String text = it == null ? "" : it.endpointId() == null ? it.label() + "  (" + it.count() + ")"
                    : it.method() + "  " + it.label() + (it.status() == null ? "" : "  " + it.status());
            JLabel l = (JLabel) super.getTreeCellRendererComponent(t, text, sel, exp, leaf, row, focus);
            if (it != null && it.endpointId() != null && !sel) l.setForeground(theme.method(it.method()));
            l.setIcon(null);
            return l;
        }
    }

}
