package io.attacksurfacemapper.ui.views;

import io.attacksurfacemapper.graph.EndpointFilter;
import io.attacksurfacemapper.model.ChangeKind;
import io.attacksurfacemapper.model.Endpoint;
import io.attacksurfacemapper.model.ProjectModel;
import io.attacksurfacemapper.model.Recording;
import io.attacksurfacemapper.project.ProjectStore;
import io.attacksurfacemapper.ui.Theme;
import io.attacksurfacemapper.ui.Ui;
import io.attacksurfacemapper.ui.UiContext;
import io.attacksurfacemapper.ui.View;

import javax.swing.DefaultComboBoxModel;
import javax.swing.JComboBox;
import javax.swing.JComponent;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.Scrollable;
import java.awt.BasicStroke;
import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.FontMetrics;
import java.awt.Graphics;
import java.awt.Graphics2D;
import java.awt.Rectangle;
import java.awt.RenderingHints;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * Sequence diagram of one workflow recording: a client lifeline and one lifeline per origin, one arrow per step in
 * capture order. Steps that started within the recording's concurrency window of the previous one are marked as
 * possibly parallel (their order is not meaningful). Status codes come from the stored exchanges.
 */
public final class SequenceView implements View {
    public record Step(int index, String endpointId, String method, String path, String origin, Integer status, long offsetMs,
                       boolean concurrent, boolean matches) {}

    private record Choice(String id, String label) {
        @Override public String toString() { return label; }
    }

    static final int ROW = 26, HEAD = 46, COL = 220, LEFT = 110;

    private final UiContext ctx;
    private final JPanel root = new JPanel(new BorderLayout());
    private final JComboBox<Choice> picker = new JComboBox<>();
    private final JLabel info = new JLabel(" ");
    private final Diagram diagram = new Diagram();
    private EndpointFilter filter = new EndpointFilter();
    private String recordingId;
    private boolean updating;
    private long generation;
    List<Step> steps = List.of();
    List<String> lanes = List.of();
    int cursor = -1;

    public SequenceView(UiContext ctx) {
        this.ctx = ctx;
        JPanel bar = new JPanel(new io.attacksurfacemapper.ui.WrapLayout(FlowLayout.LEFT, 6, 3));
        bar.add(new JLabel("Recording"));
        picker.getAccessibleContext().setAccessibleName("Workflow recording");
        picker.addActionListener(e -> {
            if (updating) return;
            Choice c = (Choice) picker.getSelectedItem();
            recordingId = c == null ? null : c.id();
            load();
        });
        bar.add(picker);
        bar.add(info);
        root.add(bar, BorderLayout.NORTH);
        JScrollPane sp = new JScrollPane(diagram);
        sp.getVerticalScrollBar().setUnitIncrement(ROW);
        root.add(sp, BorderLayout.CENTER);
        reloadRecordings();
    }

    @Override public String id() { return "sequence"; }
    @Override public String title() { return "Sequence"; }
    @Override public JComponent component() { return root; }

    @Override
    public void setFilter(EndpointFilter f) {
        filter = f;
        load();
    }

    @Override
    public void refresh(Set<ChangeKind> kinds) {
        if (kinds.contains(ChangeKind.RECORDINGS) || kinds.contains(ChangeKind.PROJECT)) {
            reloadRecordings();
            load();
        } else if (kinds.contains(ChangeKind.ENDPOINTS) || kinds.contains(ChangeKind.ANNOTATIONS)) {
            load();
        }
    }

    @Override
    public void selectionChanged(Object source) { diagram.repaint(); }

    @Override
    public void focus() { diagram.requestFocusInWindow(); }

    @Override
    public String counts() {
        long shown = steps.stream().filter(Step::matches).count();
        return recordingId == null ? "no recording" : shown + " of " + steps.size() + " steps";
    }

    public List<Step> steps() { return steps; }

    private void reloadRecordings() {
        ProjectModel m = ctx.model();
        List<Recording> recs = m.read(() -> m.recordings().stream().sorted(Comparator.comparingLong((Recording r) -> -r.started)).toList());
        DefaultComboBoxModel<Choice> model = new DefaultComboBoxModel<>();
        Choice selected = null;
        for (Recording r : recs) {
            Choice c = new Choice(r.id, r.name + " (" + r.steps.size() + " steps" + (r.state == Recording.State.RECORDING ? ", recording" : "") + ")");
            model.addElement(c);
            if (selected == null) selected = c; // newest by default
        }
        for (int i = 0; i < model.getSize(); i++) if (model.getElementAt(i).id().equals(recordingId)) selected = model.getElementAt(i);
        updating = true;
        picker.setModel(model);
        picker.setSelectedItem(selected);
        updating = false;
        recordingId = selected == null ? null : selected.id();
        picker.setEnabled(model.getSize() > 0);
    }

    /** Builds the steps in the background: recording from the model, statuses from the store. */
    void load() {
        long gen = ++generation;
        String rid = recordingId;
        EndpointFilter f = filter.copy();
        ProjectModel m = ctx.model();
        ProjectStore store = ctx.app.store();
        if (rid == null) {
            apply(List.of(), List.of(), m.read(() -> m.recordings().isEmpty())
                    ? "No recordings yet. Use Assess ▾ → Record workflow… and then use the application." : "");
            return;
        }
        ctx.background(root, "Loading the recording", () -> {
            Map<Long, ProjectStore.RecordRow> rows = store == null ? Map.of() : store.recordsOfRecording(rid);
            return m.read(() -> build(m, m.recording(rid), rows, f));
        }, r -> {
            if (gen != generation) return;
            apply(r.steps, r.lanes, r.steps.isEmpty() ? "This recording has no steps yet." : "");
        });
    }

    record Built(List<Step> steps, List<String> lanes) {}

    static Built build(ProjectModel m, Recording rec, Map<Long, ProjectStore.RecordRow> rows, EndpointFilter f) {
        if (rec == null) return new Built(List.of(), List.of());
        List<Step> out = new ArrayList<>();
        Map<String, Boolean> lanes = new LinkedHashMap<>();
        long t0 = rec.steps.isEmpty() ? 0 : rec.steps.get(0).time();
        int i = 0;
        for (Recording.Step st : rec.steps) {
            Endpoint e = st.endpointId() == null ? null : m.endpoint(st.endpointId());
            ProjectStore.RecordRow row = rows.get(st.recordId());
            String origin = e != null ? e.origin().label() : row != null ? originOf(row.url()) : "?";
            lanes.putIfAbsent(origin, true);
            out.add(new Step(++i, e == null ? null : e.id(), e != null ? e.method() : row != null ? row.method() : "?",
                    e != null ? e.displayPath() : row != null ? pathOf(row.url()) : "(unknown)", origin, row == null ? null : row.status(),
                    st.time() - t0, st.concurrent(), e != null && f.matches(m, e)));
        }
        return new Built(out, new ArrayList<>(lanes.keySet()));
    }

    private static String originOf(String url) {
        int s = url == null ? -1 : url.indexOf("://");
        if (s < 0) return "?";
        int p = url.indexOf('/', s + 3);
        return p < 0 ? url : url.substring(0, p);
    }

    private static String pathOf(String url) {
        int s = url == null ? -1 : url.indexOf("://");
        int p = s < 0 ? -1 : url.indexOf('/', s + 3);
        return p < 0 ? "/" : url.substring(p);
    }

    private void apply(List<Step> s, List<String> l, String message) {
        steps = s;
        lanes = l;
        cursor = steps.isEmpty() ? -1 : Math.min(Math.max(cursor, 0), steps.size() - 1);
        long parallel = s.stream().filter(Step::concurrent).count();
        info.setText(message.isEmpty() ? s.size() + " steps across " + l.size() + " origin(s)" + (parallel > 0 ? " · " + parallel
                + " possibly parallel (||, dashed): order not meaningful" : "") : message);
        diagram.revalidate();
        diagram.repaint();
    }

    void activate(int row) {
        if (row < 0 || row >= steps.size()) return;
        cursor = row;
        Step s = steps.get(row);
        if (s.endpointId() != null) ctx.selection.select(this, s.endpointId());
        diagram.scrollRectToVisible(new Rectangle(0, HEAD + row * ROW - ROW, 10, ROW * 3));
        diagram.repaint();
    }

    private final class Diagram extends JPanel implements Scrollable {
        Diagram() {
            setFocusable(true);
            getAccessibleContext().setAccessibleName("Sequence diagram of the selected recording");
            setToolTipText("");
            addMouseListener(new MouseAdapter() {
                @Override
                public void mousePressed(MouseEvent e) {
                    requestFocusInWindow();
                    activate((e.getY() - HEAD) / ROW);
                }
            });
            Ui.bindKey(this, "DOWN", "next", () -> activate(Math.min(steps.size() - 1, cursor + 1)));
            Ui.bindKey(this, "UP", "prev", () -> activate(Math.max(0, cursor - 1)));
            Ui.bindKey(this, "HOME", "first", () -> activate(0));
            Ui.bindKey(this, "END", "last", () -> activate(steps.size() - 1));
        }

        @Override
        public String getToolTipText(MouseEvent e) {
            int r = (e.getY() - HEAD) / ROW;
            if (e.getY() < HEAD || r < 0 || r >= steps.size()) return null;
            Step s = steps.get(r);
            return "#" + s.index() + " " + s.method() + " " + s.origin() + s.path() + (s.status() == null ? "" : " → " + s.status())
                    + " at +" + offset(s.offsetMs()) + (s.concurrent() ? " (possibly parallel with the previous step)" : "");
        }

        @Override
        public Dimension getPreferredSize() {
            return new Dimension(LEFT + COL * (lanes.size() + 1) + 200, HEAD + Math.max(1, steps.size()) * ROW + 20);
        }

        @Override public Dimension getPreferredScrollableViewportSize() { return new Dimension(900, 600); }
        @Override public int getScrollableUnitIncrement(Rectangle r, int o, int d) { return ROW; }
        @Override public int getScrollableBlockIncrement(Rectangle r, int o, int d) { return Math.max(ROW, r.height - ROW); }
        @Override public boolean getScrollableTracksViewportWidth() { return getParent() != null && getParent().getWidth() > getPreferredSize().width; }
        @Override public boolean getScrollableTracksViewportHeight() { return getParent() != null && getParent().getHeight() > getPreferredSize().height; }

        private int laneX(int lane) { return LEFT + COL / 2 + COL * lane; }

        @Override
        protected void paintComponent(Graphics g0) {
            Graphics2D g = (Graphics2D) g0.create();
            Theme t = ctx.theme();
            g.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
            g.setRenderingHint(RenderingHints.KEY_TEXT_ANTIALIASING, RenderingHints.VALUE_TEXT_ANTIALIAS_ON);
            g.setColor(t.panel);
            g.fillRect(0, 0, getWidth(), getHeight());
            Rectangle clip = g.getClipBounds() == null ? new Rectangle(0, 0, getWidth(), getHeight()) : g.getClipBounds();
            g.setFont(t.font);
            FontMetrics fm = g.getFontMetrics();
            int bottom = HEAD + steps.size() * ROW;
            Color line = t.muted, text = t.ink, accent = t.accent;
            List<String> heads = new ArrayList<>();
            heads.add("Client");
            heads.addAll(lanes);
            for (int i = 0; i < heads.size(); i++) {
                int x = laneX(i);
                g.setColor(line);
                g.setStroke(new BasicStroke(1, BasicStroke.CAP_BUTT, BasicStroke.JOIN_MITER, 10, new float[]{4, 4}, 0));
                g.drawLine(x, HEAD - 6, x, bottom);
                String h = fit(heads.get(i), fm, COL - 16);
                int w = fm.stringWidth(h) + 16;
                g.setStroke(new BasicStroke(1));
                g.setColor(t.raised);
                g.fillRoundRect(x - w / 2, 8, w, 26, 8, 8);
                g.setColor(line);
                g.drawRoundRect(x - w / 2, 8, w, 26, 8, 8);
                g.setColor(text);
                g.drawString(h, x - w / 2 + 8, 26);
            }
            int first = Math.max(0, (clip.y - HEAD) / ROW - 1), last = Math.min(steps.size() - 1, (clip.y + clip.height - HEAD) / ROW + 1);
            String sel = ctx.selection.primary();
            Set<String> selected = ctx.selection.selected();
            for (int r = first; r <= last; r++) {
                Step s = steps.get(r);
                int y = HEAD + r * ROW + ROW / 2;
                boolean hi = s.endpointId() != null && (selected.contains(s.endpointId()) || s.endpointId().equals(sel));
                if (r == cursor && isFocusOwner()) {
                    g.setColor(t.select);
                    g.fillRect(0, y - ROW / 2, getWidth(), ROW);
                } else if (hi) {
                    g.setColor(new Color(t.select.getRed(), t.select.getGreen(), t.select.getBlue(), 70));
                    g.fillRect(0, y - ROW / 2, getWidth(), ROW);
                }
                int x0 = laneX(0), x1 = laneX(1 + Math.max(0, lanes.indexOf(s.origin())));
                Color c = !s.matches() ? line : s.status() != null && s.status() >= 400 ? t.status(500) : accent;
                g.setColor(c);
                g.setStroke(s.concurrent() ? new BasicStroke(1.6f, BasicStroke.CAP_BUTT, BasicStroke.JOIN_MITER, 10, new float[]{6, 4}, 0)
                        : new BasicStroke(1.6f));
                g.drawLine(x0, y, x1 - 6, y);
                g.fillPolygon(new int[]{x1, x1 - 8, x1 - 8}, new int[]{y, y - 4, y + 4}, 3);
                g.setColor(s.matches() ? text : line);
                g.drawString("#" + s.index(), 4, y + fm.getAscent() / 2 - 2);
                g.setColor(line);
                g.drawString("+" + offset(s.offsetMs()) + (s.concurrent() ? " ||" : ""), 40, y + fm.getAscent() / 2 - 2);
                String label = s.method() + " " + s.path() + (s.status() == null ? "" : "  → " + s.status());
                int lx = x0 + 8, avail = Math.max(x1 - x0 - 20, COL * 2 - 20);
                String shown = fit(label, fm, avail);
                g.setColor(t.panel);
                g.fillRect(lx - 2, y - fm.getAscent() - 1, fm.stringWidth(shown) + 4, fm.getAscent());
                g.setColor(s.matches() ? text : line);
                g.drawString(shown, lx, y - 3);
            }
            if (steps.isEmpty()) {
                g.setColor(line);
                g.drawString(info.getText(), LEFT, HEAD + 20);
            }
            g.dispose();
        }
    }

    static String offset(long ms) {
        return ms < 1000 ? ms + " ms" : ms < 60_000 ? String.format(Locale.ROOT, "%.1f s", ms / 1000.0)
                : String.format(Locale.ROOT, "%d:%02d", ms / 60_000, (ms / 1000) % 60);
    }

    static String fit(String s, FontMetrics fm, int width) {
        if (fm.stringWidth(s) <= width) return s;
        String e = "…";
        int lo = 0, hi = s.length();
        while (lo < hi) {
            int mid = (lo + hi + 1) / 2;
            if (fm.stringWidth(s.substring(0, mid) + e) <= width) lo = mid;
            else hi = mid - 1;
        }
        return s.substring(0, lo) + e;
    }
}
