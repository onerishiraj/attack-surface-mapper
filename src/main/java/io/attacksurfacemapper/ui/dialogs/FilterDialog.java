package io.attacksurfacemapper.ui.dialogs;

import io.attacksurfacemapper.domain.EvidenceLevel;
import io.attacksurfacemapper.domain.ParamLocation;
import io.attacksurfacemapper.domain.Provenance;
import io.attacksurfacemapper.domain.ResourceKind;
import io.attacksurfacemapper.domain.ToolKind;
import io.attacksurfacemapper.graph.EndpointFilter;
import io.attacksurfacemapper.model.Endpoint;
import io.attacksurfacemapper.model.FunctionGroup;
import io.attacksurfacemapper.model.ProjectModel;
import io.attacksurfacemapper.ui.Ui;
import io.attacksurfacemapper.ui.UiContext;

import javax.swing.BorderFactory;
import javax.swing.BoxLayout;
import javax.swing.JCheckBox;
import javax.swing.JComboBox;
import javax.swing.JComponent;
import javax.swing.JDialog;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTextField;
import java.awt.BorderLayout;
import java.awt.FlowLayout;
import java.awt.GridLayout;
import java.awt.Window;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.function.Function;

/** All filter criteria. Within a section values are OR-ed; sections are AND-ed. Applies to one window only. */
public final class FilterDialog extends JDialog {
    private final EndpointFilter f;
    private EndpointFilter result;
    private final List<Runnable> appliers = new ArrayList<>();

    public FilterDialog(Window owner, UiContext ctx, EndpointFilter current) {
        super(io.attacksurfacemapper.ui.Ui.owner(owner, ctx), "Filters — this window", ModalityType.APPLICATION_MODAL);
        this.f = current;
        ProjectModel m = ctx.model();
        record Facets(Set<String> methods, Set<String> origins, Set<String> sessions, Set<String> tags, Map<String, String> roles,
                      Map<String, String> groups) {}
        Facets fc = m.read(() -> {
            Set<String> me = new TreeSet<>(), or = new TreeSet<>(), se = new TreeSet<>(), tg = new TreeSet<>();
            for (Endpoint e : m.endpoints()) {
                me.add(e.method());
                or.add(e.origin().key());
                se.addAll(e.sessions());
            }
            m.annotations().forEach(a -> tg.addAll(a.tags()));
            Map<String, String> ro = new LinkedHashMap<>();
            m.roles().forEach(r -> ro.put(r.id(), r.name()));
            Map<String, String> gr = new LinkedHashMap<>();
            m.groups().stream().sorted((a, b) -> Integer.compare(a.order, b.order)).forEach((FunctionGroup g) -> gr.put(g.id, g.name));
            gr.put("uncategorized", "Uncategorized");
            return new Facets(me, or, se, tg, ro, gr);
        });

        JPanel body = new JPanel();
        body.setLayout(new BoxLayout(body, BoxLayout.Y_AXIS));
        Ui.pad(body, 8, 12);
        body.add(section("Method", checks(fc.methods(), x -> x, f.methods)));
        JPanel statusPanel = checks(List.of(EndpointFilter.StatusClass.values()), s -> s == EndpointFilter.StatusClass.NONE ? "No response"
                : s.name().substring(1).toLowerCase(), f.statuses);
        JComboBox<EndpointFilter.StatusMode> mode = new JComboBox<>(EndpointFilter.StatusMode.values());
        mode.setSelectedItem(f.statusMode);
        appliers.add(() -> f.statusMode = (EndpointFilter.StatusMode) mode.getSelectedItem());
        statusPanel.add(new JLabel("match"));
        statusPanel.add(mode);
        body.add(section("Status", statusPanel));
        body.add(section("Resource kind (empty = all except hidden types below)", checks(List.of(ResourceKind.values()), ResourceKind::label, f.kinds)));
        JCheckBox hideStatic = bool("Hide images, styles, fonts, media", f.hideStatic, v -> f.hideStatic = v);
        JCheckBox hideScripts = bool("Hide JavaScript and source maps", f.hideScripts, v -> f.hideScripts = v);
        body.add(section("Default hiding", row(hideStatic, hideScripts)));
        body.add(section("Evidence", checks(List.of(EvidenceLevel.values()), EvidenceLevel::label, f.evidence)));
        body.add(section("Origin", checks(fc.origins(), x -> x, f.origins)));
        body.add(section("Source", checks(List.of(Provenance.values()), Provenance::label, f.provenance)));
        body.add(section("Burp tool", checks(List.of(ToolKind.values()), ToolKind::label, f.tools)));
        if (!fc.roles().isEmpty()) body.add(section("Role", mapChecks(fc.roles(), f.roles)));
        if (!fc.sessions().isEmpty()) body.add(section("Session", checks(fc.sessions(), x -> x, f.sessions)));
        body.add(section("Function", mapChecks(fc.groups(), f.groups)));
        if (!fc.tags().isEmpty()) body.add(section("Tag", checks(fc.tags(), t -> "#" + t, f.tags)));
        JTextField pname = new JTextField(f.paramName, 16);
        appliers.add(() -> f.paramName = pname.getText().strip());
        JPanel params = checks(List.of(ParamLocation.values()), ParamLocation::label, f.paramLocations);
        params.add(new JLabel("name contains"));
        params.add(pname);
        body.add(section("Parameters", params));
        JComboBox<EndpointFilter.TestFilter> test = new JComboBox<>(EndpointFilter.TestFilter.values());
        test.setSelectedItem(f.test);
        appliers.add(() -> f.test = (EndpointFilter.TestFilter) test.getSelectedItem());
        body.add(section("Assessment", row(new JLabel("Test status"), test,
                bool("Bookmarked", f.bookmarkedOnly, v -> f.bookmarkedOnly = v),
                bool("Has notes", f.notesOnly, v -> f.notesOnly = v),
                bool("State-changing methods", f.stateChangingOnly, v -> f.stateChangingOnly = v),
                bool("Show hidden endpoints", f.showHidden, v -> f.showHidden = v))));

        JScrollPane sp = new JScrollPane(body);
        sp.getVerticalScrollBar().setUnitIncrement(16);
        sp.setBorder(null);
        add(sp, BorderLayout.CENTER);
        JPanel buttons = new JPanel(new FlowLayout(FlowLayout.RIGHT));
        buttons.add(Ui.button("Clear all", null, e -> {
            result = new EndpointFilter();
            result.text = f.text;
            dispose();
        }));
        buttons.add(Ui.button("Cancel", null, e -> dispose()));
        var apply = Ui.button("Apply", null, e -> {
            appliers.forEach(Runnable::run);
            f.preset = EndpointFilter.Preset.ALL;
            result = f;
            dispose();
        });
        buttons.add(apply);
        getRootPane().setDefaultButton(apply);
        Ui.bindKey(getRootPane(), "ESCAPE", "close", this::dispose);
        add(buttons, BorderLayout.SOUTH);
        setSize(720, 640);
        setLocationRelativeTo(owner);
    }

    public EndpointFilter result() { return result; }

    private static JPanel section(String title, JComponent content) {
        JPanel p = new JPanel(new BorderLayout());
        p.setBorder(BorderFactory.createTitledBorder(title));
        p.add(content, BorderLayout.CENTER);
        p.setAlignmentX(LEFT_ALIGNMENT);
        return p;
    }

    private static JPanel row(JComponent... cs) {
        JPanel p = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 2));
        for (JComponent c : cs) p.add(c);
        return p;
    }

    private JCheckBox bool(String label, boolean value, java.util.function.Consumer<Boolean> set) {
        JCheckBox c = new JCheckBox(label, value);
        appliers.add(() -> set.accept(c.isSelected()));
        return c;
    }

    private <T> JPanel checks(Collection<T> values, Function<T, String> label, Set<T> target) {
        JPanel p = new JPanel(values.size() > 8 ? new GridLayout(0, 4, 6, 2) : new FlowLayout(FlowLayout.LEFT, 8, 2));
        for (T v : values) {
            JCheckBox c = new JCheckBox(label.apply(v), target.contains(v));
            c.putClientProperty("html.disable", Boolean.TRUE);
            appliers.add(() -> {
                if (c.isSelected()) target.add(v);
                else target.remove(v);
            });
            p.add(c);
        }
        if (values.isEmpty()) p.add(new JLabel("none observed"));
        return p;
    }

    private JPanel mapChecks(Map<String, String> values, Set<String> target) {
        JPanel p = new JPanel(values.size() > 8 ? new GridLayout(0, 4, 6, 2) : new FlowLayout(FlowLayout.LEFT, 8, 2));
        values.forEach((id, name) -> {
            JCheckBox c = new JCheckBox(name, target.contains(id));
            c.putClientProperty("html.disable", Boolean.TRUE);
            appliers.add(() -> {
                if (c.isSelected()) target.add(id);
                else target.remove(id);
            });
            p.add(c);
        });
        return p;
    }
}
