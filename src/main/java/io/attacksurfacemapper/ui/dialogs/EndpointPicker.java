package io.attacksurfacemapper.ui.dialogs;

import io.attacksurfacemapper.model.Endpoint;
import io.attacksurfacemapper.ui.Ui;
import io.attacksurfacemapper.ui.UiContext;

import javax.swing.DefaultListModel;
import javax.swing.JDialog;
import javax.swing.JList;
import javax.swing.JScrollPane;
import javax.swing.JTextField;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;
import java.awt.BorderLayout;
import java.awt.FlowLayout;
import java.awt.Window;
import java.util.List;
import java.util.Locale;

/** Searchable endpoint chooser. */
public final class EndpointPicker extends JDialog {
    private record Item(String id, String text, String lower) {
        static Item of(String id, String text) { return new Item(id, text, text.toLowerCase(Locale.ROOT)); }
        @Override public String toString() { return text; }
    }

    private final List<Item> all;
    private final DefaultListModel<Item> shown = new DefaultListModel<>();
    private final JList<Item> list = new JList<>(shown);
    private String result;
    /** Filtering waits until typing pauses, like the workspace search field, so large projects don't lag. */
    static final int DEBOUNCE_MS = 150;
    private final javax.swing.Timer debounce;
    private int filterRuns;

    public EndpointPicker(Window owner, UiContext ctx, String title) {
        super(io.attacksurfacemapper.ui.Ui.owner(owner, ctx), title, ModalityType.APPLICATION_MODAL);
        all = ctx.model().read(() -> ctx.model().endpoints().stream()
                .sorted(java.util.Comparator.comparing((Endpoint e) -> e.origin().label()).thenComparing(Endpoint::displayPath))
                .map(e -> Item.of(e.id(), e.method() + "  " + e.origin().label() + e.displayPath())).toList());
        JTextField q = new JTextField();
        q.getAccessibleContext().setAccessibleName("Filter endpoints");
        debounce = new javax.swing.Timer(DEBOUNCE_MS, e -> filter(q.getText()));
        debounce.setRepeats(false);
        q.getDocument().addDocumentListener(new DocumentListener() {
            public void insertUpdate(DocumentEvent e) { debounce.restart(); }
            public void removeUpdate(DocumentEvent e) { debounce.restart(); }
            public void changedUpdate(DocumentEvent e) { debounce.restart(); }
        });
        q.addActionListener(e -> {
            if (debounce.isRunning()) { debounce.stop(); filter(q.getText()); } // Enter acts on what was typed
            if (!shown.isEmpty()) { list.setSelectedIndex(0); choose(); }
        });
        list.addMouseListener(new java.awt.event.MouseAdapter() {
            @Override
            public void mouseClicked(java.awt.event.MouseEvent e) {
                if (e.getClickCount() == 2) choose();
            }
        });
        list.setCellRenderer((l, v, i, s, f) -> {
            javax.swing.JLabel lab = Ui.plain(v.text());
            lab.setOpaque(true);
            lab.setBackground(s ? l.getSelectionBackground() : l.getBackground());
            lab.setForeground(s ? l.getSelectionForeground() : l.getForeground());
            return lab;
        });
        add(q, BorderLayout.NORTH);
        add(new JScrollPane(list), BorderLayout.CENTER);
        javax.swing.JPanel b = new javax.swing.JPanel(new FlowLayout(FlowLayout.RIGHT));
        b.add(Ui.button("Cancel", null, e -> dispose()));
        b.add(Ui.button("Choose", null, e -> choose()));
        add(b, BorderLayout.SOUTH);
        Ui.bindKey(getRootPane(), "ESCAPE", "close", this::dispose);
        filter("");
        setSize(640, 480);
        setLocationRelativeTo(owner);
    }

    private void filter(String q) {
        filterRuns++;
        String s = q.toLowerCase(Locale.ROOT).strip();
        shown.clear();
        int n = 0;
        for (Item i : all) {
            if (s.isEmpty() || i.lower().contains(s)) {
                shown.addElement(i);
                if (++n >= 2000) break;
            }
        }
    }

    private void choose() {
        Item i = list.getSelectedValue();
        if (i != null) {
            result = i.id();
            dispose();
        }
    }

    public String result() { return result; }

    @Override
    public void dispose() {
        debounce.stop();
        super.dispose();
    }

    /** For tests: how many times the list was filtered, and how many items are shown. */
    int filterRuns() { return filterRuns; }
    int shownCount() { return shown.size(); }
}
