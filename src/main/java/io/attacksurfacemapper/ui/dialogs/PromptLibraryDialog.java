package io.attacksurfacemapper.ui.dialogs;

import io.attacksurfacemapper.ai.PromptLibrary;
import io.attacksurfacemapper.ai.PromptTemplate;
import io.attacksurfacemapper.ui.Ui;
import io.attacksurfacemapper.ui.UiContext;

import javax.swing.BorderFactory;
import javax.swing.DefaultListModel;
import javax.swing.JButton;
import javax.swing.JDialog;
import javax.swing.JList;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JSplitPane;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.ListSelectionModel;
import java.awt.BorderLayout;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.Insets;
import java.awt.Window;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

/** Edit the saved AI prompts. Built-ins can be changed and reset; your own prompts can be added and deleted. */
public final class PromptLibraryDialog extends JDialog {
    private final UiContext ctx;
    final DefaultListModel<PromptTemplate> items = new DefaultListModel<>();
    final JList<PromptTemplate> list = new JList<>(items);
    final JTextField name = new JTextField(30), description = new JTextField(30);
    final JTextArea instructions = new JTextArea(16, 60);
    final JButton delete, reset;
    private PromptTemplate editing;

    public PromptLibraryDialog(Window owner, UiContext ctx) {
        super(io.attacksurfacemapper.ui.Ui.owner(owner, ctx), "AI prompt library", ModalityType.APPLICATION_MODAL);
        this.ctx = ctx;
        PromptLibrary.load(ctx.app.prefs()).forEach(items::addElement);
        list.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        list.getAccessibleContext().setAccessibleName("Prompts");
        name.getAccessibleContext().setAccessibleName("Prompt name");
        description.getAccessibleContext().setAccessibleName("Prompt description");
        instructions.getAccessibleContext().setAccessibleName("Prompt text");
        instructions.setLineWrap(true);
        instructions.setWrapStyleWord(true);
        instructions.setFont(ctx.theme().mono);

        JPanel form = new JPanel(new GridBagLayout());
        GridBagConstraints g = new GridBagConstraints();
        g.insets = new Insets(3, 6, 3, 6);
        g.anchor = GridBagConstraints.NORTHWEST;
        g.gridx = 0; g.gridy = 0; form.add(Ui.plain("Name"), g);
        g.gridx = 1; g.weightx = 1; g.fill = GridBagConstraints.HORIZONTAL; form.add(name, g);
        g.gridx = 0; g.gridy = 1; g.weightx = 0; g.fill = GridBagConstraints.NONE; form.add(Ui.plain("Description"), g);
        g.gridx = 1; g.weightx = 1; g.fill = GridBagConstraints.HORIZONTAL; form.add(description, g);
        g.gridx = 0; g.gridy = 2; g.weightx = 0; g.fill = GridBagConstraints.NONE; form.add(Ui.plain("Prompt"), g);
        g.gridx = 1; g.weighty = 1; g.weightx = 1; g.fill = GridBagConstraints.BOTH; form.add(new JScrollPane(instructions), g);
        g.gridx = 1; g.gridy = 3; g.weighty = 0; g.fill = GridBagConstraints.HORIZONTAL;
        form.add(Ui.muted("<html>Variables: {{endpoint}} {{request}} {{response}} {{parameters}} {{auth}} {{scenarios}} {{scenario}} "
                + "{{notes}}. Each is replaced by data from the project, wrapped as untrusted data and redacted unless you turn "
                + "redaction off when sending.</html>", ctx.theme()), g);

        JPanel left = new JPanel(new BorderLayout(4, 4));
        left.add(new JScrollPane(list), BorderLayout.CENTER);
        JPanel lb = new JPanel(new FlowLayout(FlowLayout.LEFT, 4, 2));
        lb.add(Ui.button("New", "Add a prompt of your own", e -> add()));
        delete = Ui.button("Delete", "Delete this prompt (your own prompts only)", e -> deleteSelected());
        reset = Ui.button("Reset", "Restore the built-in text", e -> resetSelected());
        lb.add(delete);
        lb.add(reset);
        left.add(lb, BorderLayout.SOUTH);
        left.setPreferredSize(new Dimension(240, 300));
        JSplitPane split = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, left, form);
        split.setBorder(BorderFactory.createEmptyBorder(8, 8, 4, 8));
        add(split, BorderLayout.CENTER);

        JPanel buttons = new JPanel(new FlowLayout(FlowLayout.RIGHT));
        buttons.add(Ui.button("Save", "Save the prompt library", e -> { save(); dispose(); }));
        buttons.add(Ui.button("Cancel", null, e -> dispose()));
        add(buttons, BorderLayout.SOUTH);
        list.addListSelectionListener(e -> { if (!e.getValueIsAdjusting()) select(list.getSelectedValue()); });
        list.setSelectedIndex(0);
        Ui.bindKey(getRootPane(), "ESCAPE", "close", this::dispose);
        pack();
        setLocationRelativeTo(owner);
    }

    /** Copies the form back into the list entry being edited. */
    void commit() {
        if (editing == null) return;
        int i = items.indexOf(editing);
        if (i < 0) return;
        String n = name.getText().strip();
        PromptTemplate t = editing.withText(n.isEmpty() ? editing.name() : n, description.getText().strip(), instructions.getText());
        editing = t;
        items.set(i, t);
    }

    private void select(PromptTemplate t) {
        if (t == editing) return;
        commit();
        editing = t;
        boolean has = t != null;
        name.setText(has ? t.name() : "");
        description.setText(has ? t.description() : "");
        instructions.setText(has ? t.instructions() : "");
        instructions.setCaretPosition(0);
        delete.setEnabled(has && !t.builtIn());
        reset.setEnabled(has && t.builtIn());
    }

    void add() {
        commit();
        PromptTemplate t = new PromptTemplate("user-" + UUID.randomUUID().toString().substring(0, 8), "New prompt", "",
                "Endpoint:\n{{endpoint}}\n\nRequest:\n{{request}}\n\nResponse:\n{{response}}\n\n", false);
        items.addElement(t);
        list.setSelectedValue(t, true);
    }

    void deleteSelected() {
        PromptTemplate t = list.getSelectedValue();
        if (t == null || t.builtIn()) return;
        if (JOptionPane.showConfirmDialog(this, "Delete \"" + t.name() + "\"?", "Delete prompt", JOptionPane.OK_CANCEL_OPTION)
                != JOptionPane.OK_OPTION) return;
        editing = null;
        items.removeElement(t);
        list.setSelectedIndex(0);
    }

    void resetSelected() {
        PromptTemplate t = list.getSelectedValue();
        PromptTemplate orig = t == null ? null : PromptLibrary.builtIn(t.id());
        if (orig == null) return;
        int i = items.indexOf(t);
        editing = null;
        items.set(i, orig);
        list.setSelectedIndex(i);
        select(orig);
    }

    void save() {
        commit();
        List<PromptTemplate> out = new ArrayList<>();
        for (int i = 0; i < items.size(); i++) out.add(items.get(i));
        PromptLibrary.save(ctx.app.prefs(), out);
    }
}
