package io.attacksurfacemapper.ui.panels;

/** Test access to package-private SecurityPanel actions. */
public final class SecurityPanelAccess {
    private SecurityPanelAccess() {}

    public static void markTested(SecurityPanel p) { p.markTested(); }
    public static void createFinding(SecurityPanel p) { p.createFinding(); }
    public static void toggleDismiss(SecurityPanel p) { p.toggleDismiss(); }
    public static java.util.List<io.attacksurfacemapper.assessment.AiAnalysis> analyses(SecurityPanel p) {
        java.util.List<io.attacksurfacemapper.assessment.AiAnalysis> out = new java.util.ArrayList<>();
        for (int i = 0; i < p.analysisList.getModel().getSize(); i++) out.add(p.analysisList.getModel().getElementAt(i));
        return out;
    }
    public static String analysisText(SecurityPanel p) { return p.analysisText.getText(); }
    public static void findingFromAnalysis(SecurityPanel p) { p.findingFromAnalysis(); }
    public static void deleteAnalysis(SecurityPanel p) { p.deleteAnalysis(); }
}
