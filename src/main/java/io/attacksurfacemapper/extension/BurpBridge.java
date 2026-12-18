package io.attacksurfacemapper.extension;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.ByteArray;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.ui.editor.EditorOptions;
import burp.api.montoya.ui.editor.HttpRequestEditor;
import burp.api.montoya.ui.editor.HttpResponseEditor;
import io.attacksurfacemapper.domain.HttpRecord;
import io.attacksurfacemapper.domain.HttpWire;
import io.attacksurfacemapper.ui.HostBridge;

import java.awt.Component;
import java.awt.Font;
import java.awt.Frame;

/** Burp implementation of the UI host: native read-only editors and explicit, user-initiated tool hand-off. */
final class BurpBridge implements HostBridge {
    private final MontoyaApi api;
    private final boolean pro;

    private final java.util.List<io.attacksurfacemapper.ai.AiProvider> aiProviders;

    BurpBridge(MontoyaApi api, boolean pro, io.attacksurfacemapper.settings.Prefs prefs) {
        this.api = api;
        this.pro = pro;
        java.util.List<io.attacksurfacemapper.ai.AiProvider> ps = new java.util.ArrayList<>();
        ps.add(new BurpAiProvider(api, pro));
        ps.addAll(io.attacksurfacemapper.ai.ExternalProviders.list(prefs, api));
        this.aiProviders = java.util.List.copyOf(ps);
    }

    @Override
    public java.util.List<io.attacksurfacemapper.ai.AiProvider> aiProviders() { return aiProviders; }

    /** Registrations made through this bridge; the lifecycle removes them on unload. */
    private final java.util.List<burp.api.montoya.core.Registration> registrations = new java.util.ArrayList<>();

    java.util.List<burp.api.montoya.core.Registration> registrations() { return java.util.List.copyOf(registrations); }

    @Override
    public boolean registerSettingsPanel(javax.swing.JComponent panel, java.util.Set<String> keywords) {
        try {
            registrations.add(api.userInterface().registerSettingsPanel(new burp.api.montoya.ui.settings.SettingsPanel() {
                @Override public javax.swing.JComponent uiComponent() { return panel; }
                @Override public java.util.Set<String> keywords() { return keywords; }
            }));
            return true;
        } catch (RuntimeException | LinkageError e) { // older Burp without settings panels: keep the dialog
            io.attacksurfacemapper.util.Log.info("Burp did not accept a settings panel (" + e.getClass().getSimpleName() + "); capture settings stay in a dialog");
            return false;
        }
    }

    @Override
    public void openSettingsWindow() { api.userInterface().openSettingsWindow(); }

    @Override
    public String captureSettingsLocation() { return "Burp Settings → Extensions → " + io.attacksurfacemapper.Product.NAME; }


    static HttpRequest toBurp(HttpRecord r) {
        HttpService svc = HttpService.httpService(r.request.origin().host(), r.request.origin().port(),
                "https".equals(r.request.origin().scheme()));
        return HttpRequest.httpRequest(svc, ByteArray.byteArray(HttpWire.toBytes(r.request)));
    }

    @Override
    public MessageViewer requestViewer() {
        HttpRequestEditor ed = api.userInterface().createHttpRequestEditor(EditorOptions.READ_ONLY);
        return new MessageViewer() {
            @Override public Component component() { return ed.uiComponent(); }
            @Override public void show(HttpRecord r) { ed.setRequest(toBurp(r)); }
            @Override public void clear() { ed.setRequest(HttpRequest.httpRequest()); }
        };
    }

    @Override
    public MessageViewer responseViewer() {
        HttpResponseEditor ed = api.userInterface().createHttpResponseEditor(EditorOptions.READ_ONLY);
        return new MessageViewer() {
            @Override public Component component() { return ed.uiComponent(); }
            @Override public void show(HttpRecord r) {
                ed.setResponse(r.response() == null ? HttpResponse.httpResponse() : HttpResponse.httpResponse(ByteArray.byteArray(HttpWire.toBytes(r.response()))));
            }
            @Override public void clear() { ed.setResponse(HttpResponse.httpResponse()); }
        };
    }

    @Override
    public String sendUnavailableReason(HttpRecord r) {
        if (r == null) return "No stored request for this item";
        if (r.request.bodyTruncated()) return "Stored request body was truncated by the capture limit; sending it would not reproduce the original";
        return null;
    }

    @Override
    public void sendToRepeater(HttpRecord r, String caption) {
        api.repeater().sendToRepeater(toBurp(r), caption);
    }

    @Override
    public void sendToIntruder(HttpRecord r) {
        api.intruder().sendToIntruder(toBurp(r));
    }

    @Override
    public boolean darkTheme() {
        return api.userInterface().currentTheme() == burp.api.montoya.ui.Theme.DARK;
    }

    @Override
    public Font displayFont() {
        return api.userInterface().currentDisplayFont();
    }

    @Override
    public Font monoFont() {
        return api.userInterface().currentEditorFont();
    }

    @Override
    public Frame ownerFrame() {
        return api.userInterface().swingUtils().suiteFrame();
    }

    @Override
    public void applyHostTheme(Component c) {
        api.userInterface().applyThemeToComponent(c);
    }

    @Override
    public String editionLabel() {
        return api.burpSuite().version().edition().displayName();
    }

    @Override
    public boolean professional() {
        return pro;
    }

    @Override
    public io.attacksurfacemapper.capture.HistorySource history() {
        return new io.attacksurfacemapper.capture.burp.BurpImporter(api);
    }
}
