package io.attacksurfacemapper.assessment;

import io.attacksurfacemapper.model.FunctionGroup;
import io.attacksurfacemapper.model.FunctionGroup.Rule;
import io.attacksurfacemapper.model.FunctionGroup.Rule.Kind;
import io.attacksurfacemapper.model.ProjectModel;

import java.util.ArrayList;
import java.util.List;

/** Starter templates for new projects. All of them are editable; none implies a test was performed. */
public final class Defaults {
    private Defaults() {}

    public static List<TestCategory> checklist() {
        String[][] c = {
                {"authn", "Authentication", "Identity", "Login, logout, MFA, password reset, credential handling"},
                {"session", "Session management", "Identity", "Token lifetime, fixation, invalidation, cookie flags"},
                {"authz", "Authorization / IDOR", "Access control", "Horizontal and vertical access, object ownership"},
                {"input", "Input validation & injection", "Input", "SQL/NoSQL/command/template injection, parsing"},
                {"xss", "Output encoding / XSS", "Input", "Reflected, stored and DOM-based cross-site scripting"},
                {"logic", "Business logic", "Logic", "Workflow bypass, race conditions, value tampering"},
                {"files", "File handling", "Input", "Upload validation, path traversal, download authorization"},
                {"ssrf", "Server-side requests", "Input", "SSRF, URL fetchers, webhooks"},
                {"rate", "Rate limiting & abuse", "Logic", "Brute force, enumeration, resource exhaustion"},
                {"crypto", "Data protection", "Data", "Sensitive data exposure, transport security, secrets"},
                {"config", "Configuration & headers", "Platform", "Security headers, CORS, error handling, debug endpoints"},
                {"api", "API-specific", "API", "Mass assignment, excessive data exposure, GraphQL introspection/depth"}};
        List<TestCategory> out = new ArrayList<>();
        for (int i = 0; i < c.length; i++) out.add(new TestCategory(c[i][0], c[i][1], c[i][2], c[i][3], i));
        return out;
    }

    public static List<Role> roles() {
        return List.of(new Role("role-guest", "Unauthenticated", "No session", 0x9DA0A6),
                new Role("role-user", "User", "Standard account", 0x3D8BFD),
                new Role("role-admin", "Admin", "Administrative account", 0xE5534B));
    }

    public static List<FunctionGroup> groups() {
        List<FunctionGroup> g = new ArrayList<>();
        g.add(group("grp-identity", "Identity & session", 0, 0x3D8BFD,
                seg("login|logout|signin|signout|signup|register|auth|oauth2?|sso|saml|token|session|password|reset|mfa|otp|2fa|verify")));
        g.add(group("grp-account", "Account & profile", 1, 0x2EB67D, seg("account|accounts|profile|me|user|users|settings|preferences")));
        g.add(group("grp-admin", "Administration", 2, 0xE5534B, seg("admin|administrator|manage|management|internal|staff|console|dashboard")));
        g.add(group("grp-payments", "Orders & payments", 3, 0xD9A400, seg("pay|payment|payments|checkout|billing|invoice|invoices|order|orders|cart|subscription")));
        g.add(group("grp-files", "Files & import/export", 4, 0xB07CFF, seg("upload|uploads|download|downloads|file|files|attachment|attachments|export|import|media")));
        g.add(group("grp-search", "Search & listing", 5, 0x8C8F96, seg("search|query|find|filter|list")));
        FunctionGroup gql = group("grp-graphql", "GraphQL", 6, 0xE535AB, seg("graphql|gql"));
        g.add(gql);
        g.add(group("grp-health", "Health & diagnostics", 7, 0x7A7D83, seg("health|healthz|status|metrics|ping|version|debug|actuator|swagger|openapi|api-docs")));
        return g;
    }

    private static FunctionGroup group(String id, String name, int order, int color, Rule... rules) {
        FunctionGroup g = new FunctionGroup(id, name, order, color);
        g.rules.addAll(List.of(rules));
        return g;
    }

    private static Rule seg(String pattern) {
        return new Rule(io.attacksurfacemapper.domain.Ids.hex(pattern, 4), Kind.PATH_SEGMENT, pattern, true);
    }

    /** Installs templates into an empty project. Must run inside model.write(). */
    public static void installIfEmpty(ProjectModel m) {
        if (m.categories().isEmpty()) m.setCategories(checklist());
        if (m.roles().isEmpty()) roles().forEach(m::putRole);
        if (m.groups().isEmpty() && m.setting("groups.initialized") == null) {
            groups().forEach(m::putGroup);
            m.putSetting("groups.initialized", "true");
        }
    }
}
