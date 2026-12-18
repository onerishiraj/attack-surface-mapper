package io.attacksurfacemapper.graph;

import io.attacksurfacemapper.model.Endpoint;
import io.attacksurfacemapper.model.FunctionGroup;
import io.attacksurfacemapper.model.ProjectModel;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;

/**
 * Rule-based functional grouping. Produces SUGGESTED memberships with the matching rule as evidence; it never
 * confirms, and never re-suggests a membership the operator rejected.
 */
public final class GroupClassifier {
    private GroupClassifier() {}

    /** Returns the reason text when {@code rule} matches the endpoint, else null. Invalid regex never matches. */
    public static String match(FunctionGroup.Rule rule, Endpoint e) {
        if (!rule.enabled() || rule.pattern() == null || rule.pattern().isBlank()) return null;
        String path = e.template().toLowerCase(Locale.ROOT);
        try {
            return switch (rule.kind()) {
                case PATH_SEGMENT -> {
                    for (String seg : path.split("/")) {
                        if (seg.matches("(?i)" + rule.pattern())) yield "path segment \"" + seg + "\" matches " + rule.pattern();
                    }
                    yield null;
                }
                case PATH_REGEX -> Pattern.compile(rule.pattern(), Pattern.CASE_INSENSITIVE).matcher(e.template()).find()
                        ? "path matches /" + rule.pattern() + "/" : null;
                case METHOD -> e.method().equalsIgnoreCase(rule.pattern()) ? "method " + e.method() : null;
                case CONTENT_TYPE -> e.contentTypes().stream().anyMatch(c -> c.contains(rule.pattern().toLowerCase(Locale.ROOT)))
                        ? "content type contains " + rule.pattern() : null;
                case OPERATION_REGEX -> e.operation() != null && Pattern.compile(rule.pattern(), Pattern.CASE_INSENSITIVE)
                        .matcher(e.operation().label()).find() ? "operation matches /" + rule.pattern() + "/" : null;
                case RESOURCE_KIND -> e.resourceKind().name().equalsIgnoreCase(rule.pattern()) ? "resource kind " + rule.pattern() : null;
            };
        } catch (PatternSyntaxException ex) {
            return null;
        }
    }

    /** Applies all group rules to the given endpoints. Must run inside model.write(). Returns new suggestions. */
    public static int classify(ProjectModel model, List<Endpoint> eps) {
        int added = 0;
        long now = System.currentTimeMillis();
        for (FunctionGroup g : new ArrayList<>(model.groups())) {
            boolean changed = false;
            for (Endpoint e : eps) {
                if (g.members.containsKey(e.id())) continue;
                for (FunctionGroup.Rule r : g.rules) {
                    String reason = match(r, e);
                    if (reason != null) {
                        g.members.put(e.id(), new FunctionGroup.Member(FunctionGroup.MemberStatus.SUGGESTED, "rule: " + reason, now));
                        changed = true;
                        added++;
                        break;
                    }
                }
            }
            if (changed) model.putGroup(g);
        }
        return added;
    }

    /** Re-applies a group's rules after they were edited: suggestions are recomputed, human decisions are kept. */
    public static int reclassify(ProjectModel model, FunctionGroup g) {
        g.members.values().removeIf(m -> m.status() == FunctionGroup.MemberStatus.SUGGESTED);
        model.putGroup(g);
        int added = 0;
        long now = System.currentTimeMillis();
        for (Endpoint e : model.endpoints()) {
            if (g.members.containsKey(e.id())) continue;
            for (FunctionGroup.Rule r : g.rules) {
                if (!r.enabled()) continue;
                String reason = match(r, e);
                if (reason != null) {
                    g.members.put(e.id(), new FunctionGroup.Member(FunctionGroup.MemberStatus.SUGGESTED, "rule: " + reason, now));
                    added++;
                    break;
                }
            }
        }
        model.putGroup(g);
        return added;
    }

    /** Human decision on one membership (confirm, reject, or remove the decision with null). */
    public static void decide(ProjectModel model, String groupId, String endpointId, FunctionGroup.MemberStatus status, String reason) {
        FunctionGroup g = model.group(groupId);
        if (g == null) return;
        FunctionGroup copy = g.copy();
        if (status == null) copy.members.remove(endpointId);
        else copy.members.put(endpointId, new FunctionGroup.Member(status, reason == null ? "manual" : reason, System.currentTimeMillis()));
        model.putGroup(copy);
    }

    public static String validate(String regex) {
        try {
            Pattern.compile(regex);
            return null;
        } catch (PatternSyntaxException e) {
            return e.getDescription();
        }
    }
}
