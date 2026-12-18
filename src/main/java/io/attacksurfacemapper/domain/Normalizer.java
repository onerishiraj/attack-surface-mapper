package io.attacksurfacemapper.domain;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Conservative route normalization. Only segments that are very likely identifiers are templated; API version
 * segments, short words and literal exceptions are kept. Original values remain in observations and examples.
 */
public final class Normalizer {
    private static final Pattern NUMERIC = Pattern.compile("\\d{1,19}");
    private static final Pattern UUID = Pattern.compile("[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}");
    private static final Pattern HEX = Pattern.compile("[0-9a-fA-F]{16,128}");
    private static final Pattern TOKEN = Pattern.compile("[A-Za-z0-9_\\-]{32,512}");
    private static final Pattern VERSION = Pattern.compile("(?i)v\\d+(\\.\\d+)*([a-z]+\\d*)?");
    private static final Set<String> VERSION_PARENTS = Set.of("api", "apis", "rest", "service", "services", "version", "versions");

    public record Settings(boolean numeric, boolean uuid, boolean hash, boolean token,
                           List<String> literalExceptions, List<PathRule> rules) {
        public static Settings defaults() {
            return new Settings(true, true, true, true, List.of(), List.of());
        }

        public Settings withRules(List<PathRule> newRules) {
            return new Settings(numeric, uuid, hash, token, literalExceptions, List.copyOf(newRules));
        }

        public Settings withLiteralExceptions(List<String> ex) {
            return new Settings(numeric, uuid, hash, token, List.copyOf(ex), rules);
        }

        /** Fingerprint stored with snapshots so comparisons can warn when normalization differs. */
        public String fingerprint() {
            return Ids.hex(numeric + "|" + uuid + "|" + hash + "|" + token + "|" + literalExceptions + "|" + rules, 6);
        }
    }

    private final Settings settings;
    private final List<Pattern> exceptionPatterns;
    private final List<CompiledRule> compiledRules;

    private record CompiledRule(PathRule rule, Pattern pattern) {}

    public Normalizer(Settings settings) {
        this.settings = settings;
        List<Pattern> ex = new ArrayList<>();
        for (String e : settings.literalExceptions()) {
            if (e == null || e.isBlank()) continue;
            try {
                ex.add(e.startsWith("re:") ? Pattern.compile(e.substring(3)) : Pattern.compile(Pattern.quote(e)));
            } catch (RuntimeException ignored) {
                // invalid regex is rejected in the settings UI; skip defensively here
            }
        }
        this.exceptionPatterns = List.copyOf(ex);
        List<CompiledRule> rules = new ArrayList<>();
        for (PathRule r : settings.rules()) {
            if (r.enabled()) rules.add(new CompiledRule(r, r.compiled()));
        }
        this.compiledRules = List.copyOf(rules);
    }

    public Settings settings() {
        return settings;
    }

    public RouteTemplate normalize(Origin origin, String path) {
        UrlParts parts = UrlParts.parseTarget(path);
        for (CompiledRule cr : compiledRules) {
            if (!cr.rule().appliesTo(origin)) continue;
            Matcher m = cr.pattern().matcher(parts.path());
            if (!m.matches()) continue;
            if (cr.rule().action() == PathRule.Action.KEEP_LITERAL) {
                List<RouteTemplate.Segment> segs = new ArrayList<>();
                for (String s : parts.segments()) segs.add(new RouteTemplate.Segment(s, s, RouteTemplate.Kind.LITERAL));
                return new RouteTemplate(parts.path(), segs, true);
            }
            return applyTemplateRule(parts, cr.rule());
        }
        List<String> raw = parts.segments();
        List<RouteTemplate.Segment> segs = new ArrayList<>(raw.size());
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < raw.size(); i++) {
            String s = raw.get(i);
            String prev = i > 0 ? raw.get(i - 1).toLowerCase(Locale.ROOT) : null;
            RouteTemplate.Kind kind = classify(s, i, prev);
            String norm = switch (kind) {
                case NUMERIC -> "{id}";
                case UUID -> "{uuid}";
                case HASH -> "{hash}";
                case TOKEN -> "{token}";
                default -> s;
            };
            segs.add(new RouteTemplate.Segment(s, norm, kind));
            sb.append('/').append(norm);
        }
        String template = sb.isEmpty() ? "/" : sb.toString();
        return new RouteTemplate(template, segs, false);
    }

    private RouteTemplate applyTemplateRule(UrlParts parts, PathRule rule) {
        List<String> raw = parts.segments();
        List<String> tpl = UrlParts.parseTarget(rule.template()).segments();
        List<RouteTemplate.Segment> segs = new ArrayList<>();
        for (int i = 0; i < raw.size(); i++) {
            String t = i < tpl.size() ? tpl.get(i) : raw.get(i);
            boolean placeholder = t.startsWith("{") && t.endsWith("}");
            segs.add(new RouteTemplate.Segment(raw.get(i), placeholder ? t : raw.get(i),
                    placeholder ? RouteTemplate.Kind.RULE : RouteTemplate.Kind.LITERAL));
        }
        StringBuilder sb = new StringBuilder();
        for (RouteTemplate.Segment s : segs) sb.append('/').append(s.normalized());
        return new RouteTemplate(sb.isEmpty() ? "/" : sb.toString(), segs, false);
    }

    RouteTemplate.Kind classify(String seg, int index, String previous) {
        if (seg.isEmpty() || seg.length() > 512) return RouteTemplate.Kind.LITERAL;
        for (Pattern p : exceptionPatterns) {
            if (p.matcher(seg).matches()) return RouteTemplate.Kind.LITERAL;
        }
        if (VERSION.matcher(seg).matches()) return RouteTemplate.Kind.LITERAL;
        if (settings.numeric() && NUMERIC.matcher(seg).matches()) {
            // "/api/2/..." or a short leading number is far more likely a version than an object id
            boolean versionPosition = (previous != null && VERSION_PARENTS.contains(previous) && seg.length() <= 2)
                    || (index == 0 && seg.length() <= 1);
            return versionPosition ? RouteTemplate.Kind.LITERAL : RouteTemplate.Kind.NUMERIC;
        }
        if (settings.uuid() && UUID.matcher(seg).matches()) return RouteTemplate.Kind.UUID;
        if (settings.hash() && HEX.matcher(seg).matches() && hasDigitAndLetter(seg)) return RouteTemplate.Kind.HASH;
        if (settings.token() && TOKEN.matcher(seg).matches() && mixedToken(seg)) return RouteTemplate.Kind.TOKEN;
        return RouteTemplate.Kind.LITERAL;
    }

    private static boolean hasDigitAndLetter(String s) {
        boolean d = false, l = false;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (Character.isDigit(c)) d = true;
            else if (Character.isLetter(c)) l = true;
        }
        return d && l;
    }

    /** Long random-looking token: digits, upper and lower case all present and few separators (not a slug). */
    private static boolean mixedToken(String s) {
        boolean d = false, u = false, lo = false;
        int sep = 0;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (Character.isDigit(c)) d = true;
            else if (Character.isUpperCase(c)) u = true;
            else if (Character.isLowerCase(c)) lo = true;
            else sep++;
        }
        return d && u && lo && sep <= 2;
    }
}
