package io.attacksurfacemapper.assessment;

/** Checklist category: a tracking label, not an automated test. */
public record TestCategory(String id, String name, String group, String description, int order) {}
