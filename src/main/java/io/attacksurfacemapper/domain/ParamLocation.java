package io.attacksurfacemapper.domain;

public enum ParamLocation {
    PATH("Path"), QUERY("Query"), HEADER("Header"), COOKIE("Cookie"), FORM("Form"), MULTIPART("Multipart"), JSON("JSON"), XML("XML"),
    GRAPHQL_VARIABLE("GraphQL variable");

    private final String label;

    ParamLocation(String label) { this.label = label; }

    public String label() { return label; }
}
