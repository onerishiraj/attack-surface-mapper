package io.attacksurfacemapper.ai;

/**
 * A saved instruction for the model. {@code instructions} may use the variables {{endpoint}}, {{request}},
 * {{response}}, {{parameters}}, {{auth}}, {{scenarios}}, {{scenario}} and {{notes}}; each expands to clearly delimited
 * data taken from the project.
 */
public record PromptTemplate(String id, String name, String description, String instructions, boolean builtIn) {
    public PromptTemplate withText(String name, String description, String instructions) {
        return new PromptTemplate(id, name, description, instructions, builtIn);
    }

    @Override
    public String toString() { return name; }
}
