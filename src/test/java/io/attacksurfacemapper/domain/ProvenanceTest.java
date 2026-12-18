package io.attacksurfacemapper.domain;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import org.junit.jupiter.api.Test;

class ProvenanceTest {
    @Test
    void parsesKnownNames() {
        for (Provenance p : Provenance.values()) assertEquals(p, Provenance.parse(p.name()));
    }

    @Test
    void productImportFromAnotherEditionMapsToOwnImport() {
        assertEquals(Provenance.MAPPER_IMPORT, Provenance.parse("OTHER_EDITION_IMPORT"));
    }

    @Test
    void unknownNamesStillFail() {
        assertThrows(IllegalArgumentException.class, () -> Provenance.parse("NOT_A_SOURCE"));
    }
}
