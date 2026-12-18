package io.attacksurfacemapper.model;

/** Pointer from a relationship or finding to the observation that supports it. recordId 0 = no stored record. */
public record EvidenceRef(long recordId, long time, String text) {}
