package io.attacksurfacemapper.model;

/** Saved node position for one view. Pinned positions are never moved by automatic layout. */
public record LayoutPos(double x, double y, boolean pinned) {}
