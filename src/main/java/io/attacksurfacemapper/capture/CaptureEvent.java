package io.attacksurfacemapper.capture;

import io.attacksurfacemapper.domain.Origin;
import io.attacksurfacemapper.domain.ToolKind;

import java.time.Instant;

/** Compact copy of what a Burp callback saw. Created on Burp's thread; everything else happens on the worker. */
public sealed interface CaptureEvent {
    int messageId();
    ToolKind tool();

    record Request(int messageId, ToolKind tool, Instant time, long nanos, Origin origin, byte[] raw, long fullBodyLength,
                   boolean staticByPath) implements CaptureEvent {}

    record Response(int messageId, ToolKind tool, Instant time, long nanos, byte[] raw, long fullBodyLength) implements CaptureEvent {}
}
