package io.attacksurfacemapper.extension;

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;

/** Burp entry point. All real work is delegated to {@link Lifecycle}, which owns every resource. */
public final class MapperExtension implements BurpExtension {
    /** Declares AI use so Burp offers Burp AI to this extension (Professional only; nothing is sent without the operator). */
    @Override
    public java.util.Set<burp.api.montoya.EnhancedCapability> enhancedCapabilities() {
        return java.util.Set.of(burp.api.montoya.EnhancedCapability.AI_FEATURES);
    }

    @Override
    public void initialize(MontoyaApi api) {
        api.extension().setName(io.attacksurfacemapper.Product.NAME);
        Lifecycle lifecycle = new Lifecycle(api);
        api.extension().registerUnloadingHandler(lifecycle::shutdown);
        lifecycle.start();
    }
}
