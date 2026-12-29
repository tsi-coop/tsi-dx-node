package org.tsicoop.dxnode.testsupport;

import org.junit.jupiter.api.extension.BeforeAllCallback;
import org.junit.jupiter.api.extension.ExtensionContext;
import org.tsicoop.dxnode.dpdp.DpdpPack;
import org.tsicoop.dxnode.protocol.Protocol;

/** Applied to every test class (test/resources), as the web application installs the pack at start. */
public class InstallPackForTests implements BeforeAllCallback {
    @Override
    public void beforeAll(ExtensionContext context) {
        Protocol.install(new DpdpPack());
    }
}
