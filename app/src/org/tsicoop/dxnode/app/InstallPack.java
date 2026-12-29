package org.tsicoop.dxnode.app;

import jakarta.servlet.ServletContextEvent;
import jakarta.servlet.ServletContextListener;
import org.tsicoop.dxnode.dpdp.DpdpPack;
import org.tsicoop.dxnode.protocol.Protocol;

/** Wires the DPDP pack into the node (NODE-005). Listed first in web.xml, ahead of everything that asks the pack. */
public class InstallPack implements ServletContextListener {

    @Override
    public void contextInitialized(ServletContextEvent sce) {
        Protocol.install(new DpdpPack());
    }
}
