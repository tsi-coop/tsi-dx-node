package org.tsicoop.dxnode.app;

import jakarta.servlet.ServletContextEvent;
import jakarta.servlet.ServletContextListener;
import org.tsicoop.dxnode.protocol.Protocol;

/** Wires the selected pack into the node (NODE-005, NODE-020). Listed first in web.xml, ahead of everything that asks the pack. */
public class InstallPack implements ServletContextListener {

    @Override
    public void contextInitialized(ServletContextEvent sce) {
        Protocol.install(Packs.select(System.getenv()));
        System.out.println("[Protocol] " + Protocol.require().id());
    }
}
