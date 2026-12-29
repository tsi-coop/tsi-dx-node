package org.tsicoop.dxnode.inbound;

import jakarta.servlet.ServletContextEvent;
import jakarta.servlet.ServletContextListener;

import java.net.http.HttpClient;
import java.time.Duration;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

/** Sends due application webhooks every few seconds. Nothing is lost if it is not running: arrivals stay collectable. */
public class ArrivalDispatcher implements ServletContextListener {

    private ScheduledExecutorService scheduler;

    @Override
    public void contextInitialized(ServletContextEvent sce) {
        HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build();
        scheduler = Executors.newSingleThreadScheduledExecutor(r -> { Thread t = new Thread(r, "dx-arrival-webhooks"); t.setDaemon(true); return t; });
        scheduler.scheduleWithFixedDelay(() -> {
            try { Arrivals.dispatchDue(http); }
            catch (Exception e) { System.err.println("[Arrivals] webhook dispatch failed: " + e.getMessage()); }
        }, 10, 5, TimeUnit.SECONDS);
    }

    @Override
    public void contextDestroyed(ServletContextEvent sce) { if (scheduler != null) scheduler.shutdownNow(); }
}
