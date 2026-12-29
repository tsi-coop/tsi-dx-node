package org.tsicoop.dxnode.testsupport;

import io.zonky.test.db.postgres.embedded.EmbeddedPostgres;
import org.tsicoop.dxnode.framework.SystemConfig;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.List;
import java.util.stream.Collectors;
import java.util.stream.Stream;

/**
 * One embedded Postgres per test JVM, with the node schema ({@code db/*.sql}, in file order) applied,
 * and {@link SystemConfig} pointed at it so {@code PoolDB} works unchanged.
 * No network and no second node are needed. Call {@link #start()} once and {@link #reset()} before each test.
 */
public final class TestDb {

    private static EmbeddedPostgres pg;

    private TestDb() {}

    public static synchronized void start() throws IOException, SQLException {
        if (pg != null) return;
        pg = EmbeddedPostgres.builder().start();
        SystemConfig.configureDb("jdbc:postgresql://localhost:" + pg.getPort(), "postgres", "postgres", "postgres");
        applySchema();
        Runtime.getRuntime().addShutdownHook(new Thread(() -> { try { pg.close(); } catch (IOException ignored) {} }));
    }

    private static void applySchema() throws IOException, SQLException {
        List<Path> files;
        try (Stream<Path> s = Files.list(Paths.get("db"))) {
            files = s.filter(p -> p.getFileName().toString().endsWith(".sql")).sorted().collect(Collectors.toList());
        }
        try (Connection c = pg.getPostgresDatabase().getConnection(); Statement st = c.createStatement()) {
            for (Path f : files) st.execute(new String(Files.readAllBytes(f), StandardCharsets.UTF_8));
        }
    }

    /** Empties every table in the public schema, keeping the schema itself. */
    public static void reset() throws SQLException {
        List<String> tables = new ArrayList<>();
        try (Connection c = pg.getPostgresDatabase().getConnection(); Statement st = c.createStatement()) {
            try (ResultSet rs = st.executeQuery("SELECT tablename FROM pg_tables WHERE schemaname = 'public'")) {
                while (rs.next()) tables.add(rs.getString(1));
            }
            if (!tables.isEmpty()) {
                st.execute("TRUNCATE " + tables.stream().map(t -> "\"" + t + "\"").collect(Collectors.joining(", ")) + " CASCADE");
            }
        }
    }

    public static Connection connection() throws SQLException {
        return pg.getPostgresDatabase().getConnection();
    }
}
