package io.surfaceatlas.project;

import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.List;

/** Versioned schema with forward-only migrations. Each migration runs in one transaction. */
public final class Schema {
    public static final int CURRENT = 2;

    private static final List<String[]> MIGRATIONS = List.<String[]>of(
            new String[]{
                    "create table if not exists meta(key text primary key, value text)",
                    "create table if not exists records(id integer primary key, endpoint_id text, ts integer not null, provenance text, tool text, "
                            + "session text, role text, recording text, method text, url text, status integer, state text, duration_ms integer, "
                            + "duration_source text, req_len integer, resp_len integer, req blob, resp blob, burp_message_id integer, "
                            + "source_ref text, fingerprint text)",
                    "create index if not exists records_endpoint on records(endpoint_id, ts)",
                    "create index if not exists records_ts on records(ts)",
                    "create index if not exists records_source on records(source_ref)",
                    "create table if not exists endpoints(id text primary key, data text not null)",
                    "create table if not exists edges(id text primary key, data text not null)",
                    "create table if not exists annotations(id text primary key, data text not null)",
                    "create table if not exists groups(id text primary key, data text not null)",
                    "create table if not exists roles(id text primary key, data text not null)",
                    "create table if not exists tests(id text primary key, data text not null)",
                    "create table if not exists findings(id text primary key, data text not null)",
                    "create table if not exists recordings(id text primary key, data text not null)",
                    "create table if not exists snapshots(id text primary key, data text not null)",
                    "create table if not exists layouts(view text not null, data text not null, primary key(view))",
                    "create table if not exists settings(key text primary key, value text)"
            },
            new String[]{
                    "create table if not exists ai_analyses(id text primary key, data text not null)"
            });

    private Schema() {}

    public static int version(Connection c) throws SQLException {
        try (Statement s = c.createStatement()) {
            s.execute("create table if not exists meta(key text primary key, value text)");
            try (ResultSet rs = s.executeQuery("select value from meta where key='schema_version'")) {
                return rs.next() ? Integer.parseInt(rs.getString(1)) : 0;
            }
        }
    }

    /** Migrates to {@link #CURRENT}. Refuses databases written by a newer Surface Atlas – Attack Surface Mapper. */
    public static void migrate(Connection c) throws SQLException {
        int v = version(c);
        if (v > CURRENT) throw new SQLException("Project was created by a newer " + io.surfaceatlas.Product.NAME + " (schema " + v + " > " + CURRENT + ")");
        boolean auto = c.getAutoCommit();
        c.setAutoCommit(false);
        try {
            for (int i = v; i < CURRENT; i++) {
                try (Statement s = c.createStatement()) {
                    for (String sql : MIGRATIONS.get(i)) s.execute(sql);
                    s.execute("insert or replace into meta(key, value) values('schema_version', '" + (i + 1) + "')");
                }
                c.commit();
            }
        } catch (SQLException e) {
            c.rollback();
            throw e;
        } finally {
            c.setAutoCommit(auto);
        }
    }
}
