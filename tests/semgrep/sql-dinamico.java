import java.sql.*;
import org.springframework.jdbc.core.JdbcTemplate;

class Repo {
    JdbcTemplate jdbc;

    void a(Connection c, String nombre, String sql) throws Exception {
        Statement st = c.createStatement();
        // ruleid: warscan-sql-dinamico
        st.executeQuery("SELECT * FROM t WHERE n = '" + nombre + "'");
        // ruleid: warscan-sql-dinamico
        st.execute(sql);
        // ruleid: warscan-sql-dinamico
        jdbc.queryForList(sql);
        // ok: warscan-sql-dinamico
        st.executeQuery("SELECT 1 FROM dual");
        // ok: warscan-sql-dinamico
        PreparedStatement ps = c.prepareStatement("SELECT * FROM t WHERE n = ?");
        // ok: warscan-sql-dinamico
        jdbc.update("UPDATE t SET a = ? WHERE id = ?", 1, 2);
    }

    void ddl(Statement st) throws Exception {
        // ruleid: warscan-sql-ddl
        st.execute("DROP TABLE temporal");
        // ruleid: warscan-sql-ddl
        jdbc.update("CREATE TABLE copia AS SELECT * FROM t");
        // ok: warscan-sql-ddl
        jdbc.update("UPDATE t SET a = 1");
    }
}
