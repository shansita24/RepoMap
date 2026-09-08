package com.acme.web;

@RestController
public class UserController {

    private final java.sql.Connection conn;

    UserController(java.sql.Connection c) { this.conn = c; }

    @GetMapping("/users/{id}")
    public Object getUser(@PathVariable String id) throws Exception {
        java.sql.Statement st = conn.createStatement();
        String q = "SELECT * FROM users WHERE id = " + id;   // SQLi
        return st.executeQuery(q);
    }

    @GetMapping("/ping")
    public String ping(@RequestParam String host) throws Exception {
        String cmd = "ping -c1 " + host;
        Runtime.getRuntime().exec(cmd);                      // command injection
        return "ok";
    }
}
