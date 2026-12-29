package com.lab.rest.controller;

import com.lab.rest.dto.Dtos.*;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.util.HtmlUtils;

import java.io.*;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/v1")
public class RestVulnController {

    @Autowired
    private JdbcTemplate jdbcTemplate;

    // 1. SQL Injection (CORREGIDO: Consulta parametrizada)
    @GetMapping("/users")
    public ResponseEntity<List<Map<String, Object>>> getUser(@RequestParam String username) {
        String sql = "SELECT id, username, role FROM users WHERE username = ?";
        return ResponseEntity.ok(jdbcTemplate.queryForList(sql, username));
    }

    // 2. Cross-Site Scripting (CORREGIDO: Escapado HTML y cabecera CSP)
    @GetMapping(value = "/greet", produces = MediaType.TEXT_HTML_VALUE)
    public ResponseEntity<String> greet(@RequestParam String name) {
        String safeName = (name != null) ? HtmlUtils.htmlEscape(name) : "";
        String html = "<html><body><h1>Hola, " + safeName + "</h1></body></html>";
        return ResponseEntity.ok()
                .header("Content-Security-Policy", "default-src 'self'")
                .body(html);
    }

    // 3. Server-Side Request Forgery (VULNERABLE)
    @PostMapping("/fetch")
    public ResponseEntity<ApiMessage> fetchUrl(@RequestBody FetchRequest request) throws IOException {
        URL targetUrl = new URL(request.url());
        HttpURLConnection conn = (HttpURLConnection) targetUrl.openConnection();
        conn.setRequestMethod("GET");

        try (BufferedReader in = new BufferedReader(new InputStreamReader(conn.getInputStream()))) {
            StringBuilder content = new StringBuilder();
            String line;
            while ((line = in.readLine()) != null) {
                content.append(line);
            }
            return ResponseEntity.ok(new ApiMessage("OK", content.toString()));
        }
    }

    // 4. Cross-Site Request Forgery (VULNERABLE)
    @PostMapping("/users/password")
    public ResponseEntity<ApiMessage> changePassword(@RequestBody PasswordChangeRequest request) {
        String sql = "UPDATE users SET password = ? WHERE username = ?";
        int rows = jdbcTemplate.update(sql, request.newPassword(), request.username());
        if (rows > 0) {
            return ResponseEntity.ok(new ApiMessage("OK", "Contraseña actualizada"));
        }
        return ResponseEntity.status(404).body(new ApiMessage("ERROR", "Usuario no encontrado"));
    }

    // 5. Path Traversal (VULNERABLE)
    @GetMapping("/files")
    public ResponseEntity<ApiMessage> readFile(@RequestParam String filename) throws IOException {
        String baseDir = "/tmp/docs/";
        File file = new File(baseDir + filename);
        String content = new String(Files.readAllBytes(Paths.get(file.getAbsolutePath())));
        return ResponseEntity.ok(new ApiMessage("OK", content));
    }

    // 6. OS Command Injection (VULNERABLE)
    @PostMapping("/network/ping")
    public ResponseEntity<ApiMessage> pingHost(@RequestBody PingRequest request) throws IOException {
        String os = System.getProperty("os.name").toLowerCase();
        ProcessBuilder pb;

        if (os.contains("win")) {
            pb = new ProcessBuilder("cmd.exe", "/c", "ping -n 1 " + request.host());
        } else {
            pb = new ProcessBuilder("sh", "-c", "ping -c 1 " + request.host());
        }

        Process process = pb.start();
        try (BufferedReader reader = new BufferedReader(new InputStreamReader(process.getInputStream()))) {
            StringBuilder output = new StringBuilder();
            String line;
            while ((line = reader.readLine()) != null) {
                output.append(line).append("\n");
            }
            return ResponseEntity.ok(new ApiMessage("OK", output.toString()));
        }
    }
}
