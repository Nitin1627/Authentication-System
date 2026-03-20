package com.nitin.app.authsystem;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

@SpringBootApplication
public class AuthSystemApplication {
    public static void main(String[] args) {
        SpringApplication.run(AuthSystemApplication.class, args);
        System.out.println("✅  Auth System running  →  http://localhost:8080");
        System.out.println("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━");
        System.out.println("📌  POST /api/auth/register   →  Create account");
        System.out.println("📌  POST /api/auth/login      →  Get JWT token");
        System.out.println("📌  POST /api/auth/refresh    →  Refresh token");
        System.out.println("📌  GET  /api/user/me         →  Protected route");
        System.out.println("📌  GET  /api/admin/dashboard →  Admin only route");
    }
}