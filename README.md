# 🔐 Spring Boot Authentication & Authorization API

[![Java](https://img.shields.io/badge/Java-17%2B-orange.svg)](https://www.oracle.com/java/)
[![Spring Boot](https://img.shields.io/badge/Spring%20Boot-3.5.9-brightgreen.svg)](https://spring.io/projects/spring-boot)
[![Spring Security](https://img.shields.io/badge/Spring%20Security-6.x-blue.svg)](https://spring.io/projects/spring-security)
[![JWT](https://img.shields.io/badge/JWT-0.11.5-black.svg)](https://jwt.io/)
[![OpenAPI](https://img.shields.io/badge/Swagger-OpenAPI%203-green.svg)](https://swagger.io/)

A production-grade, stateless **Authentication & Authorization backend microservice** built using **Spring Boot 3, Spring Security, JWT (Access + Refresh Tokens)**, and an **H2 in-memory database**.

This project demonstrates industry-standard security patterns, including token-based authentication, Role-Based Access Control (RBAC), token lifecycle management (Refresh & Logout), centralized exception handling, and full Swagger OpenAPI 3 interactive documentation.

---

## ✨ Features

- **🔐 Dual Token Architecture**: Short-lived JWT Access Tokens (15 min) + long-lived Refresh Tokens (7 days).
- **🛡️ Role-Based Access Control (RBAC)**: Enforced authorization for `ROLE_USER` and `ROLE_ADMIN`.
- **🚪 Complete Auth Lifecycle**: Login, token refresh, and DB-backed logout/token invalidation.
- **⚡ In-Memory H2 Database**: Pre-configured with automatic schema generation and seeded test accounts.
- **📜 Swagger UI / OpenAPI 3**: Embedded interactive API testing workbench with JWT Bearer authorization support.
- **❤️ Health Check Endpoint**: Unprotected status endpoint for uptime monitoring.

---

## 🛠 Tech Stack & Dependencies

| Layer | Technology |
|---|---|
| **Framework** | Spring Boot 3.5.9 |
| **Language** | Java 17 / 21 |
| **Security** | Spring Security 6.x |
| **JWT Library** | `io.jsonwebtoken:jjwt-api:0.11.5` |
| **Database** | H2 Database (`jdbc:h2:mem:authdb`) |
| **ORM / Persistence** | Spring Data JPA / Hibernate |
| **API Documentation** | Springdoc OpenAPI UI (`2.8.5`) |
| **Build Tool** | Apache Maven |

---

## 👤 Default Seeded Accounts

The application automatically seeds the database on startup with the following test credentials:

| Username | Password | Role | Access Permissions |
|---|---|---|---|
| `admin` | `admin` | `ROLE_ADMIN` | Full access to all endpoints, including `/admin/dashboard` |
| `user` | `user` | `ROLE_USER` | Access to user endpoints like `/user/profile` |

---

## 🔑 API Endpoints Overview

### 1. Authentication Endpoints
| Method | Endpoint | Access | Description |
|---|---|---|---|
| `POST` | `/auth/login` | Public | Validates user credentials; returns Access & Refresh tokens |
| `POST` | `/auth/refresh` | Public | Exchanges a valid Refresh token for a new Access token |
| `POST` | `/auth/logout` | Authenticated | Deletes the refresh token from the database |

### 2. Protected Resource Endpoints
| Method | Endpoint | Access | Required Role | Description |
|---|---|---|---|---|
| `GET` | `/user/profile` | Protected | `ROLE_USER` / `ROLE_ADMIN` | Fetches profile info for the logged-in user |
| `GET` | `/admin/dashboard` | Protected | `ROLE_ADMIN` | Admin-only dashboard resource |
| `GET` | `/secure` | Protected | Any Authenticated | Test endpoint for JWT filter validation |

### 3. Utility & Developer Tools
| Method | Endpoint | Access | Description |
|---|---|---|---|
| `GET` | `/health` | Public | Health check ping (`OK`) |
| `GET` | `/swagger-ui/index.html` | Public | Interactive Swagger API Documentation |
| `GET` | `/h2-console` | Public | Database Web Console |

---

## 🚀 Quick Start (Running Locally)

### Prerequisites
- **JDK 17** or higher
- **Git**

### Steps to Run

1. **Clone the repository**:
   ```bash
   git clone https://github.com/Vikas1267/authentication-and-authorization-api.git
   cd authentication-and-authorization-api
   ```

2. **Start the application**:
   - **Windows (Command Prompt / PowerShell)**:
     ```powershell
     .\mvnw.cmd spring-boot:run
     ```
   - **Linux / macOS**:
     ```bash
     ./mvnw spring-boot:run
     ```

3. **Verify server startup**:
   The server will start on port `8080`. You can confirm it's running by visiting:
   ```
   http://localhost:8080/health
   ```

---

## 📖 Comprehensive Guide: How to Use Swagger UI

Swagger UI provides a graphical workbench directly in your browser to test every API endpoint without needing external tools like Postman.

### 🌐 Accessing Swagger UI
Open your browser and navigate to:  
👉 **[http://localhost:8080/swagger-ui/index.html](http://localhost:8080/swagger-ui/index.html)**

---

### 💡 Detailed Breakdown of API Endpoints

#### 1️⃣ `POST /auth/login` (User Login)
* **What it does**: Takes a JSON body containing `username` and `password`. It authenticates your credentials against the database.
* **What it returns**: A JSON object containing an `accessToken` (valid for 15 minutes) and a `refreshToken` (valid for 7 days).

#### 2️⃣ `POST /auth/refresh` (Token Renewal)
* **What it does**: Takes an existing `refreshToken` in the request body. If the refresh token is valid and not expired, it issues a brand new `accessToken`.
* **Why use it**: Allows client applications to keep the user logged in without forcing them to re-enter passwords when their short-lived access token expires.

#### 3️⃣ `POST /auth/logout` (User Logout)
* **What it does**: Invalidates the authenticated user's session by removing their refresh token from the database.
* **Requirements**: Requires a valid `Authorization: Bearer <accessToken>` header.

#### 4️⃣ `GET /user/profile` (User Profile Data)
* **What it does**: Returns the authenticated user's profile info.
* **Requirements**: Accessible by any user with `ROLE_USER` or `ROLE_ADMIN`.

#### 5️⃣ `GET /admin/dashboard` (Admin Panel)
* **What it does**: Returns admin dashboard data.
* **Requirements**: Restricted strictly to users with `ROLE_ADMIN` (e.g., `admin`). Access attempts by regular users will be rejected with HTTP 403 Forbidden.

---

### 🧪 Step-by-Step Swagger Testing Walkthrough

Follow these 5 simple steps to test the entire authentication & authorization flow:

#### Step 1: Login & Acquire Tokens
1. In Swagger UI, click to expand **`POST /auth/login`**.
2. Click the **Try it out** button on the right.
3. In the **Request body** text area, paste the test credentials:
   ```json
   {
     "username": "admin",
     "password": "admin"
   }
   ```
4. Click **Execute**.
5. Scroll down to **Server response (Code 200)**. Copy the `accessToken` string (without quotes):
   ```json
   {
     "accessToken": "eyJhbGciOiJIUzI1Ni...",
     "refreshToken": "7c8e91f4-..."
   }
   ```

---

#### Step 2: Authorize Swagger UI with JWT Bearer Token
1. Scroll to the top right of the Swagger UI page and click the green **Authorize 🔓** button.
2. In the modal dialog that appears, paste your copied `accessToken` into the **Value** box.
3. Click **Authorize**, then click **Close**.
4. You will notice the padlock icons next to secured endpoints change to locked (🔒).

---

#### Step 3: Call Protected Endpoints
1. Expand **`GET /user/profile`** $\rightarrow$ Click **Try it out** $\rightarrow$ Click **Execute**.  
   - **Response**: `200 OK` with payload `"User profile fetched successfully"`.
2. Expand **`GET /admin/dashboard`** $\rightarrow$ Click **Try it out** $\rightarrow$ Click **Execute**.  
   - **Response**: `200 OK` with payload `"Admin dashboard accessed"`.

> 💡 **Try Role Enforcement**: If you log in as `username: "user"` / `password: "user"`, authorize with that token, and call `GET /admin/dashboard`, Spring Security will return **403 Forbidden** because the user lacks `ROLE_ADMIN`!

---

#### Step 4: Test Token Refresh Flow
1. Copy the `refreshToken` you received during login in Step 1.
2. Expand **`POST /auth/refresh`** $\rightarrow$ Click **Try it out**.
3. Paste the JSON payload:
   ```json
   {
     "refreshToken": "your_copied_refresh_token_here"
   }
   ```
4. Click **Execute**. You will receive a new `accessToken`!

---

#### Step 5: Logout
1. Expand **`POST /auth/logout`** $\rightarrow$ Click **Try it out** $\rightarrow$ Click **Execute**.
2. Response: `200 OK` `"Logged out successfully"`.
3. If you try to use the old `refreshToken` with `/auth/refresh` after logging out, the request will fail because the token was deleted from the database.

---

## 👤 Author

**Omvikas Indla**  
Java Full Stack Engineer | Spring Boot | REST APIs 
