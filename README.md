# Secure Food Blog Platform

A Secure Full-Stack Food Blogging Platform developed for the University of East Anglia's Developing Secure Software module.

The main focus was implementing and testing security controls in a Node.js and PostgreSQL web application. The application provides user authentication, recipe creation and management, search, image uploads, profiles and password recovery while addressing common web security vulnerabilities.

## Features

- User registration and login
- Email OTP verification during login
- Password hashing with bcrypt and an application pepper
- Password strength validation
- Compromised-password checking using the Have I Been Pwned Passwords API
- Account lockout and failed-login tracking
- Password reset by email
- PostgreSQL-backed sessions
- Session integrity checks
- CSRF protection for recipe actions
- SQL injection mitigation using parameterised PostgreSQL queries
- XSS mitigation through input sanitisation and escaped EJS output
- Clickjacking protection using Helmet
- Recipe creation and editing
- Recipe image uploads with file type and size restrictions
- Recipe comments and configurable comment permissions
- Automated security-focused tests

## Technology Stack

- Node.js
- Express
- EJS
- JavaScript
- PostgreSQL
- Express Session
- connect-pg-simple
- bcrypt
- Helmet
- Multer
- Nodemailer
- Mocha / Chai / Sinon

## Project Structure

```text
.
├── db/                 # PostgreSQL connection
├── middleware/         # Authentication and session middleware
├── routes/             # Application routes
├── tests/              # Security and application tests
├── utils/              # Validation, encryption, email and security utilities
├── views/              # EJS pages and partials
├── public/
│   ├── images/         # Static website images
│   ├── styles/         # CSS
│   └── uploads/        # Runtime recipe uploads (not committed)
├── database.sql        # Database schema and example queries
├── index.js            # Application entry point
├── package.json
└── .env.example        # Required environment variables
```

## Requirements

- Node.js
- npm
- PostgreSQL
- An email account/service for OTP and password-reset emails

## Installation

### 1. Clone the repository

```bash
git clone <repository-url>
cd DSS-Food-Blog
```

### 2. Install dependencies

```bash
npm install
```

### 3. Create the environment file

Copy `.env.example` to `.env` and provide the PostgreSQL, session, email and cryptographic configuration values.

```bash
cp .env.example .env
```

On Windows, the file can be copied manually or with PowerShell:

```powershell
Copy-Item .env.example .env
```

Never commit `.env` to GitHub.

### 4. Set up PostgreSQL

Create a PostgreSQL database and run `database.sql` against it to create the required tables.

### 5. Start the application

Development mode:

```bash
npm run dev
```

Or start normally:

```bash
npm run serve
```

The application runs on:

```text
http://localhost:3000
```

## Testing

The project includes security-focused tests in `tests/security-tests.js`.

```bash
npm test
```

Some tests use environment configuration and database-related functionality, so the required test environment must be configured before running the full test suite.

## Security Focus

The project was developed with common web application security risks in mind, including SQL injection, cross-site scripting, cross-site request forgery, session security, clickjacking, brute-force authentication attempts and insecure password handling.

The repository includes security tests and supporting utilities for password hashing, password-breach checking, encryption, validation, session integrity and OTP logging.
