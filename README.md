# SQLi Data Leak Detection & Defense System (AWS KMS + AES-256-GCM)

A cloud-based web application that detects, blocks, and logs SQL Injection (SQLi) attempts in real time while protecting sensitive user data with a **Double-Layer Security Protocol** powered by **AWS KMS (AES-256-GCM)**, **HMAC-SHA256 Capability Codes**, and **Terraform** on AWS EC2.

![Live AWS Demo](screenshots/demo.png)

---

## Architecture

```text
                        ┌──────────────────────────────────────────┐
                        │            Web Browser (Client)          │
                        └────────────────────┬─────────────────────┘
                                             │ HTTP :3000
                                             ▼
┌────────────────────────────────────────────────────────────────────────────────┐
│                      AWS EC2 (t3.micro — Amazon Linux 2023)                    │
│                                                                                │
│   ┌────────────────────────────────────────────────────────────────────────┐   │
│   │                       Node.js 22 + Express Server                      │   │
│   │                                                                        │   │
│   │  [Layer 1] SQLi Detection Engine + Parameterized Queries               │   │
│   │       │                                                                │   │
│   │       ▼                                                                │   │
│   │  [Layer 2] HMAC-SHA256 Capability Code Verification                    │   │
│   │       │                                                                │   │
│   │       ▼                                                                │   │
│   │  [Envelope Encryption] AES-256-GCM ◄───────┐                           │   │
│   └───────────────────────┬────────────────────┼───────────────────────────┘   │
│                           │                    │                               │
│                           ▼                    │ IAM Instance Profile          │
│              ┌────────────────────────┐        │ (Least Privilege:             │
│              │  SQLite (node:sqlite)  │        │  GenerateDataKey & Decrypt)   │
│              │  • users (ciphertext)  │        │                               │
│              │  • security_logs       │        │                               │
│              └────────────────────────┘        │                               │
└────────────────────────────────────────────────┼───────────────────────────────┘
                                                 │
                                                 ▼
                                    ┌─────────────────────────┐
                                    │         AWS KMS         │
                                    │  Customer Managed Key   │
                                    │  (AES-256 + Rotation)   │
                                    └─────────────────────────┘
```

---

## Key Security Features

* **Layer 1 — Real-Time SQLi Detection & Parameterized Queries:** Inspects incoming inputs against SQL injection signatures (`' OR '1'='1'`, `DROP TABLE`, `UNION SELECT`, comment injections, etc.), blocks malicious requests with HTTP `403`, and logs every attempt to the audit table. All database operations use parameterized queries.
* **Layer 2 — Capability Code Mechanism:** Every registered record is issued a short-lived, HMAC-SHA256 signed capability token scoped to a specific `username` and action (`READ_SECRET`). Without a valid token, decryption requests are rejected with HTTP `401` and logged.
* **AWS KMS Envelope Encryption (AES-256-GCM):** Sensitive user data is never stored in plaintext. The backend calls `GenerateDataKeyCommand` (`AES_256`) on an AWS KMS key, encrypts the payload locally with `AES-256-GCM` (unique IV + auth tag), and stores only the ciphertext and encrypted data key in SQL.
* **Raw DB Breach Simulator:** Demonstrates that even if an attacker bypasses Layer 1 and dumps raw SQL rows directly, all stored secrets remain unreadable ciphertext locked by AWS KMS.
* **Zero Hardcoded AWS Credentials:** The EC2 instance authenticates to AWS KMS using a least-privilege IAM Role (`kms:GenerateDataKey` and `kms:Decrypt` scoped strictly to the project's KMS key ARN).
* **Infrastructure as Code (Terraform):** Automates provisioning of the AWS KMS key (with automatic key rotation), IAM Role/Instance Profile, Security Group, and EC2 server.

---

## Tech Stack

| Layer | Technology |
| :--- | :--- |
| **Backend** | Node.js 22, Express.js, Built-in `node:sqlite`, `crypto` (AES-256-GCM, HMAC-SHA256) |
| **Cloud Encryption** | AWS KMS (`@aws-sdk/client-kms`) |
| **Frontend** | HTML5, Bootstrap 5, Vanilla JavaScript |
| **Infrastructure** | Terraform (`hashicorp/aws ~> 5.0`), AWS EC2 (`t3.micro`), AWS IAM |

---

## API Endpoints

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/api/status` | Returns EC2 hostname, AWS region, and KMS encryption status |
| `POST` | `/api/users` | Validates input against SQLi, encrypts data via AWS KMS, stores ciphertext, and returns a Capability Code |
| `POST` | `/api/secure-query` | Enforces Layer 1 (SQLi check) + Layer 2 (Capability Code check), then decrypts via AWS KMS |
| `POST` | `/api/simulate-breach` | Simulates a raw SQL table dump to prove stored data remains unreadable AES-256-GCM ciphertext |
| `GET` | `/api/logs` | Returns the 20 most recent intrusion detection and KMS access audit logs |

---

## Project Structure

```text
CodeAlpha_SQLInjectionLeakDetection/
├── public/
│   └── index.html          # Web UI with Attack Tester, Breach Simulator & Audit Logs
├── screenshots/
│   └── demo.png            # Live AWS deployment & attack-blocking screenshot
├── terraform/
│   ├── main.tf             # AWS KMS, IAM Role, Security Group & EC2 definitions
│   ├── outputs.tf          # Outputs live App URL & KMS Key ID
│   └── script.sh           # EC2 bootstrap script (Node 22 + repo clone + KMS config)
├── server.js               # Express API, SQLi Detector, Capability Codes & KMS logic
├── package.json
└── .gitignore
```

---

## Deployment on AWS (Terraform)

### Prerequisites
* [Terraform](https://developer.hashicorp.com/terraform/downloads) installed
* [AWS CLI](https://aws.amazon.com/cli/) configured (`aws configure`) with permissions for EC2, IAM, and KMS

### 1. Deploy Infrastructure
```bash
cd terraform
terraform init
terraform apply -auto-approve
```
Wait ~2 minutes for EC2 `cloud-init` to install Node.js 22 and start the server, then open the `app_url` printed by Terraform (`http://<public-ip>:3000`).

### 2. Tear Down Infrastructure
```bash
cd terraform
terraform destroy -auto-approve
```
*(AWS KMS schedules the key for deletion after the 7-day waiting period and stops billing immediately.)*

---

## Local Development

```bash
git clone https://github.com/sujal-surani/CodeAlpha_SQLInjectionLeakDetection.git
cd CodeAlpha_SQLInjectionLeakDetection
npm install
```

Create a `.env` file in the root directory:
```env
PORT=3000
AWS_REGION=ap-south-1
KMS_KEY_ID=<your-aws-kms-key-id>
```

Start the server (requires **Node.js 22+** for `node:sqlite` and valid AWS credentials):
```bash
node server.js
```

---

## 👨‍💻 Author
**Sujal Surani**  
GitHub: [@sujal-surani](https://github.com/sujal-surani)