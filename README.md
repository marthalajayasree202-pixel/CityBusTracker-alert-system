# CityBusTracker — Real-Time City Bus Tracking & Alert System

A beginner-friendly, full-stack AWS cloud web application built with **Python (Flask)**, **Amazon DynamoDB**, **Amazon SNS**, and **Amazon EC2**.

## Features
- **Live Bus Route Tracker (`/`)**: Search routes and view latest bus ID, nearest stop, distance to stop, and status (`On Time`, `Approaching`, `Delayed`).
- **Real-Time GPS REST API (`POST /api/gps`)**: Accepts JSON GPS coordinates authenticated by `X-API-Key` (or an authenticated Dispatcher session), calculates the nearest stop using the Haversine formula, records tracking history in DynamoDB, and triggers Amazon SNS email alerts.
- **Paginated Tracking History (`/routes/<route_id>/history`)**: Queries `CityBus_TrackingHistory` in reverse chronological order with DynamoDB `LastEvaluatedKey` pagination.
- **Secure Accounts & Sessions (`/register`, `/login`, `/logout`)**: PBKDF2-SHA256 password hashing, HTTPOnly/SameSite session cookies, and CSRF token protection.
- **Commuter Alert Dashboard (`/dashboard`)**: Subscribe to route-specific Amazon SNS email alerts using SNS Filter Policies (`{"route_id": ["104"]}`).
- **Dispatcher Console (`/admin`)**: Seed sample routes and simulate live GPS pings.

## Repository Structure
```text
CityBusTracker/
├── templates/
│   ├── base.html
│   ├── index.html
│   ├── login.html
│   ├── register.html
│   ├── dashboard.html
│   ├── admin.html
│   └── bus_history.html
├── app.py
├── requirements.txt
├── README.md
├── .gitignore
└── .env.example
```

## Prerequisites
- AWS Account (`us-east-1` recommended)
- 4 Amazon DynamoDB tables (`PAY_PER_REQUEST`, tagged `Project=CityBusTracker`):
  - `CityBus_Users` (Partition Key: `email` [String])
  - `CityBus_Routes` (Partition Key: `route_id` [String])
  - `CityBus_TrackingHistory` (Partition Key: `route_id` [String], Sort Key: `recorded_at` [String])
  - `CityBus_Subscriptions` (Partition Key: `email` [String], Sort Key: `route_id` [String])
- 1 Amazon SNS Standard Topic: `CityBusTracker-Alerts`
- EC2 Instance (Amazon Linux 2023 or Ubuntu 24.04, `t3.micro` / `t2.micro`) with an attached IAM Instance Profile granting least-privilege DynamoDB & SNS permissions.

## Environment Setup
Flask and Gunicorn do **not** read `.env.example` automatically. Copy it to `.env` and fill in your values:
```bash
cp .env.example .env
chmod 600 .env
```
`app.py` calls `load_dotenv()` on startup, and the systemd service loads `/home/ec2-user/CityBusTracker/.env` via `EnvironmentFile=`.

## Local / EC2 Run Commands
```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt

# Seed sample routes into DynamoDB
flask --app app seed-routes

# Run in development (lab testing only)
flask --app app run --host 0.0.0.0 --port 5000

# Run with Gunicorn (production / EC2)
gunicorn --workers 3 --bind 0.0.0.0:5000 app:app
```

## Testing & Verification
- Health endpoint: `GET /health` returns `200 OK` JSON.
- GPS API test:
  ```bash
  curl -X POST http://127.0.0.1:5000/api/gps \
    -H "Content-Type: application/json" \
    -H "X-API-Key: YOUR_GPS_API_KEY" \
    -d '{"route_id":"104","bus_id":"BUS-104A","lat":40.7132,"lng":-74.0058,"speed_kmh":25,"status":"On Time"}'
  ```

## Troubleshooting
- **SNS emails not arriving**: Confirm the *AWS Notification - Subscription Confirmation* email in your inbox; `PendingConfirmation` subscriptions do not receive alerts.
- **`AccessDeniedException` from DynamoDB/SNS**: Verify the EC2 IAM Instance Profile role is attached and includes your exact Account ID and Region (`us-east-1`).
- **502 / Gunicorn won't start**: Check `sudo journalctl -u citybustracker -n 50 --no-pager` for missing `.env` variables or port conflicts.
