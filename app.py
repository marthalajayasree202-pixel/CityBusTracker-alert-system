"""
CityBusTracker — Real-Time City Bus Tracking & Alert System
Single-file Flask backend integrating Amazon DynamoDB and Amazon SNS.
"""

import hmac
import json
import logging
import math
import os
import secrets
import uuid
from datetime import datetime, timedelta, timezone
from decimal import Decimal, InvalidOperation
from functools import wraps

import boto3
from boto3.dynamodb.conditions import Key
from botocore.exceptions import BotoCoreError, ClientError
from dotenv import load_dotenv
from flask import (
    Flask,
    abort,
    flash,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from werkzeug.security import check_password_hash, generate_password_hash

# Load environment variables from .env if present (safe no-op if using systemd EnvironmentFile)
load_dotenv()

# ---------------------------------------------------------------------------
# Application & Security Configuration
# ---------------------------------------------------------------------------
app = Flask(__name__)

secret_key = os.getenv("FLASK_SECRET_KEY", "").strip()
if not secret_key:
    # Ephemeral fallback allows local syntax/import checks; production must set FLASK_SECRET_KEY
    secret_key = secrets.token_hex(32)
    logging.warning("FLASK_SECRET_KEY is not set; using ephemeral key for this process.")

app.config["SECRET_KEY"] = secret_key
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = os.getenv("SESSION_COOKIE_SECURE", "false").lower() == "true"
app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(hours=4)

AWS_REGION = os.getenv("AWS_REGION", "us-east-1")
DDB_USERS_TABLE = os.getenv("DDB_USERS_TABLE", "CityBus_Users")
DDB_ROUTES_TABLE = os.getenv("DDB_ROUTES_TABLE", "CityBus_Routes")
DDB_HISTORY_TABLE = os.getenv("DDB_HISTORY_TABLE", "CityBus_TrackingHistory")
DDB_SUBSCRIPTIONS_TABLE = os.getenv("DDB_SUBSCRIPTIONS_TABLE", "CityBus_Subscriptions")
SNS_TOPIC_ARN = os.getenv("SNS_TOPIC_ARN", "").strip()
GPS_API_KEY = os.getenv("GPS_API_KEY", "").strip()

try:
    ALERT_RADIUS_KM = float(os.getenv("ALERT_RADIUS_KM", "0.8"))
except ValueError:
    ALERT_RADIUS_KM = 0.8

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
)
logger = logging.getLogger("citybustracker")

# ---------------------------------------------------------------------------
# AWS SDK Clients (uses EC2 IAM Instance Profile automatically)
# ---------------------------------------------------------------------------
def get_dynamodb_resource():
    return boto3.resource("dynamodb", region_name=AWS_REGION)


def get_sns_client():
    return boto3.client("sns", region_name=AWS_REGION)


# ---------------------------------------------------------------------------
# Utility & Geo Helpers
# ---------------------------------------------------------------------------
def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def to_decimal(value) -> Decimal:
    try:
        return Decimal(str(round(float(value), 6)))
    except (InvalidOperation, ValueError, TypeError) as exc:
        raise ValueError("Invalid numeric coordinate") from exc


def haversine_km(lat1: float, lng1: float, lat2: float, lng2: float) -> float:
    """Calculate great-circle distance in kilometers between two GPS coordinates."""
    earth_radius_km = 6371.0
    d_lat = math.radians(lat2 - lat1)
    d_lng = math.radians(lng2 - lng1)
    a = (
        math.sin(d_lat / 2) ** 2
        + math.cos(math.radians(lat1))
        * math.cos(math.radians(lat2))
        * math.sin(d_lng / 2) ** 2
    )
    c = 2 * math.atan2(math.sqrt(a), math.sqrt(1 - a))
    return round(earth_radius_km * c, 3)


def find_nearest_stop(stops: list, bus_lat: float, bus_lng: float) -> tuple:
    """Return (nearest_stop_dict, distance_km) from a route's stop list."""
    if not stops:
        return {"stop_id": "UNKNOWN", "name": "Unknown Stop"}, 0.0

    best_stop = stops[0]
    best_dist = float("inf")
    for stop in stops:
        dist = haversine_km(bus_lat, bus_lng, float(stop["lat"]), float(stop["lng"]))
        if dist < best_dist:
            best_dist = dist
            best_stop = stop
    return best_stop, best_dist


def valid_email(email: str) -> bool:
    return "@" in email and "." in email.split("@")[-1] and len(email) <= 120


# ---------------------------------------------------------------------------
# CSRF & Auth Decorators
# ---------------------------------------------------------------------------
def get_csrf_token() -> str:
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_urlsafe(32)
    return session["csrf_token"]


@app.context_processor
def inject_globals():
    return {
        "csrf_token": get_csrf_token,
        "current_user": {
            "email": session.get("user_email"),
            "full_name": session.get("user_name"),
            "role": session.get("user_role"),
        }
        if session.get("user_email")
        else None,
    }


def validate_csrf():
    submitted = request.form.get("csrf_token", "")
    expected = session.get("csrf_token", "")
    if not expected or not hmac.compare_digest(submitted, expected):
        abort(403, description="Invalid or missing CSRF token.")


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not session.get("user_email"):
            flash("Please log in to access that page.", "error")
            return redirect(url_for("login"))
        return view(*args, **kwargs)

    return wrapped


def dispatcher_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not session.get("user_email"):
            flash("Please log in as a dispatcher.", "error")
            return redirect(url_for("login"))
        if session.get("user_role") != "dispatcher":
            abort(403, description="Dispatcher privileges required.")
        return view(*args, **kwargs)

    return wrapped


# ---------------------------------------------------------------------------
# Public Routes
# ---------------------------------------------------------------------------
@app.route("/health")
def health():
    return jsonify({"status": "ok", "service": "CityBusTracker", "region": AWS_REGION}), 200


@app.route("/")
def index():
    query = request.args.get("q", "").strip().lower()
    routes = []
    aws_error = None
    try:
        ddb = get_dynamodb_resource()
        table = ddb.Table(DDB_ROUTES_TABLE)
        resp = table.scan()
        routes = resp.get("Items", [])
        while "LastEvaluatedKey" in resp:
            resp = table.scan(ExclusiveStartKey=resp["LastEvaluatedKey"])
            routes.extend(resp.get("Items", []))
        routes.sort(key=lambda r: r.get("route_id", ""))
        if query:
            routes = [
                r
                for r in routes
                if query in r.get("route_id", "").lower()
                or query in r.get("route_name", "").lower()
                or query in r.get("nearest_stop", "").lower()
            ]
    except (ClientError, BotoCoreError) as exc:
        logger.error("DynamoDB scan failed on index: %s", exc)
        aws_error = "Unable to load live routes from Amazon DynamoDB. Check IAM permissions and table setup."

    return render_template("index.html", routes=routes, search_query=query, aws_error=aws_error)


@app.route("/routes/<route_id>/history")
def bus_history(route_id: str):
    next_key_raw = request.args.get("next_key", "").strip()
    items = []
    next_key = None
    route_info = None
    aws_error = None

    try:
        ddb = get_dynamodb_resource()
        route_resp = ddb.Table(DDB_ROUTES_TABLE).get_item(Key={"route_id": route_id})
        route_info = route_resp.get("Item")

        query_kwargs = {
            "KeyConditionExpression": Key("route_id").eq(route_id),
            "ScanIndexForward": False,
            "Limit": 15,
        }
        if next_key_raw:
            try:
                query_kwargs["ExclusiveStartKey"] = json.loads(next_key_raw)
            except json.JSONDecodeError:
                flash("Invalid pagination cursor ignored.", "error")

        hist_resp = ddb.Table(DDB_HISTORY_TABLE).query(**query_kwargs)
        items = hist_resp.get("Items", [])
        if "LastEvaluatedKey" in hist_resp:
            next_key = json.dumps(hist_resp["LastEvaluatedKey"])
    except (ClientError, BotoCoreError) as exc:
        logger.error("DynamoDB query failed for route %s: %s", route_id, exc)
        aws_error = "Unable to load tracking history from Amazon DynamoDB."

    return render_template(
        "bus_history.html",
        route_id=route_id,
        route_info=route_info,
        history=items,
        next_key=next_key,
        aws_error=aws_error,
    )


# ---------------------------------------------------------------------------
# Authentication Routes
# ---------------------------------------------------------------------------
@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        validate_csrf()
        full_name = request.form.get("full_name", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        role = request.form.get("role", "commuter").strip()

        if role not in ("commuter", "dispatcher"):
            role = "commuter"

        if not full_name or len(full_name) < 2:
            flash("Full name must be at least 2 characters.", "error")
            return render_template("register.html"), 400
        if not valid_email(email):
            flash("Please enter a valid email address.", "error")
            return render_template("register.html"), 400
        if len(password) < 8:
            flash("Password must be at least 8 characters long.", "error")
            return render_template("register.html"), 400

        password_hash = generate_password_hash(password, method="pbkdf2:sha256")
        user_item = {
            "email": email,
            "user_id": str(uuid.uuid4()),
            "full_name": full_name,
            "password_hash": password_hash,
            "role": role,
            "created_at": utc_now_iso(),
        }

        try:
            ddb = get_dynamodb_resource()
            ddb.Table(DDB_USERS_TABLE).put_item(
                Item=user_item,
                ConditionExpression="attribute_not_exists(email)",
            )
            flash("Account created! You can now log in.", "success")
            return redirect(url_for("login"))
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ConditionalCheckFailedException":
                flash("An account with this email already exists.", "error")
                return render_template("register.html"), 409
            logger.error("Registration failed: %s", exc)
            flash("Could not create account due to a database error.", "error")
            return render_template("register.html"), 500
        except BotoCoreError as exc:
            logger.error("AWS error during registration: %s", exc)
            flash("AWS connection error while registering.", "error")
            return render_template("register.html"), 500

    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        validate_csrf()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        if not valid_email(email) or not password:
            flash("Email and password are required.", "error")
            return render_template("login.html"), 400

        try:
            ddb = get_dynamodb_resource()
            resp = ddb.Table(DDB_USERS_TABLE).get_item(Key={"email": email})
            user = resp.get("Item")
        except (ClientError, BotoCoreError) as exc:
            logger.error("Login DynamoDB error: %s", exc)
            flash("Unable to verify credentials right now.", "error")
            return render_template("login.html"), 500

        if not user or not check_password_hash(user.get("password_hash", ""), password):
            flash("Invalid email or password.", "error")
            return render_template("login.html"), 401

        # Rotate session CSRF token on login
        session.clear()
        session.permanent = True
        session["user_email"] = user["email"]
        session["user_name"] = user["full_name"]
        session["user_role"] = user.get("role", "commuter")
        session["csrf_token"] = secrets.token_urlsafe(32)

        flash(f"Welcome back, {user['full_name']}!", "success")
        if session["user_role"] == "dispatcher":
            return redirect(url_for("admin_console"))
        return redirect(url_for("dashboard"))

    return render_template("login.html")


@app.route("/logout", methods=["POST"])
def logout():
    validate_csrf()
    session.clear()
    flash("You have been logged out securely.", "success")
    return redirect(url_for("index"))


# ---------------------------------------------------------------------------
# Commuter Dashboard & Amazon SNS Email Subscriptions
# ---------------------------------------------------------------------------
@app.route("/dashboard")
@login_required
def dashboard():
    user_email = session["user_email"]
    routes = []
    subscriptions = []
    aws_error = None

    try:
        ddb = get_dynamodb_resource()
        routes = ddb.Table(DDB_ROUTES_TABLE).scan().get("Items", [])
        routes.sort(key=lambda r: r.get("route_id", ""))

        sub_resp = ddb.Table(DDB_SUBSCRIPTIONS_TABLE).query(
            KeyConditionExpression=Key("email").eq(user_email)
        )
        subscriptions = sub_resp.get("Items", [])
    except (ClientError, BotoCoreError) as exc:
        logger.error("Dashboard load error: %s", exc)
        aws_error = "Could not load routes or subscriptions from DynamoDB."

    return render_template(
        "dashboard.html",
        routes=routes,
        subscriptions=subscriptions,
        sns_configured=bool(SNS_TOPIC_ARN),
        aws_error=aws_error,
    )


@app.route("/subscribe", methods=["POST"])
@login_required
def subscribe():
    validate_csrf()
    user_email = session["user_email"]
    route_id = request.form.get("route_id", "").strip()

    if not route_id:
        flash("Please choose a bus route.", "error")
        return redirect(url_for("dashboard"))

    if not SNS_TOPIC_ARN:
        flash("SNS_TOPIC_ARN is not configured on the server yet.", "error")
        return redirect(url_for("dashboard"))

    try:
        sns = get_sns_client()
        sub_resp = sns.subscribe(
            TopicArn=SNS_TOPIC_ARN,
            Protocol="email",
            Endpoint=user_email,
            Attributes={"FilterPolicy": json.dumps({"route_id": [route_id]})},
            ReturnSubscriptionArn=True,
        )
        subscription_arn = sub_resp.get("SubscriptionArn", "PendingConfirmation")

        ddb = get_dynamodb_resource()
        ddb.Table(DDB_SUBSCRIPTIONS_TABLE).put_item(
            Item={
                "email": user_email,
                "route_id": route_id,
                "subscription_arn": subscription_arn,
                "status": "Pending Confirmation"
                if "pending" in subscription_arn.lower()
                else "Active",
                "created_at": utc_now_iso(),
            }
        )
        flash(
            f"Subscribed to Route {route_id}! Check your inbox ({user_email}) and click 'Confirm subscription' from AWS Notifications to activate email alerts.",
            "success",
        )
    except (ClientError, BotoCoreError) as exc:
        logger.error("SNS subscribe error for route %s: %s", route_id, exc)
        flash("Failed to subscribe via Amazon SNS. Check IAM permissions and SNS_TOPIC_ARN.", "error")

    return redirect(url_for("dashboard"))


@app.route("/unsubscribe", methods=["POST"])
@login_required
def unsubscribe():
    validate_csrf()
    user_email = session["user_email"]
    route_id = request.form.get("route_id", "").strip()

    if not route_id:
        flash("Missing route ID.", "error")
        return redirect(url_for("dashboard"))

    try:
        ddb = get_dynamodb_resource()
        # Ownership enforced by partition key = session["user_email"]
        ddb.Table(DDB_SUBSCRIPTIONS_TABLE).delete_item(
            Key={"email": user_email, "route_id": route_id}
        )
        flash(f"Removed Route {route_id} from your watchlist.", "success")
    except (ClientError, BotoCoreError) as exc:
        logger.error("Unsubscribe error: %s", exc)
        flash("Could not remove subscription.", "error")

    return redirect(url_for("dashboard"))


# ---------------------------------------------------------------------------
# Dispatcher Console & Real-Time GPS REST API
# ---------------------------------------------------------------------------
@app.route("/admin", methods=["GET", "POST"])
@dispatcher_required
def admin_console():
    if request.method == "POST":
        validate_csrf()
        action = request.form.get("action", "")
        if action == "seed_sample_routes":
            try:
                count = seed_sample_routes()
                flash(f"Seeded {count} sample city bus routes into DynamoDB.", "success")
            except (ClientError, BotoCoreError) as exc:
                logger.error("Seed routes error: %s", exc)
                flash("Failed to seed routes into DynamoDB.", "error")
        elif action == "simulate_gps":
            route_id = request.form.get("route_id", "").strip()
            bus_id = request.form.get("bus_id", "BUS-101").strip()
            status = request.form.get("status", "On Time").strip()
            try:
                lat = float(request.form.get("lat", "0"))
                lng = float(request.form.get("lng", "0"))
                speed = float(request.form.get("speed_kmh", "28"))
            except ValueError:
                flash("Latitude, longitude, and speed must be numbers.", "error")
                return redirect(url_for("admin_console"))

            result, code = process_gps_update(route_id, bus_id, lat, lng, speed, status)
            if code == 200:
                flash(
                    f"GPS updated for Route {route_id}. Nearest stop: {result['nearest_stop']} ({result['distance_km']} km). SNS alert sent: {result['alert_published']}.",
                    "success",
                )
            else:
                flash(result.get("error", "GPS update failed."), "error")
        return redirect(url_for("admin_console"))

    routes = []
    try:
        ddb = get_dynamodb_resource()
        routes = ddb.Table(DDB_ROUTES_TABLE).scan().get("Items", [])
        routes.sort(key=lambda r: r.get("route_id", ""))
    except (ClientError, BotoCoreError) as exc:
        logger.error("Admin load routes error: %s", exc)
        flash("Could not load routes from DynamoDB.", "error")

    return render_template("admin.html", routes=routes, alert_radius_km=ALERT_RADIUS_KM)


def process_gps_update(
    route_id: str,
    bus_id: str,
    lat: float,
    lng: float,
    speed_kmh: float,
    status: str = "On Time",
) -> tuple:
    """Validate GPS ping, calculate nearest stop, persist to DynamoDB, and trigger SNS alert."""
    if not route_id or not bus_id:
        return {"error": "route_id and bus_id are required."}, 400
    if not (-90.0 <= lat <= 90.0 and -180.0 <= lng <= 180.0):
        return {"error": "Latitude/longitude out of valid range."}, 400
    if status not in ("On Time", "Approaching", "Delayed"):
        status = "On Time"

    try:
        ddb = get_dynamodb_resource()
        route_table = ddb.Table(DDB_ROUTES_TABLE)
        route_resp = route_table.get_item(Key={"route_id": route_id})
        route = route_resp.get("Item")
        if not route:
            return {"error": f"Route '{route_id}' not found."}, 404

        stops = route.get("stops", [])
        nearest_stop, distance_km = find_nearest_stop(stops, lat, lng)

        if distance_km <= ALERT_RADIUS_KM and status == "On Time":
            effective_status = "Approaching"
        else:
            effective_status = status

        now_iso = utc_now_iso()
        history_key = f"{now_iso}#{bus_id}"

        # 1. Store tracking history in DynamoDB
        ddb.Table(DDB_HISTORY_TABLE).put_item(
            Item={
                "route_id": route_id,
                "recorded_at": history_key,
                "bus_id": bus_id,
                "lat": to_decimal(lat),
                "lng": to_decimal(lng),
                "speed_kmh": to_decimal(speed_kmh),
                "nearest_stop_id": nearest_stop.get("stop_id", "UNKNOWN"),
                "nearest_stop_name": nearest_stop.get("name", "Unknown Stop"),
                "distance_km": to_decimal(distance_km),
                "status": effective_status,
            }
        )

        # 2. Update latest bus state on the route record
        route_table.update_item(
            Key={"route_id": route_id},
            UpdateExpression=(
                "SET latest_bus_id = :b, latest_lat = :lat, latest_lng = :lng, "
                "nearest_stop = :ns, distance_km = :dkm, #st = :st, last_updated = :lu"
            ),
            ExpressionAttributeNames={"#st": "status"},
            ExpressionAttributeValues={
                ":b": bus_id,
                ":lat": to_decimal(lat),
                ":lng": to_decimal(lng),
                ":ns": nearest_stop.get("name", "Unknown Stop"),
                ":dkm": to_decimal(distance_km),
                ":st": effective_status,
                ":lu": now_iso,
            },
        )

        # 3. Publish Amazon SNS email alert when approaching or delayed (no private customer data)
        alert_published = False
        if SNS_TOPIC_ARN and (effective_status in ("Approaching", "Delayed")):
            try:
                sns = get_sns_client()
                subject = f"[CityBusTracker] Route {route_id} Update: {effective_status}"
                message = (
                    f"City Bus Route Alert\n"
                    f"--------------------\n"
                    f"Route: {route_id} ({route.get('route_name', '')})\n"
                    f"Bus ID: {bus_id}\n"
                    f"Status: {effective_status}\n"
                    f"Nearest Stop: {nearest_stop.get('name', 'Unknown')}\n"
                    f"Distance to Stop: {distance_km} km\n"
                    f"Timestamp (UTC): {now_iso}\n"
                )
                sns.publish(
                    TopicArn=SNS_TOPIC_ARN,
                    Subject=subject[:100],
                    Message=message,
                    MessageAttributes={
                        "route_id": {"DataType": "String", "StringValue": route_id}
                    },
                )
                alert_published = True
            except (ClientError, BotoCoreError) as sns_exc:
                logger.error("SNS publish failed (non-fatal): %s", sns_exc)

        return {
            "route_id": route_id,
            "bus_id": bus_id,
            "nearest_stop": nearest_stop.get("name", "Unknown Stop"),
            "distance_km": distance_km,
            "status": effective_status,
            "recorded_at": now_iso,
            "alert_published": alert_published,
        }, 200
    except (ClientError, BotoCoreError) as exc:
        logger.error("DynamoDB error in process_gps_update: %s", exc)
        return {"error": "Database error while saving GPS update."}, 500


@app.route("/api/gps", methods=["POST"])
def api_gps_ingest():
    """REST API endpoint for real-time bus GPS updates."""
    api_key_header = request.headers.get("X-API-Key", "").strip()
    is_dispatcher = session.get("user_role") == "dispatcher"

    if not is_dispatcher:
        if not GPS_API_KEY or not api_key_header or not hmac.compare_digest(api_key_header, GPS_API_KEY):
            return jsonify({"error": "Unauthorized. Provide a valid X-API-Key header."}), 401

    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify({"error": "Invalid JSON body."}), 400

    try:
        route_id = str(payload.get("route_id", "")).strip()
        bus_id = str(payload.get("bus_id", "")).strip()
        lat = float(payload["lat"])
        lng = float(payload["lng"])
        speed_kmh = float(payload.get("speed_kmh", 0))
        status = str(payload.get("status", "On Time")).strip()
    except (KeyError, ValueError, TypeError):
        return jsonify({"error": "Missing or invalid fields: route_id, bus_id, lat, lng required."}), 400

    result, status_code = process_gps_update(route_id, bus_id, lat, lng, speed_kmh, status)
    return jsonify(result), status_code


# ---------------------------------------------------------------------------
# Sample Data Seeder & Flask CLI Commands
# ---------------------------------------------------------------------------
def seed_sample_routes() -> int:
    sample_routes = [
        {
            "route_id": "104",
            "route_name": "Downtown Express",
            "nearest_stop": "Central Market",
            "distance_km": to_decimal(0.0),
            "status": "On Time",
            "latest_bus_id": "BUS-104A",
            "latest_lat": to_decimal(40.7128),
            "latest_lng": to_decimal(-74.0060),
            "last_updated": utc_now_iso(),
            "stops": [
                {"stop_id": "S104-1", "name": "Central Market", "lat": to_decimal(40.7128), "lng": to_decimal(-74.0060)},
                {"stop_id": "S104-2", "name": "Civic Plaza", "lat": to_decimal(40.7195), "lng": to_decimal(-74.0012)},
                {"stop_id": "S104-3", "name": "North Hub Terminal", "lat": to_decimal(40.7282), "lng": to_decimal(-73.9942)},
            ],
        },
        {
            "route_id": "22B",
            "route_name": "University Loop",
            "nearest_stop": "Campus Gate",
            "distance_km": to_decimal(0.0),
            "status": "On Time",
            "latest_bus_id": "BUS-22B1",
            "latest_lat": to_decimal(40.7306),
            "latest_lng": to_decimal(-73.9866),
            "last_updated": utc_now_iso(),
            "stops": [
                {"stop_id": "S22B-1", "name": "Campus Gate", "lat": to_decimal(40.7306), "lng": to_decimal(-73.9866)},
                {"stop_id": "S22B-2", "name": "Science Park", "lat": to_decimal(40.7365), "lng": to_decimal(-73.9790)},
                {"stop_id": "S22B-3", "name": "Student Union", "lat": to_decimal(40.7420), "lng": to_decimal(-73.9825)},
            ],
        },
        {
            "route_id": "08",
            "route_name": "Harbor Crosstown",
            "nearest_stop": "Ferry Pier",
            "distance_km": to_decimal(0.0),
            "status": "On Time",
            "latest_bus_id": "BUS-08C",
            "latest_lat": to_decimal(40.7033),
            "latest_lng": to_decimal(-74.0170),
            "last_updated": utc_now_iso(),
            "stops": [
                {"stop_id": "S08-1", "name": "Ferry Pier", "lat": to_decimal(40.7033), "lng": to_decimal(-74.0170)},
                {"stop_id": "S08-2", "name": "Harbor Bridge", "lat": to_decimal(40.7088), "lng": to_decimal(-74.0095)},
                {"stop_id": "S08-3", "name": "Westside Mall", "lat": to_decimal(40.7155), "lng": to_decimal(-74.0130)},
            ],
        },
    ]

    ddb = get_dynamodb_resource()
    table = ddb.Table(DDB_ROUTES_TABLE)
    for route in sample_routes:
        table.put_item(Item=route)
    return len(sample_routes)


@app.cli.command("seed-routes")
def cli_seed_routes():
    """Seed sample bus routes and stops into Amazon DynamoDB."""
    count = seed_sample_routes()
    print(f"Seeded {count} routes into {DDB_ROUTES_TABLE}.")


@app.cli.command("create-dispatcher")
def cli_create_dispatcher():
    """Create an initial dispatcher account securely via CLI prompts."""
    email = input("Dispatcher email: ").strip().lower()
    full_name = input("Full name: ").strip()
    password = input("Password (min 8 chars): ").strip()

    if not valid_email(email) or len(password) < 8:
        print("Error: Valid email and 8+ char password required.")
        return

    ddb = get_dynamodb_resource()
    ddb.Table(DDB_USERS_TABLE).put_item(
        Item={
            "email": email,
            "user_id": str(uuid.uuid4()),
            "full_name": full_name or "Transit Dispatcher",
            "password_hash": generate_password_hash(password, method="pbkdf2:sha256"),
            "role": "dispatcher",
            "created_at": utc_now_iso(),
        },
        ConditionExpression="attribute_not_exists(email)",
    )
    print(f"Dispatcher '{email}' created successfully.")


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=False)
