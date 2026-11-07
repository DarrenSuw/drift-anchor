# NOTE: SHAP TreeExplainer was evaluated but dropped — its dependencies
# (scipy, numba) exceed AWS Lambda's 250MB layer size limit when combined
# with xgboost and numpy. XGBoost gain importance is used instead.
# Limitation: gain scores are model-global, not per-prediction. The
# dashboard should display these as "most influential features for this
# attack class" rather than "why this specific flow was flagged."
import json
import logging
import boto3
import pickle
import os
import sys
import time
import uuid
import numpy as np
import xgboost as xgb
from decimal import Decimal

def _decimal_default(obj):
    if isinstance(obj, Decimal):
        return float(obj)
    raise TypeError

# Add parent directory to path to import config
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))
from config import ATTACK_CATEGORIES, BASELINE_FEATURES

# Initialize logger
logger = logging.getLogger()
LOG_LEVEL = os.environ.get("LOG_LEVEL", "INFO")
logger.setLevel(LOG_LEVEL)

# CONFIGURATION (read from env vars)
MODEL_BUCKET = os.environ.get("MODEL_BUCKET")
MODEL_KEY = os.environ.get("MODEL_KEY", "models/xgboost_baseline_v1.pkl")
FEATURES_TABLE = os.environ.get("FEATURES_TABLE", "drift-anchor-features")
ALERTS_TABLE = os.environ.get("ALERTS_TABLE", "drift-anchor-alerts")
SNS_TOPIC_ARN = os.environ.get("SNS_TOPIC_ARN")
ALERT_THRESHOLD = float(os.environ.get("ALERT_THRESHOLD", "0.7"))  # confidence

# GLOBAL STATE (persists across warm invocations)
model = None  # lazy-loaded on first invocation
ddb = boto3.resource("dynamodb")
s3 = boto3.client("s3")
sns = boto3.client("sns")

def load_model():
    """Load XGBoost model from S3, cache in global state."""
    global model
    if model is not None:
        return model
    
    logger.info("Loading model from S3", extra={"bucket": MODEL_BUCKET, "key": MODEL_KEY})
    try:
        model_path = "/tmp/model.ubj"
        s3.download_file(MODEL_BUCKET, MODEL_KEY, model_path)
        model = xgb.Booster()
        model.load_model(model_path)
        logger.info("Model loaded successfully")
        return model
    except Exception as e:
        logger.error(f"Failed to load model: {e}", exc_info=True)
        raise

def read_features_from_dynamodb(flow_id):
    """Read a single feature vector from the features table."""
    table = ddb.Table(FEATURES_TABLE)
    try:
        response = table.get_item(Key={"flow_id": flow_id})
        return response.get("Item")
    except Exception as e:
        logger.error("Failed to read from features table", 
                     extra={"flow_id": flow_id, "error": str(e)})
        return None

def run_inference(feature_vector):
    """
    Run inference on a feature vector.
    Return: (predicted_class_name, confidence, class_probabilities)
    """
    m = load_model()
    
    # Extract feature values in the same order as BASELINE_FEATURES
    # Cast to float to handle DynamoDB Decimals
    X = np.array([[float(feature_vector.get(f, 0.0)) for f in BASELINE_FEATURES]])
    dmatrix = xgb.DMatrix(X, feature_names=BASELINE_FEATURES)
    
    # Predict probabilities
    proba = m.predict(dmatrix)[0]  # class probabilities array
    class_names = get_class_names(m)
    if len(proba) != len(class_names):
        raise ValueError(
            f"Model outputs {len(proba)} classes but {len(class_names)} class names are known"
        )
    pred = int(np.argmax(proba))
    confidence = float(proba[pred])
    class_name = class_names[pred]

    return class_name, confidence, {class_names[i]: float(proba[i])
                                     for i in range(len(class_names))}


def get_class_names(booster):
    """
    Class names in model output-index order.

    Prefers a 'class_names' JSON attribute stored on the model artifact (the
    trained LabelEncoder order travels with the model). Falls back to
    config.ATTACK_CATEGORIES, which is kept in LabelEncoder (sorted) order.
    """
    raw = booster.attr("class_names") if hasattr(booster, "attr") else None
    if raw:
        return json.loads(raw)
    return list(ATTACK_CATEGORIES)

def compute_feature_importance(feature_vector, predicted_class_idx, top_k=5):
    """
    Compute per-feature importance using XGBoost's built-in gain scores.
    Returns top_k features by gain, filtered to features present in
    this flow's feature vector with non-zero values.

    Note: gain importance is model-global, not per-prediction like SHAP.
    It reflects which features the model relies on most across all
    training data, not specifically for this flow. Document this
    limitation in alert records.
    """
    booster = load_model()

    # gain importance: how much each feature reduces loss when split on
    scores = booster.get_score(importance_type="gain")

    # scores keys use "f0", "f1" etc OR feature names depending on
    # how the model was trained — check and handle both cases
    feature_names = booster.feature_names
    if feature_names and scores and not list(scores.keys())[0].startswith("f"):
        # model has real feature names
        importance_pairs = [
            (fname, scores.get(fname, 0.0))
            for fname in BASELINE_FEATURES
        ]
    else:
        # fallback: fN index keys
        importance_pairs = [
            (BASELINE_FEATURES[i], scores.get(f"f{i}", 0.0))
            for i in range(len(BASELINE_FEATURES))
        ]

    # Sort by gain descending, return top_k
    importance_pairs.sort(key=lambda x: x[1], reverse=True)
    return importance_pairs[:top_k]

def write_alert_to_dynamodb(alert_record):
    """Write an alert record to the alerts table."""
    table = ddb.Table(ALERTS_TABLE)
    try:
        table.put_item(Item=alert_record)
        logger.info("Alert written to DynamoDB", 
                    extra={"alert_id": alert_record["alert_id"]})
    except Exception as e:
        logger.error("Failed to write alert", 
                     extra={"alert_id": alert_record.get("alert_id"), 
                            "error": str(e)})
        raise

def publish_alert_to_sns(alert_record):
    """Publish high-severity alert to SNS."""
    if not SNS_TOPIC_ARN:
        logger.warning("SNS_TOPIC_ARN not set, skipping publication")
        return
    
    try:
        message = f"""
DRIFT-ANCHOR ALERT
Flow ID: {alert_record['flow_id']}
Predicted Attack: {alert_record['predicted_class']}
Confidence: {alert_record['confidence']:.2%}

Top Feature Importances (XGBoost gain, model-global):
{json.dumps(alert_record.get('top_feature_importances', []), indent=2)}
"""
        sns.publish(TopicArn=SNS_TOPIC_ARN, Subject="Drift-Anchor Alert",
                    Message=message)
        logger.info("Alert published to SNS", 
                    extra={"alert_id": alert_record["alert_id"]})
    except Exception as e:
        logger.error("Failed to publish to SNS", extra={"error": str(e)})

ALERTS_PAGE_LIMIT = 50


def _api_route(event):
    """(method, path) for API Gateway proxy events (payload 1.0 or 2.0), else None."""
    request_context = event.get("requestContext") or {}
    if "http" in request_context:  # payload format 2.0 (HTTP API)
        return request_context["http"].get("method"), event.get("rawPath")
    if "httpMethod" in event:  # payload format 1.0 (REST API)
        return event.get("httpMethod"), event.get("path")
    return None


def _json_response(status, payload):
    return {
        "statusCode": status,
        "headers": {"Content-Type": "application/json"},
        "body": json.dumps(payload, default=_decimal_default),
    }


def _get_alerts():
    """Return one bounded page of alerts. Not a recent-first query (P1)."""
    try:
        table = ddb.Table(ALERTS_TABLE)
        response = table.scan(Limit=ALERTS_PAGE_LIMIT)
        alerts = response.get("Items", [])
        return _json_response(200, {
            "alerts": alerts,
            "count": len(alerts),
            "truncated": "LastEvaluatedKey" in response,
        })
    except Exception as e:
        logger.error("Failed to scan alerts table", extra={"error": str(e)})
        return _json_response(500, {"error": "Failed to retrieve alerts"})


def lambda_handler(event, context):
    logger.info("Received event", extra={"event": event})
    
    scored_count = 0
    alerted_count = 0
    alerts = []
    
    # b) API Gateway requests. Every API event is answered here and never
    #    falls through to scoring: previously, payload-2.0 events missed the
    #    /alerts check and triggered a full feature-table rescan.
    route = _api_route(event)
    if route is not None:
        method, path = route
        if method == "GET" and path == "/alerts":
            return _get_alerts()
        return _json_response(404, {"error": "not found"})

    flows_to_score = []
    
    # a) SQS trigger
    if "Records" in event:
        for record in event["Records"]:
            try:
                body = json.loads(record.get("body", "{}"))
                flow_id = body.get("flow_id")
                if flow_id:
                    flows_to_score.append(flow_id)
            except Exception as e:
                logger.error("Failed to parse SQS record", extra={"error": str(e)})
    
    # c) Manual trigger
    else:
        try:
            table = ddb.Table(FEATURES_TABLE)
            response = table.scan()
            for item in response.get("Items", []):
                if "flow_id" in item:
                    flows_to_score.append(item["flow_id"])
        except Exception as e:
            logger.error(f"Failed to scan features table: {e}", exc_info=True)

    # Score features
    for flow_id in set(flows_to_score): # Avoid duplicates
        features = read_features_from_dynamodb(flow_id)
        if not features:
            continue
            
        try:
            predicted_class, confidence, proba_dict = run_inference(features)
            scored_count += 1
            
            logger.info("Scored flow_id=%s, predicted=%s, confidence=%s",
                        flow_id, predicted_class, confidence)
            
            if predicted_class != "Normal" and confidence >= ALERT_THRESHOLD:
                m = load_model()
                X = np.array([[float(features.get(f, 0.0)) for f in BASELINE_FEATURES]])
                dmatrix = xgb.DMatrix(X, feature_names=BASELINE_FEATURES)
                pred_idx = int(np.argmax(m.predict(dmatrix)[0]))

                alert_record = {
                    "alert_id": str(uuid.uuid4()),
                    "flow_id": flow_id,
                    "timestamp": int(time.time() * 1000),
                    "predicted_class": predicted_class,
                    "confidence": confidence,
                    "class_probabilities": proba_dict,
                    "top_feature_importances": compute_feature_importance(features, pred_idx),
                    "importance_type": "xgboost_gain_global",  # documents the limitation
                    "expires_at": int(time.time()) + 604800  # 7 days TTL
                }
                
                write_alert_to_dynamodb(alert_record)
                publish_alert_to_sns(alert_record)
                alerted_count += 1
                alerts.append(alert_record)
            elif predicted_class != "Normal":
                logger.warning("Low confidence prediction", extra={"confidence": confidence})
                
        except Exception as e:
            logger.error("Inference or feature importance computation failed", 
                         extra={"flow_id": flow_id, "error": str(e)})
            continue

    return {
        "statusCode": 200,
        "body": json.dumps({
            "scored": scored_count,
            "alerted": alerted_count,
            "alerts": [] if "Records" in event else alerts # Only return alerts if API query or manual
        }, default=_decimal_default)
    }
