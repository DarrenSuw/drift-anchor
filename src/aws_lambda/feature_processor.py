import json
import logging
import boto3
import uuid
import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))
from ingestion.feature_extractor import FlowFeatureExtractor

DYNAMODB_TABLE = os.environ.get("DYNAMODB_TABLE", "drift-anchor-features")
LOG_LEVEL = os.environ.get("LOG_LEVEL", "INFO")

logger = logging.getLogger()
logger.setLevel(LOG_LEVEL)

# Initialize globals (stateful - persists across invocations within same Lambda instance)
extractor = FlowFeatureExtractor()
dynamodb = boto3.resource('dynamodb')
table = dynamodb.Table(DYNAMODB_TABLE)

def lambda_handler(event, context):
    records = event.get("Records", [])
    logger.info("Processing SQS batch", extra={"record_count": len(records)})
    
    processed = 0
    failed = 0
    batch_item_failures = []
    
    for record in records:
        try:
            body = record.get("body")
            if body is None:
                body = "{}"
            zeek_row = json.loads(body)
        except (json.JSONDecodeError, TypeError) as e:
            logger.warning("JSON parse failed", extra={"body": record.get("body"), "error": str(e)})
            failed += 1
            continue
            
        try:
            features = extractor.extract(zeek_row)
        except Exception as e:
            logger.warning("Feature extraction failed", extra={"zeek_row": zeek_row, "error": str(e)})
            failed += 1
            continue
            
        try:
            ts = float(zeek_row.get("ts", 0))
            ts_ms = int(ts * 1000)
            
            orig_h = zeek_row.get("id.orig_h", "")
            orig_p = zeek_row.get("id.orig_p", "")
            resp_h = zeek_row.get("id.resp_h", "")
            resp_p = zeek_row.get("id.resp_p", "")
            
            flow_id = f"{orig_h}_{orig_p}_{resp_h}_{resp_p}_{ts_ms}"
            
            item = {
                "flow_id": flow_id,
                "timestamp": ts_ms,
                "features": json.dumps(features),
                "expires_at": int(time.time()) + 86400,
                "raw_zeek": json.dumps(zeek_row)
            }
            
            table.put_item(Item=item)
            logger.info("Feature extraction succeeded", extra={"flow_id": flow_id, "feature_count": len(features)})
            processed += 1
        except Exception as e:
            logger.warning("DynamoDB write failed", extra={"flow_id": locals().get('flow_id', 'unknown'), "error": str(e)})
            failed += 1
            continue

    return {
        "statusCode": 200,
        "batchItemFailures": batch_item_failures,
        "processed": processed,
        "failed": failed
    }
