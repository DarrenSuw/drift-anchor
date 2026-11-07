# ─── Ingestion: flow queue ───────────────────────────────────────────────────
# The sensor (Zeek + FlowFeatureExtractor, stateful ct_* windows) publishes
# FLOW_FEATURES_V1 messages here; the scorer Lambda consumes them. Feature
# extraction deliberately does NOT run in Lambda: per-instance window state
# and unordered delivery would corrupt the ct_* counters.

resource "aws_sqs_queue" "feature_queue_dlq" {
  name                      = "${var.prefix}-feature-queue-dlq"
  message_retention_seconds = 1209600 # 14 days

  tags = var.common_tags
}

resource "aws_sqs_queue" "feature_queue" {
  name = "${var.prefix}-feature-queue"
  # AWS guidance: at least 6x the consumer function timeout, so in-flight
  # batches are not redelivered while still being processed.
  visibility_timeout_seconds = var.consumer_timeout_seconds * 6
  message_retention_seconds  = 345600 # 4 days
  receive_wait_time_seconds  = 20

  tags = var.common_tags
}

resource "aws_sqs_queue_redrive_policy" "feature_queue" {
  queue_url = aws_sqs_queue.feature_queue.id
  redrive_policy = jsonencode({
    deadLetterTargetArn = aws_sqs_queue.feature_queue_dlq.arn
    maxReceiveCount     = 3
  })
}

resource "aws_sqs_queue_redrive_allow_policy" "feature_queue_dlq" {
  queue_url = aws_sqs_queue.feature_queue_dlq.id
  redrive_allow_policy = jsonencode({
    redrivePermission = "byQueue"
    sourceQueueArns   = [aws_sqs_queue.feature_queue.arn]
  })
}
