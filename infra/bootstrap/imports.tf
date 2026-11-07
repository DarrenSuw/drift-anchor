# Adopt resources created before this stack existed. No-ops once in state.

# Created with `aws s3api create-bucket` so this stack can keep its own
# state in it (see README "Bootstrap").
import {
  to = aws_s3_bucket.state
  id = "drift-anchor-tfstate-123456789012"
}

# Moved here from the app stack (which now has a `removed` block for it).
import {
  to = aws_budgets_budget.monthly
  id = "123456789012:drift-anchor-monthly-cost"
}
