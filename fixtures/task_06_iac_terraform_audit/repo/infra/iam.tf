resource "aws_iam_policy" "app" {
  policy = jsonencode({ Action = ["s3:*"], Resource = "*" })
}
