data "aws_caller_identity" "me" {}

locals {
  account_id = data.aws_caller_identity.me.account_id
  ssm_prefix = "/${var.name_prefix}"
  ssm_arn    = "arn:aws:ssm:${var.aws_region}:${local.account_id}:parameter${local.ssm_prefix}"

  # Parameters are created by hand (README) so secret values never enter Terraform state.
  param_names = {
    ai_defense_key = "${local.ssm_prefix}/ai-defense-api-key"
    snow_user      = "${local.ssm_prefix}/snow-user"
    snow_password  = "${local.ssm_prefix}/snow-password"
    launcher_token = "${local.ssm_prefix}/launcher-token"
  }
  container_name = "scanner"
}

# ---------- network (public subnets, no inbound, no NAT) ----------
data "aws_vpc" "default" {
  count   = var.vpc_id == null ? 1 : 0
  default = true
}

locals {
  vpc_id = coalesce(var.vpc_id, try(data.aws_vpc.default[0].id, null))
}

data "aws_subnets" "selected" {
  filter {
    name   = "vpc-id"
    values = [local.vpc_id]
  }
}

locals {
  subnet_ids = length(var.subnet_ids) > 0 ? var.subnet_ids : data.aws_subnets.selected.ids
}

resource "aws_security_group" "scanner" {
  name        = "${var.name_prefix}-task"
  description = "Scan tasks: outbound only"
  vpc_id      = local.vpc_id

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

# ---------- image registry ----------
resource "aws_ecr_repository" "scanner" {
  name                 = var.name_prefix
  image_tag_mutability = "MUTABLE"
  force_delete         = true

  image_scanning_configuration {
    scan_on_push = true
  }
}

resource "aws_ecr_lifecycle_policy" "scanner" {
  repository = aws_ecr_repository.scanner.name
  policy = jsonencode({
    rules = [{
      rulePriority = 1
      description  = "Keep the 3 most recent images"
      selection    = { tagStatus = "any", countType = "imageCountMoreThan", countNumber = 3 }
      action       = { type = "expire" }
    }]
  })
}

# ---------- logs ----------
resource "aws_cloudwatch_log_group" "scanner" {
  name              = "/ecs/${var.name_prefix}"
  retention_in_days = var.log_retention_days
}

resource "aws_cloudwatch_log_group" "launcher" {
  name              = "/aws/lambda/${var.name_prefix}-launcher"
  retention_in_days = var.log_retention_days
}

# ---------- ECS ----------
resource "aws_ecs_cluster" "scanner" {
  name = var.name_prefix
}

resource "aws_ecs_cluster_capacity_providers" "scanner" {
  cluster_name       = aws_ecs_cluster.scanner.name
  capacity_providers = ["FARGATE", "FARGATE_SPOT"]
}

data "aws_iam_policy_document" "ecs_assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["ecs-tasks.amazonaws.com"]
    }
  }
}

# Execution role: pulls the image, writes logs, reads the three secrets for the task.
resource "aws_iam_role" "task_execution" {
  name               = "${var.name_prefix}-task-execution"
  assume_role_policy = data.aws_iam_policy_document.ecs_assume.json
}

resource "aws_iam_role_policy_attachment" "task_execution" {
  role       = aws_iam_role.task_execution.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AmazonECSTaskExecutionRolePolicy"
}

resource "aws_iam_role_policy" "task_execution_ssm" {
  name = "read-scan-secrets"
  role = aws_iam_role.task_execution.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow"
      Action = ["ssm:GetParameters"]
      Resource = [
        "${local.ssm_arn}/ai-defense-api-key",
        "${local.ssm_arn}/snow-user",
        "${local.ssm_arn}/snow-password",
      ]
    }]
  })
}

# The container itself gets NO task role: it has no AWS permissions at all.
resource "aws_ecs_task_definition" "scanner" {
  family                   = var.name_prefix
  requires_compatibilities = ["FARGATE"]
  network_mode             = "awsvpc"
  cpu                      = var.task_cpu
  memory                   = var.task_memory
  execution_role_arn       = aws_iam_role.task_execution.arn

  runtime_platform {
    operating_system_family = "LINUX"
    cpu_architecture        = "X86_64" # aidcli is an amd64 binary
  }

  ephemeral_storage {
    size_in_gib = var.ephemeral_storage_gib
  }

  container_definitions = jsonencode([{
    name      = local.container_name
    image     = "${aws_ecr_repository.scanner.repository_url}:latest"
    essential = true
    environment = [
      { name = "AI_DEFENSE_BASE_URL", value = var.ai_defense_base_url },
      { name = "SNOW_INSTANCE_URL", value = var.snow_instance_url },
      { name = "ALLOWED_AUTHORS", value = join(",", var.allowed_authors) },
      { name = "SCAN_MODE", value = var.scan_mode },
      { name = "MAX_MODEL_GB", value = tostring(var.max_model_gb) },
      { name = "SCAN_TIMEOUT_SECONDS", value = tostring(var.scan_timeout_seconds) },
    ]
    secrets = [
      { name = "AI_DEFENSE_API_KEY", valueFrom = "${local.ssm_arn}/ai-defense-api-key" },
      { name = "SNOW_USER", valueFrom = "${local.ssm_arn}/snow-user" },
      { name = "SNOW_PASSWORD", valueFrom = "${local.ssm_arn}/snow-password" },
    ]
    logConfiguration = {
      logDriver = "awslogs"
      options = {
        "awslogs-group"         = aws_cloudwatch_log_group.scanner.name
        "awslogs-region"        = var.aws_region
        "awslogs-stream-prefix" = "scan"
      }
    }
  }])
}

# ---------- launcher Lambda ----------
data "archive_file" "launcher" {
  type        = "zip"
  source_file = "${path.module}/../launcher/launcher.py"
  output_path = "${path.module}/launcher.zip"
}

data "aws_iam_policy_document" "lambda_assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "launcher" {
  name               = "${var.name_prefix}-launcher"
  assume_role_policy = data.aws_iam_policy_document.lambda_assume.json
}

resource "aws_iam_role_policy" "launcher" {
  name = "launch-scan-task"
  role = aws_iam_role.launcher.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["logs:CreateLogStream", "logs:PutLogEvents"]
        Resource = "${aws_cloudwatch_log_group.launcher.arn}:*"
      },
      {
        Effect   = "Allow"
        Action   = ["ecs:RunTask"]
        Resource = "arn:aws:ecs:${var.aws_region}:${local.account_id}:task-definition/${var.name_prefix}:*"
        Condition = {
          ArnEquals = { "ecs:cluster" = aws_ecs_cluster.scanner.arn }
        }
      },
      {
        Effect   = "Allow"
        Action   = ["iam:PassRole"]
        Resource = [aws_iam_role.task_execution.arn]
        Condition = {
          StringEquals = { "iam:PassedToService" = "ecs-tasks.amazonaws.com" }
        }
      },
      {
        Effect   = "Allow"
        Action   = ["ssm:GetParameter"]
        Resource = ["${local.ssm_arn}/launcher-token"]
      },
    ]
  })
}

resource "aws_lambda_function" "launcher" {
  function_name    = "${var.name_prefix}-launcher"
  role             = aws_iam_role.launcher.arn
  runtime          = "python3.12"
  handler          = "launcher.handler"
  filename         = data.archive_file.launcher.output_path
  source_code_hash = data.archive_file.launcher.output_base64sha256
  timeout          = 15
  memory_size      = 128

  reserved_concurrent_executions = var.launcher_reserved_concurrency

  environment {
    variables = {
      CLUSTER_ARN     = aws_ecs_cluster.scanner.arn
      TASK_DEFINITION = aws_ecs_task_definition.scanner.family
      SUBNETS         = join(",", local.subnet_ids)
      SECURITY_GROUP  = aws_security_group.scanner.id
      CONTAINER_NAME  = local.container_name
      USE_SPOT        = tostring(var.use_spot)
      TOKEN_PARAM     = local.param_names.launcher_token
      ALLOWED_AUTHORS = join(",", var.allowed_authors)
    }
  }

  depends_on = [aws_cloudwatch_log_group.launcher, aws_iam_role_policy.launcher]
}

# ---------- API Gateway HTTP API (Lambda Function URLs are often blocked by org SCPs) ----------
resource "aws_apigatewayv2_api" "launcher" {
  name          = "${var.name_prefix}-launcher"
  protocol_type = "HTTP"
}

resource "aws_apigatewayv2_integration" "launcher" {
  api_id                 = aws_apigatewayv2_api.launcher.id
  integration_type       = "AWS_PROXY"
  integration_uri        = aws_lambda_function.launcher.invoke_arn
  payload_format_version = "2.0" # same event shape as a Function URL; launcher.py is unchanged
}

resource "aws_apigatewayv2_route" "scan" {
  api_id    = aws_apigatewayv2_api.launcher.id
  route_key = "POST /scan" # the Lambda checks the bearer token itself
  target    = "integrations/${aws_apigatewayv2_integration.launcher.id}"
}

resource "aws_apigatewayv2_stage" "default" {
  api_id      = aws_apigatewayv2_api.launcher.id
  name        = "$default"
  auto_deploy = true

  # Caps how fast anyone (including a leaked token) can start scan tasks.
  default_route_settings {
    throttling_burst_limit = 5
    throttling_rate_limit  = 1
  }
}

resource "aws_lambda_permission" "apigw_invoke" {
  statement_id  = "AllowApiGatewayInvoke"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.launcher.function_name
  principal     = "apigateway.amazonaws.com"
  source_arn    = "${aws_apigatewayv2_api.launcher.execution_arn}/*/POST/scan"
}
