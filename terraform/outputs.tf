output "ecr_repository_url" {
  value = aws_ecr_repository.scanner.repository_url
}

output "launcher_url" {
  description = "Put this in the ServiceNow property hf_scanner.launcher_url"
  value       = "${aws_apigatewayv2_api.launcher.api_endpoint}/scan"
}

output "ecs_cluster" {
  value = aws_ecs_cluster.scanner.name
}

output "ssm_parameters_to_create" {
  value = local.param_names
}
