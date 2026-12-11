output "app_url" {
  description = "App URL"
  value       = "http://${aws_instance.sqli_server.public_ip}:3000"
}

output "kms_key_id" {
  description = "AWS KMS Key ID used for AES-256-GCM envelope encryption"
  value       = aws_kms_key.sqli_key.key_id
}