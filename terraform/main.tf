terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

provider "aws" {
  region = "ap-south-1"
}

data "aws_vpc" "default" {
  default = true
}

data "aws_ami" "al2023" {
  most_recent = true
  owners      = ["amazon"]

  filter {
    name   = "name"
    values = ["al2023-ami-2023*-x86_64"]
  }
}

# 1. AWS KMS Key (AES-256 Envelope Encryption)
resource "aws_kms_key" "sqli_key" {
  description             = "AES-256 KMS key for CodeAlpha SQLi Leak Detection System"
  deletion_window_in_days = 7
  enable_key_rotation     = true
}

resource "aws_kms_alias" "sqli_key_alias" {
  name          = "alias/codealpha-sqli-defense"
  target_key_id = aws_kms_key.sqli_key.key_id
}

# 2. Least-Privilege IAM Role for EC2 -> AWS KMS
resource "aws_iam_role" "ec2_kms_role" {
  name = "SQLiDefenseEC2Role"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Action    = "sts:AssumeRole"
      Effect    = "Allow"
      Principal = { Service = "ec2.amazonaws.com" }
    }]
  })
}

resource "aws_iam_role_policy" "kms_least_privilege" {
  name = "SQLiKMSLeastPrivilege"
  role = aws_iam_role.ec2_kms_role.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow"
      Action = [
        "kms:GenerateDataKey",
        "kms:Decrypt"
      ]
      Resource = aws_kms_key.sqli_key.arn
    }]
  })
}

resource "aws_iam_instance_profile" "ec2_kms_profile" {
  name = "SQLiDefenseEC2Profile"
  role = aws_iam_role.ec2_kms_role.name
}

# 3. Security Group (Allows web traffic on port 3000)
resource "aws_security_group" "sqli_sg" {
  name   = "sqli-defense-sg"
  vpc_id = data.aws_vpc.default.id

  ingress {
    from_port   = 3000
    to_port     = 3000
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

# 4. EC2 Server
resource "aws_instance" "sqli_server" {
  ami                         = data.aws_ami.al2023.id
  instance_type               = "t3.micro"
  iam_instance_profile        = aws_iam_instance_profile.ec2_kms_profile.name
  vpc_security_group_ids      = [aws_security_group.sqli_sg.id]
  associate_public_ip_address = true

  user_data = templatefile("script.sh", {
    kms_key_id = aws_kms_key.sqli_key.key_id
  })

  tags = {
    Name = "CodeAlpha-SQLi-Defense-Server"
  }
}