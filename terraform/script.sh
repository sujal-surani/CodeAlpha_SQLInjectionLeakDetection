#!/bin/bash
dnf update -y
dnf install -y git
curl -fsSL https://rpm.nodesource.com/setup_22.x | bash -
dnf install -y nodejs

cd /home/ec2-user
rm -rf app
git clone https://github.com/sujal-surani/CodeAlpha_SQLInjectionLeakDetection.git app
cd app
npm install
    
rm -f .env
cat <<'EOT' > .env
PORT=3000
AWS_REGION=ap-south-1
KMS_KEY_ID=${kms_key_id}
EOT

PORT=3000 AWS_REGION=ap-south-1 KMS_KEY_ID=${kms_key_id} nohup node server.js > app.log 2>&1 &