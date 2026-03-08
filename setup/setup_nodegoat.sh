#!/bin/bash

# =================================================================
# Setup script - OWASP NodeGoat for AppSec M1
# Auteur : CHOUBIK Houssam
# Env : Ubuntu Server 24.04
# =================================================================

set -e # Arrêt immédiat en cas d'erreur

# 1. Updates & installation of required packages
sudo apt update && sudo apt upgrade -y
sudo apt install -y curl gnupg dirmngr wget git bridge-utils docker.io docker-compose

# 2. Config and activation of SSH service
echo "🔑 Activation du service SSH..."
sudo systemctl enable --now ssh

# 3. Installation of libssl1.1 (for MongoDB 4.4 in Ubuntu 24.04)
if ! dpkg -l | grep -q libssl1.1; then
    wget http://archive.ubuntu.com/ubuntu/pool/main/o/openssl/libssl1.1_1.1.1f-1ubuntu2_amd64.deb
    sudo dpkg -i libssl1.1_1.1.1f-1ubuntu2_amd64.deb
    rm libssl1.1_1.1.1f-1ubuntu2_amd64.deb
fi

# 4. Config and activation of MongoDB 4.4 repository
sudo mkdir -p /etc/apt/keyrings
curl -fsSL https://www.mongodb.org/static/pgp/server-4.4.asc | sudo gpg --dearmor --yes -o /etc/apt/keyrings/mongodb-4.4.gpg
echo "deb [ arch=amd64,arm64 signed-by=/etc/apt/keyrings/mongodb-4.4.gpg ] https://repo.mongodb.org/apt/ubuntu focal/mongodb-org/4.4 multiverse" | sudo tee /etc/apt/sources.list.d/mongodb-org-4.4.list

# 5. Installation of Node.js
curl -fsSL https://deb.nodesource.com/setup_20.x | sudo -E bash -
sudo apt install -y nodejs

# 6. NodeGoat Cloning and container setup
if [ ! -d "$HOME/NodeGoat" ]; then
    echo "📥 Clonage du projet OWASP NodeGoat..."
    git clone https://github.com/OWASP/NodeGoat.git "$HOME/NodeGoat"
fi
cd "$HOME/NodeGoat"
sudo docker-compose up -d

# 7. Verification of the application status
echo "--------------------------------------------------------"
echo "Setup completed successfully !"
echo "Categories to audit : A1 to A10."
echo "App URL : http://$(hostname -I | awk '{print $1}'):4000"
echo "Project Folder : $HOME/NodeGoat"
