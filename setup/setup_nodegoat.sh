#!/bin/bash

# =================================================================
# Setup script - OWASP NodeGoat for AppSec M1
# Auteur : CHOUBIK Houssam
# Env   : Ubuntu Server 24.04
# Notes : MongoDB runs in Docker (no native install needed).
# =================================================================

set -euo pipefail

VM_USER="${SUDO_USER:-$USER}"
NODEGOAT_DIR="/home/${VM_USER}/NodeGoat"

# 1. System updates + base packages (Docker, git, curl)
echo "📦 Mise à jour des paquets et installation des dépendances..."
sudo apt update
sudo apt install -y \
    curl wget git gnupg ca-certificates \
    docker.io docker-compose-v2

# 2. SSH service
echo "🔑 Activation du service SSH..."
sudo systemctl enable --now ssh

# 3. Add the user to the docker group
echo "🐳 Configuration de Docker pour l'utilisateur ${VM_USER}..."
sudo systemctl enable --now docker
sudo usermod -aG docker "${VM_USER}"

# 4. Clone NodeGoat
if [ ! -d "${NODEGOAT_DIR}" ]; then
    echo "📥 Clonage du projet OWASP NodeGoat..."
    sudo -u "${VM_USER}" git clone https://github.com/OWASP/NodeGoat.git "${NODEGOAT_DIR}"
else
    echo "✅ Dépôt NodeGoat déjà cloné dans ${NODEGOAT_DIR}"
fi

# 5. Build & start the containers
echo "🚀 Démarrage des conteneurs (web + mongo)..."
cd "${NODEGOAT_DIR}"
sudo -u "${VM_USER}" sg docker -c "docker compose up -d --build"

# 6. Make containers auto-restart on reboot
echo "🔁 Activation du restart automatique des conteneurs..."
sudo -u "${VM_USER}" sg docker -c "docker update --restart unless-stopped nodegoat_web_1 nodegoat_mongo_1" \
    || echo "⚠️  Restart policy non appliquée (les conteneurs viennent peut-être d'être créés sous d'autres noms — voir docker ps)."

# 7. Wait for the app to actually be reachable before exiting
echo "⏳ Attente du démarrage de l'application sur le port 4000..."
for i in $(seq 1 30); do
    if curl -s -o /dev/null -w "%{http_code}" "http://localhost:4000/" | grep -qE '^(200|302)$'; then
        echo "✅ Application répond sur le port 4000"
        break
    fi
    sleep 2
    [ "$i" -eq 30 ] && echo "⚠️  Timeout : l'app ne répond pas encore. Lancez 'docker logs nodegoat_web_1' pour diagnostiquer."
done

# 8. Done
VM_IP="$(hostname -I | awk '{print $1}')"
echo ""
echo "--------------------------------------------------------"
echo "✅ Setup terminé."
echo "Catégories à auditer : A1 à A10."
echo "URL de l'application : http://${VM_IP}:4000"
echo "Dossier projet       : ${NODEGOAT_DIR}"
echo ""
echo "⚠️  Si vous venez d'être ajouté au groupe 'docker', déconnectez-vous"
echo "    et reconnectez-vous (ou redémarrez la VM) pour que 'docker ps' fonctionne"
echo "    sans sudo dans votre shell."
echo "--------------------------------------------------------"
