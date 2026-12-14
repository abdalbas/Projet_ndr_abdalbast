# 🛡️ Système NDR Intelligent — Agents IA autonomes pour la détection des menaces Zero-Day

> **Conception d'un système NDR (Network Detection & Response) intégrant un agent IA pour l'analyse comportementale (UEBA) et le triage automatisé des alertes.**

![Suricata](https://img.shields.io/badge/IDS-Suricata_8.0.5-red)
![Zeek](https://img.shields.io/badge/Analyse_r%C3%A9seau-Zeek_8.0.8-blue)
![Wazuh](https://img.shields.io/badge/SIEM-Wazuh_4.14-lightblue)
![TheHive](https://img.shields.io/badge/Incidents-TheHive_5.2-yellow)
![Mistral](https://img.shields.io/badge/LLM-Mistral_7B_(Ollama)-orange)
![Python](https://img.shields.io/badge/Python-3.10-green)
![pfSense](https://img.shields.io/badge/Pare--feu-pfSense_2.8.1-darkblue)

Projet de fin d'études — **Bachelor Cybersécurité**, année universitaire **2025-2026**
Université Sultan Moulay Slimane — École Supérieure de Technologie de Béni Mellal (Maroc)

---

## 📑 Sommaire

1. [Contexte et problématique](#-contexte-et-problématique)
2. [Objectifs](#-objectifs)
3. [Architecture du système](#-architecture-du-système)
4. [L'agent IA NDR](#-lagent-ia-ndr-soc-agent-iapy)
5. [Technologies utilisées](#-technologies-utilisées)
6. [Laboratoire virtuel](#-laboratoire-virtuel)
7. [Scénarios d'attaque et résultats](#-scénarios-dattaque-et-résultats)
8. [Limites et perspectives](#-limites-et-perspectives)
9. [Auteur et encadrement](#-auteur-et-encadrement)

---

## 🎯 Contexte et problématique

Les cyberattaques sont de plus en plus nombreuses et sophistiquées. Les systèmes de détection d'intrusion (IDS) traditionnels, basés sur des **signatures**, présentent plusieurs limites :

- ❌ Ils sont **aveugles aux menaces Zero-Day** (aucune signature connue)
- ❌ Ils génèrent beaucoup de **faux positifs**, d'où une fatigue des analystes SOC
- ❌ La **réponse aux incidents** reste largement manuelle et lente

**Question de recherche :**
> *Comment concevoir un système NDR capable de détecter les menaces Zero-Day, réduire les faux positifs et automatiser la réponse aux incidents ?*

## 🚀 Objectifs

- Combiner **détection par signatures** (Suricata) et **analyse comportementale** (UEBA sur Zeek + Isolation Forest)
- **Qualifier le contexte** de chaque alerte grâce à un LLM local (**Mistral 7B** via Ollama)
- **Trier automatiquement** les alertes : `CRITIQUE` / `ÉLEVÉ` / `MOYEN` / `FAIBLE`
- **Automatiser la réponse** : ticket TheHive, notification Telegram, blocage d'IP sur pfSense
- **S'améliorer en continu** grâce à un module inspiré du **RLHF** (retours de l'analyste)

---

## 🏗️ Architecture du système

Le laboratoire est segmenté en **4 zones de sécurité** par un pare-feu **pfSense** : WAN, LAN, DMZ et SOC.

![Architecture réseau](images/architecture-reseau.png)

| Zone | Réseau | Rôle |
|------|--------|------|
| **WAN** | `192.168.195.0/24` | Réseau externe non fiable (machine attaquante Kali Linux) |
| **LAN** | `10.0.1.0/24` | Réseau interne (Windows 10, Windows Server 2022, Ubuntu Desktop) |
| **DMZ** | `10.0.2.0/24` | Services exposés (serveur OWASP Juice Shop) |
| **SOC** | `10.0.3.0/24` | Supervision, analyse et réponse (Wazuh, Zeek, Suricata, TheHive, Mistral 7B, agent IA) |

### Architecture en 4 couches

1. **Capture et détection** : Suricata + Zeek
2. **Centralisation et indexation** : Wazuh + OpenSearch
3. **Intelligence et analyse** : agent Python + Mistral 7B
4. **Réponse automatique** : TheHive + pfSense + Telegram

---

## 🤖 L'agent IA NDR (`soc-agent-ia.py`)

Le cœur du projet est un agent Python autonome qui s'exécute en boucle (cycle d'analyse toutes les **60 secondes**).

![Architecture de l'agent IA](images/architecture-agent-ia.png)

| Module | Fonction |
|--------|----------|
| **Collecte d'événements** | Récupère les alertes de Suricata, Zeek et Wazuh |
| **UEBA** | Analyse comportementale par seuils adaptatifs + Isolation Forest (scikit-learn) |
| **Pré-classification** | Filtre automatique pour réduire les faux positifs |
| **Mistral 7B (Ollama)** | Qualification contextuelle de l'alerte et détection d'un éventuel Zero-Day (`ZERO_DAY : OUI/NON`) |
| **Triage automatisé** | Classification `CRITIQUE` / `ÉLEVÉ` / `MOYEN` / `FAIBLE` |
| **Module RLHF** | Apprentissage à partir des retours de l'analyste (mémoire persistante `memoire_rl.json`, seuils dans `adaptive_thresholds.json`) |

### Couche de réponse automatique

- 🎫 **TheHive** : création automatique d'un ticket d'incident
- 📲 **Telegram** : notification en temps réel
- 🔥 **pfSense** : blocage automatique de l'IP malveillante via l'API REST (alias `NDR_BLOCKED_IPS`)

---

## 🧰 Technologies utilisées

| Outil | Rôle | Version |
|-------|------|---------|
| **VMware Workstation Pro** | Hyperviseur | 25.0.1 |
| **pfSense** | Pare-feu et routage | 2.8.1 |
| **Suricata** | IDS par signatures (règles Emerging Threats) | 8.0.5 |
| **Zeek** | Analyse comportementale du trafic réseau | 8.0.8 |
| **Wazuh Manager** | SIEM — centralisation et corrélation | 4.14 |
| **OpenSearch** | Indexation et recherche des événements | 2.19.5 |
| **Ollama + Mistral 7B** | LLM local pour la qualification des alertes | 0.24.0 |
| **TheHive** | Gestion des incidents | 5.2 |
| **Python** | Développement de l'agent | 3.10.12 |
| **scikit-learn** | Isolation Forest (détection d'anomalies) | 1.7.2 |
| **Kali Linux** | Génération des attaques | 2024 |
| **OWASP Juice Shop** | Application vulnérable cible | dernière stable |

---

## 🖥️ Laboratoire virtuel

Huit machines virtuelles hébergées sur un poste Windows 11 (AMD Ryzen 7, 32 Go RAM) :

| Machine | Zone | OS | Adresse IP |
|---------|------|----|-----------|
| pfSense | Pare-feu | pfSense 2.8.1 | multi-interfaces |
| Kali Linux | WAN | Kali Linux 2024 | `192.168.195.129` |
| Windows 10 | LAN | Windows 10 | `10.0.1.10` |
| Ubuntu Desktop | LAN | Ubuntu 22.04 LTS | `10.0.1.20` |
| Windows Server 2022 | LAN | Windows Server 2022 | `10.0.1.30` |
| Windows 10 (attaque interne) | LAN | Windows 10 | `10.0.1.50` |
| Ubuntu Server (Juice Shop) | DMZ | Ubuntu Server 24.04 LTS | `10.0.2.10` |
| Ubuntu Server (SOC) | SOC | Ubuntu Server 22.04 LTS (14 Go RAM, 8 vCPU) | `10.0.3.100` |

---

## 🧪 Scénarios d'attaque et résultats

Six scénarios ont été simulés, alignés sur le référentiel **MITRE ATT&CK** :

| # | Scénario | Technique MITRE | Détection principale | Niveau |
|---|----------|-----------------|----------------------|--------|
| 1 | Scan réseau (Nmap) | T1046 | Zeek | 🔴 Critique |
| 2 | Brute force SSH (Hydra) | T1110 | Suricata | 🔴 Critique |
| 3 | DoS / SYN Flood | T1498 | Zeek | 🔴 Critique |
| 4 | Mouvement latéral | T1021 | Zeek | 🟠 Élevé |
| 5 | Simulation Zero-Day | — | Zeek + UEBA | 🟠 Élevé |
| 6 | Exfiltration de données | T1048 | Zeek | 🔴 Critique |

### 📊 Comparaison IDS classique vs système NDR complet

| Métrique | IDS classique (Suricata seul) | Système NDR complet |
|----------|------------------------------|---------------------|
| Taux de détection (6 scénarios) | 17 % (1/6) | **100 % (6/6)** |
| Temps de réponse | minutes à heures (manuel) | **≈ 60 secondes ou moins** (automatisé) |
| Taux de confirmation (vrais positifs) | non mesuré | 78,7 % |
| Taux de correction (faux positifs) | non mesuré | 21,3 % |

> ⚠️ Le taux de 78,7 % repose sur seulement **20 feedbacks** (intervalle de confiance à 95 % ≈ [61 % ; 91 %]) : il s'agit d'un indicateur préliminaire.

### 🔍 Focus : scénario Zero-Day

- Aucune alerte générée par **Suricata** (aucune signature connue)
- Détection par l'**analyse comportementale UEBA** (Zeek)
- Qualification automatique par **Mistral 7B** → `ZERO_DAY : OUI`
- Création automatique d'un **ticket TheHive**
- **Notification Telegram** et réponse automatique

### ✅ Bilan

- ✔️ Détection réussie des 6 scénarios d'attaque
- ✔️ Menaces connues détectées par Suricata
- ✔️ Comportements anormaux détectés par UEBA
- ✔️ Qualification contextuelle des alertes par Mistral 7B
- ✔️ Tickets TheHive créés automatiquement
- ✔️ Notifications Telegram en temps réel
- ✔️ Blocage automatique des IP malveillantes

---

## ⚠️ Limites et perspectives

**Limites**
- La détection comportementale dépend des données collectées par Zeek
- Analyse toutes les 60 secondes : certaines alertes peuvent être retardées
- Mistral 7B peut être lent sur des machines peu puissantes
- Tests réalisés uniquement en **environnement de laboratoire**

**Perspectives**
- Intégrer un **AutoEncoder** pour améliorer la détection Zero-Day
- Renforcer le module UEBA avec des modèles d'IA plus avancés
- Améliorer le traitement des données en temps réel
- Développer davantage le module RLHF
- Tester la solution en environnement réel

---

## 🔐 Cadre éthique

Toutes les attaques ont été réalisées **exclusivement dans un laboratoire virtuel isolé**, sur des machines appartenant à l'infrastructure du projet. Ce dépôt est destiné à un usage **éducatif et de recherche**.

## 👤 Auteur et encadrement

**Réalisé par :** Abd Albast Es-Sourdi

**Encadré par :**
- Pr. Dr. Abdelhadi Zineddine
- M. Ilyas Belhin

**Membres du jury :** Pr. Eliazidi, Pr. El Boukari, Pr. Dr. Abdelhadi Zineddine

**Établissement :** École Supérieure de Technologie – Béni Mellal, Université Sultan Moulay Slimane (Royaume du Maroc)

---

⭐ *Si ce projet vous intéresse, n'hésitez pas à lui donner une étoile !*
